//! `#![no_std]` Rust ELF replacement for Wine's `x86_64-unix/crypt32.so`.
//!
//! Removes both `ntdll.so` and runtime `libgnutls` dependencies while preserving
//! the full 7-entry `__wine_unix_call_funcs` / `__wine_unix_call_wow64_funcs` ABI
//! and Linux root CA enumeration (including `WINE_ADDITIONAL_CERTS_DIR`).

#![no_std]

#[path = "../common/runtime.rs"]
mod runtime;

use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use runtime::{
    NtStatus, Ptr32, SpinLock, STATUS_DLL_NOT_FOUND, STATUS_INVALID_PARAMETER,
    STATUS_NO_MORE_ENTRIES, STATUS_SUCCESS, UnixlibEntry, c_streq, c_strlen, ptr32_to_ptr,
};

const O_RDONLY: c_int = 0;
const S_IFMT: u32 = 0o170_000;
const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;

// Linux x86_64 glibc struct stat / struct dirent layout constants.
const STAT_SIZE: usize = 144;
const STAT_ST_MODE_OFF: usize = 24;
const DIRENT_D_NAME_OFF: usize = 19;

const BASE64_PADDING: u16 = 0x100;
const BASE64_WHITESPACE: u16 = 0x200;
const BASE64_INVALID: u16 = 0x300;

const PEM_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
const PEM_END: &[u8] = b"-----END CERTIFICATE-----";

const KNOWN_LOCATIONS: &[&[u8]] = &[
    b"/etc/ssl/certs/ca-certificates.crt\0",
    b"/etc/ssl/certs\0",
    b"/etc/pki/tls/certs/ca-bundle.crt\0",
    b"/usr/share/ca-certificates/ca-bundle.crt\0",
    b"/usr/local/share/certs/\0",
    b"/etc/sfw/openssl/certs\0",
    b"/etc/security/cacerts\0",
];

unsafe extern "C" {
    fn getenv(name: *const c_char) -> *mut c_char;
    fn setenv(name: *const c_char, value: *const c_char, overwrite: c_int) -> c_int;
    fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn close(fd: c_int) -> c_int;
    fn fstat(fd: c_int, statbuf: *mut u8) -> c_int;
    fn opendir(name: *const c_char) -> *mut c_void;
    fn readdir(dirp: *mut c_void) -> *mut u8;
    fn closedir(dirp: *mut c_void) -> c_int;
    fn malloc(size: usize) -> *mut u8;
    fn realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn free(ptr: *mut u8);
}

#[repr(C)]
struct EnumRootCertsParams {
    buffer: *mut u8,
    size: u32,
    needed: *mut u32,
}

#[repr(C)]
struct Wow64EnumRootCertsParams {
    buffer: Ptr32,
    size: u32,
    needed: Ptr32,
}

#[repr(C)]
struct RootCertNode {
    next: *mut RootCertNode,
    size: usize,
    data: *mut u8,
}

struct RootCertState {
    loaded: bool,
    head: *mut RootCertNode,
    tail: *mut RootCertNode,
}

static STATE_LOCK: SpinLock = SpinLock::new();
static mut ROOT_STATE: RootCertState = RootCertState {
    loaded: false,
    head: ptr::null_mut(),
    tail: ptr::null_mut(),
};

unsafe fn push_cert(data: *mut u8, size: usize) -> bool {
    let node = unsafe { malloc(core::mem::size_of::<RootCertNode>()) as *mut RootCertNode };
    if node.is_null() {
        if !data.is_null() {
            unsafe { free(data) };
        }
        return false;
    }
    unsafe {
        (*node).next = ptr::null_mut();
        (*node).size = size;
        (*node).data = data;
        if ROOT_STATE.tail.is_null() {
            ROOT_STATE.head = node;
            ROOT_STATE.tail = node;
        } else {
            (*ROOT_STATE.tail).next = node;
            ROOT_STATE.tail = node;
        }
    }
    true
}

unsafe fn clear_certs() {
    let mut cur = unsafe { ROOT_STATE.head };
    unsafe {
        ROOT_STATE.head = ptr::null_mut();
        ROOT_STATE.tail = ptr::null_mut();
        ROOT_STATE.loaded = false;
    }
    while !cur.is_null() {
        let next = unsafe { (*cur).next };
        let data = unsafe { (*cur).data };
        if !data.is_null() {
            unsafe { free(data) };
        }
        unsafe { free(cur as *mut u8) };
        cur = next;
    }
}

struct DynBuf {
    data: *mut u8,
    used: usize,
    cap: usize,
}

impl DynBuf {
    const fn new() -> Self {
        Self {
            data: ptr::null_mut(),
            used: 0,
            cap: 0,
        }
    }

    fn reset(&mut self) {
        self.used = 0;
    }

    fn push_slice(&mut self, bytes: &[u8]) -> bool {
        let needed = match self.used.checked_add(bytes.len()) {
            Some(n) => n,
            None => return false,
        };
        if needed > self.cap {
            let mut new_cap = if self.cap == 0 { 1024 } else { self.cap };
            while new_cap < needed {
                new_cap = match new_cap.checked_mul(2) {
                    Some(v) => v,
                    None => return false,
                };
            }
            let ptr = if self.data.is_null() {
                unsafe { malloc(new_cap) }
            } else {
                unsafe { realloc(self.data, new_cap) }
            };
            if ptr.is_null() {
                return false;
            }
            self.data = ptr;
            self.cap = new_cap;
        }
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), self.data.add(self.used), bytes.len());
        }
        self.used = needed;
        true
    }

    fn as_slice(&self) -> &[u8] {
        if self.data.is_null() || self.used == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(self.data, self.used) }
        }
    }

    fn free(&mut self) {
        if !self.data.is_null() {
            unsafe { free(self.data) };
            self.data = ptr::null_mut();
        }
        self.used = 0;
        self.cap = 0;
    }
}

#[inline]
fn decode_b64_byte(c: u8) -> u16 {
    match c {
        b'A'..=b'Z' => (c - b'A') as u16,
        b'a'..=b'z' => (c - b'a' + 26) as u16,
        b'0'..=b'9' => (c - b'0' + 52) as u16,
        b'+' => 62,
        b'/' => 63,
        b'=' => BASE64_PADDING,
        b' ' | b'\t' | b'\r' | b'\n' => BASE64_WHITESPACE,
        _ => BASE64_INVALID,
    }
}

unsafe fn base64_to_cert(input: &[u8]) -> bool {
    let mut valid = 0usize;
    let mut out_len = 0usize;
    let mut has_padding = false;

    for &b in input {
        let d = decode_b64_byte(b);
        if d == BASE64_INVALID {
            return false;
        }
        if d == BASE64_WHITESPACE {
            continue;
        }
        if has_padding && d != BASE64_PADDING {
            return false;
        }
        if d == BASE64_PADDING && (valid & 3) == 0 {
            break;
        }
        valid += 1;
        if d == BASE64_PADDING {
            has_padding = true;
            if (valid & 3) == 0 {
                break;
            }
            continue;
        }
        if (valid & 3) != 2 {
            out_len += 1;
        }
    }
    if (valid & 3) != 0 && has_padding {
        return false;
    }
    if out_len == 0 {
        return false;
    }

    let data = unsafe { malloc(out_len) };
    if data.is_null() {
        return false;
    }

    let mut block = [0u8; 4];
    let mut v = 0usize;
    let mut o = 0usize;
    for &b in input {
        let d = decode_b64_byte(b);
        if d == BASE64_WHITESPACE {
            continue;
        }
        if d == BASE64_PADDING {
            break;
        }
        block[v & 3] = d as u8;
        v += 1;
        match v & 3 {
            1 => {
                unsafe { *data.add(o) = block[0] << 2 };
                o += 1;
            }
            2 => {
                unsafe { *data.add(o - 1) = (block[0] << 2) | (block[1] >> 4) };
            }
            3 => {
                unsafe { *data.add(o) = (block[1] << 4) | (block[2] >> 2) };
                o += 1;
            }
            _ => {
                unsafe { *data.add(o) = (block[2] << 6) | block[3] };
                o += 1;
            }
        }
    }

    unsafe { push_cert(data, out_len) }
}

#[inline]
fn starts_with(line: &[u8], prefix: &[u8]) -> bool {
    line.len() >= prefix.len() && &line[..prefix.len()] == prefix
}

unsafe fn import_certs_from_fd(fd: c_int) {
    let mut raw = [0u8; 4096];
    let mut line_buf = DynBuf::new();
    let mut cert_buf = DynBuf::new();
    let mut in_cert = false;

    loop {
        let n = unsafe { read(fd, raw.as_mut_ptr() as *mut c_void, raw.len()) };
        if n <= 0 {
            break;
        }
        let chunk = &raw[..n as usize];
        let mut start = 0usize;
        for (idx, &b) in chunk.iter().enumerate() {
            if b == b'\n' {
                if !line_buf.push_slice(&chunk[start..=idx]) {
                    line_buf.free();
                    cert_buf.free();
                    return;
                }
                let line = line_buf.as_slice();
                if starts_with(line, PEM_BEGIN) {
                    in_cert = true;
                    cert_buf.reset();
                } else if starts_with(line, PEM_END) {
                    if in_cert {
                        in_cert = false;
                        unsafe {
                            let _ = base64_to_cert(cert_buf.as_slice());
                        }
                    }
                } else if in_cert {
                    let _ = cert_buf.push_slice(line);
                }
                line_buf.reset();
                start = idx + 1;
            }
        }
        if start < chunk.len() && !line_buf.push_slice(&chunk[start..]) {
            break;
        }
    }

    // Process trailing line without newline.
    let tail = line_buf.as_slice();
    if !tail.is_empty() && in_cert && starts_with(tail, PEM_END) {
        unsafe {
            let _ = base64_to_cert(cert_buf.as_slice());
        }
    }

    line_buf.free();
    cert_buf.free();
}

unsafe fn import_certs_from_dir(path: *const u8) {
    let dir = unsafe { opendir(path as *const c_char) };
    if dir.is_null() {
        return;
    }
    let path_len = unsafe { c_strlen(path) };
    let mut path_buf: *mut u8 = ptr::null_mut();
    let mut path_cap = 0usize;

    loop {
        let entry = unsafe { readdir(dir) };
        if entry.is_null() {
            break;
        }
        let name = unsafe { entry.add(DIRENT_D_NAME_OFF) };
        if unsafe { c_streq(name, b".\0".as_ptr()) || c_streq(name, b"..\0".as_ptr()) } {
            continue;
        }
        let name_len = unsafe { c_strlen(name) };
        let needed = match path_len.checked_add(name_len).and_then(|v| v.checked_add(2)) {
            Some(n) => n,
            None => continue,
        };
        if needed > path_cap {
            let ptr = if path_buf.is_null() {
                unsafe { malloc(needed) }
            } else {
                unsafe { realloc(path_buf, needed) }
            };
            if ptr.is_null() {
                break;
            }
            path_buf = ptr;
            path_cap = needed;
        }
        unsafe {
            ptr::copy_nonoverlapping(path, path_buf, path_len);
            *path_buf.add(path_len) = b'/';
            ptr::copy_nonoverlapping(name, path_buf.add(path_len + 1), name_len);
            *path_buf.add(path_len + 1 + name_len) = 0;
            import_certs_from_path(path_buf, false);
        }
    }

    if !path_buf.is_null() {
        unsafe { free(path_buf) };
    }
    unsafe { closedir(dir) };
}

unsafe fn import_certs_from_path(path: *const u8, allow_dir: bool) {
    let fd = unsafe { open(path as *const c_char, O_RDONLY) };
    if fd < 0 {
        return;
    }
    let mut st = [0u8; STAT_SIZE];
    if unsafe { fstat(fd, st.as_mut_ptr()) } == 0 {
        let mode = u32::from_ne_bytes([
            st[STAT_ST_MODE_OFF],
            st[STAT_ST_MODE_OFF + 1],
            st[STAT_ST_MODE_OFF + 2],
            st[STAT_ST_MODE_OFF + 3],
        ]);
        let ftype = mode & S_IFMT;
        if ftype == S_IFREG {
            unsafe { import_certs_from_fd(fd) };
        } else if ftype == S_IFDIR && allow_dir {
            unsafe { import_certs_from_dir(path) };
        }
    }
    unsafe { close(fd) };
}

unsafe fn load_root_certs() {
    for loc in KNOWN_LOCATIONS {
        if !unsafe { ROOT_STATE.head.is_null() } {
            break;
        }
        unsafe { import_certs_from_path(loc.as_ptr(), true) };
    }
    let extra = unsafe { getenv(b"WINE_ADDITIONAL_CERTS_DIR\0".as_ptr() as *const c_char) };
    if !extra.is_null() && unsafe { *extra } != 0 {
        unsafe { import_certs_from_path(extra as *const u8, true) };
    }
}

unsafe extern "C" fn process_attach(_args: *mut c_void) -> NtStatus {
    unsafe {
        if getenv(b"GNUTLS_SYSTEM_PRIORITY_FILE\0".as_ptr() as *const c_char).is_null() {
            setenv(
                b"GNUTLS_SYSTEM_PRIORITY_FILE\0".as_ptr() as *const c_char,
                b"/dev/null\0".as_ptr() as *const c_char,
                0,
            );
        }
    }
    // Wine's crypt32 expects TRUE (1) on successful process_attach.
    1
}

unsafe extern "C" fn process_detach(_args: *mut c_void) -> NtStatus {
    STATE_LOCK.lock();
    unsafe { clear_certs() };
    STATE_LOCK.unlock();
    STATUS_SUCCESS
}

unsafe extern "C" fn open_cert_store(_args: *mut c_void) -> NtStatus {
    STATUS_DLL_NOT_FOUND
}

unsafe extern "C" fn import_store_key(_args: *mut c_void) -> NtStatus {
    STATUS_DLL_NOT_FOUND
}

unsafe extern "C" fn import_store_cert(_args: *mut c_void) -> NtStatus {
    STATUS_DLL_NOT_FOUND
}

unsafe extern "C" fn close_cert_store(_args: *mut c_void) -> NtStatus {
    STATUS_DLL_NOT_FOUND
}

unsafe extern "C" fn enum_root_certs(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const EnumRootCertsParams) };
    if params.needed.is_null() {
        return STATUS_INVALID_PARAMETER;
    }

    STATE_LOCK.lock();
    let status = unsafe {
        if !ROOT_STATE.loaded {
            load_root_certs();
            ROOT_STATE.loaded = true;
        }

        let node = ROOT_STATE.head;
        if node.is_null() {
            STATUS_NO_MORE_ENTRIES
        } else {
            let size = (*node).size;
            *params.needed = size as u32;
            if size <= params.size as usize && !params.buffer.is_null() {
                ptr::copy_nonoverlapping((*node).data, params.buffer, size);
                ROOT_STATE.head = (*node).next;
                if ROOT_STATE.head.is_null() {
                    ROOT_STATE.tail = ptr::null_mut();
                }
                free((*node).data);
                free(node as *mut u8);
            }
            STATUS_SUCCESS
        }
    };
    STATE_LOCK.unlock();
    status
}

unsafe extern "C" fn wow64_enum_root_certs(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params32 = unsafe { &*(args as *const Wow64EnumRootCertsParams) };
    let mut params = EnumRootCertsParams {
        buffer: ptr32_to_ptr(params32.buffer),
        size: params32.size,
        needed: ptr32_to_ptr(params32.needed),
    };
    unsafe { enum_root_certs(&mut params as *mut EnumRootCertsParams as *mut c_void) }
}

#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; 7] = [
    process_attach,
    process_detach,
    open_cert_store,
    import_store_key,
    import_store_cert,
    close_cert_store,
    enum_root_certs,
];

#[unsafe(no_mangle)]
pub static __wine_unix_call_wow64_funcs: [UnixlibEntry; 7] = [
    process_attach,
    process_detach,
    open_cert_store,
    import_store_key,
    import_store_cert,
    close_cert_store,
    wow64_enum_root_certs,
];
