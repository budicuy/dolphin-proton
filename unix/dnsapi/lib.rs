//! `#![no_std]` Rust ELF replacement for Wine's `x86_64-unix/dnsapi.so`.
//!
//! Removes both `ntdll.so` and direct `libresolv.so.2` `DT_NEEDED` dependencies.
//! Parses `/etc/resolv.conf` directly for searchlist/serverlist and resolves
//! `res_query`/`res_init`/`__res_state` lazily via glibc `dlsym(RTLD_DEFAULT, ...)`
//! with fallback to `dlopen("libresolv.so.2")`.

#![no_std]

#[path = "../common/runtime.rs"]
mod runtime;

use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use core::ptr;
use runtime::{
    NtStatus, Ptr32, SpinLock, UnixlibEntry, ptr32_to_const_ptr, ptr32_to_ptr,
};

// Win32 / DNS status codes (from wine-cachyos include/winerror.h)
const ERROR_SUCCESS: NtStatus = 0;
const ERROR_MORE_DATA: NtStatus = 234;
const DNS_ERROR_RCODE_SERVER_FAILURE: NtStatus = 9002;
const DNS_ERROR_RCODE_NAME_ERROR: NtStatus = 9003;
const DNS_ERROR_RCODE_NOT_IMPLEMENTED: NtStatus = 9004;
const DNS_ERROR_RCODE_REFUSED: NtStatus = 9005;
const DNS_ERROR_RCODE: NtStatus = 9504;
const DNS_ERROR_NO_DNS_SERVERS: NtStatus = 9852;

// Windows socket families
const WS_AF_UNSPEC: u16 = 0;
const WS_AF_INET: u16 = 2;
const WS_AF_INET6: u16 = 23;

// Linux socket family
const LINUX_AF_INET6: c_int = 10;

// DNS_QUERY_* flags
const DNS_QUERY_STANDARD: u32 = 0x0000_0000;
const DNS_QUERY_ACCEPT_TRUNCATED_RESPONSE: u32 = 0x0000_0001;
const DNS_QUERY_USE_TCP_ONLY: u32 = 0x0000_0002;
const DNS_QUERY_NO_RECURSION: u32 = 0x0000_0004;
const DNS_QUERY_NO_LOCAL_NAME: u32 = 0x0000_0020;
const DNS_QUERY_NO_HOSTS_FILE: u32 = 0x0000_0040;
const DNS_QUERY_TREAT_AS_FQDN: u32 = 0x0000_1000;

// glibc resolv.h flags
const RES_INIT: c_ulong = 0x0000_0001;
const RES_USEVC: c_ulong = 0x0000_0008;
const RES_IGNTC: c_ulong = 0x0000_0020;
const RES_RECURSE: c_ulong = 0x0000_0040;
const RES_DEFNAMES: c_ulong = 0x0000_0080;
const RES_DNSRCH: c_ulong = 0x0000_0200;
const RES_NOALIASES: c_ulong = 0x0000_1000;
const RES_DEFAULT: c_ulong = RES_RECURSE | RES_DEFNAMES | RES_DNSRCH;

// glibc netdb.h h_errno values
const NETDB_INTERNAL: c_int = -1;
const HOST_NOT_FOUND: c_int = 1;
const TRY_AGAIN: c_int = 2;
const NO_RECOVERY: c_int = 3;
const NO_DATA: c_int = 4;

// Linux glibc struct __res_state offsets on x86_64
const RES_STATE_OPTIONS_OFF: usize = 8;

// Packed DNS_ADDR / DNS_ADDR_ARRAY layout (windns.h #pragma pack(1))
const DNS_ADDR_ARRAY_HDR_SIZE: usize = 32;
const DNS_ADDR_SIZE: usize = 64;
const DNS_ADDR_USER_DWORD0_OFF: usize = 32;
const SOCKADDR_IN_SIZE: u32 = 16;
const SOCKADDR_IN6_SIZE: u32 = 28;

const NS_C_IN: c_int = 1;
const O_RDONLY: c_int = 0;
const RTLD_LAZY: c_int = 1;
const RTLD_DEFAULT: *mut c_void = ptr::null_mut();

const MAX_NS_SERVERS: usize = 16;
const MAX_CUSTOM_NS: usize = 3;
const MAX_SEARCH_DOMAINS: usize = 8;
const SEARCH_BUF_SIZE: usize = 1024;
const RESOLV_CONF_BUF_SIZE: usize = 8192;

type ResInitFn = unsafe extern "C" fn() -> c_int;
type ResStateFn = unsafe extern "C" fn() -> *mut u8;
type ResQueryFn = unsafe extern "C" fn(*const c_char, c_int, c_int, *mut u8, c_int) -> c_int;

unsafe extern "C" {
    fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn close(fd: c_int) -> c_int;
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn inet_pton(af: c_int, src: *const c_char, dst: *mut c_void) -> c_int;
    fn __h_errno_location() -> *mut c_int;
}

#[repr(C)]
struct GetSearchlistParams {
    list: *mut u16,
    len: *mut u32,
}

#[repr(C)]
struct Wow64GetSearchlistParams {
    list: Ptr32,
    len: Ptr32,
}

#[repr(C)]
struct GetServerlistParams {
    family: u16,
    addrs: *mut u8,
    len: *mut u32,
}

#[repr(C)]
struct Wow64GetServerlistParams {
    family: u16,
    addrs: Ptr32,
    len: Ptr32,
}

#[repr(C)]
struct Ip4Array {
    addr_count: u32,
    addr_array: [u32; 1],
}

#[repr(C)]
struct QueryParams {
    name: *const c_char,
    qtype: u16,
    options: u32,
    buf: *mut u8,
    len: *mut u32,
}

#[repr(C)]
struct Wow64QueryParams {
    name: Ptr32,
    qtype: u16,
    options: u32,
    buf: Ptr32,
    len: Ptr32,
}

#[derive(Clone, Copy)]
enum Nameserver {
    V4([u8; 4]),
    V6([u8; 16]),
}

struct ParsedResolv {
    servers: [Nameserver; MAX_NS_SERVERS],
    server_count: usize,
    domain_offsets: [(usize, usize); MAX_SEARCH_DOMAINS],
    domain_count: usize,
    domain_bytes: [u8; SEARCH_BUF_SIZE],
    domain_used: usize,
}

impl ParsedResolv {
    const fn empty() -> Self {
        Self {
            servers: [Nameserver::V4([0; 4]); MAX_NS_SERVERS],
            server_count: 0,
            domain_offsets: [(0, 0); MAX_SEARCH_DOMAINS],
            domain_count: 0,
            domain_bytes: [0u8; SEARCH_BUF_SIZE],
            domain_used: 0,
        }
    }

    fn set_domains_from_tokens(&mut self, mut rest: &[u8]) {
        self.domain_count = 0;
        self.domain_used = 0;
        while self.domain_count < MAX_SEARCH_DOMAINS {
            rest = trim_ws_left(rest);
            if rest.is_empty() {
                break;
            }
            let end = rest
                .iter()
                .position(|&b| is_ws(b))
                .unwrap_or(rest.len());
            let tok = &rest[..end];
            rest = &rest[end..];
            if tok.is_empty() {
                continue;
            }
            if self.domain_used + tok.len() > self.domain_bytes.len() {
                break;
            }
            let off = self.domain_used;
            self.domain_bytes[off..off + tok.len()].copy_from_slice(tok);
            self.domain_offsets[self.domain_count] = (off, tok.len());
            self.domain_count += 1;
            self.domain_used += tok.len();
        }
    }

    fn domain(&self, idx: usize) -> &[u8] {
        let (off, len) = self.domain_offsets[idx];
        &self.domain_bytes[off..off + len]
    }
}

struct ResolvSymbols {
    resolved: bool,
    res_init: Option<ResInitFn>,
    res_state: Option<ResStateFn>,
    res_query: Option<ResQueryFn>,
}

static STATE_LOCK: SpinLock = SpinLock::new();
static mut CUSTOM_SERVERS: [u32; MAX_CUSTOM_NS] = [0u32; MAX_CUSTOM_NS];
static mut CUSTOM_COUNT: usize = 0;
static mut SYMS: ResolvSymbols = ResolvSymbols {
    resolved: false,
    res_init: None,
    res_state: None,
    res_query: None,
};

#[inline]
fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\r'
}

#[inline]
fn trim_ws_left(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if is_ws(b) {
            s = &s[1..];
        } else {
            break;
        }
    }
    s
}

#[inline]
fn trim_ws_right(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.last() {
        if is_ws(b) {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn parse_ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut part = 0usize;
    let mut acc = 0u32;
    let mut has_digit = false;
    for &b in s {
        match b {
            b'0'..=b'9' => {
                acc = acc * 10 + (b - b'0') as u32;
                if acc > 255 {
                    return None;
                }
                has_digit = true;
            }
            b'.' => {
                if !has_digit || part >= 3 {
                    return None;
                }
                out[part] = acc as u8;
                part += 1;
                acc = 0;
                has_digit = false;
            }
            _ => return None,
        }
    }
    if !has_digit || part != 3 {
        return None;
    }
    out[3] = acc as u8;
    Some(out)
}

unsafe fn parse_ipv6(s: &[u8]) -> Option<[u8; 16]> {
    let clean = match s.iter().position(|&b| b == b'%') {
        Some(pos) => &s[..pos],
        None => s,
    };
    if clean.is_empty() || clean.len() >= 64 {
        return None;
    }
    let mut cbuf = [0u8; 64];
    cbuf[..clean.len()].copy_from_slice(clean);
    cbuf[clean.len()] = 0;
    let mut addr = [0u8; 16];
    let rc = unsafe {
        inet_pton(
            LINUX_AF_INET6,
            cbuf.as_ptr() as *const c_char,
            addr.as_mut_ptr() as *mut c_void,
        )
    };
    if rc == 1 { Some(addr) } else { None }
}

unsafe fn parse_resolv_conf(out: &mut ParsedResolv) {
    let fd = unsafe { open(b"/etc/resolv.conf\0".as_ptr() as *const c_char, O_RDONLY) };
    if fd < 0 {
        return;
    }
    let mut buf = [0u8; RESOLV_CONF_BUF_SIZE];
    let mut used = 0usize;
    while used < buf.len() {
        let n = unsafe { read(fd, buf.as_mut_ptr().add(used) as *mut c_void, buf.len() - used) };
        if n <= 0 {
            break;
        }
        used += n as usize;
    }
    unsafe { close(fd) };

    let content = &buf[..used];
    for raw_line in content.split(|&b| b == b'\n') {
        let no_comment = match raw_line.iter().position(|&b| b == b'#' || b == b';') {
            Some(pos) => &raw_line[..pos],
            None => raw_line,
        };
        let line = trim_ws_right(trim_ws_left(no_comment));
        if line.is_empty() {
            continue;
        }
        let key_end = line.iter().position(|&b| is_ws(b)).unwrap_or(line.len());
        let key = &line[..key_end];
        let rest = trim_ws_left(&line[key_end..]);
        if key == b"nameserver" {
            if out.server_count >= MAX_NS_SERVERS {
                continue;
            }
            let tok_end = rest.iter().position(|&b| is_ws(b)).unwrap_or(rest.len());
            let tok = &rest[..tok_end];
            if let Some(v4) = parse_ipv4(tok) {
                out.servers[out.server_count] = Nameserver::V4(v4);
                out.server_count += 1;
            } else if let Some(v6) = unsafe { parse_ipv6(tok) } {
                out.servers[out.server_count] = Nameserver::V6(v6);
                out.server_count += 1;
            }
        } else if key == b"search" || key == b"domain" {
            // Last search/domain directive wins, matching glibc resolv.conf behavior.
            out.set_domains_from_tokens(rest);
        }
    }
}

#[inline]
fn family_filtered(is_v6: bool, requested: u16) -> bool {
    (is_v6 && requested == WS_AF_INET) || (!is_v6 && requested == WS_AF_INET6)
}

unsafe fn lookup_sym(handle: *mut c_void, name: &[u8]) -> *mut c_void {
    unsafe { dlsym(handle, name.as_ptr() as *const c_char) }
}

unsafe fn resolve_symbols() -> (Option<ResInitFn>, Option<ResStateFn>, Option<ResQueryFn>) {
    STATE_LOCK.lock();
    unsafe {
        if !SYMS.resolved {
            let mut q = lookup_sym(RTLD_DEFAULT, b"res_query\0");
            let mut init = lookup_sym(RTLD_DEFAULT, b"res_init\0");
            let mut state = lookup_sym(RTLD_DEFAULT, b"__res_state\0");
            if q.is_null() {
                let h = dlopen(b"libresolv.so.2\0".as_ptr() as *const c_char, RTLD_LAZY);
                if !h.is_null() {
                    q = lookup_sym(h, b"res_query\0");
                    if init.is_null() {
                        init = lookup_sym(h, b"res_init\0");
                    }
                    if state.is_null() {
                        state = lookup_sym(h, b"__res_state\0");
                    }
                }
            }
            SYMS.res_init = if init.is_null() {
                None
            } else {
                Some(core::mem::transmute::<*mut c_void, ResInitFn>(init))
            };
            SYMS.res_state = if state.is_null() {
                None
            } else {
                Some(core::mem::transmute::<*mut c_void, ResStateFn>(state))
            };
            SYMS.res_query = if q.is_null() {
                None
            } else {
                Some(core::mem::transmute::<*mut c_void, ResQueryFn>(q))
            };
            SYMS.resolved = true;
        }
        let ret = (SYMS.res_init, SYMS.res_state, SYMS.res_query);
        STATE_LOCK.unlock();
        ret
    }
}

fn map_options(options: u32) -> c_ulong {
    if options == DNS_QUERY_STANDARD {
        return RES_DEFAULT;
    }
    let mut ret: c_ulong = 0;
    if (options & DNS_QUERY_ACCEPT_TRUNCATED_RESPONSE) != 0 {
        ret |= RES_IGNTC;
    }
    if (options & DNS_QUERY_USE_TCP_ONLY) != 0 {
        ret |= RES_USEVC;
    }
    if (options & DNS_QUERY_NO_RECURSION) != 0 {
        ret &= !RES_RECURSE;
    }
    if (options & DNS_QUERY_NO_LOCAL_NAME) != 0 {
        ret &= !RES_DNSRCH;
    }
    if (options & DNS_QUERY_NO_HOSTS_FILE) != 0 {
        ret |= RES_NOALIASES;
    }
    if (options & DNS_QUERY_TREAT_AS_FQDN) != 0 {
        ret &= !RES_DEFNAMES;
    }
    ret
}

fn map_h_errno(err: c_int) -> NtStatus {
    match err {
        NO_DATA | HOST_NOT_FOUND => DNS_ERROR_RCODE_NAME_ERROR,
        TRY_AGAIN => DNS_ERROR_RCODE_SERVER_FAILURE,
        NO_RECOVERY => DNS_ERROR_RCODE_REFUSED,
        NETDB_INTERNAL => DNS_ERROR_RCODE,
        _ => DNS_ERROR_RCODE_NOT_IMPLEMENTED,
    }
}

unsafe extern "C" fn resolv_get_searchlist(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return ERROR_SUCCESS;
    }
    let params = unsafe { &*(args as *const GetSearchlistParams) };
    if params.len.is_null() {
        return ERROR_SUCCESS;
    }

    let mut conf = ParsedResolv::empty();
    unsafe { parse_resolv_conf(&mut conf) };

    let mut needed_units = 1usize; // final multi-sz NUL terminator
    for i in 0..conf.domain_count {
        needed_units += conf.domain(i).len() + 1;
    }
    let needed_bytes = (needed_units * core::mem::size_of::<u16>()) as u32;

    if params.list.is_null() || unsafe { *params.len } < needed_bytes {
        unsafe { *params.len = needed_bytes };
        return if params.list.is_null() {
            ERROR_SUCCESS
        } else {
            ERROR_MORE_DATA
        };
    }

    unsafe { *params.len = needed_bytes };
    let mut off = 0usize;
    for i in 0..conf.domain_count {
        for &b in conf.domain(i) {
            unsafe { *params.list.add(off) = b as u16 };
            off += 1;
        }
        unsafe { *params.list.add(off) = 0 };
        off += 1;
    }
    unsafe { *params.list.add(off) = 0 };
    ERROR_SUCCESS
}

unsafe extern "C" fn resolv_get_serverlist(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return DNS_ERROR_NO_DNS_SERVERS;
    }
    let params = unsafe { &*(args as *const GetServerlistParams) };
    if params.len.is_null() {
        return DNS_ERROR_NO_DNS_SERVERS;
    }

    let mut servers = [Nameserver::V4([0; 4]); MAX_NS_SERVERS];
    let total: usize;

    STATE_LOCK.lock();
    let custom_count = unsafe { CUSTOM_COUNT };
    if custom_count > 0 {
        for (dst, &raw) in servers[..custom_count]
            .iter_mut()
            .zip(unsafe { &CUSTOM_SERVERS[..custom_count] })
        {
            *dst = Nameserver::V4(raw.to_ne_bytes());
        }
        STATE_LOCK.unlock();
        total = custom_count;
    } else {
        STATE_LOCK.unlock();
        let mut conf = ParsedResolv::empty();
        unsafe { parse_resolv_conf(&mut conf) };
        total = conf.server_count;
        servers[..total].copy_from_slice(&conf.servers[..total]);
    }

    if total == 0 {
        return DNS_ERROR_NO_DNS_SERVERS;
    }

    if params.addrs.is_null() && params.family != WS_AF_INET && params.family != WS_AF_INET6 {
        let needed = (DNS_ADDR_ARRAY_HDR_SIZE + total * DNS_ADDR_SIZE) as u32;
        unsafe { *params.len = needed };
        return ERROR_SUCCESS;
    }

    let mut found = 0usize;
    for s in &servers[..total] {
        let is_v6 = matches!(s, Nameserver::V6(_));
        if !family_filtered(is_v6, params.family) {
            found += 1;
        }
    }
    if found == 0 {
        return DNS_ERROR_NO_DNS_SERVERS;
    }

    let needed = (DNS_ADDR_ARRAY_HDR_SIZE + found * DNS_ADDR_SIZE) as u32;
    if params.addrs.is_null() || unsafe { *params.len } < needed {
        unsafe { *params.len = needed };
        return if params.addrs.is_null() {
            ERROR_SUCCESS
        } else {
            ERROR_MORE_DATA
        };
    }

    unsafe {
        *params.len = needed;
        ptr::write_bytes(params.addrs, 0, needed as usize);
        // MaxCount (offset 0), AddrCount (offset 4)
        ptr::write_unaligned(params.addrs as *mut u32, found as u32);
        ptr::write_unaligned(params.addrs.add(4) as *mut u32, found as u32);
    }

    let mut idx = 0usize;
    for s in &servers[..total] {
        let is_v6 = matches!(s, Nameserver::V6(_));
        if family_filtered(is_v6, params.family) {
            continue;
        }
        let entry = unsafe { params.addrs.add(DNS_ADDR_ARRAY_HDR_SIZE + idx * DNS_ADDR_SIZE) };
        match *s {
            Nameserver::V4(bytes) => unsafe {
                ptr::write_unaligned(entry as *mut u16, WS_AF_INET);
                ptr::copy_nonoverlapping(bytes.as_ptr(), entry.add(4), 4);
                ptr::write_unaligned(entry.add(DNS_ADDR_USER_DWORD0_OFF) as *mut u32, SOCKADDR_IN_SIZE);
            },
            Nameserver::V6(bytes) => unsafe {
                ptr::write_unaligned(entry as *mut u16, WS_AF_INET6);
                ptr::copy_nonoverlapping(bytes.as_ptr(), entry.add(8), 16);
                ptr::write_unaligned(entry.add(DNS_ADDR_USER_DWORD0_OFF) as *mut u32, SOCKADDR_IN6_SIZE);
            },
        }
        idx += 1;
    }

    let _ = WS_AF_UNSPEC;
    ERROR_SUCCESS
}

unsafe extern "C" fn resolv_set_serverlist(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        STATE_LOCK.lock();
        unsafe { CUSTOM_COUNT = 0 };
        STATE_LOCK.unlock();
        return ERROR_SUCCESS;
    }
    let addrs = unsafe { &*(args as *const Ip4Array) };
    if addrs.addr_count == 0 {
        STATE_LOCK.lock();
        unsafe { CUSTOM_COUNT = 0 };
        STATE_LOCK.unlock();
        return ERROR_SUCCESS;
    }
    let count = (addrs.addr_count as usize).min(MAX_CUSTOM_NS);
    let base = addrs.addr_array.as_ptr();
    STATE_LOCK.lock();
    unsafe {
        for i in 0..count {
            CUSTOM_SERVERS[i] = *base.add(i);
        }
        CUSTOM_COUNT = count;
    }
    STATE_LOCK.unlock();
    ERROR_SUCCESS
}

unsafe extern "C" fn resolv_query(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return DNS_ERROR_RCODE_NOT_IMPLEMENTED;
    }
    let params = unsafe { &*(args as *const QueryParams) };
    if params.name.is_null() || params.len.is_null() {
        return DNS_ERROR_RCODE_NOT_IMPLEMENTED;
    }

    let (res_init, res_state, res_query) = unsafe { resolve_symbols() };
    let Some(res_query_fn) = res_query else {
        return DNS_ERROR_RCODE_NOT_IMPLEMENTED;
    };

    if let Some(state_fn) = res_state {
        let state = unsafe { state_fn() };
        if !state.is_null() {
            let opt_ptr = unsafe { state.add(RES_STATE_OPTIONS_OFF) as *mut c_ulong };
            let cur_opts = unsafe { *opt_ptr };
            if (cur_opts & RES_INIT) == 0 {
                if let Some(init_fn) = res_init {
                    unsafe { init_fn() };
                }
            }
            unsafe {
                *opt_ptr |= map_options(params.options);
            }
        }
    } else if let Some(init_fn) = res_init {
        unsafe { init_fn() };
    }

    let buf_len = unsafe { *params.len } as c_int;
    let len = unsafe {
        res_query_fn(
            params.name,
            NS_C_IN,
            params.qtype as c_int,
            params.buf,
            buf_len,
        )
    };
    if len < 0 {
        let err = unsafe { *__h_errno_location() };
        map_h_errno(err)
    } else {
        unsafe { *params.len = len as u32 };
        ERROR_SUCCESS
    }
}

unsafe extern "C" fn wow64_resolv_get_searchlist(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return ERROR_SUCCESS;
    }
    let params32 = unsafe { &*(args as *const Wow64GetSearchlistParams) };
    let mut params = GetSearchlistParams {
        list: ptr32_to_ptr(params32.list),
        len: ptr32_to_ptr(params32.len),
    };
    unsafe { resolv_get_searchlist(&mut params as *mut GetSearchlistParams as *mut c_void) }
}

unsafe extern "C" fn wow64_resolv_get_serverlist(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return DNS_ERROR_NO_DNS_SERVERS;
    }
    let params32 = unsafe { &*(args as *const Wow64GetServerlistParams) };
    let mut params = GetServerlistParams {
        family: params32.family,
        addrs: ptr32_to_ptr(params32.addrs),
        len: ptr32_to_ptr(params32.len),
    };
    unsafe { resolv_get_serverlist(&mut params as *mut GetServerlistParams as *mut c_void) }
}

unsafe extern "C" fn wow64_resolv_query(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return DNS_ERROR_RCODE_NOT_IMPLEMENTED;
    }
    let params32 = unsafe { &*(args as *const Wow64QueryParams) };
    let mut params = QueryParams {
        name: ptr32_to_const_ptr(params32.name),
        qtype: params32.qtype,
        options: params32.options,
        buf: ptr32_to_ptr(params32.buf),
        len: ptr32_to_ptr(params32.len),
    };
    unsafe { resolv_query(&mut params as *mut QueryParams as *mut c_void) }
}

#[allow(dead_code)]
const _ASSERT_UINT_PTR: fn() = || {
    let _: c_uint = 0;
};

#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; 4] = [
    resolv_get_searchlist,
    resolv_get_serverlist,
    resolv_set_serverlist,
    resolv_query,
];

#[unsafe(no_mangle)]
pub static __wine_unix_call_wow64_funcs: [UnixlibEntry; 4] = [
    wow64_resolv_get_searchlist,
    wow64_resolv_get_serverlist,
    resolv_set_serverlist,
    wow64_resolv_query,
];
