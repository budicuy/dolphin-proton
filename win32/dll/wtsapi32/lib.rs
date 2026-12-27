//! `#![no_std]` Wine-builtin `wtsapi32.dll` for Dolphin Proton.
//!
//! Faithful port of Wine's `dlls/wtsapi32/wtsapi32.c` using `HeapAlloc`/`HeapFree`
//! (zero `ucrtbase`) and fixing Wine's `nt_info` leak in `WTSEnumerateProcessesExW`.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;

#[path = "../../common/runtime.rs"]
mod runtime;

const ERROR_OUTOFMEMORY: u32 = 14;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const ERROR_INVALID_USER_BUFFER: u32 = 1784;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

const SYSTEM_PROCESS_INFORMATION: u32 = 5;
const WTS_ANY_SESSION: u32 = 0xFFFF_FFFE;
const WTS_ACTIVE: u32 = 0;

const WTS_USER_NAME: u32 = 5;
const WTS_DOMAIN_NAME: u32 = 7;
const WTS_CONNECT_STATE: u32 = 8;
const WTS_CLIENT_PROTOCOL_TYPE: u32 = 16;
const WTS_SESSION_INFO: u32 = 24;

const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;
const DUPLICATE_SAME_ACCESS: u32 = 2;
const CURRENT_PROCESS_HANDLE: *mut c_void = (-1isize) as *mut c_void;
const CURRENT_PROCESS_TOKEN_HANDLE: *mut c_void = (-4isize) as *mut c_void;

const MAX_SID_BYTES: usize = 8 + 4 * 15; // 68 bytes
const UNLEN: usize = 256;
const MAX_COMPUTERNAME_LENGTH: usize = 15;
const CP_ACP: u32 = 0;

static CONSOLE_W: [u16; 8] = [
    b'C' as u16, b'o' as u16, b'n' as u16, b's' as u16, b'o' as u16, b'l' as u16, b'e' as u16, 0,
];

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct TokenUser {
    sid: *mut c_void,
    attributes: u32,
}

#[repr(C)]
struct FileTime {
    low: u32,
    high: u32,
}

#[repr(C)]
pub struct WtsProcessInfoW {
    pub session_id: u32,
    pub process_id: u32,
    pub process_name: *mut u16,
    pub user_sid: *mut c_void,
}

#[repr(C)]
pub struct WtsSessionInfoA {
    pub session_id: u32,
    pub win_station_name: *mut u8,
    pub state: u32,
}

#[repr(C)]
pub struct WtsSessionInfoW {
    pub session_id: u32,
    pub win_station_name: *mut u16,
    pub state: u32,
}

#[repr(C)]
struct WtsInfoA {
    state: u32,
    session_id: u32,
    incoming_bytes: u32,
    outgoing_bytes: u32,
    incoming_frames: u32,
    outgoing_frames: u32,
    incoming_compressed_bytes: u32,
    outgoing_compressed_bytes: u32,
    win_station_name: [u8; 32],
    domain: [u8; 17],
    user_name: [u8; 21],
    connect_time: i64,
    disconnect_time: i64,
    last_input_time: i64,
    logon_time: i64,
    current_time: i64,
}

#[repr(C)]
struct WtsInfoW {
    state: u32,
    session_id: u32,
    incoming_bytes: u32,
    outgoing_bytes: u32,
    incoming_frames: u32,
    outgoing_frames: u32,
    incoming_compressed_bytes: u32,
    outgoing_compressed_bytes: u32,
    win_station_name: [u16; 32],
    domain: [u16; 17],
    user_name: [u16; 21],
    connect_time: i64,
    disconnect_time: i64,
    last_input_time: i64,
    logon_time: i64,
    current_time: i64,
}

const _: () = {
    assert!(size_of::<WtsProcessInfoW>() == 24);
    assert!(size_of::<WtsSessionInfoA>() == 24);
    assert!(size_of::<WtsSessionInfoW>() == 24);
    assert!(size_of::<WtsInfoA>() == 144);
    assert!(size_of::<WtsInfoW>() == 216);
};

unsafe extern "system" {
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        info: *mut c_void,
        info_len: u32,
        ret_len: *mut u32,
    ) -> i32;
    fn GetLengthSid(sid: *mut c_void) -> u32;
    fn GetUserNameW(buf: *mut u16, cch: *mut u32) -> i32;

    fn GetProcessHeap() -> *mut c_void;
    fn HeapAlloc(heap: *mut c_void, flags: u32, size: usize) -> *mut u8;
    fn HeapFree(heap: *mut c_void, flags: u32, mem: *mut c_void) -> i32;
    fn SetLastError(err: u32);
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn CloseHandle(h: *mut c_void) -> i32;
    fn DuplicateHandle(
        src_proc: *mut c_void,
        src_handle: *mut c_void,
        dst_proc: *mut c_void,
        dst_handle: *mut *mut c_void,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    fn GetCurrentProcessId() -> u32;
    fn ProcessIdToSessionId(pid: u32, session_id: *mut u32) -> i32;
    fn GetComputerNameW(buf: *mut u16, size: *mut u32) -> i32;
    fn GetSystemTimeAsFileTime(ft: *mut FileTime);
    fn WideCharToMultiByte(
        codepage: u32,
        flags: u32,
        src: *const u16,
        cch_src: i32,
        dst: *mut u8,
        cb_dst: i32,
        default_char: *const u8,
        used_default: *mut i32,
    ) -> i32;

    fn NtQuerySystemInformation(
        class: u32,
        buf: *mut c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

#[inline]
unsafe fn heap_alloc(size: usize) -> *mut u8 {
    unsafe { HeapAlloc(GetProcessHeap(), 0, size) }
}

#[inline]
unsafe fn heap_free(mem: *mut c_void) {
    if !mem.is_null() {
        unsafe {
            let _ = HeapFree(GetProcessHeap(), 0, mem);
        }
    }
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

#[unsafe(no_mangle)]
extern "system" fn wts_stub_void() {}

#[unsafe(no_mangle)]
extern "system" fn wts_stub_true() -> i32 {
    1
}

#[unsafe(no_mangle)]
extern "system" fn wts_stub_false() -> i32 {
    0
}

#[unsafe(no_mangle)]
extern "system" fn wts_stub_null() -> *mut c_void {
    ptr::null_mut()
}

#[unsafe(no_mangle)]
extern "system" fn wts_stub_not_impl_false() -> i32 {
    unsafe { SetLastError(ERROR_CALL_NOT_IMPLEMENTED) };
    0
}

#[unsafe(no_mangle)]
extern "system" fn wts_stub_not_impl_null() -> *mut c_void {
    unsafe { SetLastError(ERROR_CALL_NOT_IMPLEMENTED) };
    ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "system" fn WTSFreeMemory(mem: *mut c_void) {
    unsafe { heap_free(mem) };
}

#[unsafe(no_mangle)]
pub extern "system" fn WTSFreeMemoryExA(_kind: u32, mem: *mut c_void, _nmemb: u32) -> i32 {
    unsafe { heap_free(mem) };
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn WTSFreeMemoryExW(_kind: u32, mem: *mut c_void, _nmemb: u32) -> i32 {
    unsafe { heap_free(mem) };
    1
}

/// # Safety
/// Output pointers must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WTSEnumerateProcessesExW(
    _server: *mut c_void,
    level: *mut u32,
    _session_id: u32,
    ret_info: *mut *mut u16,
    ret_count: *mut u32,
) -> i32 {
    if ret_info.is_null() || ret_count.is_null() || level.is_null() {
        unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
        return 0;
    }
    if unsafe { *level } != 0 {
        unsafe { SetLastError(ERROR_CALL_NOT_IMPLEMENTED) };
        return 0;
    }

    let mut nt_size: usize = 4096;
    let mut nt_info = unsafe { heap_alloc(nt_size) };
    if nt_info.is_null() {
        unsafe { SetLastError(ERROR_OUTOFMEMORY) };
        return 0;
    }

    loop {
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION,
                nt_info as *mut c_void,
                nt_size as u32,
                ptr::null_mut(),
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            unsafe { heap_free(nt_info as *mut c_void) };
            nt_size = nt_size.saturating_mul(2);
            nt_info = unsafe { heap_alloc(nt_size) };
            if nt_info.is_null() {
                unsafe { SetLastError(ERROR_OUTOFMEMORY) };
                return 0;
            }
            continue;
        }
        if status != 0 {
            unsafe {
                heap_free(nt_info as *mut c_void);
                SetLastError(RtlNtStatusToDosError(status));
            }
            return 0;
        }
        break;
    }

    let mut total_size: usize = 0;
    let mut count: usize = 0;
    let mut cur = nt_info;
    unsafe {
        loop {
            let next_off = ptr::read_unaligned(cur as *const u32) as usize;
            let pname = ptr::read_unaligned(cur.add(0x38) as *const UnicodeString);
            total_size += size_of::<WtsProcessInfoW>() + (pname.length as usize) + 2 + MAX_SID_BYTES;
            count += 1;
            if next_off == 0 {
                break;
            }
            cur = cur.add(next_off);
        }
    }

    let info = unsafe { heap_alloc(total_size) } as *mut WtsProcessInfoW;
    if info.is_null() {
        unsafe {
            heap_free(nt_info as *mut c_void);
            SetLastError(ERROR_OUTOFMEMORY);
        }
        return 0;
    }

    let mut payload = unsafe { info.add(count) as *mut u8 };
    let mut idx: usize = 0;
    cur = nt_info;
    unsafe {
        loop {
            let next_off = ptr::read_unaligned(cur as *const u32) as usize;
            let pname = ptr::read_unaligned(cur.add(0x38) as *const UnicodeString);
            let pid = ptr::read_unaligned(cur.add(0x50) as *const usize) as u32;
            let sid = ptr::read_unaligned(cur.add(0x64) as *const u32);

            let entry = info.add(idx);
            (*entry).session_id = sid;
            (*entry).process_id = pid;
            (*entry).process_name = payload as *mut u16;

            let name_bytes = pname.length as usize;
            if name_bytes > 0 && !pname.buffer.is_null() {
                ptr::copy_nonoverlapping(pname.buffer as *const u8, payload, name_bytes);
            }
            ptr::write_unaligned(payload.add(name_bytes) as *mut u16, 0);
            payload = payload.add(name_bytes + 2);

            (*entry).user_sid = ptr::null_mut();
            let proc_h = OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid);
            if !proc_h.is_null() {
                let mut tok: *mut c_void = ptr::null_mut();
                if OpenProcessToken(proc_h, TOKEN_QUERY, &mut tok) != 0 {
                    let mut tok_buf = [0u8; size_of::<TokenUser>() + MAX_SID_BYTES];
                    let mut tok_len: u32 = 0;
                    if GetTokenInformation(
                        tok,
                        TOKEN_USER_CLASS,
                        tok_buf.as_mut_ptr() as *mut c_void,
                        tok_buf.len() as u32,
                        &mut tok_len,
                    ) != 0
                    {
                        let user = tok_buf.as_ptr() as *const TokenUser;
                        let user_sid = (*user).sid;
                        if !user_sid.is_null() {
                            let slen = (GetLengthSid(user_sid) as usize).min(MAX_SID_BYTES);
                            (*entry).user_sid = payload as *mut c_void;
                            ptr::copy_nonoverlapping(user_sid as *const u8, payload, slen);
                            payload = payload.add(slen);
                        }
                    }
                    let _ = CloseHandle(tok);
                }
                let _ = CloseHandle(proc_h);
            }

            idx += 1;
            if next_off == 0 {
                break;
            }
            cur = cur.add(next_off);
        }
        heap_free(nt_info as *mut c_void);
        *ret_info = info as *mut u16;
        *ret_count = idx as u32;
        SetLastError(0);
    }
    1
}

/// # Safety
/// `count`, if non-null, must be valid for writing one `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WTSEnumerateProcessesExA(
    _server: *mut c_void,
    _level: *mut u32,
    _session_id: u32,
    _info: *mut *mut u8,
    count: *mut u32,
) -> i32 {
    if !count.is_null() {
        unsafe { *count = 0 };
    }
    0
}

/// # Safety
/// `pp_info` and `p_count` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WTSEnumerateProcessesA(
    _server: *mut c_void,
    _reserved: u32,
    _version: u32,
    pp_info: *mut *mut c_void,
    p_count: *mut u32,
) -> i32 {
    if pp_info.is_null() || p_count.is_null() {
        return 0;
    }
    unsafe {
        *p_count = 0;
        *pp_info = ptr::null_mut();
    }
    1
}

/// # Safety
/// `info` and `count` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WTSEnumerateProcessesW(
    server: *mut c_void,
    reserved: u32,
    version: u32,
    info: *mut *mut WtsProcessInfoW,
    count: *mut u32,
) -> i32 {
    if reserved != 0 || version != 1 {
        unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
        return 0;
    }
    let mut level: u32 = 0;
    unsafe { WTSEnumerateProcessesExW(server, &mut level, WTS_ANY_SESSION, info as *mut *mut u16, count) }
}

/// # Safety
/// `count`, if non-null, must be valid for writing one `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WTSEnumerateSessionsExA(
    _server: *mut c_void,
    _level: *mut u32,
    _filter: u32,
    _info: *mut c_void,
    count: *mut u32,
) -> i32 {
    if !count.is_null() {
        unsafe { *count = 0 };
    }
    0
}

/// # Safety
/// `count`, if non-null, must be valid for writing one `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WTSEnumerateSessionsExW(
    _server: *mut c_void,
    _level: *mut u32,
    _filter: u32,
    _info: *mut c_void,
    count: *mut u32,
) -> i32 {
    if !count.is_null() {
        unsafe { *count = 0 };
    }
    0
}

/// # Safety
/// `session_info` and `count` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WTSEnumerateSessionsW(
    _server: *mut c_void,
    _reserved: u32,
    _version: u32,
    session_info: *mut *mut WtsSessionInfoW,
    count: *mut u32,
) -> i32 {
    if session_info.is_null() || count.is_null() {
        return 0;
    }
    let info = unsafe { heap_alloc(size_of::<WtsSessionInfoW>() + size_of::<[u16; 8]>()) }
        as *mut WtsSessionInfoW;
    if info.is_null() {
        unsafe { SetLastError(ERROR_OUTOFMEMORY) };
        return 0;
    }
    unsafe {
        if ProcessIdToSessionId(GetCurrentProcessId(), &mut (*info).session_id) == 0 {
            heap_free(info as *mut c_void);
            return 0;
        }
        let name_ptr = (info as *mut u8).add(size_of::<WtsSessionInfoW>()) as *mut u16;
        ptr::copy_nonoverlapping(CONSOLE_W.as_ptr(), name_ptr, CONSOLE_W.len());
        (*info).state = WTS_ACTIVE;
        (*info).win_station_name = name_ptr;
        *session_info = info;
        *count = 1;
    }
    1
}

/// # Safety
/// `session_info` and `count` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WTSEnumerateSessionsA(
    server: *mut c_void,
    reserved: u32,
    version: u32,
    session_info: *mut *mut WtsSessionInfoA,
    count: *mut u32,
) -> i32 {
    if session_info.is_null() || count.is_null() {
        return 0;
    }
    let mut info_w: *mut WtsSessionInfoW = ptr::null_mut();
    if unsafe { WTSEnumerateSessionsW(server, reserved, version, &mut info_w, count) } == 0 {
        return 0;
    }
    let n = unsafe { *count } as usize;
    let mut size = n * size_of::<WtsSessionInfoA>();
    unsafe {
        for i in 0..n {
            let len = WideCharToMultiByte(
                CP_ACP,
                0,
                (*info_w.add(i)).win_station_name,
                -1,
                ptr::null_mut(),
                0,
                ptr::null(),
                ptr::null_mut(),
            );
            if len == 0 {
                heap_free(info_w as *mut c_void);
                return 0;
            }
            size += len as usize;
        }
    }
    let out = unsafe { heap_alloc(size) } as *mut WtsSessionInfoA;
    if out.is_null() {
        unsafe {
            heap_free(info_w as *mut c_void);
            SetLastError(ERROR_OUTOFMEMORY);
        }
        return 0;
    }
    let mut off = n * size_of::<WtsSessionInfoA>();
    unsafe {
        for i in 0..n {
            let src = info_w.add(i);
            let dst = out.add(i);
            (*dst).state = (*src).state;
            (*dst).session_id = (*src).session_id;
            (*dst).win_station_name = (out as *mut u8).add(off);
            let len = WideCharToMultiByte(
                CP_ACP,
                0,
                (*src).win_station_name,
                -1,
                (*dst).win_station_name,
                (size - off) as i32,
                ptr::null(),
                ptr::null_mut(),
            );
            if len == 0 {
                heap_free(out as *mut c_void);
                heap_free(info_w as *mut c_void);
                return 0;
            }
            off += len as usize;
        }
        heap_free(info_w as *mut c_void);
        *session_info = out;
    }
    1
}

/// # Safety
/// `buffer` and `count` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WTSQuerySessionInformationW(
    _server: *mut c_void,
    _session_id: u32,
    class: u32,
    buffer: *mut *mut u16,
    count: *mut u32,
) -> i32 {
    if buffer.is_null() || count.is_null() {
        unsafe { SetLastError(ERROR_INVALID_USER_BUFFER) };
        return 0;
    }
    match class {
        WTS_CONNECT_STATE => {
            let p = unsafe { heap_alloc(4) } as *mut u32;
            if p.is_null() {
                return 0;
            }
            unsafe {
                *p = WTS_ACTIVE;
                *buffer = p as *mut u16;
                *count = 4;
            }
            1
        }
        WTS_CLIENT_PROTOCOL_TYPE => {
            let p = unsafe { heap_alloc(2) } as *mut u16;
            if p.is_null() {
                return 0;
            }
            unsafe {
                *p = 0;
                *buffer = p;
                *count = 2;
            }
            1
        }
        WTS_USER_NAME => {
            let mut sz = (UNLEN + 1) as u32;
            let p = unsafe { heap_alloc((sz as usize) * 2) } as *mut u16;
            if p.is_null() {
                return 0;
            }
            unsafe {
                let _ = GetUserNameW(p, &mut sz);
                *buffer = p;
                *count = sz * 2;
            }
            1
        }
        WTS_DOMAIN_NAME => {
            let mut sz = (MAX_COMPUTERNAME_LENGTH + 1) as u32;
            let p = unsafe { heap_alloc((sz as usize) * 2) } as *mut u16;
            if p.is_null() {
                return 0;
            }
            unsafe {
                let _ = GetComputerNameW(p, &mut sz);
                *buffer = p;
                *count = (sz + 1) * 2;
            }
            1
        }
        WTS_SESSION_INFO => {
            let p = unsafe { heap_alloc(size_of::<WtsInfoW>()) } as *mut WtsInfoW;
            if p.is_null() {
                return 0;
            }
            unsafe {
                ptr::write_bytes(p, 0, 1);
                (*p).state = WTS_ACTIVE;
                if ProcessIdToSessionId(GetCurrentProcessId(), &mut (*p).session_id) == 0 {
                    heap_free(p as *mut c_void);
                    return 0;
                }
                ptr::copy_nonoverlapping(
                    CONSOLE_W.as_ptr(),
                    (*p).win_station_name.as_mut_ptr(),
                    CONSOLE_W.len(),
                );
                let mut dsz = 17u32;
                let _ = GetComputerNameW((*p).domain.as_mut_ptr(), &mut dsz);
                let mut usz = 21u32;
                let _ = GetUserNameW((*p).user_name.as_mut_ptr(), &mut usz);
                let mut ft = FileTime { low: 0, high: 0 };
                GetSystemTimeAsFileTime(&mut ft);
                (*p).current_time = ((ft.high as i64) << 32) | (ft.low as i64);
                *buffer = p as *mut u16;
                *count = size_of::<WtsInfoW>() as u32;
            }
            1
        }
        _ => {
            unsafe {
                *buffer = ptr::null_mut();
                *count = 0;
            }
            0
        }
    }
}

/// # Safety
/// `buffer` and `count` must be valid when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WTSQuerySessionInformationA(
    server: *mut c_void,
    session_id: u32,
    class: u32,
    buffer: *mut *mut u8,
    count: *mut u32,
) -> i32 {
    if buffer.is_null() || count.is_null() {
        unsafe { SetLastError(ERROR_INVALID_USER_BUFFER) };
        return 0;
    }
    if class == WTS_CLIENT_PROTOCOL_TYPE || class == WTS_CONNECT_STATE {
        return unsafe {
            WTSQuerySessionInformationW(server, session_id, class, buffer as *mut *mut u16, count)
        };
    }
    if class == WTS_SESSION_INFO {
        let mut info_w: *mut WtsInfoW = ptr::null_mut();
        let mut sz: u32 = 0;
        if unsafe {
            WTSQuerySessionInformationW(
                server,
                session_id,
                class,
                (&mut info_w as *mut *mut WtsInfoW) as *mut *mut u16,
                &mut sz,
            )
        } == 0
        {
            return 0;
        }
        let info = unsafe { heap_alloc(size_of::<WtsInfoA>()) } as *mut WtsInfoA;
        if info.is_null() {
            unsafe { heap_free(info_w as *mut c_void) };
            return 0;
        }
        unsafe {
            ptr::write_bytes(info, 0, 1);
            (*info).state = (*info_w).state;
            (*info).session_id = (*info_w).session_id;
            let ok = WideCharToMultiByte(
                CP_ACP,
                0,
                (*info_w).win_station_name.as_ptr(),
                -1,
                (*info).win_station_name.as_mut_ptr(),
                32,
                ptr::null(),
                ptr::null_mut(),
            ) != 0
                && WideCharToMultiByte(
                    CP_ACP,
                    0,
                    (*info_w).domain.as_ptr(),
                    -1,
                    (*info).domain.as_mut_ptr(),
                    17,
                    ptr::null(),
                    ptr::null_mut(),
                ) != 0
                && WideCharToMultiByte(
                    CP_ACP,
                    0,
                    (*info_w).user_name.as_ptr(),
                    -1,
                    (*info).user_name.as_mut_ptr(),
                    21,
                    ptr::null(),
                    ptr::null_mut(),
                ) != 0;
            (*info).current_time = (*info_w).current_time;
            heap_free(info_w as *mut c_void);
            if !ok {
                heap_free(info as *mut c_void);
                return 0;
            }
            *buffer = info as *mut u8;
            *count = size_of::<WtsInfoA>() as u32;
        }
        return 1;
    }

    let mut buf_w: *mut u16 = ptr::null_mut();
    if unsafe { WTSQuerySessionInformationW(server, session_id, class, &mut buf_w, count) } == 0 {
        return 0;
    }
    let needed = unsafe {
        WideCharToMultiByte(CP_ACP, 0, buf_w, -1, ptr::null_mut(), 0, ptr::null(), ptr::null_mut())
    };
    if needed == 0 {
        unsafe { heap_free(buf_w as *mut c_void) };
        return 0;
    }
    let out = unsafe { heap_alloc(needed as usize) };
    if out.is_null() {
        unsafe { heap_free(buf_w as *mut c_void) };
        return 0;
    }
    let written = unsafe {
        WideCharToMultiByte(CP_ACP, 0, buf_w, -1, out, needed, ptr::null(), ptr::null_mut())
    };
    unsafe { heap_free(buf_w as *mut c_void) };
    if written == 0 {
        unsafe { heap_free(out as *mut c_void) };
        return 0;
    }
    unsafe {
        *buffer = out;
        *count = written as u32;
    }
    1
}

/// # Safety
/// `token`, if non-null, must be valid for writing one handle.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WTSQueryUserToken(_session_id: u32, token: *mut *mut c_void) -> i32 {
    if token.is_null() {
        unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
        return 0;
    }
    unsafe {
        DuplicateHandle(
            CURRENT_PROCESS_HANDLE,
            CURRENT_PROCESS_TOKEN_HANDLE,
            CURRENT_PROCESS_HANDLE,
            token,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    }
}
