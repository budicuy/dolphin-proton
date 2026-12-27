//! `#![no_std]` Wine-builtin `mscms.dll` for Dolphin Proton.
//!
//! Implements `DllCanUnloadNow` (`S_OK`) and `GetColorDirectory{A,W}` returning
//! `<SystemDir>\spool\drivers\color` via `kernel32!GetSystemDirectory{A,W}`.
//! Remaining ICC APIs set `ERROR_CALL_NOT_IMPLEMENTED` (120) and return `0`.

#![no_std]
#![cfg_attr(not(test), no_main)]

use core::ffi::c_void;
use core::ptr;

#[cfg(not(test))]
#[path = "../../common/runtime.rs"]
mod runtime;

const DLL_PROCESS_ATTACH: u32 = 1;
const S_OK: i32 = 0;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_INVALID_PARAMETER: u32 = 87;
const MAX_PATH: usize = 260;

const COLOR_SUFFIX_A: &[u8] = b"\\spool\\drivers\\color\0";
const COLOR_SUFFIX_W: &[u16] = &[
    b'\\' as u16, b's' as u16, b'p' as u16, b'o' as u16, b'o' as u16, b'l' as u16, b'\\' as u16,
    b'd' as u16, b'r' as u16, b'i' as u16, b'v' as u16, b'e' as u16, b'r' as u16, b's' as u16,
    b'\\' as u16, b'c' as u16, b'o' as u16, b'l' as u16, b'o' as u16, b'r' as u16, 0,
];

unsafe extern "system" {
    fn DisableThreadLibraryCalls(hinst: *mut c_void) -> i32;
    fn GetSystemDirectoryA(buf: *mut u8, size: u32) -> u32;
    fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
    fn SetLastError(code: u32);
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    hinst: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        unsafe {
            let _ = DisableThreadLibraryCalls(hinst);
        }
    }
    1
}

#[unsafe(no_mangle)]
extern "system" fn mscms_stub_ok() -> i32 {
    S_OK
}

#[unsafe(no_mangle)]
extern "system" fn mscms_stub_not_impl() -> i32 {
    unsafe {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    }
    0
}

/// # Safety
/// `buffer` (when non-null) and `size` must be valid for Win32 `GetColorDirectoryA` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetColorDirectoryA(
    machine: *const u8,
    buffer: *mut u8,
    size: *mut u32,
) -> i32 {
    if !machine.is_null() || size.is_null() {
        unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
        return 0;
    }
    let mut path = [0u8; MAX_PATH];
    let sys_len = unsafe { GetSystemDirectoryA(path.as_mut_ptr(), MAX_PATH as u32) } as usize;
    if sys_len == 0 || sys_len >= MAX_PATH {
        return 0;
    }
    let mut base_len = sys_len;
    unsafe {
        if *path.as_ptr().add(base_len - 1) == b'\\' {
            base_len -= 1;
        }
    }
    let suffix_len = COLOR_SUFFIX_A.len();
    if base_len + suffix_len > MAX_PATH {
        return 0;
    }
    unsafe {
        ptr::copy_nonoverlapping(COLOR_SUFFIX_A.as_ptr(), path.as_mut_ptr().add(base_len), suffix_len);
    }
    let total_bytes = (base_len + suffix_len) as u32;
    let cap = unsafe { ptr::read(size) };
    unsafe { ptr::write(size, total_bytes) };
    if !buffer.is_null() && cap >= total_bytes {
        unsafe {
            ptr::copy_nonoverlapping(path.as_ptr(), buffer, total_bytes as usize);
        }
        return 1;
    }
    unsafe { SetLastError(ERROR_MORE_DATA) };
    0
}

/// # Safety
/// `buffer` (when non-null) and `size` must be valid for Win32 `GetColorDirectoryW` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetColorDirectoryW(
    machine: *const u16,
    buffer: *mut u16,
    size: *mut u32,
) -> i32 {
    if !machine.is_null() || size.is_null() {
        unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
        return 0;
    }
    let mut path = [0u16; MAX_PATH];
    let sys_len = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), MAX_PATH as u32) } as usize;
    if sys_len == 0 || sys_len >= MAX_PATH {
        return 0;
    }
    let mut base_len = sys_len;
    unsafe {
        if *path.as_ptr().add(base_len - 1) == b'\\' as u16 {
            base_len -= 1;
        }
    }
    let suffix_len = COLOR_SUFFIX_W.len();
    if base_len + suffix_len > MAX_PATH {
        return 0;
    }
    unsafe {
        ptr::copy_nonoverlapping(COLOR_SUFFIX_W.as_ptr(), path.as_mut_ptr().add(base_len), suffix_len);
    }
    let total_chars = base_len + suffix_len;
    let total_bytes = (total_chars * 2) as u32;
    let cap = unsafe { ptr::read(size) };
    unsafe { ptr::write(size, total_bytes) };
    if !buffer.is_null() && cap >= total_bytes {
        unsafe {
            ptr::copy_nonoverlapping(path.as_ptr(), buffer, total_chars);
        }
        return 1;
    }
    unsafe { SetLastError(ERROR_MORE_DATA) };
    0
}
