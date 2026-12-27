//! `#![no_std]` Wine-builtin `cryptui.dll` for Dolphin Proton.
//!
//! Dialog functions report `ERROR_CANCELLED` (1223) and return `0`;
//! `DllRegisterServer`/`DllUnregisterServer` return `S_OK` (`0`).

#![no_std]
#![cfg_attr(not(test), no_main)]

use core::ffi::c_void;

#[cfg(not(test))]
#[path = "../../common/runtime.rs"]
mod runtime;

const DLL_PROCESS_ATTACH: u32 = 1;
const ERROR_CANCELLED: u32 = 1223;
const S_OK: i32 = 0;

unsafe extern "system" {
    fn DisableThreadLibraryCalls(hinst: *mut c_void) -> i32;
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
extern "system" fn cryptui_stub_ok() -> i32 {
    S_OK
}

#[unsafe(no_mangle)]
extern "system" fn cryptui_stub_cancelled() -> i32 {
    unsafe {
        SetLastError(ERROR_CANCELLED);
    }
    0
}
