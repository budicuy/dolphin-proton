//! `#![no_std]` Wine-builtin `msimg32.dll` for Dolphin Proton.
//!
//! Forwards `AlphaBlend`, `GradientFill`, and `TransparentBlt` directly to
//! `gdi32.dll` and implements `vSetDdrawflag` + `DllInitialize` with zero `ucrtbase`.

#![no_std]
#![no_main]

use core::ffi::c_void;

#[path = "../../common/runtime.rs"]
mod runtime;

const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;

unsafe extern "system" {
    fn SetLastError(code: u32);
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
pub extern "system" fn DllInitialize(_hinst: *mut c_void, _reason: u32, _reserved: *mut c_void) -> i32 {
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn vSetDdrawflag() {
    unsafe {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    }
}
