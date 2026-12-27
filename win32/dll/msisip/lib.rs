//! Minimal `#![no_std]` Wine-builtin stub for `msisip.dll` in Dolphin Proton.
//!
//! Only `wine.inf` invokes `DllRegisterServer` during `wineboot -u`. Preserves exact
//! ordinals `@5..@12` matching Wine's `msisip.dll`.

#![no_std]
#![no_main]

use core::ffi::c_void;

#[path = "../../common/runtime.rs"]
mod runtime;

const S_OK: i32 = 0;

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

#[unsafe(no_mangle)]
extern "system" fn msisip_stub_false() -> i32 {
    0
}

#[unsafe(no_mangle)]
pub extern "system" fn DllRegisterServer() -> i32 {
    S_OK
}

#[unsafe(no_mangle)]
pub extern "system" fn DllUnregisterServer() -> i32 {
    S_OK
}
