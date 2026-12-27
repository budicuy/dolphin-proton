//! Minimal `#![no_std]` Wine-builtin `sensapi.dll` for Dolphin Proton.
//!
//! Matches Wine's `dlls/sensapi/sensapi.c` contract (always reports LAN online)
//! with zero imports.

#![no_std]
#![no_main]

use core::ffi::c_void;

#[path = "../../common/runtime.rs"]
mod runtime;

const TRUE: i32 = 1;
const NETWORK_ALIVE_LAN: u32 = 1;

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn IsDestinationReachableA(
    _dest: *const u8,
    _qoc_info: *mut c_void,
) -> i32 {
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn IsDestinationReachableW(
    _dest: *const u16,
    _qoc_info: *mut c_void,
) -> i32 {
    TRUE
}

/// # Safety
/// If `flags` is non-null, it must be valid for a single aligned `u32` write.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn IsNetworkAlive(flags: *mut u32) -> i32 {
    if !flags.is_null() {
        unsafe { *flags = NETWORK_ALIVE_LAN };
    }
    TRUE
}
