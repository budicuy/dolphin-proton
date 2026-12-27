//! Shared zero-import `#![no_std]` Wine-builtin DLL stub for pure-forwarder
//! and zero-export PE64 modules (Wave 1A-Quick).

#![no_std]
#![no_main]

use core::ffi::c_void;

#[path = "../../common/runtime.rs"]
mod runtime;

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}
