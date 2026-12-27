//! Minimal `#![no_std]` Wine-builtin `avicap32.dll` for Dolphin Proton.
//!
//! Webcam/V4L2 capture is disabled (`--without-v4l2`, `avicap32.so` pruned);
//! all 4 Video-for-Windows capture entry points return `NULL` / `FALSE` matching
//! Wine's no-camera behavior with zero imports.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr;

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

#[unsafe(no_mangle)]
pub extern "system" fn capCreateCaptureWindowA(
    _window_name: *const u8,
    _style: u32,
    _x: i32,
    _y: i32,
    _width: i32,
    _height: i32,
    _parent: *mut c_void,
    _id: i32,
) -> *mut c_void {
    ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "system" fn capCreateCaptureWindowW(
    _window_name: *const u16,
    _style: u32,
    _x: i32,
    _y: i32,
    _width: i32,
    _height: i32,
    _parent: *mut c_void,
    _id: i32,
) -> *mut c_void {
    ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "system" fn capGetDriverDescriptionA(
    _index: u32,
    _name: *mut u8,
    _name_len: i32,
    _ver: *mut u8,
    _ver_len: i32,
) -> i32 {
    0
}

#[unsafe(no_mangle)]
pub extern "system" fn capGetDriverDescriptionW(
    _index: u32,
    _name: *mut u16,
    _name_len: i32,
    _ver: *mut u16,
    _ver_len: i32,
) -> i32 {
    0
}
