//! `#![no_std]` Wine-builtin `bcryptprimitives.dll` for Dolphin Proton.
//!
//! Faithful port of Wine's `dlls/bcryptprimitives/main.c` (`ProcessPrng`
//! looping `advapi32!SystemFunction036` / `RtlGenRandom`) with zero `ucrtbase`.

#![no_std]
#![no_main]

use core::ffi::c_void;

#[path = "../../common/runtime.rs"]
mod runtime;

unsafe extern "system" {
    fn SystemFunction036(buffer: *mut u8, length: u32) -> u8;
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

/// # Safety
/// `data` must be valid for writing `size` contiguous bytes (unless `size == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn ProcessPrng(mut data: *mut u8, mut size: usize) -> i32 {
    while size != 0 {
        let chunk = if size > u32::MAX as usize {
            u32::MAX
        } else {
            size as u32
        };
        if unsafe { SystemFunction036(data, chunk) } == 0 {
            return 0;
        }
        data = unsafe { data.add(chunk as usize) };
        size -= chunk as usize;
    }
    1
}
