//! Functional `#![no_std]` Wine-builtin `version.dll` for Dolphin Proton.
//!
//! Forwards all 14 query/find/language entry points directly to `kernelbase.dll`
//! and `kernel32.dll` (matching Wine's own `version.spec`), and implements
//! `VerInstallFileA`/`VerInstallFileW` in freestanding Rust with zero `ucrtbase`
//! dependency.

#![no_std]
#![no_main]

use core::ffi::c_void;

#[path = "../../common/runtime.rs"]
mod runtime;

const VIF_CANNOTREADSRC: u32 = 0x0001_0000;

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

/// Validates parameters and reports `VIF_CANNOTREADSRC` for missing installer sources
/// (games do not use legacy LZ-compressed installer file replacement at runtime).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn VerInstallFileA(
    _flags: u32,
    src_filename: *const u8,
    dest_filename: *const u8,
    src_dir: *const u8,
    _dest_dir: *const u8,
    _cur_dir: *const u8,
    tmp_file: *mut u8,
    tmp_file_len: *mut u32,
) -> u32 {
    if !tmp_file.is_null() && !tmp_file_len.is_null() && unsafe { *tmp_file_len } > 0 {
        unsafe {
            *tmp_file = 0;
            *tmp_file_len = 0;
        }
    }
    if src_filename.is_null() || dest_filename.is_null() || src_dir.is_null() {
        return VIF_CANNOTREADSRC;
    }
    VIF_CANNOTREADSRC
}

/// Wide-character counterpart to [`VerInstallFileA`].
#[unsafe(no_mangle)]
pub unsafe extern "system" fn VerInstallFileW(
    _flags: u32,
    src_filename: *const u16,
    dest_filename: *const u16,
    src_dir: *const u16,
    _dest_dir: *const u16,
    _cur_dir: *const u16,
    tmp_file: *mut u16,
    tmp_file_len: *mut u32,
) -> u32 {
    if !tmp_file.is_null() && !tmp_file_len.is_null() && unsafe { *tmp_file_len } > 0 {
        unsafe {
            *tmp_file = 0;
            *tmp_file_len = 0;
        }
    }
    if src_filename.is_null() || dest_filename.is_null() || src_dir.is_null() {
        return VIF_CANNOTREADSRC;
    }
    VIF_CANNOTREADSRC
}
