//! Minimal `#![no_std]` Wine-builtin `difxapi.dll` for Dolphin Proton.
//!
//! Listed in `wine.inf` KnownDLLs and loaded by all 14 games. Matches Wine's
//! exact `dlls/difxapi/main.c` stub contract with zero imports.

#![no_std]
#![no_main]

use core::ffi::c_void;

#[path = "../../common/runtime.rs"]
mod runtime;

const ERROR_SUCCESS: u32 = 0;
const ERROR_UNSUPPORTED_TYPE: u32 = 1630;

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn DIFXAPISetLogCallbackA(_cb: *const c_void, _ctx: *mut c_void) {}

#[unsafe(no_mangle)]
pub extern "system" fn DIFXAPISetLogCallbackW(_cb: *const c_void, _ctx: *mut c_void) {}

#[unsafe(no_mangle)]
pub extern "system" fn SetDifxLogCallbackA(_cb: *const c_void, _ctx: *mut c_void) {}

#[unsafe(no_mangle)]
pub extern "system" fn SetDifxLogCallbackW(_cb: *const c_void, _ctx: *mut c_void) {}

#[unsafe(no_mangle)]
pub extern "system" fn DriverPackageGetPathA(
    _inf: *const u8,
    _dest: *mut u8,
    _count: *mut u32,
) -> u32 {
    ERROR_UNSUPPORTED_TYPE
}

#[unsafe(no_mangle)]
pub extern "system" fn DriverPackageGetPathW(
    _inf: *const u16,
    _dest: *mut u16,
    _count: *mut u32,
) -> u32 {
    ERROR_UNSUPPORTED_TYPE
}

#[unsafe(no_mangle)]
pub extern "system" fn DriverPackagePreinstallA(_inf: *const u8, _flags: u32) -> u32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn DriverPackagePreinstallW(_inf: *const u16, _flags: u32) -> u32 {
    ERROR_SUCCESS
}

/// # Safety
/// If `reboot` is non-null, it must be valid for a single aligned `i32` write.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DriverPackageInstallA(
    _inf: *const u8,
    _flags: u32,
    _info: *const c_void,
    reboot: *mut i32,
) -> u32 {
    if !reboot.is_null() {
        unsafe { *reboot = 0 };
    }
    ERROR_SUCCESS
}

/// # Safety
/// If `reboot` is non-null, it must be valid for a single aligned `i32` write.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DriverPackageInstallW(
    _inf: *const u16,
    _flags: u32,
    _info: *const c_void,
    reboot: *mut i32,
) -> u32 {
    if !reboot.is_null() {
        unsafe { *reboot = 0 };
    }
    ERROR_SUCCESS
}

/// # Safety
/// If `reboot` is non-null, it must be valid for a single aligned `i32` write.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DriverPackageUninstallA(
    _inf: *const u8,
    _flags: u32,
    _info: *const c_void,
    reboot: *mut i32,
) -> u32 {
    if !reboot.is_null() {
        unsafe { *reboot = 0 };
    }
    ERROR_SUCCESS
}

/// # Safety
/// If `reboot` is non-null, it must be valid for a single aligned `i32` write.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DriverPackageUninstallW(
    _inf: *const u16,
    _flags: u32,
    _info: *const c_void,
    reboot: *mut i32,
) -> u32 {
    if !reboot.is_null() {
        unsafe { *reboot = 0 };
    }
    ERROR_SUCCESS
}
