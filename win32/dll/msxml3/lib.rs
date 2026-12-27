//! Minimal `#![no_std]` COM stub for `msxml3.dll` in Dolphin Proton.
//!
//! No game or internal Wine DLL in the supported 14-game set imports `msxml3.dll`;
//! only `wine.inf` calls its COM registration entry points during `wineboot -u`.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::null_mut;

#[path = "../../common/runtime.rs"]
mod runtime;

const S_OK: i32 = 0;
const CLASS_E_CLASSNOTAVAILABLE: i32 = 0x8004_0111u32 as i32;

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> i32 {
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(
    _rclsid: *const c_void,
    _riid: *const c_void,
    ppv: *mut *mut c_void,
) -> i32 {
    if !ppv.is_null() {
        unsafe {
            *ppv = null_mut();
        }
    }
    CLASS_E_CLASSNOTAVAILABLE
}

#[unsafe(no_mangle)]
pub extern "system" fn DllRegisterServer() -> i32 {
    S_OK
}

#[unsafe(no_mangle)]
pub extern "system" fn DllUnregisterServer() -> i32 {
    S_OK
}
