//! `#![no_std]` Wine-builtin `dsound.dll` for Dolphin Proton.
//!
//! Enumerators succeed with zero audio devices (`DS_OK = 0`); creation calls
//! return `DSERR_NODRIVER` (`0x88780078`); `DllGetClassObject` returns
//! `CLASS_E_CLASSNOTAVAILABLE` (`0x80040111`).

#![no_std]
#![cfg_attr(not(test), no_main)]

use core::ffi::c_void;

#[cfg(not(test))]
#[path = "../../common/runtime.rs"]
mod runtime;

const DS_OK: i32 = 0;
const CLASS_E_CLASSNOTAVAILABLE: i32 = 0x8004_0111u32 as i32;
const DSERR_NODRIVER: i32 = 0x8878_0078u32 as i32;

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

#[unsafe(no_mangle)]
extern "system" fn dsound_stub_ok() -> i32 {
    DS_OK
}

#[unsafe(no_mangle)]
extern "system" fn dsound_stub_nodriver() -> i32 {
    DSERR_NODRIVER
}

#[unsafe(no_mangle)]
extern "system" fn dsound_stub_class_not_avail() -> i32 {
    CLASS_E_CLASSNOTAVAILABLE
}
