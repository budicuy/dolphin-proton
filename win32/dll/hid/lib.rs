//! `#![no_std]` Wine-builtin `hid.dll` for Dolphin Proton.
//!
//! Faithful port of Wine's `dlls/hid/{hidd.c,hidp.c}` with binary-exact
//! `struct hid_preparsed_data` (`magic = "HidP KDR"`) layout, zero `ucrtbase`
//! dependency, and pure `i64` `MulDiv`.

#![no_std]
#![no_main]

use core::ffi::c_void;

#[path = "../../common/runtime.rs"]
mod runtime;

mod hidd;
mod hidp;

pub use hidd::{
    HidD_FlushQueue, HidD_FreePreparsedData, HidD_GetAttributes, HidD_GetFeature, HidD_GetHidGuid,
    HidD_GetIndexedString, HidD_GetInputReport, HidD_GetManufacturerString,
    HidD_GetNumInputBuffers, HidD_GetPhysicalDescriptor, HidD_GetPreparsedData,
    HidD_GetProductString, HidD_GetSerialNumberString, HidD_SetFeature, HidD_SetNumInputBuffers,
    HidD_SetOutputReport,
};
pub use hidp::{
    HidP_GetButtonCaps, HidP_GetCaps, HidP_GetData, HidP_GetLinkCollectionNodes,
    HidP_GetScaledUsageValue, HidP_GetSpecificButtonCaps, HidP_GetSpecificValueCaps,
    HidP_GetUsageValue, HidP_GetUsageValueArray, HidP_GetUsages, HidP_GetUsagesEx,
    HidP_GetValueCaps, HidP_InitializeReportForID, HidP_MaxDataListLength, HidP_MaxUsageListLength,
    HidP_SetData, HidP_SetScaledUsageValue, HidP_SetUsageValue, HidP_SetUsageValueArray,
    HidP_SetUsages, HidP_TranslateUsagesToI8042ScanCodes, HidP_UnsetUsages,
};

const DLL_PROCESS_ATTACH: u32 = 1;
const HIDP_STATUS_NOT_IMPLEMENTED: i32 = 0xC011_0020u32 as i32;

unsafe extern "system" {
    fn DisableThreadLibraryCalls(hinst: *mut c_void) -> i32;
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    hinst: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        unsafe {
            let _ = DisableThreadLibraryCalls(hinst);
        }
    }
    1
}

#[unsafe(no_mangle)]
extern "system" fn hid_stub_false() -> u8 {
    0
}

#[unsafe(no_mangle)]
extern "system" fn hid_stub_zero() -> u32 {
    0
}

#[unsafe(no_mangle)]
extern "system" fn hidp_stub_not_impl() -> i32 {
    HIDP_STATUS_NOT_IMPLEMENTED
}
