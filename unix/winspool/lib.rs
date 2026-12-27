//! `#![no_std]` Rust ELF replacement for Wine's `x86_64-unix/winspool.so`.
//!
//! Matches the 4-entry `__wine_unix_call_funcs` / `__wine_unix_call_wow64_funcs`
//! ABI of `dlls/winspool.drv/cups.c` when built without CUPS support.

#![no_std]

#[path = "../common/runtime.rs"]
mod runtime;

use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use runtime::{
    NtStatus, Ptr32, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, UnixlibEntry, ptr32_to_ptr,
};

const STATUS_NOT_SUPPORTED: NtStatus = 0xC000_00BB;

#[repr(C)]
struct PrinterInfo {
    name: *mut u16,
    comment: *mut u16,
    location: *mut u16,
    is_default: u32,
}

#[repr(C)]
struct PrinterInfo32 {
    name: Ptr32,
    comment: Ptr32,
    location: Ptr32,
    is_default: u32,
}

#[repr(C)]
struct EnumPrintersParams {
    printers: *mut PrinterInfo,
    size: *mut u32,
    num: *mut u32,
}

#[repr(C)]
struct EnumPrintersParams32 {
    printers: Ptr32,
    size: Ptr32,
    num: Ptr32,
}

#[repr(C)]
struct GetDefaultPageSizeParams {
    name: *mut u16,
    name_size: *mut u32,
}

#[repr(C)]
struct GetPpdParams {
    printer: *const u16,
    ppd: *const u16,
}

const _: () = {
    assert!(size_of::<PrinterInfo>() == 32);
    assert!(offset_of!(PrinterInfo, is_default) == 24);
    assert!(size_of::<PrinterInfo32>() == 16);
    assert!(size_of::<EnumPrintersParams>() == 24);
    assert!(size_of::<EnumPrintersParams32>() == 12);
    assert!(size_of::<GetDefaultPageSizeParams>() == 16);
    assert!(size_of::<GetPpdParams>() == 16);
};

unsafe extern "C" fn process_attach(_args: *mut c_void) -> NtStatus {
    STATUS_NOT_SUPPORTED
}

unsafe extern "C" fn enum_printers(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const EnumPrintersParams) };
    if !params.num.is_null() {
        unsafe { *params.num = 0 };
    }
    STATUS_NOT_SUPPORTED
}

unsafe extern "C" fn get_default_page_size(_args: *mut c_void) -> NtStatus {
    STATUS_NOT_IMPLEMENTED
}

unsafe extern "C" fn get_ppd(_args: *mut c_void) -> NtStatus {
    STATUS_NOT_SUPPORTED
}

unsafe extern "C" fn wow64_enum_printers(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params32 = unsafe { &*(args as *const EnumPrintersParams32) };
    let mut params = EnumPrintersParams {
        printers: ptr32_to_ptr(params32.printers),
        size: ptr32_to_ptr(params32.size),
        num: ptr32_to_ptr(params32.num),
    };
    unsafe { enum_printers(&raw mut params as *mut c_void) }
}

unsafe extern "C" fn wow64_get_default_page_size(_args: *mut c_void) -> NtStatus {
    STATUS_NOT_IMPLEMENTED
}

unsafe extern "C" fn wow64_get_ppd(_args: *mut c_void) -> NtStatus {
    STATUS_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; 4] = [
    process_attach,
    enum_printers,
    get_default_page_size,
    get_ppd,
];

#[unsafe(no_mangle)]
pub static __wine_unix_call_wow64_funcs: [UnixlibEntry; 4] = [
    process_attach,
    wow64_enum_printers,
    wow64_get_default_page_size,
    wow64_get_ppd,
];
