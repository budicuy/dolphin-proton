//! `#![no_std]` Wine-builtin `propsys.dll` for Dolphin Proton.
//!
//! Faithful port of Wine's `dlls/propsys/{propstore.c,propsys_main.c,propvar.c}`
//! with zero `ucrtbase` dependency and exact Win64 exports (208 active exports
//! incl. 21 active `NONAME` across ordinal slots `@3..@422`).

#![no_std]
#![cfg_attr(not(test), no_main)]

use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr;

#[cfg(not(test))]
#[path = "../../common/runtime.rs"]
mod runtime;

pub mod propkey;
pub mod propstore;
pub mod propvar;

pub use propkey::{
    DllGetClassObject, PSGetNameFromPropertyKey, PSGetPropertyDescription,
    PSGetPropertyDescriptionListFromString, PSGetPropertyKeyFromName, PSGetPropertySystem,
    PSPropertyKeyFromString, PSRefreshPropertySchema, PSRegisterPropertySchema,
    PSStringFromPropertyKey, PSUnregisterPropertySchema,
};
pub use propstore::{PSCreateMemoryPropertyStore, PSCreatePropertyStoreFromObject};
pub use propvar::{
    InitPropVariantFromBuffer, InitPropVariantFromCLSID, InitPropVariantFromGUIDAsString,
    InitPropVariantFromStringVector, InitVariantFromBuffer, InitVariantFromFileTime,
    InitVariantFromGUIDAsString, PropVariantChangeType, PropVariantCompareEx,
    PropVariantGetStringElem, PropVariantToBSTR, PropVariantToBoolean, PropVariantToBuffer,
    PropVariantToDouble, PropVariantToFileTime, PropVariantToGUID, PropVariantToInt16,
    PropVariantToInt32, PropVariantToInt64, PropVariantToString, PropVariantToStringAlloc,
    PropVariantToStringWithDefault, PropVariantToUInt16, PropVariantToUInt32,
    PropVariantToUInt32Vector, PropVariantToUInt32WithDefault, PropVariantToUInt64,
    PropVariantToVariant, VariantCompare, VariantToGUID, VariantToPropVariant, VariantToString,
    VariantToStringWithDefault,
};

// --- Win32 / COM constants ---

#[cfg(not(test))]
pub(crate) const DLL_PROCESS_ATTACH: u32 = 1;
#[cfg(all(target_os = "windows", not(test)))]
pub(crate) const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
#[cfg(all(target_os = "windows", not(test)))]
pub(crate) const CP_ACP: u32 = 0;

pub(crate) const S_OK: i32 = 0;
pub(crate) const S_FALSE: i32 = 1;
pub(crate) const E_FAIL: i32 = 0x8000_4005u32 as i32;
pub(crate) const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
pub(crate) const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
pub(crate) const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;
pub(crate) const E_OUTOFMEMORY: i32 = 0x8007_000Eu32 as i32;
pub(crate) const E_POINTER: i32 = 0x8000_4003u32 as i32;
pub(crate) const E_UNEXPECTED: i32 = 0x8000_FFFFu32 as i32;
pub(crate) const CLASS_E_NOAGGREGATION: i32 = 0x8004_0110u32 as i32;
pub(crate) const CLASS_E_CLASSNOTAVAILABLE: i32 = 0x8004_0111u32 as i32;
pub(crate) const TYPE_E_ELEMENTNOTFOUND: i32 = 0x8002_802Bu32 as i32;
pub(crate) const DISP_E_BADVARTYPE: i32 = 0x8002_0008u32 as i32;
pub(crate) const DISP_E_TYPEMISMATCH: i32 = 0x8002_0005u32 as i32;
pub(crate) const E_NOT_SUFFICIENT_BUFFER: i32 = 0x8007_007Au32 as i32;
pub(crate) const STRSAFE_E_INSUFFICIENT_BUFFER: i32 = 0x8007_007Au32 as i32;
pub(crate) const ERROR_ARITHMETIC_OVERFLOW: u32 = 534;

#[inline]
pub(crate) const fn hresult_from_win32(err: u32) -> i32 {
    if (err as i32) <= 0 {
        err as i32
    } else {
        ((err & 0x0000_FFFF) | 0x8007_0000) as i32
    }
}

#[inline]
pub(crate) const fn succeeded(hr: i32) -> bool {
    hr >= 0
}

#[inline]
pub(crate) const fn failed(hr: i32) -> bool {
    hr < 0
}

// --- VARTYPE constants ---

pub(crate) const VT_EMPTY: u16 = 0;
pub(crate) const VT_NULL: u16 = 1;
pub(crate) const VT_I2: u16 = 2;
pub(crate) const VT_I4: u16 = 3;
pub(crate) const VT_R4: u16 = 4;
pub(crate) const VT_R8: u16 = 5;
pub(crate) const VT_DATE: u16 = 7;
pub(crate) const VT_BSTR: u16 = 8;
pub(crate) const VT_BOOL: u16 = 11;
pub(crate) const VT_VARIANT: u16 = 12;
pub(crate) const VT_I1: u16 = 16;
pub(crate) const VT_UI1: u16 = 17;
pub(crate) const VT_UI2: u16 = 18;
pub(crate) const VT_UI4: u16 = 19;
pub(crate) const VT_I8: u16 = 20;
pub(crate) const VT_UI8: u16 = 21;
pub(crate) const VT_VOID: u16 = 24;
pub(crate) const VT_LPSTR: u16 = 30;
pub(crate) const VT_LPWSTR: u16 = 31;
pub(crate) const VT_RECORD: u16 = 36;
pub(crate) const VT_FILETIME: u16 = 64;
pub(crate) const VT_CLSID: u16 = 72;
pub(crate) const VT_VECTOR: u16 = 0x1000;
pub(crate) const VT_ARRAY: u16 = 0x2000;
pub(crate) const VT_BYREF: u16 = 0x4000;
pub(crate) const VT_RESERVED: u16 = 0x8000;
pub(crate) const VT_TYPEMASK: u16 = 0x0FFF;

pub(crate) const VARIANT_TRUE: i16 = -1;

// --- Property system constants ---

pub(crate) const GUID_STR_LEN: usize = 38;
pub(crate) const GUIDSTRING_MAX: usize = 39;

pub(crate) const PSC_NORMAL: u32 = 0;

pub(crate) const PDTF_MULTIPLEVALUES: u32 = 0x001;
pub(crate) const PDTF_ISINNATE: u32 = 0x002;

pub(crate) const PVCF_TREATEMPTYASGREATERTHAN: u32 = 0x0000_0001;
pub(crate) const PVCF_USESTRCMPI: u32 = 0x0000_0008;
pub(crate) const PVCF_USESTRCMPIC: u32 = 0x0000_0010;

// --- Core Win64 ABI types ---

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn new(
        data1: u32,
        data2: u16,
        data3: u16,
        d0: u8,
        d1: u8,
        d2: u8,
        d3: u8,
        d4: u8,
        d5: u8,
        d6: u8,
        d7: u8,
    ) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4: [d0, d1, d2, d3, d4, d5, d6, d7],
        }
    }

    pub const ZERO: Self = Self::new(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PropertyKey {
    pub fmtid: Guid,
    pub pid: u32,
}

impl PropertyKey {
    pub const ZERO: Self = Self {
        fmtid: Guid::ZERO,
        pid: 0,
    };
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FileTime {
    pub dw_low_date_time: u32,
    pub dw_high_date_time: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SystemTime {
    pub year: u16,
    pub month: u16,
    pub day_of_week: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
    pub milliseconds: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SafeArrayBound {
    pub c_elements: u32,
    pub l_lbound: i32,
}

#[repr(C)]
pub struct SafeArray {
    pub c_dims: u16,
    pub f_features: u16,
    pub cb_elements: u32,
    pub c_locks: u32,
    pub pv_data: *mut c_void,
    pub rgsabound: [SafeArrayBound; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CountedArray<T> {
    pub c_elems: u32,
    pub p_elems: *mut T,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union PropVariantData {
    pub c_val: i8,
    pub b_val: u8,
    pub i_val: i16,
    pub ui_val: u16,
    pub l_val: i32,
    pub ul_val: u32,
    pub bool_val: i16,
    pub flt_val: f32,
    pub dbl_val: f64,
    pub h_val: i64,
    pub uh_val: u64,
    pub filetime: FileTime,
    pub psz_val: *mut u8,
    pub pwsz_val: *mut u16,
    pub bstr_val: *mut u16,
    pub puuid: *mut Guid,
    pub parray: *mut SafeArray,
    pub caub: CountedArray<u8>,
    pub calpwstr: CountedArray<*mut u16>,
    pub cabstr: CountedArray<*mut u16>,
    pub raw: [u64; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PropVariant {
    pub vt: u16,
    pub w_reserved1: u16,
    pub w_reserved2: u16,
    pub w_reserved3: u16,
    pub data: PropVariantData,
}

impl PropVariant {
    pub const fn empty() -> Self {
        Self {
            vt: VT_EMPTY,
            w_reserved1: 0,
            w_reserved2: 0,
            w_reserved3: 0,
            data: PropVariantData { raw: [0; 2] },
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union VariantData {
    pub c_val: i8,
    pub b_val: u8,
    pub i_val: i16,
    pub ui_val: u16,
    pub l_val: i32,
    pub ul_val: u32,
    pub bool_val: i16,
    pub flt_val: f32,
    pub dbl_val: f64,
    pub date: f64,
    pub ll_val: i64,
    pub ull_val: u64,
    pub bstr_val: *mut u16,
    pub parray: *mut SafeArray,
    pub pvar_val: *mut Variant,
    pub pbstr_val: *mut *mut u16,
    pub raw: [u64; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Variant {
    pub vt: u16,
    pub w_reserved1: u16,
    pub w_reserved2: u16,
    pub w_reserved3: u16,
    pub data: VariantData,
}

impl Variant {
    pub const fn empty() -> Self {
        Self {
            vt: VT_EMPTY,
            w_reserved1: 0,
            w_reserved2: 0,
            w_reserved3: 0,
            data: VariantData { raw: [0; 2] },
        }
    }
}

#[repr(C)]
pub struct CriticalSection {
    pub debug_info: *mut c_void,
    pub lock_count: i32,
    pub recursion_count: i32,
    pub owning_thread: *mut c_void,
    pub lock_semaphore: *mut c_void,
    pub spin_count: usize,
}

impl CriticalSection {
    pub const fn zeroed() -> Self {
        Self {
            debug_info: ptr::null_mut(),
            lock_count: 0,
            recursion_count: 0,
            owning_thread: ptr::null_mut(),
            lock_semaphore: ptr::null_mut(),
            spin_count: 0,
        }
    }
}

#[repr(C)]
pub struct IUnknownVtbl {
    pub query_interface:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    pub add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    pub release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
pub struct IUnknown {
    pub vtbl: *const IUnknownVtbl,
}

#[repr(C)]
pub struct IClassFactoryVtbl {
    pub query_interface:
        unsafe extern "system" fn(*mut IClassFactory, *const Guid, *mut *mut c_void) -> i32,
    pub add_ref: unsafe extern "system" fn(*mut IClassFactory) -> u32,
    pub release: unsafe extern "system" fn(*mut IClassFactory) -> u32,
    pub create_instance: unsafe extern "system" fn(
        *mut IClassFactory,
        *mut IUnknown,
        *const Guid,
        *mut *mut c_void,
    ) -> i32,
    pub lock_server: unsafe extern "system" fn(*mut IClassFactory, i32) -> i32,
}

#[repr(C)]
pub struct IClassFactory {
    pub vtbl: *const IClassFactoryVtbl,
}

// SAFETY: Static COM class factories hold only immutable vtable pointers.
unsafe impl Sync for IClassFactory {}

// --- Well-known GUIDs ---

pub(crate) const IID_IUNKNOWN: Guid =
    Guid::new(0x0000_0000, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
pub(crate) const IID_ICLASS_FACTORY: Guid =
    Guid::new(0x0000_0001, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
pub(crate) const IID_IPROPERTY_STORE: Guid =
    Guid::new(0x886D_8EEB, 0x8CF2, 0x4446, 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99);
pub(crate) const IID_IPROPERTY_STORE_CACHE: Guid =
    Guid::new(0x3017_056D, 0x9A91, 0x4E90, 0x93, 0x7D, 0x74, 0x6C, 0x72, 0xAB, 0xBF, 0x4F);
pub(crate) const IID_IPROPERTY_SYSTEM: Guid =
    Guid::new(0xCA72_4E8A, 0xC3E6, 0x442B, 0x88, 0xA4, 0x6F, 0xB0, 0xDB, 0x80, 0x35, 0xA3);
pub(crate) const IID_IPROPERTY_DESCRIPTION: Guid =
    Guid::new(0x6F79_D558, 0x3E96, 0x4549, 0xA1, 0xD1, 0x7D, 0x75, 0xD2, 0x28, 0x88, 0x14);
pub(crate) const CLSID_IN_MEMORY_PROPERTY_STORE: Guid =
    Guid::new(0x9A02_E012, 0x6303, 0x4E1E, 0xB9, 0xA1, 0x63, 0x0F, 0x80, 0x25, 0x92, 0xC5);
pub(crate) const CLSID_PROPERTY_SYSTEM: Guid =
    Guid::new(0xB896_7F85, 0x58AE, 0x4F46, 0x9F, 0xB2, 0x5D, 0x79, 0x04, 0x79, 0x8F, 0x4B);
pub(crate) const FMTID_NAMED_PROPERTIES: Guid =
    Guid::new(0xD5CD_D505, 0x2E9C, 0x101B, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE);

// Compile-time ABI layout pins (Win64).
const _: () = {
    assert!(size_of::<Guid>() == 16);
    assert!(size_of::<PropertyKey>() == 20);
    assert!(offset_of!(PropertyKey, fmtid) == 0);
    assert!(offset_of!(PropertyKey, pid) == 16);
    assert!(size_of::<PropVariant>() == 24);
    assert!(offset_of!(PropVariant, vt) == 0);
    assert!(offset_of!(PropVariant, data) == 8);
    assert!(size_of::<Variant>() == 24);
    assert!(offset_of!(Variant, vt) == 0);
    assert!(offset_of!(Variant, data) == 8);
    assert!(size_of::<CountedArray<u8>>() == 16);
    assert!(offset_of!(CountedArray<u8>, c_elems) == 0);
    assert!(offset_of!(CountedArray<u8>, p_elems) == 8);
    assert!(size_of::<SafeArray>() == 32);
    assert!(offset_of!(SafeArray, pv_data) == 16);
    assert!(offset_of!(SafeArray, rgsabound) == 24);
    assert!(size_of::<CriticalSection>() == 40);
    assert!(size_of::<IClassFactoryVtbl>() == 5 * size_of::<usize>());
};

// --- Win32 / OLE imports (Windows PE build only) ---

#[cfg(all(target_os = "windows", not(test)))]
unsafe extern "system" {
    fn DeleteCriticalSection(cs: *mut CriticalSection);
    fn DisableThreadLibraryCalls(module: *mut c_void) -> i32;
    fn EnterCriticalSection(cs: *mut CriticalSection);
    fn FileTimeToSystemTime(ft: *const FileTime, st: *mut SystemTime) -> i32;
    fn GetProcessHeap() -> *mut c_void;
    fn HeapAlloc(heap: *mut c_void, flags: u32, bytes: usize) -> *mut c_void;
    fn HeapFree(heap: *mut c_void, flags: u32, mem: *mut c_void) -> i32;
    fn InitializeCriticalSectionEx(cs: *mut CriticalSection, spin: u32, flags: u32) -> i32;
    fn LeaveCriticalSection(cs: *mut CriticalSection);
    fn MultiByteToWideChar(
        code_page: u32,
        flags: u32,
        src: *const u8,
        src_len: i32,
        dst: *mut u16,
        dst_len: i32,
    ) -> i32;
    fn WideCharToMultiByte(
        code_page: u32,
        flags: u32,
        src: *const u16,
        src_len: i32,
        dst: *mut u8,
        dst_len: i32,
        default_char: *const u8,
        used_default: *mut i32,
    ) -> i32;
    fn lstrcmpA(a: *const u8, b: *const u8) -> i32;
    fn lstrcmpW(a: *const u16, b: *const u16) -> i32;
    fn lstrcmpiA(a: *const u8, b: *const u8) -> i32;
    fn lstrcmpiW(a: *const u16, b: *const u16) -> i32;

    fn CoTaskMemAlloc(cb: usize) -> *mut c_void;
    fn CoTaskMemFree(pv: *mut c_void);
    fn PropVariantClear(pvar: *mut PropVariant) -> i32;
    fn PropVariantCopy(dest: *mut PropVariant, src: *const PropVariant) -> i32;
    fn StringFromGUID2(guid: *const Guid, out: *mut u16, cch_max: i32) -> i32;

    fn SafeArrayAccessData(psa: *mut SafeArray, data: *mut *mut c_void) -> i32;
    fn SafeArrayCreateVector(vt: u16, lbound: i32, elems: u32) -> *mut SafeArray;
    fn SafeArrayDestroy(psa: *mut SafeArray) -> i32;
    fn SafeArrayGetDim(psa: *mut SafeArray) -> u32;
    fn SafeArrayGetElement(psa: *mut SafeArray, indices: *const i32, pv: *mut c_void) -> i32;
    fn SafeArrayUnaccessData(psa: *mut SafeArray) -> i32;
    fn SysAllocString(psz: *const u16) -> *mut u16;
    fn SysAllocStringLen(psz: *const u16, len: u32) -> *mut u16;
    fn SysFreeString(bstr: *mut u16);
    fn SysStringLen(bstr: *const u16) -> u32;
    fn SystemTimeToVariantTime(st: *mut SystemTime, date: *mut f64) -> i32;
    fn VariantInit(pvarg: *mut Variant);
}

#[cfg(all(target_os = "windows", not(test)))]
pub(crate) mod sys {
    use super::*;

    #[inline]
    pub(crate) unsafe fn cs_init(cs: *mut CriticalSection) {
        unsafe {
            let _ = InitializeCriticalSectionEx(cs, 0, 0);
        }
    }
    #[inline]
    pub(crate) unsafe fn cs_enter(cs: *mut CriticalSection) {
        unsafe { EnterCriticalSection(cs) };
    }
    #[inline]
    pub(crate) unsafe fn cs_leave(cs: *mut CriticalSection) {
        unsafe { LeaveCriticalSection(cs) };
    }
    #[inline]
    pub(crate) unsafe fn cs_delete(cs: *mut CriticalSection) {
        unsafe { DeleteCriticalSection(cs) };
    }
    #[inline]
    pub(crate) unsafe fn heap_alloc_zeroed(size: usize) -> *mut c_void {
        unsafe { HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size) }
    }
    #[inline]
    pub(crate) unsafe fn heap_free(ptr: *mut c_void) {
        if !ptr.is_null() {
            unsafe {
                let _ = HeapFree(GetProcessHeap(), 0, ptr);
            }
        }
    }
    #[inline]
    pub(crate) unsafe fn co_alloc(size: usize) -> *mut c_void {
        unsafe { CoTaskMemAlloc(size) }
    }
    #[inline]
    pub(crate) unsafe fn co_free(ptr: *mut c_void) {
        if !ptr.is_null() {
            unsafe { CoTaskMemFree(ptr) };
        }
    }
    #[inline]
    pub(crate) unsafe fn propvar_clear(pv: *mut PropVariant) -> i32 {
        unsafe { PropVariantClear(pv) }
    }
    #[inline]
    pub(crate) unsafe fn propvar_copy(dst: *mut PropVariant, src: *const PropVariant) -> i32 {
        unsafe { PropVariantCopy(dst, src) }
    }
    #[inline]
    pub(crate) unsafe fn string_from_guid2(g: *const Guid, out: *mut u16, cch: i32) -> i32 {
        unsafe { StringFromGUID2(g, out, cch) }
    }
    #[inline]
    pub(crate) unsafe fn sys_alloc_string(s: *const u16) -> *mut u16 {
        unsafe { SysAllocString(s) }
    }
    #[inline]
    pub(crate) unsafe fn sys_alloc_string_len(s: *const u16, len: u32) -> *mut u16 {
        unsafe { SysAllocStringLen(s, len) }
    }
    #[inline]
    pub(crate) unsafe fn sys_free_string(bstr: *mut u16) {
        if !bstr.is_null() {
            unsafe { SysFreeString(bstr) };
        }
    }
    #[inline]
    pub(crate) unsafe fn sys_string_len(bstr: *const u16) -> u32 {
        unsafe { SysStringLen(bstr) }
    }
    #[inline]
    pub(crate) unsafe fn variant_init(v: *mut Variant) {
        unsafe { VariantInit(v) };
    }
    #[inline]
    pub(crate) unsafe fn ft_to_st(ft: *const FileTime, st: *mut SystemTime) -> i32 {
        unsafe { FileTimeToSystemTime(ft, st) }
    }
    #[inline]
    pub(crate) unsafe fn st_to_vt(st: *mut SystemTime, date: *mut f64) -> i32 {
        unsafe { SystemTimeToVariantTime(st, date) }
    }
    #[inline]
    pub(crate) unsafe fn sa_create_vector(vt: u16, lbound: i32, elems: u32) -> *mut SafeArray {
        unsafe { SafeArrayCreateVector(vt, lbound, elems) }
    }
    #[inline]
    pub(crate) unsafe fn sa_access_data(psa: *mut SafeArray, data: *mut *mut c_void) -> i32 {
        unsafe { SafeArrayAccessData(psa, data) }
    }
    #[inline]
    pub(crate) unsafe fn sa_unaccess_data(psa: *mut SafeArray) -> i32 {
        unsafe { SafeArrayUnaccessData(psa) }
    }
    #[inline]
    pub(crate) unsafe fn sa_destroy(psa: *mut SafeArray) -> i32 {
        unsafe { SafeArrayDestroy(psa) }
    }
    #[inline]
    pub(crate) unsafe fn sa_get_dim(psa: *mut SafeArray) -> u32 {
        unsafe { SafeArrayGetDim(psa) }
    }
    #[inline]
    pub(crate) unsafe fn sa_get_element(
        psa: *mut SafeArray,
        idx: *const i32,
        pv: *mut c_void,
    ) -> i32 {
        unsafe { SafeArrayGetElement(psa, idx, pv) }
    }
    #[inline]
    pub(crate) unsafe fn mb_to_wc(
        src: *const u8,
        src_len: i32,
        dst: *mut u16,
        dst_len: i32,
    ) -> i32 {
        unsafe { MultiByteToWideChar(CP_ACP, 0, src, src_len, dst, dst_len) }
    }
    #[inline]
    pub(crate) unsafe fn wc_to_mb(
        src: *const u16,
        src_len: i32,
        dst: *mut u8,
        dst_len: i32,
    ) -> i32 {
        unsafe { WideCharToMultiByte(CP_ACP, 0, src, src_len, dst, dst_len, ptr::null(), ptr::null_mut()) }
    }
    #[inline]
    pub(crate) unsafe fn cmp_a(a: *const u8, b: *const u8, ignore_case: bool) -> i32 {
        unsafe {
            if ignore_case {
                lstrcmpiA(a, b)
            } else {
                lstrcmpA(a, b)
            }
        }
    }
    #[inline]
    pub(crate) unsafe fn cmp_w(a: *const u16, b: *const u16, ignore_case: bool) -> i32 {
        unsafe {
            if ignore_case {
                lstrcmpiW(a, b)
            } else {
                lstrcmpW(a, b)
            }
        }
    }
}

#[cfg(any(not(target_os = "windows"), test))]
pub(crate) mod sys {
    use super::*;
    #[cfg(test)]
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    unsafe extern "C" {
        fn calloc(nmemb: usize, size: usize) -> *mut c_void;
        fn free(ptr: *mut c_void);
    }

    #[cfg(test)]
    pub(crate) static FAIL_NEXT_PROPVAR_COPY: AtomicBool = AtomicBool::new(false);
    #[cfg(test)]
    pub(crate) static BSTR_ALLOC_DELTA: AtomicUsize = AtomicUsize::new(0);

    pub(crate) unsafe fn cs_init(_cs: *mut CriticalSection) {}
    pub(crate) unsafe fn cs_enter(_cs: *mut CriticalSection) {}
    pub(crate) unsafe fn cs_leave(_cs: *mut CriticalSection) {}
    pub(crate) unsafe fn cs_delete(_cs: *mut CriticalSection) {}

    pub(crate) unsafe fn heap_alloc_zeroed(size: usize) -> *mut c_void {
        unsafe { calloc(1, size.max(1)) }
    }
    pub(crate) unsafe fn heap_free(ptr: *mut c_void) {
        if !ptr.is_null() {
            unsafe { free(ptr) };
        }
    }
    pub(crate) unsafe fn co_alloc(size: usize) -> *mut c_void {
        unsafe { calloc(1, size.max(1)) }
    }
    pub(crate) unsafe fn co_free(ptr: *mut c_void) {
        if !ptr.is_null() {
            unsafe { free(ptr) };
        }
    }

    pub(crate) unsafe fn sys_alloc_string_len(s: *const u16, len: u32) -> *mut u16 {
        let byte_len = (len as usize).saturating_mul(2);
        let total = byte_len.saturating_add(6);
        let raw = unsafe { calloc(1, total) as *mut u8 };
        if raw.is_null() {
            return ptr::null_mut();
        }
        #[cfg(test)]
        BSTR_ALLOC_DELTA.fetch_add(1, Ordering::Relaxed);
        unsafe {
            ptr::write_unaligned(raw as *mut u32, byte_len as u32);
            let dst = raw.add(4) as *mut u16;
            if !s.is_null() && len > 0 {
                ptr::copy_nonoverlapping(s, dst, len as usize);
            }
            *dst.add(len as usize) = 0;
            dst
        }
    }

    pub(crate) unsafe fn sys_alloc_string(s: *const u16) -> *mut u16 {
        if s.is_null() {
            return ptr::null_mut();
        }
        let len = unsafe { wcslen_volatile(s) };
        unsafe { sys_alloc_string_len(s, len as u32) }
    }

    pub(crate) unsafe fn sys_string_len(bstr: *const u16) -> u32 {
        if bstr.is_null() {
            return 0;
        }
        let byte_len = unsafe { ptr::read_unaligned((bstr as *const u8).sub(4) as *const u32) };
        byte_len / 2
    }

    pub(crate) unsafe fn sys_free_string(bstr: *mut u16) {
        if !bstr.is_null() {
            #[cfg(test)]
            BSTR_ALLOC_DELTA.fetch_sub(1, Ordering::Relaxed);
            unsafe { free((bstr as *mut u8).sub(4) as *mut c_void) };
        }
    }

    pub(crate) unsafe fn propvar_clear(pv: *mut PropVariant) -> i32 {
        if pv.is_null() {
            return S_OK;
        }
        let vt = unsafe { (*pv).vt };
        unsafe {
            match vt {
                VT_LPSTR => co_free((*pv).data.psz_val as *mut c_void),
                VT_LPWSTR => co_free((*pv).data.pwsz_val as *mut c_void),
                VT_BSTR => sys_free_string((*pv).data.bstr_val),
                VT_CLSID => co_free((*pv).data.puuid as *mut c_void),
                v if v == (VT_VECTOR | VT_UI1) => {
                    co_free((*pv).data.caub.p_elems as *mut c_void);
                }
                v if v == (VT_VECTOR | VT_LPWSTR) => {
                    let ca = (*pv).data.calpwstr;
                    if !ca.p_elems.is_null() {
                        let mut i = 0u32;
                        while i < ca.c_elems {
                            co_free(*ca.p_elems.add(i as usize) as *mut c_void);
                            i += 1;
                        }
                        co_free(ca.p_elems as *mut c_void);
                    }
                }
                _ => {}
            }
            *pv = PropVariant::empty();
        }
        S_OK
    }

    pub(crate) unsafe fn propvar_copy(dst: *mut PropVariant, src: *const PropVariant) -> i32 {
        if dst.is_null() || src.is_null() {
            return E_POINTER;
        }
        #[cfg(test)]
        if FAIL_NEXT_PROPVAR_COPY.swap(false, Ordering::Relaxed) {
            return E_OUTOFMEMORY;
        }
        let s = unsafe { *src };
        unsafe {
            *dst = PropVariant::empty();
            (*dst).vt = s.vt;
            match s.vt {
                VT_LPSTR => {
                    if !s.data.psz_val.is_null() {
                        let len = strlen_volatile(s.data.psz_val) + 1;
                        let buf = co_alloc(len) as *mut u8;
                        if buf.is_null() {
                            *dst = PropVariant::empty();
                            return E_OUTOFMEMORY;
                        }
                        ptr::copy_nonoverlapping(s.data.psz_val, buf, len);
                        (*dst).data.psz_val = buf;
                    }
                }
                VT_LPWSTR => {
                    if !s.data.pwsz_val.is_null() {
                        let len = wcslen_volatile(s.data.pwsz_val) + 1;
                        let buf = co_alloc(len * 2) as *mut u16;
                        if buf.is_null() {
                            *dst = PropVariant::empty();
                            return E_OUTOFMEMORY;
                        }
                        ptr::copy_nonoverlapping(s.data.pwsz_val, buf, len);
                        (*dst).data.pwsz_val = buf;
                    }
                }
                VT_BSTR => {
                    if !s.data.bstr_val.is_null() {
                        let b = sys_alloc_string_len(s.data.bstr_val, sys_string_len(s.data.bstr_val));
                        if b.is_null() {
                            *dst = PropVariant::empty();
                            return E_OUTOFMEMORY;
                        }
                        (*dst).data.bstr_val = b;
                    }
                }
                VT_CLSID => {
                    if !s.data.puuid.is_null() {
                        let p = co_alloc(size_of::<Guid>()) as *mut Guid;
                        if p.is_null() {
                            *dst = PropVariant::empty();
                            return E_OUTOFMEMORY;
                        }
                        *p = *s.data.puuid;
                        (*dst).data.puuid = p;
                    }
                }
                v if v == (VT_VECTOR | VT_UI1) => {
                    let ca = s.data.caub;
                    let buf = co_alloc(ca.c_elems as usize) as *mut u8;
                    if buf.is_null() {
                        *dst = PropVariant::empty();
                        return E_OUTOFMEMORY;
                    }
                    if ca.c_elems > 0 && !ca.p_elems.is_null() {
                        ptr::copy_nonoverlapping(ca.p_elems, buf, ca.c_elems as usize);
                    }
                    (*dst).data.caub = CountedArray {
                        c_elems: ca.c_elems,
                        p_elems: buf,
                    };
                }
                _ => {
                    (*dst).data = s.data;
                }
            }
        }
        S_OK
    }

    pub(crate) unsafe fn string_from_guid2(g: *const Guid, out: *mut u16, cch: i32) -> i32 {
        if g.is_null() || out.is_null() || cch < (GUIDSTRING_MAX as i32) {
            return 0;
        }
        unsafe { format_guid_w(&*g, out) };
        GUIDSTRING_MAX as i32
    }

    pub(crate) unsafe fn variant_init(v: *mut Variant) {
        if !v.is_null() {
            unsafe { *v = Variant::empty() };
        }
    }

    pub(crate) unsafe fn ft_to_st(_ft: *const FileTime, st: *mut SystemTime) -> i32 {
        if st.is_null() {
            return 0;
        }
        unsafe {
            *st = SystemTime {
                year: 1970,
                month: 1,
                day_of_week: 4,
                day: 1,
                hour: 0,
                minute: 0,
                second: 0,
                milliseconds: 0,
            };
        }
        1
    }

    pub(crate) unsafe fn st_to_vt(_st: *mut SystemTime, date: *mut f64) -> i32 {
        if date.is_null() {
            return 0;
        }
        unsafe { *date = 25569.0 };
        1
    }

    pub(crate) unsafe fn sa_create_vector(_vt: u16, lbound: i32, elems: u32) -> *mut SafeArray {
        let sa = unsafe { calloc(1, size_of::<SafeArray>()) as *mut SafeArray };
        if sa.is_null() {
            return ptr::null_mut();
        }
        let data = unsafe { calloc(1, (elems as usize).max(1)) };
        unsafe {
            (*sa).c_dims = 1;
            (*sa).cb_elements = 1;
            (*sa).pv_data = data;
            (*sa).rgsabound[0] = SafeArrayBound {
                c_elements: elems,
                l_lbound: lbound,
            };
        }
        sa
    }
    pub(crate) unsafe fn sa_access_data(psa: *mut SafeArray, data: *mut *mut c_void) -> i32 {
        if psa.is_null() || data.is_null() {
            return E_INVALIDARG;
        }
        unsafe { *data = (*psa).pv_data };
        S_OK
    }
    pub(crate) unsafe fn sa_unaccess_data(_psa: *mut SafeArray) -> i32 {
        S_OK
    }
    pub(crate) unsafe fn sa_destroy(psa: *mut SafeArray) -> i32 {
        if !psa.is_null() {
            unsafe {
                free((*psa).pv_data);
                free(psa as *mut c_void);
            }
        }
        S_OK
    }
    pub(crate) unsafe fn sa_get_dim(psa: *mut SafeArray) -> u32 {
        if psa.is_null() { 0 } else { unsafe { (*psa).c_dims as u32 } }
    }
    pub(crate) unsafe fn sa_get_element(
        psa: *mut SafeArray,
        idx: *const i32,
        pv: *mut c_void,
    ) -> i32 {
        if psa.is_null() || idx.is_null() || pv.is_null() {
            return E_INVALIDARG;
        }
        unsafe {
            let bound = (*psa).rgsabound[0];
            let i = *idx;
            if i < bound.l_lbound || (i - bound.l_lbound) as u32 >= bound.c_elements {
                return 0x8002_000Bu32 as i32; // DISP_E_BADINDEX
            }
            let off = (i - bound.l_lbound) as usize;
            let src = *((*psa).pv_data as *const *const u16).add(off);
            *(pv as *mut *mut u16) = sys_alloc_string(src);
        }
        S_OK
    }

    pub(crate) unsafe fn mb_to_wc(
        src: *const u8,
        src_len: i32,
        dst: *mut u16,
        dst_len: i32,
    ) -> i32 {
        if src.is_null() {
            return 0;
        }
        let count = if src_len < 0 {
            unsafe { strlen_volatile(src) + 1 }
        } else {
            src_len as usize
        };
        if dst.is_null() || dst_len == 0 {
            return count as i32;
        }
        let n = count.min(dst_len as usize);
        let mut i = 0;
        while i < n {
            unsafe { *dst.add(i) = *src.add(i) as u16 };
            i += 1;
        }
        n as i32
    }

    pub(crate) unsafe fn wc_to_mb(
        src: *const u16,
        src_len: i32,
        dst: *mut u8,
        dst_len: i32,
    ) -> i32 {
        if src.is_null() {
            return 0;
        }
        let count = if src_len < 0 {
            unsafe { wcslen_volatile(src) + 1 }
        } else {
            src_len as usize
        };
        if dst.is_null() || dst_len == 0 {
            return count as i32;
        }
        let n = count.min(dst_len as usize);
        let mut i = 0;
        while i < n {
            let ch = unsafe { *src.add(i) };
            unsafe { *dst.add(i) = if ch <= 0x7F { ch as u8 } else { b'?' } };
            i += 1;
        }
        n as i32
    }

    #[inline]
    fn fold_ascii(c: u16) -> u16 {
        if c >= b'A' as u16 && c <= b'Z' as u16 {
            c + 32
        } else {
            c
        }
    }

    pub(crate) unsafe fn cmp_a(a: *const u8, b: *const u8, ignore_case: bool) -> i32 {
        let mut i = 0;
        loop {
            let mut ca = unsafe { ptr::read_volatile(a.add(i)) as u16 };
            let mut cb = unsafe { ptr::read_volatile(b.add(i)) as u16 };
            if ignore_case {
                ca = fold_ascii(ca);
                cb = fold_ascii(cb);
            }
            if ca != cb {
                return if ca < cb { -1 } else { 1 };
            }
            if ca == 0 {
                return 0;
            }
            i += 1;
        }
    }

    pub(crate) unsafe fn cmp_w(a: *const u16, b: *const u16, ignore_case: bool) -> i32 {
        let mut i = 0;
        loop {
            let mut ca = unsafe { ptr::read_volatile(a.add(i)) };
            let mut cb = unsafe { ptr::read_volatile(b.add(i)) };
            if ignore_case {
                ca = fold_ascii(ca);
                cb = fold_ascii(cb);
            }
            if ca != cb {
                return if ca < cb { -1 } else { 1 };
            }
            if ca == 0 {
                return 0;
            }
            i += 1;
        }
    }
}

// --- Shared `#![no_std]` helpers ---

#[inline]
pub(crate) unsafe fn wcslen_volatile(s: *const u16) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    loop {
        if unsafe { ptr::read_volatile(s.add(len)) } == 0 {
            return len;
        }
        len += 1;
    }
}

#[cfg(any(not(target_os = "windows"), test))]
#[inline]
pub(crate) unsafe fn strlen_volatile(s: *const u8) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    loop {
        if unsafe { ptr::read_volatile(s.add(len)) } == 0 {
            return len;
        }
        len += 1;
    }
}

#[inline]
pub(crate) unsafe fn wcscpy_unchecked_len(dst: *mut u16, src: *const u16) {
    let mut i = 0usize;
    loop {
        let ch = unsafe { ptr::read_volatile(src.add(i)) };
        unsafe { *dst.add(i) = ch };
        if ch == 0 {
            return;
        }
        i += 1;
    }
}

#[inline]
pub(crate) unsafe fn guid_eq(a: *const Guid, b: *const Guid) -> bool {
    if a.is_null() || b.is_null() {
        return false;
    }
    unsafe { *a == *b }
}

const HEX_UPPER: [u8; 16] = *b"0123456789ABCDEF";

#[inline]
unsafe fn write_hex_byte(dst: *mut u16, val: u8) {
    unsafe {
        *dst = HEX_UPPER[(val >> 4) as usize] as u16;
        *dst.add(1) = HEX_UPPER[(val & 0x0F) as usize] as u16;
    }
}

/// Writes `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}\0` (39 UTF-16 code units) into `out`.
pub(crate) unsafe fn format_guid_w(g: &Guid, out: *mut u16) {
    unsafe {
        *out = b'{' as u16;
        let d1 = g.data1.to_be_bytes();
        write_hex_byte(out.add(1), d1[0]);
        write_hex_byte(out.add(3), d1[1]);
        write_hex_byte(out.add(5), d1[2]);
        write_hex_byte(out.add(7), d1[3]);
        *out.add(9) = b'-' as u16;
        let d2 = g.data2.to_be_bytes();
        write_hex_byte(out.add(10), d2[0]);
        write_hex_byte(out.add(12), d2[1]);
        *out.add(14) = b'-' as u16;
        let d3 = g.data3.to_be_bytes();
        write_hex_byte(out.add(15), d3[0]);
        write_hex_byte(out.add(17), d3[1]);
        *out.add(19) = b'-' as u16;
        write_hex_byte(out.add(20), g.data4[0]);
        write_hex_byte(out.add(22), g.data4[1]);
        *out.add(24) = b'-' as u16;
        write_hex_byte(out.add(25), g.data4[2]);
        write_hex_byte(out.add(27), g.data4[3]);
        write_hex_byte(out.add(29), g.data4[4]);
        write_hex_byte(out.add(31), g.data4[5]);
        write_hex_byte(out.add(33), g.data4[6]);
        write_hex_byte(out.add(35), g.data4[7]);
        *out.add(37) = b'}' as u16;
        *out.add(38) = 0;
    }
}

/// Formats an unsigned 64-bit integer into `buf` (at least 21 units), returning the slice length
/// including no NUL terminator; writes trailing NUL at `buf[len]`.
pub(crate) fn format_u64_w(mut val: u64, buf: &mut [u16; 24]) -> usize {
    let mut rev = [0u16; 24];
    let mut n = 0usize;
    if val == 0 {
        buf[0] = b'0' as u16;
        buf[1] = 0;
        return 1;
    }
    while val > 0 {
        if let Some(slot) = rev.get_mut(n) {
            *slot = b'0' as u16 + (val % 10) as u16;
        }
        val /= 10;
        n += 1;
    }
    let mut i = 0usize;
    while i < n {
        if let (Some(dst), Some(src)) = (buf.get_mut(i), rev.get(n - 1 - i)) {
            *dst = *src;
        }
        i += 1;
    }
    if let Some(nul) = buf.get_mut(n) {
        *nul = 0;
    }
    n
}

// --- COM server entry points & generic stubs ---

#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> i32 {
    S_FALSE
}

#[unsafe(no_mangle)]
pub extern "system" fn DllRegisterServer() -> i32 {
    S_OK
}

#[unsafe(no_mangle)]
pub extern "system" fn DllUnregisterServer() -> i32 {
    S_OK
}

#[unsafe(no_mangle)]
pub extern "system" fn propsys_stub_enotimpl() -> i32 {
    E_NOTIMPL
}

#[unsafe(no_mangle)]
pub extern "system" fn propsys_stub_zero() -> u32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn _DllMainCRTStartup(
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

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::propkey::{PSPropertyKeyFromString, PSStringFromPropertyKey, IPropertyDescriptionVtbl, IPropertySystemVtbl};
    use crate::propstore::{IPropertyStoreCacheVtbl, PSCreateMemoryPropertyStore, PropertyStore};

    fn to_utf16(s: &str) -> std::vec::Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    fn from_utf16_nul(ptr: *const u16) -> std::string::String {
        let len = unsafe { wcslen_volatile(ptr) };
        let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
        std::string::String::from_utf16_lossy(slice)
    }

    #[test]
    fn test_win64_layouts_and_vtable_orders() {
        assert_eq!(size_of::<Guid>(), 16);
        assert_eq!(size_of::<PropertyKey>(), 20);
        assert_eq!(offset_of!(PropertyKey, fmtid), 0);
        assert_eq!(offset_of!(PropertyKey, pid), 16);

        assert_eq!(size_of::<PropVariant>(), 24);
        assert_eq!(offset_of!(PropVariant, vt), 0);
        assert_eq!(offset_of!(PropVariant, data), 8);

        assert_eq!(size_of::<Variant>(), 24);
        assert_eq!(offset_of!(Variant, vt), 0);
        assert_eq!(offset_of!(Variant, data), 8);

        assert_eq!(size_of::<IPropertyStoreCacheVtbl>(), 12 * size_of::<usize>());
        assert_eq!(offset_of!(IPropertyStoreCacheVtbl, query_interface), 0);
        assert_eq!(offset_of!(IPropertyStoreCacheVtbl, add_ref), size_of::<usize>());
        assert_eq!(offset_of!(IPropertyStoreCacheVtbl, release), 2 * size_of::<usize>());
        assert_eq!(offset_of!(IPropertyStoreCacheVtbl, get_count), 3 * size_of::<usize>());
        assert_eq!(offset_of!(IPropertyStoreCacheVtbl, get_at), 4 * size_of::<usize>());
        assert_eq!(offset_of!(IPropertyStoreCacheVtbl, get_value), 5 * size_of::<usize>());
        assert_eq!(offset_of!(IPropertyStoreCacheVtbl, set_value), 6 * size_of::<usize>());
        assert_eq!(offset_of!(IPropertyStoreCacheVtbl, commit), 7 * size_of::<usize>());
        assert_eq!(offset_of!(IPropertyStoreCacheVtbl, get_state), 8 * size_of::<usize>());
        assert_eq!(offset_of!(IPropertyStoreCacheVtbl, get_value_and_state), 9 * size_of::<usize>());
        assert_eq!(offset_of!(IPropertyStoreCacheVtbl, set_state), 10 * size_of::<usize>());
        assert_eq!(offset_of!(IPropertyStoreCacheVtbl, set_value_and_state), 11 * size_of::<usize>());

        assert_eq!(size_of::<IPropertySystemVtbl>(), 12 * size_of::<usize>());
        assert_eq!(size_of::<IPropertyDescriptionVtbl>(), 24 * size_of::<usize>());
    }

    #[test]
    fn test_propkey_string_roundtrip_and_canonical_lookup() {
        let input = to_utf16("{8C7ED206-3F8A-4827-B3AB-AE9E1FAEFC6C} 2");
        let mut key = PropertyKey::ZERO;
        assert_eq!(unsafe { PSPropertyKeyFromString(input.as_ptr(), &mut key) }, S_OK);
        assert_eq!(key.pid, 2);
        assert_eq!(key.fmtid.data1, 0x8C7E_D206);

        let mut buf = [0u16; 64];
        assert_eq!(unsafe { PSStringFromPropertyKey(&key, buf.as_mut_ptr(), 64) }, S_OK);
        assert_eq!(from_utf16_nul(buf.as_ptr()), "{8C7ED206-3F8A-4827-B3AB-AE9E1FAEFC6C} 2");

        // Too small buffer.
        assert_eq!(
            unsafe { PSStringFromPropertyKey(&key, buf.as_mut_ptr(), 40) },
            E_NOT_SUFFICIENT_BUFFER
        );

        // Comma + negative pid quirk.
        let neg = to_utf16("{8C7ED206-3F8A-4827-B3AB-AE9E1FAEFC6C}, -5");
        let mut neg_key = PropertyKey::ZERO;
        assert_eq!(unsafe { PSPropertyKeyFromString(neg.as_ptr(), &mut neg_key) }, S_OK);
        assert_eq!(neg_key.pid, (-5i32) as u32);

        // Canonical name lookup round-trip.
        let name = to_utf16("System.Devices.ContainerId");
        let mut found_key = PropertyKey::ZERO;
        assert_eq!(unsafe { PSGetPropertyKeyFromName(name.as_ptr(), &mut found_key) }, S_OK);
        assert_eq!(found_key, key);

        let mut out_name: *mut u16 = ptr::null_mut();
        assert_eq!(unsafe { PSGetNameFromPropertyKey(&found_key, &mut out_name) }, S_OK);
        assert!(!out_name.is_null());
        assert_eq!(from_utf16_nul(out_name), "System.Devices.ContainerId");
        unsafe { sys::co_free(out_name as *mut c_void) };
    }

    #[test]
    fn test_propvariant_compare_and_conversions() {
        let empty = PropVariant::empty();
        let mut u4_1 = PropVariant::empty();
        u4_1.vt = VT_UI4;
        u4_1.data = PropVariantData { ul_val: 10 };
        let mut u4_2 = PropVariant::empty();
        u4_2.vt = VT_UI4;
        u4_2.data = PropVariantData { ul_val: 20 };

        let mut i8_neg = PropVariant::empty();
        i8_neg.vt = VT_I8;
        i8_neg.data = PropVariantData { h_val: -42 };
        let mut i8_pos = PropVariant::empty();
        i8_pos.vt = VT_I8;
        i8_pos.data = PropVariantData { h_val: 100 };

        unsafe {
            assert_eq!(PropVariantCompareEx(&empty, &empty, 0, 0), 0);
            assert_eq!(PropVariantCompareEx(&empty, &u4_1, 0, 0), -1);
            assert_eq!(PropVariantCompareEx(&u4_1, &empty, 0, 0), 1);
            assert_eq!(PropVariantCompareEx(&empty, &u4_1, 0, PVCF_TREATEMPTYASGREATERTHAN), 1);
            assert_eq!(PropVariantCompareEx(&u4_1, &empty, 0, PVCF_TREATEMPTYASGREATERTHAN), -1);
            assert_eq!(PropVariantCompareEx(&u4_1, &u4_2, 0, 0), -1);
            assert_eq!(PropVariantCompareEx(&u4_2, &u4_1, 0, 0), 1);
            assert_eq!(PropVariantCompareEx(&u4_1, &u4_1, 0, 0), 0);
            assert_eq!(PropVariantCompareEx(&i8_neg, &i8_pos, 0, 0), -1);
            assert_eq!(PropVariantCompareEx(&i8_pos, &i8_neg, 0, 0), 1);
            // Native/Wine rule: returns -1 when pv2 cannot be converted to pv1.vt
            // (here -42i64 overflows VT_UI4).
            assert_eq!(PropVariantCompareEx(&u4_2, &i8_neg, 0, 0), -1);
            assert_eq!(PropVariantCompareEx(&u4_2, &i8_pos, 0, 0), -1);
            assert_eq!(PropVariantCompareEx(&i8_pos, &u4_2, 0, 0), 1);
            assert_eq!(PropVariantCompareEx(&i8_neg, &u4_1, 0, 0), -1);

            let mut out_i64 = 0i64;
            assert_eq!(PropVariantToInt64(&i8_neg, &mut out_i64), S_OK);
            assert_eq!(out_i64, -42);

            let mut out_u32 = 0u32;
            assert_eq!(PropVariantToUInt32(&u4_2, &mut out_u32), S_OK);
            assert_eq!(out_u32, 20);
            assert!(failed(PropVariantToUInt32(&i8_neg, &mut out_u32)));

            let mut out_s: *mut u16 = ptr::null_mut();
            assert_eq!(PropVariantToStringAlloc(&i8_neg, &mut out_s), S_OK);
            assert_eq!(from_utf16_nul(out_s), "-42");
            sys::co_free(out_s as *mut c_void);

            let mut i8_min = PropVariant::empty();
            i8_min.vt = VT_I8;
            i8_min.data = PropVariantData { h_val: i64::MIN };
            assert_eq!(PropVariantToStringAlloc(&i8_min, &mut out_s), S_OK);
            assert_eq!(from_utf16_nul(out_s), "-9223372036854775808");
            sys::co_free(out_s as *mut c_void);

            let mut bstr: *mut u16 = ptr::null_mut();
            assert_eq!(PropVariantToBSTR(&u4_2, &mut bstr), S_OK);
            assert_eq!(from_utf16_nul(bstr), "20");
            let mut pv_bstr = PropVariant::empty();
            pv_bstr.vt = VT_BSTR;
            pv_bstr.data = PropVariantData { bstr_val: bstr };
            sys::propvar_clear(&mut pv_bstr);

            let mut pv_clsid = PropVariant::empty();
            assert_eq!(InitPropVariantFromCLSID(&CLSID_PROPERTY_SYSTEM, &mut pv_clsid), S_OK);
            assert_eq!(pv_clsid.vt, VT_CLSID);
            assert_eq!(*pv_clsid.data.puuid, CLSID_PROPERTY_SYSTEM);
            sys::propvar_clear(&mut pv_clsid);

            let mut v1 = Variant::empty();
            v1.vt = VT_I4;
            v1.data = VariantData { l_val: 5 };
            let mut v2 = Variant::empty();
            v2.vt = VT_I4;
            v2.data = VariantData { l_val: 9 };
            assert_eq!(VariantCompare(&v1, &v2), -1);
            assert_eq!(VariantCompare(&v2, &v1), 1);
            assert_eq!(VariantCompare(&v1, &v1), 0);

            let mut buf_src = [1u8, 2, 3, 4];
            let mut pv_buf = PropVariant::empty();
            assert_eq!(InitPropVariantFromBuffer(buf_src.as_mut_ptr() as *const c_void, 4, &mut pv_buf), S_OK);
            let mut buf_dst = [0u8; 4];
            assert_eq!(PropVariantToBuffer(&pv_buf, buf_dst.as_mut_ptr() as *mut c_void, 4), S_OK);
            assert_eq!(buf_dst, [1, 2, 3, 4]);
            sys::propvar_clear(&mut pv_buf);
        }
    }

    #[test]
    fn test_propertystore_crud_and_cache_state() {
        unsafe {
            let mut raw: *mut c_void = ptr::null_mut();
            assert_eq!(
                PSCreateMemoryPropertyStore(&IID_IPROPERTY_STORE_CACHE, &mut raw),
                S_OK
            );
            assert!(!raw.is_null());
            let store = raw as *mut PropertyStore;
            let vtbl = (*store).vtbl;

            let mut count = 99u32;
            assert_eq!(((*vtbl).get_count)(store, &mut count), S_OK);
            assert_eq!(count, 0);

            let k1 = PropertyKey {
                fmtid: IID_IPROPERTY_STORE,
                pid: 1,
            };
            let k2 = PropertyKey {
                fmtid: IID_IPROPERTY_STORE,
                pid: 2,
            };
            let mut v1 = PropVariant::empty();
            v1.vt = VT_UI4;
            v1.data = PropVariantData { ul_val: 1234 };
            let mut v2 = PropVariant::empty();
            v2.vt = VT_I8;
            v2.data = PropVariantData { h_val: -999 };

            assert_eq!(((*vtbl).set_value)(store, &k1, &v1), S_OK);
            assert_eq!(((*vtbl).set_value_and_state)(store, &k2, &v2, 2), S_OK);
            assert_eq!(((*vtbl).get_count)(store, &mut count), S_OK);
            assert_eq!(count, 2);

            let mut out_key = PropertyKey::ZERO;
            assert_eq!(((*vtbl).get_at)(store, 0, &mut out_key), S_OK);
            assert_eq!(out_key, k1);
            assert_eq!(((*vtbl).get_at)(store, 1, &mut out_key), S_OK);
            assert_eq!(out_key, k2);
            assert_eq!(((*vtbl).get_at)(store, 2, &mut out_key), E_INVALIDARG);

            let mut got = PropVariant::empty();
            assert_eq!(((*vtbl).get_value)(store, &k1, &mut got), S_OK);
            assert_eq!(got.vt, VT_UI4);
            assert_eq!(got.data.ul_val, 1234);

            let mut state = 0u32;
            assert_eq!(((*vtbl).get_value_and_state)(store, &k2, &mut got, &mut state), S_OK);
            assert_eq!(got.vt, VT_I8);
            assert_eq!(got.data.h_val, -999);
            assert_eq!(state, 2);

            assert_eq!(((*vtbl).set_state)(store, &k1, 3), S_OK);
            assert_eq!(((*vtbl).get_state)(store, &k1, &mut state), S_OK);
            assert_eq!(state, 3);

            // Missing key returns S_OK + VT_EMPTY for GetValue, TYPE_E_ELEMENTNOTFOUND for GetState.
            let missing = PropertyKey {
                fmtid: IID_IPROPERTY_SYSTEM,
                pid: 99,
            };
            assert_eq!(((*vtbl).get_value)(store, &missing, &mut got), S_OK);
            assert_eq!(got.vt, VT_EMPTY);
            assert_eq!(((*vtbl).get_state)(store, &missing, &mut state), TYPE_E_ELEMENTNOTFOUND);
            assert_eq!(state, PSC_NORMAL);

            assert_eq!(((*vtbl).commit)(store), S_OK);
            assert_eq!(((*vtbl).release)(store), 0);
        }
    }

    #[test]
    fn test_round1_review_fixes() {
        use core::sync::atomic::Ordering;

        unsafe {
            // 1. All 5 System.Audio.* keys must use FMTID_AudioSummaryInformation data4[1] == 0x70.
            for name in [
                "System.Audio.Format",
                "System.Audio.EncodingBitrate",
                "System.Audio.SampleRate",
                "System.Audio.SampleSize",
                "System.Audio.ChannelCount",
            ] {
                let w = to_utf16(name);
                let mut k = PropertyKey::ZERO;
                assert_eq!(PSGetPropertyKeyFromName(w.as_ptr(), &mut k), S_OK, "{name}");
                assert_eq!(k.fmtid.data1, 0x6444_0490, "{name}");
                assert_eq!(k.fmtid.data4[0], 0x8B, "{name}");
                assert_eq!(k.fmtid.data4[1], 0x70, "{name}");
            }

            // 2. PropVariantCompareEx: VT_BOOL, NaN (VT_R4/VT_R8), and VT_FILETIME.
            let mut b_false = PropVariant::empty();
            b_false.vt = VT_BOOL;
            b_false.data = PropVariantData { bool_val: 0 };
            let mut b_true = PropVariant::empty();
            b_true.vt = VT_BOOL;
            b_true.data = PropVariantData { bool_val: VARIANT_TRUE };
            assert_eq!(PropVariantCompareEx(&b_false, &b_true, 0, 0), -1);
            assert_eq!(PropVariantCompareEx(&b_true, &b_false, 0, 0), 1);
            assert_eq!(PropVariantCompareEx(&b_true, &b_true, 0, 0), 0);

            let mut r8_nan = PropVariant::empty();
            r8_nan.vt = VT_R8;
            r8_nan.data = PropVariantData { dbl_val: f64::NAN };
            let mut r8_one = PropVariant::empty();
            r8_one.vt = VT_R8;
            r8_one.data = PropVariantData { dbl_val: 1.0 };
            assert_eq!(PropVariantCompareEx(&r8_nan, &r8_nan, 0, 0), 0);
            assert_eq!(PropVariantCompareEx(&r8_nan, &r8_one, 0, 0), -1);
            assert_eq!(PropVariantCompareEx(&r8_one, &r8_nan, 0, 0), 1);

            let mut r4_nan = PropVariant::empty();
            r4_nan.vt = VT_R4;
            r4_nan.data = PropVariantData { flt_val: f32::NAN };
            let mut r4_one = PropVariant::empty();
            r4_one.vt = VT_R4;
            r4_one.data = PropVariantData { flt_val: 1.0 };
            assert_eq!(PropVariantCompareEx(&r4_nan, &r4_one, 0, 0), -1);
            assert_eq!(PropVariantCompareEx(&r4_one, &r4_nan, 0, 0), 1);

            let mut ft1 = PropVariant::empty();
            ft1.vt = VT_FILETIME;
            ft1.data = PropVariantData {
                filetime: FileTime { dw_low_date_time: 10, dw_high_date_time: 1 },
            };
            let mut ft2 = PropVariant::empty();
            ft2.vt = VT_FILETIME;
            ft2.data = PropVariantData {
                filetime: FileTime { dw_low_date_time: 5, dw_high_date_time: 2 },
            };
            assert_eq!(PropVariantCompareEx(&ft1, &ft2, 0, 0), -1);
            assert_eq!(PropVariantCompareEx(&ft2, &ft1, 0, 0), 1);

            // 3. PropVariantToUInt64 above i64::MAX + overflow + float non-finite rejection.
            let mut s_max = to_utf16("18446744073709551615");
            let mut pv_u64s = PropVariant::empty();
            pv_u64s.vt = VT_LPWSTR;
            pv_u64s.data = PropVariantData { pwsz_val: s_max.as_mut_ptr() };
            let mut out_u64 = 0u64;
            assert_eq!(PropVariantToUInt64(&pv_u64s, &mut out_u64), S_OK);
            assert_eq!(out_u64, u64::MAX);

            let mut s_mid = to_utf16("9223372036854775808");
            pv_u64s.data = PropVariantData { pwsz_val: s_mid.as_mut_ptr() };
            assert_eq!(PropVariantToUInt64(&pv_u64s, &mut out_u64), S_OK);
            assert_eq!(out_u64, (i64::MAX as u64) + 1);

            let mut s_ovf = to_utf16("18446744073709551616");
            pv_u64s.data = PropVariantData { pwsz_val: s_ovf.as_mut_ptr() };
            assert!(failed(PropVariantToUInt64(&pv_u64s, &mut out_u64)));

            let mut r8_inf = PropVariant::empty();
            r8_inf.vt = VT_R8;
            r8_inf.data = PropVariantData { dbl_val: f64::INFINITY };
            let mut out_i64 = 0i64;
            assert!(failed(PropVariantToInt64(&r8_inf, &mut out_i64)));
            assert!(failed(PropVariantToInt64(&r8_nan, &mut out_i64)));

            let mut pv_u64_hi = PropVariant::empty();
            pv_u64_hi.vt = VT_UI8;
            pv_u64_hi.data = PropVariantData { uh_val: u64::MAX };
            let mut out_d = 0.0f64;
            assert_eq!(PropVariantToDouble(&pv_u64_hi, &mut out_d), S_OK);
            assert!(out_d > 1e19);

            // 4. PropVariantToBoolean on VT_UI8 >= 2^63 + untouched *ret on error.
            let mut b_out = 77i32;
            assert_eq!(PropVariantToBoolean(&pv_u64_hi, &mut b_out), S_OK);
            assert_eq!(b_out, 1);

            let mut b_sentinel = 77i32;
            let mut s_bad = to_utf16("not-a-bool");
            let mut pv_bad = PropVariant::empty();
            pv_bad.vt = VT_LPWSTR;
            pv_bad.data = PropVariantData { pwsz_val: s_bad.as_mut_ptr() };
            assert!(failed(PropVariantToBoolean(&pv_bad, &mut b_sentinel)));
            assert_eq!(b_sentinel, 77);

            // 5. PropVariantToVariant / VariantToPropVariant leave dst.vt == VT_EMPTY on error,
            //    and VariantToPropVariant preserves embedded NULs in VT_BSTR.
            let mut pv_unsup = PropVariant::empty();
            pv_unsup.vt = VT_FILETIME;
            let mut var_out = Variant::empty();
            var_out.vt = VT_I4;
            assert!(failed(PropVariantToVariant(&pv_unsup, &mut var_out)));
            assert_eq!(var_out.vt, VT_EMPTY);

            let mut var_unsup = Variant::empty();
            var_unsup.vt = VT_DATE;
            let mut pv_out = PropVariant::empty();
            pv_out.vt = VT_I4;
            assert!(failed(VariantToPropVariant(&var_unsup, &mut pv_out)));
            assert_eq!(pv_out.vt, VT_EMPTY);

            let embedded: [u16; 3] = [b'a' as u16, 0, b'b' as u16];
            let b_emb = sys::sys_alloc_string_len(embedded.as_ptr(), 3);
            let mut var_bstr = Variant::empty();
            var_bstr.vt = VT_BSTR;
            var_bstr.data = VariantData { bstr_val: b_emb };
            let mut pv_bstr = PropVariant::empty();
            assert_eq!(VariantToPropVariant(&var_bstr, &mut pv_bstr), S_OK);
            assert_eq!(pv_bstr.vt, VT_BSTR);
            assert_eq!(sys::sys_string_len(pv_bstr.data.bstr_val), 3);
            assert_eq!(*pv_bstr.data.bstr_val.add(2), b'b' as u16);
            sys::propvar_clear(&mut pv_bstr);
            sys::sys_free_string(b_emb);

            // 6. Out-param clearing on failure in PropVariantToStringAlloc / PropVariantToBSTR /
            //    PSCreatePropertyStoreFromObject.
            let mut out_w: *mut u16 = 0x1234usize as *mut u16;
            assert!(failed(PropVariantToStringAlloc(&pv_unsup, &mut out_w)));
            assert!(out_w.is_null());

            let mut pv_null_lpwstr = PropVariant::empty();
            pv_null_lpwstr.vt = VT_LPWSTR;
            out_w = 0x1234usize as *mut u16;
            assert_eq!(PropVariantToStringAlloc(&pv_null_lpwstr, &mut out_w), E_INVALIDARG);
            assert!(out_w.is_null());

            let mut pv_null_bstr = PropVariant::empty();
            pv_null_bstr.vt = VT_BSTR;
            assert_eq!(PropVariantToStringAlloc(&pv_null_bstr, &mut out_w), S_OK);
            assert!(!out_w.is_null());
            assert_eq!(*out_w, 0);
            sys::co_free(out_w as *mut c_void);

            let mut out_bstr: *mut u16 = 0x1234usize as *mut u16;
            assert!(failed(PropVariantToBSTR(&pv_unsup, &mut out_bstr)));
            assert!(out_bstr.is_null());

            let mut out_store: *mut c_void = 0x1234usize as *mut c_void;
            assert_eq!(
                PSCreatePropertyStoreFromObject(ptr::null_mut(), 0, &IID_IPROPERTY_STORE, &mut out_store),
                E_POINTER
            );
            assert!(out_store.is_null());

            // 7. PropVariantGetStringElem frees SafeArrayGetElement's temporary BSTR.
            let before_bstr = sys::BSTR_ALLOC_DELTA.load(Ordering::Relaxed);
            let s_elem = to_utf16("hello");
            let mut elems = [s_elem.as_ptr()];
            let mut sa = SafeArray {
                c_dims: 1,
                f_features: 0,
                cb_elements: size_of::<*mut u16>() as u32,
                c_locks: 0,
                pv_data: elems.as_mut_ptr() as *mut c_void,
                rgsabound: [SafeArrayBound { c_elements: 1, l_lbound: 0 }],
            };
            let mut pv_sa = PropVariant::empty();
            pv_sa.vt = VT_BSTR | VT_ARRAY;
            pv_sa.data = PropVariantData { parray: &mut sa };
            let mut elem_out: *mut u16 = ptr::null_mut();
            assert_eq!(PropVariantGetStringElem(&pv_sa, 0, &mut elem_out), S_OK);
            assert_eq!(from_utf16_nul(elem_out), "hello");
            sys::co_free(elem_out as *mut c_void);
            assert_eq!(sys::BSTR_ALLOC_DELTA.load(Ordering::Relaxed), before_bstr);

            // 8. ps_set_value / ps_set_value_and_state do not create phantom entries on copy failure.
            let mut raw_ps: *mut c_void = ptr::null_mut();
            assert_eq!(PSCreateMemoryPropertyStore(&IID_IPROPERTY_STORE_CACHE, &mut raw_ps), S_OK);
            let store = raw_ps as *mut PropertyStore;
            let vtbl = (*store).vtbl;
            let key = PropertyKey { fmtid: IID_IPROPERTY_STORE, pid: 77 };
            let mut val = PropVariant::empty();
            val.vt = VT_UI4;
            val.data = PropVariantData { ul_val: 42 };

            sys::FAIL_NEXT_PROPVAR_COPY.store(true, Ordering::Relaxed);
            assert_eq!(((*vtbl).set_value)(store, &key, &val), E_OUTOFMEMORY);
            let mut count = 99u32;
            assert_eq!(((*vtbl).get_count)(store, &mut count), S_OK);
            assert_eq!(count, 0);

            sys::FAIL_NEXT_PROPVAR_COPY.store(true, Ordering::Relaxed);
            assert_eq!(((*vtbl).set_value_and_state)(store, &key, &val, 2), E_OUTOFMEMORY);
            assert_eq!(((*vtbl).get_count)(store, &mut count), S_OK);
            assert_eq!(count, 0);
            assert_eq!(((*vtbl).release)(store), 0);
        }
    }
}
