//! File association helpers (`Assoc*`) matching Wine's `dlls/shlwapi/assoc.c`.

use core::ffi::c_void;
use core::ptr;

#[cfg(all(target_os = "windows", not(test)))]
use crate::{
    CLSID_QueryAssociations, CP_ACP, E_FAIL, E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER,
    E_UNEXPECTED, ERROR_FILE_NOT_FOUND, Guid, IID_IQueryAssociations, MAX_PATH,
    MultiByteToWideChar, S_FALSE, SHCoCreateInstance, SHLWAPI_DEF_ASSOCF, WideCharToMultiByte,
    heap_alloc_bytes, heap_free,
};
#[cfg(not(all(target_os = "windows", not(test))))]
use crate::{
    CLASS_E_CLASSNOTAVAILABLE, CLSID_QueryAssociations, E_INVALIDARG, E_NOTIMPL, E_UNEXPECTED,
    ERROR_FILE_NOT_FOUND, Guid, SHLWAPI_DEF_ASSOCF,
};

/// Result of checking whether a converted ANSI string fits in the caller's buffer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AnsiOutPlan {
    /// `psz_out` is NULL: report required byte count and return `S_FALSE`.
    QuerySize { needed: u32 },
    /// Caller buffer is non-NULL but too small (or 0): report required count and return `E_POINTER`.
    TooSmall { needed: u32 },
    /// Caller buffer is large enough to hold the converted ANSI string including NUL.
    Write,
}

/// Computes `(init_flags, query_flags)` so `SHLWAPI_DEF_ASSOCF` only masks `Init`.
#[inline]
pub(crate) const fn assoc_init_and_query_flags(flags: u32) -> (u32, u32) {
    (flags & SHLWAPI_DEF_ASSOCF, flags)
}

/// Decides how `AssocQueryString*A` handles a required ANSI buffer length `needed`.
#[inline]
pub(crate) const fn plan_ansi_output(orig_len: u32, needed: u32, has_out: bool) -> AnsiOutPlan {
    if !has_out {
        AnsiOutPlan::QuerySize { needed }
    } else if orig_len == 0 || needed > orig_len {
        AnsiOutPlan::TooSmall { needed }
    } else {
        AnsiOutPlan::Write
    }
}

#[cfg(all(target_os = "windows", not(test)))]
unsafe fn finish_ansi_query(
    hr: i32,
    ret_w: *const u16,
    len_out: u32,
    orig_len: u32,
    psz_out: *mut u8,
    pcch_out: *mut u32,
) -> i32 {
    if hr < 0 {
        unsafe { *pcch_out = len_out };
        return hr;
    }
    let needed = unsafe {
        WideCharToMultiByte(CP_ACP, 0, ret_w, -1, ptr::null_mut(), 0, ptr::null(), ptr::null_mut())
    };
    if needed <= 0 {
        if !psz_out.is_null() && orig_len > 0 {
            unsafe { *psz_out = 0 };
        }
        unsafe { *pcch_out = 0 };
        return E_FAIL;
    }
    match plan_ansi_output(orig_len, needed as u32, !psz_out.is_null()) {
        AnsiOutPlan::QuerySize { needed } => {
            unsafe { *pcch_out = needed };
            S_FALSE
        }
        AnsiOutPlan::TooSmall { needed } => {
            if !psz_out.is_null() && orig_len > 0 {
                unsafe { *psz_out = 0 };
            }
            unsafe { *pcch_out = needed };
            E_POINTER
        }
        AnsiOutPlan::Write => {
            let written = unsafe {
                WideCharToMultiByte(
                    CP_ACP,
                    0,
                    ret_w,
                    -1,
                    psz_out,
                    orig_len as i32,
                    ptr::null(),
                    ptr::null_mut(),
                )
            };
            if written <= 0 {
                unsafe { *psz_out = 0 };
                unsafe { *pcch_out = 0 };
                return E_FAIL;
            }
            unsafe { *pcch_out = written as u32 };
            hr
        }
    }
}

/// Ensures `AssocQueryString*A` callers never hit `i32` overflow in `WideCharToMultiByte`.
#[inline]
pub(crate) const fn assoc_ansi_len_valid(orig_len: u32) -> bool {
    orig_len <= i32::MAX as u32
}

#[cfg(all(target_os = "windows", not(test)))]
const CLASS_E_CLASSNOTAVAILABLE: i32 = 0x8004_0111u32 as i32;

#[inline]
const fn hr_from_win32(err: u32) -> i32 {
    if (err as i32) <= 0 {
        err as i32
    } else {
        ((err & 0x0000_FFFF) | 0x8007_0000) as i32
    }
}

#[cfg(all(target_os = "windows", not(test)))]
#[repr(C)]
struct IQueryAssociationsVtbl {
    query_interface: usize,
    add_ref: usize,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    init: unsafe extern "system" fn(*mut c_void, u32, *const u16, usize, isize) -> i32,
    get_string:
        unsafe extern "system" fn(*mut c_void, u32, u32, *const u16, *mut u16, *mut u32) -> i32,
    get_key: unsafe extern "system" fn(*mut c_void, u32, u32, *const u16, *mut usize) -> i32,
}

#[cfg(all(target_os = "windows", not(test)))]
#[repr(C)]
struct IQueryAssociations {
    vtbl: *const IQueryAssociationsVtbl,
}

#[cfg(all(target_os = "windows", not(test)))]
unsafe fn param_a_to_w(
    param: *const u8,
    buf: &mut [u16; MAX_PATH],
    out: *mut *mut u16,
) -> (bool, bool) {
    if param.is_null() {
        unsafe { *out = ptr::null_mut() };
        return (true, false);
    }
    let needed = unsafe { MultiByteToWideChar(CP_ACP, 0, param, -1, ptr::null_mut(), 0) };
    if needed <= 0 {
        return (false, false);
    }
    let needed_u = needed as usize;
    if needed_u <= buf.len() {
        unsafe {
            MultiByteToWideChar(CP_ACP, 0, param, -1, buf.as_mut_ptr(), buf.len() as i32);
            *out = buf.as_mut_ptr();
        }
        (true, false)
    } else {
        let Some(bytes) = needed_u.checked_mul(2) else {
            return (false, false);
        };
        let heap = unsafe { heap_alloc_bytes(bytes) as *mut u16 };
        if heap.is_null() {
            return (false, false);
        }
        unsafe {
            MultiByteToWideChar(CP_ACP, 0, param, -1, heap, needed);
            *out = heap;
        }
        (true, true)
    }
}

/// On Win64 MSVC ABI, 16-byte `CLSID` passed by value is passed by hidden reference in `RCX`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn AssocCreate(
    clsid: *const Guid,
    refiid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_INVALIDARG;
    }
    unsafe { *ppv = ptr::null_mut() };
    if clsid.is_null() || refiid.is_null() {
        return E_INVALIDARG;
    }
    if unsafe { *clsid } != CLSID_QueryAssociations {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        unsafe { SHCoCreateInstance(ptr::null(), clsid, ptr::null_mut(), refiid, ppv) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = refiid;
        E_NOTIMPL
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AssocGetPerceivedType(
    psz_ext: *const u16,
    ptype: *mut i32,
    pflag: *mut i32,
    ppsz_type: *mut *mut u16,
) -> i32 {
    if !ppsz_type.is_null() {
        unsafe { *ppsz_type = ptr::null_mut() };
    }
    if psz_ext.is_null() {
        return hr_from_win32(ERROR_FILE_NOT_FOUND);
    }
    let _ = (ptype, pflag);
    E_NOTIMPL
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AssocIsDangerous(_psz_assoc: *const u16) -> i32 {
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AssocQueryKeyW(
    flags: u32,
    assockey: u32,
    psz_assoc: *const u16,
    psz_extra: *const u16,
    phkey_out: *mut usize,
) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut assoc_ptr: *mut c_void = ptr::null_mut();
        let mut hr = unsafe {
            AssocCreate(
                &CLSID_QueryAssociations,
                &IID_IQueryAssociations,
                &mut assoc_ptr,
            )
        };
        if hr < 0 || assoc_ptr.is_null() {
            return hr;
        }
        let iface = assoc_ptr as *mut IQueryAssociations;
        let vtbl = unsafe { &*(*iface).vtbl };
        let (init_flags, query_flags) = assoc_init_and_query_flags(flags);
        hr = unsafe { (vtbl.init)(assoc_ptr, init_flags, psz_assoc, 0, 0) };
        if hr >= 0 {
            hr = unsafe { (vtbl.get_key)(assoc_ptr, query_flags, assockey, psz_extra, phkey_out) };
        }
        unsafe { (vtbl.release)(assoc_ptr) };
        hr
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (flags, assockey, psz_assoc, psz_extra, phkey_out);
        E_NOTIMPL
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AssocQueryKeyA(
    flags: u32,
    assockey: u32,
    psz_assoc: *const u8,
    psz_extra: *const u8,
    phkey_out: *mut usize,
) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut assoc_buf = [0u16; MAX_PATH];
        let mut extra_buf = [0u16; MAX_PATH];
        let mut assoc_w: *mut u16 = ptr::null_mut();
        let mut extra_w: *mut u16 = ptr::null_mut();
        let (ok_a, heap_a) = unsafe { param_a_to_w(psz_assoc, &mut assoc_buf, &mut assoc_w) };
        let (ok_e, heap_e) = if ok_a {
            unsafe { param_a_to_w(psz_extra, &mut extra_buf, &mut extra_w) }
        } else {
            (false, false)
        };
        let hr = if ok_a && ok_e {
            unsafe { AssocQueryKeyW(flags, assockey, assoc_w, extra_w, phkey_out) }
        } else {
            E_OUTOFMEMORY
        };
        if heap_a {
            unsafe { heap_free(assoc_w as *mut c_void) };
        }
        if heap_e {
            unsafe { heap_free(extra_w as *mut c_void) };
        }
        hr
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (flags, assockey, psz_assoc, psz_extra, phkey_out);
        E_NOTIMPL
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AssocQueryStringW(
    flags: u32,
    str_kind: u32,
    psz_assoc: *const u16,
    psz_extra: *const u16,
    psz_out: *mut u16,
    pcch_out: *mut u32,
) -> i32 {
    if pcch_out.is_null() {
        return E_UNEXPECTED;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut assoc_ptr: *mut c_void = ptr::null_mut();
        let mut hr = unsafe {
            AssocCreate(
                &CLSID_QueryAssociations,
                &IID_IQueryAssociations,
                &mut assoc_ptr,
            )
        };
        if hr < 0 || assoc_ptr.is_null() {
            return hr;
        }
        let iface = assoc_ptr as *mut IQueryAssociations;
        let vtbl = unsafe { &*(*iface).vtbl };
        hr = unsafe { (vtbl.init)(assoc_ptr, flags & SHLWAPI_DEF_ASSOCF, psz_assoc, 0, 0) };
        if hr >= 0 {
            hr = unsafe { (vtbl.get_string)(assoc_ptr, flags, str_kind, psz_extra, psz_out, pcch_out) };
        }
        unsafe { (vtbl.release)(assoc_ptr) };
        hr
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (flags, str_kind, psz_assoc, psz_extra, psz_out);
        E_NOTIMPL
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AssocQueryStringA(
    flags: u32,
    str_kind: u32,
    psz_assoc: *const u8,
    psz_extra: *const u8,
    psz_out: *mut u8,
    pcch_out: *mut u32,
) -> i32 {
    if pcch_out.is_null() {
        return E_UNEXPECTED;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut assoc_buf = [0u16; MAX_PATH];
        let mut extra_buf = [0u16; MAX_PATH];
        let mut assoc_w: *mut u16 = ptr::null_mut();
        let mut extra_w: *mut u16 = ptr::null_mut();
        let (ok_a, heap_a) = unsafe { param_a_to_w(psz_assoc, &mut assoc_buf, &mut assoc_w) };
        let (ok_e, heap_e) = if ok_a {
            unsafe { param_a_to_w(psz_extra, &mut extra_buf, &mut extra_w) }
        } else {
            (false, false)
        };
        let mut hr = E_OUTOFMEMORY;
        if ok_a && ok_e {
            let mut ret_buf = [0u16; MAX_PATH];
            let orig_len = unsafe { *pcch_out };
            if !assoc_ansi_len_valid(orig_len) {
                hr = E_INVALIDARG;
            } else {
                let mut len_out = orig_len;
                let (ret_w, heap_r) = if (orig_len as usize) >= MAX_PATH {
                    match (orig_len as usize).checked_add(1).and_then(|c| c.checked_mul(2)) {
                        Some(bytes) => {
                            let p = unsafe { heap_alloc_bytes(bytes) as *mut u16 };
                            (p, !p.is_null())
                        }
                        None => (ptr::null_mut(), false),
                    }
                } else {
                    len_out = ret_buf.len() as u32;
                    (ret_buf.as_mut_ptr(), false)
                };
                if !ret_w.is_null() {
                    hr = unsafe {
                        AssocQueryStringW(flags, str_kind, assoc_w, extra_w, ret_w, &mut len_out)
                    };
                    hr = unsafe {
                        finish_ansi_query(hr, ret_w, len_out, orig_len, psz_out, pcch_out)
                    };
                    if heap_r {
                        unsafe { heap_free(ret_w as *mut c_void) };
                    }
                }
            }
        }
        if heap_a {
            unsafe { heap_free(assoc_w as *mut c_void) };
        }
        if heap_e {
            unsafe { heap_free(extra_w as *mut c_void) };
        }
        hr
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (flags, str_kind, psz_assoc, psz_extra, psz_out);
        E_NOTIMPL
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AssocQueryStringByKeyW(
    flags: u32,
    str_kind: u32,
    hk_assoc: usize,
    psz_extra: *const u16,
    psz_out: *mut u16,
    pcch_out: *mut u32,
) -> i32 {
    if pcch_out.is_null() {
        return E_INVALIDARG;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut assoc_ptr: *mut c_void = ptr::null_mut();
        let mut hr = unsafe {
            AssocCreate(
                &CLSID_QueryAssociations,
                &IID_IQueryAssociations,
                &mut assoc_ptr,
            )
        };
        if hr < 0 || assoc_ptr.is_null() {
            return hr;
        }
        let iface = assoc_ptr as *mut IQueryAssociations;
        let vtbl = unsafe { &*(*iface).vtbl };
        let (init_flags, query_flags) = assoc_init_and_query_flags(flags);
        hr = unsafe { (vtbl.init)(assoc_ptr, init_flags, ptr::null(), hk_assoc, 0) };
        if hr >= 0 {
            hr = unsafe {
                (vtbl.get_string)(assoc_ptr, query_flags, str_kind, psz_extra, psz_out, pcch_out)
            };
        }
        unsafe { (vtbl.release)(assoc_ptr) };
        hr
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (flags, str_kind, hk_assoc, psz_extra, psz_out);
        E_NOTIMPL
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AssocQueryStringByKeyA(
    flags: u32,
    str_kind: u32,
    hk_assoc: usize,
    psz_extra: *const u8,
    psz_out: *mut u8,
    pcch_out: *mut u32,
) -> i32 {
    if pcch_out.is_null() {
        return E_INVALIDARG;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut extra_buf = [0u16; MAX_PATH];
        let mut extra_w: *mut u16 = ptr::null_mut();
        let (ok_e, heap_e) = unsafe { param_a_to_w(psz_extra, &mut extra_buf, &mut extra_w) };
        let mut hr = E_OUTOFMEMORY;
        if ok_e {
            let mut ret_buf = [0u16; MAX_PATH];
            let orig_len = unsafe { *pcch_out };
            if !assoc_ansi_len_valid(orig_len) {
                hr = E_INVALIDARG;
            } else {
                let mut len_out = orig_len;
                let (ret_w, heap_r) = if (orig_len as usize) >= MAX_PATH {
                    match (orig_len as usize).checked_add(1).and_then(|c| c.checked_mul(2)) {
                        Some(bytes) => {
                            let p = unsafe { heap_alloc_bytes(bytes) as *mut u16 };
                            (p, !p.is_null())
                        }
                        None => (ptr::null_mut(), false),
                    }
                } else {
                    len_out = ret_buf.len() as u32;
                    (ret_buf.as_mut_ptr(), false)
                };
                if !ret_w.is_null() {
                    hr = unsafe {
                        AssocQueryStringByKeyW(
                            flags,
                            str_kind,
                            hk_assoc,
                            extra_w,
                            ret_w,
                            &mut len_out,
                        )
                    };
                    hr = unsafe {
                        finish_ansi_query(hr, ret_w, len_out, orig_len, psz_out, pcch_out)
                    };
                    if heap_r {
                        unsafe { heap_free(ret_w as *mut c_void) };
                    }
                }
            }
        }
        if heap_e {
            unsafe { heap_free(extra_w as *mut c_void) };
        }
        hr
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (flags, str_kind, hk_assoc, psz_extra, psz_out);
        E_NOTIMPL
    }
}
