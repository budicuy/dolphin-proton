//! `PROPVARIANT` and `VARIANT` helpers ported from Wine's `dlls/propsys/propvar.c`.

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;

use crate::{
    CountedArray, DISP_E_BADVARTYPE, DISP_E_TYPEMISMATCH, E_FAIL, E_INVALIDARG, E_NOTIMPL,
    E_OUTOFMEMORY, E_POINTER, E_UNEXPECTED, ERROR_ARITHMETIC_OVERFLOW, FileTime, GUID_STR_LEN,
    Guid, PVCF_TREATEMPTYASGREATERTHAN, PVCF_USESTRCMPI, PVCF_USESTRCMPIC,
    PropVariant, S_OK, STRSAFE_E_INSUFFICIENT_BUFFER, SystemTime, VARIANT_TRUE,
    VT_ARRAY, VT_BOOL, VT_BSTR, VT_BYREF, VT_CLSID, VT_DATE, VT_EMPTY, VT_FILETIME, VT_I1, VT_I2,
    VT_I4, VT_I8, VT_LPSTR, VT_LPWSTR, VT_NULL, VT_R4, VT_R8, VT_RECORD, VT_RESERVED, VT_TYPEMASK,
    VT_UI1, VT_UI2, VT_UI4, VT_UI8, VT_VARIANT, VT_VECTOR, VT_VOID, Variant, failed,
    format_u64_w, hresult_from_win32, succeeded, sys, wcscpy_unchecked_len,
    wcslen_volatile,
};

fn validate_vartype(vt_in: u16) -> i32 {
    let vt_extra = vt_in & (VT_VECTOR | VT_ARRAY | VT_BYREF | VT_RESERVED);
    let vt = vt_in & VT_TYPEMASK;
    if (vt_extra & (VT_VECTOR | VT_RESERVED)) == 0 {
        if vt < VT_VOID || vt == VT_RECORD || vt == VT_CLSID {
            if (vt_extra & (VT_BYREF | VT_ARRAY)) != 0 && vt <= VT_NULL {
                return DISP_E_BADVARTYPE;
            }
            if vt != 15 {
                return S_OK;
            }
        }
    }
    DISP_E_BADVARTYPE
}

struct ParsedInt {
    val: u64,
    negative: bool,
    overflow: bool,
}

/// Parses an integer with base 0 semantics (optional leading whitespace, sign, `0x`/`0` prefix)
/// from either ASCII bytes or UTF-16 code units. Returns `None` if no digits were parsed.
unsafe fn parse_int_generic(ptr_bytes: *const u8, ptr_wide: *const u16) -> Option<ParsedInt> {
    let read = |idx: usize| -> u16 {
        if !ptr_wide.is_null() {
            unsafe { ptr::read_volatile(ptr_wide.add(idx)) }
        } else if !ptr_bytes.is_null() {
            unsafe { ptr::read_volatile(ptr_bytes.add(idx)) as u16 }
        } else {
            0
        }
    };

    let mut i = 0usize;
    loop {
        let ch = read(i);
        if ch == b' ' as u16
            || ch == b'\t' as u16
            || ch == b'\n' as u16
            || ch == b'\r' as u16
            || ch == 0x0B
            || ch == 0x0C
        {
            i += 1;
        } else {
            break;
        }
    }

    let mut negative = false;
    let sign = read(i);
    if sign == b'-' as u16 {
        negative = true;
        i += 1;
    } else if sign == b'+' as u16 {
        i += 1;
    }

    let mut base = 10u64;
    if read(i) == b'0' as u16 {
        let next = read(i + 1);
        if next == b'x' as u16 || next == b'X' as u16 {
            let d = read(i + 2);
            let is_hex = (d >= b'0' as u16 && d <= b'9' as u16)
                || (d >= b'a' as u16 && d <= b'f' as u16)
                || (d >= b'A' as u16 && d <= b'F' as u16);
            if is_hex {
                base = 16;
                i += 2;
            }
        } else {
            base = 8;
        }
    }

    let mut acc = 0u64;
    let mut digits = 0usize;
    let mut overflow = false;
    loop {
        let ch = read(i);
        let d = if ch >= b'0' as u16 && ch <= b'9' as u16 {
            (ch - b'0' as u16) as u64
        } else if ch >= b'a' as u16 && ch <= b'f' as u16 {
            (ch - b'a' as u16 + 10) as u64
        } else if ch >= b'A' as u16 && ch <= b'F' as u16 {
            (ch - b'A' as u16 + 10) as u64
        } else {
            break;
        };
        if d >= base {
            break;
        }
        match acc.checked_mul(base).and_then(|v| v.checked_add(d)) {
            Some(v) => acc = v,
            None => overflow = true,
        }
        digits += 1;
        i += 1;
    }

    if digits == 0 {
        return None;
    }
    Some(ParsedInt {
        val: acc,
        negative: negative && acc != 0,
        overflow,
    })
}

fn check_float_to_int(f: f64, dest_signed: bool, res: &mut u64, is_neg: &mut bool) -> i32 {
    if !f.is_finite() {
        return hresult_from_win32(ERROR_ARITHMETIC_OVERFLOW);
    }
    if dest_signed {
        // -2^63 and +2^63 are both exact in IEEE 754 f64.
        if f < -9_223_372_036_854_775_808.0 || f >= 9_223_372_036_854_775_808.0 {
            return hresult_from_win32(ERROR_ARITHMETIC_OVERFLOW);
        }
        let v = f as i64;
        *res = v as u64;
        *is_neg = v < 0;
    } else {
        // 2^64 is exact in IEEE 754 f64.
        if f < 0.0 || f >= 18_446_744_073_709_551_616.0 {
            return hresult_from_win32(ERROR_ARITHMETIC_OVERFLOW);
        }
        *res = f as u64;
        *is_neg = false;
    }
    S_OK
}

unsafe fn convert_number(
    pv: *const PropVariant,
    dest_bits: u32,
    dest_signed: bool,
    res: &mut u64,
    is_neg: &mut bool,
) -> i32 {
    if pv.is_null() {
        return E_POINTER;
    }
    let p = unsafe { &*pv };
    let val: u64;
    let neg: bool;
    unsafe {
        match p.vt {
            VT_I1 => {
                let v = p.data.c_val as i64;
                val = v as u64;
                neg = v < 0;
            }
            VT_UI1 => {
                val = p.data.b_val as u64;
                neg = false;
            }
            VT_I2 => {
                let v = p.data.i_val as i64;
                val = v as u64;
                neg = v < 0;
            }
            VT_UI2 => {
                val = p.data.ui_val as u64;
                neg = false;
            }
            VT_I4 => {
                let v = p.data.l_val as i64;
                val = v as u64;
                neg = v < 0;
            }
            VT_UI4 => {
                val = p.data.ul_val as u64;
                neg = false;
            }
            VT_I8 => {
                let v = p.data.h_val;
                val = v as u64;
                neg = v < 0;
            }
            VT_UI8 => {
                val = p.data.uh_val;
                neg = false;
            }
            VT_EMPTY => {
                val = 0;
                neg = false;
            }
            VT_LPSTR => {
                if p.data.psz_val.is_null() {
                    return DISP_E_TYPEMISMATCH;
                }
                let Some(parsed) = parse_int_generic(p.data.psz_val, ptr::null()) else {
                    return DISP_E_TYPEMISMATCH;
                };
                if parsed.overflow {
                    return hresult_from_win32(ERROR_ARITHMETIC_OVERFLOW);
                }
                if parsed.negative {
                    if !dest_signed || parsed.val > (1u64 << 63) {
                        return hresult_from_win32(ERROR_ARITHMETIC_OVERFLOW);
                    }
                    val = parsed.val.wrapping_neg();
                    neg = true;
                } else {
                    val = parsed.val;
                    neg = false;
                }
            }
            VT_LPWSTR | VT_BSTR => {
                if p.data.pwsz_val.is_null() {
                    return DISP_E_TYPEMISMATCH;
                }
                let Some(parsed) = parse_int_generic(ptr::null(), p.data.pwsz_val) else {
                    return DISP_E_TYPEMISMATCH;
                };
                if parsed.overflow {
                    return hresult_from_win32(ERROR_ARITHMETIC_OVERFLOW);
                }
                if parsed.negative {
                    if !dest_signed || parsed.val > (1u64 << 63) {
                        return hresult_from_win32(ERROR_ARITHMETIC_OVERFLOW);
                    }
                    val = parsed.val.wrapping_neg();
                    neg = true;
                } else {
                    val = parsed.val;
                    neg = false;
                }
            }
            VT_R4 => {
                let mut fval = 0u64;
                let mut fneg = false;
                let hr = check_float_to_int(p.data.flt_val as f64, dest_signed, &mut fval, &mut fneg);
                if failed(hr) {
                    return hr;
                }
                val = fval;
                neg = fneg;
            }
            VT_R8 => {
                let mut fval = 0u64;
                let mut fneg = false;
                let hr = check_float_to_int(p.data.dbl_val, dest_signed, &mut fval, &mut fneg);
                if failed(hr) {
                    return hr;
                }
                val = fval;
                neg = fneg;
            }
            _ => return E_NOTIMPL,
        }
    }

    if dest_signed {
        if !neg && val > (i64::MAX as u64) {
            return hresult_from_win32(ERROR_ARITHMETIC_OVERFLOW);
        }
        if dest_bits < 64 {
            let max_pos = (1u64 << (dest_bits - 1)) - 1;
            let max_neg_mag = 1u64 << (dest_bits - 1);
            if neg {
                if val.wrapping_neg() > max_neg_mag {
                    return hresult_from_win32(ERROR_ARITHMETIC_OVERFLOW);
                }
            } else if val > max_pos {
                return hresult_from_win32(ERROR_ARITHMETIC_OVERFLOW);
            }
        }
    } else {
        if neg {
            return hresult_from_win32(ERROR_ARITHMETIC_OVERFLOW);
        }
        if dest_bits < 64 && val >= (1u64 << dest_bits) {
            return hresult_from_win32(ERROR_ARITHMETIC_OVERFLOW);
        }
    }

    *res = val;
    *is_neg = neg;
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToDouble(pv: *const PropVariant, ret: *mut f64) -> i32 {
    if pv.is_null() || ret.is_null() {
        return E_POINTER;
    }
    let p = unsafe { &*pv };
    unsafe {
        match p.vt {
            VT_R8 => {
                *ret = p.data.dbl_val;
                S_OK
            }
            VT_R4 => {
                *ret = p.data.flt_val as f64;
                S_OK
            }
            VT_UI8 => {
                *ret = p.data.uh_val as f64;
                S_OK
            }
            _ => {
                let mut res = 0u64;
                let mut is_neg = false;
                let hr = convert_number(pv, 64, true, &mut res, &mut is_neg);
                if succeeded(hr) {
                    *ret = if is_neg { (res as i64) as f64 } else { res as f64 };
                }
                hr
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToInt16(pv: *const PropVariant, ret: *mut i16) -> i32 {
    if ret.is_null() {
        return E_POINTER;
    }
    let mut res = 0u64;
    let mut is_neg = false;
    let hr = unsafe { convert_number(pv, 16, true, &mut res, &mut is_neg) };
    if succeeded(hr) {
        unsafe { *ret = (res as i64) as i16 };
    }
    hr
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToInt32(pv: *const PropVariant, ret: *mut i32) -> i32 {
    if ret.is_null() {
        return E_POINTER;
    }
    let mut res = 0u64;
    let mut is_neg = false;
    let hr = unsafe { convert_number(pv, 32, true, &mut res, &mut is_neg) };
    if succeeded(hr) {
        unsafe { *ret = (res as i64) as i32 };
    }
    hr
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToInt64(pv: *const PropVariant, ret: *mut i64) -> i32 {
    if ret.is_null() {
        return E_POINTER;
    }
    let mut res = 0u64;
    let mut is_neg = false;
    let hr = unsafe { convert_number(pv, 64, true, &mut res, &mut is_neg) };
    if succeeded(hr) {
        unsafe { *ret = res as i64 };
    }
    hr
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToUInt16(pv: *const PropVariant, ret: *mut u16) -> i32 {
    if ret.is_null() {
        return E_POINTER;
    }
    let mut res = 0u64;
    let mut is_neg = false;
    let hr = unsafe { convert_number(pv, 16, false, &mut res, &mut is_neg) };
    if succeeded(hr) {
        unsafe { *ret = res as u16 };
    }
    hr
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToUInt32(pv: *const PropVariant, ret: *mut u32) -> i32 {
    if ret.is_null() {
        return E_POINTER;
    }
    let mut res = 0u64;
    let mut is_neg = false;
    let hr = unsafe { convert_number(pv, 32, false, &mut res, &mut is_neg) };
    if succeeded(hr) {
        unsafe { *ret = res as u32 };
    }
    hr
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToUInt32WithDefault(
    pv: *const PropVariant,
    default_val: u32,
) -> u32 {
    let mut res = 0u64;
    let mut is_neg = false;
    let hr = unsafe { convert_number(pv, 32, false, &mut res, &mut is_neg) };
    if succeeded(hr) {
        res as u32
    } else {
        default_val
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToUInt64(pv: *const PropVariant, ret: *mut u64) -> i32 {
    if ret.is_null() {
        return E_POINTER;
    }
    let mut res = 0u64;
    let mut is_neg = false;
    let hr = unsafe { convert_number(pv, 64, false, &mut res, &mut is_neg) };
    if succeeded(hr) {
        unsafe { *ret = res };
    }
    hr
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToBoolean(pv: *const PropVariant, ret: *mut i32) -> i32 {
    if pv.is_null() || ret.is_null() {
        return E_POINTER;
    }
    let p = unsafe { &*pv };
    let t_w: [u16; 5] = [b't' as u16, b'r' as u16, b'u' as u16, b'e' as u16, 0];
    let f_w: [u16; 6] = [b'f' as u16, b'a' as u16, b'l' as u16, b's' as u16, b'e' as u16, 0];
    let ht_w: [u16; 7] = [b'#' as u16, b'T' as u16, b'R' as u16, b'U' as u16, b'E' as u16, b'#' as u16, 0];
    let hf_w: [u16; 8] = [b'#' as u16, b'F' as u16, b'A' as u16, b'L' as u16, b'S' as u16, b'E' as u16, b'#' as u16, 0];

    unsafe {
        match p.vt {
            VT_BOOL => {
                *ret = if p.data.bool_val == VARIANT_TRUE { 1 } else { 0 };
                return S_OK;
            }
            VT_UI8 => {
                *ret = if p.data.uh_val != 0 { 1 } else { 0 };
                return S_OK;
            }
            VT_LPWSTR | VT_BSTR => {
                if p.data.pwsz_val.is_null() {
                    return DISP_E_TYPEMISMATCH;
                }
                if sys::cmp_w(p.data.pwsz_val, t_w.as_ptr(), true) == 0
                    || sys::cmp_w(p.data.pwsz_val, ht_w.as_ptr(), false) == 0
                {
                    *ret = 1;
                    return S_OK;
                }
                if sys::cmp_w(p.data.pwsz_val, f_w.as_ptr(), true) == 0
                    || sys::cmp_w(p.data.pwsz_val, hf_w.as_ptr(), false) == 0
                {
                    *ret = 0;
                    return S_OK;
                }
                let Some(parsed) = parse_int_generic(ptr::null(), p.data.pwsz_val) else {
                    return DISP_E_TYPEMISMATCH;
                };
                if parsed.overflow {
                    return hresult_from_win32(ERROR_ARITHMETIC_OVERFLOW);
                }
                *ret = if parsed.val != 0 { 1 } else { 0 };
                return S_OK;
            }
            VT_LPSTR => {
                if p.data.psz_val.is_null() {
                    return DISP_E_TYPEMISMATCH;
                }
                if sys::cmp_a(p.data.psz_val, b"true\0".as_ptr(), true) == 0
                    || sys::cmp_a(p.data.psz_val, b"#TRUE#\0".as_ptr(), false) == 0
                {
                    *ret = 1;
                    return S_OK;
                }
                if sys::cmp_a(p.data.psz_val, b"false\0".as_ptr(), true) == 0
                    || sys::cmp_a(p.data.psz_val, b"#FALSE#\0".as_ptr(), false) == 0
                {
                    *ret = 0;
                    return S_OK;
                }
                let Some(parsed) = parse_int_generic(p.data.psz_val, ptr::null()) else {
                    return DISP_E_TYPEMISMATCH;
                };
                if parsed.overflow {
                    return hresult_from_win32(ERROR_ARITHMETIC_OVERFLOW);
                }
                *ret = if parsed.val != 0 { 1 } else { 0 };
                return S_OK;
            }
            _ => {}
        }
        let mut res = 0u64;
        let mut is_neg = false;
        let hr = convert_number(pv, 64, true, &mut res, &mut is_neg);
        if succeeded(hr) {
            *ret = if res != 0 { 1 } else { 0 };
        }
        hr
    }
}

unsafe fn string_alloc_from_int(pv: &PropVariant, ret: *mut *mut u16) -> i32 {
    let (negative, uval) = unsafe {
        match pv.vt {
            VT_I1 => (pv.data.c_val < 0, pv.data.c_val.unsigned_abs() as u64),
            VT_I2 => (pv.data.i_val < 0, pv.data.i_val.unsigned_abs() as u64),
            VT_I4 => (pv.data.l_val < 0, pv.data.l_val.unsigned_abs() as u64),
            VT_I8 => (pv.data.h_val < 0, pv.data.h_val.unsigned_abs()),
            VT_UI1 => (false, pv.data.b_val as u64),
            VT_UI2 => (false, pv.data.ui_val as u64),
            VT_UI4 => (false, pv.data.ul_val as u64),
            VT_UI8 => (false, pv.data.uh_val),
            _ => return E_UNEXPECTED,
        }
    };
    let mut digits = [0u16; 24];
    let dlen = format_u64_w(uval, &mut digits);
    let total = dlen + usize::from(negative);
    let out = unsafe { sys::co_alloc((total + 1) * 2) as *mut u16 };
    if out.is_null() {
        return E_OUTOFMEMORY;
    }
    let mut off = 0usize;
    if negative {
        unsafe { *out = b'-' as u16 };
        off = 1;
    }
    let mut i = 0usize;
    while i <= dlen {
        if let Some(&ch) = digits.get(i) {
            unsafe { *out.add(off + i) = ch };
        }
        i += 1;
    }
    unsafe { *ret = out };
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToStringAlloc(
    pv: *const PropVariant,
    ret: *mut *mut u16,
) -> i32 {
    if ret.is_null() {
        return E_POINTER;
    }
    unsafe { *ret = ptr::null_mut() };
    if pv.is_null() {
        return E_POINTER;
    }
    let p = unsafe { &*pv };
    let mut res: *mut u16 = ptr::null_mut();
    let mut hr = S_OK;
    unsafe {
        match p.vt {
            VT_EMPTY | VT_NULL => {
                res = sys::co_alloc(2) as *mut u16;
                if res.is_null() {
                    return E_OUTOFMEMORY;
                }
                *res = 0;
            }
            VT_LPSTR => {
                if p.data.psz_val.is_null() {
                    return E_INVALIDARG;
                }
                let len = sys::mb_to_wc(p.data.psz_val, -1, ptr::null_mut(), 0);
                if len <= 0 {
                    return E_FAIL;
                }
                res = sys::co_alloc((len as usize) * 2) as *mut u16;
                if res.is_null() {
                    return E_OUTOFMEMORY;
                }
                let _ = sys::mb_to_wc(p.data.psz_val, -1, res, len);
            }
            VT_LPWSTR => {
                if p.data.pwsz_val.is_null() {
                    return E_INVALIDARG;
                }
                let count = wcslen_volatile(p.data.pwsz_val) + 1;
                res = sys::co_alloc(count * 2) as *mut u16;
                if res.is_null() {
                    return E_OUTOFMEMORY;
                }
                ptr::copy_nonoverlapping(p.data.pwsz_val, res, count);
            }
            VT_BSTR => {
                if p.data.bstr_val.is_null() {
                    res = sys::co_alloc(2) as *mut u16;
                    if res.is_null() {
                        return E_OUTOFMEMORY;
                    }
                    *res = 0;
                } else {
                    let count = wcslen_volatile(p.data.bstr_val) + 1;
                    res = sys::co_alloc(count * 2) as *mut u16;
                    if res.is_null() {
                        return E_OUTOFMEMORY;
                    }
                    ptr::copy_nonoverlapping(p.data.bstr_val, res, count);
                }
            }
            VT_CLSID => {
                if p.data.puuid.is_null() {
                    return E_INVALIDARG;
                }
                res = sys::co_alloc((GUID_STR_LEN + 1) * 2) as *mut u16;
                if res.is_null() {
                    return E_OUTOFMEMORY;
                }
                let _ = sys::string_from_guid2(p.data.puuid, res, (GUID_STR_LEN + 1) as i32);
            }
            VT_I1 | VT_I2 | VT_I4 | VT_I8 | VT_UI1 | VT_UI2 | VT_UI4 | VT_UI8 => {
                hr = string_alloc_from_int(p, &mut res);
            }
            _ => hr = E_FAIL,
        }
        if succeeded(hr) {
            *ret = res;
        }
    }
    hr
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToBSTR(
    pv: *const PropVariant,
    bstr: *mut *mut u16,
) -> i32 {
    if bstr.is_null() {
        return E_POINTER;
    }
    unsafe { *bstr = ptr::null_mut() };
    let mut s: *mut u16 = ptr::null_mut();
    let hr = unsafe { PropVariantToStringAlloc(pv, &mut s) };
    if failed(hr) {
        return hr;
    }
    unsafe {
        let out = sys::sys_alloc_string(s);
        sys::co_free(s as *mut c_void);
        if out.is_null() {
            E_OUTOFMEMORY
        } else {
            *bstr = out;
            S_OK
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToBuffer(
    pv: *const PropVariant,
    ret: *mut c_void,
    cb: u32,
) -> i32 {
    if pv.is_null() || (cb > 0 && ret.is_null()) {
        return E_INVALIDARG;
    }
    let p = unsafe { &*pv };
    match p.vt {
        v if v == (VT_VECTOR | VT_UI1) => unsafe {
            let ca = p.data.caub;
            if cb > ca.c_elems || (cb > 0 && ca.p_elems.is_null()) {
                return E_FAIL;
            }
            if cb > 0 {
                ptr::copy_nonoverlapping(ca.p_elems, ret as *mut u8, cb as usize);
            }
            S_OK
        },
        v if v == (VT_ARRAY | VT_UI1) => E_NOTIMPL,
        _ => E_INVALIDARG,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToString(
    pv: *const PropVariant,
    ret: *mut u16,
    cch: u32,
) -> i32 {
    if ret.is_null() {
        return E_POINTER;
    }
    if cch == 0 {
        return E_INVALIDARG;
    }
    unsafe { *ret = 0 };
    let mut s: *mut u16 = ptr::null_mut();
    let mut hr = unsafe { PropVariantToStringAlloc(pv, &mut s) };
    if succeeded(hr) && !s.is_null() {
        let len = unsafe { wcslen_volatile(s) };
        let max_copy = (cch as usize) - 1;
        let copy_n = if len >= cch as usize {
            hr = STRSAFE_E_INSUFFICIENT_BUFFER;
            max_copy
        } else {
            len
        };
        unsafe {
            if copy_n > 0 {
                ptr::copy_nonoverlapping(s, ret, copy_n);
            }
            *ret.add(copy_n) = 0;
            sys::co_free(s as *mut c_void);
        }
    }
    hr
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToStringWithDefault(
    pv: *const PropVariant,
    default_val: *const u16,
) -> *const u16 {
    static EMPTY_W: [u16; 1] = [0];
    if pv.is_null() {
        return default_val;
    }
    let p = unsafe { &*pv };
    unsafe {
        if p.vt == VT_BSTR {
            return if p.data.bstr_val.is_null() {
                EMPTY_W.as_ptr()
            } else {
                p.data.bstr_val
            };
        }
        if p.vt == VT_LPWSTR && !p.data.pwsz_val.is_null() {
            return p.data.pwsz_val;
        }
    }
    default_val
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn VariantToStringWithDefault(
    var_in: *const Variant,
    default_val: *const u16,
) -> *const u16 {
    static EMPTY_W: [u16; 1] = [0];
    if var_in.is_null() {
        return default_val;
    }
    let mut pvar = var_in;
    unsafe {
        if (*pvar).vt == (VT_BYREF | VT_VARIANT) && !(*pvar).data.pvar_val.is_null() {
            pvar = (*pvar).data.pvar_val;
        }
        if (*pvar).vt == (VT_BYREF | VT_BSTR) {
            if (*pvar).data.pbstr_val.is_null() {
                return default_val;
            }
            let b = *(*pvar).data.pbstr_val;
            return if b.is_null() { EMPTY_W.as_ptr() } else { b };
        }
        if (*pvar).vt == VT_BSTR {
            let b = (*pvar).data.bstr_val;
            return if b.is_null() { EMPTY_W.as_ptr() } else { b };
        }
    }
    default_val
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn VariantToString(
    var_in: *const Variant,
    ret: *mut u16,
    cch: u32,
) -> i32 {
    if var_in.is_null() || ret.is_null() {
        return E_POINTER;
    }
    unsafe { *ret = 0 };
    if cch == 0 {
        return E_INVALIDARG;
    }
    let v = unsafe { &*var_in };
    let mut buf = [0u16; 24];
    let src_ptr = unsafe {
        match v.vt {
            VT_BSTR => v.data.bstr_val as *const u16,
            VT_I4 => {
                let neg = v.data.l_val < 0;
                let u = v.data.l_val.unsigned_abs() as u64;
                if neg {
                    let mut digits = [0u16; 24];
                    let dlen = format_u64_w(u, &mut digits);
                    buf[0] = b'-' as u16;
                    let mut i = 0usize;
                    while i <= dlen {
                        if let (Some(dst), Some(&ch)) = (buf.get_mut(i + 1), digits.get(i)) {
                            *dst = ch;
                        }
                        i += 1;
                    }
                } else {
                    let _ = format_u64_w(u, &mut buf);
                }
                buf.as_ptr()
            }
            _ => return E_NOTIMPL,
        }
    };
    if src_ptr.is_null() {
        return S_OK;
    }
    let len = unsafe { wcslen_volatile(src_ptr) };
    if len > (cch as usize) - 1 {
        return STRSAFE_E_INSUFFICIENT_BUFFER;
    }
    unsafe { wcscpy_unchecked_len(ret, src_ptr) };
    S_OK
}

fn write_2d(dst: *mut u8, off: usize, val: u16) {
    let hi = ((val / 10) % 10) as u8;
    let lo = (val % 10) as u8;
    unsafe {
        *dst.add(off) = b'0' + hi;
        *dst.add(off + 1) = b'0' + lo;
    }
}

fn write_4d(dst: *mut u8, off: usize, val: u16) {
    write_2d(dst, off, val / 100);
    write_2d(dst, off + 2, val % 100);
}

unsafe fn convert_filetime(ft: &FileTime, dest: *mut PropVariant, vt: u16) -> i32 {
    if vt != VT_LPSTR {
        return E_FAIL;
    }
    let mut st = SystemTime {
        year: 0,
        month: 0,
        day_of_week: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
        milliseconds: 0,
    };
    unsafe {
        if sys::ft_to_st(ft, &mut st) == 0 {
            return E_INVALIDARG;
        }
        let buf = sys::co_alloc(64) as *mut u8;
        if buf.is_null() {
            return E_OUTOFMEMORY;
        }
        // "YYYY/MM/DD:HH:MM:SS.mmm\0"
        write_4d(buf, 0, st.year);
        *buf.add(4) = b'/';
        write_2d(buf, 5, st.month);
        *buf.add(7) = b'/';
        write_2d(buf, 8, st.day);
        *buf.add(10) = b':';
        write_2d(buf, 11, st.hour);
        *buf.add(13) = b':';
        write_2d(buf, 14, st.minute);
        *buf.add(16) = b':';
        write_2d(buf, 17, st.second);
        *buf.add(19) = b'.';
        *buf.add(20) = b'0' + ((st.milliseconds / 100) % 10) as u8;
        *buf.add(21) = b'0' + ((st.milliseconds / 10) % 10) as u8;
        *buf.add(22) = b'0' + (st.milliseconds % 10) as u8;
        *buf.add(23) = 0;
        (*dest).vt = VT_LPSTR;
        (*dest).data.psz_val = buf;
    }
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantChangeType(
    dest: *mut PropVariant,
    src: *const PropVariant,
    _flags: u32,
    vt: u16,
) -> i32 {
    if dest.is_null() || src.is_null() {
        return E_POINTER;
    }
    let s = unsafe { &*src };
    if vt == s.vt {
        return unsafe { sys::propvar_copy(dest, src) };
    }
    if s.vt == VT_FILETIME {
        return unsafe { convert_filetime(&s.data.filetime, dest, vt) };
    }
    unsafe {
        match vt {
            VT_I1 => {
                let mut res = 0u64;
                let mut is_neg = false;
                let hr = convert_number(src, 8, true, &mut res, &mut is_neg);
                if succeeded(hr) {
                    (*dest).vt = VT_I1;
                    (*dest).data.c_val = (res as i64) as i8;
                }
                hr
            }
            VT_UI1 => {
                let mut res = 0u64;
                let mut is_neg = false;
                let hr = convert_number(src, 8, false, &mut res, &mut is_neg);
                if succeeded(hr) {
                    (*dest).vt = VT_UI1;
                    (*dest).data.b_val = res as u8;
                }
                hr
            }
            VT_I2 => {
                let mut res = 0i16;
                let hr = PropVariantToInt16(src, &mut res);
                if succeeded(hr) {
                    (*dest).vt = VT_I2;
                    (*dest).data.i_val = res;
                }
                hr
            }
            VT_UI2 => {
                let mut res = 0u16;
                let hr = PropVariantToUInt16(src, &mut res);
                if succeeded(hr) {
                    (*dest).vt = VT_UI2;
                    (*dest).data.ui_val = res;
                }
                hr
            }
            VT_I4 => {
                let mut res = 0i32;
                let hr = PropVariantToInt32(src, &mut res);
                if succeeded(hr) {
                    (*dest).vt = VT_I4;
                    (*dest).data.l_val = res;
                }
                hr
            }
            VT_UI4 => {
                let mut res = 0u32;
                let hr = PropVariantToUInt32(src, &mut res);
                if succeeded(hr) {
                    (*dest).vt = VT_UI4;
                    (*dest).data.ul_val = res;
                }
                hr
            }
            VT_I8 => {
                let mut res = 0i64;
                let hr = PropVariantToInt64(src, &mut res);
                if succeeded(hr) {
                    (*dest).vt = VT_I8;
                    (*dest).data.h_val = res;
                }
                hr
            }
            VT_UI8 => {
                let mut res = 0u64;
                let hr = PropVariantToUInt64(src, &mut res);
                if succeeded(hr) {
                    (*dest).vt = VT_UI8;
                    (*dest).data.uh_val = res;
                }
                hr
            }
            VT_R8 => {
                let mut res = 0f64;
                let hr = PropVariantToDouble(src, &mut res);
                if succeeded(hr) {
                    (*dest).vt = VT_R8;
                    (*dest).data.dbl_val = res;
                }
                hr
            }
            VT_LPWSTR | VT_BSTR => {
                let mut res: *mut u16 = ptr::null_mut();
                let hr = PropVariantToStringAlloc(src, &mut res);
                if succeeded(hr) {
                    (*dest).vt = VT_LPWSTR;
                    (*dest).data.pwsz_val = res;
                }
                hr
            }
            VT_LPSTR => {
                let mut res_w: *mut u16 = ptr::null_mut();
                let mut hr = PropVariantToStringAlloc(src, &mut res_w);
                if succeeded(hr) {
                    let len = sys::wc_to_mb(res_w, -1, ptr::null_mut(), 0);
                    let res = if len > 0 {
                        sys::co_alloc(len as usize) as *mut u8
                    } else {
                        ptr::null_mut()
                    };
                    if !res.is_null() {
                        let _ = sys::wc_to_mb(res_w, -1, res, len);
                        (*dest).vt = VT_LPSTR;
                        (*dest).data.psz_val = res;
                    } else {
                        hr = E_OUTOFMEMORY;
                    }
                    sys::co_free(res_w as *mut c_void);
                }
                hr
            }
            VT_CLSID => {
                let mut g = Guid::ZERO;
                let hr = PropVariantToGUID(src, &mut g);
                if succeeded(hr) {
                    InitPropVariantFromCLSID(&g, dest)
                } else {
                    hr
                }
            }
            _ => E_FAIL,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitPropVariantFromGUIDAsString(
    guid: *const Guid,
    pv: *mut PropVariant,
) -> i32 {
    if guid.is_null() || pv.is_null() {
        return E_FAIL;
    }
    unsafe {
        let buf = sys::co_alloc((GUID_STR_LEN + 1) * 2) as *mut u16;
        if buf.is_null() {
            return E_OUTOFMEMORY;
        }
        let _ = sys::string_from_guid2(guid, buf, (GUID_STR_LEN + 1) as i32);
        (*pv).vt = VT_LPWSTR;
        (*pv).data.pwsz_val = buf;
    }
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitVariantFromGUIDAsString(
    guid: *const Guid,
    var_out: *mut Variant,
) -> i32 {
    if guid.is_null() || var_out.is_null() {
        return E_FAIL;
    }
    unsafe {
        let b = sys::sys_alloc_string_len(ptr::null(), GUID_STR_LEN as u32);
        if b.is_null() {
            return E_OUTOFMEMORY;
        }
        let _ = sys::string_from_guid2(guid, b, (GUID_STR_LEN + 1) as i32);
        (*var_out).vt = VT_BSTR;
        (*var_out).data.bstr_val = b;
    }
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitPropVariantFromBuffer(
    pv_data: *const c_void,
    cb: u32,
    pv: *mut PropVariant,
) -> i32 {
    if pv.is_null() || (cb > 0 && pv_data.is_null()) {
        return E_INVALIDARG;
    }
    unsafe {
        let buf = sys::co_alloc(cb as usize) as *mut u8;
        if buf.is_null() {
            return E_OUTOFMEMORY;
        }
        if cb > 0 {
            ptr::copy_nonoverlapping(pv_data as *const u8, buf, cb as usize);
        }
        (*pv).vt = VT_VECTOR | VT_UI1;
        (*pv).data.caub = CountedArray {
            c_elems: cb,
            p_elems: buf,
        };
    }
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitPropVariantFromCLSID(
    clsid: *const Guid,
    pv: *mut PropVariant,
) -> i32 {
    if clsid.is_null() || pv.is_null() {
        return E_POINTER;
    }
    unsafe {
        let buf = sys::co_alloc(size_of::<Guid>()) as *mut Guid;
        if buf.is_null() {
            return E_OUTOFMEMORY;
        }
        *buf = *clsid;
        (*pv).vt = VT_CLSID;
        (*pv).data.puuid = buf;
    }
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitPropVariantFromStringVector(
    strs: *const *const u16,
    count: u32,
    pv: *mut PropVariant,
) -> i32 {
    if pv.is_null() || (count > 0 && strs.is_null()) {
        return E_INVALIDARG;
    }
    unsafe {
        let bytes = (count as usize).saturating_mul(size_of::<*mut u16>());
        let arr = sys::co_alloc(bytes) as *mut *mut u16;
        if arr.is_null() {
            return E_OUTOFMEMORY;
        }
        if bytes > 0 {
            ptr::write_bytes(arr as *mut u8, 0, bytes);
        }
        (*pv).vt = VT_LPWSTR | VT_VECTOR;
        (*pv).data.calpwstr = CountedArray {
            c_elems: 0,
            p_elems: arr,
        };
        let mut i = 0u32;
        while i < count {
            let s = *strs.add(i as usize);
            if !s.is_null() {
                let len = wcslen_volatile(s) + 1;
                let dup = sys::co_alloc(len * 2) as *mut u16;
                if dup.is_null() {
                    let _ = sys::propvar_clear(pv);
                    return E_OUTOFMEMORY;
                }
                ptr::copy_nonoverlapping(s, dup, len);
                *arr.add(i as usize) = dup;
            }
            (*pv).data.calpwstr.c_elems += 1;
            i += 1;
        }
    }
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitVariantFromBuffer(
    pv_data: *const c_void,
    cb: u32,
    var_out: *mut Variant,
) -> i32 {
    if var_out.is_null() || (cb > 0 && pv_data.is_null()) {
        return E_INVALIDARG;
    }
    unsafe {
        let arr = sys::sa_create_vector(VT_UI1, 0, cb);
        if arr.is_null() {
            return E_OUTOFMEMORY;
        }
        let mut data: *mut c_void = ptr::null_mut();
        let hr = sys::sa_access_data(arr, &mut data);
        if failed(hr) {
            let _ = sys::sa_destroy(arr);
            return hr;
        }
        if cb > 0 && !data.is_null() {
            ptr::copy_nonoverlapping(pv_data as *const u8, data as *mut u8, cb as usize);
        }
        let hr2 = sys::sa_unaccess_data(arr);
        if failed(hr2) {
            let _ = sys::sa_destroy(arr);
            return hr2;
        }
        (*var_out).vt = VT_ARRAY | VT_UI1;
        (*var_out).data.parray = arr;
    }
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitVariantFromFileTime(
    ft: *const FileTime,
    var_out: *mut Variant,
) -> i32 {
    if ft.is_null() || var_out.is_null() {
        return E_INVALIDARG;
    }
    let mut st = SystemTime {
        year: 0,
        month: 0,
        day_of_week: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
        milliseconds: 0,
    };
    unsafe {
        sys::variant_init(var_out);
        if sys::ft_to_st(ft, &mut st) == 0 {
            return E_INVALIDARG;
        }
        let mut dt = 0f64;
        if sys::st_to_vt(&mut st, &mut dt) == 0 {
            return E_INVALIDARG;
        }
        (*var_out).data.date = dt;
        (*var_out).vt = VT_DATE;
    }
    S_OK
}

#[inline]
fn hex_pair(p: *const u16) -> Option<u8> {
    let conv = |ch: u16| -> Option<u8> {
        if ch >= b'0' as u16 && ch <= b'9' as u16 {
            Some((ch - b'0' as u16) as u8)
        } else if ch >= b'a' as u16 && ch <= b'f' as u16 {
            Some((ch - b'a' as u16 + 10) as u8)
        } else if ch >= b'A' as u16 && ch <= b'F' as u16 {
            Some((ch - b'A' as u16 + 10) as u8)
        } else {
            None
        }
    };
    let hi = conv(unsafe { ptr::read_volatile(p) })?;
    let lo = conv(unsafe { ptr::read_volatile(p.add(1)) })?;
    Some((hi << 4) | lo)
}

unsafe fn wchar_to_guid(s: *const u16, len: usize, guid: *mut Guid) -> i32 {
    unsafe { *guid = Guid::ZERO };
    if s.is_null()
        || len != GUID_STR_LEN
        || unsafe {
            ptr::read_volatile(s) != b'{' as u16
                || ptr::read_volatile(s.add(9)) != b'-' as u16
                || ptr::read_volatile(s.add(14)) != b'-' as u16
                || ptr::read_volatile(s.add(19)) != b'-' as u16
                || ptr::read_volatile(s.add(24)) != b'-' as u16
                || ptr::read_volatile(s.add(37)) != b'}' as u16
        }
    {
        return E_INVALIDARG;
    }
    let byte = |off: usize| hex_pair(unsafe { s.add(off) });
    let (Some(a0), Some(a1), Some(a2), Some(a3)) = (byte(1), byte(3), byte(5), byte(7)) else {
        return E_INVALIDARG;
    };
    let (Some(b0), Some(b1), Some(c0), Some(c1)) = (byte(10), byte(12), byte(15), byte(17)) else {
        return E_INVALIDARG;
    };
    let (Some(d0), Some(d1), Some(d2), Some(d3), Some(d4), Some(d5), Some(d6), Some(d7)) = (
        byte(20),
        byte(22),
        byte(25),
        byte(27),
        byte(29),
        byte(31),
        byte(33),
        byte(35),
    ) else {
        return E_INVALIDARG;
    };
    unsafe {
        *guid = Guid {
            data1: u32::from_be_bytes([a0, a1, a2, a3]),
            data2: u16::from_be_bytes([b0, b1]),
            data3: u16::from_be_bytes([c0, c1]),
            data4: [d0, d1, d2, d3, d4, d5, d6, d7],
        };
    }
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToGUID(pv: *const PropVariant, guid: *mut Guid) -> i32 {
    if pv.is_null() || guid.is_null() {
        return E_POINTER;
    }
    let p = unsafe { &*pv };
    unsafe {
        match p.vt {
            VT_BSTR => wchar_to_guid(p.data.bstr_val, sys::sys_string_len(p.data.bstr_val) as usize, guid),
            VT_LPWSTR => wchar_to_guid(p.data.pwsz_val, wcslen_volatile(p.data.pwsz_val), guid),
            VT_CLSID => {
                if p.data.puuid.is_null() {
                    return E_INVALIDARG;
                }
                *guid = *p.data.puuid;
                S_OK
            }
            _ => E_NOTIMPL,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn VariantToGUID(var_in: *const Variant, guid: *mut Guid) -> i32 {
    if var_in.is_null() || guid.is_null() {
        return E_POINTER;
    }
    let v = unsafe { &*var_in };
    unsafe {
        match v.vt {
            VT_BSTR => {
                let hr = wchar_to_guid(
                    v.data.bstr_val,
                    sys::sys_string_len(v.data.bstr_val) as usize,
                    guid,
                );
                if hr == E_INVALIDARG { E_FAIL } else { hr }
            }
            _ => E_NOTIMPL,
        }
    }
}

fn is_empty_or_null(pv: &PropVariant) -> bool {
    if pv.vt == VT_EMPTY || pv.vt == VT_NULL {
        return true;
    }
    if (pv.vt & VT_ARRAY) == VT_ARRAY {
        let psa = unsafe { pv.data.parray };
        if psa.is_null() {
            return true;
        }
        let dims = unsafe { (*psa).c_dims as usize };
        let bounds = unsafe { (*psa).rgsabound.as_ptr() };
        let mut i = 0usize;
        while i < dims {
            if unsafe { (*bounds.add(i)).c_elements } != 0 {
                return false;
            }
            i += 1;
        }
        return true;
    }
    if pv.vt == VT_CLSID {
        return unsafe { pv.data.puuid.is_null() };
    }
    if (pv.vt & VT_VECTOR) != 0 {
        return unsafe { pv.data.caub.c_elems == 0 };
    }
    false
}

#[inline]
fn cmp_ord<T: PartialOrd>(a: T, b: T) -> i32 {
    if a > b {
        1
    } else if a < b {
        -1
    } else {
        0
    }
}

#[inline]
fn cmp_f64_ord(a: f64, b: f64) -> i32 {
    match (a.is_nan(), b.is_nan()) {
        (true, true) => 0,
        (true, false) => -1,
        (false, true) => 1,
        (false, false) => cmp_ord(a, b),
    }
}

unsafe fn cmp_bytes(a: *const u8, b: *const u8, len: usize) -> i32 {
    let mut i = 0usize;
    while i < len {
        let xa = unsafe { *a.add(i) };
        let xb = unsafe { *b.add(i) };
        if xa != xb {
            return if xa > xb { 1 } else { -1 };
        }
        i += 1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantCompareEx(
    pv1: *const PropVariant,
    pv2: *const PropVariant,
    _unit: u32,
    flags: u32,
) -> i32 {
    if pv1.is_null() && pv2.is_null() {
        return 0;
    }
    if pv1.is_null() {
        return if (flags & PVCF_TREATEMPTYASGREATERTHAN) != 0 { 1 } else { -1 };
    }
    if pv2.is_null() {
        return if (flags & PVCF_TREATEMPTYASGREATERTHAN) != 0 { -1 } else { 1 };
    }

    let p1 = unsafe { &*pv1 };
    let p2 = unsafe { &*pv2 };

    if is_empty_or_null(p1) {
        if is_empty_or_null(p2) {
            return 0;
        }
        return if (flags & PVCF_TREATEMPTYASGREATERTHAN) != 0 { 1 } else { -1 };
    }
    if is_empty_or_null(p2) {
        return if (flags & PVCF_TREATEMPTYASGREATERTHAN) != 0 { -1 } else { 1 };
    }

    let mut converted = PropVariant::empty();
    let mut used_conv = false;
    let p2_cmp: &PropVariant = if p1.vt != p2.vt {
        let hr = unsafe { PropVariantChangeType(&mut converted, pv2, 0, p1.vt) };
        if failed(hr) {
            return -1;
        }
        used_conv = true;
        &converted
    } else {
        p2
    };

    let ignore_case = (flags & (PVCF_USESTRCMPI | PVCF_USESTRCMPIC)) != 0;
    let res = unsafe {
        match p1.vt {
            VT_I1 => cmp_ord(p1.data.c_val, p2_cmp.data.c_val),
            VT_UI1 => cmp_ord(p1.data.b_val, p2_cmp.data.b_val),
            VT_I2 => cmp_ord(p1.data.i_val, p2_cmp.data.i_val),
            VT_UI2 => cmp_ord(p1.data.ui_val, p2_cmp.data.ui_val),
            VT_I4 => cmp_ord(p1.data.l_val, p2_cmp.data.l_val),
            VT_UI4 => cmp_ord(p1.data.ul_val, p2_cmp.data.ul_val),
            VT_I8 => cmp_ord(p1.data.h_val, p2_cmp.data.h_val),
            VT_UI8 => cmp_ord(p1.data.uh_val, p2_cmp.data.uh_val),
            VT_R4 => cmp_f64_ord(p1.data.flt_val as f64, p2_cmp.data.flt_val as f64),
            VT_R8 => cmp_f64_ord(p1.data.dbl_val, p2_cmp.data.dbl_val),
            VT_BOOL => cmp_ord(p1.data.bool_val != 0, p2_cmp.data.bool_val != 0),
            VT_FILETIME => {
                let t1 = ((p1.data.filetime.dw_high_date_time as u64) << 32)
                    | (p1.data.filetime.dw_low_date_time as u64);
                let t2 = ((p2_cmp.data.filetime.dw_high_date_time as u64) << 32)
                    | (p2_cmp.data.filetime.dw_low_date_time as u64);
                cmp_ord(t1, t2)
            }
            VT_BSTR | VT_LPWSTR => {
                if p1.data.bstr_val.is_null() || p2_cmp.data.bstr_val.is_null() {
                    -1
                } else {
                    sys::cmp_w(p1.data.bstr_val, p2_cmp.data.bstr_val, ignore_case)
                }
            }
            VT_LPSTR => {
                if p1.data.psz_val.is_null() || p2_cmp.data.psz_val.is_null() {
                    -1
                } else {
                    sys::cmp_a(p1.data.psz_val, p2_cmp.data.psz_val, ignore_case)
                }
            }
            VT_CLSID => {
                if p1.data.puuid.is_null() || p2_cmp.data.puuid.is_null() {
                    -1
                } else {
                    cmp_bytes(
                        p1.data.puuid as *const u8,
                        p2_cmp.data.puuid as *const u8,
                        size_of::<Guid>(),
                    )
                }
            }
            v if v == (VT_VECTOR | VT_UI1) => {
                let c1 = p1.data.caub.c_elems;
                let c2 = p2_cmp.data.caub.c_elems;
                let min_c = if c1 < c2 { c1 } else { c2 } as usize;
                let mut r = if min_c > 0 && !p1.data.caub.p_elems.is_null() && !p2_cmp.data.caub.p_elems.is_null() {
                    cmp_bytes(p1.data.caub.p_elems, p2_cmp.data.caub.p_elems, min_c)
                } else {
                    0
                };
                if r == 0 && c1 != c2 {
                    r = if c1 > c2 { 1 } else { -1 };
                }
                r
            }
            _ => -1,
        }
    };

    if used_conv {
        unsafe {
            let _ = sys::propvar_clear(&mut converted);
        }
    }
    res
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn VariantCompare(v1: *const Variant, v2: *const Variant) -> i32 {
    let mut pv1 = PropVariant::empty();
    let mut pv2 = PropVariant::empty();
    let hr1 = if v1.is_null() { S_OK } else { unsafe { VariantToPropVariant(v1, &mut pv1) } };
    let hr2 = if v2.is_null() { S_OK } else { unsafe { VariantToPropVariant(v2, &mut pv2) } };
    let res = if succeeded(hr1) && succeeded(hr2) {
        unsafe { PropVariantCompareEx(&pv1, &pv2, 0, 0) }
    } else {
        -1
    };
    unsafe {
        let _ = sys::propvar_clear(&mut pv1);
        let _ = sys::propvar_clear(&mut pv2);
    }
    res
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToVariant(
    pv: *const PropVariant,
    var_out: *mut Variant,
) -> i32 {
    if pv.is_null() || var_out.is_null() {
        return E_INVALIDARG;
    }
    let p = unsafe { &*pv };
    unsafe {
        sys::variant_init(var_out);
        match p.vt {
            VT_EMPTY | VT_NULL => {
                (*var_out).vt = p.vt;
                S_OK
            }
            VT_I1 => {
                (*var_out).data.c_val = p.data.c_val;
                (*var_out).vt = VT_I1;
                S_OK
            }
            VT_I2 => {
                (*var_out).data.i_val = p.data.i_val;
                (*var_out).vt = VT_I2;
                S_OK
            }
            VT_I4 => {
                (*var_out).data.l_val = p.data.l_val;
                (*var_out).vt = VT_I4;
                S_OK
            }
            VT_I8 => {
                (*var_out).data.ll_val = p.data.h_val;
                (*var_out).vt = VT_I8;
                S_OK
            }
            VT_UI1 => {
                (*var_out).data.b_val = p.data.b_val;
                (*var_out).vt = VT_UI1;
                S_OK
            }
            VT_UI2 => {
                (*var_out).data.ui_val = p.data.ui_val;
                (*var_out).vt = VT_UI2;
                S_OK
            }
            VT_UI4 => {
                (*var_out).data.ul_val = p.data.ul_val;
                (*var_out).vt = VT_UI4;
                S_OK
            }
            VT_UI8 => {
                (*var_out).data.ull_val = p.data.uh_val;
                (*var_out).vt = VT_UI8;
                S_OK
            }
            VT_BOOL => {
                (*var_out).data.bool_val = p.data.bool_val;
                (*var_out).vt = VT_BOOL;
                S_OK
            }
            VT_R4 => {
                (*var_out).data.flt_val = p.data.flt_val;
                (*var_out).vt = VT_R4;
                S_OK
            }
            VT_R8 => {
                (*var_out).data.dbl_val = p.data.dbl_val;
                (*var_out).vt = VT_R8;
                S_OK
            }
            VT_LPSTR | VT_LPWSTR | VT_BSTR | VT_CLSID => {
                let mut b: *mut u16 = ptr::null_mut();
                let hr = PropVariantToBSTR(pv, &mut b);
                if succeeded(hr) {
                    (*var_out).data.bstr_val = b;
                    (*var_out).vt = VT_BSTR;
                }
                hr
            }
            _ => E_INVALIDARG,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn VariantToPropVariant(
    var_in: *const Variant,
    pv: *mut PropVariant,
) -> i32 {
    if var_in.is_null() || pv.is_null() {
        return E_INVALIDARG;
    }
    let v = unsafe { &*var_in };
    let hr = validate_vartype(v.vt);
    if failed(hr) {
        return hr;
    }
    unsafe {
        *pv = PropVariant::empty();
        match v.vt {
            VT_EMPTY | VT_NULL => {
                (*pv).vt = v.vt;
                S_OK
            }
            VT_I1 => {
                (*pv).data.c_val = v.data.c_val;
                (*pv).vt = VT_I1;
                S_OK
            }
            VT_I2 => {
                (*pv).data.i_val = v.data.i_val;
                (*pv).vt = VT_I2;
                S_OK
            }
            VT_I4 => {
                (*pv).data.l_val = v.data.l_val;
                (*pv).vt = VT_I4;
                S_OK
            }
            VT_I8 => {
                (*pv).data.h_val = v.data.ll_val;
                (*pv).vt = VT_I8;
                S_OK
            }
            VT_UI1 => {
                (*pv).data.b_val = v.data.b_val;
                (*pv).vt = VT_UI1;
                S_OK
            }
            VT_UI2 => {
                (*pv).data.ui_val = v.data.ui_val;
                (*pv).vt = VT_UI2;
                S_OK
            }
            VT_UI4 => {
                (*pv).data.ul_val = v.data.ul_val;
                (*pv).vt = VT_UI4;
                S_OK
            }
            VT_UI8 => {
                (*pv).data.uh_val = v.data.ull_val;
                (*pv).vt = VT_UI8;
                S_OK
            }
            VT_BOOL => {
                (*pv).data.bool_val = v.data.bool_val;
                (*pv).vt = VT_BOOL;
                S_OK
            }
            VT_R4 => {
                (*pv).data.flt_val = v.data.flt_val;
                (*pv).vt = VT_R4;
                S_OK
            }
            VT_R8 => {
                (*pv).data.dbl_val = v.data.dbl_val;
                (*pv).vt = VT_R8;
                S_OK
            }
            VT_BSTR => {
                if v.data.bstr_val.is_null() {
                    (*pv).data.bstr_val = ptr::null_mut();
                    (*pv).vt = VT_BSTR;
                    S_OK
                } else {
                    let b = sys::sys_alloc_string_len(
                        v.data.bstr_val,
                        sys::sys_string_len(v.data.bstr_val),
                    );
                    if b.is_null() {
                        E_OUTOFMEMORY
                    } else {
                        (*pv).data.bstr_val = b;
                        (*pv).vt = VT_BSTR;
                        S_OK
                    }
                }
            }
            _ => E_INVALIDARG,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantGetStringElem(
    pv: *const PropVariant,
    idx: u32,
    ret: *mut *mut u16,
) -> i32 {
    if ret.is_null() {
        return E_POINTER;
    }
    unsafe { *ret = ptr::null_mut() };
    if pv.is_null() {
        return E_INVALIDARG;
    }
    let p = unsafe { &*pv };
    let mut wstr: *const u16;
    let mut owned_bstr: *mut u16 = ptr::null_mut();
    unsafe {
        match p.vt {
            VT_BSTR => {
                if idx != 0 {
                    return E_INVALIDARG;
                }
                wstr = p.data.bstr_val;
            }
            VT_LPWSTR => {
                if idx != 0 {
                    return E_INVALIDARG;
                }
                wstr = p.data.pwsz_val;
            }
            v if v == (VT_BSTR | VT_VECTOR) => {
                let ca = p.data.cabstr;
                if idx >= ca.c_elems || ca.p_elems.is_null() {
                    return E_INVALIDARG;
                }
                wstr = *ca.p_elems.add(idx as usize);
            }
            v if v == (VT_LPWSTR | VT_VECTOR) => {
                let ca = p.data.calpwstr;
                if idx >= ca.c_elems || ca.p_elems.is_null() {
                    return E_INVALIDARG;
                }
                wstr = *ca.p_elems.add(idx as usize);
            }
            v if v == (VT_BSTR | VT_ARRAY) => {
                let psa = p.data.parray;
                if psa.is_null() || sys::sa_get_dim(psa) != 1 {
                    return E_INVALIDARG;
                }
                // Match native/Wine convention (dlls/propsys/propvar.c:1328 & tests/propsys.c:3061):
                // bounds check intentionally compares raw `idx` against `c_elements` and passes `idx`
                // directly to `SafeArrayGetElement`.
                if idx >= (*psa).rgsabound[0].c_elements {
                    return E_INVALIDARG;
                }
                let l = idx as i32;
                let hr = sys::sa_get_element(psa, &l, &mut owned_bstr as *mut *mut u16 as *mut c_void);
                if failed(hr) {
                    return hr;
                }
                wstr = owned_bstr;
            }
            _ => return E_INVALIDARG,
        }
        static EMPTY_W: [u16; 1] = [0];
        if wstr.is_null() {
            wstr = EMPTY_W.as_ptr();
        }
        let len = wcslen_volatile(wstr) + 1;
        let out = sys::co_alloc(len * 2) as *mut u16;
        if out.is_null() {
            if !owned_bstr.is_null() {
                sys::sys_free_string(owned_bstr);
            }
            return E_OUTOFMEMORY;
        }
        ptr::copy_nonoverlapping(wstr, out, len);
        if !owned_bstr.is_null() {
            sys::sys_free_string(owned_bstr);
        }
        *ret = out;
    }
    S_OK
}

#[unsafe(no_mangle)]
pub extern "system" fn PropVariantToFileTime(
    pv: *const PropVariant,
    _flags: u32,
    _timestamp: *mut FileTime,
) -> i32 {
    if pv.is_null() {
        return E_INVALIDARG;
    }
    let vt = unsafe { (*pv).vt };
    if vt == VT_EMPTY {
        E_INVALIDARG
    } else {
        E_NOTIMPL
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PropVariantToUInt32Vector(
    pv: *const PropVariant,
    _buffer: *mut u32,
    _size: u32,
    count: *mut u32,
) -> i32 {
    if !count.is_null() {
        unsafe { *count = 0 };
    }
    if pv.is_null() {
        return E_INVALIDARG;
    }
    let vt = unsafe { (*pv).vt };
    if vt == VT_EMPTY {
        E_INVALIDARG
    } else {
        E_NOTIMPL
    }
}
