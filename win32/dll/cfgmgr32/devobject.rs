//! DevObject query APIs ported from Wine's `dlls/cfgmgr32/devobject.c`.

use core::cmp::Ordering as CmpOrdering;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use crate::notification::{CM_Register_Notification, CM_Unregister_Notification};
use crate::pnp::{
    DEVPKEY_DeviceInterface_Enabled, DeviceInterface, Property,
    copy_device_interface_property_keys_raw, enum_device_interfaces, init_device_interface,
    init_property, open_device_interface_key, query_device_interface_property,
};
use crate::{
    CR_SUCCESS, CloseHandle, CmNotifyEventData, CmNotifyFilter, CreateEventW, DEVPROP_FALSE,
    DEVPROP_MASK_TYPE, DEVPROP_MASK_TYPEMOD, DEVPROP_TRUE, DEVPROP_TYPEMOD_ARRAY,
    DEVPROP_TYPEMOD_LIST, DEVPROP_TYPE_BOOLEAN, DEVPROP_TYPE_EMPTY, DEVPROP_TYPE_FILETIME,
    DEVPROP_TYPE_GUID, DEVPROP_TYPE_INT32, DEVPROP_TYPE_NTSTATUS, DEVPROP_TYPE_NULL,
    DEVPROP_TYPE_SECURITY_DESCRIPTOR, DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING, DEVPROP_TYPE_STRING,
    DEVPROP_TYPE_STRING_INDIRECT, DEVPROP_TYPE_UINT32, DEVPROP_TYPE_UINT64, DevObject,
    DevPropCompKey, DevPropFilterExpression, DevPropKey, DevProperty, DevQueryParameter,
    DevQueryResultActionData, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA,
    ERROR_OUTOFMEMORY, ERROR_SUCCESS, E_INVALIDARG, E_OUTOFMEMORY, GetCurrentThreadId,
    GetLastError, HeapBuf, INFINITE, INVALID_HANDLE_VALUE, KEY_READ, RegCloseKey, S_OK, SetEvent,
    SpinLock, TrySubmitThreadpoolCallback, WaitForSingleObject, heap_alloc_zero, heap_free,
    heap_realloc_zero, hresult_from_win32, mem_cmp, wcscmp, wcsdup, wcsicmp_ascii,
};

const DEV_OBJECT_TYPE_UNKNOWN: u32 = 0;
const DEV_OBJECT_TYPE_DEVICE_INTERFACE: u32 = 1;
const DEV_OBJECT_TYPE_DEVICE_INTERFACE_DISPLAY: u32 = 8;
const DEV_OBJECT_TYPE_AEP_PROTOCOL: u32 = 12;

const DEV_QUERY_FLAG_UPDATE_RESULTS: u32 = 0x1;
const DEV_QUERY_FLAG_ALL_PROPERTIES: u32 = 0x2;
const DEV_QUERY_FLAG_LOCALIZE: u32 = 0x4;
const DEV_QUERY_FLAG_ASYNC_CLOSE: u32 = 0x8;

const DEV_QUERY_STATE_INITIALIZED: u32 = 0;
const DEV_QUERY_STATE_ENUM_COMPLETED: u32 = 1;
const DEV_QUERY_STATE_ABORTED: u32 = 2;
const DEV_QUERY_STATE_CLOSED: u32 = 3;

const DEV_QUERY_RESULT_STATE_CHANGE: u32 = 0;
const DEV_QUERY_RESULT_ADD: u32 = 1;
const DEV_QUERY_RESULT_UPDATE: u32 = 2;

const CM_NOTIFY_FILTER_FLAG_ALL_INTERFACE_CLASSES: u32 = 0x0001;
const CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE: u32 = 0;
const CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL: u32 = 0;
const CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL: u32 = 1;

const DEVPROP_TYPE_SBYTE: u32 = 0x02;
const DEVPROP_TYPE_BYTE: u32 = 0x03;
const DEVPROP_TYPE_INT16: u32 = 0x04;
const DEVPROP_TYPE_UINT16: u32 = 0x05;
const DEVPROP_TYPE_INT64: u32 = 0x08;
const DEVPROP_TYPE_FLOAT: u32 = 0x0a;
const DEVPROP_TYPE_DOUBLE: u32 = 0x0b;
const DEVPROP_TYPE_DEVPROPTYPE: u32 = 0x16;
const DEVPROP_TYPE_ERROR: u32 = 0x17;

pub(crate) const DEVPROP_OPERATOR_MODIFIER_NOT: u32 = 0x0001_0000;
pub(crate) const DEVPROP_OPERATOR_MODIFIER_IGNORE_CASE: u32 = 0x0002_0000;
pub(crate) const DEVPROP_OPERATOR_NONE: u32 = 0x0000_0000;
pub(crate) const DEVPROP_OPERATOR_EXISTS: u32 = 0x0000_0001;
pub(crate) const DEVPROP_OPERATOR_EQUALS: u32 = 0x0000_0002;
pub(crate) const DEVPROP_OPERATOR_GREATER_THAN: u32 = 0x0000_0003;
pub(crate) const DEVPROP_OPERATOR_LESS_THAN: u32 = 0x0000_0004;
pub(crate) const DEVPROP_OPERATOR_GREATER_THAN_EQUALS: u32 = 0x0000_0005;
pub(crate) const DEVPROP_OPERATOR_LESS_THAN_EQUALS: u32 = 0x0000_0006;
const DEVPROP_OPERATOR_CONTAINS: u32 = 0x0000_000b;
const DEVPROP_OPERATOR_LIST_CONTAINS: u32 = 0x0000_1000;
const DEVPROP_OPERATOR_LIST_ELEMENT_BEGINS_WITH: u32 = 0x0000_2000;
const DEVPROP_OPERATOR_LIST_ELEMENT_ENDS_WITH: u32 = 0x0000_3000;
const DEVPROP_OPERATOR_LIST_ELEMENT_CONTAINS: u32 = 0x0000_4000;
const DEVPROP_OPERATOR_AND_OPEN: u32 = 0x0010_0000;
const DEVPROP_OPERATOR_AND_CLOSE: u32 = 0x0020_0000;
const DEVPROP_OPERATOR_OR_OPEN: u32 = 0x0030_0000;
const DEVPROP_OPERATOR_NOT_OPEN: u32 = 0x0050_0000;
const DEVPROP_OPERATOR_ARRAY_CONTAINS: u32 = 0x1000_0000;
const DEVPROP_OPERATOR_MASK_EVAL: u32 = 0x0000_0fff;
const DEVPROP_OPERATOR_MASK_LIST: u32 = 0x0000_f000;
const DEVPROP_OPERATOR_MASK_MODIFIER: u32 = 0x000f_0000;
const DEVPROP_OPERATOR_MASK_NOT_LOGICAL: u32 = 0xf00f_ffff;
const DEVPROP_OPERATOR_MASK_LOGICAL: u32 = 0x0ff0_0000;
const DEVPROP_OPERATOR_MASK_ARRAY: u32 = 0xf000_0000;

pub type DevQueryResultCallback =
    extern "system" fn(*mut c_void, *mut c_void, *const DevQueryResultActionData);

#[inline]
unsafe fn comp_key_cmp(a: *const DevPropCompKey, b: *const DevPropCompKey) -> i32 {
    let prefix = offset_of!(DevPropCompKey, locale_name);
    let cmp = unsafe { mem_cmp(a as *const u8, b as *const u8, prefix) };
    if cmp != 0 {
        return cmp;
    }
    let la = unsafe { (*a).locale_name };
    let lb = unsafe { (*b).locale_name };
    if la == lb {
        return 0;
    }
    if la.is_null() {
        return -1;
    }
    if lb.is_null() {
        return 1;
    }
    unsafe { wcsicmp_ascii(la, lb) }
}

#[inline]
unsafe fn is_equal_devprop_comp_key(a: *const DevPropCompKey, b: *const DevPropCompKey) -> bool {
    unsafe { comp_key_cmp(a, b) == 0 }
}

unsafe fn sort_devproperties(props: *mut DevProperty, len: usize) {
    let mut i = 1usize;
    while i < len {
        let cur = unsafe { *props.add(i) };
        let mut j = i;
        while j > 0 && unsafe { comp_key_cmp(&(*props.add(j - 1)).comp_key, &cur.comp_key) } > 0 {
            unsafe { *props.add(j) = *props.add(j - 1) };
            j -= 1;
        }
        unsafe { *props.add(j) = cur };
        i += 1;
    }
}

unsafe fn bsearch_devproperty(
    key: *const DevPropCompKey,
    props: *const DevProperty,
    len: usize,
) -> *const DevProperty {
    let mut lo = 0usize;
    let mut hi = len;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let elem = unsafe { props.add(mid) };
        let cmp = unsafe { comp_key_cmp(key, &(*elem).comp_key) };
        if cmp == 0 {
            return elem;
        } else if cmp < 0 {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    ptr::null()
}

pub(crate) fn devprop_type_validate(prop_type: u32, buf_size: u32) -> bool {
    let modifier = prop_type & DEVPROP_MASK_TYPEMOD;
    if modifier != 0 && modifier != DEVPROP_TYPEMOD_ARRAY && modifier != DEVPROP_TYPEMOD_LIST {
        return false;
    }
    let base = prop_type & DEVPROP_MASK_TYPE;
    match base {
        DEVPROP_TYPE_EMPTY | DEVPROP_TYPE_NULL => return modifier == 0,
        DEVPROP_TYPE_SECURITY_DESCRIPTOR | DEVPROP_TYPE_STRING_INDIRECT => {
            return modifier == 0 && buf_size != 0;
        }
        DEVPROP_TYPE_STRING | DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING => {
            return modifier != DEVPROP_TYPEMOD_ARRAY && buf_size != 0;
        }
        _ => {}
    }
    if base > DEVPROP_TYPE_NTSTATUS || (modifier != 0 && modifier != DEVPROP_TYPEMOD_ARRAY) {
        return false;
    }
    let elem_size = match base {
        0x02 | 0x03 => 1u32,
        0x04 | 0x05 => 2,
        0x06 | 0x07 => 4,
        0x08 | 0x09 => 8,
        0x0a => 4,
        0x0b => 8,
        0x0c => 16,
        0x0d => 16,
        0x0e => 8,
        0x0f => 8,
        0x10 => 8,
        0x11 => 1,
        0x15 => 20,
        0x16 => 4,
        0x17 => 4,
        0x18 => 4,
        _ => return false,
    };
    if modifier == DEVPROP_TYPEMOD_ARRAY {
        buf_size >= elem_size
    } else {
        buf_size == elem_size
    }
}

unsafe fn find_closing_filter(
    filter: *const DevPropFilterExpression,
    end: *const DevPropFilterExpression,
) -> *const DevPropFilterExpression {
    let open = unsafe { (*filter).operator } & DEVPROP_OPERATOR_MASK_LOGICAL;
    let close = open.wrapping_add(DEVPROP_OPERATOR_AND_CLOSE - DEVPROP_OPERATOR_AND_OPEN);
    let mut depth = 0u32;
    let mut cur = unsafe { filter.add(1) };
    while cur < end {
        let logical = unsafe { (*cur).operator } & DEVPROP_OPERATOR_MASK_LOGICAL;
        if logical == close {
            if depth == 0 {
                return cur;
            }
            depth -= 1;
        } else if logical == open {
            depth += 1;
        }
        cur = unsafe { cur.add(1) };
    }
    ptr::null()
}

unsafe fn devprop_filters_validate(
    filters: *const DevPropFilterExpression,
    end: *const DevPropFilterExpression,
) -> bool {
    if filters == end {
        return false;
    }
    let mut cur = filters;
    while cur < end {
        let op = unsafe { (*cur).operator };
        let prop = unsafe { &(*cur).property };
        let compare = op & DEVPROP_OPERATOR_MASK_EVAL;
        let list = op & DEVPROP_OPERATOR_MASK_LIST;
        let modifier = op & DEVPROP_OPERATOR_MASK_MODIFIER;
        let logical = op & DEVPROP_OPERATOR_MASK_LOGICAL;
        let array = op & DEVPROP_OPERATOR_MASK_ARRAY;

        if (compare != 0 && compare > DEVPROP_OPERATOR_CONTAINS)
            || (logical != 0 && (op & DEVPROP_OPERATOR_MASK_NOT_LOGICAL) != 0)
            || (array != 0 && op != DEVPROP_OPERATOR_ARRAY_CONTAINS)
            || ((!prop.buffer.is_null()) != (prop.buffer_size != 0))
        {
            return false;
        }
        if op == 0 {
            cur = unsafe { cur.add(1) };
            continue;
        }
        if compare != 0
            && compare != DEVPROP_OPERATOR_EXISTS
            && !devprop_type_validate(prop.prop_type, prop.buffer_size)
        {
            return false;
        }
        match modifier {
            DEVPROP_OPERATOR_NONE
            | DEVPROP_OPERATOR_MODIFIER_NOT
            | DEVPROP_OPERATOR_MODIFIER_IGNORE_CASE => {}
            _ => return false,
        }
        match list {
            DEVPROP_OPERATOR_NONE
            | DEVPROP_OPERATOR_LIST_CONTAINS
            | DEVPROP_OPERATOR_LIST_ELEMENT_BEGINS_WITH
            | DEVPROP_OPERATOR_LIST_ELEMENT_ENDS_WITH
            | DEVPROP_OPERATOR_LIST_ELEMENT_CONTAINS => {}
            _ => return false,
        }
        match logical {
            DEVPROP_OPERATOR_NONE => {}
            DEVPROP_OPERATOR_AND_OPEN | DEVPROP_OPERATOR_OR_OPEN | DEVPROP_OPERATOR_NOT_OPEN => {
                let closing = unsafe { find_closing_filter(cur, end) };
                if closing.is_null() {
                    return false;
                }
                if unsafe { !devprop_filters_validate(cur.add(1), closing) } {
                    return false;
                }
                cur = closing;
            }
            _ => return false,
        }
        cur = unsafe { cur.add(1) };
    }
    true
}

#[inline]
unsafe fn read_le_u16(p: *const u8) -> u16 {
    let mut b = [0u8; 2];
    unsafe { ptr::copy_nonoverlapping(p, b.as_mut_ptr(), 2) };
    u16::from_le_bytes(b)
}

#[inline]
unsafe fn read_le_u32(p: *const u8) -> u32 {
    let mut b = [0u8; 4];
    unsafe { ptr::copy_nonoverlapping(p, b.as_mut_ptr(), 4) };
    u32::from_le_bytes(b)
}

#[inline]
unsafe fn read_le_u64(p: *const u8) -> u64 {
    let mut b = [0u8; 8];
    unsafe { ptr::copy_nonoverlapping(p, b.as_mut_ptr(), 8) };
    u64::from_le_bytes(b)
}

unsafe fn compare_devprop_order(
    prop_type: u32,
    a: *const u8,
    b: *const u8,
    size: usize,
    ignore_case: bool,
) -> Option<CmpOrdering> {
    unsafe {
        match prop_type {
            DEVPROP_TYPE_STRING => {
                let c = if ignore_case {
                    wcsicmp_ascii(a as *const u16, b as *const u16)
                } else {
                    wcscmp(a as *const u16, b as *const u16)
                };
                Some(c.cmp(&0))
            }
            DEVPROP_TYPE_SBYTE if size == 1 => Some((*a as i8).cmp(&(*b as i8))),
            DEVPROP_TYPE_BYTE if size == 1 => Some((*a).cmp(&*b)),
            DEVPROP_TYPE_BOOLEAN if size == 1 => Some((*a != 0).cmp(&(*b != 0))),
            DEVPROP_TYPE_INT16 if size == 2 => Some((read_le_u16(a) as i16).cmp(&(read_le_u16(b) as i16))),
            DEVPROP_TYPE_UINT16 if size == 2 => Some(read_le_u16(a).cmp(&read_le_u16(b))),
            DEVPROP_TYPE_INT32 | DEVPROP_TYPE_NTSTATUS if size == 4 => {
                Some((read_le_u32(a) as i32).cmp(&(read_le_u32(b) as i32)))
            }
            DEVPROP_TYPE_UINT32 | DEVPROP_TYPE_DEVPROPTYPE | DEVPROP_TYPE_ERROR if size == 4 => {
                Some(read_le_u32(a).cmp(&read_le_u32(b)))
            }
            DEVPROP_TYPE_INT64 if size == 8 => {
                Some((read_le_u64(a) as i64).cmp(&(read_le_u64(b) as i64)))
            }
            DEVPROP_TYPE_UINT64 | DEVPROP_TYPE_FILETIME if size == 8 => {
                Some(read_le_u64(a).cmp(&read_le_u64(b)))
            }
            DEVPROP_TYPE_FLOAT if size == 4 => {
                f32::from_bits(read_le_u32(a)).partial_cmp(&f32::from_bits(read_le_u32(b)))
            }
            DEVPROP_TYPE_DOUBLE if size == 8 => {
                f64::from_bits(read_le_u64(a)).partial_cmp(&f64::from_bits(read_le_u64(b)))
            }
            _ => Some(mem_cmp(a, b, size).cmp(&0)),
        }
    }
}

pub(crate) unsafe fn devprop_filter_eval_compare(
    props: *const DevProperty,
    props_len: usize,
    filter: *const DevPropFilterExpression,
) -> bool {
    let cmp_prop = unsafe { &(*filter).property };
    let op = unsafe { (*filter).operator };
    let eval = op & DEVPROP_OPERATOR_MASK_EVAL;
    let ignore_case = (op & DEVPROP_OPERATOR_MODIFIER_IGNORE_CASE) != 0;
    let mut ret = false;

    match eval {
        DEVPROP_OPERATOR_EXISTS => {
            let prop = unsafe { bsearch_devproperty(&cmp_prop.comp_key, props, props_len) };
            ret = !prop.is_null() && unsafe { (*prop).prop_type } != DEVPROP_TYPE_EMPTY;
        }
        DEVPROP_OPERATOR_EQUALS
        | DEVPROP_OPERATOR_GREATER_THAN
        | DEVPROP_OPERATOR_LESS_THAN
        | DEVPROP_OPERATOR_GREATER_THAN_EQUALS
        | DEVPROP_OPERATOR_LESS_THAN_EQUALS => {
            let prop = unsafe { bsearch_devproperty(&cmp_prop.comp_key, props, props_len) };
            if !prop.is_null()
                && unsafe { (*prop).prop_type } == cmp_prop.prop_type
                && unsafe { (*prop).buffer_size } == cmp_prop.buffer_size
            {
                let a = unsafe { (*prop).buffer as *const u8 };
                let b = cmp_prop.buffer as *const u8;
                let size = unsafe { (*prop).buffer_size as usize };
                if unsafe { (*prop).prop_type } == DEVPROP_TYPE_GUID {
                    if eval == DEVPROP_OPERATOR_EQUALS {
                        ret = unsafe { mem_cmp(a, b, size) == 0 };
                    } else {
                        return false;
                    }
                } else if let Some(ord) =
                    unsafe { compare_devprop_order((*prop).prop_type, a, b, size, ignore_case) }
                {
                    ret = match eval {
                        DEVPROP_OPERATOR_EQUALS => ord == CmpOrdering::Equal,
                        DEVPROP_OPERATOR_GREATER_THAN => ord == CmpOrdering::Greater,
                        DEVPROP_OPERATOR_LESS_THAN => ord == CmpOrdering::Less,
                        DEVPROP_OPERATOR_GREATER_THAN_EQUALS => ord != CmpOrdering::Less,
                        DEVPROP_OPERATOR_LESS_THAN_EQUALS => ord != CmpOrdering::Greater,
                        _ => false,
                    };
                }
            }
        }
        _ => return false,
    }

    if (op & DEVPROP_OPERATOR_MODIFIER_NOT) != 0 {
        ret = !ret;
    }
    ret
}

unsafe fn devprop_filter_matches_properties(
    props: *const DevProperty,
    props_len: usize,
    op_outer_logical: u32,
    filters: *const DevPropFilterExpression,
    end: *const DevPropFilterExpression,
) -> bool {
    let mut ret = true;
    let mut cur = filters;
    while cur < end {
        let op = unsafe { (*cur).operator };
        if op == DEVPROP_OPERATOR_NONE {
            ret = false;
        } else if (op & (DEVPROP_OPERATOR_MASK_LIST | DEVPROP_OPERATOR_MASK_ARRAY)) != 0 {
            ret = false;
        } else if (op & DEVPROP_OPERATOR_MASK_LOGICAL) != 0 {
            let closing = unsafe { find_closing_filter(cur, end) };
            if closing.is_null() {
                ret = false;
                break;
            }
            ret = unsafe {
                devprop_filter_matches_properties(
                    props,
                    props_len,
                    op & DEVPROP_OPERATOR_MASK_LOGICAL,
                    cur.add(1),
                    closing,
                )
            };
            cur = closing;
        } else if (op & DEVPROP_OPERATOR_MASK_EVAL) != 0 {
            ret = unsafe { devprop_filter_eval_compare(props, props_len, cur) };
        }

        match op_outer_logical {
            DEVPROP_OPERATOR_NOT_OPEN | DEVPROP_OPERATOR_AND_OPEN => {
                if !ret {
                    break;
                }
            }
            DEVPROP_OPERATOR_OR_OPEN => {
                if ret {
                    break;
                }
            }
            _ => break,
        }
        cur = unsafe { cur.add(1) };
    }
    if op_outer_logical == DEVPROP_OPERATOR_NOT_OPEN {
        ret = !ret;
    }
    ret
}

unsafe fn free_cloned_filters(filters: *mut DevPropFilterExpression, len: u32) {
    if filters.is_null() {
        return;
    }
    let mut i = 0u32;
    while i < len {
        unsafe {
            let f = &*filters.add(i as usize);
            heap_free(f.property.buffer);
            heap_free(f.property.comp_key.locale_name as *mut c_void);
        }
        i += 1;
    }
    unsafe { heap_free(filters as *mut c_void) };
}

unsafe fn clone_filters(
    src: *const DevPropFilterExpression,
    len: u32,
) -> Result<*mut DevPropFilterExpression, u32> {
    if len == 0 || src.is_null() {
        return Ok(ptr::null_mut());
    }
    let Some(bytes) = (len as usize).checked_mul(size_of::<DevPropFilterExpression>()) else {
        return Err(ERROR_OUTOFMEMORY);
    };
    let dst = unsafe { heap_alloc_zero(bytes) } as *mut DevPropFilterExpression;
    if dst.is_null() {
        return Err(ERROR_OUTOFMEMORY);
    }
    let mut i = 0u32;
    while i < len {
        unsafe {
            let s = &*src.add(i as usize);
            let d = &mut *dst.add(i as usize);
            d.operator = s.operator;
            d.property = s.property;
            d.property.buffer = ptr::null_mut();
            d.property.comp_key.locale_name = ptr::null();
            if !s.property.buffer.is_null() && s.property.buffer_size != 0 {
                let buf = heap_alloc_zero(s.property.buffer_size as usize) as *mut c_void;
                if buf.is_null() {
                    free_cloned_filters(dst, i + 1);
                    return Err(ERROR_OUTOFMEMORY);
                }
                ptr::copy_nonoverlapping(
                    s.property.buffer as *const u8,
                    buf as *mut u8,
                    s.property.buffer_size as usize,
                );
                d.property.buffer = buf;
            }
            if !s.property.comp_key.locale_name.is_null() {
                let loc = wcsdup(s.property.comp_key.locale_name);
                if loc.is_null() {
                    free_cloned_filters(dst, i + 1);
                    return Err(ERROR_OUTOFMEMORY);
                }
                d.property.comp_key.locale_name = loc;
            }
        }
        i += 1;
    }
    Ok(dst)
}

unsafe fn copy_device_interface_property(
    hkey: *mut c_void,
    iface: *const DeviceInterface,
    property: *mut DevProperty,
) -> u32 {
    let mut prop = Property::zero();
    unsafe {
        let _ = init_property(
            &mut prop,
            &(*property).comp_key.key,
            &mut (*property).prop_type,
            (*property).buffer,
            &mut (*property).buffer_size,
            true,
        );
        let err = query_device_interface_property(hkey, iface, &mut prop);
        if err == ERROR_SUCCESS || err != ERROR_MORE_DATA {
            return ERROR_SUCCESS;
        }
        let buf = heap_alloc_zero((*property).buffer_size as usize) as *mut c_void;
        if buf.is_null() {
            return E_OUTOFMEMORY as u32;
        }
        prop.buffer = buf;
        let err2 = query_device_interface_property(hkey, iface, &mut prop);
        if err2 != ERROR_SUCCESS {
            heap_free(buf);
        } else {
            (*property).buffer = buf;
        }
        err2
    }
}

unsafe fn copy_device_interface_properties(
    hkey: *mut c_void,
    iface: *const DeviceInterface,
    keys: *const DevPropCompKey,
    keys_len: u32,
    properties: *mut DevProperty,
    props_len: *mut u32,
) -> u32 {
    let mut err = ERROR_SUCCESS;
    let mut count = 0u32;
    while err == ERROR_SUCCESS && count < keys_len {
        unsafe {
            let p = properties.add(count as usize);
            (*p).comp_key = *keys.add(count as usize);
            err = copy_device_interface_property(hkey, iface, p);
        }
        count += 1;
    }
    unsafe { *props_len = count };
    err
}

unsafe fn get_property_compare_keys(
    keys: *const DevPropKey,
    keys_len: u32,
    comp_keys: *mut *const DevPropCompKey,
    comp_keys_len: *mut u32,
) -> u32 {
    unsafe { *comp_keys_len = keys_len };
    if keys_len == 0 {
        return ERROR_SUCCESS;
    }
    let Some(bytes) = (keys_len as usize).checked_mul(size_of::<DevPropCompKey>()) else {
        return ERROR_OUTOFMEMORY;
    };
    let out = unsafe { heap_alloc_zero(bytes) } as *mut DevPropCompKey;
    if out.is_null() {
        return ERROR_OUTOFMEMORY;
    }
    let mut i = 0u32;
    while i < keys_len {
        unsafe { (*out.add(i as usize)).key = *keys.add(i as usize) };
        i += 1;
    }
    unsafe { *comp_keys = out };
    ERROR_SUCCESS
}

unsafe fn copy_device_interface_property_keys(
    hkey: *mut c_void,
    iface: *const DeviceInterface,
    comp_keys: *mut *const DevPropCompKey,
    comp_keys_len: *mut u32,
) -> u32 {
    let mut keys: *mut DevPropKey = ptr::null_mut();
    loop {
        let err = unsafe { copy_device_interface_property_keys_raw(hkey, iface, keys, comp_keys_len) };
        if err == ERROR_SUCCESS {
            break;
        }
        if err != ERROR_MORE_DATA {
            unsafe { heap_free(keys as *mut c_void) };
            return err;
        }
        let Some(bytes) = (unsafe { (*comp_keys_len as usize).checked_mul(size_of::<DevPropKey>()) })
        else {
            unsafe { heap_free(keys as *mut c_void) };
            return ERROR_OUTOFMEMORY;
        };
        let tmp = unsafe { heap_realloc_zero(keys as *mut c_void, bytes) } as *mut DevPropKey;
        if tmp.is_null() {
            unsafe { heap_free(keys as *mut c_void) };
            return ERROR_OUTOFMEMORY;
        }
        keys = tmp;
    }
    let err = unsafe { get_property_compare_keys(keys, *comp_keys_len, comp_keys, comp_keys_len) };
    unsafe { heap_free(keys as *mut c_void) };
    err
}

unsafe fn select_properties(
    keys: *const DevPropCompKey,
    keys_len: u32,
    props: *mut *mut DevProperty,
    props_len: *mut u32,
) {
    let base = unsafe { *props };
    let total = unsafe { *props_len } as usize;
    let mut sel = 0usize;
    let mut i = 0u32;
    while i < keys_len {
        let k = unsafe { keys.add(i as usize) };
        let mut j = sel;
        while j < total {
            if unsafe { is_equal_devprop_comp_key(&(*base.add(j)).comp_key, k) } {
                unsafe {
                    let tmp = *base.add(sel);
                    *base.add(sel) = *base.add(j);
                    *base.add(j) = tmp;
                }
                sel += 1;
                break;
            }
            j += 1;
        }
        i += 1;
    }
    unsafe { *props_len = sel as u32 };
    let mut j = sel;
    while j < total {
        unsafe { heap_free((*base.add(j)).buffer) };
        j += 1;
    }
    if sel == 0 {
        unsafe {
            heap_free(base as *mut c_void);
            *props = ptr::null_mut();
        }
    }
}

type EnumDeviceObjectCb =
    unsafe fn(u32, *const u16, *mut u32, *mut *mut DevProperty, *mut c_void) -> u32;

struct EnumDevObjectParams {
    obj_type: u32,
    props: *const DevPropCompKey,
    props_len: u32,
    all_props: bool,
    filters: *const DevPropFilterExpression,
    filters_end: *const DevPropFilterExpression,
    callback: EnumDeviceObjectCb,
    context: *mut c_void,
}

unsafe fn enum_dev_objects_device_interface(
    hkey: *mut c_void,
    object: *const c_void,
    name: *const u16,
    _name_len: u32,
    context: *mut c_void,
) -> u32 {
    let params = unsafe { &*(context as *const EnumDevObjectParams) };
    let iface = object as *const DeviceInterface;
    let mut keys = params.props;
    let mut keys_len = params.props_len;
    let mut properties: *mut DevProperty = ptr::null_mut();
    let mut properties_len = 0u32;
    let mut err = ERROR_SUCCESS;

    if params.all_props || !params.filters.is_null() {
        err = unsafe { copy_device_interface_property_keys(hkey, iface, &mut keys, &mut keys_len) };
    }
    if err == ERROR_SUCCESS && keys_len != 0 {
        let Some(bytes) = (keys_len as usize).checked_mul(size_of::<DevProperty>()) else {
            if params.all_props || !params.filters.is_null() {
                unsafe { heap_free(keys as *mut c_void) };
            }
            return ERROR_OUTOFMEMORY;
        };
        properties = unsafe { heap_alloc_zero(bytes) } as *mut DevProperty;
        if properties.is_null() {
            err = ERROR_OUTOFMEMORY;
        } else {
            err = unsafe {
                copy_device_interface_properties(
                    hkey,
                    iface,
                    keys,
                    keys_len,
                    properties,
                    &mut properties_len,
                )
            };
        }
    }

    if err == ERROR_SUCCESS {
        if !params.filters.is_null() {
            unsafe { sort_devproperties(properties, properties_len as usize) };
        }
        let matches = unsafe {
            devprop_filter_matches_properties(
                properties,
                properties_len as usize,
                DEVPROP_OPERATOR_AND_OPEN,
                params.filters,
                params.filters_end,
            )
        };
        if !params.all_props {
            unsafe {
                select_properties(params.props, params.props_len, &mut properties, &mut properties_len);
            }
        }
        if matches {
            err = unsafe {
                (params.callback)(
                    params.obj_type,
                    name,
                    &mut properties_len,
                    &mut properties,
                    params.context,
                )
            };
        }
    }

    unsafe { DevFreeObjectProperties(properties_len, properties) };
    if params.all_props || !params.filters.is_null() {
        unsafe { heap_free(keys as *mut c_void) };
    }
    err
}

unsafe fn enum_dev_objects(
    obj_type: u32,
    props: *const DevPropCompKey,
    props_len: u32,
    all_props: bool,
    filters: *const DevPropFilterExpression,
    filters_end: *const DevPropFilterExpression,
    callback: EnumDeviceObjectCb,
    context: *mut c_void,
) -> u32 {
    let mut params = EnumDevObjectParams {
        obj_type,
        props,
        props_len,
        all_props,
        filters,
        filters_end,
        callback,
        context,
    };
    match obj_type {
        DEV_OBJECT_TYPE_DEVICE_INTERFACE | DEV_OBJECT_TYPE_DEVICE_INTERFACE_DISPLAY => unsafe {
            enum_device_interfaces(
                true,
                enum_dev_objects_device_interface,
                &mut params as *mut EnumDevObjectParams as *mut c_void,
            )
        },
        _ => ERROR_SUCCESS,
    }
}

struct ObjectsList {
    objects: *mut DevObject,
    len: u32,
}

unsafe fn dev_objects_append(
    obj_type: u32,
    id: *const u16,
    props_len: *mut u32,
    props: *mut *mut DevProperty,
    context: *mut c_void,
) -> u32 {
    let list = unsafe { &mut *(context as *mut ObjectsList) };
    let new_len = list.len.saturating_add(1);
    let Some(bytes) = (new_len as usize).checked_mul(size_of::<DevObject>()) else {
        return ERROR_OUTOFMEMORY;
    };
    let tmp = unsafe { heap_realloc_zero(list.objects as *mut c_void, bytes) } as *mut DevObject;
    if tmp.is_null() {
        return ERROR_OUTOFMEMORY;
    }
    list.objects = tmp;
    let obj = unsafe { &mut *list.objects.add(list.len as usize) };
    let id_dup = unsafe { wcsdup(id) };
    if id_dup.is_null() {
        return ERROR_OUTOFMEMORY;
    }
    obj.psz_object_id = id_dup;
    obj.object_type = obj_type;
    unsafe {
        obj.c_property_count = *props_len;
        obj.p_properties = *props;
        *props_len = 0;
        *props = ptr::null_mut();
    }
    list.len = new_len;
    ERROR_SUCCESS
}

/// # Safety
/// Pointer arguments must match the Windows `DevGetObjects` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DevGetObjects(
    obj_type: u32,
    flags: u32,
    props_len: u32,
    props: *const DevPropCompKey,
    filters_len: u32,
    filters: *const DevPropFilterExpression,
    objs_len: *mut u32,
    objs: *mut *const DevObject,
) -> i32 {
    unsafe {
        DevGetObjectsEx(
            obj_type,
            flags,
            props_len,
            props,
            filters_len,
            filters,
            0,
            ptr::null(),
            objs_len,
            objs,
        )
    }
}

/// # Safety
/// Pointer arguments must match the Windows `DevGetObjectsEx` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DevGetObjectsEx(
    obj_type: u32,
    flags: u32,
    props_len: u32,
    props: *const DevPropCompKey,
    filters_len: u32,
    filters: *const DevPropFilterExpression,
    params_len: u32,
    params: *const DevQueryParameter,
    objs_len: *mut u32,
    objs: *mut *const DevObject,
) -> i32 {
    let valid_flags = DEV_QUERY_FLAG_ALL_PROPERTIES | DEV_QUERY_FLAG_LOCALIZE;
    if objs_len.is_null()
        || objs.is_null()
        || ((props_len != 0) != !props.is_null())
        || ((filters_len != 0) != !filters.is_null())
        || ((params_len != 0) != !params.is_null())
        || (flags & !valid_flags) != 0
        || (props_len != 0 && (flags & DEV_QUERY_FLAG_ALL_PROPERTIES) != 0)
        || (!filters.is_null()
            && unsafe { !devprop_filters_validate(filters, filters.add(filters_len as usize)) })
    {
        return E_INVALIDARG;
    }

    unsafe {
        *objs = ptr::null();
        *objs_len = 0;
    }
    let mut list = ObjectsList {
        objects: ptr::null_mut(),
        len: 0,
    };
    let filters_end = if filters.is_null() {
        ptr::null()
    } else {
        unsafe { filters.add(filters_len as usize) }
    };
    let err = unsafe {
        enum_dev_objects(
            obj_type,
            props,
            props_len,
            (flags & DEV_QUERY_FLAG_ALL_PROPERTIES) != 0,
            filters,
            filters_end,
            dev_objects_append,
            &mut list as *mut ObjectsList as *mut c_void,
        )
    };
    if err != ERROR_SUCCESS {
        unsafe { DevFreeObjects(list.len, list.objects) };
        return hresult_from_win32(err);
    }
    unsafe {
        *objs = list.objects;
        *objs_len = list.len;
    }
    S_OK
}

/// # Safety
/// `objs` must be null or allocated by `DevGetObjects*`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DevFreeObjects(objs_len: u32, objs: *const DevObject) {
    if objs.is_null() {
        return;
    }
    let mut i = 0u32;
    while i < objs_len {
        unsafe {
            let o = &*objs.add(i as usize);
            DevFreeObjectProperties(o.c_property_count, o.p_properties);
            heap_free(o.psz_object_id as *mut c_void);
        }
        i += 1;
    }
    unsafe { heap_free(objs as *mut c_void) };
}

// --- Async DevObject query ---

struct PathSet {
    items: *mut *mut u16,
    len: usize,
    cap: usize,
}

impl PathSet {
    unsafe fn get(&self, path: *const u16) -> *mut u16 {
        let mut i = 0usize;
        while i < self.len {
            let cur = unsafe { *self.items.add(i) };
            if unsafe { wcsicmp_ascii(cur, path) } == 0 {
                return cur;
            }
            i += 1;
        }
        ptr::null_mut()
    }

    unsafe fn insert(&mut self, path: *const u16) -> Result<*mut u16, u32> {
        let existing = unsafe { self.get(path) };
        if !existing.is_null() {
            return Ok(existing);
        }
        if self.len == self.cap {
            let new_cap = if self.cap == 0 { 16 } else { self.cap.saturating_mul(2) };
            let Some(bytes) = new_cap.checked_mul(size_of::<*mut u16>()) else {
                return Err(ERROR_OUTOFMEMORY);
            };
            let tmp = unsafe { heap_realloc_zero(self.items as *mut c_void, bytes) } as *mut *mut u16;
            if tmp.is_null() {
                return Err(ERROR_OUTOFMEMORY);
            }
            self.items = tmp;
            self.cap = new_cap;
        }
        let dup = unsafe { wcsdup(path) };
        if dup.is_null() {
            return Err(ERROR_OUTOFMEMORY);
        }
        unsafe { *self.items.add(self.len) = dup };
        self.len += 1;
        Ok(dup)
    }

    unsafe fn destroy(&mut self) {
        let mut i = 0usize;
        while i < self.len {
            unsafe { heap_free(*self.items.add(i) as *mut c_void) };
            i += 1;
        }
        unsafe { heap_free(self.items as *mut c_void) };
        self.items = ptr::null_mut();
        self.len = 0;
        self.cap = 0;
    }
}

struct DeviceQueryContext {
    ref_count: AtomicI32,
    worker_tid: AtomicU32,
    obj_type: u32,
    flags: u32,
    prop_keys_len: u32,
    prop_keys: *mut DevPropCompKey,
    filters_len: u32,
    filters: *mut DevPropFilterExpression,

    lock: SpinLock,
    callback: DevQueryResultCallback,
    user_data: *mut c_void,
    state: u32,
    closed: *mut c_void,
    known_ifaces: PathSet,
    notify: *mut c_void,
}

#[inline]
unsafe fn query_addref(ctx: *mut DeviceQueryContext) {
    unsafe { (*ctx).ref_count.fetch_add(1, Ordering::Relaxed) };
}

unsafe fn query_release(ctx: *mut DeviceQueryContext) {
    if unsafe { (*ctx).ref_count.fetch_sub(1, Ordering::AcqRel) } == 1 {
        unsafe {
            heap_free((*ctx).prop_keys as *mut c_void);
            free_cloned_filters((*ctx).filters, (*ctx).filters_len);
            if !(*ctx).closed.is_null() {
                let _ = CloseHandle((*ctx).closed);
            }
            (*ctx).known_ifaces.destroy();
            heap_free(ctx as *mut c_void);
        }
    }
}

unsafe fn query_notify_state_change(ctx: *mut DeviceQueryContext, state: u32) {
    let action_data = DevQueryResultActionData {
        action: DEV_QUERY_RESULT_STATE_CHANGE,
        data: crate::DevQueryResultData { state },
    };
    unsafe { ((*ctx).callback)(ctx as *mut c_void, (*ctx).user_data, &action_data) };
}

extern "system" fn query_notify_enum_completed_async(_inst: *mut c_void, data: *mut c_void) {
    let ctx = data as *mut DeviceQueryContext;
    unsafe {
        query_notify_state_change(ctx, DEV_QUERY_STATE_ENUM_COMPLETED);
        query_release(ctx);
    }
}

extern "system" fn query_notify_closed_async(_inst: *mut c_void, data: *mut c_void) {
    let ctx = data as *mut DeviceQueryContext;
    unsafe {
        query_notify_state_change(ctx, DEV_QUERY_STATE_CLOSED);
        query_release(ctx);
    }
}

extern "system" fn query_notify_aborted_async(_inst: *mut c_void, data: *mut c_void) {
    let ctx = data as *mut DeviceQueryContext;
    unsafe {
        query_notify_state_change(ctx, DEV_QUERY_STATE_ABORTED);
        query_release(ctx);
    }
}

struct DevQueryNotifyData {
    action_data: DevQueryResultActionData,
    ctx: *mut DeviceQueryContext,
}

extern "system" fn query_notify_dev_async(_inst: *mut c_void, notify_data: *mut c_void) {
    let data = notify_data as *mut DevQueryNotifyData;
    unsafe {
        let ctx = (*data).ctx;
        ((*ctx).callback)(ctx as *mut c_void, (*ctx).user_data, &(*data).action_data);
        if (*data).action_data.action != DEV_QUERY_RESULT_STATE_CHANGE {
            let dev_obj = (*data).action_data.data.device_object;
            DevFreeObjectProperties(dev_obj.c_property_count, dev_obj.p_properties);
        }
        query_release(ctx);
        heap_free(data as *mut c_void);
    }
}

unsafe fn submit_state_async(
    ctx: *mut DeviceQueryContext,
    cb: extern "system" fn(*mut c_void, *mut c_void),
) {
    unsafe {
        query_addref(ctx);
        if TrySubmitThreadpoolCallback(cb, ctx as *mut c_void, ptr::null_mut()) == 0 {
            query_release(ctx);
        }
    }
}

unsafe fn query_add_object(
    obj_type: u32,
    id: *const u16,
    props_len: *mut u32,
    props: *mut *mut DevProperty,
    data: *mut c_void,
) -> u32 {
    let ctx = data as *mut DeviceQueryContext;
    let action_data = DevQueryResultActionData {
        action: DEV_QUERY_RESULT_ADD,
        data: crate::DevQueryResultData {
            device_object: DevObject {
                object_type: obj_type,
                psz_object_id: id,
                c_property_count: unsafe { *props_len },
                p_properties: unsafe { *props },
            },
        },
    };
    unsafe { ((*ctx).callback)(ctx as *mut c_void, (*ctx).user_data, &action_data) };

    let mut err = ERROR_SUCCESS;
    let _g = unsafe { (*ctx).lock.lock() };
    if unsafe { (*ctx).state } == DEV_QUERY_STATE_CLOSED {
        err = ERROR_CANCELLED;
    } else if obj_type == DEV_OBJECT_TYPE_DEVICE_INTERFACE
        || obj_type == DEV_OBJECT_TYPE_DEVICE_INTERFACE_DISPLAY
    {
        if let Err(e) = unsafe { (*ctx).known_ifaces.insert(id) } {
            err = e;
        }
    }
    err
}

extern "system" fn query_cm_notify_callback(
    _notify: *mut c_void,
    data: *mut c_void,
    action: u32,
    event: *mut CmNotifyEventData,
    _event_size: u32,
) -> u32 {
    if data.is_null() || event.is_null() {
        return 0;
    }
    if action != CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL
        && action != CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL
    {
        return 0;
    }
    let ctx = data as *mut DeviceQueryContext;
    let iface_path = unsafe { (*event).u.device_interface.symbolic_link.as_ptr() };

    let (obj_type, flags, prop_keys_len, prop_keys, filters_len, filters, existing) = {
        let _g = unsafe { (*ctx).lock.lock() };
        if unsafe { (*ctx).state } == DEV_QUERY_STATE_CLOSED
            || unsafe { (*ctx).state } == DEV_QUERY_STATE_ABORTED
        {
            return 0;
        }
        unsafe {
            (
                (*ctx).obj_type,
                (*ctx).flags,
                (*ctx).prop_keys_len,
                (*ctx).prop_keys,
                (*ctx).filters_len,
                (*ctx).filters,
                !(*ctx).known_ifaces.get(iface_path).is_null(),
            )
        }
    };

    // Perform all heap allocations and registry I/O outside `(*ctx).lock`.
    let notify_data =
        unsafe { heap_alloc_zero(size_of::<DevQueryNotifyData>()) } as *mut DevQueryNotifyData;
    if notify_data.is_null() {
        let should_abort = {
            let _g = unsafe { (*ctx).lock.lock() };
            if unsafe { (*ctx).state } != DEV_QUERY_STATE_CLOSED {
                unsafe { (*ctx).state = DEV_QUERY_STATE_ABORTED };
                true
            } else {
                false
            }
        };
        if should_abort {
            unsafe { submit_state_async(ctx, query_notify_aborted_async) };
        }
        return 0;
    }

    let mut fetched_props: *const DevProperty = ptr::null();
    let mut fetched_count = 0u32;
    let is_update = existing;
    if is_update {
        let enabled: i8 = if action == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL {
            DEVPROP_TRUE
        } else {
            DEVPROP_FALSE
        };
        let prop = unsafe { heap_alloc_zero(size_of::<DevProperty>()) } as *mut DevProperty;
        let buf = unsafe { heap_alloc_zero(size_of::<i8>()) } as *mut i8;
        if prop.is_null() || buf.is_null() {
            unsafe {
                heap_free(buf as *mut c_void);
                heap_free(prop as *mut c_void);
                heap_free(notify_data as *mut c_void);
            }
            let _g = unsafe { (*ctx).lock.lock() };
            if unsafe { (*ctx).state } != DEV_QUERY_STATE_CLOSED {
                unsafe { (*ctx).state = DEV_QUERY_STATE_ABORTED };
                unsafe { submit_state_async(ctx, query_notify_aborted_async) };
            }
            return 0;
        }
        unsafe {
            *buf = enabled;
            (*prop).comp_key.key = DEVPKEY_DeviceInterface_Enabled;
            (*prop).prop_type = DEVPROP_TYPE_BOOLEAN;
            (*prop).buffer_size = size_of::<i8>() as u32;
            (*prop).buffer = buf as *mut c_void;
        }
        fetched_props = prop;
        fetched_count = 1;
    } else {
        let prop_flags = flags & (DEV_QUERY_FLAG_ALL_PROPERTIES | DEV_QUERY_FLAG_LOCALIZE);
        let hr = unsafe {
            if filters_len != 0 {
                DevGetObjectProperties(
                    obj_type,
                    iface_path,
                    DEV_QUERY_FLAG_ALL_PROPERTIES | (flags & DEV_QUERY_FLAG_LOCALIZE),
                    0,
                    ptr::null(),
                    &mut fetched_count,
                    &mut fetched_props,
                )
            } else {
                DevGetObjectProperties(
                    obj_type,
                    iface_path,
                    prop_flags,
                    prop_keys_len,
                    prop_keys,
                    &mut fetched_count,
                    &mut fetched_props,
                )
            }
        };
        if hr < 0 {
            unsafe { heap_free(notify_data as *mut c_void) };
            let _g = unsafe { (*ctx).lock.lock() };
            if unsafe { (*ctx).state } != DEV_QUERY_STATE_CLOSED {
                unsafe { (*ctx).state = DEV_QUERY_STATE_ABORTED };
                unsafe { submit_state_async(ctx, query_notify_aborted_async) };
            }
            return 0;
        }
        if filters_len != 0 {
            unsafe {
                sort_devproperties(fetched_props as *mut DevProperty, fetched_count as usize);
                let matches = devprop_filter_matches_properties(
                    fetched_props,
                    fetched_count as usize,
                    DEVPROP_OPERATOR_AND_OPEN,
                    filters,
                    filters.add(filters_len as usize),
                );
                if !matches {
                    DevFreeObjectProperties(fetched_count, fetched_props);
                    heap_free(notify_data as *mut c_void);
                    return 0;
                }
                if (flags & DEV_QUERY_FLAG_ALL_PROPERTIES) == 0 {
                    let mut p = fetched_props as *mut DevProperty;
                    select_properties(prop_keys, prop_keys_len, &mut p, &mut fetched_count);
                    fetched_props = p;
                }
            }
        }
    }

    let mut aborted = false;
    {
        let _g = unsafe { (*ctx).lock.lock() };
        if unsafe { (*ctx).state } == DEV_QUERY_STATE_CLOSED
            || unsafe { (*ctx).state } == DEV_QUERY_STATE_ABORTED
        {
            unsafe {
                DevFreeObjectProperties(fetched_count, fetched_props);
                heap_free(notify_data as *mut c_void);
            }
            return 0;
        }
        match unsafe { (*ctx).known_ifaces.insert(iface_path) } {
            Ok(path_ptr) => unsafe {
                (*notify_data).ctx = ctx;
                (*notify_data).action_data.action = if is_update {
                    DEV_QUERY_RESULT_UPDATE
                } else {
                    DEV_QUERY_RESULT_ADD
                };
                (*notify_data).action_data.data.device_object = DevObject {
                    object_type: obj_type,
                    psz_object_id: path_ptr,
                    c_property_count: fetched_count,
                    p_properties: fetched_props,
                };
                query_addref(ctx);
                if TrySubmitThreadpoolCallback(
                    query_notify_dev_async,
                    notify_data as *mut c_void,
                    ptr::null_mut(),
                ) == 0
                {
                    query_release(ctx);
                    DevFreeObjectProperties(fetched_count, fetched_props);
                    heap_free(notify_data as *mut c_void);
                }
            },
            Err(_) => {
                unsafe {
                    DevFreeObjectProperties(fetched_count, fetched_props);
                    heap_free(notify_data as *mut c_void);
                    (*ctx).state = DEV_QUERY_STATE_ABORTED;
                }
                aborted = true;
            }
        }
    }
    if aborted {
        unsafe { submit_state_async(ctx, query_notify_aborted_async) };
    }
    0
}

extern "system" fn query_enum_objects_async(_inst: *mut c_void, data: *mut c_void) {
    let ctx = data as *mut DeviceQueryContext;
    unsafe { (*ctx).worker_tid.store(GetCurrentThreadId(), Ordering::Release) };

    let filters_end = unsafe {
        if (*ctx).filters.is_null() {
            ptr::null()
        } else {
            (*ctx).filters.add((*ctx).filters_len as usize)
        }
    };
    let mut err = unsafe {
        enum_dev_objects(
            (*ctx).obj_type,
            (*ctx).prop_keys,
            (*ctx).prop_keys_len,
            ((*ctx).flags & DEV_QUERY_FLAG_ALL_PROPERTIES) != 0,
            (*ctx).filters,
            filters_end,
            query_add_object,
            ctx as *mut c_void,
        )
    };

    let mut need_notify_reg = false;
    let mut submit_enum_done = false;
    let mut submit_closed = false;
    let mut submit_aborted = false;
    let mut signal_closed_event: *mut c_void = ptr::null_mut();

    {
        let _g = unsafe { (*ctx).lock.lock() };
        if unsafe { (*ctx).state } == DEV_QUERY_STATE_CLOSED {
            err = ERROR_CANCELLED;
        }
        match err {
            ERROR_SUCCESS => {
                unsafe { (*ctx).state = DEV_QUERY_STATE_ENUM_COMPLETED };
                submit_enum_done = true;
                need_notify_reg = unsafe {
                    ((*ctx).flags & DEV_QUERY_FLAG_UPDATE_RESULTS) != 0
                        && ((*ctx).obj_type == DEV_OBJECT_TYPE_DEVICE_INTERFACE
                            || (*ctx).obj_type == DEV_OBJECT_TYPE_DEVICE_INTERFACE_DISPLAY)
                };
            }
            ERROR_CANCELLED => {
                if unsafe { ((*ctx).flags & DEV_QUERY_FLAG_ASYNC_CLOSE) == 0 } {
                    signal_closed_event = unsafe { (*ctx).closed };
                } else {
                    submit_closed = true;
                }
            }
            _ => {
                unsafe { (*ctx).state = DEV_QUERY_STATE_ABORTED };
                submit_aborted = true;
            }
        }
    }

    if submit_enum_done {
        unsafe { submit_state_async(ctx, query_notify_enum_completed_async) };
    } else if submit_closed {
        unsafe { submit_state_async(ctx, query_notify_closed_async) };
    } else if submit_aborted {
        unsafe { submit_state_async(ctx, query_notify_aborted_async) };
    }

    // Register notification OUTSIDE `(*ctx).lock` with its own dedicated reference.
    if need_notify_reg {
        let mut filter: CmNotifyFilter = unsafe { core::mem::zeroed() };
        filter.cb_size = size_of::<CmNotifyFilter>() as u32;
        filter.flags = CM_NOTIFY_FILTER_FLAG_ALL_INTERFACE_CLASSES;
        filter.filter_type = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
        let mut reg_handle: *mut c_void = ptr::null_mut();
        unsafe { query_addref(ctx) };
        let ret = unsafe {
            CM_Register_Notification(
                &mut filter,
                ctx as *mut c_void,
                Some(query_cm_notify_callback),
                &mut reg_handle,
            )
        };
        if ret != CR_SUCCESS {
            unsafe { query_release(ctx) };
            let should_abort = {
                let _g = unsafe { (*ctx).lock.lock() };
                if unsafe { (*ctx).state } != DEV_QUERY_STATE_CLOSED {
                    unsafe { (*ctx).state = DEV_QUERY_STATE_ABORTED };
                    true
                } else {
                    false
                }
            };
            if should_abort {
                unsafe { submit_state_async(ctx, query_notify_aborted_async) };
            }
        } else {
            let unregister_now = {
                let _g = unsafe { (*ctx).lock.lock() };
                if unsafe { (*ctx).state } == DEV_QUERY_STATE_CLOSED {
                    true
                } else {
                    unsafe { (*ctx).notify = reg_handle };
                    false
                }
            };
            if unregister_now {
                unsafe {
                    let _ = CM_Unregister_Notification(reg_handle);
                    query_release(ctx);
                }
            }
        }
    }

    unsafe { (*ctx).worker_tid.store(0, Ordering::Release) };
    if !signal_closed_event.is_null() {
        unsafe {
            let _ = SetEvent(signal_closed_event);
        }
    }
    // Drop the worker's own reference unconditionally at exit.
    unsafe { query_release(ctx) };
}

/// # Safety
/// Pointer arguments must match the Windows `DevCreateObjectQuery` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DevCreateObjectQuery(
    obj_type: u32,
    flags: u32,
    props_len: u32,
    props: *const DevPropCompKey,
    filters_len: u32,
    filters: *const DevPropFilterExpression,
    callback: Option<DevQueryResultCallback>,
    user_data: *mut c_void,
    devquery: *mut *mut c_void,
) -> i32 {
    unsafe {
        DevCreateObjectQueryEx(
            obj_type,
            flags,
            props_len,
            props,
            filters_len,
            filters,
            0,
            ptr::null(),
            callback,
            user_data,
            devquery,
        )
    }
}

/// # Safety
/// Pointer arguments must match the Windows `DevCreateObjectQueryEx` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DevCreateObjectQueryEx(
    obj_type: u32,
    flags: u32,
    props_len: u32,
    props: *const DevPropCompKey,
    filters_len: u32,
    filters: *const DevPropFilterExpression,
    params_len: u32,
    params: *const DevQueryParameter,
    callback: Option<DevQueryResultCallback>,
    user_data: *mut c_void,
    devquery: *mut *mut c_void,
) -> i32 {
    let valid_flags = DEV_QUERY_FLAG_UPDATE_RESULTS
        | DEV_QUERY_FLAG_ALL_PROPERTIES
        | DEV_QUERY_FLAG_LOCALIZE
        | DEV_QUERY_FLAG_ASYNC_CLOSE;
    let Some(cb) = callback else {
        return E_INVALIDARG;
    };
    if devquery.is_null()
        || ((props_len != 0) != !props.is_null())
        || ((filters_len != 0) != !filters.is_null())
        || ((params_len != 0) != !params.is_null())
        || (flags & !valid_flags) != 0
        || (props_len != 0 && (flags & DEV_QUERY_FLAG_ALL_PROPERTIES) != 0)
        || (!filters.is_null()
            && unsafe { !devprop_filters_validate(filters, filters.add(filters_len as usize)) })
    {
        return E_INVALIDARG;
    }

    let cloned_filters = match unsafe { clone_filters(filters, filters_len) } {
        Ok(f) => f,
        Err(e) => return hresult_from_win32(e),
    };

    let ctx = unsafe { heap_alloc_zero(size_of::<DeviceQueryContext>()) } as *mut DeviceQueryContext;
    if ctx.is_null() {
        unsafe { free_cloned_filters(cloned_filters, filters_len) };
        return E_OUTOFMEMORY;
    }
    unsafe {
        ptr::write(&mut (*ctx).ref_count, AtomicI32::new(1));
        ptr::write(&mut (*ctx).worker_tid, AtomicU32::new(0));
        ptr::write(&mut (*ctx).lock, SpinLock::new());
        (*ctx).filters_len = filters_len;
        (*ctx).filters = cloned_filters;
        if (flags & DEV_QUERY_FLAG_ASYNC_CLOSE) == 0 {
            let ev = CreateEventW(ptr::null_mut(), 0, 0, ptr::null());
            if ev.is_null() || ev == INVALID_HANDLE_VALUE {
                let err = GetLastError();
                free_cloned_filters(cloned_filters, filters_len);
                heap_free(ctx as *mut c_void);
                return hresult_from_win32(err);
            }
            (*ctx).closed = ev;
        }
        (*ctx).prop_keys_len = props_len;
        if props_len != 0 {
            let Some(bytes) = (props_len as usize).checked_mul(size_of::<DevPropCompKey>()) else {
                if !(*ctx).closed.is_null() {
                    let _ = CloseHandle((*ctx).closed);
                }
                free_cloned_filters(cloned_filters, filters_len);
                heap_free(ctx as *mut c_void);
                return E_OUTOFMEMORY;
            };
            let pk = heap_alloc_zero(bytes) as *mut DevPropCompKey;
            if pk.is_null() {
                if !(*ctx).closed.is_null() {
                    let _ = CloseHandle((*ctx).closed);
                }
                free_cloned_filters(cloned_filters, filters_len);
                heap_free(ctx as *mut c_void);
                return E_OUTOFMEMORY;
            }
            let mut i = 0u32;
            while i < props_len {
                (*pk.add(i as usize)).key = (*props.add(i as usize)).key;
                (*pk.add(i as usize)).store = (*props.add(i as usize)).store;
                i += 1;
            }
            (*ctx).prop_keys = pk;
        }
        (*ctx).obj_type = obj_type;
        (*ctx).flags = flags;
        (*ctx).callback = cb;
        (*ctx).user_data = user_data;
        (*ctx).state = DEV_QUERY_STATE_INITIALIZED;

        query_addref(ctx);
        if TrySubmitThreadpoolCallback(query_enum_objects_async, ctx as *mut c_void, ptr::null_mut())
            == 0
        {
            let err = GetLastError();
            query_release(ctx);
            query_release(ctx);
            *devquery = ptr::null_mut();
            return hresult_from_win32(err);
        }
        *devquery = ctx as *mut c_void;
    }
    S_OK
}

/// # Safety
/// `query` must be null or a valid `HDEVQUERY` from `DevCreateObjectQuery*`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DevCloseObjectQuery(query: *mut c_void) {
    if query.is_null() {
        return;
    }
    let ctx = query as *mut DeviceQueryContext;
    let async_close = unsafe { ((*ctx).flags & DEV_QUERY_FLAG_ASYNC_CLOSE) != 0 };
    let (old_state, notify, worker_tid) = {
        let _g = unsafe { (*ctx).lock.lock() };
        let old = unsafe { (*ctx).state };
        unsafe { (*ctx).state = DEV_QUERY_STATE_CLOSED };
        let n = unsafe { (*ctx).notify };
        unsafe { (*ctx).notify = ptr::null_mut() };
        let tid = unsafe { (*ctx).worker_tid.load(Ordering::Acquire) };
        (old, n, tid)
    };

    if !notify.is_null() {
        unsafe {
            let _ = CM_Unregister_Notification(notify);
            query_release(ctx);
        }
    }
    if async_close && old_state == DEV_QUERY_STATE_ENUM_COMPLETED {
        // Submit closed notification AFTER unregistering, transferring caller's ref.
        if unsafe {
            TrySubmitThreadpoolCallback(
                query_notify_closed_async,
                ctx as *mut c_void,
                ptr::null_mut(),
            ) != 0
        } {
            return;
        }
    } else if !async_close
        && old_state == DEV_QUERY_STATE_INITIALIZED
        && unsafe { GetCurrentThreadId() } != worker_tid
    {
        unsafe {
            let _ = WaitForSingleObject((*ctx).closed, INFINITE);
        }
    }
    unsafe { query_release(ctx) };
}

/// # Safety
/// Pointer arguments must match the Windows `DevGetObjectProperties` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DevGetObjectProperties(
    obj_type: u32,
    id: *const u16,
    flags: u32,
    props_len: u32,
    props: *const DevPropCompKey,
    buf_len: *mut u32,
    buf: *mut *const DevProperty,
) -> i32 {
    unsafe {
        DevGetObjectPropertiesEx(
            obj_type,
            id,
            flags,
            props_len,
            props,
            0,
            ptr::null(),
            buf_len,
            buf,
        )
    }
}

/// # Safety
/// Pointer arguments must match the Windows `DevGetObjectPropertiesEx` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DevGetObjectPropertiesEx(
    obj_type: u32,
    id: *const u16,
    flags: u32,
    props_len: u32,
    props: *const DevPropCompKey,
    params_len: u32,
    params: *const DevQueryParameter,
    buf_len: *mut u32,
    buf: *mut *const DevProperty,
) -> i32 {
    let valid_flags = DEV_QUERY_FLAG_ALL_PROPERTIES | DEV_QUERY_FLAG_LOCALIZE;
    let all_props = (flags & DEV_QUERY_FLAG_ALL_PROPERTIES) != 0;

    if (flags & !valid_flags) != 0 {
        return E_INVALIDARG;
    }
    if obj_type == DEV_OBJECT_TYPE_UNKNOWN || obj_type > DEV_OBJECT_TYPE_AEP_PROTOCOL {
        return hresult_from_win32(ERROR_FILE_NOT_FOUND);
    }
    if id.is_null()
        || buf_len.is_null()
        || buf.is_null()
        || ((props_len != 0) != !props.is_null())
        || ((params_len != 0) != !params.is_null())
        || (props_len != 0 && all_props)
    {
        return E_INVALIDARG;
    }

    unsafe {
        *buf = ptr::null();
        *buf_len = 0;
    }

    match obj_type {
        DEV_OBJECT_TYPE_DEVICE_INTERFACE | DEV_OBJECT_TYPE_DEVICE_INTERFACE_DISPLAY => {
            let Some(iface_buf) = HeapBuf::alloc_zero(size_of::<DeviceInterface>()) else {
                return E_OUTOFMEMORY;
            };
            let iface = iface_buf.as_mut_ptr::<DeviceInterface>();
            let err = unsafe { init_device_interface(iface, id) };
            if err != ERROR_SUCCESS {
                return hresult_from_win32(err);
            }
            let mut hkey: *mut c_void = ptr::null_mut();
            let err = unsafe { open_device_interface_key(iface, KEY_READ, true, &mut hkey) };
            if err != ERROR_SUCCESS {
                return hresult_from_win32(err);
            }
            let mut keys = props;
            let mut keys_len = props_len;
            let mut err = ERROR_SUCCESS;
            if all_props {
                err = unsafe { copy_device_interface_property_keys(hkey, iface, &mut keys, &mut keys_len) };
            }
            let mut properties: *mut DevProperty = ptr::null_mut();
            let mut properties_len = 0u32;
            if err == ERROR_SUCCESS && keys_len != 0 {
                let Some(bytes) = (keys_len as usize).checked_mul(size_of::<DevProperty>()) else {
                    if keys != props {
                        unsafe { heap_free(keys as *mut c_void) };
                    }
                    unsafe {
                        let _ = RegCloseKey(hkey);
                    }
                    return hresult_from_win32(ERROR_OUTOFMEMORY);
                };
                properties = unsafe { heap_alloc_zero(bytes) } as *mut DevProperty;
                if properties.is_null() {
                    err = ERROR_OUTOFMEMORY;
                } else {
                    err = unsafe {
                        copy_device_interface_properties(
                            hkey,
                            iface,
                            keys,
                            keys_len,
                            properties,
                            &mut properties_len,
                        )
                    };
                }
            }
            unsafe {
                if keys != props {
                    heap_free(keys as *mut c_void);
                }
                let _ = RegCloseKey(hkey);
            }
            if err != ERROR_SUCCESS {
                unsafe { DevFreeObjectProperties(properties_len, properties) };
                return hresult_from_win32(err);
            }
            unsafe {
                *buf = properties;
                *buf_len = properties_len;
            }
            S_OK
        }
        _ => hresult_from_win32(ERROR_FILE_NOT_FOUND),
    }
}

/// # Safety
/// Pointer arguments must match the Windows `DevFindProperty` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DevFindProperty(
    key: *const DevPropKey,
    store: u32,
    locale: *const u16,
    props_len: u32,
    props: *const DevProperty,
) -> *const DevProperty {
    if key.is_null() || props.is_null() {
        return ptr::null();
    }
    let comp_key = DevPropCompKey {
        key: unsafe { *key },
        store,
        locale_name: locale,
    };
    let mut i = 0u32;
    while i < props_len {
        let p = unsafe { props.add(i as usize) };
        if unsafe { is_equal_devprop_comp_key(&comp_key, &(*p).comp_key) } {
            return p;
        }
        i += 1;
    }
    ptr::null()
}

/// # Safety
/// `props` must be null or allocated by `DevGetObjectProperties*`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DevFreeObjectProperties(len: u32, props: *const DevProperty) {
    if props.is_null() {
        return;
    }
    let mut i = 0u32;
    while i < len {
        unsafe { heap_free((*props.add(i as usize)).buffer) };
        i += 1;
    }
    unsafe { heap_free(props as *mut c_void) };
}
