//! Faithful `#![no_std]` port of Wine's `dlls/hid/hidp.c` & `include/wine/hid.h`.

use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr;

const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;

const HIDP_STATUS_SUCCESS: i32 = 0x0011_0000;
const HIDP_STATUS_NULL: i32 = 0x8011_0001u32 as i32;
const HIDP_STATUS_INVALID_PREPARSED_DATA: i32 = 0xC011_0001u32 as i32;
const HIDP_STATUS_INVALID_REPORT_TYPE: i32 = 0xC011_0002u32 as i32;
const HIDP_STATUS_INVALID_REPORT_LENGTH: i32 = 0xC011_0003u32 as i32;
const HIDP_STATUS_USAGE_NOT_FOUND: i32 = 0xC011_0004u32 as i32;
const HIDP_STATUS_VALUE_OUT_OF_RANGE: i32 = 0xC011_0005u32 as i32;
const HIDP_STATUS_BAD_LOG_PHY_VALUES: i32 = 0xC011_0006u32 as i32;
const HIDP_STATUS_BUFFER_TOO_SMALL: i32 = 0xC011_0007u32 as i32;
const HIDP_STATUS_INCOMPATIBLE_REPORT_ID: i32 = 0xC011_000Au32 as i32;
const HIDP_STATUS_NOT_VALUE_ARRAY: i32 = 0xC011_000Bu32 as i32;
const HIDP_STATUS_IS_VALUE_ARRAY: i32 = 0xC011_000Cu32 as i32;
const HIDP_STATUS_BUTTON_NOT_PRESSED: i32 = 0xC011_000Fu32 as i32;
const HIDP_STATUS_REPORT_DOES_NOT_EXIST: i32 = 0xC011_0010u32 as i32;

const HIDP_INPUT: i32 = 0;
const HIDP_OUTPUT: i32 = 1;
const HIDP_FEATURE: i32 = 2;

const HID_VALUE_CAPS_ARRAY_HAS_MORE: u32 = 0x01;
const HID_VALUE_CAPS_IS_BUTTON: u32 = 0x04;
const HID_VALUE_CAPS_IS_ABSOLUTE: u32 = 0x08;
const HID_VALUE_CAPS_IS_RANGE: u32 = 0x10;
const HID_VALUE_CAPS_IS_STRING_RANGE: u32 = 0x40;
const HID_VALUE_CAPS_IS_DESIGNATOR_RANGE: u32 = 0x80;

const USAGE_MASK: u32 = 0xFFFF;
const USAGE_ANY: u32 = 0x1_0000;

const HIDP_MAGIC: [u8; 8] = *b"HidP KDR";

#[repr(C)]
#[derive(Clone, Copy)]
struct HidCollectionNode {
    usage: u16,
    usage_page: u16,
    parent: u16,
    number_of_children: u16,
    next_sibling: u16,
    first_child: u16,
    collection_type: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HidValueCaps {
    usage_page: u16,
    report_id: u8,
    start_bit: u8,
    bit_size: u16,
    report_count: u16,
    start_byte: u16,
    total_bits: u16,
    bit_field: u32,
    end_byte: u16,
    link_collection: u16,
    link_usage_page: u16,
    link_usage: u16,
    flags: u32,
    padding: [u32; 8],
    usage_min: u16,
    usage_max: u16,
    string_min: u16,
    string_max: u16,
    designator_min: u16,
    designator_max: u16,
    data_index_min: u16,
    data_index_max: u16,
    null_value: u16,
    unknown: u16,
    logical_min: i32,
    logical_max: i32,
    physical_min: i32,
    physical_max: i32,
    units: i32,
    units_exp: i32,
}

#[repr(C)]
struct HidPreparsedData {
    magic: [u8; 8],
    usage: u16,
    usage_page: u16,
    unknown: [u16; 2],
    input_caps_start: u16,
    input_caps_count: u16,
    input_caps_end: u16,
    input_report_byte_length: u16,
    output_caps_start: u16,
    output_caps_count: u16,
    output_caps_end: u16,
    output_report_byte_length: u16,
    feature_caps_start: u16,
    feature_caps_count: u16,
    feature_caps_end: u16,
    feature_report_byte_length: u16,
    caps_size: u16,
    number_link_collection_nodes: u16,
    value_caps: [HidValueCaps; 1],
}

#[repr(C)]
pub struct HidpCaps {
    pub usage: u16,
    pub usage_page: u16,
    pub input_report_byte_length: u16,
    pub output_report_byte_length: u16,
    pub feature_report_byte_length: u16,
    pub reserved: [u16; 17],
    pub number_link_collection_nodes: u16,
    pub number_input_button_caps: u16,
    pub number_input_value_caps: u16,
    pub number_input_data_indices: u16,
    pub number_output_button_caps: u16,
    pub number_output_value_caps: u16,
    pub number_output_data_indices: u16,
    pub number_feature_button_caps: u16,
    pub number_feature_value_caps: u16,
    pub number_feature_data_indices: u16,
}

#[repr(C)]
pub struct HidpButtonCaps {
    pub usage_page: u16,
    pub report_id: u8,
    pub is_alias: u8,
    pub bit_field: u16,
    pub link_collection: u16,
    pub link_usage: u16,
    pub link_usage_page: u16,
    pub is_range: u8,
    pub is_string_range: u8,
    pub is_designator_range: u8,
    pub is_absolute: u8,
    pub reserved: [u32; 10],
    pub usage_min: u16,
    pub usage_max: u16,
    pub string_min: u16,
    pub string_max: u16,
    pub designator_min: u16,
    pub designator_max: u16,
    pub data_index_min: u16,
    pub data_index_max: u16,
}

#[repr(C)]
pub struct HidpValueCaps {
    pub usage_page: u16,
    pub report_id: u8,
    pub is_alias: u8,
    pub bit_field: u16,
    pub link_collection: u16,
    pub link_usage: u16,
    pub link_usage_page: u16,
    pub is_range: u8,
    pub is_string_range: u8,
    pub is_designator_range: u8,
    pub is_absolute: u8,
    pub has_null: u8,
    pub reserved: u8,
    pub bit_size: u16,
    pub report_count: u16,
    pub reserved2: [u16; 5],
    pub units_exp: u32,
    pub units: u32,
    pub logical_min: i32,
    pub logical_max: i32,
    pub physical_min: i32,
    pub physical_max: i32,
    pub usage_min: u16,
    pub usage_max: u16,
    pub string_min: u16,
    pub string_max: u16,
    pub designator_min: u16,
    pub designator_max: u16,
    pub data_index_min: u16,
    pub data_index_max: u16,
}

#[repr(C)]
pub struct UsageAndPage {
    pub usage: u16,
    pub usage_page: u16,
}

#[repr(C)]
pub struct HidpData {
    pub data_index: u16,
    pub reserved: u16,
    pub raw_value: u32,
}

#[repr(C)]
pub struct HidpLinkCollectionNode {
    pub link_usage: u16,
    pub link_usage_page: u16,
    pub parent: u16,
    pub number_of_children: u16,
    pub next_sibling: u16,
    pub first_child: u16,
    pub flags: u32,
    pub user_context: *mut c_void,
}

const _: () = {
    assert!(size_of::<HidCollectionNode>() == 16);
    assert!(size_of::<HidValueCaps>() == 104);
    assert!(offset_of!(HidPreparsedData, value_caps) == 44);
    assert!(size_of::<HidpCaps>() == 64);
    assert!(size_of::<HidpButtonCaps>() == 72);
    assert!(size_of::<HidpValueCaps>() == 72);
    assert!(size_of::<HidpData>() == 8);
    assert!(size_of::<HidpLinkCollectionNode>() == 24);
};

#[inline]
fn magic_ok(p: *const HidPreparsedData) -> bool {
    if p.is_null() {
        return false;
    }
    let b = p as *const u8;
    let mut i = 0usize;
    while i < 8 {
        if unsafe { *b.add(i) != *HIDP_MAGIC.as_ptr().add(i) } {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
fn is_array(caps: &HidValueCaps) -> bool {
    (caps.bit_field & 2) == 0
}

#[inline]
fn has_null(caps: &HidValueCaps) -> bool {
    (caps.bit_field & 0x40) != 0
}

#[inline]
fn mul_div(n: i32, num: i32, den: i32) -> i32 {
    if den == 0 {
        return -1;
    }
    let prod = (n as i64) * (num as i64);
    let d = den as i64;
    let q = if (prod >= 0) == (d >= 0) {
        (prod + (d.abs() / 2) * if prod >= 0 { 1 } else { -1 }) / d
    } else {
        (prod - (d.abs() / 2) * if prod >= 0 { 1 } else { -1 }) / d
    };
    q as i32
}

unsafe fn get_value_caps_range(
    preparsed: *const HidPreparsedData,
    report_type: i32,
    report_len: u32,
) -> Result<(*const HidValueCaps, *const HidValueCaps), i32> {
    if !magic_ok(preparsed) {
        return Err(HIDP_STATUS_INVALID_PREPARSED_DATA);
    }
    unsafe {
        let base = ptr::addr_of!((*preparsed).value_caps) as *const HidValueCaps;
        let (start, count, expected_len) = match report_type {
            HIDP_INPUT => (
                (*preparsed).input_caps_start as usize,
                (*preparsed).input_caps_count as usize,
                (*preparsed).input_report_byte_length as u32,
            ),
            HIDP_OUTPUT => (
                (*preparsed).output_caps_start as usize,
                (*preparsed).output_caps_count as usize,
                (*preparsed).output_report_byte_length as u32,
            ),
            HIDP_FEATURE => (
                (*preparsed).feature_caps_start as usize,
                (*preparsed).feature_caps_count as usize,
                (*preparsed).feature_report_byte_length as u32,
            ),
            _ => return Err(HIDP_STATUS_INVALID_REPORT_TYPE),
        };
        if report_len != 0 && report_len != expected_len {
            return Err(HIDP_STATUS_INVALID_REPORT_LENGTH);
        }
        let caps = base.add(start);
        Ok((caps, caps.add(count)))
    }
}

struct CapsFilter {
    buttons: bool,
    values: bool,
    array: bool,
    usage_page: u32,
    collection: u16,
    usage: u32,
    report_id: u8,
}

#[inline]
fn match_value_caps(caps: &HidValueCaps, filter: &CapsFilter) -> bool {
    if caps.usage_min == 0 && caps.usage_max == 0 {
        return false;
    }
    if filter.buttons && (caps.flags & HID_VALUE_CAPS_IS_BUTTON) == 0 {
        return false;
    }
    if filter.values && (caps.flags & HID_VALUE_CAPS_IS_BUTTON) != 0 {
        return false;
    }
    if filter.usage_page != USAGE_ANY && (filter.usage_page & USAGE_MASK) != caps.usage_page as u32 {
        return false;
    }
    if filter.collection != 0 && filter.collection != caps.link_collection {
        return false;
    }
    if filter.usage == USAGE_ANY {
        return true;
    }
    let u = filter.usage & USAGE_MASK;
    (caps.usage_min as u32) <= u && (caps.usage_max as u32) >= u
}

unsafe fn enum_value_caps<F>(
    preparsed: *const HidPreparsedData,
    report_type: i32,
    report_len: u32,
    filter: &CapsFilter,
    mut cb: F,
    count: &mut u16,
) -> i32
where
    F: FnMut(*const HidValueCaps) -> i32,
{
    let (mut caps, caps_end) = match unsafe { get_value_caps_range(preparsed, report_type, report_len) } {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut incompatible = false;
    let mut remaining = *count as i32;
    let mut status = HIDP_STATUS_SUCCESS;

    while status == HIDP_STATUS_SUCCESS && caps != caps_end {
        let c = unsafe { &*caps };
        let is_range = (c.flags & HID_VALUE_CAPS_IS_RANGE) != 0;
        if match_value_caps(c, filter) {
            if filter.report_id != 0 && c.report_id != filter.report_id {
                incompatible = true;
            } else if filter.array && (is_range || c.report_count <= 1) {
                return HIDP_STATUS_NOT_VALUE_ARRAY;
            } else if remaining > 0 {
                remaining -= 1;
                status = cb(caps);
            } else {
                remaining -= 1;
            }
        }
        caps = unsafe { caps.add(1) };
    }

    if status == HIDP_STATUS_NULL {
        status = HIDP_STATUS_SUCCESS;
    }
    if status != HIDP_STATUS_SUCCESS {
        return status;
    }
    *count = (*count as i32 - remaining) as u16;
    if *count == 0 {
        return if incompatible {
            HIDP_STATUS_INCOMPATIBLE_REPORT_ID
        } else {
            HIDP_STATUS_USAGE_NOT_FOUND
        };
    }
    if remaining < 0 {
        return HIDP_STATUS_BUFFER_TOO_SMALL;
    }
    HIDP_STATUS_SUCCESS
}

unsafe fn copy_bits(mut dst: *mut u8, mut src: *const u8, mut count: i32, shift: i32) {
    let src_shift = if shift < 0 { (-shift & 7) as u32 } else { 0 };
    let dst_shift = if shift > 0 { (shift & 7) as u32 } else { 0 };
    if shift < 0 {
        src = unsafe { src.add((-shift / 8) as usize) };
    }
    if shift > 0 {
        dst = unsafe { dst.add((shift / 8) as usize) };
    }

    if src_shift == 0 && dst_shift == 0 {
        let full = (count / 8) as usize;
        unsafe {
            ptr::copy_nonoverlapping(src, dst, full);
            dst = dst.add(full);
            src = src.add(full);
        }
        count &= 7;
    }
    if count <= 0 {
        return;
    }

    let mut bits: u16 = if dst_shift == 0 {
        0
    } else {
        (unsafe { *dst } as u16) << (8 - dst_shift)
    };
    let mut rem = count + dst_shift as i32;

    while rem > 8 {
        unsafe {
            *dst = (bits >> (8 - dst_shift)) as u8;
            let s16 = ptr::read_unaligned(src as *const u16);
            src = src.add(1);
            bits = s16 >> src_shift;
            *dst |= (bits << dst_shift) as u8;
            dst = dst.add(1);
        }
        rem -= 8;
    }

    bits >>= 8 - dst_shift;
    if rem <= (8 - src_shift as i32) {
        bits |= ((unsafe { *src } >> src_shift) as u16) << dst_shift;
    } else {
        let s16 = unsafe { ptr::read_unaligned(src as *const u16) };
        bits |= (s16 >> src_shift) << dst_shift;
    }
    let mask = (((1u32) << (rem as u32)) - 1) as u8;
    unsafe {
        *dst = ((bits as u8) & mask) | (*dst & !mask);
    }
}

#[inline]
fn sign_extend(value: u32, caps: &HidValueCaps) -> i32 {
    if caps.bit_size == 0 || caps.bit_size > 32 {
        return value as i32;
    }
    let sign = 1u32 << (caps.bit_size - 1);
    if sign <= 1 || caps.logical_min >= 0 {
        return value as i32;
    }
    value.wrapping_sub((value & sign) << 1) as i32
}

unsafe fn array_index_min(mut caps: *const HidValueCaps) -> u32 {
    let start = caps;
    while (unsafe { (*caps).flags } & HID_VALUE_CAPS_ARRAY_HAS_MORE) != 0 {
        caps = unsafe { caps.add(1) };
    }
    (unsafe { caps.offset_from(start) } + 1) as u32
}

/// # Safety
/// `preparsed_data` and `caps` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_GetCaps(
    preparsed_data: *const c_void,
    caps: *mut HidpCaps,
) -> i32 {
    let p = preparsed_data as *const HidPreparsedData;
    if !magic_ok(p) {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    }
    unsafe {
        ptr::write_bytes(caps, 0, 1);
        (*caps).usage = (*p).usage;
        (*caps).usage_page = (*p).usage_page;
        (*caps).input_report_byte_length = (*p).input_report_byte_length;
        (*caps).output_report_byte_length = (*p).output_report_byte_length;
        (*caps).feature_report_byte_length = (*p).feature_report_byte_length;
        (*caps).number_link_collection_nodes = (*p).number_link_collection_nodes;

        let base = ptr::addr_of!((*p).value_caps) as *const HidValueCaps;
        let tally = |start: u16, count: u16, btns: &mut u16, vals: &mut u16, idxs: &mut u16| {
            let mut it = base.add(start as usize);
            let end = it.add(count as usize);
            while it != end {
                let c = &*it;
                if c.usage_min != 0 || c.usage_max != 0 {
                    if (c.flags & HID_VALUE_CAPS_IS_BUTTON) != 0 {
                        *btns += 1;
                    } else {
                        *vals += 1;
                    }
                    if (c.flags & HID_VALUE_CAPS_IS_RANGE) == 0 {
                        *idxs += 1;
                    } else {
                        *idxs += c.data_index_max - c.data_index_min + 1;
                    }
                }
                it = it.add(1);
            }
        };
        tally(
            (*p).input_caps_start,
            (*p).input_caps_count,
            &mut (*caps).number_input_button_caps,
            &mut (*caps).number_input_value_caps,
            &mut (*caps).number_input_data_indices,
        );
        tally(
            (*p).output_caps_start,
            (*p).output_caps_count,
            &mut (*caps).number_output_button_caps,
            &mut (*caps).number_output_value_caps,
            &mut (*caps).number_output_data_indices,
        );
        tally(
            (*p).feature_caps_start,
            (*p).feature_caps_count,
            &mut (*caps).number_feature_button_caps,
            &mut (*caps).number_feature_value_caps,
            &mut (*caps).number_feature_data_indices,
        );
    }
    HIDP_STATUS_SUCCESS
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_GetSpecificButtonCaps` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_GetSpecificButtonCaps(
    report_type: i32,
    usage_page: u16,
    collection: u16,
    usage: u16,
    mut caps: *mut HidpButtonCaps,
    caps_count: *mut u16,
    preparsed_data: *const c_void,
) -> i32 {
    let filter = CapsFilter {
        buttons: true,
        values: false,
        array: false,
        usage_page: (usage_page as u32) | USAGE_ANY,
        collection,
        usage: (usage as u32) | USAGE_ANY,
        report_id: 0,
    };
    unsafe {
        enum_value_caps(
            preparsed_data as *const HidPreparsedData,
            report_type,
            0,
            &filter,
            |src_p| {
                let s = &*src_p;
                let dst = &mut *caps;
                dst.usage_page = s.usage_page;
                dst.report_id = s.report_id;
                dst.link_collection = s.link_collection;
                dst.link_usage_page = s.link_usage_page;
                dst.link_usage = s.link_usage;
                dst.bit_field = s.bit_field as u16;
                dst.is_alias = 0;
                dst.is_absolute = u8::from((s.flags & HID_VALUE_CAPS_IS_ABSOLUTE) != 0);
                dst.is_range = u8::from((s.flags & HID_VALUE_CAPS_IS_RANGE) != 0);
                if dst.is_range == 0 {
                    dst.usage_min = s.usage_min;
                    dst.data_index_min = s.data_index_min;
                } else {
                    dst.usage_min = s.usage_min;
                    dst.usage_max = s.usage_max;
                    dst.data_index_min = s.data_index_min;
                    dst.data_index_max = s.data_index_max;
                }
                dst.is_string_range = u8::from((s.flags & HID_VALUE_CAPS_IS_STRING_RANGE) != 0);
                dst.string_min = s.string_min;
                if dst.is_string_range != 0 {
                    dst.string_max = s.string_max;
                }
                dst.is_designator_range =
                    u8::from((s.flags & HID_VALUE_CAPS_IS_DESIGNATOR_RANGE) != 0);
                dst.designator_min = s.designator_min;
                if dst.is_designator_range != 0 {
                    dst.designator_max = s.designator_max;
                }
                caps = caps.add(1);
                HIDP_STATUS_SUCCESS
            },
            &mut *caps_count,
        )
    }
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_GetButtonCaps` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_GetButtonCaps(
    report_type: i32,
    caps: *mut HidpButtonCaps,
    caps_count: *mut u16,
    preparsed_data: *const c_void,
) -> i32 {
    unsafe { HidP_GetSpecificButtonCaps(report_type, 0, 0, 0, caps, caps_count, preparsed_data) }
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_GetSpecificValueCaps` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_GetSpecificValueCaps(
    report_type: i32,
    usage_page: u16,
    collection: u16,
    usage: u16,
    mut caps: *mut HidpValueCaps,
    caps_count: *mut u16,
    preparsed_data: *const c_void,
) -> i32 {
    let filter = CapsFilter {
        buttons: false,
        values: true,
        array: false,
        usage_page: (usage_page as u32) | USAGE_ANY,
        collection,
        usage: (usage as u32) | USAGE_ANY,
        report_id: 0,
    };
    unsafe {
        enum_value_caps(
            preparsed_data as *const HidPreparsedData,
            report_type,
            0,
            &filter,
            |src_p| {
                let s = &*src_p;
                let dst = &mut *caps;
                dst.usage_page = s.usage_page;
                dst.report_id = s.report_id;
                dst.link_collection = s.link_collection;
                dst.link_usage_page = s.link_usage_page;
                dst.link_usage = s.link_usage;
                dst.bit_field = s.bit_field as u16;
                dst.is_alias = 0;
                dst.is_absolute = u8::from((s.flags & HID_VALUE_CAPS_IS_ABSOLUTE) != 0);
                dst.has_null = u8::from(has_null(s));
                dst.bit_size = s.bit_size;
                dst.units_exp = s.units_exp as u32;
                dst.units = s.units as u32;
                dst.logical_min = s.logical_min;
                dst.logical_max = s.logical_max;
                dst.physical_min = s.physical_min;
                dst.physical_max = s.physical_max;
                dst.is_range = u8::from((s.flags & HID_VALUE_CAPS_IS_RANGE) != 0);
                if dst.is_range == 0 {
                    dst.report_count = s.report_count;
                    dst.usage_min = s.usage_min;
                    dst.data_index_min = s.data_index_min;
                } else {
                    dst.report_count = 1;
                    dst.usage_min = s.usage_min;
                    dst.usage_max = s.usage_max;
                    dst.data_index_min = s.data_index_min;
                    dst.data_index_max = s.data_index_max;
                }
                dst.is_string_range = u8::from((s.flags & HID_VALUE_CAPS_IS_STRING_RANGE) != 0);
                dst.string_min = s.string_min;
                if dst.is_string_range != 0 {
                    dst.string_max = s.string_max;
                }
                dst.is_designator_range =
                    u8::from((s.flags & HID_VALUE_CAPS_IS_DESIGNATOR_RANGE) != 0);
                dst.designator_min = s.designator_min;
                if dst.is_designator_range != 0 {
                    dst.designator_max = s.designator_max;
                }
                caps = caps.add(1);
                HIDP_STATUS_SUCCESS
            },
            &mut *caps_count,
        )
    }
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_GetValueCaps` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_GetValueCaps(
    report_type: i32,
    caps: *mut HidpValueCaps,
    caps_count: *mut u16,
    preparsed_data: *const c_void,
) -> i32 {
    unsafe { HidP_GetSpecificValueCaps(report_type, 0, 0, 0, caps, caps_count, preparsed_data) }
}

unsafe fn get_value_inner(
    caps: *const HidValueCaps,
    array: bool,
    usage: u16,
    value_buf: *mut u8,
    value_len: u16,
    report_buf: *const u8,
) -> i32 {
    let c = unsafe { &*caps };
    let (bit_count, bit_offset) = if array {
        ((c.bit_size as u32) * (c.report_count as u32), 0u32)
    } else {
        (
            c.bit_size as u32,
            ((usage - c.usage_min) as u32) * (c.bit_size as u32),
        )
    };
    if bit_count.div_ceil(8) > value_len as u32 {
        return HIDP_STATUS_BUFFER_TOO_SMALL;
    }
    unsafe {
        ptr::write_bytes(value_buf, 0, value_len as usize);
        let src = report_buf.add(c.start_byte as usize + (bit_offset / 8) as usize);
        copy_bits(
            value_buf,
            src,
            bit_count as i32,
            -(c.start_bit as i32 + (bit_offset % 8) as i32),
        );
    }
    HIDP_STATUS_NULL
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_GetUsageValue` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_GetUsageValue(
    report_type: i32,
    usage_page: u16,
    collection: u16,
    usage: u16,
    value: *mut u32,
    preparsed_data: *const c_void,
    report_buf: *const u8,
    report_len: u32,
) -> i32 {
    if report_len == 0 {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    let filter = CapsFilter {
        buttons: false,
        values: true,
        array: false,
        usage_page: usage_page as u32,
        collection,
        usage: usage as u32,
        report_id: unsafe { *report_buf },
    };
    let mut count: u16 = 1;
    unsafe {
        enum_value_caps(
            preparsed_data as *const HidPreparsedData,
            report_type,
            report_len,
            &filter,
            |caps| get_value_inner(caps, false, usage, value as *mut u8, 4, report_buf),
            &mut count,
        )
    }
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_GetScaledUsageValue` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_GetScaledUsageValue(
    report_type: i32,
    usage_page: u16,
    collection: u16,
    usage: u16,
    value: *mut i32,
    preparsed_data: *const c_void,
    report_buf: *const u8,
    report_len: u32,
) -> i32 {
    unsafe { *value = 0 };
    if report_len == 0 {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    let filter = CapsFilter {
        buttons: false,
        values: true,
        array: false,
        usage_page: usage_page as u32,
        collection,
        usage: usage as u32,
        report_id: unsafe { *report_buf },
    };
    let mut count: u16 = 1;
    unsafe {
        enum_value_caps(
            preparsed_data as *const HidPreparsedData,
            report_type,
            report_len,
            &filter,
            |caps| {
                let mut raw: u32 = 0;
                let st = get_value_inner(
                    caps,
                    false,
                    usage,
                    (&mut raw as *mut u32) as *mut u8,
                    4,
                    report_buf,
                );
                if st != HIDP_STATUS_NULL {
                    return st;
                }
                let c = &*caps;
                let signed = sign_extend(raw, c);
                if c.logical_min > c.logical_max || c.physical_min > c.physical_max {
                    return HIDP_STATUS_BAD_LOG_PHY_VALUES;
                }
                if c.logical_min > signed || c.logical_max < signed {
                    return HIDP_STATUS_VALUE_OUT_OF_RANGE;
                }
                *value = if c.physical_min == 0 && c.physical_max == 0 {
                    signed
                } else {
                    c.physical_min
                        + mul_div(
                            signed - c.logical_min,
                            c.physical_max - c.physical_min,
                            c.logical_max - c.logical_min,
                        )
                };
                HIDP_STATUS_NULL
            },
            &mut count,
        )
    }
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_GetUsageValueArray` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_GetUsageValueArray(
    report_type: i32,
    usage_page: u16,
    collection: u16,
    usage: u16,
    value_buf: *mut u8,
    value_len: u16,
    preparsed_data: *const c_void,
    report_buf: *const u8,
    report_len: u32,
) -> i32 {
    if report_len == 0 {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    let filter = CapsFilter {
        buttons: false,
        values: true,
        array: true,
        usage_page: usage_page as u32,
        collection,
        usage: usage as u32,
        report_id: unsafe { *report_buf },
    };
    let mut count: u16 = 1;
    unsafe {
        enum_value_caps(
            preparsed_data as *const HidPreparsedData,
            report_type,
            report_len,
            &filter,
            |caps| get_value_inner(caps, true, usage, value_buf, value_len, report_buf),
            &mut count,
        )
    }
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_GetUsages` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_GetUsages(
    report_type: i32,
    usage_page: u16,
    collection: u16,
    mut usages: *mut u16,
    usages_len: *mut u32,
    preparsed_data: *const c_void,
    report_buf: *const u8,
    report_len: u32,
) -> i32 {
    if report_len == 0 {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    let base = usages;
    let usages_end = unsafe { usages.add(*usages_len as usize) };
    let filter = CapsFilter {
        buttons: true,
        values: false,
        array: false,
        usage_page: usage_page as u32,
        collection,
        usage: USAGE_ANY,
        report_id: unsafe { *report_buf },
    };
    let mut limit: u16 = u16::MAX;
    let status = unsafe {
        enum_value_caps(
            preparsed_data as *const HidPreparsedData,
            report_type,
            report_len,
            &filter,
            |caps| {
                let c = &*caps;
                let rbuf = report_buf.add(c.start_byte as usize);
                if is_array(c) {
                    let idx_min = array_index_min(caps);
                    let idx_max = idx_min + (c.usage_max - c.usage_min) as u32;
                    let mut bit = c.start_bit as u32;
                    let last = bit + (c.report_count as u32) * (c.bit_size as u32) - 1;
                    while bit <= last {
                        let idx = *rbuf.add((bit / 8) as usize) as u32;
                        if idx != 0 && idx >= idx_min && idx <= idx_max {
                            if usages < usages_end {
                                *usages = c.usage_min + (idx - idx_min) as u16;
                            }
                            usages = usages.add(1);
                        }
                        bit += 8;
                    }
                } else {
                    let mut bit = c.start_bit as u32;
                    let last = bit + (c.usage_max - c.usage_min) as u32;
                    while bit <= last {
                        if (*rbuf.add((bit / 8) as usize) & (1u8 << (bit % 8))) != 0 {
                            if usages < usages_end {
                                *usages = c.usage_min + (bit - c.start_bit as u32) as u16;
                            }
                            usages = usages.add(1);
                        }
                        bit += 1;
                    }
                }
                HIDP_STATUS_SUCCESS
            },
            &mut limit,
        )
    };
    unsafe { *usages_len = usages.offset_from(base) as u32 };
    if status != HIDP_STATUS_SUCCESS {
        return status;
    }
    if usages > usages_end {
        return HIDP_STATUS_BUFFER_TOO_SMALL;
    }
    HIDP_STATUS_SUCCESS
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_GetUsagesEx` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_GetUsagesEx(
    report_type: i32,
    collection: u16,
    mut usages: *mut UsageAndPage,
    usages_len: *mut u32,
    preparsed_data: *const c_void,
    report_buf: *const u8,
    report_len: u32,
) -> i32 {
    if report_len == 0 {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    let base = usages;
    let usages_end = unsafe { usages.add(*usages_len as usize) };
    let filter = CapsFilter {
        buttons: true,
        values: false,
        array: false,
        usage_page: USAGE_ANY,
        collection,
        usage: USAGE_ANY,
        report_id: unsafe { *report_buf },
    };
    let mut limit: u16 = u16::MAX;
    let status = unsafe {
        enum_value_caps(
            preparsed_data as *const HidPreparsedData,
            report_type,
            report_len,
            &filter,
            |caps| {
                let c = &*caps;
                let rbuf = report_buf.add(c.start_byte as usize);
                if is_array(c) {
                    let idx_min = array_index_min(caps);
                    let idx_max = idx_min + (c.usage_max - c.usage_min) as u32;
                    let mut bit = c.start_bit as u32;
                    let last = bit + (c.report_count as u32) * (c.bit_size as u32) - 1;
                    while bit <= last {
                        let idx = *rbuf.add((bit / 8) as usize) as u32;
                        if idx != 0 && idx >= idx_min && idx <= idx_max {
                            if usages < usages_end {
                                (*usages).usage_page = c.usage_page;
                                (*usages).usage = c.usage_min + (idx - idx_min) as u16;
                            }
                            usages = usages.add(1);
                        }
                        bit += 8;
                    }
                } else {
                    let mut bit = c.start_bit as u32;
                    let last = bit + (c.usage_max - c.usage_min) as u32;
                    while bit <= last {
                        if (*rbuf.add((bit / 8) as usize) & (1u8 << (bit % 8))) != 0 {
                            if usages < usages_end {
                                (*usages).usage_page = c.usage_page;
                                (*usages).usage = c.usage_min + (bit - c.start_bit as u32) as u16;
                            }
                            usages = usages.add(1);
                        }
                        bit += 1;
                    }
                }
                HIDP_STATUS_SUCCESS
            },
            &mut limit,
        )
    };
    unsafe { *usages_len = usages.offset_from(base) as u32 };
    if status != HIDP_STATUS_SUCCESS {
        return status;
    }
    if usages > usages_end {
        return HIDP_STATUS_BUFFER_TOO_SMALL;
    }
    HIDP_STATUS_SUCCESS
}

/// # Safety
/// `report_buf` must be valid for writing `report_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_InitializeReportForID(
    report_type: i32,
    report_id: u8,
    preparsed_data: *const c_void,
    report_buf: *mut u8,
    report_len: u32,
) -> i32 {
    if report_len == 0 {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    let (mut caps, end) = match unsafe {
        get_value_caps_range(preparsed_data as *const HidPreparsedData, report_type, report_len)
    } {
        Ok(r) => r,
        Err(e) => return e,
    };
    unsafe {
        while caps != end
            && ((*caps).report_id != report_id
                || ((*caps).usage_min == 0 && (*caps).usage_max == 0))
        {
            caps = caps.add(1);
        }
        if caps == end {
            return HIDP_STATUS_REPORT_DOES_NOT_EXIST;
        }
        ptr::write_bytes(report_buf, 0, report_len as usize);
        *report_buf = report_id;
    }
    HIDP_STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn HidP_MaxUsageListLength(
    report_type: i32,
    usage_page: u16,
    preparsed_data: *const c_void,
) -> u32 {
    let filter = CapsFilter {
        buttons: true,
        values: false,
        array: false,
        usage_page: (usage_page as u32) | USAGE_ANY,
        collection: 0,
        usage: USAGE_ANY,
        report_id: 0,
    };
    let mut limit: u16 = u16::MAX;
    let mut count: u32 = 0;
    unsafe {
        let _ = enum_value_caps(
            preparsed_data as *const HidPreparsedData,
            report_type,
            0,
            &filter,
            |caps| {
                count += (*caps).report_count as u32;
                HIDP_STATUS_SUCCESS
            },
            &mut limit,
        );
    }
    count
}

unsafe fn set_value_inner(
    caps: *const HidValueCaps,
    array: bool,
    usage: u16,
    value_buf: *const u8,
    value_len: u16,
    report_buf: *mut u8,
) -> i32 {
    let c = unsafe { &*caps };
    let (bit_count, bit_offset) = if array {
        ((c.bit_size as u32) * (c.report_count as u32), 0u32)
    } else {
        (
            c.bit_size as u32,
            ((usage - c.usage_min) as u32) * (c.bit_size as u32),
        )
    };
    if bit_count.div_ceil(8) > value_len as u32 {
        return HIDP_STATUS_BUFFER_TOO_SMALL;
    }
    unsafe {
        let dst = report_buf.add(c.start_byte as usize + (bit_offset / 8) as usize);
        copy_bits(
            dst,
            value_buf,
            bit_count as i32,
            c.start_bit as i32 + (bit_offset % 8) as i32,
        );
    }
    HIDP_STATUS_NULL
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_SetUsageValue` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_SetUsageValue(
    report_type: i32,
    usage_page: u16,
    collection: u16,
    usage: u16,
    value: u32,
    preparsed_data: *const c_void,
    report_buf: *mut u8,
    report_len: u32,
) -> i32 {
    if report_len == 0 {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    let filter = CapsFilter {
        buttons: false,
        values: true,
        array: false,
        usage_page: usage_page as u32,
        collection,
        usage: usage as u32,
        report_id: unsafe { *report_buf },
    };
    let mut count: u16 = 1;
    unsafe {
        enum_value_caps(
            preparsed_data as *const HidPreparsedData,
            report_type,
            report_len,
            &filter,
            |caps| {
                set_value_inner(
                    caps,
                    false,
                    usage,
                    (&value as *const u32) as *const u8,
                    4,
                    report_buf,
                )
            },
            &mut count,
        )
    }
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_SetScaledUsageValue` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_SetScaledUsageValue(
    report_type: i32,
    usage_page: u16,
    collection: u16,
    usage: u16,
    mut value: i32,
    preparsed_data: *const c_void,
    report_buf: *mut u8,
    report_len: u32,
) -> i32 {
    if report_len == 0 {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    let filter = CapsFilter {
        buttons: false,
        values: true,
        array: false,
        usage_page: usage_page as u32,
        collection,
        usage: usage as u32,
        report_id: unsafe { *report_buf },
    };
    let mut count: u16 = 1;
    unsafe {
        enum_value_caps(
            preparsed_data as *const HidPreparsedData,
            report_type,
            report_len,
            &filter,
            |caps| {
                let c = &*caps;
                if c.logical_min > c.logical_max || c.physical_min > c.physical_max {
                    return HIDP_STATUS_BAD_LOG_PHY_VALUES;
                }
                if c.physical_min != 0 || c.physical_max != 0 {
                    let log_range = (c.logical_max.wrapping_sub(c.logical_min).wrapping_add(1)) / 2;
                    let phy_range =
                        (c.physical_max.wrapping_sub(c.physical_min).wrapping_add(1)) / 2;
                    if phy_range == 0 {
                        return HIDP_STATUS_BAD_LOG_PHY_VALUES;
                    }
                    value = value.wrapping_sub(c.physical_min);
                    value = log_range.wrapping_mul(value).wrapping_div(phy_range);
                    value = c.logical_min.wrapping_add(value);
                }
                set_value_inner(
                    caps,
                    false,
                    usage,
                    (&value as *const i32) as *const u8,
                    4,
                    report_buf,
                )
            },
            &mut count,
        )
    }
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_SetUsageValueArray` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_SetUsageValueArray(
    report_type: i32,
    usage_page: u16,
    collection: u16,
    usage: u16,
    value_buf: *const u8,
    value_len: u16,
    preparsed_data: *const c_void,
    report_buf: *mut u8,
    report_len: u32,
) -> i32 {
    if report_len == 0 {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    let filter = CapsFilter {
        buttons: false,
        values: true,
        array: true,
        usage_page: usage_page as u32,
        collection,
        usage: usage as u32,
        report_id: unsafe { *report_buf },
    };
    let mut count: u16 = 1;
    unsafe {
        enum_value_caps(
            preparsed_data as *const HidPreparsedData,
            report_type,
            report_len,
            &filter,
            |caps| set_value_inner(caps, true, usage, value_buf, value_len, report_buf),
            &mut count,
        )
    }
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_SetUsages` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_SetUsages(
    report_type: i32,
    usage_page: u16,
    collection: u16,
    usages: *const u16,
    usage_count: *mut u32,
    preparsed_data: *const c_void,
    report_buf: *mut u8,
    report_len: u32,
) -> i32 {
    if report_len == 0 {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    let count = unsafe { *usage_count };
    let mut limit: u16 = 1;
    let report_id = unsafe { *report_buf };
    for i in 0..count as usize {
        let u = unsafe { *usages.add(i) };
        let filter = CapsFilter {
            buttons: true,
            values: false,
            array: false,
            usage_page: usage_page as u32,
            collection,
            usage: u as u32,
            report_id,
        };
        let status = unsafe {
            enum_value_caps(
                preparsed_data as *const HidPreparsedData,
                report_type,
                report_len,
                &filter,
                |caps| {
                    let c = &*caps;
                    let rbuf = report_buf.add(c.start_byte as usize);
                    if is_array(c) {
                        let idx_min = array_index_min(caps);
                        let mut bit = c.start_bit as u32;
                        let last = bit + (c.report_count as u32) * (c.bit_size as u32) - 1;
                        while bit <= last {
                            if *rbuf.add((bit / 8) as usize) == 0 {
                                *rbuf.add((bit / 8) as usize) = (idx_min + (u - c.usage_min) as u32) as u8;
                                return HIDP_STATUS_NULL;
                            }
                            bit += 8;
                        }
                        return HIDP_STATUS_BUFFER_TOO_SMALL;
                    }
                    let bit = c.start_bit as u32 + (u - c.usage_min) as u32;
                    *rbuf.add((bit / 8) as usize) |= 1u8 << (bit % 8);
                    HIDP_STATUS_NULL
                },
                &mut limit,
            )
        };
        if status != HIDP_STATUS_SUCCESS {
            return status;
        }
    }
    HIDP_STATUS_SUCCESS
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_UnsetUsages` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_UnsetUsages(
    report_type: i32,
    usage_page: u16,
    collection: u16,
    usages: *const u16,
    usage_count: *mut u32,
    preparsed_data: *const c_void,
    report_buf: *mut u8,
    report_len: u32,
) -> i32 {
    if report_len == 0 {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    let count = unsafe { *usage_count };
    let mut limit: u16 = 1;
    let mut found = false;
    let report_id = unsafe { *report_buf };
    for i in 0..count as usize {
        let u = unsafe { *usages.add(i) };
        let filter = CapsFilter {
            buttons: true,
            values: false,
            array: false,
            usage_page: usage_page as u32,
            collection,
            usage: u as u32,
            report_id,
        };
        let status = unsafe {
            enum_value_caps(
                preparsed_data as *const HidPreparsedData,
                report_type,
                report_len,
                &filter,
                |caps| {
                    let c = &*caps;
                    let rbuf = report_buf.add(c.start_byte as usize);
                    if is_array(c) {
                        let idx_min = array_index_min(caps);
                        let idx_max = idx_min + (c.usage_max - c.usage_min) as u32;
                        let mut bit = c.start_bit as u32;
                        let last = bit + (c.report_count as u32) * (c.bit_size as u32) - 1;
                        while bit <= last {
                            let idx = *rbuf.add((bit / 8) as usize) as u32;
                            if idx != 0 && idx >= idx_min && idx <= idx_max {
                                *rbuf.add((bit / 8) as usize) = 0;
                                found = true;
                                break;
                            }
                            bit += 8;
                        }
                        return HIDP_STATUS_NULL;
                    }
                    let bit = c.start_bit as u32 + (u - c.usage_min) as u32;
                    let mask = 1u8 << (bit % 8);
                    if (*rbuf.add((bit / 8) as usize) & mask) != 0 {
                        found = true;
                    }
                    *rbuf.add((bit / 8) as usize) &= !mask;
                    HIDP_STATUS_NULL
                },
                &mut limit,
            )
        };
        if status != HIDP_STATUS_SUCCESS {
            return status;
        }
    }
    if !found {
        return HIDP_STATUS_BUTTON_NOT_PRESSED;
    }
    HIDP_STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn HidP_TranslateUsagesToI8042ScanCodes(
    _changed_list: *const u16,
    _len: u32,
    _action: u32,
    _mod_state: *mut u32,
    _insert_cb: *const c_void,
    _insert_ctx: *mut c_void,
) -> i32 {
    STATUS_NOT_IMPLEMENTED
}

#[unsafe(no_mangle)]
pub extern "system" fn HidP_MaxDataListLength(
    report_type: i32,
    preparsed_data: *const c_void,
) -> u32 {
    let filter = CapsFilter {
        buttons: false,
        values: false,
        array: false,
        usage_page: USAGE_ANY,
        collection: 0,
        usage: USAGE_ANY,
        report_id: 0,
    };
    let mut limit: u16 = u16::MAX;
    let mut count: u32 = 0;
    unsafe {
        let _ = enum_value_caps(
            preparsed_data as *const HidPreparsedData,
            report_type,
            0,
            &filter,
            |caps| {
                let c = &*caps;
                let is_btn = (c.flags & HID_VALUE_CAPS_IS_BUTTON) != 0;
                let is_rng = (c.flags & HID_VALUE_CAPS_IS_RANGE) != 0;
                count += if is_rng || is_btn { c.report_count as u32 } else { 1 };
                HIDP_STATUS_SUCCESS
            },
            &mut limit,
        );
    }
    count
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_GetData` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_GetData(
    report_type: i32,
    mut data: *mut HidpData,
    data_len: *mut u32,
    preparsed_data: *const c_void,
    report_buf: *const u8,
    report_len: u32,
) -> i32 {
    if report_len == 0 {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    let base = data;
    let data_end = unsafe { data.add(*data_len as usize) };
    let filter = CapsFilter {
        buttons: false,
        values: false,
        array: false,
        usage_page: USAGE_ANY,
        collection: 0,
        usage: USAGE_ANY,
        report_id: unsafe { *report_buf },
    };
    let mut limit: u16 = u16::MAX;
    let status = unsafe {
        enum_value_caps(
            preparsed_data as *const HidPreparsedData,
            report_type,
            report_len,
            &filter,
            |caps| {
                let c = &*caps;
                if c.bit_size == 0 {
                    return HIDP_STATUS_SUCCESS;
                }
                let rbuf = report_buf.add(c.start_byte as usize);
                if is_array(c) {
                    let idx_min = array_index_min(caps);
                    let idx_max = idx_min + (c.usage_max - c.usage_min) as u32;
                    let mut bit = c.start_bit as u32;
                    let last = bit + (c.report_count as u32) * (c.bit_size as u32) - 1;
                    while bit <= last {
                        let idx = *rbuf.add((bit / 8) as usize) as u32;
                        if idx != 0 && idx >= idx_min && idx <= idx_max {
                            if data < data_end {
                                (*data).data_index = c.data_index_min + (idx - idx_min) as u16;
                                (*data).raw_value = 1;
                            }
                            data = data.add(1);
                        }
                        bit += 8;
                    }
                } else if (c.flags & HID_VALUE_CAPS_IS_BUTTON) != 0 {
                    let mut bit = c.start_bit as u32;
                    let last = bit + (c.usage_max - c.usage_min) as u32;
                    while bit <= last {
                        if (*rbuf.add((bit / 8) as usize) & (1u8 << (bit % 8))) != 0 {
                            if data < data_end {
                                (*data).data_index =
                                    c.data_index_min + (bit - c.start_bit as u32) as u16;
                                (*data).raw_value = 1;
                            }
                            data = data.add(1);
                        }
                        bit += 1;
                    }
                } else if c.report_count == 1 {
                    if data < data_end {
                        (*data).data_index = c.data_index_min;
                        (*data).raw_value = 0;
                        let bit_count = (c.bit_size as u32) * (c.report_count as u32);
                        if bit_count.div_ceil(8) > 4 {
                            return HIDP_STATUS_BUFFER_TOO_SMALL;
                        }
                        copy_bits(
                            ptr::addr_of_mut!((*data).raw_value) as *mut u8,
                            rbuf,
                            bit_count as i32,
                            -(c.start_bit as i32),
                        );
                    }
                    data = data.add(1);
                }
                HIDP_STATUS_SUCCESS
            },
            &mut limit,
        )
    };
    unsafe { *data_len = data.offset_from(base) as u32 };
    if status != HIDP_STATUS_SUCCESS {
        return status;
    }
    if data > data_end {
        return HIDP_STATUS_BUFFER_TOO_SMALL;
    }
    HIDP_STATUS_SUCCESS
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_SetData` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_SetData(
    report_type: i32,
    data: *const HidpData,
    data_len: *mut u32,
    preparsed_data: *const c_void,
    report_buf: *mut u8,
    report_len: u32,
) -> i32 {
    if report_len == 0 {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    let count = unsafe { *data_len };
    let mut cur = data;
    let end = unsafe { data.add(count as usize) };
    let mut status = HIDP_STATUS_SUCCESS;
    let mut found = false;

    while cur < end {
        let item = unsafe { &*cur };
        let filter = CapsFilter {
            buttons: false,
            values: false,
            array: false,
            usage_page: USAGE_ANY,
            collection: 0,
            usage: USAGE_ANY,
            report_id: unsafe { *report_buf },
        };
        let mut limit: u16 = u16::MAX;
        status = unsafe {
            enum_value_caps(
                preparsed_data as *const HidPreparsedData,
                report_type,
                report_len,
                &filter,
                |caps| {
                    let c = &*caps;
                    if c.bit_size == 0
                        || item.data_index < c.data_index_min
                        || item.data_index > c.data_index_max
                    {
                        return HIDP_STATUS_SUCCESS;
                    }
                    found = true;
                    let rbuf = report_buf.add(c.start_byte as usize);
                    if is_array(c) {
                        if (c.flags & HID_VALUE_CAPS_IS_RANGE) == 0 {
                            return HIDP_STATUS_IS_VALUE_ARRAY;
                        }
                        let idx_min = array_index_min(caps);
                        let idx_max = idx_min + (c.usage_max - c.usage_min) as u32;
                        let lookup = idx_min + (item.data_index - c.data_index_min) as u32;
                        let mut bit = c.start_bit as u32;
                        let last = bit + (c.report_count as u32) * (c.bit_size as u32) - 1;
                        while bit <= last {
                            let idx = *rbuf.add((bit / 8) as usize) as u32;
                            if idx == 0 || idx < idx_min || idx > idx_max {
                                break;
                            }
                            if item.raw_value == 0 && idx == lookup {
                                break;
                            }
                            bit += 8;
                        }
                        if bit > last {
                            return if item.raw_value != 0 {
                                HIDP_STATUS_BUFFER_TOO_SMALL
                            } else {
                                HIDP_STATUS_BUTTON_NOT_PRESSED
                            };
                        }
                        if item.raw_value != 0 {
                            *rbuf.add((bit / 8) as usize) = lookup as u8;
                        } else if *rbuf.add((bit / 8) as usize) as u32 != lookup {
                            return HIDP_STATUS_BUTTON_NOT_PRESSED;
                        } else {
                            let mut b = bit;
                            while b < last {
                                *rbuf.add((b / 8) as usize) = *rbuf.add((b / 8) as usize + 1);
                                b += 1;
                            }
                            *rbuf.add((b / 8) as usize) = 0;
                        }
                    } else if (c.flags & HID_VALUE_CAPS_IS_BUTTON) != 0 {
                        let bit = c.start_bit as u32
                            + (item.data_index - c.data_index_min) as u32 * c.bit_size as u32;
                        let mask = 1u8 << (bit % 8);
                        if (item.raw_value & 0xFF) != 0 {
                            *rbuf.add((bit / 8) as usize) |= mask;
                        } else if (*rbuf.add((bit / 8) as usize) & mask) == 0 {
                            return HIDP_STATUS_BUTTON_NOT_PRESSED;
                        } else {
                            *rbuf.add((bit / 8) as usize) &= !mask;
                        }
                    } else if c.report_count == 1 {
                        let bit_count = (c.bit_size as u32) * (c.report_count as u32);
                        copy_bits(
                            rbuf,
                            (&item.raw_value as *const u32) as *const u8,
                            bit_count as i32,
                            -(c.start_bit as i32),
                        );
                    }
                    HIDP_STATUS_SUCCESS
                },
                &mut limit,
            )
        };
        if status != HIDP_STATUS_SUCCESS || !found {
            break;
        }
        cur = unsafe { cur.add(1) };
    }
    unsafe { *data_len = cur.offset_from(data) as u32 };
    if !found {
        return HIDP_STATUS_REPORT_DOES_NOT_EXIST;
    }
    status
}

/// # Safety
/// Pointer arguments must match Wine's `HidP_GetLinkCollectionNodes` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HidP_GetLinkCollectionNodes(
    nodes: *mut HidpLinkCollectionNode,
    nodes_len: *mut u32,
    preparsed_data: *const c_void,
) -> i32 {
    let p = preparsed_data as *const HidPreparsedData;
    if !magic_ok(p) {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    }
    let capacity = unsafe { *nodes_len };
    let count = unsafe { (*p).number_link_collection_nodes as u32 };
    unsafe { *nodes_len = count };
    if capacity < count {
        return HIDP_STATUS_BUFFER_TOO_SMALL;
    }
    let cols = unsafe {
        ((ptr::addr_of!((*p).value_caps) as *const u8).add((*p).caps_size as usize))
            as *const HidCollectionNode
    };
    for i in 0..count as usize {
        unsafe {
            let src = &*cols.add(i);
            let dst = &mut *nodes.add(i);
            dst.link_usage_page = src.usage_page;
            dst.link_usage = src.usage;
            dst.parent = src.parent;
            dst.number_of_children = src.number_of_children;
            dst.next_sibling = src.next_sibling;
            dst.first_child = src.first_child;
            dst.flags = src.collection_type & 0xFF;
        }
    }
    HIDP_STATUS_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_bits_aligned_and_unaligned() {
        let src = [0b1011_0100u8, 0b1100_1010, 0x55];
        let mut dst = [0u8; 4];
        // Aligned 16-bit copy
        unsafe { copy_bits(dst.as_mut_ptr(), src.as_ptr(), 16, 0) };
        assert_eq!(&dst[..2], &src[..2]);

        // Unaligned positive shift (write 5 bits starting at bit 3 of dst)
        let mut dst2 = [0u8; 4];
        let val = [0b0001_0111u8, 0];
        unsafe { copy_bits(dst2.as_mut_ptr(), val.as_ptr(), 5, 3) };
        assert_eq!(dst2[0], 0b1011_1000);

        // Unaligned negative shift (read 10 bits starting at bit 4 of src)
        let mut out = [0u8; 2];
        unsafe { copy_bits(out.as_mut_ptr(), src.as_ptr(), 10, -4) };
        let expected = (((src[1] as u16) << 8 | src[0] as u16) >> 4) & 0x3FF;
        assert_eq!(u16::from_le_bytes(out), expected);
    }

    fn make_synthetic_preparsed() -> Vec<u8> {
        let caps_count = 2usize;
        let caps_size = caps_count * size_of::<HidValueCaps>();
        let total = 44 + caps_size + size_of::<HidCollectionNode>();
        let mut buf = vec![0u8; total];
        buf[0..8].copy_from_slice(&HIDP_MAGIC);
        let p = buf.as_mut_ptr() as *mut HidPreparsedData;
        unsafe {
            (*p).usage = 5; // Gamepad
            (*p).usage_page = 1; // Generic Desktop
            (*p).input_caps_start = 0;
            (*p).input_caps_count = caps_count as u16;
            (*p).input_caps_end = caps_count as u16;
            (*p).input_report_byte_length = 4;
            (*p).caps_size = caps_size as u16;
            (*p).number_link_collection_nodes = 1;

            let vc = ptr::addr_of_mut!((*p).value_caps) as *mut HidValueCaps;
            // Cap 0: button range 1..=4 at byte 1 bit 0
            *vc.add(0) = core::mem::zeroed();
            (*vc.add(0)).usage_page = 9;
            (*vc.add(0)).report_id = 1;
            (*vc.add(0)).start_byte = 1;
            (*vc.add(0)).start_bit = 0;
            (*vc.add(0)).bit_size = 1;
            (*vc.add(0)).report_count = 4;
            (*vc.add(0)).bit_field = 2; // variable (not array)
            (*vc.add(0)).flags = HID_VALUE_CAPS_IS_BUTTON | HID_VALUE_CAPS_IS_RANGE | HID_VALUE_CAPS_IS_ABSOLUTE;
            (*vc.add(0)).usage_min = 1;
            (*vc.add(0)).usage_max = 4;
            (*vc.add(0)).data_index_min = 0;
            (*vc.add(0)).data_index_max = 3;

            // Cap 1: 10-bit axis value (usage 0x30) at byte 1 bit 4
            *vc.add(1) = core::mem::zeroed();
            (*vc.add(1)).usage_page = 1;
            (*vc.add(1)).report_id = 1;
            (*vc.add(1)).start_byte = 1;
            (*vc.add(1)).start_bit = 4;
            (*vc.add(1)).bit_size = 10;
            (*vc.add(1)).report_count = 1;
            (*vc.add(1)).bit_field = 2;
            (*vc.add(1)).flags = HID_VALUE_CAPS_IS_ABSOLUTE;
            (*vc.add(1)).usage_min = 0x30;
            (*vc.add(1)).usage_max = 0x30;
            (*vc.add(1)).data_index_min = 4;
            (*vc.add(1)).data_index_max = 4;
            (*vc.add(1)).logical_min = 0;
            (*vc.add(1)).logical_max = 1000;
            (*vc.add(1)).physical_min = -100;
            (*vc.add(1)).physical_max = 100;

            let col = ((vc as *mut u8).add(caps_size)) as *mut HidCollectionNode;
            *col = HidCollectionNode {
                usage: 5,
                usage_page: 1,
                parent: 0,
                number_of_children: 0,
                next_sibling: 0,
                first_child: 0,
                collection_type: 1,
            };
        }
        buf
    }

    #[test]
    fn hidp_caps_usages_values_and_nodes_roundtrip() {
        let prep = make_synthetic_preparsed();
        let pp = prep.as_ptr() as *const c_void;

        let mut caps: HidpCaps = unsafe { core::mem::zeroed() };
        assert_eq!(unsafe { HidP_GetCaps(pp, &mut caps) }, HIDP_STATUS_SUCCESS);
        assert_eq!(caps.usage, 5);
        assert_eq!(caps.number_input_button_caps, 1);
        assert_eq!(caps.number_input_value_caps, 1);
        assert_eq!(caps.number_input_data_indices, 5);
        assert_eq!(caps.number_link_collection_nodes, 1);

        let mut report = [1u8, 0, 0, 0];
        let set_btns = [2u16, 4u16];
        let mut set_len = set_btns.len() as u32;
        assert_eq!(
            unsafe { HidP_SetUsages(HIDP_INPUT, 9, 0, set_btns.as_ptr(), &mut set_len, pp, report.as_mut_ptr(), 4) },
            HIDP_STATUS_SUCCESS
        );
        let mut got_btns = [0u16; 8];
        let mut got_len = got_btns.len() as u32;
        assert_eq!(
            unsafe { HidP_GetUsages(HIDP_INPUT, 9, 0, got_btns.as_mut_ptr(), &mut got_len, pp, report.as_ptr(), 4) },
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(&got_btns[..got_len as usize], &[2, 4]);

        assert_eq!(
            unsafe { HidP_SetUsageValue(HIDP_INPUT, 1, 0, 0x30, 500, pp, report.as_mut_ptr(), 4) },
            HIDP_STATUS_SUCCESS
        );
        let mut val = 0u32;
        assert_eq!(
            unsafe { HidP_GetUsageValue(HIDP_INPUT, 1, 0, 0x30, &mut val, pp, report.as_ptr(), 4) },
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(val, 500);

        let mut sval = 0i32;
        assert_eq!(
            unsafe { HidP_GetScaledUsageValue(HIDP_INPUT, 1, 0, 0x30, &mut sval, pp, report.as_ptr(), 4) },
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(sval, 0);

        let mut nodes: [HidpLinkCollectionNode; 1] = unsafe { core::mem::zeroed() };
        let mut nlen = 1u32;
        assert_eq!(
            unsafe { HidP_GetLinkCollectionNodes(nodes.as_mut_ptr(), &mut nlen, pp) },
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(nodes[0].link_usage, 5);
        assert_eq!(nodes[0].flags, 1);

        let mut unset_len = 1u32;
        assert_eq!(
            unsafe { HidP_UnsetUsages(HIDP_INPUT, 9, 0, [2u16].as_ptr(), &mut unset_len, pp, report.as_mut_ptr(), 4) },
            HIDP_STATUS_SUCCESS
        );
        got_len = got_btns.len() as u32;
        assert_eq!(
            unsafe { HidP_GetUsages(HIDP_INPUT, 9, 0, got_btns.as_mut_ptr(), &mut got_len, pp, report.as_ptr(), 4) },
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(&got_btns[..got_len as usize], &[4]);
    }
}
