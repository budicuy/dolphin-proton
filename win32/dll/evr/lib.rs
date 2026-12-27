//! `#![no_std]` Wine-builtin `evr.dll` for Dolphin Proton.
//!
//! Pure `#![no_std]` Media Foundation video format helpers (`MFCopyImage`,
//! `MFGetPlaneSize`, `MFGetStrideForBitmapInfoHeader`, `MFIsFormatYUV`) and
//! COM / `MF*` stubs with zero imports.

#![no_std]
#![cfg_attr(not(test), no_main)]

use core::ffi::c_void;
use core::ptr;

#[cfg(not(test))]
#[path = "../../common/runtime.rs"]
mod runtime;

const S_OK: i32 = 0;
const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;
const E_POINTER: i32 = 0x8000_4003u32 as i32;
const CLASS_E_CLASSNOTAVAILABLE: i32 = 0x8004_0111u32 as i32;
const MF_E_INVALIDMEDIATYPE: i32 = 0xC00D_36B4u32 as i32;

const fn make_fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
    u32::from_le_bytes([a, b, c, d])
}

// D3DFMT_* values matching `MFVideoFormat_*.Data1`.
const D3DFMT_R8G8B8: u32 = 20;
const D3DFMT_A8R8G8B8: u32 = 21;
const D3DFMT_X8R8G8B8: u32 = 22;
const D3DFMT_R5G6B5: u32 = 23;
const D3DFMT_X1R5G5B5: u32 = 24;
const D3DFMT_A2B10G10R10: u32 = 31;
const D3DFMT_A8B8G8R8: u32 = 32;
const D3DFMT_A2R10G10B10: u32 = 35;
const D3DFMT_P8: u32 = 41;
const D3DFMT_L8: u32 = 50;
const D3DFMT_D16: u32 = 80;
const D3DFMT_L16: u32 = 81;
const D3DFMT_A16B16G16R16F: u32 = 113;

const FCC_AYUV: u32 = make_fourcc(b'A', b'Y', b'U', b'V');
const FCC_I420: u32 = make_fourcc(b'I', b'4', b'2', b'0');
const FCC_IMC1: u32 = make_fourcc(b'I', b'M', b'C', b'1');
const FCC_IMC2: u32 = make_fourcc(b'I', b'M', b'C', b'2');
const FCC_IMC3: u32 = make_fourcc(b'I', b'M', b'C', b'3');
const FCC_IMC4: u32 = make_fourcc(b'I', b'M', b'C', b'4');
const FCC_IYUV: u32 = make_fourcc(b'I', b'Y', b'U', b'V');
const FCC_NV11: u32 = make_fourcc(b'N', b'V', b'1', b'1');
const FCC_NV12: u32 = make_fourcc(b'N', b'V', b'1', b'2');
const FCC_P010: u32 = make_fourcc(b'P', b'0', b'1', b'0');
const FCC_UYVY: u32 = make_fourcc(b'U', b'Y', b'V', b'Y');
const FCC_Y210: u32 = make_fourcc(b'Y', b'2', b'1', b'0');
const FCC_Y216: u32 = make_fourcc(b'Y', b'2', b'1', b'6');
const FCC_YUY2: u32 = make_fourcc(b'Y', b'U', b'Y', b'2');
const FCC_YV12: u32 = make_fourcc(b'Y', b'V', b'1', b'2');
const FCC_YVYU: u32 = make_fourcc(b'Y', b'V', b'Y', b'U');

#[derive(Copy, Clone)]
struct FormatInfo {
    bpp: u32,
    alignment: u32,
    bottom_up: bool,
    is_p010: bool,
}

fn lookup_format(fourcc: u32) -> Option<FormatInfo> {
    let info = match fourcc {
        D3DFMT_R8G8B8 => FormatInfo { bpp: 24, alignment: 3, bottom_up: true, is_p010: false },
        D3DFMT_A8R8G8B8 | D3DFMT_X8R8G8B8 | D3DFMT_A8B8G8R8 | D3DFMT_A2R10G10B10
        | D3DFMT_A2B10G10R10 => FormatInfo { bpp: 32, alignment: 3, bottom_up: true, is_p010: false },
        D3DFMT_R5G6B5 | D3DFMT_X1R5G5B5 => {
            FormatInfo { bpp: 16, alignment: 3, bottom_up: true, is_p010: false }
        }
        D3DFMT_P8 | D3DFMT_L8 => FormatInfo { bpp: 8, alignment: 3, bottom_up: true, is_p010: false },
        D3DFMT_D16 | D3DFMT_L16 => {
            FormatInfo { bpp: 16, alignment: 3, bottom_up: false, is_p010: false }
        }
        D3DFMT_A16B16G16R16F => {
            FormatInfo { bpp: 64, alignment: 3, bottom_up: true, is_p010: false }
        }
        FCC_AYUV => FormatInfo { bpp: 32, alignment: 3, bottom_up: false, is_p010: false },
        FCC_IMC1 | FCC_IMC3 => {
            FormatInfo { bpp: 16, alignment: 3, bottom_up: false, is_p010: false }
        }
        FCC_I420 | FCC_IMC2 | FCC_IMC4 | FCC_IYUV | FCC_NV11 | FCC_NV12 | FCC_YV12 => {
            FormatInfo { bpp: 12, alignment: 0, bottom_up: false, is_p010: false }
        }
        FCC_P010 => FormatInfo { bpp: 24, alignment: 0, bottom_up: false, is_p010: true },
        FCC_UYVY | FCC_YUY2 | FCC_YVYU => {
            FormatInfo { bpp: 16, alignment: 0, bottom_up: false, is_p010: false }
        }
        _ => return None,
    };
    Some(info)
}

fn stride_for_format(info: FormatInfo, width: u32) -> u32 {
    if info.bpp < 8 {
        width.wrapping_mul(info.bpp) / 8
    } else if info.is_p010 {
        width.wrapping_mul(2)
    } else {
        width.wrapping_mul(info.bpp / 8).wrapping_add(info.alignment) & !info.alignment
    }
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

#[unsafe(no_mangle)]
extern "system" fn evr_stub_ok() -> i32 {
    S_OK
}

#[unsafe(no_mangle)]
extern "system" fn evr_stub_class_not_avail() -> i32 {
    CLASS_E_CLASSNOTAVAILABLE
}

#[unsafe(no_mangle)]
extern "system" fn evr_stub_enotimpl() -> i32 {
    E_NOTIMPL
}

/// # Safety
/// `dest` and `src` must be valid for copying `width` bytes per line across `lines` lines.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn MFCopyImage(
    mut dest: *mut u8,
    dest_stride: i32,
    mut src: *const u8,
    src_stride: i32,
    width: u32,
    mut lines: u32,
) -> i32 {
    if lines > 0 && width > 0 && (dest.is_null() || src.is_null()) {
        return E_POINTER;
    }
    let w = width as usize;
    while lines > 0 {
        if w > 0 {
            unsafe {
                ptr::copy_nonoverlapping(src, dest, w);
            }
        }
        unsafe {
            dest = dest.offset(dest_stride as isize);
            src = src.offset(src_stride as isize);
        }
        lines -= 1;
    }
    S_OK
}

/// # Safety
/// `size`, if non-null, must be valid for writing one `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn MFGetPlaneSize(
    fourcc: u32,
    width: u32,
    height: u32,
    size: *mut u32,
) -> i32 {
    if size.is_null() {
        return E_POINTER;
    }
    let stride = match lookup_format(fourcc) {
        Some(info) => stride_for_format(info, width),
        None => 0,
    };
    let plane = match fourcc {
        FCC_IMC2 | FCC_IMC4 | FCC_NV12 | FCC_YV12 | FCC_I420 | FCC_IYUV | FCC_NV11 | FCC_P010 => {
            stride.wrapping_mul(height).wrapping_mul(3) / 2
        }
        _ => stride.wrapping_mul(height),
    };
    unsafe { ptr::write(size, plane) };
    S_OK
}

/// # Safety
/// `stride`, if non-null, must be valid for writing one `i32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn MFGetStrideForBitmapInfoHeader(
    fourcc: u32,
    width: u32,
    stride: *mut i32,
) -> i32 {
    if stride.is_null() {
        return E_POINTER;
    }
    let Some(info) = lookup_format(fourcc) else {
        unsafe { ptr::write(stride, 0) };
        return MF_E_INVALIDMEDIATYPE;
    };
    let raw = stride_for_format(info, width) as i32;
    let signed = if info.bottom_up { raw.wrapping_neg() } else { raw };
    unsafe { ptr::write(stride, signed) };
    S_OK
}

#[unsafe(no_mangle)]
pub extern "system" fn MFIsFormatYUV(format: u32) -> i32 {
    match format {
        FCC_UYVY | FCC_YUY2 | FCC_AYUV | FCC_IMC1 | FCC_IMC2 | FCC_YV12 | FCC_NV11 | FCC_NV12
        | FCC_Y210 | FCC_Y216 => 1,
        _ => 0,
    }
}
