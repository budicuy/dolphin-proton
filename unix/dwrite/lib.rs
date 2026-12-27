//! `#![no_std]` Rust ELF replacement for Wine's `x86_64-unix/dwrite.so`.
//!
//! Thin FreeType host bridge matching the 10-entry `__wine_unix_call_funcs` /
//! `__wine_unix_call_wow64_funcs` ABI of `dlls/dwrite/unixlib.h` and
//! `dlls/dwrite/freetype.c`. Loads `libfreetype.so.6` lazily via `dlopen` so
//! `DT_NEEDED` stays strictly `{"libc.so.6"}`.

#![no_std]

#[path = "../common/dlopen.rs"]
mod dlopen;
#[path = "../common/runtime.rs"]
mod runtime;

mod abi;
mod freetype;

use abi::{
    CreateFontObjectParams, CreateFontObjectParams32, DwriteOutline, DwriteOutline32,
    DwriteOutlinePoints, DwriteOutlineTags, GetDesignGlyphMetricsParams,
    GetDesignGlyphMetricsParams32, GetGlyphAdvanceParams, GetGlyphAdvanceParams32,
    GetGlyphBboxParams, GetGlyphBboxParams32, GetGlyphBitmapParams, GetGlyphBitmapParams32,
    GetGlyphCountParams, GetGlyphCountParams32, GetGlyphOutlineParams, GetGlyphOutlineParams32,
    ReleaseFontObjectParams, STATUS_UNSUCCESSFUL,
};
use core::ffi::c_void;
use runtime::{NtStatus, STATUS_INVALID_PARAMETER, UnixlibEntry, ptr32_to_const_ptr, ptr32_to_ptr};

unsafe extern "C" fn wow64_create_font_object(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const CreateFontObjectParams32) };
    let mut params = CreateFontObjectParams {
        data: ptr32_to_const_ptr(p32.data),
        size: p32.size,
        index: p32.index,
        object: ptr32_to_ptr(p32.object),
    };
    unsafe { freetype::create_font_object((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_release_font_object(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const ReleaseFontObjectParams) };
    let mut params = ReleaseFontObjectParams { object: p32.object };
    unsafe { freetype::release_font_object((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_get_glyph_outline(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const GetGlyphOutlineParams32) };
    let outline32: *mut DwriteOutline32 = ptr32_to_ptr(p32.outline);
    if outline32.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let o32 = unsafe { &mut *outline32 };
    let mut outline = DwriteOutline {
        tags: DwriteOutlineTags {
            values: ptr32_to_ptr(o32.tags.values),
            count: o32.tags.count as usize,
            size: o32.tags.size as usize,
        },
        points: DwriteOutlinePoints {
            values: ptr32_to_ptr(o32.points.values),
            count: o32.points.count as usize,
            size: o32.points.size as usize,
        },
    };
    let mut params = GetGlyphOutlineParams {
        object: p32.object,
        simulations: p32.simulations,
        glyph: p32.glyph,
        emsize: p32.emsize,
        outline: &raw mut outline,
    };
    let status = unsafe { freetype::get_glyph_outline((&raw mut params) as *mut c_void) };
    if outline.points.count > (u32::MAX as usize) || outline.tags.count > (u32::MAX as usize) {
        return STATUS_UNSUCCESSFUL;
    }
    o32.points.count = outline.points.count as u32;
    o32.tags.count = outline.tags.count as u32;
    status
}

unsafe extern "C" fn wow64_get_glyph_count(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const GetGlyphCountParams32) };
    let mut params = GetGlyphCountParams {
        object: p32.object,
        count: ptr32_to_ptr(p32.count),
    };
    unsafe { freetype::get_glyph_count((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_get_glyph_advance(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const GetGlyphAdvanceParams32) };
    let mut params = GetGlyphAdvanceParams {
        object: p32.object,
        glyph: p32.glyph,
        mode: p32.mode,
        emsize: p32.emsize,
        advance: ptr32_to_ptr(p32.advance),
        has_contours: ptr32_to_ptr(p32.has_contours),
    };
    unsafe { freetype::get_glyph_advance((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_get_glyph_bbox(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const GetGlyphBboxParams32) };
    let mut params = GetGlyphBboxParams {
        object: p32.object,
        simulations: p32.simulations,
        glyph: p32.glyph,
        emsize: p32.emsize,
        m: p32.m,
        bbox: ptr32_to_ptr(p32.bbox),
    };
    unsafe { freetype::get_glyph_bbox((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_get_glyph_bitmap(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const GetGlyphBitmapParams32) };
    let mut params = GetGlyphBitmapParams {
        object: p32.object,
        simulations: p32.simulations,
        glyph: p32.glyph,
        mode: p32.mode,
        emsize: p32.emsize,
        m: p32.m,
        bbox: p32.bbox,
        pitch: p32.pitch,
        bitmap: ptr32_to_ptr(p32.bitmap),
        is_1bpp: ptr32_to_ptr(p32.is_1bpp),
    };
    unsafe { freetype::get_glyph_bitmap((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_get_design_glyph_metrics(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const GetDesignGlyphMetricsParams32) };
    let mut params = GetDesignGlyphMetricsParams {
        object: p32.object,
        simulations: p32.simulations,
        glyph: p32.glyph,
        upem: p32.upem,
        ascent: p32.ascent,
        metrics: ptr32_to_ptr(p32.metrics),
    };
    unsafe { freetype::get_design_glyph_metrics((&raw mut params) as *mut c_void) }
}

#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; 10] = [
    freetype::process_attach,
    freetype::process_detach,
    freetype::create_font_object,
    freetype::release_font_object,
    freetype::get_glyph_outline,
    freetype::get_glyph_count,
    freetype::get_glyph_advance,
    freetype::get_glyph_bbox,
    freetype::get_glyph_bitmap,
    freetype::get_design_glyph_metrics,
];

#[unsafe(no_mangle)]
pub static __wine_unix_call_wow64_funcs: [UnixlibEntry; 10] = [
    freetype::process_attach,
    freetype::process_detach,
    wow64_create_font_object,
    wow64_release_font_object,
    wow64_get_glyph_outline,
    wow64_get_glyph_count,
    wow64_get_glyph_advance,
    wow64_get_glyph_bbox,
    wow64_get_glyph_bitmap,
    wow64_get_design_glyph_metrics,
];
