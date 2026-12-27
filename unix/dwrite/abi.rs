//! C ABI structs, constants, and compile-time layout assertions for Wine `dlls/dwrite/unixlib.h`.

use crate::runtime::{NtStatus, Ptr32};
use core::mem::{offset_of, size_of};

pub const STATUS_UNSUCCESSFUL: NtStatus = 0xC000_0001;

pub const DWRITE_FONT_SIMULATIONS_BOLD: u32 = 1;
pub const DWRITE_FONT_SIMULATIONS_OBLIQUE: u32 = 2;
pub const DWRITE_MEASURING_MODE_NATURAL: u32 = 0;
pub const DWRITE_RENDERING_MODE1_ALIASED: u32 = 1;

pub const OUTLINE_BEGIN_FIGURE: u8 = 0;
pub const OUTLINE_END_FIGURE: u8 = 1;
pub const OUTLINE_LINE: u8 = 2;
pub const OUTLINE_BEZIER: u8 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Matrix2x2 {
    pub m11: f32,
    pub m12: f32,
    pub m21: f32,
    pub m22: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct D2d1Point2f {
    pub x: f32,
    pub y: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DwriteGlyphMetrics {
    pub left_side_bearing: i32,
    pub advance_width: u32,
    pub right_side_bearing: i32,
    pub top_side_bearing: i32,
    pub advance_height: u32,
    pub bottom_side_bearing: i32,
    pub vertical_origin_y: i32,
}

#[repr(C)]
pub struct DwriteOutlineTags {
    pub values: *mut u8,
    pub count: usize,
    pub size: usize,
}

#[repr(C)]
pub struct DwriteOutlinePoints {
    pub values: *mut D2d1Point2f,
    pub count: usize,
    pub size: usize,
}

#[repr(C)]
pub struct DwriteOutline {
    pub tags: DwriteOutlineTags,
    pub points: DwriteOutlinePoints,
}

#[repr(C)]
pub struct DwriteOutlinePart32 {
    pub values: Ptr32,
    pub count: u32,
    pub size: u32,
}

#[repr(C)]
pub struct DwriteOutline32 {
    pub tags: DwriteOutlinePart32,
    pub points: DwriteOutlinePart32,
}

#[repr(C)]
pub struct CreateFontObjectParams {
    pub data: *const core::ffi::c_void,
    pub size: u64,
    pub index: u32,
    pub object: *mut u64,
}

#[repr(C)]
pub struct CreateFontObjectParams32 {
    pub data: Ptr32,
    pub size: u64,
    pub index: u32,
    pub object: Ptr32,
}

#[repr(C)]
pub struct ReleaseFontObjectParams {
    pub object: u64,
}

#[repr(C)]
pub struct GetGlyphOutlineParams {
    pub object: u64,
    pub simulations: u32,
    pub glyph: u32,
    pub emsize: f32,
    pub outline: *mut DwriteOutline,
}

#[repr(C)]
pub struct GetGlyphOutlineParams32 {
    pub object: u64,
    pub simulations: u32,
    pub glyph: u32,
    pub emsize: f32,
    pub outline: Ptr32,
}

#[repr(C)]
pub struct GetGlyphCountParams {
    pub object: u64,
    pub count: *mut u32,
}

#[repr(C)]
pub struct GetGlyphCountParams32 {
    pub object: u64,
    pub count: Ptr32,
}

#[repr(C)]
pub struct GetGlyphAdvanceParams {
    pub object: u64,
    pub glyph: u32,
    pub mode: u32,
    pub emsize: f32,
    pub advance: *mut i32,
    pub has_contours: *mut u32,
}

#[repr(C)]
pub struct GetGlyphAdvanceParams32 {
    pub object: u64,
    pub glyph: u32,
    pub mode: u32,
    pub emsize: f32,
    pub advance: Ptr32,
    pub has_contours: Ptr32,
}

#[repr(C)]
pub struct GetGlyphBboxParams {
    pub object: u64,
    pub simulations: u32,
    pub glyph: u32,
    pub emsize: f32,
    pub m: Matrix2x2,
    pub bbox: *mut Rect,
}

#[repr(C)]
pub struct GetGlyphBboxParams32 {
    pub object: u64,
    pub simulations: u32,
    pub glyph: u32,
    pub emsize: f32,
    pub m: Matrix2x2,
    pub bbox: Ptr32,
}

#[repr(C)]
pub struct GetGlyphBitmapParams {
    pub object: u64,
    pub simulations: u32,
    pub glyph: u32,
    pub mode: u32,
    pub emsize: f32,
    pub m: Matrix2x2,
    pub bbox: Rect,
    pub pitch: i32,
    pub bitmap: *mut u8,
    pub is_1bpp: *mut u32,
}

#[repr(C)]
pub struct GetGlyphBitmapParams32 {
    pub object: u64,
    pub simulations: u32,
    pub glyph: u32,
    pub mode: u32,
    pub emsize: f32,
    pub m: Matrix2x2,
    pub bbox: Rect,
    pub pitch: i32,
    pub bitmap: Ptr32,
    pub is_1bpp: Ptr32,
}

#[repr(C)]
pub struct GetDesignGlyphMetricsParams {
    pub object: u64,
    pub simulations: u32,
    pub glyph: u32,
    pub upem: u32,
    pub ascent: u32,
    pub metrics: *mut DwriteGlyphMetrics,
}

#[repr(C)]
pub struct GetDesignGlyphMetricsParams32 {
    pub object: u64,
    pub simulations: u32,
    pub glyph: u32,
    pub upem: u32,
    pub ascent: u32,
    pub metrics: Ptr32,
}

// Verified via clang against Wine dlls/dwrite/unixlib.h and dlls/dwrite/freetype.c.
const _: () = {
    assert!(size_of::<Rect>() == 16);
    assert!(size_of::<Matrix2x2>() == 16);
    assert!(size_of::<D2d1Point2f>() == 8);
    assert!(size_of::<DwriteGlyphMetrics>() == 28);

    assert!(size_of::<DwriteOutline>() == 48);
    assert!(offset_of!(DwriteOutline, tags) == 0);
    assert!(offset_of!(DwriteOutline, points) == 24);
    assert!(size_of::<DwriteOutline32>() == 24);
    assert!(offset_of!(DwriteOutline32, tags) == 0);
    assert!(offset_of!(DwriteOutline32, points) == 12);

    assert!(size_of::<CreateFontObjectParams>() == 32);
    assert!(offset_of!(CreateFontObjectParams, size) == 8);
    assert!(offset_of!(CreateFontObjectParams, index) == 16);
    assert!(offset_of!(CreateFontObjectParams, object) == 24);
    assert!(size_of::<CreateFontObjectParams32>() == 24);
    assert!(offset_of!(CreateFontObjectParams32, size) == 8);
    assert!(offset_of!(CreateFontObjectParams32, index) == 16);
    assert!(offset_of!(CreateFontObjectParams32, object) == 20);

    assert!(size_of::<ReleaseFontObjectParams>() == 8);

    assert!(size_of::<GetGlyphOutlineParams>() == 32);
    assert!(offset_of!(GetGlyphOutlineParams, simulations) == 8);
    assert!(offset_of!(GetGlyphOutlineParams, glyph) == 12);
    assert!(offset_of!(GetGlyphOutlineParams, emsize) == 16);
    assert!(offset_of!(GetGlyphOutlineParams, outline) == 24);
    assert!(size_of::<GetGlyphOutlineParams32>() == 24);
    assert!(offset_of!(GetGlyphOutlineParams32, simulations) == 8);
    assert!(offset_of!(GetGlyphOutlineParams32, glyph) == 12);
    assert!(offset_of!(GetGlyphOutlineParams32, emsize) == 16);
    assert!(offset_of!(GetGlyphOutlineParams32, outline) == 20);

    assert!(size_of::<GetGlyphCountParams>() == 16);
    assert!(offset_of!(GetGlyphCountParams, count) == 8);
    assert!(size_of::<GetGlyphCountParams32>() == 16);
    assert!(offset_of!(GetGlyphCountParams32, count) == 8);

    assert!(size_of::<GetGlyphAdvanceParams>() == 40);
    assert!(offset_of!(GetGlyphAdvanceParams, glyph) == 8);
    assert!(offset_of!(GetGlyphAdvanceParams, mode) == 12);
    assert!(offset_of!(GetGlyphAdvanceParams, emsize) == 16);
    assert!(offset_of!(GetGlyphAdvanceParams, advance) == 24);
    assert!(offset_of!(GetGlyphAdvanceParams, has_contours) == 32);
    assert!(size_of::<GetGlyphAdvanceParams32>() == 32);
    assert!(offset_of!(GetGlyphAdvanceParams32, glyph) == 8);
    assert!(offset_of!(GetGlyphAdvanceParams32, mode) == 12);
    assert!(offset_of!(GetGlyphAdvanceParams32, emsize) == 16);
    assert!(offset_of!(GetGlyphAdvanceParams32, advance) == 20);
    assert!(offset_of!(GetGlyphAdvanceParams32, has_contours) == 24);

    assert!(size_of::<GetGlyphBboxParams>() == 48);
    assert!(offset_of!(GetGlyphBboxParams, simulations) == 8);
    assert!(offset_of!(GetGlyphBboxParams, glyph) == 12);
    assert!(offset_of!(GetGlyphBboxParams, emsize) == 16);
    assert!(offset_of!(GetGlyphBboxParams, m) == 20);
    assert!(offset_of!(GetGlyphBboxParams, bbox) == 40);
    assert!(size_of::<GetGlyphBboxParams32>() == 40);
    assert!(offset_of!(GetGlyphBboxParams32, simulations) == 8);
    assert!(offset_of!(GetGlyphBboxParams32, glyph) == 12);
    assert!(offset_of!(GetGlyphBboxParams32, emsize) == 16);
    assert!(offset_of!(GetGlyphBboxParams32, m) == 20);
    assert!(offset_of!(GetGlyphBboxParams32, bbox) == 36);

    assert!(size_of::<GetGlyphBitmapParams>() == 80);
    assert!(offset_of!(GetGlyphBitmapParams, simulations) == 8);
    assert!(offset_of!(GetGlyphBitmapParams, glyph) == 12);
    assert!(offset_of!(GetGlyphBitmapParams, mode) == 16);
    assert!(offset_of!(GetGlyphBitmapParams, emsize) == 20);
    assert!(offset_of!(GetGlyphBitmapParams, m) == 24);
    assert!(offset_of!(GetGlyphBitmapParams, bbox) == 40);
    assert!(offset_of!(GetGlyphBitmapParams, pitch) == 56);
    assert!(offset_of!(GetGlyphBitmapParams, bitmap) == 64);
    assert!(offset_of!(GetGlyphBitmapParams, is_1bpp) == 72);
    assert!(size_of::<GetGlyphBitmapParams32>() == 72);
    assert!(offset_of!(GetGlyphBitmapParams32, simulations) == 8);
    assert!(offset_of!(GetGlyphBitmapParams32, glyph) == 12);
    assert!(offset_of!(GetGlyphBitmapParams32, mode) == 16);
    assert!(offset_of!(GetGlyphBitmapParams32, emsize) == 20);
    assert!(offset_of!(GetGlyphBitmapParams32, m) == 24);
    assert!(offset_of!(GetGlyphBitmapParams32, bbox) == 40);
    assert!(offset_of!(GetGlyphBitmapParams32, pitch) == 56);
    assert!(offset_of!(GetGlyphBitmapParams32, bitmap) == 60);
    assert!(offset_of!(GetGlyphBitmapParams32, is_1bpp) == 64);

    assert!(size_of::<GetDesignGlyphMetricsParams>() == 32);
    assert!(offset_of!(GetDesignGlyphMetricsParams, simulations) == 8);
    assert!(offset_of!(GetDesignGlyphMetricsParams, glyph) == 12);
    assert!(offset_of!(GetDesignGlyphMetricsParams, upem) == 16);
    assert!(offset_of!(GetDesignGlyphMetricsParams, ascent) == 20);
    assert!(offset_of!(GetDesignGlyphMetricsParams, metrics) == 24);
    assert!(size_of::<GetDesignGlyphMetricsParams32>() == 32);
    assert!(offset_of!(GetDesignGlyphMetricsParams32, simulations) == 8);
    assert!(offset_of!(GetDesignGlyphMetricsParams32, glyph) == 12);
    assert!(offset_of!(GetDesignGlyphMetricsParams32, upem) == 16);
    assert!(offset_of!(GetDesignGlyphMetricsParams32, ascent) == 20);
    assert!(offset_of!(GetDesignGlyphMetricsParams32, metrics) == 24);
};
