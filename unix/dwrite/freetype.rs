//! Lazy `dlopen("libfreetype.so.6")` FreeType bridge matching Wine `dlls/dwrite/freetype.c`.

use crate::abi::{
    CreateFontObjectParams, D2d1Point2f, DWRITE_FONT_SIMULATIONS_BOLD,
    DWRITE_FONT_SIMULATIONS_OBLIQUE, DWRITE_MEASURING_MODE_NATURAL,
    DWRITE_RENDERING_MODE1_ALIASED, DwriteGlyphMetrics, DwriteOutline, GetDesignGlyphMetricsParams,
    GetGlyphAdvanceParams, GetGlyphBboxParams, GetGlyphBitmapParams, GetGlyphCountParams,
    GetGlyphOutlineParams, Matrix2x2, OUTLINE_BEGIN_FIGURE, OUTLINE_BEZIER, OUTLINE_END_FIGURE,
    OUTLINE_LINE, Rect, ReleaseFontObjectParams, STATUS_UNSUCCESSFUL,
};
use crate::dlopen::{self, LibHandle};
use crate::runtime::{
    NtStatus, SpinLock, STATUS_DLL_NOT_FOUND, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED,
    STATUS_SUCCESS,
};
use core::ffi::{CStr, c_int, c_long, c_void};
use core::mem::{offset_of, size_of};
use core::ptr;

const LIBFREETYPE_SONAME: &CStr = c"libfreetype.so.6";

const FT_FACE_FLAG_SCALABLE: c_long = 1 << 0;
const FT_LOAD_NO_SCALE: i32 = 1 << 0;
const FT_LOAD_NO_HINTING: i32 = 1 << 1;
const FT_LOAD_NO_BITMAP: i32 = 1 << 3;

const FT_GLYPH_FORMAT_OUTLINE: u32 = 0x6f75_746c; // 'outl'
const FT_GLYPH_FORMAT_BITMAP: u32 = 0x6269_7473; // 'bits'
const FT_PIXEL_MODE_MONO: u8 = 1;
const FT_PIXEL_MODE_GRAY: u8 = 2;
const FT_GLYPH_BBOX_PIXELS: u32 = 3;

type FtLibrary = *mut c_void;
type FtSize = *mut c_void;
type FtError = c_int;
type FtFace = *mut FtFaceRec;
type FtGlyphSlot = *mut FtGlyphSlotRec;
type FtGlyph = *mut FtGlyphRec;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FtVector {
    x: c_long,
    y: c_long,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FtBBox {
    x_min: c_long,
    y_min: c_long,
    x_max: c_long,
    y_max: c_long,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FtMatrix {
    xx: c_long,
    xy: c_long,
    yx: c_long,
    yy: c_long,
}

#[repr(C)]
struct FtGlyphMetrics {
    width: c_long,
    height: c_long,
    hori_bearing_x: c_long,
    hori_bearing_y: c_long,
    hori_advance: c_long,
    vert_bearing_x: c_long,
    vert_bearing_y: c_long,
    vert_advance: c_long,
}

#[repr(C)]
#[derive(Default)]
struct FtBitmap {
    rows: u32,
    width: u32,
    pitch: c_int,
    buffer: *mut u8,
    num_grays: u16,
    pixel_mode: u8,
    palette_mode: u8,
    palette: *mut c_void,
}

#[repr(C)]
struct FtOutline {
    n_contours: i16,
    n_points: i16,
    points: *mut FtVector,
    tags: *mut u8,
    contours: *mut i16,
    flags: c_int,
}

impl Default for FtOutline {
    fn default() -> Self {
        Self {
            n_contours: 0,
            n_points: 0,
            points: ptr::null_mut(),
            tags: ptr::null_mut(),
            contours: ptr::null_mut(),
            flags: 0,
        }
    }
}

#[repr(C)]
struct FtFaceRec {
    _pad0: [u8; 16],
    face_flags: c_long,
    _pad1: [u8; 8],
    num_glyphs: c_long,
    _pad2: [u8; 112],
    glyph: FtGlyphSlot,
}

#[repr(C)]
struct FtGlyphSlotRec {
    _pad0: [u8; 48],
    metrics: FtGlyphMetrics,
    _pad1: [u8; 16],
    advance: FtVector,
    format: u32,
    _pad2: [u8; 52],
    outline: FtOutline,
}

#[repr(C)]
struct FtGlyphRec {
    _pad0: [u8; 16],
    format: u32,
    _pad1: [u8; 4],
    advance: FtVector,
}

#[repr(C)]
struct FtOutlineGlyphRec {
    root: FtGlyphRec,
    outline: FtOutline,
}

#[repr(C)]
struct FtBitmapGlyphRec {
    root: FtGlyphRec,
    left: c_int,
    top: c_int,
    bitmap: FtBitmap,
}

type FtMoveToFn = unsafe extern "C" fn(*const FtVector, *mut c_void) -> c_int;
type FtLineToFn = unsafe extern "C" fn(*const FtVector, *mut c_void) -> c_int;
type FtConicToFn = unsafe extern "C" fn(*const FtVector, *const FtVector, *mut c_void) -> c_int;
type FtCubicToFn =
    unsafe extern "C" fn(*const FtVector, *const FtVector, *const FtVector, *mut c_void) -> c_int;

#[repr(C)]
struct FtOutlineFuncs {
    move_to: FtMoveToFn,
    line_to: FtLineToFn,
    conic_to: FtConicToFn,
    cubic_to: FtCubicToFn,
    shift: c_int,
    delta: c_long,
}

// Verified via clang against /usr/include/freetype2/freetype/*.h.
const _: () = {
    assert!(size_of::<FtVector>() == 16);
    assert!(offset_of!(FtVector, y) == 8);
    assert!(size_of::<FtBBox>() == 32);
    assert!(offset_of!(FtBBox, y_max) == 24);
    assert!(size_of::<FtMatrix>() == 32);
    assert!(offset_of!(FtMatrix, yy) == 24);
    assert!(size_of::<FtGlyphMetrics>() == 64);
    assert!(offset_of!(FtGlyphMetrics, vert_advance) == 56);
    assert!(size_of::<FtBitmap>() == 40);
    assert!(offset_of!(FtBitmap, buffer) == 16);
    assert!(offset_of!(FtBitmap, num_grays) == 24);
    assert!(offset_of!(FtBitmap, pixel_mode) == 26);
    assert!(size_of::<FtOutline>() == 40);
    assert!(offset_of!(FtOutline, points) == 8);
    assert!(offset_of!(FtOutline, tags) == 16);
    assert!(offset_of!(FtOutline, contours) == 24);
    assert!(offset_of!(FtOutline, flags) == 32);
    assert!(offset_of!(FtFaceRec, face_flags) == 16);
    assert!(offset_of!(FtFaceRec, num_glyphs) == 32);
    assert!(offset_of!(FtFaceRec, glyph) == 152);
    assert!(offset_of!(FtGlyphSlotRec, metrics) == 48);
    assert!(offset_of!(FtGlyphSlotRec, advance) == 128);
    assert!(offset_of!(FtGlyphSlotRec, format) == 144);
    assert!(offset_of!(FtGlyphSlotRec, outline) == 200);
    assert!(size_of::<FtGlyphRec>() == 40);
    assert!(offset_of!(FtGlyphRec, format) == 16);
    assert!(offset_of!(FtGlyphRec, advance) == 24);
    assert!(size_of::<FtOutlineGlyphRec>() == 80);
    assert!(offset_of!(FtOutlineGlyphRec, outline) == 40);
    assert!(size_of::<FtBitmapGlyphRec>() == 88);
    assert!(offset_of!(FtBitmapGlyphRec, bitmap) == 48);
    assert!(size_of::<FtOutlineFuncs>() == 48);
    assert!(offset_of!(FtOutlineFuncs, shift) == 32);
    assert!(offset_of!(FtOutlineFuncs, delta) == 40);
};

#[derive(Clone, Copy)]
struct FtFns {
    activate_size: unsafe extern "C" fn(FtSize) -> FtError,
    done_face: unsafe extern "C" fn(FtFace) -> FtError,
    done_freetype: unsafe extern "C" fn(FtLibrary) -> FtError,
    done_glyph: unsafe extern "C" fn(FtGlyph),
    done_size: unsafe extern "C" fn(FtSize) -> FtError,
    get_glyph: unsafe extern "C" fn(FtGlyphSlot, *mut FtGlyph) -> FtError,
    glyph_get_cbox: unsafe extern "C" fn(FtGlyph, u32, *mut FtBBox),
    glyph_transform: unsafe extern "C" fn(FtGlyph, *const FtMatrix, *const FtVector) -> FtError,
    init_freetype: unsafe extern "C" fn(*mut FtLibrary) -> FtError,
    load_glyph: unsafe extern "C" fn(FtFace, u32, i32) -> FtError,
    matrix_multiply: unsafe extern "C" fn(*const FtMatrix, *mut FtMatrix),
    mul_div: unsafe extern "C" fn(c_long, c_long, c_long) -> c_long,
    new_memory_face: unsafe extern "C" fn(FtLibrary, *const u8, c_long, c_long, *mut FtFace) -> FtError,
    new_size: unsafe extern "C" fn(FtFace, *mut FtSize) -> FtError,
    outline_copy: unsafe extern "C" fn(*const FtOutline, *mut FtOutline) -> FtError,
    outline_decompose:
        unsafe extern "C" fn(*mut FtOutline, *const FtOutlineFuncs, *mut c_void) -> FtError,
    outline_done: unsafe extern "C" fn(FtLibrary, *mut FtOutline) -> FtError,
    outline_embolden_xy: unsafe extern "C" fn(*mut FtOutline, c_long, c_long) -> FtError,
    outline_get_bitmap: unsafe extern "C" fn(FtLibrary, *mut FtOutline, *const FtBitmap) -> FtError,
    outline_new: unsafe extern "C" fn(FtLibrary, u32, c_int, *mut FtOutline) -> FtError,
    outline_transform: unsafe extern "C" fn(*const FtOutline, *const FtMatrix),
    outline_translate: unsafe extern "C" fn(*const FtOutline, c_long, c_long),
    set_pixel_sizes: unsafe extern "C" fn(FtFace, u32, u32) -> FtError,
}

static FT_LOCK: SpinLock = SpinLock::new();
static mut FT_HANDLE: Option<LibHandle> = None;
static mut FT_LIBRARY: FtLibrary = ptr::null_mut();
static mut FT_FNS: Option<FtFns> = None;

#[inline]
fn get_state() -> Option<(FtLibrary, FtFns)> {
    FT_LOCK.lock();
    let lib = unsafe { FT_LIBRARY };
    let fns = unsafe { FT_FNS };
    FT_LOCK.unlock();
    match (lib.is_null(), fns) {
        (false, Some(f)) => Some((lib, f)),
        _ => None,
    }
}

fn load_freetype_symbols(lib: LibHandle) -> Option<FtFns> {
    // Check the 5 additional symbols Wine's process_attach validates for parity.
    for extra in [
        c"FT_Get_First_Char",
        c"FT_Get_Kerning",
        c"FT_Get_Sfnt_Table",
        c"FT_Glyph_Copy",
        c"FT_Library_Version",
    ] {
        dlopen::sym::<*mut c_void>(lib, extra)?;
    }

    Some(FtFns {
        activate_size: dlopen::sym(lib, c"FT_Activate_Size")?,
        done_face: dlopen::sym(lib, c"FT_Done_Face")?,
        done_freetype: dlopen::sym(lib, c"FT_Done_FreeType")?,
        done_glyph: dlopen::sym(lib, c"FT_Done_Glyph")?,
        done_size: dlopen::sym(lib, c"FT_Done_Size")?,
        get_glyph: dlopen::sym(lib, c"FT_Get_Glyph")?,
        glyph_get_cbox: dlopen::sym(lib, c"FT_Glyph_Get_CBox")?,
        glyph_transform: dlopen::sym(lib, c"FT_Glyph_Transform")?,
        init_freetype: dlopen::sym(lib, c"FT_Init_FreeType")?,
        load_glyph: dlopen::sym(lib, c"FT_Load_Glyph")?,
        matrix_multiply: dlopen::sym(lib, c"FT_Matrix_Multiply")?,
        mul_div: dlopen::sym(lib, c"FT_MulDiv")?,
        new_memory_face: dlopen::sym(lib, c"FT_New_Memory_Face")?,
        new_size: dlopen::sym(lib, c"FT_New_Size")?,
        outline_copy: dlopen::sym(lib, c"FT_Outline_Copy")?,
        outline_decompose: dlopen::sym(lib, c"FT_Outline_Decompose")?,
        outline_done: dlopen::sym(lib, c"FT_Outline_Done")?,
        outline_embolden_xy: dlopen::sym(lib, c"FT_Outline_EmboldenXY")?,
        outline_get_bitmap: dlopen::sym(lib, c"FT_Outline_Get_Bitmap")?,
        outline_new: dlopen::sym(lib, c"FT_Outline_New")?,
        outline_transform: dlopen::sym(lib, c"FT_Outline_Transform")?,
        outline_translate: dlopen::sym(lib, c"FT_Outline_Translate")?,
        set_pixel_sizes: dlopen::sym(lib, c"FT_Set_Pixel_Sizes")?,
    })
}

pub unsafe extern "C" fn process_attach(_args: *mut c_void) -> NtStatus {
    FT_LOCK.lock();
    let already_init = unsafe {
        !ptr::read(&raw const FT_LIBRARY).is_null() && ptr::read(&raw const FT_FNS).is_some()
    };
    if already_init {
        FT_LOCK.unlock();
        return STATUS_SUCCESS;
    }

    let Some(handle) = dlopen::load_local(LIBFREETYPE_SONAME) else {
        FT_LOCK.unlock();
        return STATUS_DLL_NOT_FOUND;
    };
    let Some(fns) = load_freetype_symbols(handle) else {
        dlopen::close(handle);
        FT_LOCK.unlock();
        return STATUS_UNSUCCESSFUL;
    };

    let mut lib: FtLibrary = ptr::null_mut();
    if unsafe { (fns.init_freetype)(&raw mut lib) } != 0 || lib.is_null() {
        dlopen::close(handle);
        FT_LOCK.unlock();
        return STATUS_UNSUCCESSFUL;
    }

    unsafe {
        FT_HANDLE = Some(handle);
        FT_LIBRARY = lib;
        FT_FNS = Some(fns);
    }
    FT_LOCK.unlock();
    STATUS_SUCCESS
}

pub unsafe extern "C" fn process_detach(_args: *mut c_void) -> NtStatus {
    FT_LOCK.lock();
    let handle = unsafe { ptr::replace(&raw mut FT_HANDLE, None) };
    let lib = unsafe { ptr::replace(&raw mut FT_LIBRARY, ptr::null_mut()) };
    let fns = unsafe { ptr::replace(&raw mut FT_FNS, None) };
    FT_LOCK.unlock();

    if !lib.is_null()
        && let Some(f) = fns
    {
        unsafe {
            let _ = (f.done_freetype)(lib);
        }
    }
    if let Some(h) = handle {
        dlopen::close(h);
    }
    STATUS_SUCCESS
}

#[inline]
fn face_from_object(object: u64) -> FtFace {
    object as usize as FtFace
}

#[inline]
fn is_scalable(face: FtFace) -> bool {
    unsafe { ((*face).face_flags & FT_FACE_FLAG_SCALABLE) != 0 }
}

#[inline]
fn glyph_has_contours(face: FtFace) -> bool {
    let slot = unsafe { (*face).glyph };
    !slot.is_null()
        && unsafe { (*slot).format == FT_GLYPH_FORMAT_OUTLINE && (*slot).outline.n_contours != 0 }
}

unsafe fn set_face_size(fns: &FtFns, face: FtFace, emsize: u32) -> Option<FtSize> {
    if emsize == 0 {
        return None;
    }
    let mut size: FtSize = ptr::null_mut();
    if unsafe { (fns.new_size)(face, &raw mut size) } != 0 || size.is_null() {
        return None;
    }
    if unsafe { (fns.activate_size)(size) } != 0 {
        unsafe {
            let _ = (fns.done_size)(size);
        }
        return None;
    }
    if unsafe { (fns.set_pixel_sizes)(face, emsize, emsize) } != 0 {
        unsafe {
            let _ = (fns.done_size)(size);
        }
        return None;
    }
    Some(size)
}

#[inline]
fn emsize_to_uint(emsize: f32) -> Option<u32> {
    if !emsize.is_finite() || emsize < 1.0 || emsize > (u32::MAX as f32) {
        return None;
    }
    Some(emsize as u32)
}

#[inline]
fn ft_vector_to_d2d_point(v: &FtVector) -> D2d1Point2f {
    D2d1Point2f {
        x: (v.x as f32) / 64.0,
        y: (v.y as f32) / 64.0,
    }
}

struct DecomposeContext {
    outline: *mut DwriteOutline,
    figure_started: bool,
    move_to: bool,
    origin: FtVector,
}

unsafe fn outline_push_tag(outline: *mut DwriteOutline, tag: u8) -> c_int {
    let ol = unsafe { &mut *outline };
    let Some(next) = ol.tags.count.checked_add(1) else {
        return 1;
    };
    if ol.tags.values.is_null() || ol.tags.size < next {
        return 1;
    }
    unsafe {
        *ol.tags.values.add(ol.tags.count) = tag;
    }
    ol.tags.count = next;
    0
}

unsafe fn outline_push_points(outline: *mut DwriteOutline, points: &[D2d1Point2f]) -> c_int {
    let ol = unsafe { &mut *outline };
    let Some(next) = ol.points.count.checked_add(points.len()) else {
        return 1;
    };
    if ol.points.values.is_null() || ol.points.size < next {
        return 1;
    }
    unsafe {
        ptr::copy_nonoverlapping(
            points.as_ptr(),
            ol.points.values.add(ol.points.count),
            points.len(),
        );
    }
    ol.points.count = next;
    0
}

unsafe fn decompose_beginfigure(ctxt: &mut DecomposeContext) -> c_int {
    if !ctxt.move_to {
        return 0;
    }
    let point = ft_vector_to_d2d_point(&ctxt.origin);
    let ret = unsafe { outline_push_tag(ctxt.outline, OUTLINE_BEGIN_FIGURE) };
    if ret != 0 {
        return ret;
    }
    let ret = unsafe { outline_push_points(ctxt.outline, &[point]) };
    if ret != 0 {
        return ret;
    }
    ctxt.figure_started = true;
    ctxt.move_to = false;
    0
}

unsafe extern "C" fn decompose_move_to(to: *const FtVector, user: *mut c_void) -> c_int {
    if to.is_null() || user.is_null() {
        return 1;
    }
    let ctxt = unsafe { &mut *(user as *mut DecomposeContext) };
    if ctxt.figure_started {
        let ret = unsafe { outline_push_tag(ctxt.outline, OUTLINE_END_FIGURE) };
        if ret != 0 {
            return ret;
        }
        ctxt.figure_started = false;
    }
    ctxt.move_to = true;
    ctxt.origin = unsafe { *to };
    0
}

unsafe extern "C" fn decompose_line_to(to: *const FtVector, user: *mut c_void) -> c_int {
    if to.is_null() || user.is_null() {
        return 1;
    }
    let ctxt = unsafe { &mut *(user as *mut DecomposeContext) };
    let to_v = unsafe { *to };
    if ctxt.move_to && to_v.x == ctxt.origin.x && to_v.y == ctxt.origin.y {
        return 0;
    }
    let ret = unsafe { decompose_beginfigure(ctxt) };
    if ret != 0 {
        return ret;
    }
    let point = ft_vector_to_d2d_point(&to_v);
    let ret = unsafe { outline_push_points(ctxt.outline, &[point]) };
    if ret != 0 {
        return ret;
    }
    let ret = unsafe { outline_push_tag(ctxt.outline, OUTLINE_LINE) };
    if ret != 0 {
        return ret;
    }
    ctxt.origin = to_v;
    0
}

unsafe extern "C" fn decompose_conic_to(
    control: *const FtVector,
    to: *const FtVector,
    user: *mut c_void,
) -> c_int {
    if control.is_null() || to.is_null() || user.is_null() {
        return 1;
    }
    let ctxt = unsafe { &mut *(user as *mut DecomposeContext) };
    let ret = unsafe { decompose_beginfigure(ctxt) };
    if ret != 0 {
        return ret;
    }
    let ctrl = unsafe { *control };
    let to_v = unsafe { *to };
    let mut c0 = FtVector {
        x: (2 * ctrl.x + 1) / 3,
        y: (2 * ctrl.y + 1) / 3,
    };
    let mut c1 = c0;
    c0.x += (ctxt.origin.x + 1) / 3;
    c0.y += (ctxt.origin.y + 1) / 3;
    c1.x += (to_v.x + 1) / 3;
    c1.y += (to_v.y + 1) / 3;
    let points = [
        ft_vector_to_d2d_point(&c0),
        ft_vector_to_d2d_point(&c1),
        ft_vector_to_d2d_point(&to_v),
    ];
    let ret = unsafe { outline_push_points(ctxt.outline, &points) };
    if ret != 0 {
        return ret;
    }
    let ret = unsafe { outline_push_tag(ctxt.outline, OUTLINE_BEZIER) };
    if ret != 0 {
        return ret;
    }
    ctxt.origin = to_v;
    0
}

unsafe extern "C" fn decompose_cubic_to(
    control1: *const FtVector,
    control2: *const FtVector,
    to: *const FtVector,
    user: *mut c_void,
) -> c_int {
    if control1.is_null() || control2.is_null() || to.is_null() || user.is_null() {
        return 1;
    }
    let ctxt = unsafe { &mut *(user as *mut DecomposeContext) };
    let ret = unsafe { decompose_beginfigure(ctxt) };
    if ret != 0 {
        return ret;
    }
    let c1 = unsafe { *control1 };
    let c2 = unsafe { *control2 };
    let to_v = unsafe { *to };
    let points = [
        ft_vector_to_d2d_point(&c1),
        ft_vector_to_d2d_point(&c2),
        ft_vector_to_d2d_point(&to_v),
    ];
    ctxt.origin = to_v;
    let ret = unsafe { outline_push_points(ctxt.outline, &points) };
    if ret != 0 {
        return ret;
    }
    unsafe { outline_push_tag(ctxt.outline, OUTLINE_BEZIER) }
}

static DECOMPOSE_FUNCS: FtOutlineFuncs = FtOutlineFuncs {
    move_to: decompose_move_to,
    line_to: decompose_line_to,
    conic_to: decompose_conic_to,
    cubic_to: decompose_cubic_to,
    shift: 0,
    delta: 0,
};

unsafe fn decompose_outline(
    fns: &FtFns,
    ft_outline: *mut FtOutline,
    outline: *mut DwriteOutline,
) -> c_int {
    let mut context = DecomposeContext {
        outline,
        figure_started: false,
        move_to: false,
        origin: FtVector::default(),
    };
    let mut ret = unsafe {
        (fns.outline_decompose)(
            ft_outline,
            &raw const DECOMPOSE_FUNCS,
            (&raw mut context) as *mut c_void,
        )
    };
    if ret == 0 && context.figure_started {
        ret = unsafe { outline_push_tag(outline, OUTLINE_END_FIGURE) };
    }
    ret
}

#[inline]
unsafe fn embolden_glyph_outline(fns: &FtFns, outline: *mut FtOutline, emsize: f32) {
    let strength = unsafe { (fns.mul_div)(emsize as c_long, 1 << 6, 24) };
    unsafe {
        let _ = (fns.outline_embolden_xy)(outline, strength, 0);
    }
}

#[inline]
unsafe fn embolden_glyph(fns: &FtFns, glyph: FtGlyph, emsize: f32) {
    if unsafe { (*glyph).format } != FT_GLYPH_FORMAT_OUTLINE {
        return;
    }
    let outline_glyph = glyph as *mut FtOutlineGlyphRec;
    unsafe { embolden_glyph_outline(fns, &raw mut (*outline_glyph).outline, emsize) };
}

#[inline]
fn matrix_is_finite(m: &Matrix2x2) -> bool {
    m.m11.is_finite() && m.m12.is_finite() && m.m21.is_finite() && m.m22.is_finite()
}

#[inline]
fn matrix_is_identity(m: &Matrix2x2) -> bool {
    m.m11.to_bits() == 1.0_f32.to_bits()
        && m.m12.to_bits() == 0
        && m.m21.to_bits() == 0
        && m.m22.to_bits() == 1.0_f32.to_bits()
}

#[inline]
fn ft_matrix_from_matrix_2x2(m: &Matrix2x2) -> FtMatrix {
    FtMatrix {
        xx: (m.m11 * 65536.0) as c_long,
        xy: (-m.m21 * 65536.0) as c_long,
        yx: (-m.m12 * 65536.0) as c_long,
        yy: (m.m22 * 65536.0) as c_long,
    }
}

unsafe fn get_glyph_transform(
    fns: &FtFns,
    simulations: u32,
    m: &Matrix2x2,
    ret: &mut FtMatrix,
) -> bool {
    *ret = FtMatrix {
        xx: 1 << 16,
        xy: 0,
        yx: 0,
        yy: 1 << 16,
    };
    if matrix_is_identity(m) && simulations == 0 {
        return false;
    }
    if (simulations & DWRITE_FONT_SIMULATIONS_OBLIQUE) != 0 {
        let ftm = FtMatrix {
            xx: 1 << 16,
            xy: (1 << 16) / 3,
            yx: 0,
            yy: 1 << 16,
        };
        unsafe { (fns.matrix_multiply)(&raw const ftm, ret) };
    }
    let ftm = ft_matrix_from_matrix_2x2(m);
    unsafe { (fns.matrix_multiply)(&raw const ftm, ret) };
    true
}

pub unsafe extern "C" fn create_font_object(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const CreateFontObjectParams) };
    if params.object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { *params.object = 0 };

    let Some((lib, fns)) = get_state() else {
        return STATUS_UNSUCCESSFUL;
    };
    if params.data.is_null()
        || params.size == 0
        || params.size > (c_long::MAX as u64)
        || params.index > (c_long::MAX as u32)
    {
        return STATUS_INVALID_PARAMETER;
    }

    let mut face: FtFace = ptr::null_mut();
    let fterror = unsafe {
        (fns.new_memory_face)(
            lib,
            params.data as *const u8,
            params.size as c_long,
            params.index as c_long,
            &raw mut face,
        )
    };
    if fterror != 0 || face.is_null() {
        return STATUS_UNSUCCESSFUL;
    }
    unsafe { *params.object = face as usize as u64 };
    STATUS_SUCCESS
}

pub unsafe extern "C" fn release_font_object(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const ReleaseFontObjectParams) };
    if params.object == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((_, fns)) = get_state() else {
        return STATUS_UNSUCCESSFUL;
    };
    unsafe {
        let _ = (fns.done_face)(face_from_object(params.object));
    }
    STATUS_SUCCESS
}

pub unsafe extern "C" fn get_glyph_outline(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetGlyphOutlineParams) };
    if params.object == 0 || params.outline.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((_, fns)) = get_state() else {
        return STATUS_UNSUCCESSFUL;
    };
    let Some(emsize_u32) = emsize_to_uint(params.emsize) else {
        return STATUS_UNSUCCESSFUL;
    };

    let face = face_from_object(params.object);
    let Some(size) = (unsafe { set_face_size(&fns, face, emsize_u32) }) else {
        return STATUS_UNSUCCESSFUL;
    };

    let status = if unsafe { (fns.load_glyph)(face, params.glyph, FT_LOAD_NO_BITMAP) } != 0 {
        STATUS_UNSUCCESSFUL
    } else {
        let slot = unsafe { (*face).glyph };
        if slot.is_null() {
            STATUS_UNSUCCESSFUL
        } else {
            let ft_outline = unsafe { &raw mut (*slot).outline };
            let ol = unsafe { &mut *params.outline };
            if !ol.points.values.is_null() {
                if ol.tags.values.is_null() {
                    STATUS_INVALID_PARAMETER
                } else {
                    if (params.simulations & DWRITE_FONT_SIMULATIONS_BOLD) != 0 {
                        unsafe { embolden_glyph_outline(&fns, ft_outline, params.emsize) };
                    }
                    let m = FtMatrix {
                        xx: 1 << 16,
                        xy: if (params.simulations & DWRITE_FONT_SIMULATIONS_OBLIQUE) != 0 {
                            (1 << 16) / 3
                        } else {
                            0
                        },
                        yx: 0,
                        yy: -(1 << 16),
                    };
                    unsafe { (fns.outline_transform)(ft_outline, &raw const m) };
                    if unsafe { decompose_outline(&fns, ft_outline, params.outline) } == 0 {
                        STATUS_SUCCESS
                    } else {
                        STATUS_UNSUCCESSFUL
                    }
                }
            } else {
                let n_points = unsafe { (*ft_outline).n_points.max(0) as usize };
                let n_contours = unsafe { (*ft_outline).n_contours.max(0) as usize };
                ol.points.count = n_points.saturating_mul(3);
                ol.tags.count = n_points.saturating_add(n_contours.saturating_mul(2));
                STATUS_SUCCESS
            }
        }
    };

    unsafe {
        let _ = (fns.done_size)(size);
    }
    status
}

pub unsafe extern "C" fn get_glyph_count(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetGlyphCountParams) };
    if params.count.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if params.object == 0 {
        unsafe { *params.count = 0 };
        return STATUS_INVALID_PARAMETER;
    }
    let face = face_from_object(params.object);
    let num_glyphs = unsafe { (*face).num_glyphs.max(0) as u32 };
    unsafe { *params.count = num_glyphs };
    STATUS_SUCCESS
}

pub unsafe extern "C" fn get_glyph_advance(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetGlyphAdvanceParams) };
    if params.advance.is_null() || params.has_contours.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        *params.advance = 0;
        *params.has_contours = 0;
    }
    if params.object == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((_, fns)) = get_state() else {
        return STATUS_UNSUCCESSFUL;
    };
    let Some(emsize_u32) = emsize_to_uint(params.emsize) else {
        return STATUS_UNSUCCESSFUL;
    };

    let face = face_from_object(params.object);
    let Some(size) = (unsafe { set_face_size(&fns, face, emsize_u32) }) else {
        return STATUS_UNSUCCESSFUL;
    };

    let load_flags = if params.mode == DWRITE_MEASURING_MODE_NATURAL {
        FT_LOAD_NO_HINTING
    } else {
        0
    };
    let status = if unsafe { (fns.load_glyph)(face, params.glyph, load_flags) } != 0 {
        STATUS_UNSUCCESSFUL
    } else {
        let slot = unsafe { (*face).glyph };
        if slot.is_null() {
            STATUS_UNSUCCESSFUL
        } else {
            unsafe {
                *params.advance = ((*slot).advance.x >> 6) as i32;
                *params.has_contours = glyph_has_contours(face) as u32;
            }
            STATUS_SUCCESS
        }
    };

    unsafe {
        let _ = (fns.done_size)(size);
    }
    status
}

pub unsafe extern "C" fn get_glyph_bbox(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetGlyphBboxParams) };
    if params.bbox.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        *params.bbox = Rect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
    }
    if params.object == 0 || !matrix_is_finite(&params.m) {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((_, fns)) = get_state() else {
        return STATUS_UNSUCCESSFUL;
    };
    let Some(emsize_u32) = emsize_to_uint(params.emsize) else {
        return STATUS_UNSUCCESSFUL;
    };

    let face = face_from_object(params.object);
    let Some(size) = (unsafe { set_face_size(&fns, face, emsize_u32) }) else {
        return STATUS_UNSUCCESSFUL;
    };

    let mut m = FtMatrix::default();
    let needs_transform =
        is_scalable(face) && unsafe { get_glyph_transform(&fns, params.simulations, &params.m, &mut m) };
    let load_flags = if needs_transform { FT_LOAD_NO_BITMAP } else { 0 };
    if unsafe { (fns.load_glyph)(face, params.glyph, load_flags) } != 0 {
        unsafe {
            let _ = (fns.done_size)(size);
        }
        return STATUS_UNSUCCESSFUL;
    }

    let slot = unsafe { (*face).glyph };
    let mut glyph: FtGlyph = ptr::null_mut();
    if slot.is_null() || unsafe { (fns.get_glyph)(slot, &raw mut glyph) } != 0 || glyph.is_null() {
        unsafe {
            let _ = (fns.done_size)(size);
        }
        return STATUS_UNSUCCESSFUL;
    }

    if needs_transform {
        if (params.simulations & DWRITE_FONT_SIMULATIONS_BOLD) != 0 {
            unsafe { embolden_glyph(&fns, glyph, params.emsize) };
        }
        unsafe {
            let _ = (fns.glyph_transform)(glyph, &raw const m, ptr::null());
        }
    }

    let mut bbox = FtBBox::default();
    unsafe {
        (fns.glyph_get_cbox)(glyph, FT_GLYPH_BBOX_PIXELS, &raw mut bbox);
        (fns.done_glyph)(glyph);
        let _ = (fns.done_size)(size);
        *params.bbox = Rect {
            left: bbox.x_min as i32,
            top: (-bbox.y_max) as i32,
            right: bbox.x_max as i32,
            bottom: (-bbox.y_min) as i32,
        };
    }
    STATUS_SUCCESS
}

unsafe fn render_outline_bitmap(
    lib: FtLibrary,
    fns: &FtFns,
    params: &GetGlyphBitmapParams,
    glyph: FtGlyph,
    pixel_mode: u8,
) -> NtStatus {
    let Some(width) = params.bbox.right.checked_sub(params.bbox.left) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(height) = params.bbox.bottom.checked_sub(params.bbox.top) else {
        return STATUS_INVALID_PARAMETER;
    };
    if width <= 0 || height <= 0 {
        return STATUS_SUCCESS;
    }
    if params.bitmap.is_null() || params.pitch <= 0 {
        return STATUS_INVALID_PARAMETER;
    }

    let outline_glyph = glyph as *const FtOutlineGlyphRec;
    let src = unsafe { &(*outline_glyph).outline };
    if src.n_points < 0 || src.n_contours < 0 {
        return STATUS_UNSUCCESSFUL;
    }

    let ft_bitmap = FtBitmap {
        width: width as u32,
        rows: height as u32,
        pitch: params.pitch,
        buffer: params.bitmap,
        num_grays: 0,
        pixel_mode,
        palette_mode: 0,
        palette: ptr::null_mut(),
    };

    let mut copy = FtOutline::default();
    if unsafe { (fns.outline_new)(lib, src.n_points as u32, src.n_contours as c_int, &raw mut copy) }
        != 0
    {
        return STATUS_UNSUCCESSFUL;
    }
    let status = if unsafe { (fns.outline_copy)(src, &raw mut copy) } != 0 {
        STATUS_UNSUCCESSFUL
    } else {
        unsafe {
            (fns.outline_translate)(
                &raw const copy,
                (-(params.bbox.left as c_long)) << 6,
                (params.bbox.bottom as c_long) << 6,
            );
        }
        if unsafe { (fns.outline_get_bitmap)(lib, &raw mut copy, &raw const ft_bitmap) } == 0 {
            STATUS_SUCCESS
        } else {
            STATUS_UNSUCCESSFUL
        }
    };
    unsafe {
        let _ = (fns.outline_done)(lib, &raw mut copy);
    }
    status
}

unsafe fn copy_mono_bitmap(params: &GetGlyphBitmapParams, glyph: FtGlyph) -> NtStatus {
    let Some(height) = params.bbox.bottom.checked_sub(params.bbox.top) else {
        return STATUS_INVALID_PARAMETER;
    };
    if height <= 0 {
        return STATUS_SUCCESS;
    }
    let bmp_glyph = glyph as *const FtBitmapGlyphRec;
    let ft_bitmap = unsafe { &(*bmp_glyph).bitmap };
    if ft_bitmap.buffer.is_null() {
        return STATUS_SUCCESS;
    }
    if params.bitmap.is_null() || params.pitch <= 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let src_bytes_per_row = ft_bitmap.width.saturating_add(7) >> 3;
    let w = (params.pitch as u32).min(src_bytes_per_row) as usize;
    let h = (height as u32).min(ft_bitmap.rows) as usize;
    if w == 0 || h == 0 {
        return STATUS_SUCCESS;
    }
    let mut src = ft_bitmap.buffer;
    let mut dst = params.bitmap;
    let src_stride = ft_bitmap.pitch as isize;
    let dst_stride = params.pitch as usize;
    for _ in 0..h {
        unsafe {
            ptr::copy_nonoverlapping(src, dst, w);
            src = src.offset(src_stride);
            dst = dst.add(dst_stride);
        }
    }
    STATUS_SUCCESS
}

pub unsafe extern "C" fn get_glyph_bitmap(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetGlyphBitmapParams) };
    if params.is_1bpp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { *params.is_1bpp = 0 };
    if params.object == 0 || !matrix_is_finite(&params.m) {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((lib, fns)) = get_state() else {
        return STATUS_UNSUCCESSFUL;
    };
    let Some(emsize_u32) = emsize_to_uint(params.emsize) else {
        return STATUS_UNSUCCESSFUL;
    };

    let face = face_from_object(params.object);
    let Some(size) = (unsafe { set_face_size(&fns, face, emsize_u32) }) else {
        return STATUS_UNSUCCESSFUL;
    };

    let mut m = FtMatrix::default();
    let needs_transform =
        is_scalable(face) && unsafe { get_glyph_transform(&fns, params.simulations, &params.m, &mut m) };
    let load_flags = if needs_transform { FT_LOAD_NO_BITMAP } else { 0 };
    if unsafe { (fns.load_glyph)(face, params.glyph, load_flags) } != 0 {
        unsafe {
            let _ = (fns.done_size)(size);
        }
        return STATUS_UNSUCCESSFUL;
    }

    let slot = unsafe { (*face).glyph };
    let mut glyph: FtGlyph = ptr::null_mut();
    if slot.is_null() || unsafe { (fns.get_glyph)(slot, &raw mut glyph) } != 0 || glyph.is_null() {
        unsafe {
            let _ = (fns.done_size)(size);
        }
        return STATUS_UNSUCCESSFUL;
    }

    if needs_transform {
        if (params.simulations & DWRITE_FONT_SIMULATIONS_BOLD) != 0 {
            unsafe { embolden_glyph(&fns, glyph, params.emsize) };
        }
        unsafe {
            let _ = (fns.glyph_transform)(glyph, &raw const m, ptr::null());
        }
    }

    let fmt = unsafe { (*glyph).format };
    let status = if params.mode == DWRITE_RENDERING_MODE1_ALIASED {
        unsafe { *params.is_1bpp = 1 };
        match fmt {
            FT_GLYPH_FORMAT_OUTLINE => unsafe {
                render_outline_bitmap(lib, &fns, params, glyph, FT_PIXEL_MODE_MONO)
            },
            FT_GLYPH_FORMAT_BITMAP => unsafe { copy_mono_bitmap(params, glyph) },
            _ => STATUS_SUCCESS,
        }
    } else {
        unsafe { *params.is_1bpp = 0 };
        match fmt {
            FT_GLYPH_FORMAT_OUTLINE => unsafe {
                render_outline_bitmap(lib, &fns, params, glyph, FT_PIXEL_MODE_GRAY)
            },
            FT_GLYPH_FORMAT_BITMAP => {
                unsafe { *params.is_1bpp = 1 };
                unsafe { copy_mono_bitmap(params, glyph) }
            }
            _ => STATUS_NOT_IMPLEMENTED,
        }
    };

    unsafe {
        (fns.done_glyph)(glyph);
        let _ = (fns.done_size)(size);
    }
    status
}

pub unsafe extern "C" fn get_design_glyph_metrics(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetDesignGlyphMetricsParams) };
    if params.object == 0 || params.metrics.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { *params.metrics = DwriteGlyphMetrics::default() };
    let Some((_, fns)) = get_state() else {
        return STATUS_UNSUCCESSFUL;
    };

    let face = face_from_object(params.object);
    let Some(size) = (unsafe { set_face_size(&fns, face, params.upem) }) else {
        return STATUS_UNSUCCESSFUL;
    };

    let status = if unsafe { (fns.load_glyph)(face, params.glyph, FT_LOAD_NO_SCALE) } != 0 {
        STATUS_UNSUCCESSFUL
    } else {
        let slot = unsafe { (*face).glyph };
        if slot.is_null() {
            STATUS_UNSUCCESSFUL
        } else {
            let metrics = unsafe { &(*slot).metrics };
            let top_side_bearing = (params.ascent as c_long - metrics.hori_bearing_y) as i32;
            let mut out = DwriteGlyphMetrics {
                left_side_bearing: metrics.hori_bearing_x as i32,
                advance_width: metrics.hori_advance as u32,
                right_side_bearing: (metrics.hori_advance - metrics.hori_bearing_x - metrics.width)
                    as i32,
                top_side_bearing,
                advance_height: metrics.vert_advance as u32,
                bottom_side_bearing: (metrics.vert_advance
                    - metrics.height
                    - (top_side_bearing as c_long)) as i32,
                vertical_origin_y: params.ascent as i32,
            };
            if (params.simulations & DWRITE_FONT_SIMULATIONS_BOLD) != 0
                && glyph_has_contours(face)
                && out.advance_width != 0
            {
                out.advance_width = out
                    .advance_width
                    .wrapping_add(params.upem.wrapping_add(49) / 50);
            }
            unsafe { *params.metrics = out };
            STATUS_SUCCESS
        }
    };

    unsafe {
        let _ = (fns.done_size)(size);
    }
    status
}
