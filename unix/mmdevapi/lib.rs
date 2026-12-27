//! `#![no_std]` Rust ELF replacement for Wine's `x86_64-unix/mmdevapi.so`.
//!
//! Pure-Rust spatial audio lifecycle and constant-power stereo panning matching
//! the 6-entry `__wine_unix_call_funcs` / `__wine_unix_call_wow64_funcs` ABI of
//! `dlls/mmdevapi/unix/spatial.c` with zero `libm`, `libpthread`, or `dlopen`.

#![no_std]

#[path = "../common/runtime.rs"]
mod runtime;

use core::arch::x86_64::{_mm_cvtss_f32, _mm_set_ss, _mm_sqrt_ss};
use core::ffi::{c_char, c_void};
use core::mem::{offset_of, size_of};
use runtime::{
    NtStatus, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_SUCCESS, UnixlibEntry,
};

const STATUS_INSUFFICIENT_RESOURCES: NtStatus = 0xC000_009A;
const SPATIAL_MAX_SLOTS: usize = 128;

unsafe extern "C" {
    fn getenv(name: *const c_char) -> *mut c_char;
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
}

#[repr(C)]
struct SpatialInitParams {
    rate: u32,
    frames: u32,
    handle: u64,
}

#[repr(C)]
struct SpatialReleaseParams {
    handle: u64,
}

#[repr(C)]
struct SpatialObjectParams {
    handle: u64,
    slot: u32,
}

#[repr(C)]
struct SpatialMixObject {
    buffer: u64,
    slot: u32,
    pos: [f32; 3],
    volume: f32,
}

#[repr(C)]
struct SpatialMixParams {
    handle: u64,
    frames: u32,
    count: u32,
    objects: u64,
    out_l: u64,
    out_r: u64,
}

const _: () = {
    assert!(size_of::<SpatialInitParams>() == 16);
    assert!(offset_of!(SpatialInitParams, handle) == 8);
    assert!(size_of::<SpatialReleaseParams>() == 8);
    assert!(size_of::<SpatialObjectParams>() == 16);
    assert!(offset_of!(SpatialObjectParams, slot) == 8);
    assert!(size_of::<SpatialMixObject>() == 32);
    assert!(offset_of!(SpatialMixObject, pos) == 12);
    assert!(offset_of!(SpatialMixObject, volume) == 24);
    assert!(size_of::<SpatialMixParams>() == 40);
    assert!(offset_of!(SpatialMixParams, objects) == 16);
    assert!(offset_of!(SpatialMixParams, out_l) == 24);
    assert!(offset_of!(SpatialMixParams, out_r) == 32);
};

struct SpatialEngine {
    frames: u32,
    slots: [bool; SPATIAL_MAX_SLOTS],
    bass_on: bool,
    bass_g: f32,
    bass_a: f32,
    lp_l: f32,
    lp_r: f32,
}

#[inline]
fn sqrt_f32(x: f32) -> f32 {
    unsafe { _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(x))) }
}

/// Off for `0`, `n`, `f`, and `off` (case-insensitive); on otherwise.
#[inline]
unsafe fn bass_env_on(v: *const u8) -> bool {
    let c0 = unsafe { *v };
    if c0 == b'0' || c0 == b'n' || c0 == b'N' || c0 == b'f' || c0 == b'F' {
        return false;
    }
    if c0 == b'o' || c0 == b'O' {
        let c1 = unsafe { *v.add(1) };
        if c1 == b'f' || c1 == b'F' {
            return false;
        }
    }
    true
}

/// Minimal decimal float parser avoiding glibc `strtod`/`__isoc23_strtod` symbols.
unsafe fn parse_f32(mut p: *const u8) -> f32 {
    while unsafe { *p } == b' ' || unsafe { *p } == b'\t' {
        p = unsafe { p.add(1) };
    }
    let neg = if unsafe { *p } == b'-' {
        p = unsafe { p.add(1) };
        true
    } else {
        if unsafe { *p } == b'+' {
            p = unsafe { p.add(1) };
        }
        false
    };
    let mut val = 0.0_f64;
    let mut saw_digit = false;
    while (unsafe { *p }).is_ascii_digit() {
        saw_digit = true;
        val = val * 10.0 + ((unsafe { *p } - b'0') as f64);
        p = unsafe { p.add(1) };
    }
    if unsafe { *p } == b'.' {
        p = unsafe { p.add(1) };
        let mut frac = 0.1_f64;
        while (unsafe { *p }).is_ascii_digit() {
            saw_digit = true;
            val += ((unsafe { *p } - b'0') as f64) * frac;
            frac *= 0.1;
            p = unsafe { p.add(1) };
        }
    }
    if !saw_digit {
        return f32::NAN;
    }
    if neg { -val as f32 } else { val as f32 }
}

fn buffer_is_silent(samples: &[f32]) -> bool {
    samples.iter().all(|&s| s == 0.0)
}

unsafe extern "C" fn spatial_init(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut SpatialInitParams) };
    if params.frames == 0
        || params.rate == 0
        || params.rate > i32::MAX as u32
        || params.frames > (i32::MAX as u32) / (2 * size_of::<f32>() as u32)
    {
        return STATUS_INVALID_PARAMETER;
    }

    let raw = unsafe { calloc(1, size_of::<SpatialEngine>()) as *mut SpatialEngine };
    if raw.is_null() {
        return STATUS_NO_MEMORY;
    }

    let bass = unsafe { getenv(c"WINE_SPATIAL_BASS".as_ptr()) as *const u8 };
    let gain = unsafe { getenv(c"WINE_SPATIAL_BASS_GAIN".as_ptr()) as *const u8 };
    let hz = unsafe { getenv(c"WINE_SPATIAL_BASS_HZ".as_ptr()) as *const u8 };

    let on = bass.is_null() || unsafe { bass_env_on(bass) };
    let mut fc = if !hz.is_null() && unsafe { *hz } != 0 {
        unsafe { parse_f32(hz) }
    } else {
        500.0
    };
    let mut g = if !gain.is_null() && unsafe { *gain } != 0 {
        unsafe { parse_f32(gain) }
    } else {
        0.48
    };

    if !(g >= 0.0) {
        g = 0.0;
    }
    if g > 1.0 {
        g = 1.0;
    }
    if !(fc > 0.0) || fc > (params.rate as f32) * 0.5 {
        fc = 500.0;
    }
    let mut a = 2.0 * core::f32::consts::PI * fc / (params.rate as f32);
    if a > 1.0 {
        a = 1.0;
    }

    unsafe {
        (*raw).frames = params.frames;
        (*raw).bass_g = g;
        (*raw).bass_a = a;
        (*raw).bass_on = on && g < 1.0;
    }
    params.handle = raw as usize as u64;
    STATUS_SUCCESS
}

unsafe extern "C" fn spatial_release(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SpatialReleaseParams) };
    if params.handle == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { free(params.handle as usize as *mut c_void) };
    STATUS_SUCCESS
}

unsafe extern "C" fn spatial_object_add(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut SpatialObjectParams) };
    if params.handle == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let engine = unsafe { &mut *(params.handle as usize as *mut SpatialEngine) };
    for (idx, active) in engine.slots.iter_mut().enumerate() {
        if !*active {
            *active = true;
            params.slot = idx as u32;
            return STATUS_SUCCESS;
        }
    }
    STATUS_INSUFFICIENT_RESOURCES
}

unsafe extern "C" fn spatial_object_remove(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SpatialObjectParams) };
    if params.handle == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let engine = unsafe { &mut *(params.handle as usize as *mut SpatialEngine) };
    let slot = params.slot as usize;
    if slot >= SPATIAL_MAX_SLOTS || !engine.slots[slot] {
        return STATUS_INVALID_PARAMETER;
    }
    engine.slots[slot] = false;
    STATUS_SUCCESS
}

unsafe extern "C" fn spatial_mix(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SpatialMixParams) };
    if params.handle == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let engine = unsafe { &mut *(params.handle as usize as *mut SpatialEngine) };
    if params.frames != engine.frames || params.count as usize > SPATIAL_MAX_SLOTS {
        return STATUS_INVALID_PARAMETER;
    }
    let frames = params.frames as usize;
    if frames == 0 || (params.count == 0 && !engine.bass_on) {
        return STATUS_SUCCESS;
    }
    if params.out_l == 0 || params.out_r == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if params.count > 0 && params.objects == 0 {
        return STATUS_INVALID_PARAMETER;
    }

    let out_l = unsafe { core::slice::from_raw_parts_mut(params.out_l as usize as *mut f32, frames) };
    let out_r = unsafe { core::slice::from_raw_parts_mut(params.out_r as usize as *mut f32, frames) };
    let objs = if params.count > 0 {
        unsafe {
            core::slice::from_raw_parts(
                params.objects as usize as *const SpatialMixObject,
                params.count as usize,
            )
        }
    } else {
        &[]
    };

    for obj in objs {
        let slot = obj.slot as usize;
        if slot >= SPATIAL_MAX_SLOTS || !engine.slots[slot] || obj.buffer == 0 {
            continue;
        }
        let input = unsafe { core::slice::from_raw_parts(obj.buffer as usize as *const f32, frames) };
        if buffer_is_silent(input) {
            continue;
        }
        let len = sqrt_f32(
            obj.pos[0] * obj.pos[0] + obj.pos[1] * obj.pos[1] + obj.pos[2] * obj.pos[2],
        );
        let nx = if len > 0.0 {
            let v = obj.pos[0] / len;
            if v < -1.0 {
                -1.0
            } else if v > 1.0 {
                1.0
            } else {
                v
            }
        } else {
            0.0
        };
        let pan = (nx + 1.0) * 0.5;
        let vol = if obj.volume.is_nan() { 0.0 } else { obj.volume };
        let gain_l = sqrt_f32(1.0 - pan) * vol;
        let gain_r = sqrt_f32(pan) * vol;

        for f in 0..frames {
            out_l[f] += input[f] * gain_l;
            out_r[f] += input[f] * gain_r;
        }
    }

    if engine.bass_on {
        let a = engine.bass_a;
        let g1 = 1.0 - engine.bass_g;
        for f in 0..frames {
            engine.lp_l += a * (out_l[f] - engine.lp_l);
            engine.lp_r += a * (out_r[f] - engine.lp_r);
            out_l[f] -= g1 * engine.lp_l;
            out_r[f] -= g1 * engine.lp_r;
        }
    }

    STATUS_SUCCESS
}

unsafe extern "C" fn spatial_available(_args: *mut c_void) -> NtStatus {
    STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; 6] = [
    spatial_init,
    spatial_release,
    spatial_object_add,
    spatial_object_remove,
    spatial_mix,
    spatial_available,
];

#[unsafe(no_mangle)]
pub static __wine_unix_call_wow64_funcs: [UnixlibEntry; 6] = [
    spatial_init,
    spatial_release,
    spatial_object_add,
    spatial_object_remove,
    spatial_mix,
    spatial_available,
];
