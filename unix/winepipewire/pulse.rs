//! Lazy `dlopen("libpulse.so.0")` render-only PCM fallback using PulseAudio's C API
//! fed from the wait-free SPSC ring buffer.

use crate::abi::*;
use crate::dlopen;
use crate::ring::{SpscRing, target_quantum_frames};
use crate::runtime::SpinLock;
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

const PA_LIB_SONAME: &core::ffi::CStr = c"libpulse.so.0";

const PA_SAMPLE_U8: c_int = 0;
const PA_SAMPLE_ALAW: c_int = 1;
const PA_SAMPLE_ULAW: c_int = 2;
const PA_SAMPLE_S16LE: c_int = 3;
const PA_SAMPLE_FLOAT32LE: c_int = 5;
const PA_SAMPLE_S32LE: c_int = 7;
const PA_SAMPLE_S24LE: c_int = 9;

const PA_CONTEXT_READY: c_int = 4;
const PA_CONTEXT_FAILED: c_int = 5;
const PA_CONTEXT_TERMINATED: c_int = 6;

const PA_STREAM_READY: c_int = 2;
const PA_STREAM_FAILED: c_int = 3;
const PA_STREAM_TERMINATED: c_int = 4;

const PA_STREAM_START_CORKED: u32 = 1;
const PA_STREAM_INTERPOLATE_TIMING: u32 = 2;
const PA_STREAM_ADJUST_LATENCY: u32 = 8192;

#[repr(C)]
struct PaSampleSpec {
    format: c_int,
    rate: u32,
    channels: u8,
}

#[repr(C)]
struct PaBufferAttr {
    maxlength: u32,
    tlength: u32,
    prebuf: u32,
    minreq: u32,
    fragsize: u32,
}

type PaMainloopNewFn = unsafe extern "C" fn() -> *mut c_void;
type PaMainloopFreeFn = unsafe extern "C" fn(*mut c_void);
type PaMainloopGetApiFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type PaMainloopIterateFn = unsafe extern "C" fn(*mut c_void, c_int, *mut c_int) -> c_int;

type PaThreadedNewFn = unsafe extern "C" fn() -> *mut c_void;
type PaThreadedFreeFn = unsafe extern "C" fn(*mut c_void);
type PaThreadedStartFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type PaThreadedStopFn = unsafe extern "C" fn(*mut c_void);
type PaThreadedLockFn = unsafe extern "C" fn(*mut c_void);
type PaThreadedUnlockFn = unsafe extern "C" fn(*mut c_void);
type PaThreadedWaitFn = unsafe extern "C" fn(*mut c_void);
type PaThreadedSignalFn = unsafe extern "C" fn(*mut c_void, c_int);
type PaThreadedGetApiFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;

type PaContextNewFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
type PaContextSetStateCbFn =
    unsafe extern "C" fn(*mut c_void, Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>, *mut c_void);
type PaContextConnectFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, u32, *const c_void) -> c_int;
type PaContextDisconnectFn = unsafe extern "C" fn(*mut c_void);
type PaContextUnrefFn = unsafe extern "C" fn(*mut c_void);
type PaContextGetStateFn = unsafe extern "C" fn(*mut c_void) -> c_int;

type PaStreamNewFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, *const PaSampleSpec, *const c_void) -> *mut c_void;
type PaStreamSetStateCbFn =
    unsafe extern "C" fn(*mut c_void, Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>, *mut c_void);
type PaStreamSetWriteCbFn =
    unsafe extern "C" fn(*mut c_void, Option<unsafe extern "C" fn(*mut c_void, usize, *mut c_void)>, *mut c_void);
type PaStreamConnectPlaybackFn = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const PaBufferAttr,
    u32,
    *const c_void,
    *mut c_void,
) -> c_int;
type PaStreamDisconnectFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type PaStreamUnrefFn = unsafe extern "C" fn(*mut c_void);
type PaStreamGetStateFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type PaStreamBeginWriteFn =
    unsafe extern "C" fn(*mut c_void, *mut *mut c_void, *mut usize) -> c_int;
type PaStreamWriteFn = unsafe extern "C" fn(
    *mut c_void,
    *const c_void,
    usize,
    Option<unsafe extern "C" fn(*mut c_void)>,
    i64,
    c_int,
) -> c_int;
type PaStreamCorkFn = unsafe extern "C" fn(
    *mut c_void,
    c_int,
    Option<unsafe extern "C" fn(*mut c_void, c_int, *mut c_void)>,
    *mut c_void,
) -> *mut c_void;
type PaStreamFlushFn = unsafe extern "C" fn(
    *mut c_void,
    Option<unsafe extern "C" fn(*mut c_void, c_int, *mut c_void)>,
    *mut c_void,
) -> *mut c_void;
type PaOperationUnrefFn = unsafe extern "C" fn(*mut c_void);

unsafe extern "C" {
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
    fn usleep(usec: u32) -> c_int;
}

pub struct PaApi {
    _handle: dlopen::LibHandle,
    ml_new: PaMainloopNewFn,
    ml_free: PaMainloopFreeFn,
    ml_get_api: PaMainloopGetApiFn,
    ml_iterate: PaMainloopIterateFn,
    tml_new: PaThreadedNewFn,
    tml_free: PaThreadedFreeFn,
    tml_start: PaThreadedStartFn,
    tml_stop: PaThreadedStopFn,
    tml_lock: PaThreadedLockFn,
    tml_unlock: PaThreadedUnlockFn,
    tml_wait: PaThreadedWaitFn,
    tml_signal: PaThreadedSignalFn,
    tml_get_api: PaThreadedGetApiFn,
    ctx_new: PaContextNewFn,
    ctx_set_state_cb: PaContextSetStateCbFn,
    ctx_connect: PaContextConnectFn,
    ctx_disconnect: PaContextDisconnectFn,
    ctx_unref: PaContextUnrefFn,
    ctx_get_state: PaContextGetStateFn,
    st_new: PaStreamNewFn,
    st_set_state_cb: PaStreamSetStateCbFn,
    st_set_write_cb: PaStreamSetWriteCbFn,
    st_connect_playback: PaStreamConnectPlaybackFn,
    st_disconnect: PaStreamDisconnectFn,
    st_unref: PaStreamUnrefFn,
    st_get_state: PaStreamGetStateFn,
    st_begin_write: PaStreamBeginWriteFn,
    st_write: PaStreamWriteFn,
    st_cork: PaStreamCorkFn,
    st_flush: PaStreamFlushFn,
    op_unref: PaOperationUnrefFn,
}

static PA_API_LOCK: SpinLock = SpinLock::new();
static mut PA_API: Option<PaApi> = None;
static mut PA_LOAD_FAILED: bool = false;

fn get_api() -> Option<&'static PaApi> {
    PA_API_LOCK.lock();
    let res = unsafe {
        let slot = &raw mut PA_API;
        if let Some(ref api) = *slot {
            Some(api as *const PaApi)
        } else if PA_LOAD_FAILED {
            None
        } else {
            match load_api() {
                Some(api) => {
                    *slot = Some(api);
                    (*slot).as_ref().map(|a| a as *const PaApi)
                }
                None => {
                    PA_LOAD_FAILED = true;
                    None
                }
            }
        }
    };
    PA_API_LOCK.unlock();
    res.map(|p| unsafe { &*p })
}

fn load_api() -> Option<PaApi> {
    let lib = dlopen::load_local(PA_LIB_SONAME)?;
    Some(PaApi {
        _handle: lib,
        ml_new: dlopen::sym(lib, c"pa_mainloop_new")?,
        ml_free: dlopen::sym(lib, c"pa_mainloop_free")?,
        ml_get_api: dlopen::sym(lib, c"pa_mainloop_get_api")?,
        ml_iterate: dlopen::sym(lib, c"pa_mainloop_iterate")?,
        tml_new: dlopen::sym(lib, c"pa_threaded_mainloop_new")?,
        tml_free: dlopen::sym(lib, c"pa_threaded_mainloop_free")?,
        tml_start: dlopen::sym(lib, c"pa_threaded_mainloop_start")?,
        tml_stop: dlopen::sym(lib, c"pa_threaded_mainloop_stop")?,
        tml_lock: dlopen::sym(lib, c"pa_threaded_mainloop_lock")?,
        tml_unlock: dlopen::sym(lib, c"pa_threaded_mainloop_unlock")?,
        tml_wait: dlopen::sym(lib, c"pa_threaded_mainloop_wait")?,
        tml_signal: dlopen::sym(lib, c"pa_threaded_mainloop_signal")?,
        tml_get_api: dlopen::sym(lib, c"pa_threaded_mainloop_get_api")?,
        ctx_new: dlopen::sym(lib, c"pa_context_new")?,
        ctx_set_state_cb: dlopen::sym(lib, c"pa_context_set_state_callback")?,
        ctx_connect: dlopen::sym(lib, c"pa_context_connect")?,
        ctx_disconnect: dlopen::sym(lib, c"pa_context_disconnect")?,
        ctx_unref: dlopen::sym(lib, c"pa_context_unref")?,
        ctx_get_state: dlopen::sym(lib, c"pa_context_get_state")?,
        st_new: dlopen::sym(lib, c"pa_stream_new")?,
        st_set_state_cb: dlopen::sym(lib, c"pa_stream_set_state_callback")?,
        st_set_write_cb: dlopen::sym(lib, c"pa_stream_set_write_callback")?,
        st_connect_playback: dlopen::sym(lib, c"pa_stream_connect_playback")?,
        st_disconnect: dlopen::sym(lib, c"pa_stream_disconnect")?,
        st_unref: dlopen::sym(lib, c"pa_stream_unref")?,
        st_get_state: dlopen::sym(lib, c"pa_stream_get_state")?,
        st_begin_write: dlopen::sym(lib, c"pa_stream_begin_write")?,
        st_write: dlopen::sym(lib, c"pa_stream_write")?,
        st_cork: dlopen::sym(lib, c"pa_stream_cork")?,
        st_flush: dlopen::sym(lib, c"pa_stream_flush")?,
        op_unref: dlopen::sym(lib, c"pa_operation_unref")?,
    })
}

/// Bounded non-blocking probe via `pa_mainloop_iterate` (no stray threads).
pub fn probe() -> bool {
    let Some(api) = get_api() else {
        return false;
    };
    let ml = unsafe { (api.ml_new)() };
    if ml.is_null() {
        return false;
    }
    let ctx = unsafe { (api.ctx_new)((api.ml_get_api)(ml), c"winepipewire-probe".as_ptr()) };
    if ctx.is_null() {
        unsafe { (api.ml_free)(ml) };
        return false;
    }
    if unsafe { (api.ctx_connect)(ctx, ptr::null(), 0, ptr::null()) } < 0 {
        unsafe {
            (api.ctx_unref)(ctx);
            (api.ml_free)(ml);
        }
        return false;
    }
    let mut ready = false;
    let mut retval = 0;
    for _ in 0..400 {
        unsafe { (api.ml_iterate)(ml, 0, &raw mut retval) };
        let st = unsafe { (api.ctx_get_state)(ctx) };
        if st == PA_CONTEXT_READY {
            ready = true;
            break;
        }
        if st == PA_CONTEXT_FAILED || st == PA_CONTEXT_TERMINATED {
            break;
        }
        unsafe { usleep(2500) };
    }
    unsafe {
        (api.ctx_disconnect)(ctx);
        (api.ctx_unref)(ctx);
        (api.ml_free)(ml);
    }
    ready
}

fn spa_to_pa_format(fmt: u32) -> Option<c_int> {
    match fmt {
        SPA_AUDIO_FORMAT_U8 => Some(PA_SAMPLE_U8),
        SPA_AUDIO_FORMAT_ALAW => Some(PA_SAMPLE_ALAW),
        SPA_AUDIO_FORMAT_ULAW => Some(PA_SAMPLE_ULAW),
        SPA_AUDIO_FORMAT_S16_LE => Some(PA_SAMPLE_S16LE),
        SPA_AUDIO_FORMAT_S24_LE => Some(PA_SAMPLE_S24LE),
        SPA_AUDIO_FORMAT_S32_LE => Some(PA_SAMPLE_S32LE),
        SPA_AUDIO_FORMAT_F32_LE => Some(PA_SAMPLE_FLOAT32LE),
        _ => None,
    }
}

pub struct PulseStream {
    api: *const PaApi,
    tml: *mut c_void,
    tml_started: bool,
    ctx: *mut c_void,
    st: *mut c_void,
    spa_format: u32,
    channels: u32,
    frame_size: usize,
    ring_ptr: AtomicUsize,
    ring_buf: AtomicUsize,
    vol: *const AtomicU32,
    started: AtomicBool,
}

unsafe extern "C" fn ctx_state_cb(_ctx: *mut c_void, userdata: *mut c_void) {
    let s = unsafe { &*(userdata as *const PulseStream) };
    unsafe { ((*s.api).tml_signal)(s.tml, 0) };
}

unsafe extern "C" fn st_state_cb(_st: *mut c_void, userdata: *mut c_void) {
    let s = unsafe { &*(userdata as *const PulseStream) };
    unsafe { ((*s.api).tml_signal)(s.tml, 0) };
}

unsafe extern "C" fn st_write_cb(st: *mut c_void, nbytes: usize, userdata: *mut c_void) {
    let s = unsafe { &*(userdata as *const PulseStream) };
    let api = unsafe { &*s.api };
    let mut rem = nbytes;
    let ring_ptr = s.ring_ptr.load(Ordering::Acquire) as *const SpscRing;
    let ring_buf = s.ring_buf.load(Ordering::Acquire) as *const u8;

    while rem > 0 {
        let mut ptr_out: *mut c_void = ptr::null_mut();
        let mut avail = rem;
        if unsafe { (api.st_begin_write)(st, &raw mut ptr_out, &raw mut avail) } < 0
            || ptr_out.is_null()
            || avail == 0
        {
            break;
        }
        let slice = unsafe { core::slice::from_raw_parts_mut(ptr_out.cast::<u8>(), avail) };
        let pop_cap = if s.frame_size > 0 {
            avail - (avail % s.frame_size)
        } else {
            0
        };
        let read = if pop_cap > 0
            && s.started.load(Ordering::Acquire)
            && !ring_ptr.is_null()
            && !ring_buf.is_null()
        {
            unsafe { (*ring_ptr).pop(ring_buf, &mut slice[..pop_cap]) }
        } else {
            0
        };
        if read < avail {
            silence_pcm(s.spa_format, &mut slice[read..]);
        }
        if read > 0 && !s.vol.is_null() {
            let mut vol_snap = [1.0f32; PW_CHANNELS_MAX];
            let ch = (s.channels as usize).min(PW_CHANNELS_MAX);
            for c in 0..ch {
                vol_snap[c] = f32::from_bits(unsafe { (*s.vol.add(c)).load(Ordering::Acquire) });
            }
            apply_volume_pcm(s.spa_format, s.channels, &vol_snap[..ch], &mut slice[..read]);
        }
        if unsafe { (api.st_write)(st, ptr_out, avail, None, 0, 0) } < 0 {
            break;
        }
        rem = rem.saturating_sub(avail);
    }
}

pub fn create_render_stream(
    info: &SpaAudioInfoRaw,
    period_hns: i64,
    ring_ptr: *const SpscRing,
    ring_buf: *mut u8,
    vol: *const AtomicU32,
) -> Result<*mut PulseStream, HResult> {
    let Some(api) = get_api() else {
        return Err(AUDCLNT_E_SERVICE_NOT_RUNNING);
    };
    let Some(pa_fmt) = spa_to_pa_format(info.format) else {
        return Err(AUDCLNT_E_UNSUPPORTED_FORMAT);
    };
    let frame_size = spa_format_bytes(info.format) * info.channels as usize;
    if frame_size == 0 || info.channels > 32 {
        return Err(AUDCLNT_E_UNSUPPORTED_FORMAT);
    }

    let raw = unsafe { calloc(1, core::mem::size_of::<PulseStream>()) as *mut PulseStream };
    if raw.is_null() {
        return Err(E_OUTOFMEMORY);
    }
    let tml = unsafe { (api.tml_new)() };
    if tml.is_null() {
        unsafe { free(raw.cast()) };
        return Err(AUDCLNT_E_ENDPOINT_CREATE_FAILED);
    }
    unsafe {
        (*raw).api = api;
        (*raw).tml = tml;
        (*raw).tml_started = false;
        (*raw).spa_format = info.format;
        (*raw).channels = info.channels;
        (*raw).frame_size = frame_size;
        (*raw).ring_ptr = AtomicUsize::new(ring_ptr as usize);
        (*raw).ring_buf = AtomicUsize::new(ring_buf as usize);
        (*raw).vol = vol;
        (*raw).started = AtomicBool::new(false);
    }

    let ctx = unsafe { (api.ctx_new)((api.tml_get_api)(tml), c"winepipewire".as_ptr()) };
    if ctx.is_null() {
        unsafe {
            (api.tml_free)(tml);
            free(raw.cast());
        }
        return Err(AUDCLNT_E_ENDPOINT_CREATE_FAILED);
    }
    unsafe {
        (*raw).ctx = ctx;
        (api.ctx_set_state_cb)(ctx, Some(ctx_state_cb), raw.cast());
    }
    if unsafe { (api.ctx_connect)(ctx, ptr::null(), 0, ptr::null()) } < 0 {
        destroy_stream(raw);
        return Err(AUDCLNT_E_SERVICE_NOT_RUNNING);
    }
    if unsafe { (api.tml_start)(tml) } < 0 {
        destroy_stream(raw);
        return Err(AUDCLNT_E_SERVICE_NOT_RUNNING);
    }
    unsafe { (*raw).tml_started = true };

    unsafe { (api.tml_lock)(tml) };
    loop {
        let st = unsafe { (api.ctx_get_state)(ctx) };
        if st == PA_CONTEXT_READY {
            break;
        }
        if st == PA_CONTEXT_FAILED || st == PA_CONTEXT_TERMINATED {
            unsafe { (api.tml_unlock)(tml) };
            destroy_stream(raw);
            return Err(AUDCLNT_E_SERVICE_NOT_RUNNING);
        }
        unsafe { (api.tml_wait)(tml) };
    }

    let ss = PaSampleSpec {
        format: pa_fmt,
        rate: info.rate,
        channels: info.channels as u8,
    };
    let st = unsafe { (api.st_new)(ctx, c"render".as_ptr(), &raw const ss, ptr::null()) };
    if st.is_null() {
        unsafe { (api.tml_unlock)(tml) };
        destroy_stream(raw);
        return Err(AUDCLNT_E_ENDPOINT_CREATE_FAILED);
    }
    unsafe {
        (*raw).st = st;
        (api.st_set_state_cb)(st, Some(st_state_cb), raw.cast());
        (api.st_set_write_cb)(st, Some(st_write_cb), raw.cast());
    }

    let q_frames = target_quantum_frames(period_hns, info.rate, 0) as usize;
    let q_bytes = (q_frames * frame_size) as u32;
    let attr = PaBufferAttr {
        maxlength: u32::MAX,
        tlength: q_bytes.saturating_mul(2),
        prebuf: u32::MAX,
        minreq: q_bytes,
        fragsize: u32::MAX,
    };
    let flags = PA_STREAM_START_CORKED | PA_STREAM_INTERPOLATE_TIMING | PA_STREAM_ADJUST_LATENCY;
    if unsafe { (api.st_connect_playback)(st, ptr::null(), &raw const attr, flags, ptr::null(), ptr::null_mut()) } < 0 {
        unsafe { (api.tml_unlock)(tml) };
        destroy_stream(raw);
        return Err(AUDCLNT_E_ENDPOINT_CREATE_FAILED);
    }

    loop {
        let state = unsafe { (api.st_get_state)(st) };
        if state == PA_STREAM_READY {
            break;
        }
        if state == PA_STREAM_FAILED || state == PA_STREAM_TERMINATED {
            unsafe { (api.tml_unlock)(tml) };
            destroy_stream(raw);
            return Err(AUDCLNT_E_ENDPOINT_CREATE_FAILED);
        }
        unsafe { (api.tml_wait)(tml) };
    }
    unsafe { (api.tml_unlock)(tml) };
    Ok(raw)
}

pub fn set_active(stream: *mut PulseStream, active: bool) -> HResult {
    if stream.is_null() {
        return AUDCLNT_E_DEVICE_INVALIDATED;
    }
    let s = unsafe { &*stream };
    let api = unsafe { &*s.api };
    unsafe { (api.tml_lock)(s.tml) };
    s.started.store(active, Ordering::Release);
    let op = unsafe { (api.st_cork)(s.st, if active { 0 } else { 1 }, None, ptr::null_mut()) };
    if !op.is_null() {
        unsafe { (api.op_unref)(op) };
    }
    unsafe { (api.tml_unlock)(s.tml) };
    S_OK
}

pub fn reset_stream(stream: *mut PulseStream) -> HResult {
    if stream.is_null() {
        return AUDCLNT_E_DEVICE_INVALIDATED;
    }
    let s = unsafe { &*stream };
    let api = unsafe { &*s.api };
    unsafe { (api.tml_lock)(s.tml) };
    let op = unsafe { (api.st_flush)(s.st, None, ptr::null_mut()) };
    if !op.is_null() {
        unsafe { (api.op_unref)(op) };
    }
    let ring_ptr = s.ring_ptr.load(Ordering::Acquire) as *const SpscRing;
    if !ring_ptr.is_null() {
        unsafe { (*ring_ptr).reset() };
    }
    unsafe { (api.tml_unlock)(s.tml) };
    S_OK
}

pub fn destroy_stream(stream: *mut PulseStream) {
    if stream.is_null() {
        return;
    }
    let s = unsafe { &mut *stream };
    let api = unsafe { &*s.api };
    if !s.tml.is_null() {
        unsafe {
            (api.tml_lock)(s.tml);
            s.started.store(false, Ordering::Release);
            s.ring_ptr.store(0, Ordering::Release);
            s.ring_buf.store(0, Ordering::Release);
            if !s.st.is_null() {
                (api.st_set_write_cb)(s.st, None, ptr::null_mut());
                (api.st_set_state_cb)(s.st, None, ptr::null_mut());
                let _ = (api.st_disconnect)(s.st);
                (api.st_unref)(s.st);
                s.st = ptr::null_mut();
            }
            if !s.ctx.is_null() {
                (api.ctx_set_state_cb)(s.ctx, None, ptr::null_mut());
                (api.ctx_disconnect)(s.ctx);
                (api.ctx_unref)(s.ctx);
                s.ctx = ptr::null_mut();
            }
            (api.tml_unlock)(s.tml);
            if s.tml_started {
                (api.tml_stop)(s.tml);
                s.tml_started = false;
            }
            (api.tml_free)(s.tml);
            s.tml = ptr::null_mut();
        }
    }
    unsafe { free(stream.cast()) };
}
