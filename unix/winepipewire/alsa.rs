//! Lazy `dlopen("libasound.so.2")` render-only PCM fallback using a dedicated POSIX
//! render pump thread draining the wait-free SPSC ring buffer into `snd_pcm_writei`.

use crate::abi::*;
use crate::dlopen;
use crate::ring::{SpscRing, target_quantum_frames};
use crate::runtime::SpinLock;
use core::ffi::{c_char, c_int, c_uint, c_void};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

const ALSA_LIB_SONAME: &core::ffi::CStr = c"libasound.so.2";
const SND_PCM_STREAM_PLAYBACK: c_int = 0;
const SND_PCM_NONBLOCK: c_int = 1;
const SND_PCM_ACCESS_RW_INTERLEAVED: c_int = 3;

const SND_PCM_FORMAT_U8: c_int = 1;
const SND_PCM_FORMAT_S16_LE: c_int = 2;
const SND_PCM_FORMAT_S32_LE: c_int = 10;
const SND_PCM_FORMAT_FLOAT_LE: c_int = 14;
const SND_PCM_FORMAT_MU_LAW: c_int = 20;
const SND_PCM_FORMAT_A_LAW: c_int = 21;
const SND_PCM_FORMAT_S24_3LE: c_int = 32;

type SndPcmOpenFn = unsafe extern "C" fn(*mut *mut c_void, *const c_char, c_int, c_int) -> c_int;
type SndPcmCloseFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type SndPcmSetParamsFn =
    unsafe extern "C" fn(*mut c_void, c_int, c_int, c_uint, c_uint, c_int, c_uint) -> c_int;
type SndPcmPrepareFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type SndPcmWriteiFn = unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> isize;
type SndPcmRecoverFn = unsafe extern "C" fn(*mut c_void, c_int, c_int) -> c_int;
type SndPcmDropFn = unsafe extern "C" fn(*mut c_void) -> c_int;

unsafe extern "C" {
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
    fn usleep(usec: u32) -> c_int;
    fn pthread_create(
        thread: *mut usize,
        attr: *const c_void,
        start: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    fn pthread_join(thread: usize, retval: *mut *mut c_void) -> c_int;
}

pub struct AlsaApi {
    _handle: dlopen::LibHandle,
    pcm_open: SndPcmOpenFn,
    pcm_close: SndPcmCloseFn,
    pcm_set_params: SndPcmSetParamsFn,
    pcm_prepare: SndPcmPrepareFn,
    pcm_writei: SndPcmWriteiFn,
    pcm_recover: SndPcmRecoverFn,
    pcm_drop: SndPcmDropFn,
}

static ALSA_API_LOCK: SpinLock = SpinLock::new();
static mut ALSA_API: Option<AlsaApi> = None;
static mut ALSA_LOAD_FAILED: bool = false;

fn get_api() -> Option<&'static AlsaApi> {
    ALSA_API_LOCK.lock();
    let res = unsafe {
        let slot = &raw mut ALSA_API;
        if let Some(ref api) = *slot {
            Some(api as *const AlsaApi)
        } else if ALSA_LOAD_FAILED {
            None
        } else {
            match load_api() {
                Some(api) => {
                    *slot = Some(api);
                    (*slot).as_ref().map(|a| a as *const AlsaApi)
                }
                None => {
                    ALSA_LOAD_FAILED = true;
                    None
                }
            }
        }
    };
    ALSA_API_LOCK.unlock();
    res.map(|p| unsafe { &*p })
}

fn load_api() -> Option<AlsaApi> {
    let lib = dlopen::load_local(ALSA_LIB_SONAME)?;
    Some(AlsaApi {
        _handle: lib,
        pcm_open: dlopen::sym(lib, c"snd_pcm_open")?,
        pcm_close: dlopen::sym(lib, c"snd_pcm_close")?,
        pcm_set_params: dlopen::sym(lib, c"snd_pcm_set_params")?,
        pcm_prepare: dlopen::sym(lib, c"snd_pcm_prepare")?,
        pcm_writei: dlopen::sym(lib, c"snd_pcm_writei")?,
        pcm_recover: dlopen::sym(lib, c"snd_pcm_recover")?,
        pcm_drop: dlopen::sym(lib, c"snd_pcm_drop")?,
    })
}

pub fn probe() -> bool {
    let Some(api) = get_api() else {
        return false;
    };
    let mut pcm: *mut c_void = ptr::null_mut();
    let rc = unsafe {
        (api.pcm_open)(
            &raw mut pcm,
            c"default".as_ptr(),
            SND_PCM_STREAM_PLAYBACK,
            SND_PCM_NONBLOCK,
        )
    };
    if rc < 0 || pcm.is_null() {
        return false;
    }
    unsafe { (api.pcm_close)(pcm) };
    true
}

fn spa_to_alsa_format(fmt: u32) -> Option<c_int> {
    match fmt {
        SPA_AUDIO_FORMAT_U8 => Some(SND_PCM_FORMAT_U8),
        SPA_AUDIO_FORMAT_S16_LE => Some(SND_PCM_FORMAT_S16_LE),
        SPA_AUDIO_FORMAT_S24_LE => Some(SND_PCM_FORMAT_S24_3LE),
        SPA_AUDIO_FORMAT_S32_LE => Some(SND_PCM_FORMAT_S32_LE),
        SPA_AUDIO_FORMAT_F32_LE => Some(SND_PCM_FORMAT_FLOAT_LE),
        SPA_AUDIO_FORMAT_ALAW => Some(SND_PCM_FORMAT_A_LAW),
        SPA_AUDIO_FORMAT_ULAW => Some(SND_PCM_FORMAT_MU_LAW),
        _ => None,
    }
}

pub struct AlsaStream {
    api: *const AlsaApi,
    pcm: *mut c_void,
    pcm_lock: SpinLock,
    thread: usize,
    spa_format: u32,
    channels: u32,
    frame_size: usize,
    chunk_frames: usize,
    ring_ptr: AtomicUsize,
    ring_buf: AtomicUsize,
    vol: *const AtomicU32,
    started: AtomicBool,
    quit: AtomicBool,
}

unsafe extern "C" fn pump_thread(arg: *mut c_void) -> *mut c_void {
    let s = unsafe { &*(arg as *const AlsaStream) };
    let api = unsafe { &*s.api };
    let chunk_bytes = s.chunk_frames * s.frame_size;
    let scratch = unsafe { calloc(1, chunk_bytes.max(1)) as *mut u8 };
    if scratch.is_null() {
        return ptr::null_mut();
    }

    while !s.quit.load(Ordering::Acquire) {
        if !s.started.load(Ordering::Acquire) {
            unsafe { usleep(2000) };
            continue;
        }
        let ring_ptr = s.ring_ptr.load(Ordering::Acquire) as *const SpscRing;
        let ring_buf = s.ring_buf.load(Ordering::Acquire) as *const u8;
        let slice = unsafe { core::slice::from_raw_parts_mut(scratch, chunk_bytes) };
        s.pcm_lock.lock();
        let read = if s.started.load(Ordering::Acquire)
            && !ring_ptr.is_null()
            && !ring_buf.is_null()
        {
            unsafe { (*ring_ptr).pop(ring_buf, slice) }
        } else {
            0
        };
        s.pcm_lock.unlock();
        if read == 0 {
            unsafe { usleep(1500) };
            continue;
        }
        if !s.vol.is_null() {
            let mut vol_snap = [1.0f32; PW_CHANNELS_MAX];
            let ch = (s.channels as usize).min(PW_CHANNELS_MAX);
            for c in 0..ch {
                vol_snap[c] = f32::from_bits(unsafe { (*s.vol.add(c)).load(Ordering::Acquire) });
            }
            apply_volume_pcm(s.spa_format, s.channels, &vol_snap[..ch], &mut slice[..read]);
        }
        let frames = read / s.frame_size;
        let mut off_frames = 0usize;
        while off_frames < frames && !s.quit.load(Ordering::Acquire) && s.started.load(Ordering::Acquire) {
            s.pcm_lock.lock();
            let ptr = unsafe { scratch.add(off_frames * s.frame_size) };
            let wrote = unsafe { (api.pcm_writei)(s.pcm, ptr.cast(), frames - off_frames) };
            if wrote < 0 {
                let rec = unsafe { (api.pcm_recover)(s.pcm, wrote as c_int, 1) };
                s.pcm_lock.unlock();
                if rec < 0 {
                    unsafe { usleep(2000) };
                    break;
                }
            } else {
                s.pcm_lock.unlock();
                off_frames += wrote as usize;
            }
        }
    }

    unsafe { free(scratch.cast()) };
    ptr::null_mut()
}

pub fn create_render_stream(
    info: &SpaAudioInfoRaw,
    period_hns: i64,
    ring_ptr: *const SpscRing,
    ring_buf: *mut u8,
    vol: *const AtomicU32,
) -> Result<*mut AlsaStream, HResult> {
    let Some(api) = get_api() else {
        return Err(AUDCLNT_E_SERVICE_NOT_RUNNING);
    };
    let Some(alsa_fmt) = spa_to_alsa_format(info.format) else {
        return Err(AUDCLNT_E_UNSUPPORTED_FORMAT);
    };
    let frame_size = spa_format_bytes(info.format) * info.channels as usize;
    if frame_size == 0 {
        return Err(AUDCLNT_E_UNSUPPORTED_FORMAT);
    }

    let mut pcm: *mut c_void = ptr::null_mut();
    if unsafe { (api.pcm_open)(&raw mut pcm, c"default".as_ptr(), SND_PCM_STREAM_PLAYBACK, 0) } < 0
        || pcm.is_null()
    {
        return Err(AUDCLNT_E_ENDPOINT_CREATE_FAILED);
    }

    let q_frames = target_quantum_frames(period_hns, info.rate, 0);
    let latency_us = ((q_frames as u64 * 2_000_000) / info.rate as u64).max(10_000) as c_uint;
    if unsafe {
        (api.pcm_set_params)(
            pcm,
            alsa_fmt,
            SND_PCM_ACCESS_RW_INTERLEAVED,
            info.channels,
            info.rate,
            1,
            latency_us,
        )
    } < 0
    {
        unsafe { (api.pcm_close)(pcm) };
        return Err(AUDCLNT_E_UNSUPPORTED_FORMAT);
    }
    let _ = unsafe { (api.pcm_prepare)(pcm) };

    let raw = unsafe { calloc(1, core::mem::size_of::<AlsaStream>()) as *mut AlsaStream };
    if raw.is_null() {
        unsafe { (api.pcm_close)(pcm) };
        return Err(E_OUTOFMEMORY);
    }
    unsafe {
        (*raw).api = api;
        (*raw).pcm = pcm;
        (*raw).pcm_lock = SpinLock::new();
        (*raw).spa_format = info.format;
        (*raw).channels = info.channels;
        (*raw).frame_size = frame_size;
        (*raw).chunk_frames = (q_frames as usize).clamp(64, 4096);
        (*raw).ring_ptr = AtomicUsize::new(ring_ptr as usize);
        (*raw).ring_buf = AtomicUsize::new(ring_buf as usize);
        (*raw).vol = vol;
        (*raw).started = AtomicBool::new(false);
        (*raw).quit = AtomicBool::new(false);
    }

    let mut tid = 0usize;
    if unsafe { pthread_create(&raw mut tid, ptr::null(), pump_thread, raw.cast()) } != 0 {
        unsafe {
            (api.pcm_close)(pcm);
            free(raw.cast());
        }
        return Err(AUDCLNT_E_ENDPOINT_CREATE_FAILED);
    }
    unsafe { (*raw).thread = tid };
    Ok(raw)
}

pub fn set_active(stream: *mut AlsaStream, active: bool) -> HResult {
    if stream.is_null() {
        return AUDCLNT_E_DEVICE_INVALIDATED;
    }
    let s = unsafe { &*stream };
    let api = unsafe { &*s.api };
    s.started.store(active, Ordering::Release);
    s.pcm_lock.lock();
    if active {
        let _ = unsafe { (api.pcm_prepare)(s.pcm) };
    } else {
        let _ = unsafe { (api.pcm_drop)(s.pcm) };
    }
    s.pcm_lock.unlock();
    S_OK
}

pub fn reset_stream(stream: *mut AlsaStream) -> HResult {
    if stream.is_null() {
        return AUDCLNT_E_DEVICE_INVALIDATED;
    }
    let s = unsafe { &*stream };
    let api = unsafe { &*s.api };
    s.pcm_lock.lock();
    let _ = unsafe { (api.pcm_drop)(s.pcm) };
    let _ = unsafe { (api.pcm_prepare)(s.pcm) };
    let ring_ptr = s.ring_ptr.load(Ordering::Acquire) as *const SpscRing;
    if !ring_ptr.is_null() {
        unsafe { (*ring_ptr).reset() };
    }
    s.pcm_lock.unlock();
    S_OK
}

pub fn destroy_stream(stream: *mut AlsaStream) {
    if stream.is_null() {
        return;
    }
    let s = unsafe { &mut *stream };
    let api = unsafe { &*s.api };
    s.started.store(false, Ordering::Release);
    s.quit.store(true, Ordering::Release);
    if s.thread != 0 {
        unsafe { pthread_join(s.thread, ptr::null_mut()) };
        s.thread = 0;
    }
    s.ring_ptr.store(0, Ordering::Release);
    s.ring_buf.store(0, Ordering::Release);
    if !s.pcm.is_null() {
        unsafe { (api.pcm_close)(s.pcm) };
        s.pcm = ptr::null_mut();
    }
    unsafe { free(stream.cast()) };
}
