//! `#![no_std]` Rust `winepipewire.so` Unixlib (`39/39` native + WoW64 entries).
//! Replaces Wine's `winepipewire.so`, `winepulse.so`, and `winealsa.so` via lazy `dlopen`
//! with a wait-free SPSC ring buffer, 256-frame quantum target, and Pulse/ALSA render fallback.

#![no_std]

#[path = "../common/dlopen.rs"]
mod dlopen;
#[path = "../common/ntdll_bridge.rs"]
mod ntdll_bridge;
#[path = "../common/runtime.rs"]
mod runtime;

mod abi;
mod alsa;
mod pipewire;
mod pulse;
mod ring;

use abi::*;
use core::ffi::{c_char, c_int, c_void};
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use ring::{AudioBackend, EnvOverride, SpscRing, parse_env_override, select_backend};
use runtime::{NtStatus, SpinLock, UnixlibEntry, ptr32_to_const_ptr, ptr32_to_ptr};

const MAX_DEVICES: usize = 32;
const CLOCK_MONOTONIC: c_int = 1;

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

unsafe extern "C" {
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
    fn getenv(name: *const c_char) -> *mut c_char;
    fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
    fn usleep(usec: u32) -> c_int;
}

static ACTIVE_BACKEND: AtomicU8 = AtomicU8::new(0);
static ZERO_BITS: AtomicUsize = AtomicUsize::new(0);
static DEV_LOCK: SpinLock = SpinLock::new();

struct DeviceCache {
    render: [DeviceEntry; MAX_DEVICES],
    n_render: usize,
    capture: [DeviceEntry; MAX_DEVICES],
    n_capture: usize,
    default_sink: [u8; 160],
    default_source: [u8; 160],
}

impl DeviceCache {
    const fn empty() -> Self {
        Self {
            render: [DeviceEntry::empty(); MAX_DEVICES],
            n_render: 0,
            capture: [DeviceEntry::empty(); MAX_DEVICES],
            n_capture: 0,
            default_sink: [0; 160],
            default_source: [0; 160],
        }
    }
}

static mut DEVICES: DeviceCache = DeviceCache::empty();

#[inline]
fn active_backend() -> Option<AudioBackend> {
    match ACTIVE_BACKEND.load(Ordering::Acquire) {
        1 => Some(AudioBackend::PipeWire),
        2 => Some(AudioBackend::Pulse),
        3 => Some(AudioBackend::Alsa),
        _ => None,
    }
}

fn read_env_override() -> EnvOverride {
    let p = unsafe { getenv(c"WINE_AUDIO_DRIVER".as_ptr()) };
    if p.is_null() {
        EnvOverride::Auto
    } else {
        let bytes = unsafe { cstr_bytes(p) };
        parse_env_override(Some(bytes))
    }
}

fn alloc_mem(size: usize) -> (*mut u8, bool) {
    if size == 0 {
        return (ptr::null_mut(), false);
    }
    if let Some(nt_alloc) = ntdll_bridge::cached_fns().nt_allocate_virtual_memory {
        let mut base: *mut c_void = ptr::null_mut();
        let mut region = size;
        let zb = ZERO_BITS.load(Ordering::Acquire);
        let st = unsafe { nt_alloc(CURRENT_PROCESS, &raw mut base, zb, &raw mut region, MEM_COMMIT, PAGE_READWRITE) };
        if st == STATUS_SUCCESS && !base.is_null() {
            return (base.cast::<u8>(), true);
        }
    }
    (unsafe { calloc(1, size).cast::<u8>() }, false)
}

fn free_mem(ptr_val: *mut u8, from_nt: bool) {
    if ptr_val.is_null() {
        return;
    }
    if from_nt {
        if let Some(nt_free) = ntdll_bridge::cached_fns().nt_free_virtual_memory {
            let mut base = ptr_val.cast::<c_void>();
            let mut region = 0usize;
            let _ = unsafe { nt_free(CURRENT_PROCESS, &raw mut base, &raw mut region, MEM_RELEASE) };
            return;
        }
    }
    unsafe { free(ptr_val.cast()) };
}

fn query_qpc() -> u64 {
    if let Some(qpc_fn) = ntdll_bridge::cached_fns().nt_query_performance_counter {
        let mut ctr = 0i64;
        let mut freq = 0i64;
        if unsafe { qpc_fn(&raw mut ctr, &raw mut freq) } == STATUS_SUCCESS {
            return ctr as u64;
        }
    }
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { clock_gettime(CLOCK_MONOTONIC, &raw mut ts) };
    (ts.tv_sec as u64)
        .saturating_mul(10_000_000)
        .saturating_add((ts.tv_nsec as u64) / 100)
}

fn monotonic_usec() -> u64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { clock_gettime(CLOCK_MONOTONIC, &raw mut ts) };
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add((ts.tv_nsec as u64) / 1000)
}

fn monotonic_ms() -> u64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { clock_gettime(CLOCK_MONOTONIC, &raw mut ts) };
    (ts.tv_sec as u64)
        .saturating_mul(1000)
        .saturating_add((ts.tv_nsec as u64) / 1_000_000)
}

enum BackendStream {
    PipeWire(*mut pipewire::PwStream),
    Pulse(*mut pulse::PulseStream),
    Alsa(*mut alsa::AlsaStream),
}

struct Stream {
    backend: BackendStream,
    info: SpaAudioInfoRaw,
    is_capture: bool,
    share: u32,
    flags: u32,
    frame_size: usize,
    bufsize_frames: usize,
    period_bytes: usize,
    period_usec: AtomicU64,
    def_period: i64,
    held_bytes: usize,
    ring: SpscRing,
    ring_buf: *mut u8,
    ring_from_nt: bool,
    staging_buf: *mut u8,
    staging_cap: usize,
    staging_from_nt: bool,
    locked_bytes: usize,
    clock_written: AtomicU64,
    clock_lastpos: AtomicU64,
    vol: [AtomicU32; PW_CHANNELS_MAX],
    started: AtomicBool,
    event: AtomicUsize,
    timer_thread: *mut c_void,
    timer_active: AtomicBool,
    timer_quit: AtomicBool,
    lock: SpinLock,
}

#[inline]
fn render_held_bytes(s: &Stream) -> usize {
    if s.timer_active.load(Ordering::Acquire) {
        s.held_bytes
    } else {
        s.ring.len()
    }
}

unsafe extern "C" fn timer_thread_entry(arg: *mut c_void) {
    let s = unsafe { &mut *(arg as *mut Stream) };
    let fns = ntdll_bridge::cached_fns();
    let delay_fn = fns.nt_delay_execution;
    let set_ev_fn = fns.nt_set_event;
    let term_fn = fns.ps_terminate_system_thread;
    let mut grid = ring::TimerGrid::new();
    let mut delay_100ns = -((s.period_usec.load(Ordering::Acquire).max(1000) as i64) * 10);

    while !s.timer_quit.load(Ordering::Acquire) {
        if let Some(delay) = delay_fn {
            let _ = unsafe { delay(0, &raw const delay_100ns) };
        } else {
            let sleep_us = ((-delay_100ns) / 10).max(500) as u32;
            unsafe { usleep(sleep_us) };
        }
        if s.timer_quit.load(Ordering::Acquire) {
            break;
        }
        let period_usec = s.period_usec.load(Ordering::Acquire).max(1000);
        if s.started.load(Ordering::Acquire) {
            // Query PipeWire clock outside s.lock to preserve lock ordering.
            let (source, now_usec) = match s.backend {
                BackendStream::PipeWire(p) => {
                    if let Some(pw_us) = pipewire::stream_time_usec(p) {
                        (1u8, pw_us)
                    } else {
                        (2u8, monotonic_usec())
                    }
                }
                BackendStream::Pulse(_) | BackendStream::Alsa(_) => (2u8, monotonic_usec()),
            };
            let next_us = grid.next_delay_usec(period_usec, source, now_usec);
            delay_100ns = -(next_us as i64) * 10;

            if !s.is_capture {
                s.lock.lock();
                let adv = s.period_bytes.min(s.held_bytes);
                s.held_bytes -= adv;
                s.lock.unlock();
            }

            let ev = s.event.load(Ordering::Acquire) as *mut c_void;
            if !ev.is_null() {
                if let Some(set_ev) = set_ev_fn {
                    let _ = unsafe { set_ev(ev, ptr::null_mut()) };
                }
            }
        } else {
            grid.reset();
            delay_100ns = -(period_usec as i64) * 10;
        }
    }
    if let Some(term) = term_fn {
        let _ = unsafe { term(STATUS_SUCCESS) };
    }
}

fn maybe_start_timer_thread(s: &mut Stream) {
    if !s.timer_thread.is_null() {
        return;
    }
    // Run the clock-steered timer for all render streams so WASAPI held_bytes advances
    // independently of the 2x ring cushion; capture streams need it for EVENTCALLBACK.
    if s.is_capture && (s.flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK == 0) {
        return;
    }
    let fns = ntdll_bridge::cached_fns();
    let Some(create_thread) = fns.ps_create_system_thread else {
        return;
    };
    s.timer_quit.store(false, Ordering::Release);
    let mut handle: *mut c_void = ptr::null_mut();
    let st = unsafe {
        create_thread(
            &raw mut handle,
            THREAD_ALL_ACCESS,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            timer_thread_entry,
            (s as *mut Stream).cast(),
        )
    };
    if st == STATUS_SUCCESS && !handle.is_null() {
        s.timer_thread = handle;
        s.lock.lock();
        if !s.is_capture {
            let max_bytes = s.bufsize_frames.saturating_mul(s.frame_size);
            s.held_bytes = s.ring.len().min(max_bytes);
        }
        s.timer_active.store(true, Ordering::Release);
        s.lock.unlock();
        if let Some(set_info) = fns.nt_set_information_thread {
            if let Some(rtl_init) = fns.rtl_init_unicode_string {
                const NAME: [u16; 19] = [
                    b'w' as u16, b'i' as u16, b'n' as u16, b'e' as u16, b'p' as u16, b'i' as u16,
                    b'p' as u16, b'e' as u16, b'w' as u16, b'i' as u16, b'r' as u16, b'e' as u16,
                    b'_' as u16, b't' as u16, b'i' as u16, b'm' as u16, b'e' as u16, b'r' as u16,
                    0,
                ];
                let mut info = ThreadNameInformation {
                    thread_name: UnicodeString {
                        length: 0,
                        max_length: 0,
                        buffer: ptr::null_mut(),
                    },
                };
                unsafe {
                    rtl_init((&raw mut info.thread_name).cast(), NAME.as_ptr());
                    let _ = set_info(
                        handle,
                        THREAD_NAME_INFORMATION,
                        (&raw const info).cast(),
                        size_of::<ThreadNameInformation>() as u32,
                    );
                }
            }
            let prio = THREAD_PRIORITY_TIME_CRITICAL;
            let _ = unsafe {
                set_info(
                    handle,
                    THREAD_BASE_PRIORITY,
                    (&raw const prio).cast(),
                    size_of::<u32>() as u32,
                )
            };
        }
    }
}

fn stop_timer_thread(s: &mut Stream) {
    if s.timer_thread.is_null() {
        return;
    }
    s.timer_quit.store(true, Ordering::Release);
    let fns = ntdll_bridge::cached_fns();
    if let Some(wait) = fns.nt_wait_for_single_object {
        let _ = unsafe { wait(s.timer_thread, 0, ptr::null()) };
    }
    if let Some(close) = fns.nt_close {
        let _ = unsafe { close(s.timer_thread) };
    }
    s.timer_thread = ptr::null_mut();
    s.timer_active.store(false, Ordering::Release);
}

unsafe fn find_device(flow: u32, name: *const c_char) -> Option<DeviceEntry> {
    let target = unsafe { cstr_bytes(name) };
    DEV_LOCK.lock();
    let found = unsafe {
        let slice = if flow == E_RENDER {
            &DEVICES.render[..DEVICES.n_render]
        } else {
            &DEVICES.capture[..DEVICES.n_capture]
        };
        let mut res = slice.iter().copied().find(|d| d.pw_name_bytes() == target);
        if res.is_none() && flow == E_CAPTURE {
            res = DEVICES.render[..DEVICES.n_render]
                .iter()
                .copied()
                .find(|d| d.pw_name_bytes() == target);
        }
        if res.is_none() && target.is_empty() && !slice.is_empty() {
            res = Some(slice[0]);
        }
        res
    };
    DEV_LOCK.unlock();
    found
}

fn populate_simple_render_cache(label: &[u8]) {
    DEV_LOCK.lock();
    unsafe {
        let devs = &mut *(&raw mut DEVICES);
        devs.n_render = 1;
        devs.n_capture = 0;
        let mut dev = DeviceEntry::empty();
        copy_cbytes(&mut dev.pw_name, b"default");
        dev.display_len = utf8_to_utf16_buf(label, &mut dev.display);
        dev.form = FORM_SPEAKERS;
        dev.rate = 48_000;
        dev.channels = 2;
        dev.channel_mask = KSAUDIO_SPEAKER_STEREO;
        dev.def_period = 100_000;
        dev.min_period = 53_333;
        dev.index = 0;
        devs.render[0] = dev;
        copy_cbytes(&mut devs.default_sink, b"default");
        devs.default_source[0] = 0;
    }
    DEV_LOCK.unlock();
}

// ---------- Unixlib entries ----------

unsafe extern "C" fn pw_process_attach(_args: *mut c_void) -> NtStatus {
    // Pre-resolve and cache all ntdll.so pointers once outside audio/timer hot paths.
    let _ = ntdll_bridge::cached_fns();
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_wow64_process_attach(args: *mut c_void) -> NtStatus {
    if let Some(qsi) = ntdll_bridge::cached_fns().nt_query_system_information {
        let mut info = SystemBasicInformation {
            _pad0: [0; 40],
            highest_user_address: ptr::null_mut(),
            _pad1: [0; 16],
        };
        let mut ret = 0u32;
        if unsafe {
            qsi(
                SYSTEM_EMULATION_BASIC_INFORMATION,
                (&raw mut info).cast(),
                size_of::<SystemBasicInformation>() as u32,
                &raw mut ret,
            )
        } == STATUS_SUCCESS
        {
            ZERO_BITS.store((info.highest_user_address as usize) | 0x7FFF_FFFF, Ordering::Release);
        }
    }
    unsafe { pw_process_attach(args) }
}

unsafe extern "C" fn pw_process_detach(_args: *mut c_void) -> NtStatus {
    // Do not take PipeWire loop locks or call pw_deinit() here (matches pipewire.c).
    DEV_LOCK.lock();
    unsafe {
        DEVICES.n_render = 0;
        DEVICES.n_capture = 0;
        DEVICES.default_sink[0] = 0;
        DEVICES.default_source[0] = 0;
    }
    DEV_LOCK.unlock();
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_main_loop_start(_args: *mut c_void) -> NtStatus {
    if active_backend() == Some(AudioBackend::PipeWire) || active_backend().is_none() {
        pipewire::main_loop_start();
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_main_loop_stop(_args: *mut c_void) -> NtStatus {
    if active_backend() == Some(AudioBackend::PipeWire) || active_backend().is_none() {
        pipewire::main_loop_stop();
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_test_connect(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut TestConnectParams) };
    params.priority = PRIORITY_UNAVAILABLE;

    let env = read_env_override();
    let mut pw_out = pipewire::ProbeOutput {
        render: [DeviceEntry::empty(); MAX_DEVICES],
        n_render: 0,
        capture: [DeviceEntry::empty(); MAX_DEVICES],
        n_capture: 0,
        default_sink: [0; 160],
        default_source: [0; 160],
        rate: 48_000,
    };

    // Probe lazily so explicit WINE_AUDIO_DRIVER avoids dlopening unused backends.
    let (mut pw_ok, mut pa_ok, mut alsa_ok) = (false, false, false);
    match env {
        EnvOverride::Pulse => {
            pa_ok = pulse::probe();
            if !pa_ok {
                pw_ok = pipewire::probe(&mut pw_out);
                if !pw_ok {
                    alsa_ok = alsa::probe();
                }
            }
        }
        EnvOverride::Alsa => {
            alsa_ok = alsa::probe();
            if !alsa_ok {
                pw_ok = pipewire::probe(&mut pw_out);
                if !pw_ok {
                    pa_ok = pulse::probe();
                }
            }
        }
        EnvOverride::Auto | EnvOverride::PipeWire => {
            pw_ok = pipewire::probe(&mut pw_out);
            if !pw_ok {
                pa_ok = pulse::probe();
                if !pa_ok {
                    alsa_ok = alsa::probe();
                }
            }
        }
    }

    let Some(chosen) = select_backend(env, pw_ok, pa_ok, alsa_ok) else {
        ACTIVE_BACKEND.store(0, Ordering::Release);
        return STATUS_SUCCESS;
    };

    match chosen {
        AudioBackend::PipeWire => {
            DEV_LOCK.lock();
            unsafe {
                DEVICES.render = pw_out.render;
                DEVICES.n_render = pw_out.n_render;
                DEVICES.capture = pw_out.capture;
                DEVICES.n_capture = pw_out.n_capture;
                DEVICES.default_sink = pw_out.default_sink;
                DEVICES.default_source = pw_out.default_source;
            }
            DEV_LOCK.unlock();
        }
        AudioBackend::Pulse => populate_simple_render_cache(b"PulseAudio Output"),
        AudioBackend::Alsa => populate_simple_render_cache(b"ALSA Output"),
    }

    ACTIVE_BACKEND.store(chosen as u8, Ordering::Release);
    params.priority = PRIORITY_PREFERRED;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_get_endpoint_ids(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetEndpointIdsParams) };

    DEV_LOCK.lock();
    let (count, slice) = unsafe {
        if params.flow == E_RENDER {
            (DEVICES.n_render, &DEVICES.render[..DEVICES.n_render])
        } else {
            (DEVICES.n_capture, &DEVICES.capture[..DEVICES.n_capture])
        }
    };
    params.num = count as u32;
    params.default_idx = 0;

    let mut needed = count * size_of::<Endpoint>();
    let mut offset = needed;
    let base = params.endpoints.cast::<u8>();

    for (i, dev) in slice.iter().enumerate() {
        let name_bytes = (dev.display_len + 1) * 2;
        let dev_len = dev.pw_name_bytes().len() + 1;
        let dev_padded = (dev_len + 1) & !1;
        needed += name_bytes + dev_padded;

        if needed <= params.size as usize && !base.is_null() {
            unsafe {
                let ep = params.endpoints.add(i);
                (*ep).name = offset as u32;
                ptr::copy_nonoverlapping(
                    dev.display.as_ptr().cast::<u8>(),
                    base.add(offset),
                    name_bytes,
                );
                offset += name_bytes;
                (*ep).device = offset as u32;
                ptr::copy_nonoverlapping(dev.pw_name.as_ptr(), base.add(offset), dev_len);
                if dev_padded > dev_len {
                    *base.add(offset + dev_len) = 0;
                }
                offset += dev_padded;
            }
        }
    }
    DEV_LOCK.unlock();

    if needed > params.size as usize {
        params.size = needed as u32;
        params.result = HRESULT_ERROR_INSUFFICIENT_BUFFER;
    } else {
        params.result = S_OK;
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_create_stream(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut CreateStreamParams) };
    if params.share == AUDCLNT_SHAREMODE_EXCLUSIVE {
        params.result = AUDCLNT_E_EXCLUSIVE_MODE_NOT_ALLOWED;
        return STATUS_SUCCESS;
    }
    if params.fmt.is_null() || params.channel_count.is_null() || params.stream.is_null() {
        params.result = E_INVALIDARG;
        return STATUS_SUCCESS;
    }

    let info = match unsafe { spa_info_from_waveformat(params.fmt) } {
        Ok(i) => i,
        Err(hr) => {
            params.result = hr;
            return STATUS_SUCCESS;
        }
    };
    let frame_size = spa_format_bytes(info.format) * info.channels as usize;
    if frame_size == 0 || params.duration < 0 {
        params.result = E_INVALIDARG;
        return STATUS_SUCCESS;
    }

    let frames = ((params.duration as u128).saturating_mul(info.rate as u128) + 9_999_999) / 10_000_000;
    if frames == 0 || frames > u32::MAX as u128 {
        params.result = E_OUTOFMEMORY;
        return STATUS_SUCCESS;
    }
    let bufsize_frames = frames as usize;
    let Some(bufsize_bytes) = bufsize_frames.checked_mul(frame_size) else {
        params.result = E_OUTOFMEMORY;
        return STATUS_SUCCESS;
    };
    let Some(ring_cap) = bufsize_bytes.checked_mul(2) else {
        params.result = E_OUTOFMEMORY;
        return STATUS_SUCCESS;
    };

    let q_frames = ring::target_quantum_frames(params.period, info.rate, pipewire::host_min_quantum());
    let effective_period_hns = if params.period > 0 {
        params.period
    } else {
        ((q_frames as i64) * 10_000_000) / info.rate as i64
    };
    let period_bytes = calc_period_bytes(effective_period_hns as u64, info.rate, frame_size)
        .unwrap_or(q_frames as usize * frame_size);

    let (ring_buf, ring_from_nt) = alloc_mem(ring_cap);
    if ring_buf.is_null() {
        params.result = E_OUTOFMEMORY;
        return STATUS_SUCCESS;
    }
    let (staging_buf, staging_from_nt) = alloc_mem(bufsize_bytes);
    if staging_buf.is_null() {
        free_mem(ring_buf, ring_from_nt);
        params.result = E_OUTOFMEMORY;
        return STATUS_SUCCESS;
    }

    let raw = unsafe { calloc(1, size_of::<Stream>()) as *mut Stream };
    if raw.is_null() {
        free_mem(staging_buf, staging_from_nt);
        free_mem(ring_buf, ring_from_nt);
        params.result = E_OUTOFMEMORY;
        return STATUS_SUCCESS;
    }
    unsafe {
        ptr::write(
            raw,
            Stream {
                backend: BackendStream::PipeWire(ptr::null_mut()),
                info,
                is_capture: params.flow == E_CAPTURE,
                share: params.share,
                flags: params.flags,
                frame_size,
                bufsize_frames,
                period_bytes,
                period_usec: AtomicU64::new((effective_period_hns as u64 / 10).max(1000)),
                def_period: effective_period_hns,
                held_bytes: 0,
                ring: SpscRing::new(ring_cap),
                ring_buf,
                ring_from_nt,
                staging_buf,
                staging_cap: bufsize_bytes,
                staging_from_nt,
                locked_bytes: 0,
                clock_written: AtomicU64::new(0),
                clock_lastpos: AtomicU64::new(0),
                vol: [const { AtomicU32::new(1.0f32.to_bits()) }; PW_CHANNELS_MAX],
                started: AtomicBool::new(false),
                event: AtomicUsize::new(0),
                timer_thread: ptr::null_mut(),
                timer_active: AtomicBool::new(false),
                timer_quit: AtomicBool::new(false),
                lock: SpinLock::new(),
            },
        );
    }

    let backend_choice = active_backend().unwrap_or(AudioBackend::PipeWire);
    let backend_res = unsafe {
        match backend_choice {
            AudioBackend::PipeWire => {
                let loopback = params.flow == E_CAPTURE
                    && (params.flags & AUDCLNT_STREAMFLAGS_LOOPBACK != 0);
                pipewire::create_stream(
                    params.device,
                    params.flow == E_CAPTURE,
                    loopback,
                    &(*raw).info,
                    params.period,
                    &raw const (*raw).ring,
                    ring_buf,
                    (*raw).vol.as_ptr(),
                )
                .map(BackendStream::PipeWire)
            }
            AudioBackend::Pulse => {
                if params.flow == E_CAPTURE {
                    Err(E_NOTIMPL)
                } else {
                    pulse::create_render_stream(
                        &(*raw).info,
                        params.period,
                        &raw const (*raw).ring,
                        ring_buf,
                        (*raw).vol.as_ptr(),
                    )
                    .map(BackendStream::Pulse)
                }
            }
            AudioBackend::Alsa => {
                if params.flow == E_CAPTURE {
                    Err(E_NOTIMPL)
                } else {
                    alsa::create_render_stream(
                        &(*raw).info,
                        params.period,
                        &raw const (*raw).ring,
                        ring_buf,
                        (*raw).vol.as_ptr(),
                    )
                    .map(BackendStream::Alsa)
                }
            }
        }
    };

    match backend_res {
        Ok(b) => unsafe {
            (*raw).backend = b;
            *params.channel_count = info.channels;
            *params.stream = raw as StreamHandle;
            params.result = S_OK;
        },
        Err(hr) => {
            free_mem(staging_buf, staging_from_nt);
            free_mem(ring_buf, ring_from_nt);
            unsafe { free(raw.cast()) };
            params.result = hr;
        }
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_release_stream(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut ReleaseStreamParams) };
    let raw = params.stream as *mut Stream;
    if raw.is_null() {
        params.result = AUDCLNT_E_DEVICE_INVALIDATED;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &mut *raw };
    stop_timer_thread(s);
    match s.backend {
        BackendStream::PipeWire(p) => pipewire::destroy_stream(p),
        BackendStream::Pulse(p) => pulse::destroy_stream(p),
        BackendStream::Alsa(p) => alsa::destroy_stream(p),
    }
    free_mem(s.staging_buf, s.staging_from_nt);
    free_mem(s.ring_buf, s.ring_from_nt);
    unsafe { free(raw.cast()) };
    params.result = S_OK;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_start(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut StartParams) };
    let raw = params.stream as *mut Stream;
    if raw.is_null() {
        params.result = AUDCLNT_E_DEVICE_INVALIDATED;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &mut *raw };
    if (s.flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK != 0) && s.event.load(Ordering::Acquire) == 0 {
        params.result = AUDCLNT_E_EVENTHANDLE_NOT_SET;
        return STATUS_SUCCESS;
    }
    if s.started.load(Ordering::Acquire) {
        params.result = AUDCLNT_E_NOT_STOPPED;
        return STATUS_SUCCESS;
    }
    s.started.store(true, Ordering::Release);
    let hr = match s.backend {
        BackendStream::PipeWire(p) => pipewire::set_active(p, true),
        BackendStream::Pulse(p) => pulse::set_active(p, true),
        BackendStream::Alsa(p) => alsa::set_active(p, true),
    };
    if hr != S_OK {
        s.started.store(false, Ordering::Release);
    } else {
        maybe_start_timer_thread(s);
    }
    params.result = hr;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_stop(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut StopParams) };
    let raw = params.stream as *mut Stream;
    if raw.is_null() {
        params.result = S_FALSE;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &*raw };
    if !s.started.load(Ordering::Acquire) {
        params.result = S_FALSE;
        return STATUS_SUCCESS;
    }
    let hr = match s.backend {
        BackendStream::PipeWire(p) => pipewire::set_active(p, false),
        BackendStream::Pulse(p) => pulse::set_active(p, false),
        BackendStream::Alsa(p) => alsa::set_active(p, false),
    };
    s.started.store(false, Ordering::Release);
    params.result = hr;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_reset(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut ResetParams) };
    let raw = params.stream as *mut Stream;
    if raw.is_null() {
        params.result = S_OK;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &mut *raw };
    s.lock.lock();
    if s.started.load(Ordering::Acquire) {
        s.lock.unlock();
        params.result = AUDCLNT_E_NOT_STOPPED;
        return STATUS_SUCCESS;
    }
    if s.locked_bytes != 0 {
        s.lock.unlock();
        params.result = AUDCLNT_E_BUFFER_OPERATION_PENDING;
        return STATUS_SUCCESS;
    }
    let hr = match s.backend {
        BackendStream::PipeWire(p) => pipewire::reset_stream(p),
        BackendStream::Pulse(p) => pulse::reset_stream(p),
        BackendStream::Alsa(p) => alsa::reset_stream(p),
    };
    if hr == S_OK {
        s.held_bytes = 0;
        s.clock_written.store(0, Ordering::Release);
        s.clock_lastpos.store(0, Ordering::Release);
    }
    s.lock.unlock();
    params.result = hr;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_get_render_buffer(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetRenderBufferParams) };
    let raw = params.stream as *mut Stream;
    if raw.is_null() || params.data.is_null() {
        params.result = AUDCLNT_E_DEVICE_INVALIDATED;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &mut *raw };
    s.lock.lock();
    if s.locked_bytes != 0 {
        s.lock.unlock();
        params.result = AUDCLNT_E_OUT_OF_ORDER;
        return STATUS_SUCCESS;
    }
    if params.frames == 0 {
        s.lock.unlock();
        unsafe { *params.data = ptr::null_mut() };
        params.result = S_OK;
        return STATUS_SUCCESS;
    }
    let padding_frames = render_held_bytes(s) / s.frame_size;
    if (padding_frames as u64) + (params.frames as u64) > s.bufsize_frames as u64 {
        s.lock.unlock();
        params.result = AUDCLNT_E_BUFFER_TOO_LARGE;
        return STATUS_SUCCESS;
    }
    let Some(bytes) = (params.frames as usize).checked_mul(s.frame_size) else {
        s.lock.unlock();
        params.result = E_OUTOFMEMORY;
        return STATUS_SUCCESS;
    };
    let mut to_free: (*mut u8, bool) = (ptr::null_mut(), false);
    if s.staging_cap < bytes {
        // Never allocate or free memory while holding s.lock.
        s.lock.unlock();
        let (nb, nb_from_nt) = alloc_mem(bytes);
        if nb.is_null() {
            params.result = E_OUTOFMEMORY;
            return STATUS_SUCCESS;
        }
        s.lock.lock();
        if s.locked_bytes != 0 {
            s.lock.unlock();
            free_mem(nb, nb_from_nt);
            params.result = AUDCLNT_E_OUT_OF_ORDER;
            return STATUS_SUCCESS;
        }
        let padding_frames = render_held_bytes(s) / s.frame_size;
        if (padding_frames as u64) + (params.frames as u64) > s.bufsize_frames as u64 {
            s.lock.unlock();
            free_mem(nb, nb_from_nt);
            params.result = AUDCLNT_E_BUFFER_TOO_LARGE;
            return STATUS_SUCCESS;
        }
        if s.staging_cap < bytes {
            to_free = (s.staging_buf, s.staging_from_nt);
            s.staging_buf = nb;
            s.staging_cap = bytes;
            s.staging_from_nt = nb_from_nt;
        } else {
            to_free = (nb, nb_from_nt);
        }
    }
    let dst = unsafe { core::slice::from_raw_parts_mut(s.staging_buf, bytes) };
    silence_pcm(s.info.format, dst);
    s.locked_bytes = bytes;
    let buf_ptr = s.staging_buf;
    s.lock.unlock();
    free_mem(to_free.0, to_free.1);
    unsafe { *params.data = buf_ptr };
    params.result = S_OK;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_release_render_buffer(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut ReleaseRenderBufferParams) };
    let raw = params.stream as *mut Stream;
    if raw.is_null() {
        params.result = AUDCLNT_E_DEVICE_INVALIDATED;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &mut *raw };
    s.lock.lock();
    if s.locked_bytes == 0 || params.written_frames == 0 {
        s.locked_bytes = 0;
        s.lock.unlock();
        params.result = if params.written_frames != 0 {
            AUDCLNT_E_OUT_OF_ORDER
        } else {
            S_OK
        };
        return STATUS_SUCCESS;
    }
    let written = (params.written_frames as u64).saturating_mul(s.frame_size as u64);
    if written > s.locked_bytes as u64 {
        s.lock.unlock();
        params.result = AUDCLNT_E_INVALID_SIZE;
        return STATUS_SUCCESS;
    }
    let written_bytes = written as usize;
    let src = unsafe { core::slice::from_raw_parts_mut(s.staging_buf, written_bytes) };
    if params.flags & AUDCLNT_BUFFERFLAGS_SILENT != 0 {
        silence_pcm(s.info.format, src);
    }
    let pushed = unsafe { s.ring.push(s.ring_buf, src) };
    let timer_on = s.timer_active.load(Ordering::Acquire);
    if timer_on {
        s.held_bytes = s.held_bytes.saturating_add(written_bytes);
    }
    let clock_add = if timer_on { written_bytes } else { pushed };
    s.clock_written.fetch_add(clock_add as u64, Ordering::Release);
    s.locked_bytes = 0;
    s.lock.unlock();
    params.result = S_OK;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_get_capture_buffer(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetCaptureBufferParams) };
    let raw = params.stream as *mut Stream;
    if raw.is_null() || params.data.is_null() || params.frames.is_null() || params.flags.is_null() {
        params.result = AUDCLNT_E_DEVICE_INVALIDATED;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &mut *raw };
    s.lock.lock();
    if s.locked_bytes != 0 {
        s.lock.unlock();
        params.result = AUDCLNT_E_OUT_OF_ORDER;
        return STATUS_SUCCESS;
    }
    let mut to_free: (*mut u8, bool) = (ptr::null_mut(), false);
    let need = loop {
        let avail = s.ring.len();
        let req = s.period_bytes;
        if avail < req {
            s.lock.unlock();
            free_mem(to_free.0, to_free.1);
            unsafe { *params.frames = 0 };
            params.result = AUDCLNT_S_BUFFER_EMPTY;
            return STATUS_SUCCESS;
        }
        if s.staging_cap >= req {
            break req;
        }
        // Never allocate or free memory while holding s.lock.
        s.lock.unlock();
        free_mem(to_free.0, to_free.1);
        let (nb, nb_from_nt) = alloc_mem(req);
        if nb.is_null() {
            params.result = E_OUTOFMEMORY;
            return STATUS_SUCCESS;
        }
        s.lock.lock();
        if s.locked_bytes != 0 {
            s.lock.unlock();
            free_mem(nb, nb_from_nt);
            params.result = AUDCLNT_E_OUT_OF_ORDER;
            return STATUS_SUCCESS;
        }
        if s.staging_cap < req {
            to_free = (s.staging_buf, s.staging_from_nt);
            s.staging_buf = nb;
            s.staging_cap = req;
            s.staging_from_nt = nb_from_nt;
        } else {
            to_free = (nb, nb_from_nt);
        }
    };
    let dst = unsafe { core::slice::from_raw_parts_mut(s.staging_buf, need) };
    let read = unsafe { s.ring.pop(s.ring_buf, dst) };
    let frames = (read / s.frame_size) as u32;
    let buf_ptr = s.staging_buf;
    let devpos_val = s.clock_written.load(Ordering::Acquire) / s.frame_size as u64;
    s.locked_bytes = read;
    s.lock.unlock();
    free_mem(to_free.0, to_free.1);
    unsafe {
        *params.data = buf_ptr;
        *params.frames = frames;
        *params.flags = 0;
        if !params.devpos.is_null() {
            *params.devpos = devpos_val;
        }
        if !params.qpcpos.is_null() {
            *params.qpcpos = query_qpc();
        }
    }
    params.result = if frames > 0 { S_OK } else { AUDCLNT_S_BUFFER_EMPTY };
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_release_capture_buffer(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut ReleaseCaptureBufferParams) };
    let raw = params.stream as *mut Stream;
    if raw.is_null() {
        params.result = AUDCLNT_E_DEVICE_INVALIDATED;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &mut *raw };
    s.lock.lock();
    if s.locked_bytes == 0 && params.done != 0 {
        s.lock.unlock();
        params.result = AUDCLNT_E_OUT_OF_ORDER;
        return STATUS_SUCCESS;
    }
    let done_bytes = (params.done as usize).saturating_mul(s.frame_size);
    if params.done != 0 && done_bytes != s.locked_bytes {
        s.lock.unlock();
        params.result = AUDCLNT_E_INVALID_SIZE;
        return STATUS_SUCCESS;
    }
    if params.done != 0 {
        s.clock_written.fetch_add(done_bytes as u64, Ordering::Release);
    }
    s.locked_bytes = 0;
    s.lock.unlock();
    params.result = S_OK;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_is_format_supported(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut IsFormatSupportedParams) };
    if params.share == AUDCLNT_SHAREMODE_EXCLUSIVE {
        params.result = AUDCLNT_E_EXCLUSIVE_MODE_NOT_ALLOWED;
    } else if unsafe { spa_info_from_waveformat(params.fmt_in) }.is_err() {
        params.result = S_FALSE;
    } else {
        params.result = S_OK;
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_get_loopback_capture_device(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetLoopbackCaptureDeviceParams) };
    DEV_LOCK.lock();
    let req = unsafe { cstr_bytes(params.device) };
    let mut found_buf = [0u8; 160];
    let sink_len: usize;
    if !req.is_empty() {
        let is_sink = unsafe {
            DEVICES.render[..DEVICES.n_render]
                .iter()
                .any(|d| d.pw_name_bytes() == req)
        };
        if !is_sink {
            DEV_LOCK.unlock();
            params.result = E_FAIL;
            return STATUS_SUCCESS;
        }
        let n = req.len().min(found_buf.len() - 1);
        found_buf[..n].copy_from_slice(&req[..n]);
        sink_len = n + 1;
    } else {
        let d = unsafe { cstr_bytes((&raw const DEVICES.default_sink).cast()) };
        let n = d.len().min(found_buf.len() - 1);
        found_buf[..n].copy_from_slice(&d[..n]);
        sink_len = n + 1;
    }
    DEV_LOCK.unlock();
    if (params.ret_device_len as usize) < sink_len || params.ret_device.is_null() {
        params.ret_device_len = sink_len as u32;
        params.result = STATUS_BUFFER_TOO_SMALL;
    } else {
        unsafe { ptr::copy_nonoverlapping(found_buf.as_ptr(), params.ret_device.cast(), sink_len) };
        params.result = S_OK;
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_get_mix_format(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetMixFormatParams) };
    if params.fmt.is_null() {
        params.result = E_POINTER;
        return STATUS_SUCCESS;
    }
    if let Some(dev) = unsafe { find_device(params.flow, params.device) } {
        unsafe {
            ptr::write_unaligned(
                params.fmt,
                make_mix_format(dev.rate, dev.channels, dev.channel_mask),
            );
        }
        params.result = S_OK;
    } else {
        params.result = E_FAIL;
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_get_device_period(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetDevicePeriodParams) };
    if params.def_period.is_null() && params.min_period.is_null() {
        params.result = E_POINTER;
        return STATUS_SUCCESS;
    }
    if let Some(dev) = unsafe { find_device(params.flow, params.device) } {
        unsafe {
            if !params.def_period.is_null() {
                *params.def_period = dev.def_period;
            }
            if !params.min_period.is_null() {
                *params.min_period = dev.min_period;
            }
        }
        params.result = S_OK;
    } else {
        params.result = E_FAIL;
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_get_buffer_size(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetBufferSizeParams) };
    let raw = params.stream as *const Stream;
    if raw.is_null() || params.frames.is_null() {
        params.result = AUDCLNT_E_DEVICE_INVALIDATED;
        return STATUS_SUCCESS;
    }
    unsafe { *params.frames = (*raw).bufsize_frames as u32 };
    params.result = S_OK;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_get_latency(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetLatencyParams) };
    let raw = params.stream as *const Stream;
    if raw.is_null() || params.latency.is_null() {
        params.result = AUDCLNT_E_DEVICE_INVALIDATED;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &*raw };
    s.lock.lock();
    let lat_frames = (s.period_bytes / s.frame_size) as i64;
    let rate = s.info.rate as i64;
    let def_period = s.def_period;
    s.lock.unlock();
    unsafe { *params.latency = (lat_frames * 10_000_000) / rate + def_period };
    params.result = S_OK;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_get_current_padding(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetCurrentPaddingParams) };
    let raw = params.stream as *const Stream;
    if raw.is_null() || params.padding.is_null() {
        params.result = AUDCLNT_E_DEVICE_INVALIDATED;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &*raw };
    s.lock.lock();
    let held = if s.is_capture {
        s.ring.len()
    } else {
        render_held_bytes(s)
    };
    let pad = (held / s.frame_size) as u32;
    s.lock.unlock();
    unsafe { *params.padding = pad };
    params.result = S_OK;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_get_next_packet_size(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetNextPacketSizeParams) };
    let raw = params.stream as *const Stream;
    if raw.is_null() || params.frames.is_null() {
        params.result = AUDCLNT_E_DEVICE_INVALIDATED;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &*raw };
    s.lock.lock();
    let frames = if s.ring.len() >= s.period_bytes {
        (s.period_bytes / s.frame_size) as u32
    } else {
        0
    };
    s.lock.unlock();
    unsafe { *params.frames = frames };
    params.result = S_OK;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_get_frequency(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetFrequencyParams) };
    let raw = params.stream as *const Stream;
    if raw.is_null() || params.freq.is_null() {
        params.result = AUDCLNT_E_DEVICE_INVALIDATED;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &*raw };
    s.lock.lock();
    let mut freq = s.info.rate as u64;
    if s.share == AUDCLNT_SHAREMODE_SHARED {
        freq *= s.frame_size as u64;
    }
    s.lock.unlock();
    unsafe { *params.freq = freq };
    params.result = S_OK;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_get_position(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetPositionParams) };
    let raw = params.stream as *const Stream;
    if raw.is_null() || params.pos.is_null() {
        params.result = AUDCLNT_E_DEVICE_INVALIDATED;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &*raw };
    s.lock.lock();
    let written = s.clock_written.load(Ordering::Acquire);
    let held = if s.is_capture {
        s.ring.len()
    } else {
        render_held_bytes(s)
    } as u64;
    let mut pos_bytes = written.saturating_sub(held);
    let last = s.clock_lastpos.load(Ordering::Acquire);
    if pos_bytes < last {
        pos_bytes = last;
    } else {
        s.clock_lastpos.store(pos_bytes, Ordering::Release);
    }
    let pos = if s.share == AUDCLNT_SHAREMODE_EXCLUSIVE || params.device != 0 {
        pos_bytes / s.frame_size as u64
    } else {
        pos_bytes
    };
    s.lock.unlock();
    unsafe { *params.pos = pos };
    if !params.qpctime.is_null() {
        unsafe { *params.qpctime = query_qpc() };
    }
    params.result = S_OK;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_set_volumes(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SetVolumesParams) };
    let raw = params.stream as *const Stream;
    if raw.is_null() || params.volumes.is_null() || params.session_volumes.is_null() {
        return STATUS_SUCCESS;
    }
    let s = unsafe { &*raw };
    let ch = (s.info.channels as usize).min(PW_CHANNELS_MAX);
    for i in 0..ch {
        let v = unsafe { *params.volumes.add(i) * params.master_volume * *params.session_volumes.add(i) };
        s.vol[i].store(v.to_bits(), Ordering::Release);
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_set_event_handle(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut SetEventHandleParams) };
    let raw = params.stream as *const Stream;
    if raw.is_null() {
        params.result = AUDCLNT_E_DEVICE_INVALIDATED;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &*raw };
    if s.flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK == 0 {
        params.result = AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED;
    } else if s.event.load(Ordering::Acquire) != 0 {
        params.result = HRESULT_ERROR_INVALID_NAME;
    } else {
        s.event.store(params.event as usize, Ordering::Release);
        params.result = S_OK;
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_set_sample_rate(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut SetSampleRateParams) };
    let raw = params.stream as *mut Stream;
    if raw.is_null() {
        params.result = AUDCLNT_E_DEVICE_INVALIDATED;
        return STATUS_SUCCESS;
    }
    let s = unsafe { &mut *raw };
    if s.is_capture {
        params.result = E_NOTIMPL;
        return STATUS_SUCCESS;
    }
    s.lock.lock();
    if s.locked_bytes != 0 {
        s.lock.unlock();
        params.result = AUDCLNT_E_BUFFER_OPERATION_PENDING;
        return STATUS_SUCCESS;
    }
    params.result = match s.backend {
        BackendStream::PipeWire(p) => {
            if !(params.rate >= 1.0 && params.rate <= PW_MAX_RATE as f32) {
                E_OUTOFMEMORY
            } else {
                let new_rate = params.rate as u32;
                let Some(new_period_bytes) =
                    calc_period_bytes(s.def_period.max(0) as u64, new_rate, s.frame_size)
                else {
                    s.lock.unlock();
                    params.result = E_INVALIDARG;
                    return STATUS_SUCCESS;
                };
                // Empty the ring first (matches pipewire.c): rate control cannot be undone.
                let reset_hr = pipewire::reset_stream(p);
                if reset_hr != S_OK {
                    reset_hr
                } else {
                    s.held_bytes = 0;
                    s.clock_written.store(0, Ordering::Release);
                    s.clock_lastpos.store(0, Ordering::Release);
                    s.locked_bytes = 0;
                    let hr = pipewire::set_sample_rate(p, params.rate);
                    if hr == S_OK {
                        s.period_bytes = new_period_bytes;
                        let new_period_usec = (((new_period_bytes / s.frame_size) as u64)
                            .saturating_mul(1_000_000)
                            / new_rate as u64)
                            .max(1000);
                        s.period_usec.store(new_period_usec, Ordering::Release);
                        s.info.rate = new_rate;
                    }
                    hr
                }
            }
        }
        BackendStream::Pulse(_) | BackendStream::Alsa(_) => E_NOTIMPL,
    };
    s.lock.unlock();
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_is_started(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut IsStartedParams) };
    let raw = params.stream as *const Stream;
    params.result = if !raw.is_null() && unsafe { (*raw).started.load(Ordering::Acquire) } {
        S_OK
    } else {
        S_FALSE
    };
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_get_prop_value(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetPropValueParams) };
    if params.prop.is_null() || params.value.is_null() {
        params.result = E_POINTER;
        return STATUS_SUCCESS;
    }
    let Some(dev) = (unsafe { find_device(params.flow, params.device) }) else {
        params.result = E_FAIL;
        return STATUS_SUCCESS;
    };
    let prop = unsafe { &*params.prop };
    let out = unsafe { &mut *params.value };

    if prop.fmtid == DEVICEPATH_GUID && prop.pid == 2 {
        let mut path = [0u8; 32];
        let pfx = b"{1}.ROOT\\MEDIA\\";
        path[..pfx.len()].copy_from_slice(pfx);
        let idx = dev.index % 10000;
        let d0 = b'0' + ((idx / 1000) % 10) as u8;
        let d1 = b'0' + ((idx / 100) % 10) as u8;
        let d2 = b'0' + ((idx / 10) % 10) as u8;
        let d3 = b'0' + (idx % 10) as u8;
        let n = pfx.len();
        path[n..n + 4].copy_from_slice(&[d0, d1, d2, d3]);
        path[n + 4] = 0;
        let need = ((n + 5) * 2) as u32;
        if params.buffer_size.is_null()
            || params.buffer.is_null()
            || unsafe { *params.buffer_size } < need
        {
            if !params.buffer_size.is_null() {
                unsafe { *params.buffer_size = need };
            }
            params.result = HRESULT_ERROR_INSUFFICIENT_BUFFER;
        } else {
            let dst = unsafe { core::slice::from_raw_parts_mut(params.buffer.cast::<u16>(), n + 5) };
            utf8_to_utf16_buf(&path[..n + 5], dst);
            out.vt = VT_LPWSTR;
            out.val = params.buffer as u64;
            params.result = S_OK;
        }
        return STATUS_SUCCESS;
    }
    if prop.fmtid == DEVPKEY_CONTAINER_ID_GUID {
        let need = size_of::<Guid>() as u32;
        if params.buffer_size.is_null()
            || params.buffer.is_null()
            || unsafe { *params.buffer_size } < need
        {
            if !params.buffer_size.is_null() {
                unsafe { *params.buffer_size = need };
            }
            params.result = HRESULT_ERROR_INSUFFICIENT_BUFFER;
        } else {
            let g = Guid {
                data1: 0,
                data2: 0,
                data3: 0,
                data4: [0; 8],
            };
            unsafe { ptr::write_unaligned(params.buffer.cast::<Guid>(), g) };
            out.vt = VT_CLSID;
            out.val = params.buffer as u64;
            params.result = S_OK;
        }
        return STATUS_SUCCESS;
    }
    if prop.fmtid == PKEY_AUDIO_ENDPOINT_GUID {
        match prop.pid {
            0 => {
                out.vt = VT_UI4;
                out.val = dev.form as u64;
                params.result = S_OK;
                return STATUS_SUCCESS;
            }
            3 if dev.channel_mask != 0 => {
                out.vt = VT_UI4;
                out.val = dev.channel_mask as u64;
                params.result = S_OK;
                return STATUS_SUCCESS;
            }
            _ => {}
        }
    }
    params.result = E_NOTIMPL;
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_midi_get_driver(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // Empty UTF-16 string tells mmdevapi not to load a separate winealsa MIDI driver.
    unsafe { *(args as *mut u16) = 0 };
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_not_implemented(_args: *mut c_void) -> NtStatus {
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_wait_endpoint_change(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut WaitEndpointChangeParams) };
    params.quit = 0;
    params.default_changed = 0;
    if params.timeout_ms == 0 {
        params.generation = pipewire::watch_generation();
        params.disconnect_generation = pipewire::disconnect_generation();
        params.result = S_OK;
        return STATUS_SUCCESS;
    }
    if active_backend() == Some(AudioBackend::PipeWire) && !pipewire::watch_start() {
        params.result = AUDCLNT_E_SERVICE_NOT_RUNNING;
        return STATUS_SUCCESS;
    }
    let start_default_gen = pipewire::watch_default_generation();
    let deadline = monotonic_ms().saturating_add(params.timeout_ms as u64);
    loop {
        if pipewire::watch_quit() {
            params.quit = 1;
            params.result = S_OK;
            break;
        }
        let dgen = pipewire::disconnect_generation();
        if dgen != params.disconnect_generation {
            params.disconnect_generation = dgen;
            params.result = S_OK;
            break;
        }
        let wgen = pipewire::watch_generation();
        if wgen != params.generation {
            params.generation = wgen;
            params.disconnect_generation = dgen;
            if pipewire::watch_default_generation() != start_default_gen {
                params.default_changed = 1;
            }
            params.result = S_OK;
            break;
        }
        if monotonic_ms() >= deadline {
            params.disconnect_generation = dgen;
            params.result = S_FALSE;
            break;
        }
        pipewire::sleep_ms(20);
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn pw_get_disconnect_reason(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetDisconnectReasonParams) };
    let raw = params.stream as *const Stream;
    if raw.is_null() {
        params.result = S_FALSE;
        params.reason = 0;
        return STATUS_SUCCESS;
    }
    let (res, reason) = match unsafe { &(*raw).backend } {
        BackendStream::PipeWire(p) => pipewire::disconnect_reason(*p),
        BackendStream::Pulse(_) | BackendStream::Alsa(_) => (S_FALSE, 0),
    };
    params.result = res;
    params.reason = reason;
    STATUS_SUCCESS
}

// ---------- WoW64 thunks ----------

unsafe extern "C" fn pw_wow64_get_endpoint_ids(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &mut *(args as *mut GetEndpointIdsParams32) };
    let mut p = GetEndpointIdsParams {
        flow: p32.flow,
        endpoints: ptr32_to_ptr(p32.endpoints),
        size: p32.size,
        result: 0,
        num: 0,
        default_idx: 0,
    };
    let st = unsafe { pw_get_endpoint_ids((&raw mut p).cast()) };
    p32.size = p.size;
    p32.result = p.result;
    p32.num = p.num;
    p32.default_idx = p.default_idx;
    st
}

unsafe extern "C" fn pw_wow64_create_stream(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &mut *(args as *mut CreateStreamParams32) };
    let mut p = CreateStreamParams {
        name: ptr32_to_const_ptr(p32.name),
        device: ptr32_to_const_ptr(p32.device),
        flow: p32.flow,
        share: p32.share,
        flags: p32.flags,
        duration: p32.duration,
        period: p32.period,
        fmt: ptr32_to_const_ptr(p32.fmt),
        result: 0,
        channel_count: ptr32_to_ptr(p32.channel_count),
        stream: ptr32_to_ptr(p32.stream),
        category: p32.category,
    };
    let st = unsafe { pw_create_stream((&raw mut p).cast()) };
    p32.result = p.result;
    st
}

unsafe extern "C" fn pw_wow64_release_stream(args: *mut c_void) -> NtStatus {
    unsafe { pw_release_stream(args) }
}

unsafe extern "C" fn pw_wow64_get_render_buffer(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &mut *(args as *mut GetRenderBufferParams32) };
    let mut data: *mut u8 = ptr::null_mut();
    let mut p = GetRenderBufferParams {
        stream: p32.stream,
        frames: p32.frames,
        result: 0,
        data: &raw mut data,
    };
    let st = unsafe { pw_get_render_buffer((&raw mut p).cast()) };
    p32.result = p.result;
    let out = ptr32_to_ptr::<u32>(p32.data);
    if !out.is_null() {
        unsafe { *out = data as usize as u32 };
    }
    st
}

unsafe extern "C" fn pw_wow64_get_capture_buffer(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &mut *(args as *mut GetCaptureBufferParams32) };
    let mut data: *mut u8 = ptr::null_mut();
    let mut p = GetCaptureBufferParams {
        stream: p32.stream,
        result: 0,
        data: &raw mut data,
        frames: ptr32_to_ptr(p32.frames),
        flags: ptr32_to_ptr(p32.flags),
        devpos: ptr32_to_ptr(p32.devpos),
        qpcpos: ptr32_to_ptr(p32.qpcpos),
    };
    let st = unsafe { pw_get_capture_buffer((&raw mut p).cast()) };
    p32.result = p.result;
    let out = ptr32_to_ptr::<u32>(p32.data);
    if !out.is_null() {
        unsafe { *out = data as usize as u32 };
    }
    st
}

unsafe extern "C" fn pw_wow64_is_format_supported(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &mut *(args as *mut IsFormatSupportedParams32) };
    let mut p = IsFormatSupportedParams {
        device: ptr32_to_const_ptr(p32.device),
        flow: p32.flow,
        share: p32.share,
        fmt_in: ptr32_to_const_ptr(p32.fmt_in),
        result: 0,
    };
    let st = unsafe { pw_is_format_supported((&raw mut p).cast()) };
    p32.result = p.result;
    st
}

unsafe extern "C" fn pw_wow64_get_loopback_capture_device(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &mut *(args as *mut GetLoopbackCaptureDeviceParams32) };
    let mut p = GetLoopbackCaptureDeviceParams {
        name: ptr32_to_const_ptr(p32.name),
        device: ptr32_to_const_ptr(p32.device),
        ret_device: ptr32_to_ptr(p32.ret_device),
        ret_device_len: p32.ret_device_len,
        result: 0,
    };
    let st = unsafe { pw_get_loopback_capture_device((&raw mut p).cast()) };
    p32.result = p.result;
    p32.ret_device_len = p.ret_device_len;
    st
}

unsafe extern "C" fn pw_wow64_get_mix_format(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &mut *(args as *mut GetMixFormatParams32) };
    let mut p = GetMixFormatParams {
        device: ptr32_to_const_ptr(p32.device),
        flow: p32.flow,
        fmt: ptr32_to_ptr(p32.fmt),
        result: 0,
    };
    let st = unsafe { pw_get_mix_format((&raw mut p).cast()) };
    p32.result = p.result;
    st
}

unsafe extern "C" fn pw_wow64_get_device_period(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &mut *(args as *mut GetDevicePeriodParams32) };
    let mut p = GetDevicePeriodParams {
        device: ptr32_to_const_ptr(p32.device),
        flow: p32.flow,
        result: 0,
        def_period: ptr32_to_ptr(p32.def_period),
        min_period: ptr32_to_ptr(p32.min_period),
    };
    let st = unsafe { pw_get_device_period((&raw mut p).cast()) };
    p32.result = p.result;
    st
}

unsafe extern "C" fn pw_wow64_u32_out(
    args: *mut c_void,
    f: unsafe extern "C" fn(*mut c_void) -> NtStatus,
) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &mut *(args as *mut StreamU32Out32) };
    let mut p = GetBufferSizeParams {
        stream: p32.stream,
        result: 0,
        frames: ptr32_to_ptr(p32.ptr),
    };
    let st = unsafe { f((&raw mut p).cast()) };
    p32.result = p.result;
    st
}

unsafe extern "C" fn pw_wow64_get_buffer_size(args: *mut c_void) -> NtStatus {
    unsafe { pw_wow64_u32_out(args, pw_get_buffer_size) }
}
unsafe extern "C" fn pw_wow64_get_latency(args: *mut c_void) -> NtStatus {
    unsafe { pw_wow64_u32_out(args, pw_get_latency) }
}
unsafe extern "C" fn pw_wow64_get_current_padding(args: *mut c_void) -> NtStatus {
    unsafe { pw_wow64_u32_out(args, pw_get_current_padding) }
}
unsafe extern "C" fn pw_wow64_get_next_packet_size(args: *mut c_void) -> NtStatus {
    unsafe { pw_wow64_u32_out(args, pw_get_next_packet_size) }
}
unsafe extern "C" fn pw_wow64_get_frequency(args: *mut c_void) -> NtStatus {
    unsafe { pw_wow64_u32_out(args, pw_get_frequency) }
}

unsafe extern "C" fn pw_wow64_get_position(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &mut *(args as *mut GetPositionParams32) };
    let mut p = GetPositionParams {
        stream: p32.stream,
        device: p32.device,
        result: 0,
        pos: ptr32_to_ptr(p32.pos),
        qpctime: ptr32_to_ptr(p32.qpctime),
    };
    let st = unsafe { pw_get_position((&raw mut p).cast()) };
    p32.result = p.result;
    st
}

unsafe extern "C" fn pw_wow64_set_volumes(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const SetVolumesParams32) };
    let mut p = SetVolumesParams {
        stream: p32.stream,
        master_volume: p32.master_volume,
        volumes: ptr32_to_const_ptr(p32.volumes),
        session_volumes: ptr32_to_const_ptr(p32.session_volumes),
    };
    unsafe { pw_set_volumes((&raw mut p).cast()) }
}

unsafe extern "C" fn pw_wow64_set_event_handle(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &mut *(args as *mut SetEventHandleParams32) };
    let mut p = SetEventHandleParams {
        stream: p32.stream,
        event: ptr32_to_ptr(p32.event),
        result: 0,
    };
    let st = unsafe { pw_set_event_handle((&raw mut p).cast()) };
    p32.result = p.result;
    st
}

unsafe extern "C" fn pw_wow64_test_connect(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &mut *(args as *mut TestConnectParams32) };
    let mut p = TestConnectParams {
        name: ptr32_to_const_ptr(p32.name),
        priority: PRIORITY_UNAVAILABLE,
    };
    let st = unsafe { pw_test_connect((&raw mut p).cast()) };
    p32.priority = p.priority;
    st
}

unsafe extern "C" fn pw_wow64_get_prop_value(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &mut *(args as *mut GetPropValueParams32) };
    let mut val = PropVariant {
        vt: 0,
        r1: 0,
        r2: 0,
        r3: 0,
        val: 0,
        extra: 0,
    };
    let mut p = GetPropValueParams {
        device: ptr32_to_const_ptr(p32.device),
        flow: p32.flow,
        guid: ptr32_to_const_ptr(p32.guid),
        prop: ptr32_to_const_ptr(p32.prop),
        result: 0,
        value: &raw mut val,
        buffer: ptr32_to_ptr(p32.buffer),
        buffer_size: ptr32_to_ptr(p32.buffer_size),
    };
    let st = unsafe { pw_get_prop_value((&raw mut p).cast()) };
    p32.result = p.result;
    if p.result == S_OK {
        let out32 = ptr32_to_ptr::<PropVariant32>(p32.value);
        if !out32.is_null() {
            unsafe {
                (*out32).vt = val.vt;
                (*out32).val = match val.vt {
                    VT_UI4 => val.val & 0xFFFF_FFFF,
                    VT_LPWSTR | VT_CLSID => p32.buffer as u64,
                    _ => val.val,
                };
            }
        }
    }
    st
}

#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; 39] = [
    pw_process_attach,
    pw_process_detach,
    pw_main_loop_start,
    pw_main_loop_stop,
    pw_get_endpoint_ids,
    pw_create_stream,
    pw_release_stream,
    pw_start,
    pw_stop,
    pw_reset,
    pw_get_render_buffer,
    pw_release_render_buffer,
    pw_get_capture_buffer,
    pw_release_capture_buffer,
    pw_is_format_supported,
    pw_get_loopback_capture_device,
    pw_get_mix_format,
    pw_get_device_period,
    pw_get_buffer_size,
    pw_get_latency,
    pw_get_current_padding,
    pw_get_next_packet_size,
    pw_get_frequency,
    pw_get_position,
    pw_set_volumes,
    pw_set_event_handle,
    pw_set_sample_rate,
    pw_test_connect,
    pw_is_started,
    pw_get_prop_value,
    pw_midi_get_driver,
    pw_not_implemented,
    pw_not_implemented,
    pw_not_implemented,
    pw_not_implemented,
    pw_not_implemented,
    pw_not_implemented,
    pw_wait_endpoint_change,
    pw_get_disconnect_reason,
];

#[unsafe(no_mangle)]
pub static __wine_unix_call_wow64_funcs: [UnixlibEntry; 39] = [
    pw_wow64_process_attach,
    pw_process_detach,
    pw_main_loop_start,
    pw_main_loop_stop,
    pw_wow64_get_endpoint_ids,
    pw_wow64_create_stream,
    pw_wow64_release_stream,
    pw_start,
    pw_stop,
    pw_reset,
    pw_wow64_get_render_buffer,
    pw_release_render_buffer,
    pw_wow64_get_capture_buffer,
    pw_release_capture_buffer,
    pw_wow64_is_format_supported,
    pw_wow64_get_loopback_capture_device,
    pw_wow64_get_mix_format,
    pw_wow64_get_device_period,
    pw_wow64_get_buffer_size,
    pw_wow64_get_latency,
    pw_wow64_get_current_padding,
    pw_wow64_get_next_packet_size,
    pw_wow64_get_frequency,
    pw_wow64_get_position,
    pw_wow64_set_volumes,
    pw_wow64_set_event_handle,
    pw_set_sample_rate,
    pw_wow64_test_connect,
    pw_is_started,
    pw_wow64_get_prop_value,
    pw_midi_get_driver,
    pw_not_implemented,
    pw_not_implemented,
    pw_not_implemented,
    pw_not_implemented,
    pw_not_implemented,
    pw_not_implemented,
    pw_wait_endpoint_change,
    pw_get_disconnect_reason,
];
