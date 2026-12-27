//! Lazy `dlopen("libpipewire-0.3.so.0")` PipeWire backend with `>= 1.2.0` symbol gating,
//! registry/metadata probe, 256-frame low-latency quantum target, and wait-free SPSC I/O.

use crate::abi::*;
use crate::dlopen;
use crate::ring::{SpscRing, target_quantum_frames};
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};

const MAX_NODES: usize = 32;
const MAX_DEVICES: usize = 32;
const PW_LIB_SONAME: &core::ffi::CStr = c"libpipewire-0.3.so.0";

type PwInitFn = unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char);
type PwDeinitFn = unsafe extern "C" fn();
type PwThreadLoopNewFn = unsafe extern "C" fn(*const c_char, *const c_void) -> *mut c_void;
type PwThreadLoopDestroyFn = unsafe extern "C" fn(*mut c_void);
type PwThreadLoopGetLoopFn = unsafe extern "C" fn(*mut c_void) -> *mut PwLoop;
type PwThreadLoopStartFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type PwThreadLoopStopFn = unsafe extern "C" fn(*mut c_void);
type PwThreadLoopLockFn = unsafe extern "C" fn(*mut c_void);
type PwThreadLoopUnlockFn = unsafe extern "C" fn(*mut c_void);
type PwThreadLoopSignalFn = unsafe extern "C" fn(*mut c_void, bool);
type PwThreadLoopTimedWaitFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type PwContextNewFn = unsafe extern "C" fn(*mut PwLoop, *mut c_void, usize) -> *mut c_void;
type PwContextDestroyFn = unsafe extern "C" fn(*mut c_void);
type PwContextConnectFn = unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> *mut c_void;
type PwCoreDisconnectFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type PwProxyDestroyFn = unsafe extern "C" fn(*mut c_void);
type PwPropertiesNewFn = unsafe extern "C" fn(*const c_char, ...) -> *mut c_void;
type PwPropertiesSetFn = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int;
type PwStreamNewFn = unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_void) -> *mut c_void;
type PwStreamDestroyFn = unsafe extern "C" fn(*mut c_void);
type PwStreamAddListenerFn =
    unsafe extern "C" fn(*mut c_void, *mut SpaHook, *const PwStreamEvents, *mut c_void);
type PwStreamConnectFn =
    unsafe extern "C" fn(*mut c_void, c_int, u32, u32, *const *const c_void, u32) -> c_int;
type PwStreamDisconnectFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type PwStreamGetStateFn = unsafe extern "C" fn(*mut c_void, *mut *const c_char) -> c_int;
type PwStreamSetActiveFn = unsafe extern "C" fn(*mut c_void, bool) -> c_int;
type PwStreamFlushFn = unsafe extern "C" fn(*mut c_void, bool) -> c_int;
type PwStreamSetControlFn = unsafe extern "C" fn(*mut c_void, u32, u32, *mut f32, u32) -> c_int;
type PwStreamDequeueBufferFn = unsafe extern "C" fn(*mut c_void) -> *mut PwBuffer;
type PwStreamQueueBufferFn = unsafe extern "C" fn(*mut c_void, *mut PwBuffer) -> c_int;
type PwStreamGetDataLoopFn = unsafe extern "C" fn(*mut c_void) -> *mut PwLoop;
type PwStreamGetTimeNFn = unsafe extern "C" fn(*mut c_void, *mut PwTime, usize) -> c_int;
type PwLoopInvokeFn = unsafe extern "C" fn(
    *mut PwLoop,
    unsafe extern "C" fn(*mut c_void, bool, u32, *const c_void, usize, *mut c_void) -> c_int,
    u32,
    *const c_void,
    usize,
    bool,
    *mut c_void,
) -> c_int;

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[repr(C)]
struct RLimit64 {
    rlim_cur: u64,
    rlim_max: u64,
}

unsafe extern "C" {
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
    fn getenv(name: *const c_char) -> *mut c_char;
    fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
    fn usleep(usec: u32) -> c_int;
}

pub struct PwApi {
    _handle: dlopen::LibHandle,
    pw_init: PwInitFn,
    pw_deinit: PwDeinitFn,
    tl_new: PwThreadLoopNewFn,
    tl_destroy: PwThreadLoopDestroyFn,
    tl_get_loop: PwThreadLoopGetLoopFn,
    tl_start: PwThreadLoopStartFn,
    tl_stop: PwThreadLoopStopFn,
    tl_lock: PwThreadLoopLockFn,
    tl_unlock: PwThreadLoopUnlockFn,
    tl_signal: PwThreadLoopSignalFn,
    tl_timed_wait: PwThreadLoopTimedWaitFn,
    ctx_new: PwContextNewFn,
    ctx_destroy: PwContextDestroyFn,
    ctx_connect: PwContextConnectFn,
    core_disconnect: PwCoreDisconnectFn,
    proxy_destroy: PwProxyDestroyFn,
    props_new: PwPropertiesNewFn,
    props_set: PwPropertiesSetFn,
    stream_new: PwStreamNewFn,
    stream_destroy: PwStreamDestroyFn,
    stream_add_listener: PwStreamAddListenerFn,
    stream_connect: PwStreamConnectFn,
    stream_disconnect: Option<PwStreamDisconnectFn>,
    stream_get_state: PwStreamGetStateFn,
    stream_set_active: PwStreamSetActiveFn,
    stream_flush: PwStreamFlushFn,
    stream_set_control: PwStreamSetControlFn,
    stream_dequeue_buffer: PwStreamDequeueBufferFn,
    stream_queue_buffer: PwStreamQueueBufferFn,
    /// `>= 1.2.0` probe symbol; `None` triggers fallback to PulseAudio/ALSA.
    stream_get_data_loop: Option<PwStreamGetDataLoopFn>,
    stream_get_time_n: Option<PwStreamGetTimeNFn>,
    loop_invoke: PwLoopInvokeFn,
}

static PW_API_STATE: FutexMutex = FutexMutex::new();
static mut PW_API: Option<PwApi> = None;
static mut PW_LOAD_FAILED: bool = false;
static PW_INITED: AtomicBool = AtomicBool::new(false);

const WATCH_MAX_NODES: usize = 64;
const SPA_ID_INVALID: u32 = u32::MAX;
const DISCONNECT_REASON_SERVER_SHUTDOWN: u32 = 1;

// Linux x86_64 glibc/kernel signal, futex, and prlimit64 constants verified via cc.
const SYS_RT_SIGPROCMASK: isize = 14;
const SYS_FUTEX: isize = 202;
const SYS_PRLIMIT64: isize = 302;
const RLIMIT_RTTIME: usize = 15;
const RT_TIME_FLOOR_USEC: u64 = 20_000;
const CLOCK_MONOTONIC: c_int = 1;
const FUTEX_WAIT_PRIVATE: c_int = 128;
const FUTEX_WAKE_PRIVATE: c_int = 129;
const SIGQUIT: u32 = 3;
const SIG_BLOCK: c_int = 0;
const SIG_SETMASK: c_int = 2;
const SIGSET_SIZE: usize = 8;

static RT_RENDER: AtomicBool = AtomicBool::new(true);
static RT_ENV_CHECKED: AtomicBool = AtomicBool::new(false);

#[inline]
fn rt_time_soft_limit_usec() -> u64 {
    let mut rl = RLimit64 {
        rlim_cur: u64::MAX,
        rlim_max: u64::MAX,
    };
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_PRLIMIT64 => ret,
            in("rdi") 0usize,
            in("rsi") RLIMIT_RTTIME,
            in("rdx") 0usize,
            in("r10") &raw mut rl,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    if ret < 0 { u64::MAX } else { rl.rlim_cur }
}

fn rt_render_enabled() -> bool {
    if !RT_ENV_CHECKED.swap(true, Ordering::AcqRel) {
        let p = unsafe { getenv(c"WINEPIPEWIRE_RT".as_ptr()) };
        if !p.is_null() {
            let v = unsafe { cstr_bytes(p) };
            if v == b"0" {
                RT_RENDER.store(false, Ordering::Release);
            }
        }
    }
    RT_RENDER.load(Ordering::Acquire)
}

#[inline]
unsafe fn rt_sigprocmask(how: c_int, set: *const u64, oset: *mut u64) -> isize {
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_RT_SIGPROCMASK => ret,
            in("rdi") how as isize,
            in("rsi") set,
            in("rdx") oset,
            in("r10") SIGSET_SIZE,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

#[inline]
unsafe fn futex_syscall(uaddr: *const AtomicU32, op: c_int, val: u32) -> isize {
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_FUTEX => ret,
            in("rdi") uaddr,
            in("rsi") op as isize,
            in("rdx") val as usize,
            in("r10") 0usize,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

struct SigQuitGuard {
    old_mask: u64,
    masked: bool,
}

impl SigQuitGuard {
    #[inline]
    fn block() -> Self {
        let block_mask: u64 = 1u64 << (SIGQUIT - 1);
        let mut old_mask: u64 = 0;
        let masked =
            unsafe { rt_sigprocmask(SIG_BLOCK, &raw const block_mask, &raw mut old_mask) } == 0;
        Self { old_mask, masked }
    }
}

impl Drop for SigQuitGuard {
    #[inline]
    fn drop(&mut self) {
        if self.masked {
            unsafe {
                let _ = rt_sigprocmask(SIG_SETMASK, &raw const self.old_mask, ptr::null_mut());
            }
        }
    }
}

/// 3-state `#![no_std]` sleeping mutex backed by Linux `SYS_futex`
/// (`0` = unlocked, `1` = locked uncontended, `2` = locked contended).
struct FutexMutex {
    state: AtomicU32,
}

impl FutexMutex {
    const fn new() -> Self {
        Self {
            state: AtomicU32::new(0),
        }
    }

    #[inline]
    fn lock(&self) {
        if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            self.lock_contended();
        }
    }

    #[cold]
    fn lock_contended(&self) {
        while self.state.swap(2, Ordering::Acquire) != 0 {
            unsafe {
                let _ = futex_syscall(&raw const self.state, FUTEX_WAIT_PRIVATE, 2);
            }
        }
    }

    #[inline]
    fn unlock(&self) {
        if self.state.fetch_sub(1, Ordering::Release) == 2 {
            self.state.store(0, Ordering::Release);
            unsafe {
                let _ = futex_syscall(&raw const self.state, FUTEX_WAKE_PRIVATE, 1);
            }
        }
    }
}

static PW_GLOBAL_LOCK: FutexMutex = FutexMutex::new();
static PW_LOOP_GLOBAL: AtomicUsize = AtomicUsize::new(0);
static mut PW_CTX_GLOBAL: *mut c_void = ptr::null_mut();
static mut PW_CORE_GLOBAL: *mut c_void = ptr::null_mut();
static mut PW_CORE_HOOK: SpaHook = SpaHook::zeroed();
static mut PW_CORE_HOOK_ADDED: bool = false;
static PW_CORE_DEAD: AtomicBool = AtomicBool::new(false);

static mut PW_STREAMS_HEAD: *mut PwStream = ptr::null_mut();

static mut PW_WATCH_REGISTRY: *mut c_void = ptr::null_mut();
static mut PW_WATCH_REG_HOOK: SpaHook = SpaHook::zeroed();
static mut PW_WATCH_META: *mut c_void = ptr::null_mut();
static mut PW_WATCH_META_HOOK: SpaHook = SpaHook::zeroed();
static mut PW_WATCH_META_ID: u32 = SPA_ID_INVALID;
static mut PW_WATCH_NODE_IDS: [u32; WATCH_MAX_NODES] = [0; WATCH_MAX_NODES];
static mut PW_WATCH_NODE_COUNT: usize = 0;
static mut PW_WATCH_OVERFLOW: bool = false;
static mut PW_WATCH_READY: bool = false;
static mut PW_WATCH_SYNC_SEQ: c_int = -1;

static WATCH_GEN: AtomicU64 = AtomicU64::new(0);
static WATCH_DEFAULT_GEN: AtomicU64 = AtomicU64::new(0);
static DISCONN_GEN: AtomicU64 = AtomicU64::new(0);
static WATCH_QUIT: AtomicBool = AtomicBool::new(false);
static WATCH_WANTED: AtomicBool = AtomicBool::new(false);
static STREAM_SEQ: AtomicU32 = AtomicU32::new(1);
static HOST_MIN_QUANTUM: AtomicU32 = AtomicU32::new(0);

pub fn watch_generation() -> u64 {
    WATCH_GEN.load(Ordering::Acquire)
}

pub fn watch_default_generation() -> u64 {
    WATCH_DEFAULT_GEN.load(Ordering::Acquire)
}

pub fn disconnect_generation() -> u64 {
    DISCONN_GEN.load(Ordering::Acquire)
}

pub fn bump_disconnect_generation() {
    DISCONN_GEN.fetch_add(1, Ordering::Release);
}

pub fn watch_quit() -> bool {
    WATCH_QUIT.load(Ordering::Acquire)
}

pub fn host_min_quantum() -> u32 {
    HOST_MIN_QUANTUM.load(Ordering::Acquire)
}

pub fn get_api() -> Option<&'static PwApi> {
    let _sigquit_guard = SigQuitGuard::block();
    PW_API_STATE.lock();
    let res = unsafe {
        let slot = &raw mut PW_API;
        if let Some(ref api) = *slot {
            Some(api as *const PwApi)
        } else if PW_LOAD_FAILED {
            None
        } else {
            match load_api() {
                Some(api) => {
                    *slot = Some(api);
                    (*slot).as_ref().map(|a| a as *const PwApi)
                }
                None => {
                    PW_LOAD_FAILED = true;
                    None
                }
            }
        }
    };
    PW_API_STATE.unlock();
    res.map(|p| unsafe { &*p })
}

fn load_api() -> Option<PwApi> {
    let lib = dlopen::load_local(PW_LIB_SONAME)?;
    let api = PwApi {
        _handle: lib,
        pw_init: dlopen::sym(lib, c"pw_init")?,
        pw_deinit: dlopen::sym(lib, c"pw_deinit")?,
        tl_new: dlopen::sym(lib, c"pw_thread_loop_new")?,
        tl_destroy: dlopen::sym(lib, c"pw_thread_loop_destroy")?,
        tl_get_loop: dlopen::sym(lib, c"pw_thread_loop_get_loop")?,
        tl_start: dlopen::sym(lib, c"pw_thread_loop_start")?,
        tl_stop: dlopen::sym(lib, c"pw_thread_loop_stop")?,
        tl_lock: dlopen::sym(lib, c"pw_thread_loop_lock")?,
        tl_unlock: dlopen::sym(lib, c"pw_thread_loop_unlock")?,
        tl_signal: dlopen::sym(lib, c"pw_thread_loop_signal")?,
        tl_timed_wait: dlopen::sym(lib, c"pw_thread_loop_timed_wait")?,
        ctx_new: dlopen::sym(lib, c"pw_context_new")?,
        ctx_destroy: dlopen::sym(lib, c"pw_context_destroy")?,
        ctx_connect: dlopen::sym(lib, c"pw_context_connect")?,
        core_disconnect: dlopen::sym(lib, c"pw_core_disconnect")?,
        proxy_destroy: dlopen::sym(lib, c"pw_proxy_destroy")?,
        props_new: dlopen::sym(lib, c"pw_properties_new")?,
        props_set: dlopen::sym(lib, c"pw_properties_set")?,
        stream_new: dlopen::sym(lib, c"pw_stream_new")?,
        stream_destroy: dlopen::sym(lib, c"pw_stream_destroy")?,
        stream_add_listener: dlopen::sym(lib, c"pw_stream_add_listener")?,
        stream_connect: dlopen::sym(lib, c"pw_stream_connect")?,
        stream_disconnect: dlopen::sym(lib, c"pw_stream_disconnect"),
        stream_get_state: dlopen::sym(lib, c"pw_stream_get_state")?,
        stream_set_active: dlopen::sym(lib, c"pw_stream_set_active")?,
        stream_flush: dlopen::sym(lib, c"pw_stream_flush")?,
        stream_set_control: dlopen::sym(lib, c"pw_stream_set_control")?,
        stream_dequeue_buffer: dlopen::sym(lib, c"pw_stream_dequeue_buffer")?,
        stream_queue_buffer: dlopen::sym(lib, c"pw_stream_queue_buffer")?,
        stream_get_data_loop: dlopen::sym(lib, c"pw_stream_get_data_loop"),
        stream_get_time_n: dlopen::sym(lib, c"pw_stream_get_time_n"),
        loop_invoke: dlopen::sym(lib, c"pw_loop_invoke")?,
    };
    Some(api)
}

#[inline]
pub fn ensure_init(api: &PwApi) {
    if !PW_INITED.swap(true, Ordering::AcqRel) {
        unsafe { (api.pw_init)(ptr::null_mut(), ptr::null_mut()) };
    }
}

#[inline]
unsafe fn spa_dict_lookup<'a>(dict: *const SpaDict, key: &[u8]) -> Option<&'a [u8]> {
    if dict.is_null() {
        return None;
    }
    let d = unsafe { &*dict };
    if d.items.is_null() {
        return None;
    }
    let mut i = 0usize;
    while i < d.n_items as usize {
        let item = unsafe { &*d.items.add(i) };
        if !item.key.is_null() && !item.value.is_null() {
            let k = unsafe { cstr_bytes(item.key) };
            if k == key {
                return Some(unsafe { cstr_bytes(item.value) });
            }
        }
        i += 1;
    }
    None
}

unsafe fn core_add_listener(
    core: *mut c_void,
    hook: *mut SpaHook,
    events: *const PwCoreEvents,
    data: *mut c_void,
) -> c_int {
    if core.is_null() {
        return -1;
    }
    let iface = unsafe { &*(core as *const SpaInterface) };
    if iface.cb.funcs.is_null() {
        return -1;
    }
    let methods = unsafe { &*(iface.cb.funcs as *const PwCoreMethods) };
    if let Some(f) = methods.add_listener {
        unsafe { f(iface.cb.data, hook, events, data) }
    } else {
        -1
    }
}

unsafe fn core_sync(core: *mut c_void, id: u32, seq: c_int) -> c_int {
    if core.is_null() {
        return -1;
    }
    let iface = unsafe { &*(core as *const SpaInterface) };
    if iface.cb.funcs.is_null() {
        return -1;
    }
    let methods = unsafe { &*(iface.cb.funcs as *const PwCoreMethods) };
    if let Some(f) = methods.sync {
        unsafe { f(iface.cb.data, id, seq) }
    } else {
        -1
    }
}

unsafe fn core_get_registry(core: *mut c_void, version: u32) -> *mut c_void {
    if core.is_null() {
        return ptr::null_mut();
    }
    let iface = unsafe { &*(core as *const SpaInterface) };
    if iface.cb.funcs.is_null() {
        return ptr::null_mut();
    }
    let methods = unsafe { &*(iface.cb.funcs as *const PwCoreMethods) };
    if let Some(f) = methods.get_registry {
        unsafe { f(iface.cb.data, version, 0) }
    } else {
        ptr::null_mut()
    }
}

unsafe fn registry_add_listener(
    reg: *mut c_void,
    hook: *mut SpaHook,
    events: *const PwRegistryEvents,
    data: *mut c_void,
) -> c_int {
    if reg.is_null() {
        return -1;
    }
    let iface = unsafe { &*(reg as *const SpaInterface) };
    if iface.cb.funcs.is_null() {
        return -1;
    }
    let methods = unsafe { &*(iface.cb.funcs as *const PwRegistryMethods) };
    if let Some(f) = methods.add_listener {
        unsafe { f(iface.cb.data, hook, events, data) }
    } else {
        -1
    }
}

unsafe fn registry_bind(
    reg: *mut c_void,
    id: u32,
    iface_type: *const c_char,
    version: u32,
) -> *mut c_void {
    if reg.is_null() {
        return ptr::null_mut();
    }
    let iface = unsafe { &*(reg as *const SpaInterface) };
    if iface.cb.funcs.is_null() {
        return ptr::null_mut();
    }
    let methods = unsafe { &*(iface.cb.funcs as *const PwRegistryMethods) };
    if let Some(f) = methods.bind {
        unsafe { f(iface.cb.data, id, iface_type, version, 0) }
    } else {
        ptr::null_mut()
    }
}

unsafe fn metadata_add_listener(
    meta: *mut c_void,
    hook: *mut SpaHook,
    events: *const PwMetadataEvents,
    data: *mut c_void,
) -> c_int {
    if meta.is_null() {
        return -1;
    }
    let iface = unsafe { &*(meta as *const SpaInterface) };
    if iface.cb.funcs.is_null() {
        return -1;
    }
    let methods = unsafe { &*(iface.cb.funcs as *const PwMetadataMethods) };
    if let Some(f) = methods.add_listener {
        unsafe { f(iface.cb.data, hook, events, data) }
    } else {
        -1
    }
}

// ---------- Probe ----------

#[repr(C)]
struct ProbeNode {
    flow: u32,
    node_name: [u8; 160],
    display: [u8; 160],
}

#[repr(C)]
struct ProbeState {
    api: *const PwApi,
    tl: *mut c_void,
    registry: *mut c_void,
    meta_default: *mut c_void,
    meta_default_hook: SpaHook,
    meta_settings: *mut c_void,
    meta_settings_hook: SpaHook,
    sync_seq: c_int,
    done: bool,
    core_error: bool,
    clock_rate: u32,
    min_quantum: u32,
    force_quantum: u32,
    default_sink: [u8; 160],
    default_source: [u8; 160],
    n_nodes: usize,
    nodes: [ProbeNode; MAX_NODES],
}

unsafe extern "C" fn on_probe_core_done(data: *mut c_void, id: u32, seq: c_int) {
    let p = unsafe { &mut *(data as *mut ProbeState) };
    if id == PW_ID_CORE && seq == p.sync_seq {
        p.done = true;
        unsafe { ((*p.api).tl_signal)(p.tl, false) };
    }
}

unsafe extern "C" fn on_probe_core_error(
    data: *mut c_void,
    id: u32,
    _seq: c_int,
    _res: c_int,
    _msg: *const c_char,
) {
    let p = unsafe { &mut *(data as *mut ProbeState) };
    if id == PW_ID_CORE {
        p.core_error = true;
        unsafe { ((*p.api).tl_signal)(p.tl, false) };
    }
}

unsafe extern "C" fn on_probe_meta_default(
    data: *mut c_void,
    subject: u32,
    key: *const c_char,
    _typ: *const c_char,
    value: *const c_char,
) -> c_int {
    if subject != PW_ID_CORE || key.is_null() || value.is_null() {
        return 0;
    }
    let p = unsafe { &mut *(data as *mut ProbeState) };
    let k = unsafe { cstr_bytes(key) };
    let v = unsafe { cstr_bytes(value) };
    if k == b"default.audio.sink" {
        parse_json_name_field(v, &mut p.default_sink);
    } else if k == b"default.audio.source" {
        parse_json_name_field(v, &mut p.default_source);
    }
    0
}

unsafe extern "C" fn on_probe_meta_settings(
    data: *mut c_void,
    subject: u32,
    key: *const c_char,
    _typ: *const c_char,
    value: *const c_char,
) -> c_int {
    if subject != PW_ID_CORE || key.is_null() || value.is_null() {
        return 0;
    }
    let p = unsafe { &mut *(data as *mut ProbeState) };
    let k = unsafe { cstr_bytes(key) };
    let v = unsafe { cstr_bytes(value) };
    if let Some(num) = parse_u32_ascii(v) {
        if k == b"clock.rate" && (PW_MIN_CLOCK_RATE..=PW_MAX_RATE).contains(&num) {
            p.clock_rate = num;
        } else if k == b"clock.min-quantum" && num <= 65_536 {
            p.min_quantum = num;
        } else if k == b"clock.force-quantum" && num <= 65_536 {
            p.force_quantum = num;
        }
    }
    0
}

static PROBE_CORE_EVENTS: PwCoreEvents = PwCoreEvents {
    version: PW_VERSION_CORE_EVENTS,
    info: None,
    done: Some(on_probe_core_done),
    ping: None,
    error: Some(on_probe_core_error),
    remove_id: None,
    bound_id: None,
    add_mem: None,
    remove_mem: None,
    bound_props: None,
};

static PROBE_META_DEFAULT_EVENTS: PwMetadataEvents = PwMetadataEvents {
    version: PW_VERSION_METADATA_EVENTS,
    property: Some(on_probe_meta_default),
};

static PROBE_META_SETTINGS_EVENTS: PwMetadataEvents = PwMetadataEvents {
    version: PW_VERSION_METADATA_EVENTS,
    property: Some(on_probe_meta_settings),
};

unsafe extern "C" fn on_probe_global(
    data: *mut c_void,
    id: u32,
    _perms: u32,
    iface_type: *const c_char,
    _version: u32,
    props: *const SpaDict,
) {
    if iface_type.is_null() || props.is_null() {
        return;
    }
    let p = unsafe { &mut *(data as *mut ProbeState) };
    let ty = unsafe { cstr_bytes(iface_type) };

    if ty == b"PipeWire:Interface:Metadata" {
        if let Some(name) = unsafe { spa_dict_lookup(props, b"metadata.name") } {
            if name == b"default" && p.meta_default.is_null() {
                let m = unsafe {
                    registry_bind(
                        p.registry,
                        id,
                        c"PipeWire:Interface:Metadata".as_ptr(),
                        PW_VERSION_METADATA,
                    )
                };
                if !m.is_null() {
                    p.meta_default = m;
                    unsafe {
                        metadata_add_listener(
                            m,
                            &raw mut p.meta_default_hook,
                            &raw const PROBE_META_DEFAULT_EVENTS,
                            data,
                        );
                    }
                }
            } else if name == b"settings" && p.meta_settings.is_null() {
                let m = unsafe {
                    registry_bind(
                        p.registry,
                        id,
                        c"PipeWire:Interface:Metadata".as_ptr(),
                        PW_VERSION_METADATA,
                    )
                };
                if !m.is_null() {
                    p.meta_settings = m;
                    unsafe {
                        metadata_add_listener(
                            m,
                            &raw mut p.meta_settings_hook,
                            &raw const PROBE_META_SETTINGS_EVENTS,
                            data,
                        );
                    }
                }
            }
        }
        return;
    }

    if ty != b"PipeWire:Interface:Node" || p.n_nodes >= MAX_NODES {
        return;
    }
    let Some(mclass) = (unsafe { spa_dict_lookup(props, b"media.class") }) else {
        return;
    };
    let flow = if mclass == b"Audio/Sink" {
        E_RENDER
    } else if mclass == b"Audio/Source" {
        E_CAPTURE
    } else {
        return;
    };
    let Some(node_name) = (unsafe { spa_dict_lookup(props, b"node.name") }) else {
        return;
    };
    let desc = unsafe {
        spa_dict_lookup(props, b"node.description")
            .or_else(|| spa_dict_lookup(props, b"node.nick"))
            .unwrap_or(node_name)
    };
    let node = &mut p.nodes[p.n_nodes];
    node.flow = flow;
    copy_cbytes(&mut node.node_name, node_name);
    copy_cbytes(&mut node.display, desc);
    p.n_nodes += 1;
}

static PROBE_REGISTRY_EVENTS: PwRegistryEvents = PwRegistryEvents {
    version: PW_VERSION_REGISTRY_EVENTS,
    global: Some(on_probe_global),
    global_remove: None,
};

/// Result of a PipeWire probe.
pub struct ProbeOutput {
    pub render: [DeviceEntry; MAX_DEVICES],
    pub n_render: usize,
    pub capture: [DeviceEntry; MAX_DEVICES],
    pub n_capture: usize,
    pub default_sink: [u8; 160],
    pub default_source: [u8; 160],
    pub rate: u32,
}

/// Probe PipeWire (`>= 1.2.0` required via `pw_stream_get_data_loop` symbol check).
/// Returns `None` if `libpipewire-0.3.so.0` is absent, pre-1.2.0, or daemon cannot be reached.
pub fn probe(out: &mut ProbeOutput) -> bool {
    let _sigquit_guard = SigQuitGuard::block();
    let Some(api) = get_api() else {
        return false;
    };
    if api.stream_get_data_loop.is_none() {
        return false;
    }
    ensure_init(api);

    let state_ptr = unsafe { calloc(1, core::mem::size_of::<ProbeState>()) as *mut ProbeState };
    if state_ptr.is_null() {
        return false;
    }
    let p = unsafe { &mut *state_ptr };
    p.api = api;

    let tl = unsafe { (api.tl_new)(c"winepipewire-probe".as_ptr(), ptr::null()) };
    if tl.is_null() {
        unsafe { free(state_ptr.cast()) };
        return false;
    }
    p.tl = tl;

    let ctx = unsafe { (api.ctx_new)((api.tl_get_loop)(tl), ptr::null_mut(), 0) };
    if ctx.is_null() {
        unsafe {
            (api.tl_destroy)(tl);
            free(state_ptr.cast());
        }
        return false;
    }
    if unsafe { (api.tl_start)(tl) } < 0 {
        unsafe {
            (api.ctx_destroy)(ctx);
            (api.tl_destroy)(tl);
            free(state_ptr.cast());
        }
        return false;
    }

    unsafe { (api.tl_lock)(tl) };
    let core = unsafe { (api.ctx_connect)(ctx, ptr::null_mut(), 0) };
    if core.is_null() {
        unsafe {
            (api.tl_unlock)(tl);
            (api.tl_stop)(tl);
            (api.ctx_destroy)(ctx);
            (api.tl_destroy)(tl);
            free(state_ptr.cast());
        }
        return false;
    }

    let mut core_hook = SpaHook::zeroed();
    let mut reg_hook = SpaHook::zeroed();
    unsafe {
        core_add_listener(core, &raw mut core_hook, &raw const PROBE_CORE_EVENTS, state_ptr.cast());
        p.registry = core_get_registry(core, PW_VERSION_REGISTRY);
        if !p.registry.is_null() {
            registry_add_listener(
                p.registry,
                &raw mut reg_hook,
                &raw const PROBE_REGISTRY_EVENTS,
                state_ptr.cast(),
            );
        }

        // Two sync round-trips: globals bound, then metadata properties land.
        for _ in 0..2 {
            p.done = false;
            p.sync_seq = core_sync(core, PW_ID_CORE, 0);
            if p.sync_seq < 0 {
                break;
            }
            for _ in 0..4 {
                if p.done || p.core_error {
                    break;
                }
                if (api.tl_timed_wait)(tl, 1) != 0 {
                    break;
                }
            }
        }

        if !p.meta_default.is_null() {
            p.meta_default_hook.remove();
            (api.proxy_destroy)(p.meta_default);
        }
        if !p.meta_settings.is_null() {
            p.meta_settings_hook.remove();
            (api.proxy_destroy)(p.meta_settings);
        }
        if !p.registry.is_null() {
            reg_hook.remove();
            (api.proxy_destroy)(p.registry);
        }
        core_hook.remove();
        (api.core_disconnect)(core);
        (api.tl_unlock)(tl);
        (api.tl_stop)(tl);
        (api.ctx_destroy)(ctx);
        (api.tl_destroy)(tl);
    }

    if p.core_error && p.n_nodes == 0 {
        unsafe { free(state_ptr.cast()) };
        return false;
    }

    let rate = if p.clock_rate != 0 { p.clock_rate } else { 48_000 };
    let min_q = if p.force_quantum != 0 {
        p.force_quantum
    } else {
        p.min_quantum
    };
    HOST_MIN_QUANTUM.store(min_q, Ordering::Release);

    let (def_period, min_period) = if p.force_quantum != 0 {
        let fq = (p.force_quantum as i64 * 10_000_000) / rate as i64;
        (fq.max(10_000), fq.max(10_000))
    } else if p.min_quantum != 0 {
        let q = (p.min_quantum as i64 * 10_000_000) / rate as i64;
        let floor_rt = (128i64 * 10_000_000) / rate as i64;
        let mp = q.max(floor_rt).min(30_000);
        (100_000, mp)
    } else {
        let mp = ((256i64 * 10_000_000) / rate as i64).min(100_000);
        (100_000, mp)
    };

    out.rate = rate;
    out.n_render = 0;
    out.n_capture = 0;
    out.default_sink = p.default_sink;
    out.default_source = p.default_source;

    let mut idx = 0u32;
    // Place synthetic default endpoints at index 0 so default_idx=0 genuinely selects them.
    if out.n_render < MAX_DEVICES {
        let mut d = DeviceEntry::empty();
        d.display_len = utf8_to_utf16_buf(b"Default Output", &mut d.display);
        d.form = FORM_SPEAKERS;
        d.rate = rate;
        d.def_period = def_period;
        d.min_period = min_period;
        d.index = idx;
        idx += 1;
        out.render[out.n_render] = d;
        out.n_render += 1;
    }
    if out.n_capture < MAX_DEVICES {
        let mut d = DeviceEntry::empty();
        d.display_len = utf8_to_utf16_buf(b"Default Input", &mut d.display);
        d.form = FORM_MICROPHONE;
        d.rate = rate;
        d.def_period = def_period;
        d.min_period = min_period;
        d.index = idx;
        idx += 1;
        out.capture[out.n_capture] = d;
        out.n_capture += 1;
    }

    let mut i = 0usize;
    while i < p.n_nodes {
        let node = &p.nodes[i];
        let mut dev = DeviceEntry::empty();
        dev.pw_name = node.node_name;
        let disp_len = {
            let mut n = 0;
            while n < node.display.len() && node.display[n] != 0 {
                n += 1;
            }
            &node.display[..n]
        };
        dev.display_len = utf8_to_utf16_buf(disp_len, &mut dev.display);
        dev.rate = rate;
        dev.channels = 2;
        dev.channel_mask = KSAUDIO_SPEAKER_STEREO;
        dev.def_period = def_period;
        dev.min_period = min_period;
        dev.index = idx;
        idx += 1;

        if node.flow == E_RENDER {
            dev.form = FORM_SPEAKERS;
            if out.n_render < MAX_DEVICES {
                out.render[out.n_render] = dev;
                out.n_render += 1;
            }
        } else {
            dev.form = FORM_MICROPHONE;
            if out.n_capture < MAX_DEVICES {
                out.capture[out.n_capture] = dev;
                out.n_capture += 1;
            }
        }
        i += 1;
    }

    unsafe { free(state_ptr.cast()) };
    true
}

// ---------- Global main loop ----------

unsafe extern "C" fn on_global_core_done(_data: *mut c_void, id: u32, seq: c_int) {
    let sync_seq = unsafe { PW_WATCH_SYNC_SEQ };
    if id == PW_ID_CORE && sync_seq >= 0 && seq == sync_seq {
        unsafe { PW_WATCH_READY = true };
    }
}

unsafe extern "C" fn on_global_core_error(
    _data: *mut c_void,
    id: u32,
    _seq: c_int,
    res: c_int,
    _msg: *const c_char,
) {
    if id == PW_ID_CORE && res == -32 {
        // -EPIPE
        PW_CORE_DEAD.store(true, Ordering::Release);
        bump_disconnect_generation();
    }
}

static GLOBAL_CORE_EVENTS: PwCoreEvents = PwCoreEvents {
    version: PW_VERSION_CORE_EVENTS,
    info: None,
    done: Some(on_global_core_done),
    ping: None,
    error: Some(on_global_core_error),
    remove_id: None,
    bound_id: None,
    add_mem: None,
    remove_mem: None,
    bound_props: None,
};

unsafe extern "C" fn on_watch_meta_property(
    _data: *mut c_void,
    subject: u32,
    key: *const c_char,
    _typ: *const c_char,
    _value: *const c_char,
) -> c_int {
    if subject != PW_ID_CORE || !unsafe { PW_WATCH_READY } {
        return 0;
    }
    let matches = if key.is_null() {
        true
    } else {
        let k = unsafe { cstr_bytes(key) };
        k == b"default.audio.sink" || k == b"default.audio.source"
    };
    if matches {
        WATCH_DEFAULT_GEN.fetch_add(1, Ordering::Release);
        WATCH_GEN.fetch_add(1, Ordering::Release);
    }
    0
}

static WATCH_META_EVENTS: PwMetadataEvents = PwMetadataEvents {
    version: PW_VERSION_METADATA_EVENTS,
    property: Some(on_watch_meta_property),
};

unsafe fn watch_meta_release_locked(api: &PwApi) {
    unsafe {
        if !PW_WATCH_META.is_null() {
            (&mut *(&raw mut PW_WATCH_META_HOOK)).remove();
            (api.proxy_destroy)(PW_WATCH_META);
            PW_WATCH_META = ptr::null_mut();
            PW_WATCH_META_ID = SPA_ID_INVALID;
        }
    }
}

unsafe extern "C" fn on_watch_global(
    data: *mut c_void,
    id: u32,
    _perms: u32,
    iface_type: *const c_char,
    _version: u32,
    props: *const SpaDict,
) {
    if iface_type.is_null() || props.is_null() {
        return;
    }
    let ty = unsafe { cstr_bytes(iface_type) };
    if ty == b"PipeWire:Interface:Metadata" {
        if unsafe { PW_WATCH_META.is_null() } {
            if let Some(name) = unsafe { spa_dict_lookup(props, b"metadata.name") } {
                if name == b"default" {
                    let meta = unsafe {
                        registry_bind(
                            PW_WATCH_REGISTRY,
                            id,
                            c"PipeWire:Interface:Metadata".as_ptr(),
                            PW_VERSION_METADATA,
                        )
                    };
                    if !meta.is_null() {
                        unsafe {
                            PW_WATCH_META = meta;
                            PW_WATCH_META_ID = id;
                            PW_WATCH_META_HOOK = SpaHook::zeroed();
                            metadata_add_listener(
                                meta,
                                &raw mut PW_WATCH_META_HOOK,
                                &raw const WATCH_META_EVENTS,
                                data,
                            );
                        }
                    }
                }
            }
        }
        return;
    }
    if ty != b"PipeWire:Interface:Node" {
        return;
    }
    let Some(mclass) = (unsafe { spa_dict_lookup(props, b"media.class") }) else {
        return;
    };
    if mclass != b"Audio/Sink" && mclass != b"Audio/Source" {
        return;
    }
    unsafe {
        if PW_WATCH_NODE_COUNT < WATCH_MAX_NODES {
            PW_WATCH_NODE_IDS[PW_WATCH_NODE_COUNT] = id;
            PW_WATCH_NODE_COUNT += 1;
        } else {
            PW_WATCH_OVERFLOW = true;
        }
        if PW_WATCH_READY {
            WATCH_GEN.fetch_add(1, Ordering::Release);
        }
    }
}

unsafe extern "C" fn on_watch_global_remove(_data: *mut c_void, id: u32) {
    unsafe {
        if id == PW_WATCH_META_ID {
            if let Some(api) = (*(&raw const PW_API)).as_ref() {
                watch_meta_release_locked(api);
            }
            return;
        }
        let mut found = None;
        for i in 0..PW_WATCH_NODE_COUNT {
            if PW_WATCH_NODE_IDS[i] == id {
                found = Some(i);
                break;
            }
        }
        if let Some(i) = found {
            PW_WATCH_NODE_COUNT -= 1;
            PW_WATCH_NODE_IDS[i] = PW_WATCH_NODE_IDS[PW_WATCH_NODE_COUNT];
        } else if !PW_WATCH_OVERFLOW {
            return;
        }
        if PW_WATCH_READY {
            WATCH_GEN.fetch_add(1, Ordering::Release);
        }
    }
}

static WATCH_REGISTRY_EVENTS: PwRegistryEvents = PwRegistryEvents {
    version: PW_VERSION_REGISTRY_EVENTS,
    global: Some(on_watch_global),
    global_remove: Some(on_watch_global_remove),
};

unsafe fn watch_teardown_locked(api: &PwApi) {
    unsafe {
        watch_meta_release_locked(api);
        if !PW_WATCH_REGISTRY.is_null() {
            (&mut *(&raw mut PW_WATCH_REG_HOOK)).remove();
            (api.proxy_destroy)(PW_WATCH_REGISTRY);
            PW_WATCH_REGISTRY = ptr::null_mut();
        }
        PW_WATCH_NODE_COUNT = 0;
        PW_WATCH_OVERFLOW = false;
        PW_WATCH_READY = false;
        PW_WATCH_SYNC_SEQ = -1;
    }
}

unsafe fn watch_attach_locked(api: &PwApi) {
    let _ = api;
    unsafe {
        if !PW_WATCH_REGISTRY.is_null() || PW_CORE_GLOBAL.is_null() {
            return;
        }
        let reg = core_get_registry(PW_CORE_GLOBAL, PW_VERSION_REGISTRY);
        if reg.is_null() {
            return;
        }
        PW_WATCH_REGISTRY = reg;
        PW_WATCH_REG_HOOK = SpaHook::zeroed();
        PW_WATCH_NODE_COUNT = 0;
        PW_WATCH_OVERFLOW = false;
        PW_WATCH_READY = false;
        PW_WATCH_SYNC_SEQ = -1;
        registry_add_listener(
            reg,
            &raw mut PW_WATCH_REG_HOOK,
            &raw const WATCH_REGISTRY_EVENTS,
            ptr::null_mut(),
        );
        PW_WATCH_SYNC_SEQ = core_sync(PW_CORE_GLOBAL, PW_ID_CORE, 0);
        if PW_WATCH_SYNC_SEQ < 0 {
            PW_WATCH_READY = true;
        }
    }
}

unsafe fn stream_list_link_locked(stream: *mut PwStream) {
    unsafe {
        let s = &mut *stream;
        if s.in_list {
            return;
        }
        let head = PW_STREAMS_HEAD;
        s.prev = ptr::null_mut();
        s.next = head;
        if !head.is_null() {
            (*head).prev = stream;
        }
        PW_STREAMS_HEAD = stream;
        s.in_list = true;
    }
}

unsafe fn stream_list_unlink_locked(stream: *mut PwStream) {
    unsafe {
        let s = &mut *stream;
        if !s.in_list {
            return;
        }
        let prev = s.prev;
        let next = s.next;
        if !prev.is_null() {
            (*prev).next = next;
        } else {
            PW_STREAMS_HEAD = next;
        }
        if !next.is_null() {
            (*next).prev = prev;
        }
        s.prev = ptr::null_mut();
        s.next = ptr::null_mut();
        s.in_list = false;
    }
}

unsafe fn mark_stream_disconnected(s: &PwStream, reason: u32) {
    if s.disconnect
        .compare_exchange(0, reason + 1, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok()
    {
        bump_disconnect_generation();
    }
}

unsafe fn invalidate_all_streams_locked(api: &PwApi) {
    unsafe {
        let mut cur = PW_STREAMS_HEAD;
        while !cur.is_null() {
            let next = (*cur).next;
            let s = &mut *cur;
            mark_stream_disconnected(s, DISCONNECT_REASON_SERVER_SHUTDOWN);
            s.started.store(false, Ordering::Release);
            if !s.pw.is_null() {
                s.hook.remove();
                (api.stream_destroy)(s.pw);
                s.pw = ptr::null_mut();
            }
            stream_list_unlink_locked(cur);
            cur = next;
        }
    }
}

pub fn watch_start() -> bool {
    let Some(api) = get_api() else {
        return false;
    };
    if api.stream_get_data_loop.is_none() {
        return false;
    }
    main_loop_start();
    PW_GLOBAL_LOCK.lock();
    let ok = unsafe {
        let tl = PW_LOOP_GLOBAL.load(Ordering::Acquire) as *mut c_void;
        if tl.is_null() {
            false
        } else {
            WATCH_QUIT.store(false, Ordering::Release);
            WATCH_WANTED.store(true, Ordering::Release);
            (api.tl_lock)(tl);
            let connected = ensure_core_connected(api);
            if connected && PW_WATCH_REGISTRY.is_null() {
                watch_attach_locked(api);
            }
            let ready = connected && !PW_WATCH_REGISTRY.is_null();
            (api.tl_unlock)(tl);
            ready
        }
    };
    PW_GLOBAL_LOCK.unlock();
    ok
}

pub fn main_loop_start() {
    // Block SIGQUIT across dlopen("libpipewire-0.3.so.0"), pw_init(), and loop startup
    // (matches pipewire.c:1118-1155). A thread killed inside dlopen() keeps glibc's
    // loader lock and exit() hangs forever.
    let _sigquit_guard = SigQuitGuard::block();

    let Some(api) = get_api() else {
        return;
    };
    ensure_init(api);

    PW_GLOBAL_LOCK.lock();
    unsafe {
        if PW_LOOP_GLOBAL.load(Ordering::Acquire) == 0 {
            let tl = (api.tl_new)(c"winepipewire".as_ptr(), ptr::null());
            if !tl.is_null() {
                let ctx = (api.ctx_new)((api.tl_get_loop)(tl), ptr::null_mut(), 0);
                if !ctx.is_null() && (api.tl_start)(tl) >= 0 {
                    PW_CTX_GLOBAL = ctx;
                    PW_LOOP_GLOBAL.store(tl as usize, Ordering::Release);
                    WATCH_QUIT.store(false, Ordering::Release);
                } else {
                    if !ctx.is_null() {
                        (api.ctx_destroy)(ctx);
                    }
                    (api.tl_destroy)(tl);
                }
            }
        }
    }
    PW_GLOBAL_LOCK.unlock();
}

pub fn main_loop_stop() {
    let _sigquit_guard = SigQuitGuard::block();
    if PW_LOOP_GLOBAL.load(Ordering::Acquire) == 0 && !PW_INITED.load(Ordering::Acquire) {
        return;
    }
    let Some(api) = get_api() else {
        return;
    };
    PW_GLOBAL_LOCK.lock();
    unsafe {
        WATCH_WANTED.store(false, Ordering::Release);
        WATCH_QUIT.store(true, Ordering::Release);
        let tl = PW_LOOP_GLOBAL.load(Ordering::Acquire) as *mut c_void;
        if !tl.is_null() {
            (api.tl_lock)(tl);
            invalidate_all_streams_locked(api);
            watch_teardown_locked(api);
            if !PW_CORE_GLOBAL.is_null() {
                if PW_CORE_HOOK_ADDED {
                    (&mut *(&raw mut PW_CORE_HOOK)).remove();
                    PW_CORE_HOOK_ADDED = false;
                }
                (api.core_disconnect)(PW_CORE_GLOBAL);
                PW_CORE_GLOBAL = ptr::null_mut();
            }
            PW_LOOP_GLOBAL.store(0, Ordering::Release);
            (api.tl_unlock)(tl);
            (api.tl_stop)(tl);
            if !PW_CTX_GLOBAL.is_null() {
                (api.ctx_destroy)(PW_CTX_GLOBAL);
                PW_CTX_GLOBAL = ptr::null_mut();
            }
            (api.tl_destroy)(tl);
        }
        if PW_INITED.swap(false, Ordering::AcqRel) {
            (api.pw_deinit)();
        }
    }
    PW_GLOBAL_LOCK.unlock();
}

unsafe fn ensure_core_connected(api: &PwApi) -> bool {
    if !unsafe { PW_CORE_GLOBAL.is_null() } && !PW_CORE_DEAD.load(Ordering::Acquire) {
        return true;
    }
    unsafe {
        if !PW_CORE_GLOBAL.is_null() {
            invalidate_all_streams_locked(api);
            watch_teardown_locked(api);
            if PW_CORE_HOOK_ADDED {
                (&mut *(&raw mut PW_CORE_HOOK)).remove();
                PW_CORE_HOOK_ADDED = false;
            }
            (api.core_disconnect)(PW_CORE_GLOBAL);
            PW_CORE_GLOBAL = ptr::null_mut();
        }
        PW_CORE_DEAD.store(false, Ordering::Release);
        if PW_CTX_GLOBAL.is_null() {
            return false;
        }
        let core = (api.ctx_connect)(PW_CTX_GLOBAL, ptr::null_mut(), 0);
        if core.is_null() {
            return false;
        }
        PW_CORE_HOOK = SpaHook::zeroed();
        core_add_listener(
            core,
            &raw mut PW_CORE_HOOK,
            &raw const GLOBAL_CORE_EVENTS,
            ptr::null_mut(),
        );
        PW_CORE_HOOK_ADDED = true;
        PW_CORE_GLOBAL = core;
        if WATCH_WANTED.load(Ordering::Acquire) {
            watch_attach_locked(api);
        }
    }
    true
}

// ---------- Stream handle ----------

#[repr(C)]
pub struct PwStream {
    api: *const PwApi,
    pw: *mut c_void,
    hook: SpaHook,
    prev: *mut PwStream,
    next: *mut PwStream,
    in_list: bool,
    is_capture: bool,
    info: SpaAudioInfoRaw,
    frame_size: usize,
    rate_connected: u32,
    ring_ptr: AtomicUsize, // points to stream's SpscRing
    ring_buf: AtomicUsize, // points to caller-owned ring storage
    vol: *const AtomicU32, // shared pointer to Stream's [AtomicU32; 64]
    started: AtomicBool,
    disconnect: AtomicU32,
    overruns: AtomicU32,
    underruns: AtomicU32,
    state: AtomicI32,
}

unsafe extern "C" fn on_stream_state_changed(
    data: *mut c_void,
    _old: c_int,
    state: c_int,
    _err: *const c_char,
) {
    let s = unsafe { &*(data as *const PwStream) };
    s.state.store(state, Ordering::Release);
    if state == PW_STREAM_STATE_ERROR {
        if s.disconnect
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            bump_disconnect_generation();
        }
    }
    // Runs on the loop thread with tl_lock held; never acquire PW_GLOBAL_LOCK here.
    let tl = PW_LOOP_GLOBAL.load(Ordering::Acquire) as *mut c_void;
    if !tl.is_null() {
        unsafe { ((*s.api).tl_signal)(tl, false) };
    }
}

unsafe extern "C" fn on_stream_process(data: *mut c_void) {
    let s = unsafe { &*(data as *const PwStream) };
    let api = unsafe { &*s.api };
    let buf = unsafe { (api.stream_dequeue_buffer)(s.pw) };
    if buf.is_null() {
        return;
    }
    let pw_buf = unsafe { &mut *buf };
    if pw_buf.buffer.is_null() {
        unsafe { (api.stream_queue_buffer)(s.pw, buf) };
        return;
    }
    let spa_buf = unsafe { &mut *pw_buf.buffer };
    if spa_buf.n_datas == 0 || spa_buf.datas.is_null() {
        unsafe { (api.stream_queue_buffer)(s.pw, buf) };
        return;
    }
    let d = unsafe { &mut *spa_buf.datas };
    if d.data.is_null() || d.chunk.is_null() || s.frame_size == 0 {
        unsafe { (api.stream_queue_buffer)(s.pw, buf) };
        return;
    }
    let chunk = unsafe { &mut *d.chunk };
    let ring_ptr = s.ring_ptr.load(Ordering::Acquire) as *const SpscRing;
    let ring_buf = s.ring_buf.load(Ordering::Acquire) as *mut u8;

    if s.is_capture {
        let off = (chunk.offset as usize).min(d.maxsize as usize);
        let mut len = (chunk.size as usize).min(d.maxsize as usize - off);
        len -= len % s.frame_size;
        if len > 0 && !ring_ptr.is_null() && !ring_buf.is_null() {
            let src = unsafe { core::slice::from_raw_parts(d.data.add(off), len) };
            let wrote = unsafe { (*ring_ptr).push(ring_buf, src) };
            if wrote < len {
                s.overruns.fetch_add(1, Ordering::Relaxed);
            }
        }
    } else {
        let mut req_bytes = d.maxsize as usize;
        if pw_buf.requested > 0 {
            let r = (pw_buf.requested as usize).saturating_mul(s.frame_size);
            if r < req_bytes {
                req_bytes = r;
            }
        }
        req_bytes -= req_bytes % s.frame_size;
        if req_bytes > 0 {
            let dst = unsafe { core::slice::from_raw_parts_mut(d.data, req_bytes) };
            let read = if s.started.load(Ordering::Acquire) && !ring_ptr.is_null() && !ring_buf.is_null() {
                unsafe { (*ring_ptr).pop(ring_buf, dst) }
            } else {
                0
            };
            if read < req_bytes {
                silence_pcm(s.info.format, &mut dst[read..]);
                if s.started.load(Ordering::Acquire) {
                    s.underruns.fetch_add(1, Ordering::Relaxed);
                }
            }
            if read > 0 && !s.vol.is_null() {
                let mut vol_snap = [1.0f32; PW_CHANNELS_MAX];
                let ch = (s.info.channels as usize).min(PW_CHANNELS_MAX);
                for c in 0..ch {
                    let bits = unsafe { (*s.vol.add(c)).load(Ordering::Acquire) };
                    vol_snap[c] = f32::from_bits(bits);
                }
                apply_volume_pcm(s.info.format, s.info.channels, &vol_snap[..ch], &mut dst[..read]);
            }
        }
        chunk.offset = 0;
        chunk.size = req_bytes as u32;
        chunk.stride = s.frame_size as i32;
        chunk.flags = 0;
        pw_buf.size = (req_bytes / s.frame_size) as u64;
    }

    unsafe { (api.stream_queue_buffer)(s.pw, buf) };
}

static STREAM_EVENTS: PwStreamEvents = PwStreamEvents {
    version: PW_VERSION_STREAM_EVENTS,
    destroy: None,
    state_changed: Some(on_stream_state_changed),
    control_info: None,
    io_changed: None,
    param_changed: None,
    add_buffer: None,
    remove_buffer: None,
    process: Some(on_stream_process),
    drained: None,
    command: None,
    trigger_done: None,
};

unsafe extern "C" fn do_reset_ring(
    _loop: *mut c_void,
    _async: bool,
    _seq: u32,
    _data: *const c_void,
    _size: usize,
    user_data: *mut c_void,
) -> c_int {
    let s = unsafe { &*(user_data as *const PwStream) };
    let ring_ptr = s.ring_ptr.load(Ordering::Acquire) as *const SpscRing;
    if !ring_ptr.is_null() {
        unsafe { (*ring_ptr).reset() };
    }
    0
}

#[allow(clippy::too_many_arguments)]
pub fn create_stream(
    device: *const c_char,
    is_capture: bool,
    loopback: bool,
    info: &SpaAudioInfoRaw,
    period_hns: i64,
    ring_ptr: *const SpscRing,
    ring_buf: *mut u8,
    vol: *const AtomicU32,
) -> Result<*mut PwStream, HResult> {
    let Some(api) = get_api() else {
        return Err(AUDCLNT_E_SERVICE_NOT_RUNNING);
    };
    if api.stream_get_data_loop.is_none() {
        return Err(AUDCLNT_E_SERVICE_NOT_RUNNING);
    }
    main_loop_start();

    let frame_size = spa_format_bytes(info.format) * info.channels as usize;
    if frame_size == 0 {
        return Err(AUDCLNT_E_UNSUPPORTED_FORMAT);
    }

    let raw = unsafe { calloc(1, core::mem::size_of::<PwStream>()) as *mut PwStream };
    if raw.is_null() {
        return Err(E_OUTOFMEMORY);
    }
    unsafe {
        (*raw).api = api;
        (*raw).hook = SpaHook::zeroed();
        (*raw).is_capture = is_capture;
        (*raw).info = *info;
        (*raw).frame_size = frame_size;
        (*raw).rate_connected = info.rate;
        (*raw).ring_ptr = AtomicUsize::new(ring_ptr as usize);
        (*raw).ring_buf = AtomicUsize::new(ring_buf as usize);
        (*raw).vol = vol;
        (*raw).started = AtomicBool::new(false);
        (*raw).disconnect = AtomicU32::new(0);
        (*raw).overruns = AtomicU32::new(0);
        (*raw).underruns = AtomicU32::new(0);
        (*raw).state = AtomicI32::new(PW_STREAM_STATE_UNCONNECTED);
    }

    // Lock order is strictly PW_GLOBAL_LOCK -> tl_lock.
    PW_GLOBAL_LOCK.lock();
    let tl = PW_LOOP_GLOBAL.load(Ordering::Acquire) as *mut c_void;
    if tl.is_null() {
        PW_GLOBAL_LOCK.unlock();
        unsafe { free(raw.cast()) };
        return Err(AUDCLNT_E_SERVICE_NOT_RUNNING);
    }

    unsafe { (api.tl_lock)(tl) };
    if !unsafe { ensure_core_connected(api) } {
        unsafe {
            (api.tl_unlock)(tl);
            PW_GLOBAL_LOCK.unlock();
            free(raw.cast());
        }
        return Err(AUDCLNT_E_SERVICE_NOT_RUNNING);
    }

    let props = unsafe {
        (api.props_new)(
            c"media.type".as_ptr(),
            c"Audio".as_ptr(),
            ptr::null::<c_char>(),
        )
    };
    if props.is_null() {
        unsafe {
            (api.tl_unlock)(tl);
            PW_GLOBAL_LOCK.unlock();
            free(raw.cast());
        }
        return Err(AUDCLNT_E_ENDPOINT_CREATE_FAILED);
    }

    let q_frames = target_quantum_frames(period_hns, info.rate, host_min_quantum());
    let mut lat_buf = [0u8; 32];
    let mut w = fmt_u32(q_frames, &mut lat_buf);
    if w < lat_buf.len() {
        lat_buf[w] = b'/';
        w += 1;
    }
    w += fmt_u32(info.rate, &mut lat_buf[w..]);
    if w < lat_buf.len() {
        lat_buf[w] = 0;
    }

    let mut name_buf = [0u8; 32];
    let seq = STREAM_SEQ.fetch_add(1, Ordering::Relaxed);
    let prefix = b"audio stream #";
    name_buf[..prefix.len()].copy_from_slice(prefix);
    let nw = prefix.len() + fmt_u32(seq, &mut name_buf[prefix.len()..]);
    if nw < name_buf.len() {
        name_buf[nw] = 0;
    }

    unsafe {
        (api.props_set)(
            props,
            c"media.category".as_ptr(),
            if is_capture {
                c"Capture".as_ptr()
            } else {
                c"Playback".as_ptr()
            },
        );
        (api.props_set)(props, c"node.name".as_ptr(), c"winepipewire".as_ptr());
        (api.props_set)(
            props,
            c"node.latency".as_ptr(),
            lat_buf.as_ptr().cast::<c_char>(),
        );
        if !device.is_null() && *device != 0 {
            (api.props_set)(props, c"target.object".as_ptr(), device);
            (api.props_set)(props, c"node.dont-reconnect".as_ptr(), c"true".as_ptr());
            (api.props_set)(props, c"node.dont-fallback".as_ptr(), c"true".as_ptr());
        }
        if is_capture && loopback {
            (api.props_set)(props, c"stream.capture.sink".as_ptr(), c"true".as_ptr());
        }
    }

    let stream = unsafe {
        (api.stream_new)(
            PW_CORE_GLOBAL,
            name_buf.as_ptr().cast::<c_char>(),
            props,
        )
    };
    if stream.is_null() {
        // pw_stream_new always takes ownership of props, even when returning NULL.
        unsafe {
            (api.tl_unlock)(tl);
            PW_GLOBAL_LOCK.unlock();
            free(raw.cast());
        }
        return Err(AUDCLNT_E_ENDPOINT_CREATE_FAILED);
    }

    unsafe {
        (*raw).pw = stream;
        (api.stream_add_listener)(stream, &raw mut (*raw).hook, &raw const STREAM_EVENTS, raw.cast());
        stream_list_link_locked(raw);
    }

    let mut pod_buf = [0u8; 512];
    let pod_len = build_audio_enum_format_pod(info, &mut pod_buf);
    if pod_len == 0 {
        unsafe {
            stream_list_unlink_locked(raw);
            (*raw).hook.remove();
            (api.stream_destroy)(stream);
            (api.tl_unlock)(tl);
            PW_GLOBAL_LOCK.unlock();
            free(raw.cast());
        }
        return Err(AUDCLNT_E_ENDPOINT_CREATE_FAILED);
    }
    let pod_ptr = pod_buf.as_ptr().cast::<c_void>();
    let mut flags =
        PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS | PW_STREAM_FLAG_INACTIVE;
    if !is_capture && rt_render_enabled() {
        if rt_time_soft_limit_usec() < RT_TIME_FLOOR_USEC {
            RT_RENDER.store(false, Ordering::Release);
        } else {
            flags |= PW_STREAM_FLAG_RT_PROCESS;
        }
    }
    let dir = if is_capture {
        PW_DIRECTION_INPUT
    } else {
        PW_DIRECTION_OUTPUT
    };

    let rc = unsafe { (api.stream_connect)(stream, dir, PW_ID_ANY, flags, &raw const pod_ptr, 1) };
    if rc < 0 {
        unsafe {
            stream_list_unlink_locked(raw);
            (*raw).hook.remove();
            (api.stream_destroy)(stream);
            (api.tl_unlock)(tl);
            PW_GLOBAL_LOCK.unlock();
            free(raw.cast());
        }
        return Err(AUDCLNT_E_ENDPOINT_CREATE_FAILED);
    }

    let await_ready = || {
        let mut ready = false;
        for _ in 0..8 {
            let pw = unsafe { (*raw).pw };
            if pw.is_null() {
                break;
            }
            let mut err: *const c_char = ptr::null();
            let st = unsafe { (api.stream_get_state)(pw, &raw mut err) };
            if st == PW_STREAM_STATE_PAUSED || st == PW_STREAM_STATE_STREAMING {
                ready = true;
                break;
            }
            if st == PW_STREAM_STATE_ERROR || st == PW_STREAM_STATE_UNCONNECTED {
                break;
            }
            if unsafe { (api.tl_timed_wait)(tl, 1) } != 0 {
                break;
            }
        }
        ready && !unsafe { (*raw).pw }.is_null()
    };

    let mut ok = await_ready();
    // Re-check RLIMIT_RTTIME after connect in case module-rt/RTKit clamped it.
    if ok && (flags & PW_STREAM_FLAG_RT_PROCESS) != 0 && rt_time_soft_limit_usec() < RT_TIME_FLOOR_USEC
    {
        RT_RENDER.store(false, Ordering::Release);
        if let Some(disc) = api.stream_disconnect {
            let pw = unsafe { (*raw).pw };
            if pw.is_null() || unsafe { disc(pw) } < 0 {
                ok = false;
            } else {
                let rc2 = unsafe {
                    (api.stream_connect)(
                        pw,
                        dir,
                        PW_ID_ANY,
                        flags & !PW_STREAM_FLAG_RT_PROCESS,
                        &raw const pod_ptr,
                        1,
                    )
                };
                ok = rc2 >= 0 && await_ready();
            }
        }
    }
    unsafe { (api.tl_unlock)(tl) };
    PW_GLOBAL_LOCK.unlock();

    if !ok {
        destroy_stream(raw);
        return Err(if PW_CORE_DEAD.load(Ordering::Acquire) {
            AUDCLNT_E_SERVICE_NOT_RUNNING
        } else {
            AUDCLNT_E_ENDPOINT_CREATE_FAILED
        });
    }
    Ok(raw)
}

pub fn set_active(stream: *mut PwStream, active: bool) -> HResult {
    if stream.is_null() {
        return AUDCLNT_E_DEVICE_INVALIDATED;
    }
    let s = unsafe { &*stream };
    let api = unsafe { &*s.api };
    PW_GLOBAL_LOCK.lock();
    let tl = PW_LOOP_GLOBAL.load(Ordering::Acquire) as *mut c_void;
    if tl.is_null() {
        PW_GLOBAL_LOCK.unlock();
        return AUDCLNT_E_DEVICE_INVALIDATED;
    }
    unsafe { (api.tl_lock)(tl) };
    if s.pw.is_null() {
        unsafe { (api.tl_unlock)(tl) };
        PW_GLOBAL_LOCK.unlock();
        return AUDCLNT_E_DEVICE_INVALIDATED;
    }
    if active {
        s.started.store(true, Ordering::Release);
    }
    let rc = unsafe { (api.stream_set_active)(s.pw, active) };
    if !active || rc < 0 {
        s.started.store(false, Ordering::Release);
    }
    unsafe { (api.tl_unlock)(tl) };
    PW_GLOBAL_LOCK.unlock();
    if rc < 0 { E_FAIL } else { S_OK }
}

pub fn reset_stream(stream: *mut PwStream) -> HResult {
    if stream.is_null() {
        return AUDCLNT_E_DEVICE_INVALIDATED;
    }
    let s = unsafe { &*stream };
    let api = unsafe { &*s.api };
    PW_GLOBAL_LOCK.lock();
    let tl = PW_LOOP_GLOBAL.load(Ordering::Acquire) as *mut c_void;
    if tl.is_null() {
        PW_GLOBAL_LOCK.unlock();
        return AUDCLNT_E_DEVICE_INVALIDATED;
    }
    unsafe { (api.tl_lock)(tl) };
    if s.pw.is_null() {
        unsafe { (api.tl_unlock)(tl) };
        PW_GLOBAL_LOCK.unlock();
        return AUDCLNT_E_DEVICE_INVALIDATED;
    }
    let _ = unsafe { (api.stream_flush)(s.pw, false) };
    if let Some(get_dl) = api.stream_get_data_loop {
        let dl = unsafe { get_dl(s.pw) };
        let main_l = unsafe { (api.tl_get_loop)(tl) };
        if !dl.is_null() && dl != main_l {
            let _ = unsafe { (api.loop_invoke)(dl, do_reset_ring, 0, ptr::null(), 0, true, stream.cast()) };
        } else {
            unsafe { do_reset_ring(ptr::null_mut(), false, 0, ptr::null(), 0, stream.cast()) };
        }
    } else {
        unsafe { do_reset_ring(ptr::null_mut(), false, 0, ptr::null(), 0, stream.cast()) };
    }
    unsafe { (api.tl_unlock)(tl) };
    PW_GLOBAL_LOCK.unlock();
    S_OK
}

pub fn set_sample_rate(stream: *mut PwStream, rate: f32) -> HResult {
    if stream.is_null() {
        return AUDCLNT_E_DEVICE_INVALIDATED;
    }
    let s = unsafe { &*stream };
    if !(rate >= 1.0 && rate <= PW_MAX_RATE as f32) {
        return E_OUTOFMEMORY;
    }
    let api = unsafe { &*s.api };
    let mut ratio = rate / s.rate_connected as f32;
    PW_GLOBAL_LOCK.lock();
    let tl = PW_LOOP_GLOBAL.load(Ordering::Acquire) as *mut c_void;
    if tl.is_null() {
        PW_GLOBAL_LOCK.unlock();
        return AUDCLNT_E_DEVICE_INVALIDATED;
    }
    unsafe { (api.tl_lock)(tl) };
    if s.pw.is_null() {
        unsafe { (api.tl_unlock)(tl) };
        PW_GLOBAL_LOCK.unlock();
        return AUDCLNT_E_DEVICE_INVALIDATED;
    }
    let rc = unsafe { (api.stream_set_control)(s.pw, SPA_PROP_RATE, 1, &raw mut ratio, 0) };
    let _ = unsafe { (api.stream_flush)(s.pw, false) };
    unsafe { (api.tl_unlock)(tl) };
    PW_GLOBAL_LOCK.unlock();
    if rc < 0 { E_NOTIMPL } else { S_OK }
}

pub fn disconnect_reason(stream: *mut PwStream) -> (HResult, u32) {
    if stream.is_null() {
        return (S_FALSE, 0);
    }
    let d = unsafe { (*stream).disconnect.load(Ordering::Acquire) };
    if d != 0 { (S_OK, d - 1) } else { (S_FALSE, 0) }
}

pub fn destroy_stream(stream: *mut PwStream) {
    if stream.is_null() {
        return;
    }
    let s = unsafe { &mut *stream };
    let api = unsafe { &*s.api };
    PW_GLOBAL_LOCK.lock();
    let tl = PW_LOOP_GLOBAL.load(Ordering::Acquire) as *mut c_void;
    if !tl.is_null() {
        unsafe { (api.tl_lock)(tl) };
        s.started.store(false, Ordering::Release);
        s.ring_ptr.store(0, Ordering::Release);
        s.ring_buf.store(0, Ordering::Release);
        unsafe {
            stream_list_unlink_locked(stream);
            if !s.pw.is_null() {
                s.hook.remove();
                (api.stream_destroy)(s.pw);
                s.pw = ptr::null_mut();
            }
            (api.tl_unlock)(tl);
        }
    }
    PW_GLOBAL_LOCK.unlock();
    unsafe { free(stream.cast()) };
}

pub fn stream_time_usec(stream: *mut PwStream) -> Option<u64> {
    if stream.is_null() {
        return None;
    }
    let s = unsafe { &*stream };
    let api = unsafe { &*s.api };
    let get_time_n = api.stream_get_time_n?;
    let mut pwt = PwTime {
        now: 0,
        rate_num: 0,
        rate_denom: 0,
        ticks: 0,
        delay: 0,
        queued: 0,
        buffered: 0,
        queued_buffers: 0,
        avail_buffers: 0,
        size: 0,
    };
    PW_GLOBAL_LOCK.lock();
    let tl = PW_LOOP_GLOBAL.load(Ordering::Acquire) as *mut c_void;
    if tl.is_null() {
        PW_GLOBAL_LOCK.unlock();
        return None;
    }
    let rc = unsafe {
        (api.tl_lock)(tl);
        let r = if !s.pw.is_null() {
            get_time_n(s.pw, &raw mut pwt, core::mem::size_of::<PwTime>())
        } else {
            -1
        };
        (api.tl_unlock)(tl);
        r
    };
    PW_GLOBAL_LOCK.unlock();

    if rc != 0 || pwt.now <= 0 || pwt.rate_denom == 0 {
        return None;
    }
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { clock_gettime(CLOCK_MONOTONIC, &raw mut ts) };
    let mono_ns = (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64);
    let pwt_now = pwt.now as u64;
    if mono_ns < pwt_now || mono_ns - pwt_now >= 1_000_000_000 {
        return None;
    }
    let ticks_us = ((pwt.ticks as u128)
        .saturating_mul(pwt.rate_num as u128)
        .saturating_mul(1_000_000)
        / (pwt.rate_denom as u128)) as u64;
    Some(ticks_us.saturating_add((mono_ns - pwt_now) / 1000))
}

pub fn sleep_ms(ms: u32) {
    unsafe { usleep(ms.saturating_mul(1000)) };
}
