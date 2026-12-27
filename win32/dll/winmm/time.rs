//! Multimedia timer subsystem for `winmm.dll`.
//!
//! - Lock-free monotonic `timeGetTime` using cached `QueryPerformanceFrequency`.
//! - Lock-free atomic min-period refcounted `timeBeginPeriod`/`timeEndPeriod`.
//! - 16-slot `THREAD_PRIORITY_TIME_CRITICAL` timer service thread with periodic
//!   drift compensation and deadlock-free `TIME_KILL_SYNCHRONOUS`.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::TIMERR_NOCANDO;
#[cfg(not(test))]
use crate::{
    CloseHandle, CondVar, CreateThread, FreeLibrary, FreeLibraryAndExitThread,
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GetCurrentThreadId, GetModuleHandleExW, INFINITE,
    MMTIME, MMSYSERR_NOERROR, NtSetTimerResolution, PulseEvent, QueryPerformanceCounter,
    QueryPerformanceFrequency, SetEvent, SetThreadPriority, SleepConditionVariableSRW, SrwLock,
    THREAD_PRIORITY_TIME_CRITICAL, TIME_MS, TIMECAPS, TIMERR_NOERROR, WakeAllConditionVariable,
    WakeConditionVariable,
};
#[cfg(not(test))]
use core::ffi::c_void;
#[cfg(not(test))]
use core::mem::size_of;
#[cfg(not(test))]
use core::ptr;

pub const MMSYSTIME_MININTERVAL: u32 = 1;
pub const MMSYSTIME_MAXINTERVAL: u32 = 65535;

pub const TIME_ONESHOT: u32 = 0x0000;
pub const TIME_PERIODIC: u32 = 0x0001;
pub const TIME_CALLBACK_FUNCTION: u32 = 0x0000;
pub const TIME_CALLBACK_EVENT_SET: u32 = 0x0010;
pub const TIME_CALLBACK_EVENT_PULSE: u32 = 0x0020;
pub const TIME_KILL_SYNCHRONOUS: u32 = 0x0100;

const BUCKET_COUNT: usize = 64; // covers periods 1..=64 ms
const OVERFLOW_SLOTS: usize = 16; // covers arbitrary periods 65..=65535 ms

/// Lock-free atomic min-period refcount tracker.
///
/// Packs `(generation: u32, active_min: u32)` into `gen_min` so `end()` scans
/// never lose a concurrent `begin()` lowering the minimum period.
pub struct PeriodState {
    buckets: [AtomicU32; BUCKET_COUNT],
    overflow: [AtomicU64; OVERFLOW_SLOTS],
    gen_min: AtomicU64,
}

impl PeriodState {
    pub const fn new() -> Self {
        Self {
            buckets: [const { AtomicU32::new(0) }; BUCKET_COUNT],
            overflow: [const { AtomicU64::new(0) }; OVERFLOW_SLOTS],
            gen_min: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn active_min(&self) -> u32 {
        self.gen_min.load(Ordering::Acquire) as u32
    }

    /// Returns `Ok((old_min, new_min))` or `Err(TIMERR_NOCANDO)`.
    pub fn begin(&self, period: u32) -> Result<(u32, u32), u32> {
        if !(MMSYSTIME_MININTERVAL..=MMSYSTIME_MAXINTERVAL).contains(&period) {
            return Err(TIMERR_NOCANDO);
        }
        if (period as usize) <= BUCKET_COUNT {
            let slot = (period - 1) as usize;
            let Some(bucket) = self.buckets.get(slot) else {
                return Err(TIMERR_NOCANDO);
            };
            bucket.fetch_add(1, Ordering::SeqCst);
        } else if !self.overflow_inc(period) {
            return Err(TIMERR_NOCANDO);
        }

        loop {
            let cur = self.gen_min.load(Ordering::SeqCst);
            let cur_gen = (cur >> 32) as u32;
            let cur_min = cur as u32;
            let next_min = if cur_min == 0 || period < cur_min {
                period
            } else {
                cur_min
            };
            let next = (((cur_gen.wrapping_add(1)) as u64) << 32) | (next_min as u64);
            if self
                .gen_min
                .compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Ok((cur_min, next_min));
            }
        }
    }

    /// Returns `Ok((old_min, new_min))` or `Err(TIMERR_NOCANDO)`.
    pub fn end(&self, period: u32) -> Result<(u32, u32), u32> {
        if !(MMSYSTIME_MININTERVAL..=MMSYSTIME_MAXINTERVAL).contains(&period) {
            return Err(TIMERR_NOCANDO);
        }
        if (period as usize) <= BUCKET_COUNT {
            let slot = (period - 1) as usize;
            let Some(bucket) = self.buckets.get(slot) else {
                return Err(TIMERR_NOCANDO);
            };
            let mut count = bucket.load(Ordering::SeqCst);
            loop {
                if count == 0 {
                    return Err(TIMERR_NOCANDO);
                }
                match bucket.compare_exchange_weak(
                    count,
                    count - 1,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => break,
                    Err(actual) => count = actual,
                }
            }
        } else if !self.overflow_dec(period) {
            return Err(TIMERR_NOCANDO);
        }

        loop {
            let cur = self.gen_min.load(Ordering::SeqCst);
            let cur_gen = (cur >> 32) as u32;
            let cur_min = cur as u32;
            if cur_min != period {
                return Ok((cur_min, cur_min));
            }
            let next_min = self.scan_min();
            let next = (((cur_gen.wrapping_add(1)) as u64) << 32) | (next_min as u64);
            if self
                .gen_min
                .compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Ok((cur_min, next_min));
            }
        }
    }

    fn overflow_inc(&self, period: u32) -> bool {
        let mut free_idx: Option<usize> = None;
        let mut i = 0;
        while let Some(slot_ref) = self.overflow.get(i) {
            let val = slot_ref.load(Ordering::SeqCst);
            let slot_p = (val >> 32) as u32;
            let slot_c = val as u32;
            if slot_c != 0 && slot_p == period {
                let next = ((period as u64) << 32) | ((slot_c + 1) as u64);
                if slot_ref
                    .compare_exchange(val, next, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    return true;
                }
                continue;
            }
            if slot_c == 0 && free_idx.is_none() {
                free_idx = Some(i);
            }
            i += 1;
        }
        if let Some(idx) = free_idx {
            if let Some(slot_ref) = self.overflow.get(idx) {
                let desired = ((period as u64) << 32) | 1;
                if slot_ref
                    .compare_exchange(0, desired, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    return true;
                }
            }
        }
        // Retry once after contention on claiming an empty slot.
        let mut j = 0;
        while let Some(slot_ref) = self.overflow.get(j) {
            let val = slot_ref.load(Ordering::SeqCst);
            let slot_p = (val >> 32) as u32;
            let slot_c = val as u32;
            if slot_c == 0 {
                let desired = ((period as u64) << 32) | 1;
                if slot_ref
                    .compare_exchange(0, desired, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    return true;
                }
            } else if slot_p == period {
                let next = ((period as u64) << 32) | ((slot_c + 1) as u64);
                if slot_ref
                    .compare_exchange(val, next, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    return true;
                }
                continue;
            }
            j += 1;
        }
        false
    }

    fn overflow_dec(&self, period: u32) -> bool {
        let mut i = 0;
        while let Some(slot_ref) = self.overflow.get(i) {
            let val = slot_ref.load(Ordering::SeqCst);
            let slot_p = (val >> 32) as u32;
            let slot_c = val as u32;
            if slot_c != 0 && slot_p == period {
                let next = if slot_c == 1 {
                    0
                } else {
                    ((period as u64) << 32) | ((slot_c - 1) as u64)
                };
                if slot_ref
                    .compare_exchange(val, next, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    return true;
                }
                continue;
            }
            i += 1;
        }
        false
    }

    fn scan_min(&self) -> u32 {
        let mut i = 0;
        while let Some(bucket) = self.buckets.get(i) {
            if bucket.load(Ordering::SeqCst) != 0 {
                return (i + 1) as u32;
            }
            i += 1;
        }
        let mut best = 0u32;
        let mut j = 0;
        while let Some(slot_ref) = self.overflow.get(j) {
            let val = slot_ref.load(Ordering::SeqCst);
            let slot_c = val as u32;
            if slot_c != 0 {
                let slot_p = (val >> 32) as u32;
                if best == 0 || slot_p < best {
                    best = slot_p;
                }
            }
            j += 1;
        }
        best
    }
}

/// Converts a QPC tick counter to milliseconds without `u64` multiplication overflow.
#[inline]
pub fn qpc_to_ms(now: u64, freq: u64) -> u32 {
    if freq == 0 {
        return 0;
    }
    let secs = now.checked_div(freq).unwrap_or(0);
    let rem = now.checked_rem(freq).unwrap_or(0);
    let frac = rem.saturating_mul(1000).checked_div(freq).unwrap_or(0);
    secs.wrapping_mul(1000).wrapping_add(frac) as u32
}

/// Advances a periodic timer schedule without accumulating wake-up drift.
#[inline]
pub fn next_periodic_trigger(prev_trigger: u32, delay_ms: u32) -> u32 {
    prev_trigger.wrapping_add(delay_ms)
}

/// Wrap-safe check whether `trigger_ms` is due at `now_ms`.
#[inline]
pub fn trigger_due(trigger_ms: u32, now_ms: u32) -> bool {
    (trigger_ms.wrapping_sub(now_ms) as i32) <= 0
}

#[cfg(not(test))]
static PERIOD_STATE: PeriodState = PeriodState::new();
#[cfg(not(test))]
static PERIOD_RES_LOCK: SrwLock = SrwLock::new();
#[cfg(not(test))]
static LAST_APPLIED_MIN: AtomicU32 = AtomicU32::new(0);
#[cfg(not(test))]
static QPC_FREQ: AtomicU64 = AtomicU64::new(0);

#[cfg(not(test))]
fn sync_os_timer_resolution() {
    PERIOD_RES_LOCK.lock();
    let desired = PERIOD_STATE.active_min();
    let last = LAST_APPLIED_MIN.load(Ordering::Relaxed);
    if desired != last {
        let mut current = 0u32;
        if desired != 0 {
            unsafe {
                NtSetTimerResolution(desired * 10_000, 1, &mut current);
            }
        } else {
            unsafe {
                NtSetTimerResolution(0, 0, &mut current);
            }
        }
        LAST_APPLIED_MIN.store(desired, Ordering::Relaxed);
    }
    PERIOD_RES_LOCK.unlock();
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn timeGetTime() -> u32 {
    let mut freq = QPC_FREQ.load(Ordering::Acquire);
    if freq == 0 {
        let mut f = 0i64;
        if unsafe { QueryPerformanceFrequency(&mut f) } == 0 || f <= 0 {
            return 0;
        }
        freq = f as u64;
        QPC_FREQ.store(freq, Ordering::Release);
    }
    let mut now = 0i64;
    if unsafe { QueryPerformanceCounter(&mut now) } == 0 || now < 0 {
        return 0;
    }
    qpc_to_ms(now as u64, freq)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn timeGetDevCaps(lp_tc: *mut TIMECAPS, cb_tc: u32) -> u32 {
    if lp_tc.is_null() || (cb_tc as usize) < size_of::<TIMECAPS>() {
        return TIMERR_NOCANDO;
    }
    unsafe {
        ptr::write_unaligned(
            lp_tc,
            TIMECAPS {
                wPeriodMin: MMSYSTIME_MININTERVAL,
                wPeriodMax: MMSYSTIME_MAXINTERVAL,
            },
        );
    }
    TIMERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn timeGetSystemTime(lp_mmt: *mut MMTIME, cb_mmt: u32) -> u32 {
    if !lp_mmt.is_null() && (cb_mmt as usize) >= size_of::<MMTIME>() {
        let ms = timeGetTime();
        let mut mmt = MMTIME {
            wType: TIME_MS,
            u: [0; 8],
        };
        let bytes = ms.to_le_bytes();
        mmt.u[0] = bytes[0];
        mmt.u[1] = bytes[1];
        mmt.u[2] = bytes[2];
        mmt.u[3] = bytes[3];
        unsafe {
            ptr::write_unaligned(lp_mmt, mmt);
        }
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn timeBeginPeriod(period: u32) -> u32 {
    match PERIOD_STATE.begin(period) {
        Ok((old_min, new_min)) => {
            if old_min != new_min {
                sync_os_timer_resolution();
            }
            TIMERR_NOERROR
        }
        Err(e) => e,
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn timeEndPeriod(period: u32) -> u32 {
    match PERIOD_STATE.end(period) {
        Ok((old_min, new_min)) => {
            if old_min != new_min {
                sync_os_timer_resolution();
            }
            TIMERR_NOERROR
        }
        Err(e) => e,
    }
}

// ---------------------------------------------------------------------------
// 16-slot multimedia timer thread (`timeSetEvent` / `timeKillEvent`)
// ---------------------------------------------------------------------------

#[cfg(not(test))]
const TIMER_SLOTS: usize = 16;

#[cfg(not(test))]
#[derive(Clone, Copy)]
struct TimerEntry {
    delay: u32,
    func: usize,
    user: usize,
    flags: u16,
    id: u16,
    trigger: u32,
}

#[cfg(not(test))]
impl TimerEntry {
    const fn empty() -> Self {
        Self {
            delay: 0,
            func: 0,
            user: 0,
            flags: 0,
            id: 0,
            trigger: 0,
        }
    }
}

#[cfg(not(test))]
struct TimerTable {
    entries: [TimerEntry; TIMER_SLOTS],
    created: u16,
    thread: *mut c_void,
    thread_id: u32,
    cb_active_id: u16,
}

#[cfg(not(test))]
unsafe impl Sync for TimerTable {}

#[cfg(not(test))]
static TIMER_LOCK: SrwLock = SrwLock::new();
#[cfg(not(test))]
static TIMER_CV: CondVar = CondVar::new();
#[cfg(not(test))]
static CB_DONE_CV: CondVar = CondVar::new();
#[cfg(not(test))]
static TIMERS: crate::SyncCell<TimerTable> = crate::SyncCell::new(TimerTable {
    entries: [TimerEntry::empty(); TIMER_SLOTS],
    created: 0,
    thread: ptr::null_mut(),
    thread_id: 0,
    cb_active_id: 0,
});

#[cfg(not(test))]
type TimeCallbackFn = unsafe extern "system" fn(u32, u32, usize, usize, usize);

#[cfg(not(test))]
unsafe extern "system" fn timer_thread_proc(hmod: *mut c_void) -> u32 {
    let tid = unsafe { GetCurrentThreadId() };
    TIMER_LOCK.lock();
    unsafe {
        (*TIMERS.get()).thread_id = tid;
    }

    loop {
        let now = timeGetTime();
        let mut best_idx: Option<usize> = None;
        let mut best_delta = i32::MAX;

        let table = unsafe { &mut *TIMERS.get() };
        let mut i = 0;
        while i < TIMER_SLOTS {
            if table.entries[i].id != 0 {
                let d = table.entries[i].trigger.wrapping_sub(now) as i32;
                if best_idx.is_none() || d < best_delta {
                    best_idx = Some(i);
                    best_delta = d;
                }
            }
            i += 1;
        }

        let Some(idx) = best_idx else {
            break;
        };

        if best_delta > 0 {
            unsafe {
                SleepConditionVariableSRW(
                    TIMER_CV.ptr.get(),
                    TIMER_LOCK.ptr.get(),
                    best_delta as u32,
                    0,
                );
            }
            continue;
        }

        let entry = table.entries[idx];
        let is_periodic = (entry.flags as u32 & TIME_PERIODIC) != 0;
        if is_periodic {
            table.entries[idx].trigger = next_periodic_trigger(entry.trigger, entry.delay);
        }

        match (entry.flags as u32) & (TIME_CALLBACK_EVENT_SET | TIME_CALLBACK_EVENT_PULSE) {
            TIME_CALLBACK_EVENT_SET => {
                unsafe {
                    SetEvent(entry.func as *mut c_void);
                }
                if !is_periodic && table.entries[idx].id == entry.id {
                    table.entries[idx].id = 0;
                }
            }
            TIME_CALLBACK_EVENT_PULSE => {
                unsafe {
                    PulseEvent(entry.func as *mut c_void);
                }
                if !is_periodic && table.entries[idx].id == entry.id {
                    table.entries[idx].id = 0;
                }
            }
            _ => {
                if entry.func != 0 {
                    table.cb_active_id = entry.id;
                    TIMER_LOCK.unlock();
                    let cb: TimeCallbackFn = unsafe { core::mem::transmute(entry.func) };
                    unsafe {
                        cb(entry.id as u32, 0, entry.user, 0, 0);
                    }
                    TIMER_LOCK.lock();
                    let table = unsafe { &mut *TIMERS.get() };
                    table.cb_active_id = 0;
                    unsafe {
                        WakeAllConditionVariable(CB_DONE_CV.ptr.get());
                    }
                    if !is_periodic && table.entries[idx].id == entry.id {
                        table.entries[idx].id = 0;
                    }
                } else if !is_periodic && table.entries[idx].id == entry.id {
                    table.entries[idx].id = 0;
                }
            }
        }
    }

    let table = unsafe { &mut *TIMERS.get() };
    let h = table.thread;
    table.thread = ptr::null_mut();
    table.thread_id = 0;
    TIMER_LOCK.unlock();
    if !h.is_null() {
        unsafe {
            CloseHandle(h);
        }
    }
    unsafe { FreeLibraryAndExitThread(hmod, 0) };
}

#[cfg(not(test))]
fn ensure_timer_thread_locked(table: &mut TimerTable) -> bool {
    if !table.thread.is_null() {
        return true;
    }
    let mut hmod: *mut c_void = ptr::null_mut();
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            timer_thread_proc as *const () as *const u16,
            &mut hmod,
        )
    };
    if ok == 0 || hmod.is_null() {
        return false;
    }
    let h = unsafe {
        CreateThread(
            ptr::null_mut(),
            0,
            timer_thread_proc,
            hmod,
            0,
            ptr::null_mut(),
        )
    };
    if h.is_null() {
        unsafe {
            FreeLibrary(hmod);
        }
        return false;
    }
    unsafe {
        SetThreadPriority(h, THREAD_PRIORITY_TIME_CRITICAL);
    }
    table.thread = h;
    true
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn timeSetEvent(
    delay: u32,
    _resol: u32,
    lp_func: usize,
    dw_user: usize,
    flags: u32,
) -> u32 {
    if !(MMSYSTIME_MININTERVAL..=MMSYSTIME_MAXINTERVAL).contains(&delay) || lp_func == 0 {
        return 0;
    }

    TIMER_LOCK.lock();
    let table = unsafe { &mut *TIMERS.get() };
    let mut slot = TIMER_SLOTS;
    let mut i = 0;
    while i < TIMER_SLOTS {
        if table.entries[i].id == 0 {
            slot = i;
            break;
        }
        i += 1;
    }
    if slot == TIMER_SLOTS {
        TIMER_LOCK.unlock();
        return 0;
    }

    table.created = table.created.wrapping_add(1);
    let mut new_id = table.created.wrapping_mul(TIMER_SLOTS as u16).wrapping_add(slot as u16);
    if new_id == 0 {
        table.created = table.created.wrapping_add(1);
        new_id = table.created.wrapping_mul(TIMER_SLOTS as u16).wrapping_add(slot as u16);
    }

    table.entries[slot] = TimerEntry {
        delay,
        func: lp_func,
        user: dw_user,
        flags: flags as u16,
        id: new_id,
        trigger: timeGetTime().wrapping_add(delay),
    };

    if !ensure_timer_thread_locked(table) {
        table.entries[slot].id = 0;
        TIMER_LOCK.unlock();
        return 0;
    }
    TIMER_LOCK.unlock();
    unsafe {
        WakeConditionVariable(TIMER_CV.ptr.get());
    }
    new_id as u32
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn timeKillEvent(id: u32) -> u32 {
    if id == 0 || id > u16::MAX as u32 {
        return TIMERR_NOCANDO;
    }
    let id16 = id as u16;
    let slot = (id16 as usize) % TIMER_SLOTS;
    let cur_tid = unsafe { GetCurrentThreadId() };

    TIMER_LOCK.lock();
    let table = unsafe { &mut *TIMERS.get() };
    if table.entries[slot].id != id16 {
        TIMER_LOCK.unlock();
        return TIMERR_NOCANDO;
    }
    let flags = table.entries[slot].flags as u32;
    table.entries[slot].id = 0;

    // Avoid self-deadlock if a timer callback calls timeKillEvent on itself (or another timer).
    if (flags & TIME_KILL_SYNCHRONOUS) != 0 && cur_tid != table.thread_id {
        while table.cb_active_id == id16 {
            unsafe {
                SleepConditionVariableSRW(
                    CB_DONE_CV.ptr.get(),
                    TIMER_LOCK.ptr.get(),
                    INFINITE,
                    0,
                );
            }
        }
    }
    TIMER_LOCK.unlock();
    unsafe {
        WakeConditionVariable(TIMER_CV.ptr.get());
    }
    TIMERR_NOERROR
}
