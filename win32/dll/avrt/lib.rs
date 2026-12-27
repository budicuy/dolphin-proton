//! Real low-latency `#![no_std]` Wine-builtin `avrt.dll` (MMCSS) for Dolphin Proton.
//!
//! Replaces Wine's no-op stub (which allocated with `malloc` and returned a fake
//! handle `0x12345678` without ever boosting thread priority). Uses a fixed
//! 64-slot atomic table with zero heap allocations and zero `ucrtbase` dependency,
//! boosting and restoring thread priority via `kernel32!SetThreadPriority`.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

#[path = "../../common/runtime.rs"]
mod runtime;

const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const ERROR_INVALID_TASK_NAME: u32 = 1550;

const THREAD_PRIORITY_BELOW_NORMAL: i32 = -1;
const THREAD_PRIORITY_NORMAL: i32 = 0;
const THREAD_PRIORITY_ABOVE_NORMAL: i32 = 1;
const THREAD_PRIORITY_HIGHEST: i32 = 2;
const THREAD_PRIORITY_TIME_CRITICAL: i32 = 15;

const AVRT_SLOTS: usize = 64;
const FALLBACK_HANDLE: usize = 0x1234_5678;

struct AvrtSlot {
    /// 0 = free; non-zero = active generation tag.
    generation: AtomicU32,
    saved_prio: AtomicI32,
}

impl AvrtSlot {
    const fn new() -> Self {
        Self {
            generation: AtomicU32::new(0),
            saved_prio: AtomicI32::new(THREAD_PRIORITY_NORMAL),
        }
    }
}

static NEXT_GEN: AtomicU32 = AtomicU32::new(1);
static SLOTS: [AvrtSlot; AVRT_SLOTS] = [const { AvrtSlot::new() }; AVRT_SLOTS];

unsafe extern "system" {
    fn GetCurrentThread() -> *mut c_void;
    fn GetCurrentThreadId() -> u32;
    fn GetThreadPriority(thread: *mut c_void) -> i32;
    fn SetThreadPriority(thread: *mut c_void, priority: i32) -> i32;
    fn SetLastError(code: u32);
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

#[inline]
fn ascii_lower(b: u8) -> u8 {
    if b'A' <= b && b <= b'Z' { b + 32 } else { b }
}

unsafe fn eq_cstr_ci(ptr_a: *const u8, lit_lower: &[u8]) -> bool {
    let mut i = 0;
    while i < lit_lower.len() {
        let ch = unsafe { *ptr_a.add(i) };
        if ch == 0 || ascii_lower(ch) != lit_lower[i] {
            return false;
        }
        i += 1;
    }
    unsafe { *ptr_a.add(i) == 0 }
}

unsafe fn eq_wstr_ci(ptr_w: *const u16, lit_lower: &[u8]) -> bool {
    let mut i = 0;
    while i < lit_lower.len() {
        let ch = unsafe { *ptr_w.add(i) };
        if ch == 0 || ch > 0x7F || ascii_lower(ch as u8) != lit_lower[i] {
            return false;
        }
        i += 1;
    }
    unsafe { *ptr_w.add(i) == 0 }
}

unsafe fn boost_for_task_a(name: *const u8) -> i32 {
    if unsafe {
        eq_cstr_ci(name, b"pro audio")
            || eq_cstr_ci(name, b"audio")
            || eq_cstr_ci(name, b"games")
    } {
        THREAD_PRIORITY_HIGHEST
    } else {
        THREAD_PRIORITY_ABOVE_NORMAL
    }
}

unsafe fn boost_for_task_w(name: *const u16) -> i32 {
    if unsafe {
        eq_wstr_ci(name, b"pro audio")
            || eq_wstr_ci(name, b"audio")
            || eq_wstr_ci(name, b"games")
    } {
        THREAD_PRIORITY_HIGHEST
    } else {
        THREAD_PRIORITY_ABOVE_NORMAL
    }
}

fn next_generation() -> u32 {
    let mut g = NEXT_GEN.fetch_add(1, Ordering::Relaxed) & 0x00FF_FFFF;
    if g == 0 {
        g = NEXT_GEN.fetch_add(1, Ordering::Relaxed) & 0x00FF_FFFF;
        if g == 0 {
            g = 1;
        }
    }
    g
}

fn acquire_and_boost(boost: i32, task_index: *mut u32) -> *mut c_void {
    unsafe {
        if *task_index == 0 {
            *task_index = GetCurrentThreadId();
        }
        let thread = GetCurrentThread();
        let prev = GetThreadPriority(thread);
        let _ = SetThreadPriority(thread, boost);

        let generation = next_generation();
        for (idx, slot) in SLOTS.iter().enumerate() {
            if slot
                .generation
                .compare_exchange(0, generation, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                slot.saved_prio.store(prev, Ordering::Release);
                return (((generation as usize) << 8) | (idx + 1)) as *mut c_void;
            }
        }
    }
    FALLBACK_HANDLE as *mut c_void
}

/// # Safety
/// `task_index`, if non-null, must be valid for read/write of one `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn AvSetMmThreadCharacteristicsA(
    name: *const u8,
    task_index: *mut u32,
) -> *mut c_void {
    if name.is_null() {
        unsafe { SetLastError(ERROR_INVALID_TASK_NAME) };
        return ptr::null_mut();
    }
    if task_index.is_null() {
        unsafe { SetLastError(ERROR_INVALID_HANDLE) };
        return ptr::null_mut();
    }
    let boost = unsafe { boost_for_task_a(name) };
    acquire_and_boost(boost, task_index)
}

/// # Safety
/// `task_index`, if non-null, must be valid for read/write of one `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn AvSetMmThreadCharacteristicsW(
    name: *const u16,
    task_index: *mut u32,
) -> *mut c_void {
    if name.is_null() {
        unsafe { SetLastError(ERROR_INVALID_TASK_NAME) };
        return ptr::null_mut();
    }
    if task_index.is_null() {
        unsafe { SetLastError(ERROR_INVALID_HANDLE) };
        return ptr::null_mut();
    }
    let boost = unsafe { boost_for_task_w(name) };
    acquire_and_boost(boost, task_index)
}

/// # Safety
/// `task_index`, if non-null, must be valid for read/write of one `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn AvSetMmMaxThreadCharacteristicsA(
    task1: *const u8,
    task2: *const u8,
    task_index: *mut u32,
) -> *mut c_void {
    if task1.is_null() {
        unsafe { SetLastError(ERROR_INVALID_TASK_NAME) };
        return ptr::null_mut();
    }
    if task_index.is_null() {
        unsafe { SetLastError(ERROR_INVALID_HANDLE) };
        return ptr::null_mut();
    }
    let mut boost = unsafe { boost_for_task_a(task1) };
    if !task2.is_null() {
        let b2 = unsafe { boost_for_task_a(task2) };
        if b2 > boost {
            boost = b2;
        }
    }
    acquire_and_boost(boost, task_index)
}

/// # Safety
/// `task_index`, if non-null, must be valid for read/write of one `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn AvSetMmMaxThreadCharacteristicsW(
    task1: *const u16,
    task2: *const u16,
    task_index: *mut u32,
) -> *mut c_void {
    if task1.is_null() {
        unsafe { SetLastError(ERROR_INVALID_TASK_NAME) };
        return ptr::null_mut();
    }
    if task_index.is_null() {
        unsafe { SetLastError(ERROR_INVALID_HANDLE) };
        return ptr::null_mut();
    }
    let mut boost = unsafe { boost_for_task_w(task1) };
    if !task2.is_null() {
        let b2 = unsafe { boost_for_task_w(task2) };
        if b2 > boost {
            boost = b2;
        }
    }
    acquire_and_boost(boost, task_index)
}

#[unsafe(no_mangle)]
pub extern "system" fn AvSetMmThreadPriority(handle: *mut c_void, priority: i32) -> i32 {
    if handle.is_null() {
        unsafe { SetLastError(ERROR_INVALID_HANDLE) };
        return 0;
    }
    let win32_prio = match priority {
        -2 => THREAD_PRIORITY_BELOW_NORMAL,
        -1 => THREAD_PRIORITY_NORMAL,
        0 => THREAD_PRIORITY_ABOVE_NORMAL,
        1 => THREAD_PRIORITY_HIGHEST,
        2 => THREAD_PRIORITY_TIME_CRITICAL,
        _ => {
            unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
            return 0;
        }
    };
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), win32_prio);
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn AvRevertMmThreadCharacteristics(handle: *mut c_void) -> i32 {
    if handle.is_null() {
        unsafe { SetLastError(ERROR_INVALID_HANDLE) };
        return 0;
    }
    let raw = handle as usize;
    if raw != FALLBACK_HANDLE {
        let slot_idx_1 = raw & 0xFF;
        let generation = ((raw >> 8) & 0x00FF_FFFF) as u32;
        if slot_idx_1 >= 1 && slot_idx_1 <= AVRT_SLOTS && generation != 0 {
            let slot = &SLOTS[slot_idx_1 - 1];
            if slot.generation.load(Ordering::Acquire) == generation {
                let prev = slot.saved_prio.load(Ordering::Acquire);
                if slot
                    .generation
                    .compare_exchange(generation, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    unsafe {
                        let _ = SetThreadPriority(GetCurrentThread(), prev);
                    }
                }
            }
        }
    }
    1
}

/// # Safety
/// `value`, if non-null, must be valid for writing one `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn AvQuerySystemResponsiveness(
    handle: *mut c_void,
    value: *mut u32,
) -> i32 {
    if handle.is_null() || value.is_null() {
        unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
        return 0;
    }
    unsafe {
        *value = 20;
    }
    1
}

#[unsafe(no_mangle)]
extern "system" fn avrt_unimplemented_stub() -> i32 {
    unsafe { SetLastError(ERROR_CALL_NOT_IMPLEMENTED) };
    0
}
