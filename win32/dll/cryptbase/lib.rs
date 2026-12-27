//! `#![no_std]` Wine-builtin `cryptbase.dll` for Dolphin Proton.
//!
//! Full port of Wine's `dlls/cryptbase/{cryptbase_main.c,des.c}` with zero
//! `ucrtbase` dependency. Uses an atomic spinlock and `GetSystemInfo` for CPU
//! count instead of Wine's `CRITICAL_SECTION` / raw TEB offset.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

#[path = "../../common/runtime.rs"]
mod runtime;

mod des;

pub use des::{
    SystemFunction001, SystemFunction002, SystemFunction003, SystemFunction004, SystemFunction005,
};

const STATUS_SUCCESS: i32 = 0;
const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;
const SYSTEM_INTERRUPT_INFORMATION: u32 = 23;
const SIZEOF_SYSTEM_INTERRUPT_INFORMATION: usize = 24;
const MAX_CPUS: usize = 256;
const NTE_FAIL: u32 = 0x8009_0020;

#[repr(C)]
struct SystemInfo {
    oem_id: u32,
    page_size: u32,
    min_app_addr: *mut c_void,
    max_app_addr: *mut c_void,
    active_processor_mask: usize,
    number_of_processors: u32,
    processor_type: u32,
    allocation_granularity: u32,
    processor_level: u16,
    processor_revision: u16,
}

unsafe extern "system" {
    fn GetSystemInfo(info: *mut SystemInfo);
    fn SetLastError(err: u32);
    fn NtQuerySystemInformation(
        class: u32,
        buf: *mut c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> i32;
}

static RANDOM_LOCK: AtomicBool = AtomicBool::new(false);
static mut RANDOM_BUF: [u8; SIZEOF_SYSTEM_INTERRUPT_INFORMATION * MAX_CPUS] =
    [0u8; SIZEOF_SYSTEM_INTERRUPT_INFORMATION * MAX_CPUS];
static mut RANDOM_LEN: usize = 0;
static mut RANDOM_POS: usize = 0;

struct SpinGuard;

impl SpinGuard {
    #[inline]
    fn acquire() -> Self {
        while RANDOM_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for SpinGuard {
    #[inline]
    fn drop(&mut self) {
        RANDOM_LOCK.store(false, Ordering::Release);
    }
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

#[unsafe(no_mangle)]
extern "system" fn cryptbase_stub_notimpl() -> i32 {
    STATUS_NOT_IMPLEMENTED
}

fn fill_random_buffer() -> bool {
    let mut info: SystemInfo = unsafe { core::mem::zeroed() };
    unsafe {
        GetSystemInfo(&mut info);
    }
    let cpus = (info.number_of_processors as usize).clamp(1, MAX_CPUS);
    let req_len = cpus * SIZEOF_SYSTEM_INTERRUPT_INFORMATION;

    let buf_ptr = core::ptr::addr_of_mut!(RANDOM_BUF) as *mut c_void;
    let status = unsafe {
        NtQuerySystemInformation(SYSTEM_INTERRUPT_INFORMATION, buf_ptr, req_len as u32, ptr::null_mut())
    };
    if status != STATUS_SUCCESS {
        return false;
    }
    unsafe {
        RANDOM_LEN = req_len;
        RANDOM_POS = 0;
    }
    true
}

/// # Safety
/// `buffer` must be valid for writing `len` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SystemFunction036(buffer: *mut u8, mut len: u32) -> u8 {
    if len == 0 {
        return 1;
    }
    if buffer.is_null() {
        unsafe {
            SetLastError(NTE_FAIL);
        }
        return 0;
    }

    let _guard = SpinGuard::acquire();
    let mut dst = buffer;
    while len > 0 {
        let pos = unsafe { RANDOM_POS };
        let rlen = unsafe { RANDOM_LEN };
        if pos >= rlen && !fill_random_buffer() {
            unsafe {
                SetLastError(NTE_FAIL);
            }
            return 0;
        }
        let pos = unsafe { RANDOM_POS };
        let avail = unsafe { RANDOM_LEN } - pos;
        let chunk = (len as usize).min(avail);
        unsafe {
            let src = (core::ptr::addr_of!(RANDOM_BUF) as *const u8).add(pos);
            ptr::copy_nonoverlapping(src, dst, chunk);
            RANDOM_POS = pos + chunk;
            dst = dst.add(chunk);
        }
        len -= chunk as u32;
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn SystemFunction040(_memory: *mut c_void, _length: u32, _flags: u32) -> i32 {
    STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn SystemFunction041(_memory: *mut c_void, _length: u32, _flags: u32) -> i32 {
    STATUS_SUCCESS
}
