//! Shared `#![no_std]` runtime helpers for Wine Linux ELF Unixlib (`__wine_unix_call`) modules.

#![allow(dead_code)]

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};

pub type NtStatus = u32;
pub type UnixlibEntry = unsafe extern "C" fn(*mut core::ffi::c_void) -> NtStatus;
pub type Ptr32 = u32;

pub const STATUS_SUCCESS: NtStatus = 0x0000_0000;
pub const STATUS_NO_MORE_ENTRIES: NtStatus = 0x8000_001A;
pub const STATUS_NOT_IMPLEMENTED: NtStatus = 0xC000_0002;
pub const STATUS_INVALID_PARAMETER: NtStatus = 0xC000_000D;
pub const STATUS_NO_MEMORY: NtStatus = 0xC000_0017;
pub const STATUS_DLL_NOT_FOUND: NtStatus = 0xC000_0135;

/// Convert a 32-bit WoW64 guest pointer into a host pointer.
#[inline]
pub fn ptr32_to_ptr<T>(addr: Ptr32) -> *mut T {
    addr as usize as *mut T
}

/// Convert a 32-bit WoW64 guest pointer into a const host pointer.
#[inline]
pub fn ptr32_to_const_ptr<T>(addr: Ptr32) -> *const T {
    addr as usize as *const T
}

/// Minimal spinlock for `#![no_std]` static state without pulling in `libpthread`.
pub struct SpinLock {
    locked: AtomicBool,
}

impl SpinLock {
    pub const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn lock(&self) {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
    }

    #[inline]
    pub fn unlock(&self) {
        self.locked.store(false, Ordering::Release);
    }
}

/// Compute length of a NUL-terminated C string.
///
/// # Safety
/// `s` must point to a valid NUL-terminated byte string.
#[inline]
pub unsafe fn c_strlen(s: *const u8) -> usize {
    let mut len = 0usize;
    while unsafe { *s.add(len) } != 0 {
        len += 1;
    }
    len
}

/// Compare two NUL-terminated C strings for equality.
///
/// # Safety
/// Both `a` and `b` must point to valid NUL-terminated byte strings.
#[inline]
pub unsafe fn c_streq(a: *const u8, b: *const u8) -> bool {
    let mut i = 0usize;
    loop {
        let ca = unsafe { *a.add(i) };
        let cb = unsafe { *b.add(i) };
        if ca != cb {
            return false;
        }
        if ca == 0 {
            return true;
        }
        i += 1;
    }
}

/// Securely zeroize a byte slice in place using volatile writes.
#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe {
            core::ptr::write_volatile(byte as *mut u8, 0);
        }
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        core::arch::asm!("ud2", options(noreturn, nostack));
    }
}
