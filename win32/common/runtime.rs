//! Minimal `#![no_std]` runtime helpers for `/NODEFAULTLIB` `x86_64-pc-windows-msvc` PE binaries.
//!
//! Intentionally omits `#![no_std]` so this module can be `#[path]`-included from both
//! `#![no_std]` Windows PE crates/files and host Linux unit tests.

#[cfg(all(target_os = "windows", not(test)))]
use core::panic::PanicInfo;

#[cfg(all(target_os = "windows", not(test)))]
#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        // SAFETY: `ud2` deterministically aborts a freestanding `/NODEFAULTLIB` PE binary.
        unsafe {
            core::arch::asm!("ud2", options(noreturn, nomem, nostack));
        }
    }
}

#[cfg(all(target_os = "windows", not(test)))]
#[used]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

/// Freestanding `memcpy` required by LLVM codegen under `/NODEFAULTLIB`.
#[cfg(all(target_os = "windows", not(test)))]
#[allow(unknown_lints, suspicious_runtime_symbol_definitions)]
#[unsafe(no_mangle)]
unsafe extern "C" fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0;
    while i < n {
        // SAFETY: Caller upholds non-overlapping valid pointers for `n` bytes.
        unsafe {
            *dst.add(i) = *src.add(i);
        }
        i += 1;
    }
    dst
}

/// Freestanding `memmove` required by LLVM codegen under `/NODEFAULTLIB`.
#[cfg(all(target_os = "windows", not(test)))]
#[allow(unknown_lints, suspicious_runtime_symbol_definitions)]
#[unsafe(no_mangle)]
unsafe extern "C" fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if (dst as usize) < (src as usize) {
        let mut i = 0;
        while i < n {
            // SAFETY: Copying forward is safe when `dst < src`.
            unsafe {
                *dst.add(i) = *src.add(i);
            }
            i += 1;
        }
    } else if (dst as usize) > (src as usize) {
        let mut i = n;
        while i > 0 {
            i -= 1;
            // SAFETY: Copying backward is safe when `dst > src`.
            unsafe {
                *dst.add(i) = *src.add(i);
            }
        }
    }
    dst
}

/// Freestanding `memset` required by LLVM codegen under `/NODEFAULTLIB`.
#[cfg(all(target_os = "windows", not(test)))]
#[allow(unknown_lints, suspicious_runtime_symbol_definitions)]
#[unsafe(no_mangle)]
unsafe extern "C" fn memset(dst: *mut u8, val: i32, n: usize) -> *mut u8 {
    let byte = val as u8;
    let mut i = 0;
    while i < n {
        // SAFETY: Caller upholds valid writable pointer for `n` bytes.
        unsafe {
            *dst.add(i) = byte;
        }
        i += 1;
    }
    dst
}

/// Freestanding `memcmp` required by LLVM codegen under `/NODEFAULTLIB`.
#[cfg(all(target_os = "windows", not(test)))]
#[allow(unknown_lints, suspicious_runtime_symbol_definitions)]
#[unsafe(no_mangle)]
unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    let mut i = 0;
    while i < n {
        // SAFETY: Caller upholds valid readable pointers for `n` bytes.
        let (x, y) = unsafe { (*a.add(i), *b.add(i)) };
        if x != y {
            return (x as i32) - (y as i32);
        }
        i += 1;
    }
    0
}
