//! Lazy local-scope resolver for Wine's `ntdll.so` (`__wine_unix_call` Unix side).
//!
//! Wine's loader (`loader/main.c`) opens `ntdll.so` with `dlopen(path, RTLD_NOW)` (local scope,
//! not `RTLD_GLOBAL`), so `dlsym(RTLD_DEFAULT, ...)` cannot see `ntdll.so` symbols.
//! This module resolves `ntdll.so` via `RTLD_NOLOAD | RTLD_LAZY` with a `dl_iterate_phdr` fallback.

#![allow(dead_code)]

#[path = "dlopen.rs"]
mod dlopen;

use core::ffi::{CStr, c_int, c_void};
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};

pub type NtStatus = u32;
pub type Handle = *mut c_void;

pub type NtQueueApcThreadFn = unsafe extern "C" fn(
    thread_handle: Handle,
    apc_routine: *const c_void,
    arg1: usize,
    arg2: usize,
    arg3: usize,
) -> NtStatus;

pub type NtQueryPerformanceCounterFn =
    unsafe extern "C" fn(counter: *mut i64, frequency: *mut i64) -> NtStatus;

pub type NtQuerySystemInformationFn = unsafe extern "C" fn(
    class: u32,
    info: *mut c_void,
    length: u32,
    return_length: *mut u32,
) -> NtStatus;

pub type NtSetEventFn =
    unsafe extern "C" fn(handle: Handle, previous_state: *mut i32) -> NtStatus;

pub type NtAllocateVirtualMemoryFn = unsafe extern "C" fn(
    process_handle: Handle,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    region_size: *mut usize,
    allocation_type: u32,
    protect: u32,
) -> NtStatus;

pub type NtCloseFn = unsafe extern "C" fn(handle: Handle) -> NtStatus;

pub type NtDelayExecutionFn =
    unsafe extern "C" fn(alertable: u8, delay_interval: *const i64) -> NtStatus;

pub type NtFreeVirtualMemoryFn = unsafe extern "C" fn(
    process_handle: Handle,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    free_type: u32,
) -> NtStatus;

pub type NtSetInformationThreadFn = unsafe extern "C" fn(
    thread_handle: Handle,
    thread_info_class: u32,
    thread_info: *const c_void,
    thread_info_length: u32,
) -> NtStatus;

pub type NtWaitForSingleObjectFn =
    unsafe extern "C" fn(handle: Handle, alertable: u8, timeout: *const i64) -> NtStatus;

pub type RtlInitUnicodeStringFn =
    unsafe extern "C" fn(destination: *mut c_void, source: *const u16);

pub type WineServerCallFn = unsafe extern "C" fn(req_ptr: *mut c_void) -> u32;

/// Typed table of `ntdll.so` entry points used by Rust Unixlib modules.
#[derive(Clone, Copy, Default)]
pub struct NtFns {
    pub nt_queue_apc_thread: Option<NtQueueApcThreadFn>,
    pub nt_query_performance_counter: Option<NtQueryPerformanceCounterFn>,
    pub nt_query_system_information: Option<NtQuerySystemInformationFn>,
    pub nt_set_event: Option<NtSetEventFn>,
    pub nt_allocate_virtual_memory: Option<NtAllocateVirtualMemoryFn>,
    pub nt_close: Option<NtCloseFn>,
    pub nt_delay_execution: Option<NtDelayExecutionFn>,
    pub nt_free_virtual_memory: Option<NtFreeVirtualMemoryFn>,
    pub nt_set_information_thread: Option<NtSetInformationThreadFn>,
    pub nt_wait_for_single_object: Option<NtWaitForSingleObjectFn>,
    pub rtl_init_unicode_string: Option<RtlInitUnicodeStringFn>,
    pub wine_server_call: Option<WineServerCallFn>,
}

impl NtFns {
    /// Resolve all known `ntdll.so` symbols lazily via `resolve_ntdll_symbol`.
    pub fn resolve() -> Self {
        Self {
            nt_queue_apc_thread: resolve_ntdll_symbol(c"NtQueueApcThread"),
            nt_query_performance_counter: resolve_ntdll_symbol(c"NtQueryPerformanceCounter"),
            nt_query_system_information: resolve_ntdll_symbol(c"NtQuerySystemInformation"),
            nt_set_event: resolve_ntdll_symbol(c"NtSetEvent"),
            nt_allocate_virtual_memory: resolve_ntdll_symbol(c"NtAllocateVirtualMemory"),
            nt_close: resolve_ntdll_symbol(c"NtClose"),
            nt_delay_execution: resolve_ntdll_symbol(c"NtDelayExecution"),
            nt_free_virtual_memory: resolve_ntdll_symbol(c"NtFreeVirtualMemory"),
            nt_set_information_thread: resolve_ntdll_symbol(c"NtSetInformationThread"),
            nt_wait_for_single_object: resolve_ntdll_symbol(c"NtWaitForSingleObject"),
            rtl_init_unicode_string: resolve_ntdll_symbol(c"RtlInitUnicodeString"),
            wine_server_call: resolve_ntdll_symbol(c"wine_server_call"),
        }
    }
}

static NTDLL_HANDLE: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn phdr_match_ntdll(
    info: *mut dlopen::DlPhdrInfo,
    _size: usize,
    data: *mut c_void,
) -> c_int {
    if info.is_null() || data.is_null() {
        return 0;
    }
    let name_ptr = unsafe { (*info).dlpi_name };
    if name_ptr.is_null() {
        return 0;
    }
    let name = unsafe { CStr::from_ptr(name_ptr) };
    let bytes = name.to_bytes();
    if bytes == b"ntdll.so" || bytes.ends_with(b"/ntdll.so") {
        if let Some(handle) = dlopen::load_noload(name) {
            unsafe {
                *(data as *mut *mut c_void) = handle.as_ptr();
            }
            return 1;
        }
    }
    0
}

fn find_ntdll_via_phdr() -> Option<dlopen::LibHandle> {
    let mut found: *mut c_void = ptr::null_mut();
    dlopen::iterate_phdr(phdr_match_ntdll, (&raw mut found).cast::<c_void>());
    unsafe { dlopen::LibHandle::from_ptr(found) }
}

fn ntdll_handle() -> Option<dlopen::LibHandle> {
    let cached = NTDLL_HANDLE.load(Ordering::Acquire);
    if cached != 0 {
        return unsafe { dlopen::LibHandle::from_ptr(cached as *mut c_void) };
    }

    let handle = dlopen::load_noload(c"ntdll.so").or_else(find_ntdll_via_phdr)?;
    let raw = handle.as_ptr() as usize;
    match NTDLL_HANDLE.compare_exchange(0, raw, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Some(handle),
        Err(existing) => {
            dlopen::close(handle);
            unsafe { dlopen::LibHandle::from_ptr(existing as *mut c_void) }
        }
    }
}

/// Resolve a symbol from the process's already-loaded `ntdll.so` (including `RTLD_LOCAL` scope).
#[inline]
pub fn resolve_ntdll_symbol<T: Copy>(name: &CStr) -> Option<T> {
    let handle = ntdll_handle()?;
    dlopen::sym(handle, name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::c_char;
    use std::ffi::CString;
    use std::fs;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    unsafe extern "C" {
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    }

    const SENTINEL: u32 = 0x4E54_4D4B;

    #[test]
    fn local_scope_resolution_and_phdr_fallback() {
        // Before any ntdll.so is loaded in this test process, resolution returns None.
        assert!(resolve_ntdll_symbol::<unsafe extern "C" fn() -> u32>(c"NtTestMarker").is_none());

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let tmp_dir = std::env::temp_dir().join(format!(
            "ntdll_bridge_test_{}_{}",
            std::process::id(),
            stamp
        ));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");

        let c_path = tmp_dir.join("fake_ntdll.c");
        let so_path = tmp_dir.join("ntdll.so");
        fs::write(
            &c_path,
            "#include <stdint.h>\n\
             uint32_t NtTestMarker(void) { return 0x4E544D4Bu; }\n\
             uint32_t NtClose(void *h) { (void)h; return 0u; }\n",
        )
        .expect("write C stub");

        let status = Command::new("cc")
            .args(["-shared", "-fPIC", "-Wl,-soname,ntdll.so"])
            .arg(&c_path)
            .arg("-o")
            .arg(&so_path)
            .status()
            .expect("invoke cc");
        assert!(status.success(), "cc failed");

        let so_cstr = CString::new(so_path.to_str().expect("utf8 path")).expect("cstr");
        let local_handle =
            dlopen::load_local(&so_cstr).expect("dlopen(RTLD_LAZY | RTLD_LOCAL) failed");

        // Confirm RTLD_DEFAULT (null) cannot see the symbol.
        let global_sym = unsafe { dlsym(ptr::null_mut(), c"NtTestMarker".as_ptr()) };
        assert!(
            global_sym.is_null(),
            "NtTestMarker unexpectedly visible in RTLD_DEFAULT"
        );

        // Confirm ntdll_bridge resolves the symbol via RTLD_NOLOAD.
        let marker: unsafe extern "C" fn() -> u32 =
            resolve_ntdll_symbol(c"NtTestMarker").expect("resolve_ntdll_symbol failed");
        assert_eq!(unsafe { marker() }, SENTINEL);

        // Confirm dl_iterate_phdr fallback independently finds the loaded ntdll.so handle.
        let phdr_handle = find_ntdll_via_phdr().expect("find_ntdll_via_phdr failed");
        let phdr_marker: unsafe extern "C" fn() -> u32 =
            dlopen::sym(phdr_handle, c"NtTestMarker").expect("sym on phdr handle failed");
        assert_eq!(unsafe { phdr_marker() }, SENTINEL);
        dlopen::close(phdr_handle);

        // Confirm NtFns resolves present symbols and leaves absent ones None.
        let fns = NtFns::resolve();
        assert!(fns.nt_close.is_some());
        assert!(fns.nt_queue_apc_thread.is_none());
        let close_fn = fns.nt_close.unwrap();
        assert_eq!(unsafe { close_fn(ptr::null_mut()) }, 0);

        // Missing symbol returns None cleanly.
        assert!(resolve_ntdll_symbol::<unsafe extern "C" fn() -> u32>(c"NtMissingSym").is_none());

        // Cleanup cached handle and temp directory.
        let cached = NTDLL_HANDLE.swap(0, Ordering::AcqRel);
        if let Some(h) = unsafe { dlopen::LibHandle::from_ptr(cached as *mut c_void) } {
            dlopen::close(h);
        }
        dlopen::close(local_handle);
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
