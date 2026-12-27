//! Minimal `#![no_std]` wrapper around glibc `dlopen`/`dlsym`/`dlclose`/`dl_iterate_phdr`.

#![allow(dead_code)]

use core::ffi::{CStr, c_char, c_int, c_void};

pub const RTLD_LAZY: c_int = 1;
pub const RTLD_LOCAL: c_int = 0;
pub const RTLD_NOLOAD: c_int = 4;

/// Opaque handle to a loaded shared object returned by `dlopen`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LibHandle(*mut c_void);

unsafe impl Send for LibHandle {}
unsafe impl Sync for LibHandle {}

impl LibHandle {
    /// Return the underlying raw `dlopen` handle.
    #[inline]
    pub const fn as_ptr(self) -> *mut c_void {
        self.0
    }

    /// Wrap a raw `dlopen` handle if non-null.
    ///
    /// # Safety
    /// `ptr` must be a valid handle returned by `dlopen` (or null).
    #[inline]
    pub const unsafe fn from_ptr(ptr: *mut c_void) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self(ptr))
        }
    }
}

/// Subset of Linux glibc `struct dl_phdr_info` from `<link.h>`.
#[repr(C)]
pub struct DlPhdrInfo {
    pub dlpi_addr: usize,
    pub dlpi_name: *const c_char,
    pub dlpi_phdr: *const c_void,
    pub dlpi_phnum: u16,
}

pub type DlIterateCb = unsafe extern "C" fn(*mut DlPhdrInfo, usize, *mut c_void) -> c_int;
type RawDlIterateCb = unsafe extern "C" fn(*mut c_void, usize, *mut c_void) -> c_int;

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
    fn dl_iterate_phdr(callback: RawDlIterateCb, data: *mut c_void) -> c_int;
}

/// Load a shared object with `RTLD_LAZY | RTLD_LOCAL` so its symbols never pollute `RTLD_GLOBAL`.
#[inline]
pub fn load_local(soname: &CStr) -> Option<LibHandle> {
    let ptr = unsafe { dlopen(soname.as_ptr(), RTLD_LAZY | RTLD_LOCAL) };
    unsafe { LibHandle::from_ptr(ptr) }
}

/// Obtain a handle to an already-loaded shared object without loading a new instance.
#[inline]
pub fn load_noload(soname: &CStr) -> Option<LibHandle> {
    let ptr = unsafe { dlopen(soname.as_ptr(), RTLD_LAZY | RTLD_NOLOAD) };
    unsafe { LibHandle::from_ptr(ptr) }
}

/// Look up a symbol on `lib` and transmute its address to `T` (pointer or `fn` pointer).
#[inline]
pub fn sym<T: Copy>(lib: LibHandle, name: &CStr) -> Option<T> {
    const {
        assert!(core::mem::size_of::<T>() == core::mem::size_of::<*mut c_void>());
        assert!(core::mem::align_of::<T>() <= core::mem::align_of::<*mut c_void>());
    }
    if lib.0.is_null() {
        return None;
    }
    let ptr = unsafe { dlsym(lib.0, name.as_ptr()) };
    if ptr.is_null() {
        return None;
    }
    Some(unsafe { core::mem::transmute_copy::<*mut c_void, T>(&ptr) })
}

/// Release a handle obtained from `load_local` or `load_noload`.
#[inline]
pub fn close(lib: LibHandle) {
    if !lib.0.is_null() {
        unsafe {
            let _ = dlclose(lib.0);
        }
    }
}

/// Iterate over all loaded shared objects in the current process.
#[inline]
pub fn iterate_phdr(cb: DlIterateCb, data: *mut c_void) -> c_int {
    let raw_cb: RawDlIterateCb = unsafe { core::mem::transmute(cb) };
    unsafe { dl_iterate_phdr(raw_cb, data) }
}
