//! `#![no_std]` Wine-builtin `pdh.dll` for Dolphin Proton.
//!
//! Faithful port of Wine's `dlls/pdh/pdh_main.c` with zero `ucrtbase`/`libm`
//! dependency, pure `pow10_f64`, and an atomic spinlock replacing
//! `CRITICAL_SECTION`.

#![no_std]
#![cfg_attr(not(test), no_main)]

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(test))]
#[path = "../../common/runtime.rs"]
mod runtime;

const ERROR_SUCCESS: i32 = 0;
const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
const WAIT_TIMEOUT: u32 = 258;
const INFINITE: u32 = 0xFFFF_FFFF;
const CP_ACP: u32 = 0;

const PDH_VERSION: u32 = 0x0503;
const PDH_MIN_SCALE: i32 = -7;
const PDH_MAX_SCALE: i32 = 7;
const PDH_MAX_COUNTER_NAME: usize = 1024;
const MAX_COMPUTERNAME_LENGTH: usize = 15;

const PDH_FMT_LONG: u32 = 0x0000_0100;
const PDH_FMT_DOUBLE: u32 = 0x0000_0200;
const PDH_FMT_LARGE: u32 = 0x0000_0400;
const PDH_FMT_1000: u32 = 0x0000_2000;

const PDH_CSTATUS_VALID_DATA: u32 = 0;
const PDH_CSTATUS_NO_MACHINE: i32 = 0x8000_07D0u32 as i32;
const PDH_MORE_DATA: i32 = 0x8000_07D2u32 as i32;
const PDH_NO_DATA: i32 = 0x8000_07D5u32 as i32;
const PDH_CSTATUS_NO_COUNTER: i32 = 0xC000_0BB9u32 as i32;
const PDH_MEMORY_ALLOCATION_FAILURE: i32 = 0xC000_0BBBu32 as i32;
const PDH_INVALID_HANDLE: i32 = 0xC000_0BBCu32 as i32;
const PDH_INVALID_ARGUMENT: i32 = 0xC000_0BBDu32 as i32;
const PDH_CSTATUS_BAD_COUNTERNAME: i32 = 0xC000_0BC0u32 as i32;
const PDH_INVALID_DATA: i32 = 0xC000_0BC6u32 as i32;
const PDH_NOT_IMPLEMENTED: i32 = 0xC000_0BD3u32 as i32;
const PDH_STRING_NOT_FOUND: i32 = 0xC000_0BD4u32 as i32;

const PDH_MAGIC_QUERY: u32 = 0x5044_4830; // 'PDH0'
const PDH_MAGIC_COUNTER: u32 = 0x5044_4831; // 'PDH1'

const TYPE_PROCESSOR_TIME: u32 = 0x2151_0500;
const TYPE_UPTIME: u32 = 0x3024_0500;

static PATH_PROCESSOR_TIME: [u16; 36] = [
    b'\\' as u16, b'P' as u16, b'r' as u16, b'o' as u16, b'c' as u16, b'e' as u16, b's' as u16,
    b's' as u16, b'o' as u16, b'r' as u16, b'(' as u16, b'_' as u16, b'T' as u16, b'o' as u16,
    b't' as u16, b'a' as u16, b'l' as u16, b')' as u16, b'\\' as u16, b'%' as u16, b' ' as u16,
    b'P' as u16, b'r' as u16, b'o' as u16, b'c' as u16, b'e' as u16, b's' as u16, b's' as u16,
    b'o' as u16, b'r' as u16, b' ' as u16, b'T' as u16, b'i' as u16, b'm' as u16, b'e' as u16,
    0,
];

static PATH_UPTIME: [u16; 23] = [
    b'\\' as u16, b'S' as u16, b'y' as u16, b's' as u16, b't' as u16, b'e' as u16, b'm' as u16,
    b'\\' as u16, b'S' as u16, b'y' as u16, b's' as u16, b't' as u16, b'e' as u16, b'm' as u16,
    b' ' as u16, b'U' as u16, b'p' as u16, b' ' as u16, b'T' as u16, b'i' as u16, b'm' as u16,
    b'e' as u16, 0,
];

#[repr(C)]
pub struct FileTime {
    pub low: u32,
    pub high: u32,
}

#[repr(C)]
struct SystemTime {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

#[repr(C)]
pub struct PdhFmtCounterValue {
    pub c_status: u32,
    pub value: i64,
}

#[repr(C)]
pub struct PdhRawCounter {
    pub c_status: u32,
    pub time_stamp: FileTime,
    pub first_value: i64,
    pub second_value: i64,
    pub multi_count: u32,
}

#[repr(C)]
pub struct PdhCounterInfo {
    pub dw_length: u32,
    pub dw_type: u32,
    pub c_version: u32,
    pub c_status: u32,
    pub l_scale: i32,
    pub l_default_scale: i32,
    pub dw_user_data: usize,
    pub dw_query_user_data: usize,
    pub sz_full_path: *mut c_void,
    pub sz_machine_name: *mut c_void,
    pub sz_object_name: *mut c_void,
    pub sz_instance_name: *mut c_void,
    pub sz_parent_instance: *mut c_void,
    pub dw_instance_index: u32,
    pub sz_counter_name: *mut c_void,
    pub sz_explain_text: *mut c_void,
    pub data_buffer: [u32; 1],
}

#[repr(C)]
pub struct PdhCounterPathElementsA {
    pub sz_machine_name: *mut u8,
    pub sz_object_name: *mut u8,
    pub sz_instance_name: *mut u8,
    pub sz_parent_instance: *mut u8,
    pub dw_instance_index: u32,
    pub sz_counter_name: *mut u8,
}

#[repr(C)]
pub struct PdhCounterPathElementsW {
    pub sz_machine_name: *mut u16,
    pub sz_object_name: *mut u16,
    pub sz_instance_name: *mut u16,
    pub sz_parent_instance: *mut u16,
    pub dw_instance_index: u32,
    pub sz_counter_name: *mut u16,
}

const _: () = {
    assert!(size_of::<PdhCounterInfo>() == 0x70);
    assert!(size_of::<PdhFmtCounterValue>() == 16);
    assert!(size_of::<PdhRawCounter>() == 40);
};

#[repr(C)]
struct Counter {
    magic: u32,
    next: *mut Counter,
    prev: *mut Counter,
    path: *mut u16,
    ctype: u32,
    status: u32,
    scale: i32,
    default_scale: i32,
    user: usize,
    query_user: usize,
    base: i64,
    stamp: FileTime,
    source_idx: usize,
    one: i64,
    two: i64,
}

#[repr(C)]
struct Query {
    magic: u32,
    user: usize,
    thread: *mut c_void,
    interval: u32,
    wait: *mut c_void,
    stop: *mut c_void,
    head: *mut Counter,
    tail: *mut Counter,
}

struct Source {
    index: u32,
    path: *const u16,
    ctype: u32,
    scale: i32,
    base: i64,
}

const SOURCE_COUNT: usize = 2;

unsafe fn get_source(idx: usize) -> Source {
    if idx == 0 {
        Source {
            index: 6,
            path: PATH_PROCESSOR_TIME.as_ptr(),
            ctype: TYPE_PROCESSOR_TIME,
            scale: -5,
            base: 10_000_000,
        }
    } else {
        Source {
            index: 674,
            path: PATH_UPTIME.as_ptr(),
            ctype: TYPE_UPTIME,
            scale: -3,
            base: 1000,
        }
    }
}

static PDH_LOCK: AtomicBool = AtomicBool::new(false);

struct LockGuard;

impl LockGuard {
    #[inline]
    fn acquire() -> Self {
        while PDH_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for LockGuard {
    #[inline]
    fn drop(&mut self) {
        PDH_LOCK.store(false, Ordering::Release);
    }
}

unsafe extern "system" {
    fn GetProcessHeap() -> *mut c_void;
    fn HeapAlloc(heap: *mut c_void, flags: u32, size: usize) -> *mut u8;
    fn HeapFree(heap: *mut c_void, flags: u32, mem: *mut c_void) -> i32;
    fn MultiByteToWideChar(
        codepage: u32,
        flags: u32,
        src: *const u8,
        cb_src: i32,
        dst: *mut u16,
        cch_dst: i32,
    ) -> i32;
    fn WideCharToMultiByte(
        codepage: u32,
        flags: u32,
        src: *const u16,
        cch_src: i32,
        dst: *mut u8,
        cb_dst: i32,
        default_char: *const u8,
        used_default: *mut i32,
    ) -> i32;
    fn GetTickCount64() -> u64;
    fn GetComputerNameW(buf: *mut u16, size: *mut u32) -> i32;
    fn GetLocalTime(st: *mut SystemTime);
    fn SystemTimeToFileTime(st: *const SystemTime, ft: *mut FileTime) -> i32;
    fn IsBadReadPtr(ptr: *const c_void, cb: usize) -> i32;
    fn CreateEventW(
        attr: *mut c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn SetEvent(h: *mut c_void) -> i32;
    fn CreateThread(
        attr: *mut c_void,
        stack_size: usize,
        start: extern "system" fn(*mut c_void) -> u32,
        param: *mut c_void,
        flags: u32,
        tid: *mut u32,
    ) -> *mut c_void;
    fn ExitThread(code: u32) -> !;
    fn WaitForSingleObject(h: *mut c_void, ms: u32) -> u32;
    fn CloseHandle(h: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

#[inline]
unsafe fn heap_alloc_zero(size: usize) -> *mut u8 {
    unsafe { HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size) }
}

#[inline]
unsafe fn heap_free(mem: *mut c_void) {
    if !mem.is_null() {
        unsafe {
            let _ = HeapFree(GetProcessHeap(), 0, mem);
        }
    }
}

#[inline]
fn pow10_f64(exp: i32) -> f64 {
    let mut r = 1.0f64;
    if exp > 0 {
        for _ in 0..exp {
            r *= 10.0;
        }
    } else if exp < 0 {
        for _ in 0..(-exp) {
            r /= 10.0;
        }
    }
    r
}

#[inline]
unsafe fn wcslen(s: *const u16) -> usize {
    let mut n = 0usize;
    unsafe {
        while ptr::read_volatile(s.add(n)) != 0 {
            n += 1;
        }
    }
    n
}

#[inline]
unsafe fn wcscmp(a: *const u16, b: *const u16) -> bool {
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

#[inline]
fn ascii_lower(c: u16) -> u16 {
    if c >= b'A' as u16 && c <= b'Z' as u16 {
        c + 32
    } else {
        c
    }
}

unsafe fn wcsnicmp_ascii(a: *const u16, b: *const u16, n: usize) -> bool {
    for i in 0..n {
        if ascii_lower(unsafe { *a.add(i) }) != ascii_lower(unsafe { *b.add(i) }) {
            return false;
        }
    }
    true
}

unsafe fn wcschr(s: *const u16, ch: u16) -> *const u16 {
    let mut p = s;
    loop {
        let c = unsafe { *p };
        if c == ch {
            return p;
        }
        if c == 0 {
            return ptr::null();
        }
        p = unsafe { p.add(1) };
    }
}

unsafe fn wcsrchr(s: *const u16, ch: u16) -> *const u16 {
    let mut last = ptr::null();
    let mut p = s;
    loop {
        let c = unsafe { *p };
        if c == ch {
            last = p;
        }
        if c == 0 {
            return last;
        }
        p = unsafe { p.add(1) };
    }
}

unsafe fn wcsdup(s: *const u16) -> *mut u16 {
    let len = unsafe { wcslen(s) } + 1;
    let dst = unsafe { heap_alloc_zero(len * 2) } as *mut u16;
    if !dst.is_null() {
        unsafe { ptr::copy_nonoverlapping(s, dst, len) };
    }
    dst
}

unsafe fn strdup_aw(src: *const u8) -> *mut u16 {
    if src.is_null() {
        return ptr::null_mut();
    }
    let len = unsafe { MultiByteToWideChar(CP_ACP, 0, src, -1, ptr::null_mut(), 0) };
    if len <= 0 {
        return ptr::null_mut();
    }
    let dst = unsafe { heap_alloc_zero((len as usize) * 2) } as *mut u16;
    if !dst.is_null() {
        unsafe {
            let _ = MultiByteToWideChar(CP_ACP, 0, src, -1, dst, len);
        }
    }
    dst
}

unsafe fn wcs_cat_bounded(dst: *mut u16, cap: usize, src: *const u16) {
    let mut dlen = unsafe { wcslen(dst) };
    let mut i = 0usize;
    while dlen + 1 < cap {
        let c = unsafe { *src.add(i) };
        if c == 0 {
            break;
        }
        unsafe { *dst.add(dlen) = c };
        dlen += 1;
        i += 1;
    }
    if dlen < cap {
        unsafe { *dst.add(dlen) = 0 };
    }
}

fn format_hash_u32(mut val: u32, out: &mut [u16; 12]) {
    let mut tmp = [0u16; 10];
    let tp = tmp.as_mut_ptr();
    let mut n = 0usize;
    unsafe {
        if val == 0 {
            *tp = b'0' as u16;
            n = 1;
        } else {
            while val > 0 && n < 10 {
                *tp.add(n) = b'0' as u16 + (val % 10) as u16;
                val /= 10;
                n += 1;
            }
        }
        let p = out.as_mut_ptr();
        *p = b'#' as u16;
        for i in 0..n {
            *p.add(1 + i) = *tp.add(n - 1 - i);
        }
        *p.add(1 + n) = 0;
    }
}

unsafe fn is_local_machine(name: *const u16, len: usize) -> bool {
    let mut buf = [0u16; MAX_COMPUTERNAME_LENGTH + 1];
    let mut buflen = buf.len() as u32;
    if unsafe { GetComputerNameW(buf.as_mut_ptr(), &mut buflen) } == 0 {
        return false;
    }
    len == buflen as usize && unsafe { wcsnicmp_ascii(name, buf.as_ptr(), buflen as usize) }
}

unsafe fn pdh_match_path(fullpath: *const u16, mut path: *const u16) -> bool {
    unsafe {
        if *path == b'\\' as u16 && *path.add(1) == b'\\' as u16 {
            let p = wcschr(path.add(2), b'\\' as u16);
            if !p.is_null() {
                let mlen = p.offset_from(path.add(2)) as usize;
                if is_local_machine(path.add(2), mlen) {
                    path = p;
                }
            }
        }
        let target = if !wcschr(path, b'\\' as u16).is_null() {
            fullpath
        } else {
            let slash = wcsrchr(fullpath, b'\\' as u16);
            if slash.is_null() { fullpath } else { slash.add(1) }
        };
        wcscmp(target, path)
    }
}

unsafe fn collect_counter(counter: &mut Counter) {
    if counter.source_idx == 0 {
        counter.two = 500_000;
    } else {
        counter.two = unsafe { GetTickCount64() } as i64;
    }
    counter.status = PDH_CSTATUS_VALID_DATA;
}

unsafe fn collect_query(query: &mut Query) {
    let mut item = query.head;
    while !item.is_null() {
        let c = unsafe { &mut *item };
        unsafe { collect_counter(c) };
        let mut st = SystemTime {
            year: 0,
            month: 0,
            day_of_week: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            milliseconds: 0,
        };
        unsafe {
            GetLocalTime(&mut st);
            let _ = SystemTimeToFileTime(&st, &mut c.stamp);
        }
        item = c.next;
    }
}

unsafe fn list_push_tail(query: &mut Query, counter: *mut Counter) {
    unsafe {
        (*counter).next = ptr::null_mut();
        (*counter).prev = query.tail;
        if !query.tail.is_null() {
            (*query.tail).next = counter;
        } else {
            query.head = counter;
        }
        query.tail = counter;
    }
}

unsafe fn list_remove(counter: *mut Counter) {
    unsafe {
        let prev = (*counter).prev;
        let next = (*counter).next;
        if !prev.is_null() {
            (*prev).next = next;
        }
        if !next.is_null() {
            (*next).prev = prev;
        }
        // Caller updates query head/tail only via PdhCloseQuery (which drains list directly)
        // or wait: track parent query pointer? We can safely store it right in Counter!
    }
}

unsafe fn format_value(counter: &Counter, format: u32, raw2: i64, value: *mut PdhFmtCounterValue) -> i32 {
    let factor = if counter.scale != 0 {
        counter.scale
    } else {
        counter.default_scale
    };
    let mult = if (format & PDH_FMT_1000) != 0 {
        1000.0
    } else {
        pow10_f64(factor)
    };
    unsafe {
        if (format & PDH_FMT_LONG) != 0 {
            let v = raw2 as i32;
            let out = if (format & PDH_FMT_1000) != 0 {
                v.wrapping_mul(1000)
            } else {
                (v as f64 * mult) as i32
            };
            (*value).value = out as i64;
        } else if (format & PDH_FMT_LARGE) != 0 {
            let out = if (format & PDH_FMT_1000) != 0 {
                raw2.wrapping_mul(1000)
            } else {
                (raw2 as f64 * mult) as i64
            };
            (*value).value = out;
        } else if (format & PDH_FMT_DOUBLE) != 0 {
            let f = f64::from_bits(raw2 as u64);
            (*value).value = (f * mult).to_bits() as i64;
        } else {
            return PDH_INVALID_ARGUMENT;
        }
    }
    ERROR_SUCCESS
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
extern "system" fn pdh_stub_not_impl() -> i32 {
    PDH_NOT_IMPLEMENTED
}

#[repr(C)]
struct CounterWithOwner {
    inner: Counter,
    owner: *mut Query,
}

/// # Safety
/// Pointer arguments must match PDH ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhOpenQueryW(
    source: *const u16,
    userdata: usize,
    handle: *mut *mut c_void,
) -> i32 {
    if handle.is_null() || !source.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    let q = unsafe { heap_alloc_zero(size_of::<Query>()) } as *mut Query;
    if q.is_null() {
        return PDH_MEMORY_ALLOCATION_FAILURE;
    }
    unsafe {
        (*q).magic = PDH_MAGIC_QUERY;
        (*q).user = userdata;
        *handle = q as *mut c_void;
    }
    ERROR_SUCCESS
}

/// # Safety
/// Pointer arguments must match PDH ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhOpenQueryA(
    source: *const u8,
    userdata: usize,
    handle: *mut *mut c_void,
) -> i32 {
    let source_w = if !source.is_null() {
        let s = unsafe { strdup_aw(source) };
        if s.is_null() {
            return PDH_MEMORY_ALLOCATION_FAILURE;
        }
        s
    } else {
        ptr::null_mut()
    };
    let ret = unsafe { PdhOpenQueryW(source_w, userdata, handle) };
    unsafe { heap_free(source_w as *mut c_void) };
    ret
}

/// # Safety
/// Pointer arguments must match PDH ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhAddCounterW(
    hquery: *mut c_void,
    path: *const u16,
    userdata: usize,
    hcounter: *mut *mut c_void,
) -> i32 {
    if path.is_null() || hcounter.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    let _g = LockGuard::acquire();
    let q = hquery as *mut Query;
    if q.is_null() || unsafe { (*q).magic } != PDH_MAGIC_QUERY {
        return PDH_INVALID_HANDLE;
    }
    unsafe { *hcounter = ptr::null_mut() };
    for i in 0..SOURCE_COUNT {
        let src = unsafe { get_source(i) };
        if unsafe { pdh_match_path(src.path, path) } {
            let co = unsafe { heap_alloc_zero(size_of::<CounterWithOwner>()) } as *mut CounterWithOwner;
            if co.is_null() {
                return PDH_MEMORY_ALLOCATION_FAILURE;
            }
            unsafe {
                let c = &mut (*co).inner;
                c.magic = PDH_MAGIC_COUNTER;
                c.path = wcsdup(src.path);
                c.ctype = src.ctype;
                c.default_scale = src.scale;
                c.base = src.base;
                c.query_user = (*q).user;
                c.user = userdata;
                c.source_idx = i;
                (*co).owner = q;
                list_push_tail(&mut *q, c as *mut Counter);
                *hcounter = co as *mut c_void;
            }
            return ERROR_SUCCESS;
        }
    }
    PDH_CSTATUS_NO_COUNTER
}

/// # Safety
/// Pointer arguments must match PDH ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhAddCounterA(
    hquery: *mut c_void,
    path: *const u8,
    userdata: usize,
    hcounter: *mut *mut c_void,
) -> i32 {
    if path.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    let path_w = unsafe { strdup_aw(path) };
    if path_w.is_null() {
        return PDH_MEMORY_ALLOCATION_FAILURE;
    }
    let ret = unsafe { PdhAddCounterW(hquery, path_w, userdata, hcounter) };
    unsafe { heap_free(path_w as *mut c_void) };
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhAddEnglishCounterA(
    query: *mut c_void,
    path: *const u8,
    userdata: usize,
    counter: *mut *mut c_void,
) -> i32 {
    if counter.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    if query.is_null() {
        return PDH_INVALID_HANDLE;
    }
    unsafe { PdhAddCounterA(query, path, userdata, counter) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhAddEnglishCounterW(
    query: *mut c_void,
    path: *const u16,
    userdata: usize,
    counter: *mut *mut c_void,
) -> i32 {
    if counter.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    if query.is_null() {
        return PDH_INVALID_HANDLE;
    }
    unsafe { PdhAddCounterW(query, path, userdata, counter) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhRemoveCounter(hcounter: *mut c_void) -> i32 {
    let _g = LockGuard::acquire();
    let co = hcounter as *mut CounterWithOwner;
    if co.is_null() || unsafe { (*co).inner.magic } != PDH_MAGIC_COUNTER {
        return PDH_INVALID_HANDLE;
    }
    unsafe {
        let q = (*co).owner;
        let c = &mut (*co).inner as *mut Counter;
        if !q.is_null() {
            if (*q).head == c {
                (*q).head = (*c).next;
            }
            if (*q).tail == c {
                (*q).tail = (*c).prev;
            }
        }
        list_remove(c);
        ptr::write_volatile(&mut (*c).magic, 0);
        heap_free((*c).path as *mut c_void);
        heap_free(co as *mut c_void);
    }
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhCloseQuery(hquery: *mut c_void) -> i32 {
    let q = hquery as *mut Query;
    let thread = {
        let _g = LockGuard::acquire();
        if unsafe { IsBadReadPtr(hquery, size_of::<Query>()) } != 0
            || unsafe { (*q).magic } != PDH_MAGIC_QUERY
        {
            return PDH_INVALID_HANDLE;
        }
        let t = unsafe { (*q).thread };
        if !t.is_null() {
            unsafe {
                let _ = SetEvent((*q).stop);
            }
        }
        t
    };

    if !thread.is_null() {
        unsafe {
            let _ = WaitForSingleObject(thread, INFINITE);
        }
    }

    let _g = LockGuard::acquire();
    if unsafe { (*q).magic } != PDH_MAGIC_QUERY {
        return ERROR_SUCCESS;
    }
    unsafe {
        if !thread.is_null() {
            let _ = CloseHandle((*q).stop);
            let _ = CloseHandle((*q).thread);
            (*q).thread = ptr::null_mut();
        }
        let mut item = (*q).head;
        while !item.is_null() {
            let next = (*item).next;
            ptr::write_volatile(&mut (*item).magic, 0);
            heap_free((*item).path as *mut c_void);
            heap_free(item as *mut c_void);
            item = next;
        }
        ptr::write_volatile(&mut (*q).magic, 0);
        heap_free(q as *mut c_void);
    }
    ERROR_SUCCESS
}

extern "system" fn collect_query_thread(arg: *mut c_void) -> u32 {
    let q = arg as *mut Query;
    let (interval, stop) = unsafe { ((*q).interval, (*q).stop) };
    loop {
        if unsafe { WaitForSingleObject(stop, interval) } != WAIT_TIMEOUT {
            unsafe { ExitThread(0) };
        }
        let _g = LockGuard::acquire();
        if unsafe { (*q).magic } != PDH_MAGIC_QUERY {
            unsafe { ExitThread(PDH_INVALID_HANDLE as u32) };
        }
        unsafe {
            collect_query(&mut *q);
            if SetEvent((*q).wait) == 0 {
                ExitThread(0);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhCollectQueryData(hquery: *mut c_void) -> i32 {
    let _g = LockGuard::acquire();
    let q = hquery as *mut Query;
    if q.is_null() || unsafe { (*q).magic } != PDH_MAGIC_QUERY {
        return PDH_INVALID_HANDLE;
    }
    if unsafe { (*q).head.is_null() } {
        return PDH_NO_DATA;
    }
    unsafe { collect_query(&mut *q) };
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhCollectQueryDataEx(
    hquery: *mut c_void,
    interval: u32,
    event: *mut c_void,
) -> i32 {
    let q = hquery as *mut Query;
    let old_thread = {
        let _g = LockGuard::acquire();
        if q.is_null() || unsafe { (*q).magic } != PDH_MAGIC_QUERY {
            return PDH_INVALID_HANDLE;
        }
        if unsafe { (*q).head.is_null() } {
            return PDH_NO_DATA;
        }
        let t = unsafe { (*q).thread };
        if !t.is_null() {
            unsafe {
                let _ = SetEvent((*q).stop);
            }
        }
        t
    };
    if !old_thread.is_null() {
        unsafe {
            let _ = WaitForSingleObject(old_thread, INFINITE);
        }
    }
    let _g = LockGuard::acquire();
    if unsafe { (*q).magic } != PDH_MAGIC_QUERY {
        return PDH_INVALID_HANDLE;
    }
    unsafe {
        if !old_thread.is_null() {
            let _ = CloseHandle((*q).thread);
            (*q).thread = ptr::null_mut();
        } else {
            (*q).stop = CreateEventW(ptr::null_mut(), 0, 0, ptr::null());
            if (*q).stop.is_null() {
                return GetLastError() as i32;
            }
        }
        (*q).wait = event;
        (*q).interval = interval.saturating_mul(1000);
        (*q).thread = CreateThread(
            ptr::null_mut(),
            0,
            collect_query_thread,
            q as *mut c_void,
            0,
            ptr::null_mut(),
        );
        if (*q).thread.is_null() {
            let err = GetLastError() as i32;
            let _ = CloseHandle((*q).stop);
            (*q).stop = ptr::null_mut();
            return err;
        }
    }
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhCollectQueryDataWithTime(
    hquery: *mut c_void,
    timestamp: *mut i64,
) -> i32 {
    if timestamp.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    let _g = LockGuard::acquire();
    let q = hquery as *mut Query;
    if q.is_null() || unsafe { (*q).magic } != PDH_MAGIC_QUERY {
        return PDH_INVALID_HANDLE;
    }
    if unsafe { (*q).head.is_null() } {
        return PDH_NO_DATA;
    }
    unsafe {
        collect_query(&mut *q);
        let c = &*(*q).head;
        *timestamp = ((c.stamp.high as i64) << 32) | (c.stamp.low as i64);
    }
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhCalculateCounterFromRawValue(
    hcounter: *mut c_void,
    format: u32,
    _raw1: *const PdhRawCounter,
    raw2: *const PdhRawCounter,
    value: *mut PdhFmtCounterValue,
) -> i32 {
    if value.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    let _g = LockGuard::acquire();
    let c = hcounter as *const Counter;
    if c.is_null() || unsafe { (*c).magic } != PDH_MAGIC_COUNTER {
        return PDH_INVALID_HANDLE;
    }
    unsafe { format_value(&*c, format, (*raw2).second_value, value) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhGetCounterInfoA(
    hcounter: *mut c_void,
    _text: u8,
    size: *mut u32,
    info: *mut PdhCounterInfo,
) -> i32 {
    let _g = LockGuard::acquire();
    let c = hcounter as *const Counter;
    if c.is_null() || unsafe { (*c).magic } != PDH_MAGIC_COUNTER {
        return PDH_INVALID_HANDLE;
    }
    if size.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    unsafe {
        if *size < size_of::<PdhCounterInfo>() as u32 {
            *size = size_of::<PdhCounterInfo>() as u32;
            return PDH_MORE_DATA;
        }
        ptr::write_bytes(info, 0, 1);
        (*info).dw_type = (*c).ctype;
        (*info).c_status = (*c).status;
        (*info).l_scale = (*c).scale;
        (*info).l_default_scale = (*c).default_scale;
        (*info).dw_user_data = (*c).user;
        (*info).dw_query_user_data = (*c).query_user;
        *size = size_of::<PdhCounterInfo>() as u32;
    }
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhGetCounterInfoW(
    hcounter: *mut c_void,
    text: u8,
    size: *mut u32,
    info: *mut PdhCounterInfo,
) -> i32 {
    unsafe { PdhGetCounterInfoA(hcounter, text, size, info) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhGetCounterTimeBase(hcounter: *mut c_void, base: *mut i64) -> i32 {
    if base.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    let _g = LockGuard::acquire();
    let c = hcounter as *const Counter;
    if c.is_null() || unsafe { (*c).magic } != PDH_MAGIC_COUNTER {
        return PDH_INVALID_HANDLE;
    }
    unsafe { *base = (*c).base };
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhGetDllVersion(version: *mut u32) -> i32 {
    if version.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    unsafe { *version = PDH_VERSION };
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhGetFormattedCounterValue(
    hcounter: *mut c_void,
    format: u32,
    ctype: *mut u32,
    value: *mut PdhFmtCounterValue,
) -> i32 {
    if value.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    let _g = LockGuard::acquire();
    let c = hcounter as *const Counter;
    if c.is_null() || unsafe { (*c).magic } != PDH_MAGIC_COUNTER {
        return PDH_INVALID_HANDLE;
    }
    if unsafe { (*c).status } != 0 {
        return PDH_INVALID_DATA;
    }
    let ret = unsafe { format_value(&*c, format, (*c).two, value) };
    if ret == ERROR_SUCCESS {
        unsafe {
            (*value).c_status = 0;
            if !ctype.is_null() {
                *ctype = (*c).ctype;
            }
        }
    }
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhGetRawCounterValue(
    hcounter: *mut c_void,
    ctype: *mut u32,
    value: *mut PdhRawCounter,
) -> i32 {
    if value.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    let _g = LockGuard::acquire();
    let c = hcounter as *const Counter;
    if c.is_null() || unsafe { (*c).magic } != PDH_MAGIC_COUNTER {
        return PDH_INVALID_HANDLE;
    }
    unsafe {
        (*value).c_status = (*c).status;
        (*value).time_stamp.low = (*c).stamp.low;
        (*value).time_stamp.high = (*c).stamp.high;
        (*value).first_value = (*c).one;
        (*value).second_value = (*c).two;
        (*value).multi_count = 1;
        if !ctype.is_null() {
            *ctype = (*c).ctype;
        }
    }
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhGetFormattedCounterArrayA(
    _hcounter: *mut c_void,
    _format: u32,
    size: *mut u32,
    count: *mut u32,
    _buf: *mut c_void,
) -> i32 {
    unsafe {
        if !size.is_null() {
            *size = 0;
        }
        if !count.is_null() {
            *count = 0;
        }
    }
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhGetFormattedCounterArrayW(
    hcounter: *mut c_void,
    format: u32,
    size: *mut u32,
    count: *mut u32,
    buf: *mut c_void,
) -> i32 {
    unsafe { PdhGetFormattedCounterArrayA(hcounter, format, size, count, buf) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhSetCounterScaleFactor(hcounter: *mut c_void, factor: i32) -> i32 {
    let _g = LockGuard::acquire();
    let c = hcounter as *mut Counter;
    if c.is_null() || unsafe { (*c).magic } != PDH_MAGIC_COUNTER {
        return PDH_INVALID_HANDLE;
    }
    if !(PDH_MIN_SCALE..=PDH_MAX_SCALE).contains(&factor) {
        return PDH_INVALID_ARGUMENT;
    }
    unsafe { (*c).scale = factor };
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhLookupPerfIndexByNameW(
    machine: *const u16,
    name: *const u16,
    index: *mut u32,
) -> i32 {
    if name.is_null() || index.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    if !machine.is_null() {
        return PDH_CSTATUS_NO_MACHINE;
    }
    for i in 0..SOURCE_COUNT {
        let src = unsafe { get_source(i) };
        if unsafe { pdh_match_path(src.path, name) } {
            unsafe { *index = src.index };
            return ERROR_SUCCESS;
        }
    }
    PDH_STRING_NOT_FOUND
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhLookupPerfIndexByNameA(
    machine: *const u8,
    name: *const u8,
    index: *mut u32,
) -> i32 {
    if name.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    let machine_w = if !machine.is_null() {
        let m = unsafe { strdup_aw(machine) };
        if m.is_null() {
            return PDH_MEMORY_ALLOCATION_FAILURE;
        }
        m
    } else {
        ptr::null_mut()
    };
    let name_w = unsafe { strdup_aw(name) };
    if name_w.is_null() {
        unsafe { heap_free(machine_w as *mut c_void) };
        return PDH_MEMORY_ALLOCATION_FAILURE;
    }
    let ret = unsafe { PdhLookupPerfIndexByNameW(machine_w, name_w, index) };
    unsafe {
        heap_free(name_w as *mut c_void);
        heap_free(machine_w as *mut c_void);
    }
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhLookupPerfNameByIndexW(
    machine: *const u16,
    index: u32,
    buffer: *mut u16,
    size: *mut u32,
) -> i32 {
    if !machine.is_null() {
        return PDH_CSTATUS_NO_MACHINE;
    }
    if buffer.is_null() || size.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    if index == 0 {
        return ERROR_SUCCESS;
    }
    for i in 0..SOURCE_COUNT {
        let src = unsafe { get_source(i) };
        if src.index == index {
            let p = unsafe { wcsrchr(src.path, b'\\' as u16).add(1) };
            let req = (unsafe { wcslen(p) } + 1) as u32;
            let ret = if unsafe { *size } < req {
                PDH_MORE_DATA
            } else {
                unsafe { ptr::copy_nonoverlapping(p, buffer, req as usize) };
                ERROR_SUCCESS
            };
            unsafe { *size = req };
            return ret;
        }
    }
    PDH_INVALID_ARGUMENT
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhLookupPerfNameByIndexA(
    machine: *const u8,
    index: u32,
    buffer: *mut u8,
    size: *mut u32,
) -> i32 {
    if buffer.is_null() || size.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    let machine_w = if !machine.is_null() {
        let m = unsafe { strdup_aw(machine) };
        if m.is_null() {
            return PDH_MEMORY_ALLOCATION_FAILURE;
        }
        m
    } else {
        ptr::null_mut()
    };
    let mut buf_w = [0u16; PDH_MAX_COUNTER_NAME];
    let mut size_w = buf_w.len() as u32;
    let mut ret = unsafe { PdhLookupPerfNameByIndexW(machine_w, index, buf_w.as_mut_ptr(), &mut size_w) };
    if ret == ERROR_SUCCESS {
        let req = unsafe {
            WideCharToMultiByte(
                CP_ACP,
                0,
                buf_w.as_ptr(),
                -1,
                ptr::null_mut(),
                0,
                ptr::null(),
                ptr::null_mut(),
            )
        };
        if (unsafe { *size } as i32) < req {
            ret = PDH_MORE_DATA;
        } else {
            unsafe {
                let _ = WideCharToMultiByte(
                    CP_ACP,
                    0,
                    buf_w.as_ptr(),
                    -1,
                    buffer,
                    req,
                    ptr::null(),
                    ptr::null_mut(),
                );
            }
        }
        unsafe { *size = req.max(0) as u32 };
    }
    unsafe { heap_free(machine_w as *mut c_void) };
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhValidatePathW(path: *const u16) -> i32 {
    if path.is_null() || unsafe { *path } == 0 {
        return PDH_INVALID_ARGUMENT;
    }
    if unsafe { *path } != b'\\' as u16 || unsafe { wcschr(path.add(1), b'\\' as u16) }.is_null() {
        return PDH_CSTATUS_BAD_COUNTERNAME;
    }
    for i in 0..SOURCE_COUNT {
        let src = unsafe { get_source(i) };
        if unsafe { pdh_match_path(src.path, path) } {
            return ERROR_SUCCESS;
        }
    }
    PDH_CSTATUS_NO_COUNTER
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhValidatePathA(path: *const u8) -> i32 {
    if path.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    let path_w = unsafe { strdup_aw(path) };
    if path_w.is_null() {
        return PDH_MEMORY_ALLOCATION_FAILURE;
    }
    let ret = unsafe { PdhValidatePathW(path_w) };
    unsafe { heap_free(path_w as *mut c_void) };
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhValidatePathExA(source: *mut c_void, path: *const u8) -> i32 {
    if !source.is_null() {
        return ERROR_SUCCESS;
    }
    unsafe { PdhValidatePathA(path) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhValidatePathExW(source: *mut c_void, path: *const u16) -> i32 {
    if !source.is_null() {
        return ERROR_SUCCESS;
    }
    unsafe { PdhValidatePathW(path) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhMakeCounterPathW(
    e: *const PdhCounterPathElementsW,
    buffer: *mut u16,
    buflen: *mut u32,
    _flags: u32,
) -> i32 {
    if e.is_null() || buflen.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    let el = unsafe { &*e };
    if el.sz_counter_name.is_null() || el.sz_object_name.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    let mut path = [0u16; PDH_MAX_COUNTER_NAME];
    let p = path.as_mut_ptr();
    let dslash = [b'\\' as u16, b'\\' as u16, 0];
    let slash = [b'\\' as u16, 0];
    let lparen = [b'(' as u16, 0];
    let rparen = [b')' as u16, 0];
    let fslash = [b'/' as u16, 0];
    unsafe {
        if !el.sz_machine_name.is_null() {
            wcs_cat_bounded(p, PDH_MAX_COUNTER_NAME, dslash.as_ptr());
            wcs_cat_bounded(p, PDH_MAX_COUNTER_NAME, el.sz_machine_name);
        }
        wcs_cat_bounded(p, PDH_MAX_COUNTER_NAME, slash.as_ptr());
        wcs_cat_bounded(p, PDH_MAX_COUNTER_NAME, el.sz_object_name);
        if !el.sz_instance_name.is_null() {
            wcs_cat_bounded(p, PDH_MAX_COUNTER_NAME, lparen.as_ptr());
            if !el.sz_parent_instance.is_null() {
                wcs_cat_bounded(p, PDH_MAX_COUNTER_NAME, el.sz_parent_instance);
                wcs_cat_bounded(p, PDH_MAX_COUNTER_NAME, fslash.as_ptr());
            }
            wcs_cat_bounded(p, PDH_MAX_COUNTER_NAME, el.sz_instance_name);
            let mut inst = [0u16; 12];
            format_hash_u32(el.dw_instance_index, &mut inst);
            wcs_cat_bounded(p, PDH_MAX_COUNTER_NAME, inst.as_ptr());
            wcs_cat_bounded(p, PDH_MAX_COUNTER_NAME, rparen.as_ptr());
        }
        wcs_cat_bounded(p, PDH_MAX_COUNTER_NAME, slash.as_ptr());
        wcs_cat_bounded(p, PDH_MAX_COUNTER_NAME, el.sz_counter_name);

        let len = (wcslen(p) + 1) as u32;
        let ret = if *buflen >= len && !buffer.is_null() {
            ptr::copy_nonoverlapping(p, buffer, len as usize);
            ERROR_SUCCESS
        } else {
            PDH_MORE_DATA
        };
        *buflen = len;
        ret
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhMakeCounterPathA(
    e: *const PdhCounterPathElementsA,
    buffer: *mut u8,
    buflen: *mut u32,
    flags: u32,
) -> i32 {
    if e.is_null() || buflen.is_null() {
        return PDH_INVALID_ARGUMENT;
    }
    let el = unsafe { &*e };
    let mut ew = PdhCounterPathElementsW {
        sz_machine_name: ptr::null_mut(),
        sz_object_name: ptr::null_mut(),
        sz_instance_name: ptr::null_mut(),
        sz_parent_instance: ptr::null_mut(),
        dw_instance_index: el.dw_instance_index,
        sz_counter_name: ptr::null_mut(),
    };
    let mut ret = PDH_MEMORY_ALLOCATION_FAILURE;
    unsafe {
        if !el.sz_machine_name.is_null() {
            ew.sz_machine_name = strdup_aw(el.sz_machine_name);
            if ew.sz_machine_name.is_null() {
                return ret;
            }
        }
        if !el.sz_object_name.is_null() {
            ew.sz_object_name = strdup_aw(el.sz_object_name);
            if ew.sz_object_name.is_null() {
                heap_free(ew.sz_machine_name as *mut c_void);
                return ret;
            }
        }
        if !el.sz_instance_name.is_null() {
            ew.sz_instance_name = strdup_aw(el.sz_instance_name);
            if ew.sz_instance_name.is_null() {
                heap_free(ew.sz_machine_name as *mut c_void);
                heap_free(ew.sz_object_name as *mut c_void);
                return ret;
            }
        }
        if !el.sz_parent_instance.is_null() {
            ew.sz_parent_instance = strdup_aw(el.sz_parent_instance);
            if ew.sz_parent_instance.is_null() {
                heap_free(ew.sz_machine_name as *mut c_void);
                heap_free(ew.sz_object_name as *mut c_void);
                heap_free(ew.sz_instance_name as *mut c_void);
                return ret;
            }
        }
        if !el.sz_counter_name.is_null() {
            ew.sz_counter_name = strdup_aw(el.sz_counter_name);
            if ew.sz_counter_name.is_null() {
                heap_free(ew.sz_machine_name as *mut c_void);
                heap_free(ew.sz_object_name as *mut c_void);
                heap_free(ew.sz_instance_name as *mut c_void);
                heap_free(ew.sz_parent_instance as *mut c_void);
                return ret;
            }
        }

        let mut buflen_w: u32 = 0;
        ret = PdhMakeCounterPathW(&ew, ptr::null_mut(), &mut buflen_w, flags);
        if ret == PDH_MORE_DATA {
            let buf_w = heap_alloc_zero((buflen_w as usize) * 2) as *mut u16;
            if buf_w.is_null() {
                ret = PDH_MEMORY_ALLOCATION_FAILURE;
            } else {
                ret = PdhMakeCounterPathW(&ew, buf_w, &mut buflen_w, flags);
                if ret == ERROR_SUCCESS {
                    let len = WideCharToMultiByte(
                        CP_ACP,
                        0,
                        buf_w,
                        -1,
                        ptr::null_mut(),
                        0,
                        ptr::null(),
                        ptr::null_mut(),
                    );
                    if (*buflen as i32) >= len && !buffer.is_null() {
                        let _ = WideCharToMultiByte(
                            CP_ACP,
                            0,
                            buf_w,
                            -1,
                            buffer,
                            *buflen as i32,
                            ptr::null(),
                            ptr::null_mut(),
                        );
                    } else {
                        ret = PDH_MORE_DATA;
                    }
                    *buflen = len.max(0) as u32;
                }
                heap_free(buf_w as *mut c_void);
            }
        }

        heap_free(ew.sz_machine_name as *mut c_void);
        heap_free(ew.sz_object_name as *mut c_void);
        heap_free(ew.sz_instance_name as *mut c_void);
        heap_free(ew.sz_parent_instance as *mut c_void);
        heap_free(ew.sz_counter_name as *mut c_void);
    }
    ret
}

#[unsafe(no_mangle)]
pub extern "system" fn PdhVbAddCounter(
    _query: *mut c_void,
    path: *const u8,
    _counter: *mut *mut c_void,
) -> i32 {
    if path.is_null() {
        PDH_INVALID_ARGUMENT
    } else {
        PDH_NOT_IMPLEMENTED
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PdhVbGetDoubleCounterValue(
    handle: *mut c_void,
    counter_status: *mut i32,
) -> f64 {
    let mut val = PdhFmtCounterValue {
        c_status: 0,
        value: 0,
    };
    let st = unsafe { PdhGetFormattedCounterValue(handle, PDH_FMT_DOUBLE, ptr::null_mut(), &mut val) };
    if !counter_status.is_null() {
        unsafe { *counter_status = st };
    }
    f64::from_bits(val.value as u64)
}

#[unsafe(no_mangle)]
pub extern "system" fn PdhSetDefaultRealTimeDataSource(_source: u32) -> i32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn PdhBindInputDataSourceA(_s: *mut c_void, _f: *const u8) -> i32 {
    PDH_NOT_IMPLEMENTED
}
#[unsafe(no_mangle)]
pub extern "system" fn PdhBindInputDataSourceW(_s: *mut c_void, _f: *const u16) -> i32 {
    PDH_NOT_IMPLEMENTED
}
#[unsafe(no_mangle)]
pub extern "system" fn PdhConnectMachineA(_n: *const u8) -> i32 {
    PDH_NOT_IMPLEMENTED
}
#[unsafe(no_mangle)]
pub extern "system" fn PdhEnumObjectItemsA(
    _a: *const u8, _b: *const u8, _c: *const u8, _d: *mut u8, _e: *mut u32,
    _f: *mut u8, _g: *mut u32, _h: u32, _i: u32,
) -> i32 {
    PDH_NOT_IMPLEMENTED
}
#[unsafe(no_mangle)]
pub extern "system" fn PdhEnumObjectItemsW(
    _a: *const u16, _b: *const u16, _c: *const u16, _d: *mut u16, _e: *mut u32,
    _f: *mut u16, _g: *mut u32, _h: u32, _i: u32,
) -> i32 {
    PDH_NOT_IMPLEMENTED
}
#[unsafe(no_mangle)]
pub extern "system" fn PdhEnumObjectsA(
    _a: *const u8, _b: *const u8, _c: *mut u8, _d: *mut u32, _e: u32, _f: i32,
) -> i32 {
    PDH_NOT_IMPLEMENTED
}
#[unsafe(no_mangle)]
pub extern "system" fn PdhEnumObjectsW(
    _a: *const u16, _b: *const u16, _c: *mut u16, _d: *mut u32, _e: u32, _f: i32,
) -> i32 {
    PDH_NOT_IMPLEMENTED
}
#[unsafe(no_mangle)]
pub extern "system" fn PdhExpandCounterPathA(_a: *const u8, _b: *mut u8, _c: *mut u32) -> i32 {
    PDH_NOT_IMPLEMENTED
}
#[unsafe(no_mangle)]
pub extern "system" fn PdhExpandCounterPathW(_a: *const u16, _b: *mut u16, _c: *mut u32) -> i32 {
    PDH_NOT_IMPLEMENTED
}
#[unsafe(no_mangle)]
pub extern "system" fn PdhExpandWildCardPathA(
    _a: *const u8, _b: *const u8, _c: *mut u8, _d: *mut u32, _e: u32,
) -> i32 {
    PDH_NOT_IMPLEMENTED
}
#[unsafe(no_mangle)]
pub extern "system" fn PdhExpandWildCardPathW(
    _a: *const u16, _b: *const u16, _c: *mut u16, _d: *mut u32, _e: u32,
) -> i32 {
    PDH_NOT_IMPLEMENTED
}
#[unsafe(no_mangle)]
pub extern "system" fn PdhGetLogFileTypeA(_a: *const u8, _b: *mut u32) -> i32 {
    PDH_NOT_IMPLEMENTED
}
#[unsafe(no_mangle)]
pub extern "system" fn PdhGetLogFileTypeW(_a: *const u16, _b: *mut u32) -> i32 {
    PDH_NOT_IMPLEMENTED
}
#[unsafe(no_mangle)]
pub extern "system" fn PdhGetRawCounterArrayA(
    _a: *mut c_void, _b: *mut u32, _c: *mut u32, _d: *mut c_void,
) -> i32 {
    PDH_NOT_IMPLEMENTED
}
#[unsafe(no_mangle)]
pub extern "system" fn PdhGetRawCounterArrayW(
    _a: *mut c_void, _b: *mut u32, _c: *mut u32, _d: *mut c_void,
) -> i32 {
    PDH_NOT_IMPLEMENTED
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow10_and_format_hash_vectors() {
        assert_eq!(pow10_f64(0), 1.0);
        assert_eq!(pow10_f64(3), 1000.0);
        assert!((pow10_f64(-3) - 0.001).abs() < 1e-12);
        assert!((pow10_f64(-5) - 1e-5).abs() < 1e-14);

        let mut buf = [0u16; 12];
        format_hash_u32(0, &mut buf);
        assert_eq!(&buf[..3], &[b'#' as u16, b'0' as u16, 0]);
        format_hash_u32(42, &mut buf);
        assert_eq!(&buf[..4], &[b'#' as u16, b'4' as u16, b'2' as u16, 0]);
    }
}
