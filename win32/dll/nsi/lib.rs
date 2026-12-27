//! `#![no_std]` Wine-builtin `nsi.dll` for Dolphin Proton.
//!
//! Faithful port of Wine's `dlls/nsi/nsi.c` communicating with `\\.\Nsi` via
//! `DeviceIoControl`, adding a 512-byte stack buffer fast-path to avoid heap
//! allocation on common small parameter queries (zero `ucrtbase`).

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

#[path = "../../common/runtime.rs"]
mod runtime;

const DLL_PROCESS_ATTACH: u32 = 1;
const DLL_PROCESS_DETACH: u32 = 0;

const INVALID_HANDLE_VALUE: isize = -1;
const FILE_SHARE_READ: u32 = 0x1;
const FILE_SHARE_WRITE: u32 = 0x2;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;

const ERROR_SUCCESS: u32 = 0;
const ERROR_OUTOFMEMORY: u32 = 14;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_IO_PENDING: u32 = 997;
const ERROR_NOT_FOUND: u32 = 1168;

const IOCTL_NSIPROXY_WINE_ENUMERATE_ALL: u32 = 0x0012_1000;
const IOCTL_NSIPROXY_WINE_GET_ALL_PARAMETERS: u32 = 0x0012_1004;
const IOCTL_NSIPROXY_WINE_GET_PARAMETER: u32 = 0x0012_1008;
const IOCTL_NSIPROXY_WINE_CHANGE_NOTIFICATION: u32 = 0x0012_1010;

const STACK_BUF_SIZE: usize = 512;

// UTF-16 "\\\\.\\Nsi\0"
static NSI_PATH: [u16; 8] = [
    b'\\' as u16,
    b'\\' as u16,
    b'.' as u16,
    b'\\' as u16,
    b'N' as u16,
    b's' as u16,
    b'i' as u16,
    0,
];

#[repr(C)]
#[derive(Clone, Copy)]
struct NpiModuleId {
    length: u16,
    _pad: u16,
    module_type: u32,
    guid: [u8; 16],
}

#[repr(C)]
struct NsiproxyEnumerateAll {
    module: NpiModuleId,
    first_arg: u32,
    second_arg: u32,
    table: u32,
    key_size: u32,
    rw_size: u32,
    dynamic_size: u32,
    static_size: u32,
    count: u32,
}

#[repr(C)]
struct NsiproxyGetAllParametersHdr {
    module: NpiModuleId,
    first_arg: u32,
    table: u32,
    key_size: u32,
    rw_size: u32,
    dynamic_size: u32,
    static_size: u32,
}

#[repr(C)]
struct NsiproxyGetParameterHdr {
    module: NpiModuleId,
    first_arg: u32,
    table: u32,
    key_size: u32,
    param_type: u32,
    data_offset: u32,
}

#[repr(C)]
struct NsiproxyRequestNotification {
    module: NpiModuleId,
    table: u32,
    _pad: [u8; 20], // match Wine nsi.c `in_size = sizeof(struct nsiproxy_get_parameter)` (48B)
}

#[repr(C)]
struct NsiEnumerateAllEx {
    unknown: [*mut c_void; 2],
    module: *const NpiModuleId,
    table: usize,
    first_arg: u32,
    second_arg: u32,
    key_data: *mut u8,
    key_size: u32,
    rw_data: *mut u8,
    rw_size: u32,
    dynamic_data: *mut u8,
    dynamic_size: u32,
    static_data: *mut u8,
    static_size: u32,
    count: usize,
}

#[repr(C)]
struct NsiGetAllParametersEx {
    unknown: [*mut c_void; 2],
    module: *const NpiModuleId,
    table: usize,
    first_arg: u32,
    unknown2: u32,
    key: *const u8,
    key_size: u32,
    rw_data: *mut u8,
    rw_size: u32,
    dynamic_data: *mut u8,
    dynamic_size: u32,
    static_data: *mut u8,
    static_size: u32,
}

#[repr(C)]
struct NsiGetParameterEx {
    unknown: [*mut c_void; 2],
    module: *const NpiModuleId,
    table: usize,
    first_arg: u32,
    unknown2: u32,
    key: *const u8,
    key_size: u32,
    param_type: usize,
    data: *mut u8,
    data_size: u32,
    data_offset: u32,
}

#[repr(C)]
struct NsiRequestChangeNotificationEx {
    unk: u32,
    module: *const NpiModuleId,
    table: usize,
    ovr: *mut Overlapped,
    handle: *mut *mut c_void,
}

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: *mut c_void,
}

const _: () = {
    assert!(size_of::<NpiModuleId>() == 24);
    assert!(size_of::<NsiproxyEnumerateAll>() == 56);
    assert!(size_of::<NsiproxyGetAllParametersHdr>() == 48);
    assert!(size_of::<NsiproxyGetParameterHdr>() == 44);
    assert!(size_of::<NsiproxyRequestNotification>() == 48);
};

static NSI_DEVICE: AtomicPtr<c_void> = AtomicPtr::new(INVALID_HANDLE_VALUE as *mut c_void);
static NSI_DEVICE_ASYNC: AtomicPtr<c_void> = AtomicPtr::new(INVALID_HANDLE_VALUE as *mut c_void);

unsafe extern "system" {
    fn DisableThreadLibraryCalls(hinst: *mut c_void) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sec: *const c_void,
        disp: u32,
        flags: u32,
        tmpl: *mut c_void,
    ) -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn DeviceIoControl(
        device: *mut c_void,
        ioctl: u32,
        in_buf: *const c_void,
        in_size: u32,
        out_buf: *mut c_void,
        out_size: u32,
        bytes_returned: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn CancelIoEx(file: *mut c_void, overlapped: *mut Overlapped) -> i32;
    fn CreateEventW(
        attrs: *const c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn GetOverlappedResult(
        file: *mut c_void,
        overlapped: *mut Overlapped,
        bytes: *mut u32,
        wait: i32,
    ) -> i32;
    fn GetProcessHeap() -> *mut c_void;
    fn HeapAlloc(heap: *mut c_void, flags: u32, size: usize) -> *mut u8;
    fn HeapFree(heap: *mut c_void, flags: u32, mem: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

#[inline]
fn get_nsi_device(async_mode: bool) -> *mut c_void {
    let invalid = INVALID_HANDLE_VALUE as *mut c_void;
    let slot = if async_mode {
        &NSI_DEVICE_ASYNC
    } else {
        &NSI_DEVICE
    };
    let cur = slot.load(Ordering::Acquire);
    if cur != invalid {
        return cur;
    }
    let flags = if async_mode { FILE_FLAG_OVERLAPPED } else { 0 };
    let dev = unsafe {
        CreateFileW(
            NSI_PATH.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    if dev != invalid {
        match slot.compare_exchange(invalid, dev, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => dev,
            Err(existing) => {
                unsafe { CloseHandle(dev) };
                existing
            }
        }
    } else {
        invalid
    }
}

#[inline]
unsafe fn heap_alloc(size: usize) -> *mut u8 {
    unsafe { HeapAlloc(GetProcessHeap(), 0, size) }
}

#[inline]
unsafe fn heap_free(ptr_val: *mut c_void) {
    if !ptr_val.is_null() {
        unsafe {
            let _ = HeapFree(GetProcessHeap(), 0, ptr_val);
        }
    }
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    hinst: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    let invalid = INVALID_HANDLE_VALUE as *mut c_void;
    match reason {
        DLL_PROCESS_ATTACH => unsafe {
            let _ = DisableThreadLibraryCalls(hinst);
        },
        DLL_PROCESS_DETACH => {
            let d = NSI_DEVICE.swap(invalid, Ordering::AcqRel);
            if d != invalid {
                unsafe { CloseHandle(d) };
            }
            let da = NSI_DEVICE_ASYNC.swap(invalid, Ordering::AcqRel);
            if da != invalid {
                unsafe { CloseHandle(da) };
            }
        }
        _ => {}
    }
    1
}

#[unsafe(no_mangle)]
extern "system" fn nsi_stub_unimpl() -> u32 {
    ERROR_CALL_NOT_IMPLEMENTED
}

/// # Safety
/// Caller must provide valid table output pointers matching `NsiFreeTable`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn NsiAllocateAndGetTable(
    unk: u32,
    module: *const NpiModuleId,
    table: u32,
    key_data: *mut *mut u8,
    key_size: u32,
    rw_data: *mut *mut u8,
    rw_size: u32,
    dynamic_data: *mut *mut u8,
    dynamic_size: u32,
    static_data: *mut *mut u8,
    static_size: u32,
    count: *mut u32,
    _unk2: u32,
) -> u32 {
    let sizes = [key_size, rw_size, dynamic_size, static_size];
    let mut num: u32 = 64;
    let mut data: [*mut u8; 4] = [ptr::null_mut(); 4];
    let mut err: u32 = ERROR_OUTOFMEMORY;

    for _attempt in 0..5 {
        let mut oom = false;
        for i in 0..4 {
            if sizes[i] != 0 {
                let bytes = (sizes[i] as usize).saturating_mul(num as usize);
                data[i] = unsafe { heap_alloc(bytes) };
                if data[i].is_null() {
                    oom = true;
                    break;
                }
            }
        }
        if oom {
            err = ERROR_OUTOFMEMORY;
            break;
        }

        err = unsafe {
            NsiEnumerateObjectsAllParameters(
                unk,
                0,
                module,
                table,
                data[0],
                sizes[0],
                data[1],
                sizes[1],
                data[2],
                sizes[2],
                data[3],
                sizes[3],
                &mut num,
            )
        };
        if err != ERROR_MORE_DATA {
            break;
        }
        unsafe {
            NsiFreeTable(
                data[0] as *mut c_void,
                data[1] as *mut c_void,
                data[2] as *mut c_void,
                data[3] as *mut c_void,
            );
        }
        data = [ptr::null_mut(); 4];

        err = unsafe {
            NsiEnumerateObjectsAllParameters(
                unk,
                0,
                module,
                table,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
                &mut num,
            )
        };
        if err != ERROR_SUCCESS {
            return err;
        }
        err = ERROR_OUTOFMEMORY;
        num = num.saturating_add(num >> 4);
    }

    if err == ERROR_SUCCESS {
        unsafe {
            if sizes[0] != 0 && !key_data.is_null() {
                *key_data = data[0];
            }
            if sizes[1] != 0 && !rw_data.is_null() {
                *rw_data = data[1];
            }
            if sizes[2] != 0 && !dynamic_data.is_null() {
                *dynamic_data = data[2];
            }
            if sizes[3] != 0 && !static_data.is_null() {
                *static_data = data[3];
            }
            if !count.is_null() {
                *count = num;
            }
        }
    } else {
        unsafe {
            NsiFreeTable(
                data[0] as *mut c_void,
                data[1] as *mut c_void,
                data[2] as *mut c_void,
                data[3] as *mut c_void,
            );
        }
    }
    err
}

#[unsafe(no_mangle)]
pub extern "system" fn NsiCancelChangeNotification(ovr: *mut Overlapped) -> u32 {
    if ovr.is_null() {
        return ERROR_NOT_FOUND;
    }
    let dev = get_nsi_device(true);
    if unsafe { CancelIoEx(dev, ovr) } == 0 {
        unsafe { GetLastError() }
    } else {
        ERROR_SUCCESS
    }
}

/// # Safety
/// Pointer parameters must match `NsiEnumerateObjectsAllParametersEx`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn NsiEnumerateObjectsAllParameters(
    unk: u32,
    unk2: u32,
    module: *const NpiModuleId,
    table: u32,
    key_data: *mut u8,
    key_size: u32,
    rw_data: *mut u8,
    rw_size: u32,
    dynamic_data: *mut u8,
    dynamic_size: u32,
    static_data: *mut u8,
    static_size: u32,
    count: *mut u32,
) -> u32 {
    let mut params = NsiEnumerateAllEx {
        unknown: [ptr::null_mut(); 2],
        module,
        table: table as usize,
        first_arg: unk,
        second_arg: unk2,
        key_data,
        key_size,
        rw_data,
        rw_size,
        dynamic_data,
        dynamic_size,
        static_data,
        static_size,
        count: unsafe { *count } as usize,
    };
    let err = unsafe { NsiEnumerateObjectsAllParametersEx(&mut params) };
    unsafe {
        *count = params.count as u32;
    }
    err
}

/// # Safety
/// `params` must point to a valid initialized `NsiEnumerateAllEx`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn NsiEnumerateObjectsAllParametersEx(
    params: *mut NsiEnumerateAllEx,
) -> u32 {
    let dev = get_nsi_device(false);
    if dev == INVALID_HANDLE_VALUE as *mut c_void {
        return unsafe { GetLastError() };
    }
    let p = unsafe { &mut *params };
    let stride = (p.key_size as usize)
        .saturating_add(p.rw_size as usize)
        .saturating_add(p.dynamic_size as usize)
        .saturating_add(p.static_size as usize);
    let out_size = size_of::<u32>().saturating_add(stride.saturating_mul(p.count));

    let mut stack_buf = [0u8; STACK_BUF_SIZE];
    let use_heap = out_size > STACK_BUF_SIZE;
    let out = if use_heap {
        let h = unsafe { heap_alloc(out_size) };
        if h.is_null() {
            return ERROR_OUTOFMEMORY;
        }
        h
    } else {
        stack_buf.as_mut_ptr()
    };

    let input = NsiproxyEnumerateAll {
        module: unsafe { *p.module },
        first_arg: p.first_arg,
        second_arg: p.second_arg,
        table: p.table as u32,
        key_size: p.key_size,
        rw_size: p.rw_size,
        dynamic_size: p.dynamic_size,
        static_size: p.static_size,
        count: p.count as u32,
    };

    let mut received: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            dev,
            IOCTL_NSIPROXY_WINE_ENUMERATE_ALL,
            (&input as *const NsiproxyEnumerateAll) as *const c_void,
            size_of::<NsiproxyEnumerateAll>() as u32,
            out as *mut c_void,
            out_size as u32,
            &mut received,
            ptr::null_mut(),
        )
    };
    let err = if ok != 0 {
        ERROR_SUCCESS
    } else {
        unsafe { GetLastError() }
    };

    if err == ERROR_SUCCESS || err == ERROR_MORE_DATA {
        unsafe {
            let returned_count = ptr::read_unaligned(out as *const u32) as usize;
            p.count = returned_count;
            let mut src = out.add(size_of::<u32>());
            if p.key_size != 0 && !p.key_data.is_null() {
                ptr::copy_nonoverlapping(src, p.key_data, p.key_size as usize * returned_count);
            }
            src = src.add(p.key_size as usize * input.count as usize);
            if p.rw_size != 0 && !p.rw_data.is_null() {
                ptr::copy_nonoverlapping(src, p.rw_data, p.rw_size as usize * returned_count);
            }
            src = src.add(p.rw_size as usize * input.count as usize);
            if p.dynamic_size != 0 && !p.dynamic_data.is_null() {
                ptr::copy_nonoverlapping(
                    src,
                    p.dynamic_data,
                    p.dynamic_size as usize * returned_count,
                );
            }
            src = src.add(p.dynamic_size as usize * input.count as usize);
            if p.static_size != 0 && !p.static_data.is_null() {
                ptr::copy_nonoverlapping(
                    src,
                    p.static_data,
                    p.static_size as usize * returned_count,
                );
            }
        }
    }

    if use_heap {
        unsafe { heap_free(out as *mut c_void) };
    }
    err
}

#[unsafe(no_mangle)]
pub extern "system" fn NsiFreeTable(
    key_data: *mut c_void,
    rw_data: *mut c_void,
    dynamic_data: *mut c_void,
    static_data: *mut c_void,
) {
    unsafe {
        heap_free(key_data);
        heap_free(rw_data);
        heap_free(dynamic_data);
        heap_free(static_data);
    }
}

/// # Safety
/// Pointer parameters must match `NsiGetAllParametersEx`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn NsiGetAllParameters(
    unk: u32,
    module: *const NpiModuleId,
    table: u32,
    key: *const u8,
    key_size: u32,
    rw_data: *mut u8,
    rw_size: u32,
    dynamic_data: *mut u8,
    dynamic_size: u32,
    static_data: *mut u8,
    static_size: u32,
) -> u32 {
    let mut params = NsiGetAllParametersEx {
        unknown: [ptr::null_mut(); 2],
        module,
        table: table as usize,
        first_arg: unk,
        unknown2: 0,
        key,
        key_size,
        rw_data,
        rw_size,
        dynamic_data,
        dynamic_size,
        static_data,
        static_size,
    };
    unsafe { NsiGetAllParametersEx(&mut params) }
}

/// # Safety
/// `params` must point to a valid initialized `NsiGetAllParametersEx`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn NsiGetAllParametersEx(params: *mut NsiGetAllParametersEx) -> u32 {
    let dev = get_nsi_device(false);
    if dev == INVALID_HANDLE_VALUE as *mut c_void {
        return unsafe { GetLastError() };
    }
    let p = unsafe { &*params };
    let in_size = size_of::<NsiproxyGetAllParametersHdr>().saturating_add(p.key_size as usize);
    let out_size = (p.rw_size as usize)
        .saturating_add(p.dynamic_size as usize)
        .saturating_add(p.static_size as usize);

    let mut stack_in = [0u8; STACK_BUF_SIZE];
    let mut stack_out = [0u8; STACK_BUF_SIZE];
    let heap_in = in_size > STACK_BUF_SIZE;
    let heap_out = out_size > STACK_BUF_SIZE;

    let in_buf = if heap_in {
        let h = unsafe { heap_alloc(in_size) };
        if h.is_null() {
            return ERROR_OUTOFMEMORY;
        }
        h
    } else {
        stack_in.as_mut_ptr()
    };
    let out_buf = if heap_out {
        let h = unsafe { heap_alloc(out_size) };
        if h.is_null() {
            if heap_in {
                unsafe { heap_free(in_buf as *mut c_void) };
            }
            return ERROR_OUTOFMEMORY;
        }
        h
    } else {
        stack_out.as_mut_ptr()
    };

    unsafe {
        let hdr = in_buf as *mut NsiproxyGetAllParametersHdr;
        ptr::write(
            hdr,
            NsiproxyGetAllParametersHdr {
                module: *p.module,
                first_arg: p.first_arg,
                table: p.table as u32,
                key_size: p.key_size,
                rw_size: p.rw_size,
                dynamic_size: p.dynamic_size,
                static_size: p.static_size,
            },
        );
        if p.key_size != 0 && !p.key.is_null() {
            ptr::copy_nonoverlapping(
                p.key,
                in_buf.add(size_of::<NsiproxyGetAllParametersHdr>()),
                p.key_size as usize,
            );
        }
    }

    let mut received: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            dev,
            IOCTL_NSIPROXY_WINE_GET_ALL_PARAMETERS,
            in_buf as *const c_void,
            in_size as u32,
            out_buf as *mut c_void,
            out_size as u32,
            &mut received,
            ptr::null_mut(),
        )
    };
    let err = if ok != 0 {
        ERROR_SUCCESS
    } else {
        unsafe { GetLastError() }
    };

    if err == ERROR_SUCCESS {
        unsafe {
            let mut src = out_buf;
            if p.rw_size != 0 && !p.rw_data.is_null() {
                ptr::copy_nonoverlapping(src, p.rw_data, p.rw_size as usize);
            }
            src = src.add(p.rw_size as usize);
            if p.dynamic_size != 0 && !p.dynamic_data.is_null() {
                ptr::copy_nonoverlapping(src, p.dynamic_data, p.dynamic_size as usize);
            }
            src = src.add(p.dynamic_size as usize);
            if p.static_size != 0 && !p.static_data.is_null() {
                ptr::copy_nonoverlapping(src, p.static_data, p.static_size as usize);
            }
        }
    }

    if heap_out {
        unsafe { heap_free(out_buf as *mut c_void) };
    }
    if heap_in {
        unsafe { heap_free(in_buf as *mut c_void) };
    }
    err
}

/// # Safety
/// Pointer parameters must match `NsiGetParameterEx`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn NsiGetParameter(
    unk: u32,
    module: *const NpiModuleId,
    table: u32,
    key: *const u8,
    key_size: u32,
    param_type: u32,
    data: *mut u8,
    data_size: u32,
    data_offset: u32,
) -> u32 {
    let mut params = NsiGetParameterEx {
        unknown: [ptr::null_mut(); 2],
        module,
        table: table as usize,
        first_arg: unk,
        unknown2: 0,
        key,
        key_size,
        param_type: param_type as usize,
        data,
        data_size,
        data_offset,
    };
    unsafe { NsiGetParameterEx(&mut params) }
}

/// # Safety
/// `params` must point to a valid initialized `NsiGetParameterEx`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn NsiGetParameterEx(params: *mut NsiGetParameterEx) -> u32 {
    let dev = get_nsi_device(false);
    if dev == INVALID_HANDLE_VALUE as *mut c_void {
        return unsafe { GetLastError() };
    }
    let p = unsafe { &*params };
    let in_size = size_of::<NsiproxyGetParameterHdr>().saturating_add(p.key_size as usize);

    let mut stack_in = [0u8; STACK_BUF_SIZE];
    let heap_in = in_size > STACK_BUF_SIZE;
    let in_buf = if heap_in {
        let h = unsafe { heap_alloc(in_size) };
        if h.is_null() {
            return ERROR_OUTOFMEMORY;
        }
        h
    } else {
        stack_in.as_mut_ptr()
    };

    unsafe {
        let hdr = in_buf as *mut NsiproxyGetParameterHdr;
        ptr::write(
            hdr,
            NsiproxyGetParameterHdr {
                module: *p.module,
                first_arg: p.first_arg,
                table: p.table as u32,
                key_size: p.key_size,
                param_type: p.param_type as u32,
                data_offset: p.data_offset,
            },
        );
        if p.key_size != 0 && !p.key.is_null() {
            ptr::copy_nonoverlapping(
                p.key,
                in_buf.add(size_of::<NsiproxyGetParameterHdr>()),
                p.key_size as usize,
            );
        }
    }

    let mut received: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            dev,
            IOCTL_NSIPROXY_WINE_GET_PARAMETER,
            in_buf as *const c_void,
            in_size as u32,
            p.data as *mut c_void,
            p.data_size,
            &mut received,
            ptr::null_mut(),
        )
    };
    let err = if ok != 0 {
        ERROR_SUCCESS
    } else {
        unsafe { GetLastError() }
    };

    if heap_in {
        unsafe { heap_free(in_buf as *mut c_void) };
    }
    err
}

/// # Safety
/// Pointer parameters must match `NsiRequestChangeNotificationEx`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn NsiRequestChangeNotification(
    unk: u32,
    module: *const NpiModuleId,
    table: u32,
    ovr: *mut Overlapped,
    handle: *mut *mut c_void,
) -> u32 {
    let mut params = NsiRequestChangeNotificationEx {
        unk,
        module,
        table: table as usize,
        ovr,
        handle,
    };
    unsafe { NsiRequestChangeNotificationEx(&mut params) }
}

/// # Safety
/// `params` must point to a valid initialized `NsiRequestChangeNotificationEx`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn NsiRequestChangeNotificationEx(
    params: *mut NsiRequestChangeNotificationEx,
) -> u32 {
    let dev = get_nsi_device(true);
    if dev == INVALID_HANDLE_VALUE as *mut c_void {
        return unsafe { GetLastError() };
    }
    let p = unsafe { &*params };
    let input = NsiproxyRequestNotification {
        module: unsafe { *p.module },
        table: p.table as u32,
        _pad: [0u8; 20],
    };

    let mut local_ovr = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: ptr::null_mut(),
    };
    let is_local = p.ovr.is_null();
    let ovr = if is_local {
        local_ovr.h_event = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        &mut local_ovr as *mut Overlapped
    } else {
        p.ovr
    };

    let mut received: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            dev,
            IOCTL_NSIPROXY_WINE_CHANGE_NOTIFICATION,
            (&input as *const NsiproxyRequestNotification) as *const c_void,
            size_of::<NsiproxyRequestNotification>() as u32,
            ptr::null_mut(),
            0,
            &mut received,
            ovr,
        )
    };
    let mut err = if ok != 0 {
        ERROR_SUCCESS
    } else {
        unsafe { GetLastError() }
    };

    if is_local {
        if err == ERROR_IO_PENDING {
            let mut len: u32 = 0;
            err = if unsafe { GetOverlappedResult(dev, ovr, &mut len, 1) } != 0 {
                ERROR_SUCCESS
            } else {
                unsafe { GetLastError() }
            };
        }
        unsafe {
            let _ = CloseHandle(local_ovr.h_event);
        }
    } else if !p.handle.is_null() && err == ERROR_IO_PENDING {
        unsafe {
            *p.handle = dev;
        }
    }
    err
}
