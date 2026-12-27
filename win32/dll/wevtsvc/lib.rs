//! Minimal `#![no_std]` Wine-builtin `wevtsvc.dll` for Dolphin Proton.
//!
//! Faithful port of Wine's `dlls/wevtsvc/wevtsvc.c` EventLog `svchost` service
//! using only `advapi32.dll` and `kernel32.dll` (zero `ucrtbase` dependency).

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

#[path = "../../common/runtime.rs"]
mod runtime;

const SERVICE_WIN32: u32 = 0x30;
const SERVICE_ACCEPT_STOP: u32 = 0x1;
const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x4;
const SERVICE_CONTROL_STOP: u32 = 0x1;
const SERVICE_CONTROL_SHUTDOWN: u32 = 0x5;
const SERVICE_STOPPED: u32 = 0x1;
const SERVICE_STOP_PENDING: u32 = 0x3;
const SERVICE_RUNNING: u32 = 0x4;
const INFINITE: u32 = 0xFFFF_FFFF;

static SVC_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static DONE_EVENT: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

// UTF-16 "EventLog\0"
static EVENT_LOG_NAME: [u16; 9] = [
    b'E' as u16,
    b'v' as u16,
    b'e' as u16,
    b'n' as u16,
    b't' as u16,
    b'L' as u16,
    b'o' as u16,
    b'g' as u16,
    0,
];

#[repr(C)]
struct ServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
}

unsafe extern "system" {
    fn RegisterServiceCtrlHandlerW(
        service_name: *const u16,
        handler_proc: extern "system" fn(u32),
    ) -> *mut c_void;
    fn SetServiceStatus(svc_status_handle: *mut c_void, status: *const ServiceStatus) -> i32;
    fn CreateEventW(
        attrs: *const c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn SetEvent(event: *mut c_void) -> i32;
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

fn update_status(state: u32) {
    let handle = SVC_HANDLE.load(Ordering::Acquire);
    if handle.is_null() {
        return;
    }
    let status = ServiceStatus {
        service_type: SERVICE_WIN32,
        current_state: state,
        controls_accepted: SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        win32_exit_code: 0,
        service_specific_exit_code: 0,
        check_point: 0,
        wait_hint: 0,
    };
    unsafe {
        SetServiceStatus(handle, &status);
    }
}

extern "system" fn eventlog_handler(control: u32) {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            update_status(SERVICE_STOP_PENDING);
            let ev = DONE_EVENT.load(Ordering::Acquire);
            if !ev.is_null() {
                unsafe {
                    SetEvent(ev);
                }
            }
        }
        _ => update_status(SERVICE_RUNNING),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn ServiceMain(_argc: u32, _argv: *mut *mut u16) {
    let handle = unsafe { RegisterServiceCtrlHandlerW(EVENT_LOG_NAME.as_ptr(), eventlog_handler) };
    if handle.is_null() {
        return;
    }
    SVC_HANDLE.store(handle, Ordering::Release);
    let ev = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    DONE_EVENT.store(ev, Ordering::Release);
    update_status(SERVICE_RUNNING);

    if !ev.is_null() {
        unsafe {
            WaitForSingleObject(ev, INFINITE);
            CloseHandle(ev);
        }
    }
    DONE_EVENT.store(ptr::null_mut(), Ordering::Release);
    update_status(SERVICE_STOPPED);
}
