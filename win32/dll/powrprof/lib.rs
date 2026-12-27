//! `#![no_std]` Wine-builtin `powrprof.dll` for Dolphin Proton.
//!
//! Faithful port of Wine's `dlls/powrprof/powrprof.c` with zero `ucrtbase`
//! dependency and an in-process atomic spinlock replacing the cross-process
//! `CreateSemaphoreW` created in Wine's `DllMain`.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

#[path = "../../common/runtime.rs"]
mod runtime;

const DLL_PROCESS_ATTACH: u32 = 1;
const STATUS_SUCCESS: i32 = 0;

const HKEY_LOCAL_MACHINE: *mut c_void = 0x8000_0002usize as *mut c_void;
const KEY_READ: u32 = 0x0002_0019;
const KEY_WRITE: u32 = 0x0002_0006;

const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;

const SYSTEM_POWER_CAPABILITIES_LEVEL: u32 = 4;
const SYSTEM_POWER_POLICY_AC_LEVEL: u32 = 0;
const SYSTEM_POWER_POLICY_DC_LEVEL: u32 = 1;
const PLATFORM_ROLE_DESKTOP: u32 = 1;
const FAKE_NOTIFY_HANDLE: usize = 0xDEAD_BEEF;

// UTF-16 "Software\\Microsoft\\Windows\\CurrentVersion\\Controls Folder\\PowerCfg\0"
static POWER_CFG_KEY: [u16; 67] = [
    b'S' as u16, b'o' as u16, b'f' as u16, b't' as u16, b'w' as u16, b'a' as u16, b'r' as u16,
    b'e' as u16, b'\\' as u16, b'M' as u16, b'i' as u16, b'c' as u16, b'r' as u16, b'o' as u16,
    b's' as u16, b'o' as u16, b'f' as u16, b't' as u16, b'\\' as u16, b'W' as u16, b'i' as u16,
    b'n' as u16, b'd' as u16, b'o' as u16, b'w' as u16, b's' as u16, b'\\' as u16, b'C' as u16,
    b'u' as u16, b'r' as u16, b'r' as u16, b'e' as u16, b'n' as u16, b't' as u16, b'V' as u16,
    b'e' as u16, b'r' as u16, b's' as u16, b'i' as u16, b'o' as u16, b'n' as u16, b'\\' as u16,
    b'C' as u16, b'o' as u16, b'n' as u16, b't' as u16, b'r' as u16, b'o' as u16, b'l' as u16,
    b's' as u16, b' ' as u16, b'F' as u16, b'o' as u16, b'l' as u16, b'd' as u16, b'e' as u16,
    b'r' as u16, b'\\' as u16, b'P' as u16, b'o' as u16, b'w' as u16, b'e' as u16, b'r' as u16,
    b'C' as u16, b'f' as u16, b'g' as u16, 0,
];
static VAL_DISK_MAX: [u16; 16] = [
    b'D' as u16, b'i' as u16, b's' as u16, b'k' as u16, b'S' as u16, b'p' as u16, b'i' as u16,
    b'n' as u16, b'd' as u16, b'o' as u16, b'w' as u16, b'n' as u16, b'M' as u16, b'a' as u16,
    b'x' as u16, 0,
];
static VAL_DISK_MIN: [u16; 16] = [
    b'D' as u16, b'i' as u16, b's' as u16, b'k' as u16, b'S' as u16, b'p' as u16, b'i' as u16,
    b'n' as u16, b'd' as u16, b'o' as u16, b'w' as u16, b'n' as u16, b'M' as u16, b'i' as u16,
    b'n' as u16, 0,
];

static REG_LOCK: AtomicBool = AtomicBool::new(false);

unsafe extern "system" {
    fn DisableThreadLibraryCalls(hinst: *mut c_void) -> i32;
    fn SetLastError(code: u32);
    fn NtPowerInformation(
        level: u32,
        in_buf: *const c_void,
        in_len: u32,
        out_buf: *mut c_void,
        out_len: u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
    fn RegOpenKeyExW(
        hkey: *mut c_void,
        subkey: *const u16,
        options: u32,
        sam: u32,
        result: *mut *mut c_void,
    ) -> i32;
    fn RegQueryValueExW(
        hkey: *mut c_void,
        name: *const u16,
        reserved: *const u32,
        kind: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> i32;
    fn RegCloseKey(hkey: *mut c_void) -> i32;
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    hinst: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        unsafe {
            let _ = DisableThreadLibraryCalls(hinst);
        }
    }
    1
}

fn parse_u16_decimal(buf: &[u8; 40], len: usize) -> u32 {
    let limit = len.min(buf.len());
    let mut acc: u32 = 0;
    let mut i = 0usize;
    let p = buf.as_ptr();
    while i + 1 < limit {
        let (lo, hi) = unsafe { (*p.add(i), *p.add(i + 1)) };
        let ch = u16::from_le_bytes([lo, hi]);
        if ch == 0 {
            break;
        }
        if ch >= b'0' as u16 && ch <= b'9' as u16 {
            acc = acc.saturating_mul(10).saturating_add((ch - b'0' as u16) as u32);
        } else if acc != 0 {
            break;
        }
        i += 2;
    }
    acc
}

#[unsafe(no_mangle)]
pub extern "system" fn CallNtPowerInformation(
    level: u32,
    in_buf: *const c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
) -> i32 {
    unsafe { NtPowerInformation(level, in_buf, in_len, out_buf, out_len) }
}

#[unsafe(no_mangle)]
pub extern "system" fn CanUserWritePwrScheme() -> u8 {
    let mut hkey: *mut c_void = ptr::null_mut();
    let r = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            POWER_CFG_KEY.as_ptr(),
            0,
            KEY_READ | KEY_WRITE,
            &mut hkey,
        )
    };
    unsafe {
        SetLastError(r as u32);
        if !hkey.is_null() {
            let _ = RegCloseKey(hkey);
        }
    }
    u8::from(r == ERROR_SUCCESS as i32)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetCurrentPowerPolicies(
    _global_policy: *mut c_void,
    _power_policy: *mut c_void,
) -> u8 {
    let mut ac = [0u8; 256];
    let mut dc = [0u8; 256];
    unsafe {
        let _ = NtPowerInformation(
            SYSTEM_POWER_POLICY_AC_LEVEL,
            ptr::null(),
            0,
            ac.as_mut_ptr() as *mut c_void,
            ac.len() as u32,
        );
        let _ = NtPowerInformation(
            SYSTEM_POWER_POLICY_DC_LEVEL,
            ptr::null(),
            0,
            dc.as_mut_ptr() as *mut c_void,
            dc.len() as u32,
        );
    }
    0
}

#[unsafe(no_mangle)]
pub extern "system" fn GetPwrCapabilities(caps: *mut c_void) -> u8 {
    let status = unsafe {
        NtPowerInformation(SYSTEM_POWER_CAPABILITIES_LEVEL, ptr::null(), 0, caps, 76)
    };
    unsafe {
        SetLastError(RtlNtStatusToDosError(status));
    }
    u8::from(status == STATUS_SUCCESS)
}

/// # Safety
/// `range_max` and `range_min`, if non-null, must be valid for writing one `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetPwrDiskSpindownRange(
    range_max: *mut u32,
    range_min: *mut u32,
) -> u8 {
    if range_max.is_null() || range_min.is_null() {
        unsafe { SetLastError(ERROR_INVALID_PARAMETER) };
        return 0;
    }
    unsafe { SetLastError(ERROR_SUCCESS) };

    while REG_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }

    let mut hkey: *mut c_void = ptr::null_mut();
    let r = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            POWER_CFG_KEY.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if r != ERROR_SUCCESS as i32 {
        unsafe {
            *range_max = 3600;
            *range_min = 3;
        }
    } else {
        let mut buf = [0u8; 40];
        let mut cb = buf.len() as u32;
        let r_max = unsafe {
            RegQueryValueExW(
                hkey,
                VAL_DISK_MAX.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                buf.as_mut_ptr(),
                &mut cb,
            )
        };
        unsafe {
            *range_max = if r_max == ERROR_SUCCESS as i32 {
                parse_u16_decimal(&buf, cb as usize)
            } else {
                3600
            };
        }
        cb = buf.len() as u32;
        let r_min = unsafe {
            RegQueryValueExW(
                hkey,
                VAL_DISK_MIN.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                buf.as_mut_ptr(),
                &mut cb,
            )
        };
        unsafe {
            *range_min = if r_min == ERROR_SUCCESS as i32 {
                parse_u16_decimal(&buf, cb as usize)
            } else {
                3
            };
            let _ = RegCloseKey(hkey);
        }
    }

    REG_LOCK.store(false, Ordering::Release);
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn IsPwrHibernateAllowed() -> u8 {
    let mut caps = [0u8; 76];
    let _ = unsafe {
        NtPowerInformation(
            SYSTEM_POWER_CAPABILITIES_LEVEL,
            ptr::null(),
            0,
            caps.as_mut_ptr() as *mut c_void,
            76,
        )
    };
    u8::from(caps[6] != 0 && caps[8] != 0)
}

#[unsafe(no_mangle)]
pub extern "system" fn IsPwrShutdownAllowed() -> u8 {
    let mut caps = [0u8; 76];
    let _ = unsafe {
        NtPowerInformation(
            SYSTEM_POWER_CAPABILITIES_LEVEL,
            ptr::null(),
            0,
            caps.as_mut_ptr() as *mut c_void,
            76,
        )
    };
    u8::from(caps[7] != 0)
}

#[unsafe(no_mangle)]
pub extern "system" fn IsPwrSuspendAllowed() -> u8 {
    let mut caps = [0u8; 76];
    let _ = unsafe {
        NtPowerInformation(
            SYSTEM_POWER_CAPABILITIES_LEVEL,
            ptr::null(),
            0,
            caps.as_mut_ptr() as *mut c_void,
            76,
        )
    };
    u8::from(caps[3] != 0 && caps[4] != 0 && caps[5] != 0)
}

#[unsafe(no_mangle)]
extern "system" fn powr_stub_false() -> u8 {
    0
}

#[unsafe(no_mangle)]
extern "system" fn powr_stub_true() -> u8 {
    1
}

#[unsafe(no_mangle)]
extern "system" fn powr_stub_fnf() -> u8 {
    unsafe { SetLastError(ERROR_FILE_NOT_FOUND) };
    0
}

#[unsafe(no_mangle)]
extern "system" fn powr_stub_write_unimpl() -> u8 {
    unsafe { SetLastError(ERROR_CALL_NOT_IMPLEMENTED) };
    0
}

#[unsafe(no_mangle)]
extern "system" fn powr_stub_unimpl_dword() -> u32 {
    ERROR_CALL_NOT_IMPLEMENTED
}

#[unsafe(no_mangle)]
extern "system" fn powr_stub_success_dword() -> u32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
extern "system" fn powr_stub_desktop_role() -> u32 {
    PLATFORM_ROLE_DESKTOP
}

#[unsafe(no_mangle)]
extern "system" fn powr_stub_enotimpl_hr() -> i32 {
    E_NOTIMPL
}

/// # Safety
/// `handle`, if non-null, must be valid for writing one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PowerRegisterSuspendResumeNotification(
    _flags: u32,
    _recipient: *mut c_void,
    handle: *mut *mut c_void,
) -> u32 {
    if !handle.is_null() {
        unsafe { *handle = FAKE_NOTIFY_HANDLE as *mut c_void };
    }
    ERROR_SUCCESS
}

/// # Safety
/// `handle`, if non-null, must be valid for writing one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PowerSettingRegisterNotification(
    _setting: *const c_void,
    _flags: u32,
    _recipient: *mut c_void,
    handle: *mut *mut c_void,
) -> u32 {
    if !handle.is_null() {
        unsafe { *handle = FAKE_NOTIFY_HANDLE as *mut c_void };
    }
    ERROR_SUCCESS
}
