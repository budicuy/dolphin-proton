//! `#![no_std]` Wine-builtin `dwmapi.dll` for Dolphin Proton.
//!
//! Faithful port of Wine's `dlls/dwmapi/dwmapi_main.c` with exact Win64 ABI
//! layouts (`DWM_TIMING_INFO` packed 0x124 bytes, `DEVMODEW` 0xdc bytes) and
//! zero `ucrtbase` dependency.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr;

#[path = "../../common/runtime.rs"]
mod runtime;

const S_OK: i32 = 0;
const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
const E_HANDLE: i32 = 0x8007_0006u32 as i32;
const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;
const E_NOT_SUFFICIENT_BUFFER: i32 = 0x8007_007Au32 as i32;
const DWM_E_COMPOSITIONDISABLED: i32 = 0x8026_3001u32 as i32;
const MILERR_MISMATCHED_SIZE: i32 = 0x8898_0090u32 as i32;

const DWMWA_NCRENDERING_ENABLED: u32 = 1;
const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;
const DWMWA_CLOAKED: u32 = 14;

const GWL_STYLE: i32 = -16;
const WS_CHILD: u32 = 0x4000_0000;
const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE: isize = -3;

const ENUM_CURRENT_SETTINGS: u32 = 0xFFFF_FFFF;
const DM_DISPLAYFREQUENCY: u32 = 0x0040_0000;
const DEVMODEW_SIZE: usize = 0xDC; // 220 bytes
const DWM_TIMING_INFO_SIZE: usize = 0x124; // 292 bytes

#[repr(C)]
struct RtlOsVersionInfoExW {
    size: u32,
    major: u32,
    minor: u32,
    build: u32,
    platform_id: u32,
    csd_version: [u16; 128],
    sp_major: u16,
    sp_minor: u16,
    suite_mask: u16,
    product_type: u8,
    reserved: u8,
}

unsafe extern "system" {
    fn GetLastError() -> u32;
    fn QueryPerformanceCounter(val: *mut i64) -> i32;
    fn QueryPerformanceFrequency(val: *mut i64) -> i32;

    fn RtlGetVersion(info: *mut RtlOsVersionInfoExW) -> i32;
    fn NtQueryPerformanceCounter(counter: *mut i64, freq: *mut i64) -> i32;
    fn NtDelayExecution(alertable: u8, delay: *const i64) -> i32;

    fn IsWindow(hwnd: *mut c_void) -> i32;
    fn GetWindowLongW(hwnd: *mut c_void, index: i32) -> i32;
    fn GetWindowRect(hwnd: *mut c_void, rect: *mut [i32; 4]) -> i32;
    fn SetThreadDpiAwarenessContext(ctx: isize) -> isize;
    fn EnumDisplaySettingsExW(
        device: *const u16,
        mode_num: u32,
        dev_mode: *mut u8,
        flags: u32,
    ) -> i32;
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
fn hresult_from_win32(err: u32) -> i32 {
    if (err as i32) <= 0 {
        err as i32
    } else {
        ((err & 0x0000_FFFF) | 0x8007_0000) as i32
    }
}

fn get_display_frequency() -> u32 {
    let mut mode = [0u8; DEVMODEW_SIZE];
    unsafe {
        ptr::write_unaligned(mode.as_mut_ptr().add(0x44) as *mut u16, DEVMODEW_SIZE as u16);
        if EnumDisplaySettingsExW(ptr::null(), ENUM_CURRENT_SETTINGS, mode.as_mut_ptr(), 0) != 0 {
            let fields = ptr::read_unaligned(mode.as_ptr().add(0x48) as *const u32);
            let freq = ptr::read_unaligned(mode.as_ptr().add(0xB8) as *const u32);
            if (fields & DM_DISPLAYFREQUENCY) != 0 && freq != 0 {
                return freq;
            }
        }
    }
    60
}

#[unsafe(no_mangle)]
extern "system" fn dwmapi_stub_ok() -> i32 {
    S_OK
}

#[unsafe(no_mangle)]
extern "system" fn dwmapi_stub_enotimpl() -> i32 {
    E_NOTIMPL
}

#[unsafe(no_mangle)]
extern "system" fn dwmapi_stub_comp_disabled() -> i32 {
    DWM_E_COMPOSITIONDISABLED
}

#[unsafe(no_mangle)]
pub extern "system" fn DwmDefWindowProc(
    _hwnd: *mut c_void,
    _msg: u32,
    _wparam: usize,
    _lparam: isize,
    _result: *mut isize,
) -> i32 {
    0
}

/// # Safety
/// `enabled`, if non-null, must be valid for writing one `i32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DwmIsCompositionEnabled(enabled: *mut i32) -> i32 {
    if enabled.is_null() {
        return E_INVALIDARG;
    }
    let mut ver: RtlOsVersionInfoExW = unsafe { core::mem::zeroed() };
    ver.size = core::mem::size_of::<RtlOsVersionInfoExW>() as u32;
    let is_on = if unsafe { RtlGetVersion(&mut ver) } == 0 {
        ver.major > 6 || (ver.major == 6 && ver.minor >= 3)
    } else {
        false
    };
    unsafe {
        *enabled = i32::from(is_on);
    }
    S_OK
}

/// # Safety
/// `pv_attr` must be valid for writing `size` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DwmGetWindowAttribute(
    hwnd: *mut c_void,
    attribute: u32,
    pv_attr: *mut c_void,
    size: u32,
) -> i32 {
    let mut enabled: i32 = 0;
    if unsafe { DwmIsCompositionEnabled(&mut enabled) } == S_OK && enabled == 0 {
        return E_HANDLE;
    }
    if unsafe { IsWindow(hwnd) } == 0 {
        return E_HANDLE;
    }
    if pv_attr.is_null() {
        return E_INVALIDARG;
    }
    match attribute {
        DWMWA_NCRENDERING_ENABLED => {
            if size < 4 {
                return E_INVALIDARG;
            }
            unsafe {
                ptr::write_unaligned(pv_attr as *mut i32, 0);
            }
            S_OK
        }
        DWMWA_EXTENDED_FRAME_BOUNDS => {
            if size < 16 {
                return E_NOT_SUFFICIENT_BUFFER;
            }
            if (unsafe { GetWindowLongW(hwnd, GWL_STYLE) } as u32 & WS_CHILD) != 0 {
                return E_HANDLE;
            }
            unsafe {
                let prev_ctx = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE);
                let hr = if GetWindowRect(hwnd, pv_attr as *mut [i32; 4]) != 0 {
                    S_OK
                } else {
                    hresult_from_win32(GetLastError())
                };
                let _ = SetThreadDpiAwarenessContext(prev_ctx);
                hr
            }
        }
        DWMWA_CLOAKED => {
            if size < 4 {
                return E_INVALIDARG;
            }
            unsafe {
                ptr::write_unaligned(pv_attr as *mut u32, 0);
            }
            S_OK
        }
        _ => E_NOTIMPL,
    }
}

/// # Safety
/// `info` must point to a valid `DWM_TIMING_INFO` buffer of size `0x124` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DwmGetCompositionTimingInfo(
    _hwnd: *mut c_void,
    info: *mut u8,
) -> i32 {
    if info.is_null() {
        return E_INVALIDARG;
    }
    let cb = unsafe { ptr::read_unaligned(info as *const u32) };
    if cb != DWM_TIMING_INFO_SIZE as u32 {
        return MILERR_MISMATCHED_SIZE;
    }
    unsafe {
        ptr::write_bytes(info, 0, DWM_TIMING_INFO_SIZE);
        ptr::write_unaligned(info as *mut u32, DWM_TIMING_INFO_SIZE as u32);

        let freq = get_display_frequency();
        // rateRefresh (offset 4), rateCompose (offset 20)
        ptr::write_unaligned(info.add(4) as *mut u32, freq);
        ptr::write_unaligned(info.add(8) as *mut u32, 1);
        ptr::write_unaligned(info.add(20) as *mut u32, freq);
        ptr::write_unaligned(info.add(24) as *mut u32, 1);

        let mut qpf: i64 = 0;
        let mut qpc: i64 = 0;
        let _ = QueryPerformanceFrequency(&mut qpf);
        let period = if freq != 0 {
            (qpf / freq as i64) as u64
        } else {
            0
        };
        ptr::write_unaligned(info.add(12) as *mut u64, period);
        let _ = QueryPerformanceCounter(&mut qpc);
        let vblank = if period != 0 {
            ((qpc as u64) / period) * period
        } else {
            qpc as u64
        };
        ptr::write_unaligned(info.add(28) as *mut u64, vblank);
    }
    S_OK
}

#[unsafe(no_mangle)]
pub extern "system" fn DwmFlush() -> i32 {
    let freq = get_display_frequency() as i64;
    let mut qpc: i64 = 0;
    let mut qpf: i64 = 0;
    unsafe {
        let _ = NtQueryPerformanceCounter(&mut qpc, &mut qpf);
    }
    if freq > 0 && qpf > 0 {
        let period = qpf / freq;
        if period > 0 {
            let next_vblank = ((qpc + period - 1) / period) * period;
            let delay: i64 = (qpc - next_vblank) * 10_000_000 / qpf;
            unsafe {
                let _ = NtDelayExecution(0, &delay);
            }
        }
    }
    S_OK
}
