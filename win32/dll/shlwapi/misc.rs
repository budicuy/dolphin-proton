//! String formatting, HLS color math, COM helpers, message boxes, and misc exports.

use core::ffi::c_void;
use core::ptr;
#[cfg(all(target_os = "windows", not(test)))]
use core::sync::atomic::{AtomicU32, Ordering};

use crate::{
    DllVersionInfo, E_FAIL, E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY, Guid, MAX_PATH,
    SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT,
    SFBS_FLAGS_TRUNCATE_UNDISPLAYED_DECIMAL_DIGITS, STRRET_CSTR, STRRET_OFFSET, STRRET_WSTR, S_OK,
    StrRet, c_strlen_bounded, w_strlen_bounded,
};
#[cfg(all(target_os = "windows", not(test)))]
use crate::{
    CLSIDFromString, CP_ACP, CT_CTYPE3, CoTaskMemAlloc, CoTaskMemFree, CreateHalftonePalette,
    DATE_LONGDATE, DATE_SHORTDATE, E_NOT_SUFFICIENT_BUFFER, FDTF_DEFAULT, FDTF_LONGDATE,
    FDTF_LONGTIME, FDTF_SHORTDATE, FDTF_SHORTTIME, FileTime, FileTimeToSystemTime,
    FORMAT_MESSAGE_ALLOCATE_BUFFER, FORMAT_MESSAGE_FROM_STRING, FormatMessageA, FormatMessageW,
    FreeLibrary, GWL_STYLE, GetDateFormatW, GetMenuItemCount, GetMenuItemInfoW,
    GetModuleFileNameA, GetModuleFileNameW, GetParent, GetProcAddress, GetStringTypeW,
    GetTimeFormatW, GetWindowLongW, HKEY_LOCAL_MACHINE, HWND_BROADCAST,
    IID_IConnectionPointContainer, IID_IInternetSecurityMgrSite, IID_IOleWindow, IID_IPersist,
    IID_IPersistFolder, IID_IShellService, IID_IShellView, IID_IUnknown, IsChild, KEY_ALL_ACCESS,
    KEY_READ, LOCALE_USER_DEFAULT, LoadLibraryA, LoadLibraryW, LoadStringA, LoadStringW,
    LocalFree, MIIM_ID, MenuItemInfoW, MessageBoxA, MessageBoxW, MultiByteToWideChar,
    NTDLL_VSNPRINTF, NTDLL_VSNWPRINTF, PLATFORM_BROWSERONLY, PLATFORM_INTEGRATED,
    PLATFORM_UNKNOWN, REG_DWORD, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegDeleteKeyA, RegDeleteKeyW,
    RegDeleteValueA, RegOpenKeyExA, RegOpenKeyExW, RegQueryInfoKeyA, RegQueryInfoKeyW,
    RegQueryValueExA, RegQueryValueExW, RegSetValueExA, SHLoadIndirectString,
    SHRegGetBoolUSValueW, SHStrDupA, SHStrDupW, SMTO_ABORTIFHUNG, SendMessageTimeoutA,
    SendMessageTimeoutW, SetParent, SetWindowLongW, SysAllocString, SystemTime,
    SystemTimeToTzSpecificLocalTime, TIME_NOSECONDS, WS_CHILD, WS_POPUP, WideCharToMultiByte,
    copy_ascii_to_u16, heap_alloc_bytes, heap_free, is_int_resource_a, is_int_resource_w,
    wide_to_ansi_buf,
};

#[cfg(all(target_os = "windows", not(test)))]
static PLATFORM_STATE: AtomicU32 = AtomicU32::new(PLATFORM_UNKNOWN);

// ---------------------------------------------------------------------------
// Color space math (HLS constrained to 0..=240, achromatic hue = 160)
// ---------------------------------------------------------------------------

#[inline]
const fn rgb_val(r: u32, g: u32, b: u32) -> u32 {
    (r & 0xFF) | ((g & 0xFF) << 8) | ((b & 0xFF) << 16)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ColorRGBToHLS(
    rgb: u32,
    pw_hue: *mut u16,
    pw_lum: *mut u16,
    pw_sat: *mut u16,
) {
    let r = (rgb & 0xFF) as i32;
    let g = ((rgb >> 8) & 0xFF) as i32;
    let b = ((rgb >> 16) & 0xFF) as i32;

    let max_c = if r >= g && r >= b {
        r
    } else if g >= b {
        g
    } else {
        b
    };
    let min_c = if r <= g && r <= b {
        r
    } else if g <= b {
        g
    } else {
        b
    };

    let sum = (max_c + min_c) as u32;
    let lum = (sum * 240 + 255) / 510;
    let (hue, sat) = if max_c == min_c {
        (160u32, 0u32)
    } else {
        let delta = (max_c - min_c) as u32;
        let sat = if lum <= 120 {
            if sum == 0 {
                0
            } else {
                (sum / 2 + delta * 240) / sum
            }
        } else {
            let inv = 510 - sum;
            if inv == 0 {
                0
            } else {
                (inv / 2 + delta * 240) / inv
            }
        };
        let (r_norm, g_norm, b_norm) = if delta == 0 {
            (0, 0, 0)
        } else {
            (
                ((delta / 2 + (max_c - r) as u32 * 40) / delta) as i32,
                ((delta / 2 + (max_c - g) as u32 * 40) / delta) as i32,
                ((delta / 2 + (max_c - b) as u32 * 40) / delta) as i32,
            )
        };

        let mut h = if r == max_c {
            b_norm - g_norm
        } else if g == max_c {
            80 + r_norm - b_norm
        } else {
            160 + g_norm - r_norm
        };
        if h < 0 {
            h += 240;
        } else if h > 240 {
            h -= 240;
        }
        (h as u32, sat)
    };

    if !pw_hue.is_null() {
        unsafe { *pw_hue = hue as u16 };
    }
    if !pw_lum.is_null() {
        unsafe { *pw_lum = lum as u16 };
    }
    if !pw_sat.is_null() {
        unsafe { *pw_sat = sat as u16 };
    }
}

#[inline]
fn convert_hue(mut h: i32, m1: i32, m2: i32) -> i32 {
    if h > 240 {
        h -= 240;
    } else if h < 0 {
        h += 240;
    }
    if h > 160 {
        return m1;
    }
    if h > 120 {
        h = 160 - h;
    } else if h > 40 {
        return m2;
    }
    let diff = m2 - m1;
    let num = h * diff + 20;
    let q = if num >= 0 {
        (num as u32 / 40) as i32
    } else {
        -(((-num) as u32 / 40) as i32)
    };
    q + m1
}

#[inline]
fn hls_to_channel(h: i32, m1: i32, m2: i32) -> u32 {
    let v = convert_hue(h, m1, m2);
    let c = if v <= 0 {
        0u32
    } else {
        (v as u32 * 255 + 120) / 240
    };
    if c > 255 { 255 } else { c }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ColorHLSToRGB(hue: u16, lum: u16, sat: u16) -> u32 {
    let h = hue as i32;
    let l = lum as u32;
    let s = sat as u32;
    if s == 0 {
        let gray = (l * 255) / 240;
        let g = if gray > 255 { 255 } else { gray };
        return rgb_val(g, g, g);
    }
    let m2 = if l > 120 {
        s + l - (s * l + 120) / 240
    } else {
        ((s + 240) * l + 120) / 240
    } as i32;
    let m1 = (l as i32) * 2 - m2;
    let r = hls_to_channel(h + 80, m1, m2);
    let g = hls_to_channel(h, m1, m2);
    let b = hls_to_channel(h - 80, m1, m2);
    rgb_val(r, g, b)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ColorAdjustLuma(rgb: u32, luma_adj: i32, scale: i32) -> u32 {
    if luma_adj == 0 {
        return rgb;
    }
    let mut h = 0u16;
    let mut l = 0u16;
    let mut s = 0u16;
    unsafe { ColorRGBToHLS(rgb, &mut h, &mut l, &mut s) };

    let l_i = l as i32;
    let delta = if scale != 0 {
        if luma_adj > 0 {
            let num = (240 - l_i) as u64 * (luma_adj as u64);
            (num / 1000) as i32
        } else {
            let num = (l_i as u64) * luma_adj.unsigned_abs() as u64;
            -((num / 1000) as i32)
        }
    } else if luma_adj > 0 {
        ((luma_adj as u64 * 240) / 1000) as i32
    } else {
        -(((luma_adj.unsigned_abs() as u64 * 240) / 1000) as i32)
    };

    let new_l = (l_i + delta).clamp(0, 240) as u16;
    unsafe { ColorHLSToRGB(h, new_l, s) }
}

// ---------------------------------------------------------------------------
// Integer byte-size / KB-size / time-interval formatting (zero FP / no .rc)
// ---------------------------------------------------------------------------

fn write_u64_dec(buf: &mut [u8], pos: &mut usize, mut val: u64, min_digits: usize) {
    let mut tmp = [0u8; 24];
    let mut n = 0usize;
    if val == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while val > 0 && n < tmp.len() {
            tmp[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
    }
    while n < min_digits && n < tmp.len() {
        tmp[n] = b'0';
        n += 1;
    }
    while n > 0 && *pos < buf.len() {
        n -= 1;
        if n < tmp.len() {
            buf[*pos] = tmp[n];
            *pos += 1;
        }
    }
}

fn write_u64_grouped(buf: &mut [u8], pos: &mut usize, mut val: u64) {
    let mut tmp = [0u8; 32];
    let mut n = 0usize;
    let mut grp = 0usize;
    if val == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while val > 0 {
            if grp == 3 {
                if let Some(slot) = tmp.get_mut(n) {
                    *slot = b',';
                    n += 1;
                } else {
                    break;
                }
                grp = 0;
            }
            if let Some(slot) = tmp.get_mut(n) {
                *slot = b'0' + (val % 10) as u8;
                n += 1;
            } else {
                break;
            }
            val /= 10;
            grp += 1;
        }
    }
    while n > 0 && *pos < buf.len() {
        n -= 1;
        if n < tmp.len() {
            buf[*pos] = tmp[n];
            *pos += 1;
        }
    }
}

fn push_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let mut i = 0;
    while i < src.len() && *pos < buf.len() {
        buf[*pos] = src[i];
        *pos += 1;
        i += 1;
    }
}

fn format_byte_size_ascii(bytes: i64, flags: u32, out: &mut [u8; 64]) -> Result<usize, i32> {
    if flags != SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT
        && flags != SFBS_FLAGS_TRUNCATE_UNDISPLAYED_DECIMAL_DIGITS
    {
        return Err(E_INVALIDARG);
    }
    let mut pos = 0usize;
    if bytes < 1024 {
        if bytes < 0 {
            push_bytes(out, &mut pos, b"-");
            write_u64_dec(out, &mut pos, bytes.unsigned_abs(), 1);
        } else {
            write_u64_dec(out, &mut pos, bytes as u64, 1);
        }
        push_bytes(out, &mut pos, b" bytes");
        return Ok(pos);
    }

    let b = bytes as u64;
    const PREFIXES: [u8; 6] = [b'K', b'M', b'G', b'T', b'P', b'E'];
    let mut unit_idx = 0usize;
    let mut decimals = 2usize;

    let mut matched = false;
    while unit_idx < 5 {
        let shift = 10u32 * (unit_idx as u32 + 1);
        let unit = 1u64 << shift;
        if b < 10 * unit {
            decimals = 2;
            matched = true;
            break;
        }
        if b < 100 * unit {
            decimals = 1;
            matched = true;
            break;
        }
        if b < 1000 * unit {
            decimals = 0;
            matched = true;
            break;
        }
        unit_idx += 1;
    }
    if !matched {
        unit_idx = 5;
        decimals = 2;
    }

    let shift = 10u32 * (unit_idx as u32 + 1);
    let scale: u64 = match decimals {
        2 => 100,
        1 => 10,
        _ => 1,
    };

    let q_base = b >> shift;
    let rem_mask = (1u64 << shift) - 1;
    let rem = b & rem_mask;
    let (rem_s, eff_shift) = if shift > 20 {
        (rem >> (shift - 20), 20u32)
    } else {
        (rem, shift)
    };
    let round_add = if flags == SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT {
        1u64 << (eff_shift - 1)
    } else {
        0
    };
    let frac_total = (rem_s * scale + round_add) >> eff_shift;
    let int_part = q_base + frac_total / scale;
    let frac_part = frac_total % scale;

    write_u64_dec(out, &mut pos, int_part, 1);
    if decimals > 0 {
        push_bytes(out, &mut pos, b".");
        write_u64_dec(out, &mut pos, frac_part, decimals);
    }
    push_bytes(out, &mut pos, &[b' ', PREFIXES[unit_idx], b'B']);
    Ok(pos)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrFormatByteSizeEx(
    bytes: i64,
    flags: u32,
    dst: *mut u16,
    cch_max: u32,
) -> i32 {
    if dst.is_null() || cch_max == 0 {
        return E_INVALIDARG;
    }
    let mut tmp = [0u8; 64];
    let len = match format_byte_size_ascii(bytes, flags, &mut tmp) {
        Ok(n) => n,
        Err(hr) => return hr,
    };
    if len + 1 > cch_max as usize || len >= tmp.len() {
        return E_FAIL;
    }
    let mut i = 0;
    while i < len && i < tmp.len() {
        unsafe { *dst.add(i) = tmp[i] as u16 };
        i += 1;
    }
    unsafe { *dst.add(len) = 0 };
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrFormatByteSizeW(
    bytes: i64,
    dst: *mut u16,
    cch_max: u32,
) -> *mut u16 {
    if dst.is_null() || cch_max == 0 {
        return dst;
    }
    let hr = unsafe {
        StrFormatByteSizeEx(
            bytes,
            SFBS_FLAGS_TRUNCATE_UNDISPLAYED_DECIMAL_DIGITS,
            dst,
            cch_max,
        )
    };
    if hr < 0 { ptr::null_mut() } else { dst }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrFormatByteSize64A(
    bytes: i64,
    dst: *mut u8,
    cch_max: u32,
) -> *mut u8 {
    if dst.is_null() || cch_max == 0 {
        return dst;
    }
    let mut tmp = [0u8; 64];
    let Ok(len) = format_byte_size_ascii(
        bytes,
        SFBS_FLAGS_TRUNCATE_UNDISPLAYED_DECIMAL_DIGITS,
        &mut tmp,
    ) else {
        return ptr::null_mut();
    };
    let copy_n = {
        let m = if len < cch_max as usize {
            len
        } else {
            cch_max as usize - 1
        };
        if m < tmp.len() { m } else { tmp.len() - 1 }
    };
    let mut i = 0;
    while i < copy_n && i < tmp.len() {
        unsafe { *dst.add(i) = tmp[i] };
        i += 1;
    }
    unsafe { *dst.add(copy_n) = 0 };
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrFormatByteSizeA(
    bytes: u32,
    dst: *mut u8,
    cch_max: u32,
) -> *mut u8 {
    unsafe { StrFormatByteSize64A(bytes as i64, dst, cch_max) }
}

fn format_kb_size_ascii(bytes: i64, out: &mut [u8; 64]) -> usize {
    let kb: u64 = if bytes <= 0 {
        0
    } else {
        (bytes as u64).saturating_add(1023) >> 10
    };
    let mut pos = 0usize;
    write_u64_grouped(out, &mut pos, kb);
    push_bytes(out, &mut pos, b" KB");
    pos
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrFormatKBSizeW(
    bytes: i64,
    dst: *mut u16,
    cch_max: u32,
) -> *mut u16 {
    if dst.is_null() || cch_max == 0 {
        return ptr::null_mut();
    }
    let mut tmp = [0u8; 64];
    let len = format_kb_size_ascii(bytes, &mut tmp);
    if len + 1 > cch_max as usize || len >= tmp.len() {
        return ptr::null_mut();
    }
    let mut i = 0;
    while i < len && i < tmp.len() {
        unsafe { *dst.add(i) = tmp[i] as u16 };
        i += 1;
    }
    unsafe { *dst.add(len) = 0 };
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrFormatKBSizeA(
    bytes: i64,
    dst: *mut u8,
    cch_max: u32,
) -> *mut u8 {
    if dst.is_null() || cch_max == 0 {
        return ptr::null_mut();
    }
    let mut tmp = [0u8; 64];
    let len = format_kb_size_ascii(bytes, &mut tmp);
    if len + 1 > cch_max as usize || len >= tmp.len() {
        return ptr::null_mut();
    }
    let mut i = 0;
    while i < len && i < tmp.len() {
        unsafe { *dst.add(i) = tmp[i] };
        i += 1;
    }
    unsafe { *dst.add(len) = 0 };
    dst
}

fn write_time_class(out: &mut [u8], pos: &mut usize, val: u32, unit: &[u8], mut digits: i32) -> i32 {
    let mut num = [0u8; 16];
    let mut n = 0usize;
    let mut v = val;
    if v == 0 {
        num[0] = b'0';
        n = 1;
    } else {
        while v > 0 && n < num.len() {
            num[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
    }
    push_bytes(out, pos, b" ");
    let mut i = n;
    while i > 0 {
        i -= 1;
        let ch = if digits > 0 {
            digits -= 1;
            if i < num.len() { num[i] } else { b'0' }
        } else {
            b'0'
        };
        if *pos < out.len() {
            out[*pos] = ch;
            *pos += 1;
        }
    }
    push_bytes(out, pos, b" ");
    push_bytes(out, pos, unit);
    digits
}

fn format_time_interval_ascii(dw_ms: u32, mut digits: i32, out: &mut [u8; 128]) -> usize {
    if digits <= 0 {
        return 0;
    }
    let secs_total = dw_ms.saturating_add(500) / 1000;
    let hours = secs_total / 3600;
    let rem = secs_total - hours * 3600;
    let minutes = rem / 60;
    let seconds = rem - minutes * 60;
    let mut pos = 0usize;
    if hours > 0 {
        digits = write_time_class(out, &mut pos, hours, b"hr", digits);
    }
    if minutes > 0 && digits > 0 {
        digits = write_time_class(out, &mut pos, minutes, b"min", digits);
    }
    if digits > 0 {
        write_time_class(out, &mut pos, seconds, b"sec", digits);
    }
    pos
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrFromTimeIntervalW(
    dst: *mut u16,
    cch_max: u32,
    dw_ms: u32,
    digits: i32,
) -> i32 {
    if dst.is_null() || cch_max == 0 {
        return 0;
    }
    if digits <= 0 || cch_max == 1 {
        unsafe { *dst = 0 };
        return 0;
    }
    let mut tmp = [0u8; 128];
    let len = format_time_interval_ascii(dw_ms, digits, &mut tmp);
    let n = {
        let m = if len < cch_max as usize {
            len
        } else {
            cch_max as usize - 1
        };
        if m < tmp.len() { m } else { tmp.len() - 1 }
    };
    let mut i = 0;
    while i < n && i < tmp.len() {
        unsafe { *dst.add(i) = tmp[i] as u16 };
        i += 1;
    }
    unsafe { *dst.add(n) = 0 };
    n as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrFromTimeIntervalA(
    dst: *mut u8,
    cch_max: u32,
    dw_ms: u32,
    digits: i32,
) -> i32 {
    if dst.is_null() || cch_max == 0 {
        return 0;
    }
    if digits <= 0 || cch_max == 1 {
        unsafe { *dst = 0 };
        return 0;
    }
    let mut tmp = [0u8; 128];
    let len = format_time_interval_ascii(dw_ms, digits, &mut tmp);
    let n = {
        let m = if len < cch_max as usize {
            len
        } else {
            cch_max as usize - 1
        };
        if m < tmp.len() { m } else { tmp.len() - 1 }
    };
    let mut i = 0;
    while i < n && i < tmp.len() {
        unsafe { *dst.add(i) = tmp[i] };
        i += 1;
    }
    unsafe { *dst.add(n) = 0 };
    n as i32
}

// ---------------------------------------------------------------------------
// Basic string helpers (`StrCatW`, `StrCpyW`, `StrNCatA/W`, `SHStripMneumonic`)
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrCatW(dst: *mut u16, src: *const u16) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let dlen = unsafe { w_strlen_bounded(dst, 0x10000) };
    let slen = unsafe { w_strlen_bounded(src, 0x10000) };
    let mut i = 0;
    while i <= slen {
        unsafe { *dst.add(dlen + i) = *src.add(i) };
        i += 1;
    }
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrCpyW(dst: *mut u16, src: *const u16) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let slen = unsafe { w_strlen_bounded(src, 0x10000) };
    let mut i = 0;
    while i <= slen {
        unsafe { *dst.add(i) = *src.add(i) };
        i += 1;
    }
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrNCatA(dst: *mut u8, cat: *const u8, cch_max: i32) -> *mut u8 {
    if dst.is_null() {
        return ptr::null_mut();
    }
    if cat.is_null() || cch_max <= 0 {
        return dst;
    }
    let dlen = unsafe { c_strlen_bounded(dst, 0x10000) };
    let cap = (cch_max as usize) - 1;
    let mut i = 0usize;
    while i < cap {
        let ch = unsafe { ptr::read_volatile(cat.add(i)) };
        if ch == 0 {
            break;
        }
        unsafe { *dst.add(dlen + i) = ch };
        i += 1;
    }
    unsafe { *dst.add(dlen + i) = 0 };
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrNCatW(dst: *mut u16, cat: *const u16, cch_max: i32) -> *mut u16 {
    if dst.is_null() {
        return ptr::null_mut();
    }
    if cat.is_null() || cch_max <= 0 {
        return dst;
    }
    let dlen = unsafe { w_strlen_bounded(dst, 0x10000) };
    let cap = (cch_max as usize) - 1;
    let mut i = 0usize;
    while i < cap {
        let ch = unsafe { ptr::read_volatile(cat.add(i)) };
        if ch == 0 {
            break;
        }
        unsafe { *dst.add(dlen + i) = ch };
        i += 1;
    }
    unsafe { *dst.add(dlen + i) = 0 };
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHStripMneumonicA(s: *mut u8) -> u8 {
    if s.is_null() {
        return 0;
    }
    let mut ch = unsafe { *s };
    let mut p = s;
    loop {
        let cur = unsafe { *p };
        if cur == 0 {
            break;
        }
        if cur == b'&' {
            let next = unsafe { p.add(1) };
            let next_ch = unsafe { *next };
            if next_ch != 0 {
                if next_ch != b'&' {
                    ch = next_ch;
                }
                let tail_len = unsafe { c_strlen_bounded(next, 0x10000) } + 1;
                unsafe { ptr::copy(next, p, tail_len) };
            }
            break;
        }
        p = unsafe { p.add(1) };
    }
    ch
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHStripMneumonicW(s: *mut u16) -> u16 {
    if s.is_null() {
        return 0;
    }
    let mut ch = unsafe { *s };
    let mut p = s;
    loop {
        let cur = unsafe { *p };
        if cur == 0 {
            break;
        }
        if cur == b'&' as u16 {
            let next = unsafe { p.add(1) };
            let next_ch = unsafe { *next };
            if next_ch != 0 {
                if next_ch != b'&' as u16 {
                    ch = next_ch;
                }
                let tail_len = unsafe { w_strlen_bounded(next, 0x10000) } + 1;
                unsafe { ptr::copy(next, p, tail_len) };
            }
            break;
        }
        p = unsafe { p.add(1) };
    }
    ch
}

// ---------------------------------------------------------------------------
// STRRET conversion helpers
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrRetToBufA(
    src: *mut StrRet,
    pidl: *const u8,
    dest: *mut u8,
    len: u32,
) -> i32 {
    if src.is_null() {
        if !dest.is_null() && len > 0 {
            unsafe { *dest = 0 };
        }
        return E_FAIL;
    }
    if dest.is_null() || len == 0 {
        return E_FAIL;
    }
    unsafe { *dest = 0 };
    let u_type = unsafe { (*src).uType };
    match u_type {
        STRRET_WSTR => {
            #[cfg(all(target_os = "windows", not(test)))]
            {
                let p = unsafe { (*src).data.pOleStr };
                if !p.is_null() {
                    unsafe { wide_to_ansi_buf(p, dest, len as usize) };
                    unsafe { CoTaskMemFree(p as *mut c_void) };
                }
                S_OK
            }
            #[cfg(not(all(target_os = "windows", not(test))))]
            {
                E_NOTIMPL
            }
        }
        STRRET_CSTR => {
            let c_ptr = unsafe { (*src).data.cStr.as_ptr() };
            let n = unsafe { c_strlen_bounded(c_ptr, (len as usize).saturating_sub(1).min(MAX_PATH)) };
            let mut i = 0;
            while i < n {
                unsafe { *dest.add(i) = *c_ptr.add(i) };
                i += 1;
            }
            unsafe { *dest.add(n) = 0 };
            S_OK
        }
        STRRET_OFFSET => {
            if !pidl.is_null() {
                let off = unsafe { (*src).data.uOffset } as usize;
                let s_ptr = unsafe { pidl.add(off) };
                let n = unsafe { c_strlen_bounded(s_ptr, (len as usize).saturating_sub(1)) };
                let mut i = 0;
                while i < n {
                    unsafe { *dest.add(i) = *s_ptr.add(i) };
                    i += 1;
                }
                unsafe { *dest.add(n) = 0 };
            }
            S_OK
        }
        _ => E_FAIL,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrRetToBufW(
    src: *mut StrRet,
    pidl: *const u8,
    dest: *mut u16,
    len: u32,
) -> i32 {
    if dest.is_null() || len == 0 {
        return E_FAIL;
    }
    unsafe { *dest = 0 };
    if src.is_null() {
        return E_FAIL;
    }
    let u_type = unsafe { (*src).uType };
    match u_type {
        STRRET_WSTR => {
            let p = unsafe { (*src).data.pOleStr };
            if p.is_null() {
                return E_FAIL;
            }
            let src_len = unsafe { w_strlen_bounded(p, 0x10000) };
            let cap = len as usize;
            let copy_n = if src_len < cap { src_len } else { cap - 1 };
            let mut i = 0;
            while i < copy_n {
                unsafe { *dest.add(i) = *p.add(i) };
                i += 1;
            }
            unsafe { *dest.add(copy_n) = 0 };
            #[cfg(all(target_os = "windows", not(test)))]
            unsafe {
                CoTaskMemFree(p as *mut c_void);
            }
            if cap <= src_len {
                unsafe { *dest = 0 };
                #[cfg(all(target_os = "windows", not(test)))]
                return E_NOT_SUFFICIENT_BUFFER;
                #[cfg(not(all(target_os = "windows", not(test))))]
                return 0x8007_007Au32 as i32;
            }
            S_OK
        }
        STRRET_CSTR | STRRET_OFFSET => {
            #[cfg(all(target_os = "windows", not(test)))]
            {
                let c_ptr = if u_type == STRRET_CSTR {
                    unsafe { (*src).data.cStr.as_ptr() }
                } else if !pidl.is_null() {
                    unsafe { pidl.add((*src).data.uOffset as usize) }
                } else {
                    return S_OK;
                };
                let ok = unsafe { MultiByteToWideChar(CP_ACP, 0, c_ptr, -1, dest, len as i32) };
                if ok == 0 {
                    unsafe { *dest.add(len as usize - 1) = 0 };
                }
                S_OK
            }
            #[cfg(not(all(target_os = "windows", not(test))))]
            {
                let _ = pidl;
                E_NOTIMPL
            }
        }
        _ => E_FAIL,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrRetToStrA(
    src: *mut StrRet,
    pidl: *const u8,
    ppsz_name: *mut *mut u8,
) -> i32 {
    if ppsz_name.is_null() {
        return E_INVALIDARG;
    }
    unsafe { *ppsz_name = ptr::null_mut() };
    if src.is_null() {
        return E_FAIL;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let u_type = unsafe { (*src).uType };
        match u_type {
            STRRET_WSTR => {
                let p = unsafe { (*src).data.pOleStr };
                let hr = if !p.is_null() {
                    let needed = unsafe {
                        WideCharToMultiByte(CP_ACP, 0, p, -1, ptr::null_mut(), 0, ptr::null(), ptr::null_mut())
                    };
                    if needed > 0 {
                        let out = unsafe { CoTaskMemAlloc(needed as usize) as *mut u8 };
                        if !out.is_null() {
                            unsafe {
                                WideCharToMultiByte(CP_ACP, 0, p, -1, out, needed, ptr::null(), ptr::null_mut());
                                *ppsz_name = out;
                            }
                            S_OK
                        } else {
                            E_OUTOFMEMORY
                        }
                    } else {
                        E_OUTOFMEMORY
                    }
                } else {
                    E_OUTOFMEMORY
                };
                if !p.is_null() {
                    unsafe { CoTaskMemFree(p as *mut c_void) };
                }
                hr
            }
            STRRET_CSTR | STRRET_OFFSET => {
                let c_ptr = if u_type == STRRET_CSTR {
                    unsafe { (*src).data.cStr.as_ptr() }
                } else if !pidl.is_null() {
                    unsafe { pidl.add((*src).data.uOffset as usize) }
                } else {
                    return E_OUTOFMEMORY;
                };
                let n = unsafe { c_strlen_bounded(c_ptr, 0x10000) } + 1;
                let out = unsafe { CoTaskMemAlloc(n) as *mut u8 };
                if out.is_null() {
                    return E_OUTOFMEMORY;
                }
                unsafe {
                    ptr::copy_nonoverlapping(c_ptr, out, n);
                    *ppsz_name = out;
                }
                S_OK
            }
            _ => E_FAIL,
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (pidl, E_OUTOFMEMORY);
        E_NOTIMPL
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrRetToStrW(
    src: *mut StrRet,
    pidl: *const u8,
    ppsz_name: *mut *mut u16,
) -> i32 {
    if ppsz_name.is_null() {
        return E_INVALIDARG;
    }
    unsafe { *ppsz_name = ptr::null_mut() };
    if src.is_null() {
        return E_FAIL;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let u_type = unsafe { (*src).uType };
        match u_type {
            STRRET_WSTR => {
                let p = unsafe { (*src).data.pOleStr };
                let hr = unsafe { SHStrDupW(p, ppsz_name) };
                if !p.is_null() {
                    unsafe { CoTaskMemFree(p as *mut c_void) };
                }
                hr
            }
            STRRET_CSTR => unsafe { SHStrDupA((*src).data.cStr.as_ptr(), ppsz_name) },
            STRRET_OFFSET => {
                if pidl.is_null() {
                    return E_FAIL;
                }
                unsafe { SHStrDupA(pidl.add((*src).data.uOffset as usize), ppsz_name) }
            }
            _ => E_FAIL,
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = pidl;
        E_NOTIMPL
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn StrRetToBSTR(
    src: *mut StrRet,
    pidl: *const u8,
    bstr_out: *mut *mut u16,
) -> i32 {
    if bstr_out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { *bstr_out = ptr::null_mut() };
    if src.is_null() {
        return E_FAIL;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let u_type = unsafe { (*src).uType };
        match u_type {
            STRRET_WSTR => {
                let p = unsafe { (*src).data.pOleStr };
                let b = unsafe { SysAllocString(p) };
                if !p.is_null() {
                    unsafe { CoTaskMemFree(p as *mut c_void) };
                }
                if b.is_null() {
                    return E_FAIL;
                }
                unsafe { *bstr_out = b };
                S_OK
            }
            STRRET_CSTR | STRRET_OFFSET => {
                let c_ptr = if u_type == STRRET_CSTR {
                    unsafe { (*src).data.cStr.as_ptr() }
                } else if !pidl.is_null() {
                    unsafe { pidl.add((*src).data.uOffset as usize) }
                } else {
                    return E_OUTOFMEMORY;
                };
                let mut wide_ptr: *mut u16 = ptr::null_mut();
                let hr = unsafe { SHStrDupA(c_ptr, &mut wide_ptr) };
                if hr < 0 || wide_ptr.is_null() {
                    return E_OUTOFMEMORY;
                }
                let b = unsafe { SysAllocString(wide_ptr) };
                unsafe { CoTaskMemFree(wide_ptr as *mut c_void) };
                if b.is_null() {
                    return E_OUTOFMEMORY;
                }
                unsafe { *bstr_out = b };
                S_OK
            }
            _ => E_FAIL,
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = pidl;
        E_NOTIMPL
    }
}

// ---------------------------------------------------------------------------
// COM helpers (`ConnectToConnectionPoint`, `IUnknown_*`, `SHIsSameObject`)
// ---------------------------------------------------------------------------

#[cfg(all(target_os = "windows", not(test)))]
#[repr(C)]
struct IUnknownVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: usize,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[cfg(all(target_os = "windows", not(test)))]
#[repr(C)]
struct IUnknownObj {
    vtbl: *const IUnknownVtbl,
}

#[cfg(all(target_os = "windows", not(test)))]
#[repr(C)]
struct IConnectionPointContainerVtbl {
    unk: IUnknownVtbl,
    enum_cp: usize,
    find_cp: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
}

#[cfg(all(target_os = "windows", not(test)))]
#[repr(C)]
struct IConnectionPointVtbl {
    unk: IUnknownVtbl,
    get_conn_iface: usize,
    get_container: usize,
    advise: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut u32) -> i32,
    unadvise: unsafe extern "system" fn(*mut c_void, u32) -> i32,
}

#[cfg(all(target_os = "windows", not(test)))]
#[repr(C)]
struct IOneMethodVtbl {
    unk: IUnknownVtbl,
    method: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
}

#[cfg(all(target_os = "windows", not(test)))]
unsafe fn qi(obj: *mut c_void, iid: &Guid, out: *mut *mut c_void) -> i32 {
    let vtbl = unsafe { &*(*(obj as *mut IUnknownObj)).vtbl };
    unsafe { (vtbl.query_interface)(obj, iid, out) }
}

#[cfg(all(target_os = "windows", not(test)))]
unsafe fn release(obj: *mut c_void) {
    let vtbl = unsafe { &*(*(obj as *mut IUnknownObj)).vtbl };
    unsafe { (vtbl.release)(obj) };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConnectToConnectionPoint(
    unk_sink: *mut c_void,
    riid: *const Guid,
    connect: i32,
    unk_cpc: *mut c_void,
    cookie: *mut u32,
    pp_cp: *mut *mut c_void,
) -> i32 {
    if unk_cpc.is_null() || (connect != 0 && unk_sink.is_null()) || riid.is_null() || cookie.is_null() {
        return E_FAIL;
    }
    if !pp_cp.is_null() {
        unsafe { *pp_cp = ptr::null_mut() };
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut container: *mut c_void = ptr::null_mut();
        let mut hr = unsafe { qi(unk_cpc, &IID_IConnectionPointContainer, &mut container) };
        if hr >= 0 && !container.is_null() {
            let mut cp: *mut c_void = ptr::null_mut();
            let cpc_vtbl = unsafe { &*(*(container as *mut *const IConnectionPointContainerVtbl)) };
            hr = unsafe { (cpc_vtbl.find_cp)(container, riid, &mut cp) };
            if hr >= 0 && !cp.is_null() {
                let cp_vtbl = unsafe { &*(*(cp as *mut *const IConnectionPointVtbl)) };
                if connect == 0 {
                    hr = unsafe { (cp_vtbl.unadvise)(cp, *cookie) };
                } else {
                    hr = unsafe { (cp_vtbl.advise)(cp, unk_sink, cookie) };
                }
                if hr < 0 {
                    unsafe { *cookie = 0 };
                }
                if !pp_cp.is_null() && hr >= 0 {
                    unsafe { *pp_cp = cp };
                } else {
                    unsafe { release(cp) };
                }
            }
            unsafe { release(container) };
        }
        hr
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        E_NOTIMPL
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn IUnknown_GetWindow(unk: *mut c_void, phwnd: *mut isize) -> i32 {
    if unk.is_null() {
        return E_FAIL;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut ole: *mut c_void = ptr::null_mut();
        let mut hr = unsafe { qi(unk, &IID_IOleWindow, &mut ole) };
        if hr < 0 {
            hr = unsafe { qi(unk, &IID_IShellView, &mut ole) };
        }
        if hr < 0 {
            hr = unsafe { qi(unk, &IID_IInternetSecurityMgrSite, &mut ole) };
        }
        if hr >= 0 && !ole.is_null() {
            let vtbl = unsafe { &*(*(ole as *mut *const IOneMethodVtbl)) };
            hr = unsafe { (vtbl.method)(ole, phwnd as *mut c_void) };
            unsafe { release(ole) };
        }
        hr
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = phwnd;
        E_NOTIMPL
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn IUnknown_SetOwner(iface: *mut c_void, unk: *mut c_void) -> i32 {
    if iface.is_null() {
        return E_FAIL;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut svc: *mut c_void = ptr::null_mut();
        let mut hr = unsafe { qi(iface, &IID_IShellService, &mut svc) };
        if hr == S_OK && !svc.is_null() {
            let vtbl = unsafe { &*(*(svc as *mut *const IOneMethodVtbl)) };
            hr = unsafe { (vtbl.method)(svc, unk) };
            unsafe { release(svc) };
        }
        hr
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = unk;
        E_NOTIMPL
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn IUnknown_GetClassID(unk: *mut c_void, clsid: *mut Guid) -> i32 {
    if unk.is_null() {
        if !clsid.is_null() {
            unsafe { ptr::write_bytes(clsid, 0, 1) };
        }
        return E_FAIL;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut persist: *mut c_void = ptr::null_mut();
        let mut hr = unsafe { qi(unk, &IID_IPersist, &mut persist) };
        if hr != S_OK {
            hr = unsafe { qi(unk, &IID_IPersistFolder, &mut persist) };
        }
        if hr == S_OK && !persist.is_null() {
            let vtbl = unsafe { &*(*(persist as *mut *const IOneMethodVtbl)) };
            hr = unsafe { (vtbl.method)(persist, clsid as *mut c_void) };
            unsafe { release(persist) };
        }
        hr
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        E_NOTIMPL
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHIsSameObject(a: *mut c_void, b: *mut c_void) -> i32 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    if a == b {
        return 1;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut u1: *mut c_void = ptr::null_mut();
        let mut u2: *mut c_void = ptr::null_mut();
        if unsafe { qi(a, &IID_IUnknown, &mut u1) } != S_OK || u1.is_null() {
            return 0;
        }
        if unsafe { qi(b, &IID_IUnknown, &mut u2) } != S_OK || u2.is_null() {
            unsafe { release(u1) };
            return 0;
        }
        let same = (u1 == u2) as i32;
        unsafe {
            release(u1);
            release(u2);
        }
        same
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        0
    }
}

// ---------------------------------------------------------------------------
// Formatting / printf / MessageBox helpers
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "system" fn wvnsprintfA(
    buffer: *mut u8,
    maxlen: i32,
    spec: *const u8,
    args: *const u8,
) -> i32 {
    if buffer.is_null() || maxlen == 0 {
        return -1;
    }
    if maxlen < 0 {
        unsafe { *buffer = 0 };
        return -1;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let Some(f) = (unsafe { NTDLL_VSNPRINTF }) else {
            unsafe { *buffer = 0 };
            return -1;
        };
        let ret = unsafe { f(buffer, maxlen as usize, spec, args) };
        if ret == -1 {
            unsafe { *buffer.add(maxlen as usize - 1) = 0 };
        }
        ret
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (spec, args);
        -1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn wvnsprintfW(
    buffer: *mut u16,
    maxlen: i32,
    spec: *const u16,
    args: *const u8,
) -> i32 {
    if buffer.is_null() || maxlen == 0 {
        return -1;
    }
    if maxlen < 0 {
        unsafe { *buffer = 0 };
        return -1;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let Some(f) = (unsafe { NTDLL_VSNWPRINTF }) else {
            unsafe { *buffer = 0 };
            return -1;
        };
        let ret = unsafe { f(buffer, maxlen as usize, spec, args) };
        if ret == -1 {
            unsafe { *buffer.add(maxlen as usize - 1) = 0 };
        }
        ret
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (spec, args);
        -1
    }
}

#[cfg(all(target_os = "windows", not(test)))]
#[unsafe(no_mangle)]
unsafe extern "system" fn shell_message_box_w_v(
    hinst: isize,
    hwnd: isize,
    text: *const u16,
    caption: *const u16,
    utype: u32,
    args: *const u8,
) -> i32 {
    if text.is_null() {
        return 0;
    }
    let mut title_buf = [0u16; 100];
    let psz_title = if caption.is_null() {
        ptr::null()
    } else if is_int_resource_w(caption) {
        let len = unsafe {
            LoadStringW(hinst, (caption as usize & 0xFFFF) as u32, title_buf.as_mut_ptr(), 100)
        };
        if len <= 0 {
            ptr::null()
        } else {
            title_buf.as_ptr()
        }
    } else {
        caption
    };
    let mut text_buf = [0u16; 256];
    let psz_text = if is_int_resource_w(text) {
        let len = unsafe { LoadStringW(hinst, (text as usize & 0xFFFF) as u32, text_buf.as_mut_ptr(), 256) };
        if len <= 0 {
            return 0;
        }
        text_buf.as_ptr()
    } else {
        text
    };
    let mut formatted: *mut u16 = ptr::null_mut();
    let mut va = args;
    let fm_len = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_STRING,
            psz_text as *const c_void,
            0,
            0,
            &mut formatted,
            0,
            &mut va as *mut *const u8 as *const c_void,
        )
    };
    if fm_len == 0 || formatted.is_null() {
        if !formatted.is_null() {
            unsafe { LocalFree(formatted as *mut c_void) };
        }
        return 0;
    }
    let ret = unsafe { MessageBoxW(hwnd, formatted, psz_title, utype) };
    unsafe { LocalFree(formatted as *mut c_void) };
    ret
}

#[cfg(all(target_os = "windows", not(test)))]
#[unsafe(no_mangle)]
unsafe extern "system" fn shell_message_box_a_v(
    hinst: isize,
    hwnd: isize,
    text: *const u8,
    caption: *const u8,
    utype: u32,
    args: *const u8,
) -> i32 {
    if text.is_null() {
        return 0;
    }
    let mut title_buf = [0u8; 100];
    let psz_title = if caption.is_null() {
        ptr::null()
    } else if is_int_resource_a(caption) {
        let len = unsafe {
            LoadStringA(hinst, (caption as usize & 0xFFFF) as u32, title_buf.as_mut_ptr(), 100)
        };
        if len <= 0 {
            ptr::null()
        } else {
            title_buf.as_ptr()
        }
    } else {
        caption
    };
    let mut text_buf = [0u8; 256];
    let psz_text = if is_int_resource_a(text) {
        let len = unsafe { LoadStringA(hinst, (text as usize & 0xFFFF) as u32, text_buf.as_mut_ptr(), 256) };
        if len <= 0 {
            return 0;
        }
        text_buf.as_ptr()
    } else {
        text
    };
    let mut formatted: *mut u8 = ptr::null_mut();
    let mut va = args;
    let fm_len = unsafe {
        FormatMessageA(
            FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_STRING,
            psz_text as *const c_void,
            0,
            0,
            &mut formatted,
            0,
            &mut va as *mut *const u8 as *const c_void,
        )
    };
    if fm_len == 0 || formatted.is_null() {
        if !formatted.is_null() {
            unsafe { LocalFree(formatted as *mut c_void) };
        }
        return 0;
    }
    let ret = unsafe { MessageBoxA(hwnd, formatted, psz_title, utype) };
    unsafe { LocalFree(formatted as *mut c_void) };
    ret
}

#[cfg(all(target_os = "windows", not(test)))]
core::arch::global_asm!(
    ".globl wnsprintfA",
    "wnsprintfA:",
    "    mov [rsp + 32], r9",
    "    lea r9, [rsp + 32]",
    "    jmp wvnsprintfA",
    ".globl wnsprintfW",
    "wnsprintfW:",
    "    mov [rsp + 32], r9",
    "    lea r9, [rsp + 32]",
    "    jmp wvnsprintfW",
    ".globl ShellMessageBoxA",
    "ShellMessageBoxA:",
    "    .seh_proc ShellMessageBoxA",
    "    sub rsp, 56",
    "    .seh_stackalloc 56",
    "    .seh_endprologue",
    "    mov eax, dword ptr [rsp + 96]",
    "    mov dword ptr [rsp + 32], eax",
    "    lea rax, [rsp + 104]",
    "    mov [rsp + 40], rax",
    "    call shell_message_box_a_v",
    "    add rsp, 56",
    "    ret",
    "    .seh_endproc",
    ".globl ShellMessageBoxW",
    "ShellMessageBoxW:",
    "    .seh_proc ShellMessageBoxW",
    "    sub rsp, 56",
    "    .seh_stackalloc 56",
    "    .seh_endprologue",
    "    mov eax, dword ptr [rsp + 96]",
    "    mov dword ptr [rsp + 32], eax",
    "    lea rax, [rsp + 104]",
    "    mov [rsp + 40], rax",
    "    call shell_message_box_w_v",
    "    add rsp, 56",
    "    ret",
    "    .seh_endproc",
);

#[cfg(all(target_os = "windows", not(test)))]
unsafe extern "C" {
    pub fn wnsprintfA(out: *mut u8, limit: i32, fmt: *const u8, ...) -> i32;
    pub fn wnsprintfW(out: *mut u16, limit: i32, fmt: *const u16, ...) -> i32;
    pub fn ShellMessageBoxA(
        hinst: isize,
        hwnd: isize,
        text: *const u8,
        caption: *const u8,
        utype: u32,
        ...
    ) -> i32;
    pub fn ShellMessageBoxW(
        hinst: isize,
        hwnd: isize,
        text: *const u16,
        caption: *const u16,
        utype: u32,
        ...
    ) -> i32;
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHMessageBoxCheckW(
    _hwnd: isize,
    _text: *const u16,
    _title: *const u16,
    _dw_type: u32,
    i_ret: isize,
    psz_id: *const u16,
) -> isize {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if !psz_id.is_null() {
            let mut key = [0u16; 96];
            unsafe {
                copy_ascii_to_u16(
                    key.as_mut_ptr(),
                    key.len(),
                    b"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\DontShowMeThisDialogAgain",
                );
            }
            if unsafe { SHRegGetBoolUSValueW(key.as_ptr(), psz_id, 0, 1) } == 0 {
                return i_ret;
            }
        }
    }
    let _ = psz_id;
    i_ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHMessageBoxCheckA(
    hwnd: isize,
    _text: *const u8,
    _title: *const u8,
    dw_type: u32,
    i_ret: isize,
    psz_id: *const u8,
) -> isize {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut id_w = [0u16; MAX_PATH];
        let id_ptr = if !psz_id.is_null() {
            unsafe { MultiByteToWideChar(CP_ACP, 0, psz_id, -1, id_w.as_mut_ptr(), MAX_PATH as i32) };
            id_w.as_ptr()
        } else {
            ptr::null()
        };
        unsafe { SHMessageBoxCheckW(hwnd, ptr::null(), ptr::null(), dw_type, i_ret, id_ptr) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (hwnd, dw_type, psz_id);
        i_ret
    }
}

// ---------------------------------------------------------------------------
// Date/time, DLL version, platform, menus, window helpers, ML wrappers
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHFormatDateTimeW(
    file_time: *const c_void,
    flags: *mut u32,
    buf: *mut u16,
    size: u32,
) -> i32 {
    if buf.is_null() || size == 0 || file_time.is_null() {
        return 0;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let fmt_flags = if flags.is_null() {
            FDTF_DEFAULT
        } else {
            unsafe { *flags }
        };
        let mut st: SystemTime = unsafe { core::mem::zeroed() };
        unsafe {
            FileTimeToSystemTime(file_time as *const FileTime, &mut st);
            SystemTimeToTzSpecificLocalTime(ptr::null(), &st, &mut st);
        }
        let mut ret = 0i32;
        if (fmt_flags & (FDTF_LONGDATE | FDTF_SHORTDATE)) != 0 {
            let date_flag = if (fmt_flags & FDTF_LONGDATE) != 0 {
                DATE_LONGDATE
            } else {
                DATE_SHORTDATE
            };
            ret = unsafe { GetDateFormatW(LOCALE_USER_DEFAULT, date_flag, &st, ptr::null(), buf, size as i32) };
            if ret <= 0 || ret as u32 >= size {
                return ret;
            }
            if (fmt_flags & (FDTF_LONGTIME | FDTF_SHORTTIME)) != 0 {
                if (fmt_flags & FDTF_LONGDATE) != 0 && (ret as u32) + 2 < size {
                    unsafe {
                        *buf.add(ret as usize - 1) = b',' as u16;
                        *buf.add(ret as usize) = b' ' as u16;
                        *buf.add(ret as usize + 1) = 0;
                    }
                    ret += 2;
                } else if (ret as u32) + 1 < size {
                    unsafe {
                        *buf.add(ret as usize - 1) = b' ' as u16;
                        *buf.add(ret as usize) = 0;
                    }
                    ret += 1;
                }
            }
        }
        if (fmt_flags & (FDTF_LONGTIME | FDTF_SHORTTIME)) != 0 {
            let time_flag = if (fmt_flags & FDTF_LONGTIME) != 0 {
                0
            } else {
                TIME_NOSECONDS
            };
            if ret > 0 {
                ret -= 1;
            }
            let rem = (size as i32) - ret;
            if rem > 0 {
                let t = unsafe {
                    GetTimeFormatW(
                        LOCALE_USER_DEFAULT,
                        time_flag,
                        &st,
                        ptr::null(),
                        buf.add(ret as usize),
                        rem,
                    )
                };
                if t > 0 {
                    ret += t;
                }
            }
        }
        ret
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = flags;
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHFormatDateTimeA(
    file_time: *const c_void,
    flags: *mut u32,
    buf: *mut u8,
    size: u32,
) -> i32 {
    if buf.is_null() || size == 0 || file_time.is_null() {
        return 0;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let cap = (size as usize).min(256);
        let mut wide = [0u16; 256];
        let ret = unsafe { SHFormatDateTimeW(file_time, flags, wide.as_mut_ptr(), cap as u32) };
        if ret != 0 {
            unsafe { wide_to_ansi_buf(wide.as_ptr(), buf, size as usize) }
        } else {
            0
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = flags;
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetVersion(pdvi: *mut DllVersionInfo) -> i32 {
    if pdvi.is_null() {
        return E_INVALIDARG;
    }
    let cb = unsafe { (*pdvi).cbSize };
    if cb < 20 {
        return E_INVALIDARG;
    }
    unsafe {
        (*pdvi).dwMajorVersion = 6;
        (*pdvi).dwMinorVersion = 0;
        (*pdvi).dwBuildNumber = 2900;
        (*pdvi).dwPlatformID = 1; // DLLVER_PLATFORM_WINDOWS
    }
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn WhichPlatform() -> u32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let cached = PLATFORM_STATE.load(Ordering::Relaxed);
        if cached != PLATFORM_UNKNOWN {
            return cached;
        }
        let mut state = PLATFORM_BROWSERONLY;
        let h_shell = unsafe { LoadLibraryA(b"shell32.dll\0".as_ptr()) };
        if h_shell != 0 {
            let fp = unsafe { GetProcAddress(h_shell, b"DllGetVersion\0".as_ptr()) };
            state = if !fp.is_null() {
                PLATFORM_INTEGRATED
            } else {
                PLATFORM_BROWSERONLY
            };
            unsafe { FreeLibrary(h_shell) };
        }
        let mut hkey: usize = 0;
        if unsafe {
            RegOpenKeyExA(
                HKEY_LOCAL_MACHINE,
                b"Software\\Microsoft\\Internet Explorer\0".as_ptr(),
                0,
                KEY_ALL_ACCESS,
                &mut hkey,
            )
        } == 0
        {
            let mut data: u32 = 0;
            let mut sz: u32 = 4;
            let q = unsafe {
                RegQueryValueExA(
                    hkey,
                    b"IntegratedBrowser\0".as_ptr(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut data as *mut u32 as *mut u8,
                    &mut sz,
                )
            };
            if q == 0 && state == PLATFORM_BROWSERONLY {
                unsafe { RegDeleteValueA(hkey, b"IntegratedBrowser\0".as_ptr()) };
            } else if q != 0 && state == PLATFORM_INTEGRATED {
                let one: u32 = 1;
                unsafe {
                    RegSetValueExA(
                        hkey,
                        b"IntegratedBrowser\0".as_ptr(),
                        0,
                        REG_DWORD,
                        &one as *const u32 as *const u8,
                        4,
                    );
                }
            }
            unsafe { RegCloseKey(hkey) };
        }
        PLATFORM_STATE.store(state, Ordering::Relaxed);
        state
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        2
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn MLLoadLibraryA(
    new_mod: *const u8,
    inst: isize,
    _cross_cp: u32,
) -> isize {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if new_mod.is_null() {
            return 0;
        }
        let mut mod_path = [0u8; 2 * MAX_PATH];
        let len = unsafe { GetModuleFileNameA(inst, mod_path.as_mut_ptr(), mod_path.len() as u32) } as usize;
        if len == 0 || len >= mod_path.len() {
            return 0;
        }
        let mut sep = len;
        let mut found = false;
        while sep > 0 {
            sep -= 1;
            if mod_path[sep] == b'\\' {
                found = true;
                break;
            }
        }
        if !found {
            return 0;
        }
        let nlen = unsafe { c_strlen_bounded(new_mod, mod_path.len() - sep - 1) };
        let base = sep + 1;
        if base + nlen >= mod_path.len() {
            return 0;
        }
        let mut i = 0;
        while i < nlen && base + i < mod_path.len() {
            mod_path[base + i] = unsafe { *new_mod.add(i) };
            i += 1;
        }
        if base + nlen < mod_path.len() {
            mod_path[base + nlen] = 0;
        }
        unsafe { LoadLibraryA(mod_path.as_ptr()) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (new_mod, inst);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn MLLoadLibraryW(
    new_mod: *const u16,
    inst: isize,
    _cross_cp: u32,
) -> isize {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if new_mod.is_null() {
            return 0;
        }
        let mut mod_path = [0u16; 2 * MAX_PATH];
        let len = unsafe { GetModuleFileNameW(inst, mod_path.as_mut_ptr(), mod_path.len() as u32) } as usize;
        if len == 0 || len >= mod_path.len() {
            return 0;
        }
        let mut sep = len;
        let mut found = false;
        while sep > 0 {
            sep -= 1;
            if mod_path[sep] == b'\\' as u16 {
                found = true;
                break;
            }
        }
        if !found {
            return 0;
        }
        let nlen = unsafe { w_strlen_bounded(new_mod, mod_path.len() - sep - 1) };
        let base = sep + 1;
        if base + nlen >= mod_path.len() {
            return 0;
        }
        let mut i = 0;
        while i < nlen && base + i < mod_path.len() {
            mod_path[base + i] = unsafe { *new_mod.add(i) };
            i += 1;
        }
        if base + nlen < mod_path.len() {
            mod_path[base + nlen] = 0;
        }
        unsafe { LoadLibraryW(mod_path.as_ptr()) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (new_mod, inst);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn MLFreeLibrary(hmodule: isize) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        unsafe { FreeLibrary(hmodule) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = hmodule;
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHSendMessageBroadcastA(
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        unsafe { SendMessageTimeoutA(HWND_BROADCAST, msg, wparam, lparam, SMTO_ABORTIFHUNG, 2000, ptr::null_mut()) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (msg, wparam, lparam);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHSendMessageBroadcastW(
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        unsafe { SendMessageTimeoutW(HWND_BROADCAST, msg, wparam, lparam, SMTO_ABORTIFHUNG, 2000, ptr::null_mut()) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (msg, wparam, lparam);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHIsChildOrSelf(parent: isize, child: isize) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if parent == 0 || child == 0 {
            return 0;
        }
        if parent == child {
            return 1;
        }
        unsafe { IsChild(parent, child) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        if parent != 0 && parent == child { 1 } else { 0 }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHSetWindowBits(
    hwnd: isize,
    offset: i32,
    mask: u32,
    flags: u32,
) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let ret = unsafe { GetWindowLongW(hwnd, offset) };
        let new_flags = ((flags & mask) | ((ret as u32) & !mask)) as i32;
        if new_flags != ret {
            unsafe { SetWindowLongW(hwnd, offset, new_flags) }
        } else {
            ret
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (hwnd, offset, mask, flags);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHSetParentHwnd(hwnd: isize, parent: isize) -> isize {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if unsafe { GetParent(hwnd) } == parent {
            return 0;
        }
        if parent != 0 {
            unsafe { SHSetWindowBits(hwnd, GWL_STYLE, WS_CHILD | WS_POPUP, WS_CHILD) };
            unsafe { SetParent(hwnd, parent) }
        } else {
            unsafe { SHSetWindowBits(hwnd, GWL_STYLE, WS_CHILD | WS_POPUP, WS_POPUP) };
            0
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (hwnd, parent);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetMenuPosFromID(hmenu: isize, wid: u32) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let count = unsafe { GetMenuItemCount(hmenu) };
        let mut i = 0i32;
        while i < count {
            let mut mi: MenuItemInfoW = unsafe { core::mem::zeroed() };
            mi.cbSize = core::mem::size_of::<MenuItemInfoW>() as u32;
            mi.fMask = MIIM_ID;
            if unsafe { GetMenuItemInfoW(hmenu, i as u32, 1, &mut mi) } != 0 && mi.wID == wid {
                return i;
            }
            i += 1;
        }
        -1
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (hmenu, wid);
        -1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHMenuIndexFromID(hmenu: isize, uid: u32) -> i32 {
    unsafe { GetMenuPosFromID(hmenu, uid) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHCreateShellPalette(hdc: isize) -> isize {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        unsafe { CreateHalftonePalette(hdc) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = hdc;
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHGetInverseCMAP(dest: *mut u32, size: u32) -> i32 {
    if dest.is_null() {
        return E_INVALIDARG;
    }
    if size == 4 {
        unsafe { *dest = 0xABBA_1249 };
    }
    S_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHDeleteOrphanKeyA(hkey: usize, subkey: *const u8) -> u32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut hsub: usize = 0;
        let mut ret = unsafe { RegOpenKeyExA(hkey, subkey, 0, KEY_READ, &mut hsub) };
        if ret == 0 {
            let mut keys = 0u32;
            let mut vals = 0u32;
            ret = unsafe {
                RegQueryInfoKeyA(
                    hsub,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut keys,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut vals,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if ret == 0 && keys == 0 && vals == 0 {
                ret = unsafe { RegDeleteKeyA(hkey, subkey) };
            }
            unsafe { RegCloseKey(hsub) };
        }
        ret
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (hkey, subkey);
        5
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHDeleteOrphanKeyW(hkey: usize, subkey: *const u16) -> u32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut hsub: usize = 0;
        let mut ret = unsafe { RegOpenKeyExW(hkey, subkey, 0, KEY_READ, &mut hsub) };
        if ret == 0 {
            let mut keys = 0u32;
            let mut vals = 0u32;
            ret = unsafe {
                RegQueryInfoKeyW(
                    hsub,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut keys,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut vals,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if ret == 0 && keys == 0 && vals == 0 {
                ret = unsafe { RegDeleteKeyW(hkey, subkey) };
            }
            unsafe { RegCloseKey(hsub) };
        }
        ret
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (hkey, subkey);
        5
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHGetViewStatePropertyBag(
    _pidl: *const c_void,
    _bag_name: *const u16,
    _flags: u32,
    _riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if !ppv.is_null() {
        unsafe { *ppv = ptr::null_mut() };
    }
    E_NOTIMPL
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHAutoComplete(_hwnd_edit: isize, _flags: u32) -> i32 {
    E_NOTIMPL
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHCreateStreamWrapper(
    _streams: *mut *mut c_void,
    _count: u32,
    _mode: u32,
    pp_stm: *mut *mut c_void,
) -> i32 {
    if !pp_stm.is_null() {
        unsafe { *pp_stm = ptr::null_mut() };
    }
    E_NOTIMPL
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHIsLowMemoryMachine(_kind: u32) -> i32 {
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHRegisterValidateTemplate(_filename: *const u16, _unk: i32) -> i32 {
    E_NOTIMPL
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHSkipJunction(_pbc: *mut c_void, _clsid: *const Guid) -> i32 {
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn _SHGetInstanceExplorer(pp_unk: *mut *mut c_void) -> i32 {
    if !pp_unk.is_null() {
        unsafe { *pp_unk = ptr::null_mut() };
    }
    E_FAIL
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetStringType3ExW(
    src: *const u16,
    count: i32,
    ctype: *mut u16,
) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        unsafe { GetStringTypeW(CT_CTYPE3, src, count, ctype) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (src, count, ctype);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHInterlockedCompareExchange(
    dest: *mut *mut c_void,
    xchg: *mut c_void,
    compare: *mut c_void,
) -> *mut c_void {
    if dest.is_null() {
        return ptr::null_mut();
    }
    use core::sync::atomic::{AtomicPtr, Ordering as AOrd};
    let atom = unsafe { &*(dest as *const AtomicPtr<c_void>) };
    match atom.compare_exchange(compare, xchg, AOrd::SeqCst, AOrd::SeqCst) {
        Ok(prev) | Err(prev) => prev,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CLSIDFromStringWrap(idstr: *const u16, id: *mut Guid) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        unsafe { CLSIDFromString(idstr, id) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (idstr, id);
        E_NOTIMPL
    }
}

/// Computes the safe NUL-termination wchar index within a `size + 1` wchar source buffer.
#[inline]
pub(crate) const fn reg_ui_nul_index(size: u32, sz_bytes: u32) -> usize {
    let wchars = (sz_bytes as usize) / 2;
    let cap = size as usize;
    if wchars < cap { wchars } else { cap }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHLoadRegUIStringW(
    hkey: usize,
    value: *const u16,
    buf: *mut u16,
    size: u32,
) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if buf.is_null() || size == 0 {
            return E_FAIL;
        }
        let mut reg_type = 0u32;
        let Some(mut sz_bytes) = size.checked_mul(2) else {
            return E_FAIL;
        };
        let Some(alloc_bytes) = (size as usize).checked_add(1).and_then(|c| c.checked_mul(2)) else {
            return E_FAIL;
        };
        let src_buf = unsafe { heap_alloc_bytes(alloc_bytes) as *mut u16 };
        if src_buf.is_null() {
            return E_OUTOFMEMORY;
        }
        let err = unsafe {
            RegQueryValueExW(
                hkey,
                value,
                ptr::null_mut(),
                &mut reg_type,
                src_buf as *mut u8,
                &mut sz_bytes,
            )
        };
        let hr = if err != 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
            E_FAIL
        } else {
            let nul_idx = reg_ui_nul_index(size, sz_bytes);
            unsafe { *src_buf.add(nul_idx) = 0 };
            unsafe { SHLoadIndirectString(src_buf, buf, size, ptr::null_mut()) }
        };
        unsafe { heap_free(src_buf as *mut c_void) };
        hr
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (hkey, value, buf, size);
        E_FAIL
    }
}

// ---------------------------------------------------------------------------
// Host unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::{
        PathBuildRootA, PathBuildRootW, PathCompactPathExW, PathFindSuffixArrayA,
        PathMakePrettyA, PathMakePrettyW, PathUndecorateA,
    };
    use crate::shared::{SHStringFromGUIDA, SHStringFromGUIDW};

    fn read_cstr(buf: &[u8]) -> &[u8] {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        &buf[..end]
    }

    fn read_wstr_ascii(buf: &[u16]) -> [u8; 128] {
        let mut out = [0u8; 128];
        let mut i = 0;
        while i < buf.len() && i < out.len() && buf[i] != 0 {
            out[i] = buf[i] as u8;
            i += 1;
        }
        out
    }

    fn wlen(buf: &[u16]) -> usize {
        buf.iter().position(|&c| c == 0).unwrap_or(buf.len())
    }

    fn to_w(s: &[u8]) -> [u16; 64] {
        let mut out = [0u16; 64];
        for (i, &b) in s.iter().enumerate() {
            out[i] = b as u16;
        }
        out
    }

    #[test]
    fn color_rgb_hls_roundtrip_and_adjust_luma() {
        let samples: &[u32] = &[
            0x00_00_00_00, // black
            0x00_FF_FF_FF, // white
            0x00_80_80_80, // gray
            0x00_00_00_FF, // red
            0x00_00_FF_00, // green
            0x00_FF_00_00, // blue
            0x00_33_66_CC, // arbitrary chromatic
        ];
        for &rgb in samples {
            let (mut h, mut l, mut s) = (0u16, 0u16, 0u16);
            unsafe { ColorRGBToHLS(rgb, &mut h, &mut l, &mut s) };
            assert!(h <= 240 && l <= 240 && s <= 240);
            if rgb == 0x00_80_80_80 || rgb == 0 || rgb == 0x00_FF_FF_FF {
                assert_eq!(h, 160);
                assert_eq!(s, 0);
            }
            let rt = unsafe { ColorHLSToRGB(h, l, s) };
            for shift in [0, 8, 16] {
                let a = ((rgb >> shift) & 0xFF) as i32;
                let b = ((rt >> shift) & 0xFF) as i32;
                assert!((a - b).abs() <= 2, "rgb={rgb:#x} rt={rt:#x}");
            }
            // Zero adjustment is exact identity.
            assert_eq!(unsafe { ColorAdjustLuma(rgb, 0, 1) }, rgb);
        }

        // Scaled adjustment moves luminance in the expected direction and clamps.
        let base = 0x00_40_80_40u32;
        let (mut _h0, mut l0, mut _s0) = (0u16, 0u16, 0u16);
        let (mut _h1, mut l1, mut _s1) = (0u16, 0u16, 0u16);
        let (mut _h2, mut l2, mut _s2) = (0u16, 0u16, 0u16);
        unsafe {
            ColorRGBToHLS(base, &mut _h0, &mut l0, &mut _s0);
            let brighter = ColorAdjustLuma(base, 500, 1);
            let darker = ColorAdjustLuma(base, -500, 1);
            ColorRGBToHLS(brighter, &mut _h1, &mut l1, &mut _s1);
            ColorRGBToHLS(darker, &mut _h2, &mut l2, &mut _s2);
            assert!(l1 > l0, "expected brighter {l1} > {l0}");
            assert!(l2 < l0, "expected darker {l2} < {l0}");
            let max_white = ColorAdjustLuma(base, 1000, 1);
            let min_black = ColorAdjustLuma(base, -1000, 1);
            assert_eq!(max_white, 0x00_FF_FF_FF);
            assert_eq!(min_black, 0x00_00_00_00);
        }
        // Unscaled adjustment shifts by (n * 240 / 1000).
        let unscaled = unsafe { ColorAdjustLuma(0x00_80_80_80, 250, 0) };
        let (mut _h3, mut l3, mut _s3) = (0u16, 0u16, 0u16);
        unsafe { ColorRGBToHLS(unscaled, &mut _h3, &mut l3, &mut _s3) };
        assert!((l3 as i32 - 180).abs() <= 2, "unscaled luma={l3}");
    }

    #[test]
    fn format_byte_size_vectors() {
        let cases: &[(i64, &[u8])] = &[
            (-1023, b"-1023 bytes"),
            (-24, b"-24 bytes"),
            (0, b"0 bytes"),
            (309, b"309 bytes"),
            (512, b"512 bytes"),
            (1536, b"1.50 KB"),
            (10191, b"9.95 KB"),
            (100353, b"98.0 KB"),
            (1022286, b"998 KB"),
            (1046862, b"0.99 MB"),
            (1_048_576, b"1.00 MB"),
            (1048574619, b"999 MB"),
            (1073741775, b"0.99 GB"),
            (((0x0000_00F9i64) << 32) | 0xFFFF_F94E, b"999 GB"),
            (((0x0000_00FFi64) << 32) | 0xFFFF_FA9B, b"0.99 TB"),
            (((0x0003_E7FFi64) << 32) | 0xFFFF_FA9B, b"999 TB"),
            (((0x0003_FFFFi64) << 32) | 0xFFFF_FBE8, b"0.99 PB"),
            (((0x0F9F_FFFFi64) << 32) | 0xFFFF_FD35, b"999 PB"),
        ];
        for &(val, expected) in cases {
            let mut buf_a = [0u8; 64];
            let ret_a = unsafe { StrFormatByteSize64A(val, buf_a.as_mut_ptr(), 64) };
            assert_eq!(ret_a, buf_a.as_mut_ptr());
            assert_eq!(read_cstr(&buf_a), expected, "64A val={val}");

            let mut buf_w = [0u16; 64];
            let ret_w = unsafe { StrFormatByteSizeW(val, buf_w.as_mut_ptr(), 64) };
            assert_eq!(ret_w, buf_w.as_mut_ptr());
            let got_w = read_wstr_ascii(&buf_w);
            assert_eq!(&got_w[..wlen(&buf_w)], expected, "W val={val}");
        }

        // Round vs truncate & invalid flags in StrFormatByteSizeEx.
        let mut out_w = [0u16; 64];
        assert_eq!(
            unsafe {
                StrFormatByteSizeEx(
                    1023,
                    SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT,
                    out_w.as_mut_ptr(),
                    64,
                )
            },
            S_OK
        );
        // 1023 < 1024 prints bytes; test 1535 (1.4990 KB -> trunc 1.49 KB, round 1.50 KB).
        assert_eq!(
            unsafe {
                StrFormatByteSizeEx(
                    1535,
                    SFBS_FLAGS_TRUNCATE_UNDISPLAYED_DECIMAL_DIGITS,
                    out_w.as_mut_ptr(),
                    64,
                )
            },
            S_OK
        );
        assert_eq!(&read_wstr_ascii(&out_w)[..wlen(&out_w)], b"1.49 KB");
        assert_eq!(
            unsafe {
                StrFormatByteSizeEx(
                    1535,
                    SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT,
                    out_w.as_mut_ptr(),
                    64,
                )
            },
            S_OK
        );
        assert_eq!(&read_wstr_ascii(&out_w)[..wlen(&out_w)], b"1.50 KB");
        assert_eq!(
            unsafe { StrFormatByteSizeEx(1535, 99, out_w.as_mut_ptr(), 64) },
            E_INVALIDARG
        );
        let mut buf_32 = [0u8; 64];
        unsafe { StrFormatByteSizeA(1_048_576, buf_32.as_mut_ptr(), 64) };
        assert_eq!(read_cstr(&buf_32), b"1.00 MB");
    }

    #[test]
    fn format_kb_size_vectors() {
        let cases: &[(i64, &[u8])] = &[
            (-1023, b"0 KB"),
            (0, b"0 KB"),
            (309, b"1 KB"),
            (512, b"1 KB"),
            (1536, b"2 KB"),
            (1_048_576, b"1,024 KB"),
            (1048574619, b"1,023,999 KB"),
        ];
        for &(val, expected) in cases {
            let mut buf_a = [0u8; 64];
            let ret_a = unsafe { StrFormatKBSizeA(val, buf_a.as_mut_ptr(), 64) };
            assert_eq!(ret_a, buf_a.as_mut_ptr());
            assert_eq!(read_cstr(&buf_a), expected, "KBA val={val}");

            let mut buf_w = [0u16; 64];
            let ret_w = unsafe { StrFormatKBSizeW(val, buf_w.as_mut_ptr(), 64) };
            assert_eq!(ret_w, buf_w.as_mut_ptr());
            assert_eq!(&read_wstr_ascii(&buf_w)[..wlen(&buf_w)], expected, "KBW val={val}");
        }
    }

    #[test]
    fn path_build_root_and_helpers() {
        let mut a = [0xCCu8; 8];
        let ret = unsafe { PathBuildRootA(a.as_mut_ptr(), 2) };
        assert_eq!(ret, a.as_mut_ptr());
        assert_eq!(read_cstr(&a), b"C:\\");
        unsafe { PathBuildRootA(a.as_mut_ptr(), 26) };
        assert_eq!(read_cstr(&a), b"C:\\"); // unchanged on invalid drive
        unsafe { PathBuildRootA(a.as_mut_ptr(), 0) };
        assert_eq!(read_cstr(&a), b"A:\\");
        assert!(unsafe { PathBuildRootA(ptr::null_mut(), 0) }.is_null());

        let mut w = [0xCCCCu16; 8];
        let ret_w = unsafe { PathBuildRootW(w.as_mut_ptr(), 25) };
        assert_eq!(ret_w, w.as_mut_ptr());
        assert_eq!(&read_wstr_ascii(&w)[..wlen(&w)], b"Z:\\");

        let mut pretty_a = *b"HELLO.TXT\0";
        assert_eq!(unsafe { PathMakePrettyA(pretty_a.as_mut_ptr()) }, 1);
        assert_eq!(read_cstr(&pretty_a), b"Hello.txt");
        let mut pretty_w = to_w(b"DOCS\\FILE.RS");
        assert_eq!(unsafe { PathMakePrettyW(pretty_w.as_mut_ptr()) }, 1);
        assert_eq!(&read_wstr_ascii(&pretty_w)[..wlen(&pretty_w)], b"Docs\\file.rs");

        let suffixes = [b".txt\0".as_ptr(), b"BAR\0".as_ptr()];
        let hit = unsafe { PathFindSuffixArrayA(b"fooBAR\0".as_ptr(), suffixes.as_ptr(), 2) };
        assert_eq!(hit, suffixes[1]);

        let mut dec = *b"C:\\dir\\file[12].txt\0";
        unsafe { PathUndecorateA(dec.as_mut_ptr()) };
        assert_eq!(read_cstr(&dec), b"C:\\dir\\file.txt");

        let src = to_w(b"C:\\very\\long\\directory\\path\\file.txt");
        let mut compact = [0u16; 64];
        assert_eq!(unsafe { PathCompactPathExW(compact.as_mut_ptr(), src.as_ptr(), 20, 0) }, 1);
        let cw = wlen(&compact);
        assert!(cw < 20, "compact len={cw}");
        assert_eq!(&read_wstr_ascii(&compact)[..cw], b"C:\\very...\\file.txt");
    }

    #[test]
    fn strip_mnemonic_and_guid_formatting() {
        let mut s1 = *b"&File\0";
        assert_eq!(unsafe { SHStripMneumonicA(s1.as_mut_ptr()) }, b'F');
        assert_eq!(read_cstr(&s1), b"File");

        let mut s2 = *b"Save &As\0";
        assert_eq!(unsafe { SHStripMneumonicA(s2.as_mut_ptr()) }, b'A');
        assert_eq!(read_cstr(&s2), b"Save As");

        let mut s3 = *b"NoAmp\0";
        assert_eq!(unsafe { SHStripMneumonicA(s3.as_mut_ptr()) }, b'N');
        assert_eq!(read_cstr(&s3), b"NoAmp");

        let mut s4 = *b"Trailing&\0";
        assert_eq!(unsafe { SHStripMneumonicA(s4.as_mut_ptr()) }, b'T');
        assert_eq!(read_cstr(&s4), b"Trailing&");

        let mut s5 = *b"&&Double\0";
        assert_eq!(unsafe { SHStripMneumonicA(s5.as_mut_ptr()) }, b'&');
        assert_eq!(read_cstr(&s5), b"&Double");

        let mut w1 = to_w(b"Help &Topics");
        assert_eq!(unsafe { SHStripMneumonicW(w1.as_mut_ptr()) }, b'T' as u16);
        assert_eq!(&read_wstr_ascii(&w1)[..wlen(&w1)], b"Help Topics");

        let guid = crate::CLSID_QueryAssociations;
        let expected = b"{A07034FD-6CAA-4954-AC3F-97A27216F98A}";
        let mut ga = [0u8; 40];
        assert_eq!(unsafe { SHStringFromGUIDA(&guid, ga.as_mut_ptr(), 40) }, 39);
        assert_eq!(read_cstr(&ga), expected);
        assert_eq!(unsafe { SHStringFromGUIDA(&guid, ga.as_mut_ptr(), 38) }, 0);

        let mut gw = [0u16; 40];
        assert_eq!(unsafe { SHStringFromGUIDW(&guid, gw.as_mut_ptr(), 40) }, 39);
        assert_eq!(&read_wstr_ascii(&gw)[..wlen(&gw)], expected);
        assert_eq!(unsafe { SHStringFromGUIDW(&guid, gw.as_mut_ptr(), 10) }, 0);
    }

    #[test]
    fn str_ncat_and_time_interval() {
        let mut a = [0u8; 32];
        a[..3].copy_from_slice(b"hi ");
        unsafe { StrNCatA(a.as_mut_ptr(), b"world!\0".as_ptr(), 6) };
        assert_eq!(read_cstr(&a), b"hi world");

        let mut t = [0u16; 64];
        let ms = ((138 * 3600) + (43 * 60) + 15) * 1000;
        let n = unsafe { StrFromTimeIntervalW(t.as_mut_ptr(), 64, ms, 4) };
        assert!(n > 0);
        assert_eq!(&read_wstr_ascii(&t)[..wlen(&t)], b" 138 hr 40 min");
    }

    #[test]
    fn compact_path_zero_cap_and_bounds_helpers() {
        use crate::assoc::{
            AnsiOutPlan, assoc_ansi_len_valid, assoc_init_and_query_flags, plan_ansi_output,
        };
        use crate::path::{compact_path_ex_w_impl, env_var_len_valid};
        use crate::shared::shmap_duplicate_options;
        use crate::{DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, SHLWAPI_DEF_ASSOCF};

        // `compact_path_ex_w_impl` must not write when `cch_max == 0`.
        let src = to_w(b"C:\\folder\\file.txt");
        let mut sentinel = [0xBEEFu16; 4];
        assert_eq!(unsafe { compact_path_ex_w_impl(sentinel.as_mut_ptr(), src.as_ptr(), 0) }, 1);
        assert_eq!(sentinel, [0xBEEFu16; 4]);

        // `env_var_len_valid` guards concurrent `%PATH%` growth and zero/error returns.
        assert_eq!(env_var_len_valid(10, 0), None);
        assert_eq!(env_var_len_valid(10, 11), None);
        assert_eq!(env_var_len_valid(10, 10), Some(10));
        assert_eq!(env_var_len_valid(10, 7), Some(7));

        // `AssocQuery*` flag masking applies only to `Init`, not `GetKey`/`GetString`.
        let raw_flags = SHLWAPI_DEF_ASSOCF | 0x0000_0040; // ASSOCF_NOTRUNCATE
        assert_eq!(assoc_init_and_query_flags(raw_flags), (SHLWAPI_DEF_ASSOCF, raw_flags));

        // `AssocQueryString*A` short-buffer / size-query planning.
        assert_eq!(plan_ansi_output(0, 12, false), AnsiOutPlan::QuerySize { needed: 12 });
        assert_eq!(plan_ansi_output(0, 12, true), AnsiOutPlan::TooSmall { needed: 12 });
        assert_eq!(plan_ansi_output(5, 12, true), AnsiOutPlan::TooSmall { needed: 12 });
        assert_eq!(plan_ansi_output(12, 12, true), AnsiOutPlan::Write);
        assert_eq!(plan_ansi_output(32, 12, true), AnsiOutPlan::Write);
        assert!(assoc_ansi_len_valid(i32::MAX as u32));
        assert!(!assoc_ansi_len_valid((i32::MAX as u32) + 1));

        // `SHMapHandle` must forward caller `options` unchanged.
        assert_eq!(shmap_duplicate_options(0), 0);
        assert_eq!(shmap_duplicate_options(DUPLICATE_CLOSE_SOURCE), DUPLICATE_CLOSE_SOURCE);
        assert_eq!(
            shmap_duplicate_options(DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS),
            DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS
        );

        // `SHLoadRegUIStringW` NUL placement clamps within allocated `size + 1` wchars.
        assert_eq!(reg_ui_nul_index(16, 0), 0);
        assert_eq!(reg_ui_nul_index(16, 10), 5);
        assert_eq!(reg_ui_nul_index(16, 32), 16);
        assert_eq!(reg_ui_nul_index(16, 99), 16);
    }
}
