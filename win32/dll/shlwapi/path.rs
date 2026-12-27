//! Path manipulation helpers matching Wine's `dlls/shlwapi/path.c`.

use core::ptr;
#[cfg(all(target_os = "windows", not(test)))]
use core::sync::atomic::{AtomicU8, Ordering};

use crate::{c_strlen_bounded, w_strlen_bounded};
#[cfg(all(target_os = "windows", not(test)))]
use crate::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_SYSTEM, FindClose, FindFirstFileW, FindNextFileW, FreeLibrary, GetClientRect,
    GetDC, GetDlgItem, GetEnvironmentVariableW, GetFileAttributesA, GetFileAttributesW,
    GetProcAddress, GetSystemDirectoryW, GetTextExtentPointW, GetWindowsDirectoryW,
    HKEY_CLASSES_ROOT, HKEY_LOCAL_MACHINE, INVALID_FILE_ATTRIBUTES, INVALID_HANDLE_VALUE,
    LoadLibraryA, MAX_PATH, PathAddBackslashW, PathAppendW, PathCombineW, PathFileExistsW,
    PathFindExtensionA, PathFindExtensionW, PathFindFileNameW, PathGetArgsA, PathGetArgsW,
    PathGetDriveNumberA, PathGetDriveNumberW, PathIsFileSpecA, PathIsFileSpecW, PathIsUNCServerA,
    PathIsUNCServerShareA, PathIsUNCServerShareW, PathIsUNCServerW, Rect, ReleaseDC,
    SEM_FAILCRITICALERRORS, SHGetValueA, SHGetValueW, SelectObject, SendMessageW, SetErrorMode,
    SetFileAttributesA, SetFileAttributesW, SetWindowTextW, Size, WM_GETFONT, Win32FindDataW,
    ansi_to_wide_buf, copy_ascii_to_u16, copy_u16_bounded, heap_alloc_bytes, heap_free,
    lstrcmpiA, lstrcmpiW, wide_to_ansi_buf,
};

#[cfg(all(target_os = "windows", not(test)))]
static USE_SYSTEM_ATTR: AtomicU8 = AtomicU8::new(0); // 0=unchecked, 1=readonly, 2=system

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathBuildRootA(path: *mut u8, drive: i32) -> *mut u8 {
    if !path.is_null() && (0..26).contains(&drive) {
        unsafe {
            *path = b'A' + (drive as u8);
            *path.add(1) = b':';
            *path.add(2) = b'\\';
            *path.add(3) = 0;
        }
    }
    path
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathBuildRootW(path: *mut u16, drive: i32) -> *mut u16 {
    if !path.is_null() && (0..26).contains(&drive) {
        unsafe {
            *path = (b'A' + (drive as u8)) as u16;
            *path.add(1) = b':' as u16;
            *path.add(2) = b'\\' as u16;
            *path.add(3) = 0;
        }
    }
    path
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathSkipLeadingSlashesA(src: *const u8) -> *const u8 {
    if !src.is_null() && unsafe { *src == b'/' && *src.add(1) == b'/' } {
        unsafe { src.add(2) }
    } else {
        src
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn FixSlashesAndColonW(mut p: *mut u16) {
    if p.is_null() {
        return;
    }
    loop {
        let ch = unsafe { *p };
        if ch == 0 {
            break;
        }
        if ch == b'/' as u16 {
            unsafe { *p = b'\\' as u16 };
        }
        p = unsafe { p.add(1) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathRemoveArgsA(path: *mut u8) {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null() {
            return;
        }
        let args = unsafe { PathGetArgsA(path) };
        if args.is_null() {
            return;
        }
        if unsafe { *args != 0 } {
            if args as usize > path as usize {
                unsafe { *args.sub(1) = 0 };
            }
        } else {
            let last = unsafe { crate::CharPrevA(path, args) };
            if !last.is_null() && unsafe { *last == b' ' } {
                unsafe { *last = 0 };
            }
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = path;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathRemoveArgsW(path: *mut u16) {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null() {
            return;
        }
        let args = unsafe { PathGetArgsW(path) };
        if args.is_null() {
            return;
        }
        if (unsafe { *args != 0 } && args as usize > path as usize)
            || (args as usize > path as usize && unsafe { *args.sub(1) == b' ' as u16 })
        {
            unsafe { *args.sub(1) = 0 };
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = path;
    }
}

#[cfg(all(target_os = "windows", not(test)))]
const DEF_EXTS: [[u16; 5]; 6] = [
    [b'.' as u16, b'p' as u16, b'i' as u16, b'f' as u16, 0],
    [b'.' as u16, b'c' as u16, b'o' as u16, b'm' as u16, 0],
    [b'.' as u16, b'e' as u16, b'x' as u16, b'e' as u16, 0],
    [b'.' as u16, b'b' as u16, b'a' as u16, b't' as u16, 0],
    [b'.' as u16, b'l' as u16, b'n' as u16, b'k' as u16, 0],
    [b'.' as u16, b'c' as u16, b'm' as u16, b'd' as u16, 0],
];

#[unsafe(no_mangle)]
#[allow(unused_mut)]
pub unsafe extern "system" fn PathFileExistsDefExtW(path: *mut u16, mut which: u32) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null()
            || unsafe { PathIsUNCServerW(path) } != 0
            || unsafe { PathIsUNCServerShareW(path) } != 0
        {
            return 0;
        }
        if which != 0 {
            let ext = unsafe { PathFindExtensionW(path) };
            if ext.is_null() || unsafe { *ext == 0 } || (which & 0x40) != 0 {
                let len = unsafe { w_strlen_bounded(path, MAX_PATH) };
                if len > MAX_PATH - 5 {
                    return 0;
                }
                let mut i = 0usize;
                while i < DEF_EXTS.len() {
                    if (which & 1) != 0 {
                        let mut k = 0;
                        while k < 5 {
                            unsafe { *path.add(len + k) = DEF_EXTS[i][k] };
                            k += 1;
                        }
                        if unsafe { PathFileExistsW(path) } != 0 {
                            return 1;
                        }
                    }
                    i += 1;
                    which >>= 1;
                }
                unsafe { *path.add(len) = 0 };
                return 0;
            }
        }
        unsafe { PathFileExistsW(path) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (path, which);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathFileExistsDefExtA(path: *mut u8, which: u32) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null() {
            return 0;
        }
        let mut buf = [0u16; MAX_PATH];
        if !unsafe { ansi_to_wide_buf(path, &mut buf) } {
            return 0;
        }
        let ret = unsafe { PathFileExistsDefExtW(buf.as_mut_ptr(), which) };
        if ret != 0 {
            unsafe { wide_to_ansi_buf(buf.as_ptr(), path, MAX_PATH) };
        }
        ret
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (path, which);
        0
    }
}

/// Validates the second `GetEnvironmentVariableW` return value against the allocated capacity.
#[inline]
pub(crate) const fn env_var_len_valid(needed: u32, env_len: u32) -> Option<usize> {
    if env_len == 0 || env_len > needed {
        None
    } else {
        Some(env_len as usize)
    }
}

#[cfg(all(target_os = "windows", not(test)))]
unsafe fn find_in_other_dirs(file: *mut u16, which: u32) -> i32 {
    let mut buff = [0u16; MAX_PATH];

    // System directory
    let n = unsafe { GetSystemDirectoryW(buff.as_mut_ptr(), MAX_PATH as u32) };
    if n > 0 && unsafe { PathAppendW(buff.as_mut_ptr(), file) } != 0 {
        if unsafe { PathFileExistsDefExtW(buff.as_mut_ptr(), which) } != 0 {
            unsafe { copy_u16_bounded(file, MAX_PATH, buff.as_ptr()) };
            return 1;
        }
    }

    // Windows\System
    let n = unsafe { GetWindowsDirectoryW(buff.as_mut_ptr(), MAX_PATH as u32) };
    let sys_w: [u16; 7] = [
        b'S' as u16, b'y' as u16, b's' as u16, b't' as u16, b'e' as u16, b'm' as u16, 0,
    ];
    if n > 0
        && unsafe { PathAppendW(buff.as_mut_ptr(), sys_w.as_ptr()) } != 0
        && unsafe { PathAppendW(buff.as_mut_ptr(), file) } != 0
    {
        if unsafe { PathFileExistsDefExtW(buff.as_mut_ptr(), which) } != 0 {
            unsafe { copy_u16_bounded(file, MAX_PATH, buff.as_ptr()) };
            return 1;
        }
    }

    // Windows directory
    let n = unsafe { GetWindowsDirectoryW(buff.as_mut_ptr(), MAX_PATH as u32) };
    if n > 0 && unsafe { PathAppendW(buff.as_mut_ptr(), file) } != 0 {
        if unsafe { PathFileExistsDefExtW(buff.as_mut_ptr(), which) } != 0 {
            unsafe { copy_u16_bounded(file, MAX_PATH, buff.as_ptr()) };
            return 1;
        }
    }

    // %PATH%
    let path_env: [u16; 5] = [b'P' as u16, b'A' as u16, b'T' as u16, b'H' as u16, 0];
    let needed = unsafe { GetEnvironmentVariableW(path_env.as_ptr(), buff.as_mut_ptr(), MAX_PATH as u32) };
    if needed == 0 {
        return 0;
    }
    let Some(alloc_bytes) = (needed as usize).checked_add(1).and_then(|c| c.checked_mul(2)) else {
        return 0;
    };
    let env_buf = unsafe { heap_alloc_bytes(alloc_bytes) as *mut u16 };
    if env_buf.is_null() {
        return 0;
    }
    let env_len_raw = unsafe { GetEnvironmentVariableW(path_env.as_ptr(), env_buf, needed + 1) };
    let Some(env_len) = env_var_len_valid(needed, env_len_raw) else {
        unsafe { heap_free(env_buf as *mut core::ffi::c_void) };
        return 0;
    };
    let mut cur = 0usize;
    let mut found = 0i32;
    while cur < env_len {
        while cur < env_len && unsafe { *env_buf.add(cur) == b' ' as u16 } {
            cur += 1;
        }
        let mut blen = 0usize;
        while cur < env_len {
            let ch = unsafe { *env_buf.add(cur) };
            cur += 1;
            if ch == 0 || ch == b';' as u16 {
                break;
            }
            if blen + 1 < MAX_PATH {
                buff[blen] = ch;
                blen += 1;
            }
        }
        if blen < MAX_PATH {
            buff[blen] = 0;
        }
        if blen > 0
            && unsafe { PathAppendW(buff.as_mut_ptr(), file) } != 0
            && unsafe { PathFileExistsDefExtW(buff.as_mut_ptr(), which) } != 0
        {
            unsafe { copy_u16_bounded(file, MAX_PATH, buff.as_ptr()) };
            found = 1;
            break;
        }
    }
    unsafe { heap_free(env_buf as *mut core::ffi::c_void) };
    found
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathFindOnPathExW(
    file: *mut u16,
    other_dirs: *const *const u16,
    which: u32,
) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if file.is_null() || unsafe { PathIsFileSpecW(file) } == 0 {
            return 0;
        }
        let mut buff = [0u16; MAX_PATH];
        if !other_dirs.is_null() {
            let mut cur = other_dirs;
            while !unsafe { *cur }.is_null() {
                let dir = unsafe { *cur };
                if unsafe { *dir } != 0 {
                    unsafe { PathCombineW(buff.as_mut_ptr(), dir, file) };
                    if unsafe { PathFileExistsDefExtW(buff.as_mut_ptr(), which) } != 0 {
                        unsafe { copy_u16_bounded(file, MAX_PATH, buff.as_ptr()) };
                        return 1;
                    }
                }
                cur = unsafe { cur.add(1) };
            }
        }
        unsafe { find_in_other_dirs(file, which) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (file, other_dirs, which);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathFindOnPathExA(
    file: *mut u8,
    other_dirs: *const *const u8,
    which: u32,
) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if file.is_null() || unsafe { PathIsFileSpecA(file) } == 0 {
            return 0;
        }
        let mut file_w = [0u16; MAX_PATH];
        let mut dir_w = [0u16; MAX_PATH];
        let mut buff = [0u16; MAX_PATH];
        if !unsafe { ansi_to_wide_buf(file, &mut file_w) } {
            return 0;
        }
        if !other_dirs.is_null() {
            let mut cur = other_dirs;
            while !unsafe { *cur }.is_null() {
                let dir = unsafe { *cur };
                if unsafe { *dir } != 0 && unsafe { ansi_to_wide_buf(dir, &mut dir_w) } {
                    unsafe { PathCombineW(buff.as_mut_ptr(), dir_w.as_ptr(), file_w.as_ptr()) };
                    if unsafe { PathFileExistsDefExtW(buff.as_mut_ptr(), which) } != 0 {
                        unsafe { wide_to_ansi_buf(buff.as_ptr(), file, MAX_PATH) };
                        return 1;
                    }
                }
                cur = unsafe { cur.add(1) };
            }
        }
        if unsafe { find_in_other_dirs(file_w.as_mut_ptr(), which) } != 0 {
            unsafe { wide_to_ansi_buf(file_w.as_ptr(), file, MAX_PATH) };
            return 1;
        }
        0
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (file, other_dirs, which);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathFindOnPathA(
    file: *mut u8,
    other_dirs: *const *const u8,
) -> i32 {
    unsafe { PathFindOnPathExA(file, other_dirs, 0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathFindOnPathW(
    file: *mut u16,
    other_dirs: *const *const u16,
) -> i32 {
    unsafe { PathFindOnPathExW(file, other_dirs, 0) }
}

/// Pure-Rust implementation of `PathCompactPathExW` (also called directly by host tests).
pub unsafe fn compact_path_ex_w_impl(
    dst: *mut u16,
    src: *const u16,
    cch_max: u32,
) -> i32 {
    if src.is_null() || dst.is_null() {
        return 0;
    }
    if cch_max == 0 {
        return 1;
    }
    unsafe { *dst = 0 };
    if cch_max < 2 {
        return 1;
    }
    let src_len = unsafe { w_strlen_bounded(src, 0x10000) };
    let max_u = cch_max as usize;
    if src_len + 1 <= max_u {
        let mut i = 0;
        while i < src_len {
            unsafe { *dst.add(i) = *src.add(i) };
            i += 1;
        }
        unsafe { *dst.add(src_len) = 0 };
        return 1;
    }

    // Locate filename component (after last '\' or '/').
    let mut sep_pos: Option<usize> = None;
    let mut i = src_len;
    while i > 0 {
        i -= 1;
        let ch = unsafe { *src.add(i) };
        if ch == b'\\' as u16 || ch == b'/' as u16 {
            sep_pos = Some(i);
            break;
        }
    }

    let write_dots = |out: *mut u16, mut rem: usize| {
        let mut p = 0usize;
        while rem > 1 {
            unsafe { *out.add(p) = b'.' as u16 };
            p += 1;
            rem -= 1;
        }
        unsafe { *out.add(p) = 0 };
    };

    let Some(sep) = sep_pos else {
        // No separator in path.
        if max_u <= 4 {
            write_dots(dst, max_u);
            return 1;
        }
        let keep = max_u - 4;
        let mut k = 0;
        while k < keep {
            unsafe { *dst.add(k) = *src.add(k) };
            k += 1;
        }
        unsafe {
            *dst.add(keep) = b'.' as u16;
            *dst.add(keep + 1) = b'.' as u16;
            *dst.add(keep + 2) = b'.' as u16;
            *dst.add(keep + 3) = 0;
        }
        return 1;
    };

    let file_len_incl_sep = src_len - sep; // includes leading separator
    if file_len_incl_sep + 4 > max_u {
        // Even "...\filename\0" doesn't fit; compact filename.
        if max_u <= 4 {
            write_dots(dst, max_u);
            return 1;
        }
        let mut pos = 0usize;
        unsafe {
            *dst.add(pos) = b'.' as u16;
            *dst.add(pos + 1) = b'.' as u16;
            *dst.add(pos + 2) = b'.' as u16;
            pos += 3;
            *dst.add(pos) = *src.add(sep);
            pos += 1;
        }
        let rem = max_u - 4; // including trailing NUL
        if rem <= 4 {
            write_dots(unsafe { dst.add(pos) }, rem);
            return 1;
        }
        let keep = rem - 4;
        let mut k = 0;
        while k < keep && sep + 1 + k < src_len {
            unsafe { *dst.add(pos + k) = *src.add(sep + 1 + k) };
            k += 1;
        }
        unsafe {
            *dst.add(pos + k) = b'.' as u16;
            *dst.add(pos + k + 1) = b'.' as u16;
            *dst.add(pos + k + 2) = b'.' as u16;
            *dst.add(pos + k + 3) = 0;
        }
        return 1;
    }

    // Only prefix before `sep` needs compacting.
    let prefix_keep = max_u - file_len_incl_sep - 4; // 3 dots + NUL
    let mut pos = 0usize;
    while pos < prefix_keep {
        unsafe { *dst.add(pos) = *src.add(pos) };
        pos += 1;
    }
    unsafe {
        *dst.add(pos) = b'.' as u16;
        *dst.add(pos + 1) = b'.' as u16;
        *dst.add(pos + 2) = b'.' as u16;
        pos += 3;
    }
    let mut k = 0;
    while k < file_len_incl_sep {
        unsafe { *dst.add(pos + k) = *src.add(sep + k) };
        k += 1;
    }
    unsafe { *dst.add(pos + file_len_incl_sep) = 0 };
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathCompactPathExW(
    dst: *mut u16,
    path: *const u16,
    cch_max: u32,
    _flags: u32,
) -> i32 {
    unsafe { compact_path_ex_w_impl(dst, path, cch_max) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathCompactPathExA(
    dst: *mut u8,
    path: *const u8,
    cch_max: u32,
    flags: u32,
) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if dst.is_null() || path.is_null() || cch_max == 0 {
            return 0;
        }
        let mut path_w = [0u16; MAX_PATH];
        let mut dst_w = [0u16; MAX_PATH];
        if !unsafe { ansi_to_wide_buf(path, &mut path_w) } {
            return 0;
        }
        let capped = if (cch_max as usize) > MAX_PATH {
            MAX_PATH as u32
        } else {
            cch_max
        };
        let ret = unsafe { PathCompactPathExW(dst_w.as_mut_ptr(), path_w.as_ptr(), capped, flags) };
        let ansi_cap = if cch_max > i32::MAX as u32 {
            i32::MAX as usize
        } else {
            cch_max as usize
        };
        unsafe { wide_to_ansi_buf(dst_w.as_ptr(), dst, ansi_cap) };
        ret
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (dst, path, cch_max, flags);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathCompactPathW(hdc_in: isize, path: *mut u16, dx: u32) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null() {
            return 0;
        }
        let mut owned_dc = 0isize;
        let hdc = if hdc_in == 0 {
            owned_dc = unsafe { GetDC(0) };
            owned_dc
        } else {
            hdc_in
        };
        if hdc == 0 {
            return 0;
        }
        let mut ret = 1i32;
        let mut sz = Size { cx: 0, cy: 0 };
        let full_len = unsafe { w_strlen_bounded(path, MAX_PATH) };
        unsafe { GetTextExtentPointW(hdc, path, full_len as i32, &mut sz) };
        if sz.cx > 0 && (sz.cx as u32) > dx {
            let ellipses: [u16; 4] = [b'.' as u16, b'.' as u16, b'.' as u16, 0];
            let mut file_ptr = unsafe { PathFindFileNameW(path) };
            if !file_ptr.is_null() && file_ptr != path {
                file_ptr = unsafe { file_ptr.sub(1) };
            }
            unsafe { GetTextExtentPointW(hdc, ellipses.as_ptr(), 3, &mut sz) };
            let ell_cx = sz.cx;
            let file_len = unsafe { w_strlen_bounded(file_ptr, MAX_PATH) };
            unsafe { GetTextExtentPointW(hdc, file_ptr, file_len as i32, &mut sz) };
            let file_cx = sz.cx;
            let mut buff = [0u16; MAX_PATH];

            if !file_ptr.is_null() && file_ptr != path {
                unsafe { copy_u16_bounded(buff.as_mut_ptr(), MAX_PATH, file_ptr) };
                let mut split = file_ptr;
                let mut need_ell = false;
                while split as usize > path as usize {
                    let prefix_len = (split as usize - path as usize) / 2;
                    unsafe { GetTextExtentPointW(hdc, path, prefix_len as i32, &mut sz) };
                    let total = sz.cx + file_cx + if need_ell { ell_cx } else { 0 };
                    if total <= dx as i32 {
                        break;
                    }
                    split = unsafe { split.sub(1) };
                    if !need_ell {
                        need_ell = true;
                        if split as usize >= path as usize + 4 {
                            split = unsafe { split.sub(2) };
                        } else {
                            split = path;
                        }
                    }
                }
                if split as usize > path as usize {
                    if need_ell {
                        let p_len = (split as usize - path as usize) / 2;
                        unsafe {
                            *split = b'.' as u16;
                            *split.add(1) = b'.' as u16;
                            *split.add(2) = b'.' as u16;
                            copy_u16_bounded(
                                split.add(3),
                                MAX_PATH.saturating_sub(p_len + 3),
                                buff.as_ptr(),
                            );
                        }
                    }
                } else {
                    unsafe {
                        *path = b'.' as u16;
                        *path.add(1) = b'.' as u16;
                        *path.add(2) = b'.' as u16;
                        copy_u16_bounded(path.add(3), MAX_PATH - 3, buff.as_ptr());
                    }
                    ret = 0;
                }
            } else {
                let mut trim_len = if full_len > MAX_PATH - 4 {
                    MAX_PATH - 4
                } else {
                    full_len
                };
                unsafe { copy_u16_bounded(buff.as_mut_ptr(), trim_len + 1, path) };
                while trim_len > 0 {
                    trim_len -= 1;
                    unsafe { GetTextExtentPointW(hdc, buff.as_ptr(), trim_len as i32, &mut sz) };
                    if sz.cx + ell_cx <= dx as i32 {
                        break;
                    }
                }
                if trim_len == 0 {
                    let dot_cx = (ell_cx / 3).max(1);
                    let mut written = 0i32;
                    let mut cnt = 0usize;
                    while written + dot_cx < dx as i32 && cnt < 3 {
                        unsafe { *path.add(cnt) = b'.' as u16 };
                        written += dot_cx;
                        cnt += 1;
                    }
                    unsafe { *path.add(cnt) = 0 };
                    ret = 0;
                } else {
                    let mut i = 0;
                    while i < trim_len && i < buff.len() {
                        unsafe { *path.add(i) = buff[i] };
                        i += 1;
                    }
                    unsafe {
                        *path.add(trim_len) = b'.' as u16;
                        *path.add(trim_len + 1) = b'.' as u16;
                        *path.add(trim_len + 2) = b'.' as u16;
                        *path.add(trim_len + 3) = 0;
                    }
                }
            }
        }
        if owned_dc != 0 {
            unsafe { ReleaseDC(0, owned_dc) };
        }
        ret
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (hdc_in, path, dx);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathCompactPathA(hdc: isize, path: *mut u8, dx: u32) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null() {
            return 0;
        }
        let mut buf = [0u16; MAX_PATH];
        if !unsafe { ansi_to_wide_buf(path, &mut buf) } {
            return 0;
        }
        let ret = unsafe { PathCompactPathW(hdc, buf.as_mut_ptr(), dx) };
        unsafe { wide_to_ansi_buf(buf.as_ptr(), path, MAX_PATH) };
        ret
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (hdc, path, dx);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathSetDlgItemPathW(hdlg: isize, id: i32, path: *const u16) {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let hwnd_item = unsafe { GetDlgItem(hdlg, id) };
        if hwnd_item == 0 {
            return;
        }
        let mut buf = [0u16; MAX_PATH + 1];
        if !path.is_null() {
            unsafe { copy_u16_bounded(buf.as_mut_ptr(), buf.len(), path) };
        }
        let mut rect = Rect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        unsafe { GetClientRect(hwnd_item, &mut rect) };
        let hdc = unsafe { GetDC(hdlg) };
        if hdc != 0 {
            let hfont = unsafe { SendMessageW(hwnd_item, WM_GETFONT, 0, 0) };
            let prev = if hfont != 0 {
                unsafe { SelectObject(hdc, hfont) }
            } else {
                0
            };
            if prev != 0 {
                let width = if rect.right > 0 { rect.right as u32 } else { 0 };
                unsafe { PathCompactPathW(hdc, buf.as_mut_ptr(), width) };
                unsafe { SelectObject(hdc, prev) };
            }
            unsafe { ReleaseDC(hdlg, hdc) };
        }
        unsafe { SetWindowTextW(hwnd_item, buf.as_ptr()) };
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (hdlg, id, path);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathSetDlgItemPathA(hdlg: isize, id: i32, path: *const u8) {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let mut buf = [0u16; MAX_PATH];
        if !path.is_null() {
            unsafe { ansi_to_wide_buf(path, &mut buf) };
        }
        unsafe { PathSetDlgItemPathW(hdlg, id, buf.as_ptr()) };
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (hdlg, id, path);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathIsDirectoryA(path: *const u8) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null()
            || unsafe { PathIsUNCServerA(path) } != 0
            || unsafe { PathIsUNCServerShareA(path) } != 0
        {
            return 0;
        }
        let attr = unsafe { GetFileAttributesA(path) };
        if attr == INVALID_FILE_ATTRIBUTES {
            0
        } else {
            (attr & FILE_ATTRIBUTE_DIRECTORY) as i32
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = path;
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathIsDirectoryW(path: *const u16) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null()
            || unsafe { PathIsUNCServerW(path) } != 0
            || unsafe { PathIsUNCServerShareW(path) } != 0
        {
            return 0;
        }
        let attr = unsafe { GetFileAttributesW(path) };
        if attr == INVALID_FILE_ATTRIBUTES {
            0
        } else {
            (attr & FILE_ATTRIBUTE_DIRECTORY) as i32
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = path;
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathIsDirectoryEmptyW(path: *const u16) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null() || unsafe { PathIsDirectoryW(path) } == 0 {
            return 0;
        }
        let mut search = [0u16; MAX_PATH];
        unsafe { copy_u16_bounded(search.as_mut_ptr(), MAX_PATH, path) };
        unsafe { PathAddBackslashW(search.as_mut_ptr()) };
        let len = unsafe { w_strlen_bounded(search.as_ptr(), MAX_PATH) };
        if len > MAX_PATH - 4 {
            return 0;
        }
        unsafe {
            copy_ascii_to_u16(search.as_mut_ptr().add(len), MAX_PATH - len, b"*.*");
        }
        let mut fd: Win32FindDataW = unsafe { core::mem::zeroed() };
        let hfind = unsafe { FindFirstFileW(search.as_ptr(), &mut fd) };
        if hfind == INVALID_HANDLE_VALUE {
            return 0;
        }
        let mut empty = 1i32;
        loop {
            let is_dot = fd.cFileName[0] == b'.' as u16
                && (fd.cFileName[1] == 0
                    || (fd.cFileName[1] == b'.' as u16 && fd.cFileName[2] == 0));
            if !is_dot {
                empty = 0;
                break;
            }
            if unsafe { FindNextFileW(hfind, &mut fd) } == 0 {
                break;
            }
        }
        unsafe { FindClose(hfind) };
        empty
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = path;
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathIsDirectoryEmptyA(path: *const u8) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null() {
            return 0;
        }
        let mut buf = [0u16; MAX_PATH];
        if !unsafe { ansi_to_wide_buf(path, &mut buf) } {
            return 0;
        }
        unsafe { PathIsDirectoryEmptyW(buf.as_ptr()) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = path;
        0
    }
}

#[cfg(all(target_os = "windows", not(test)))]
unsafe fn call_shell32_is_net_drive(drive: i32) -> i32 {
    let h = unsafe { LoadLibraryA(b"shell32.dll\0".as_ptr()) };
    if h == 0 {
        return 0;
    }
    let fp = unsafe { GetProcAddress(h, 66usize as *const u8) };
    let ret = if !fp.is_null() {
        let f: unsafe extern "system" fn(i32) -> i32 = unsafe { core::mem::transmute(fp) };
        unsafe { f(drive) }
    } else {
        0
    };
    unsafe { FreeLibrary(h) };
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathIsNetworkPathA(path: *const u8) -> i32 {
    if path.is_null() {
        return 0;
    }
    if unsafe { *path == b'\\' && *path.add(1) == b'\\' } {
        return 1;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let drv = unsafe { PathGetDriveNumberA(path) };
        if drv == -1 {
            return 0;
        }
        unsafe { call_shell32_is_net_drive(drv) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathIsNetworkPathW(path: *const u16) -> i32 {
    if path.is_null() {
        return 0;
    }
    if unsafe { *path == b'\\' as u16 && *path.add(1) == b'\\' as u16 } {
        return 1;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let drv = unsafe { PathGetDriveNumberW(path) };
        if drv == -1 {
            return 0;
        }
        unsafe { call_shell32_is_net_drive(drv) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathIsContentTypeA(path: *const u8, content_type: *const u8) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null() || content_type.is_null() {
            return 0;
        }
        let ext = unsafe { PathFindExtensionA(path) };
        if ext.is_null() || unsafe { *ext == 0 } {
            return 0;
        }
        let mut buf = [0u8; MAX_PATH];
        let mut size = buf.len() as u32;
        if unsafe {
            SHGetValueA(
                HKEY_CLASSES_ROOT,
                ext,
                b"Content Type\0".as_ptr(),
                ptr::null_mut(),
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size,
            )
        } != 0
        {
            return 0;
        }
        (unsafe { lstrcmpiA(content_type, buf.as_ptr()) } == 0) as i32
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (path, content_type);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathIsContentTypeW(path: *const u16, content_type: *const u16) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null() || content_type.is_null() {
            return 0;
        }
        let ext = unsafe { PathFindExtensionW(path) };
        if ext.is_null() || unsafe { *ext == 0 } {
            return 0;
        }
        let mut val_name = [0u16; 16];
        unsafe { copy_ascii_to_u16(val_name.as_mut_ptr(), val_name.len(), b"Content Type") };
        let mut buf = [0u16; MAX_PATH];
        let mut size = (buf.len() * 2) as u32;
        if unsafe {
            SHGetValueW(
                HKEY_CLASSES_ROOT,
                ext,
                val_name.as_ptr(),
                ptr::null_mut(),
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size,
            )
        } != 0
        {
            return 0;
        }
        (unsafe { lstrcmpiW(content_type, buf.as_ptr()) } == 0) as i32
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (path, content_type);
        0
    }
}

#[unsafe(no_mangle)]
#[allow(unused_mut)]
pub unsafe extern "system" fn PathIsSystemFolderA(path: *const u8, mut attr: u32) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if !path.is_null() && unsafe { *path != 0 } {
            attr = unsafe { GetFileAttributesA(path) };
        }
        if attr == INVALID_FILE_ATTRIBUTES
            || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0
            || (attr & (FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY)) == 0
        {
            0
        } else {
            1
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (path, attr);
        0
    }
}

#[unsafe(no_mangle)]
#[allow(unused_mut)]
pub unsafe extern "system" fn PathIsSystemFolderW(path: *const u16, mut attr: u32) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if !path.is_null() && unsafe { *path != 0 } {
            attr = unsafe { GetFileAttributesW(path) };
        }
        if attr == INVALID_FILE_ATTRIBUTES
            || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0
            || (attr & (FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY)) == 0
        {
            0
        } else {
            1
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (path, attr);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathMakePrettyA(path: *mut u8) -> i32 {
    if path.is_null() {
        return 0;
    }
    if unsafe { *path == 0 } {
        return 1;
    }
    let mut p = path;
    while unsafe { *p != 0 } {
        let ch = unsafe { *p };
        if ch.is_ascii_lowercase() {
            return 0;
        }
        p = unsafe { p.add(1) };
    }
    p = unsafe { path.add(1) };
    while unsafe { *p != 0 } {
        let ch = unsafe { *p };
        if ch.is_ascii_uppercase() {
            unsafe { *p = ch + 32 };
        }
        p = unsafe { p.add(1) };
    }
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathMakePrettyW(path: *mut u16) -> i32 {
    if path.is_null() {
        return 0;
    }
    if unsafe { *path == 0 } {
        return 1;
    }
    let mut p = path;
    while unsafe { *p != 0 } {
        let ch = unsafe { *p };
        if (b'a' as u16..=b'z' as u16).contains(&ch) {
            return 0;
        }
        p = unsafe { p.add(1) };
    }
    p = unsafe { path.add(1) };
    while unsafe { *p != 0 } {
        let ch = unsafe { *p };
        if (b'A' as u16..=b'Z' as u16).contains(&ch) {
            unsafe { *p = ch + 32 };
        }
        p = unsafe { p.add(1) };
    }
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathMakeSystemFolderW(path: *const u16) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null() || unsafe { *path == 0 } {
            return 0;
        }
        let mut buff = [0u16; MAX_PATH];
        if unsafe { GetSystemDirectoryW(buff.as_mut_ptr(), MAX_PATH as u32) } > 0
            && unsafe { lstrcmpiW(buff.as_ptr(), path) } == 0
        {
            return 1;
        }
        if unsafe { GetWindowsDirectoryW(buff.as_mut_ptr(), MAX_PATH as u32) } > 0
            && unsafe { lstrcmpiW(buff.as_ptr(), path) } == 0
        {
            return 1;
        }
        let mode = match USE_SYSTEM_ATTR.load(Ordering::Relaxed) {
            0 => {
                let res = unsafe {
                    SHGetValueA(
                        HKEY_LOCAL_MACHINE,
                        b"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\0".as_ptr(),
                        b"UseSystemForSystemFolders\0".as_ptr(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                    )
                };
                let val = if res != 0 { 2u8 } else { 1u8 };
                USE_SYSTEM_ATTR.store(val, Ordering::Relaxed);
                val
            }
            v => v,
        };
        let default_attr = if mode == 2 {
            FILE_ATTRIBUTE_SYSTEM
        } else {
            FILE_ATTRIBUTE_READONLY
        };
        let attr = unsafe { GetFileAttributesW(path) };
        if attr == INVALID_FILE_ATTRIBUTES {
            return 0;
        }
        let new_attr = (attr
            & !(FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_READONLY))
            | default_attr;
        unsafe { SetFileAttributesW(path, new_attr) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = path;
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathMakeSystemFolderA(path: *const u8) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null() || unsafe { *path == 0 } {
            return 0;
        }
        let mut buf = [0u16; MAX_PATH];
        if !unsafe { ansi_to_wide_buf(path, &mut buf) } {
            return 0;
        }
        unsafe { PathMakeSystemFolderW(buf.as_ptr()) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = path;
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathUnmakeSystemFolderA(path: *const u8) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null() || unsafe { *path == 0 } {
            return 0;
        }
        let attr = unsafe { GetFileAttributesA(path) };
        if attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return 0;
        }
        unsafe {
            SetFileAttributesA(path, attr & !(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = path;
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathUnmakeSystemFolderW(path: *const u16) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if path.is_null() || unsafe { *path == 0 } {
            return 0;
        }
        let attr = unsafe { GetFileAttributesW(path) };
        if attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return 0;
        }
        unsafe {
            SetFileAttributesW(path, attr & !(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = path;
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathFindSuffixArrayA(
    suffix: *const u8,
    array: *const *const u8,
    count: i32,
) -> *const u8 {
    if suffix.is_null() || array.is_null() || count <= 0 {
        return ptr::null();
    }
    let slen = unsafe { c_strlen_bounded(suffix, 0x10000) };
    let mut idx = 0i32;
    while idx < count {
        let cand = unsafe { *array.add(idx as usize) };
        if !cand.is_null() {
            let clen = unsafe { c_strlen_bounded(cand, 0x10000) };
            if clen <= slen {
                let start = slen - clen;
                let mut eq = true;
                let mut k = 0;
                while k < clen {
                    if unsafe { *suffix.add(start + k) != *cand.add(k) } {
                        eq = false;
                        break;
                    }
                    k += 1;
                }
                if eq {
                    return cand;
                }
            }
        }
        idx += 1;
    }
    ptr::null()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathFindSuffixArrayW(
    suffix: *const u16,
    array: *const *const u16,
    count: i32,
) -> *const u16 {
    if suffix.is_null() || array.is_null() || count <= 0 {
        return ptr::null();
    }
    let slen = unsafe { w_strlen_bounded(suffix, 0x10000) };
    let mut idx = 0i32;
    while idx < count {
        let cand = unsafe { *array.add(idx as usize) };
        if !cand.is_null() {
            let clen = unsafe { w_strlen_bounded(cand, 0x10000) };
            if clen <= slen {
                let start = slen - clen;
                let mut eq = true;
                let mut k = 0;
                while k < clen {
                    if unsafe { *suffix.add(start + k) != *cand.add(k) } {
                        eq = false;
                        break;
                    }
                    k += 1;
                }
                if eq {
                    return cand;
                }
            }
        }
        idx += 1;
    }
    ptr::null()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathUndecorateA(path: *mut u8) {
    if path.is_null() {
        return;
    }
    let len = unsafe { c_strlen_bounded(path, 0x10000) };
    let mut ext = len;
    let mut i = len;
    while i > 0 {
        i -= 1;
        let ch = unsafe { *path.add(i) };
        if ch == b'.' {
            ext = i;
            break;
        }
        if ch == b'\\' || ch == b'/' || ch == b':' {
            break;
        }
    }
    if ext == 0 || unsafe { *path.add(ext - 1) != b']' } {
        return;
    }
    let mut skip = ext - 1;
    while skip > 0 {
        skip -= 1;
        let ch = unsafe { *path.add(skip) };
        if !ch.is_ascii_digit() {
            break;
        }
    }
    if skip > 0 && unsafe { *path.add(skip) == b'[' && *path.add(skip - 1) != b'\\' } {
        let tail = len - ext + 1;
        unsafe { ptr::copy(path.add(ext), path.add(skip), tail) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathUndecorateW(path: *mut u16) {
    if path.is_null() {
        return;
    }
    let len = unsafe { w_strlen_bounded(path, 0x10000) };
    let mut ext = len;
    let mut i = len;
    while i > 0 {
        i -= 1;
        let ch = unsafe { *path.add(i) };
        if ch == b'.' as u16 {
            ext = i;
            break;
        }
        if ch == b'\\' as u16 || ch == b'/' as u16 || ch == b':' as u16 {
            break;
        }
    }
    if ext == 0 || unsafe { *path.add(ext - 1) != b']' as u16 } {
        return;
    }
    let mut skip = ext - 1;
    while skip > 0 {
        skip -= 1;
        let ch = unsafe { *path.add(skip) };
        if !(b'0' as u16..=b'9' as u16).contains(&ch) {
            break;
        }
    }
    if skip > 0
        && unsafe { *path.add(skip) == b'[' as u16 && *path.add(skip - 1) != b'\\' as u16 }
    {
        let tail = len - ext + 1;
        unsafe { ptr::copy(path.add(ext), path.add(skip), tail) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathFileExistsAndAttributesA(
    path: *const u8,
    dw_attr: *mut u32,
) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if !dw_attr.is_null() {
            unsafe { *dw_attr = INVALID_FILE_ATTRIBUTES };
        }
        if path.is_null() {
            return 0;
        }
        let prev = unsafe { SetErrorMode(SEM_FAILCRITICALERRORS) };
        let val = unsafe { GetFileAttributesA(path) };
        unsafe { SetErrorMode(prev) };
        if !dw_attr.is_null() {
            unsafe { *dw_attr = val };
        }
        (val != INVALID_FILE_ATTRIBUTES) as i32
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (path, dw_attr);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn PathFileExistsAndAttributesW(
    path: *const u16,
    dw_attr: *mut u32,
) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if !dw_attr.is_null() {
            unsafe { *dw_attr = INVALID_FILE_ATTRIBUTES };
        }
        if path.is_null() {
            return 0;
        }
        let prev = unsafe { SetErrorMode(SEM_FAILCRITICALERRORS) };
        let val = unsafe { GetFileAttributesW(path) };
        unsafe { SetErrorMode(prev) };
        if !dw_attr.is_null() {
            unsafe { *dw_attr = val };
        }
        (val != INVALID_FILE_ATTRIBUTES) as i32
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (path, dw_attr);
        0
    }
}
