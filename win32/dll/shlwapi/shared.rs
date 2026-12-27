//! Shared memory handles (`@7..@11`) and GUID string formatting (`@23/@24`).

use core::ffi::c_void;
use core::ptr;

use crate::Guid;
#[cfg(all(target_os = "windows", not(test)))]
use crate::{
    CloseHandle, CreateFileMappingA, DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS,
    DuplicateHandle, FILE_MAP_ALL_ACCESS, FILE_MAP_READ, FILE_MAP_WRITE, GetCurrentProcess,
    GetCurrentProcessId, INVALID_HANDLE_VALUE, MapViewOfFile, OpenProcess, PAGE_READWRITE,
    PROCESS_DUP_HANDLE, UnmapViewOfFile,
};

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn push_hex(out: &mut [u8; 39], pos: &mut usize, val: u64, digits: usize) {
    let mut i = digits;
    while i > 0 {
        i -= 1;
        let nib = ((val >> (i * 4)) & 0xF) as usize;
        if *pos < out.len() {
            out[*pos] = HEX_UPPER[nib];
            *pos += 1;
        }
    }
}

/// Formats `guid` into `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}\0` (39 bytes incl. NUL).
pub fn format_guid_ascii(guid: &Guid) -> [u8; 39] {
    let mut out = [0u8; 39];
    let mut pos = 0usize;
    out[0] = b'{';
    pos += 1;
    push_hex(&mut out, &mut pos, guid.data1 as u64, 8);
    out[9] = b'-';
    pos += 1;
    push_hex(&mut out, &mut pos, guid.data2 as u64, 4);
    out[14] = b'-';
    pos += 1;
    push_hex(&mut out, &mut pos, guid.data3 as u64, 4);
    out[19] = b'-';
    pos += 1;
    push_hex(&mut out, &mut pos, guid.data4[0] as u64, 2);
    push_hex(&mut out, &mut pos, guid.data4[1] as u64, 2);
    out[24] = b'-';
    pos += 1;
    let mut i = 2;
    while i < 8 {
        push_hex(&mut out, &mut pos, guid.data4[i] as u64, 2);
        i += 1;
    }
    out[37] = b'}';
    out[38] = 0;
    out
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHStringFromGUIDA(
    guid: *const Guid,
    dst: *mut u8,
    cch_max: i32,
) -> i32 {
    if guid.is_null() || dst.is_null() || cch_max < 39 {
        return 0;
    }
    let formatted = format_guid_ascii(unsafe { &*guid });
    let mut i = 0;
    while i < formatted.len() {
        unsafe { *dst.add(i) = formatted[i] };
        i += 1;
    }
    formatted.len() as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHStringFromGUIDW(
    guid: *const Guid,
    dst: *mut u16,
    cch_max: i32,
) -> i32 {
    if guid.is_null() || dst.is_null() || cch_max < 39 {
        return 0;
    }
    let formatted = format_guid_ascii(unsafe { &*guid });
    let mut i = 0;
    while i < formatted.len() {
        unsafe { *dst.add(i) = formatted[i] as u16 };
        i += 1;
    }
    formatted.len() as i32
}

/// Returns the `dwOptions` passed to `DuplicateHandle` unchanged so caller `access` is honored.
#[inline]
pub(crate) const fn shmap_duplicate_options(options: u32) -> u32 {
    options
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHMapHandle(
    h_shared: isize,
    src_pid: u32,
    dst_pid: u32,
    access: u32,
    options: u32,
) -> isize {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if h_shared == 0 {
            return 0;
        }
        let my_pid = unsafe { GetCurrentProcessId() };
        let h_dst = if dst_pid == my_pid {
            unsafe { GetCurrentProcess() }
        } else {
            unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, dst_pid) }
        };
        if h_dst == 0 {
            return 0;
        }
        let h_src = if src_pid == my_pid {
            unsafe { GetCurrentProcess() }
        } else {
            unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, src_pid) }
        };
        let mut h_ret: isize = 0;
        if h_src != 0 {
            let ok = unsafe {
                DuplicateHandle(
                    h_src,
                    h_shared,
                    h_dst,
                    &mut h_ret,
                    access,
                    0,
                    shmap_duplicate_options(options),
                )
            };
            if ok == 0 {
                h_ret = 0;
            }
            if src_pid != my_pid {
                unsafe { CloseHandle(h_src) };
            }
        }
        if dst_pid != my_pid {
            unsafe { CloseHandle(h_dst) };
        }
        h_ret
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (h_shared, src_pid, dst_pid, access, options);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHAllocShared(
    data: *const c_void,
    size: u32,
    pid: u32,
) -> isize {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let Some(total) = size.checked_add(4) else {
            return 0;
        };
        let h_map = unsafe {
            CreateFileMappingA(INVALID_HANDLE_VALUE, ptr::null(), PAGE_READWRITE, 0, total, ptr::null())
        };
        if h_map == 0 {
            return 0;
        }
        let mapped = unsafe { MapViewOfFile(h_map, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0) };
        let mut h_ret: isize = 0;
        if !mapped.is_null() {
            unsafe {
                *(mapped as *mut u32) = size;
                if !data.is_null() && size > 0 {
                    ptr::copy_nonoverlapping(
                        data as *const u8,
                        (mapped as *mut u8).add(4),
                        size as usize,
                    );
                }
                UnmapViewOfFile(mapped);
                h_ret = SHMapHandle(
                    h_map,
                    GetCurrentProcessId(),
                    pid,
                    FILE_MAP_ALL_ACCESS,
                    DUPLICATE_SAME_ACCESS,
                );
            }
        }
        unsafe { CloseHandle(h_map) };
        h_ret
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (data, size, pid);
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHLockShared(h_shared: isize, pid: u32) -> *mut c_void {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let h_dup = unsafe {
            SHMapHandle(h_shared, pid, GetCurrentProcessId(), FILE_MAP_ALL_ACCESS, 0)
        };
        if h_dup == 0 {
            return ptr::null_mut();
        }
        let mapped = unsafe { MapViewOfFile(h_dup, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0) };
        unsafe { CloseHandle(h_dup) };
        if mapped.is_null() {
            ptr::null_mut()
        } else {
            unsafe { (mapped as *mut u8).add(4) as *mut c_void }
        }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = (h_shared, pid);
        ptr::null_mut()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHUnlockShared(view: *mut c_void) -> i32 {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        if view.is_null() || (view as usize) < 4 {
            return 0;
        }
        unsafe { UnmapViewOfFile((view as *const u8).sub(4) as *const c_void) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = view;
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn SHFreeShared(h_shared: isize, pid: u32) -> i32 {
    if h_shared == 0 {
        return 1;
    }
    #[cfg(all(target_os = "windows", not(test)))]
    {
        let h_close = unsafe {
            SHMapHandle(
                h_shared,
                pid,
                GetCurrentProcessId(),
                FILE_MAP_ALL_ACCESS,
                DUPLICATE_CLOSE_SOURCE,
            )
        };
        if h_close == 0 {
            return 0;
        }
        unsafe { CloseHandle(h_close) }
    }
    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let _ = pid;
        0
    }
}
