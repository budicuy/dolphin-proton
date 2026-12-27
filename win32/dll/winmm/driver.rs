//! Installable Win32 multimedia driver subsystem (`OpenDriver*`, `CloseDriver`,
//! `SendDriverMessage`, `DefDriverProc`, `DriverCallback`, `GetDriverFlags`,
//! `GetDriverModuleHandle`, and `Drv*` aliases via `exports.def`).

#[cfg(not(test))]
use core::ffi::c_void;
#[cfg(not(test))]
use core::mem::size_of;
#[cfg(not(test))]
use core::ptr;

#[cfg(not(test))]
use crate::{
    DCB_EVENT, DCB_FUNCTION, DCB_NULL, DCB_TASK, DCB_TYPEMASK, DCB_WINDOW, ERROR_SUCCESS,
    FreeLibrary, GetPrivateProfileStringW, GetProcAddress, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE,
    LoadLibraryW, MAX_PATH, PostMessageA, PostThreadMessageA, RegCloseKey, RegOpenKeyExW,
    RegQueryValueExW, SetEvent, SrwLock, SyncCell, acp_to_wide_alloc, copy_wstr_trunc,
    heap_alloc_zero, heap_free,
};

pub const DRV_LOAD: u32 = 0x0001;
pub const DRV_ENABLE: u32 = 0x0002;
pub const DRV_OPEN: u32 = 0x0003;
pub const DRV_CLOSE: u32 = 0x0004;
pub const DRV_DISABLE: u32 = 0x0005;
pub const DRV_FREE: u32 = 0x0006;
pub const DRV_INSTALL: u32 = 0x0009;
pub const DRV_REMOVE: u32 = 0x000A;
pub const DRV_SUCCESS: isize = 1;

pub const WINE_GDF_EXIST: u32 = 0x8000_0000;
pub const WINE_GDF_EXTERNAL_MASK: u32 = 0xF000_0000;
pub const WINE_GDF_SESSION: u32 = 0x0000_0001;

#[cfg(not(test))]
type DriverProc = unsafe extern "system" fn(usize, *mut c_void, u32, isize, isize) -> isize;
#[cfg(not(test))]
type DrvCallback = unsafe extern "system" fn(*mut c_void, u32, usize, usize, usize);

#[cfg(not(test))]
#[repr(C)]
struct WineDriver {
    flags: u32,
    module: *mut c_void,
    proc_fn: DriverProc,
    driver_id: usize,
    prev: *mut WineDriver,
    next: *mut WineDriver,
}

#[cfg(not(test))]
struct DriverList {
    head: *mut WineDriver,
}

#[cfg(not(test))]
unsafe impl Sync for DriverList {}

#[cfg(not(test))]
static DRIVER_MOD_LOCK: SrwLock = SrwLock::new();
#[cfg(not(test))]
static DRIVER_LOCK: SrwLock = SrwLock::new();
#[cfg(not(test))]
static DRIVER_LIST: SyncCell<DriverList> = SyncCell::new(DriverList {
    head: ptr::null_mut(),
});

#[cfg(not(test))]
static REG_NT_CV: [u16; 46] = [
    b'S' as u16, b'o' as u16, b'f' as u16, b't' as u16, b'w' as u16, b'a' as u16, b'r' as u16,
    b'e' as u16, b'\\' as u16, b'M' as u16, b'i' as u16, b'c' as u16, b'r' as u16, b'o' as u16,
    b's' as u16, b'o' as u16, b'f' as u16, b't' as u16, b'\\' as u16, b'W' as u16, b'i' as u16,
    b'n' as u16, b'd' as u16, b'o' as u16, b'w' as u16, b's' as u16, b' ' as u16, b'N' as u16,
    b'T' as u16, b'\\' as u16, b'C' as u16, b'u' as u16, b'r' as u16, b'r' as u16, b'e' as u16,
    b'n' as u16, b't' as u16, b'V' as u16, b'e' as u16, b'r' as u16, b's' as u16, b'i' as u16,
    b'o' as u16, b'n' as u16, 0, 0,
];
#[cfg(not(test))]
static SECT_DRIVERS32: [u16; 10] = [
    b'D' as u16, b'r' as u16, b'i' as u16, b'v' as u16, b'e' as u16, b'r' as u16, b's' as u16,
    b'3' as u16, b'2' as u16, 0,
];
#[cfg(not(test))]
static SYSTEM_INI: [u16; 11] = [
    b'S' as u16, b'Y' as u16, b'S' as u16, b'T' as u16, b'E' as u16, b'M' as u16, b'.' as u16,
    b'I' as u16, b'N' as u16, b'I' as u16, 0,
];
#[cfg(not(test))]
static EMPTY_W: [u16; 1] = [0];

#[cfg(not(test))]
fn find_driver_locked(hdrv: *mut c_void) -> Option<*mut WineDriver> {
    if hdrv.is_null() {
        return None;
    }
    let target = hdrv as *mut WineDriver;
    let mut cur = unsafe { (*DRIVER_LIST.get()).head };
    while !cur.is_null() {
        if cur == target {
            return Some(cur);
        }
        cur = unsafe { (*cur).next };
    }
    None
}

#[cfg(not(test))]
fn lookup_driver(hdrv: *mut c_void) -> Option<(DriverProc, usize, *mut c_void, u32)> {
    DRIVER_LOCK.lock();
    let res = find_driver_locked(hdrv).map(|d| unsafe {
        ((*d).proc_fn, (*d).driver_id, (*d).module, (*d).flags)
    });
    DRIVER_LOCK.unlock();
    res
}

#[cfg(not(test))]
fn count_module_refs_locked(hmod: *mut c_void) -> (usize, *mut WineDriver) {
    let mut count = 0usize;
    let mut first: *mut WineDriver = ptr::null_mut();
    let mut cur = unsafe { (*DRIVER_LIST.get()).head };
    while !cur.is_null() {
        if unsafe { (*cur).module } == hmod {
            if first.is_null() {
                first = cur;
            }
            count += 1;
        }
        cur = unsafe { (*cur).next };
    }
    (count, first)
}

#[cfg(not(test))]
fn count_module_refs(hmod: *mut c_void) -> (usize, *mut WineDriver) {
    DRIVER_LOCK.lock();
    let res = count_module_refs_locked(hmod);
    DRIVER_LOCK.unlock();
    res
}

#[cfg(not(test))]
fn unlink_driver_locked(drv: *mut WineDriver) -> bool {
    if find_driver_locked(drv as *mut c_void).is_none() {
        return false;
    }
    let list = unsafe { &mut *DRIVER_LIST.get() };
    let prev = unsafe { (*drv).prev };
    let next = unsafe { (*drv).next };
    if !prev.is_null() {
        unsafe { (*prev).next = next };
    } else {
        list.head = next;
    }
    if !next.is_null() {
        unsafe { (*next).prev = prev };
    }
    unsafe {
        (*drv).prev = ptr::null_mut();
        (*drv).next = ptr::null_mut();
    }
    true
}

#[cfg(not(test))]
unsafe fn get_lib_name(key: *const u16, sect: *const u16, buf: *mut u16, buf_bytes: u32) -> bool {
    if key.is_null() || sect.is_null() || buf.is_null() || buf_bytes < 2 {
        return false;
    }
    let mut hkey: *mut c_void = ptr::null_mut();
    let mut ret = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            REG_NT_CV.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        )
    };
    if ret == ERROR_SUCCESS as i32 {
        let mut hsec: *mut c_void = ptr::null_mut();
        ret = unsafe { RegOpenKeyExW(hkey, sect, 0, KEY_QUERY_VALUE, &mut hsec) };
        if ret == ERROR_SUCCESS as i32 {
            let mut len = buf_bytes;
            ret = unsafe {
                RegQueryValueExW(hsec, key, ptr::null_mut(), ptr::null_mut(), buf as *mut u8, &mut len)
            };
            unsafe {
                RegCloseKey(hsec);
            }
        }
        unsafe {
            RegCloseKey(hkey);
        }
    }
    if ret == ERROR_SUCCESS as i32 {
        return true;
    }
    let chars = unsafe {
        GetPrivateProfileStringW(
            sect,
            key,
            EMPTY_W.as_ptr(),
            buf,
            buf_bytes / 2,
            SYSTEM_INI.as_ptr(),
        )
    };
    chars != 0
}

#[cfg(not(test))]
unsafe fn add_driver_to_list(drv: *mut WineDriver, param1: isize, param2: isize) -> bool {
    let (hmod, proc_fn) = unsafe { ((*drv).module, (*drv).proc_fn) };
    let (refs, _) = count_module_refs(hmod);
    if refs == 0 {
        if unsafe { proc_fn(0, drv as *mut c_void, DRV_LOAD, 0, 0) } != DRV_SUCCESS {
            return false;
        }
        let _ = unsafe { proc_fn(0, drv as *mut c_void, DRV_ENABLE, 0, 0) };
    }
    let driver_id = unsafe { proc_fn(0, drv as *mut c_void, DRV_OPEN, param1, param2) };
    if driver_id == 0 {
        if refs == 0 {
            let _ = unsafe { proc_fn(0, drv as *mut c_void, DRV_DISABLE, 0, 0) };
            let _ = unsafe { proc_fn(0, drv as *mut c_void, DRV_FREE, 0, 0) };
        }
        return false;
    }
    unsafe {
        (*drv).driver_id = driver_id as usize;
        (*drv).next = ptr::null_mut();
    }
    DRIVER_LOCK.lock();
    let list = unsafe { &mut *DRIVER_LIST.get() };
    if list.head.is_null() {
        unsafe {
            (*drv).prev = ptr::null_mut();
        }
        list.head = drv;
    } else {
        let mut tail = list.head;
        while unsafe { !(*tail).next.is_null() } {
            tail = unsafe { (*tail).next };
        }
        unsafe {
            (*tail).next = drv;
            (*drv).prev = tail;
        }
    }
    DRIVER_LOCK.unlock();
    true
}

#[cfg(not(test))]
unsafe fn close_driver_locked(
    hdrvr: *mut c_void,
    lparam1: isize,
    lparam2: isize,
) -> isize {
    let drv = hdrvr as *mut WineDriver;
    DRIVER_LOCK.lock();
    if !unlink_driver_locked(drv) {
        DRIVER_LOCK.unlock();
        return 0;
    }
    let (proc_fn, driver_id, hmod) = unsafe { ((*drv).proc_fn, (*drv).driver_id, (*drv).module) };
    let (rem_refs, first) = count_module_refs_locked(hmod);
    let session_drv = if rem_refs == 1
        && !first.is_null()
        && unsafe { ((*first).flags & WINE_GDF_SESSION) != 0 }
        && unlink_driver_locked(first)
    {
        first
    } else {
        ptr::null_mut()
    };
    let unload_mod = rem_refs == 0;
    DRIVER_LOCK.unlock();

    let _ = unsafe { proc_fn(driver_id, hdrvr, DRV_CLOSE, lparam1, lparam2) };
    if !session_drv.is_null() {
        let (p0, id0, m0) = unsafe { ((*session_drv).proc_fn, (*session_drv).driver_id, (*session_drv).module) };
        let _ = unsafe { p0(id0, session_drv as *mut c_void, DRV_CLOSE, 0, 0) };
        let _ = unsafe { p0(id0, session_drv as *mut c_void, DRV_DISABLE, 0, 0) };
        let _ = unsafe { p0(id0, session_drv as *mut c_void, DRV_FREE, 0, 0) };
        unsafe {
            FreeLibrary(m0);
            heap_free(session_drv as *mut u8);
        }
    } else if unload_mod {
        let _ = unsafe { proc_fn(driver_id, hdrvr, DRV_DISABLE, 0, 0) };
        let _ = unsafe { proc_fn(driver_id, hdrvr, DRV_FREE, 0, 0) };
    }
    unsafe {
        FreeLibrary(hmod);
        heap_free(drv as *mut u8);
    }
    1
}

#[cfg(not(test))]
unsafe fn try_open_driver32(fn_buf: *mut u16, lparam2: isize) -> *mut WineDriver {
    if fn_buf.is_null() {
        return ptr::null_mut();
    }
    let mut arg: *mut u16 = ptr::null_mut();
    let mut i = 0usize;
    while i <= MAX_PATH {
        let ch = unsafe { ptr::read_volatile(fn_buf.add(i)) };
        if ch == 0 {
            break;
        }
        if ch == b' ' as u16 {
            unsafe { *fn_buf.add(i) = 0 };
            let mut j = i + 1;
            while j <= MAX_PATH && unsafe { ptr::read_volatile(fn_buf.add(j)) } == b' ' as u16 {
                j += 1;
            }
            if j <= MAX_PATH && unsafe { ptr::read_volatile(fn_buf.add(j)) } != 0 {
                arg = unsafe { fn_buf.add(j) };
            }
            break;
        }
        i += 1;
    }

    let drv = unsafe { heap_alloc_zero(size_of::<WineDriver>()) as *mut WineDriver };
    if drv.is_null() {
        return ptr::null_mut();
    }
    let hmod = unsafe { LoadLibraryW(fn_buf) };
    if hmod.is_null() {
        unsafe { heap_free(drv as *mut u8) };
        return ptr::null_mut();
    }
    let proc_ptr = unsafe { GetProcAddress(hmod, b"DriverProc\0".as_ptr()) };
    if proc_ptr.is_null() {
        unsafe {
            FreeLibrary(hmod);
            heap_free(drv as *mut u8);
        }
        return ptr::null_mut();
    }
    let proc_fn: DriverProc = unsafe { core::mem::transmute(proc_ptr) };
    unsafe {
        (*drv).flags = 0;
        (*drv).module = hmod;
        (*drv).proc_fn = proc_fn;
        (*drv).driver_id = 0;
    }

    DRIVER_MOD_LOCK.lock();
    let (refs, _) = count_module_refs(hmod);
    if refs == 0 && lparam2 != 0 {
        if !unsafe { add_driver_to_list(drv, arg as isize, 0) } {
            DRIVER_MOD_LOCK.unlock();
            unsafe {
                FreeLibrary(hmod);
                heap_free(drv as *mut u8);
            }
            return ptr::null_mut();
        }
        unsafe { (*drv).flags |= WINE_GDF_SESSION };
        let drv2 = unsafe { heap_alloc_zero(size_of::<WineDriver>()) as *mut WineDriver };
        if drv2.is_null() {
            let _ = unsafe { close_driver_locked(drv as *mut c_void, 0, 0) };
            DRIVER_MOD_LOCK.unlock();
            return ptr::null_mut();
        }
        let hmod2 = unsafe { LoadLibraryW(fn_buf) };
        if hmod2.is_null() {
            unsafe { heap_free(drv2 as *mut u8) };
            let _ = unsafe { close_driver_locked(drv as *mut c_void, 0, 0) };
            DRIVER_MOD_LOCK.unlock();
            return ptr::null_mut();
        }
        unsafe {
            (*drv2).flags = 0;
            (*drv2).module = hmod2;
            (*drv2).proc_fn = proc_fn;
            (*drv2).driver_id = 0;
        }
        if !unsafe { add_driver_to_list(drv2, arg as isize, lparam2) } {
            unsafe {
                FreeLibrary(hmod2);
                heap_free(drv2 as *mut u8);
            }
            let _ = unsafe { close_driver_locked(drv as *mut c_void, 0, 0) };
            DRIVER_MOD_LOCK.unlock();
            return ptr::null_mut();
        }
        DRIVER_MOD_LOCK.unlock();
        return drv2;
    }

    let ok = unsafe { add_driver_to_list(drv, arg as isize, lparam2) };
    DRIVER_MOD_LOCK.unlock();
    if !ok {
        unsafe {
            FreeLibrary(hmod);
            heap_free(drv as *mut u8);
        }
        return ptr::null_mut();
    }
    drv
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn OpenDriver(
    driver_name: *const u16,
    section_name: *const u16,
    lparam: isize,
) -> *mut c_void {
    if driver_name.is_null() {
        return ptr::null_mut();
    }
    let mut lib_name = [0u16; MAX_PATH + 1];
    let mut sect = section_name;
    if sect.is_null() {
        unsafe { copy_wstr_trunc(lib_name.as_mut_ptr(), MAX_PATH + 1, driver_name) };
        let drv = unsafe { try_open_driver32(lib_name.as_mut_ptr(), lparam) };
        if !drv.is_null() {
            return drv as *mut c_void;
        }
        sect = SECT_DRIVERS32.as_ptr();
    }
    if unsafe { get_lib_name(driver_name, sect, lib_name.as_mut_ptr(), ((MAX_PATH + 1) * 2) as u32) }
    {
        let drv = unsafe { try_open_driver32(lib_name.as_mut_ptr(), lparam) };
        if !drv.is_null() {
            return drv as *mut c_void;
        }
    }
    ptr::null_mut()
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn OpenDriverA(
    driver_name: *const u8,
    section_name: *const u8,
    lparam: isize,
) -> *mut c_void {
    let dn = unsafe { acp_to_wide_alloc(driver_name) };
    let sn = unsafe { acp_to_wide_alloc(section_name) };
    let ret = unsafe { OpenDriver(dn, sn, lparam) };
    unsafe {
        heap_free(dn as *mut u8);
        heap_free(sn as *mut u8);
    }
    ret
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CloseDriver(
    hdrvr: *mut c_void,
    lparam1: isize,
    lparam2: isize,
) -> isize {
    DRIVER_MOD_LOCK.lock();
    let ret = unsafe { close_driver_locked(hdrvr, lparam1, lparam2) };
    DRIVER_MOD_LOCK.unlock();
    ret
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SendDriverMessage(
    hdrvr: *mut c_void,
    msg: u32,
    lparam1: isize,
    lparam2: isize,
) -> isize {
    let Some((proc_fn, driver_id, _hmod, _flags)) = lookup_driver(hdrvr) else {
        return 0;
    };
    unsafe { proc_fn(driver_id, hdrvr, msg, lparam1, lparam2) }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn DefDriverProc(
    _driver_id: usize,
    _hdrv: *mut c_void,
    msg: u32,
    _lparam1: isize,
    _lparam2: isize,
) -> isize {
    match msg {
        DRV_LOAD | DRV_FREE | DRV_ENABLE | DRV_DISABLE | DRV_INSTALL | DRV_REMOVE => DRV_SUCCESS,
        _ => 0,
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn GetDriverFlags(hdrvr: *mut c_void) -> u32 {
    match lookup_driver(hdrvr) {
        Some((_proc_fn, _id, _hmod, flags)) => WINE_GDF_EXIST | (flags & WINE_GDF_EXTERNAL_MASK),
        None => 0,
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn GetDriverModuleHandle(hdrvr: *mut c_void) -> *mut c_void {
    match lookup_driver(hdrvr) {
        Some((_proc_fn, _id, hmod, _flags)) => hmod,
        None => ptr::null_mut(),
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DriverCallback(
    callback: usize,
    flags: u32,
    hdev: *mut c_void,
    msg: u32,
    user: usize,
    param1: usize,
    param2: usize,
) -> i32 {
    if callback == 0 {
        return 0;
    }
    match flags & DCB_TYPEMASK {
        DCB_NULL => 0,
        DCB_WINDOW => unsafe { PostMessageA(callback as *mut c_void, msg, hdev as usize, param1 as isize) },
        DCB_TASK => unsafe { PostThreadMessageA(callback as u32, msg, hdev as usize, param1 as isize) },
        DCB_FUNCTION => {
            let cb: DrvCallback = unsafe { core::mem::transmute(callback) };
            unsafe { cb(hdev, msg, user, param1, param2) };
            1
        }
        DCB_EVENT => unsafe { SetEvent(callback as *mut c_void) },
        _ => 0,
    }
}
