//! RIFF / Multimedia File I/O (`mmio*`) subsystem for `winmm.dll`.
//!
//! Provides DOS and memory I/O procs, custom `mmioInstallIOProc{A,W}`,
//! buffered/unbuffered `mmioRead`/`Write`/`Seek`/`Flush`/`Advance`, and
//! even-byte-aligned RIFF chunk `Descend`/`Ascend`/`CreateChunk`.

use crate::{MMIOINFO, MMSYSERR_INVALPARAM, ascii_upper};
#[cfg(not(test))]
use crate::{
    CP_ACP, CREATE_ALWAYS, CreateFileA, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GENERIC_READ, GENERIC_WRITE, GetFileAttributesA, GetFullPathNameA, INVALID_FILE_ATTRIBUTES,
    INVALID_HANDLE_VALUE, MAX_PATH, MMCKINFO, MMSYSERR_ERROR, MMSYSERR_INVALHANDLE,
    MMSYSERR_NOERROR, MMSYSERR_NOMEM, MoveFileA, MultiByteToWideChar, OPEN_EXISTING, SearchPathA,
    SrwLock, SyncCell, WideCharToMultiByte, _hwrite, _lclose, _llseek, _lread, copy_bytes,
    copy_cstr_trunc, heap_alloc_zero, heap_free, wcstr_len_max, wide_to_acp_alloc, zero_bytes,
};
#[cfg(not(test))]
use core::ffi::c_void;
#[cfg(not(test))]
use core::mem::size_of;
#[cfg(not(test))]
use core::ptr;

pub const FOURCC_RIFF: u32 = u32::from_le_bytes(*b"RIFF");
pub const FOURCC_LIST: u32 = u32::from_le_bytes(*b"LIST");
pub const FOURCC_DOS: u32 = u32::from_le_bytes(*b"DOS ");
pub const FOURCC_MEM: u32 = u32::from_le_bytes(*b"MEM ");

pub const MMIO_TOUPPER: u32 = 0x0010;
pub const MMIO_EMPTYBUF: u32 = 0x0010;
pub const MMIO_FHOPEN: u32 = 0x0010;
pub const MMIO_FINDCHUNK: u32 = 0x0010;
pub const MMIO_FINDRIFF: u32 = 0x0020;
pub const MMIO_FINDLIST: u32 = 0x0040;
pub const MMIO_CREATERIFF: u32 = 0x0020;
pub const MMIO_CREATELIST: u32 = 0x0040;

pub const MMIO_READ: u32 = 0x0000_0000;
pub const MMIO_WRITE: u32 = 0x0000_0001;
pub const MMIO_READWRITE: u32 = 0x0000_0002;
pub const MMIO_PARSE: u32 = 0x0000_0100;
pub const MMIO_CREATE: u32 = 0x0000_1000;
pub const MMIO_EXIST: u32 = 0x0000_4000;
pub const MMIO_ALLOCBUF: u32 = 0x0001_0000;
pub const MMIO_GETTEMP: u32 = 0x0002_0000;
pub const MMIO_DIRTY: u32 = 0x1000_0000;

pub const MMIO_INSTALLPROC: u32 = 0x0001_0000;
pub const MMIO_REMOVEPROC: u32 = 0x0002_0000;
pub const MMIO_FINDPROC: u32 = 0x0004_0000;
pub const MMIO_DEFAULTBUFFER: i32 = 8192;

pub const MMIOERR_FILENOTFOUND: u32 = 257;
pub const MMIOERR_OUTOFMEMORY: u32 = 258;
pub const MMIOERR_CANNOTOPEN: u32 = 259;
pub const MMIOERR_CANNOTWRITE: u32 = 262;
pub const MMIOERR_CHUNKNOTFOUND: u32 = 265;
pub const MMIOERR_UNBUFFERED: u32 = 266;

pub const MMIOM_READ: u32 = 0;
pub const MMIOM_WRITE: u32 = 1;
pub const MMIOM_SEEK: u32 = 2;
pub const MMIOM_OPEN: u32 = 3;
pub const MMIOM_CLOSE: u32 = 4;
pub const MMIOM_WRITEFLUSH: u32 = 5;
pub const MMIOM_RENAME: u32 = 6;
pub const MMIOM_USER: u32 = 0x8000;

pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;

/// Pure FOURCC encoder matching `mmioStringToFOURCCA` (NUL-terminated, space-padded).
pub fn string_to_fourcc_bytes(bytes: &[u8], to_upper: bool) -> u32 {
    let mut cc = [b' '; 4];
    let mut i = 0usize;
    while i < 4 && i < bytes.len() {
        let ch = bytes[i];
        if ch == 0 {
            break;
        }
        cc[i] = if to_upper { ascii_upper(ch) } else { ch };
        i += 1;
    }
    u32::from_le_bytes(cc)
}

/// Pure UTF-16 FOURCC encoder matching `mmioStringToFOURCCW` (ASCII path).
pub fn string_to_fourcc_w(units: &[u16], to_upper: bool) -> u32 {
    let mut cc = [b' '; 4];
    let mut i = 0usize;
    while i < 4 && i < units.len() {
        let u = units[i];
        if u == 0 {
            break;
        }
        let b = if u <= 0x7F { u as u8 } else { b'?' };
        cc[i] = if to_upper { ascii_upper(b) } else { b };
        i += 1;
    }
    u32::from_le_bytes(cc)
}

/// Rounds a RIFF chunk payload size up to the required 2-byte boundary.
#[inline]
pub fn chunk_padded_size(cksize: u32) -> Option<u32> {
    cksize.checked_add(1).map(|v| v & !1)
}

/// Computes the file offset immediately after a RIFF chunk's padded payload.
#[inline]
pub fn next_chunk_offset(data_offset: u32, cksize: u32) -> Option<u32> {
    data_offset.checked_add(chunk_padded_size(cksize)?)
}

/// Checks whether `pos` lies inside `[parent_data_offset, parent_data_offset + parent_cksize)`.
#[inline]
pub fn chunk_in_parent(pos: u32, parent_data_offset: u32, parent_cksize: u32) -> bool {
    pos >= parent_data_offset && pos < parent_data_offset.saturating_add(parent_cksize)
}

/// Validates that an 8-byte chunk header starting at `old_pos` fits inside `parent`
/// without overflowing `u32`, returning the candidate payload offset `old_pos + 8`.
#[inline]
pub fn descend_step_allowed(old_pos: u32, parent: Option<(u32, u32)>) -> Option<u32> {
    let data_off = old_pos.checked_add(8)?;
    if let Some((p_data, p_size)) = parent {
        if !chunk_in_parent(old_pos, p_data, p_size) {
            return None;
        }
        if data_off > p_data.saturating_add(p_size) {
            return None;
        }
    }
    Some(data_off)
}

/// Applies the mutable subset of fields allowed by `mmioSetInfo`, validating buffer bounds.
/// Never overwrites `hmmio`, `pchBuffer`, `cchBuffer`, `MMIO_ALLOCBUF`, `pIOProc`, or `fccIOProc`.
pub fn apply_mmio_set_info(cur: &mut MMIOINFO, incoming: &MMIOINFO) -> Result<(), u32> {
    let buf = cur.pchBuffer as usize;
    let cch = cur.cchBuffer;
    let next = incoming.pchNext as usize;
    let er = incoming.pchEndRead as usize;
    let ew = incoming.pchEndWrite as usize;
    if cch >= 0 {
        let Some(end) = buf.checked_add(cch as usize) else {
            return Err(MMSYSERR_INVALPARAM);
        };
        if next < buf || next > end || er < buf || er > end || ew < buf || ew > end {
            return Err(MMSYSERR_INVALPARAM);
        }
    }
    cur.pchNext = incoming.pchNext;
    cur.pchEndRead = incoming.pchEndRead;
    cur.pchEndWrite = incoming.pchEndWrite;
    let cur_flags = cur.dwFlags;
    let in_flags = incoming.dwFlags;
    cur.dwFlags = (cur_flags & !MMIO_DIRTY) | (in_flags & MMIO_DIRTY);
    let adw = incoming.adwInfo;
    cur.adwInfo = adw;
    let werr = incoming.wErrorRet;
    cur.wErrorRet = werr;
    Ok(())
}

#[cfg(not(test))]
type MmIoProc = unsafe extern "system" fn(*mut u8, u32, isize, isize) -> isize;

#[cfg(not(test))]
#[repr(C)]
struct IoProcNode {
    next: *mut IoProcNode,
    fourcc: u32,
    proc_fn: MmIoProc,
    is_unicode: bool,
    builtin: bool,
    count: u32,
}

#[cfg(not(test))]
#[repr(C)]
struct WineMmio {
    info: MMIOINFO,
    next: *mut WineMmio,
    io_proc: *mut IoProcNode,
    tmp_io_proc: bool,
    buffer_loaded: bool,
    file_size: u32,
}

#[cfg(not(test))]
struct MmioState {
    list: *mut WineMmio,
    procs: *mut IoProcNode,
    counter: u16,
    procs_inited: bool,
}

#[cfg(not(test))]
unsafe impl Sync for MmioState {}

#[cfg(not(test))]
static MMIO_LOCK: SrwLock = SrwLock::new();
#[cfg(not(test))]
static MMIO_STATE: SyncCell<MmioState> = SyncCell::new(MmioState {
    list: ptr::null_mut(),
    procs: ptr::null_mut(),
    counter: 0,
    procs_inited: false,
});

#[cfg(not(test))]
static DEFAULT_DOS: SyncCell<IoProcNode> = SyncCell::new(IoProcNode {
    next: ptr::null_mut(),
    fourcc: FOURCC_DOS,
    proc_fn: mmio_dos_ioproc,
    is_unicode: false,
    builtin: true,
    count: 0,
});
#[cfg(not(test))]
static DEFAULT_MEM: SyncCell<IoProcNode> = SyncCell::new(IoProcNode {
    next: ptr::null_mut(),
    fourcc: FOURCC_MEM,
    proc_fn: mmio_mem_ioproc,
    is_unicode: false,
    builtin: true,
    count: 0,
});

#[cfg(not(test))]
fn ensure_default_procs_locked(state: &mut MmioState) {
    if !state.procs_inited {
        unsafe {
            (*DEFAULT_DOS.get()).next = DEFAULT_MEM.get();
            (*DEFAULT_MEM.get()).next = ptr::null_mut();
        }
        state.procs = DEFAULT_DOS.get();
        state.procs_inited = true;
    }
}

#[cfg(not(test))]
fn find_proc_locked(state: &mut MmioState, fcc: u32) -> *mut IoProcNode {
    ensure_default_procs_locked(state);
    let mut cur = state.procs;
    while !cur.is_null() {
        if unsafe { (*cur).fourcc } == fcc {
            return cur;
        }
        cur = unsafe { (*cur).next };
    }
    ptr::null_mut()
}

#[cfg(not(test))]
unsafe fn create_file_of(path: *const u8, mode: u32) -> *mut c_void {
    let creation = if (mode & MMIO_CREATE) != 0 {
        CREATE_ALWAYS
    } else {
        OPEN_EXISTING
    };
    let access = if (mode & MMIO_CREATE) != 0 {
        GENERIC_READ | GENERIC_WRITE
    } else {
        match mode & 0x03 {
            MMIO_READ => GENERIC_READ,
            MMIO_WRITE => GENERIC_WRITE,
            MMIO_READWRITE => GENERIC_READ | GENERIC_WRITE,
            _ => 0,
        }
    };
    let sharing = match mode & 0x70 {
        0x10 => 0,
        0x20 => FILE_SHARE_READ,
        0x30 => FILE_SHARE_WRITE,
        _ => FILE_SHARE_READ | FILE_SHARE_WRITE,
    };
    if (mode & MMIO_CREATE) != 0 {
        return unsafe {
            CreateFileA(path, access, sharing, ptr::null_mut(), creation, FILE_ATTRIBUTE_NORMAL, ptr::null_mut())
        };
    }
    let mut full_path = [0u8; MAX_PATH];
    let n = unsafe { SearchPathA(ptr::null(), path, ptr::null(), MAX_PATH as u32, full_path.as_mut_ptr(), ptr::null_mut()) };
    if n == 0 || n as usize >= MAX_PATH {
        return INVALID_HANDLE_VALUE as *mut c_void;
    }
    unsafe {
        CreateFileA(
            full_path.as_ptr(),
            access,
            sharing,
            ptr::null_mut(),
            creation,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    }
}

#[cfg(not(test))]
unsafe extern "system" fn mmio_dos_ioproc(
    info_ptr: *mut u8,
    msg: u32,
    lparam1: isize,
    lparam2: isize,
) -> isize {
    let info = info_ptr as *mut MMIOINFO;
    if info.is_null() {
        return MMSYSERR_INVALPARAM as isize;
    }
    match msg {
        MMIOM_OPEN => {
            let flags = unsafe { (*info).dwFlags };
            if (flags & MMIO_GETTEMP) != 0 {
                return MMIOERR_CANNOTOPEN as isize;
            }
            let fname = lparam1 as *const u8;
            if !fname.is_null() {
                let h = unsafe { create_file_of(fname, flags) };
                let hval = if h == INVALID_HANDLE_VALUE as *mut c_void {
                    u32::MAX
                } else {
                    h as usize as u32
                };
                unsafe { (*info).adwInfo[0] = hval };
            }
            if unsafe { (*info).adwInfo[0] } == u32::MAX {
                MMIOERR_FILENOTFOUND as isize
            } else {
                MMSYSERR_NOERROR as isize
            }
        }
        MMIOM_CLOSE => {
            if (lparam1 as u32 & MMIO_FHOPEN) == 0 {
                let h = unsafe { (*info).adwInfo[0] } as i32;
                unsafe { _lclose(h) };
            }
            MMSYSERR_NOERROR as isize
        }
        MMIOM_READ => {
            let h = unsafe { (*info).adwInfo[0] } as i32;
            let got = unsafe { _lread(h, lparam1 as *mut u8, lparam2 as u32) };
            if got != u32::MAX {
                let cur = unsafe { (*info).lDiskOffset };
                unsafe { (*info).lDiskOffset = cur.wrapping_add(got as i32) };
            }
            got as i32 as isize
        }
        MMIOM_WRITE | MMIOM_WRITEFLUSH => {
            let h = unsafe { (*info).adwInfo[0] } as i32;
            let wrote = unsafe { _hwrite(h, lparam1 as *const u8, lparam2 as i32) };
            if wrote != -1 {
                let cur = unsafe { (*info).lDiskOffset };
                unsafe { (*info).lDiskOffset = cur.wrapping_add(wrote) };
            }
            wrote as isize
        }
        MMIOM_SEEK => {
            let h = unsafe { (*info).adwInfo[0] } as i32;
            let origin = lparam2 as i32;
            let off = if origin == SEEK_END {
                (lparam1 as i32).wrapping_neg()
            } else {
                lparam1 as i32
            };
            let pos = unsafe { _llseek(h, off, origin) };
            if pos != -1 {
                unsafe { (*info).lDiskOffset = pos };
            }
            pos as isize
        }
        MMIOM_RENAME => {
            let ok = unsafe { MoveFileA(lparam1 as *const u8, lparam2 as *const u8) };
            if ok != 0 {
                MMSYSERR_NOERROR as isize
            } else {
                MMIOERR_FILENOTFOUND as isize
            }
        }
        _ => 0,
    }
}

#[cfg(not(test))]
unsafe extern "system" fn mmio_mem_ioproc(
    info_ptr: *mut u8,
    msg: u32,
    _lparam1: isize,
    _lparam2: isize,
) -> isize {
    let info = info_ptr as *mut MMIOINFO;
    if info.is_null() {
        return MMSYSERR_INVALPARAM as isize;
    }
    match msg {
        MMIOM_OPEN => {
            let flags = unsafe { (*info).dwFlags };
            if (flags & MMIO_CREATE) == 0 {
                let end_w = unsafe { (*info).pchEndWrite };
                unsafe { (*info).pchEndRead = end_w };
            }
            unsafe { (*info).adwInfo[0] = u32::MAX };
            0
        }
        MMIOM_CLOSE => 0,
        MMIOM_SEEK => -1,
        _ => 0,
    }
}

#[cfg(not(test))]
fn send_io_msg(node: *mut IoProcNode, info: *mut MMIOINFO, msg: u32, lp1: isize, lp2: isize) -> isize {
    if node.is_null() {
        return MMSYSERR_INVALPARAM as isize;
    }
    let proc_fn = unsafe { (*node).proc_fn };
    unsafe { proc_fn(info as *mut u8, msg, lp1, lp2) }
}

#[cfg(not(test))]
fn install_io_proc(fcc: u32, proc_opt: usize, flags: u32, is_unicode: bool) -> usize {
    MMIO_LOCK.lock();
    let state = unsafe { &mut *MMIO_STATE.get() };
    ensure_default_procs_locked(state);
    let op = flags & (MMIO_INSTALLPROC | MMIO_REMOVEPROC | MMIO_FINDPROC);
    let mut ret = 0usize;
    match op {
        MMIO_INSTALLPROC => {
            if proc_opt != 0 {
                let node = unsafe { heap_alloc_zero(size_of::<IoProcNode>()) as *mut IoProcNode };
                if !node.is_null() {
                    let proc_fn: MmIoProc = unsafe { core::mem::transmute(proc_opt) };
                    unsafe {
                        (*node).fourcc = fcc;
                        (*node).proc_fn = proc_fn;
                        (*node).is_unicode = is_unicode;
                        (*node).builtin = false;
                        (*node).count = 0;
                        (*node).next = state.procs;
                    }
                    state.procs = node;
                    ret = proc_opt;
                }
            }
        }
        MMIO_REMOVEPROC => {
            let mut prev: *mut IoProcNode = ptr::null_mut();
            let mut cur = state.procs;
            while !cur.is_null() {
                let matched = if fcc != 0 {
                    unsafe { (*cur).fourcc == fcc }
                } else {
                    unsafe { (*cur).proc_fn as usize == proc_opt }
                };
                if matched {
                    if unsafe { (*cur).count == 0 && !(*cur).builtin } {
                        let next = unsafe { (*cur).next };
                        if prev.is_null() {
                            state.procs = next;
                        } else {
                            unsafe { (*prev).next = next };
                        }
                        ret = unsafe { (*cur).proc_fn as usize };
                        unsafe { heap_free(cur as *mut u8) };
                    }
                    break;
                }
                prev = cur;
                cur = unsafe { (*cur).next };
            }
        }
        MMIO_FINDPROC => {
            let node = find_proc_locked(state, fcc);
            if !node.is_null() {
                ret = unsafe { (*node).proc_fn as usize };
            }
        }
        _ => {}
    }
    MMIO_LOCK.unlock();
    ret
}

#[cfg(not(test))]
fn get_mmio(h: *mut c_void) -> *mut WineMmio {
    if h.is_null() {
        return ptr::null_mut();
    }
    MMIO_LOCK.lock();
    let mut cur = unsafe { (*MMIO_STATE.get()).list };
    let mut found = ptr::null_mut();
    while !cur.is_null() {
        if unsafe { (*cur).info.hmmio } == h {
            found = cur;
            break;
        }
        cur = unsafe { (*cur).next };
    }
    MMIO_LOCK.unlock();
    found
}

#[cfg(not(test))]
fn create_mmio() -> *mut WineMmio {
    let wm = unsafe { heap_alloc_zero(size_of::<WineMmio>()) as *mut WineMmio };
    if wm.is_null() {
        return ptr::null_mut();
    }
    MMIO_LOCK.lock();
    let state = unsafe { &mut *MMIO_STATE.get() };
    loop {
        state.counter = state.counter.wrapping_add(1);
        if state.counter == 0 {
            continue;
        }
        let cand = state.counter as usize as *mut c_void;
        let mut cur = state.list;
        let mut dup = false;
        while !cur.is_null() {
            if unsafe { (*cur).info.hmmio } == cand {
                dup = true;
                break;
            }
            cur = unsafe { (*cur).next };
        }
        if !dup {
            unsafe {
                (*wm).info.hmmio = cand;
                (*wm).next = state.list;
            }
            state.list = wm;
            break;
        }
    }
    MMIO_LOCK.unlock();
    wm
}

#[cfg(not(test))]
fn destroy_mmio(wm: *mut WineMmio) {
    if wm.is_null() {
        return;
    }
    MMIO_LOCK.lock();
    let state = unsafe { &mut *MMIO_STATE.get() };
    let mut prev: *mut WineMmio = ptr::null_mut();
    let mut cur = state.list;
    while !cur.is_null() {
        if cur == wm {
            let next = unsafe { (*cur).next };
            if prev.is_null() {
                state.list = next;
            } else {
                unsafe { (*prev).next = next };
            }
            break;
        }
        prev = cur;
        cur = unsafe { (*cur).next };
    }
    MMIO_LOCK.unlock();
    unsafe { heap_free(wm as *mut u8) };
}

#[cfg(not(test))]
unsafe fn parse_ext_a(fname: *const u8) -> u32 {
    if fname.is_null() {
        return 0;
    }
    let mut len = 0usize;
    let mut plus: Option<usize> = None;
    loop {
        let ch = unsafe { ptr::read_volatile(fname.add(len)) };
        if ch == 0 {
            break;
        }
        if ch == b'+' {
            plus = Some(len);
        }
        len += 1;
    }
    let Some(plus_idx) = plus else {
        return 0;
    };
    let mut dot = plus_idx;
    let mut found_dot = false;
    while dot > 0 {
        dot -= 1;
        if unsafe { ptr::read_volatile(fname.add(dot)) } == b'.' {
            found_dot = true;
            break;
        }
    }
    if !found_dot {
        return 0;
    }
    let mut ext = [0u8; 4];
    let mut i = 0usize;
    let start = dot + 1;
    while i < 4 && start + i < plus_idx {
        ext[i] = unsafe { ptr::read_volatile(fname.add(start + i)) };
        i += 1;
    }
    string_to_fourcc_bytes_fixed(ext, i, true)
}

#[cfg(not(test))]
fn string_to_fourcc_bytes_fixed(src: [u8; 4], len: usize, to_upper: bool) -> u32 {
    let mut cc = [b' '; 4];
    let mut i = 0usize;
    while i < 4 && i < len {
        let Some(&ch) = src.get(i) else {
            break;
        };
        if ch == 0 {
            break;
        }
        if let Some(dst) = cc.get_mut(i) {
            *dst = if to_upper { ascii_upper(ch) } else { ch };
        }
        i += 1;
    }
    u32::from_le_bytes(cc)
}

#[cfg(not(test))]
fn effective_dos_file_size(wm: *mut WineMmio) -> u32 {
    let mut size = unsafe { (*wm).file_size };
    let info = unsafe { &(*wm).info };
    if info.cchBuffer > 0 && info.fccIOProc == FOURCC_DOS && (info.dwFlags & MMIO_DIRTY) != 0 {
        let buf = info.pchBuffer as usize;
        let next = info.pchNext as usize;
        if next >= buf && info.lBufOffset >= 0 {
            let buf_end = (info.lBufOffset as u32).saturating_add((next - buf) as u32);
            if buf_end > size {
                size = buf_end;
            }
        }
    }
    size
}

#[cfg(not(test))]
fn flush_mmio(wm: *mut WineMmio, flags: u32) -> u32 {
    let info = unsafe { &mut (*wm).info };
    let cch = info.cchBuffer;
    let fcc = info.fccIOProc;
    let dw_flags = info.dwFlags;
    if cch > 0 && fcc != FOURCC_MEM {
        if (dw_flags & MMIO_DIRTY) != 0 {
            let buf_off = info.lBufOffset;
            let buf = info.pchBuffer;
            let next = info.pchNext;
            let node = unsafe { (*wm).io_proc };
            send_io_msg(node, info, MMIOM_SEEK, buf_off as isize, SEEK_SET as isize);
            let count = (next as usize).saturating_sub(buf as usize);
            let wrote = send_io_msg(node, info, MMIOM_WRITE, buf as isize, count as isize);
            if fcc == FOURCC_DOS && wrote > 0 && buf_off >= 0 {
                let end = (buf_off as u32).saturating_add(wrote as u32);
                if end > unsafe { (*wm).file_size } {
                    unsafe { (*wm).file_size = end };
                }
            }
        }
        if (flags & MMIO_EMPTYBUF) != 0 {
            let buf = info.pchBuffer;
            info.pchNext = buf;
            info.pchEndRead = buf;
        }
    }
    info.dwFlags = dw_flags & !MMIO_DIRTY;
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
fn grab_next_buffer(wm: *mut WineMmio, for_read: bool) -> i32 {
    let info = unsafe { &mut (*wm).info };
    let size = info.cchBuffer;
    if size <= 0 {
        return 0;
    }
    let disk_off = info.lDiskOffset;
    let buf = info.pchBuffer;
    info.lBufOffset = disk_off;
    info.pchNext = buf;
    info.pchEndRead = buf;
    info.pchEndWrite = buf.wrapping_add(size as usize);
    unsafe { (*wm).buffer_loaded = true };
    if for_read {
        let node = unsafe { (*wm).io_proc };
        let got = send_io_msg(node, info, MMIOM_READ, buf as isize, size as isize) as i32;
        if got > 0 {
            info.pchEndRead = buf.wrapping_add(got as usize);
        } else {
            unsafe { (*wm).buffer_loaded = false };
        }
        return got;
    }
    size
}

#[cfg(not(test))]
fn set_buffer_mmio(wm: *mut WineMmio, pch_buf: *mut u8, cch_buf: i32) -> u32 {
    if flush_mmio(wm, 0) != MMSYSERR_NOERROR {
        return MMIOERR_CANNOTWRITE;
    }
    let info = unsafe { &mut (*wm).info };
    let old_flags = info.dwFlags;
    if (old_flags & MMIO_ALLOCBUF) != 0 {
        let old_buf = info.pchBuffer;
        unsafe { heap_free(old_buf) };
        info.pchBuffer = ptr::null_mut();
        info.dwFlags = old_flags & !MMIO_ALLOCBUF;
    }
    if !pch_buf.is_null() {
        info.pchBuffer = pch_buf;
    } else if cch_buf > 0 {
        let new_buf = unsafe { heap_alloc_zero(cch_buf as usize) };
        if new_buf.is_null() {
            return MMIOERR_OUTOFMEMORY;
        }
        info.pchBuffer = new_buf;
        let f = info.dwFlags;
        info.dwFlags = f | MMIO_ALLOCBUF;
    } else {
        info.pchBuffer = ptr::null_mut();
    }
    let buf = info.pchBuffer;
    info.cchBuffer = cch_buf;
    info.pchNext = buf;
    info.pchEndRead = buf;
    if cch_buf >= 0 && !buf.is_null() {
        info.pchEndWrite = buf.wrapping_add(cch_buf as usize);
    } else {
        info.pchEndWrite = ptr::null_mut();
    }
    info.lBufOffset = info.lDiskOffset;
    unsafe { (*wm).buffer_loaded = (*wm).info.fccIOProc == FOURCC_MEM };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
unsafe fn open_mmio(
    file_name: *mut u8,
    ref_info: *mut MMIOINFO,
    open_flags: u32,
    is_unicode: bool,
) -> *mut c_void {
    if (open_flags & (MMIO_PARSE | MMIO_EXIST)) != 0 {
        if file_name.is_null() {
            return ptr::null_mut();
        }
        let mut full = [0u8; MAX_PATH];
        let n = unsafe { GetFullPathNameA(file_name, MAX_PATH as u32, full.as_mut_ptr(), ptr::null_mut()) };
        if n == 0 || n as usize >= MAX_PATH {
            return ptr::null_mut();
        }
        if (open_flags & MMIO_EXIST) != 0
            && unsafe { GetFileAttributesA(full.as_ptr()) } == INVALID_FILE_ATTRIBUTES
        {
            return ptr::null_mut();
        }
        unsafe { copy_cstr_trunc(file_name, MAX_PATH, full.as_ptr()) };
        return 1usize as *mut c_void;
    }

    let mut local_info = unsafe { core::mem::zeroed::<MMIOINFO>() };
    let info_ptr = if ref_info.is_null() {
        &mut local_info as *mut MMIOINFO
    } else {
        ref_info
    };

    let wm = create_mmio();
    if wm.is_null() {
        return ptr::null_mut();
    }

    let req_fcc = unsafe { (*info_ptr).fccIOProc };
    let req_proc = unsafe { (*info_ptr).pIOProc };
    let mut node: *mut IoProcNode = ptr::null_mut();
    let mut tmp = false;

    if req_fcc == 0 && req_proc == 0 {
        let ext_fcc = unsafe { parse_ext_a(file_name) };
        MMIO_LOCK.lock();
        let state = unsafe { &mut *MMIO_STATE.get() };
        ensure_default_procs_locked(state);
        if ext_fcc != 0 {
            node = find_proc_locked(state, ext_fcc);
        }
        if node.is_null() {
            node = DEFAULT_DOS.get();
            unsafe { (*wm).info.fccIOProc = FOURCC_DOS };
        } else {
            unsafe { (*wm).info.fccIOProc = ext_fcc };
        }
        unsafe { (*node).count = (*node).count.wrapping_add(1) };
        MMIO_LOCK.unlock();
    } else if req_proc == 0 {
        MMIO_LOCK.lock();
        let state = unsafe { &mut *MMIO_STATE.get() };
        node = find_proc_locked(state, req_fcc);
        if !node.is_null() {
            unsafe { (*node).count = (*node).count.wrapping_add(1) };
        }
        MMIO_LOCK.unlock();
        if node.is_null() {
            destroy_mmio(wm);
            return ptr::null_mut();
        }
        unsafe { (*wm).info.fccIOProc = req_fcc };
    } else {
        install_io_proc(req_fcc, req_proc, MMIO_INSTALLPROC, is_unicode);
        MMIO_LOCK.lock();
        let state = unsafe { &mut *MMIO_STATE.get() };
        node = find_proc_locked(state, req_fcc);
        if !node.is_null() {
            unsafe { (*node).count = (*node).count.wrapping_add(1) };
        }
        MMIO_LOCK.unlock();
        if node.is_null() {
            destroy_mmio(wm);
            return ptr::null_mut();
        }
        unsafe { (*wm).info.fccIOProc = req_fcc };
        tmp = true;
    }

    unsafe {
        (*wm).io_proc = node;
        (*wm).tmp_io_proc = tmp;
        (*wm).info.dwFlags = open_flags;
        (*wm).info.pIOProc = (*node).proc_fn as usize;
    }

    let req_buf = unsafe { (*info_ptr).pchBuffer };
    let req_cch = unsafe { (*info_ptr).cchBuffer };
    let eff_cch = if (open_flags & MMIO_ALLOCBUF) != 0 && req_cch == 0 {
        MMIO_DEFAULTBUFFER
    } else {
        req_cch
    };
    let buf_err = set_buffer_mmio(wm, req_buf, eff_cch);
    unsafe { (*info_ptr).wErrorRet = buf_err };
    if buf_err != MMSYSERR_NOERROR {
        MMIO_LOCK.lock();
        unsafe { (*node).count = (*node).count.saturating_sub(1) };
        MMIO_LOCK.unlock();
        if tmp {
            install_io_proc(req_fcc, req_proc, MMIO_REMOVEPROC, is_unicode);
        }
        destroy_mmio(wm);
        return ptr::null_mut();
    }

    let adw = unsafe { (*info_ptr).adwInfo };
    unsafe { (*wm).info.adwInfo = adw };

    let open_err = send_io_msg(
        node,
        unsafe { &mut (*wm).info },
        MMIOM_OPEN,
        file_name as isize,
        0,
    ) as u32;
    unsafe { (*info_ptr).wErrorRet = open_err };

    if open_err == 0 && unsafe { (*wm).info.fccIOProc } == FOURCC_DOS {
        let cur = send_io_msg(node, unsafe { &mut (*wm).info }, MMIOM_SEEK, 0, SEEK_CUR as isize);
        if cur != -1 {
            let pos = unsafe { (*wm).info.lDiskOffset };
            unsafe { (*wm).info.lBufOffset = pos };
            let end = send_io_msg(node, unsafe { &mut (*wm).info }, MMIOM_SEEK, 0, SEEK_END as isize);
            if end >= 0 {
                unsafe { (*wm).file_size = end as u32 };
            }
            send_io_msg(node, unsafe { &mut (*wm).info }, MMIOM_SEEK, pos as isize, SEEK_SET as isize);
        }
    }

    if open_err == 0 {
        return unsafe { (*wm).info.hmmio };
    }

    let _ = set_buffer_mmio(wm, ptr::null_mut(), 0);
    MMIO_LOCK.lock();
    unsafe { (*node).count = (*node).count.saturating_sub(1) };
    MMIO_LOCK.unlock();
    if tmp {
        install_io_proc(req_fcc, req_proc, MMIO_REMOVEPROC, is_unicode);
    }
    destroy_mmio(wm);
    ptr::null_mut()
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmioOpenA(
    file_name: *mut u8,
    info: *mut MMIOINFO,
    flags: u32,
) -> *mut c_void {
    unsafe { open_mmio(file_name, info, flags, false) }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmioOpenW(
    file_name: *mut u16,
    info: *mut MMIOINFO,
    flags: u32,
) -> *mut c_void {
    let buf = unsafe { wide_to_acp_alloc(file_name, MAX_PATH) };
    if !file_name.is_null() && buf.is_null() {
        return ptr::null_mut();
    }
    let ret = unsafe { open_mmio(buf, info, flags, true) };
    if !ret.is_null() && (flags & (MMIO_PARSE | MMIO_EXIST)) != 0 && !file_name.is_null() {
        unsafe {
            MultiByteToWideChar(CP_ACP, 0, buf, -1, file_name, MAX_PATH as i32);
        }
    }
    unsafe { heap_free(buf) };
    ret
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mmioClose(hmmio: *mut c_void, flags: u32) -> u32 {
    let wm = get_mmio(hmmio);
    if wm.is_null() {
        return MMSYSERR_INVALHANDLE;
    }
    let err = flush_mmio(wm, 0);
    if err != MMSYSERR_NOERROR {
        return err;
    }
    let node = unsafe { (*wm).io_proc };
    let ret = send_io_msg(node, unsafe { &mut (*wm).info }, MMIOM_CLOSE, flags as isize, 0) as u32;
    let _ = set_buffer_mmio(wm, ptr::null_mut(), 0);
    let fcc = unsafe { (*wm).info.fccIOProc };
    let tmp = unsafe { (*wm).tmp_io_proc };
    let (proc_ptr, is_uni) = unsafe { ((*node).proc_fn as usize, (*node).is_unicode) };
    MMIO_LOCK.lock();
    unsafe { (*node).count = (*node).count.saturating_sub(1) };
    MMIO_LOCK.unlock();
    if tmp {
        install_io_proc(fcc, proc_ptr, MMIO_REMOVEPROC, is_uni);
    }
    destroy_mmio(wm);
    ret
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmioRead(hmmio: *mut c_void, pch: *mut u8, mut cch: i32) -> i32 {
    let wm = get_mmio(hmmio);
    if wm.is_null() {
        return -1;
    }
    if cch == 0 {
        return 0;
    }
    if cch < 0 || pch.is_null() {
        return -1;
    }
    let buf = unsafe { (*wm).info.pchBuffer };
    let fcc = unsafe { (*wm).info.fccIOProc };
    if buf.is_null() {
        let node = unsafe { (*wm).io_proc };
        return send_io_msg(node, unsafe { &mut (*wm).info }, MMIOM_READ, pch as isize, cch as isize) as i32;
    }
    // Special unbounded memory view (e.g. PlaySound SND_MEMORY sets cchBuffer = -1).
    if fcc == FOURCC_MEM && unsafe { (*wm).info.cchBuffer } < 0 {
        let next = unsafe { (*wm).info.pchNext };
        unsafe {
            copy_bytes(pch, next, cch as usize);
            (*wm).info.pchNext = next.wrapping_add(cch as usize);
        }
        return cch;
    }
    let mut dst = pch;
    let mut total = 0i32;
    if cch > 0 && fcc != FOURCC_MEM && unsafe { (*wm).info.pchNext == (*wm).info.pchEndRead } {
        grab_next_buffer(wm, true);
    }
    let next = unsafe { (*wm).info.pchNext };
    let end_r = unsafe { (*wm).info.pchEndRead };
    if (next as usize) < (end_r as usize) {
        let avail = (end_r as usize - next as usize) as i32;
        let take = if avail > cch || avail < 0 { cch } else { avail };
        if take > 0 {
            unsafe {
                copy_bytes(dst, next, take as usize);
                (*wm).info.pchNext = next.wrapping_add(take as usize);
            }
            dst = dst.wrapping_add(take as usize);
            cch -= take;
            total += take;
        }
    }
    if cch > 0 && fcc != FOURCC_MEM && unsafe { (*wm).info.cchBuffer > 0 } {
        while cch > 0 {
            let got = grab_next_buffer(wm, true);
            if got <= 0 {
                break;
            }
            let take = if got > cch { cch } else { got };
            let b = unsafe { (*wm).info.pchBuffer };
            unsafe {
                copy_bytes(dst, b, take as usize);
                (*wm).info.pchNext = b.wrapping_add(take as usize);
            }
            dst = dst.wrapping_add(take as usize);
            cch -= take;
            total += take;
        }
        unsafe { (*wm).buffer_loaded = false };
        let _ = mmioSeek(hmmio, 0, SEEK_CUR);
    }
    total
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmioWrite(hmmio: *mut c_void, pch: *const u8, mut cch: i32) -> i32 {
    let wm = get_mmio(hmmio);
    if wm.is_null() {
        return -1;
    }
    if cch == 0 {
        return 0;
    }
    if cch < 0 || pch.is_null() {
        return -1;
    }
    let buf_len = unsafe { (*wm).info.cchBuffer };
    let fcc = unsafe { (*wm).info.fccIOProc };
    if buf_len <= 0 {
        let node = unsafe { (*wm).io_proc };
        let wrote = send_io_msg(node, unsafe { &mut (*wm).info }, MMIOM_WRITE, pch as isize, cch as isize) as i32;
        let disk_off = unsafe { (*wm).info.lDiskOffset };
        unsafe { (*wm).info.lBufOffset = disk_off };
        if fcc == FOURCC_DOS && wrote > 0 && disk_off >= 0 && (disk_off as u32) > unsafe { (*wm).file_size } {
            unsafe { (*wm).file_size = disk_off as u32 };
        }
        return wrote;
    }
    let mut src = pch;
    let mut total = 0i32;
    while cch > 0 {
        let next = unsafe { (*wm).info.pchNext };
        let end_w = unsafe { (*wm).info.pchEndWrite };
        if (next as usize) < (end_w as usize) {
            let avail = (end_w as usize - next as usize) as i32;
            let take = if avail > cch || avail < 0 { cch } else { avail };
            if take <= 0 {
                break;
            }
            unsafe {
                copy_bytes(next, src, take as usize);
                let new_next = next.wrapping_add(take as usize);
                (*wm).info.pchNext = new_next;
                let f = (*wm).info.dwFlags;
                (*wm).info.dwFlags = f | MMIO_DIRTY;
                if fcc == FOURCC_DOS && (*wm).info.lBufOffset >= 0 {
                    let buf_end = ((*wm).info.lBufOffset as u32)
                        .saturating_add((new_next as usize).saturating_sub((*wm).info.pchBuffer as usize) as u32);
                    if buf_end > (*wm).file_size {
                        (*wm).file_size = buf_end;
                    }
                }
            }
            src = src.wrapping_add(take as usize);
            cch -= take;
            total += take;
        } else if fcc == FOURCC_MEM {
            break;
        }
        if unsafe { (*wm).info.pchNext == (*wm).info.pchEndWrite } {
            flush_mmio(wm, MMIO_EMPTYBUF);
            grab_next_buffer(wm, false);
        } else {
            break;
        }
    }
    total
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mmioSeek(hmmio: *mut c_void, l_offset: i32, origin: i32) -> i32 {
    let wm = get_mmio(hmmio);
    if wm.is_null() {
        return MMSYSERR_INVALHANDLE as i32;
    }
    let buf = unsafe { (*wm).info.pchBuffer };
    let fcc = unsafe { (*wm).info.fccIOProc };
    if buf.is_null() && fcc != FOURCC_MEM {
        let node = unsafe { (*wm).io_proc };
        let ret = send_io_msg(node, unsafe { &mut (*wm).info }, MMIOM_SEEK, l_offset as isize, origin as isize) as i32;
        if ret != -1 {
            unsafe { (*wm).info.lBufOffset = (*wm).info.lDiskOffset };
        }
        return ret;
    }
    let buf_off = unsafe { (*wm).info.lBufOffset };
    let next = unsafe { (*wm).info.pchNext };
    let target = match origin {
        SEEK_SET => l_offset,
        SEEK_CUR => {
            let delta = (next as usize).wrapping_sub(buf as usize) as i32;
            buf_off.wrapping_add(delta).wrapping_add(l_offset)
        }
        SEEK_END => match fcc {
            FOURCC_MEM => {
                let cch = unsafe { (*wm).info.cchBuffer };
                if cch < 0 {
                    return -1;
                }
                cch.wrapping_sub(l_offset)
            }
            FOURCC_DOS => (effective_dos_file_size(wm) as i32).wrapping_sub(l_offset),
            _ => {
                let node = unsafe { (*wm).io_proc };
                send_io_msg(node, unsafe { &mut (*wm).info }, MMIOM_SEEK, l_offset as isize, SEEK_END as isize) as i32
            }
        },
        _ => return -1,
    };
    let cch = unsafe { (*wm).info.cchBuffer };
    let fsize = effective_dos_file_size(wm) as i32;
    let loaded = unsafe { (*wm).buffer_loaded };
    let out_of_buf = cch > 0
        && (target < buf_off
            || target > buf_off.wrapping_add(cch)
            || (fcc == FOURCC_DOS && target > fsize)
            || !loaded);
    if out_of_buf {
        let node = unsafe { (*wm).io_proc };
        if fcc == FOURCC_MEM
            || flush_mmio(wm, 0) != MMSYSERR_NOERROR
            || send_io_msg(node, unsafe { &mut (*wm).info }, MMIOM_SEEK, target as isize, SEEK_SET as isize) == -1
        {
            return -1;
        }
        unsafe {
            (*wm).info.lBufOffset = target;
            (*wm).buffer_loaded = false;
            (*wm).info.pchNext = buf;
            (*wm).info.pchEndRead = buf;
        }
    } else {
        unsafe {
            (*wm).info.pchNext = buf.wrapping_add(target.wrapping_sub(buf_off) as usize);
        }
    }
    target
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmioGetInfo(hmmio: *mut c_void, info: *mut MMIOINFO, _flags: u32) -> u32 {
    let wm = get_mmio(hmmio);
    if wm.is_null() {
        return MMSYSERR_INVALHANDLE;
    }
    if info.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    unsafe { ptr::write_unaligned(info, (*wm).info) };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmioSetInfo(hmmio: *mut c_void, info: *const MMIOINFO, _flags: u32) -> u32 {
    let wm = get_mmio(hmmio);
    if wm.is_null() {
        return MMSYSERR_INVALHANDLE;
    }
    if info.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    let new_info = unsafe { ptr::read_unaligned(info) };
    let cur = unsafe { &mut (*wm).info };
    match apply_mmio_set_info(cur, &new_info) {
        Ok(()) => MMSYSERR_NOERROR,
        Err(e) => e,
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mmioSetBuffer(
    hmmio: *mut c_void,
    pch_buf: *mut u8,
    cch_buf: i32,
    _flags: u32,
) -> u32 {
    let wm = get_mmio(hmmio);
    if wm.is_null() {
        return MMSYSERR_INVALHANDLE;
    }
    set_buffer_mmio(wm, pch_buf, cch_buf)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mmioFlush(hmmio: *mut c_void, flags: u32) -> u32 {
    let wm = get_mmio(hmmio);
    if wm.is_null() {
        return MMSYSERR_INVALHANDLE;
    }
    flush_mmio(wm, flags)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmioAdvance(
    hmmio: *mut c_void,
    info: *mut MMIOINFO,
    flags: u32,
) -> u32 {
    let wm = get_mmio(hmmio);
    if wm.is_null() {
        return MMSYSERR_INVALHANDLE;
    }
    if unsafe { (*wm).info.cchBuffer } == 0 {
        return MMIOERR_UNBUFFERED;
    }
    if flags != MMIO_READ && flags != MMIO_WRITE {
        return MMSYSERR_INVALPARAM;
    }
    if flush_mmio(wm, 0) != MMSYSERR_NOERROR {
        return MMIOERR_CANNOTWRITE;
    }
    if !info.is_null() {
        let mut ext = unsafe { ptr::read_unaligned(info) };
        if flags == MMIO_WRITE && (ext.dwFlags & MMIO_DIRTY) != 0 {
            let pbuf = ext.pchBuffer as usize;
            let pnext = ext.pchNext as usize;
            let pend = ext.pchEndWrite as usize;
            if ext.pchBuffer.is_null() || pnext < pbuf || pnext > pend {
                return MMSYSERR_INVALPARAM;
            }
            let node = unsafe { (*wm).io_proc };
            send_io_msg(node, unsafe { &mut (*wm).info }, MMIOM_SEEK, ext.lBufOffset as isize, SEEK_SET as isize);
            let cnt = pnext - pbuf;
            let wrote = send_io_msg(node, unsafe { &mut (*wm).info }, MMIOM_WRITE, ext.pchBuffer as isize, cnt as isize);
            if ext.fccIOProc == FOURCC_DOS && wrote > 0 && ext.lBufOffset >= 0 {
                let end = (ext.lBufOffset as u32).saturating_add(wrote as u32);
                if end > unsafe { (*wm).file_size } {
                    unsafe { (*wm).file_size = end };
                }
            }
            ext.dwFlags &= !MMIO_DIRTY;
        }
        if ext.fccIOProc == FOURCC_DOS && (ext.pchNext as usize) >= (ext.pchBuffer as usize) {
            let cur_end = ext
                .lBufOffset
                .wrapping_add((ext.pchNext as usize - ext.pchBuffer as usize) as i32);
            if cur_end > 0 && (cur_end as u32) > unsafe { (*wm).file_size } {
                unsafe { (*wm).file_size = cur_end as u32 };
            }
        }
        grab_next_buffer(wm, flags == MMIO_READ);
        let wbuf = unsafe { (*wm).info.pchBuffer as usize };
        ext.pchNext = ext.pchBuffer;
        ext.pchEndRead = ext.pchBuffer.wrapping_add((unsafe { (*wm).info.pchEndRead as usize }).wrapping_sub(wbuf));
        ext.pchEndWrite = ext.pchBuffer.wrapping_add((unsafe { (*wm).info.pchEndWrite as usize }).wrapping_sub(wbuf));
        ext.lDiskOffset = unsafe { (*wm).info.lDiskOffset };
        ext.lBufOffset = unsafe { (*wm).info.lBufOffset };
        unsafe { ptr::write_unaligned(info, ext) };
    } else {
        grab_next_buffer(wm, flags == MMIO_READ);
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmioStringToFOURCCA(sz: *const u8, flags: u32) -> u32 {
    if sz.is_null() {
        return u32::from_le_bytes(*b"    ");
    }
    let mut raw = [0u8; 4];
    let mut i = 0usize;
    while i < 4 {
        let ch = unsafe { ptr::read_volatile(sz.add(i)) };
        if ch == 0 {
            break;
        }
        raw[i] = ch;
        i += 1;
    }
    string_to_fourcc_bytes_fixed(raw, i, (flags & MMIO_TOUPPER) != 0)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmioStringToFOURCCW(sz: *const u16, flags: u32) -> u32 {
    if sz.is_null() {
        return u32::from_le_bytes(*b"    ");
    }
    let len = unsafe { wcstr_len_max(sz, 4) };
    let mut raw = [0u8; 4];
    let n = unsafe {
        WideCharToMultiByte(
            CP_ACP,
            0,
            sz,
            len as i32,
            raw.as_mut_ptr(),
            4,
            ptr::null(),
            ptr::null_mut(),
        )
    };
    let take = if n > 0 { (n as usize).min(4) } else { 0 };
    string_to_fourcc_bytes_fixed(raw, take, (flags & MMIO_TOUPPER) != 0)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mmioInstallIOProcA(fcc: u32, proc_fn: usize, flags: u32) -> usize {
    install_io_proc(fcc, proc_fn, flags, false)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mmioInstallIOProcW(fcc: u32, proc_fn: usize, flags: u32) -> usize {
    install_io_proc(fcc, proc_fn, flags, true)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mmioInstallIOProc16(_fcc: u32, _proc_fn: usize, _flags: u32) -> usize {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mmioSendMessage(
    hmmio: *mut c_void,
    msg: u32,
    lparam1: isize,
    lparam2: isize,
) -> isize {
    if msg < MMIOM_USER {
        return MMSYSERR_INVALPARAM as isize;
    }
    let wm = get_mmio(hmmio);
    if wm.is_null() {
        return MMSYSERR_INVALHANDLE as isize;
    }
    let node = unsafe { (*wm).io_proc };
    send_io_msg(node, unsafe { &mut (*wm).info }, msg, lparam1, lparam2)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmioDescend(
    hmmio: *mut c_void,
    lpck: *mut MMCKINFO,
    parent: *const MMCKINFO,
    flags: u32,
) -> u32 {
    if lpck.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    let mut old_pos_i = mmioSeek(hmmio, 0, SEEK_CUR);
    if old_pos_i < 0 {
        return MMIOERR_CHUNKNOTFOUND;
    }
    let mut old_pos = old_pos_i as u32;
    let saved_pos = old_pos_i;

    let parent_bounds = if !parent.is_null() {
        let p = unsafe { ptr::read_unaligned(parent) };
        if !chunk_in_parent(old_pos, p.dwDataOffset, p.cksize) {
            return MMIOERR_CHUNKNOTFOUND;
        }
        Some((p.dwDataOffset, p.cksize))
    } else {
        None
    };

    let req = unsafe { ptr::read_unaligned(lpck) };
    let mut srch_ckid = 0u32;
    let mut srch_type = 0u32;
    if (flags & MMIO_FINDCHUNK) != 0 {
        srch_ckid = req.ckid;
    }
    if (flags & MMIO_FINDLIST) != 0 {
        srch_ckid = FOURCC_LIST;
        srch_type = req.fccType;
    }
    if (flags & MMIO_FINDRIFF) != 0 {
        srch_ckid = FOURCC_RIFF;
        srch_type = req.fccType;
    }

    let mut hdr = [0u8; 12];
    loop {
        let Some(data_off) = descend_step_allowed(old_pos, parent_bounds) else {
            let _ = mmioSeek(hmmio, saved_pos, SEEK_SET);
            return MMIOERR_CHUNKNOTFOUND;
        };
        unsafe { zero_bytes(hdr.as_mut_ptr(), 12) };
        let got = unsafe { mmioRead(hmmio, hdr.as_mut_ptr(), 12) };
        if got < 8 {
            let _ = mmioSeek(hmmio, saved_pos, SEEK_SET);
            return MMIOERR_CHUNKNOTFOUND;
        }
        let ckid = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let cksize = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let fcc_type = if got >= 12 {
            u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]])
        } else {
            0
        };

        let id_ok = srch_ckid == 0 || srch_ckid == ckid;
        let type_ok = srch_type == 0 || (got >= 12 && srch_type == fcc_type);
        if id_ok && type_ok {
            let is_container = ckid == FOURCC_RIFF || ckid == FOURCC_LIST;
            let seek_to = if is_container {
                data_off.saturating_add(4)
            } else {
                data_off
            };
            let _ = mmioSeek(hmmio, seek_to as i32, SEEK_SET);
            unsafe {
                ptr::write_unaligned(
                    lpck,
                    MMCKINFO {
                        ckid,
                        cksize,
                        fccType: if is_container { fcc_type } else { 0 },
                        dwDataOffset: data_off,
                        dwFlags: 0,
                    },
                );
            }
            return MMSYSERR_NOERROR;
        }

        let Some(next_pos) = next_chunk_offset(data_off, cksize) else {
            let _ = mmioSeek(hmmio, saved_pos, SEEK_SET);
            return MMIOERR_CHUNKNOTFOUND;
        };
        old_pos_i = mmioSeek(hmmio, next_pos as i32, SEEK_SET);
        if old_pos_i < 0 {
            let _ = mmioSeek(hmmio, saved_pos, SEEK_SET);
            return MMIOERR_CHUNKNOTFOUND;
        }
        old_pos = next_pos;
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmioAscend(
    hmmio: *mut c_void,
    lpck: *mut MMCKINFO,
    _flags: u32,
) -> u32 {
    if lpck.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    let mut ck = unsafe { ptr::read_unaligned(lpck) };
    if (ck.dwFlags & MMIO_DIRTY) != 0 {
        let cur = mmioSeek(hmmio, 0, SEEK_CUR);
        if cur >= 0 {
            let new_size = (cur as u32).wrapping_sub(ck.dwDataOffset);
            if new_size != ck.cksize {
                ck.cksize = new_size;
                if (new_size & 1) != 0 {
                    let zero = [0u8; 1];
                    let _ = unsafe { mmioWrite(hmmio, zero.as_ptr(), 1) };
                }
                if ck.dwDataOffset >= 4
                    && mmioSeek(hmmio, (ck.dwDataOffset - 4) as i32, SEEK_SET) >= 0
                {
                    let sz_bytes = new_size.to_le_bytes();
                    let _ = unsafe { mmioWrite(hmmio, sz_bytes.as_ptr(), 4) };
                }
            } else if (ck.cksize & 1) != 0 && (cur as u32) == ck.dwDataOffset.wrapping_add(ck.cksize) {
                let zero = [0u8; 1];
                let _ = unsafe { mmioWrite(hmmio, zero.as_ptr(), 1) };
            }
        }
        ck.dwFlags = 0;
        unsafe { ptr::write_unaligned(lpck, ck) };
    }
    if let Some(next_off) = next_chunk_offset(ck.dwDataOffset, ck.cksize) {
        let _ = mmioSeek(hmmio, next_off as i32, SEEK_SET);
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmioCreateChunk(
    hmmio: *mut c_void,
    lpck: *mut MMCKINFO,
    flags: u32,
) -> u32 {
    if lpck.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    let cur = mmioSeek(hmmio, 0, SEEK_CUR);
    if cur < 0 {
        return MMIOERR_CANNOTWRITE;
    }
    let mut ck = unsafe { ptr::read_unaligned(lpck) };
    if flags == MMIO_CREATELIST {
        ck.ckid = FOURCC_LIST;
    } else if flags == MMIO_CREATERIFF {
        ck.ckid = FOURCC_RIFF;
    }
    ck.dwDataOffset = (cur as u32).wrapping_add(8);
    ck.dwFlags = MMIO_DIRTY;

    let write_len = if ck.ckid == FOURCC_RIFF || ck.ckid == FOURCC_LIST {
        12
    } else {
        8
    };
    let mut buf = [0u8; 12];
    let id_b = ck.ckid.to_le_bytes();
    let sz_b = ck.cksize.to_le_bytes();
    let ft_b = ck.fccType.to_le_bytes();
    buf[0] = id_b[0];
    buf[1] = id_b[1];
    buf[2] = id_b[2];
    buf[3] = id_b[3];
    buf[4] = sz_b[0];
    buf[5] = sz_b[1];
    buf[6] = sz_b[2];
    buf[7] = sz_b[3];
    buf[8] = ft_b[0];
    buf[9] = ft_b[1];
    buf[10] = ft_b[2];
    buf[11] = ft_b[3];

    let wrote = unsafe { mmioWrite(hmmio, buf.as_ptr(), write_len) };
    if wrote != write_len {
        let _ = mmioSeek(hmmio, cur, SEEK_SET);
        return MMIOERR_CANNOTWRITE;
    }
    unsafe { ptr::write_unaligned(lpck, ck) };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmioRenameA(
    old_name: *const u8,
    new_name: *const u8,
    info: *const MMIOINFO,
    _flags: u32,
) -> u32 {
    let mut tmp_node = IoProcNode {
        next: ptr::null_mut(),
        fourcc: 0,
        proc_fn: mmio_dos_ioproc,
        is_unicode: false,
        builtin: false,
        count: 1,
    };
    let node = if info.is_null() {
        MMIO_LOCK.lock();
        let state = unsafe { &mut *MMIO_STATE.get() };
        ensure_default_procs_locked(state);
        MMIO_LOCK.unlock();
        DEFAULT_DOS.get()
    } else {
        let ri = unsafe { ptr::read_unaligned(info) };
        if ri.pIOProc != 0 {
            tmp_node.fourcc = ri.fccIOProc;
            tmp_node.proc_fn = unsafe { core::mem::transmute(ri.pIOProc) };
            &mut tmp_node as *mut IoProcNode
        } else if ri.fccIOProc != 0 {
            MMIO_LOCK.lock();
            let state = unsafe { &mut *MMIO_STATE.get() };
            let n = find_proc_locked(state, ri.fccIOProc);
            MMIO_LOCK.unlock();
            if n.is_null() {
                return MMSYSERR_ERROR;
            }
            n
        } else {
            let ext_fcc = unsafe { parse_ext_a(old_name) };
            MMIO_LOCK.lock();
            let state = unsafe { &mut *MMIO_STATE.get() };
            ensure_default_procs_locked(state);
            let n = if ext_fcc != 0 {
                find_proc_locked(state, ext_fcc)
            } else {
                ptr::null_mut()
            };
            MMIO_LOCK.unlock();
            if n.is_null() { DEFAULT_DOS.get() } else { n }
        }
    };
    send_io_msg(node, info as *mut MMIOINFO, MMIOM_RENAME, old_name as isize, new_name as isize) as u32
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmioRenameW(
    old_name: *const u16,
    new_name: *const u16,
    info: *const MMIOINFO,
    flags: u32,
) -> u32 {
    let old_a = unsafe { wide_to_acp_alloc(old_name, 0) };
    let new_a = unsafe { wide_to_acp_alloc(new_name, 0) };
    if (!old_name.is_null() && old_a.is_null()) || (!new_name.is_null() && new_a.is_null()) {
        unsafe {
            heap_free(old_a);
            heap_free(new_a);
        }
        return MMSYSERR_NOMEM;
    }
    let ret = unsafe { mmioRenameA(old_a, new_a, info, flags) };
    unsafe {
        heap_free(old_a);
        heap_free(new_a);
    }
    ret
}
