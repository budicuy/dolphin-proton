use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::protocol::{
    AddMappingCommittedRangeRequest, CreateMappingReply, CreateMappingRequest,
    FILE_NON_DIRECTORY_FILE, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_SYNCHRONOUS_IO_NONALERT, FILE_WRITE_DATA, GENERIC_READ, GENERIC_WRITE,
    GetImageMapAddressReply, GetImageMapAddressRequest, GetImageViewInfoReply,
    GetImageViewInfoRequest, GetMappingCommittedRangeReply, GetMappingCommittedRangeRequest,
    GetMappingFilenameReply, GetMappingFilenameRequest, GetMappingInfoReply,
    GetMappingInfoRequest, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386,
    IsSameMappingRequest, MapBuiltinViewRequest, MapImageViewRequest, MapViewRequest,
    OBJ_CASE_INSENSITIVE, OBJ_INHERIT, ObjLocator, OpenMappingReply, OpenMappingRequest, RawReply,
    RawRequest, SEC_COMMIT, SEC_FILE, SEC_IMAGE, SEC_LARGE_PAGES, SEC_NOCACHE, SEC_RESERVE,
    SEC_WRITECOMBINE, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_IMAGE_MACHINE_TYPE_MISMATCH,
    STATUS_IMAGE_NOT_AT_BASE, STATUS_INVALID_ADDRESS, STATUS_INVALID_HANDLE,
    STATUS_INVALID_IMAGE_FORMAT, STATUS_INVALID_IMAGE_NOT_MZ, STATUS_INVALID_PARAMETER,
    STATUS_NOT_SAME_DEVICE, STATUS_OBJECT_NAME_EXISTS, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_TYPE_MISMATCH, STATUS_SECTION_TOO_BIG, STATUS_SUCCESS, UnmapViewRequest, decode_req, encode_reply,
    errno_to_ntstatus, parse_object_attributes,
};
use crate::registry::ascii_to_utf16;
use crate::standalone::completion::CompletionEngine;
use crate::standalone::fd::{
    FD_TYPE_FILE, FILE_MAPPING_ACCESS, FILE_MAPPING_IMAGE, FILE_MAPPING_WRITE, FdCore, FdId,
    FdOwner,
};
use crate::standalone::namespace::Namespace;
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};
use crate::standalone::process::{
    PeImageInfo, Process, ProcessTable, Slab, StartupState, err_reply, get_process_from_handle,
    resolve_handle,
};
use crate::standalone::select::{SelectEngine, WaitWakeup};
use crate::standalone::sync::{NamedSlot, SyncEngine, prepare_named_slot, resolve_root_dir};
use crate::standalone::thread::ThreadTable;

pub type MappingId = usize;
type RangesId = usize;
type SharedMapId = usize;

// `SECTION_*` access rights (`include/winnt.h`)
pub const SECTION_QUERY: u32 = 0x0001;
pub const SECTION_MAP_WRITE: u32 = 0x0002;
pub const SECTION_MAP_READ: u32 = 0x0004;
pub const SECTION_MAP_EXECUTE: u32 = 0x0008;
pub const SECTION_EXTEND_SIZE: u32 = 0x0010;
pub const SECTION_ALL_ACCESS: u32 = 0x000F_001F;

// `IMAGE_*` PE constants (`include/winnt.h`)
const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D;
const IMAGE_OS2_SIGNATURE: u16 = 0x454E;
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010B;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;

const IMAGE_FILE_MACHINE_ARM: u16 = 0x01C0;
const IMAGE_FILE_MACHINE_THUMB: u16 = 0x01C2;
const IMAGE_FILE_MACHINE_ARMNT: u16 = 0x01C4;
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

const IMAGE_FILE_RELOCS_STRIPPED: u16 = 0x0001;
const IMAGE_FILE_DLL: u16 = 0x2000;
const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;

const IMAGE_DIRECTORY_ENTRY_EXPORT: usize = 0;
const IMAGE_DIRECTORY_ENTRY_BASERELOC: usize = 5;
const IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG: usize = 10;
const IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR: usize = 14;

const IMAGE_SCN_MEM_SHARED: u32 = 0x1000_0000;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

const COMIMAGE_FLAGS_ILONLY: u32 = 0x0000_0001;
const COMIMAGE_FLAGS_32BITREQUIRED: u32 = 0x0000_0002;
const COMIMAGE_FLAGS_32BITPREFERRED: u32 = 0x0002_0000;
const COR_VERSION_MAJOR_V2: u16 = 2;
const COR_VERSION_MINOR: u16 = 5;

const PE_DOS_HEADER_SIZE: usize = 64;
const PE_MZ_READ_SIZE: usize = PE_DOS_HEADER_SIZE + 32;
const PE_NT_FIXED_SIZE: usize = 24;
const PE_OPT32_MIN_SIZE: usize = 96;
const PE_OPT64_MIN_SIZE: usize = 112;
const PE_OPT64_MAX_SIZE: usize = 240;
const PE_NT_READ_SIZE: usize = PE_NT_FIXED_SIZE + PE_OPT64_MAX_SIZE;
const PE_SECTION_HEADER_SIZE: usize = 40;
const PE_EXPORT_DIR_SIZE: usize = 40;
const PE_COR20_HEADER_SIZE: usize = 72;
const PE_LOAD_CONFIG_READ_SIZE: usize = 208;
const PE_LOAD_CONFIG32_CHPE_OFF: usize = 0x7C;
const PE_LOAD_CONFIG64_CHPE_OFF: usize = 0xC8;

const PE_FLAG_CONTAINS_CODE: u8 = 0x01;
const PE_FLAG_WINE_BUILTIN: u8 = 0x02;
const PE_FLAG_WINE_FAKEDLL: u8 = 0x04;
const PE_FLAG_IS_HYBRID: u8 = 0x08;

const BUILTIN_SIGNATURE: &[u8] = b"Wine builtin DLL\0";
const FAKEDLL_SIGNATURE: &[u8] = b"Wine placeholder DLL\0";

// `IMAGE_FLAGS_*` (`include/wine/server_protocol.h`)
pub const IMAGE_FLAGS_COM_PLUS_NATIVE_READY: u8 = 0x01;
pub const IMAGE_FLAGS_COM_PLUS_IL_ONLY: u8 = 0x02;
pub const IMAGE_FLAGS_IMAGE_DYNAMICALLY_RELOCATED: u8 = 0x04;
pub const IMAGE_FLAGS_IMAGE_MAPPED_FLAT: u8 = 0x08;
pub const IMAGE_FLAGS_COM_PLUS_PREFER_32BIT: u8 = 0x20;

// Additional NTSTATUS codes (`include/ntstatus.h`)
pub const STATUS_NOT_MAPPED_VIEW: u32 = 0xC000_0019;
pub const STATUS_INVALID_FILE_FOR_SECTION: u32 = 0xC000_0020;
pub const STATUS_FILE_INVALID: u32 = 0xC000_0098;
pub const STATUS_INVALID_IMAGE_NE_FORMAT: u32 = 0xC000_011B;
pub const STATUS_MAPPED_FILE_SIZE_ZERO: u32 = 0xC000_011E;
pub const STATUS_INVALID_IMAGE_PROTECT: u32 = 0xC000_0130;
pub const STATUS_INVALID_IMAGE_WIN_16: u32 = 0xC000_0131;
pub const STATUS_INVALID_IMAGE_WIN_64: u32 = 0xC000_035A;

// `KUSER_SHARED_DATA` field offsets (`include/ddk/wdm.h`)
pub const KUSER_SHARED_DATA_SIZE: usize = 0x0AA0;
pub const USD_TICK_COUNT_LOW_DEP_OFF: usize = 0x000;
pub const USD_TICK_COUNT_MULT_OFF: usize = 0x004;
pub const USD_INTERRUPT_TIME_OFF: usize = 0x008;
pub const USD_SYSTEM_TIME_OFF: usize = 0x014;
pub const USD_TIME_ZONE_BIAS_OFF: usize = 0x020;
pub const USD_LARGE_PAGE_MIN_OFF: usize = 0x244;
pub const USD_NT_BUILD_NUMBER_OFF: usize = 0x260;
pub const USD_NT_PRODUCT_TYPE_OFF: usize = 0x264;
pub const USD_PRODUCT_TYPE_VALID_OFF: usize = 0x268;
pub const USD_NT_MAJOR_VERSION_OFF: usize = 0x26C;
pub const USD_NT_MINOR_VERSION_OFF: usize = 0x270;
pub const USD_NX_SUPPORT_POLICY_OFF: usize = 0x2D5;
pub const USD_SYSTEM_CALL_OFF: usize = 0x308;
pub const USD_TICK_COUNT_OFF: usize = 0x320;
pub const USD_ACTIVE_GROUP_COUNT_OFF: usize = 0x3C4;

// `session_shm_t` / `shared_object_t` geometry (`include/wine/server_protocol.h`, `include/ntuser.h`)
pub const FIRST_USER_HANDLE: usize = 0x0020;
pub const LAST_USER_HANDLE: usize = 0xFFEF;
pub const MAX_USER_HANDLES: usize = (LAST_USER_HANDLE - FIRST_USER_HANDLE + 1) >> 1;
pub const USER_ENTRY_SIZE: usize = 32;
pub const SESSION_SHM_SIZE: usize = MAX_USER_HANDLES * USER_ENTRY_SIZE;
pub const OBJECT_SHM_SIZE: usize = 544;
pub const SHARED_OBJECT_HEADER_SIZE: usize = 16;

const PAGE_MASK: u64 = 0x0FFF;
const GRANULARITY_MASK: u64 = 0xFFFF;
const SECTOR_ALIGN_MASK: u64 = 0x01FF;
const TICKS_PER_SEC: i64 = 10_000_000;
const MFD_EXEC_FLAG: libc::c_uint = 0x0010;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const HANDLE_FLAG_INHERIT: u32 = crate::protocol::HANDLE_FLAG_INHERIT;
const SHARED_COPY_CHUNK_SIZE: usize = 64 * 1024;
const MAX_SHARED_MAPPING_SIZE: u64 = 256 * 1024 * 1024;
const PE_IMAGE_INFO_SIZE: usize = core::mem::size_of::<PeImageInfo>();
const _: () = assert!(PE_IMAGE_INFO_SIZE == 96);

#[inline]
fn round_size_checked(size: u64, mask: u64) -> Option<u64> {
    size.checked_add(mask).map(|v| v & !mask)
}

#[inline]
fn host_page_mask() -> u64 {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 {
        (ps as u64).saturating_sub(1)
    } else {
        PAGE_MASK
    }
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_i32_le(bytes: &[u8], off: usize) -> Option<i32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let slice = bytes.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn decode_utf16_bytes(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&b| u16::from_ne_bytes(b))
        .collect()
}

fn encode_utf16_bytes(s: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for &ch in s {
        out.extend_from_slice(&ch.to_ne_bytes());
    }
    out
}

fn alloc_handle_in_process(
    procs: &mut ProcessTable,
    store: &mut ObjectStore,
    pid: u32,
    obj: ObjectId,
    access: u32,
    attributes: u32,
) -> Result<u32, u32> {
    let flags = if (attributes & OBJ_INHERIT) != 0 {
        HANDLE_FLAG_INHERIT
    } else {
        0
    };
    let proc = procs.get_mut(pid).ok_or(STATUS_INVALID_HANDLE)?;
    let handle = proc.handles.alloc(obj, access, flags)?;
    store.grab_for_handle(obj);
    Ok(handle)
}

fn fstat_fd(raw_fd: RawFd) -> Result<libc::stat, u32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(raw_fd, &mut st) } == -1 {
        let err = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return Err(errno_to_ntstatus(err));
    }
    Ok(st)
}

fn dup_owned_fd(raw_fd: RawFd) -> io::Result<OwnedFd> {
    let dup = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

fn pread_some(fd: RawFd, buf: &mut [u8], offset: u64) -> isize {
    if offset > i64::MAX as u64 {
        return -1;
    }
    loop {
        let ret = unsafe {
            libc::pread(
                fd,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                offset as libc::off_t,
            )
        };
        if ret < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return ret;
    }
}

fn pread_full(fd: RawFd, buf: &mut [u8], offset: u64) -> Result<(), u32> {
    let mut done = 0usize;
    while done < buf.len() {
        let off = offset
            .checked_add(done as u64)
            .ok_or(STATUS_INVALID_FILE_FOR_SECTION)?;
        let ret = pread_some(fd, &mut buf[done..], off);
        if ret <= 0 {
            return Err(STATUS_INVALID_FILE_FOR_SECTION);
        }
        done += ret as usize;
    }
    Ok(())
}

fn pwrite_full(fd: RawFd, buf: &[u8], offset: u64) -> Result<(), u32> {
    let mut done = 0usize;
    while done < buf.len() {
        let off = offset
            .checked_add(done as u64)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        if off > i64::MAX as u64 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let ret = unsafe {
            libc::pwrite(
                fd,
                buf[done..].as_ptr().cast::<libc::c_void>(),
                buf.len() - done,
                off as libc::off_t,
            )
        };
        if ret < 0 {
            let err = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if err == libc::EINTR {
                continue;
            }
            return Err(errno_to_ntstatus(err));
        }
        if ret == 0 {
            return Err(errno_to_ntstatus(libc::EIO));
        }
        done += ret as usize;
    }
    Ok(())
}

fn grow_file_raw(unix_fd: RawFd, new_size: u64) -> Result<(), u32> {
    if new_size > i64::MAX as u64 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if new_size > 0 {
        let zero = [0u8; 1];
        pwrite_full(unix_fd, &zero, new_size - 1)?;
    }
    if unsafe { libc::ftruncate(unix_fd, new_size as libc::off_t) } == -1 {
        let err = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return Err(errno_to_ntstatus(err));
    }
    Ok(())
}

fn create_temp_file_in_dir(server_dir: &Path, size: u64) -> Result<OwnedFd, u32> {
    let cname = c"wine-mapping";
    let mut raw = unsafe { libc::memfd_create(cname.as_ptr(), libc::MFD_CLOEXEC | MFD_EXEC_FLAG) };
    if raw < 0 {
        let err = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::ENOSYS);
        if err == libc::EINVAL {
            raw = unsafe { libc::memfd_create(cname.as_ptr(), libc::MFD_CLOEXEC) };
        }
    }
    if raw >= 0 {
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        grow_file_raw(owned.as_raw_fd(), size)?;
        return Ok(owned);
    }

    // Fallback to an unlinked temp file in `server_dir` (or OS temp dir if empty).
    let base_dir = if server_dir.as_os_str().is_empty() {
        std::env::temp_dir()
    } else {
        server_dir.to_path_buf()
    };
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut val = (nanos >> 16) ^ nanos ^ (std::process::id() as u64);
    for _ in 0..0x8000 {
        val = val.wrapping_add(7777);
        let path = base_dir.join(format!("tmpmap-{:08x}", val as u32));
        let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd >= 0 {
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            unsafe {
                libc::unlink(cpath.as_ptr());
            }
            grow_file_raw(owned.as_raw_fd(), size)?;
            return Ok(owned);
        }
        let err = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if err != libc::EEXIST {
            return Err(errno_to_ntstatus(err));
        }
    }
    Err(errno_to_ntstatus(libc::EEXIST))
}

#[derive(Debug, Copy, Clone)]
struct SectionHeader {
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    characteristics: u32,
}

fn section_sizes(sec: &SectionHeader, align_mask: u64) -> Option<(u64, u64, u64)> {
    let raw_map = if sec.virtual_size == 0 {
        sec.size_of_raw_data as u64
    } else {
        sec.virtual_size as u64
    };
    let map_size = round_size_checked(raw_map, align_mask)?;
    let ptr_raw = sec.pointer_to_raw_data as u64;
    let file_start = ptr_raw & !SECTOR_ALIGN_MASK;
    let raw_aligned = (sec.size_of_raw_data as u64).checked_add(ptr_raw & SECTOR_ALIGN_MASK)?;
    let mut file_size = round_size_checked(raw_aligned, SECTOR_ALIGN_MASK)?;
    if file_size > map_size {
        file_size = map_size;
    }
    Some((map_size, file_start, file_size))
}

fn load_data_dir(
    out: &mut [u8],
    va: u32,
    size: u32,
    align_mask: u64,
    unix_fd: RawFd,
    sections: &[SectionHeader],
) -> Option<usize> {
    if va == 0 || size == 0 {
        return None;
    }
    let va64 = va as u64;
    let size64 = size as u64;
    for sec in sections {
        let sec_va = sec.virtual_address as u64;
        if va64 < sec_va {
            continue;
        }
        let rel = va64 - sec_va;
        if sec.virtual_size != 0 && rel >= sec.virtual_size as u64 {
            continue;
        }
        let (map_size, file_start, file_size) = section_sizes(sec, align_mask)?;
        if size64 >= map_size || rel >= map_size - size64 {
            continue;
        }
        let to_read = size64.min(out.len() as u64).min(file_size) as usize;
        if to_read == 0 {
            return None;
        }
        let file_off = file_start.checked_add(rel)?;
        let ret = pread_some(unix_fd, &mut out[..to_read], file_off);
        if ret <= 0 {
            return None;
        }
        return Some(ret as usize);
    }
    None
}

fn load_export_name(
    va: u32,
    size: u32,
    align_mask: u64,
    unix_fd: RawFd,
    sections: &[SectionHeader],
) -> Vec<u8> {
    let mut exp = [0u8; PE_EXPORT_DIR_SIZE];
    if load_data_dir(&mut exp, va, size, align_mask, unix_fd, sections) != Some(PE_EXPORT_DIR_SIZE) {
        return Vec::new();
    }
    let Some(name_va) = read_u32_le(&exp, 12) else {
        return Vec::new();
    };
    let Some(dir_end) = va.checked_add(size) else {
        return Vec::new();
    };
    if name_va == 0 || name_va <= va || name_va >= dir_end {
        return Vec::new();
    }
    let rem = dir_end - name_va;
    let mut buf = [0u8; 1024];
    let Some(n) = load_data_dir(&mut buf, name_va, rem, align_mask, unix_fd, sections) else {
        return Vec::new();
    };
    let Some(nul) = buf[..n].iter().position(|&b| b == 0) else {
        return Vec::new();
    };
    buf[..nul].to_vec()
}

fn load_clr_flags(
    va: u32,
    size: u32,
    align_mask: u64,
    unix_fd: RawFd,
    sections: &[SectionHeader],
) -> Option<u32> {
    let mut hdr = [0u8; PE_COR20_HEADER_SIZE];
    let n = load_data_dir(&mut hdr, va, size, align_mask, unix_fd, sections)?;
    if n < hdr.len() {
        hdr[n..].fill(0);
    }
    let major = read_u16_le(&hdr, 4)?;
    let minor = read_u16_le(&hdr, 6)?;
    if major > COR_VERSION_MAJOR_V2 || (major == COR_VERSION_MAJOR_V2 && minor >= COR_VERSION_MINOR)
    {
        read_u32_le(&hdr, 16)
    } else {
        None
    }
}

fn load_cfg_is_hybrid(
    is_64: bool,
    va: u32,
    size: u32,
    align_mask: u64,
    unix_fd: RawFd,
    sections: &[SectionHeader],
) -> bool {
    let mut buf = [0u8; PE_LOAD_CONFIG_READ_SIZE];
    let Some(n) = load_data_dir(&mut buf, va, size, align_mask, unix_fd, sections) else {
        return false;
    };
    if n < 4 {
        return false;
    }
    let cfg_size = read_u32_le(&buf, 0).unwrap_or(0) as usize;
    let valid = n.min(cfg_size);
    if valid < buf.len() {
        buf[valid..].fill(0);
    }
    if is_64 {
        read_u64_le(&buf, PE_LOAD_CONFIG64_CHPE_OFF).unwrap_or(0) != 0
    } else {
        read_u32_le(&buf, PE_LOAD_CONFIG32_CHPE_OFF).unwrap_or(0) != 0
    }
}

#[inline]
fn is_machine_32bit(machine: u16) -> bool {
    matches!(
        machine,
        IMAGE_FILE_MACHINE_I386
            | IMAGE_FILE_MACHINE_ARM
            | IMAGE_FILE_MACHINE_THUMB
            | IMAGE_FILE_MACHINE_ARMNT
    )
}

#[inline]
fn is_machine_64bit(machine: u16) -> bool {
    matches!(machine, IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64)
}

#[inline]
fn is_machine_supported(machine: u16, native_machine: u16) -> bool {
    match native_machine {
        IMAGE_FILE_MACHINE_AMD64 => {
            matches!(machine, IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_I386)
        }
        IMAGE_FILE_MACHINE_ARM64 => matches!(
            machine,
            IMAGE_FILE_MACHINE_ARM64
                | IMAGE_FILE_MACHINE_ARMNT
                | IMAGE_FILE_MACHINE_ARM
                | IMAGE_FILE_MACHINE_THUMB
        ),
        _ => machine == native_machine,
    }
}

fn read_data_dir_entry(
    nt: &[u8],
    dd_base: usize,
    opt_limit: usize,
    num_dirs: u32,
    idx: usize,
) -> (u32, u32) {
    if idx as u32 >= num_dirs {
        return (0, 0);
    }
    let Some(off) = idx.checked_mul(8).and_then(|d| dd_base.checked_add(d)) else {
        return (0, 0);
    };
    let Some(end) = off.checked_add(8) else {
        return (0, 0);
    };
    if end > opt_limit {
        return (0, 0);
    }
    (
        read_u32_le(nt, off).unwrap_or(0),
        read_u32_le(nt, off + 4).unwrap_or(0),
    )
}

struct ParsedPe {
    info: PeImageInfo,
    exp_name: Vec<u8>,
    sections: Vec<SectionHeader>,
    align_mask: u64,
    has_shared_sections: bool,
}

fn parse_pe_full(unix_fd: RawFd, native_machine: u16) -> Result<ParsedPe, u32> {
    let st = fstat_fd(unix_fd)?;
    if st.st_size <= 0 {
        return Err(STATUS_INVALID_FILE_FOR_SECTION);
    }
    let file_size = st.st_size as u64;

    let mut mz = [0u8; PE_MZ_READ_SIZE];
    let mz_ret = pread_some(unix_fd, &mut mz, 0);
    if mz_ret < PE_DOS_HEADER_SIZE as isize {
        return Err(STATUS_INVALID_IMAGE_NOT_MZ);
    }
    let mz_len = mz_ret as usize;
    if read_u16_le(&mz, 0) != Some(IMAGE_DOS_SIGNATURE) {
        return Err(STATUS_INVALID_IMAGE_NOT_MZ);
    }
    let e_lfanew = read_i32_le(&mz, 60).ok_or(STATUS_INVALID_IMAGE_FORMAT)?;
    if e_lfanew < 0 {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    let pos = e_lfanew as u64;
    if pos >= file_size || pos.checked_add(PE_NT_FIXED_SIZE as u64).is_none() {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }

    let mut nt = [0u8; PE_NT_READ_SIZE];
    let nt_ret = pread_some(unix_fd, &mut nt, pos);
    if nt_ret < PE_NT_FIXED_SIZE as isize {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    let nt_len = nt_ret as usize;
    if read_u32_le(&nt, 0) != Some(IMAGE_NT_SIGNATURE) {
        if read_u16_le(&nt, 0) == Some(IMAGE_OS2_SIGNATURE) {
            if nt_len >= 0x37 {
                return match nt[0x36] {
                    2 => Err(STATUS_INVALID_IMAGE_WIN_16),
                    5 => Err(STATUS_INVALID_IMAGE_PROTECT),
                    _ => Err(STATUS_INVALID_IMAGE_NE_FORMAT),
                };
            }
            return Err(STATUS_INVALID_IMAGE_NE_FORMAT);
        }
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }

    let machine = read_u16_le(&nt, 4).ok_or(STATUS_INVALID_IMAGE_FORMAT)?;
    let num_sections = read_u16_le(&nt, 6).ok_or(STATUS_INVALID_IMAGE_FORMAT)?;
    let dbg_offset = read_u32_le(&nt, 12).ok_or(STATUS_INVALID_IMAGE_FORMAT)?;
    let dbg_size = read_u32_le(&nt, 16).ok_or(STATUS_INVALID_IMAGE_FORMAT)?;
    let opt_hdr_size = read_u16_le(&nt, 20).ok_or(STATUS_INVALID_IMAGE_FORMAT)? as usize;
    let image_charact = read_u16_le(&nt, 22).ok_or(STATUS_INVALID_IMAGE_FORMAT)?;

    if nt_len < PE_NT_FIXED_SIZE + 2 || opt_hdr_size < 2 {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    let magic = read_u16_le(&nt, PE_NT_FIXED_SIZE).ok_or(STATUS_INVALID_IMAGE_FORMAT)?;
    let opt_limit = PE_NT_FIXED_SIZE
        .checked_add(opt_hdr_size)
        .ok_or(STATUS_INVALID_IMAGE_FORMAT)?
        .min(nt_len);

    let mut info = PeImageInfo::default();
    let (is_64, clr_va, clr_size, exp_va, exp_size, cfg_va, cfg_size, has_relocs, mut contains_code);

    match magic {
        IMAGE_NT_OPTIONAL_HDR32_MAGIC => {
            if opt_hdr_size < PE_OPT32_MIN_SIZE || nt_len < PE_NT_FIXED_SIZE + PE_OPT32_MIN_SIZE {
                return Err(STATUS_INVALID_IMAGE_FORMAT);
            }
            if !is_machine_32bit(machine) || !is_machine_supported(machine, native_machine) {
                return Err(STATUS_INVALID_IMAGE_FORMAT);
            }
            let opt = PE_NT_FIXED_SIZE;
            let size_of_code = read_u32_le(&nt, opt + 4).unwrap_or(0);
            info.entry_point = read_u32_le(&nt, opt + 16).unwrap_or(0);
            info.base = read_u32_le(&nt, opt + 28).unwrap_or(0) as u64;
            info.alignment = read_u32_le(&nt, opt + 32).unwrap_or(0);
            info.osversion_major = read_u16_le(&nt, opt + 40).unwrap_or(0);
            info.osversion_minor = read_u16_le(&nt, opt + 42).unwrap_or(0);
            info.subsystem_major = read_u16_le(&nt, opt + 48).unwrap_or(0);
            info.subsystem_minor = read_u16_le(&nt, opt + 50).unwrap_or(0);
            info.map_size = read_u32_le(&nt, opt + 56).unwrap_or(0);
            info.header_size = read_u32_le(&nt, opt + 60).unwrap_or(0);
            info.checksum = read_u32_le(&nt, opt + 64).unwrap_or(0);
            info.subsystem = read_u16_le(&nt, opt + 68).unwrap_or(0) as u32;
            info.dll_charact = read_u16_le(&nt, opt + 70).unwrap_or(0);
            info.stack_size = read_u32_le(&nt, opt + 72).unwrap_or(0) as u64;
            info.stack_commit = read_u32_le(&nt, opt + 76).unwrap_or(0) as u64;
            let num_dirs = read_u32_le(&nt, opt + 92).unwrap_or(0);

            if machine != IMAGE_FILE_MACHINE_I386
                && (((info.alignment as u64) & PAGE_MASK) != 0
                    || (info.dll_charact & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) == 0
                    || (info.dll_charact & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) == 0)
            {
                return Err(STATUS_INVALID_IMAGE_FORMAT);
            }

            let dd_base = opt + PE_OPT32_MIN_SIZE;
            (exp_va, exp_size) =
                read_data_dir_entry(&nt, dd_base, opt_limit, num_dirs, IMAGE_DIRECTORY_ENTRY_EXPORT);
            let (reloc_va, reloc_size) = read_data_dir_entry(
                &nt,
                dd_base,
                opt_limit,
                num_dirs,
                IMAGE_DIRECTORY_ENTRY_BASERELOC,
            );
            (cfg_va, cfg_size) = read_data_dir_entry(
                &nt,
                dd_base,
                opt_limit,
                num_dirs,
                IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG,
            );
            (clr_va, clr_size) = read_data_dir_entry(
                &nt,
                dd_base,
                opt_limit,
                num_dirs,
                IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR,
            );
            contains_code = size_of_code != 0
                || info.entry_point != 0
                || ((info.alignment as u64) & PAGE_MASK) != 0;
            has_relocs = reloc_va != 0
                && reloc_size != 0
                && (image_charact & IMAGE_FILE_RELOCS_STRIPPED) == 0;
            is_64 = false;
        }
        IMAGE_NT_OPTIONAL_HDR64_MAGIC => {
            if opt_hdr_size < PE_OPT64_MIN_SIZE || nt_len < PE_NT_FIXED_SIZE + PE_OPT64_MIN_SIZE {
                return Err(STATUS_INVALID_IMAGE_FORMAT);
            }
            if !is_machine_64bit(native_machine) {
                return Err(STATUS_INVALID_IMAGE_WIN_64);
            }
            if !is_machine_64bit(machine) || !is_machine_supported(machine, native_machine) {
                return Err(STATUS_INVALID_IMAGE_FORMAT);
            }
            let opt = PE_NT_FIXED_SIZE;
            let size_of_code = read_u32_le(&nt, opt + 4).unwrap_or(0);
            info.entry_point = read_u32_le(&nt, opt + 16).unwrap_or(0);
            info.base = read_u64_le(&nt, opt + 24).unwrap_or(0);
            info.alignment = read_u32_le(&nt, opt + 32).unwrap_or(0);
            info.osversion_major = read_u16_le(&nt, opt + 40).unwrap_or(0);
            info.osversion_minor = read_u16_le(&nt, opt + 42).unwrap_or(0);
            info.subsystem_major = read_u16_le(&nt, opt + 48).unwrap_or(0);
            info.subsystem_minor = read_u16_le(&nt, opt + 50).unwrap_or(0);
            info.map_size = read_u32_le(&nt, opt + 56).unwrap_or(0);
            info.header_size = read_u32_le(&nt, opt + 60).unwrap_or(0);
            info.checksum = read_u32_le(&nt, opt + 64).unwrap_or(0);
            info.subsystem = read_u16_le(&nt, opt + 68).unwrap_or(0) as u32;
            info.dll_charact = read_u16_le(&nt, opt + 70).unwrap_or(0);
            info.stack_size = read_u64_le(&nt, opt + 72).unwrap_or(0);
            info.stack_commit = read_u64_le(&nt, opt + 80).unwrap_or(0);
            let num_dirs = read_u32_le(&nt, opt + 108).unwrap_or(0);

            if machine != IMAGE_FILE_MACHINE_AMD64
                && (((info.alignment as u64) & PAGE_MASK) != 0
                    || (info.dll_charact & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) == 0
                    || (info.dll_charact & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) == 0)
            {
                return Err(STATUS_INVALID_IMAGE_FORMAT);
            }

            let dd_base = opt + PE_OPT64_MIN_SIZE;
            (exp_va, exp_size) =
                read_data_dir_entry(&nt, dd_base, opt_limit, num_dirs, IMAGE_DIRECTORY_ENTRY_EXPORT);
            let (reloc_va, reloc_size) = read_data_dir_entry(
                &nt,
                dd_base,
                opt_limit,
                num_dirs,
                IMAGE_DIRECTORY_ENTRY_BASERELOC,
            );
            (cfg_va, cfg_size) = read_data_dir_entry(
                &nt,
                dd_base,
                opt_limit,
                num_dirs,
                IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG,
            );
            (clr_va, clr_size) = read_data_dir_entry(
                &nt,
                dd_base,
                opt_limit,
                num_dirs,
                IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR,
            );
            contains_code = size_of_code != 0
                || info.entry_point != 0
                || ((info.alignment as u64) & PAGE_MASK) != 0;
            has_relocs = reloc_va != 0
                && reloc_size != 0
                && (image_charact & IMAGE_FILE_RELOCS_STRIPPED) == 0;
            is_64 = true;
        }
        _ => return Err(STATUS_INVALID_IMAGE_FORMAT),
    }

    let wine_builtin =
        mz_len == PE_MZ_READ_SIZE && mz[PE_DOS_HEADER_SIZE..PE_DOS_HEADER_SIZE + BUILTIN_SIGNATURE.len()] == *BUILTIN_SIGNATURE;
    let wine_fakedll =
        mz_len == PE_MZ_READ_SIZE && mz[PE_DOS_HEADER_SIZE..PE_DOS_HEADER_SIZE + FAKEDLL_SIGNATURE.len()] == *FAKEDLL_SIGNATURE;

    info.image_charact = image_charact;
    info.machine = machine;
    info.dbg_offset = dbg_offset;
    info.dbg_size = dbg_size;
    info.file_size = file_size.min(u32::MAX as u64) as u32;
    info.loader_flags = u32::from(clr_va != 0 && clr_size != 0);

    if ((info.alignment as u64) & PAGE_MASK) != 0 {
        info.image_flags |= IMAGE_FLAGS_IMAGE_MAPPED_FLAT;
    } else if (info.dll_charact & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0
        && (has_relocs || contains_code)
        && !(clr_va != 0 && clr_size != 0)
    {
        info.image_flags |= IMAGE_FLAGS_IMAGE_DYNAMICALLY_RELOCATED;
    }

    let align_mask = (info.alignment.saturating_sub(1) as u64).max(PAGE_MASK);
    let rounded_map = round_size_checked(info.map_size as u64, align_mask)
        .filter(|&v| v <= u32::MAX as u64)
        .ok_or(STATUS_INVALID_IMAGE_FORMAT)?;
    info.map_size = rounded_map as u32;

    let sec_pos = pos
        .checked_add(PE_NT_FIXED_SIZE as u64)
        .and_then(|v| v.checked_add(opt_hdr_size as u64))
        .ok_or(STATUS_INVALID_IMAGE_FORMAT)?;
    let sec_bytes = (num_sections as u64)
        .checked_mul(PE_SECTION_HEADER_SIZE as u64)
        .ok_or(STATUS_INVALID_IMAGE_FORMAT)?;
    let sec_end = sec_pos
        .checked_add(sec_bytes)
        .ok_or(STATUS_INVALID_IMAGE_FORMAT)?;
    if sec_end > info.map_size as u64 || sec_end > file_size {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    if sec_end > info.header_size as u64 {
        info.header_size = sec_end.min(u32::MAX as u64) as u32;
    }

    let mut sec_buf = vec![0u8; sec_bytes as usize];
    if !sec_buf.is_empty() {
        pread_full(unix_fd, &mut sec_buf, sec_pos)?;
    }

    let mut sections = Vec::with_capacity(num_sections as usize);
    let mut header_map_size = info.map_size;
    let mut has_shared_sections = false;
    for i in 0..num_sections as usize {
        let base = i * PE_SECTION_HEADER_SIZE;
        let sec = SectionHeader {
            virtual_size: read_u32_le(&sec_buf, base + 8).unwrap_or(0),
            virtual_address: read_u32_le(&sec_buf, base + 12).unwrap_or(0),
            size_of_raw_data: read_u32_le(&sec_buf, base + 16).unwrap_or(0),
            pointer_to_raw_data: read_u32_le(&sec_buf, base + 20).unwrap_or(0),
            characteristics: read_u32_le(&sec_buf, base + 36).unwrap_or(0),
        };
        header_map_size = header_map_size.min(sec.virtual_address);
        if (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 {
            contains_code = true;
        }
        if (sec.characteristics & IMAGE_SCN_MEM_SHARED) != 0
            && (sec.characteristics & IMAGE_SCN_MEM_WRITE) != 0
        {
            has_shared_sections = true;
        }
        sections.push(sec);
    }
    info.header_map_size = header_map_size;

    let exp_name = if wine_builtin || wine_fakedll {
        load_export_name(exp_va, exp_size, align_mask, unix_fd, &sections)
    } else {
        Vec::new()
    };

    if let Some(clr_flags) = load_clr_flags(clr_va, clr_size, align_mask, unix_fd, &sections)
        && (clr_flags & COMIMAGE_FLAGS_ILONLY) != 0
    {
        info.image_flags |= IMAGE_FLAGS_COM_PLUS_IL_ONLY;
        if !is_64 {
            if (clr_flags & COMIMAGE_FLAGS_32BITREQUIRED) == 0 {
                info.image_flags |= IMAGE_FLAGS_COM_PLUS_NATIVE_READY;
            }
            if (clr_flags & COMIMAGE_FLAGS_32BITPREFERRED) != 0 {
                info.image_flags |= IMAGE_FLAGS_COM_PLUS_PREFER_32BIT;
            }
        }
    }

    let is_hybrid = load_cfg_is_hybrid(is_64, cfg_va, cfg_size, align_mask, unix_fd, &sections);
    let mut flags_bits = 0u8;
    if contains_code {
        flags_bits |= PE_FLAG_CONTAINS_CODE;
    }
    if wine_builtin {
        flags_bits |= PE_FLAG_WINE_BUILTIN;
    }
    if wine_fakedll {
        flags_bits |= PE_FLAG_WINE_FAKEDLL;
    }
    if is_hybrid {
        flags_bits |= PE_FLAG_IS_HYBRID;
    }
    info.flags_bits = flags_bits;

    Ok(ParsedPe {
        info,
        exp_name,
        sections,
        align_mask,
        has_shared_sections,
    })
}

/// Zero-panic, bounds-checked PE32/PE32+ image parser matching Wine C `server/mapping.c`.
/// Returns `(PeImageInfo, export_dll_name, has_shared_sections)` or an `NTSTATUS` error.
pub fn parse_pe_image_info(unix_fd: RawFd) -> Result<(PeImageInfo, Vec<u8>, bool), u32> {
    let parsed = parse_pe_full(unix_fd, IMAGE_FILE_MACHINE_AMD64)?;
    Ok((parsed.info, parsed.exp_name, parsed.has_shared_sections))
}

#[derive(Debug, Clone)]
pub struct MemoryView {
    pub base: u64,
    pub size: u64,
    pub start: u64,
    pub flags: u32,
    pub fd: Option<FdId>,
    pub committed: Option<usize>,
    pub shared: Option<usize>,
    pub image: PeImageInfo,
    pub builtin_name: Vec<u16>,
}

struct RangesEntry {
    refs: u32,
    ranges: Vec<(u64, u64)>,
}

struct SharedMapEntry {
    refs: u32,
    fd: FdId,
    file_obj: ObjectId,
    file_fd: FdId,
}

struct MappingEntry {
    size: u64,
    flags: u32,
    fd: FdId,
    image: PeImageInfo,
    committed: Option<RangesId>,
    shared: Option<SharedMapId>,
    exp_name: Vec<u8>,
}

struct AddrRange {
    free: Vec<(u64, u64)>,
}

impl AddrRange {
    fn new() -> Self {
        Self { free: Vec::new() }
    }

    fn free_range(&mut self, mut base: u64, mut size: u64) {
        if size == 0 {
            return;
        }
        let Some(mut end) = base.checked_add(size) else {
            return;
        };
        let mut insert_at = self.free.len();
        let mut i = 0;
        while i < self.free.len() {
            let (fb, fsz) = self.free[i];
            let fe = fb.saturating_add(fsz);
            if fe < base {
                i += 1;
                continue;
            }
            if fb > end {
                insert_at = i;
                break;
            }
            // Overlapping or adjacent: coalesce and remove existing entry.
            base = base.min(fb);
            end = end.max(fe);
            size = end - base;
            self.free.remove(i);
            insert_at = i;
        }
        self.free.insert(insert_at, (base, size));
    }

    fn alloc(&mut self, size: u64) -> Option<u64> {
        for (fb, fsz) in &mut self.free {
            if *fsz >= size {
                *fsz -= size;
                return Some(*fb + *fsz);
            }
        }
        None
    }
}

pub struct MappingEngine {
    server_dir: PathBuf,
    host_page_mask: u64,
    mappings: Slab<MappingEntry>,
    ranges: Slab<RangesEntry>,
    shared_maps: Slab<SharedMapEntry>,
    fd_refs: HashMap<FdId, u32>,
    inode_map_addrs: HashMap<(u64, u64), (u64, u64)>,
    ranges32: AddrRange,
    ranges64: AddrRange,
}

impl MappingEngine {
    pub fn new(server_dir: PathBuf) -> Self {
        let host_page_mask = host_page_mask();
        let mut ranges32 = AddrRange::new();
        ranges32.free_range(0x6000_0000, 0x1C00_0000);
        let mut ranges64 = AddrRange::new();
        Self::free_available_high_map_addr(&mut ranges64, host_page_mask, 0x6000_0000_0000, 0x1000_0000_0000);
        Self {
            server_dir,
            host_page_mask,
            mappings: Slab::default(),
            ranges: Slab::default(),
            shared_maps: Slab::default(),
            fd_refs: HashMap::new(),
            inode_map_addrs: HashMap::new(),
            ranges32,
            ranges64,
        }
    }

    pub fn set_server_dir(&mut self, dir: PathBuf) {
        self.server_dir = dir;
    }

    fn free_available_high_map_addr(
        ranges64: &mut AddrRange,
        host_page_mask: u64,
        mut base: u64,
        mut size: u64,
    ) {
        let page_size = (host_page_mask + 1) as usize;
        #[cfg(target_os = "linux")]
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;

        while (base >> 32) != 0 {
            let ret = unsafe { libc::mmap(base as *mut libc::c_void, page_size, libc::PROT_NONE, flags, -1, 0) };
            let errno = if ret == libc::MAP_FAILED {
                io::Error::last_os_error().raw_os_error().unwrap_or(0)
            } else {
                unsafe {
                    libc::munmap(ret, page_size);
                }
                0
            };
            if (ret != libc::MAP_FAILED && (ret as u64) >= base) || errno == libc::EEXIST {
                ranges64.free_range(base, size);
                return;
            }
            base >>= 1;
            size >>= 1;
        }
    }

    pub fn get_mapping_fd(&self, map_id: MappingId) -> Option<FdId> {
        self.mappings.get(map_id).map(|m| m.fd)
    }

    pub fn set_mapping_size(&mut self, map_id: MappingId, size: u64) {
        if let Some(m) = self.mappings.get_mut(map_id) {
            m.size = size;
        }
    }

    pub fn mapping_size(&self, map_id: MappingId) -> Option<u64> {
        self.mappings.get(map_id).map(|m| m.size)
    }

    fn register_internal_mapping(&mut self, fd_id: FdId, size: u64, flags: u32) -> MappingId {
        self.fd_refs.insert(fd_id, 1);
        self.mappings.insert(MappingEntry {
            size,
            flags,
            fd: fd_id,
            image: PeImageInfo::default(),
            committed: None,
            shared: None,
            exp_name: Vec::new(),
        })
    }

    fn grab_fd(&mut self, fd_id: FdId) {
        *self.fd_refs.entry(fd_id).or_insert(0) += 1;
    }

    #[allow(clippy::too_many_arguments)]
    fn release_fd(
        &mut self,
        fd_id: FdId,
        fd_core: &mut FdCore,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) -> Vec<WaitWakeup> {
        let should_close = match self.fd_refs.get_mut(&fd_id) {
            Some(refs) => {
                *refs = refs.saturating_sub(1);
                if *refs == 0 {
                    self.fd_refs.remove(&fd_id);
                    true
                } else {
                    false
                }
            }
            None => true,
        };
        if !should_close {
            return Vec::new();
        }
        if !self.fd_refs.keys().any(|&other| fd_core.is_same_inode(other, fd_id))
            && let Some(raw_fd) = fd_core.get_unix_fd(fd_id)
            && let Ok(st) = fstat_fd(raw_fd)
        {
            self.release_inode_map_addr((st.st_dev, st.st_ino));
        }
        fd_core.close_fd(fd_id, None, store, sync, select, completions)
    }

    fn release_inode_map_addr(&mut self, key: (u64, u64)) {
        if let Some((base, size)) = self.inode_map_addrs.remove(&key) {
            if (base >> 32) != 0 {
                self.ranges64.free_range(base, size);
            } else {
                self.ranges32.free_range(base, size);
            }
        }
    }

    fn grab_ranges(&mut self, id: RangesId) {
        if let Some(r) = self.ranges.get_mut(id) {
            r.refs = r.refs.saturating_add(1);
        }
    }

    fn release_ranges(&mut self, id: RangesId) {
        let remove = if let Some(r) = self.ranges.get_mut(id) {
            r.refs = r.refs.saturating_sub(1);
            r.refs == 0
        } else {
            false
        };
        if remove {
            let _ = self.ranges.remove(id);
        }
    }

    fn grab_shared(&mut self, id: SharedMapId) {
        if let Some(s) = self.shared_maps.get_mut(id) {
            s.refs = s.refs.saturating_add(1);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn release_shared(
        &mut self,
        id: SharedMapId,
        fd_core: &mut FdCore,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) -> Vec<WaitWakeup> {
        let remove = if let Some(s) = self.shared_maps.get_mut(id) {
            s.refs = s.refs.saturating_sub(1);
            s.refs == 0
        } else {
            false
        };
        if !remove {
            return Vec::new();
        }
        let Some(shared) = self.shared_maps.remove(id) else {
            return Vec::new();
        };
        let mut wakeups = self.release_fd(shared.fd, fd_core, store, sync, select, completions);
        if let Some(removed) = store.release(shared.file_obj)
            && let ObjectKind::File(sfd) = removed.kind
        {
            wakeups.extend(fd_core.close_fd(sfd, None, store, sync, select, completions));
        } else {
            let _ = shared.file_fd;
        }
        wakeups
    }

    fn find_shared_for_fd(&mut self, fd_core: &FdCore, fd_id: FdId) -> Option<SharedMapId> {
        for (idx, slot) in self.shared_maps.slots.iter_mut().enumerate() {
            if let Some(s) = slot
                && fd_core.is_same_inode(s.fd, fd_id)
            {
                s.refs = s.refs.saturating_add(1);
                return Some(idx);
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn build_shared_mapping(
        &mut self,
        fd_core: &mut FdCore,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        mapping_fd: FdId,
        unix_fd: RawFd,
        sections: &[SectionHeader],
        align_mask: u64,
    ) -> Result<Option<SharedMapId>, u32> {
        let mut total_size = 0u64;
        let pe_file_size = fstat_fd(unix_fd)?.st_size.max(0) as u64;
        for sec in sections {
            if (sec.characteristics & IMAGE_SCN_MEM_SHARED) != 0
                && (sec.characteristics & IMAGE_SCN_MEM_WRITE) != 0
            {
                let (map_size, file_start, file_size) =
                    section_sizes(sec, align_mask).ok_or(STATUS_INVALID_FILE_FOR_SECTION)?;
                total_size = total_size
                    .checked_add(map_size)
                    .ok_or(STATUS_INVALID_FILE_FOR_SECTION)?;
                if total_size > MAX_SHARED_MAPPING_SIZE {
                    return Err(STATUS_INVALID_FILE_FOR_SECTION);
                }
                if sec.pointer_to_raw_data != 0 && file_size > 0 {
                    if file_start > pe_file_size {
                        return Err(STATUS_INVALID_FILE_FOR_SECTION);
                    }
                    let avail = pe_file_size - file_start;
                    if file_size > avail && file_size - avail >= 0x200 {
                        return Err(STATUS_INVALID_FILE_FOR_SECTION);
                    }
                }
            }
        }
        if total_size == 0 {
            return Ok(None);
        }
        if let Some(existing) = self.find_shared_for_fd(fd_core, mapping_fd) {
            return Ok(Some(existing));
        }

        let shared_owned = create_temp_file_in_dir(&self.server_dir, total_size)?;
        let shared_raw = shared_owned.as_raw_fd();
        let mut buffer = vec![0u8; SHARED_COPY_CHUNK_SIZE];
        let mut shared_pos = 0u64;
        for sec in sections {
            if (sec.characteristics & IMAGE_SCN_MEM_SHARED) == 0
                || (sec.characteristics & IMAGE_SCN_MEM_WRITE) == 0
            {
                continue;
            }
            let (map_size, mut read_pos, file_size) =
                section_sizes(sec, align_mask).ok_or(STATUS_INVALID_FILE_FOR_SECTION)?;
            let mut write_pos = shared_pos;
            shared_pos = shared_pos
                .checked_add(map_size)
                .ok_or(STATUS_INVALID_FILE_FOR_SECTION)?;
            if sec.pointer_to_raw_data == 0 || file_size == 0 {
                continue;
            }
            let mut remaining = file_size;
            while remaining > 0 {
                let chunk = (remaining as usize).min(SHARED_COPY_CHUNK_SIZE);
                let mut done = 0usize;
                let mut hit_eof = false;
                while done < chunk {
                    let res = pread_some(unix_fd, &mut buffer[done..chunk], read_pos);
                    if res == 0 && (remaining - done as u64) < 0x200 {
                        // Partial sector at EOF is not an error (`mapping.c:752`).
                        hit_eof = true;
                        break;
                    }
                    if res <= 0 {
                        return Err(STATUS_INVALID_FILE_FOR_SECTION);
                    }
                    done += res as usize;
                    read_pos += res as u64;
                }
                if done > 0 {
                    pwrite_full(shared_raw, &buffer[..done], write_pos)?;
                    write_pos += done as u64;
                }
                if hit_eof {
                    break;
                }
                remaining -= chunk as u64;
            }
        }

        let shared_fd_id = fd_core.create_anonymous_fd(
            shared_owned,
            FdOwner::RegularFile,
            FILE_SYNCHRONOUS_IO_NONALERT,
            true,
            sync,
        );
        fd_core.set_fd_type(shared_fd_id, FD_TYPE_FILE);
        let file_obj = store.insert(
            ObjectKind::File(shared_fd_id),
            ObjectTypeId::File,
            false,
            Vec::new(),
        );
        self.grab_fd(mapping_fd);
        let id = self.shared_maps.insert(SharedMapEntry {
            refs: 1,
            fd: mapping_fd,
            file_obj,
            file_fd: shared_fd_id,
        });
        Ok(Some(id))
    }

    fn assign_map_address(&mut self, fd_core: &FdCore, map_id: MappingId) -> u64 {
        let Some(m) = self.mappings.get(map_id) else {
            return 0;
        };
        if (m.image.image_charact & IMAGE_FILE_DLL) == 0 {
            return 0;
        }
        let Some(raw_fd) = fd_core.get_unix_fd(m.fd) else {
            return 0;
        };
        let Ok(st) = fstat_fd(raw_fd) else {
            return 0;
        };
        let key = (st.st_dev, st.st_ino);
        if let Some(&(addr, _)) = self.inode_map_addrs.get(&key) {
            if let Some(mm) = self.mappings.get_mut(map_id) {
                mm.image.map_addr = addr;
            }
            return addr;
        }
        let Some(size) = round_size_checked(m.size, GRANULARITY_MASK)
            .and_then(|s| s.checked_add(GRANULARITY_MASK + 1))
        else {
            return 0;
        };
        let allocated = if (m.image.base >> 32) != 0 {
            self.ranges64.alloc(size)
        } else {
            self.ranges32.alloc(size)
        };
        let Some(addr) = allocated else {
            return 0;
        };
        self.inode_map_addrs.insert(key, (addr, size));
        if let Some(mm) = self.mappings.get_mut(map_id) {
            mm.image.map_addr = addr;
        }
        addr
    }

    fn get_mapping_from_handle(
        &self,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
        current_tid: u32,
        handle: u32,
        required_access: u32,
    ) -> Result<(MappingId, ObjectId), u32> {
        let (obj, access) = resolve_handle(procs, threads, current_tid, handle)?;
        let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::Mapping(map_id) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if required_access != 0 && (access & required_access) != required_access {
            return Err(STATUS_ACCESS_DENIED);
        }
        if self.mappings.get(map_id).is_none() {
            return Err(STATUS_INVALID_HANDLE);
        }
        Ok((map_id, obj))
    }

    fn get_file_fd_from_handle(
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
        current_tid: u32,
        handle: u32,
        required_access: u32,
    ) -> Result<FdId, u32> {
        let (obj, access) = resolve_handle(procs, threads, current_tid, handle)?;
        let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::File(fd_id) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if required_access != 0 && (access & required_access) != required_access {
            return Err(STATUS_ACCESS_DENIED);
        }
        Ok(fd_id)
    }

    fn is_valid_view_addr(&self, proc: &Process, base: u64, size: u64) -> bool {
        if size == 0 || (base & self.host_page_mask) != 0 {
            return false;
        }
        let Some(end) = base.checked_add(size) else {
            return false;
        };
        for v in &proc.views {
            let v_end = v.base.saturating_add(v.size);
            if !(v.base >= end || v_end <= base) {
                return false;
            }
        }
        true
    }

    fn get_view_nt_name(view: &MemoryView, fd_core: &FdCore) -> Option<Vec<u16>> {
        if !view.builtin_name.is_empty() {
            return Some(view.builtin_name.clone());
        }
        let fd = view.fd?;
        Some(fd_core.get_nt_name(fd).to_vec())
    }

    fn add_process_view(proc: &mut Process, view: MemoryView, fd_core: Option<&FdCore>) -> bool {
        let is_image = (view.flags & SEC_IMAGE) != 0;
        if !is_image {
            proc.views.push(view);
            return false;
        }
        if proc.startup_state == StartupState::InProgress
            && (view.image.image_charact & IMAGE_FILE_DLL) == 0
        {
            if let Some(name) = if !view.builtin_name.is_empty() {
                Some(view.builtin_name.clone())
            } else {
                view.fd
                    .and_then(|fd| fd_core.map(|fc| fc.get_nt_name(fd).to_vec()))
            } {
                proc.image = name;
            }
            proc.image_info = view.image;
            proc.exe_file = view.fd;
            proc.views.insert(0, view);
            return true;
        }
        proc.views.push(view);
        false
    }

    fn find_mapped_view_idx(proc: &Process, base: u64) -> Result<usize, u32> {
        proc.views
            .iter()
            .position(|v| v.base == base)
            .ok_or(STATUS_NOT_MAPPED_VIEW)
    }

    fn find_mapped_addr(proc: &Process, addr: u64) -> Result<&MemoryView, u32> {
        proc.views
            .iter()
            .find(|v| v.base <= addr && addr < v.base.saturating_add(v.size))
            .ok_or(STATUS_NOT_MAPPED_VIEW)
    }

    fn normalize_mapping_flags(file_handle: u32, flags: u32) -> Result<u32, u32> {
        match flags & (SEC_IMAGE | SEC_RESERVE | SEC_COMMIT | SEC_FILE) {
            SEC_IMAGE => {
                if (flags & (SEC_WRITECOMBINE | SEC_LARGE_PAGES)) != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if file_handle != 0 {
                    Ok(SEC_FILE | SEC_IMAGE)
                } else {
                    Err(STATUS_INVALID_FILE_FOR_SECTION)
                }
            }
            SEC_COMMIT => {
                if file_handle == 0 {
                    Ok(flags)
                } else {
                    if (flags & SEC_LARGE_PAGES) != 0 {
                        return Err(STATUS_INVALID_PARAMETER);
                    }
                    Ok(SEC_FILE | (flags & (SEC_NOCACHE | SEC_WRITECOMBINE)))
                }
            }
            SEC_RESERVE => {
                if (flags & SEC_LARGE_PAGES) != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if file_handle != 0 {
                    Ok(SEC_FILE | (flags & (SEC_NOCACHE | SEC_WRITECOMBINE)))
                } else {
                    Ok(flags)
                }
            }
            _ => Err(STATUS_INVALID_PARAMETER),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn destroy_mapping(
        &mut self,
        map_id: MappingId,
        fd_core: &mut FdCore,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) -> Vec<WaitWakeup> {
        let Some(entry) = self.mappings.remove(map_id) else {
            return Vec::new();
        };
        let mut wakeups = self.release_fd(entry.fd, fd_core, store, sync, select, completions);
        if let Some(r_id) = entry.committed {
            self.release_ranges(r_id);
        }
        if let Some(s_id) = entry.shared {
            wakeups.extend(self.release_shared(s_id, fd_core, store, sync, select, completions));
        }
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    pub fn free_process_views(
        &mut self,
        pid: u32,
        procs: &mut ProcessTable,
        fd_core: &mut FdCore,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) -> Vec<WaitWakeup> {
        let views = match procs.get_mut(pid) {
            Some(proc) => proc.free_mapped_views(),
            None => return Vec::new(),
        };
        let mut wakeups = Vec::new();
        for view in views {
            if let Some(fd_id) = view.fd {
                wakeups.extend(self.release_fd(fd_id, fd_core, store, sync, select, completions));
            }
            if let Some(r_id) = view.committed {
                self.release_ranges(r_id);
            }
            if let Some(s_id) = view.shared {
                wakeups.extend(self.release_shared(s_id, fd_core, store, sync, select, completions));
            }
        }
        wakeups
    }

    // -----------------------------------------------------------------------
    // 13 Wine C `server/mapping.c` handlers
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn create_mapping(
        &mut self,
        fd_core: &mut FdCore,
        store: &mut ObjectStore,
        ns: &Namespace,
        sync: &mut SyncEngine,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: CreateMappingRequest = decode_req(raw);
        let (oa, sd, name_bytes, _) = match parse_object_attributes(&raw.data) {
            Ok(v) => v,
            Err(e) => return err_reply(e),
        };
        let name_u16 = decode_utf16_bytes(name_bytes);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let slot = {
            let Some(proc) = procs.get(pid) else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            match prepare_named_slot(
                store,
                ns,
                &proc.handles,
                oa.rootdir,
                oa.attributes,
                &name_u16,
                ObjectTypeId::Section,
            ) {
                Ok(s) => s,
                Err(e) => return err_reply(e),
            }
        };
        if let NamedSlot::Existing(existing_obj) = slot {
            let mapped_access = ObjectTypeId::Section.map_access(req.access);
            return match alloc_handle_in_process(
                procs,
                store,
                pid,
                existing_obj,
                mapped_access,
                oa.attributes,
            ) {
                Ok(handle) => {
                    let mut rep = encode_reply(
                        &CreateMappingReply {
                            handle,
                            ..Default::default()
                        },
                        Vec::new(),
                    );
                    rep.set_error(STATUS_OBJECT_NAME_EXISTS);
                    rep
                }
                Err(e) => err_reply(e),
            };
        }

        let norm_flags = match Self::normalize_mapping_flags(req.file_handle, req.flags) {
            Ok(f) => f,
            Err(e) => return err_reply(e),
        };

        let mut size = req.size;
        let mut image = PeImageInfo::default();
        let mut committed = None;
        let mut shared = None;
        let mut exp_name = Vec::new();
        let mapping_fd: FdId;
        let native_machine = procs.native_machine;

        if req.file_handle != 0 {
            let orig_fd = match Self::get_file_fd_from_handle(
                store,
                procs,
                threads,
                current_tid,
                req.file_handle,
                req.file_access,
            ) {
                Ok(fd) => fd,
                Err(e) => return err_reply(e),
            };
            let sharing = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
            let mut mapping_access = FILE_MAPPING_ACCESS;
            if (req.flags & SEC_IMAGE) != 0 {
                mapping_access |= FILE_MAPPING_IMAGE;
            } else if (req.file_access & FILE_WRITE_DATA) != 0 {
                mapping_access |= FILE_MAPPING_WRITE;
            }
            mapping_fd = match fd_core.dup_fd_object(
                orig_fd,
                mapping_access,
                sharing,
                FILE_SYNCHRONOUS_IO_NONALERT,
                sync,
            ) {
                Ok(id) => id,
                Err(e) => return err_reply(e),
            };
            fd_core.set_fd_type(mapping_fd, FD_TYPE_FILE);
            self.fd_refs.insert(mapping_fd, 1);

            let cleanup_dup = |this: &mut Self, fc: &mut FdCore, st: &mut ObjectStore, sy: &mut SyncEngine| {
                let mut sel = SelectEngine::new();
                let mut comp = CompletionEngine::new();
                let _ = this.release_fd(mapping_fd, fc, st, sy, &mut sel, &mut comp);
            };

            let Some(unix_fd) = fd_core.get_unix_fd(mapping_fd) else {
                cleanup_dup(self, fd_core, store, sync);
                return err_reply(STATUS_INVALID_FILE_FOR_SECTION);
            };
            let st = match fstat_fd(unix_fd) {
                Ok(s) => s,
                Err(e) => {
                    cleanup_dup(self, fd_core, store, sync);
                    return err_reply(e);
                }
            };
            let st_size = st.st_size.max(0) as u64;

            if (req.flags & SEC_IMAGE) != 0 {
                let parsed = match parse_pe_full(unix_fd, native_machine) {
                    Ok(p) => p,
                    Err(e) => {
                        cleanup_dup(self, fd_core, store, sync);
                        return err_reply(e);
                    }
                };
                if size == 0 {
                    size = parsed.info.map_size as u64;
                } else if size > parsed.info.map_size as u64 {
                    cleanup_dup(self, fd_core, store, sync);
                    return err_reply(STATUS_SECTION_TOO_BIG);
                }
                image = parsed.info;
                if let Some(&(addr, _)) = self.inode_map_addrs.get(&(st.st_dev, st.st_ino)) {
                    image.map_addr = addr;
                }
                exp_name = parsed.exp_name;
                if parsed.has_shared_sections {
                    match self.build_shared_mapping(
                        fd_core,
                        store,
                        sync,
                        mapping_fd,
                        unix_fd,
                        &parsed.sections,
                        parsed.align_mask,
                    ) {
                        Ok(s) => shared = s,
                        Err(e) => {
                            cleanup_dup(self, fd_core, store, sync);
                            return err_reply(e);
                        }
                    }
                }
            } else if size == 0 {
                if st_size == 0 {
                    cleanup_dup(self, fd_core, store, sync);
                    return err_reply(STATUS_MAPPED_FILE_SIZE_ZERO);
                }
                size = st_size;
            } else if st_size < size {
                if (req.file_access & FILE_WRITE_DATA) == 0 || (size >> 54) != 0 {
                    cleanup_dup(self, fd_core, store, sync);
                    return err_reply(STATUS_SECTION_TOO_BIG);
                }
                if let Err(e) = grow_file_raw(unix_fd, size) {
                    cleanup_dup(self, fd_core, store, sync);
                    return err_reply(e);
                }
            }
        } else {
            if size == 0 {
                return err_reply(STATUS_INVALID_PARAMETER);
            }
            let Some(rounded) = round_size_checked(size, PAGE_MASK) else {
                return err_reply(STATUS_INVALID_PARAMETER);
            };
            size = rounded;
            if (req.flags & SEC_RESERVE) != 0 {
                committed = Some(self.ranges.insert(RangesEntry {
                    refs: 1,
                    ranges: Vec::new(),
                }));
            }
            let owned = match create_temp_file_in_dir(&self.server_dir, size) {
                Ok(fd) => fd,
                Err(e) => {
                    if let Some(r_id) = committed {
                        let _ = self.ranges.remove(r_id);
                    }
                    return err_reply(e);
                }
            };
            mapping_fd = fd_core.create_anonymous_fd(
                owned,
                FdOwner::RegularFile,
                FILE_SYNCHRONOUS_IO_NONALERT,
                true,
                sync,
            );
            fd_core.set_fd_type(mapping_fd, FD_TYPE_FILE);
            self.fd_refs.insert(mapping_fd, 1);
        }

        let map_id = self.mappings.insert(MappingEntry {
            size,
            flags: norm_flags,
            fd: mapping_fd,
            image,
            committed,
            shared,
            exp_name,
        });
        fd_core.set_owner(mapping_fd, FdOwner::Mapping(map_id));

        let permanent = (oa.attributes & crate::protocol::OBJ_PERMANENT) != 0;
        let map_obj = store.insert(
            ObjectKind::Mapping(map_id),
            ObjectTypeId::Section,
            permanent,
            sd.to_vec(),
        );
        if let NamedSlot::New {
            parent_dir,
            leaf,
            case_insensitive,
        } = slot
            && let Err(e) = ns.insert_named(store, parent_dir, leaf, map_obj, case_insensitive)
        {
            let _ = store.make_temporary(map_obj);
            let _ = store.release(map_obj);
            let mut sel = SelectEngine::new();
            let mut comp = CompletionEngine::new();
            let _ = self.destroy_mapping(map_id, fd_core, store, sync, &mut sel, &mut comp);
            return err_reply(e);
        }

        let mapped_access = ObjectTypeId::Section.map_access(req.access);
        let handle = match alloc_handle_in_process(
            procs,
            store,
            pid,
            map_obj,
            mapped_access,
            oa.attributes,
        ) {
            Ok(h) => h,
            Err(e) => {
                let _ = store.make_temporary(map_obj);
                let _ = store.release(map_obj);
                let mut sel = SelectEngine::new();
                let mut comp = CompletionEngine::new();
                let _ = self.destroy_mapping(map_id, fd_core, store, sync, &mut sel, &mut comp);
                return err_reply(e);
            }
        };
        let _ = store.release(map_obj);

        encode_reply(
            &CreateMappingReply {
                handle,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_mapping(
        &mut self,
        store: &mut ObjectStore,
        ns: &Namespace,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: OpenMappingRequest = decode_req(raw);
        let name_u16 = decode_utf16_bytes(&raw.data);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let root_obj = {
            let Some(proc) = procs.get(pid) else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            match resolve_root_dir(&proc.handles, req.rootdir) {
                Ok(r) => r,
                Err(e) => return err_reply(e),
            }
        };
        let resolved = match ns.resolve_path(
            store,
            root_obj,
            &name_u16,
            (req.attributes & OBJ_CASE_INSENSITIVE) != 0,
            false,
        ) {
            Ok(r) => r,
            Err(e) => return err_reply(e),
        };
        if !resolved.remaining.is_empty() {
            return err_reply(STATUS_OBJECT_TYPE_MISMATCH);
        }
        let Some(hdr) = store.get(resolved.object) else {
            return err_reply(STATUS_OBJECT_NAME_NOT_FOUND);
        };
        if !matches!(hdr.kind, ObjectKind::Mapping(_)) {
            return err_reply(STATUS_OBJECT_TYPE_MISMATCH);
        }
        let mapped_access = ObjectTypeId::Section.map_access(req.access);
        match alloc_handle_in_process(
            procs,
            store,
            pid,
            resolved.object,
            mapped_access,
            req.attributes,
        ) {
            Ok(handle) => encode_reply(
                &OpenMappingReply {
                    handle,
                    ..Default::default()
                },
                Vec::new(),
            ),
            Err(e) => err_reply(e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn get_mapping_info(
        &mut self,
        fd_core: &FdCore,
        store: &mut ObjectStore,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: GetMappingInfoRequest = decode_req(raw);
        let (map_id, _) = match self.get_mapping_from_handle(
            store,
            procs,
            threads,
            current_tid,
            req.handle,
            req.access,
        ) {
            Ok(v) => v,
            Err(e) => return err_reply(e),
        };
        let Some(m) = self.mappings.get(map_id) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let mut reply = GetMappingInfoReply {
            size: m.size,
            flags: m.flags,
            ..Default::default()
        };
        let mut vararg = Vec::new();
        if (m.flags & SEC_IMAGE) != 0 {
            let name_bytes = encode_utf16_bytes(fd_core.get_nt_name(m.fd));
            let total = PE_IMAGE_INFO_SIZE + name_bytes.len() + m.exp_name.len();
            reply.total = total as u32;
            let out_size = total.min(raw.reply_max_size() as usize);
            let img_bytes = m.image.to_bytes();
            vararg.extend_from_slice(&img_bytes[..PE_IMAGE_INFO_SIZE.min(out_size)]);
            if out_size >= PE_IMAGE_INFO_SIZE + name_bytes.len() {
                vararg.extend_from_slice(&name_bytes);
                reply.name_len = name_bytes.len() as u32;
            }
            if out_size == total {
                vararg.extend_from_slice(&m.exp_name);
            }
        }
        if (req.access & (SECTION_MAP_READ | SECTION_MAP_WRITE)) != 0
            && let Some(sh_id) = m.shared
            && let Some(shared) = self.shared_maps.get(sh_id)
            && let Some(pid) = threads.get(current_tid).map(|t| t.pid)
        {
            let file_access = ObjectTypeId::File.map_access(GENERIC_READ | GENERIC_WRITE);
            match alloc_handle_in_process(procs, store, pid, shared.file_obj, file_access, 0) {
                Ok(h) => reply.shared_file = h,
                Err(e) => return err_reply(e),
            }
        }
        encode_reply(&reply, vararg)
    }

    pub fn get_image_map_address(
        &mut self,
        fd_core: &FdCore,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: GetImageMapAddressRequest = decode_req(raw);
        let (map_id, _) = match self.get_mapping_from_handle(
            store,
            procs,
            threads,
            current_tid,
            req.handle,
            SECTION_MAP_READ,
        ) {
            Ok(v) => v,
            Err(e) => return err_reply(e),
        };
        let Some(m) = self.mappings.get(map_id) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        if (m.flags & SEC_IMAGE) == 0
            || (m.image.image_flags & IMAGE_FLAGS_IMAGE_DYNAMICALLY_RELOCATED) == 0
        {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        let addr = if m.image.map_addr != 0 {
            m.image.map_addr
        } else {
            self.assign_map_address(fd_core, map_id)
        };
        encode_reply(
            &GetImageMapAddressReply {
                addr,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn map_view(
        &mut self,
        fd_core: &FdCore,
        store: &ObjectStore,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: MapViewRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        {
            let Some(proc) = procs.get(pid) else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            if !self.is_valid_view_addr(proc, req.base, req.size) {
                return err_reply(STATUS_INVALID_PARAMETER);
            }
        }
        let (map_id, _) = match self.get_mapping_from_handle(
            store,
            procs,
            threads,
            current_tid,
            req.mapping,
            req.access,
        ) {
            Ok(v) => v,
            Err(e) => return err_reply(e),
        };
        let (m_size, m_flags, m_fd, m_committed) = {
            let Some(m) = self.mappings.get(map_id) else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            (m.size, m.flags, m.fd, m.committed)
        };
        let Some(rounded_size) = round_size_checked(m_size, PAGE_MASK) else {
            return err_reply(STATUS_INVALID_PARAMETER);
        };
        let Some(req_end) = req.start.checked_add(req.size) else {
            return err_reply(STATUS_INVALID_PARAMETER);
        };
        if (m_flags & SEC_IMAGE) != 0 || req.start >= m_size || req_end > rounded_size {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        let view_fd = if !fd_core.is_removable(m_fd) {
            self.grab_fd(m_fd);
            Some(m_fd)
        } else {
            None
        };
        let view_committed = m_committed;
        let view_flags = m_flags;
        if let Some(r_id) = view_committed {
            self.grab_ranges(r_id);
        }
        let view = MemoryView {
            base: req.base,
            size: req.size,
            start: req.start,
            flags: view_flags,
            fd: view_fd,
            committed: view_committed,
            shared: None,
            image: PeImageInfo::default(),
            builtin_name: Vec::new(),
        };
        if let Some(proc) = procs.get_mut(pid) {
            Self::add_process_view(proc, view, Some(fd_core));
        }
        encode_reply(&crate::protocol::MapViewReply::default(), Vec::new())
    }

    pub fn map_image_view(
        &mut self,
        fd_core: &FdCore,
        store: &ObjectStore,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: MapImageViewRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        {
            let Some(proc) = procs.get(pid) else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            if !self.is_valid_view_addr(proc, req.base, req.size) {
                return err_reply(STATUS_INVALID_PARAMETER);
            }
        }
        let (map_id, _) = match self.get_mapping_from_handle(
            store,
            procs,
            threads,
            current_tid,
            req.mapping,
            SECTION_MAP_READ,
        ) {
            Ok(v) => v,
            Err(e) => return err_reply(e),
        };
        let (flags, m_fd, m_shared, image) = {
            let Some(m) = self.mappings.get(map_id) else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            if (m.flags & SEC_IMAGE) == 0 || req.size > m.image.map_size as u64 {
                return err_reply(STATUS_INVALID_PARAMETER);
            }
            (m.flags, m.fd, m.shared, m.image)
        };
        let view_fd = if !fd_core.is_removable(m_fd) {
            self.grab_fd(m_fd);
            Some(m_fd)
        } else {
            None
        };
        if let Some(s_id) = m_shared {
            self.grab_shared(s_id);
        }
        let view = MemoryView {
            base: req.base,
            size: req.size,
            start: 0,
            flags,
            fd: view_fd,
            committed: None,
            shared: m_shared,
            image,
            builtin_name: Vec::new(),
        };
        let native_machine = procs.native_machine;
        let Some(proc) = procs.get_mut(pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let is_main = Self::add_process_view(proc, view, Some(fd_core));
        if is_main {
            if let Some(t) = threads.get_mut(current_tid) {
                t.entry_point = req.base.wrapping_add(req.entry as u64);
            }
            if (image.image_flags & IMAGE_FLAGS_COM_PLUS_NATIVE_READY) != 0 {
                proc.machine = if is_machine_64bit(native_machine) {
                    IMAGE_FILE_MACHINE_AMD64
                } else {
                    native_machine
                };
            } else {
                proc.machine = req.machine;
            }
        }
        let mut status = STATUS_SUCCESS;
        let expected_base = (if image.map_addr != 0 {
            image.map_addr
        } else {
            image.base
        })
        .wrapping_add(req.offset);
        if req.base != expected_base {
            status = STATUS_IMAGE_NOT_AT_BASE;
        }
        if req.machine != proc.machine
            && (is_machine_64bit(proc.machine) || req.machine != native_machine)
        {
            status = STATUS_IMAGE_MACHINE_TYPE_MISMATCH;
        }
        let mut rep = encode_reply(&crate::protocol::MapImageViewReply::default(), Vec::new());
        if status != STATUS_SUCCESS {
            rep.set_error(status);
        }
        rep
    }

    pub fn map_builtin_view(
        &mut self,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let _req: MapBuiltinViewRequest = decode_req(raw);
        let data = &raw.data;
        if data.len() < PE_IMAGE_INFO_SIZE {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        let namelen = data.len() - PE_IMAGE_INFO_SIZE;
        if (namelen & 1) != 0 {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        // Safety: length checked above, PeImageInfo is repr(C) POD.
        let image: PeImageInfo = unsafe { core::ptr::read_unaligned(data.as_ptr().cast()) };
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let Some(proc) = procs.get_mut(pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        if !self.is_valid_view_addr(proc, image.base, image.map_size as u64) {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        let view = MemoryView {
            base: image.base,
            size: image.map_size as u64,
            start: 0,
            flags: SEC_IMAGE,
            fd: None,
            committed: None,
            shared: None,
            image,
            builtin_name: decode_utf16_bytes(&data[PE_IMAGE_INFO_SIZE..]),
        };
        if Self::add_process_view(proc, view, None) {
            if let Some(t) = threads.get_mut(current_tid) {
                t.entry_point = image.base.wrapping_add(image.entry_point as u64);
            }
            proc.machine = image.machine;
        }
        encode_reply(&crate::protocol::MapBuiltinViewReply::default(), Vec::new())
    }

    pub fn get_image_view_info(
        &self,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: GetImageViewInfoRequest = decode_req(raw);
        let target_pid = match get_process_from_handle(
            procs,
            threads,
            store,
            current_tid,
            req.process,
            PROCESS_QUERY_INFORMATION,
        ) {
            Ok(p) => p,
            Err(e) => return err_reply(e),
        };
        let Some(proc) = procs.get(target_pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let view = match Self::find_mapped_addr(proc, req.addr) {
            Ok(v) => v,
            Err(e) => return err_reply(e),
        };
        let reply = if (view.flags & SEC_IMAGE) != 0 {
            GetImageViewInfoReply {
                base: view.base,
                size: view.size,
                ..Default::default()
            }
        } else {
            GetImageViewInfoReply::default()
        };
        encode_reply(&reply, Vec::new())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unmap_view(
        &mut self,
        fd_core: &mut FdCore,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        current_tid: u32,
        raw: &RawRequest,
    ) -> (RawReply, Vec<WaitWakeup>) {
        let req: UnmapViewRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return (err_reply(STATUS_INVALID_HANDLE), Vec::new());
        };
        let view = {
            let Some(proc) = procs.get_mut(pid) else {
                return (err_reply(STATUS_INVALID_HANDLE), Vec::new());
            };
            let idx = match Self::find_mapped_view_idx(proc, req.base) {
                Ok(i) => i,
                Err(e) => return (err_reply(e), Vec::new()),
            };
            let removed = proc.views.remove(idx);
            if idx == 0
                && (removed.flags & SEC_IMAGE) != 0
                && removed.fd.is_some()
                && proc.exe_file == removed.fd
            {
                proc.exe_file = None;
            }
            removed
        };
        let mut wakeups = Vec::new();
        if let Some(fd_id) = view.fd {
            wakeups.extend(self.release_fd(fd_id, fd_core, store, sync, select, completions));
        }
        if let Some(r_id) = view.committed {
            self.release_ranges(r_id);
        }
        if let Some(s_id) = view.shared {
            wakeups.extend(self.release_shared(s_id, fd_core, store, sync, select, completions));
        }
        (
            encode_reply(&crate::protocol::UnmapViewReply::default(), Vec::new()),
            wakeups,
        )
    }

    pub fn get_mapping_committed_range(
        &self,
        procs: &ProcessTable,
        threads: &ThreadTable,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: GetMappingCommittedRangeRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let Some(proc) = procs.get(pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let idx = match Self::find_mapped_view_idx(proc, req.base) {
            Ok(i) => i,
            Err(e) => return err_reply(e),
        };
        let view = &proc.views[idx];
        if (req.offset & PAGE_MASK) != 0 || req.offset >= view.size {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        let Some(r_id) = view.committed else {
            return encode_reply(
                &GetMappingCommittedRangeReply {
                    size: view.size - req.offset,
                    committed: 1,
                    ..Default::default()
                },
                Vec::new(),
            );
        };
        let Some(pos) = view.start.checked_add(req.offset) else {
            return err_reply(STATUS_INVALID_PARAMETER);
        };
        let Some(view_end) = view.start.checked_add(view.size) else {
            return err_reply(STATUS_INVALID_PARAMETER);
        };
        if let Some(entry) = self.ranges.get(r_id) {
            for &(rs, re) in &entry.ranges {
                if rs > pos {
                    return encode_reply(
                        &GetMappingCommittedRangeReply {
                            size: rs.min(view_end) - pos,
                            committed: 0,
                            ..Default::default()
                        },
                        Vec::new(),
                    );
                }
                if re > pos {
                    return encode_reply(
                        &GetMappingCommittedRangeReply {
                            size: re.min(view_end) - pos,
                            committed: 1,
                            ..Default::default()
                        },
                        Vec::new(),
                    );
                }
            }
        }
        encode_reply(
            &GetMappingCommittedRangeReply {
                size: view.size - req.offset,
                committed: 0,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn add_mapping_committed_range(
        &mut self,
        procs: &ProcessTable,
        threads: &ThreadTable,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: AddMappingCommittedRangeRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let Some(proc) = procs.get(pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let idx = match Self::find_mapped_view_idx(proc, req.base) {
            Ok(i) => i,
            Err(e) => return err_reply(e),
        };
        let view = &proc.views[idx];
        let Some(rel_end) = req.offset.checked_add(req.size) else {
            return err_reply(STATUS_INVALID_PARAMETER);
        };
        if (req.offset & PAGE_MASK) != 0
            || (rel_end & PAGE_MASK) != 0
            || req.offset >= view.size
            || rel_end > view.size
            || req.offset >= rel_end
        {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        let Some(r_id) = view.committed else {
            return encode_reply(
                &crate::protocol::AddMappingCommittedRangeReply::default(),
                Vec::new(),
            );
        };
        let (Some(mut start), Some(mut end)) = (
            view.start.checked_add(req.offset),
            view.start.checked_add(rel_end),
        ) else {
            return err_reply(STATUS_INVALID_PARAMETER);
        };
        if let Some(entry) = self.ranges.get_mut(r_id) {
            let mut insert_at = entry.ranges.len();
            let mut i = 0;
            while i < entry.ranges.len() {
                let (rs, re) = entry.ranges[i];
                if re < start {
                    i += 1;
                    continue;
                }
                if rs > end {
                    insert_at = i;
                    break;
                }
                start = start.min(rs);
                end = end.max(re);
                entry.ranges.remove(i);
                insert_at = i;
            }
            entry.ranges.insert(insert_at, (start, end));
        }
        encode_reply(
            &crate::protocol::AddMappingCommittedRangeReply::default(),
            Vec::new(),
        )
    }

    pub fn is_same_mapping(
        &self,
        fd_core: &FdCore,
        procs: &ProcessTable,
        threads: &ThreadTable,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: IsSameMappingRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let Some(proc) = procs.get(pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let idx1 = match Self::find_mapped_view_idx(proc, req.base1) {
            Ok(i) => i,
            Err(e) => return err_reply(e),
        };
        let idx2 = match Self::find_mapped_view_idx(proc, req.base2) {
            Ok(i) => i,
            Err(e) => return err_reply(e),
        };
        let v1 = &proc.views[idx1];
        let v2 = &proc.views[idx2];
        let (Some(fd1), Some(fd2)) = (v1.fd, v2.fd) else {
            return err_reply(STATUS_NOT_SAME_DEVICE);
        };
        if (v1.flags & SEC_IMAGE) == 0 || !fd_core.is_same_inode(fd1, fd2) {
            return err_reply(STATUS_NOT_SAME_DEVICE);
        }
        encode_reply(&crate::protocol::IsSameMappingReply::default(), Vec::new())
    }

    pub fn get_mapping_filename(
        &self,
        fd_core: &FdCore,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: GetMappingFilenameRequest = decode_req(raw);
        let target_pid = match get_process_from_handle(
            procs,
            threads,
            store,
            current_tid,
            req.process,
            PROCESS_QUERY_INFORMATION,
        ) {
            Ok(p) => p,
            Err(e) => return err_reply(e),
        };
        let Some(proc) = procs.get(target_pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let Some(name_u16) = Self::find_mapped_addr(proc, req.addr)
            .ok()
            .and_then(|v| Self::get_view_nt_name(v, fd_core))
        else {
            return err_reply(STATUS_INVALID_ADDRESS);
        };
        let bytes = encode_utf16_bytes(&name_u16);
        let reply = GetMappingFilenameReply {
            len: bytes.len() as u32,
            ..Default::default()
        };
        if bytes.len() > raw.reply_max_size() as usize {
            let mut rep = encode_reply(&reply, Vec::new());
            rep.set_error(STATUS_BUFFER_OVERFLOW);
            rep
        } else if bytes.is_empty() {
            err_reply(STATUS_FILE_INVALID)
        } else {
            encode_reply(&reply, bytes)
        }
    }
}

// ---------------------------------------------------------------------------
// 3 Startup Kernel Mappings: KUSER_SHARED_DATA, SessionShm, NlsSectionLANG_INTL
// ---------------------------------------------------------------------------

pub struct UserSharedData {
    obj: ObjectId,
    map_id: MappingId,
    fd_id: FdId,
    ptr: *mut u8,
    len: usize,
    last_tz_update: i64,
    current_year: i32,
    last_tz_bias: i64,
    adjusted_tz_bias: i64,
}

impl Drop for UserSharedData {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr.cast::<libc::c_void>(), self.len);
            }
            self.ptr = std::ptr::null_mut();
        }
    }
}

impl UserSharedData {
    pub fn create_user_data_mapping(
        server_dir: &Path,
        mappings: &mut MappingEngine,
        fd_core: &mut FdCore,
        store: &mut ObjectStore,
        ns: &Namespace,
        sync: &mut SyncEngine,
    ) -> io::Result<(ObjectId, Self)> {
        let size = round_size_checked(KUSER_SHARED_DATA_SIZE as u64, mappings.host_page_mask)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "usd size overflow"))?;
        let owned = create_temp_file_in_dir(server_dir, size)
            .map_err(|st| io::Error::other(format!("create usd mapping failed: {st:#x}")))?;
        let raw_fd = owned.as_raw_fd();
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                raw_fd,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let base = ptr.cast::<u8>();
        unsafe {
            std::ptr::write_bytes(base, 0, size as usize);
            (*(base.add(USD_TICK_COUNT_MULT_OFF).cast::<AtomicU32>()))
                .store(1 << 24, Ordering::Release);
            (*(base.add(USD_LARGE_PAGE_MIN_OFF).cast::<AtomicU32>()))
                .store(2 * 1024 * 1024, Ordering::Release);
            (*(base.add(USD_NT_BUILD_NUMBER_OFF).cast::<AtomicU32>()))
                .store(19043, Ordering::Release);
            (*(base.add(USD_NT_PRODUCT_TYPE_OFF).cast::<AtomicU32>()))
                .store(1, Ordering::Release);
            base.add(USD_PRODUCT_TYPE_VALID_OFF).write_volatile(1);
            (*(base.add(USD_NT_MAJOR_VERSION_OFF).cast::<AtomicU32>()))
                .store(10, Ordering::Release);
            (*(base.add(USD_NT_MINOR_VERSION_OFF).cast::<AtomicU32>()))
                .store(0, Ordering::Release);
            base.add(USD_NX_SUPPORT_POLICY_OFF).write_volatile(2);
            (*(base.add(USD_SYSTEM_CALL_OFF).cast::<AtomicU32>())).store(1, Ordering::Release);
            base.add(USD_ACTIVE_GROUP_COUNT_OFF).write_volatile(1);
        }

        let fd_id = fd_core.create_anonymous_fd(
            owned,
            FdOwner::RegularFile,
            FILE_SYNCHRONOUS_IO_NONALERT,
            true,
            sync,
        );
        fd_core.set_fd_type(fd_id, FD_TYPE_FILE);
        let map_id = mappings.register_internal_mapping(fd_id, size, SEC_COMMIT);
        fd_core.set_owner(fd_id, FdOwner::Mapping(map_id));

        let obj = store.insert(
            ObjectKind::Mapping(map_id),
            ObjectTypeId::Section,
            true,
            Vec::new(),
        );
        ns.insert_named(
            store,
            ns.kernel_objects,
            ascii_to_utf16("__wine_user_shared_data"),
            obj,
            true,
        )
        .map_err(|st| io::Error::other(format!("bind usd mapping failed: {st:#x}")))?;

        Ok((
            obj,
            Self {
                obj,
                map_id,
                fd_id,
                ptr: base,
                len: size as usize,
                last_tz_update: i64::MIN / 2,
                current_year: -1,
                last_tz_bias: 65535,
                adjusted_tz_bias: 0,
            },
        ))
    }

    #[inline]
    fn store_ksystem_time(&self, off: usize, value: i64) {
        let high = (value >> 32) as i32;
        let low = value as u32;
        // Exact Wine C `server/fd.c:410-428` lock-free protocol: High2 -> Low -> High1.
        unsafe {
            (*(self.ptr.add(off + 8).cast::<AtomicI32>())).store(high, Ordering::Release);
            (*(self.ptr.add(off).cast::<AtomicU32>())).store(low, Ordering::Release);
            (*(self.ptr.add(off + 4).cast::<AtomicI32>())).store(high, Ordering::Release);
        }
    }

    pub fn update_time(&mut self, current_nt_ticks: i64, monotonic_ns: i64) {
        let monotonic_ticks = monotonic_ns.div_euclid(100);
        let tick_count = monotonic_ticks.div_euclid(10_000);

        if monotonic_ticks.saturating_sub(self.last_tz_update) > TICKS_PER_SEC {
            let now: libc::time_t = unsafe { libc::time(std::ptr::null_mut()) };
            let mut gm: libc::tm = unsafe { std::mem::zeroed() };
            let mut loc: libc::tm = unsafe { std::mem::zeroed() };
            unsafe {
                libc::gmtime_r(&now, &mut gm);
                libc::localtime_r(&now, &mut loc);
            }
            let tz_bias_sec = (unsafe { libc::mktime(&mut gm) } as i64) - (now as i64);
            if self.current_year != loc.tm_year || self.last_tz_bias != tz_bias_sec {
                self.current_year = loc.tm_year;
                self.last_tz_bias = tz_bias_sec;
                let mut adj = tz_bias_sec;
                if loc.tm_isdst != 0 {
                    let mut tm1 = loc;
                    let mut tm2 = loc;
                    tm1.tm_isdst = 0;
                    tm2.tm_isdst = 1;
                    let t1 = unsafe { libc::mktime(&mut tm1) };
                    let t2 = unsafe { libc::mktime(&mut tm2) };
                    adj += if t1 < t2 { 3600 } else { -3600 };
                }
                self.adjusted_tz_bias = adj;
            }
            let bias_ticks = self.adjusted_tz_bias.saturating_mul(TICKS_PER_SEC);
            self.store_ksystem_time(USD_TIME_ZONE_BIAS_OFF, bias_ticks);
            self.last_tz_update = monotonic_ticks;
        }

        self.store_ksystem_time(USD_SYSTEM_TIME_OFF, current_nt_ticks);
        self.store_ksystem_time(USD_INTERRUPT_TIME_OFF, monotonic_ticks);
        self.store_ksystem_time(USD_TICK_COUNT_OFF, tick_count);
        unsafe {
            (*(self.ptr.add(USD_TICK_COUNT_LOW_DEP_OFF).cast::<AtomicU32>()))
                .store(tick_count as u32, Ordering::Release);
        }
    }

    pub fn obj(&self) -> ObjectId {
        self.obj
    }

    pub fn map_id(&self) -> MappingId {
        self.map_id
    }

    pub fn fd_id(&self) -> FdId {
        self.fd_id
    }
}

pub struct SharedObjRef {
    offset: u64,
    id: u64,
    size: usize,
    ptr: *mut u8,
}

impl SharedObjRef {
    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn shm_size(&self) -> usize {
        self.size
    }

    pub fn locator(&self) -> ObjLocator {
        ObjLocator {
            id: self.id,
            offset: self.offset,
        }
    }

    pub fn read_seq(&self) -> i64 {
        unsafe { (*(self.ptr.cast::<AtomicI64>())).load(Ordering::Acquire) }
    }

    pub fn read_id(&self) -> u64 {
        unsafe { (*(self.ptr.add(8).cast::<AtomicU64>())).load(Ordering::Acquire) }
    }

    pub fn write_with<F: FnOnce(&mut [u8])>(&self, f: F) {
        unsafe {
            shared_write_with(self.ptr, || {
                let payload = std::slice::from_raw_parts_mut(
                    self.ptr.add(SHARED_OBJECT_HEADER_SIZE),
                    self.size,
                );
                f(payload);
            });
        }
    }

    pub fn read_with<R, F: FnMut(&[u8]) -> R>(&self, mut f: F) -> R {
        loop {
            let seq1 = self.read_seq();
            if (seq1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            core::sync::atomic::fence(Ordering::Acquire);
            let out = unsafe {
                let payload = std::slice::from_raw_parts(
                    self.ptr.add(SHARED_OBJECT_HEADER_SIZE),
                    self.size,
                );
                f(payload)
            };
            core::sync::atomic::fence(Ordering::Acquire);
            if self.read_seq() == seq1 {
                return out;
            }
        }
    }
}

#[inline]
unsafe fn shared_write_with<F: FnOnce()>(slot_ptr: *mut u8, f: F) {
    unsafe {
        let seq_p = slot_ptr.cast::<AtomicI64>();
        let cur = (*seq_p).load(Ordering::Relaxed);
        let odd = if (cur & 1) == 0 {
            cur.wrapping_add(1)
        } else {
            cur
        };
        (*seq_p).store(odd, Ordering::Release);
        core::sync::atomic::fence(Ordering::SeqCst);
        f();
        (*seq_p).store(odd.wrapping_add(1), Ordering::Release);
    }
}

struct SessionBlock {
    ptr: *mut u8,
    len: usize,
    offset: u64,
    used_size: usize,
}

struct FreeSharedSlot {
    offset: u64,
    size: usize,
    ptr: *mut u8,
}

pub struct SessionShm {
    obj: ObjectId,
    map_id: MappingId,
    fd_id: FdId,
    backing_fd: OwnedFd,
    host_page_mask: u64,
    total_size: u64,
    blocks: Vec<SessionBlock>,
    free_objects: Vec<FreeSharedSlot>,
    last_object_id: u64,
}

impl Drop for SessionShm {
    fn drop(&mut self) {
        for blk in &mut self.blocks {
            if !blk.ptr.is_null() && blk.len > 0 {
                unsafe {
                    libc::munmap(blk.ptr.cast::<libc::c_void>(), blk.len);
                }
                blk.ptr = std::ptr::null_mut();
            }
        }
    }
}

impl SessionShm {
    pub fn create_session_mapping(
        server_dir: &Path,
        mappings: &mut MappingEngine,
        fd_core: &mut FdCore,
        store: &mut ObjectStore,
        ns: &Namespace,
        sync: &mut SyncEngine,
    ) -> io::Result<(ObjectId, Self)> {
        let min_size = (SESSION_SHM_SIZE + OBJECT_SHM_SIZE * 512).max(0x1_0000) as u64;
        let size = round_size_checked(min_size, mappings.host_page_mask)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "session shm overflow"))?;
        let owned = create_temp_file_in_dir(server_dir, size)
            .map_err(|st| io::Error::other(format!("create session mapping failed: {st:#x}")))?;
        let backing_fd = dup_owned_fd(owned.as_raw_fd())?;
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                owned.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        let fd_id = fd_core.create_anonymous_fd(
            owned,
            FdOwner::RegularFile,
            FILE_SYNCHRONOUS_IO_NONALERT,
            true,
            sync,
        );
        fd_core.set_fd_type(fd_id, FD_TYPE_FILE);
        let map_id = mappings.register_internal_mapping(fd_id, size, SEC_COMMIT);
        fd_core.set_owner(fd_id, FdOwner::Mapping(map_id));

        let obj = store.insert(
            ObjectKind::Mapping(map_id),
            ObjectTypeId::Section,
            true,
            Vec::new(),
        );
        ns.insert_named(
            store,
            ns.kernel_objects,
            ascii_to_utf16("__wine_session"),
            obj,
            true,
        )
        .map_err(|st| io::Error::other(format!("bind session mapping failed: {st:#x}")))?;

        Ok((
            obj,
            Self {
                obj,
                map_id,
                fd_id,
                backing_fd,
                host_page_mask: mappings.host_page_mask,
                total_size: size,
                blocks: vec![SessionBlock {
                    ptr: ptr.cast::<u8>(),
                    len: size as usize,
                    offset: 0,
                    used_size: SESSION_SHM_SIZE,
                }],
                free_objects: Vec::new(),
                last_object_id: 0,
            },
        ))
    }

    fn grow(&mut self, needed: usize) -> Option<usize> {
        let old_size = self.total_size;
        let bump = (needed as u64).max(0x1_0000);
        let grown = (old_size.checked_mul(3)? / 2).max(old_size.checked_add(bump)?);
        let new_size = round_size_checked(grown, self.host_page_mask)?;
        if new_size <= old_size {
            return None;
        }
        grow_file_raw(self.backing_fd.as_raw_fd(), new_size).ok()?;
        let delta = usize::try_from(new_size - old_size).ok()?;
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                delta,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                self.backing_fd.as_raw_fd(),
                old_size as libc::off_t,
            )
        };
        if ptr == libc::MAP_FAILED {
            return None;
        }
        self.total_size = new_size;
        let idx = self.blocks.len();
        self.blocks.push(SessionBlock {
            ptr: ptr.cast::<u8>(),
            len: delta,
            offset: old_size,
            used_size: 0,
        });
        Some(idx)
    }

    pub fn alloc_shared_object(&mut self, shm_size: usize) -> Option<SharedObjRef> {
        let payload_size = shm_size.max(OBJECT_SHM_SIZE);
        let total_size = SHARED_OBJECT_HEADER_SIZE
            .checked_add(payload_size)?
            .checked_add(7)?
            & !7;
        let min_total = (SHARED_OBJECT_HEADER_SIZE + OBJECT_SHM_SIZE + 7) & !7;

        let (offset, slot_ptr, slot_payload) = if let Some(pos) = self.free_objects.iter().position(|s| {
            if total_size == min_total {
                s.size == total_size
            } else {
                total_size <= s.size
            }
        }) {
            let s = self.free_objects.swap_remove(pos);
            (s.offset, s.ptr, s.size - SHARED_OBJECT_HEADER_SIZE)
        } else {
            let blk_idx = match self
                .blocks
                .iter()
                .position(|b| total_size <= b.len.saturating_sub(b.used_size))
            {
                Some(i) => i,
                None => self.grow(total_size)?,
            };
            let blk = &mut self.blocks[blk_idx];
            let in_blk = blk.used_size;
            let offset = blk.offset + in_blk as u64;
            let ptr = unsafe { blk.ptr.add(in_blk) };
            blk.used_size += total_size;
            (offset, ptr, total_size - SHARED_OBJECT_HEADER_SIZE)
        };

        self.last_object_id = self.last_object_id.wrapping_add(1).max(1);
        let id = self.last_object_id;

        unsafe {
            shared_write_with(slot_ptr, || {
                std::ptr::write_bytes(slot_ptr.add(SHARED_OBJECT_HEADER_SIZE), 0, slot_payload);
                (*(slot_ptr.add(8).cast::<AtomicU64>())).store(id, Ordering::Release);
            });
        }

        Some(SharedObjRef {
            offset,
            id,
            size: slot_payload,
            ptr: slot_ptr,
        })
    }

    pub fn free_shared_object(&mut self, obj: &SharedObjRef) {
        if obj.offset < SESSION_SHM_SIZE as u64 || obj.read_id() == 0 || obj.read_id() != obj.id {
            return;
        }
        unsafe {
            shared_write_with(obj.ptr, || {
                std::ptr::write_bytes(obj.ptr.add(SHARED_OBJECT_HEADER_SIZE), 0, obj.size);
                (*(obj.ptr.add(8).cast::<AtomicU64>())).store(0, Ordering::Release);
            });
        }
        self.free_objects.push(FreeSharedSlot {
            offset: obj.offset,
            size: SHARED_OBJECT_HEADER_SIZE + obj.size,
            ptr: obj.ptr,
        });
    }

    pub fn invalidate_shared_object(&mut self, obj: &mut SharedObjRef) {
        self.last_object_id = self.last_object_id.wrapping_add(1).max(1);
        let id = self.last_object_id;
        unsafe {
            shared_write_with(obj.ptr, || {
                (*(obj.ptr.add(8).cast::<AtomicU64>())).store(id, Ordering::Release);
            });
        }
        obj.id = id;
    }

    pub fn alloc_shared_object_synced(
        &mut self,
        shm_size: usize,
        mappings: &mut MappingEngine,
    ) -> Option<SharedObjRef> {
        let prev_size = self.total_size;
        let slot = self.alloc_shared_object(shm_size)?;
        if self.total_size != prev_size {
            mappings.set_mapping_size(self.map_id, self.total_size);
        }
        Some(slot)
    }

    pub fn user_entries_base(&self) -> *mut crate::standalone::shm::UserEntry {
        self.blocks[0]
            .ptr
            .cast::<crate::standalone::shm::UserEntry>()
    }

    pub fn obj(&self) -> ObjectId {
        self.obj
    }

    pub fn map_id(&self) -> MappingId {
        self.map_id
    }

    pub fn fd_id(&self) -> FdId {
        self.fd_id
    }

    pub fn size(&self) -> u64 {
        self.total_size
    }

    pub fn backing_fd(&self) -> RawFd {
        self.backing_fd.as_raw_fd()
    }
}

fn intl_nls_candidates(prefix: &Path) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(8);
    if !prefix.as_os_str().is_empty() {
        out.push(prefix.join("drive_c/windows/system32/l_intl.nls"));
    }
    if let Ok(builddir) = std::env::var("WINEBUILDDIR")
        && !builddir.is_empty()
    {
        out.push(PathBuf::from(builddir).join("nls/l_intl.nls"));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        out.push(exe_dir.join("../share/wine/nls/l_intl.nls"));
        out.push(exe_dir.join("../../share/wine/nls/l_intl.nls"));
    }
    out.push(PathBuf::from("/usr/local/share/wine/nls/l_intl.nls"));
    out.push(PathBuf::from("/usr/share/wine/nls/l_intl.nls"));
    out
}

#[allow(clippy::too_many_arguments)]
pub fn load_intl_mapping(
    prefix: &Path,
    server_dir: &Path,
    allow_synthetic: bool,
    mappings: &mut MappingEngine,
    fd_core: &mut FdCore,
    store: &mut ObjectStore,
    ns: &Namespace,
    sync: &mut SyncEngine,
) -> io::Result<ObjectId> {
    let nt_name = ascii_to_utf16(r"C:\windows\system32\l_intl.nls");
    let mut opened: Option<(FdId, u64)> = None;

    for candidate in intl_nls_candidates(prefix) {
        if !candidate.is_file() {
            continue;
        }
        if let Ok(fd_id) = fd_core.open_unix_fd(
            None,
            &candidate,
            nt_name.clone(),
            libc::O_RDONLY,
            0o600,
            FILE_READ_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            FdOwner::RegularFile,
            sync,
        ) {
            let st_size = fd_core
                .get_unix_fd(fd_id)
                .and_then(|raw| fstat_fd(raw).ok())
                .map(|st| st.st_size.max(0) as u64)
                .unwrap_or(0);
            if st_size > 0 {
                opened = Some((fd_id, st_size));
                break;
            }
            let mut sel = SelectEngine::new();
            let mut comp = CompletionEngine::new();
            let _ = fd_core.close_fd(fd_id, None, store, sync, &mut sel, &mut comp);
        }
    }

    let (fd_id, size) = match opened {
        Some(pair) => pair,
        None if allow_synthetic => {
            // Minimal valid casemap table matching `server/unicode.c:356-369`.
            let size = 4096u64;
            let owned = create_temp_file_in_dir(server_dir, size)
                .map_err(|st| io::Error::other(format!("create synthetic l_intl.nls failed: {st:#x}")))?;
            let tbl: [u16; 4] = [1, 1, 2, 0];
            let mut bytes = [0u8; 8];
            for (i, w) in tbl.iter().enumerate() {
                bytes[i * 2..i * 2 + 2].copy_from_slice(&w.to_le_bytes());
            }
            pwrite_full(owned.as_raw_fd(), &bytes, 0)
                .map_err(|st| io::Error::other(format!("write synthetic l_intl.nls failed: {st:#x}")))?;
            let id = fd_core.create_anonymous_fd(
                owned,
                FdOwner::RegularFile,
                FILE_SYNCHRONOUS_IO_NONALERT,
                true,
                sync,
            );
            (id, size)
        }
        None => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "failed to load l_intl.nls",
            ));
        }
    };

    fd_core.set_fd_type(fd_id, FD_TYPE_FILE);
    let map_id = mappings.register_internal_mapping(fd_id, size, SEC_FILE);
    fd_core.set_owner(fd_id, FdOwner::Mapping(map_id));

    let map_obj = store.insert(
        ObjectKind::Mapping(map_id),
        ObjectTypeId::Section,
        true,
        Vec::new(),
    );
    let nls_dir = ns
        .resolve_path(store, None, &ascii_to_utf16(r"\NLS"), true, false)
        .map_err(|st| io::Error::other(format!("resolve \\NLS failed: {st:#x}")))?
        .object;
    ns.insert_named(
        store,
        nls_dir,
        ascii_to_utf16("NlsSectionLANG_INTL"),
        map_obj,
        true,
    )
    .map_err(|st| io::Error::other(format!("bind NlsSectionLANG_INTL failed: {st:#x}")))?;
    Ok(map_obj)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::protocol::{RequestCode, RequestHeader};
    use crate::registry::Registry;
    use crate::standalone::process::{IMAGE_SUBSYSTEM_WINDOWS_CUI, handle_get_process_image_name};
    use crate::standalone::token::TokenStore;

    fn encode_req<T: Copy>(code: RequestCode, val: &T, vararg: Vec<u8>) -> RawRequest {
        let mut raw = RawRequest::zeroed();
        let sz = core::mem::size_of::<T>();
        unsafe {
            core::ptr::copy_nonoverlapping(
                (val as *const T).cast::<u8>(),
                raw.fixed.as_mut_ptr(),
                sz,
            );
        }
        let hdr = RequestHeader {
            req: code as i32,
            request_size: vararg.len() as u32,
            reply_size: 0,
        };
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&hdr as *const RequestHeader).cast::<u8>(),
                raw.fixed.as_mut_ptr(),
                core::mem::size_of::<RequestHeader>(),
            );
        }
        raw.data = vararg;
        raw
    }

    fn decode_reply<T: Copy>(reply: &RawReply) -> T {
        unsafe { core::ptr::read_unaligned(reply.fixed.as_ptr().cast::<T>()) }
    }

    fn make_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wineserver-rs-mapping-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_objattr(rootdir: u32, attributes: u32, name: &str) -> Vec<u8> {
        let name_u16 = ascii_to_utf16(name);
        let mut name_bytes = Vec::with_capacity(name_u16.len() * 2);
        for ch in name_u16 {
            name_bytes.extend_from_slice(&ch.to_ne_bytes());
        }
        let mut out = Vec::with_capacity(16 + name_bytes.len());
        out.extend_from_slice(&rootdir.to_ne_bytes());
        out.extend_from_slice(&attributes.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&(name_bytes.len() as u32).to_ne_bytes());
        out.extend_from_slice(&name_bytes);
        out
    }

    fn build_minimal_pe(
        is_64: bool,
        is_dll: bool,
        dynamic_base: bool,
        with_relocs: bool,
        with_shared_section: bool,
        builtin_sig: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 0x1000];
        buf[0..2].copy_from_slice(&0x5A4Du16.to_le_bytes()); // MZ
        let pe_off = 0x80usize;
        buf[60..64].copy_from_slice(&(pe_off as i32).to_le_bytes());
        if let Some(sig) = builtin_sig {
            buf[64..64 + sig.len()].copy_from_slice(sig);
        }

        buf[pe_off..pe_off + 4].copy_from_slice(&0x0000_4550u32.to_le_bytes()); // PE\0\0
        let machine = if is_64 {
            IMAGE_FILE_MACHINE_AMD64
        } else {
            IMAGE_FILE_MACHINE_I386
        };
        let nb_sec = 1u16 + u16::from(with_shared_section);
        let opt_size = if is_64 { 240u16 } else { 224u16 };
        let mut charact = if is_dll { 0x2000u16 } else { 0x0002u16 };
        if !with_relocs {
            charact |= 0x0001; // IMAGE_FILE_RELOCS_STRIPPED
        }
        let fh = pe_off + 4;
        buf[fh..fh + 2].copy_from_slice(&machine.to_le_bytes());
        buf[fh + 2..fh + 4].copy_from_slice(&nb_sec.to_le_bytes());
        buf[fh + 16..fh + 18].copy_from_slice(&opt_size.to_le_bytes());
        buf[fh + 18..fh + 20].copy_from_slice(&charact.to_le_bytes());

        let opt = fh + 20;
        let dll_charact = if dynamic_base { 0x0140u16 } else { 0x0100u16 };
        if is_64 {
            buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
            buf[opt + 4..opt + 8].copy_from_slice(&0x200u32.to_le_bytes());
            buf[opt + 16..opt + 20].copy_from_slice(&0x1234u32.to_le_bytes());
            buf[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_8000_0000u64.to_le_bytes());
            buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
            buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
            buf[opt + 40..opt + 42].copy_from_slice(&10u16.to_le_bytes());
            buf[opt + 48..opt + 50].copy_from_slice(&6u16.to_le_bytes());
            buf[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
            buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
            buf[opt + 68..opt + 70]
                .copy_from_slice(&(IMAGE_SUBSYSTEM_WINDOWS_CUI as u16).to_le_bytes());
            buf[opt + 70..opt + 72].copy_from_slice(&dll_charact.to_le_bytes());
            buf[opt + 72..opt + 80].copy_from_slice(&0x0010_0000u64.to_le_bytes());
            buf[opt + 80..opt + 88].copy_from_slice(&0x1000u64.to_le_bytes());
            buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
            if with_relocs {
                let dd = opt + 112 + 5 * 8;
                buf[dd..dd + 4].copy_from_slice(&0x2000u32.to_le_bytes());
                buf[dd + 4..dd + 8].copy_from_slice(&0x10u32.to_le_bytes());
            }
            if builtin_sig.is_some() {
                let dd = opt + 112;
                buf[dd..dd + 4].copy_from_slice(&0x1000u32.to_le_bytes());
                buf[dd + 4..dd + 8].copy_from_slice(&0x80u32.to_le_bytes());
                buf[0x400 + 12..0x400 + 16].copy_from_slice(&0x1040u32.to_le_bytes());
                let exp = b"testmod.dll\0";
                buf[0x440..0x440 + exp.len()].copy_from_slice(exp);
            }
        } else {
            buf[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes());
            buf[opt + 4..opt + 8].copy_from_slice(&0x200u32.to_le_bytes());
            buf[opt + 16..opt + 20].copy_from_slice(&0x1111u32.to_le_bytes());
            buf[opt + 28..opt + 32].copy_from_slice(&0x1000_0000u32.to_le_bytes());
            buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
            buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
            buf[opt + 40..opt + 42].copy_from_slice(&6u16.to_le_bytes());
            buf[opt + 48..opt + 50].copy_from_slice(&6u16.to_le_bytes());
            buf[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
            buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
            buf[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes());
            buf[opt + 70..opt + 72].copy_from_slice(&dll_charact.to_le_bytes());
            buf[opt + 72..opt + 76].copy_from_slice(&0x0010_0000u32.to_le_bytes());
            buf[opt + 76..opt + 80].copy_from_slice(&0x1000u32.to_le_bytes());
            buf[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
            if with_relocs {
                let dd = opt + 96 + 5 * 8;
                buf[dd..dd + 4].copy_from_slice(&0x2000u32.to_le_bytes());
                buf[dd + 4..dd + 8].copy_from_slice(&0x10u32.to_le_bytes());
            }
        }

        let sec0 = opt + opt_size as usize;
        buf[sec0..sec0 + 5].copy_from_slice(b".text");
        buf[sec0 + 8..sec0 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec0 + 12..sec0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec0 + 16..sec0 + 20].copy_from_slice(&0x200u32.to_le_bytes());
        buf[sec0 + 20..sec0 + 24].copy_from_slice(&0x400u32.to_le_bytes());
        buf[sec0 + 36..sec0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

        if with_shared_section {
            let sec1 = sec0 + 40;
            buf[sec1..sec1 + 5].copy_from_slice(b".shrd");
            buf[sec1 + 8..sec1 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
            buf[sec1 + 12..sec1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
            buf[sec1 + 16..sec1 + 20].copy_from_slice(&0x200u32.to_le_bytes());
            buf[sec1 + 20..sec1 + 24].copy_from_slice(&0x600u32.to_le_bytes());
            buf[sec1 + 36..sec1 + 40].copy_from_slice(&0xD000_0040u32.to_le_bytes());
            buf[0x600..0x604].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        }

        buf
    }

    struct TestEnv {
        dir: PathBuf,
        store: ObjectStore,
        ns: Namespace,
        sync: SyncEngine,
        select: SelectEngine,
        completions: CompletionEngine,
        _tokens: TokenStore,
        procs: ProcessTable,
        threads: ThreadTable,
        fd_core: FdCore,
        mappings: MappingEngine,
        pid: u32,
        tid: u32,
    }

    impl TestEnv {
        fn new(tag: &str) -> Self {
            let dir = make_temp_dir(tag);
            let registry = Registry::new_empty();
            let mut store = ObjectStore::new();
            let ns = Namespace::init(&mut store, &registry);
            let mut sync = SyncEngine::detect(0, true, true);
            let mut tokens = TokenStore::new();
            let mut procs = ProcessTable::new(IMAGE_FILE_MACHINE_AMD64);
            let mut threads = ThreadTable::new();
            let (pid, _proc_obj) = procs.create_bootstrap_process(
                &mut store,
                &mut sync,
                &mut tokens,
                None,
                IMAGE_FILE_MACHINE_AMD64,
            );
            let (tid, _thr_obj) = threads
                .create_bootstrap_thread(
                    &mut procs,
                    &mut store,
                    &mut sync,
                    pid,
                    None,
                    false,
                    false,
                    false,
                )
                .unwrap();
            Self {
                mappings: MappingEngine::new(dir.clone()),
                dir,
                store,
                ns,
                sync,
                select: SelectEngine::new(),
                completions: CompletionEngine::new(),
                _tokens: tokens,
                procs,
                threads,
                fd_core: FdCore::new(),
                pid,
                tid,
            }
        }

        fn open_file_handle(&mut self, path: &Path, nt_name: &str, access: u32) -> u32 {
            let mapped = ObjectTypeId::File.map_access(access);
            let fd_id = self
                .fd_core
                .open_unix_fd(
                    None,
                    path,
                    ascii_to_utf16(nt_name),
                    libc::O_RDONLY,
                    0o600,
                    mapped,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    0,
                    FdOwner::RegularFile,
                    &mut self.sync,
                )
                .unwrap();
            let obj = self.store.insert(
                ObjectKind::File(fd_id),
                ObjectTypeId::File,
                false,
                Vec::new(),
            );
            let h = self
                .procs
                .get_mut(self.pid)
                .unwrap()
                .handles
                .alloc(obj, mapped, 0)
                .unwrap();
            self.store.grab_for_handle(obj);
            let _ = self.store.release(obj);
            h
        }
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            let _ = self.mappings.free_process_views(
                self.pid,
                &mut self.procs,
                &mut self.fd_core,
                &mut self.store,
                &mut self.sync,
                &mut self.select,
                &mut self.completions,
            );
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn read_ksystem_time_consistent(base: *const u8, off: usize) -> i64 {
        unsafe {
            let low_p = base.add(off).cast::<AtomicU32>();
            let high1_p = base.add(off + 4).cast::<AtomicI32>();
            let high2_p = base.add(off + 8).cast::<AtomicI32>();
            loop {
                let h1 = (*high1_p).load(Ordering::Acquire);
                let lo = (*low_p).load(Ordering::Acquire);
                let h2 = (*high2_p).load(Ordering::Acquire);
                if h1 == h2 {
                    return ((h1 as i64) << 32) | (lo as u64 as i64);
                }
            }
        }
    }

    #[test]
    fn anonymous_and_file_mapping_committed_ranges() {
        let mut env = TestEnv::new("anon-commit");
        let oa = build_objattr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\TestReserveSec");
        let raw = encode_req(
            RequestCode::CreateMapping,
            &CreateMappingRequest {
                access: SECTION_ALL_ACCESS,
                flags: SEC_RESERVE,
                file_access: 0,
                size: 0x10000,
                file_handle: 0,
                ..Default::default()
            },
            oa,
        );
        let rep = env.mappings.create_mapping(
            &mut env.fd_core,
            &mut env.store,
            &env.ns,
            &mut env.sync,
            &mut env.procs,
            &env.threads,
            env.tid,
            &raw,
        );
        assert_eq!(rep.error(), STATUS_SUCCESS);
        let map_h = decode_reply::<CreateMappingReply>(&rep).handle;
        assert_ne!(map_h, 0);

        let name_bytes: Vec<u8> = ascii_to_utf16(r"\BaseNamedObjects\TestReserveSec")
            .into_iter()
            .flat_map(u16::to_ne_bytes)
            .collect();
        let open_rep = env.mappings.open_mapping(
            &mut env.store,
            &env.ns,
            &mut env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::OpenMapping,
                &OpenMappingRequest {
                    access: SECTION_MAP_READ | SECTION_MAP_WRITE,
                    attributes: OBJ_CASE_INSENSITIVE,
                    rootdir: 0,
                    ..Default::default()
                },
                name_bytes,
            ),
        );
        assert_eq!(open_rep.error(), STATUS_SUCCESS);
        assert_ne!(decode_reply::<OpenMappingReply>(&open_rep).handle, 0);

        let mv1 = env.mappings.map_view(
            &env.fd_core,
            &env.store,
            &mut env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::MapView,
                &MapViewRequest {
                    mapping: map_h,
                    access: SECTION_MAP_READ | SECTION_MAP_WRITE,
                    base: 0x0040_0000,
                    size: 0x8000,
                    start: 0,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(mv1.error(), STATUS_SUCCESS);

        let mv2 = env.mappings.map_view(
            &env.fd_core,
            &env.store,
            &mut env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::MapView,
                &MapViewRequest {
                    mapping: map_h,
                    access: SECTION_MAP_READ,
                    base: 0x0050_0000,
                    size: 0x6000,
                    start: 0x2000,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(mv2.error(), STATUS_SUCCESS);

        for (off, sz) in [(0x1000u64, 0x1000u64), (0x3000, 0x2000), (0x2000, 0x1000)] {
            let add_rep = env.mappings.add_mapping_committed_range(
                &env.procs,
                &env.threads,
                env.tid,
                &encode_req(
                    RequestCode::AddMappingCommittedRange,
                    &AddMappingCommittedRangeRequest {
                        base: 0x0040_0000,
                        offset: off,
                        size: sz,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            );
            assert_eq!(add_rep.error(), STATUS_SUCCESS);
        }

        let q0 = env.mappings.get_mapping_committed_range(
            &env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::GetMappingCommittedRange,
                &GetMappingCommittedRangeRequest {
                    base: 0x0040_0000,
                    offset: 0,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(q0.error(), STATUS_SUCCESS);
        let q0r = decode_reply::<GetMappingCommittedRangeReply>(&q0);
        assert_eq!(q0r.committed, 0);
        assert_eq!(q0r.size, 0x1000);

        let q1 = env.mappings.get_mapping_committed_range(
            &env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::GetMappingCommittedRange,
                &GetMappingCommittedRangeRequest {
                    base: 0x0040_0000,
                    offset: 0x1000,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(q1.error(), STATUS_SUCCESS);
        let q1r = decode_reply::<GetMappingCommittedRangeReply>(&q1);
        assert_eq!(q1r.committed, 1);
        assert_eq!(q1r.size, 0x4000);

        let q2 = env.mappings.get_mapping_committed_range(
            &env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::GetMappingCommittedRange,
                &GetMappingCommittedRangeRequest {
                    base: 0x0050_0000,
                    offset: 0,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        let q2r = decode_reply::<GetMappingCommittedRangeReply>(&q2);
        assert_eq!(q2r.committed, 1);
        assert_eq!(q2r.size, 0x3000);

        let same_rep = env.mappings.is_same_mapping(
            &env.fd_core,
            &env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::IsSameMapping,
                &IsSameMappingRequest {
                    base1: 0x0040_0000,
                    base2: 0x0050_0000,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(same_rep.error(), STATUS_NOT_SAME_DEVICE);

        let (unmap_rep, _) = env.mappings.unmap_view(
            &mut env.fd_core,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
            &mut env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::UnmapView,
                &UnmapViewRequest {
                    base: 0x0040_0000,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(unmap_rep.error(), STATUS_SUCCESS);

        let q_gone = env.mappings.get_mapping_committed_range(
            &env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::GetMappingCommittedRange,
                &GetMappingCommittedRangeRequest {
                    base: 0x0040_0000,
                    offset: 0,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(q_gone.error(), STATUS_NOT_MAPPED_VIEW);
    }

    #[test]
    fn pe32_and_pe64_header_parser_and_dynamic_reloc() {
        let mut env = TestEnv::new("pe-parse");

        let pe32_path = env.dir.join("sample32.dll");
        fs::write(
            &pe32_path,
            build_minimal_pe(false, true, true, true, false, None),
        )
        .unwrap();
        let f32 = File::open(&pe32_path).unwrap();
        let (info32, exp32, shared32) = parse_pe_image_info(f32.as_raw_fd()).unwrap();
        assert_eq!(info32.machine, IMAGE_FILE_MACHINE_I386);
        assert_eq!(info32.base, 0x1000_0000);
        assert_eq!(info32.entry_point, 0x1111);
        assert_eq!(info32.map_size, 0x3000);
        assert_eq!(info32.subsystem, 2);
        assert_eq!(info32.dll_charact, 0x0140);
        assert_ne!(info32.image_flags & IMAGE_FLAGS_IMAGE_DYNAMICALLY_RELOCATED, 0);
        assert!(exp32.is_empty());
        assert!(!shared32);

        let pe64_dll_path = env.dir.join("testmod.dll");
        fs::write(
            &pe64_dll_path,
            build_minimal_pe(true, true, true, true, true, Some(b"Wine builtin DLL\0")),
        )
        .unwrap();
        let f64 = File::open(&pe64_dll_path).unwrap();
        let (info64, exp64, shared64) = parse_pe_image_info(f64.as_raw_fd()).unwrap();
        assert_eq!(info64.machine, IMAGE_FILE_MACHINE_AMD64);
        assert_eq!(info64.base, 0x0000_0001_8000_0000);
        assert_eq!(info64.entry_point, 0x1234);
        assert_eq!(info64.map_size, 0x3000);
        assert_eq!(info64.subsystem, IMAGE_SUBSYSTEM_WINDOWS_CUI);
        assert_eq!(info64.dll_charact, 0x0140);
        assert_ne!(info64.flags_bits & PE_FLAG_WINE_BUILTIN, 0);
        assert_ne!(info64.image_flags & IMAGE_FLAGS_IMAGE_DYNAMICALLY_RELOCATED, 0);
        assert_eq!(exp64, b"testmod.dll");
        assert!(shared64);

        let dll_nt = r"\??\C:\windows\system32\testmod.dll";
        let file_h = env.open_file_handle(&pe64_dll_path, dll_nt, FILE_READ_DATA);
        let map_rep = env.mappings.create_mapping(
            &mut env.fd_core,
            &mut env.store,
            &env.ns,
            &mut env.sync,
            &mut env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::CreateMapping,
                &CreateMappingRequest {
                    access: SECTION_ALL_ACCESS,
                    flags: SEC_IMAGE,
                    file_access: FILE_READ_DATA,
                    size: 0,
                    file_handle: file_h,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(map_rep.error(), STATUS_SUCCESS);
        let dll_map_h = decode_reply::<CreateMappingReply>(&map_rep).handle;

        let mut info_req = encode_req(
            RequestCode::GetMappingInfo,
            &GetMappingInfoRequest {
                handle: dll_map_h,
                access: SECTION_QUERY | SECTION_MAP_READ,
                ..Default::default()
            },
            Vec::new(),
        );
        info_req.fixed[8..12].copy_from_slice(&4096u32.to_ne_bytes());
        let info_rep = env.mappings.get_mapping_info(
            &env.fd_core,
            &mut env.store,
            &mut env.procs,
            &env.threads,
            env.tid,
            &info_req,
        );
        assert_eq!(info_rep.error(), STATUS_SUCCESS);
        let ir = decode_reply::<GetMappingInfoReply>(&info_rep);
        assert_ne!(ir.shared_file, 0);
        assert_eq!(ir.name_len as usize, dll_nt.len() * 2);
        assert_eq!(
            ir.total as usize,
            PE_IMAGE_INFO_SIZE + dll_nt.len() * 2 + b"testmod.dll".len()
        );

        let addr_rep = env.mappings.get_image_map_address(
            &env.fd_core,
            &env.store,
            &env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::GetImageMapAddress,
                &GetImageMapAddressRequest {
                    handle: dll_map_h,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(addr_rep.error(), STATUS_SUCCESS);
        let aslr_addr = decode_reply::<GetImageMapAddressReply>(&addr_rep).addr;
        assert_ne!(aslr_addr, 0);
        assert_eq!(aslr_addr & GRANULARITY_MASK, 0);

        let exe_path = env.dir.join("app.exe");
        fs::write(
            &exe_path,
            build_minimal_pe(true, false, true, true, false, None),
        )
        .unwrap();
        let exe_nt = r"\??\C:\app.exe";
        let exe_fh = env.open_file_handle(&exe_path, exe_nt, GENERIC_READ);
        let exe_map_rep = env.mappings.create_mapping(
            &mut env.fd_core,
            &mut env.store,
            &env.ns,
            &mut env.sync,
            &mut env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::CreateMapping,
                &CreateMappingRequest {
                    access: SECTION_ALL_ACCESS,
                    flags: SEC_IMAGE,
                    file_access: FILE_READ_DATA,
                    size: 0,
                    file_handle: exe_fh,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(exe_map_rep.error(), STATUS_SUCCESS);
        let exe_map_h = decode_reply::<CreateMappingReply>(&exe_map_rep).handle;

        let miv_exe = env.mappings.map_image_view(
            &env.fd_core,
            &env.store,
            &mut env.procs,
            &mut env.threads,
            env.tid,
            &encode_req(
                RequestCode::MapImageView,
                &MapImageViewRequest {
                    mapping: exe_map_h,
                    base: 0x0000_0001_4000_0000,
                    size: 0x3000,
                    offset: 0,
                    entry: 0x1234,
                    machine: IMAGE_FILE_MACHINE_AMD64,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(miv_exe.error(), STATUS_IMAGE_NOT_AT_BASE);
        assert_eq!(env.procs.get(env.pid).unwrap().image, ascii_to_utf16(exe_nt));
        assert_eq!(env.procs.get(env.pid).unwrap().image_info.entry_point, 0x1234);
        assert_eq!(
            env.threads.get(env.tid).unwrap().entry_point,
            0x0000_0001_4000_1234
        );

        let mut img_name_req = encode_req(
            RequestCode::GetProcessImageName,
            &crate::protocol::GetProcessImageNameRequest {
                handle: 0,
                pid: env.pid,
                win32: 1,
                ..Default::default()
            },
            Vec::new(),
        );
        img_name_req.fixed[8..12].copy_from_slice(&512u32.to_ne_bytes());
        let img_name_rep = handle_get_process_image_name(
            &env.procs,
            &env.threads,
            &env.store,
            env.tid,
            &img_name_req,
        );
        assert_eq!(img_name_rep.error(), STATUS_SUCCESS);
        let win32_bytes = encode_utf16_bytes(&ascii_to_utf16(r"C:\app.exe"));
        assert_eq!(
            &img_name_rep.data[..img_name_rep.reply_size() as usize],
            &win32_bytes[..]
        );

        let miv_dll1 = env.mappings.map_image_view(
            &env.fd_core,
            &env.store,
            &mut env.procs,
            &mut env.threads,
            env.tid,
            &encode_req(
                RequestCode::MapImageView,
                &MapImageViewRequest {
                    mapping: dll_map_h,
                    base: aslr_addr,
                    size: 0x3000,
                    offset: 0,
                    entry: 0x1234,
                    machine: IMAGE_FILE_MACHINE_AMD64,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(miv_dll1.error(), STATUS_SUCCESS);

        let miv_dll2 = env.mappings.map_image_view(
            &env.fd_core,
            &env.store,
            &mut env.procs,
            &mut env.threads,
            env.tid,
            &encode_req(
                RequestCode::MapImageView,
                &MapImageViewRequest {
                    mapping: dll_map_h,
                    base: aslr_addr + 0x10_0000,
                    size: 0x3000,
                    offset: 0,
                    entry: 0x1234,
                    machine: IMAGE_FILE_MACHINE_AMD64,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(miv_dll2.error(), STATUS_IMAGE_NOT_AT_BASE);

        assert_eq!(
            env.mappings
                .is_same_mapping(
                    &env.fd_core,
                    &env.procs,
                    &env.threads,
                    env.tid,
                    &encode_req(
                        RequestCode::IsSameMapping,
                        &IsSameMappingRequest {
                            base1: aslr_addr,
                            base2: aslr_addr + 0x10_0000,
                            ..Default::default()
                        },
                        Vec::new(),
                    ),
                )
                .error(),
            STATUS_SUCCESS
        );

        let view_info_rep = env.mappings.get_image_view_info(
            &env.store,
            &env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::GetImageViewInfo,
                &GetImageViewInfoRequest {
                    process: 0xFFFF_FFFF,
                    addr: aslr_addr + 0x100,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(view_info_rep.error(), STATUS_SUCCESS);
        let vir = decode_reply::<GetImageViewInfoReply>(&view_info_rep);
        assert_eq!(vir.base, aslr_addr);
        assert_eq!(vir.size, 0x3000);

        let mut fn_req = encode_req(
            RequestCode::GetMappingFilename,
            &GetMappingFilenameRequest {
                process: 0xFFFF_FFFF,
                addr: aslr_addr + 0x200,
                ..Default::default()
            },
            Vec::new(),
        );
        fn_req.fixed[8..12].copy_from_slice(&4u32.to_ne_bytes());
        let fn_small = env.mappings.get_mapping_filename(
            &env.fd_core,
            &env.store,
            &env.procs,
            &env.threads,
            env.tid,
            &fn_req,
        );
        assert_eq!(fn_small.error(), STATUS_BUFFER_OVERFLOW);
        assert_eq!(
            decode_reply::<GetMappingFilenameReply>(&fn_small).len as usize,
            dll_nt.len() * 2
        );

        fn_req.fixed[8..12].copy_from_slice(&512u32.to_ne_bytes());
        let fn_ok = env.mappings.get_mapping_filename(
            &env.fd_core,
            &env.store,
            &env.procs,
            &env.threads,
            env.tid,
            &fn_req,
        );
        assert_eq!(fn_ok.error(), STATUS_SUCCESS);
        let dll_bytes = encode_utf16_bytes(&ascii_to_utf16(dll_nt));
        assert_eq!(
            &fn_ok.data[..fn_ok.reply_size() as usize],
            &dll_bytes[..]
        );

        env.procs.get_mut(env.pid).unwrap().startup_state = StartupState::Done;
        let bi = PeImageInfo {
            base: 0x0000_0002_0000_0000,
            map_size: 0x4000,
            image_charact: IMAGE_FILE_DLL,
            machine: IMAGE_FILE_MACHINE_AMD64,
            ..Default::default()
        };
        let mut bi_data = bi.to_bytes();
        let bi_name = r"\??\Z:\builtin.dll";
        bi_data.extend_from_slice(&encode_utf16_bytes(&ascii_to_utf16(bi_name)));
        let bi_rep = env.mappings.map_builtin_view(
            &mut env.procs,
            &mut env.threads,
            env.tid,
            &encode_req(
                RequestCode::MapBuiltinView,
                &MapBuiltinViewRequest::default(),
                bi_data,
            ),
        );
        assert_eq!(bi_rep.error(), STATUS_SUCCESS);
        let mut bi_fn_req = encode_req(
            RequestCode::GetMappingFilename,
            &GetMappingFilenameRequest {
                process: 0xFFFF_FFFF,
                addr: 0x0000_0002_0000_0010,
                ..Default::default()
            },
            Vec::new(),
        );
        bi_fn_req.fixed[8..12].copy_from_slice(&512u32.to_ne_bytes());
        let bi_fn_rep = env.mappings.get_mapping_filename(
            &env.fd_core,
            &env.store,
            &env.procs,
            &env.threads,
            env.tid,
            &bi_fn_req,
        );
        assert_eq!(bi_fn_rep.error(), STATUS_SUCCESS);

        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let candidates = [
            manifest_dir
                .join("../dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-windows/winepath.exe"),
            manifest_dir.join(
                "../../../dist/dolphin-proton-0.3.0/files/lib/wine/x86_64-windows/winepath.exe",
            ),
        ];
        if let Some(real_pe) = candidates.iter().find(|p| p.is_file()) {
            let f = File::open(real_pe).unwrap();
            let (real_info, _exp, _shared) = parse_pe_image_info(f.as_raw_fd()).unwrap();
            assert_eq!(real_info.machine, IMAGE_FILE_MACHINE_AMD64);
            assert!(real_info.map_size >= 0x1000);
            assert_ne!(real_info.entry_point, 0);
        }
    }

    #[test]
    fn malformed_pe_headers_return_ntstatus_without_panic() {
        let dir = make_temp_dir("malformed-pe");
        let check = |name: &str, bytes: &[u8], expected_err: u32| {
            let p = dir.join(name);
            let mut f = File::create(&p).unwrap();
            f.write_all(bytes).unwrap();
            drop(f);
            let rf = File::open(&p).unwrap();
            let res = parse_pe_image_info(rf.as_raw_fd());
            assert_eq!(res.unwrap_err(), expected_err, "case {name}");
        };

        check("empty", &[], STATUS_INVALID_FILE_FOR_SECTION);
        check("non_mz", &[0x7Fu8; 128], STATUS_INVALID_IMAGE_NOT_MZ);

        let mut huge_lfanew = vec![0u8; 128];
        huge_lfanew[0..2].copy_from_slice(&0x5A4Du16.to_le_bytes());
        huge_lfanew[60..64].copy_from_slice(&0x7FFF_FFFFi32.to_le_bytes());
        check("huge_lfanew", &huge_lfanew, STATUS_INVALID_IMAGE_FORMAT);

        let mut neg_lfanew = vec![0u8; 128];
        neg_lfanew[0..2].copy_from_slice(&0x5A4Du16.to_le_bytes());
        neg_lfanew[60..64].copy_from_slice(&(-1i32).to_le_bytes());
        check("neg_lfanew", &neg_lfanew, STATUS_INVALID_IMAGE_FORMAT);

        let mut many_sec = build_minimal_pe(true, false, true, true, false, None);
        many_sec[0x80 + 4 + 2..0x80 + 4 + 4].copy_from_slice(&65535u16.to_le_bytes());
        check("many_sections", &many_sec, STATUS_INVALID_IMAGE_FORMAT);

        let mut trunc_opt = vec![0u8; 0x80 + 24 + 16];
        trunc_opt[0..2].copy_from_slice(&0x5A4Du16.to_le_bytes());
        trunc_opt[60..64].copy_from_slice(&0x80i32.to_le_bytes());
        trunc_opt[0x80..0x84].copy_from_slice(&0x0000_4550u32.to_le_bytes());
        trunc_opt[0x84..0x86].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        trunc_opt[0x84 + 16..0x84 + 18].copy_from_slice(&16u16.to_le_bytes());
        trunc_opt[0x84 + 20..0x84 + 22].copy_from_slice(&0x020Bu16.to_le_bytes());
        check("trunc_opt", &trunc_opt, STATUS_INVALID_IMAGE_FORMAT);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn user_shared_data_and_session_shm_live_updates() {
        let mut env = TestEnv::new("shm-live");

        let (usd_obj, mut usd) = UserSharedData::create_user_data_mapping(
            &env.dir,
            &mut env.mappings,
            &mut env.fd_core,
            &mut env.store,
            &env.ns,
            &mut env.sync,
        )
        .unwrap();
        assert_eq!(usd.obj(), usd_obj);

        let usd_fd = env.fd_core.get_unix_fd(usd.fd_id()).unwrap();
        let ro_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_SHARED,
                usd_fd,
                0,
            )
        };
        assert_ne!(ro_ptr, libc::MAP_FAILED);
        let ro = ro_ptr.cast::<u8>();

        let nt_ticks = 0x01DB_1234_5678_9ABCi64;
        let mono_ns = 98_765_432_100i64;
        usd.update_time(nt_ticks, mono_ns);

        unsafe {
            assert_eq!(
                (*(ro.add(USD_NT_MAJOR_VERSION_OFF).cast::<AtomicU32>())).load(Ordering::Acquire),
                10
            );
            assert_eq!(read_ksystem_time_consistent(ro, USD_SYSTEM_TIME_OFF), nt_ticks);
            assert_eq!(
                read_ksystem_time_consistent(ro, USD_INTERRUPT_TIME_OFF),
                mono_ns / 100
            );
            assert_eq!(
                read_ksystem_time_consistent(ro, USD_TICK_COUNT_OFF),
                (mono_ns / 100) / 10_000
            );
            assert_eq!(
                (*(ro.add(USD_TICK_COUNT_LOW_DEP_OFF).cast::<AtomicU32>())).load(Ordering::Acquire),
                ((mono_ns / 100) / 10_000) as u32
            );
            libc::munmap(ro_ptr, 4096);
        }

        let (sess_obj, mut sess) = SessionShm::create_session_mapping(
            &env.dir,
            &mut env.mappings,
            &mut env.fd_core,
            &mut env.store,
            &env.ns,
            &mut env.sync,
        )
        .unwrap();
        assert_eq!(sess.obj(), sess_obj);

        let slot = sess.alloc_shared_object(64).expect("alloc shared_object_t");
        assert_ne!(slot.id(), 0);
        assert!(slot.offset() >= SESSION_SHM_SIZE as u64);
        assert_eq!(slot.read_seq() & 1, 0);
        assert_eq!(slot.read_id(), slot.id());

        let sfd = sess.backing_fd();
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
        let map_off = (slot.offset() as usize / page_size) * page_size;
        let in_page = slot.offset() as usize - map_off;
        let sro = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page_size,
                libc::PROT_READ,
                libc::MAP_SHARED,
                sfd,
                map_off as libc::off_t,
            )
        };
        assert_ne!(sro, libc::MAP_FAILED);
        unsafe {
            let base = sro.cast::<u8>().add(in_page);
            let seq = (*(base.cast::<AtomicI64>())).load(Ordering::Acquire);
            let id = (*(base.add(8).cast::<AtomicU64>())).load(Ordering::Acquire);
            assert_eq!(seq & 1, 0);
            assert_eq!(id, slot.id());
        }

        sess.free_shared_object(&slot);
        assert_eq!(slot.read_seq() & 1, 0);
        assert_eq!(slot.read_id(), 0);

        unsafe {
            libc::munmap(sro, page_size);
        }

        let empty_prefix = env.dir.join("empty-prefix");
        fs::create_dir_all(&empty_prefix).unwrap();
        let intl_obj = load_intl_mapping(
            &empty_prefix,
            &env.dir,
            true,
            &mut env.mappings,
            &mut env.fd_core,
            &mut env.store,
            &env.ns,
            &mut env.sync,
        )
        .unwrap();
        let resolved = env
            .ns
            .resolve_path(
                &env.store,
                None,
                &ascii_to_utf16(r"\NLS\NlsSectionLANG_INTL"),
                true,
                false,
            )
            .unwrap();
        assert_eq!(resolved.object, intl_obj);

        assert_eq!(
            env.ns
                .resolve_path(
                    &env.store,
                    None,
                    &ascii_to_utf16(r"\KernelObjects\__wine_user_shared_data"),
                    true,
                    false
                )
                .unwrap()
                .object,
            usd_obj
        );
        assert_eq!(
            env.ns
                .resolve_path(
                    &env.store,
                    None,
                    &ascii_to_utf16(r"\KernelObjects\__wine_session"),
                    true,
                    false
                )
                .unwrap()
                .object,
            sess_obj
        );
    }

    #[test]
    fn fix_round_1_overflow_seqlock_stale_free_and_permanent_error_cleanup() {
        let mut env = TestEnv::new("fix-r1-shm");
        let (_sess_obj, mut sess) = SessionShm::create_session_mapping(
            &env.dir,
            &mut env.mappings,
            &mut env.fd_core,
            &mut env.store,
            &env.ns,
            &mut env.sync,
        )
        .unwrap();

        // Item 1: usize::MAX / usize::MAX - 10 overflow returns None without panic.
        assert!(sess.alloc_shared_object(usize::MAX).is_none());
        assert!(sess.alloc_shared_object(usize::MAX - 10).is_none());
        assert!(sess.alloc_shared_object(usize::MAX - SHARED_OBJECT_HEADER_SIZE).is_none());

        // Item 2: write_with & invalidate_shared_object preserve even seqlock,
        // including recovery if seq is observed odd.
        let mut slot = sess.alloc_shared_object(64).unwrap();
        let seq_before = slot.read_seq();
        assert_eq!(seq_before & 1, 0);
        slot.write_with(|buf| {
            buf[0..4].copy_from_slice(&0xCAFE_BABEu32.to_le_bytes());
        });
        assert_eq!(slot.read_seq(), seq_before + 2);
        let old_id = slot.id();
        sess.invalidate_shared_object(&mut slot);
        assert_ne!(slot.id(), old_id);
        assert_eq!(slot.read_id(), slot.id());
        assert_eq!(slot.read_seq() & 1, 0);

        unsafe {
            (*(slot.ptr.cast::<AtomicI64>())).store(9, Ordering::Release);
        }
        slot.write_with(|buf| buf[4] = 0x5A);
        assert_eq!(slot.read_seq(), 10);

        // Item 4: stale SharedObjRef cannot free a reallocated slot.
        let stale = SharedObjRef {
            offset: slot.offset(),
            id: slot.id(),
            size: slot.shm_size(),
            ptr: slot.ptr,
        };
        sess.free_shared_object(&slot);
        let realloc = sess.alloc_shared_object(64).unwrap();
        assert_eq!(realloc.offset(), stale.offset());
        assert_ne!(realloc.id(), stale.id());
        sess.free_shared_object(&stale);
        assert_eq!(realloc.read_id(), realloc.id());
        assert_eq!(realloc.read_seq() & 1, 0);

        // Item 7: OBJ_PERMANENT create_mapping failing alloc_handle_in_process must not leak.
        let before_sections = env.store.type_info(ObjectTypeId::Section).obj_count;
        env.procs.get_mut(env.pid).unwrap().handles =
            crate::standalone::handle::HandleTable::with_max_entries(0);
        let oa = build_objattr(
            0,
            OBJ_CASE_INSENSITIVE | crate::protocol::OBJ_PERMANENT,
            r"\BaseNamedObjects\TempPermFail",
        );
        let perm_rep = env.mappings.create_mapping(
            &mut env.fd_core,
            &mut env.store,
            &env.ns,
            &mut env.sync,
            &mut env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::CreateMapping,
                &CreateMappingRequest {
                    access: SECTION_ALL_ACCESS,
                    flags: SEC_COMMIT,
                    file_access: 0,
                    size: 0x1000,
                    file_handle: 0,
                    ..Default::default()
                },
                oa,
            ),
        );
        assert_ne!(perm_rep.error(), STATUS_SUCCESS);
        assert_eq!(
            env.store.type_info(ObjectTypeId::Section).obj_count,
            before_sections
        );
        assert!(
            env.ns
                .resolve_path(
                    &env.store,
                    None,
                    &ascii_to_utf16(r"\BaseNamedObjects\TempPermFail"),
                    true,
                    false
                )
                .is_err()
        );
    }

    #[test]
    fn fix_round_1_shared_section_hostile_oom_streaming_and_unmap_exe_file() {
        let mut env = TestEnv::new("fix-r1-pe");

        // Item 3a: Hostile shared writable section with huge VirtualSize / SizeOfRawData
        // returns STATUS_INVALID_FILE_FOR_SECTION cleanly without OOM/panic.
        let mut hostile = build_minimal_pe(true, true, true, true, true, None);
        let sec1 = 0x80 + 4 + 20 + 240 + 40;
        hostile[sec1 + 8..sec1 + 12].copy_from_slice(&0x2000_0000u32.to_le_bytes()); // VirtualSize = 512 MiB
        hostile[sec1 + 16..sec1 + 20].copy_from_slice(&0x2000_0000u32.to_le_bytes()); // SizeOfRawData = 512 MiB
        let hostile_path = env.dir.join("hostile_shared.dll");
        fs::write(&hostile_path, hostile).unwrap();
        let hostile_fh = env.open_file_handle(&hostile_path, r"\??\C:\hostile.dll", FILE_READ_DATA);
        let hostile_rep = env.mappings.create_mapping(
            &mut env.fd_core,
            &mut env.store,
            &env.ns,
            &mut env.sync,
            &mut env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::CreateMapping,
                &CreateMappingRequest {
                    access: SECTION_ALL_ACCESS,
                    flags: SEC_IMAGE,
                    file_access: FILE_READ_DATA,
                    size: 0,
                    file_handle: hostile_fh,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(hostile_rep.error(), STATUS_INVALID_FILE_FOR_SECTION);

        // Item 3b: Valid shared writable section > 64 KiB (96 KiB) streams accurately.
        let big_sz = 96 * 1024usize;
        let mut big = build_minimal_pe(true, true, true, true, true, None);
        big.resize(0x600 + big_sz, 0);
        let opt = 0x80 + 4 + 20;
        big[opt + 56..opt + 60].copy_from_slice(&((0x2000 + big_sz) as u32).to_le_bytes()); // SizeOfImage
        big[sec1 + 8..sec1 + 12].copy_from_slice(&(big_sz as u32).to_le_bytes());
        big[sec1 + 16..sec1 + 20].copy_from_slice(&(big_sz as u32).to_le_bytes());
        for (i, b) in big[0x600..0x600 + big_sz].iter_mut().enumerate() {
            *b = ((i * 31 + 7) & 0xFF) as u8;
        }
        let big_path = env.dir.join("big_shared.dll");
        fs::write(&big_path, &big).unwrap();
        let big_fh = env.open_file_handle(&big_path, r"\??\C:\big.dll", FILE_READ_DATA);
        let big_rep = env.mappings.create_mapping(
            &mut env.fd_core,
            &mut env.store,
            &env.ns,
            &mut env.sync,
            &mut env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::CreateMapping,
                &CreateMappingRequest {
                    access: SECTION_ALL_ACCESS,
                    flags: SEC_IMAGE,
                    file_access: FILE_READ_DATA,
                    size: 0,
                    file_handle: big_fh,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(big_rep.error(), STATUS_SUCCESS);
        let big_map_h = decode_reply::<CreateMappingReply>(&big_rep).handle;
        let mut gi_req = encode_req(
            RequestCode::GetMappingInfo,
            &GetMappingInfoRequest {
                handle: big_map_h,
                access: SECTION_QUERY | SECTION_MAP_READ,
                ..Default::default()
            },
            Vec::new(),
        );
        gi_req.fixed[8..12].copy_from_slice(&4096u32.to_ne_bytes());
        let gi_rep = env.mappings.get_mapping_info(
            &env.fd_core,
            &mut env.store,
            &mut env.procs,
            &env.threads,
            env.tid,
            &gi_req,
        );
        assert_eq!(gi_rep.error(), STATUS_SUCCESS);
        let sf_h = decode_reply::<GetMappingInfoReply>(&gi_rep).shared_file;
        assert_ne!(sf_h, 0);
        let sf_obj = env.procs.get(env.pid).unwrap().handles.get(sf_h).unwrap().obj;
        let ObjectKind::File(sf_fd_id) = env.store.get(sf_obj).unwrap().kind else {
            panic!("shared_file must be File object");
        };
        let sf_raw = env.fd_core.get_unix_fd(sf_fd_id).unwrap();
        let mut got = vec![0u8; big_sz];
        pread_full(sf_raw, &mut got, 0).unwrap();
        assert_eq!(&got[..], &big[0x600..0x600 + big_sz]);

        // Item 5: Unmapping a secondary view sharing exe_file FdId must NOT clear proc.exe_file.
        let exe_path = env.dir.join("main.exe");
        fs::write(
            &exe_path,
            build_minimal_pe(true, false, true, true, false, None),
        )
        .unwrap();
        let exe_fh = env.open_file_handle(&exe_path, r"\??\C:\main.exe", GENERIC_READ);
        let exe_map_rep = env.mappings.create_mapping(
            &mut env.fd_core,
            &mut env.store,
            &env.ns,
            &mut env.sync,
            &mut env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::CreateMapping,
                &CreateMappingRequest {
                    access: SECTION_ALL_ACCESS,
                    flags: SEC_IMAGE,
                    file_access: FILE_READ_DATA,
                    size: 0,
                    file_handle: exe_fh,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(exe_map_rep.error(), STATUS_SUCCESS);
        let exe_map_h = decode_reply::<CreateMappingReply>(&exe_map_rep).handle;

        let _ = env.mappings.map_image_view(
            &env.fd_core,
            &env.store,
            &mut env.procs,
            &mut env.threads,
            env.tid,
            &encode_req(
                RequestCode::MapImageView,
                &MapImageViewRequest {
                    mapping: exe_map_h,
                    base: 0x0000_0001_4000_0000,
                    size: 0x3000,
                    offset: 0,
                    entry: 0x1234,
                    machine: IMAGE_FILE_MACHINE_AMD64,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        let exe_fd = env.procs.get(env.pid).unwrap().exe_file.expect("exe_file set");
        env.procs.get_mut(env.pid).unwrap().startup_state = StartupState::Done;
        let _ = env.mappings.map_image_view(
            &env.fd_core,
            &env.store,
            &mut env.procs,
            &mut env.threads,
            env.tid,
            &encode_req(
                RequestCode::MapImageView,
                &MapImageViewRequest {
                    mapping: exe_map_h,
                    base: 0x0000_0001_5000_0000,
                    size: 0x3000,
                    offset: 0,
                    entry: 0x1234,
                    machine: IMAGE_FILE_MACHINE_AMD64,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        let (u2, _) = env.mappings.unmap_view(
            &mut env.fd_core,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
            &mut env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::UnmapView,
                &UnmapViewRequest {
                    base: 0x0000_0001_5000_0000,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(u2.error(), STATUS_SUCCESS);
        assert_eq!(env.procs.get(env.pid).unwrap().exe_file, Some(exe_fd));
        let (u1, _) = env.mappings.unmap_view(
            &mut env.fd_core,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
            &mut env.procs,
            &env.threads,
            env.tid,
            &encode_req(
                RequestCode::UnmapView,
                &UnmapViewRequest {
                    base: 0x0000_0001_4000_0000,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(u1.error(), STATUS_SUCCESS);
        assert_eq!(env.procs.get(env.pid).unwrap().exe_file, None);
    }
}
