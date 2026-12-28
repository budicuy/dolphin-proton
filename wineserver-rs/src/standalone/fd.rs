use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::protocol::{
    AddFdCompletionRequest, DELETE, FILE_APPEND_DATA, FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE,
    FILE_EXECUTE, FILE_NO_INTERMEDIATE_BUFFERING, FILE_NON_DIRECTORY_FILE, FILE_RANDOM_ACCESS,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_READ_EA, FILE_SEQUENTIAL_ONLY, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS,
    FILE_SKIP_SET_EVENT_ON_HANDLE, FILE_SYNCHRONOUS_IO_ALERT, FILE_SYNCHRONOUS_IO_NONALERT,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, FILE_WRITE_THROUGH,
    GetHandleFdReply, GetHandleFdRequest, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW,
    STATUS_CANNOT_DELETE, STATUS_DIRECTORY_NOT_EMPTY, STATUS_FILE_IS_A_DIRECTORY,
    STATUS_FILE_LOCK_CONFLICT, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_DEVICE_REQUEST,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NOT_A_DIRECTORY,
    STATUS_NOT_IMPLEMENTED, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_INVALID,
    STATUS_OBJECT_TYPE_MISMATCH, STATUS_PENDING, STATUS_SHARING_VIOLATION, STATUS_SUCCESS, SetCompletionInfoRequest, SetFdCompletionModeRequest, SetFdDispInfoRequest,
    SetFdEofInfoRequest, SetFdNameInfoRequest, errno_to_ntstatus,
};
use crate::standalone::completion::{
    CompletionEngine, CompletionPacket, IO_COMPLETION_MODIFY_STATE,
};
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};
use crate::standalone::process::{ProcessTable, Slab, resolve_handle};
use crate::standalone::select::{SelectEngine, WaitWakeup};
use crate::standalone::sync::{InprocSyncHandle, SyncEngine};
use crate::standalone::thread::ThreadTable;

pub type FdId = usize;
type LockId = usize;

// `enum server_fd_type` (include/wine/server_protocol.h)
pub const FD_TYPE_INVALID: i32 = 0;
pub const FD_TYPE_FILE: i32 = 1;
pub const FD_TYPE_DIR: i32 = 2;
pub const FD_TYPE_SOCKET: i32 = 3;
pub const FD_TYPE_SERIAL: i32 = 4;
pub const FD_TYPE_CHAR: i32 = 5;
pub const FD_TYPE_DEVICE: i32 = 6;

// `FILE_DISPOSITION_*` (include/winternl.h)
pub const FILE_DISPOSITION_DO_NOT_DELETE: u32 = 0x0000_0000;
pub const FILE_DISPOSITION_DELETE: u32 = 0x0000_0001;
pub const FILE_DISPOSITION_POSIX_SEMANTICS: u32 = 0x0000_0002;
pub const FILE_DISPOSITION_FORCE_IMAGE_SECTION_CHECK: u32 = 0x0000_0004;
pub const FILE_DISPOSITION_ON_CLOSE: u32 = 0x0000_0008;
pub const FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE: u32 = 0x0000_0010;

// `FILE_RENAME_*` (include/winternl.h)
pub const FILE_RENAME_REPLACE_IF_EXISTS: u32 = 0x0000_0001;
pub const FILE_RENAME_IGNORE_READONLY_ATTRIBUTE: u32 = 0x0000_0040;

// Internal mapping access bits (server/file.h)
pub const FILE_MAPPING_IMAGE: u32 = 0x8000_0000;
pub const FILE_MAPPING_WRITE: u32 = 0x4000_0000;
pub const FILE_MAPPING_ACCESS: u32 = 0x2000_0000;

// Unix open-mode helper masks (server/file.h)
pub const FILE_UNIX_READ_ACCESS: u32 = FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA;
pub const FILE_UNIX_WRITE_ACCESS: u32 =
    FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;

// `FILE_SKIP_*` (include/winternl.h)
pub const FILE_SKIP_SET_USER_EVENT_ON_FAST_IO: u32 = 0x0000_0004;

// `FILE_INFORMATION_CLASS` (include/winternl.h)
pub const FILE_ACCESS_INFORMATION_CLASS: u32 = 8;
pub const FILE_MODE_INFORMATION_CLASS: u32 = 16;
pub const FILE_IO_COMPLETION_NOTIFICATION_INFORMATION_CLASS: u32 = 41;
pub const WINE_FILE_UNIX_NAME_INFORMATION_CLASS: u32 = 1000;

// `FS_INFORMATION_CLASS` (include/winternl.h)
pub const FILE_FS_VOLUME_INFORMATION_CLASS: u32 = 1;
pub const FILE_FS_SIZE_INFORMATION_CLASS: u32 = 3;
pub const FILE_FS_DEVICE_INFORMATION_CLASS: u32 = 4;
pub const FILE_FS_ATTRIBUTE_INFORMATION_CLASS: u32 = 5;

// Volume attribute flags (include/winnt.h)
pub const FILE_CASE_SENSITIVE_SEARCH: u32 = 0x0000_0001;
pub const FILE_CASE_PRESERVED_NAMES: u32 = 0x0000_0002;
pub const FILE_UNICODE_ON_DISK: u32 = 0x0000_0004;
pub const FILE_PERSISTENT_ACLS: u32 = 0x0000_0008;
pub const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;

pub const FILE_DEVICE_DISK: u32 = 0x0000_0007;
pub const FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL: u32 = 0x0002_0000;
pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;

// Additional NTSTATUS codes (include/ntstatus.h)
pub const STATUS_OBJECT_PATH_SYNTAX_BAD: u32 = 0xC000_003B;
pub const STATUS_BAD_DEVICE_TYPE: u32 = 0xC000_00CB;
pub const STATUS_USER_MAPPED_FILE: u32 = 0xC000_0243;
pub const STATUS_VOLUME_DISMOUNTED: u32 = 0xC000_026E;

const FILE_MODE_INFO_MASK: u32 = FILE_WRITE_THROUGH
    | FILE_SEQUENTIAL_ONLY
    | FILE_NO_INTERMEDIATE_BUFFERING
    | FILE_SYNCHRONOUS_IO_ALERT
    | FILE_SYNCHRONOUS_IO_NONALERT;

const COMP_MODE_MASK: u32 = FILE_SKIP_COMPLETION_PORT_ON_SUCCESS
    | FILE_SKIP_SET_EVENT_ON_HANDLE
    | FILE_SKIP_SET_USER_EVENT_ON_FAST_IO;

const FLOPPY_MAJOR: u64 = 2;
const FS_ISO9660: i64 = 0x9660;
const FS_SUPERMOUNT: i64 = 0x9fa1;
const FS_UDF: i64 = 0x1501_3346;
const FS_MSDOS: i64 = 0x4d44;

const MAX_UNIX_OFFSET_INIT: u64 = (1u64 << (8 * std::mem::size_of::<libc::off_t>() - 1)) - 1;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum FdOwner {
    RegularFile,
    Directory(usize),
    UnixDevice,
    Mapping(usize),
    PipeServer(usize),
    PipeEnd(usize),
    Socket(usize),
    DeviceFile(usize),
    Console(usize),
    ConsoleServer(usize),
    ScreenBuffer(usize),
    ConsoleInput(usize),
    ConsoleOutput(usize),
    D3dkmt(usize),
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum FdEpollOp {
    Add {
        fd_id: FdId,
        unix_fd: RawFd,
        events: u32,
    },
    Mod {
        fd_id: FdId,
        unix_fd: RawFd,
        events: u32,
    },
    Del {
        fd_id: FdId,
        unix_fd: RawFd,
    },
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
struct InodeKey {
    dev: u64,
    ino: u64,
}

struct DeviceInfo {
    removable: bool,
    inode_count: usize,
}

struct ClosedFd {
    unix_fd: Option<OwnedFd>,
    disp_flags: u32,
    unix_name: Option<Vec<u8>>,
    defer_close_for_epoll: bool,
}

struct InodeEntry {
    dev: u64,
    ino: u64,
    open_fds: Vec<FdId>,
    locks: Vec<LockId>,
    closed: Vec<ClosedFd>,
}

struct FileLock {
    id: LockId,
    fd_id: FdId,
    inode_key: InodeKey,
    pid: u32,
    start: u64,
    end: u64,
    shared: bool,
    event_obj: Option<ObjectId>,
}

struct FdEntry {
    owner: FdOwner,
    unix_fd: Option<OwnedFd>,
    inode_key: Option<InodeKey>,
    unix_name: Option<Vec<u8>>,
    nt_name: Vec<u16>,
    fd_type: i32,
    access: u32,
    sharing: u32,
    options: u32,
    mode: u32,
    uid: u32,
    disp_flags: u32,
    no_fd_status: u32,
    cacheable: bool,
    fs_locks: bool,
    signaled: bool,
    poll_events: Option<u32>,
    sync: Option<InprocSyncHandle>,
    locks: Vec<LockId>,
    completion: Option<ObjectId>,
    comp_key: u64,
    comp_flags: u32,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum UnixLockAction {
    Done,
    Retry,
    Err(u32),
}

pub struct FdCore {
    fds: Slab<FdEntry>,
    inodes: HashMap<InodeKey, InodeEntry>,
    devices: HashMap<u64, DeviceInfo>,
    locks: Slab<FileLock>,
    pending_epoll_ops: Vec<FdEpollOp>,
    pending_close_fds: Vec<OwnedFd>,
    max_unix_offset: u64,
}

impl Default for FdCore {
    fn default() -> Self {
        Self::new()
    }
}

pub fn is_file_executable(name: &[u8]) -> bool {
    if name.len() < 4 {
        return false;
    }
    let tail = &name[name.len() - 4..];
    tail.eq_ignore_ascii_case(b".exe") || tail.eq_ignore_ascii_case(b".com")
}

pub fn fd_id_from_obj(store: &ObjectStore, obj: ObjectId) -> Result<FdId, u32> {
    let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    match hdr.kind {
        ObjectKind::File(id) | ObjectKind::Dir(id) => Ok(id),
        _ => Err(STATUS_OBJECT_TYPE_MISMATCH),
    }
}

fn resolve_fd_handle(
    store: &ObjectStore,
    procs: &ProcessTable,
    threads: &ThreadTable,
    cur_tid: u32,
    handle: u32,
    required_access: u32,
) -> Result<(FdId, ObjectId, u32), u32> {
    let (obj, access) = resolve_handle(procs, threads, cur_tid, handle)?;
    if required_access != 0 && (access & required_access) != required_access {
        return Err(STATUS_ACCESS_DENIED);
    }
    let fd_id = fd_id_from_obj(store, obj)?;
    Ok((fd_id, obj, access))
}

fn fd_type_from_mode(mode: u32) -> i32 {
    let fmt = mode & libc::S_IFMT;
    if fmt == libc::S_IFREG || fmt == libc::S_IFBLK {
        FD_TYPE_FILE
    } else if fmt == libc::S_IFDIR {
        FD_TYPE_DIR
    } else if fmt == libc::S_IFSOCK {
        FD_TYPE_SOCKET
    } else {
        FD_TYPE_CHAR
    }
}

fn is_device_removable(dev: u64, unix_fd: RawFd) -> bool {
    // Match Linux `major(dev) == FLOPPY_MAJOR` using glibc/Linux encoding.
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    if major == FLOPPY_MAJOR {
        return true;
    }
    let mut stfs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(unix_fd, &mut stfs) } == -1 {
        return false;
    }
    let ftype = stfs.f_type as i64;
    ftype == FS_ISO9660 || ftype == FS_SUPERMOUNT || ftype == FS_UDF
}

fn join_unix_name(root_name: Option<&[u8]>, name: &[u8]) -> Vec<u8> {
    let Some(base) = root_name else {
        return name.to_vec();
    };
    let mut rel = name;
    if rel == b"." {
        rel = b"";
    } else if let Some(stripped) = rel.strip_prefix(b"./") {
        rel = stripped;
    }
    let mut out = Vec::with_capacity(base.len() + 1 + rel.len());
    out.extend_from_slice(base);
    if !rel.is_empty() && !rel.starts_with(b"/") && !base.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(rel);
    out
}

fn canonicalize_or_keep(path_bytes: &[u8]) -> Vec<u8> {
    let path = Path::new(std::ffi::OsStr::from_bytes(path_bytes));
    match fs::canonicalize(path) {
        Ok(p) => p.into_os_string().into_vec_bytes_compat(),
        Err(_) => path_bytes.to_vec(),
    }
}

trait IntoVecBytesCompat {
    fn into_vec_bytes_compat(self) -> Vec<u8>;
}

impl IntoVecBytesCompat for std::ffi::OsString {
    fn into_vec_bytes_compat(self) -> Vec<u8> {
        use std::os::unix::ffi::OsStringExt;
        self.into_vec()
    }
}

fn join_nt_name(root_name: Option<&[u16]>, name: &[u16]) -> Vec<u16> {
    let Some(base) = root_name else {
        return name.to_vec();
    };
    let dot = b'.' as u16;
    let bs = b'\\' as u16;
    let mut rel = name;
    if rel.len() == 1 && rel[0] == dot {
        rel = &[];
    } else if rel.len() >= 2 && rel[0] == dot && rel[1] == bs {
        rel = &rel[2..];
    }
    let mut out = Vec::with_capacity(base.len() + 1 + rel.len());
    out.extend_from_slice(base);
    if !rel.is_empty() && rel[0] != bs && out.last().copied() != Some(bs) {
        out.push(bs);
    }
    out.extend_from_slice(rel);
    out
}

fn fstat_fd(raw_fd: RawFd) -> Result<libc::stat, u32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(raw_fd, &mut st) } == -1 {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return Err(errno_to_ntstatus(err));
    }
    Ok(st)
}

fn is_dir_empty(raw_fd: RawFd) -> Result<bool, u32> {
    let dup_fd = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return Err(errno_to_ntstatus(err));
    }
    let dir = unsafe { libc::fdopendir(dup_fd) };
    if dir.is_null() {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        unsafe { libc::close(dup_fd) };
        return Err(errno_to_ntstatus(err));
    }
    unsafe { libc::rewinddir(dir) };
    let mut empty = true;
    loop {
        let de = unsafe { libc::readdir(dir) };
        if de.is_null() {
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*de).d_name.as_ptr()) }.to_bytes();
        if name != b"." && name != b".." {
            empty = false;
            break;
        }
    }
    unsafe { libc::closedir(dir) };
    Ok(empty)
}

fn unlink_closed_fd(dev: u64, ino: u64, unix_name: &[u8]) {
    let Ok(cpath) = CString::new(unix_name) else {
        return;
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(cpath.as_ptr(), &mut st) } == 0
        && st.st_dev == dev
        && st.st_ino == ino
    {
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            unsafe { libc::rmdir(cpath.as_ptr()) };
        } else {
            unsafe { libc::unlink(cpath.as_ptr()) };
        }
    }
}

fn grow_file(raw_fd: RawFd, new_size: u64) -> Result<(), u32> {
    if new_size > MAX_UNIX_OFFSET_INIT {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let size = new_size as libc::off_t;
    if size > 0 {
        let zero: u8 = 0;
        let ret = unsafe { libc::pwrite(raw_fd, (&zero as *const u8).cast(), 1, size - 1) };
        if ret == -1 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            return Err(errno_to_ntstatus(err));
        }
    }
    if unsafe { libc::ftruncate(raw_fd, size) } == -1 {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return Err(errno_to_ntstatus(err));
    }
    Ok(())
}

#[inline]
fn lock_overlaps(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    if a_end != 0 && b_start >= a_end {
        return false;
    }
    if b_end != 0 && a_start >= b_end {
        return false;
    }
    true
}

fn classify_unix_lock_errno(
    err: i32,
    fs_locks: &mut bool,
    lock_type: &mut i16,
    max_unix_offset: &mut u64,
    probe_getlk: impl FnOnce() -> bool,
) -> UnixLockAction {
    match err {
        libc::EACCES => {
            if probe_getlk() {
                UnixLockAction::Err(STATUS_FILE_LOCK_CONFLICT)
            } else {
                *fs_locks = false;
                UnixLockAction::Done
            }
        }
        libc::EIO | libc::ENOLCK | libc::EOPNOTSUPP | libc::ENOSYS => {
            *fs_locks = false;
            UnixLockAction::Done
        }
        libc::EAGAIN => UnixLockAction::Err(STATUS_FILE_LOCK_CONFLICT),
        libc::EBADF => {
            if *lock_type == libc::F_WRLCK as i16 {
                *lock_type = libc::F_RDLCK as i16;
                UnixLockAction::Retry
            } else {
                UnixLockAction::Err(STATUS_ACCESS_DENIED)
            }
        }
        libc::EOVERFLOW | libc::EINVAL => {
            if *max_unix_offset > i32::MAX as u64 {
                *max_unix_offset = i32::MAX as u64;
                UnixLockAction::Retry
            } else {
                UnixLockAction::Err(errno_to_ntstatus(err))
            }
        }
        _ => UnixLockAction::Err(errno_to_ntstatus(err)),
    }
}

fn lock_fd_unix_conflict_result(err: u32, wait: bool) -> u32 {
    if err == STATUS_FILE_LOCK_CONFLICT && wait {
        STATUS_PENDING
    } else {
        err
    }
}

fn subtract_locks_from_range(start: u64, end: u64, active: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut holes = vec![(start, end)];
    for &(ls, le) in active {
        if ls == le {
            continue;
        }
        let mut next = Vec::with_capacity(holes.len() + 1);
        for (hs, he) in holes {
            if he <= ls || (le != 0 && hs >= le) {
                next.push((hs, he));
                continue;
            }
            if hs >= ls {
                if le != 0 && le < he {
                    next.push((le, he));
                }
            } else if le == 0 || he <= le {
                next.push((hs, ls));
            } else {
                next.push((hs, ls));
                next.push((le, he));
            }
        }
        holes = next;
        if holes.is_empty() {
            break;
        }
    }
    holes
}

fn decode_utf16_bytes(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&b| u16::from_ne_bytes(b))
        .collect()
}

fn encode_utf16_ascii(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for b in s.bytes() {
        out.extend_from_slice(&(b as u16).to_le_bytes());
    }
    out
}

impl FdCore {
    pub fn new() -> Self {
        Self {
            fds: Slab::default(),
            inodes: HashMap::new(),
            devices: HashMap::new(),
            locks: Slab::default(),
            pending_epoll_ops: Vec::new(),
            pending_close_fds: Vec::new(),
            max_unix_offset: MAX_UNIX_OFFSET_INIT,
        }
    }

    fn get_or_insert_device(&mut self, dev: u64, unix_fd: RawFd) -> bool {
        if let Some(d) = self.devices.get_mut(&dev) {
            d.inode_count += 1;
            return d.removable;
        }
        let removable = is_device_removable(dev, unix_fd);
        self.devices.insert(
            dev,
            DeviceInfo {
                removable,
                inode_count: 1,
            },
        );
        removable
    }

    fn check_sharing(
        &self,
        inode_key: InodeKey,
        access: u32,
        sharing: u32,
        open_flags: i32,
        options: u32,
    ) -> Result<(), u32> {
        let read_access = FILE_READ_DATA | FILE_EXECUTE;
        let write_access = FILE_WRITE_DATA | FILE_APPEND_DATA;
        let all_access = read_access | write_access | DELETE;

        let mut existing_sharing = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let mut existing_access = 0u32;

        if let Some(inode) = self.inodes.get(&inode_key) {
            for &other_id in &inode.open_fds {
                if let Some(other) = self.fds.get(other_id) {
                    if (other.access & all_access) != 0 {
                        existing_sharing &= other.sharing;
                    }
                    existing_access |= other.access;
                }
            }
        }

        if ((access & read_access) != 0 && (existing_sharing & FILE_SHARE_READ) == 0)
            || ((access & write_access) != 0 && (existing_sharing & FILE_SHARE_WRITE) == 0)
            || ((access & DELETE) != 0 && (existing_sharing & FILE_SHARE_DELETE) == 0)
        {
            return Err(STATUS_SHARING_VIOLATION);
        }
        if ((existing_access & FILE_MAPPING_WRITE) != 0 && (sharing & FILE_SHARE_WRITE) == 0)
            || ((existing_access & FILE_MAPPING_IMAGE) != 0 && (access & FILE_WRITE_DATA) != 0)
        {
            return Err(STATUS_SHARING_VIOLATION);
        }
        if (existing_access & FILE_MAPPING_IMAGE) != 0 && (options & FILE_DELETE_ON_CLOSE) != 0 {
            return Err(STATUS_CANNOT_DELETE);
        }
        if (existing_access & FILE_MAPPING_ACCESS) != 0 && (open_flags & libc::O_TRUNC) != 0 {
            return Err(STATUS_USER_MAPPED_FILE);
        }
        if (access & all_access) == 0 {
            return Ok(());
        }
        if ((existing_access & read_access) != 0 && (sharing & FILE_SHARE_READ) == 0)
            || ((existing_access & write_access) != 0 && (sharing & FILE_SHARE_WRITE) == 0)
            || ((existing_access & DELETE) != 0 && (sharing & FILE_SHARE_DELETE) == 0)
        {
            return Err(STATUS_SHARING_VIOLATION);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_unix_fd(
        &mut self,
        root_fd: Option<FdId>,
        unix_path: &Path,
        nt_name: Vec<u16>,
        mut flags: i32,
        mode: u32,
        access: u32,
        sharing: u32,
        options: u32,
        owner: FdOwner,
        sync: &mut SyncEngine,
    ) -> Result<FdId, u32> {
        if ((options & FILE_DELETE_ON_CLOSE) != 0 && (access & DELETE) == 0)
            || ((options & FILE_DIRECTORY_FILE) != 0 && (flags & libc::O_TRUNC) != 0)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }

        let name_bytes = unix_path.as_os_str().as_bytes();
        if name_bytes.is_empty() {
            return Err(STATUS_OBJECT_PATH_SYNTAX_BAD);
        }
        let cpath = CString::new(name_bytes).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;

        let (dirfd, root_unix_name, root_nt_name) = if let Some(rid) = root_fd {
            let root = self.fds.get(rid).ok_or(STATUS_INVALID_HANDLE)?;
            let raw = root
                .unix_fd
                .as_ref()
                .map(AsRawFd::as_raw_fd)
                .ok_or(root.no_fd_status)?;
            (raw, root.unix_name.clone(), Some(root.nt_name.clone()))
        } else {
            (libc::AT_FDCWD, None, None)
        };

        let orig_flags = flags;
        if (options & FILE_DIRECTORY_FILE) != 0 && (flags & libc::O_CREAT) != 0 {
            if unsafe { libc::mkdirat(dirfd, cpath.as_ptr(), mode as libc::mode_t) } == -1 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                if err != libc::EEXIST || (flags & libc::O_EXCL) != 0 {
                    return Err(errno_to_ntstatus(err));
                }
            }
            flags &= !(libc::O_CREAT | libc::O_EXCL | libc::O_TRUNC);
        }

        let rw_mode = if (access & FILE_UNIX_WRITE_ACCESS) != 0
            && (options & FILE_DIRECTORY_FILE) == 0
        {
            if (access & FILE_UNIX_READ_ACCESS) != 0 {
                libc::O_RDWR
            } else {
                libc::O_WRONLY
            }
        } else {
            libc::O_RDONLY
        };

        let mut raw_fd = unsafe {
            libc::openat(
                dirfd,
                cpath.as_ptr(),
                rw_mode | (flags & !libc::O_TRUNC) | libc::O_CLOEXEC,
                mode as libc::mode_t,
            )
        };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let mut has_stat = false;

        if raw_fd == -1 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if err == libc::EISDIR
                && ((access & FILE_UNIX_WRITE_ACCESS) != 0 || (flags & libc::O_CREAT) != 0)
            {
                raw_fd = unsafe {
                    libc::openat(
                        dirfd,
                        cpath.as_ptr(),
                        libc::O_RDONLY
                            | (flags & !(libc::O_TRUNC | libc::O_CREAT | libc::O_EXCL))
                            | libc::O_CLOEXEC,
                        mode as libc::mode_t,
                    )
                };
            }
            if raw_fd == -1 && (err == libc::EOPNOTSUPP || err == libc::ENXIO) {
                if unsafe { libc::fstatat(dirfd, cpath.as_ptr(), &mut st, 0) } == 0
                    && (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK
                    && (options & FILE_DELETE_ON_CLOSE) != 0
                {
                    has_stat = true;
                } else {
                    return Err(errno_to_ntstatus(err));
                }
            } else if raw_fd == -1 {
                let final_err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(err);
                if (final_err == libc::ENOENT
                    || (final_err == libc::ENOTDIR && (options & FILE_DIRECTORY_FILE) == 0))
                    && name_bytes.ends_with(b"/")
                {
                    return Err(STATUS_OBJECT_NAME_INVALID);
                }
                return Err(errno_to_ntstatus(final_err));
            }
        }

        let unix_fd = if raw_fd >= 0 {
            Some(unsafe { OwnedFd::from_raw_fd(raw_fd) })
        } else {
            None
        };

        if let Some(ref owned) = unix_fd {
            st = fstat_fd(owned.as_raw_fd())?;
            has_stat = true;
        }
        let st_mode = if has_stat { st.st_mode } else { 0 };
        let st_uid = if has_stat { st.st_uid } else { u32::MAX };
        let fmt = st_mode & libc::S_IFMT;

        let joined_unix = join_unix_name(root_unix_name.as_deref(), name_bytes);
        let unix_name = Some(canonicalize_or_keep(&joined_unix));
        let full_nt_name = join_nt_name(root_nt_name.as_deref(), &nt_name);

        let (inode_key, cacheable, disp_flags) = if has_stat
            && (fmt == libc::S_IFREG || fmt == libc::S_IFDIR || fmt == libc::S_IFSOCK)
        {
            if (options & FILE_DIRECTORY_FILE) != 0 && fmt != libc::S_IFDIR {
                return Err(STATUS_NOT_A_DIRECTORY);
            }
            if (options & FILE_NON_DIRECTORY_FILE) != 0 && fmt == libc::S_IFDIR {
                return Err(STATUS_FILE_IS_A_DIRECTORY);
            }
            let key = InodeKey {
                dev: st.st_dev,
                ino: st.st_ino,
            };
            self.check_sharing(key, access, sharing, orig_flags, options)?;
            if (options & FILE_DELETE_ON_CLOSE) != 0
                && (orig_flags & libc::O_CREAT) == 0
                && (st_mode & 0o222) == 0
            {
                return Err(STATUS_CANNOT_DELETE);
            }
            if (orig_flags & libc::O_TRUNC) != 0 {
                if fmt == libc::S_IFDIR {
                    return Err(STATUS_OBJECT_NAME_COLLISION);
                }
                if let Some(ref owned) = unix_fd {
                    let _ = unsafe { libc::ftruncate(owned.as_raw_fd(), 0) };
                }
            }
            let removable = if self.inodes.contains_key(&key) {
                self.devices.get(&key.dev).is_some_and(|d| d.removable)
            } else {
                let rem = if let Some(ref owned) = unix_fd {
                    self.get_or_insert_device(key.dev, owned.as_raw_fd())
                } else {
                    false
                };
                self.inodes.insert(
                    key,
                    InodeEntry {
                        dev: key.dev,
                        ino: key.ino,
                        open_fds: Vec::new(),
                        locks: Vec::new(),
                        closed: Vec::new(),
                    },
                );
                rem
            };
            let disp = if (options & FILE_DELETE_ON_CLOSE) != 0 {
                FILE_DISPOSITION_DELETE
            } else {
                FILE_DISPOSITION_DO_NOT_DELETE
            };
            (Some(key), !removable, disp)
        } else {
            if (options & FILE_DELETE_ON_CLOSE) != 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            (None, true, FILE_DISPOSITION_DO_NOT_DELETE)
        };

        #[cfg(target_os = "linux")]
        if let Some(ref owned) = unix_fd {
            match options & (FILE_SEQUENTIAL_ONLY | FILE_RANDOM_ACCESS) {
                FILE_SEQUENTIAL_ONLY => unsafe {
                    let _ = libc::posix_fadvise(owned.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL);
                },
                FILE_RANDOM_ACCESS => unsafe {
                    let _ = libc::posix_fadvise(owned.as_raw_fd(), 0, 0, libc::POSIX_FADV_RANDOM);
                },
                _ => {}
            }
        }

        let fd_type = fd_type_from_mode(st_mode);
        let fd_sync = sync.create_internal_sync(true, true);
        let fd_id = self.fds.insert(FdEntry {
            owner,
            unix_fd,
            inode_key,
            unix_name,
            nt_name: full_nt_name,
            fd_type,
            access,
            sharing,
            options,
            mode: st_mode,
            uid: st_uid,
            disp_flags,
            no_fd_status: STATUS_BAD_DEVICE_TYPE,
            cacheable,
            fs_locks: inode_key.is_some(),
            signaled: true,
            poll_events: None,
            sync: fd_sync,
            locks: Vec::new(),
            completion: None,
            comp_key: 0,
            comp_flags: 0,
        });
        if let Some(key) = inode_key
            && let Some(inode) = self.inodes.get_mut(&key)
        {
            inode.open_fds.push(fd_id);
        }
        Ok(fd_id)
    }

    pub fn create_anonymous_fd(
        &mut self,
        unix_fd: OwnedFd,
        owner: FdOwner,
        options: u32,
        cacheable: bool,
        sync: &mut SyncEngine,
    ) -> FdId {
        let (mode, uid, fd_type) = match fstat_fd(unix_fd.as_raw_fd()) {
            Ok(st) => (st.st_mode, st.st_uid, fd_type_from_mode(st.st_mode)),
            Err(_) => (0, u32::MAX, FD_TYPE_CHAR),
        };
        let fd_sync = sync.create_internal_sync(true, true);
        self.fds.insert(FdEntry {
            owner,
            unix_fd: Some(unix_fd),
            inode_key: None,
            unix_name: None,
            nt_name: Vec::new(),
            fd_type,
            access: 0,
            sharing: 0,
            options,
            mode,
            uid,
            disp_flags: 0,
            no_fd_status: STATUS_BAD_DEVICE_TYPE,
            cacheable,
            fs_locks: false,
            signaled: true,
            poll_events: None,
            sync: fd_sync,
            locks: Vec::new(),
            completion: None,
            comp_key: 0,
            comp_flags: 0,
        })
    }

    pub fn alloc_pseudo_fd(
        &mut self,
        owner: FdOwner,
        options: u32,
        sync: &mut SyncEngine,
    ) -> FdId {
        let fd_sync = sync.create_internal_sync(true, true);
        self.fds.insert(FdEntry {
            owner,
            unix_fd: None,
            inode_key: None,
            unix_name: None,
            nt_name: Vec::new(),
            fd_type: FD_TYPE_INVALID,
            access: 0,
            sharing: 0,
            options,
            mode: 0,
            uid: u32::MAX,
            disp_flags: 0,
            no_fd_status: STATUS_BAD_DEVICE_TYPE,
            cacheable: false,
            fs_locks: false,
            signaled: true,
            poll_events: None,
            sync: fd_sync,
            locks: Vec::new(),
            completion: None,
            comp_key: 0,
            comp_flags: 0,
        })
    }

    pub fn dup_fd_for_mapping(
        &mut self,
        orig: FdId,
        access: u32,
        sharing: u32,
        sync: &mut SyncEngine,
    ) -> Result<FdId, u32> {
        let options = self.fds.get(orig).ok_or(STATUS_INVALID_HANDLE)?.options;
        self.dup_fd_object(orig, access, sharing, options, sync)
    }

    pub fn dup_fd_object(
        &mut self,
        orig: FdId,
        access: u32,
        sharing: u32,
        options: u32,
        sync: &mut SyncEngine,
    ) -> Result<FdId, u32> {
        let (owner, raw_fd, inode_key, unix_name, nt_name, fd_type, mode, uid, cacheable) = {
            let src = self.fds.get(orig).ok_or(STATUS_INVALID_HANDLE)?;
            let raw = src
                .unix_fd
                .as_ref()
                .map(AsRawFd::as_raw_fd)
                .ok_or(src.no_fd_status)?;
            (
                src.owner,
                raw,
                src.inode_key,
                src.unix_name.clone(),
                src.nt_name.clone(),
                src.fd_type,
                src.mode,
                src.uid,
                src.cacheable,
            )
        };

        if let Some(key) = inode_key {
            self.check_sharing(key, access, sharing, 0, options)?;
        }

        let dup_raw = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_raw < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            return Err(errno_to_ntstatus(err));
        }
        let dup_owned = unsafe { OwnedFd::from_raw_fd(dup_raw) };

        let fd_sync = sync.create_internal_sync(true, true);
        let fd_id = self.fds.insert(FdEntry {
            owner,
            unix_fd: Some(dup_owned),
            inode_key,
            unix_name,
            nt_name,
            fd_type,
            access,
            sharing,
            options,
            mode,
            uid,
            disp_flags: 0,
            no_fd_status: STATUS_BAD_DEVICE_TYPE,
            cacheable,
            fs_locks: inode_key.is_some(),
            signaled: true,
            poll_events: None,
            sync: fd_sync,
            locks: Vec::new(),
            completion: None,
            comp_key: 0,
            comp_flags: 0,
        });
        if let Some(key) = inode_key
            && let Some(inode) = self.inodes.get_mut(&key)
        {
            inode.open_fds.push(fd_id);
        }
        Ok(fd_id)
    }

    pub fn get_unix_fd(&self, fd_id: FdId) -> Option<RawFd> {
        self.fds.get(fd_id)?.unix_fd.as_ref().map(AsRawFd::as_raw_fd)
    }

    pub fn get_nt_name(&self, fd_id: FdId) -> &[u16] {
        self.fds.get(fd_id).map_or(&[], |f| &f.nt_name)
    }

    pub fn get_unix_name(&self, fd_id: FdId) -> Option<&[u8]> {
        self.fds.get(fd_id)?.unix_name.as_deref()
    }

    /// Returns `(unix_fd, fd_type, cacheable, access, options)` for `get_handle_fd`
    /// `SCM_RIGHTS` replies.
    pub fn get_fd_info_for_wire(&self, fd_id: FdId) -> Result<(RawFd, i32, i32, u32, u32), u32> {
        let fd = self.fds.get(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
        // Wine C `server/named_pipe.c:1466,1490` keeps named pipes as server-only
        // pseudo FDs so `ntdll` routes message/byte reads, writes, and FSCTLs
        // through `wineserver` instead of bypassing `partial_msg`/message framing.
        if matches!(fd.owner, FdOwner::PipeServer(_) | FdOwner::PipeEnd(_)) {
            return Err(STATUS_BAD_DEVICE_TYPE);
        }
        let raw_fd = fd
            .unix_fd
            .as_ref()
            .map(AsRawFd::as_raw_fd)
            .ok_or(fd.no_fd_status)?;
        Ok((
            raw_fd,
            fd.fd_type,
            i32::from(fd.cacheable),
            fd.access,
            fd.options,
        ))
    }

    pub fn set_poll_events(&mut self, fd_id: FdId, events: i32) {
        let Some(fd) = self.fds.get_mut(fd_id) else {
            return;
        };
        let Some(unix_fd) = fd.unix_fd.as_ref().map(AsRawFd::as_raw_fd) else {
            return;
        };
        if events < 0 {
            if fd.poll_events.take().is_some() {
                self.pending_epoll_ops.push(FdEpollOp::Del { fd_id, unix_fd });
            }
            return;
        }
        let ev = events as u32;
        match fd.poll_events {
            None => {
                fd.poll_events = Some(ev);
                self.pending_epoll_ops.push(FdEpollOp::Add {
                    fd_id,
                    unix_fd,
                    events: ev,
                });
            }
            Some(prev) if prev != ev => {
                fd.poll_events = Some(ev);
                self.pending_epoll_ops.push(FdEpollOp::Mod {
                    fd_id,
                    unix_fd,
                    events: ev,
                });
            }
            Some(_) => {}
        }
    }

    /// Drains queued epoll operations. Callers must apply every `FdEpollOp::Del`
    /// via `epoll_ctl(EPOLL_CTL_DEL, ...)` **before** calling [`Self::drain_closed_fds`]
    /// and dropping the returned `OwnedFd`s.
    pub fn drain_epoll_ops(&mut self) -> Vec<FdEpollOp> {
        std::mem::take(&mut self.pending_epoll_ops)
    }

    /// Drains `OwnedFd`s deferred by `close_fd` so `FdEpollOp::Del` runs against a
    /// live descriptor. Call only after applying [`Self::drain_epoll_ops`].
    pub fn drain_closed_fds(&mut self) -> Vec<OwnedFd> {
        std::mem::take(&mut self.pending_close_fds)
    }

    pub fn owner(&self, fd_id: FdId) -> Option<FdOwner> {
        self.fds.get(fd_id).map(|f| f.owner)
    }

    pub fn set_owner(&mut self, fd_id: FdId, owner: FdOwner) {
        if let Some(fd) = self.fds.get_mut(fd_id) {
            fd.owner = owner;
        }
    }

    pub fn fd_type(&self, fd_id: FdId) -> i32 {
        self.fds.get(fd_id).map_or(FD_TYPE_INVALID, |f| f.fd_type)
    }

    pub fn set_fd_type(&mut self, fd_id: FdId, fd_type: i32) {
        if let Some(fd) = self.fds.get_mut(fd_id) {
            fd.fd_type = fd_type;
        }
    }

    pub fn access(&self, fd_id: FdId) -> u32 {
        self.fds.get(fd_id).map_or(0, |f| f.access)
    }

    pub fn sharing(&self, fd_id: FdId) -> u32 {
        self.fds.get(fd_id).map_or(0, |f| f.sharing)
    }

    pub fn options(&self, fd_id: FdId) -> u32 {
        self.fds.get(fd_id).map_or(0, |f| f.options)
    }

    pub fn stat_mode(&self, fd_id: FdId) -> Option<u32> {
        self.fds.get(fd_id).map(|f| f.mode)
    }

    pub fn stat_uid(&self, fd_id: FdId) -> Option<u32> {
        self.fds.get(fd_id).map(|f| f.uid)
    }

    pub fn has_inode(&self, fd_id: FdId) -> bool {
        self.fds.get(fd_id).is_some_and(|f| f.inode_key.is_some())
    }

    pub fn is_same_inode(&self, a: FdId, b: FdId) -> bool {
        let Some(fa) = self.fds.get(a) else {
            return false;
        };
        let Some(fb) = self.fds.get(b) else {
            return false;
        };
        fa.inode_key.is_some() && fa.inode_key == fb.inode_key
    }

    pub fn is_overlapped(&self, fd_id: FdId) -> bool {
        let Some(fd) = self.fds.get(fd_id) else {
            return false;
        };
        (fd.options & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT)) == 0
    }

    pub fn is_cacheable(&self, fd_id: FdId) -> bool {
        self.fds.get(fd_id).is_some_and(|f| f.cacheable)
    }

    pub fn allow_caching(&mut self, fd_id: FdId) {
        if let Some(fd) = self.fds.get_mut(fd_id) {
            fd.cacheable = true;
        }
    }

    pub fn is_removable(&self, fd_id: FdId) -> bool {
        self.fds
            .get(fd_id)
            .and_then(|f| f.inode_key)
            .and_then(|k| self.devices.get(&k.dev))
            .is_some_and(|d| d.removable)
    }

    pub fn comp_flags(&self, fd_id: FdId) -> u32 {
        self.fds.get(fd_id).map_or(0, |f| f.comp_flags)
    }

    pub fn completion(&self, fd_id: FdId) -> Option<(ObjectId, u64)> {
        let fd = self.fds.get(fd_id)?;
        Some((fd.completion?, fd.comp_key))
    }

    pub fn copy_completion(&mut self, src: FdId, dst: FdId, store: &mut ObjectStore) {
        let Some((port_opt, ckey, cflags)) = self
            .fds
            .get(src)
            .map(|f| (f.completion, f.comp_key, f.comp_flags))
        else {
            return;
        };
        let can_assign = self
            .fds
            .get(dst)
            .is_some_and(|d| d.completion.is_none());
        if !can_assign {
            return;
        }
        if let Some(port_obj) = port_opt {
            store.grab(port_obj);
        }
        if let Some(d) = self.fds.get_mut(dst) {
            d.completion = port_opt;
            d.comp_key = ckey;
            d.comp_flags = cflags;
        }
    }

    pub fn take_completion_for_close(&mut self, fd_id: FdId) -> Option<ObjectId> {
        self.fds.get_mut(fd_id)?.completion.take()
    }

    pub fn is_signaled(&self, fd_id: FdId) -> bool {
        self.fds.get(fd_id).is_some_and(|f| f.signaled)
    }

    pub fn fd_sync(&self, fd_id: FdId) -> Option<&InprocSyncHandle> {
        self.fds.get(fd_id).and_then(|f| f.sync.as_ref())
    }

    pub fn set_fd_signaled(&mut self, fd_id: FdId, signaled: bool, sync: &SyncEngine) {
        let Some(fd) = self.fds.get_mut(fd_id) else {
            return;
        };
        if (fd.comp_flags & FILE_SKIP_SET_EVENT_ON_HANDLE) != 0 {
            return;
        }
        fd.signaled = signaled;
        if let Some(ref h) = fd.sync {
            if signaled {
                sync.signal_inproc(h);
            } else {
                sync.reset_inproc(h);
            }
        }
    }

    pub fn no_fd_status(&self, fd_id: FdId) -> u32 {
        self.fds
            .get(fd_id)
            .map_or(STATUS_INVALID_HANDLE, |f| f.no_fd_status)
    }

    pub fn set_no_fd_status(&mut self, fd_id: FdId, status: u32) {
        if let Some(fd) = self.fds.get_mut(fd_id) {
            fd.no_fd_status = status;
        }
    }

    fn set_unix_lock(&mut self, fd_id: FdId, start: u64, end: u64, initial_type: i16) -> Result<(), u32> {
        let mut lock_type = initial_type;
        loop {
            let (raw_fd, fs_locks) = {
                let fd = self.fds.get(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
                if !fd.fs_locks || start == end || start > self.max_unix_offset {
                    return Ok(());
                }
                let Some(raw) = fd.unix_fd.as_ref().map(AsRawFd::as_raw_fd) else {
                    return Ok(());
                };
                (raw, fd.fs_locks)
            };
            let _ = fs_locks;
            let len = if end == 0 || end > self.max_unix_offset {
                0
            } else {
                (end - start) as libc::off_t
            };
            let fl = libc::flock {
                l_type: lock_type,
                l_whence: libc::SEEK_SET as i16,
                l_start: start as libc::off_t,
                l_len: len,
                l_pid: 0,
            };
            if unsafe { libc::fcntl(raw_fd, libc::F_SETLK, &fl) } != -1 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            let mut next_fs_locks = true;
            let action = classify_unix_lock_errno(
                err,
                &mut next_fs_locks,
                &mut lock_type,
                &mut self.max_unix_offset,
                || {
                    let mut probe = fl;
                    unsafe { libc::fcntl(raw_fd, libc::F_GETLK, &mut probe) != -1 }
                },
            );
            if !next_fs_locks && let Some(fd) = self.fds.get_mut(fd_id) {
                fd.fs_locks = false;
            }
            match action {
                UnixLockAction::Done => return Ok(()),
                UnixLockAction::Retry => continue,
                UnixLockAction::Err(status) => return Err(status),
            }
        }
    }

    fn remove_unix_locks(&mut self, fd_id: FdId, inode_key: InodeKey, start: u64, mut end: u64) {
        let can_lock = self
            .fds
            .get(fd_id)
            .is_some_and(|f| f.fs_locks && f.unix_fd.is_some());
        if !can_lock || start == end || start > self.max_unix_offset {
            return;
        }
        if end == 0 || end > self.max_unix_offset {
            end = self.max_unix_offset.saturating_add(1);
        }
        let active: Vec<(u64, u64)> = self
            .inodes
            .get(&inode_key)
            .map(|inode| {
                inode
                    .locks
                    .iter()
                    .filter_map(|&lid| self.locks.get(lid))
                    .filter(|l| l.start != l.end && lock_overlaps(l.start, l.end, start, end))
                    .map(|l| (l.start, l.end))
                    .collect()
            })
            .unwrap_or_default();
        if active.is_empty() {
            let _ = self.set_unix_lock(fd_id, start, end, libc::F_UNLCK as i16);
            return;
        }
        for (hs, he) in subtract_locks_from_range(start, end, &active) {
            let _ = self.set_unix_lock(fd_id, hs, he, libc::F_UNLCK as i16);
        }
    }

    fn inode_close_pending(&mut self, inode_key: InodeKey, keep_unlinks: bool) {
        let Some(inode) = self.inodes.get_mut(&inode_key) else {
            return;
        };
        let mut retained = Vec::new();
        for mut closed in inode.closed.drain(..) {
            if let Some(owned) = closed.unix_fd.take() {
                if closed.defer_close_for_epoll {
                    self.pending_close_fds.push(owned);
                } else {
                    drop(owned);
                }
            }
            if keep_unlinks && (closed.disp_flags & FILE_DISPOSITION_DELETE) != 0 {
                closed.defer_close_for_epoll = false;
                retained.push(closed);
            }
        }
        inode.closed = retained;
    }

    fn maybe_destroy_inode(&mut self, inode_key: InodeKey) {
        let empty = self
            .inodes
            .get(&inode_key)
            .is_some_and(|i| i.open_fds.is_empty() && i.locks.is_empty());
        if !empty {
            return;
        }
        if let Some(inode) = self.inodes.remove(&inode_key) {
            for mut closed in inode.closed {
                if let Some(owned) = closed.unix_fd.take() {
                    if closed.defer_close_for_epoll {
                        self.pending_close_fds.push(owned);
                    } else {
                        drop(owned);
                    }
                }
                if (closed.disp_flags & FILE_DISPOSITION_DELETE) != 0
                    && let Some(ref name) = closed.unix_name
                {
                    unlink_closed_fd(inode.dev, inode.ino, name);
                }
            }
            if let Some(dev) = self.devices.get_mut(&inode.dev) {
                dev.inode_count = dev.inode_count.saturating_sub(1);
                if dev.inode_count == 0 {
                    self.devices.remove(&inode.dev);
                }
            }
        }
    }

    fn remove_lock_inner(
        &mut self,
        lock_id: LockId,
        remove_unix: bool,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(lock) = self.locks.remove(lock_id) else {
            return Vec::new();
        };
        if let Some(fd) = self.fds.get_mut(lock.fd_id) {
            fd.locks.retain(|&id| id != lock.id);
        }
        let inode_locks_empty = if let Some(inode) = self.inodes.get_mut(&lock.inode_key) {
            inode.locks.retain(|&id| id != lock.id);
            inode.locks.is_empty()
        } else {
            true
        };
        if remove_unix {
            self.remove_unix_locks(lock.fd_id, lock.inode_key, lock.start, lock.end);
        }
        if inode_locks_empty {
            self.inode_close_pending(lock.inode_key, true);
        }
        let mut wakeups = Vec::new();
        if let Some(ev_obj) = lock.event_obj {
            if let Some(out) = sync.signal_event_object(store, ev_obj) {
                wakeups.extend(select.notify_object_signaled(
                    out.obj,
                    out.wake_count,
                    store,
                    sync,
                ));
            }
            if let Some(removed) = store.release(ev_obj) {
                sync.destroy_object(&removed.kind);
            }
        }
        wakeups
    }

    /// Acquires a byte-range lock on `fd_id`.
    /// On blocking conflict (`wait == true`), returns `Ok(Some(event_obj))` where
    /// `event_obj` is a manual-reset `Event` owned by the conflicting lock (caller
    /// must `grab_for_handle` when allocating a handle for it).
    #[allow(clippy::too_many_arguments)]
    pub fn lock_fd(
        &mut self,
        pid: u32,
        fd_id: FdId,
        start: u64,
        count: u64,
        shared: bool,
        wait: bool,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
    ) -> Result<Option<ObjectId>, u32> {
        let inode_key = self
            .fds
            .get(fd_id)
            .ok_or(STATUS_INVALID_HANDLE)?
            .inode_key
            .ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
        let end = start.wrapping_add(count);
        if end != 0 && end < start {
            return Err(STATUS_INVALID_PARAMETER);
        }

        let conflicting_lock = self.inodes.get(&inode_key).and_then(|inode| {
            inode.locks.iter().copied().find(|&lid| {
                let Some(lock) = self.locks.get(lid) else {
                    return false;
                };
                if !lock_overlaps(lock.start, lock.end, start, end) {
                    return false;
                }
                if shared && (lock.shared || lock.fd_id == fd_id) {
                    return false;
                }
                true
            })
        });

        if let Some(lid) = conflicting_lock {
            if !wait {
                return Err(STATUS_FILE_LOCK_CONFLICT);
            }
            let existing_ev = self.locks.get(lid).and_then(|l| l.event_obj);
            let ev_obj = match existing_ev {
                Some(ev) => ev,
                None => {
                    let ev = sync.create_event_object(store, true, false)?;
                    if let Some(lock) = self.locks.get_mut(lid) {
                        lock.event_obj = Some(ev);
                    }
                    ev
                }
            };
            return Ok(Some(ev_obj));
        }

        let lock_type = if shared {
            libc::F_RDLCK as i16
        } else {
            libc::F_WRLCK as i16
        };
        if let Err(err) = self.set_unix_lock(fd_id, start, end, lock_type) {
            // Wine C `server/fd.c:1551-1556` + `dlls/ntdll/unix/file.c:7524-7533`:
            // on a Unix-level lock conflict with wait=true, return STATUS_PENDING
            // with handle=0 so the client sleeps briefly and retries without deadlocking.
            return Err(lock_fd_unix_conflict_result(err, wait));
        }

        let lock_id = self.locks.insert(FileLock {
            id: 0,
            fd_id,
            inode_key,
            pid,
            start,
            end,
            shared,
            event_obj: None,
        });
        if let Some(lock) = self.locks.get_mut(lock_id) {
            lock.id = lock_id;
        }
        if let Some(fd) = self.fds.get_mut(fd_id) {
            fd.locks.push(lock_id);
        }
        if let Some(inode) = self.inodes.get_mut(&inode_key) {
            inode.locks.push(lock_id);
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unlock_fd(
        &mut self,
        _pid: u32,
        fd_id: FdId,
        start: u64,
        count: u64,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Result<Vec<WaitWakeup>, u32> {
        let end = start.wrapping_add(count);
        let fd = self.fds.get(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
        // Match Wine C `server/fd.c:1566-1575`: match (start, end) on `fd.locks`
        // regardless of owning PID so duplicated/inherited handles can unlock.
        let lock_id = fd
            .locks
            .iter()
            .copied()
            .find(|&lid| {
                self.locks
                    .get(lid)
                    .is_some_and(|l| l.start == start && l.end == end)
            })
            .ok_or(STATUS_FILE_LOCK_CONFLICT)?;
        Ok(self.remove_lock_inner(lock_id, true, store, sync, select))
    }

    pub fn remove_process_locks(
        &mut self,
        pid: u32,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let lock_ids: Vec<LockId> = self
            .locks
            .slots
            .iter()
            .flatten()
            .filter(|l| l.pid == pid)
            .map(|l| l.id)
            .collect();
        let mut touched_inodes = Vec::new();
        let mut wakeups = Vec::new();
        for lid in lock_ids {
            if let Some(k) = self.locks.get(lid).map(|l| l.inode_key) {
                touched_inodes.push(k);
            }
            wakeups.extend(self.remove_lock_inner(lid, true, store, sync, select));
        }
        for key in touched_inodes {
            self.maybe_destroy_inode(key);
        }
        wakeups
    }

    /// Closes `fd_id`, removes its locks, runs delete-on-close unlink on last inode ref,
    /// destroys any last-ref `IoCompletion` port, and queues `FdEpollOp::Del` while
    /// keeping the `OwnedFd` alive in `pending_close_fds` until [`Self::drain_closed_fds`].
    #[allow(clippy::too_many_arguments)]
    pub fn close_fd(
        &mut self,
        fd_id: FdId,
        _pid_opt: Option<u32>,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) -> Vec<WaitWakeup> {
        let Some(mut fd) = self.fds.remove(fd_id) else {
            return Vec::new();
        };

        // Queue EPOLL_CTL_DEL while `unix_fd` is still open and defer dropping `OwnedFd`.
        let mut defer_close_for_epoll = false;
        if fd.poll_events.take().is_some()
            && let Some(ref owned) = fd.unix_fd
        {
            self.pending_epoll_ops.push(FdEpollOp::Del {
                fd_id,
                unix_fd: owned.as_raw_fd(),
            });
            defer_close_for_epoll = true;
        }

        if let Some(port_obj) = fd.completion.take()
            && let Some(removed) = store.release(port_obj)
            && let ObjectKind::IoCompletion(port_idx) = removed.kind
        {
            select.clear_object_signaled(port_obj);
            completions.destroy_completion_object(port_idx, sync);
        }

        // Remove all byte-range locks held on this FD (matching `server/fd.c:remove_fd_locks`).
        let mut wakeups = Vec::new();
        if !fd.locks.is_empty() {
            let mut min_start = u64::MAX;
            let mut max_end = 0u64;
            let mut had_nonempty = false;
            let lock_ids = std::mem::take(&mut fd.locks);
            for lid in lock_ids {
                if let Some(lock) = self.locks.get(lid)
                    && lock.start != lock.end
                {
                    had_nonempty = true;
                    if lock.start < min_start {
                        min_start = lock.start;
                    }
                    if lock.end == 0 || lock.end > max_end {
                        max_end = lock.end.wrapping_sub(1);
                    }
                }
                wakeups.extend(self.remove_lock_inner(lid, false, store, sync, select));
            }
            if had_nonempty
                && min_start <= max_end
                && let Some(key) = fd.inode_key
                && let Some(ref owned) = fd.unix_fd
                && fd.fs_locks
                && min_start <= self.max_unix_offset
            {
                let end = max_end.saturating_add(1);
                let active: Vec<(u64, u64)> = self
                    .inodes
                    .get(&key)
                    .map(|inode| {
                        inode
                            .locks
                            .iter()
                            .filter_map(|&lid| self.locks.get(lid))
                            .filter(|l| l.start != l.end && lock_overlaps(l.start, l.end, min_start, end))
                            .map(|l| (l.start, l.end))
                            .collect()
                    })
                    .unwrap_or_default();
                let holes = if active.is_empty() {
                    vec![(min_start, end)]
                } else {
                    subtract_locks_from_range(min_start, end, &active)
                };
                for (hs, he) in holes {
                    let len = if he == 0 || he > self.max_unix_offset {
                        0
                    } else {
                        (he - hs) as libc::off_t
                    };
                    let fl = libc::flock {
                        l_type: libc::F_UNLCK as i16,
                        l_whence: libc::SEEK_SET as i16,
                        l_start: hs as libc::off_t,
                        l_len: len,
                        l_pid: 0,
                    };
                    let _ = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETLK, &fl) };
                }
            }
        }

        if let Some(h) = fd.sync.take() {
            sync.destroy_inproc_sync(h);
        }

        if let Some(key) = fd.inode_key {
            let mut unlink_now = false;
            if let Some(inode) = self.inodes.get_mut(&key) {
                inode.open_fds.retain(|&id| id != fd_id);
                let has_locks = !inode.locks.is_empty();
                let delete = (fd.disp_flags & FILE_DISPOSITION_DELETE) != 0;
                let posix_unlink = (fd.disp_flags & FILE_DISPOSITION_POSIX_SEMANTICS) != 0;

                if has_locks {
                    inode.closed.push(ClosedFd {
                        unix_fd: fd.unix_fd.take(),
                        disp_flags: fd.disp_flags,
                        unix_name: fd.unix_name.take(),
                        defer_close_for_epoll,
                    });
                } else if delete && posix_unlink {
                    if let Some(owned) = fd.unix_fd.take() {
                        if defer_close_for_epoll {
                            self.pending_close_fds.push(owned);
                        } else {
                            drop(owned);
                        }
                    }
                    unlink_now = true;
                } else if delete {
                    if let Some(owned) = fd.unix_fd.take() {
                        if defer_close_for_epoll {
                            self.pending_close_fds.push(owned);
                        } else {
                            drop(owned);
                        }
                    }
                    let already_pending = inode
                        .closed
                        .iter()
                        .any(|c| c.unix_name.as_deref() == fd.unix_name.as_deref());
                    if !already_pending {
                        inode.closed.push(ClosedFd {
                            unix_fd: None,
                            disp_flags: fd.disp_flags,
                            unix_name: fd.unix_name.take(),
                            defer_close_for_epoll: false,
                        });
                    }
                } else if let Some(owned) = fd.unix_fd.take() {
                    if defer_close_for_epoll {
                        self.pending_close_fds.push(owned);
                    } else {
                        drop(owned);
                    }
                }
            }
            if unlink_now && let Some(ref name) = fd.unix_name {
                unlink_closed_fd(key.dev, key.ino, name);
            }
            self.maybe_destroy_inode(key);
        } else if let Some(owned) = fd.unix_fd.take() {
            if defer_close_for_epoll {
                self.pending_close_fds.push(owned);
            } else {
                drop(owned);
            }
        }

        wakeups
    }

    pub fn get_handle_unix_name(&self, fd_id: FdId, max_reply: usize) -> Result<(u32, Vec<u8>), u32> {
        let fd = self.fds.get(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
        let Some(ref name) = fd.unix_name else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        let total = name.len() as u32;
        if name.len() <= max_reply {
            Ok((total, name.clone()))
        } else {
            Ok((total, Vec::new()))
        }
    }

    pub fn flush(&self, fd_id: FdId) -> Result<(), u32> {
        let fd = self.fds.get(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
        match fd.owner {
            FdOwner::RegularFile | FdOwner::Directory(_) => {
                let raw_fd = fd
                    .unix_fd
                    .as_ref()
                    .map(AsRawFd::as_raw_fd)
                    .ok_or(fd.no_fd_status)?;
                if fd.inode_key.is_none() {
                    return Ok(());
                }
                if unsafe { libc::fsync(raw_fd) } == -1 {
                    let err = std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EIO);
                    if err == libc::EINVAL || err == libc::EROFS {
                        return Ok(());
                    }
                    return Err(errno_to_ntstatus(err));
                }
                Ok(())
            }
            _ => Err(STATUS_OBJECT_TYPE_MISMATCH),
        }
    }

    pub fn get_file_info(
        &self,
        fd_id: FdId,
        handle_access: u32,
        info_class: u32,
        max_reply: usize,
    ) -> Result<(u32, Vec<u8>), u32> {
        let fd = self.fds.get(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
        match info_class {
            FILE_ACCESS_INFORMATION_CLASS => {
                if max_reply < 4 {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                Ok((STATUS_SUCCESS, handle_access.to_le_bytes().to_vec()))
            }
            FILE_MODE_INFORMATION_CLASS => {
                if max_reply < 4 {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                let mode = fd.options & FILE_MODE_INFO_MASK;
                Ok((STATUS_SUCCESS, mode.to_le_bytes().to_vec()))
            }
            FILE_IO_COMPLETION_NOTIFICATION_INFORMATION_CLASS => {
                if max_reply < 4 {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                Ok((STATUS_SUCCESS, fd.comp_flags.to_le_bytes().to_vec()))
            }
            WINE_FILE_UNIX_NAME_INFORMATION_CLASS => {
                let Some(ref unix_name) = fd.unix_name else {
                    return Err(STATUS_OBJECT_TYPE_MISMATCH);
                };
                if max_reply < 4 {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                let full_len = 4 + unix_name.len();
                let (status, data_len) = if max_reply < full_len {
                    (STATUS_BUFFER_OVERFLOW, 4)
                } else {
                    (STATUS_SUCCESS, full_len)
                };
                let mut out = Vec::with_capacity(data_len);
                out.extend_from_slice(&(unix_name.len() as u32).to_le_bytes());
                out.extend_from_slice(&unix_name[..data_len - 4]);
                Ok((status, out))
            }
            _ => Err(STATUS_NOT_IMPLEMENTED),
        }
    }

    pub fn get_volume_info(
        &self,
        fd_id: FdId,
        info_class: u32,
        max_reply: usize,
    ) -> Result<Vec<u8>, u32> {
        let fd = self.fds.get(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
        match info_class {
            FILE_FS_DEVICE_INFORMATION_CLASS => {
                if max_reply < 8 {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                let (dev_type, chars) = match fd.owner {
                    FdOwner::RegularFile | FdOwner::Directory(_) => {
                        let rem = if self.is_removable(fd_id) { 1 } else { 0 };
                        (FILE_DEVICE_DISK, rem)
                    }
                    FdOwner::PipeEnd(_) | FdOwner::PipeServer(_) => (
                        crate::protocol::FILE_DEVICE_NAMED_PIPE,
                        FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL,
                    ),
                    FdOwner::Console(_)
                    | FdOwner::ConsoleServer(_)
                    | FdOwner::ScreenBuffer(_)
                    | FdOwner::ConsoleInput(_)
                    | FdOwner::ConsoleOutput(_) => (
                        crate::protocol::FILE_DEVICE_CONSOLE,
                        FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL,
                    ),
                    _ => return Err(STATUS_NOT_IMPLEMENTED),
                };
                let mut out = Vec::with_capacity(8);
                out.extend_from_slice(&dev_type.to_le_bytes());
                out.extend_from_slice(&chars.to_le_bytes());
                Ok(out)
            }
            FILE_FS_SIZE_INFORMATION_CLASS => {
                if max_reply < 24 {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                let raw_fd = fd
                    .unix_fd
                    .as_ref()
                    .map(AsRawFd::as_raw_fd)
                    .ok_or(fd.no_fd_status)?;
                let st = fstat_fd(raw_fd)?;
                let fmt = st.st_mode & libc::S_IFMT;
                if fmt != libc::S_IFREG && fmt != libc::S_IFDIR {
                    return Err(STATUS_INVALID_DEVICE_REQUEST);
                }
                let mut stfs: libc::statfs = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstatfs(raw_fd, &mut stfs) } == -1 {
                    let err = std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EIO);
                    return Err(errno_to_ntstatus(err));
                }
                let bsize = stfs.f_bsize as u128;
                let (bytes_per_sector, sectors_per_unit) = if bsize == 2048 {
                    (2048u32, 1u32)
                } else {
                    (512u32, 8u32)
                };
                let unit_bytes = (bytes_per_sector as u128) * (sectors_per_unit as u128);
                let total_units = ((bsize * stfs.f_blocks as u128) / unit_bytes) as i64;
                let avail_units = ((bsize * stfs.f_bavail as u128) / unit_bytes) as i64;
                let mut out = Vec::with_capacity(24);
                out.extend_from_slice(&total_units.to_le_bytes());
                out.extend_from_slice(&avail_units.to_le_bytes());
                out.extend_from_slice(&sectors_per_unit.to_le_bytes());
                out.extend_from_slice(&bytes_per_sector.to_le_bytes());
                Ok(out)
            }
            FILE_FS_ATTRIBUTE_INFORMATION_CLASS => {
                // `sizeof(FILE_FS_ATTRIBUTE_INFORMATION)` = 16 bytes (12-byte header + 1 WCHAR + pad).
                if max_reply < 16 {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                let raw_fd = fd
                    .unix_fd
                    .as_ref()
                    .map(AsRawFd::as_raw_fd)
                    .ok_or(fd.no_fd_status)?;
                let mut stfs: libc::statfs = unsafe { std::mem::zeroed() };
                let ftype = if unsafe { libc::fstatfs(raw_fd, &mut stfs) } == 0 {
                    stfs.f_type as i64
                } else {
                    0
                };
                let (attrs, max_comp, fs_name): (u32, i32, &str) = match ftype {
                    FS_ISO9660 => (FILE_READ_ONLY_VOLUME, 221, "CDFS"),
                    FS_UDF => (
                        FILE_READ_ONLY_VOLUME
                            | FILE_UNICODE_ON_DISK
                            | FILE_CASE_SENSITIVE_SEARCH,
                        255,
                        "UDF",
                    ),
                    FS_MSDOS => (FILE_CASE_PRESERVED_NAMES, 255, "FAT32"),
                    _ => (FILE_CASE_PRESERVED_NAMES | FILE_PERSISTENT_ACLS, 255, "NTFS"),
                };
                let name_bytes = encode_utf16_ascii(fs_name);
                let copy_len = name_bytes.len().min((max_reply - 12) & !1);
                let mut out = Vec::with_capacity(12 + copy_len);
                out.extend_from_slice(&attrs.to_le_bytes());
                out.extend_from_slice(&max_comp.to_le_bytes());
                out.extend_from_slice(&(copy_len as u32).to_le_bytes());
                out.extend_from_slice(&name_bytes[..copy_len]);
                Ok(out)
            }
            _ => Err(STATUS_NOT_IMPLEMENTED),
        }
    }

    pub fn set_completion_info(
        &mut self,
        fd_id: FdId,
        port_obj: ObjectId,
        ckey: u64,
        store: &mut ObjectStore,
        sync: &SyncEngine,
    ) -> Result<(), u32> {
        if self.fds.get(fd_id).is_none() {
            return Err(STATUS_INVALID_HANDLE);
        }
        if !self.is_overlapped(fd_id) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let fd = self.fds.get_mut(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
        if fd.completion.is_some() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        store.grab(port_obj);
        fd.completion = Some(port_obj);
        fd.comp_key = ckey;
        self.set_fd_signaled(fd_id, true, sync);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_fd_completion(
        &self,
        fd_id: FdId,
        cvalue: u64,
        status: u32,
        information: u64,
        is_async: bool,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        threads: &mut ThreadTable,
    ) -> Result<Vec<WaitWakeup>, u32> {
        let fd = self.fds.get(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
        if let Some(port_obj) = fd.completion
            && (is_async || (fd.comp_flags & FILE_SKIP_COMPLETION_PORT_ON_SUCCESS) == 0)
        {
            let pkt = CompletionPacket {
                ckey: fd.comp_key,
                cvalue,
                status,
                information,
            };
            return Ok(completions.add_completion_to_obj(
                port_obj, pkt, store, sync, select, threads,
            ));
        }
        Ok(Vec::new())
    }

    pub fn set_fd_completion_mode(
        &mut self,
        fd_id: FdId,
        flags: u32,
        sync: &SyncEngine,
    ) -> Result<(), u32> {
        if !self.is_overlapped(fd_id) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if (flags & FILE_SKIP_SET_EVENT_ON_HANDLE) != 0 {
            self.set_fd_signaled(fd_id, false, sync);
        }
        let fd = self.fds.get_mut(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
        // Removing flags is not allowed (server/fd.c:set_fd_completion_mode).
        fd.comp_flags |= flags & COMP_MODE_MASK;
        Ok(())
    }

    pub fn set_fd_disp_info(&mut self, fd_id: FdId, flags: u32) -> Result<(), u32> {
        let fd = self.fds.get_mut(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
        if fd.inode_key.is_none() {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        let raw_fd = fd
            .unix_fd
            .as_ref()
            .map(AsRawFd::as_raw_fd)
            .ok_or(fd.no_fd_status)?;

        if (flags & FILE_DISPOSITION_DELETE) != 0 {
            if let Some(key) = fd.inode_key
                && let Some(inode) = self.inodes.get(&key)
            {
                for &other_id in &inode.open_fds {
                    if self
                        .fds
                        .get(other_id)
                        .is_some_and(|o| (o.access & FILE_MAPPING_ACCESS) != 0)
                    {
                        return Err(STATUS_CANNOT_DELETE);
                    }
                }
            }
            let st = fstat_fd(raw_fd)?;
            let fmt = st.st_mode & libc::S_IFMT;
            if fmt == libc::S_IFREG {
                if (flags & FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE) == 0
                    && (st.st_mode & 0o222) == 0
                {
                    return Err(STATUS_CANNOT_DELETE);
                }
            } else if fmt == libc::S_IFDIR {
                if !is_dir_empty(raw_fd)? {
                    return Err(STATUS_DIRECTORY_NOT_EMPTY);
                }
            } else {
                return Err(STATUS_INVALID_PARAMETER);
            }
        }

        let fd = self.fds.get_mut(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
        if (flags & FILE_DISPOSITION_ON_CLOSE) != 0 {
            fd.options &= !FILE_DELETE_ON_CLOSE;
        }
        fd.disp_flags = (flags & (FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS))
            | if (fd.options & FILE_DELETE_ON_CLOSE) != 0 {
                FILE_DISPOSITION_DELETE
            } else {
                0
            };
        Ok(())
    }

    pub fn set_fd_name_info(
        &mut self,
        fd_id: FdId,
        root_fd: Option<FdId>,
        nt_name: Vec<u16>,
        unix_name_bytes: &[u8],
        create_link: bool,
        flags: u32,
    ) -> Result<(), u32> {
        let replace = (flags & FILE_RENAME_REPLACE_IF_EXISTS) != 0;
        let (old_unix, raw_fd) = {
            let fd = self.fds.get(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
            if fd.inode_key.is_none() {
                return Err(STATUS_OBJECT_TYPE_MISMATCH);
            }
            let Some(ref uname) = fd.unix_name else {
                return Err(STATUS_OBJECT_TYPE_MISMATCH);
            };
            let raw = fd
                .unix_fd
                .as_ref()
                .map(AsRawFd::as_raw_fd)
                .ok_or(fd.no_fd_status)?;
            (uname.clone(), raw)
        };

        if unix_name_bytes.is_empty() || ((unix_name_bytes[0] == b'/') != root_fd.is_none()) {
            return Err(STATUS_OBJECT_PATH_SYNTAX_BAD);
        }

        let (root_unix, root_nt) = if let Some(rid) = root_fd {
            let r = self.fds.get(rid).ok_or(STATUS_INVALID_HANDLE)?;
            if r.unix_fd.is_none() {
                return Err(r.no_fd_status);
            }
            (r.unix_name.clone(), Some(r.nt_name.clone()))
        } else {
            (None, None)
        };

        let mut target_rel = unix_name_bytes.to_vec();
        if old_unix.ends_with(b"?") && !target_rel.ends_with(b"?") {
            target_rel.push(b'?');
        }
        let target_unix = if root_fd.is_some() {
            join_unix_name(root_unix.as_deref(), &target_rel)
        } else {
            target_rel
        };

        let c_old = CString::new(old_unix.as_slice()).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
        let c_new = CString::new(target_unix.as_slice()).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
        let src_st = fstat_fd(raw_fd)?;
        let src_is_dir = (src_st.st_mode & libc::S_IFMT) == libc::S_IFDIR;

        if create_link && src_is_dir {
            return Err(STATUS_FILE_IS_A_DIRECTORY);
        }

        let mut dst_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::stat(c_new.as_ptr(), &mut dst_st) } == 0 {
            if dst_st.st_ino == src_st.st_ino && dst_st.st_dev == src_st.st_dev {
                if create_link && !replace {
                    return Err(STATUS_OBJECT_NAME_COLLISION);
                }
                return Ok(());
            }
            if !replace {
                return Err(STATUS_OBJECT_NAME_COLLISION);
            }
            if (dst_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Err(STATUS_ACCESS_DENIED);
            }
            if (dst_st.st_mode & 0o222) == 0 && (flags & FILE_RENAME_IGNORE_READONLY_ATTRIBUTE) == 0
            {
                return Err(STATUS_ACCESS_DENIED);
            }
            let dst_key = InodeKey {
                dev: dst_st.st_dev,
                ino: dst_st.st_ino,
            };
            if self
                .inodes
                .get(&dst_key)
                .is_some_and(|inode| !inode.open_fds.is_empty())
            {
                return Err(STATUS_ACCESS_DENIED);
            }
            if (create_link || src_is_dir) && unsafe { libc::unlink(c_new.as_ptr()) } == -1 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                return Err(errno_to_ntstatus(err));
            }
        }

        if create_link {
            if unsafe { libc::link(c_old.as_ptr(), c_new.as_ptr()) } == -1 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                return Err(errno_to_ntstatus(err));
            }
            return Ok(());
        }

        if unsafe { libc::rename(c_old.as_ptr(), c_new.as_ptr()) } == -1 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            return Err(errno_to_ntstatus(err));
        }

        if is_file_executable(&old_unix) != is_file_executable(&target_unix) {
            let mut mode = src_st.st_mode;
            if is_file_executable(&target_unix) {
                mode |= (mode & 0o444) >> 2;
            } else {
                mode &= !0o111;
            }
            unsafe { libc::fchmod(raw_fd, mode) };
            if let Some(fd) = self.fds.get_mut(fd_id) {
                fd.mode = mode;
            }
        }

        let canonical = canonicalize_or_keep(&target_unix);
        let full_nt = join_nt_name(root_nt.as_deref(), &nt_name);
        if let Some(fd) = self.fds.get_mut(fd_id) {
            fd.nt_name = full_nt;
            fd.unix_name = Some(canonical);
        }
        Ok(())
    }

    pub fn set_fd_eof_info(&self, fd_id: FdId, eof: u64) -> Result<(), u32> {
        let fd = self.fds.get(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
        let Some(key) = fd.inode_key else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        let raw_fd = fd
            .unix_fd
            .as_ref()
            .map(AsRawFd::as_raw_fd)
            .ok_or(fd.no_fd_status)?;
        let st = fstat_fd(raw_fd)?;
        let cur_size = st.st_size.max(0) as u64;
        if eof < cur_size {
            if let Some(inode) = self.inodes.get(&key) {
                for &other_id in &inode.open_fds {
                    if self
                        .fds
                        .get(other_id)
                        .is_some_and(|o| (o.access & FILE_MAPPING_ACCESS) != 0)
                    {
                        return Err(STATUS_USER_MAPPED_FILE);
                    }
                }
            }
            if eof > self.max_unix_offset {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if unsafe { libc::ftruncate(raw_fd, eof as libc::off_t) } == -1 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                return Err(errno_to_ntstatus(err));
            }
            Ok(())
        } else if eof > cur_size {
            grow_file(raw_fd, eof)
        } else {
            Ok(())
        }
    }

    // --- Wire-level handler wrappers (used by dispatch.rs in Task 10) ---

    pub fn handle_get_handle_unix_name(
        &self,
        cur_tid: u32,
        handle: u32,
        max_reply: usize,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<(u32, Vec<u8>), u32> {
        let (fd_id, _, _) = resolve_fd_handle(store, procs, threads, cur_tid, handle, 0)?;
        self.get_handle_unix_name(fd_id, max_reply)
    }

    pub fn handle_get_handle_fd(
        &self,
        cur_tid: u32,
        req: &GetHandleFdRequest,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<(GetHandleFdReply, RawFd), u32> {
        let (fd_id, _, handle_access) =
            resolve_fd_handle(store, procs, threads, cur_tid, req.handle, 0)?;
        let (raw_fd, fd_type, cacheable, _fd_access, options) = self.get_fd_info_for_wire(fd_id)?;
        let reply = GetHandleFdReply {
            __header: Default::default(),
            r#type: fd_type,
            cacheable,
            access: handle_access,
            options,
        };
        Ok((reply, raw_fd))
    }

    pub fn handle_flush(
        &self,
        cur_tid: u32,
        handle: u32,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<(), u32> {
        let (fd_id, _, _) = resolve_fd_handle(store, procs, threads, cur_tid, handle, 0)?;
        self.flush(fd_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_file_info(
        &self,
        cur_tid: u32,
        handle: u32,
        info_class: u32,
        max_reply: usize,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<(u32, Vec<u8>), u32> {
        let (fd_id, _, handle_access) =
            resolve_fd_handle(store, procs, threads, cur_tid, handle, 0)?;
        self.get_file_info(fd_id, handle_access, info_class, max_reply)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_volume_info(
        &self,
        cur_tid: u32,
        handle: u32,
        info_class: u32,
        max_reply: usize,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<Vec<u8>, u32> {
        let (fd_id, _, _) = resolve_fd_handle(store, procs, threads, cur_tid, handle, 0)?;
        self.get_volume_info(fd_id, info_class, max_reply)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_completion_info(
        &mut self,
        cur_tid: u32,
        req: &SetCompletionInfoRequest,
        store: &mut ObjectStore,
        sync: &SyncEngine,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<(), u32> {
        let (fd_id, _, _) = resolve_fd_handle(store, procs, threads, cur_tid, req.handle, 0)?;
        let (port_obj, port_access) = resolve_handle(procs, threads, cur_tid, req.chandle)?;
        let hdr = store.get(port_obj).ok_or(STATUS_INVALID_HANDLE)?;
        if hdr.type_id != ObjectTypeId::IoCompletion {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        if (port_access & IO_COMPLETION_MODIFY_STATE) != IO_COMPLETION_MODIFY_STATE {
            return Err(STATUS_ACCESS_DENIED);
        }
        self.set_completion_info(fd_id, port_obj, req.ckey, store, sync)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_add_fd_completion(
        &self,
        cur_tid: u32,
        req: &AddFdCompletionRequest,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<Vec<WaitWakeup>, u32> {
        let (fd_id, _, _) = resolve_fd_handle(store, procs, threads, cur_tid, req.handle, 0)?;
        self.add_fd_completion(
            fd_id,
            req.cvalue,
            req.status,
            req.information,
            req.r#async != 0,
            store,
            sync,
            select,
            completions,
            threads,
        )
    }

    pub fn handle_set_fd_completion_mode(
        &mut self,
        cur_tid: u32,
        req: &SetFdCompletionModeRequest,
        store: &ObjectStore,
        sync: &SyncEngine,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<(), u32> {
        let (fd_id, _, _) = resolve_fd_handle(store, procs, threads, cur_tid, req.handle, 0)?;
        self.set_fd_completion_mode(fd_id, req.flags, sync)
    }

    pub fn handle_set_fd_disp_info(
        &mut self,
        cur_tid: u32,
        req: &SetFdDispInfoRequest,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<(), u32> {
        let (fd_id, _, _) = resolve_fd_handle(store, procs, threads, cur_tid, req.handle, DELETE)?;
        self.set_fd_disp_info(fd_id, req.flags)
    }

    pub fn handle_set_fd_name_info(
        &mut self,
        cur_tid: u32,
        req: &SetFdNameInfoRequest,
        data: &[u8],
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<(), u32> {
        let namelen = req.namelen as usize;
        if namelen > data.len() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let nt_name = decode_utf16_bytes(&data[..(namelen & !1)]);
        let unix_name = &data[namelen..];
        let root_fd = if req.rootdir != 0 {
            let (root_obj, _) = resolve_handle(procs, threads, cur_tid, req.rootdir)?;
            let hdr = store.get(root_obj).ok_or(STATUS_INVALID_HANDLE)?;
            let ObjectKind::Dir(rid) = hdr.kind else {
                return Err(STATUS_OBJECT_TYPE_MISMATCH);
            };
            Some(rid)
        } else {
            None
        };
        let (fd_id, _, _) = resolve_fd_handle(store, procs, threads, cur_tid, req.handle, 0)?;
        self.set_fd_name_info(fd_id, root_fd, nt_name, unix_name, req.link != 0, req.flags)
    }

    pub fn handle_set_fd_eof_info(
        &self,
        cur_tid: u32,
        req: &SetFdEofInfoRequest,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<(), u32> {
        let (fd_id, _, _) = resolve_fd_handle(store, procs, threads, cur_tid, req.handle, 0)?;
        self.set_fd_eof_info(fd_id, req.eof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        IMAGE_FILE_MACHINE_AMD64, STATUS_WAIT_0, SYNCHRONIZE, SelectOp, SelectOpWait,
        SelectOpcode, TIMEOUT_INFINITE,
    };
    use crate::registry::{Registry, ascii_to_utf16};
    use crate::standalone::namespace::Namespace;
    use crate::standalone::process::ProcessTable;
    use crate::standalone::select::SelectEngine;
    use crate::standalone::sync::{SyncEngine, SyncTier};
    use crate::standalone::thread::ThreadTable;
    use crate::standalone::token::TokenStore;
    use crate::wire::{
        create_unix_socketpair, recv_server_fd_from_server, send_server_fd_to_client,
    };

    struct TestEnv {
        store: ObjectStore,
        ns: Namespace,
        sync: SyncEngine,
        select: SelectEngine,
        completions: CompletionEngine,
        procs: ProcessTable,
        threads: ThreadTable,
        fds: FdCore,
        pid: u32,
        tid1: u32,
        tid2: u32,
    }

    impl TestEnv {
        fn new() -> Self {
            let reg = Registry::new_empty();
            let mut store = ObjectStore::new();
            let ns = Namespace::init(&mut store, &reg);
            let mut sync = SyncEngine::detect(0, true, true);
            assert_eq!(sync.tier(), SyncTier::ServerOnly);
            let mut tokens = TokenStore::new();
            let mut procs = ProcessTable::new(IMAGE_FILE_MACHINE_AMD64);
            let mut threads = ThreadTable::new();
            let (pid, _) = procs.create_bootstrap_process(
                &mut store,
                &mut sync,
                &mut tokens,
                None,
                IMAGE_FILE_MACHINE_AMD64,
            );
            let (tid1, _) = threads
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
            let (tid2, _) = threads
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
                store,
                ns,
                sync,
                select: SelectEngine::new(),
                completions: CompletionEngine::new(),
                procs,
                threads,
                fds: FdCore::new(),
                pid,
                tid1,
                tid2,
            }
        }
    }

    #[test]
    fn share_mode_conflict_and_delete_on_close() {
        let mut env = TestEnv::new();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("shared.txt");
        let nt = ascii_to_utf16("\\??\\C:\\shared.txt");

        let fd1 = env
            .fds
            .open_unix_fd(
                None,
                &path,
                nt.clone(),
                libc::O_CREAT | libc::O_EXCL,
                0o644,
                FILE_READ_DATA | FILE_WRITE_DATA | DELETE,
                FILE_SHARE_READ | FILE_SHARE_DELETE, // no FILE_SHARE_WRITE
                0,
                FdOwner::RegularFile,
                &mut env.sync,
            )
            .unwrap();
        assert!(path.exists());

        // Second write open violates missing FILE_SHARE_WRITE.
        let err = env
            .fds
            .open_unix_fd(
                None,
                &path,
                nt.clone(),
                0,
                0o644,
                FILE_WRITE_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                0,
                FdOwner::RegularFile,
                &mut env.sync,
            )
            .unwrap_err();
        assert_eq!(err, STATUS_SHARING_VIOLATION);

        // Second read open succeeds because FILE_SHARE_READ is set.
        let fd2 = env
            .fds
            .open_unix_fd(
                None,
                &path,
                nt,
                0,
                0o644,
                FILE_READ_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                0,
                FdOwner::RegularFile,
                &mut env.sync,
            )
            .unwrap();

        // Register poll events and verify Del is emitted before close drops OwnedFd.
        env.fds.set_poll_events(fd1, libc::POLLIN as i32);
        let ops_add = env.fds.drain_epoll_ops();
        assert_eq!(ops_add.len(), 1);
        assert!(matches!(ops_add[0], FdEpollOp::Add { fd_id, .. } if fd_id == fd1));

        // Mark delete-on-close via set_fd_disp_info(FILE_DISPOSITION_DELETE).
        env.fds
            .set_fd_disp_info(fd1, FILE_DISPOSITION_DELETE)
            .unwrap();
        let raw_fd1 = env.fds.get_unix_fd(fd1).unwrap();
        let _ = env.fds.close_fd(
            fd1,
            Some(env.pid),
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
        );
        let ops_del = env.fds.drain_epoll_ops();
        assert_eq!(ops_del.len(), 1);
        match ops_del[0] {
            FdEpollOp::Del { fd_id, unix_fd } => {
                assert_eq!(fd_id, fd1);
                assert_eq!(unix_fd, raw_fd1);
                // Descriptor must remain open until caller finishes EPOLL_CTL_DEL and drains.
                assert_ne!(unsafe { libc::fcntl(unix_fd, libc::F_GETFD) }, -1);
            }
            other => panic!("expected FdEpollOp::Del, got {other:?}"),
        }
        let deferred = env.fds.drain_closed_fds();
        assert_eq!(deferred.len(), 1);
        drop(deferred);
        assert_eq!(unsafe { libc::fcntl(raw_fd1, libc::F_GETFD) }, -1);
        // File stays until last inode ref closes.
        assert!(path.exists());

        let _ = env.fds.close_fd(
            fd2,
            Some(env.pid),
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
        );
        assert!(!path.exists());
    }

    #[test]
    fn byte_range_lock_overlap_wait_and_enlock_resilience() {
        let mut env = TestEnv::new();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("lock.bin");
        fs::write(&path, [0u8; 128]).unwrap();
        let nt = ascii_to_utf16("\\??\\C:\\lock.bin");
        let access = FILE_READ_DATA | FILE_WRITE_DATA;
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE;

        let fd1 = env
            .fds
            .open_unix_fd(None, &path, nt.clone(), 0, 0o644, access, share, 0, FdOwner::RegularFile, &mut env.sync)
            .unwrap();
        let fd2 = env
            .fds
            .open_unix_fd(None, &path, nt, 0, 0o644, access, share, 0, FdOwner::RegularFile, &mut env.sync)
            .unwrap();

        // Exclusive lock [10, 30) on fd1 succeeds.
        assert_eq!(
            env.fds
                .lock_fd(env.pid, fd1, 10, 20, false, false, &mut env.store, &mut env.sync)
                .unwrap(),
            None
        );

        // Overlapping shared lock [20, 40) on fd2 fails with STATUS_FILE_LOCK_CONFLICT (Wine C parity).
        assert_eq!(
            env.fds
                .lock_fd(env.pid, fd2, 20, 20, true, false, &mut env.store, &mut env.sync)
                .unwrap_err(),
            STATUS_FILE_LOCK_CONFLICT
        );

        // Blocking wait returns waitable event signaled when fd1 unlocks.
        let wait_ev = env
            .fds
            .lock_fd(env.pid, fd2, 20, 20, true, true, &mut env.store, &mut env.sync)
            .unwrap()
            .expect("expected waitable lock event");
        let wait_handle = env
            .procs
            .get_mut(env.pid)
            .unwrap()
            .handles
            .alloc(wait_ev, SYNCHRONIZE, 0)
            .unwrap();
        env.store.grab_for_handle(wait_ev);

        let mut handles = [0u32; 64];
        handles[0] = wait_handle;
        let sel_op = SelectOp {
            wait: SelectOpWait {
                op: SelectOpcode::Wait as i32,
                __pad: 0,
                handles,
            },
        };
        let res = env.select.select_op(
            env.pid,
            env.tid2,
            0xdead_beef,
            0,
            TIMEOUT_INFINITE,
            &sel_op,
            8,
            0,
            crate::protocol::ApcResult::default(),
            &mut env.store,
            &mut env.procs.get_mut(env.pid).unwrap().handles,
            &mut env.sync,
            0,
            0,
        );
        assert_eq!(res.status, crate::protocol::STATUS_PENDING);

        let wakeups = env
            .fds
            .unlock_fd(env.pid, fd1, 10, 20, &mut env.store, &mut env.sync, &mut env.select)
            .unwrap();
        assert_eq!(wakeups.len(), 1);
        assert_eq!(wakeups[0].tid, env.tid2);
        assert_eq!(wakeups[0].reply.signaled, STATUS_WAIT_0 as i32);

        // Clean up handle ref.
        let closed = env
            .procs
            .get_mut(env.pid)
            .unwrap()
            .handles
            .close(wait_handle)
            .unwrap();
        if let Some(removed) = env.store.release_from_handle(closed) {
            env.sync.destroy_object(&removed.kind);
        }

        // Process cleanup releases remaining locks so fd2 can take exclusive lock.
        let pid_other = env.pid + 4;
        assert_eq!(
            env.fds
                .lock_fd(pid_other, fd1, 0, 16, false, false, &mut env.store, &mut env.sync)
                .unwrap(),
            None
        );
        assert_eq!(
            env.fds
                .lock_fd(env.pid, fd2, 0, 16, false, false, &mut env.store, &mut env.sync)
                .unwrap_err(),
            STATUS_FILE_LOCK_CONFLICT
        );
        // Duplicated/inherited handle from another PID can unlock on the same fd_id.
        let pid_dup = pid_other + 4;
        let _ = env
            .fds
            .unlock_fd(pid_dup, fd1, 0, 16, &mut env.store, &mut env.sync, &mut env.select)
            .unwrap();
        assert_eq!(
            env.fds
                .lock_fd(pid_other, fd1, 0, 16, false, false, &mut env.store, &mut env.sync)
                .unwrap(),
            None
        );
        let _ = env
            .fds
            .remove_process_locks(pid_other, &mut env.store, &mut env.sync, &mut env.select);
        assert_eq!(
            env.fds
                .lock_fd(env.pid, fd2, 0, 16, false, false, &mut env.store, &mut env.sync)
                .unwrap(),
            None
        );

        // Unix lock conflict maps to STATUS_PENDING when wait=true and STATUS_FILE_LOCK_CONFLICT otherwise.
        assert_eq!(
            lock_fd_unix_conflict_result(STATUS_FILE_LOCK_CONFLICT, true),
            STATUS_PENDING
        );
        assert_eq!(
            lock_fd_unix_conflict_result(STATUS_FILE_LOCK_CONFLICT, false),
            STATUS_FILE_LOCK_CONFLICT
        );
        assert_eq!(
            lock_fd_unix_conflict_result(STATUS_ACCESS_DENIED, true),
            STATUS_ACCESS_DENIED
        );

        // Verify EAGAIN and EACCES (with active flock) map to STATUS_FILE_LOCK_CONFLICT.
        {
            let mut fs_locks = true;
            let mut lock_type = libc::F_WRLCK as i16;
            let mut max_off = MAX_UNIX_OFFSET_INIT;
            assert_eq!(
                classify_unix_lock_errno(libc::EAGAIN, &mut fs_locks, &mut lock_type, &mut max_off, || false),
                UnixLockAction::Err(STATUS_FILE_LOCK_CONFLICT)
            );
            assert_eq!(
                classify_unix_lock_errno(libc::EACCES, &mut fs_locks, &mut lock_type, &mut max_off, || true),
                UnixLockAction::Err(STATUS_FILE_LOCK_CONFLICT)
            );
        }

        // Verify ENOLCK / EOPNOTSUPP / ENOSYS are non-fatal and disable fs_locks.
        for errno in [libc::ENOLCK, libc::EOPNOTSUPP, libc::ENOSYS] {
            let mut fs_locks = true;
            let mut lock_type = libc::F_WRLCK as i16;
            let mut max_off = MAX_UNIX_OFFSET_INIT;
            let act = classify_unix_lock_errno(
                errno,
                &mut fs_locks,
                &mut lock_type,
                &mut max_off,
                || false,
            );
            assert_eq!(act, UnixLockAction::Done);
            assert!(!fs_locks);
        }

        let _ = env.fds.close_fd(
            fd1,
            Some(env.pid),
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
        );
        let _ = env.fds.close_fd(
            fd2,
            Some(env.pid),
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
        );
    }

    #[test]
    fn set_fd_name_info_rename_and_eof_truncate() {
        let mut env = TestEnv::new();
        let tmp = tempfile::tempdir().unwrap();
        let p1 = tmp.path().join("orig.dat");
        let p2 = tmp.path().join("renamed.dat");
        fs::write(&p1, b"0123456789abcdef").unwrap();

        let fd = env
            .fds
            .open_unix_fd(
                None,
                &p1,
                ascii_to_utf16("\\??\\C:\\orig.dat"),
                0,
                0o644,
                FILE_READ_DATA | FILE_WRITE_DATA | DELETE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                0,
                FdOwner::RegularFile,
                &mut env.sync,
            )
            .unwrap();

        let new_nt = ascii_to_utf16("\\??\\C:\\renamed.dat");
        env.fds
            .set_fd_name_info(
                fd,
                None,
                new_nt.clone(),
                p2.as_os_str().as_bytes(),
                false,
                FILE_RENAME_REPLACE_IF_EXISTS,
            )
            .unwrap();
        assert!(!p1.exists());
        assert!(p2.exists());
        assert_eq!(env.fds.get_nt_name(fd), new_nt.as_slice());
        assert_eq!(
            env.fds.get_unix_name(fd),
            Some(fs::canonicalize(&p2).unwrap().as_os_str().as_bytes())
        );

        // Truncate then extend EOF.
        env.fds.set_fd_eof_info(fd, 5).unwrap();
        assert_eq!(fs::metadata(&p2).unwrap().len(), 5);
        env.fds.set_fd_eof_info(fd, 4096).unwrap();
        assert_eq!(fs::metadata(&p2).unwrap().len(), 4096);

        // Query volume info: FileFsSizeInformation & FileFsAttributeInformation.
        let size_buf = env
            .fds
            .get_volume_info(fd, FILE_FS_SIZE_INFORMATION_CLASS, 64)
            .unwrap();
        assert_eq!(size_buf.len(), 24);
        let total_units = i64::from_le_bytes(size_buf[0..8].try_into().unwrap());
        let bytes_per_sector = u32::from_le_bytes(size_buf[20..24].try_into().unwrap());
        assert!(total_units > 0);
        assert!(bytes_per_sector == 512 || bytes_per_sector == 2048);

        let attr_buf = env
            .fds
            .get_volume_info(fd, FILE_FS_ATTRIBUTE_INFORMATION_CLASS, 64)
            .unwrap();
        assert!(attr_buf.len() >= 16);
        let fs_attrs = u32::from_le_bytes(attr_buf[0..4].try_into().unwrap());
        let max_comp = i32::from_le_bytes(attr_buf[4..8].try_into().unwrap());
        let fs_name_len = u32::from_le_bytes(attr_buf[8..12].try_into().unwrap()) as usize;
        assert!(fs_attrs != 0);
        assert!(max_comp >= 221);
        assert_eq!(attr_buf.len(), 12 + fs_name_len);
        assert!(fs_name_len > 0);
        // Odd max_reply clamps FileSystemNameLength to an even UTF-16 byte boundary.
        let attr_odd = env
            .fds
            .get_volume_info(fd, FILE_FS_ATTRIBUTE_INFORMATION_CLASS, 17)
            .unwrap();
        let odd_len = u32::from_le_bytes(attr_odd[8..12].try_into().unwrap()) as usize;
        assert_eq!(odd_len % 2, 0);
        assert_eq!(odd_len, 4);

        let _ = env.fds.close_fd(
            fd,
            Some(env.pid),
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
        );
    }

    #[test]
    fn get_handle_fd_sends_exact_scm_rights_msg() {
        let mut env = TestEnv::new();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("wire.txt");
        fs::write(&path, b"payload").unwrap();

        let fd = env
            .fds
            .open_unix_fd(
                None,
                &path,
                ascii_to_utf16("\\??\\C:\\wire.txt"),
                0,
                0o644,
                FILE_READ_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_SYNCHRONOUS_IO_NONALERT,
                FdOwner::RegularFile,
                &mut env.sync,
            )
            .unwrap();

        let (raw_fd, fd_type, cacheable, access, options) =
            env.fds.get_fd_info_for_wire(fd).unwrap();
        assert!(raw_fd >= 0);
        assert_eq!(fd_type, FD_TYPE_FILE);
        assert_eq!(cacheable, 1);
        assert_eq!(access, FILE_READ_DATA);
        assert_eq!(options, FILE_SYNCHRONOUS_IO_NONALERT);

        let (srv, cli) = create_unix_socketpair().unwrap();
        let req_handle = 0x0000_0014u32;
        send_server_fd_to_client(srv.as_raw_fd(), req_handle, Some(raw_fd)).unwrap();
        let (got_id, got_fd_opt) = recv_server_fd_from_server(cli.as_raw_fd())
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(got_id, req_handle);
        let got_fd = got_fd_opt.expect("expected dup'd SCM_RIGHTS fd");
        let mut buf = [0u8; 7];
        let n = unsafe { libc::pread(got_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert_eq!(n, 7);
        assert_eq!(&buf, b"payload");

        let _ = env.fds.close_fd(
            fd,
            Some(env.pid),
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
        );
    }

    #[test]
    fn close_fd_destroys_last_completion_port_ref_and_copy_completion_guards_refs() {
        let mut env = TestEnv::new();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("iocp.bin");
        fs::write(&path, b"abc").unwrap();

        let (port_handle, _) = env
            .completions
            .create_completion(
                &mut env.store,
                &env.ns,
                &mut env.procs,
                &env.threads,
                &mut env.sync,
                env.tid1,
                crate::standalone::completion::IO_COMPLETION_ALL_ACCESS,
                0,
                &[],
            )
            .unwrap();
        let port_obj = env
            .procs
            .get(env.pid)
            .unwrap()
            .handles
            .get(port_handle)
            .unwrap()
            .obj;

        // Invalid fd_id returns STATUS_INVALID_HANDLE before overlapped check.
        assert_eq!(
            env.fds
                .set_completion_info(999, port_obj, 0x11, &mut env.store, &env.sync)
                .unwrap_err(),
            STATUS_INVALID_HANDLE
        );

        let fd1 = env
            .fds
            .open_unix_fd(
                None,
                &path,
                ascii_to_utf16("\\??\\C:\\iocp.bin"),
                0,
                0o644,
                FILE_READ_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                0,
                FdOwner::RegularFile,
                &mut env.sync,
            )
            .unwrap();
        let fd2 = env
            .fds
            .open_unix_fd(
                None,
                &path,
                ascii_to_utf16("\\??\\C:\\iocp.bin"),
                0,
                0o644,
                FILE_READ_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                0,
                FdOwner::RegularFile,
                &mut env.sync,
            )
            .unwrap();

        env.fds
            .set_completion_info(fd1, port_obj, 0xaa, &mut env.store, &env.sync)
            .unwrap();
        let refs_after_attach = env.store.get(port_obj).unwrap().ref_count;
        assert_eq!(refs_after_attach, 2);

        // copy_completion to invalid dst or already-bound dst must not leak a ref.
        env.fds.copy_completion(fd1, 999, &mut env.store);
        assert_eq!(env.store.get(port_obj).unwrap().ref_count, refs_after_attach);
        env.fds.copy_completion(fd1, fd1, &mut env.store);
        assert_eq!(env.store.get(port_obj).unwrap().ref_count, refs_after_attach);

        // copy_completion to empty fd2 grabs exactly one ref.
        env.fds.copy_completion(fd1, fd2, &mut env.store);
        assert_eq!(env.store.get(port_obj).unwrap().ref_count, refs_after_attach + 1);
        // Second copy_completion onto already-bound fd2 does not grab again.
        env.fds.copy_completion(fd1, fd2, &mut env.store);
        assert_eq!(env.store.get(port_obj).unwrap().ref_count, refs_after_attach + 1);

        // Close port handle and fd2; fd1 still holds final ref.
        let closed = env
            .procs
            .get_mut(env.pid)
            .unwrap()
            .handles
            .close(port_handle)
            .unwrap();
        assert!(env.store.release_from_handle(closed).is_none());
        let _ = env.fds.close_fd(
            fd2,
            Some(env.pid),
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
        );
        assert_eq!(env.store.get(port_obj).unwrap().ref_count, 1);

        // Post a packet so SelectEngine marks port_obj externally signaled, then close fd1.
        let _ = env.completions.add_completion_to_obj(
            port_obj,
            crate::standalone::completion::CompletionPacket::default(),
            &env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.threads,
        );
        assert!(env.select.is_external_signaled(port_obj));

        let _ = env.fds.close_fd(
            fd1,
            Some(env.pid),
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
        );
        assert!(env.store.get(port_obj).is_none());
        assert!(!env.select.is_external_signaled(port_obj));
        assert_eq!(
            env.store.type_info(ObjectTypeId::IoCompletion).obj_count,
            0
        );
    }
}
