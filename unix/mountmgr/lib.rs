//! `#![no_std]` Rust ELF replacement for Wine's `x86_64-unix/mountmgr.so`.
//!
//! Replaces `dlls/mountmgr.sys/{unixlib,dbus,cred}.c` with direct `/proc/mounts`,
//! `fstatvfs`, `/dev/disk/by-uuid`, `/dev/disk/by-label`, and `/sys/block` lookup.
//! Zero D-Bus dependency; `DT_NEEDED` stays strictly `{"libc.so.6"}`.

#![no_std]

#[path = "../common/ntdll_bridge.rs"]
mod ntdll_bridge;
#[path = "../common/runtime.rs"]
mod runtime;

mod abi;
mod mounts;

use abi::{
    ADD_DOS_DEVICE, ADD_VOLUME, AddDriveParams, DEVICE_CDROM, DEVICE_DVD, DEVICE_FLOPPY,
    DequeueDeviceOpParams, DetectPortsParams, DeviceInfo, DhcpRequestParams, Dirent, FILE_OPEN,
    FILE_OPEN_IF, GetDosdevSymlinkParams, GetShellFolderParams, GetVolumeDosDevicesParams,
    GetVolumeSizeInfoParams, Guid, IoctlParams, MatchUnixdevParams, ReadVolumeFileParams,
    RunLoopParams, STATUS_ACCESS_DENIED, STATUS_ACCESS_VIOLATION, STATUS_BUFFER_TOO_SMALL,
    STATUS_DEVICE_BUSY, STATUS_DEVICE_NOT_READY, STATUS_DIRECTORY_NOT_EMPTY, STATUS_DISK_FULL,
    STATUS_ILLEGAL_FUNCTION, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_HANDLE,
    STATUS_IO_TIMEOUT, STATUS_NO_MEDIA_IN_DEVICE, STATUS_NO_SUCH_DEVICE, STATUS_NO_SUCH_FILE,
    STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND, STATUS_PIPE_DISCONNECTED, STATUS_REPARSE_POINT_NOT_RESOLVED,
    STATUS_SHARING_VIOLATION, STATUS_TOO_MANY_OPENED_FILES, STATUS_UNSUCCESSFUL,
    SetDosdevSymlinkParams, SetShellFolderParams, SizeInfo, Stat, StatVfs,
};
use core::ffi::{c_char, c_int, c_void};
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};
use runtime::{
    NtStatus, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_SUCCESS, UnixlibEntry, c_strlen,
};

const O_RDONLY: c_int = 0;
const F_OK: c_int = 0;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFBLK: u32 = 0o060000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

const EPERM: c_int = 1;
const ENOENT: c_int = 2;
const EIO: c_int = 5;
const ENXIO: c_int = 6;
const EBADF: c_int = 9;
const EAGAIN: c_int = 11;
const EACCES: c_int = 13;
const EFAULT: c_int = 14;
const EBUSY: c_int = 16;
const ENOTDIR: c_int = 20;
const EISDIR: c_int = 21;
const EINVAL: c_int = 22;
const ENFILE: c_int = 23;
const EMFILE: c_int = 24;
const ENOTTY: c_int = 25;
const ENOSPC: c_int = 28;
const ESPIPE: c_int = 29;
const EROFS: c_int = 30;
const EPIPE: c_int = 32;
const ENOTEMPTY: c_int = 39;
const ELOOP: c_int = 40;
const ETIME: c_int = 62;
const EOPNOTSUPP: c_int = 95;
const ECONNRESET: c_int = 104;
const ENOMEDIUM: c_int = 123;

type NtdllGetUnixFileNameFn =
    unsafe extern "C" fn(dos: *const u16, unix_name: *mut *mut c_char, disposition: u32) -> NtStatus;

unsafe extern "C" {
    fn __errno_location() -> *mut c_int;
    fn malloc(size: usize) -> *mut c_void;
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
    fn getenv(name: *const c_char) -> *const c_char;
    fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn stat(path: *const c_char, buf: *mut Stat) -> c_int;
    fn lstat(path: *const c_char, buf: *mut Stat) -> c_int;
    fn fstat(fd: c_int, buf: *mut Stat) -> c_int;
    fn fstatvfs(fd: c_int, buf: *mut StatVfs) -> c_int;
    fn readlink(path: *const c_char, buf: *mut c_char, bufsiz: usize) -> isize;
    fn symlink(target: *const c_char, linkpath: *const c_char) -> c_int;
    fn unlink(path: *const c_char) -> c_int;
    fn rename(oldpath: *const c_char, newpath: *const c_char) -> c_int;
    fn mkdir(path: *const c_char, mode: u32) -> c_int;
    fn rmdir(path: *const c_char) -> c_int;
    fn access(path: *const c_char, mode: c_int) -> c_int;
    fn realpath(path: *const c_char, resolved: *mut c_char) -> *mut c_char;
    fn opendir(name: *const c_char) -> *mut c_void;
    fn readdir(dirp: *mut c_void) -> *mut Dirent;
    fn closedir(dirp: *mut c_void) -> c_int;
}

static OP_THREAD: AtomicUsize = AtomicUsize::new(0);
static OP_APC: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn errno() -> c_int {
    unsafe { *__errno_location() }
}

#[inline]
fn is_dir(mode: u32) -> bool {
    (mode & S_IFMT) == S_IFDIR
}

#[inline]
fn is_reg(mode: u32) -> bool {
    (mode & S_IFMT) == S_IFREG
}

#[inline]
fn is_lnk(mode: u32) -> bool {
    (mode & S_IFMT) == S_IFLNK
}

#[inline]
fn is_blk(mode: u32) -> bool {
    (mode & S_IFMT) == S_IFBLK
}

fn errno_to_status(err: c_int) -> NtStatus {
    match err {
        EAGAIN => STATUS_SHARING_VIOLATION,
        EBADF => STATUS_INVALID_HANDLE,
        EBUSY => STATUS_DEVICE_BUSY,
        ENOSPC => STATUS_DISK_FULL,
        EPERM | EROFS | EACCES => STATUS_ACCESS_DENIED,
        ENOTDIR => STATUS_OBJECT_PATH_NOT_FOUND,
        ENOENT => STATUS_OBJECT_NAME_NOT_FOUND,
        EISDIR => STATUS_INVALID_DEVICE_REQUEST,
        EMFILE | ENFILE => STATUS_TOO_MANY_OPENED_FILES,
        EINVAL => STATUS_INVALID_PARAMETER,
        ENOTEMPTY => STATUS_DIRECTORY_NOT_EMPTY,
        EPIPE | ECONNRESET => STATUS_PIPE_DISCONNECTED,
        EIO => STATUS_DEVICE_NOT_READY,
        ENOMEDIUM => STATUS_NO_MEDIA_IN_DEVICE,
        ENXIO => STATUS_NO_SUCH_DEVICE,
        ENOTTY | EOPNOTSUPP => STATUS_NOT_SUPPORTED,
        EFAULT => STATUS_ACCESS_VIOLATION,
        ESPIPE => STATUS_ILLEGAL_FUNCTION,
        ELOOP => STATUS_REPARSE_POINT_NOT_RESOLVED,
        ETIME => STATUS_IO_TIMEOUT,
        _ => STATUS_UNSUCCESSFUL,
    }
}

unsafe fn cstr_bytes<'a>(ptr: *const c_char) -> &'a [u8] {
    let len = unsafe { c_strlen(ptr.cast::<u8>()) };
    unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), len) }
}

unsafe fn alloc_joined(parts: &[&[u8]]) -> *mut u8 {
    let mut total = 1usize;
    for p in parts {
        match total.checked_add(p.len()) {
            Some(v) => total = v,
            None => return ptr::null_mut(),
        }
    }
    let buf = unsafe { malloc(total) }.cast::<u8>();
    if buf.is_null() {
        return ptr::null_mut();
    }
    let mut off = 0usize;
    for p in parts {
        if !p.is_empty() {
            unsafe { ptr::copy_nonoverlapping(p.as_ptr(), buf.add(off), p.len()) };
            off += p.len();
        }
    }
    unsafe { *buf.add(off) = 0 };
    buf
}

unsafe fn get_dosdevices_path(dev: *const c_char) -> *mut u8 {
    if dev.is_null() {
        return ptr::null_mut();
    }
    let dev_bytes = unsafe { cstr_bytes(dev) };
    let prefix = unsafe { getenv(c"WINEPREFIX".as_ptr()) };
    if !prefix.is_null() && unsafe { *prefix } != 0 {
        let p = unsafe { cstr_bytes(prefix) };
        return unsafe { alloc_joined(&[p, b"/dosdevices/", dev_bytes]) };
    }
    let home = unsafe { getenv(c"HOME".as_ptr()) };
    if !home.is_null() && unsafe { *home } != 0 {
        let h = unsafe { cstr_bytes(home) };
        return unsafe { alloc_joined(&[h, b"/.wine/dosdevices/", dev_bytes]) };
    }
    ptr::null_mut()
}

fn push_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) -> bool {
    if *pos + src.len() > buf.len() {
        return false;
    }
    buf[*pos..*pos + src.len()].copy_from_slice(src);
    *pos += src.len();
    true
}

fn push_u32_dec(buf: &mut [u8], pos: &mut usize, mut n: u32) -> bool {
    let mut digits = [0u8; 10];
    let mut count = 0usize;
    if n == 0 {
        digits[0] = b'0';
        count = 1;
    } else {
        while n > 0 {
            digits[count] = b'0' + (n % 10) as u8;
            n /= 10;
            count += 1;
        }
    }
    if *pos + count > buf.len() {
        return false;
    }
    for i in (0..count).rev() {
        buf[*pos] = digits[i];
        *pos += 1;
    }
    true
}

unsafe fn read_file_bytes(path: *const c_char, max_size: usize) -> (*mut u8, usize) {
    let fd = unsafe { open(path, O_RDONLY) };
    if fd < 0 {
        return (ptr::null_mut(), 0);
    }
    let mut cap = 8192usize.min(max_size);
    if cap == 0 {
        unsafe { close(fd) };
        return (ptr::null_mut(), 0);
    }
    let mut buf = unsafe { malloc(cap) }.cast::<u8>();
    if buf.is_null() {
        unsafe { close(fd) };
        return (ptr::null_mut(), 0);
    }
    let mut len = 0usize;
    loop {
        if len == cap {
            if cap >= max_size {
                break;
            }
            let new_cap = cap.saturating_mul(2).min(max_size);
            let grown = unsafe { realloc(buf.cast::<c_void>(), new_cap) }.cast::<u8>();
            if grown.is_null() {
                unsafe {
                    free(buf.cast::<c_void>());
                    close(fd);
                }
                return (ptr::null_mut(), 0);
            }
            buf = grown;
            cap = new_cap;
        }
        let n = unsafe { read(fd, buf.add(len).cast::<c_void>(), cap - len) };
        if n > 0 {
            len += n as usize;
        } else if n == 0 {
            break;
        } else {
            unsafe {
                free(buf.cast::<c_void>());
                close(fd);
            }
            return (ptr::null_mut(), 0);
        }
    }
    unsafe { close(fd) };
    (buf, len)
}

unsafe fn read_sysfs_removable(dev_name: &[u8]) -> bool {
    let mut path = [0u8; 256];
    let mut pos = 0usize;
    if push_bytes(&mut path, &mut pos, b"/sys/block/")
        && push_bytes(&mut path, &mut pos, dev_name)
        && push_bytes(&mut path, &mut pos, b"/removable\0")
    {
        let fd = unsafe { open(path.as_ptr().cast::<c_char>(), O_RDONLY) };
        if fd >= 0 {
            let mut val = [0u8; 16];
            let n = unsafe { read(fd, val.as_mut_ptr().cast::<c_void>(), val.len()) };
            unsafe { close(fd) };
            if n > 0 {
                return mounts::parse_removable_flag(&val[..n as usize]);
            }
        }
    }
    let parent = mounts::sysfs_parent_block(dev_name);
    if parent != dev_name {
        pos = 0;
        if push_bytes(&mut path, &mut pos, b"/sys/block/")
            && push_bytes(&mut path, &mut pos, parent)
            && push_bytes(&mut path, &mut pos, b"/removable\0")
        {
            let fd = unsafe { open(path.as_ptr().cast::<c_char>(), O_RDONLY) };
            if fd >= 0 {
                let mut val = [0u8; 16];
                let n = unsafe { read(fd, val.as_mut_ptr().cast::<c_void>(), val.len()) };
                unsafe { close(fd) };
                if n > 0 {
                    return mounts::parse_removable_flag(&val[..n as usize]);
                }
            }
        }
    }
    false
}

unsafe fn find_disk_by_rdev(
    dir_path: &[u8],
    target_rdev: u64,
    out: &mut [u8],
) -> Option<usize> {
    let mut dir_c = [0u8; 128];
    let mut dpos = 0usize;
    if !push_bytes(&mut dir_c, &mut dpos, dir_path) || !push_bytes(&mut dir_c, &mut dpos, b"\0") {
        return None;
    }
    let dirp = unsafe { opendir(dir_c.as_ptr().cast::<c_char>()) };
    if dirp.is_null() {
        return None;
    }
    let mut found = None;
    loop {
        let ent = unsafe { readdir(dirp) };
        if ent.is_null() {
            break;
        }
        let name_ptr = unsafe { (*ent).d_name.as_ptr() };
        let name_len = unsafe { c_strlen(name_ptr) };
        let name = unsafe { core::slice::from_raw_parts(name_ptr, name_len) };
        if name == b"." || name == b".." {
            continue;
        }
        let mut entry_path = [0u8; 512];
        let mut epos = 0usize;
        if !push_bytes(&mut entry_path, &mut epos, dir_path)
            || !push_bytes(&mut entry_path, &mut epos, b"/")
            || !push_bytes(&mut entry_path, &mut epos, name)
            || !push_bytes(&mut entry_path, &mut epos, b"\0")
        {
            continue;
        }
        let mut st = core::mem::MaybeUninit::<Stat>::zeroed();
        if unsafe { stat(entry_path.as_ptr().cast::<c_char>(), st.as_mut_ptr()) } == 0 {
            let st = unsafe { st.assume_init() };
            if st.st_rdev == target_rdev && name.len() <= out.len() {
                out[..name.len()].copy_from_slice(name);
                found = Some(name.len());
                break;
            }
        }
    }
    unsafe { closedir(dirp) };
    found
}

fn add_device_str(
    info: &mut DeviceInfo,
    used: &mut usize,
    src: Option<&[u8]>,
) -> *const c_char {
    let Some(bytes) = src else {
        return ptr::null();
    };
    let need = match bytes.len().checked_add(1) {
        Some(v) => v,
        None => return ptr::null(),
    };
    if *used + need > info.str_buffer.len() {
        return ptr::null();
    }
    let start = *used;
    info.str_buffer[start..start + bytes.len()].copy_from_slice(bytes);
    info.str_buffer[start + bytes.len()] = 0;
    *used += need;
    unsafe { info.str_buffer.as_ptr().add(start).cast::<c_char>() }
}

#[allow(clippy::too_many_arguments)]
unsafe fn queue_device_op(
    queue_apc: ntdll_bridge::NtQueueApcThreadFn,
    op_thread: *mut c_void,
    op_apc: *const c_void,
    op: u32,
    device_type: u32,
    udi: &[u8],
    device: &[u8],
    mount_point: &[u8],
    guid: Option<Guid>,
    label: Option<&[u8]>,
) {
    let info_ptr = unsafe { calloc(1, size_of::<DeviceInfo>()) }.cast::<DeviceInfo>();
    if info_ptr.is_null() {
        return;
    }
    let info = unsafe { &mut *info_ptr };
    info.op = op;
    info.device_type = device_type;
    let mut used = 0usize;
    info.udi = add_device_str(info, &mut used, Some(udi));
    info.device = add_device_str(info, &mut used, Some(device));
    info.mount_point = add_device_str(info, &mut used, Some(mount_point));
    info.label = add_device_str(info, &mut used, label);
    if let Some(g) = guid {
        info.guid_buffer = g;
        info.guid = &raw mut info.guid_buffer;
    }
    let status = unsafe { queue_apc(op_thread, op_apc, info_ptr as usize, 0, 0) };
    if status != STATUS_SUCCESS {
        unsafe { free(info_ptr.cast::<c_void>()) };
    }
}

unsafe fn enumerate_proc_mounts(op_thread: *mut c_void, op_apc: *const c_void) {
    let Some(queue_apc) = ntdll_bridge::cached_fns().nt_queue_apc_thread else {
        return;
    };
    let (data_ptr, data_len) = unsafe { read_file_bytes(c"/proc/mounts".as_ptr(), 1024 * 1024) };
    if data_ptr.is_null() || data_len == 0 {
        if !data_ptr.is_null() {
            unsafe { free(data_ptr.cast::<c_void>()) };
        }
        return;
    }
    let data = unsafe { core::slice::from_raw_parts(data_ptr, data_len) };
    let mut seen_rdevs = [0u64; 128];
    let mut seen_count = 0usize;

    let mut dev_buf = [0u8; 512];
    let mut mnt_buf = [0u8; 1024];
    let mut fs_buf = [0u8; 64];
    let mut real_buf = [0u8; 4096];
    let mut uuid_buf = [0u8; 128];
    let mut label_buf = [0u8; 256];

    for line in data.split(|&b| b == b'\n') {
        let Some(entry) = mounts::parse_mount_line(line) else {
            continue;
        };
        let Some(dev_len) = mounts::unescape_mount_field(entry.device, &mut dev_buf[..511]) else {
            continue;
        };
        dev_buf[dev_len] = 0;
        let device = &dev_buf[..dev_len];
        if mounts::is_virtual_device(device) {
            continue;
        }
        let Some(mnt_len) = mounts::unescape_mount_field(entry.mount_point, &mut mnt_buf[..1023])
        else {
            continue;
        };
        mnt_buf[mnt_len] = 0;
        let mount_point = &mnt_buf[..mnt_len];
        let Some(fs_len) = mounts::unescape_mount_field(entry.fs_type, &mut fs_buf[..63]) else {
            continue;
        };
        let fs_type = &fs_buf[..fs_len];

        let mut st = core::mem::MaybeUninit::<Stat>::zeroed();
        if unsafe { stat(dev_buf.as_ptr().cast::<c_char>(), st.as_mut_ptr()) } != 0 {
            continue;
        }
        let st = unsafe { st.assume_init() };
        if !is_blk(st.st_mode) {
            continue;
        }
        let rdev = st.st_rdev;
        if seen_rdevs[..seen_count].contains(&rdev) {
            continue;
        }
        if seen_count < seen_rdevs.len() {
            seen_rdevs[seen_count] = rdev;
            seen_count += 1;
        }

        let resolved = unsafe {
            realpath(
                dev_buf.as_ptr().cast::<c_char>(),
                real_buf.as_mut_ptr().cast::<c_char>(),
            )
        };
        let sys_dev_path = if !resolved.is_null() {
            unsafe { cstr_bytes(resolved) }
        } else {
            device
        };
        let mut removable = false;
        let mut is_sr = false;
        if let Some(name) = mounts::block_device_name(sys_dev_path) {
            removable = unsafe { read_sysfs_removable(name) };
            is_sr = name.starts_with(b"sr");
        }
        let (mut is_removable, mut dev_type) = mounts::classify_fs_device(fs_type, removable);
        if is_sr && dev_type == mounts::DEVICE_UNKNOWN {
            is_removable = true;
            dev_type = DEVICE_CDROM;
        }

        let guid = unsafe { find_disk_by_rdev(b"/dev/disk/by-uuid", rdev, &mut uuid_buf) }
            .and_then(|n| mounts::parse_uuid(&uuid_buf[..n]))
            .map(|g| Guid {
                data1: g.data1,
                data2: g.data2,
                data3: g.data3,
                data4: g.data4,
            });
        let label = unsafe { find_disk_by_rdev(b"/dev/disk/by-label", rdev, &mut label_buf) }
            .map(|n| &label_buf[..n]);

        if is_removable {
            unsafe {
                queue_device_op(
                    queue_apc,
                    op_thread,
                    op_apc,
                    ADD_DOS_DEVICE,
                    dev_type,
                    device,
                    device,
                    mount_point,
                    guid,
                    label,
                );
            }
        } else if guid.is_some() {
            unsafe {
                queue_device_op(
                    queue_apc,
                    op_thread,
                    op_apc,
                    ADD_VOLUME,
                    mounts::DEVICE_HARDDISK_VOL,
                    device,
                    device,
                    mount_point,
                    guid,
                    label,
                );
            }
        }
    }

    unsafe { free(data_ptr.cast::<c_void>()) };
}

unsafe extern "C" fn run_loop(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const RunLoopParams) };
    OP_THREAD.store(params.op_thread as usize, Ordering::Release);
    OP_APC.store(params.op_apc as usize, Ordering::Release);
    if !params.op_thread.is_null() && !params.op_apc.is_null() {
        unsafe { enumerate_proc_mounts(params.op_thread, params.op_apc) };
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn dequeue_device_op(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const DequeueDeviceOpParams) };
    let src = params.arg as *mut DeviceInfo;
    let dst = params.info;
    if src.is_null() || dst.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { ptr::copy_nonoverlapping(src, dst, 1) };
    let base = src as usize;
    let dst_base = dst as usize;
    let end = base + size_of::<DeviceInfo>();
    let fix_str = |p: *const c_char| -> *const c_char {
        let addr = p as usize;
        if addr >= base && addr < end {
            (dst_base + (addr - base)) as *const c_char
        } else {
            ptr::null()
        }
    };
    unsafe {
        (*dst).udi = fix_str((*dst).udi);
        (*dst).device = fix_str((*dst).device);
        (*dst).mount_point = fix_str((*dst).mount_point);
        (*dst).serial = fix_str((*dst).serial);
        (*dst).label = fix_str((*dst).label);
        if !(*dst).guid.is_null() {
            (*dst).guid = &raw mut (*dst).guid_buffer;
        }
        if !(*dst).scsi_info.is_null() {
            (*dst).scsi_info = &raw mut (*dst).scsi_buffer;
        }
        free(src.cast::<c_void>());
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn add_drive(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const AddDriveParams) };
    if params.device.is_null() || params.letter.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut dev_st = core::mem::MaybeUninit::<Stat>::zeroed();
    if unsafe { stat(params.device, dev_st.as_mut_ptr()) } == -1 {
        return STATUS_NO_SUCH_DEVICE;
    }
    let dev_st = unsafe { dev_st.assume_init() };
    if !is_blk(dev_st.st_mode) {
        return STATUS_NO_SUCH_DEVICE;
    }
    let path = unsafe { get_dosdevices_path(c"a::".as_ptr()) };
    if path.is_null() {
        return STATUS_NO_MEMORY;
    }
    let path_len = unsafe { c_strlen(path) };
    let letter_ptr = unsafe { path.add(path_len - 3) };

    let (first, last) = match params.device_type {
        DEVICE_FLOPPY => (0usize, 2usize),
        DEVICE_CDROM | DEVICE_DVD => (3usize, 26usize),
        _ => (2usize, 26usize),
    };

    let mut in_use = [false; 26];
    let mut drive_st = core::mem::MaybeUninit::<Stat>::zeroed();
    loop {
        let mut avail: Option<usize> = None;
        for drive in first..last {
            if in_use[drive] {
                continue;
            }
            unsafe { *letter_ptr = b'a' + drive as u8 };
            if unsafe { stat(path.cast::<c_char>(), drive_st.as_mut_ptr()) } == -1 {
                if unsafe { lstat(path.cast::<c_char>(), drive_st.as_mut_ptr()) } == -1
                    && errno() == ENOENT
                {
                    if avail.is_none() {
                        unsafe {
                            *letter_ptr.add(2) = 0;
                            if lstat(path.cast::<c_char>(), drive_st.as_mut_ptr()) == -1
                                && errno() == ENOENT
                            {
                                avail = Some(drive);
                            }
                            *letter_ptr.add(2) = b':';
                        }
                    }
                } else {
                    in_use[drive] = true;
                }
            } else {
                in_use[drive] = true;
                let ds = unsafe { drive_st.assume_init_read() };
                if !is_blk(ds.st_mode) {
                    continue;
                }
                if dev_st.st_rdev == ds.st_rdev {
                    unsafe {
                        free(path.cast::<c_void>());
                        *params.letter = drive as c_int;
                    }
                    return STATUS_SUCCESS;
                }
            }
        }
        let Some(drive) = avail else {
            unsafe { free(path.cast::<c_void>()) };
            return STATUS_OBJECT_NAME_COLLISION;
        };
        in_use[drive] = true;
        unsafe { *letter_ptr = b'a' + drive as u8 };
        if unsafe { symlink(params.device, path.cast::<c_char>()) } != -1 {
            unsafe {
                free(path.cast::<c_void>());
                *params.letter = drive as c_int;
            }
            return STATUS_SUCCESS;
        }
    }
}

unsafe extern "C" fn get_dosdev_symlink(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetDosdevSymlinkParams) };
    if params.dev.is_null() || params.dest.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if params.size == 0 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let path = unsafe { get_dosdevices_path(params.dev) };
    if path.is_null() {
        return STATUS_NO_MEMORY;
    }
    let ret = unsafe { readlink(path.cast::<c_char>(), params.dest, params.size as usize) };
    unsafe { free(path.cast::<c_void>()) };
    if ret == -1 {
        return STATUS_NO_SUCH_DEVICE;
    }
    if ret >= params.size as isize {
        return STATUS_BUFFER_TOO_SMALL;
    }
    unsafe { *params.dest.offset(ret) = 0 };
    STATUS_SUCCESS
}

unsafe extern "C" fn set_dosdev_symlink(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SetDosdevSymlinkParams) };
    if params.dev.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let path = unsafe { get_dosdevices_path(params.dev) };
    if path.is_null() {
        return STATUS_NO_MEMORY;
    }
    let mut status = STATUS_SUCCESS;
    unsafe {
        if !params.dest.is_null() && *params.dest != 0 {
            unlink(path.cast::<c_char>());
            if symlink(params.dest, path.cast::<c_char>()) == -1 {
                status = STATUS_ACCESS_DENIED;
            }
        } else {
            unlink(path.cast::<c_char>());
        }
        free(path.cast::<c_void>());
    }
    status
}

unsafe extern "C" fn get_volume_size_info(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetVolumeSizeInfoParams) };
    if params.info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if params.unix_mount.is_null() {
        return STATUS_NO_SUCH_DEVICE;
    }
    let fd = if unsafe { *params.unix_mount } as u8 != b'/' {
        let path = unsafe { get_dosdevices_path(params.unix_mount) };
        if path.is_null() {
            return STATUS_NO_MEMORY;
        }
        let fd = unsafe { open(path.cast::<c_char>(), O_RDONLY) };
        unsafe { free(path.cast::<c_void>()) };
        fd
    } else {
        unsafe { open(params.unix_mount, O_RDONLY) }
    };
    if fd < 0 {
        return errno_to_status(errno());
    }
    let mut st = core::mem::MaybeUninit::<Stat>::zeroed();
    if unsafe { fstat(fd, st.as_mut_ptr()) } < 0 {
        let err = errno();
        unsafe { close(fd) };
        return errno_to_status(err);
    }
    let st = unsafe { st.assume_init() };
    if !is_reg(st.st_mode) && !is_dir(st.st_mode) {
        unsafe { close(fd) };
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    let mut stfs = core::mem::MaybeUninit::<StatVfs>::zeroed();
    if unsafe { fstatvfs(fd, stfs.as_mut_ptr()) } < 0 {
        let err = errno();
        unsafe { close(fd) };
        return errno_to_status(err);
    }
    let stfs = unsafe { stfs.assume_init() };
    let bsize = if stfs.f_frsize != 0 {
        stfs.f_frsize
    } else {
        stfs.f_bsize
    };
    let (total, caller_avail, actual_avail, spau, bps) =
        mounts::compute_size_info(bsize, stfs.f_blocks, stfs.f_bavail, stfs.f_bfree);
    unsafe {
        *params.info = SizeInfo {
            total_allocation_units: total,
            caller_available_allocation_units: caller_avail,
            actual_available_allocation_units: actual_avail,
            sectors_per_allocation_unit: spau,
            bytes_per_sector: bps,
        };
        close(fd);
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn get_volume_dos_devices(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetVolumeDosDevicesParams) };
    if params.mount_point.is_null() || params.dosdev.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut dev_st = core::mem::MaybeUninit::<Stat>::zeroed();
    if unsafe { stat(params.mount_point, dev_st.as_mut_ptr()) } == -1 {
        return STATUS_NO_SUCH_DEVICE;
    }
    let dev_st = unsafe { dev_st.assume_init() };
    let path = unsafe { get_dosdevices_path(c"a:".as_ptr()) };
    if path.is_null() {
        return STATUS_NO_MEMORY;
    }
    let path_len = unsafe { c_strlen(path) };
    let letter_ptr = unsafe { path.add(path_len - 2) };
    let mut mask = 0u32;
    let mut drive_st = core::mem::MaybeUninit::<Stat>::zeroed();
    for i in 0..26u8 {
        unsafe { *letter_ptr = b'a' + i };
        if unsafe { stat(path.cast::<c_char>(), drive_st.as_mut_ptr()) } != -1 {
            let ds = unsafe { drive_st.assume_init_read() };
            if ds.st_rdev == dev_st.st_rdev {
                mask |= 1u32 << i;
            }
        }
    }
    unsafe {
        *params.dosdev = mask;
        free(path.cast::<c_void>());
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn read_volume_file(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const ReadVolumeFileParams) };
    if params.volume.is_null()
        || params.file.is_null()
        || params.buffer.is_null()
        || params.size.is_null()
    {
        return STATUS_INVALID_PARAMETER;
    }
    let vol = unsafe { cstr_bytes(params.volume) };
    let file = unsafe { cstr_bytes(params.file) };
    let rel_name = unsafe { alloc_joined(&[vol, b"/", file]) };
    if rel_name.is_null() {
        return STATUS_NO_MEMORY;
    }
    let fd = if unsafe { *rel_name } != b'/' {
        let path = unsafe { get_dosdevices_path(rel_name.cast::<c_char>()) };
        let fd = if !path.is_null() {
            unsafe { open(path.cast::<c_char>(), O_RDONLY) }
        } else {
            -1
        };
        if !path.is_null() {
            unsafe { free(path.cast::<c_void>()) };
        }
        fd
    } else {
        unsafe { open(rel_name.cast::<c_char>(), O_RDONLY) }
    };
    unsafe { free(rel_name.cast::<c_void>()) };
    if fd == -1 {
        return STATUS_NO_SUCH_FILE;
    }
    let req = unsafe { *params.size } as usize;
    let ret = unsafe { read(fd, params.buffer, req) };
    unsafe { close(fd) };
    if ret == -1 {
        return STATUS_NO_SUCH_FILE;
    }
    unsafe { *params.size = ret as u32 };
    STATUS_SUCCESS
}

unsafe extern "C" fn match_unixdev(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return 0;
    }
    let params = unsafe { &*(args as *const MatchUnixdevParams) };
    if params.device.is_null() {
        return 0;
    }
    let mut st = core::mem::MaybeUninit::<Stat>::zeroed();
    if unsafe { stat(params.device, st.as_mut_ptr()) } == 0
        && unsafe { st.assume_init() }.st_rdev == params.unix_dev
    {
        1
    } else {
        0
    }
}

unsafe extern "C" fn check_device_access(_args: *mut c_void) -> NtStatus {
    STATUS_SUCCESS
}

unsafe fn detect_devices(prefixes: &[&[u8]], mut names: *mut c_char, mut size: usize) {
    if size == 0 {
        return;
    }
    let mut path = [0u8; 32];
    for prefix in prefixes {
        let mut i = 0u32;
        loop {
            let mut pos = 0usize;
            if !push_bytes(&mut path, &mut pos, prefix)
                || !push_u32_dec(&mut path, &mut pos, i)
                || pos + 1 > path.len()
            {
                break;
            }
            path[pos] = 0;
            if pos + 2 > size {
                break;
            }
            if unsafe { access(path.as_ptr().cast::<c_char>(), F_OK) } != 0 {
                break;
            }
            unsafe {
                ptr::copy_nonoverlapping(path.as_ptr(), names.cast::<u8>(), pos + 1);
                names = names.add(pos + 1);
            }
            size -= pos + 1;
            i += 1;
        }
    }
    unsafe { *names = 0 };
}

unsafe extern "C" fn detect_serial_ports(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const DetectPortsParams) };
    if params.names.is_null() || params.size == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    const PREFIXES: &[&[u8]] = &[b"/dev/ttyS", b"/dev/ttyUSB", b"/dev/ttyACM"];
    unsafe { detect_devices(PREFIXES, params.names, params.size as usize) };
    STATUS_SUCCESS
}

unsafe extern "C" fn detect_parallel_ports(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const DetectPortsParams) };
    if params.names.is_null() || params.size == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    const PREFIXES: &[&[u8]] = &[b"/dev/lp"];
    unsafe { detect_devices(PREFIXES, params.names, params.size as usize) };
    STATUS_SUCCESS
}

static GET_UNIX_FILE_NAME: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn cached_get_unix_file_name() -> Option<NtdllGetUnixFileNameFn> {
    const {
        assert!(size_of::<NtdllGetUnixFileNameFn>() == size_of::<usize>());
    }
    let cached = GET_UNIX_FILE_NAME.load(Ordering::Acquire);
    if cached != 0 {
        return Some(unsafe {
            core::mem::transmute::<usize, NtdllGetUnixFileNameFn>(cached)
        });
    }
    let f =
        ntdll_bridge::resolve_ntdll_symbol::<NtdllGetUnixFileNameFn>(c"ntdll_get_unix_file_name")?;
    GET_UNIX_FILE_NAME.store(f as usize, Ordering::Release);
    Some(f)
}

unsafe extern "C" fn set_shell_folder(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SetShellFolderParams) };
    if params.folder.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(get_unix_name) = cached_get_unix_file_name() else {
        return STATUS_NOT_SUPPORTED;
    };

    let mut link = params.link;
    let mut homelink: *mut u8 = ptr::null_mut();
    if !link.is_null() {
        let link_bytes = unsafe { cstr_bytes(link) };
        if link_bytes.is_empty() {
            link = ptr::null();
        } else if link_bytes == b"$HOME" || link_bytes.starts_with(b"$HOME/") {
            let home = unsafe { getenv(c"HOME".as_ptr()) };
            if !home.is_null() && unsafe { *home } != 0 {
                let h = unsafe { cstr_bytes(home) };
                homelink = unsafe { alloc_joined(&[h, &link_bytes[5..]]) };
                if homelink.is_null() {
                    return STATUS_NO_MEMORY;
                }
                link = homelink.cast::<c_char>();
            }
        }
    }

    let mut st = core::mem::MaybeUninit::<Stat>::zeroed();
    if !link.is_null()
        && (unsafe { stat(link, st.as_mut_ptr()) } != 0 || !is_dir(unsafe { st.assume_init() }.st_mode))
    {
        if !homelink.is_null() {
            unsafe { free(homelink.cast::<c_void>()) };
        }
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    let mut folder: *mut c_char = ptr::null_mut();
    let mut status = unsafe { get_unix_name(params.folder, &raw mut folder, FILE_OPEN_IF) };
    if status == STATUS_NO_SUCH_FILE {
        status = STATUS_SUCCESS;
    }
    if status != STATUS_SUCCESS || folder.is_null() {
        if !folder.is_null() {
            unsafe { free(folder.cast::<c_void>()) };
        }
        if !homelink.is_null() {
            unsafe { free(homelink.cast::<c_void>()) };
        }
        return if status != STATUS_SUCCESS {
            status
        } else {
            STATUS_UNSUCCESSFUL
        };
    }

    let backup = if params.create_backup != 0 {
        let fbytes = unsafe { cstr_bytes(folder) };
        unsafe { alloc_joined(&[fbytes, b".backup"]) }
    } else {
        ptr::null_mut()
    };

    let mut skip_create = false;
    let mut lst = core::mem::MaybeUninit::<Stat>::zeroed();
    if unsafe { lstat(folder, lst.as_mut_ptr()) } == 0 {
        let st_info = unsafe { lst.assume_init_read() };
        if is_lnk(st_info.st_mode) {
            unsafe { unlink(folder) };
        } else if !link.is_null() && is_dir(st_info.st_mode) {
            if unsafe { rmdir(folder) } != 0
                && (backup.is_null() || unsafe { rename(folder, backup.cast::<c_char>()) } != 0)
            {
                status = STATUS_OBJECT_NAME_COLLISION;
                skip_create = true;
            }
        } else {
            skip_create = true;
        }
    }

    if !skip_create {
        if !link.is_null() {
            unsafe { symlink(link, folder) };
        } else if !backup.is_null()
            && unsafe { lstat(backup.cast::<c_char>(), lst.as_mut_ptr()) } == 0
            && is_dir(unsafe { lst.assume_init() }.st_mode)
        {
            unsafe { rename(backup.cast::<c_char>(), folder) };
        } else {
            unsafe { mkdir(folder, 0o777) };
        }
    }

    unsafe {
        if !backup.is_null() {
            free(backup.cast::<c_void>());
        }
        free(folder.cast::<c_void>());
        if !homelink.is_null() {
            free(homelink.cast::<c_void>());
        }
    }
    status
}

unsafe extern "C" fn get_shell_folder(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetShellFolderParams) };
    if params.folder.is_null() || params.buffer.is_null() || params.size == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(get_unix_name) = cached_get_unix_file_name() else {
        return STATUS_NOT_SUPPORTED;
    };
    let mut folder: *mut c_char = ptr::null_mut();
    let status = unsafe { get_unix_name(params.folder, &raw mut folder, FILE_OPEN) };
    if status != STATUS_SUCCESS {
        if !folder.is_null() {
            unsafe { free(folder.cast::<c_void>()) };
        }
        return status;
    }
    if folder.is_null() {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    let ret = unsafe { readlink(folder, params.buffer, (params.size - 1) as usize) };
    unsafe { free(folder.cast::<c_void>()) };
    if ret < 0 {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    unsafe { *params.buffer.offset(ret) = 0 };
    STATUS_SUCCESS
}

unsafe extern "C" fn dhcp_request(args: *mut c_void) -> NtStatus {
    if !args.is_null() {
        let params = unsafe { &*(args as *const DhcpRequestParams) };
        if !params.req.is_null() {
            unsafe {
                (*params.req).offset = 0;
                (*params.req).size = 0;
            }
        }
        if !params.ret_size.is_null() {
            unsafe { *params.ret_size = 0 };
        }
    }
    STATUS_NOT_SUPPORTED
}

unsafe extern "C" fn not_supported_ioctl(args: *mut c_void) -> NtStatus {
    if !args.is_null() {
        let params = unsafe { &*(args as *const IoctlParams) };
        if !params.info.is_null() {
            unsafe { *params.info = 0 };
        }
    }
    STATUS_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; 20] = [
    run_loop,
    dequeue_device_op,
    add_drive,
    get_dosdev_symlink,
    set_dosdev_symlink,
    get_volume_size_info,
    get_volume_dos_devices,
    read_volume_file,
    match_unixdev,
    check_device_access,
    detect_serial_ports,
    detect_parallel_ports,
    set_shell_folder,
    get_shell_folder,
    dhcp_request,
    not_supported_ioctl,
    not_supported_ioctl,
    not_supported_ioctl,
    not_supported_ioctl,
    not_supported_ioctl,
];
