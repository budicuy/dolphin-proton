//! C ABI structs, constants, and compile-time layout assertions for Wine
//! `dlls/mountmgr.sys/unixlib.h` and Linux `x86_64-unknown-linux-gnu` glibc structs.

use crate::runtime::NtStatus;
use core::ffi::{c_char, c_int, c_void};
use core::mem::{offset_of, size_of};

pub const STATUS_UNSUCCESSFUL: NtStatus = 0xC000_0001;
pub const STATUS_ACCESS_VIOLATION: NtStatus = 0xC000_0005;
pub const STATUS_INVALID_HANDLE: NtStatus = 0xC000_0008;
pub const STATUS_NO_SUCH_DEVICE: NtStatus = 0xC000_000E;
pub const STATUS_NO_SUCH_FILE: NtStatus = 0xC000_000F;
pub const STATUS_INVALID_DEVICE_REQUEST: NtStatus = 0xC000_0010;
pub const STATUS_NO_MEDIA_IN_DEVICE: NtStatus = 0xC000_0013;
pub const STATUS_ACCESS_DENIED: NtStatus = 0xC000_0022;
pub const STATUS_BUFFER_TOO_SMALL: NtStatus = 0xC000_0023;
pub const STATUS_OBJECT_NAME_NOT_FOUND: NtStatus = 0xC000_0034;
pub const STATUS_OBJECT_NAME_COLLISION: NtStatus = 0xC000_0035;
pub const STATUS_OBJECT_PATH_NOT_FOUND: NtStatus = 0xC000_003A;
pub const STATUS_SHARING_VIOLATION: NtStatus = 0xC000_0043;
pub const STATUS_DEVICE_BUSY: NtStatus = 0x8000_0011;
pub const STATUS_DISK_FULL: NtStatus = 0xC000_007F;
pub const STATUS_DEVICE_NOT_READY: NtStatus = 0xC000_00A3;
pub const STATUS_ILLEGAL_FUNCTION: NtStatus = 0xC000_00AF;
pub const STATUS_PIPE_DISCONNECTED: NtStatus = 0xC000_00B0;
pub const STATUS_IO_TIMEOUT: NtStatus = 0xC000_00B5;
pub const STATUS_NOT_SUPPORTED: NtStatus = 0xC000_00BB;
pub const STATUS_DIRECTORY_NOT_EMPTY: NtStatus = 0xC000_0101;
pub const STATUS_TOO_MANY_OPENED_FILES: NtStatus = 0xC000_011F;
pub const STATUS_REPARSE_POINT_NOT_RESOLVED: NtStatus = 0xC000_0280;

pub const FILE_OPEN: u32 = 1;
pub const FILE_OPEN_IF: u32 = 3;

pub const ADD_DOS_DEVICE: u32 = 0;
pub const ADD_VOLUME: u32 = 1;

pub const DEVICE_FLOPPY: u32 = 3;
pub const DEVICE_CDROM: u32 = 4;
pub const DEVICE_DVD: u32 = 5;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ScsiAddress {
    pub length: u32,
    pub port_number: u8,
    pub path_id: u8,
    pub target_id: u8,
    pub lun: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ScsiInfo {
    pub scsi_type: u32,
    pub addr: ScsiAddress,
    pub init_id: u32,
    pub driver: [u8; 64],
    pub model: [u8; 64],
}

#[repr(C)]
pub struct DeviceInfo {
    pub op: u32,
    pub device_type: u32,
    pub udi: *const c_char,
    pub device: *const c_char,
    pub mount_point: *const c_char,
    pub serial: *const c_char,
    pub label: *const c_char,
    pub guid: *mut Guid,
    pub scsi_info: *mut ScsiInfo,
    pub guid_buffer: Guid,
    pub scsi_buffer: ScsiInfo,
    pub str_buffer: [u8; 1024],
}

#[repr(C)]
pub struct RunLoopParams {
    pub op_thread: *mut c_void,
    pub op_apc: *const c_void,
}

#[repr(C)]
pub struct DequeueDeviceOpParams {
    pub arg: usize,
    pub info: *mut DeviceInfo,
}

#[repr(C)]
pub struct AddDriveParams {
    pub device: *const c_char,
    pub device_type: u32,
    pub letter: *mut c_int,
}

#[repr(C)]
pub struct SizeInfo {
    pub total_allocation_units: i64,
    pub caller_available_allocation_units: i64,
    pub actual_available_allocation_units: i64,
    pub sectors_per_allocation_unit: u32,
    pub bytes_per_sector: u32,
}

#[repr(C)]
pub struct GetVolumeSizeInfoParams {
    pub unix_mount: *const c_char,
    pub info: *mut SizeInfo,
}

#[repr(C)]
pub struct GetDosdevSymlinkParams {
    pub dev: *const c_char,
    pub dest: *mut c_char,
    pub size: u32,
}

#[repr(C)]
pub struct SetDosdevSymlinkParams {
    pub dev: *const c_char,
    pub dest: *const c_char,
}

#[repr(C)]
pub struct GetVolumeDosDevicesParams {
    pub mount_point: *const c_char,
    pub dosdev: *mut u32,
}

#[repr(C)]
pub struct ReadVolumeFileParams {
    pub volume: *const c_char,
    pub file: *const c_char,
    pub buffer: *mut c_void,
    pub size: *mut u32,
}

#[repr(C)]
pub struct MatchUnixdevParams {
    pub device: *const c_char,
    pub unix_dev: u64,
}

#[repr(C)]
pub struct DetectPortsParams {
    pub names: *mut c_char,
    pub size: u32,
}

#[repr(C)]
pub struct SetShellFolderParams {
    pub folder: *const u16,
    pub link: *const c_char,
    pub create_backup: i32,
}

#[repr(C)]
pub struct GetShellFolderParams {
    pub folder: *const u16,
    pub buffer: *mut c_char,
    pub size: u32,
}

#[repr(C)]
pub struct MountmgrDhcpRequestParam {
    pub id: u32,
    pub offset: u32,
    pub size: u32,
}

#[repr(C)]
pub struct DhcpRequestParams {
    pub unix_name: *const c_char,
    pub req: *mut MountmgrDhcpRequestParam,
    pub buffer: *mut c_char,
    pub offset: u32,
    pub size: u32,
    pub ret_size: *mut u32,
}

#[repr(C)]
pub struct IoctlParams {
    pub buff: *mut c_void,
    pub insize: u32,
    pub outsize: u32,
    pub info: *mut u32,
}

/// Linux `x86_64-unknown-linux-gnu` glibc `struct stat` (144 bytes).
#[repr(C)]
pub struct Stat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub _pad0: u32,
    pub st_rdev: u64,
    pub _rest: [u8; 96],
}

/// Linux `x86_64-unknown-linux-gnu` glibc `struct statvfs` (112 bytes).
#[repr(C)]
pub struct StatVfs {
    pub f_bsize: u64,
    pub f_frsize: u64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub _rest: [u8; 72],
}

/// Prefix of Linux `x86_64-unknown-linux-gnu` glibc `struct dirent`.
#[repr(C)]
pub struct Dirent {
    pub d_ino: u64,
    pub d_off: i64,
    pub d_reclen: u16,
    pub d_type: u8,
    pub d_name: [u8; 256],
}

// Verified via clang against Wine dlls/mountmgr.sys/unixlib.h and Linux x86_64 glibc headers.
const _: () = {
    assert!(size_of::<Guid>() == 16);
    assert!(size_of::<ScsiAddress>() == 8);
    assert!(size_of::<ScsiInfo>() == 144);
    assert!(offset_of!(ScsiInfo, addr) == 4);
    assert!(offset_of!(ScsiInfo, init_id) == 12);
    assert!(offset_of!(ScsiInfo, driver) == 16);
    assert!(offset_of!(ScsiInfo, model) == 80);

    assert!(size_of::<DeviceInfo>() == 1248);
    assert!(offset_of!(DeviceInfo, op) == 0);
    assert!(offset_of!(DeviceInfo, device_type) == 4);
    assert!(offset_of!(DeviceInfo, udi) == 8);
    assert!(offset_of!(DeviceInfo, device) == 16);
    assert!(offset_of!(DeviceInfo, mount_point) == 24);
    assert!(offset_of!(DeviceInfo, serial) == 32);
    assert!(offset_of!(DeviceInfo, label) == 40);
    assert!(offset_of!(DeviceInfo, guid) == 48);
    assert!(offset_of!(DeviceInfo, scsi_info) == 56);
    assert!(offset_of!(DeviceInfo, guid_buffer) == 64);
    assert!(offset_of!(DeviceInfo, scsi_buffer) == 80);
    assert!(offset_of!(DeviceInfo, str_buffer) == 224);

    assert!(size_of::<RunLoopParams>() == 16);
    assert!(size_of::<DequeueDeviceOpParams>() == 16);
    assert!(size_of::<AddDriveParams>() == 24);
    assert!(offset_of!(AddDriveParams, device_type) == 8);
    assert!(offset_of!(AddDriveParams, letter) == 16);

    assert!(size_of::<SizeInfo>() == 32);
    assert!(offset_of!(SizeInfo, caller_available_allocation_units) == 8);
    assert!(offset_of!(SizeInfo, actual_available_allocation_units) == 16);
    assert!(offset_of!(SizeInfo, sectors_per_allocation_unit) == 24);
    assert!(offset_of!(SizeInfo, bytes_per_sector) == 28);

    assert!(size_of::<GetVolumeSizeInfoParams>() == 16);
    assert!(size_of::<GetDosdevSymlinkParams>() == 24);
    assert!(offset_of!(GetDosdevSymlinkParams, dest) == 8);
    assert!(offset_of!(GetDosdevSymlinkParams, size) == 16);

    assert!(size_of::<SetDosdevSymlinkParams>() == 16);
    assert!(size_of::<GetVolumeDosDevicesParams>() == 16);
    assert!(size_of::<ReadVolumeFileParams>() == 32);
    assert!(offset_of!(ReadVolumeFileParams, file) == 8);
    assert!(offset_of!(ReadVolumeFileParams, buffer) == 16);
    assert!(offset_of!(ReadVolumeFileParams, size) == 24);

    assert!(size_of::<MatchUnixdevParams>() == 16);
    assert!(offset_of!(MatchUnixdevParams, unix_dev) == 8);
    assert!(size_of::<DetectPortsParams>() == 16);
    assert!(offset_of!(DetectPortsParams, size) == 8);
    assert!(size_of::<SetShellFolderParams>() == 24);
    assert!(offset_of!(SetShellFolderParams, link) == 8);
    assert!(offset_of!(SetShellFolderParams, create_backup) == 16);
    assert!(size_of::<GetShellFolderParams>() == 24);
    assert!(offset_of!(GetShellFolderParams, buffer) == 8);
    assert!(offset_of!(GetShellFolderParams, size) == 16);

    assert!(size_of::<MountmgrDhcpRequestParam>() == 12);
    assert!(size_of::<DhcpRequestParams>() == 40);
    assert!(offset_of!(DhcpRequestParams, req) == 8);
    assert!(offset_of!(DhcpRequestParams, buffer) == 16);
    assert!(offset_of!(DhcpRequestParams, offset) == 24);
    assert!(offset_of!(DhcpRequestParams, size) == 28);
    assert!(offset_of!(DhcpRequestParams, ret_size) == 32);

    assert!(size_of::<IoctlParams>() == 24);
    assert!(offset_of!(IoctlParams, insize) == 8);
    assert!(offset_of!(IoctlParams, outsize) == 12);
    assert!(offset_of!(IoctlParams, info) == 16);

    assert!(size_of::<Stat>() == 144);
    assert!(offset_of!(Stat, st_dev) == 0);
    assert!(offset_of!(Stat, st_mode) == 24);
    assert!(offset_of!(Stat, st_rdev) == 40);

    assert!(size_of::<StatVfs>() == 112);
    assert!(offset_of!(StatVfs, f_bsize) == 0);
    assert!(offset_of!(StatVfs, f_frsize) == 8);
    assert!(offset_of!(StatVfs, f_blocks) == 16);
    assert!(offset_of!(StatVfs, f_bfree) == 24);
    assert!(offset_of!(StatVfs, f_bavail) == 32);

    assert!(offset_of!(Dirent, d_name) == 19);
};
