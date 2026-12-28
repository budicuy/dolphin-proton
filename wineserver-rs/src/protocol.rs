use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

pub use crate::protocol_gen::*;

pub const INIT_FIRST_THREAD_REQ_REPLY_FD_OFF: usize = 24;
pub const INIT_FIRST_THREAD_REPLY_PID_OFF: usize = 8;
pub const INIT_FIRST_THREAD_REPLY_TID_OFF: usize = 12;

pub const INIT_THREAD_REQ_REPLY_FD_OFF: usize = 16;

pub const NEW_THREAD_REQ_REQUEST_FD_OFF: usize = 24;
pub const NEW_THREAD_REPLY_TID_OFF: usize = 8;

pub const NEW_PROCESS_REQ_SOCKET_FD_OFF: usize = 28;
pub const NEW_PROCESS_REQ_MACHINE_OFF: usize = 36;
pub const NEW_PROCESS_REPLY_PID_OFF: usize = 12;

pub const ALLOC_LUID_REPLY_LOW_OFF: usize = 8;
pub const ALLOC_LUID_REPLY_HIGH_OFF: usize = 12;

// NTSTATUS codes
pub const STATUS_SUCCESS: u32 = 0x0000_0000;
pub const STATUS_WAIT_0: u32 = 0x0000_0000;
pub const STATUS_ABANDONED: u32 = 0x0000_0080;
pub const STATUS_ABANDONED_WAIT_0: u32 = 0x0000_0080;
pub const STATUS_USER_APC: u32 = 0x0000_00C0;
pub const STATUS_ALERTED: u32 = 0x0000_0101;
pub const STATUS_TIMEOUT: u32 = 0x0000_0102;
pub const STATUS_PENDING: u32 = 0x0000_0103;
pub const STATUS_MORE_ENTRIES: u32 = 0x0000_0105;
pub const STATUS_NOT_ALL_ASSIGNED: u32 = 0x0000_0106;
pub const STATUS_NOTIFY_ENUM_DIR: u32 = 0x0000_010C;
pub const STATUS_BUFFER_ALL_ZEROS: u32 = 0x0000_0117;
pub const STATUS_OBJECT_NAME_EXISTS: u32 = 0x4000_0000;
pub const STATUS_IMAGE_NOT_AT_BASE: u32 = 0x4000_0003;
pub const STATUS_IMAGE_MACHINE_TYPE_MISMATCH: u32 = 0x4000_000E;
pub const STATUS_PREDEFINED_HANDLE: u32 = 0x4000_0016;
pub const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
pub const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
pub const STATUS_PARTIAL_COPY: u32 = 0x8000_000D;
pub const STATUS_NO_MORE_ENTRIES: u32 = 0x8000_001A;
pub const STATUS_UNSUCCESSFUL: u32 = 0xC000_0001;
pub const STATUS_NOT_IMPLEMENTED: u32 = 0xC000_0002;
pub const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
pub const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
pub const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
pub const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
pub const STATUS_NO_SUCH_DEVICE: u32 = 0xC000_000E;
pub const STATUS_NO_SUCH_FILE: u32 = 0xC000_000F;
pub const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xC000_0010;
pub const STATUS_END_OF_FILE: u32 = 0xC000_0011;
pub const STATUS_NO_MEMORY: u32 = 0xC000_0017;
pub const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
pub const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
pub const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xC000_0024;
pub const STATUS_OBJECT_NAME_INVALID: u32 = 0xC000_0033;
pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
pub const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
pub const STATUS_PORT_DISCONNECTED: u32 = 0xC000_0037;
pub const STATUS_OBJECT_PATH_INVALID: u32 = 0xC000_0039;
pub const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
pub const STATUS_SECTION_TOO_BIG: u32 = 0xC000_0040;
pub const STATUS_SHARING_VIOLATION: u32 = 0xC000_0043;
pub const STATUS_MUTANT_NOT_OWNED: u32 = 0xC000_0046;
pub const STATUS_SEMAPHORE_LIMIT_EXCEEDED: u32 = 0xC000_0047;
pub const STATUS_SUSPEND_COUNT_EXCEEDED: u32 = 0xC000_004A;
pub const STATUS_FILE_LOCK_CONFLICT: u32 = 0xC000_0054;
pub const STATUS_LOCK_NOT_GRANTED: u32 = 0xC000_0055;
pub const STATUS_DELETE_PENDING: u32 = 0xC000_0056;
pub const STATUS_PRIVILEGE_NOT_HELD: u32 = 0xC000_0061;
pub const STATUS_INVALID_ACL: u32 = 0xC000_0077;
pub const STATUS_INVALID_SID: u32 = 0xC000_0078;
pub const STATUS_INVALID_SECURITY_DESCR: u32 = 0xC000_0079;
pub const STATUS_INVALID_IMAGE_FORMAT: u32 = 0xC000_007B;
pub const STATUS_NO_TOKEN: u32 = 0xC000_007C;
pub const STATUS_RANGE_NOT_LOCKED: u32 = 0xC000_007E;
pub const STATUS_DISK_FULL: u32 = 0xC000_007F;
pub const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
pub const STATUS_DEVICE_NOT_READY: u32 = 0xC000_00A3;
pub const STATUS_BAD_IMPERSONATION_LEVEL: u32 = 0xC000_00A5;
pub const STATUS_CANT_OPEN_ANONYMOUS: u32 = 0xC000_00A6;
pub const STATUS_PIPE_NOT_AVAILABLE: u32 = 0xC000_00AC;
pub const STATUS_PIPE_BUSY: u32 = 0xC000_00AE;
pub const STATUS_ILLEGAL_FUNCTION: u32 = 0xC000_00AF;
pub const STATUS_PIPE_DISCONNECTED: u32 = 0xC000_00B0;
pub const STATUS_PIPE_CLOSING: u32 = 0xC000_00B1;
pub const STATUS_PIPE_LISTENING: u32 = 0xC000_00B3;
pub const STATUS_IO_TIMEOUT: u32 = 0xC000_00B5;
pub const STATUS_FILE_IS_A_DIRECTORY: u32 = 0xC000_00BA;
pub const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
pub const STATUS_NOT_SAME_DEVICE: u32 = 0xC000_00D4;
pub const STATUS_PIPE_EMPTY: u32 = 0xC000_00D9;
pub const STATUS_DIRECTORY_NOT_EMPTY: u32 = 0xC000_0101;
pub const STATUS_NOT_A_DIRECTORY: u32 = 0xC000_0103;
pub const STATUS_NAME_TOO_LONG: u32 = 0xC000_0106;
pub const STATUS_PROCESS_IS_TERMINATING: u32 = 0xC000_010A;
pub const STATUS_TOO_MANY_OPENED_FILES: u32 = 0xC000_011F;
pub const STATUS_CANCELLED: u32 = 0xC000_0120;
pub const STATUS_CANNOT_DELETE: u32 = 0xC000_0121;
pub const STATUS_FILE_CLOSED: u32 = 0xC000_0128;
pub const STATUS_INVALID_IMAGE_NOT_MZ: u32 = 0xC000_012F;
pub const STATUS_INVALID_ADDRESS: u32 = 0xC000_0141;
pub const STATUS_PIPE_BROKEN: u32 = 0xC000_014B;
pub const STATUS_NOT_REGISTRY_FILE: u32 = 0xC000_015C;
pub const STATUS_KEY_DELETED: u32 = 0xC000_017C;
pub const STATUS_CHILD_MUST_BE_VOLATILE: u32 = 0xC000_0181;
pub const STATUS_INVALID_DEVICE_STATE: u32 = 0xC000_0184;
pub const STATUS_ADDRESS_ALREADY_EXISTS: u32 = 0xC000_020A;
pub const STATUS_CONNECTION_RESET: u32 = 0xC000_020D;
pub const STATUS_NOT_FOUND: u32 = 0xC000_0225;
pub const STATUS_HANDLE_NOT_CLOSABLE: u32 = 0xC000_0235;
pub const STATUS_CONNECTION_REFUSED: u32 = 0xC000_0236;
pub const STATUS_CONNECTION_INVALID: u32 = 0xC000_023A;
pub const STATUS_NETWORK_UNREACHABLE: u32 = 0xC000_023C;
pub const STATUS_HOST_UNREACHABLE: u32 = 0xC000_023D;
pub const STATUS_REQUEST_ABORTED: u32 = 0xC000_0240;
pub const STATUS_CONNECTION_ABORTED: u32 = 0xC000_0241;
pub const STATUS_NOT_A_REPARSE_POINT: u32 = 0xC000_0275;
pub const STATUS_REPARSE_POINT_NOT_RESOLVED: u32 = 0xC000_0280;
pub const STATUS_HOPLIMIT_EXCEEDED: u32 = 0xC000_A012;

/// Maps a Unix `errno` to an NTSTATUS value following Wine C `server/file.c:file_set_error()`.
pub fn errno_to_ntstatus(err: i32) -> u32 {
    match err {
        libc::ETXTBSY | libc::EAGAIN => STATUS_SHARING_VIOLATION,
        libc::EBADF => STATUS_INVALID_HANDLE,
        libc::ENOSPC => STATUS_DISK_FULL,
        libc::EACCES | libc::ESRCH | libc::EROFS | libc::EPERM => STATUS_ACCESS_DENIED,
        libc::EBUSY => STATUS_FILE_LOCK_CONFLICT,
        libc::ENOENT => STATUS_NO_SUCH_FILE,
        libc::EISDIR => STATUS_FILE_IS_A_DIRECTORY,
        libc::ENFILE | libc::EMFILE => STATUS_TOO_MANY_OPENED_FILES,
        libc::EEXIST => STATUS_OBJECT_NAME_COLLISION,
        libc::EINVAL => STATUS_INVALID_PARAMETER,
        libc::ESPIPE => STATUS_ILLEGAL_FUNCTION,
        libc::ENOTEMPTY => STATUS_DIRECTORY_NOT_EMPTY,
        libc::EIO => STATUS_ACCESS_VIOLATION,
        libc::ENOTDIR => STATUS_NOT_A_DIRECTORY,
        libc::EFBIG => STATUS_SECTION_TOO_BIG,
        libc::ENODEV | libc::ENXIO => STATUS_NO_SUCH_DEVICE,
        libc::EXDEV => STATUS_NOT_SAME_DEVICE,
        libc::ELOOP => STATUS_REPARSE_POINT_NOT_RESOLVED,
        libc::EOVERFLOW => STATUS_INVALID_PARAMETER,
        _ => STATUS_UNSUCCESSFUL,
    }
}

pub const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

pub const FILE_DEVICE_BEEP: u32 = 0x0000_0001;
pub const FILE_DEVICE_FILE_SYSTEM: u32 = 0x0000_0009;
pub const FILE_DEVICE_NAMED_PIPE: u32 = 0x0000_0011;
pub const FILE_DEVICE_NETWORK: u32 = 0x0000_0012;
pub const FILE_DEVICE_UNKNOWN: u32 = 0x0000_0022;
pub const FILE_DEVICE_CONSOLE: u32 = 0x0000_0050;

pub const METHOD_BUFFERED: u32 = 0;
pub const METHOD_IN_DIRECT: u32 = 1;
pub const METHOD_OUT_DIRECT: u32 = 2;
pub const METHOD_NEITHER: u32 = 3;

pub const FILE_ANY_ACCESS: u32 = 0;
pub const FILE_READ_DATA: u32 = 0x0001;
pub const FILE_WRITE_DATA: u32 = 0x0002;
pub const FILE_APPEND_DATA: u32 = 0x0004;
pub const FILE_READ_EA: u32 = 0x0008;
pub const FILE_WRITE_EA: u32 = 0x0010;
pub const FILE_EXECUTE: u32 = 0x0020;
pub const FILE_DELETE_CHILD: u32 = 0x0040;
pub const FILE_READ_ATTRIBUTES: u32 = 0x0080;
pub const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
pub const FILE_READ_ACCESS: u32 = FILE_READ_DATA;
pub const FILE_WRITE_ACCESS: u32 = FILE_WRITE_DATA;

pub const FILE_SHARE_READ: u32 = 0x0000_0001;
pub const FILE_SHARE_WRITE: u32 = 0x0000_0002;
pub const FILE_SHARE_DELETE: u32 = 0x0000_0004;

pub const FILE_SUPERSEDE: i32 = 0;
pub const FILE_OPEN: i32 = 1;
pub const FILE_CREATE: i32 = 2;
pub const FILE_OPEN_IF: i32 = 3;
pub const FILE_OVERWRITE: i32 = 4;
pub const FILE_OVERWRITE_IF: i32 = 5;

pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
pub const FILE_WRITE_THROUGH: u32 = 0x0000_0002;
pub const FILE_SEQUENTIAL_ONLY: u32 = 0x0000_0004;
pub const FILE_NO_INTERMEDIATE_BUFFERING: u32 = 0x0000_0008;
pub const FILE_SYNCHRONOUS_IO_ALERT: u32 = 0x0000_0010;
pub const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
pub const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
pub const FILE_CREATE_TREE_CONNECTION: u32 = 0x0000_0080;
pub const FILE_COMPLETE_IF_OPLOCKED: u32 = 0x0000_0100;
pub const FILE_NO_EA_KNOWLEDGE: u32 = 0x0000_0200;
pub const FILE_RANDOM_ACCESS: u32 = 0x0000_0800;
pub const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
pub const FILE_OPEN_BY_FILE_ID: u32 = 0x0000_2000;
pub const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
pub const FILE_NO_COMPRESSION: u32 = 0x0000_8000;
pub const FILE_RESERVE_OPFILTER: u32 = 0x0010_0000;
pub const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

pub const FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: u32 = 0x1;
pub const FILE_SKIP_SET_EVENT_ON_HANDLE: u32 = 0x2;

pub const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x0000_0001;
pub const FILE_NOTIFY_CHANGE_DIR_NAME: u32 = 0x0000_0002;
pub const FILE_NOTIFY_CHANGE_NAME: u32 = 0x0000_0003;
pub const FILE_NOTIFY_CHANGE_ATTRIBUTES: u32 = 0x0000_0004;
pub const FILE_NOTIFY_CHANGE_SIZE: u32 = 0x0000_0008;
pub const FILE_NOTIFY_CHANGE_LAST_WRITE: u32 = 0x0000_0010;
pub const FILE_NOTIFY_CHANGE_LAST_ACCESS: u32 = 0x0000_0020;
pub const FILE_NOTIFY_CHANGE_CREATION: u32 = 0x0000_0040;
pub const FILE_NOTIFY_CHANGE_EA: u32 = 0x0000_0080;
pub const FILE_NOTIFY_CHANGE_SECURITY: u32 = 0x0000_0100;
pub const FILE_NOTIFY_CHANGE_STREAM_NAME: u32 = 0x0000_0200;
pub const FILE_NOTIFY_CHANGE_STREAM_SIZE: u32 = 0x0000_0400;
pub const FILE_NOTIFY_CHANGE_STREAM_WRITE: u32 = 0x0000_0800;

pub const FILE_ACTION_ADDED: u32 = 0x0000_0001;
pub const FILE_ACTION_REMOVED: u32 = 0x0000_0002;
pub const FILE_ACTION_MODIFIED: u32 = 0x0000_0003;
pub const FILE_ACTION_RENAMED_OLD_NAME: u32 = 0x0000_0004;
pub const FILE_ACTION_RENAMED_NEW_NAME: u32 = 0x0000_0005;
pub const FILE_ACTION_REMOVED_BY_DELETE: u32 = 0x0000_0009;

// Section / mapping constants (include/winnt.h)
pub const SEC_FILE: u32 = 0x0080_0000;
pub const SEC_IMAGE: u32 = 0x0100_0000;
pub const SEC_PROTECTED_IMAGE: u32 = 0x0200_0000;
pub const SEC_RESERVE: u32 = 0x0400_0000;
pub const SEC_COMMIT: u32 = 0x0800_0000;
pub const SEC_NOCACHE: u32 = 0x1000_0000;
pub const SEC_WRITECOMBINE: u32 = 0x4000_0000;
pub const SEC_LARGE_PAGES: u32 = 0x8000_0000;
pub const SEC_IMAGE_NO_EXECUTE: u32 = SEC_IMAGE | SEC_NOCACHE;

// Named pipe FSCTLs (include/winioctl.h)
pub const FSCTL_PIPE_ASSIGN_EVENT: u32 =
    ctl_code(FILE_DEVICE_NAMED_PIPE, 0, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const FSCTL_PIPE_DISCONNECT: u32 =
    ctl_code(FILE_DEVICE_NAMED_PIPE, 1, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const FSCTL_PIPE_LISTEN: u32 =
    ctl_code(FILE_DEVICE_NAMED_PIPE, 2, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const FSCTL_PIPE_PEEK: u32 =
    ctl_code(FILE_DEVICE_NAMED_PIPE, 3, METHOD_BUFFERED, FILE_READ_DATA);
pub const FSCTL_PIPE_QUERY_EVENT: u32 =
    ctl_code(FILE_DEVICE_NAMED_PIPE, 4, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const FSCTL_PIPE_TRANSCEIVE: u32 = ctl_code(
    FILE_DEVICE_NAMED_PIPE,
    5,
    METHOD_NEITHER,
    FILE_READ_DATA | FILE_WRITE_DATA,
);
pub const FSCTL_PIPE_WAIT: u32 =
    ctl_code(FILE_DEVICE_NAMED_PIPE, 6, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const FSCTL_PIPE_IMPERSONATE: u32 =
    ctl_code(FILE_DEVICE_NAMED_PIPE, 7, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const FSCTL_PIPE_SET_CLIENT_PROCESS: u32 =
    ctl_code(FILE_DEVICE_NAMED_PIPE, 8, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const FSCTL_PIPE_QUERY_CLIENT_PROCESS: u32 =
    ctl_code(FILE_DEVICE_NAMED_PIPE, 9, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE: u32 =
    ctl_code(FILE_DEVICE_NAMED_PIPE, 12, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const FSCTL_PIPE_INTERNAL_READ: u32 =
    ctl_code(FILE_DEVICE_NAMED_PIPE, 2045, METHOD_BUFFERED, FILE_READ_DATA);
pub const FSCTL_PIPE_INTERNAL_WRITE: u32 =
    ctl_code(FILE_DEVICE_NAMED_PIPE, 2046, METHOD_BUFFERED, FILE_WRITE_DATA);
pub const FSCTL_PIPE_INTERNAL_TRANSCEIVE: u32 = ctl_code(
    FILE_DEVICE_NAMED_PIPE,
    2047,
    METHOD_NEITHER,
    FILE_READ_DATA | FILE_WRITE_DATA,
);
pub const FSCTL_PIPE_INTERNAL_READ_OVFLOW: u32 =
    ctl_code(FILE_DEVICE_NAMED_PIPE, 2048, METHOD_BUFFERED, FILE_READ_DATA);

// AFD poll bits and IOCTLs (include/wine/afd.h)
pub const AFD_POLL_READ: u32 = 0x0001;
pub const AFD_POLL_OOB: u32 = 0x0002;
pub const AFD_POLL_WRITE: u32 = 0x0004;
pub const AFD_POLL_HUP: u32 = 0x0008;
pub const AFD_POLL_RESET: u32 = 0x0010;
pub const AFD_POLL_CLOSE: u32 = 0x0020;
pub const AFD_POLL_CONNECT: u32 = 0x0040;
pub const AFD_POLL_ACCEPT: u32 = 0x0080;
pub const AFD_POLL_CONNECT_ERR: u32 = 0x0100;
pub const AFD_POLL_UNK1: u32 = 0x0200;
pub const AFD_POLL_UNK2: u32 = 0x0400;

const fn wine_afd_ioc(x: u32) -> u32 {
    ctl_code(FILE_DEVICE_NETWORK, x, METHOD_BUFFERED, FILE_ANY_ACCESS)
}

pub const IOCTL_AFD_BIND: u32 = ctl_code(FILE_DEVICE_BEEP, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS);
pub const IOCTL_AFD_LISTEN: u32 =
    ctl_code(FILE_DEVICE_BEEP, 0x802, METHOD_NEITHER, FILE_ANY_ACCESS);
pub const IOCTL_AFD_RECV: u32 = ctl_code(FILE_DEVICE_BEEP, 0x805, METHOD_NEITHER, FILE_ANY_ACCESS);
pub const IOCTL_AFD_POLL: u32 =
    ctl_code(FILE_DEVICE_BEEP, 0x809, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const IOCTL_AFD_GETSOCKNAME: u32 =
    ctl_code(FILE_DEVICE_BEEP, 0x80b, METHOD_NEITHER, FILE_ANY_ACCESS);
pub const IOCTL_AFD_EVENT_SELECT: u32 =
    ctl_code(FILE_DEVICE_BEEP, 0x821, METHOD_NEITHER, FILE_ANY_ACCESS);
pub const IOCTL_AFD_GET_EVENTS: u32 =
    ctl_code(FILE_DEVICE_BEEP, 0x822, METHOD_NEITHER, FILE_ANY_ACCESS);

pub const IOCTL_AFD_WINE_CREATE: u32 = wine_afd_ioc(200);
pub const IOCTL_AFD_WINE_ACCEPT: u32 = wine_afd_ioc(201);
pub const IOCTL_AFD_WINE_ACCEPT_INTO: u32 = wine_afd_ioc(202);
pub const IOCTL_AFD_WINE_CONNECT: u32 = wine_afd_ioc(203);
pub const IOCTL_AFD_WINE_SHUTDOWN: u32 = wine_afd_ioc(204);
pub const IOCTL_AFD_WINE_RECVMSG: u32 = wine_afd_ioc(205);
pub const IOCTL_AFD_WINE_SENDMSG: u32 = wine_afd_ioc(206);
pub const IOCTL_AFD_WINE_TRANSMIT: u32 = wine_afd_ioc(207);
pub const IOCTL_AFD_WINE_ADDRESS_LIST_CHANGE: u32 = wine_afd_ioc(208);
pub const IOCTL_AFD_WINE_FIONBIO: u32 = wine_afd_ioc(209);
pub const IOCTL_AFD_WINE_COMPLETE_ASYNC: u32 = wine_afd_ioc(210);
pub const IOCTL_AFD_WINE_FIONREAD: u32 = wine_afd_ioc(211);
pub const IOCTL_AFD_WINE_SIOCATMARK: u32 = wine_afd_ioc(212);
pub const IOCTL_AFD_WINE_GET_INTERFACE_LIST: u32 = wine_afd_ioc(213);
pub const IOCTL_AFD_WINE_KEEPALIVE_VALS: u32 = wine_afd_ioc(214);
pub const IOCTL_AFD_WINE_MESSAGE_SELECT: u32 = wine_afd_ioc(215);
pub const IOCTL_AFD_WINE_GETPEERNAME: u32 = wine_afd_ioc(216);
pub const IOCTL_AFD_WINE_DEFER: u32 = wine_afd_ioc(217);
pub const IOCTL_AFD_WINE_GET_INFO: u32 = wine_afd_ioc(218);
pub const IOCTL_AFD_WINE_GET_SO_ACCEPTCONN: u32 = wine_afd_ioc(219);
pub const IOCTL_AFD_WINE_GET_SO_ERROR: u32 = wine_afd_ioc(222);
pub const IOCTL_AFD_WINE_SET_SO_RCVBUF: u32 = wine_afd_ioc(229);
pub const IOCTL_AFD_WINE_GET_SO_RCVBUF: u32 = wine_afd_ioc(230);
pub const IOCTL_AFD_WINE_SET_SO_RCVTIMEO: u32 = wine_afd_ioc(231);
pub const IOCTL_AFD_WINE_GET_SO_RCVTIMEO: u32 = wine_afd_ioc(232);
pub const IOCTL_AFD_WINE_GET_SO_REUSEADDR: u32 = wine_afd_ioc(233);
pub const IOCTL_AFD_WINE_SET_SO_REUSEADDR: u32 = wine_afd_ioc(234);
pub const IOCTL_AFD_WINE_SET_SO_SNDBUF: u32 = wine_afd_ioc(235);
pub const IOCTL_AFD_WINE_GET_SO_SNDBUF: u32 = wine_afd_ioc(236);
pub const IOCTL_AFD_WINE_GET_SO_SNDTIMEO: u32 = wine_afd_ioc(237);
pub const IOCTL_AFD_WINE_SET_SO_SNDTIMEO: u32 = wine_afd_ioc(238);
pub const IOCTL_AFD_WINE_GET_IPV6_RECVTCLASS: u32 = wine_afd_ioc(290);
pub const IOCTL_AFD_WINE_SET_IPV6_RECVTCLASS: u32 = wine_afd_ioc(291);
pub const IOCTL_AFD_WINE_GET_SO_CONNECT_TIME: u32 = wine_afd_ioc(292);
pub const IOCTL_AFD_WINE_GET_IP_RECVTOS: u32 = wine_afd_ioc(295);
pub const IOCTL_AFD_WINE_SET_IP_RECVTOS: u32 = wine_afd_ioc(296);
pub const IOCTL_AFD_WINE_GET_SO_EXCLUSIVEADDRUSE: u32 = wine_afd_ioc(297);
pub const IOCTL_AFD_WINE_SET_SO_EXCLUSIVEADDRUSE: u32 = wine_afd_ioc(298);
pub const IOCTL_AFD_WINE_GET_IP_RECVECN: u32 = wine_afd_ioc(307);
pub const IOCTL_AFD_WINE_SET_IP_RECVECN: u32 = wine_afd_ioc(308);
pub const IOCTL_AFD_WINE_GET_IPV6_RECVECN: u32 = wine_afd_ioc(309);
pub const IOCTL_AFD_WINE_SET_IPV6_RECVECN: u32 = wine_afd_ioc(310);

// Console driver IOCTLs (include/wine/condrv.h)
pub const IOCTL_CONDRV_GET_MODE: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 0, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_CONDRV_SET_MODE: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 1, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_CONDRV_IS_UNIX: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 2, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const IOCTL_CONDRV_READ_CONSOLE: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 10, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_CONDRV_READ_FILE: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 11, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_CONDRV_READ_INPUT: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 12, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_CONDRV_WRITE_INPUT: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 13, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_CONDRV_PEEK: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 14, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_CONDRV_GET_INPUT_INFO: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 15, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_CONDRV_SET_INPUT_INFO: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 16, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_CONDRV_GET_TITLE: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 17, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_CONDRV_SET_TITLE: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 18, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_CONDRV_CTRL_EVENT: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 19, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const IOCTL_CONDRV_BEEP: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 20, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const IOCTL_CONDRV_FLUSH: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 21, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const IOCTL_CONDRV_GET_WINDOW: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 22, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const IOCTL_CONDRV_GET_PROCESS_LIST: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 23, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const IOCTL_CONDRV_READ_CONSOLE_CONTROL: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 24, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_CONDRV_GET_INPUT_COUNT: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 25, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_CONDRV_WRITE_CONSOLE: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 30, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_CONDRV_WRITE_FILE: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 31, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_CONDRV_READ_OUTPUT: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 32, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_CONDRV_WRITE_OUTPUT: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 33, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_CONDRV_GET_OUTPUT_INFO: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 34, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_CONDRV_SET_OUTPUT_INFO: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 35, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_CONDRV_ACTIVATE: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 36, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_CONDRV_FILL_OUTPUT: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 37, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_CONDRV_SCROLL: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 38, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_CONDRV_BIND_PID: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 51, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const IOCTL_CONDRV_SETUP_INPUT: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 60, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const IOCTL_CONDRV_INIT_OUTPUT: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 90, METHOD_BUFFERED, 0);
pub const IOCTL_CONDRV_CLOSE_OUTPUT: u32 =
    ctl_code(FILE_DEVICE_CONSOLE, 91, METHOD_BUFFERED, 0);

// D3DKMT types (include/wine/server_protocol.h)
pub const D3DKMT_ADAPTER: u32 = 1;
pub const D3DKMT_DEVICE: u32 = 2;
pub const D3DKMT_SOURCE: u32 = 3;
pub const D3DKMT_MUTEX: u32 = 4;
pub const D3DKMT_SYNC: u32 = 5;
pub const D3DKMT_RESOURCE: u32 = 6;
pub const D3DKMT_ALLOCATION: u32 = 7;

// Job object completion messages (include/winnt.h)
pub const JOB_OBJECT_MSG_END_OF_JOB_TIME: u32 = 1;
pub const JOB_OBJECT_MSG_END_OF_PROCESS_TIME: u32 = 2;
pub const JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT: u32 = 3;
pub const JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO: u32 = 4;
pub const JOB_OBJECT_MSG_NEW_PROCESS: u32 = 6;
pub const JOB_OBJECT_MSG_EXIT_PROCESS: u32 = 7;
pub const JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS: u32 = 8;
pub const JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT: u32 = 9;
pub const JOB_OBJECT_MSG_JOB_MEMORY_LIMIT: u32 = 10;

// Thread context server flags (include/wine/server_protocol.h)
pub const SERVER_CTX_CONTROL: u32 = 0x0001;
pub const SERVER_CTX_INTEGER: u32 = 0x0002;
pub const SERVER_CTX_SEGMENTS: u32 = 0x0004;
pub const SERVER_CTX_FLOATING_POINT: u32 = 0x0008;
pub const SERVER_CTX_DEBUG_REGISTERS: u32 = 0x0010;
pub const SERVER_CTX_EXTENDED_REGISTERS: u32 = 0x0020;
pub const SERVER_CTX_VECTOR_REGISTERS: u32 = 0x0040;
pub const SERVER_CTX_EXEC_SPACE: u32 = 0x0080;
pub const SERVER_CTX_TLS: u32 = 0x0100;

// Registry / Key / Object / Handle flags
pub const REG_OPTION_VOLATILE: u32 = 0x0000_0001;
pub const REG_OPTION_CREATE_LINK: u32 = 0x0000_0002;

pub const KEY_QUERY_VALUE: u32 = 0x0000_0001;
pub const KEY_SET_VALUE: u32 = 0x0000_0002;
pub const KEY_CREATE_SUB_KEY: u32 = 0x0000_0004;
pub const KEY_ENUMERATE_SUB_KEYS: u32 = 0x0000_0008;
pub const KEY_NOTIFY: u32 = 0x0000_0010;
pub const KEY_CREATE_LINK: u32 = 0x0000_0020;
pub const KEY_WOW64_64KEY: u32 = 0x0000_0100;
pub const KEY_WOW64_32KEY: u32 = 0x0000_0200;
pub const KEY_ALL_ACCESS: u32 = 0x000F_003F;
pub const KEY_READ: u32 = 0x0002_0019;
pub const KEY_WRITE: u32 = 0x0002_0006;
pub const KEY_EXECUTE: u32 = 0x0002_0019;
pub const SYNCHRONIZE: u32 = 0x0010_0000;
pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
pub const GENERIC_ALL: u32 = 0x1000_0000;

pub const REG_NONE: u32 = 0;
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;
pub const REG_LINK: u32 = 6;
pub const REG_MULTI_SZ: u32 = 7;

pub const REG_NOTIFY_CHANGE_NAME: u32 = 0x01;
pub const REG_NOTIFY_CHANGE_LAST_SET: u32 = 0x04;

pub const OBJ_INHERIT: u32 = 0x0000_0002;
pub const OBJ_PERMANENT: u32 = 0x0000_0010;
pub const OBJ_EXCLUSIVE: u32 = 0x0000_0020;
pub const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
pub const OBJ_OPENIF: u32 = 0x0000_0080;
pub const OBJ_OPENLINK: u32 = 0x0000_0100;

pub const DUPLICATE_CLOSE_SOURCE: u32 = 0x0000_0001;
pub const DUPLICATE_SAME_ACCESS: u32 = 0x0000_0002;
pub const DUPLICATE_SAME_ATTRIBUTES: u32 = 0x0000_0004;

// Handle / select / process / thread / job / token / machine flags
pub const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
pub const HANDLE_FLAG_PROTECT_FROM_CLOSE: u32 = 0x0000_0002;

pub const SELECT_ALERTABLE: u32 = 1;
pub const SELECT_INTERRUPTIBLE: u32 = 2;
pub const SELECT_COOPERATIVE_SUSPEND: u32 = 4;

pub const SET_PROCESS_INFO_PRIORITY: u32 = 0x01;
pub const SET_PROCESS_INFO_BASE_PRIORITY: u32 = 0x02;
pub const SET_PROCESS_INFO_DISABLE_BOOST: u32 = 0x04;
pub const SET_PROCESS_INFO_AFFINITY: u32 = 0x08;
pub const SET_PROCESS_INFO_TOKEN: u32 = 0x10;

pub const GET_THREAD_INFO_FLAG_DBG_HIDDEN: u32 = 0x01;
pub const GET_THREAD_INFO_FLAG_TERMINATED: u32 = 0x02;
pub const GET_THREAD_INFO_FLAG_LAST: u32 = 0x04;
pub const GET_THREAD_INFO_FLAG_DISABLE_BOOST: u32 = 0x08;

pub const SET_THREAD_INFO_PRIORITY: u32 = 0x001;
pub const SET_THREAD_INFO_BASE_PRIORITY: u32 = 0x002;
pub const SET_THREAD_INFO_AFFINITY: u32 = 0x004;
pub const SET_THREAD_INFO_GROUP_AFFINITY: u32 = 0x008;
pub const SET_THREAD_INFO_TOKEN: u32 = 0x010;
pub const SET_THREAD_INFO_ENTRYPOINT: u32 = 0x020;
pub const SET_THREAD_INFO_DESCRIPTION: u32 = 0x040;
pub const SET_THREAD_INFO_DBG_HIDDEN: u32 = 0x080;
pub const SET_THREAD_INFO_DISABLE_BOOST: u32 = 0x100;

pub const OPEN_TOKEN_THREAD: u32 = 1;
pub const OPEN_TOKEN_AS_SELF: u32 = 2;

pub const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
pub const TOKEN_DUPLICATE: u32 = 0x0002;
pub const TOKEN_IMPERSONATE: u32 = 0x0004;
pub const TOKEN_QUERY: u32 = 0x0008;
pub const TOKEN_QUERY_SOURCE: u32 = 0x0010;
pub const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
pub const TOKEN_ADJUST_GROUPS: u32 = 0x0040;
pub const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
pub const TOKEN_ADJUST_SESSIONID: u32 = 0x0100;

pub const DELETE: u32 = 0x0001_0000;
pub const READ_CONTROL: u32 = 0x0002_0000;
pub const WRITE_DAC: u32 = 0x0004_0000;
pub const WRITE_OWNER: u32 = 0x0008_0000;
pub const STANDARD_RIGHTS_ALL: u32 = 0x001F_0000;
pub const SPECIFIC_RIGHTS_ALL: u32 = 0x0000_FFFF;

pub const EVENT_MODIFY_STATE: u32 = 0x0002;
pub const MUTANT_QUERY_STATE: u32 = 0x0001;
pub const SEMAPHORE_MODIFY_STATE: u32 = 0x0002;
pub const TIMER_MODIFY_STATE: u32 = 0x0002;

pub const PROCESS_TERMINATE: u32 = 0x0001;
pub const PROCESS_VM_READ: u32 = 0x0010;
pub const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

pub const THREAD_TERMINATE: u32 = 0x0001;
pub const THREAD_SUSPEND_RESUME: u32 = 0x0002;

pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

pub const EVENT_OP_PULSE: i32 = 0;
pub const EVENT_OP_SET: i32 = 1;
pub const EVENT_OP_RESET: i32 = 2;

pub const KEY_BASIC_INFO: i32 = 0;
pub const KEY_NODE_INFO: i32 = 1;
pub const KEY_FULL_INFO: i32 = 2;
pub const KEY_NAME_INFO: i32 = 3;
pub const KEY_CACHED_INFO: i32 = 4;

pub const KEY_VALUE_BASIC_INFO: i32 = 0;
pub const KEY_VALUE_FULL_INFO: i32 = 1;
pub const KEY_VALUE_PARTIAL_INFO: i32 = 2;

// Registry & handle byte offsets (verified against include/wine/server_protocol.h via gcc)
pub const CREATE_KEY_REQ_ACCESS_OFF: usize = 12;
pub const CREATE_KEY_REQ_OPTIONS_OFF: usize = 16;
pub const CREATE_KEY_REPLY_HKEY_OFF: usize = 8;

pub const OPEN_KEY_REQ_PARENT_OFF: usize = 12;
pub const OPEN_KEY_REQ_ACCESS_OFF: usize = 16;
pub const OPEN_KEY_REQ_ATTRIBUTES_OFF: usize = 20;
pub const OPEN_KEY_REPLY_HKEY_OFF: usize = 8;

pub const DELETE_KEY_REQ_HKEY_OFF: usize = 12;

pub const FLUSH_KEY_REQ_HKEY_OFF: usize = 12;
pub const FLUSH_KEY_REPLY_TS_OFF: usize = 8;
pub const FLUSH_KEY_REPLY_TOTAL_OFF: usize = 16;
pub const FLUSH_KEY_REPLY_BRANCH_COUNT_OFF: usize = 20;

pub const FLUSH_KEY_DONE_REQ_TS_OFF: usize = 16;
pub const FLUSH_KEY_DONE_REQ_BRANCH_OFF: usize = 24;

pub const ENUM_KEY_REQ_HKEY_OFF: usize = 12;
pub const ENUM_KEY_REQ_INDEX_OFF: usize = 16;
pub const ENUM_KEY_REQ_INFO_CLASS_OFF: usize = 20;
pub const ENUM_KEY_REPLY_SUBKEYS_OFF: usize = 8;
pub const ENUM_KEY_REPLY_MAX_SUBKEY_OFF: usize = 12;
pub const ENUM_KEY_REPLY_MAX_CLASS_OFF: usize = 16;
pub const ENUM_KEY_REPLY_VALUES_OFF: usize = 20;
pub const ENUM_KEY_REPLY_MAX_VALUE_OFF: usize = 24;
pub const ENUM_KEY_REPLY_MAX_DATA_OFF: usize = 28;
pub const ENUM_KEY_REPLY_MODIF_OFF: usize = 32;
pub const ENUM_KEY_REPLY_TOTAL_OFF: usize = 40;
pub const ENUM_KEY_REPLY_NAMELEN_OFF: usize = 44;

pub const SET_KEY_VALUE_REQ_HKEY_OFF: usize = 12;
pub const SET_KEY_VALUE_REQ_TYPE_OFF: usize = 16;
pub const SET_KEY_VALUE_REQ_NAMELEN_OFF: usize = 20;

pub const GET_KEY_VALUE_REQ_HKEY_OFF: usize = 12;
pub const GET_KEY_VALUE_REPLY_TYPE_OFF: usize = 8;
pub const GET_KEY_VALUE_REPLY_TOTAL_OFF: usize = 12;

pub const ENUM_KEY_VALUE_REQ_HKEY_OFF: usize = 12;
pub const ENUM_KEY_VALUE_REQ_INDEX_OFF: usize = 16;
pub const ENUM_KEY_VALUE_REQ_INFO_CLASS_OFF: usize = 20;
pub const ENUM_KEY_VALUE_REPLY_TYPE_OFF: usize = 8;
pub const ENUM_KEY_VALUE_REPLY_TOTAL_OFF: usize = 12;
pub const ENUM_KEY_VALUE_REPLY_NAMELEN_OFF: usize = 16;

pub const DELETE_KEY_VALUE_REQ_HKEY_OFF: usize = 12;
pub const RENAME_KEY_REQ_HKEY_OFF: usize = 12;
pub const SAVE_REGISTRY_REQ_HKEY_OFF: usize = 12;
pub const SAVE_REGISTRY_REPLY_TOTAL_OFF: usize = 8;

pub const SET_REG_NOTIFY_REQ_HKEY_OFF: usize = 12;
pub const SET_REG_NOTIFY_REQ_EVENT_OFF: usize = 16;
pub const SET_REG_NOTIFY_REQ_SUBTREE_OFF: usize = 20;
pub const SET_REG_NOTIFY_REQ_FILTER_OFF: usize = 24;

pub const CLOSE_HANDLE_REQ_HANDLE_OFF: usize = 12;
pub const SET_HANDLE_INFO_REQ_HANDLE_OFF: usize = 12;
pub const SET_HANDLE_INFO_REQ_FLAGS_OFF: usize = 16;
pub const SET_HANDLE_INFO_REQ_MASK_OFF: usize = 20;
pub const SET_HANDLE_INFO_REPLY_OLD_FLAGS_OFF: usize = 8;

pub const DUP_HANDLE_REQ_SRC_PROC_OFF: usize = 12;
pub const DUP_HANDLE_REQ_SRC_HANDLE_OFF: usize = 16;
pub const DUP_HANDLE_REQ_DST_PROC_OFF: usize = 20;
pub const DUP_HANDLE_REQ_ACCESS_OFF: usize = 24;
pub const DUP_HANDLE_REQ_ATTRIBUTES_OFF: usize = 28;
pub const DUP_HANDLE_REQ_OPTIONS_OFF: usize = 32;
pub const DUP_HANDLE_REPLY_HANDLE_OFF: usize = 8;

pub const GET_OBJ_INFO_REQ_HANDLE_OFF: usize = 12;
pub const GET_OBJ_INFO_REPLY_ACCESS_OFF: usize = 8;
pub const GET_OBJ_INFO_REPLY_REF_COUNT_OFF: usize = 12;
pub const GET_OBJ_INFO_REPLY_HANDLE_COUNT_OFF: usize = 16;

pub const GET_OBJ_NAME_REQ_HANDLE_OFF: usize = 12;
pub const GET_OBJ_NAME_REPLY_TOTAL_OFF: usize = 8;

pub const GET_OBJ_TYPE_REQ_HANDLE_OFF: usize = 12;

pub const GET_SEC_OBJ_REQ_HANDLE_OFF: usize = 12;
pub const GET_SEC_OBJ_REQ_INFO_OFF: usize = 16;
pub const GET_SEC_OBJ_REPLY_SD_LEN_OFF: usize = 8;

pub const SET_SEC_OBJ_REQ_HANDLE_OFF: usize = 12;
pub const SET_SEC_OBJ_REQ_INFO_OFF: usize = 16;

pub const EVENT_OP_REQ_HANDLE_OFF: usize = 12;
pub const EVENT_OP_REQ_OP_OFF: usize = 16;

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct SendFd {
    pub tid: u32,
    pub fd: i32,
}

const _: () = assert!(std::mem::size_of::<SendFd>() == 8);

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct U128Pair {
    pub low: u64,
    pub high: u64,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ContextCtlI386 {
    pub eip: u32,
    pub ebp: u32,
    pub esp: u32,
    pub eflags: u32,
    pub cs: u32,
    pub ss: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ContextCtlX86_64 {
    pub rip: u64,
    pub rsp: u64,
    pub cs: u32,
    pub ss: u32,
    pub flags: u32,
    pub __pad: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ContextCtlArm {
    pub sp: u32,
    pub lr: u32,
    pub pc: u32,
    pub cpsr: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ContextCtlArm64 {
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union ContextCtl {
    pub i386_regs: ContextCtlI386,
    pub x86_64_regs: ContextCtlX86_64,
    pub arm_regs: ContextCtlArm,
    pub arm64_regs: ContextCtlArm64,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ContextIntegerI386 {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub esi: u32,
    pub edi: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ContextIntegerX86_64 {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ContextIntegerArm {
    pub r: [u32; 13],
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ContextIntegerArm64 {
    pub x0: [u64; 18],
    pub x19: [u64; 12],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union ContextInteger {
    pub i386_regs: ContextIntegerI386,
    pub x86_64_regs: ContextIntegerX86_64,
    pub arm_regs: ContextIntegerArm,
    pub arm64_regs: ContextIntegerArm64,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ContextSegRegs {
    pub ds: u32,
    pub es: u32,
    pub fs: u32,
    pub gs: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union ContextSeg {
    pub i386_regs: ContextSegRegs,
    pub x86_64_regs: ContextSegRegs,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ContextFpI386 {
    pub ctrl: u32,
    pub status: u32,
    pub tag: u32,
    pub err_off: u32,
    pub err_sel: u32,
    pub data_off: u32,
    pub data_sel: u32,
    pub cr0npx: u32,
    pub regs: [u8; 80],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ContextFpX86_64 {
    pub fpregs: [U128Pair; 32],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ContextFpArm {
    pub d: [u64; 32],
    pub fpscr: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ContextFpArm64 {
    pub q: [U128Pair; 16],
    pub fpcr: u32,
    pub fpsr: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union ContextFp {
    pub i386_regs: ContextFpI386,
    pub x86_64_regs: ContextFpX86_64,
    pub arm_regs: ContextFpArm,
    pub arm64_regs: ContextFpArm64,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ContextDebugI386 {
    pub dr0: u32,
    pub dr1: u32,
    pub dr2: u32,
    pub dr3: u32,
    pub dr6: u32,
    pub dr7: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ContextDebugX86_64 {
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub dr6: u64,
    pub dr7: u64,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ContextDebugArm {
    pub bvr: [u32; 8],
    pub bcr: [u32; 8],
    pub wvr: [u32; 1],
    pub wcr: [u32; 1],
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ContextDebugArm64 {
    pub bvr: [u64; 8],
    pub wvr: [u64; 2],
    pub bcr: [u32; 8],
    pub wcr: [u32; 2],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union ContextDebug {
    pub i386_regs: ContextDebugI386,
    pub x86_64_regs: ContextDebugX86_64,
    pub arm_regs: ContextDebugArm,
    pub arm64_regs: ContextDebugArm64,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union ContextExt {
    pub i386_regs: [u8; 512],
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ContextExecSpaceInner {
    pub space: i32,
    pub __pad: i32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union ContextExecSpace {
    pub space: ContextExecSpaceInner,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ContextVectorYmm {
    pub ymm_high: [U128Pair; 16],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ContextVectorArm64 {
    pub q16: [U128Pair; 16],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union ContextVector {
    pub ymm_regs: ContextVectorYmm,
    pub arm64_regs: ContextVectorArm64,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union ContextTls {
    pub arm64_x18: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ContextData {
    pub machine: u32,
    pub flags: u32,
    pub ctl: ContextCtl,
    pub integer: ContextInteger,
    pub seg: ContextSeg,
    pub fp: ContextFp,
    pub debug: ContextDebug,
    pub ext: ContextExt,
    pub exec_space: ContextExecSpace,
    pub vector: ContextVector,
    pub tls: ContextTls,
}

impl Default for ContextData {
    fn default() -> Self {
        // Safety: ContextData is plain-old-data where zero is valid.
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct TcpConnectionCommon {
    pub family: u32,
    pub owner: u32,
    pub state: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct TcpConnectionIpv4 {
    pub family: u32,
    pub owner: u32,
    pub state: u32,
    pub local_addr: u32,
    pub local_port: u32,
    pub remote_addr: u32,
    pub remote_port: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct TcpConnectionIpv6 {
    pub family: u32,
    pub owner: u32,
    pub state: u32,
    pub local_addr: [u8; 16],
    pub local_scope_id: u32,
    pub local_port: u32,
    pub remote_addr: [u8; 16],
    pub remote_scope_id: u32,
    pub remote_port: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union TcpConnection {
    pub common: TcpConnectionCommon,
    pub ipv4: TcpConnectionIpv4,
    pub ipv6: TcpConnectionIpv6,
}

impl Default for TcpConnection {
    fn default() -> Self {
        // Safety: plain-old-data union where zero is valid.
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct UdpEndpointCommon {
    pub family: u32,
    pub owner: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct UdpEndpointIpv4 {
    pub family: u32,
    pub owner: u32,
    pub addr: u32,
    pub port: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct UdpEndpointIpv6 {
    pub family: u32,
    pub owner: u32,
    pub addr: [u8; 16],
    pub scope_id: u32,
    pub port: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union UdpEndpoint {
    pub common: UdpEndpointCommon,
    pub ipv4: UdpEndpointIpv4,
    pub ipv6: UdpEndpointIpv6,
}

impl Default for UdpEndpoint {
    fn default() -> Self {
        // Safety: plain-old-data union where zero is valid.
        unsafe { core::mem::zeroed() }
    }
}

/// Decodes a fixed-size `#[repr(C)]` protocol request struct from `raw.fixed`.
///
/// `T` must be plain-old-data where every bit pattern is valid (no Rust `bool`,
/// `enum`, or reference fields). Wire sizes exceeding `MAX_REQUEST_SIZE` fail
/// to compile.
#[inline]
pub fn decode_req<T: Copy>(raw: &RawRequest) -> T {
    const {
        assert!(core::mem::size_of::<T>() <= MAX_REQUEST_SIZE);
    }
    // Safety: raw.fixed holds MAX_REQUEST_SIZE readable bytes, T fits within it
    // (checked at compile time), and caller guarantees T is POD for all bit patterns.
    unsafe { core::ptr::read_unaligned(raw.fixed.as_ptr().cast::<T>()) }
}

/// Copies a fixed-size `#[repr(C)]` protocol reply struct into `dst.fixed`,
/// zeroes trailing bytes in `dst.fixed`, and calls `dst.data.clear()` to drop
/// any stale vararg payload while preserving `dst.data`'s heap capacity.
///
/// `T` must be plain-old-data with no uninitialized padding or union tail bytes
/// (construct with `Default::default()` or zeroed memory before encoding).
/// Sizes exceeding `MAX_REQUEST_SIZE` fail to compile.
#[inline]
pub fn encode_reply_into<T: Copy>(dst: &mut RawReply, val: &T) {
    const {
        assert!(core::mem::size_of::<T>() <= MAX_REQUEST_SIZE);
    }
    let sz = core::mem::size_of::<T>();
    // Safety: dst.fixed is MAX_REQUEST_SIZE writable bytes, T fits within it
    // (checked at compile time), and caller ensures val has no uninitialized bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (val as *const T).cast::<u8>(),
            dst.fixed.as_mut_ptr(),
            sz,
        );
    }
    if sz < MAX_REQUEST_SIZE {
        dst.fixed[sz..].fill(0);
    }
    dst.data.clear();
}

/// Allocates a `RawReply`, encodes `val` into `fixed`, and attaches `vararg` if non-empty.
///
/// `T` must satisfy the same plain-old-data and initialized-bytes contract as
/// [`encode_reply_into`].
#[inline]
pub fn encode_reply<T: Copy>(val: &T, vararg: Vec<u8>) -> RawReply {
    let mut reply = RawReply::zeroed();
    encode_reply_into(&mut reply, val);
    if !vararg.is_empty() {
        reply.set_data(vararg);
    }
    reply
}

#[allow(clippy::type_complexity)]
pub fn parse_object_attributes(
    data: &[u8],
) -> Result<(ObjectAttributes, &[u8], &[u8], &[u8]), u32> {
    if data.is_empty() {
        return Ok((ObjectAttributes::default(), &[], &[], &[]));
    }
    if data.len() < 16 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let attr = ObjectAttributes {
        rootdir: u32::from_ne_bytes([data[0], data[1], data[2], data[3]]),
        attributes: u32::from_ne_bytes([data[4], data[5], data[6], data[7]]),
        sd_len: u32::from_ne_bytes([data[8], data[9], data[10], data[11]]),
        name_len: u32::from_ne_bytes([data[12], data[13], data[14], data[15]]),
    };
    let sd_len = attr.sd_len as usize;
    let name_len = attr.name_len as usize;
    if data.len() - 16 < sd_len || data.len() - 16 - sd_len < name_len {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if (name_len & 1) != 0 || name_len >= 65534 {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    let sd = &data[16..16 + sd_len];
    let name = &data[16 + sd_len..16 + sd_len + name_len];
    let after_off = (16 + (sd_len & !1) + (name_len & !1) + 3) & !3;
    let after = if after_off < data.len() {
        &data[after_off..]
    } else {
        &[]
    };
    Ok((attr, sd, name, after))
}

#[derive(Debug, Clone)]
pub struct RawRequest {
    pub fixed: [u8; MAX_REQUEST_SIZE],
    pub data: Vec<u8>,
}

impl RawRequest {
    pub fn zeroed() -> Self {
        Self {
            fixed: [0u8; MAX_REQUEST_SIZE],
            data: Vec::new(),
        }
    }

    pub fn req_code_raw(&self) -> i32 {
        self.read_i32(0)
    }

    pub fn req_code(&self) -> Option<RequestCode> {
        RequestCode::from_i32(self.req_code_raw())
    }

    pub fn request_size(&self) -> u32 {
        self.read_u32(4)
    }

    pub fn reply_max_size(&self) -> u32 {
        self.read_u32(8)
    }

    pub fn read_u16(&self, off: usize) -> u16 {
        u16::from_ne_bytes([self.fixed[off], self.fixed[off + 1]])
    }

    pub fn read_i32(&self, off: usize) -> i32 {
        i32::from_ne_bytes([
            self.fixed[off],
            self.fixed[off + 1],
            self.fixed[off + 2],
            self.fixed[off + 3],
        ])
    }

    pub fn read_u32(&self, off: usize) -> u32 {
        u32::from_ne_bytes([
            self.fixed[off],
            self.fixed[off + 1],
            self.fixed[off + 2],
            self.fixed[off + 3],
        ])
    }

    pub fn read_i64(&self, off: usize) -> i64 {
        i64::from_ne_bytes([
            self.fixed[off],
            self.fixed[off + 1],
            self.fixed[off + 2],
            self.fixed[off + 3],
            self.fixed[off + 4],
            self.fixed[off + 5],
            self.fixed[off + 6],
            self.fixed[off + 7],
        ])
    }

    pub fn write_i32(&mut self, off: usize, val: i32) {
        self.fixed[off..off + 4].copy_from_slice(&val.to_ne_bytes());
    }

    pub fn write_u32(&mut self, off: usize, val: u32) {
        self.fixed[off..off + 4].copy_from_slice(&val.to_ne_bytes());
    }
}

#[derive(Debug, Clone)]
pub struct RawReply {
    pub fixed: [u8; MAX_REQUEST_SIZE],
    pub data: Vec<u8>,
}

impl RawReply {
    pub fn zeroed() -> Self {
        Self {
            fixed: [0u8; MAX_REQUEST_SIZE],
            data: Vec::new(),
        }
    }

    pub fn error(&self) -> u32 {
        self.read_u32(0)
    }

    pub fn reply_size(&self) -> u32 {
        self.read_u32(4)
    }

    pub fn set_error(&mut self, err: u32) {
        self.write_u32(0, err);
    }

    pub fn set_reply_size(&mut self, size: u32) {
        self.write_u32(4, size);
    }

    pub fn set_data(&mut self, data: Vec<u8>) {
        self.set_reply_size(data.len() as u32);
        self.data = data;
    }

    pub fn read_u32(&self, off: usize) -> u32 {
        u32::from_ne_bytes([
            self.fixed[off],
            self.fixed[off + 1],
            self.fixed[off + 2],
            self.fixed[off + 3],
        ])
    }

    pub fn read_i32(&self, off: usize) -> i32 {
        i32::from_ne_bytes([
            self.fixed[off],
            self.fixed[off + 1],
            self.fixed[off + 2],
            self.fixed[off + 3],
        ])
    }

    pub fn write_u32(&mut self, off: usize, val: u32) {
        self.fixed[off..off + 4].copy_from_slice(&val.to_ne_bytes());
    }

    pub fn write_i32(&mut self, off: usize, val: i32) {
        self.fixed[off..off + 4].copy_from_slice(&val.to_ne_bytes());
    }

    pub fn write_i64(&mut self, off: usize, val: i64) {
        self.fixed[off..off + 8].copy_from_slice(&val.to_ne_bytes());
    }

    pub fn write_u64(&mut self, off: usize, val: u64) {
        self.fixed[off..off + 8].copy_from_slice(&val.to_ne_bytes());
    }
}

#[derive(Debug, Clone)]
pub struct OpcodeStats {
    pub counts: [u64; REQ_NB_REQUESTS],
    pub rust_handled: [u64; REQ_NB_REQUESTS],
    pub unknown: u64,
}

impl Default for OpcodeStats {
    fn default() -> Self {
        Self::new()
    }
}

impl OpcodeStats {
    pub fn new() -> Self {
        Self {
            counts: [0u64; REQ_NB_REQUESTS],
            rust_handled: [0u64; REQ_NB_REQUESTS],
            unknown: 0,
        }
    }

    pub fn record_proxied(&mut self, raw_req: i32) {
        if let Some(code) = RequestCode::from_i32(raw_req) {
            self.counts[code.as_usize()] += 1;
        } else {
            self.unknown += 1;
        }
    }

    pub fn record_rust(&mut self, code: RequestCode) {
        let idx = code.as_usize();
        self.counts[idx] += 1;
        self.rust_handled[idx] += 1;
    }

    pub fn total_requests(&self) -> u64 {
        self.counts.iter().copied().sum::<u64>() + self.unknown
    }

    pub fn total_rust_handled(&self) -> u64 {
        self.rust_handled.iter().copied().sum()
    }

    pub fn top_opcodes(&self, limit: usize) -> Vec<(usize, &'static str, u64, u64)> {
        let mut items: Vec<(usize, &'static str, u64, u64)> = self
            .counts
            .iter()
            .enumerate()
            .filter(|(_, count)| **count > 0)
            .map(|(idx, count)| (idx, REQUEST_NAMES[idx], *count, self.rust_handled[idx]))
            .collect();
        items.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        items.truncate(limit);
        items
    }

    pub fn format_summary(&self, limit: usize) -> String {
        let mut out = format!(
            "total_requests={} rust_handled={} unknown={}\n",
            self.total_requests(),
            self.total_rust_handled(),
            self.unknown
        );
        for (idx, name, count, rust_cnt) in self.top_opcodes(limit) {
            out.push_str(&format!(
                "  {:3} {:34} total={:<8} rust={}\n",
                idx, name, count, rust_cnt
            ));
        }
        out
    }

    pub fn write_json(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut f = File::create(path)?;
        let ops = self.top_opcodes(REQ_NB_REQUESTS);
        writeln!(f, "{{")?;
        writeln!(f, "  \"protocol_version\": {},", SERVER_PROTOCOL_VERSION)?;
        writeln!(f, "  \"opcode_count\": {},", REQ_NB_REQUESTS)?;
        writeln!(f, "  \"total_requests\": {},", self.total_requests())?;
        writeln!(f, "  \"rust_handled_total\": {},", self.total_rust_handled())?;
        writeln!(f, "  \"unknown\": {},", self.unknown)?;
        writeln!(f, "  \"opcodes\": [")?;
        for (i, (idx, name, count, rust_cnt)) in ops.iter().enumerate() {
            let comma = if i + 1 == ops.len() { "" } else { "," };
            writeln!(
                f,
                "    {{\"id\": {}, \"name\": \"{}\", \"count\": {}, \"rust\": {}}}{}",
                idx, name, count, rust_cnt, comma
            )?;
        }
        writeln!(f, "  ]")?;
        writeln!(f, "}}")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_constants_and_core_opcodes() {
        assert_eq!(SERVER_PROTOCOL_VERSION, 932);
        assert_eq!(REQ_NB_REQUESTS, 312);
        assert_eq!(RequestCode::NewProcess as i32, 0);
        assert_eq!(RequestCode::NewThread as i32, 2);
        assert_eq!(RequestCode::InitFirstThread as i32, 5);
        assert_eq!(RequestCode::InitThread as i32, 6);
        assert_eq!(RequestCode::CreateKey as i32, 86);
        assert_eq!(RequestCode::OpenKey as i32, 87);
        assert_eq!(RequestCode::SetKeyValue as i32, 92);
        assert_eq!(RequestCode::GetKeyValue as i32, 93);
        assert_eq!(RequestCode::EnumKeyValue as i32, 94);
        assert_eq!(RequestCode::AllocateLocallyUniqueId as i32, 254);
        assert_eq!(RequestCode::GetInprocSyncFd as i32, 301);
        assert_eq!(
            RequestCode::from_i32(254),
            Some(RequestCode::AllocateLocallyUniqueId)
        );
        assert_eq!(
            RequestCode::AllocateLocallyUniqueId.name(),
            "allocate_locally_unique_id"
        );
        assert_eq!(RequestCode::from_i32(312), None);
    }

    #[test]
    fn parse_object_attributes_handles_alignment() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x2000_0004u32.to_ne_bytes()); // rootdir
        buf.extend_from_slice(&OBJ_CASE_INSENSITIVE.to_ne_bytes()); // attributes
        buf.extend_from_slice(&0u32.to_ne_bytes()); // sd_len
        buf.extend_from_slice(&6u32.to_ne_bytes()); // name_len = 3 WCHARs
        buf.extend_from_slice(&[b'A', 0, b'B', 0, b'C', 0, 0, 0]); // padded to 4-byte boundary
        buf.extend_from_slice(&[b'X', 0]); // class after_data
        let (attr, sd, name, after) = parse_object_attributes(&buf).unwrap();
        assert_eq!(attr.rootdir, 0x2000_0004);
        assert_eq!(attr.attributes, OBJ_CASE_INSENSITIVE);
        assert!(sd.is_empty());
        assert_eq!(name.len(), 6);
        assert_eq!(after, &[b'X', 0]);
    }

    #[test]
    fn opcode_stats_and_json_roundtrip() {
        let mut stats = OpcodeStats::new();
        stats.record_proxied(RequestCode::InitFirstThread as i32);
        stats.record_proxied(RequestCode::NewThread as i32);
        stats.record_proxied(RequestCode::NewThread as i32);
        stats.record_rust(RequestCode::AllocateLocallyUniqueId);
        stats.record_proxied(9999);

        assert_eq!(stats.total_requests(), 5);
        assert_eq!(stats.total_rust_handled(), 1);
        assert_eq!(stats.unknown, 1);

        let top = stats.top_opcodes(2);
        assert_eq!(top[0].1, "new_thread");
        assert_eq!(top[0].2, 2);

        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("stats.json");
        stats.write_json(&out).unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("\"protocol_version\": 932"));
        assert!(text.contains("\"rust_handled_total\": 1"));
        assert!(text.contains("\"allocate_locally_unique_id\""));
    }

    #[test]
    fn errno_to_ntstatus_core_mappings() {
        assert_eq!(errno_to_ntstatus(libc::ETXTBSY), STATUS_SHARING_VIOLATION);
        assert_eq!(errno_to_ntstatus(libc::EAGAIN), STATUS_SHARING_VIOLATION);
        assert_eq!(errno_to_ntstatus(libc::EBADF), STATUS_INVALID_HANDLE);
        assert_eq!(errno_to_ntstatus(libc::ENOSPC), STATUS_DISK_FULL);
        assert_eq!(errno_to_ntstatus(libc::EACCES), STATUS_ACCESS_DENIED);
        assert_eq!(errno_to_ntstatus(libc::ESRCH), STATUS_ACCESS_DENIED);
        assert_eq!(errno_to_ntstatus(libc::EROFS), STATUS_ACCESS_DENIED);
        assert_eq!(errno_to_ntstatus(libc::EPERM), STATUS_ACCESS_DENIED);
        assert_eq!(errno_to_ntstatus(libc::EBUSY), STATUS_FILE_LOCK_CONFLICT);
        assert_eq!(errno_to_ntstatus(libc::ENOENT), STATUS_NO_SUCH_FILE);
        assert_eq!(errno_to_ntstatus(libc::EISDIR), STATUS_FILE_IS_A_DIRECTORY);
        assert_eq!(errno_to_ntstatus(libc::ENFILE), STATUS_TOO_MANY_OPENED_FILES);
        assert_eq!(errno_to_ntstatus(libc::EMFILE), STATUS_TOO_MANY_OPENED_FILES);
        assert_eq!(errno_to_ntstatus(libc::EEXIST), STATUS_OBJECT_NAME_COLLISION);
        assert_eq!(errno_to_ntstatus(libc::EINVAL), STATUS_INVALID_PARAMETER);
        assert_eq!(errno_to_ntstatus(libc::ESPIPE), STATUS_ILLEGAL_FUNCTION);
        assert_eq!(errno_to_ntstatus(libc::ENOTEMPTY), STATUS_DIRECTORY_NOT_EMPTY);
        assert_eq!(errno_to_ntstatus(libc::EIO), STATUS_ACCESS_VIOLATION);
        assert_eq!(errno_to_ntstatus(libc::ENOTDIR), STATUS_NOT_A_DIRECTORY);
        assert_eq!(errno_to_ntstatus(libc::EFBIG), STATUS_SECTION_TOO_BIG);
        assert_eq!(errno_to_ntstatus(libc::ENODEV), STATUS_NO_SUCH_DEVICE);
        assert_eq!(errno_to_ntstatus(libc::ENXIO), STATUS_NO_SUCH_DEVICE);
        assert_eq!(errno_to_ntstatus(libc::EXDEV), STATUS_NOT_SAME_DEVICE);
        assert_eq!(errno_to_ntstatus(libc::ELOOP), STATUS_REPARSE_POINT_NOT_RESOLVED);
        assert_eq!(errno_to_ntstatus(libc::EOVERFLOW), STATUS_INVALID_PARAMETER);
        assert_eq!(errno_to_ntstatus(99999), STATUS_UNSUCCESSFUL);
    }
}
