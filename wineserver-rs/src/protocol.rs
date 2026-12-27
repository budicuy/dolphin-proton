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
pub const STATUS_ABANDONED_WAIT_0: u32 = 0x0000_0080;
pub const STATUS_USER_APC: u32 = 0x0000_00C0;
pub const STATUS_ALERTED: u32 = 0x0000_0101;
pub const STATUS_TIMEOUT: u32 = 0x0000_0102;
pub const STATUS_PENDING: u32 = 0x0000_0103;
pub const STATUS_MORE_ENTRIES: u32 = 0x0000_0105;
pub const STATUS_NOT_ALL_ASSIGNED: u32 = 0x0000_0106;
pub const STATUS_OBJECT_NAME_EXISTS: u32 = 0x4000_0000;
pub const STATUS_PREDEFINED_HANDLE: u32 = 0x4000_0016;
pub const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
pub const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
pub const STATUS_NO_MORE_ENTRIES: u32 = 0x8000_001A;
pub const STATUS_NOT_IMPLEMENTED: u32 = 0xC000_0002;
pub const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
pub const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
pub const STATUS_NO_MEMORY: u32 = 0xC000_0017;
pub const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
pub const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
pub const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xC000_0024;
pub const STATUS_OBJECT_NAME_INVALID: u32 = 0xC000_0033;
pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
pub const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
pub const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
pub const STATUS_MUTANT_NOT_OWNED: u32 = 0xC000_0046;
pub const STATUS_SEMAPHORE_LIMIT_EXCEEDED: u32 = 0xC000_0047;
pub const STATUS_SUSPEND_COUNT_EXCEEDED: u32 = 0xC000_004A;
pub const STATUS_PRIVILEGE_NOT_HELD: u32 = 0xC000_0061;
pub const STATUS_INVALID_ACL: u32 = 0xC000_0077;
pub const STATUS_INVALID_SID: u32 = 0xC000_0078;
pub const STATUS_INVALID_SECURITY_DESCR: u32 = 0xC000_0079;
pub const STATUS_NO_TOKEN: u32 = 0xC000_007C;
pub const STATUS_BAD_IMPERSONATION_LEVEL: u32 = 0xC000_00A5;
pub const STATUS_CANT_OPEN_ANONYMOUS: u32 = 0xC000_00A6;
pub const STATUS_NAME_TOO_LONG: u32 = 0xC000_0106;
pub const STATUS_PROCESS_IS_TERMINATING: u32 = 0xC000_010A;
pub const STATUS_CANNOT_DELETE: u32 = 0xC000_0121;
pub const STATUS_NOT_REGISTRY_FILE: u32 = 0xC000_015C;
pub const STATUS_KEY_DELETED: u32 = 0xC000_017C;
pub const STATUS_CHILD_MUST_BE_VOLATILE: u32 = 0xC000_0181;
pub const STATUS_HANDLE_NOT_CLOSABLE: u32 = 0xC000_0235;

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
}
