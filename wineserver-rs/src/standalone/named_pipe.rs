use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

use crate::protocol::{
    DuplicateTokenReply, DuplicateTokenRequest, FILE_CREATE, FILE_OPEN, FILE_OPEN_IF,
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
    FSCTL_PIPE_DISCONNECT, FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE, FSCTL_PIPE_IMPERSONATE,
    FSCTL_PIPE_LISTEN, FSCTL_PIPE_PEEK, FSCTL_PIPE_QUERY_CLIENT_PROCESS, FSCTL_PIPE_TRANSCEIVE,
    FSCTL_PIPE_WAIT, GENERIC_READ, GENERIC_WRITE, HANDLE_FLAG_INHERIT, OBJ_CASE_INSENSITIVE,
    OBJ_INHERIT, RawRequest, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW,
    STATUS_ILLEGAL_FUNCTION, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_DEVICE_REQUEST,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_IO_TIMEOUT, STATUS_NO_MORE_FILES,
    STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_PENDING, STATUS_PIPE_BROKEN, STATUS_PIPE_BUSY, STATUS_PIPE_CLOSING,
    STATUS_PIPE_DISCONNECTED, STATUS_PIPE_EMPTY, STATUS_PIPE_LISTENING, STATUS_PIPE_NOT_AVAILABLE,
    STATUS_SHARING_VIOLATION, STATUS_SUCCESS, TIMEOUT_INFINITE, TOKEN_DUPLICATE,
    parse_object_attributes,
};
use crate::registry::{ascii_to_utf16, cmp_utf16_ci};
use crate::standalone::async_io::{AsyncEngine, AsyncId};
use crate::standalone::completion::CompletionEngine;
use crate::standalone::fd::{FD_TYPE_DEVICE, FdCore, FdId, FdOwner};
use crate::standalone::handle::HandleTable;
use crate::standalone::namespace::Namespace;
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};
use crate::standalone::process::{ProcessTable, Slab, current_nt_time, resolve_handle};
use crate::standalone::select::{SelectEngine, WaitWakeup, clock_monotonic_ns};
use crate::standalone::sync::SyncEngine;
use crate::standalone::thread::ThreadTable;
use crate::standalone::token::{SECURITY_IMPERSONATION, TokenStore};

pub type PipeId = usize;
pub type PipeEndId = usize;

// Pipe flags (`server/protocol.def`, `include/wine/server_protocol.h`)
pub const NAMED_PIPE_MESSAGE_STREAM_WRITE: u32 = 0x0001;
pub const NAMED_PIPE_MESSAGE_STREAM_READ: u32 = 0x0002;
pub const NAMED_PIPE_NONBLOCKING_MODE: u32 = 0x0004;

// Pipe states (`include/winternl.h`)
pub const FILE_PIPE_DISCONNECTED_STATE: u32 = 0x0000_0001;
pub const FILE_PIPE_LISTENING_STATE: u32 = 0x0000_0002;
pub const FILE_PIPE_CONNECTED_STATE: u32 = 0x0000_0003;
pub const FILE_PIPE_CLOSING_STATE: u32 = 0x0000_0004;

// Pipe configuration (`include/winternl.h`)
pub const FILE_PIPE_INBOUND: u32 = 0x0000_0000;
pub const FILE_PIPE_OUTBOUND: u32 = 0x0000_0001;
pub const FILE_PIPE_FULL_DUPLEX: u32 = 0x0000_0002;

// Pipe type / read mode / completion mode / end (`include/winternl.h`)
pub const FILE_PIPE_BYTE_STREAM_MODE: u32 = 0x0000_0000;
pub const FILE_PIPE_MESSAGE_MODE: u32 = 0x0000_0001;
pub const FILE_PIPE_QUEUE_OPERATION: u32 = 0x0000_0000;
pub const FILE_PIPE_COMPLETE_OPERATION: u32 = 0x0000_0001;
pub const FILE_PIPE_CLIENT_END: u32 = 0x0000_0000;
pub const FILE_PIPE_SERVER_END: u32 = 0x0000_0001;

// `FILE_INFORMATION_CLASS` (`include/winternl.h`)
pub const FILE_STANDARD_INFORMATION_CLASS: u32 = 5;
pub const FILE_NAME_INFORMATION_CLASS: u32 = 9;
pub const FILE_PIPE_INFORMATION_CLASS: u32 = 23;
pub const FILE_PIPE_LOCAL_INFORMATION_CLASS: u32 = 24;

// Access flags (`include/ddk/wdm.h`, `include/winnt.h`)
pub const DIRECTORY_QUERY: u32 = 0x0001;
pub const FILE_CREATE_PIPE_INSTANCE: u32 = 0x0004;

// Additional NTSTATUS codes (`include/ntstatus.h`)
pub const STATUS_OBJECT_PATH_SYNTAX_BAD: u32 = 0xC000_003B;
pub const STATUS_INSTANCE_NOT_AVAILABLE: u32 = 0xC000_00AB;
pub const STATUS_INVALID_PIPE_STATE: u32 = 0xC000_00AD;
pub const STATUS_PIPE_CONNECTED: u32 = 0xC000_00B2;
pub const STATUS_INVALID_READ_MODE: u32 = 0xC000_00B4;

const BACKSLASH: u16 = b'\\' as u16;
const DEFAULT_SESSION_ID: u32 = 1;
const PEEK_HEADER_SIZE: usize = 16; // offsetof(FILE_PIPE_PEEK_BUFFER, Data)
const WAIT_FOR_NAME_OFFSET: usize = 14; // FIELD_OFFSET(FILE_PIPE_WAIT_FOR_BUFFER, Name)
const WAIT_FOR_MIN_SIZE: usize = 16; // sizeof(FILE_PIPE_WAIT_FOR_BUFFER)
const DIR_ENTRY_HEADER_SIZE: usize = 4; // sizeof(struct directory_file_entry)
const FILE_NAME_INFO_MIN_SIZE: usize = 8; // sizeof(FILE_NAME_INFORMATION)
const FILE_PIPE_INFO_SIZE: usize = 8; // sizeof(FILE_PIPE_INFORMATION)
const FILE_PIPE_LOCAL_INFO_SIZE: usize = 40; // sizeof(FILE_PIPE_LOCAL_INFORMATION)
const FILE_STANDARD_INFO_SIZE: usize = 24; // sizeof(FILE_STANDARD_INFORMATION)

struct NamedPipe {
    name: Vec<u16>,
    message_mode: bool,
    sharing: u32,
    max_instances: u32,
    out_size: u32,
    in_size: u32,
    instances: u32,
    ref_count: u32,
    timeout: i64,
    sd: Vec<u8>,
    listeners: VecDeque<PipeEndId>,
    waiters: Vec<AsyncId>,
}

struct PendingWrite {
    async_id: Option<AsyncId>,
    data: Vec<u8>,
    offset: usize,
}

struct PipeEnd {
    obj: ObjectId,
    fd_id: FdId,
    is_server: bool,
    flags: u32,
    state: u32,
    pipe_id: Option<PipeId>,
    message_mode: bool,
    connection: Option<PipeEndId>,
    client_pid: u32,
    server_pid: u32,
    client_token: Option<ObjectId>,
    options: u32,
    partial_msg: Option<(Vec<u8>, usize)>,
    pending_zero_msgs: usize,
    read_q: VecDeque<(AsyncId, usize)>,
    write_q: VecDeque<PendingWrite>,
    listen_q: VecDeque<AsyncId>,
    wait_q: VecDeque<AsyncId>,
}

struct PipeDirState {
    fd_id: FdId,
    enum_client_pid: Option<u32>,
    enum_index: usize,
}

enum PipeTarget {
    Server(PipeEndId),
    Client(PipeEndId),
    Device,
    Dir,
}

enum ReadNow {
    Data { status: u32, bytes: Vec<u8> },
    WouldBlock,
    Broken,
}

pub struct NamedPipeEngine {
    device_obj: Option<ObjectId>,
    pipes: Slab<NamedPipe>,
    active_pipes: Vec<PipeId>,
    ends: Slab<PipeEnd>,
    dir_files: HashMap<ObjectId, PipeDirState>,
    next_dir_id: usize,
}

impl Default for NamedPipeEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn decode_utf16_bytes(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&b| u16::from_ne_bytes(b))
        .collect()
}

fn encode_utf16_bytes(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(units.len() * 2);
    for &u in units {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn strip_pipe_prefix(name: &[u16]) -> &[u16] {
    let prefix = ascii_to_utf16(r"\Device\NamedPipe\");
    if name.len() >= prefix.len() && cmp_utf16_ci(&name[..prefix.len()], &prefix) == Ordering::Equal
    {
        return &name[prefix.len()..];
    }
    name.strip_prefix(&[BACKSLASH]).unwrap_or(name)
}

fn create_socketpair(message_mode: bool) -> Result<(OwnedFd, OwnedFd), u32> {
    let base_type = if message_mode {
        libc::SOCK_SEQPACKET
    } else {
        libc::SOCK_STREAM
    };
    let mut fds = [-1i32; 2];
    let ret = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            base_type | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if ret != 0 {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return Err(crate::protocol::errno_to_ntstatus(err));
    }
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

fn sock_send_nonblock(raw_fd: RawFd, data: &[u8]) -> Result<usize, i32> {
    loop {
        let ptr = if data.is_empty() {
            std::ptr::null()
        } else {
            data.as_ptr() as *const libc::c_void
        };
        let ret = unsafe { libc::send(raw_fd, ptr, data.len(), libc::MSG_NOSIGNAL) };
        if ret >= 0 {
            return Ok(ret as usize);
        }
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if err != libc::EINTR {
            return Err(err);
        }
    }
}

fn sock_recv_nonblock(raw_fd: RawFd, buf: &mut [u8], flags: i32) -> Result<usize, i32> {
    loop {
        let ptr = if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr() as *mut libc::c_void
        };
        let ret = unsafe { libc::recv(raw_fd, ptr, buf.len(), flags) };
        if ret >= 0 {
            return Ok(ret as usize);
        }
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if err != libc::EINTR {
            return Err(err);
        }
    }
}

enum SockProbe {
    Packet(usize),
    Empty,
    Eof,
    Error,
}

fn write_sock_err_to_ntstatus(err: i32) -> u32 {
    match err {
        libc::EPIPE | libc::ECONNRESET => STATUS_PIPE_CLOSING,
        libc::EMSGSIZE => STATUS_INVALID_PARAMETER,
        other => crate::protocol::errno_to_ntstatus(other),
    }
}

fn sock_fionread(raw_fd: RawFd) -> Result<usize, i32> {
    let mut avail: libc::c_int = 0;
    if unsafe { libc::ioctl(raw_fd, libc::FIONREAD, &mut avail) } == 0 {
        Ok(avail.max(0) as usize)
    } else {
        Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO))
    }
}

fn sock_probe_seqpacket(raw_fd: RawFd, pending_zero_msgs: usize) -> SockProbe {
    match sock_recv_nonblock(raw_fd, &mut [], libc::MSG_PEEK | libc::MSG_TRUNC) {
        Ok(n) if n > 0 => SockProbe::Packet(n),
        Ok(_) => {
            if pending_zero_msgs > 0 {
                return SockProbe::Packet(0);
            }
            let mut pfd = libc::pollfd {
                fd: raw_fd,
                events: libc::POLLIN | libc::POLLHUP | libc::POLLRDHUP,
                revents: 0,
            };
            let pr = unsafe { libc::poll(&mut pfd, 1, 0) };
            if pr > 0 && (pfd.revents & (libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR)) != 0 {
                SockProbe::Eof
            } else {
                SockProbe::Packet(0)
            }
        }
        Err(libc::EAGAIN) => SockProbe::Empty,
        Err(_) => SockProbe::Error,
    }
}

fn nt_timeout_to_deadline_ns(when: i64) -> Option<i64> {
    if when == TIMEOUT_INFINITE {
        return None;
    }
    let now_ns = clock_monotonic_ns();
    if when == 0 {
        return Some(now_ns);
    }
    if when < 0 {
        let delta_ns = when.saturating_neg().saturating_mul(100);
        return Some(now_ns.saturating_add(delta_ns));
    }
    let cur_nt = current_nt_time();
    let delta_ticks = (when - cur_nt).max(0);
    Some(now_ns.saturating_add(delta_ticks.saturating_mul(100)))
}

fn release_token_obj(
    tok_obj: ObjectId,
    store: &mut ObjectStore,
    tokens: &mut TokenStore,
) {
    if let Some(removed) = store.release(tok_obj)
        && let ObjectKind::Token(tok_idx) = removed.kind
    {
        tokens.remove(tok_idx);
    }
}

fn impersonation_level_for_token(
    tok_obj: ObjectId,
    store: &ObjectStore,
    tokens: &TokenStore,
) -> Result<i32, u32> {
    let hdr = store.get(tok_obj).ok_or(STATUS_INVALID_HANDLE)?;
    let ObjectKind::Token(idx) = hdr.kind else {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    };
    let tok = tokens.get(idx).ok_or(STATUS_INVALID_HANDLE)?;
    if tok.primary {
        Ok(SECURITY_IMPERSONATION)
    } else {
        Ok(tok.impersonation_level.clamp(0, SECURITY_IMPERSONATION))
    }
}

fn duplicate_impersonation_token(
    src_tok_obj: ObjectId,
    impersonation_level: i32,
    store: &mut ObjectStore,
    tokens: &mut TokenStore,
) -> Result<ObjectId, u32> {
    let mut tmp = HandleTable::new();
    let src_h = tmp.alloc(src_tok_obj, TOKEN_DUPLICATE, 0)?;
    store.grab_for_handle(src_tok_obj);

    let dup_req = DuplicateTokenRequest {
        handle: src_h,
        access: 0,
        primary: 0,
        impersonation_level,
        ..Default::default()
    };
    let mut raw_req = RawRequest::zeroed();
    let req_bytes = unsafe {
        std::slice::from_raw_parts(
            (&dup_req as *const DuplicateTokenRequest).cast::<u8>(),
            std::mem::size_of::<DuplicateTokenRequest>(),
        )
    };
    raw_req.fixed[..req_bytes.len()].copy_from_slice(req_bytes);

    let reply = tokens.handle_duplicate_token(store, &mut tmp, &raw_req);

    if let Ok(closed_src) = tmp.close(src_h) {
        let _ = store.release_from_handle(closed_src);
    }

    let err = reply.error();
    if err != 0 {
        return Err(err);
    }

    let mut dup_reply = DuplicateTokenReply::default();
    unsafe {
        std::ptr::copy_nonoverlapping(
            reply.fixed.as_ptr(),
            (&mut dup_reply as *mut DuplicateTokenReply).cast::<u8>(),
            std::mem::size_of::<DuplicateTokenReply>(),
        );
    }
    let new_obj = tmp.close(dup_reply.new_handle)?;
    // Transfer ownership from the temporary handle to a plain object ref.
    store.grab(new_obj);
    let _ = store.release_from_handle(new_obj);
    Ok(new_obj)
}

fn alloc_file_handle(
    procs: &mut ProcessTable,
    store: &mut ObjectStore,
    pid: u32,
    obj: ObjectId,
    access: u32,
    attributes: u32,
) -> Result<u32, u32> {
    let mapped = ObjectTypeId::File.map_access(access);
    let flags = if (attributes & OBJ_INHERIT) != 0 {
        HANDLE_FLAG_INHERIT
    } else {
        0
    };
    let handle = procs
        .get_mut(pid)
        .ok_or(STATUS_INVALID_HANDLE)?
        .handles
        .alloc(obj, mapped, flags)?;
    store.grab_for_handle(obj);
    Ok(handle)
}

impl NamedPipeEngine {
    pub fn new() -> Self {
        Self {
            device_obj: None,
            pipes: Slab::default(),
            active_pipes: Vec::new(),
            ends: Slab::default(),
            dir_files: HashMap::new(),
            next_dir_id: 1,
        }
    }

    pub fn device_obj(&self) -> Option<ObjectId> {
        self.device_obj
    }

    pub fn is_pipe_dir(&self, obj: ObjectId) -> bool {
        self.dir_files.contains_key(&obj)
    }

    pub fn fd_id_for_obj(&self, store: &ObjectStore, obj: ObjectId) -> Option<FdId> {
        let hdr = store.get(obj)?;
        match hdr.kind {
            ObjectKind::PipeServer(id) | ObjectKind::PipeEnd(id) => {
                self.ends.get(id).map(|e| e.fd_id)
            }
            ObjectKind::Dir(fd_id) if self.dir_files.contains_key(&obj) => Some(fd_id),
            _ => None,
        }
    }

    /// Creates `\Device\NamedPipe` as a permanent device object in the NT namespace.
    pub fn init_device(
        &mut self,
        store: &mut ObjectStore,
        ns: &Namespace,
    ) -> Result<ObjectId, u32> {
        if let Some(dev) = self.device_obj {
            return Ok(dev);
        }
        let device_dir = ns
            .resolve_path(store, None, &ascii_to_utf16(r"\Device"), true, false)?
            .object;
        let dev_obj = store.insert(
            ObjectKind::NamedPipeDevice,
            ObjectTypeId::Device,
            true,
            Vec::new(),
        );
        if let Err(e) = ns.insert_named(store, device_dir, ascii_to_utf16("NamedPipe"), dev_obj, true)
        {
            store.make_temporary(dev_obj);
            let _ = store.release(dev_obj);
            return Err(e);
        }
        self.device_obj = Some(dev_obj);
        Ok(dev_obj)
    }

    /// Opens a directory file handle object for `\Device\NamedPipe\` (used for
    /// `query_directory_file` and `FSCTL_PIPE_WAIT`).
    pub fn open_root_dir(
        &mut self,
        options: u32,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
    ) -> ObjectId {
        let dir_id = self.next_dir_id;
        self.next_dir_id = self.next_dir_id.wrapping_add(1).max(1);
        let fd_id = fds.alloc_pseudo_fd(FdOwner::DeviceFile(dir_id), options, sync);
        fds.set_fd_type(fd_id, FD_TYPE_DEVICE);
        fds.allow_caching(fd_id);
        let obj = store.insert(ObjectKind::Dir(fd_id), ObjectTypeId::File, false, Vec::new());
        self.dir_files.insert(
            obj,
            PipeDirState {
                fd_id,
                enum_client_pid: None,
                enum_index: 0,
            },
        );
        obj
    }

    fn find_pipe_by_name(&self, name: &[u16]) -> Option<PipeId> {
        self.active_pipes.iter().copied().find(|&pid| {
            self.pipes
                .get(pid)
                .is_some_and(|p| cmp_utf16_ci(&p.name, name) == Ordering::Equal)
        })
    }

    fn classify_target(&self, store: &ObjectStore, obj: ObjectId) -> Result<PipeTarget, u32> {
        let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
        match hdr.kind {
            ObjectKind::PipeServer(id) => Ok(PipeTarget::Server(id)),
            ObjectKind::PipeEnd(id) => Ok(PipeTarget::Client(id)),
            ObjectKind::NamedPipeDevice => Ok(PipeTarget::Device),
            ObjectKind::Dir(_) if self.dir_files.contains_key(&obj) => Ok(PipeTarget::Dir),
            _ => Err(STATUS_OBJECT_TYPE_MISMATCH),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn release_pipe_ref(
        &mut self,
        pipe_id: PipeId,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let Some(pipe) = self.pipes.get_mut(pipe_id) else {
            return Vec::new();
        };
        pipe.ref_count = pipe.ref_count.saturating_sub(1);
        if pipe.ref_count > 0 {
            return Vec::new();
        }
        let waiters = std::mem::take(&mut pipe.waiters);
        self.active_pipes.retain(|&id| id != pipe_id);
        let _ = self.pipes.remove(pipe_id);
        let mut wakeups = Vec::new();
        for wid in waiters {
            wakeups.extend(async_io.terminate_async(
                wid,
                STATUS_PIPE_DISCONNECTED,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
            Self::release_async_after_terminate(wid, async_io, store, sync, select, completions);
        }
        wakeups
    }

    fn grab_async_ref(aid: AsyncId, async_io: &AsyncEngine, store: &mut ObjectStore) {
        if let Some(op) = async_io.get(aid) {
            store.grab(op.obj);
        }
    }

    fn release_async_after_terminate(
        aid: AsyncId,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) {
        if let Some(obj) = async_io.get(aid).map(|op| op.obj)
            && !async_io.handoff_result_ref(aid)
        {
            async_io.release_async_obj_ref(obj, store, sync, select, completions);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn wake_pipe_waiters(
        &mut self,
        pipe_id: PipeId,
        status: u32,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let waiters: Vec<AsyncId> = self
            .pipes
            .get_mut(pipe_id)
            .map(|p| std::mem::take(&mut p.waiters))
            .unwrap_or_default();
        Self::terminate_async_queue(
            waiters,
            status,
            async_io,
            store,
            sync,
            select,
            completions,
            procs,
            threads,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn terminate_async_queue(
        queue: Vec<AsyncId>,
        status: u32,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        for aid in queue {
            if async_io
                .get(aid)
                .is_some_and(|op| !op.terminated && !op.canceled)
            {
                wakeups.extend(async_io.terminate_async(
                    aid,
                    status,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
            }
            Self::release_async_after_terminate(aid, async_io, store, sync, select, completions);
        }
        wakeups
    }

    pub fn prune_waiters(
        &mut self,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) {
        let mut dropped = Vec::new();
        for &pipe_id in &self.active_pipes {
            if let Some(pipe) = self.pipes.get_mut(pipe_id) {
                pipe.waiters.retain(|&wid| {
                    let keep = async_io
                        .get(wid)
                        .is_some_and(|op| !op.terminated && !op.canceled);
                    if !keep {
                        dropped.push(wid);
                    }
                    keep
                });
            }
        }
        for wid in dropped {
            Self::release_async_after_terminate(wid, async_io, store, sync, select, completions);
        }
    }

    fn prune_pipe_waiters(
        &mut self,
        pipe_id: PipeId,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) {
        let mut dropped = Vec::new();
        if let Some(pipe) = self.pipes.get_mut(pipe_id) {
            pipe.waiters.retain(|&wid| {
                let keep = async_io
                    .get(wid)
                    .is_some_and(|op| !op.terminated && !op.canceled);
                if !keep {
                    dropped.push(wid);
                }
                keep
            });
        }
        for wid in dropped {
            Self::release_async_after_terminate(wid, async_io, store, sync, select, completions);
        }
    }

    fn avail_bytes(&self, end_id: PipeEndId, fds: &FdCore) -> usize {
        let Some(end) = self.ends.get(end_id) else {
            return 0;
        };
        let partial = end
            .partial_msg
            .as_ref()
            .map_or(0, |(buf, pos)| buf.len().saturating_sub(*pos));
        let Some(raw_fd) = fds.get_unix_fd(end.fd_id) else {
            return partial;
        };
        let sock_bytes = if end.message_mode {
            match sock_probe_seqpacket(raw_fd, end.pending_zero_msgs) {
                SockProbe::Packet(n) => n,
                _ => 0,
            }
        } else {
            sock_fionread(raw_fd).unwrap_or(0)
        };
        partial.saturating_add(sock_bytes)
    }

    fn has_readable_data(&self, end_id: PipeEndId, fds: &FdCore) -> bool {
        let Some(end) = self.ends.get(end_id) else {
            return false;
        };
        if end.partial_msg.is_some() {
            return true;
        }
        let Some(raw_fd) = fds.get_unix_fd(end.fd_id) else {
            return false;
        };
        if end.message_mode {
            matches!(
                sock_probe_seqpacket(raw_fd, end.pending_zero_msgs),
                SockProbe::Packet(_)
            )
        } else {
            sock_fionread(raw_fd).is_ok_and(|n| n > 0)
        }
    }

    fn try_read_now(&mut self, end_id: PipeEndId, max_len: usize, fds: &FdCore) -> ReadNow {
        let Some(end) = self.ends.get_mut(end_id) else {
            return ReadNow::Broken;
        };
        let msg_read_mode = (end.flags & NAMED_PIPE_MESSAGE_STREAM_READ) != 0;
        let message_mode = end.message_mode;
        let raw_fd = fds.get_unix_fd(end.fd_id);

        if msg_read_mode {
            if let Some((buf, pos)) = end.partial_msg.take() {
                let rem = buf.len().saturating_sub(pos);
                let take = max_len.min(rem);
                let out = buf[pos..pos + take].to_vec();
                if take < rem {
                    end.partial_msg = Some((buf, pos + take));
                    return ReadNow::Data {
                        status: STATUS_BUFFER_OVERFLOW,
                        bytes: out,
                    };
                }
                return ReadNow::Data {
                    status: STATUS_SUCCESS,
                    bytes: out,
                };
            }

            let Some(raw_fd) = raw_fd else {
                return ReadNow::Broken;
            };

            let head_len = match sock_probe_seqpacket(raw_fd, end.pending_zero_msgs) {
                SockProbe::Packet(n) => n,
                SockProbe::Empty => return ReadNow::WouldBlock,
                SockProbe::Eof | SockProbe::Error => return ReadNow::Broken,
            };

            if max_len >= head_len {
                let mut buf = vec![0u8; head_len];
                match sock_recv_nonblock(raw_fd, &mut buf, 0) {
                    Ok(n) => {
                        if head_len == 0 {
                            end.pending_zero_msgs = end.pending_zero_msgs.saturating_sub(1);
                            return ReadNow::Data {
                                status: STATUS_SUCCESS,
                                bytes: Vec::new(),
                            };
                        }
                        if n == 0 {
                            return ReadNow::Broken;
                        }
                        buf.truncate(n);
                        return ReadNow::Data {
                            status: STATUS_SUCCESS,
                            bytes: buf,
                        };
                    }
                    Err(libc::EAGAIN) => return ReadNow::WouldBlock,
                    Err(_) => return ReadNow::Broken,
                }
            }

            let mut full = vec![0u8; head_len];
            match sock_recv_nonblock(raw_fd, &mut full, 0) {
                Ok(n) => {
                    if n == 0 {
                        return ReadNow::Broken;
                    }
                    full.truncate(n);
                    let take = max_len.min(full.len());
                    let out = full[..take].to_vec();
                    let status = if take < full.len() {
                        end.partial_msg = Some((full, take));
                        STATUS_BUFFER_OVERFLOW
                    } else {
                        STATUS_SUCCESS
                    };
                    ReadNow::Data { status, bytes: out }
                }
                Err(libc::EAGAIN) => ReadNow::WouldBlock,
                Err(_) => ReadNow::Broken,
            }
        } else {
            let mut out = Vec::with_capacity(max_len.min(4096));
            if let Some((buf, pos)) = end.partial_msg.take() {
                let rem = buf.len().saturating_sub(pos);
                let take = max_len.min(rem);
                out.extend_from_slice(&buf[pos..pos + take]);
                if take < rem {
                    end.partial_msg = Some((buf, pos + take));
                    return ReadNow::Data {
                        status: STATUS_SUCCESS,
                        bytes: out,
                    };
                }
            }

            let Some(raw_fd) = raw_fd else {
                return if !out.is_empty() {
                    ReadNow::Data {
                        status: STATUS_SUCCESS,
                        bytes: out,
                    }
                } else {
                    ReadNow::Broken
                };
            };

            if message_mode {
                while out.len() < max_len {
                    let space = max_len - out.len();
                    let head_len = match sock_probe_seqpacket(raw_fd, end.pending_zero_msgs) {
                        SockProbe::Packet(n) => n,
                        SockProbe::Empty => break,
                        SockProbe::Eof | SockProbe::Error => {
                            return if !out.is_empty() {
                                ReadNow::Data {
                                    status: STATUS_SUCCESS,
                                    bytes: out,
                                }
                            } else {
                                ReadNow::Broken
                            };
                        }
                    };
                    if head_len == 0 {
                        if !out.is_empty() {
                            break;
                        }
                        let _ = sock_recv_nonblock(raw_fd, &mut [], 0);
                        end.pending_zero_msgs = end.pending_zero_msgs.saturating_sub(1);
                        return ReadNow::Data {
                            status: STATUS_SUCCESS,
                            bytes: Vec::new(),
                        };
                    }
                    let mut full = vec![0u8; head_len];
                    match sock_recv_nonblock(raw_fd, &mut full, 0) {
                        Ok(0) => {
                            return if !out.is_empty() {
                                ReadNow::Data {
                                    status: STATUS_SUCCESS,
                                    bytes: out,
                                }
                            } else {
                                ReadNow::Broken
                            };
                        }
                        Ok(n) => {
                            full.truncate(n);
                            let take = space.min(full.len());
                            out.extend_from_slice(&full[..take]);
                            if take < full.len() {
                                end.partial_msg = Some((full, take));
                                break;
                            }
                        }
                        Err(libc::EAGAIN) => break,
                        Err(_) => {
                            return if !out.is_empty() {
                                ReadNow::Data {
                                    status: STATUS_SUCCESS,
                                    bytes: out,
                                }
                            } else {
                                ReadNow::Broken
                            };
                        }
                    }
                }
                if !out.is_empty() {
                    ReadNow::Data {
                        status: STATUS_SUCCESS,
                        bytes: out,
                    }
                } else {
                    ReadNow::WouldBlock
                }
            } else {
                let space = max_len.saturating_sub(out.len());
                if space == 0 {
                    return ReadNow::Data {
                        status: STATUS_SUCCESS,
                        bytes: out,
                    };
                }
                let mut tmp = vec![0u8; space];
                match sock_recv_nonblock(raw_fd, &mut tmp, 0) {
                    Ok(0) => {
                        if !out.is_empty() {
                            ReadNow::Data {
                                status: STATUS_SUCCESS,
                                bytes: out,
                            }
                        } else {
                            ReadNow::Broken
                        }
                    }
                    Ok(n) => {
                        out.extend_from_slice(&tmp[..n]);
                        ReadNow::Data {
                            status: STATUS_SUCCESS,
                            bytes: out,
                        }
                    }
                    Err(libc::EAGAIN) => {
                        if !out.is_empty() {
                            ReadNow::Data {
                                status: STATUS_SUCCESS,
                                bytes: out,
                            }
                        } else {
                            ReadNow::WouldBlock
                        }
                    }
                    Err(_) => {
                        if !out.is_empty() {
                            ReadNow::Data {
                                status: STATUS_SUCCESS,
                                bytes: out,
                            }
                        } else {
                            ReadNow::Broken
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn maybe_wake_peer_flush(
        &mut self,
        end_id: PipeEndId,
        fds: &FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        if self.has_readable_data(end_id, fds) {
            return Vec::new();
        }
        let Some(peer_id) = self.ends.get(end_id).and_then(|e| e.connection) else {
            return Vec::new();
        };
        let waiters: Vec<AsyncId> = self
            .ends
            .get_mut(peer_id)
            .map(|p| p.wait_q.drain(..).collect())
            .unwrap_or_default();
        Self::terminate_async_queue(
            waiters,
            STATUS_SUCCESS,
            async_io,
            store,
            sync,
            select,
            completions,
            procs,
            threads,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn drain_read_queue(
        &mut self,
        end_id: PipeEndId,
        fds: &FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        while let Some((aid, max_len)) = self.ends.get_mut(end_id).and_then(|e| e.read_q.pop_front()) {
            if !async_io
                .get(aid)
                .is_some_and(|op| !op.terminated && !op.canceled)
            {
                Self::release_async_after_terminate(aid, async_io, store, sync, select, completions);
                continue;
            }
            match self.try_read_now(end_id, max_len, fds) {
                ReadNow::Data { status, bytes } => {
                    let result = bytes.len() as u32;
                    wakeups.extend(async_io.terminate_async(
                        aid,
                        status,
                        result,
                        Some(bytes),
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    ));
                    Self::release_async_after_terminate(
                        aid,
                        async_io,
                        store,
                        sync,
                        select,
                        completions,
                    );
                }
                ReadNow::WouldBlock => {
                    if let Some(end) = self.ends.get_mut(end_id) {
                        end.read_q.push_front((aid, max_len));
                    }
                    break;
                }
                ReadNow::Broken => {
                    wakeups.extend(async_io.terminate_async(
                        aid,
                        STATUS_PIPE_BROKEN,
                        0,
                        None,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    ));
                    Self::release_async_after_terminate(
                        aid,
                        async_io,
                        store,
                        sync,
                        select,
                        completions,
                    );
                }
            }
        }
        wakeups.extend(self.maybe_wake_peer_flush(
            end_id,
            fds,
            async_io,
            store,
            sync,
            select,
            completions,
            procs,
            threads,
        ));
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    fn drain_write_queue(
        &mut self,
        end_id: PipeEndId,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let mut touched_peer = None;
        while let Some(mut pw) = self.ends.get_mut(end_id).and_then(|e| e.write_q.pop_front()) {
            if let Some(aid) = pw.async_id
                && !async_io
                    .get(aid)
                    .is_some_and(|op| !op.terminated && !op.canceled)
            {
                Self::release_async_after_terminate(aid, async_io, store, sync, select, completions);
                continue;
            }
            let (fd_id, peer_id, message_mode, state) = match self.ends.get(end_id) {
                Some(e) => (e.fd_id, e.connection, e.message_mode, e.state),
                None => break,
            };
            if state != FILE_PIPE_CONNECTED_STATE {
                if let Some(aid) = pw.async_id {
                    let err = match state {
                        FILE_PIPE_DISCONNECTED_STATE => STATUS_PIPE_DISCONNECTED,
                        FILE_PIPE_LISTENING_STATE => STATUS_PIPE_LISTENING,
                        _ => STATUS_PIPE_CLOSING,
                    };
                    wakeups.extend(async_io.terminate_async(
                        aid,
                        err,
                        0,
                        None,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    ));
                    Self::release_async_after_terminate(
                        aid,
                        async_io,
                        store,
                        sync,
                        select,
                        completions,
                    );
                }
                continue;
            }
            let Some(raw_fd) = fds.get_unix_fd(fd_id) else {
                if let Some(aid) = pw.async_id {
                    wakeups.extend(async_io.terminate_async(
                        aid,
                        STATUS_PIPE_BROKEN,
                        0,
                        None,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    ));
                    Self::release_async_after_terminate(
                        aid,
                        async_io,
                        store,
                        sync,
                        select,
                        completions,
                    );
                }
                continue;
            };
            let slice = &pw.data[pw.offset..];
            match sock_send_nonblock(raw_fd, slice) {
                Ok(n) => {
                    if let Some(pid) = peer_id {
                        if message_mode
                            && n == 0
                            && let Some(peer) = self.ends.get_mut(pid)
                        {
                            peer.pending_zero_msgs += 1;
                        }
                        touched_peer = Some(pid);
                    }
                    pw.offset += n;
                    if pw.offset >= pw.data.len() || message_mode {
                        if let Some(aid) = pw.async_id {
                            wakeups.extend(async_io.terminate_async(
                                aid,
                                STATUS_SUCCESS,
                                pw.offset as u32,
                                None,
                                store,
                                sync,
                                select,
                                completions,
                                procs,
                                threads,
                            ));
                            Self::release_async_after_terminate(
                                aid,
                                async_io,
                                store,
                                sync,
                                select,
                                completions,
                            );
                        }
                    } else {
                        if let Some(e) = self.ends.get_mut(end_id) {
                            e.write_q.push_front(pw);
                        }
                        break;
                    }
                }
                Err(libc::EAGAIN) => {
                    if let Some(e) = self.ends.get_mut(end_id) {
                        e.write_q.push_front(pw);
                    }
                    break;
                }
                Err(err) => {
                    if let Some(aid) = pw.async_id {
                        wakeups.extend(async_io.terminate_async(
                            aid,
                            write_sock_err_to_ntstatus(err),
                            0,
                            None,
                            store,
                            sync,
                            select,
                            completions,
                            procs,
                            threads,
                        ));
                        Self::release_async_after_terminate(
                            aid,
                            async_io,
                            store,
                            sync,
                            select,
                            completions,
                        );
                    }
                }
            }
        }
        if let Some(end) = self.ends.get(end_id)
            && end.write_q.is_empty()
            && fds.get_unix_fd(end.fd_id).is_some()
        {
            fds.set_poll_events(end.fd_id, libc::POLLIN as i32);
        }
        if let Some(pid) = touched_peer {
            wakeups.extend(self.drain_read_queue(
                pid,
                fds,
                async_io,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
        }
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    fn disconnect_end(
        &mut self,
        end_id: PipeEndId,
        status: u32,
        drop_buffers: bool,
        clear_pipe: bool,
        replace_with_pseudo_fd: bool,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        tokens: &mut TokenStore,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let (is_server, options, old_fd_id, old_token, old_pipe, read_q, write_q, wait_q) = {
            let Some(end) = self.ends.get_mut(end_id) else {
                return Vec::new();
            };
            end.connection = None;
            end.state = if status == STATUS_PIPE_DISCONNECTED {
                FILE_PIPE_DISCONNECTED_STATE
            } else {
                FILE_PIPE_CLOSING_STATE
            };
            if drop_buffers {
                end.partial_msg = None;
                end.pending_zero_msgs = 0;
            }
            let tok = end.client_token.take();
            let old_pipe = if clear_pipe { end.pipe_id.take() } else { None };
            let rq: Vec<AsyncId> = end.read_q.drain(..).map(|(a, _)| a).collect();
            let wq: Vec<AsyncId> = end.write_q.drain(..).filter_map(|p| p.async_id).collect();
            let waitq: Vec<AsyncId> = end.wait_q.drain(..).collect();
            (
                end.is_server,
                end.options,
                end.fd_id,
                tok,
                old_pipe,
                rq,
                wq,
                waitq,
            )
        };

        if let Some(tok) = old_token {
            release_token_obj(tok, store, tokens);
        }
        if let Some(pid) = old_pipe {
            wakeups.extend(self.release_pipe_ref(
                pid,
                async_io,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
        }

        if let Some(raw_fd) = fds.get_unix_fd(old_fd_id) {
            unsafe {
                let _ = libc::shutdown(raw_fd, libc::SHUT_WR);
            }
        }

        if replace_with_pseudo_fd {
            let owner = if is_server {
                FdOwner::PipeServer(end_id)
            } else {
                FdOwner::PipeEnd(end_id)
            };
            let new_fd_id = fds.alloc_pseudo_fd(owner, options, sync);
            fds.set_fd_type(new_fd_id, FD_TYPE_DEVICE);
            fds.allow_caching(new_fd_id);
            fds.copy_completion(old_fd_id, new_fd_id, store);
            if status == STATUS_PIPE_DISCONNECTED {
                fds.set_fd_signaled(new_fd_id, false, sync);
            }
            if let Some(end) = self.ends.get_mut(end_id) {
                end.fd_id = new_fd_id;
            }
            wakeups.extend(fds.close_fd(old_fd_id, None, store, sync, select, completions));
        } else if status == STATUS_PIPE_DISCONNECTED {
            fds.set_fd_signaled(old_fd_id, false, sync);
        } else {
            fds.set_fd_signaled(old_fd_id, true, sync);
        }

        wakeups.extend(Self::terminate_async_queue(
            read_q,
            status,
            async_io,
            store,
            sync,
            select,
            completions,
            procs,
            threads,
        ));
        wakeups.extend(Self::terminate_async_queue(
            write_q,
            status,
            async_io,
            store,
            sync,
            select,
            completions,
            procs,
            threads,
        ));
        wakeups.extend(Self::terminate_async_queue(
            wait_q,
            status,
            async_io,
            store,
            sync,
            select,
            completions,
            procs,
            threads,
        ));
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_named_pipe(
        &mut self,
        cur_tid: u32,
        access: u32,
        options: u32,
        sharing: u32,
        disposition: i32,
        max_instances: u32,
        out_size: u32,
        in_size: u32,
        timeout: i64,
        flags: u32,
        obj_attr_data: &[u8],
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<(u32, bool, Vec<WaitWakeup>), u32> {
        if sharing == 0
            || (sharing & !(FILE_SHARE_READ | FILE_SHARE_WRITE)) != 0
            || ((flags & NAMED_PIPE_MESSAGE_STREAM_WRITE) == 0
                && (flags & NAMED_PIPE_MESSAGE_STREAM_READ) != 0)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if access == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        if !matches!(disposition, FILE_OPEN | FILE_CREATE | FILE_OPEN_IF) {
            return Err(STATUS_INVALID_PARAMETER);
        }

        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let (attr, sd, name_bytes, _) =
            parse_object_attributes(obj_attr_data).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let raw_name = decode_utf16_bytes(name_bytes);
        let case_insensitive = (attr.attributes & OBJ_CASE_INSENSITIVE) != 0;

        let leaf_name = if attr.rootdir != 0 {
            let root_obj = {
                let (obj, _) = resolve_handle(procs, threads, cur_tid, attr.rootdir)?;
                obj
            };
            match self.classify_target(store, root_obj)? {
                PipeTarget::Device | PipeTarget::Dir => {}
                _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
            }
            if raw_name.is_empty() {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            raw_name
        } else {
            if raw_name.is_empty() {
                return Err(STATUS_OBJECT_PATH_SYNTAX_BAD);
            }
            let resolved = ns.resolve_path(store, None, &raw_name, case_insensitive, false)?;
            if !matches!(
                store.get(resolved.object).map(|h| &h.kind),
                Some(ObjectKind::NamedPipeDevice)
            ) {
                return Err(STATUS_OBJECT_TYPE_MISMATCH);
            }
            if resolved.remaining.is_empty() {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            resolved.remaining
        };

        let existing_id = self.find_pipe_by_name(&leaf_name);
        let (pipe_id, created, message_mode) = match existing_id {
            Some(pid) => {
                if let Some(p) = self.pipes.get(pid) {
                    if p.max_instances <= p.instances {
                        return Err(STATUS_INSTANCE_NOT_AVAILABLE);
                    }
                    if p.sharing != sharing || disposition == FILE_CREATE {
                        return Err(STATUS_ACCESS_DENIED);
                    }
                    (pid, false, p.message_mode)
                } else {
                    return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                }
            }
            None => {
                if disposition == FILE_OPEN {
                    return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                }
                let msg_mode = (flags & NAMED_PIPE_MESSAGE_STREAM_WRITE) != 0;
                let pid = self.pipes.insert(NamedPipe {
                    name: leaf_name,
                    message_mode: msg_mode,
                    sharing,
                    max_instances,
                    out_size,
                    in_size,
                    instances: 0,
                    ref_count: 0,
                    timeout,
                    sd: sd.to_vec(),
                    listeners: VecDeque::new(),
                    waiters: Vec::new(),
                });
                self.active_pipes.push(pid);
                (pid, true, msg_mode)
            }
        };

        let pipe_sd = self
            .pipes
            .get(pipe_id)
            .map(|p| p.sd.clone())
            .unwrap_or_default();

        let fd_id = fds.alloc_pseudo_fd(FdOwner::PipeServer(0), options, sync);
        fds.set_fd_type(fd_id, FD_TYPE_DEVICE);
        fds.allow_caching(fd_id);
        fds.set_fd_signaled(fd_id, true, sync);

        let end_id = self.ends.insert(PipeEnd {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            fd_id,
            is_server: true,
            flags,
            state: FILE_PIPE_LISTENING_STATE,
            pipe_id: Some(pipe_id),
            message_mode,
            connection: None,
            client_pid: 0,
            server_pid: cur_pid,
            client_token: None,
            options,
            partial_msg: None,
            pending_zero_msgs: 0,
            read_q: VecDeque::new(),
            write_q: VecDeque::new(),
            listen_q: VecDeque::new(),
            wait_q: VecDeque::new(),
        });
        fds.set_owner(fd_id, FdOwner::PipeServer(end_id));

        let srv_obj = store.insert(
            ObjectKind::PipeServer(end_id),
            ObjectTypeId::File,
            false,
            pipe_sd,
        );
        if let Some(end) = self.ends.get_mut(end_id) {
            end.obj = srv_obj;
        }
        if let Some(pipe) = self.pipes.get_mut(pipe_id) {
            pipe.listeners.push_back(end_id);
            pipe.instances += 1;
            pipe.ref_count += 1;
        }

        let handle = match alloc_file_handle(
            procs,
            store,
            cur_pid,
            srv_obj,
            access,
            attr.attributes,
        ) {
            Ok(h) => h,
            Err(e) => {
                if let Some(pipe) = self.pipes.get_mut(pipe_id) {
                    pipe.listeners.retain(|&id| id != end_id);
                    pipe.instances = pipe.instances.saturating_sub(1);
                    if pipe.instances == 0 {
                        self.active_pipes.retain(|&id| id != pipe_id);
                    }
                }
                let _ = self.release_pipe_ref(
                    pipe_id,
                    async_io,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                );
                let _ = self.ends.remove(end_id);
                let _ = fds.close_fd(fd_id, None, store, sync, select, completions);
                let _ = store.release(srv_obj);
                return Err(e);
            }
        };
        let _ = store.release(srv_obj);

        let wakeups = self.wake_pipe_waiters(
            pipe_id,
            STATUS_SUCCESS,
            async_io,
            store,
            sync,
            select,
            completions,
            procs,
            threads,
        );
        Ok((handle, created, wakeups))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_create_named_pipe(
        &mut self,
        cur_tid: u32,
        access: u32,
        options: u32,
        sharing: u32,
        disposition: i32,
        max_instances: u32,
        out_size: u32,
        in_size: u32,
        timeout: i64,
        flags: u32,
        obj_attr_data: &[u8],
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<u32, u32> {
        let (handle, _created, _wakeups) = self.create_named_pipe(
            cur_tid,
            access,
            options,
            sharing,
            disposition,
            max_instances,
            out_size,
            in_size,
            timeout,
            flags,
            obj_attr_data,
            store,
            ns,
            fds,
            async_io,
            sync,
            select,
            completions,
            procs,
            threads,
        )?;
        Ok(handle)
    }

    pub fn handle_set_named_pipe_info(
        &mut self,
        cur_tid: u32,
        handle: u32,
        flags: u32,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<(), u32> {
        let (obj, access) = resolve_handle(procs, threads, cur_tid, handle)?;
        let end_id = match self.classify_target(store, obj)? {
            PipeTarget::Server(id) => {
                if (access & FILE_WRITE_ATTRIBUTES) == 0 {
                    return Err(STATUS_ACCESS_DENIED);
                }
                id
            }
            PipeTarget::Client(id) => id,
            _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
        };
        let end = self.ends.get_mut(end_id).ok_or(STATUS_INVALID_HANDLE)?;
        if end.pipe_id.is_none() {
            return Err(STATUS_PIPE_DISCONNECTED);
        }
        if (flags & !(NAMED_PIPE_MESSAGE_STREAM_READ | NAMED_PIPE_NONBLOCKING_MODE)) != 0
            || ((flags & NAMED_PIPE_MESSAGE_STREAM_READ) != 0 && !end.message_mode)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        end.flags = flags;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn query_directory_file(
        &mut self,
        cur_tid: u32,
        handle: u32,
        restart_scan: bool,
        max_out: usize,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<(u32, Vec<u8>), u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let (obj, access) = resolve_handle(procs, threads, cur_tid, handle)?;
        if (access & DIRECTORY_QUERY) == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        if !matches!(store.get(obj).map(|h| &h.kind), Some(ObjectKind::Dir(_))) {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        let dir = self
            .dir_files
            .get_mut(&obj)
            .ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
        match dir.enum_client_pid {
            None => {
                dir.enum_client_pid = Some(cur_pid);
                dir.enum_index = 0;
            }
            Some(pid) if pid != cur_pid => return Err(STATUS_SHARING_VIOLATION),
            Some(_) => {}
        }
        if restart_scan {
            dir.enum_index = 0;
        }
        let Some(&pipe_id) = self.active_pipes.get(dir.enum_index) else {
            return Err(STATUS_NO_MORE_FILES);
        };
        let pipe = self.pipes.get(pipe_id).ok_or(STATUS_NO_MORE_FILES)?;
        let name_bytes = encode_utf16_bytes(&pipe.name);
        let name_len = name_bytes.len();
        let entry_size = (DIR_ENTRY_HEADER_SIZE + name_len + 3) & !3;
        if entry_size > max_out {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        let mut buf = vec![0u8; entry_size];
        buf[..4].copy_from_slice(&(name_len as u32).to_le_bytes());
        buf[4..4 + name_len].copy_from_slice(&name_bytes);
        dir.enum_index += 1;
        Ok((name_len as u32, buf))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_query_directory_file(
        &mut self,
        cur_tid: u32,
        handle: u32,
        restart_scan: bool,
        max_out: usize,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<Vec<u8>, u32> {
        let (_total_len, buf) = self.query_directory_file(
            cur_tid,
            handle,
            restart_scan,
            max_out,
            store,
            procs,
            threads,
        )?;
        Ok(buf)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_pipe_client(
        &mut self,
        pipe_name: &[u16],
        access: u32,
        _sharing: u32,
        options: u32,
        cur_tid: u32,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<(ObjectId, Vec<WaitWakeup>), u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let leaf = strip_pipe_prefix(pipe_name);
        let pipe_id = self
            .find_pipe_by_name(leaf)
            .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;

        let (message_mode, pipe_sd, server_id) = {
            let pipe = self
                .pipes
                .get_mut(pipe_id)
                .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
            if pipe.listeners.is_empty() {
                return Err(STATUS_PIPE_NOT_AVAILABLE);
            }
            if ((access & GENERIC_READ) != 0 && (pipe.sharing & FILE_SHARE_READ) == 0)
                || ((access & GENERIC_WRITE) != 0 && (pipe.sharing & FILE_SHARE_WRITE) == 0)
            {
                return Err(STATUS_ACCESS_DENIED);
            }
            let srv_id = pipe.listeners.pop_front().unwrap();
            (pipe.message_mode, pipe.sd.clone(), srv_id)
        };

        let (srv_sock, cli_sock) = match create_socketpair(message_mode) {
            Ok(pair) => pair,
            Err(e) => {
                if let Some(pipe) = self.pipes.get_mut(pipe_id) {
                    pipe.listeners.push_front(server_id);
                }
                return Err(e);
            }
        };

        let (old_srv_fd, srv_options, srv_pid) = match self.ends.get(server_id) {
            Some(s) => (s.fd_id, s.options, s.server_pid),
            None => return Err(STATUS_INVALID_HANDLE),
        };
        let new_srv_fd =
            fds.create_anonymous_fd(srv_sock, FdOwner::PipeServer(server_id), srv_options, false, sync);
        fds.set_fd_type(new_srv_fd, FD_TYPE_DEVICE);
        fds.copy_completion(old_srv_fd, new_srv_fd, store);
        fds.set_fd_signaled(new_srv_fd, true, sync);
        fds.set_poll_events(new_srv_fd, libc::POLLIN as i32);

        let cli_fd = fds.create_anonymous_fd(cli_sock, FdOwner::PipeEnd(0), options, false, sync);
        fds.set_fd_type(cli_fd, FD_TYPE_DEVICE);
        fds.set_fd_signaled(cli_fd, true, sync);
        fds.set_poll_events(cli_fd, libc::POLLIN as i32);

        let client_id = self.ends.insert(PipeEnd {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            fd_id: cli_fd,
            is_server: false,
            flags: 0,
            state: FILE_PIPE_CONNECTED_STATE,
            pipe_id: Some(pipe_id),
            message_mode,
            connection: Some(server_id),
            client_pid: cur_pid,
            server_pid: srv_pid,
            client_token: None,
            options,
            partial_msg: None,
            pending_zero_msgs: 0,
            read_q: VecDeque::new(),
            write_q: VecDeque::new(),
            listen_q: VecDeque::new(),
            wait_q: VecDeque::new(),
        });
        fds.set_owner(cli_fd, FdOwner::PipeEnd(client_id));

        let client_obj = store.insert(
            ObjectKind::PipeEnd(client_id),
            ObjectTypeId::File,
            false,
            pipe_sd,
        );
        if let Some(cli) = self.ends.get_mut(client_id) {
            cli.obj = client_obj;
        }

        let client_tok = threads
            .get(cur_tid)
            .and_then(|t| t.token)
            .or_else(|| procs.get(cur_pid).and_then(|p| p.token));
        if let Some(tok) = client_tok {
            store.grab(tok);
        }

        let listen_q: Vec<AsyncId> = if let Some(srv) = self.ends.get_mut(server_id) {
            srv.fd_id = new_srv_fd;
            srv.state = FILE_PIPE_CONNECTED_STATE;
            srv.connection = Some(client_id);
            srv.client_pid = cur_pid;
            srv.client_token = client_tok;
            srv.listen_q.drain(..).collect()
        } else {
            Vec::new()
        };

        if let Some(pipe) = self.pipes.get_mut(pipe_id) {
            pipe.ref_count += 1;
        }

        let mut wakeups = fds.close_fd(old_srv_fd, None, store, sync, select, completions);
        wakeups.extend(Self::terminate_async_queue(
            listen_q,
            STATUS_SUCCESS,
            async_io,
            store,
            sync,
            select,
            completions,
            procs,
            threads,
        ));
        Ok((client_obj, wakeups))
    }

    fn pipe_end_peek(&self, end_id: PipeEndId, max_out: usize, fds: &FdCore) -> Result<(u32, Vec<u8>), u32> {
        if max_out < PEEK_HEADER_SIZE {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        let max_data = max_out - PEEK_HEADER_SIZE;
        let end = self.ends.get(end_id).ok_or(STATUS_INVALID_HANDLE)?;
        match end.state {
            FILE_PIPE_CONNECTED_STATE => {}
            FILE_PIPE_CLOSING_STATE => {
                if !self.has_readable_data(end_id, fds) {
                    return Err(STATUS_PIPE_BROKEN);
                }
            }
            _ => {
                return Err(if end.pipe_id.is_some() {
                    STATUS_INVALID_PIPE_STATE
                } else {
                    STATUS_PIPE_DISCONNECTED
                });
            }
        }

        let partial_rem = end
            .partial_msg
            .as_ref()
            .map_or(0, |(buf, pos)| buf.len().saturating_sub(*pos));
        let (avail, num_messages, msg_len) = if end.message_mode {
            let sock_probe = fds
                .get_unix_fd(end.fd_id)
                .map_or(SockProbe::Empty, |raw| {
                    sock_probe_seqpacket(raw, end.pending_zero_msgs)
                });
            let (sock_len, has_sock_pkt) = match sock_probe {
                SockProbe::Packet(n) => (n, true),
                _ => (0, false),
            };
            let head_len = if partial_rem > 0 {
                partial_rem
            } else {
                sock_len
            };
            let msgs = usize::from(end.partial_msg.is_some()) + usize::from(has_sock_pkt);
            (partial_rem.saturating_add(sock_len), msgs, head_len)
        } else {
            let stream_bytes = fds
                .get_unix_fd(end.fd_id)
                .and_then(|raw| sock_fionread(raw).ok())
                .unwrap_or(0);
            (partial_rem.saturating_add(stream_bytes), 0, 0)
        };

        let mut copy_len = max_data.min(avail);
        if avail > 0 && end.message_mode {
            copy_len = copy_len.min(msg_len);
        }

        let mut data = Vec::with_capacity(copy_len);
        if let Some((buf, pos)) = end.partial_msg.as_ref() {
            let take = copy_len.min(buf.len().saturating_sub(*pos));
            data.extend_from_slice(&buf[*pos..*pos + take]);
        }
        if data.len() < copy_len
            && let Some(raw_fd) = fds.get_unix_fd(end.fd_id)
        {
            let need = copy_len - data.len();
            let mut peek_buf = vec![0u8; need];
            if let Ok(n) = sock_recv_nonblock(raw_fd, &mut peek_buf, libc::MSG_PEEK) {
                data.extend_from_slice(&peek_buf[..n.min(need)]);
            }
        }

        let mut out = Vec::with_capacity(PEEK_HEADER_SIZE + data.len());
        out.extend_from_slice(&end.state.to_le_bytes());
        out.extend_from_slice(&(avail as u32).to_le_bytes());
        out.extend_from_slice(&(num_messages as u32).to_le_bytes());
        out.extend_from_slice(&(msg_len as u32).to_le_bytes());
        out.extend_from_slice(&data);

        let status = if end.message_mode && msg_len > data.len() {
            STATUS_BUFFER_OVERFLOW
        } else {
            STATUS_SUCCESS
        };
        Ok((status, out))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_pipe_ioctl(
        &mut self,
        obj: ObjectId,
        code: u32,
        async_id: Option<AsyncId>,
        in_data: &[u8],
        max_out: usize,
        cur_tid: u32,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        tokens: &mut TokenStore,
    ) -> Result<(u32, Vec<u8>, Vec<WaitWakeup>), u32> {
        let target = self.classify_target(store, obj)?;
        match target {
            PipeTarget::Device => match code {
                FSCTL_PIPE_WAIT | FSCTL_PIPE_LISTEN | FSCTL_PIPE_IMPERSONATE => {
                    Err(STATUS_ILLEGAL_FUNCTION)
                }
                FSCTL_PIPE_DISCONNECT | FSCTL_PIPE_TRANSCEIVE => Err(STATUS_PIPE_DISCONNECTED),
                FSCTL_PIPE_QUERY_CLIENT_PROCESS => Err(STATUS_INVALID_PARAMETER),
                FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE => Err(STATUS_INVALID_DEVICE_REQUEST),
                _ => Err(STATUS_INVALID_DEVICE_REQUEST),
            },
            PipeTarget::Dir => match code {
                FSCTL_PIPE_WAIT => {
                    if in_data.len() < WAIT_FOR_MIN_SIZE {
                        return Err(STATUS_INVALID_PARAMETER);
                    }
                    let timeout = i64::from_ne_bytes([
                        in_data[0], in_data[1], in_data[2], in_data[3], in_data[4], in_data[5],
                        in_data[6], in_data[7],
                    ]);
                    let name_len = u32::from_ne_bytes([
                        in_data[8],
                        in_data[9],
                        in_data[10],
                        in_data[11],
                    ]) as usize;
                    let timeout_specified = in_data[12] != 0;
                    let aligned_len = name_len & !1;
                    if in_data.len() < WAIT_FOR_NAME_OFFSET.saturating_add(aligned_len) {
                        return Err(STATUS_INVALID_PARAMETER);
                    }
                    let name =
                        decode_utf16_bytes(&in_data[WAIT_FOR_NAME_OFFSET..WAIT_FOR_NAME_OFFSET + aligned_len]);
                    let pipe_id = self
                        .find_pipe_by_name(&name)
                        .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
                    self.prune_pipe_waiters(pipe_id, async_io, store, sync, select, completions);
                    let pipe = self
                        .pipes
                        .get_mut(pipe_id)
                        .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
                    if !pipe.listeners.is_empty() {
                        return Ok((STATUS_SUCCESS, Vec::new(), Vec::new()));
                    }
                    let Some(aid) = async_id else {
                        return Err(STATUS_PIPE_NOT_AVAILABLE);
                    };
                    Self::grab_async_ref(aid, async_io, store);
                    if let Some(pipe) = self.pipes.get_mut(pipe_id) {
                        pipe.waiters.push(aid);
                    }
                    let when = if timeout_specified {
                        timeout
                    } else {
                        self.pipes.get(pipe_id).map_or(0, |p| p.timeout)
                    };
                    async_io.set_async_timeout(aid, nt_timeout_to_deadline_ns(when), STATUS_IO_TIMEOUT);
                    Ok((STATUS_PENDING, Vec::new(), Vec::new()))
                }
                FSCTL_PIPE_LISTEN | FSCTL_PIPE_IMPERSONATE => Err(STATUS_ILLEGAL_FUNCTION),
                FSCTL_PIPE_DISCONNECT | FSCTL_PIPE_TRANSCEIVE => Err(STATUS_PIPE_DISCONNECTED),
                FSCTL_PIPE_QUERY_CLIENT_PROCESS => Err(STATUS_INVALID_PARAMETER),
                FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE => Err(STATUS_INVALID_DEVICE_REQUEST),
                _ => Err(STATUS_INVALID_DEVICE_REQUEST),
            },
            PipeTarget::Server(end_id) | PipeTarget::Client(end_id) => {
                let is_server = matches!(target, PipeTarget::Server(_));
                match code {
                    FSCTL_PIPE_LISTEN => {
                        if !is_server {
                            return Err(STATUS_ILLEGAL_FUNCTION);
                        }
                        let (state, flags, pipe_id) = match self.ends.get(end_id) {
                            Some(e) => (e.state, e.flags, e.pipe_id),
                            None => return Err(STATUS_INVALID_HANDLE),
                        };
                        match state {
                            FILE_PIPE_LISTENING_STATE => {}
                            FILE_PIPE_DISCONNECTED_STATE => {
                                if let Some(e) = self.ends.get_mut(end_id) {
                                    e.state = FILE_PIPE_LISTENING_STATE;
                                }
                                if let Some(pid) = pipe_id
                                    && let Some(p) = self.pipes.get_mut(pid)
                                {
                                    p.listeners.push_back(end_id);
                                }
                            }
                            FILE_PIPE_CONNECTED_STATE => return Err(STATUS_PIPE_CONNECTED),
                            FILE_PIPE_CLOSING_STATE => return Err(STATUS_PIPE_CLOSING),
                            _ => return Err(STATUS_INVALID_PIPE_STATE),
                        }
                        if (flags & NAMED_PIPE_NONBLOCKING_MODE) != 0 {
                            return Err(STATUS_PIPE_LISTENING);
                        }
                        let wakeups = if let Some(pid) = pipe_id {
                            self.wake_pipe_waiters(
                                pid,
                                STATUS_SUCCESS,
                                async_io,
                                store,
                                sync,
                                select,
                                completions,
                                procs,
                                threads,
                            )
                        } else {
                            Vec::new()
                        };
                        if let Some(aid) = async_id
                            && self.ends.get(end_id).is_some()
                        {
                            Self::grab_async_ref(aid, async_io, store);
                            if let Some(e) = self.ends.get_mut(end_id) {
                                e.listen_q.push_back(aid);
                            }
                            Ok((STATUS_PENDING, Vec::new(), wakeups))
                        } else {
                            Ok((STATUS_PIPE_LISTENING, Vec::new(), wakeups))
                        }
                    }
                    FSCTL_PIPE_DISCONNECT => {
                        if !is_server {
                            return Err(STATUS_INVALID_DEVICE_REQUEST);
                        }
                        let (state, peer_id) = match self.ends.get(end_id) {
                            Some(e) => (e.state, e.connection),
                            None => return Err(STATUS_INVALID_HANDLE),
                        };
                        match state {
                            FILE_PIPE_CONNECTED_STATE | FILE_PIPE_CLOSING_STATE => {}
                            FILE_PIPE_LISTENING_STATE => return Err(STATUS_PIPE_LISTENING),
                            FILE_PIPE_DISCONNECTED_STATE => return Err(STATUS_PIPE_DISCONNECTED),
                            _ => return Err(STATUS_INVALID_PIPE_STATE),
                        }
                        let mut wakeups = self.disconnect_end(
                            end_id,
                            STATUS_PIPE_DISCONNECTED,
                            true,
                            false,
                            true,
                            fds,
                            async_io,
                            store,
                            sync,
                            select,
                            completions,
                            procs,
                            threads,
                            tokens,
                        );
                        if let Some(pid) = peer_id {
                            // Brief specifies peer transitions to CLOSING and receives STATUS_PIPE_BROKEN.
                            wakeups.extend(self.disconnect_end(
                                pid,
                                STATUS_PIPE_BROKEN,
                                false,
                                true,
                                false,
                                fds,
                                async_io,
                                store,
                                sync,
                                select,
                                completions,
                                procs,
                                threads,
                                tokens,
                            ));
                        }
                        Ok((STATUS_SUCCESS, Vec::new(), wakeups))
                    }
                    FSCTL_PIPE_PEEK => {
                        let (status, out) = self.pipe_end_peek(end_id, max_out, fds)?;
                        Ok((status, out, Vec::new()))
                    }
                    FSCTL_PIPE_TRANSCEIVE => {
                        let (peer_id, pipe_id, flags, message_mode, fd_id, has_pending_writes) =
                            match self.ends.get(end_id) {
                                Some(e) => (
                                    e.connection,
                                    e.pipe_id,
                                    e.flags,
                                    e.message_mode,
                                    e.fd_id,
                                    !e.write_q.is_empty(),
                                ),
                                None => return Err(STATUS_INVALID_HANDLE),
                            };
                        let Some(peer_id) = peer_id else {
                            return Err(if pipe_id.is_some() {
                                STATUS_INVALID_PIPE_STATE
                            } else {
                                STATUS_PIPE_DISCONNECTED
                            });
                        };
                        if (flags & NAMED_PIPE_MESSAGE_STREAM_READ) == 0 {
                            return Err(STATUS_INVALID_READ_MODE);
                        }
                        if self.has_readable_data(end_id, fds) {
                            return Err(STATUS_PIPE_BUSY);
                        }
                        let raw_fd = fds.get_unix_fd(fd_id).ok_or(STATUS_PIPE_DISCONNECTED)?;
                        let mut wakeups = Vec::new();
                        if has_pending_writes {
                            let Some(aid) = async_id else {
                                return Err(STATUS_PIPE_BUSY);
                            };
                            Self::grab_async_ref(aid, async_io, store);
                            if let Some(e) = self.ends.get_mut(end_id) {
                                e.write_q.push_back(PendingWrite {
                                    async_id: None,
                                    data: in_data.to_vec(),
                                    offset: 0,
                                });
                                e.read_q.push_back((aid, max_out));
                            }
                            fds.set_poll_events(fd_id, (libc::POLLIN | libc::POLLOUT) as i32);
                            return Ok((STATUS_PENDING, Vec::new(), wakeups));
                        }
                        match sock_send_nonblock(raw_fd, in_data) {
                            Ok(n) => {
                                if message_mode
                                    && n == 0
                                    && let Some(peer) = self.ends.get_mut(peer_id)
                                {
                                    peer.pending_zero_msgs += 1;
                                }
                                wakeups.extend(self.drain_read_queue(
                                    peer_id,
                                    fds,
                                    async_io,
                                    store,
                                    sync,
                                    select,
                                    completions,
                                    procs,
                                    threads,
                                ));
                            }
                            Err(libc::EAGAIN) => {
                                let Some(aid) = async_id else {
                                    return Err(STATUS_PIPE_BUSY);
                                };
                                Self::grab_async_ref(aid, async_io, store);
                                if let Some(e) = self.ends.get_mut(end_id) {
                                    e.write_q.push_back(PendingWrite {
                                        async_id: None,
                                        data: in_data.to_vec(),
                                        offset: 0,
                                    });
                                    e.read_q.push_back((aid, max_out));
                                }
                                fds.set_poll_events(fd_id, (libc::POLLIN | libc::POLLOUT) as i32);
                                return Ok((STATUS_PENDING, Vec::new(), wakeups));
                            }
                            Err(err) => return Err(write_sock_err_to_ntstatus(err)),
                        }
                        match self.try_read_now(end_id, max_out, fds) {
                            ReadNow::Data { status, bytes } => {
                                wakeups.extend(self.maybe_wake_peer_flush(
                                    end_id,
                                    fds,
                                    async_io,
                                    store,
                                    sync,
                                    select,
                                    completions,
                                    procs,
                                    threads,
                                ));
                                Ok((status, bytes, wakeups))
                            }
                            ReadNow::WouldBlock => {
                                if let Some(aid) = async_id
                                    && self.ends.get(end_id).is_some()
                                {
                                    Self::grab_async_ref(aid, async_io, store);
                                    if let Some(e) = self.ends.get_mut(end_id) {
                                        e.read_q.push_back((aid, max_out));
                                    }
                                    Ok((STATUS_PENDING, Vec::new(), wakeups))
                                } else {
                                    Ok((STATUS_PIPE_EMPTY, Vec::new(), wakeups))
                                }
                            }
                            ReadNow::Broken => Ok((STATUS_PIPE_BROKEN, Vec::new(), wakeups)),
                        }
                    }
                    FSCTL_PIPE_IMPERSONATE => {
                        if !is_server {
                            return Err(STATUS_INVALID_DEVICE_REQUEST);
                        }
                        let (state, client_token) = match self.ends.get(end_id) {
                            Some(e) => (e.state, e.client_token),
                            None => return Err(STATUS_INVALID_HANDLE),
                        };
                        if state != FILE_PIPE_CONNECTED_STATE {
                            return Err(STATUS_INVALID_PIPE_STATE);
                        }
                        let cur_pid = threads
                            .get(cur_tid)
                            .map(|t| t.pid)
                            .ok_or(STATUS_INVALID_HANDLE)?;
                        let src_tok = client_token
                            .or_else(|| procs.get(cur_pid).and_then(|p| p.token));
                        if let Some(src_tok) = src_tok {
                            let level = impersonation_level_for_token(src_tok, store, tokens)?;
                            let dup_obj =
                                duplicate_impersonation_token(src_tok, level, store, tokens)?;
                            let old_tok =
                                threads.get_mut(cur_tid).and_then(|t| t.token.replace(dup_obj));
                            if let Some(old) = old_tok {
                                release_token_obj(old, store, tokens);
                            }
                        }
                        Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
                    }
                    FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE => {
                        let end = self.ends.get(end_id).ok_or(STATUS_INVALID_HANDLE)?;
                        let pid = if in_data == b"ClientProcessId\0" {
                            end.client_pid
                        } else if in_data == b"ServerProcessId\0" {
                            end.server_pid
                        } else {
                            return Err(STATUS_ILLEGAL_FUNCTION);
                        };
                        if max_out < 4 {
                            return Err(STATUS_INFO_LENGTH_MISMATCH);
                        }
                        Ok((STATUS_SUCCESS, pid.to_le_bytes().to_vec(), Vec::new()))
                    }
                    FSCTL_PIPE_QUERY_CLIENT_PROCESS => {
                        let end = self.ends.get(end_id).ok_or(STATUS_INVALID_HANDLE)?;
                        if end.state != FILE_PIPE_CONNECTED_STATE {
                            return Err(STATUS_INVALID_PIPE_STATE);
                        }
                        if max_out < 8 {
                            return Err(STATUS_INFO_LENGTH_MISMATCH);
                        }
                        let mut out = Vec::with_capacity(8);
                        out.extend_from_slice(&end.client_pid.to_le_bytes());
                        out.extend_from_slice(&DEFAULT_SESSION_ID.to_le_bytes());
                        Ok((STATUS_SUCCESS, out, Vec::new()))
                    }
                    _ => Err(STATUS_INVALID_DEVICE_REQUEST),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_pipe_read(
        &mut self,
        obj: ObjectId,
        async_id: Option<AsyncId>,
        max_len: usize,
        fds: &FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<(u32, Vec<u8>, Vec<WaitWakeup>), u32> {
        let end_id = match self.classify_target(store, obj)? {
            PipeTarget::Server(id) | PipeTarget::Client(id) => id,
            _ => return Err(STATUS_INVALID_DEVICE_REQUEST),
        };
        let (state, flags) = match self.ends.get(end_id) {
            Some(e) => (e.state, e.flags),
            None => return Err(STATUS_INVALID_HANDLE),
        };
        match state {
            FILE_PIPE_CONNECTED_STATE => {
                if (flags & NAMED_PIPE_NONBLOCKING_MODE) != 0 && !self.has_readable_data(end_id, fds)
                {
                    return Err(STATUS_PIPE_EMPTY);
                }
            }
            FILE_PIPE_DISCONNECTED_STATE => return Err(STATUS_PIPE_DISCONNECTED),
            FILE_PIPE_LISTENING_STATE => return Err(STATUS_PIPE_LISTENING),
            FILE_PIPE_CLOSING_STATE => {
                if !self.has_readable_data(end_id, fds) {
                    return Err(STATUS_PIPE_BROKEN);
                }
            }
            _ => return Err(STATUS_INVALID_PIPE_STATE),
        }

        match self.try_read_now(end_id, max_len, fds) {
            ReadNow::Data { status, bytes } => {
                let wakeups = self.maybe_wake_peer_flush(
                    end_id,
                    fds,
                    async_io,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                );
                Ok((status, bytes, wakeups))
            }
            ReadNow::WouldBlock => {
                if (flags & NAMED_PIPE_NONBLOCKING_MODE) != 0 {
                    return Err(STATUS_PIPE_EMPTY);
                }
                if let Some(aid) = async_id
                    && self.ends.get(end_id).is_some()
                {
                    Self::grab_async_ref(aid, async_io, store);
                    if let Some(e) = self.ends.get_mut(end_id) {
                        e.read_q.push_back((aid, max_len));
                    }
                    Ok((STATUS_PENDING, Vec::new(), Vec::new()))
                } else {
                    Err(STATUS_PIPE_EMPTY)
                }
            }
            ReadNow::Broken => Err(STATUS_PIPE_BROKEN),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_pipe_write(
        &mut self,
        obj: ObjectId,
        async_id: Option<AsyncId>,
        data: &[u8],
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<(u32, u32, Vec<WaitWakeup>), u32> {
        let end_id = match self.classify_target(store, obj)? {
            PipeTarget::Server(id) | PipeTarget::Client(id) => id,
            _ => return Err(STATUS_INVALID_DEVICE_REQUEST),
        };
        let (state, flags, message_mode, fd_id, peer_id, has_pending_writes) =
            match self.ends.get(end_id) {
                Some(e) => (
                    e.state,
                    e.flags,
                    e.message_mode,
                    e.fd_id,
                    e.connection,
                    !e.write_q.is_empty(),
                ),
                None => return Err(STATUS_INVALID_HANDLE),
            };
        match state {
            FILE_PIPE_CONNECTED_STATE => {}
            FILE_PIPE_DISCONNECTED_STATE => return Err(STATUS_PIPE_DISCONNECTED),
            FILE_PIPE_LISTENING_STATE => return Err(STATUS_PIPE_LISTENING),
            FILE_PIPE_CLOSING_STATE => return Err(STATUS_PIPE_CLOSING),
            _ => return Err(STATUS_INVALID_PIPE_STATE),
        }
        if !message_mode && data.is_empty() {
            return Ok((STATUS_SUCCESS, 0, Vec::new()));
        }
        if has_pending_writes {
            if (flags & NAMED_PIPE_NONBLOCKING_MODE) != 0 {
                return Ok((STATUS_SUCCESS, 0, Vec::new()));
            }
            if let Some(aid) = async_id
                && self.ends.get(end_id).is_some()
            {
                Self::grab_async_ref(aid, async_io, store);
                if let Some(e) = self.ends.get_mut(end_id) {
                    e.write_q.push_back(PendingWrite {
                        async_id: Some(aid),
                        data: data.to_vec(),
                        offset: 0,
                    });
                }
                fds.set_poll_events(fd_id, (libc::POLLIN | libc::POLLOUT) as i32);
                return Ok((STATUS_PENDING, 0, Vec::new()));
            }
            return Err(STATUS_PIPE_BUSY);
        }

        let raw_fd = fds.get_unix_fd(fd_id).ok_or(STATUS_PIPE_DISCONNECTED)?;
        match sock_send_nonblock(raw_fd, data) {
            Ok(n) => {
                if message_mode
                    && n == 0
                    && let Some(pid) = peer_id
                    && let Some(peer) = self.ends.get_mut(pid)
                {
                    peer.pending_zero_msgs += 1;
                }
                let wakeups = if let Some(pid) = peer_id {
                    self.drain_read_queue(
                        pid,
                        fds,
                        async_io,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    )
                } else {
                    Vec::new()
                };
                if !message_mode
                    && n < data.len()
                    && (flags & NAMED_PIPE_NONBLOCKING_MODE) == 0
                    && let Some(aid) = async_id
                    && self.ends.get(end_id).is_some()
                {
                    Self::grab_async_ref(aid, async_io, store);
                    if let Some(e) = self.ends.get_mut(end_id) {
                        e.write_q.push_back(PendingWrite {
                            async_id: Some(aid),
                            data: data.to_vec(),
                            offset: n,
                        });
                    }
                    fds.set_poll_events(fd_id, (libc::POLLIN | libc::POLLOUT) as i32);
                    return Ok((STATUS_PENDING, 0, wakeups));
                }
                Ok((STATUS_SUCCESS, n as u32, wakeups))
            }
            Err(libc::EAGAIN) => {
                if (flags & NAMED_PIPE_NONBLOCKING_MODE) != 0 {
                    return Ok((STATUS_SUCCESS, 0, Vec::new()));
                }
                if let Some(aid) = async_id
                    && self.ends.get(end_id).is_some()
                {
                    Self::grab_async_ref(aid, async_io, store);
                    if let Some(e) = self.ends.get_mut(end_id) {
                        e.write_q.push_back(PendingWrite {
                            async_id: Some(aid),
                            data: data.to_vec(),
                            offset: 0,
                        });
                    }
                    fds.set_poll_events(fd_id, (libc::POLLIN | libc::POLLOUT) as i32);
                    Ok((STATUS_PENDING, 0, Vec::new()))
                } else {
                    Err(STATUS_PIPE_BUSY)
                }
            }
            Err(err) => Err(write_sock_err_to_ntstatus(err)),
        }
    }

    pub fn handle_pipe_flush(
        &mut self,
        obj: ObjectId,
        async_id: Option<AsyncId>,
        async_io: &AsyncEngine,
        store: &mut ObjectStore,
        fds: &FdCore,
    ) -> Result<(u32, Vec<WaitWakeup>), u32> {
        let end_id = match self.classify_target(store, obj)? {
            PipeTarget::Server(id) | PipeTarget::Client(id) => id,
            _ => return Err(STATUS_INVALID_DEVICE_REQUEST),
        };
        let (pipe_id, peer_id) = match self.ends.get(end_id) {
            Some(e) => (e.pipe_id, e.connection),
            None => return Err(STATUS_INVALID_HANDLE),
        };
        if pipe_id.is_none() {
            return Err(STATUS_PIPE_DISCONNECTED);
        }
        if let Some(pid) = peer_id
            && self.has_readable_data(pid, fds)
        {
            if let Some(aid) = async_id
                && self.ends.get(end_id).is_some()
            {
                Self::grab_async_ref(aid, async_io, store);
                if let Some(e) = self.ends.get_mut(end_id) {
                    e.wait_q.push_back(aid);
                }
            }
            return Ok((STATUS_PENDING, Vec::new()));
        }
        Ok((STATUS_SUCCESS, Vec::new()))
    }

    pub fn handle_pipe_get_file_info(
        &self,
        obj: ObjectId,
        handle_access: u32,
        info_class: u32,
        max_out: usize,
        store: &ObjectStore,
        fds: &FdCore,
    ) -> Result<(u32, Vec<u8>), u32> {
        let end_id = match self.classify_target(store, obj)? {
            PipeTarget::Server(id) | PipeTarget::Client(id) => id,
            _ => return Err(STATUS_INVALID_DEVICE_REQUEST),
        };
        let end = self.ends.get(end_id).ok_or(STATUS_INVALID_HANDLE)?;
        match info_class {
            FILE_NAME_INFORMATION_CLASS => {
                if max_out < FILE_NAME_INFO_MIN_SIZE {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                let pipe = end
                    .pipe_id
                    .and_then(|pid| self.pipes.get(pid))
                    .ok_or(STATUS_PIPE_DISCONNECTED)?;
                let name_bytes = encode_utf16_bytes(&pipe.name);
                let full_len = 6 + name_bytes.len();
                let (reply_len, status) = if full_len > max_out {
                    (max_out, STATUS_BUFFER_OVERFLOW)
                } else {
                    (full_len, STATUS_SUCCESS)
                };
                let mut out = Vec::with_capacity(reply_len);
                out.extend_from_slice(&((name_bytes.len() + 2) as u32).to_le_bytes());
                out.extend_from_slice(&(BACKSLASH).to_le_bytes());
                let copy_len = reply_len.saturating_sub(6).min(name_bytes.len());
                out.extend_from_slice(&name_bytes[..copy_len]);
                Ok((status, out))
            }
            FILE_PIPE_INFORMATION_CLASS => {
                if (handle_access & FILE_READ_ATTRIBUTES) == 0 {
                    return Err(STATUS_ACCESS_DENIED);
                }
                if max_out < FILE_PIPE_INFO_SIZE {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                if end.pipe_id.is_none() {
                    return Err(STATUS_PIPE_DISCONNECTED);
                }
                let read_mode = if (end.flags & NAMED_PIPE_MESSAGE_STREAM_READ) != 0 {
                    FILE_PIPE_MESSAGE_MODE
                } else {
                    FILE_PIPE_BYTE_STREAM_MODE
                };
                let completion_mode = if (end.flags & NAMED_PIPE_NONBLOCKING_MODE) != 0 {
                    FILE_PIPE_COMPLETE_OPERATION
                } else {
                    FILE_PIPE_QUEUE_OPERATION
                };
                let mut out = Vec::with_capacity(FILE_PIPE_INFO_SIZE);
                out.extend_from_slice(&read_mode.to_le_bytes());
                out.extend_from_slice(&completion_mode.to_le_bytes());
                Ok((STATUS_SUCCESS, out))
            }
            FILE_PIPE_LOCAL_INFORMATION_CLASS => {
                if (handle_access & FILE_READ_ATTRIBUTES) == 0 {
                    return Err(STATUS_ACCESS_DENIED);
                }
                if max_out < FILE_PIPE_LOCAL_INFO_SIZE {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                let pipe = end
                    .pipe_id
                    .and_then(|pid| self.pipes.get(pid))
                    .ok_or(STATUS_PIPE_DISCONNECTED)?;
                let pipe_type = u32::from(pipe.message_mode);
                let pipe_cfg = match pipe.sharing {
                    FILE_SHARE_READ => FILE_PIPE_OUTBOUND,
                    FILE_SHARE_WRITE => FILE_PIPE_INBOUND,
                    _ => FILE_PIPE_FULL_DUPLEX,
                };
                let pipe_end = if end.is_server {
                    FILE_PIPE_SERVER_END
                } else {
                    FILE_PIPE_CLIENT_END
                };
                let write_quota = if end.is_server {
                    pipe.out_size
                } else {
                    pipe.in_size
                };
                let avail = self.avail_bytes(end_id, fds) as u32;
                let mut out = Vec::with_capacity(FILE_PIPE_LOCAL_INFO_SIZE);
                out.extend_from_slice(&pipe_type.to_le_bytes());
                out.extend_from_slice(&pipe_cfg.to_le_bytes());
                out.extend_from_slice(&pipe.max_instances.to_le_bytes());
                out.extend_from_slice(&pipe.instances.to_le_bytes());
                out.extend_from_slice(&pipe.in_size.to_le_bytes());
                out.extend_from_slice(&avail.to_le_bytes());
                out.extend_from_slice(&pipe.out_size.to_le_bytes());
                out.extend_from_slice(&write_quota.to_le_bytes());
                out.extend_from_slice(&end.state.to_le_bytes());
                out.extend_from_slice(&pipe_end.to_le_bytes());
                Ok((STATUS_SUCCESS, out))
            }
            FILE_STANDARD_INFORMATION_CLASS => {
                if (handle_access & FILE_READ_ATTRIBUTES) == 0 {
                    return Err(STATUS_ACCESS_DENIED);
                }
                if max_out < FILE_STANDARD_INFO_SIZE {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                let pipe = end
                    .pipe_id
                    .and_then(|pid| self.pipes.get(pid))
                    .ok_or(STATUS_PIPE_DISCONNECTED)?;
                let alloc_size = (pipe.out_size as i64).saturating_add(pipe.in_size as i64);
                let eof = self.avail_bytes(end_id, fds) as i64;
                let mut out = Vec::with_capacity(FILE_STANDARD_INFO_SIZE);
                out.extend_from_slice(&alloc_size.to_le_bytes());
                out.extend_from_slice(&eof.to_le_bytes());
                out.extend_from_slice(&1u32.to_le_bytes()); // NumberOfLinks
                out.push(0); // DeletePending
                out.push(0); // Directory
                out.extend_from_slice(&[0u8; 2]);
                Ok((STATUS_SUCCESS, out))
            }
            _ => fds.get_file_info(end.fd_id, handle_access, info_class, max_out),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_poll_event(
        &mut self,
        fd_id: FdId,
        events: u32,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let Some(owner) = fds.owner(fd_id) else {
            return Vec::new();
        };
        let end_id = match owner {
            FdOwner::PipeServer(id) | FdOwner::PipeEnd(id) => id,
            _ => return Vec::new(),
        };
        let mut wakeups = Vec::new();
        if (events & libc::POLLOUT as u32) != 0 {
            wakeups.extend(self.drain_write_queue(
                end_id,
                fds,
                async_io,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
        }
        if (events & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) as u32) != 0 {
            wakeups.extend(self.drain_read_queue(
                end_id,
                fds,
                async_io,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
            if (events & (libc::POLLHUP | libc::POLLERR) as u32) != 0
                && !self.has_readable_data(end_id, fds)
            {
                let remaining: Vec<AsyncId> = self
                    .ends
                    .get_mut(end_id)
                    .map(|e| e.read_q.drain(..).map(|(a, _)| a).collect())
                    .unwrap_or_default();
                wakeups.extend(Self::terminate_async_queue(
                    remaining,
                    STATUS_PIPE_BROKEN,
                    async_io,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
            }
        }
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    pub fn close_pipe_obj(
        &mut self,
        obj: ObjectId,
        kind: &ObjectKind,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        tokens: &mut TokenStore,
    ) -> Vec<WaitWakeup> {
        match *kind {
            ObjectKind::PipeServer(end_id) | ObjectKind::PipeEnd(end_id) => {
                let Some(end) = self.ends.remove(end_id) else {
                    return Vec::new();
                };
                let mut wakeups = Vec::new();
                if let Some(peer_id) = end.connection {
                    wakeups.extend(self.disconnect_end(
                        peer_id,
                        STATUS_PIPE_BROKEN,
                        false,
                        false,
                        false,
                        fds,
                        async_io,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                        tokens,
                    ));
                }
                if let Some(raw_fd) = fds.get_unix_fd(end.fd_id) {
                    unsafe {
                        let _ = libc::shutdown(raw_fd, libc::SHUT_WR);
                    }
                }
                let listen_q: Vec<AsyncId> = end.listen_q.into_iter().collect();
                let read_q: Vec<AsyncId> = end.read_q.into_iter().map(|(a, _)| a).collect();
                let write_q: Vec<AsyncId> = end.write_q.into_iter().filter_map(|p| p.async_id).collect();
                let wait_q: Vec<AsyncId> = end.wait_q.into_iter().collect();
                wakeups.extend(Self::terminate_async_queue(
                    listen_q,
                    STATUS_PIPE_BROKEN,
                    async_io,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                wakeups.extend(Self::terminate_async_queue(
                    read_q,
                    STATUS_PIPE_BROKEN,
                    async_io,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                wakeups.extend(Self::terminate_async_queue(
                    write_q,
                    STATUS_PIPE_BROKEN,
                    async_io,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                wakeups.extend(Self::terminate_async_queue(
                    wait_q,
                    STATUS_PIPE_BROKEN,
                    async_io,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                if let Some(tok) = end.client_token {
                    release_token_obj(tok, store, tokens);
                }
                wakeups.extend(fds.close_fd(end.fd_id, None, store, sync, select, completions));
                if let Some(pipe_id) = end.pipe_id {
                    if end.is_server
                        && let Some(pipe) = self.pipes.get_mut(pipe_id)
                    {
                        pipe.listeners.retain(|&id| id != end_id);
                        pipe.instances = pipe.instances.saturating_sub(1);
                        if pipe.instances == 0 {
                            self.active_pipes.retain(|&id| id != pipe_id);
                        }
                    }
                    wakeups.extend(self.release_pipe_ref(
                        pipe_id,
                        async_io,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    ));
                }
                wakeups
            }
            ObjectKind::Dir(_) => {
                if let Some(dir) = self.dir_files.remove(&obj) {
                    fds.close_fd(dir.fd_id, None, store, sync, select, completions)
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        AsyncData, CreateTokenRequest, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES,
        FILE_WRITE_DATA, IMAGE_FILE_MACHINE_AMD64, STATUS_NO_MORE_FILES,
        STATUS_OBJECT_NAME_NOT_FOUND, STATUS_PIPE_EMPTY, STATUS_PIPE_LISTENING,
        STATUS_SHARING_VIOLATION, SYNCHRONIZE,
    };
    use crate::registry::Registry;
    use crate::standalone::async_io::AsyncQueueType;
    use crate::standalone::fd::{FILE_FS_DEVICE_INFORMATION_CLASS, FdEpollOp};
    use crate::standalone::sync::SyncTier;
    use crate::standalone::token::Sid;

    struct Harness {
        store: ObjectStore,
        ns: Namespace,
        sync: SyncEngine,
        select: SelectEngine,
        tokens: TokenStore,
        procs: ProcessTable,
        threads: ThreadTable,
        completions: CompletionEngine,
        async_io: AsyncEngine,
        fds: FdCore,
        pipes: NamedPipeEngine,
        dev_obj: ObjectId,
        srv_pid: u32,
        srv_tid: u32,
        cli_pid: u32,
        cli_tid: u32,
    }

    impl Harness {
        fn new() -> Self {
            let reg = Registry::new_empty();
            let mut store = ObjectStore::new();
            let ns = Namespace::init(&mut store, &reg);
            let mut sync = SyncEngine::detect(0, true, true);
            assert_eq!(sync.tier(), SyncTier::ServerOnly);
            let select = SelectEngine::new();
            let mut tokens = TokenStore::new();
            let mut procs = ProcessTable::new(IMAGE_FILE_MACHINE_AMD64);
            let mut threads = ThreadTable::new();
            let completions = CompletionEngine::new();
            let async_io = AsyncEngine::new();
            let fds = FdCore::new();
            let mut pipes = NamedPipeEngine::new();
            let dev_obj = pipes.init_device(&mut store, &ns).expect("init NamedPipeDevice");

            let (srv_pid, _) = procs.create_bootstrap_process(
                &mut store,
                &mut sync,
                &mut tokens,
                None,
                IMAGE_FILE_MACHINE_AMD64,
            );
            let (srv_tid, _) = threads
                .create_bootstrap_thread(
                    &mut procs,
                    &mut store,
                    &mut sync,
                    srv_pid,
                    None,
                    false,
                    false,
                    false,
                )
                .unwrap();

            let (cli_pid, _) = procs.create_bootstrap_process(
                &mut store,
                &mut sync,
                &mut tokens,
                None,
                IMAGE_FILE_MACHINE_AMD64,
            );
            let (cli_tid, _) = threads
                .create_bootstrap_thread(
                    &mut procs,
                    &mut store,
                    &mut sync,
                    cli_pid,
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
                select,
                tokens,
                procs,
                threads,
                completions,
                async_io,
                fds,
                pipes,
                dev_obj,
                srv_pid,
                srv_tid,
                cli_pid,
                cli_tid,
            }
        }

        fn build_obj_attr(rootdir: u32, attributes: u32, name: &str) -> Vec<u8> {
            let name_bytes = encode_utf16_bytes(&ascii_to_utf16(name));
            let mut out = Vec::with_capacity(16 + name_bytes.len());
            out.extend_from_slice(&rootdir.to_ne_bytes());
            out.extend_from_slice(&attributes.to_ne_bytes());
            out.extend_from_slice(&0u32.to_ne_bytes());
            out.extend_from_slice(&(name_bytes.len() as u32).to_ne_bytes());
            out.extend_from_slice(&name_bytes);
            out
        }

        fn build_wait_buf(name: &str, timeout_specified: bool, timeout: i64) -> Vec<u8> {
            let name_bytes = encode_utf16_bytes(&ascii_to_utf16(name));
            let mut out = Vec::with_capacity(WAIT_FOR_NAME_OFFSET + name_bytes.len() + 2);
            out.extend_from_slice(&timeout.to_ne_bytes());
            out.extend_from_slice(&(name_bytes.len() as u32).to_ne_bytes());
            out.push(u8::from(timeout_specified));
            out.push(0);
            out.extend_from_slice(&name_bytes);
            if out.len() < WAIT_FOR_MIN_SIZE {
                out.resize(WAIT_FOR_MIN_SIZE, 0);
            }
            out
        }

        fn alloc_handle(&mut self, pid: u32, obj: ObjectId, access: u32) -> u32 {
            let h = self
                .procs
                .get_mut(pid)
                .unwrap()
                .handles
                .alloc(obj, access, 0)
                .unwrap();
            self.store.grab_for_handle(obj);
            h
        }

        fn new_async(&mut self, tid: u32, fd_id: FdId, queue: AsyncQueueType) -> AsyncId {
            let (aid, _) = self.async_io.create_async(
                &mut self.store,
                &mut self.sync,
                tid,
                fd_id,
                queue,
                AsyncData::default(),
                Vec::new(),
                false,
                None,
                None,
            );
            aid
        }

        fn async_status(&self, aid: AsyncId) -> (u32, u32, Vec<u8>) {
            let op = self.async_io.get(aid).unwrap();
            let iosb = self.async_io.get_iosb(op.iosb_id).unwrap();
            (iosb.status, iosb.result, iosb.out_data.clone())
        }

        fn open_dir_handle(&mut self, pid: u32, access: u32) -> (ObjectId, u32) {
            let dir_obj =
                self.pipes
                    .open_root_dir(0, &mut self.store, &mut self.fds, &mut self.sync);
            let h = self.alloc_handle(pid, dir_obj, access);
            let _ = self.store.release(dir_obj);
            (dir_obj, h)
        }
    }

    #[test]
    fn pipe_byte_and_message_mode_handshake_peek_transceive() {
        let mut h = Harness::new();
        let rw_access =
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;

        // Create message-mode pipe (SOCK_SEQPACKET) using full NT path.
        let attr = Harness::build_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\Device\NamedPipe\msgpipe");
        let srv_h = h
            .pipes
            .handle_create_named_pipe(
                h.srv_tid,
                rw_access,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_CREATE,
                2,
                4096,
                4096,
                -50_000_000,
                NAMED_PIPE_MESSAGE_STREAM_WRITE | NAMED_PIPE_MESSAGE_STREAM_READ,
                &attr,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let srv_obj = h.procs.get(h.srv_pid).unwrap().handles.get(srv_h).unwrap().obj;
        let srv_fd = h.pipes.fd_id_for_obj(&h.store, srv_obj).unwrap();

        assert_eq!(
            h.pipes
                .handle_pipe_ioctl(
                    srv_obj,
                    FSCTL_PIPE_DISCONNECT,
                    None,
                    &[],
                    0,
                    h.srv_tid,
                    &mut h.store,
                    &mut h.fds,
                    &mut h.async_io,
                    &mut h.sync,
                    &mut h.select,
                    &mut h.completions,
                    &mut h.procs,
                    &mut h.threads,
                    &mut h.tokens,
                )
                .unwrap_err(),
            STATUS_PIPE_LISTENING
        );

        // Queue async FSCTL_PIPE_LISTEN.
        let listen_aid = h.new_async(h.srv_tid, srv_fd, AsyncQueueType::Wait);
        let (st, _, _) = h
            .pipes
            .handle_pipe_ioctl(
                srv_obj,
                FSCTL_PIPE_LISTEN,
                Some(listen_aid),
                &[],
                0,
                h.srv_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(st, STATUS_PENDING);
        assert_eq!(h.async_status(listen_aid).0, STATUS_PENDING);

        // Connect client via open_pipe_client -> wakes LISTEN with STATUS_SUCCESS.
        let (cli_obj, _wakeups) = h
            .pipes
            .open_pipe_client(
                &ascii_to_utf16(r"\Device\NamedPipe\MSGPIPE"),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                0,
                h.cli_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let cli_h = h.alloc_handle(h.cli_pid, cli_obj, rw_access);
        let _ = h.store.release(cli_obj);
        assert_eq!(h.async_status(listen_aid).0, STATUS_SUCCESS);

        // Verify FSCTL_PIPE_LISTEN fails when already connected.
        assert_eq!(
            h.pipes
                .handle_pipe_ioctl(
                    srv_obj,
                    FSCTL_PIPE_LISTEN,
                    None,
                    &[],
                    0,
                    h.srv_tid,
                    &mut h.store,
                    &mut h.fds,
                    &mut h.async_io,
                    &mut h.sync,
                    &mut h.select,
                    &mut h.completions,
                    &mut h.procs,
                    &mut h.threads,
                    &mut h.tokens,
                )
                .unwrap_err(),
            STATUS_PIPE_CONNECTED
        );

        // Switch client to message read mode via set_named_pipe_info.
        h.pipes
            .handle_set_named_pipe_info(
                h.cli_tid,
                cli_h,
                NAMED_PIPE_MESSAGE_STREAM_READ,
                &h.store,
                &h.procs,
                &h.threads,
            )
            .unwrap();
        assert_eq!(
            h.pipes
                .handle_set_named_pipe_info(
                    h.cli_tid,
                    cli_h,
                    0x8000,
                    &h.store,
                    &h.procs,
                    &h.threads,
                )
                .unwrap_err(),
            STATUS_INVALID_PARAMETER
        );

        // Write a message from client -> server.
        let msg = b"hello seqpacket";
        let (wst, written, _) = h
            .pipes
            .handle_pipe_write(
                cli_obj,
                None,
                msg,
                &mut h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(wst, STATUS_SUCCESS);
        assert_eq!(written as usize, msg.len());

        // FSCTL_PIPE_PEEK sees full message without consuming (and detects overflow on short buf).
        let (pst_short, peek_short, _) = h
            .pipes
            .handle_pipe_ioctl(
                srv_obj,
                FSCTL_PIPE_PEEK,
                None,
                &[],
                PEEK_HEADER_SIZE + 5,
                h.srv_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(pst_short, STATUS_BUFFER_OVERFLOW);
        assert_eq!(u32::from_le_bytes(peek_short[0..4].try_into().unwrap()), FILE_PIPE_CONNECTED_STATE);
        assert_eq!(u32::from_le_bytes(peek_short[4..8].try_into().unwrap()) as usize, msg.len());
        assert_eq!(u32::from_le_bytes(peek_short[8..12].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(peek_short[12..16].try_into().unwrap()) as usize, msg.len());
        assert_eq!(&peek_short[16..], b"hello");

        let (pst, peek_full, _) = h
            .pipes
            .handle_pipe_ioctl(
                srv_obj,
                FSCTL_PIPE_PEEK,
                None,
                &[],
                PEEK_HEADER_SIZE + 64,
                h.srv_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(pst, STATUS_SUCCESS);
        assert_eq!(&peek_full[16..], msg);

        // Partial read returns STATUS_BUFFER_OVERFLOW, next read returns remaining tail.
        let (rst1, part1, _) = h
            .pipes
            .handle_pipe_read(
                srv_obj,
                None,
                5,
                &h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(rst1, STATUS_BUFFER_OVERFLOW);
        assert_eq!(part1, b"hello");
        let (rst2, part2, _) = h
            .pipes
            .handle_pipe_read(
                srv_obj,
                None,
                64,
                &h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(rst2, STATUS_SUCCESS);
        assert_eq!(part2, b" seqpacket");

        // FSCTL_PIPE_TRANSCEIVE round-trip (client sends ping, server replies pong).
        let cli_fd = h.pipes.fd_id_for_obj(&h.store, cli_obj).unwrap();
        let tx_aid = h.new_async(h.cli_tid, cli_fd, AsyncQueueType::Read);
        let (tx_st, _, _) = h
            .pipes
            .handle_pipe_ioctl(
                cli_obj,
                FSCTL_PIPE_TRANSCEIVE,
                Some(tx_aid),
                b"ping",
                64,
                h.cli_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(tx_st, STATUS_PENDING);
        let (srv_rx_st, srv_rx, _) = h
            .pipes
            .handle_pipe_read(
                srv_obj,
                None,
                64,
                &h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(srv_rx_st, STATUS_SUCCESS);
        assert_eq!(srv_rx, b"ping");
        h.pipes
            .handle_pipe_write(
                srv_obj,
                None,
                b"pong",
                &mut h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let (tx_final_st, tx_final_len, tx_final_data) = h.async_status(tx_aid);
        assert_eq!(tx_final_st, STATUS_SUCCESS);
        assert_eq!(tx_final_len, 4);
        assert_eq!(tx_final_data, b"pong");

        // Connection attributes & query client process.
        let (_, attr_cli, _) = h
            .pipes
            .handle_pipe_ioctl(
                srv_obj,
                FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE,
                None,
                b"ClientProcessId\0",
                4,
                h.srv_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(u32::from_le_bytes(attr_cli.try_into().unwrap()), h.cli_pid);
        let (_, attr_srv, _) = h
            .pipes
            .handle_pipe_ioctl(
                cli_obj,
                FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE,
                None,
                b"ServerProcessId\0",
                4,
                h.cli_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(u32::from_le_bytes(attr_srv.try_into().unwrap()), h.srv_pid);
        let (_, qcp, _) = h
            .pipes
            .handle_pipe_ioctl(
                srv_obj,
                FSCTL_PIPE_QUERY_CLIENT_PROCESS,
                None,
                &[],
                8,
                h.srv_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(u32::from_le_bytes(qcp[0..4].try_into().unwrap()), h.cli_pid);
        assert_eq!(u32::from_le_bytes(qcp[4..8].try_into().unwrap()), DEFAULT_SESSION_ID);

        // File info classes + FileFsDeviceInformation.
        let (_, name_info) = h
            .pipes
            .handle_pipe_get_file_info(srv_obj, rw_access, FILE_NAME_INFORMATION_CLASS, 64, &h.store, &h.fds)
            .unwrap();
        assert_eq!(&name_info[4..], encode_utf16_bytes(&ascii_to_utf16(r"\msgpipe")).as_slice());
        let (_, pipe_info) = h
            .pipes
            .handle_pipe_get_file_info(srv_obj, rw_access, FILE_PIPE_INFORMATION_CLASS, 8, &h.store, &h.fds)
            .unwrap();
        assert_eq!(u32::from_le_bytes(pipe_info[0..4].try_into().unwrap()), FILE_PIPE_MESSAGE_MODE);
        let (_, local_info) = h
            .pipes
            .handle_pipe_get_file_info(
                srv_obj,
                rw_access,
                FILE_PIPE_LOCAL_INFORMATION_CLASS,
                40,
                &h.store,
                &h.fds,
            )
            .unwrap();
        assert_eq!(u32::from_le_bytes(local_info[0..4].try_into().unwrap()), FILE_PIPE_MESSAGE_MODE);
        assert_eq!(u32::from_le_bytes(local_info[4..8].try_into().unwrap()), FILE_PIPE_FULL_DUPLEX);
        assert_eq!(u32::from_le_bytes(local_info[32..36].try_into().unwrap()), FILE_PIPE_CONNECTED_STATE);
        assert_eq!(u32::from_le_bytes(local_info[36..40].try_into().unwrap()), FILE_PIPE_SERVER_END);
        let (_, std_info) = h
            .pipes
            .handle_pipe_get_file_info(
                srv_obj,
                rw_access,
                FILE_STANDARD_INFORMATION_CLASS,
                24,
                &h.store,
                &h.fds,
            )
            .unwrap();
        assert_eq!(i64::from_le_bytes(std_info[0..8].try_into().unwrap()), 8192);
        let srv_conn_fd = h.pipes.fd_id_for_obj(&h.store, srv_obj).unwrap();
        let vol_info = h
            .fds
            .get_volume_info(srv_conn_fd, FILE_FS_DEVICE_INFORMATION_CLASS, 8)
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(vol_info[0..4].try_into().unwrap()),
            crate::protocol::FILE_DEVICE_NAMED_PIPE
        );

        // Queue a pending read on client, then server FSCTL_PIPE_DISCONNECT.
        let cli_rd_aid = h.new_async(h.cli_tid, cli_fd, AsyncQueueType::Read);
        let (prst, _, _) = h
            .pipes
            .handle_pipe_read(
                cli_obj,
                Some(cli_rd_aid),
                32,
                &h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(prst, STATUS_PENDING);

        let (disc_st, _, _) = h
            .pipes
            .handle_pipe_ioctl(
                srv_obj,
                FSCTL_PIPE_DISCONNECT,
                None,
                &[],
                0,
                h.srv_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(disc_st, STATUS_SUCCESS);
        assert_eq!(h.async_status(cli_rd_aid).0, STATUS_PIPE_BROKEN);

        // Server is DISCONNECTED; client read returns STATUS_PIPE_BROKEN.
        let (_, disc_info) = h
            .pipes
            .handle_pipe_get_file_info(
                srv_obj,
                rw_access,
                FILE_PIPE_LOCAL_INFORMATION_CLASS,
                40,
                &h.store,
                &h.fds,
            )
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(disc_info[32..36].try_into().unwrap()),
            FILE_PIPE_DISCONNECTED_STATE
        );
        assert_eq!(
            h.pipes
                .handle_pipe_read(
                    cli_obj,
                    None,
                    32,
                    &h.fds,
                    &mut h.async_io,
                    &mut h.store,
                    &mut h.sync,
                    &mut h.select,
                    &mut h.completions,
                    &mut h.procs,
                    &mut h.threads,
                )
                .unwrap_err(),
            STATUS_PIPE_BROKEN
        );
        // Server socket fd was deferred for epoll del before close.
        let epoll_ops = h.fds.drain_epoll_ops();
        assert!(epoll_ops.iter().any(|op| matches!(op, FdEpollOp::Del { .. })));
        let _closed_fds = h.fds.drain_closed_fds();

        // Byte-mode pipe (SOCK_STREAM): coalescing writes and peeking stream bytes.
        let byte_attr = Harness::build_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\Device\NamedPipe\bytepipe");
        let bsrv_h = h
            .pipes
            .handle_create_named_pipe(
                h.srv_tid,
                rw_access,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN_IF,
                1,
                1024,
                1024,
                0,
                0, // byte mode
                &byte_attr,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let bsrv_obj = h.procs.get(h.srv_pid).unwrap().handles.get(bsrv_h).unwrap().obj;
        let (bcli_obj, _) = h
            .pipes
            .open_pipe_client(
                &ascii_to_utf16("bytepipe"),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                0,
                h.cli_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        h.pipes
            .handle_pipe_write(
                bcli_obj,
                None,
                b"abc",
                &mut h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        h.pipes
            .handle_pipe_write(
                bcli_obj,
                None,
                b"def",
                &mut h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let (bpst, bpeek, _) = h
            .pipes
            .handle_pipe_ioctl(
                bsrv_obj,
                FSCTL_PIPE_PEEK,
                None,
                &[],
                PEEK_HEADER_SIZE + 16,
                h.srv_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(bpst, STATUS_SUCCESS);
        assert_eq!(&bpeek[16..], b"abcdef");
        let (brst, bdata, _) = h
            .pipes
            .handle_pipe_read(
                bsrv_obj,
                None,
                16,
                &h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(brst, STATUS_SUCCESS);
        assert_eq!(bdata, b"abcdef");

        // Empty read in nonblocking mode returns STATUS_PIPE_EMPTY.
        h.pipes
            .handle_set_named_pipe_info(
                h.srv_tid,
                bsrv_h,
                NAMED_PIPE_NONBLOCKING_MODE,
                &h.store,
                &h.procs,
                &h.threads,
            )
            .unwrap();
        assert_eq!(
            h.pipes
                .handle_pipe_read(
                    bsrv_obj,
                    None,
                    16,
                    &h.fds,
                    &mut h.async_io,
                    &mut h.store,
                    &mut h.sync,
                    &mut h.select,
                    &mut h.completions,
                    &mut h.procs,
                    &mut h.threads,
                )
                .unwrap_err(),
            STATUS_PIPE_EMPTY
        );
    }

    #[test]
    fn pipe_wait_impersonate_and_query_directory() {
        let mut h = Harness::new();
        let rw_access =
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;

        // Give client process a distinct primary token so impersonation proves client identity.
        let custom_user = Sid::new([0, 0, 0, 0, 0, 5], &[21, 10, 20, 30, 4242]);
        let primary_grp = Sid::domain_users();
        let mut tok_var = Vec::new();
        tok_var.extend_from_slice(&[0u8; 16]); // empty ObjectAttributes
        custom_user.encode_into(&mut tok_var);
        tok_var.extend_from_slice(&0x7u32.to_ne_bytes()); // group attrs
        primary_grp.encode_into(&mut tok_var);
        let ct_req = CreateTokenRequest {
            access: 0x000F_01FF,
            primary: 1,
            impersonation_level: -1,
            group_count: 1,
            primary_group: 0,
            priv_count: 0,
            ..Default::default()
        };
        let mut raw_ct = RawRequest::zeroed();
        let ct_bytes = unsafe {
            std::slice::from_raw_parts(
                (&ct_req as *const CreateTokenRequest).cast::<u8>(),
                std::mem::size_of::<CreateTokenRequest>(),
            )
        };
        raw_ct.fixed[..ct_bytes.len()].copy_from_slice(ct_bytes);
        raw_ct.data = tok_var;
        let ct_reply = h.tokens.handle_create_token(
            &mut h.store,
            &mut h.procs.get_mut(h.cli_pid).unwrap().handles,
            &raw_ct,
        );
        assert_eq!(ct_reply.error(), 0);
        let cli_tok_h = u32::from_ne_bytes(ct_reply.fixed[8..12].try_into().unwrap());
        let cli_tok_obj = h
            .procs
            .get(h.cli_pid)
            .unwrap()
            .handles
            .get(cli_tok_h)
            .unwrap()
            .obj;
        h.store.grab(cli_tok_obj);
        let old_cli_tok = h.procs.get_mut(h.cli_pid).unwrap().token.replace(cli_tok_obj);
        if let Some(old) = old_cli_tok {
            release_token_obj(old, &mut h.store, &mut h.tokens);
        }
        let cli_tok_id = match h.store.get(cli_tok_obj).unwrap().kind {
            ObjectKind::Token(idx) => h.tokens.get(idx).unwrap().token_id,
            _ => unreachable!(),
        };

        // Open \Device\NamedPipe\ directory handle.
        let (dir_obj, dir_h) = h.open_dir_handle(h.srv_pid, DIRECTORY_QUERY);
        let dir_fd = h.pipes.fd_id_for_obj(&h.store, dir_obj).unwrap();
        let (_dir_no_q_obj, dir_no_q_h) = h.open_dir_handle(h.srv_pid, SYNCHRONIZE);
        assert_eq!(
            h.pipes
                .handle_query_directory_file(
                    h.srv_tid,
                    dir_no_q_h,
                    true,
                    256,
                    &h.store,
                    &h.procs,
                    &h.threads,
                )
                .unwrap_err(),
            STATUS_ACCESS_DENIED
        );

        // Create two pipes ("alpha" with max_instances=2, "beta" with max_instances=1).
        let dev_h = h.alloc_handle(h.srv_pid, h.dev_obj, 0x001F_01FF);
        let attr_a = Harness::build_obj_attr(dev_h, OBJ_CASE_INSENSITIVE, "alpha");
        let srv_a1 = h
            .pipes
            .handle_create_named_pipe(
                h.srv_tid,
                rw_access,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN_IF,
                2,
                1024,
                1024,
                -50_000_000,
                0,
                &attr_a,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let srv_a1_obj = h.procs.get(h.srv_pid).unwrap().handles.get(srv_a1).unwrap().obj;

        let attr_b = Harness::build_obj_attr(dir_h, OBJ_CASE_INSENSITIVE, "beta");
        let srv_b1 = h
            .pipes
            .handle_create_named_pipe(
                h.srv_tid,
                rw_access,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN_IF,
                1,
                1024,
                1024,
                -50_000_000,
                0,
                &attr_b,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let srv_b1_obj = h.procs.get(h.srv_pid).unwrap().handles.get(srv_b1).unwrap().obj;

        // Connect client to alpha so no listening server remains on alpha.
        let (_cli_a1, _) = h
            .pipes
            .open_pipe_client(
                &ascii_to_utf16("alpha"),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                0,
                h.cli_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();

        // FSCTL_PIPE_IMPERSONATE duplicates client's distinct token onto server thread.
        assert!(h.threads.get(h.srv_tid).unwrap().token.is_none());
        let (imp_st, _, _) = h
            .pipes
            .handle_pipe_ioctl(
                srv_a1_obj,
                FSCTL_PIPE_IMPERSONATE,
                None,
                &[],
                0,
                h.srv_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(imp_st, STATUS_SUCCESS);
        let imp_tok_obj = h.threads.get(h.srv_tid).unwrap().token.expect("impersonation token set");
        let imp_tok = match h.store.get(imp_tok_obj).unwrap().kind {
            ObjectKind::Token(idx) => h.tokens.get(idx).unwrap(),
            _ => unreachable!(),
        };
        assert!(!imp_tok.primary);
        assert_eq!(imp_tok.impersonation_level, SECURITY_IMPERSONATION);
        assert_eq!(imp_tok.user, custom_user);
        assert_ne!(imp_tok.token_id, cli_tok_id);

        // FSCTL_PIPE_WAIT returns STATUS_PENDING when no listener is available on alpha.
        let wait_aid = h.new_async(h.cli_tid, dir_fd, AsyncQueueType::Wait);
        let wait_buf = Harness::build_wait_buf("ALPHA", true, -100_000_000);
        let (wst, _, _) = h
            .pipes
            .handle_pipe_ioctl(
                dir_obj,
                FSCTL_PIPE_WAIT,
                Some(wait_aid),
                &wait_buf,
                0,
                h.cli_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(wst, STATUS_PENDING);
        assert_eq!(h.async_status(wait_aid).0, STATUS_PENDING);

        // Creating a second listening server instance on alpha wakes FSCTL_PIPE_WAIT.
        let _srv_a2 = h
            .pipes
            .handle_create_named_pipe(
                h.srv_tid,
                rw_access,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN_IF,
                2,
                1024,
                1024,
                -50_000_000,
                0,
                &attr_a,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(h.async_status(wait_aid).0, STATUS_SUCCESS);

        // FSCTL_PIPE_WAIT on non-existent pipe returns STATUS_OBJECT_NAME_NOT_FOUND.
        let miss_buf = Harness::build_wait_buf("missing", false, 0);
        assert_eq!(
            h.pipes
                .handle_pipe_ioctl(
                    dir_obj,
                    FSCTL_PIPE_WAIT,
                    None,
                    &miss_buf,
                    0,
                    h.cli_tid,
                    &mut h.store,
                    &mut h.fds,
                    &mut h.async_io,
                    &mut h.sync,
                    &mut h.select,
                    &mut h.completions,
                    &mut h.procs,
                    &mut h.threads,
                    &mut h.tokens,
                )
                .unwrap_err(),
            STATUS_OBJECT_NAME_NOT_FOUND
        );

        // query_directory_file lists active pipe names, supports restart_scan, stops at NO_MORE_FILES.
        let e1 = h
            .pipes
            .handle_query_directory_file(h.srv_tid, dir_h, true, 256, &h.store, &h.procs, &h.threads)
            .unwrap();
        let len1 = u32::from_le_bytes(e1[0..4].try_into().unwrap()) as usize;
        assert_eq!(&e1[4..4 + len1], encode_utf16_bytes(&ascii_to_utf16("alpha")).as_slice());

        let e2 = h
            .pipes
            .handle_query_directory_file(h.srv_tid, dir_h, false, 256, &h.store, &h.procs, &h.threads)
            .unwrap();
        let len2 = u32::from_le_bytes(e2[0..4].try_into().unwrap()) as usize;
        assert_eq!(&e2[4..4 + len2], encode_utf16_bytes(&ascii_to_utf16("beta")).as_slice());

        assert_eq!(
            h.pipes
                .handle_query_directory_file(
                    h.srv_tid,
                    dir_h,
                    false,
                    256,
                    &h.store,
                    &h.procs,
                    &h.threads,
                )
                .unwrap_err(),
            STATUS_NO_MORE_FILES
        );

        // Closing beta's only server instance unlinks it from directory listing.
        let kind_b = h.store.get(srv_b1_obj).unwrap().kind.clone();
        h.pipes.close_pipe_obj(
            srv_b1_obj,
            &kind_b,
            &mut h.fds,
            &mut h.async_io,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
            &mut h.tokens,
        );
        let e_restart = h
            .pipes
            .handle_query_directory_file(h.srv_tid, dir_h, true, 256, &h.store, &h.procs, &h.threads)
            .unwrap();
        let len_r = u32::from_le_bytes(e_restart[0..4].try_into().unwrap()) as usize;
        assert_eq!(
            &e_restart[4..4 + len_r],
            encode_utf16_bytes(&ascii_to_utf16("alpha")).as_slice()
        );
        assert_eq!(
            h.pipes
                .handle_query_directory_file(
                    h.srv_tid,
                    dir_h,
                    false,
                    256,
                    &h.store,
                    &h.procs,
                    &h.threads,
                )
                .unwrap_err(),
            STATUS_NO_MORE_FILES
        );

        // Different process querying same dir handle fails with STATUS_SHARING_VIOLATION.
        let cli_dir_h = h.alloc_handle(h.cli_pid, dir_obj, DIRECTORY_QUERY);
        assert_eq!(
            h.pipes
                .handle_query_directory_file(
                    h.cli_tid,
                    cli_dir_h,
                    true,
                    256,
                    &h.store,
                    &h.procs,
                    &h.threads,
                )
                .unwrap_err(),
            STATUS_SHARING_VIOLATION
        );
    }

    #[test]
    fn pipe_flush_poll_event_and_close_cleanup() {
        let mut h = Harness::new();
        let rw_access =
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
        let attr = Harness::build_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\Device\NamedPipe\pollpipe");
        let srv_h = h
            .pipes
            .handle_create_named_pipe(
                h.srv_tid,
                rw_access,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_CREATE,
                1,
                1024,
                1024,
                0,
                NAMED_PIPE_MESSAGE_STREAM_WRITE | NAMED_PIPE_MESSAGE_STREAM_READ,
                &attr,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let srv_obj = h.procs.get(h.srv_pid).unwrap().handles.get(srv_h).unwrap().obj;
        let (cli_obj, _) = h
            .pipes
            .open_pipe_client(
                &ascii_to_utf16("pollpipe"),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                0,
                h.cli_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let srv_fd = h.pipes.fd_id_for_obj(&h.store, srv_obj).unwrap();
        let cli_fd = h.pipes.fd_id_for_obj(&h.store, cli_obj).unwrap();

        // Client writes directly into socketpair fd; server async read completes via on_poll_event.
        let rd_aid = h.new_async(h.srv_tid, srv_fd, AsyncQueueType::Read);
        let (rst, _, _) = h
            .pipes
            .handle_pipe_read(
                srv_obj,
                Some(rd_aid),
                64,
                &h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(rst, STATUS_PENDING);
        let cli_raw = h.fds.get_unix_fd(cli_fd).unwrap();
        assert_eq!(sock_send_nonblock(cli_raw, b"raw-epoll"), Ok(9));
        h.pipes.on_poll_event(
            srv_fd,
            libc::POLLIN as u32,
            &mut h.fds,
            &mut h.async_io,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        let (ast, alen, adata) = h.async_status(rd_aid);
        assert_eq!(ast, STATUS_SUCCESS);
        assert_eq!(alen, 9);
        assert_eq!(adata, b"raw-epoll");

        // Flush blocks while peer has unread data, wakes STATUS_SUCCESS once peer reads.
        h.pipes
            .handle_pipe_write(
                cli_obj,
                None,
                b"flushme",
                &mut h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let flush_aid = h.new_async(h.cli_tid, cli_fd, AsyncQueueType::Wait);
        let (fst, _) = h
            .pipes
            .handle_pipe_flush(cli_obj, Some(flush_aid), &h.async_io, &mut h.store, &h.fds)
            .unwrap();
        assert_eq!(fst, STATUS_PENDING);
        let (_, drained, _) = h
            .pipes
            .handle_pipe_read(
                srv_obj,
                None,
                64,
                &h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(drained, b"flushme");
        assert_eq!(h.async_status(flush_aid).0, STATUS_SUCCESS);

        // Close server -> peer gets STATUS_PIPE_BROKEN on read and epoll del is queued.
        let _ = h.fds.drain_epoll_ops();
        let srv_kind = h.store.get(srv_obj).unwrap().kind.clone();
        h.pipes.close_pipe_obj(
            srv_obj,
            &srv_kind,
            &mut h.fds,
            &mut h.async_io,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
            &mut h.tokens,
        );
        assert!(h
            .fds
            .drain_epoll_ops()
            .iter()
            .any(|op| matches!(op, FdEpollOp::Del { fd_id, .. } if *fd_id == srv_fd)));
        let _ = h.fds.drain_closed_fds();
        assert_eq!(
            h.pipes
                .handle_pipe_read(
                    cli_obj,
                    None,
                    16,
                    &h.fds,
                    &mut h.async_io,
                    &mut h.store,
                    &mut h.sync,
                    &mut h.select,
                    &mut h.completions,
                    &mut h.procs,
                    &mut h.threads,
                )
                .unwrap_err(),
            STATUS_PIPE_BROKEN
        );
    }

    #[test]
    fn fix_round_1_interleaved_raw_write_and_zero_byte_seqpacket() {
        let mut h = Harness::new();
        let rw_access =
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;

        let attr = Harness::build_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\Device\NamedPipe\seqraw");
        let srv_h = h
            .pipes
            .handle_create_named_pipe(
                h.srv_tid,
                rw_access,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_CREATE,
                1,
                4096,
                4096,
                0,
                NAMED_PIPE_MESSAGE_STREAM_WRITE | NAMED_PIPE_MESSAGE_STREAM_READ,
                &attr,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let srv_obj = h.procs.get(h.srv_pid).unwrap().handles.get(srv_h).unwrap().obj;
        let (cli_obj, _) = h
            .pipes
            .open_pipe_client(
                &ascii_to_utf16("seqraw"),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                0,
                h.cli_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let cli_fd = h.pipes.fd_id_for_obj(&h.store, cli_obj).unwrap();
        let cli_raw = h.fds.get_unix_fd(cli_fd).unwrap();

        // Interleave raw longer packet before tracked shorter packet -> never truncates.
        assert_eq!(sock_send_nonblock(cli_raw, b"raw-longer-msg"), Ok(14));
        h.pipes
            .handle_pipe_write(
                cli_obj,
                None,
                b"hi",
                &mut h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let (pst, peek, _) = h
            .pipes
            .handle_pipe_ioctl(
                srv_obj,
                FSCTL_PIPE_PEEK,
                None,
                &[],
                PEEK_HEADER_SIZE + 64,
                h.srv_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(pst, STATUS_SUCCESS);
        assert_eq!(u32::from_le_bytes(peek[12..16].try_into().unwrap()), 14);
        assert_eq!(&peek[16..], b"raw-longer-msg");
        let (_, r1, _) = h
            .pipes
            .handle_pipe_read(
                srv_obj,
                None,
                64,
                &h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(r1, b"raw-longer-msg");
        let (_, r2, _) = h
            .pipes
            .handle_pipe_read(
                srv_obj,
                None,
                64,
                &h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(r2, b"hi");

        // Oversized SOCK_SEQPACKET write (EMSGSIZE) must not report STATUS_PIPE_CLOSING.
        let huge = vec![0xABu8; 4 * 1024 * 1024];
        let huge_err = h
            .pipes
            .handle_pipe_write(
                cli_obj,
                None,
                &huge,
                &mut h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap_err();
        assert_ne!(huge_err, STATUS_PIPE_CLOSING);
        assert_eq!(huge_err, STATUS_INVALID_PARAMETER);

        // Switch server to byte-stream read mode, send 0-byte SOCK_SEQPACKET + shutdown(SHUT_WR).
        h.pipes
            .handle_set_named_pipe_info(
                h.srv_tid,
                srv_h,
                0,
                &h.store,
                &h.procs,
                &h.threads,
            )
            .unwrap();
        h.pipes
            .handle_pipe_write(
                cli_obj,
                None,
                &[],
                &mut h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        unsafe {
            assert_eq!(libc::shutdown(cli_raw, libc::SHUT_WR), 0);
        }
        let (zst, zdata, _) = h
            .pipes
            .handle_pipe_read(
                srv_obj,
                None,
                64,
                &h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(zst, STATUS_SUCCESS);
        assert!(zdata.is_empty());
        assert_eq!(
            h.pipes
                .handle_pipe_read(
                    srv_obj,
                    None,
                    64,
                    &h.fds,
                    &mut h.async_io,
                    &mut h.store,
                    &mut h.sync,
                    &mut h.select,
                    &mut h.completions,
                    &mut h.procs,
                    &mut h.threads,
                )
                .unwrap_err(),
            STATUS_PIPE_BROKEN
        );

        // Byte-mode (SOCK_STREAM) always reflects live FIONREAD on raw writes.
        let battr = Harness::build_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\Device\NamedPipe\streamraw");
        let bsrv_h = h
            .pipes
            .handle_create_named_pipe(
                h.srv_tid,
                rw_access,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_CREATE,
                1,
                1024,
                1024,
                0,
                0,
                &battr,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let bsrv_obj = h.procs.get(h.srv_pid).unwrap().handles.get(bsrv_h).unwrap().obj;
        let (bcli_obj, _) = h
            .pipes
            .open_pipe_client(
                &ascii_to_utf16("streamraw"),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                0,
                h.cli_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let bcli_raw = h
            .fds
            .get_unix_fd(h.pipes.fd_id_for_obj(&h.store, bcli_obj).unwrap())
            .unwrap();
        assert_eq!(sock_send_nonblock(bcli_raw, b"stream-raw"), Ok(10));
        let (_, bpeek, _) = h
            .pipes
            .handle_pipe_ioctl(
                bsrv_obj,
                FSCTL_PIPE_PEEK,
                None,
                &[],
                PEEK_HEADER_SIZE + 32,
                h.srv_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(u32::from_le_bytes(bpeek[4..8].try_into().unwrap()), 10);
        assert_eq!(u32::from_le_bytes(bpeek[8..12].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(bpeek[12..16].try_into().unwrap()), 0);
        assert_eq!(&bpeek[16..], b"stream-raw");
        let (_, blocal) = h
            .pipes
            .handle_pipe_get_file_info(
                bsrv_obj,
                rw_access,
                FILE_PIPE_LOCAL_INFORMATION_CLASS,
                40,
                &h.store,
                &h.fds,
            )
            .unwrap();
        assert_eq!(u32::from_le_bytes(blocal[20..24].try_into().unwrap()), 10);
    }

    #[test]
    fn fix_round_1_transceive_wakeups_impersonate_listen_waiters_and_attr() {
        use crate::protocol::{SelectOp, SelectOpWait, SelectOpcode, STATUS_WAIT_0};
        use crate::standalone::token::SECURITY_IDENTIFICATION;

        let mut h = Harness::new();
        let rw_access =
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;

        // FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE on Device and Dir returns STATUS_INVALID_DEVICE_REQUEST.
        let (dir_obj, _) = h.open_dir_handle(h.srv_pid, DIRECTORY_QUERY);
        for target_obj in [h.dev_obj, dir_obj] {
            assert_eq!(
                h.pipes
                    .handle_pipe_ioctl(
                        target_obj,
                        FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE,
                        None,
                        b"ClientProcessId\0",
                        4,
                        h.srv_tid,
                        &mut h.store,
                        &mut h.fds,
                        &mut h.async_io,
                        &mut h.sync,
                        &mut h.select,
                        &mut h.completions,
                        &mut h.procs,
                        &mut h.threads,
                        &mut h.tokens,
                    )
                    .unwrap_err(),
                STATUS_INVALID_DEVICE_REQUEST
            );
        }

        // Create message-mode pipe; verify IMPERSONATE fails in LISTENING state.
        let attr = Harness::build_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\Device\NamedPipe\fixpipe");
        let srv_h = h
            .pipes
            .handle_create_named_pipe(
                h.srv_tid,
                rw_access,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_CREATE,
                1,
                4096,
                4096,
                -50_000_000,
                NAMED_PIPE_MESSAGE_STREAM_WRITE | NAMED_PIPE_MESSAGE_STREAM_READ,
                &attr,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let srv_obj = h.procs.get(h.srv_pid).unwrap().handles.get(srv_h).unwrap().obj;
        assert_eq!(
            h.pipes
                .handle_pipe_ioctl(
                    srv_obj,
                    FSCTL_PIPE_IMPERSONATE,
                    None,
                    &[],
                    0,
                    h.srv_tid,
                    &mut h.store,
                    &mut h.fds,
                    &mut h.async_io,
                    &mut h.sync,
                    &mut h.select,
                    &mut h.completions,
                    &mut h.procs,
                    &mut h.threads,
                    &mut h.tokens,
                )
                .unwrap_err(),
            STATUS_INVALID_PIPE_STATE
        );

        // FSCTL_PIPE_LISTEN with async_id == None returns STATUS_PIPE_LISTENING (never PENDING).
        let (lst, _, _) = h
            .pipes
            .handle_pipe_ioctl(
                srv_obj,
                FSCTL_PIPE_LISTEN,
                None,
                &[],
                0,
                h.srv_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(lst, STATUS_PIPE_LISTENING);

        // Assign SECURITY_IDENTIFICATION impersonation token to client thread.
        let cli_primary = h.procs.get(h.cli_pid).unwrap().token.unwrap();
        let ident_tok = duplicate_impersonation_token(
            cli_primary,
            SECURITY_IDENTIFICATION,
            &mut h.store,
            &mut h.tokens,
        )
        .unwrap();
        h.threads.get_mut(h.cli_tid).unwrap().token = Some(ident_tok);

        let (cli_obj, _) = h
            .pipes
            .open_pipe_client(
                &ascii_to_utf16("fixpipe"),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                0,
                h.cli_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let cli_h = h.alloc_handle(h.cli_pid, cli_obj, rw_access);
        let _ = h.store.release(cli_obj);
        h.pipes
            .handle_set_named_pipe_info(
                h.cli_tid,
                cli_h,
                NAMED_PIPE_MESSAGE_STREAM_READ,
                &h.store,
                &h.procs,
                &h.threads,
            )
            .unwrap();

        // FSCTL_PIPE_IMPERSONATE clamps to client's Identification level.
        let (imp_st, _, _) = h
            .pipes
            .handle_pipe_ioctl(
                srv_obj,
                FSCTL_PIPE_IMPERSONATE,
                None,
                &[],
                0,
                h.srv_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(imp_st, STATUS_SUCCESS);
        let srv_tok_obj = h.threads.get(h.srv_tid).unwrap().token.unwrap();
        let srv_tok = match h.store.get(srv_tok_obj).unwrap().kind {
            ObjectKind::Token(idx) => h.tokens.get(idx).unwrap(),
            _ => unreachable!(),
        };
        assert!(!srv_tok.primary);
        assert_eq!(srv_tok.impersonation_level, SECURITY_IDENTIFICATION);

        // FSCTL_PIPE_TRANSCEIVE with async_id: None preserves peer WaitWakeup on WouldBlock.
        let srv_fd = h.pipes.fd_id_for_obj(&h.store, srv_obj).unwrap();
        let ev = h
            .sync
            .create_event(
                &mut h.store,
                &h.ns,
                &mut h.procs.get_mut(h.srv_pid).unwrap().handles,
                0x001F_0003,
                true,
                false,
                &[],
            )
            .unwrap();
        let srv_rd_aid = h.new_async(h.srv_tid, srv_fd, AsyncQueueType::Read);
        h.async_io
            .set_async_event(srv_rd_aid, ev.obj, &mut h.store, &mut h.sync);
        let mut wait = SelectOpWait {
            op: SelectOpcode::Wait as i32,
            handles: [0; crate::protocol::MAXIMUM_WAIT_OBJECTS],
            __pad: 0,
        };
        wait.handles[0] = ev.handle;
        assert_eq!(
            h.select
                .select_op(
                    h.srv_pid,
                    h.srv_tid,
                    777,
                    0,
                    TIMEOUT_INFINITE,
                    &SelectOp { wait },
                    8,
                    0,
                    Default::default(),
                    &mut h.store,
                    &mut h.procs.get_mut(h.srv_pid).unwrap().handles,
                    &mut h.sync,
                    100,
                    100,
                )
                .status,
            STATUS_PENDING
        );
        let (pr_st, _, _) = h
            .pipes
            .handle_pipe_read(
                srv_obj,
                Some(srv_rd_aid),
                64,
                &h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(pr_st, STATUS_PENDING);
        let (tx_st, tx_out, tx_wakeups) = h
            .pipes
            .handle_pipe_ioctl(
                cli_obj,
                FSCTL_PIPE_TRANSCEIVE,
                None,
                b"hello",
                64,
                h.cli_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(tx_st, STATUS_PIPE_EMPTY);
        assert!(tx_out.is_empty());
        assert_eq!(h.async_status(srv_rd_aid), (STATUS_SUCCESS, 5, b"hello".to_vec()));
        // Deferred until `get_async_result` drains non-empty `out_data` (matches `server/async.c`).
        assert!(!tx_wakeups.iter().any(|w| {
            w.tid == h.srv_tid && w.reply.cookie == 777 && w.reply.signaled == STATUS_WAIT_0 as i32
        }));
        let (_, _, drained, gar_wakeups) = h
            .async_io
            .handle_get_async_result_in_proc_with_delivery(
                h.srv_pid,
                h.srv_tid,
                0,
                64,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(drained, b"hello");
        assert!(gar_wakeups.iter().any(|w| {
            w.tid == h.srv_tid && w.reply.cookie == 777 && w.reply.signaled == STATUS_WAIT_0 as i32
        }));

        // Fill client socket send buffer to trigger EAGAIN on FSCTL_PIPE_TRANSCEIVE.
        let cli_fd = h.pipes.fd_id_for_obj(&h.store, cli_obj).unwrap();
        let cli_raw = h.fds.get_unix_fd(cli_fd).unwrap();
        let filler = vec![0x55u8; 4096];
        let mut sent_count = 0usize;
        while sock_send_nonblock(cli_raw, &filler).is_ok() {
            sent_count += 1;
        }
        assert!(sent_count > 0);
        assert_eq!(
            h.pipes
                .handle_pipe_ioctl(
                    cli_obj,
                    FSCTL_PIPE_TRANSCEIVE,
                    None,
                    b"blocked",
                    64,
                    h.cli_tid,
                    &mut h.store,
                    &mut h.fds,
                    &mut h.async_io,
                    &mut h.sync,
                    &mut h.select,
                    &mut h.completions,
                    &mut h.procs,
                    &mut h.threads,
                    &mut h.tokens,
                )
                .unwrap_err(),
            STATUS_PIPE_BUSY
        );
        let tx_buf_aid = h.new_async(h.cli_tid, cli_fd, AsyncQueueType::Read);
        let (tx_buf_st, _, _) = h
            .pipes
            .handle_pipe_ioctl(
                cli_obj,
                FSCTL_PIPE_TRANSCEIVE,
                Some(tx_buf_aid),
                b"queued-tx",
                64,
                h.cli_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(tx_buf_st, STATUS_PENDING);
        // Drain filler messages on server, fire POLLOUT to flush buffered transceive write.
        for _ in 0..sent_count {
            let _ = h.pipes.handle_pipe_read(
                srv_obj,
                None,
                4096,
                &h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            );
        }
        h.pipes.on_poll_event(
            cli_fd,
            libc::POLLOUT as u32,
            &mut h.fds,
            &mut h.async_io,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        assert_eq!(h.async_status(tx_buf_aid).0, STATUS_PENDING);
        let (_, rx_tx, _) = h
            .pipes
            .handle_pipe_read(
                srv_obj,
                None,
                64,
                &h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(rx_tx, b"queued-tx");
        h.pipes
            .handle_pipe_write(
                srv_obj,
                None,
                b"reply-tx",
                &mut h.fds,
                &mut h.async_io,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(
            h.async_status(tx_buf_aid),
            (STATUS_SUCCESS, 8, b"reply-tx".to_vec())
        );

        // FSCTL_PIPE_WAIT prunes terminated/timed-out AsyncIds on subsequent wait calls.
        let dir_fd = h.pipes.fd_id_for_obj(&h.store, dir_obj).unwrap();
        let w1 = h.new_async(h.cli_tid, dir_fd, AsyncQueueType::Wait);
        let w2 = h.new_async(h.cli_tid, dir_fd, AsyncQueueType::Wait);
        let wbuf = Harness::build_wait_buf("fixpipe", true, 0);
        assert_eq!(
            h.pipes
                .handle_pipe_ioctl(
                    dir_obj,
                    FSCTL_PIPE_WAIT,
                    Some(w1),
                    &wbuf,
                    0,
                    h.cli_tid,
                    &mut h.store,
                    &mut h.fds,
                    &mut h.async_io,
                    &mut h.sync,
                    &mut h.select,
                    &mut h.completions,
                    &mut h.procs,
                    &mut h.threads,
                    &mut h.tokens,
                )
                .unwrap()
                .0,
            STATUS_PENDING
        );
        let _ = h.async_io.expire_timeouts(
            clock_monotonic_ns().saturating_add(1),
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        assert_eq!(h.async_status(w1).0, STATUS_IO_TIMEOUT);
        assert_eq!(
            h.pipes
                .handle_pipe_ioctl(
                    dir_obj,
                    FSCTL_PIPE_WAIT,
                    Some(w2),
                    &Harness::build_wait_buf("fixpipe", true, -100_000_000),
                    0,
                    h.cli_tid,
                    &mut h.store,
                    &mut h.fds,
                    &mut h.async_io,
                    &mut h.sync,
                    &mut h.select,
                    &mut h.completions,
                    &mut h.procs,
                    &mut h.threads,
                    &mut h.tokens,
                )
                .unwrap()
                .0,
            STATUS_PENDING
        );
        let pipe_id = h.pipes.find_pipe_by_name(&ascii_to_utf16("fixpipe")).unwrap();
        assert_eq!(h.pipes.pipes.get(pipe_id).unwrap().waiters, vec![w2]);

        // DISCONNECT -> IMPERSONATE fails -> LISTEN (async_id: None) returns STATUS_PIPE_LISTENING and wakes w2.
        h.pipes
            .handle_pipe_ioctl(
                srv_obj,
                FSCTL_PIPE_DISCONNECT,
                None,
                &[],
                0,
                h.srv_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(
            h.pipes
                .handle_pipe_ioctl(
                    srv_obj,
                    FSCTL_PIPE_IMPERSONATE,
                    None,
                    &[],
                    0,
                    h.srv_tid,
                    &mut h.store,
                    &mut h.fds,
                    &mut h.async_io,
                    &mut h.sync,
                    &mut h.select,
                    &mut h.completions,
                    &mut h.procs,
                    &mut h.threads,
                    &mut h.tokens,
                )
                .unwrap_err(),
            STATUS_INVALID_PIPE_STATE
        );
        let (relisten_st, _, _) = h
            .pipes
            .handle_pipe_ioctl(
                srv_obj,
                FSCTL_PIPE_LISTEN,
                None,
                &[],
                0,
                h.srv_tid,
                &mut h.store,
                &mut h.fds,
                &mut h.async_io,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                &mut h.tokens,
            )
            .unwrap();
        assert_eq!(relisten_st, STATUS_PIPE_LISTENING);
        assert_eq!(h.async_status(w2).0, STATUS_SUCCESS);
    }
}
