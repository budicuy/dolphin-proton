use std::collections::{HashMap, VecDeque};
use std::os::fd::{AsRawFd, OwnedFd};

use crate::protocol::{
    FILE_DEVICE_CONSOLE, FILE_READ_DATA, FILE_SYNCHRONOUS_IO_NONALERT, FILE_WRITE_DATA,
    GetNextConsoleRequestReply, GetNextConsoleRequestRequest, IOCTL_CONDRV_ACTIVATE,
    IOCTL_CONDRV_BIND_PID, IOCTL_CONDRV_CLOSE_OUTPUT, IOCTL_CONDRV_CTRL_EVENT, IOCTL_CONDRV_FLUSH,
    IOCTL_CONDRV_GET_PROCESS_LIST, IOCTL_CONDRV_INIT_OUTPUT, IOCTL_CONDRV_IS_UNIX,
    IOCTL_CONDRV_PEEK, IOCTL_CONDRV_READ_CONSOLE, IOCTL_CONDRV_READ_CONSOLE_CONTROL,
    IOCTL_CONDRV_READ_FILE, IOCTL_CONDRV_READ_INPUT, IOCTL_CONDRV_SETUP_INPUT,
    IOCTL_CONDRV_WRITE_FILE, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW,
    STATUS_BUFFER_TOO_SMALL, STATUS_CANCELLED, STATUS_INVALID_DEVICE_REQUEST,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_NOT_FOUND,
    STATUS_NOT_IMPLEMENTED, STATUS_PENDING, STATUS_SUCCESS, errno_to_ntstatus,
};
use crate::registry::ascii_to_utf16;
use crate::standalone::async_io::{AsyncEngine, AsyncId};
use crate::standalone::completion::CompletionEngine;
use crate::standalone::fd::{
    FD_TYPE_CHAR, FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL, FILE_FS_DEVICE_INFORMATION_CLASS,
    FdCore, FdId, FdOwner,
};
use crate::standalone::namespace::Namespace;
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};
use crate::standalone::process::{ProcessTable, Slab, resolve_handle};
use crate::standalone::select::{SelectEngine, WaitWakeup};
use crate::standalone::sync::{InprocSyncHandle, SyncEngine};
use crate::standalone::thread::ThreadTable;

pub const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
pub const CTRL_C_EVENT: i32 = 0;
pub const CTRL_BREAK_EVENT: i32 = 1;

pub type ConsoleId = usize;
pub type ConsoleServerId = usize;
pub type ScreenBufferId = usize;
pub type ConsoleInputId = usize;
pub type ConsoleOutputId = usize;

/// Subpaths supported under `\Device\ConDrv`, `<server>`, and `<console>`/`<connection>`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ConDrvSubpath {
    Server,
    Console,
    Reference,
    Input,
    Output,
    CurrentIn,
    CurrentOut,
    Connect,
    ScreenBuffer,
}

/// Wine C v932 `is_blocking_read_ioctl` (`server/console.c:977`).
#[inline]
pub fn is_blocking_read_ioctl(code: u32) -> bool {
    matches!(
        code,
        IOCTL_CONDRV_READ_INPUT
            | IOCTL_CONDRV_READ_CONSOLE
            | IOCTL_CONDRV_READ_CONSOLE_CONTROL
            | IOCTL_CONDRV_READ_FILE
    )
}

/// Result of a console read/write/ioctl operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleIoOutcome {
    /// Completed immediately (e.g. control ioctl or bare Unix FD passthrough).
    Immediate {
        status: u32,
        result: u32,
        data: Vec<u8>,
        wakeups: Vec<WaitWakeup>,
    },
    /// Queued onto the attached `ConsoleServer` for asynchronous completion.
    Pending { wakeups: Vec<WaitWakeup> },
}

/// Result of `handle_get_next_console_request`.
pub struct NextConsoleRequest {
    pub reply: GetNextConsoleRequestReply,
    pub payload: Vec<u8>,
    pub wakeups: Vec<WaitWakeup>,
}

/// Error from `handle_get_next_console_request`, carrying `out_size` for `STATUS_BUFFER_OVERFLOW`
/// and any `wakeups` emitted while completing the previous request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextConsoleRequestError {
    pub status: u32,
    pub out_size: u32,
    pub wakeups: Vec<WaitWakeup>,
}

/// Async metadata passed to `handle_console_{read,write,ioctl}` when backed by `ConsoleServer`.
#[derive(Debug, Copy, Clone)]
pub struct ConsoleAsyncInfo {
    pub async_id: AsyncId,
    pub async_obj: ObjectId,
    pub in_size: u32,
    pub out_size: u32,
}

struct ConsoleHostIoctl {
    code: u32,
    output: u32,
    async_id: Option<AsyncId>,
    async_obj: Option<ObjectId>,
    in_size: u32,
    out_size: u32,
}

struct ConsoleServer {
    obj: ObjectId,
    sync: Option<InprocSyncHandle>,
    fd_id: FdId,
    console_idx: Option<ConsoleId>,
    queue: VecDeque<ConsoleHostIoctl>,
    read_queue: VecDeque<ConsoleHostIoctl>,
    busy: bool,
    once_input: bool,
    term_fd: Option<OwnedFd>,
    orig_termios: Option<libc::termios>,
}

struct Console {
    obj: ObjectId,
    sync: Option<InprocSyncHandle>,
    fd_id: FdId,
    renderer_tid: Option<u32>,
    active_idx: Option<ScreenBufferId>,
    active_obj: Option<ObjectId>,
    server_idx: Option<ConsoleServerId>,
    last_id: u32,
    screen_buffers: Vec<ScreenBufferId>,
    inputs: Vec<ConsoleInputId>,
    outputs: Vec<ConsoleOutputId>,
}

struct ScreenBuffer {
    obj: ObjectId,
    console_idx: Option<ConsoleId>,
    id: u32,
    fd_id: FdId,
}

struct ConsoleInput {
    obj: ObjectId,
    console_idx: Option<ConsoleId>,
    fd_id: FdId,
}

struct ConsoleOutput {
    obj: ObjectId,
    console_idx: Option<ConsoleId>,
    fd_id: FdId,
}

/// Standalone `\Device\ConDrv` console engine matching Wine C v932 `server/console.c`.
pub struct ConsoleEngine {
    device_obj: Option<ObjectId>,
    consoles: Slab<Console>,
    servers: Slab<ConsoleServer>,
    screen_buffers: Slab<ScreenBuffer>,
    inputs: Slab<ConsoleInput>,
    outputs: Slab<ConsoleOutput>,
    /// Tracks `console_connection` objects (represented with `ObjectKind::ConsoleDevice`).
    connections: HashMap<ObjectId, FdId>,
    next_conn_id: usize,
}

impl Default for ConsoleEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn eq_ascii_utf16(u: &[u16], s: &str) -> bool {
    u.len() == s.len() && u.iter().zip(s.bytes()).all(|(&a, b)| a == b as u16)
}

fn restore_and_close_term(server: &mut ConsoleServer) {
    if let Some(fd) = server.term_fd.take() {
        if let Some(termios) = server.orig_termios.take() {
            unsafe {
                libc::tcsetattr(fd.as_raw_fd(), libc::TCSANOW, &termios);
            }
        }
        drop(fd);
    }
}

impl ConsoleEngine {
    pub fn new() -> Self {
        Self {
            device_obj: None,
            consoles: Slab::default(),
            servers: Slab::default(),
            screen_buffers: Slab::default(),
            inputs: Slab::default(),
            outputs: Slab::default(),
            connections: HashMap::new(),
            next_conn_id: 1,
        }
    }

    /// Creates `\Device\ConDrv` as a permanent device object in the NT namespace.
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
            ObjectKind::ConsoleDevice,
            ObjectTypeId::Device,
            true,
            Vec::new(),
        );
        if let Err(e) = ns.insert_named(store, device_dir, ascii_to_utf16("ConDrv"), dev_obj, true) {
            store.make_temporary(dev_obj);
            let _ = store.release(dev_obj);
            return Err(e);
        }
        self.device_obj = Some(dev_obj);
        Ok(dev_obj)
    }

    pub fn device_obj(&self) -> Option<ObjectId> {
        self.device_obj
    }

    pub fn is_connection(&self, obj: ObjectId) -> bool {
        self.connections.contains_key(&obj)
    }

    /// Matches exact Wine C v932 `\Device\ConDrv` subpath names (`server/console.c`).
    /// `"Connection"` maps to `ConDrvSubpath::Connect`.
    pub fn lookup_condrv_subpath(name_utf16: &[u16]) -> Option<ConDrvSubpath> {
        if eq_ascii_utf16(name_utf16, "Server") {
            Some(ConDrvSubpath::Server)
        } else if eq_ascii_utf16(name_utf16, "Console") {
            Some(ConDrvSubpath::Console)
        } else if eq_ascii_utf16(name_utf16, "Reference") {
            Some(ConDrvSubpath::Reference)
        } else if eq_ascii_utf16(name_utf16, "Input") {
            Some(ConDrvSubpath::Input)
        } else if eq_ascii_utf16(name_utf16, "Output") {
            Some(ConDrvSubpath::Output)
        } else if eq_ascii_utf16(name_utf16, "CurrentIn") {
            Some(ConDrvSubpath::CurrentIn)
        } else if eq_ascii_utf16(name_utf16, "CurrentOut") {
            Some(ConDrvSubpath::CurrentOut)
        } else if eq_ascii_utf16(name_utf16, "Connection") {
            Some(ConDrvSubpath::Connect)
        } else if eq_ascii_utf16(name_utf16, "ScreenBuffer") {
            Some(ConDrvSubpath::ScreenBuffer)
        } else {
            None
        }
    }

    pub fn console_fd(&self, console_idx: ConsoleId) -> Option<FdId> {
        self.consoles.get(console_idx).map(|c| c.fd_id)
    }

    pub fn console_server_fd(&self, server_idx: ConsoleServerId) -> Option<FdId> {
        self.servers.get(server_idx).map(|s| s.fd_id)
    }

    pub fn screen_buffer_fd(&self, sb_idx: ScreenBufferId) -> Option<FdId> {
        self.screen_buffers.get(sb_idx).map(|sb| sb.fd_id)
    }

    pub fn console_input_fd(&self, ci_idx: ConsoleInputId) -> Option<FdId> {
        self.inputs.get(ci_idx).map(|ci| ci.fd_id)
    }

    pub fn console_output_fd(&self, co_idx: ConsoleOutputId) -> Option<FdId> {
        self.outputs.get(co_idx).map(|co| co.fd_id)
    }

    /// Returns the FD associated with any console object (`Console`, `ConsoleServer`,
    /// `ScreenBuffer`, `ConsoleInput`, `ConsoleOutput`, or `ConsoleConnection`).
    pub fn object_fd(&self, store: &ObjectStore, obj: ObjectId) -> Option<FdId> {
        if let Some(&fd_id) = self.connections.get(&obj) {
            return Some(fd_id);
        }
        match store.get(obj)?.kind {
            ObjectKind::Console(idx) => self.console_fd(idx),
            ObjectKind::ConsoleServer(idx) => self.console_server_fd(idx),
            ObjectKind::ScreenBuffer(idx) => self.screen_buffer_fd(idx),
            ObjectKind::ConsoleInput(idx) => self.console_input_fd(idx),
            ObjectKind::ConsoleOutput(idx) => self.console_output_fd(idx),
            _ => None,
        }
    }

    /// `console_get_sync`: ensures conhost's input thread is started via `IOCTL_CONDRV_PEEK`
    /// on first wait (`server/console.c:455`).
    pub fn ensure_input_started(
        &mut self,
        console_obj: ObjectId,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(ObjectKind::Console(cidx)) = store.get(console_obj).map(|h| &h.kind) else {
            return Vec::new();
        };
        let Some(sidx) = self.consoles.get(*cidx).and_then(|c| c.server_idx) else {
            return Vec::new();
        };
        let should_peek = self
            .servers
            .get_mut(sidx)
            .is_some_and(|s| {
                if s.once_input {
                    false
                } else {
                    s.once_input = true;
                    s.term_fd.is_none()
                }
            });
        if should_peek {
            self.queue_host_ioctl(sidx, IOCTL_CONDRV_PEEK, 0, None, store, sync, select)
        } else {
            Vec::new()
        }
    }

    /// `console_get_volume_info` (`server/console.c:478`).
    pub fn get_volume_info(info_class: u32, max_reply: usize) -> Result<Vec<u8>, u32> {
        if info_class == FILE_FS_DEVICE_INFORMATION_CLASS {
            if max_reply < 8 {
                return Err(STATUS_BUFFER_TOO_SMALL);
            }
            let mut buf = Vec::with_capacity(8);
            buf.extend_from_slice(&FILE_DEVICE_CONSOLE.to_ne_bytes());
            buf.extend_from_slice(&FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL.to_ne_bytes());
            Ok(buf)
        } else {
            Err(STATUS_NOT_IMPLEMENTED)
        }
    }

    fn signal_server(
        &self,
        sidx: ConsoleServerId,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(srv) = self.servers.get(sidx) else {
            return Vec::new();
        };
        if let Some(h) = &srv.sync {
            sync.signal_inproc(h);
        }
        select.mark_object_signaled(srv.obj, store, sync)
    }

    fn reset_server(
        &self,
        sidx: ConsoleServerId,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) {
        let Some(srv) = self.servers.get(sidx) else {
            return;
        };
        if let Some(h) = &srv.sync {
            sync.reset_inproc(h);
        }
        select.clear_object_signaled(srv.obj);
    }

    fn signal_console(
        &self,
        cidx: ConsoleId,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(con) = self.consoles.get(cidx) else {
            return Vec::new();
        };
        if let Some(h) = &con.sync {
            sync.signal_inproc(h);
        }
        select.mark_object_signaled(con.obj, store, sync)
    }

    fn reset_console(
        &self,
        cidx: ConsoleId,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) {
        let Some(con) = self.consoles.get(cidx) else {
            return;
        };
        if let Some(h) = &con.sync {
            sync.reset_inproc(h);
        }
        select.clear_object_signaled(con.obj);
    }

    #[allow(clippy::too_many_arguments)]
    fn queue_host_ioctl(
        &mut self,
        sidx: ConsoleServerId,
        code: u32,
        output: u32,
        async_info: Option<ConsoleAsyncInfo>,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(srv) = self.servers.get_mut(sidx) else {
            return Vec::new();
        };
        let (async_id, async_obj, in_size, out_size) = match async_info {
            Some(info) => {
                store.grab(info.async_obj);
                (Some(info.async_id), Some(info.async_obj), info.in_size, info.out_size)
            }
            None => (None, None, 0, 0),
        };
        srv.queue.push_back(ConsoleHostIoctl {
            code,
            output,
            async_id,
            async_obj,
            in_size,
            out_size,
        });
        self.signal_server(sidx, store, sync, select)
    }

    #[allow(clippy::too_many_arguments)]
    fn terminate_host_ioctl(
        call: ConsoleHostIoctl,
        status: u32,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        if let (Some(aid), Some(aobj)) = (call.async_id, call.async_obj) {
            wakeups.extend(asyncs.terminate_async(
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
            if !asyncs.handoff_result_ref(aid) {
                asyncs.release_async_obj_ref(aobj, store, sync, select, completions);
            }
        }
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    fn disconnect_console_server(
        &mut self,
        sidx: ConsoleServerId,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let (pending, reads, console_idx) = {
            let Some(srv) = self.servers.get_mut(sidx) else {
                return wakeups;
            };
            restore_and_close_term(srv);
            let pending: Vec<_> = srv.queue.drain(..).collect();
            let reads: Vec<_> = srv.read_queue.drain(..).collect();
            let cidx = srv.console_idx.take();
            (pending, reads, cidx)
        };
        for call in pending {
            wakeups.extend(Self::terminate_host_ioctl(
                call,
                STATUS_CANCELLED,
                store,
                sync,
                select,
                asyncs,
                completions,
                procs,
                threads,
            ));
        }
        for call in reads {
            wakeups.extend(Self::terminate_host_ioctl(
                call,
                STATUS_CANCELLED,
                store,
                sync,
                select,
                asyncs,
                completions,
                procs,
                threads,
            ));
        }
        if let Some(cidx) = console_idx {
            if let Some(con) = self.consoles.get_mut(cidx) {
                con.server_idx = None;
            }
            wakeups.extend(self.signal_server(sidx, store, sync, select));
        }
        wakeups
    }

    fn set_active_screen_buffer(
        &mut self,
        cidx: ConsoleId,
        sb_idx: ScreenBufferId,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let (sb_obj, sb_id) = match self.screen_buffers.get(sb_idx) {
            Some(sb) => (sb.obj, sb.id),
            None => return Vec::new(),
        };
        let (old_active, server_idx) = match self.consoles.get_mut(cidx) {
            Some(con) => {
                if con.active_idx == Some(sb_idx) {
                    return Vec::new();
                }
                store.grab(sb_obj);
                con.active_idx = Some(sb_idx);
                let old = con.active_obj.replace(sb_obj);
                (old, con.server_idx)
            }
            None => return Vec::new(),
        };
        if let Some(old_obj) = old_active {
            let _ = store.release(old_obj);
        }
        if let Some(sidx) = server_idx {
            self.queue_host_ioctl(sidx, IOCTL_CONDRV_ACTIVATE, sb_id, None, store, sync, select)
        } else {
            Vec::new()
        }
    }

    fn create_console_inner(
        &mut self,
        unix_in_fd: Option<OwnedFd>,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
    ) -> (ConsoleId, ObjectId) {
        let con_sync = sync.create_internal_sync(true, false);
        let cidx = self.consoles.insert(Console {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            sync: con_sync,
            fd_id: 0,
            renderer_tid: None,
            active_idx: None,
            active_obj: None,
            server_idx: None,
            last_id: 0,
            screen_buffers: Vec::new(),
            inputs: Vec::new(),
            outputs: Vec::new(),
        });
        let fd_id = match unix_in_fd {
            Some(ufd) => fds.create_anonymous_fd(
                ufd,
                FdOwner::Console(cidx),
                FILE_SYNCHRONOUS_IO_NONALERT,
                true,
                sync,
            ),
            None => {
                let id = fds.alloc_pseudo_fd(
                    FdOwner::Console(cidx),
                    FILE_SYNCHRONOUS_IO_NONALERT,
                    sync,
                );
                fds.set_fd_type(id, FD_TYPE_CHAR);
                fds.allow_caching(id);
                id
            }
        };
        let obj = store.insert(
            ObjectKind::Console(cidx),
            ObjectTypeId::File,
            false,
            Vec::new(),
        );
        if let Some(con) = self.consoles.get_mut(cidx) {
            con.obj = obj;
            con.fd_id = fd_id;
        }
        (cidx, obj)
    }

    fn create_screen_buffer_inner(
        &mut self,
        cidx: ConsoleId,
        unix_out_fd: Option<OwnedFd>,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Result<(ScreenBufferId, ObjectId, Vec<WaitWakeup>), u32> {
        let (buf_id, server_idx, needs_activate) = {
            let con = self.consoles.get_mut(cidx).ok_or(STATUS_INVALID_HANDLE)?;
            if con.last_id == u32::MAX {
                return Err(STATUS_NO_MEMORY);
            }
            con.last_id += 1;
            (con.last_id, con.server_idx, con.active_idx.is_none())
        };
        let sb_idx = self.screen_buffers.insert(ScreenBuffer {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            console_idx: Some(cidx),
            id: buf_id,
            fd_id: 0,
        });
        let fd_id = match unix_out_fd {
            Some(ufd) => fds.create_anonymous_fd(
                ufd,
                FdOwner::ScreenBuffer(sb_idx),
                FILE_SYNCHRONOUS_IO_NONALERT,
                true,
                sync,
            ),
            None => {
                let id = fds.alloc_pseudo_fd(
                    FdOwner::ScreenBuffer(sb_idx),
                    FILE_SYNCHRONOUS_IO_NONALERT,
                    sync,
                );
                fds.set_fd_type(id, FD_TYPE_CHAR);
                fds.allow_caching(id);
                id
            }
        };
        let sb_obj = store.insert(
            ObjectKind::ScreenBuffer(sb_idx),
            ObjectTypeId::File,
            false,
            Vec::new(),
        );
        if let Some(sb) = self.screen_buffers.get_mut(sb_idx) {
            sb.obj = sb_obj;
            sb.fd_id = fd_id;
        }
        if let Some(con) = self.consoles.get_mut(cidx) {
            con.screen_buffers.push(sb_idx);
        }
        let mut wakeups = Vec::new();
        if let Some(sidx) = server_idx {
            wakeups.extend(self.queue_host_ioctl(
                sidx,
                IOCTL_CONDRV_INIT_OUTPUT,
                buf_id,
                None,
                store,
                sync,
                select,
            ));
        }
        if needs_activate {
            wakeups.extend(self.set_active_screen_buffer(cidx, sb_idx, store, sync, select));
        }
        Ok((sb_idx, sb_obj, wakeups))
    }

    fn create_console_server_inner(
        &mut self,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
    ) -> (ConsoleServerId, ObjectId) {
        // Initially signaled matching `create_internal_sync(1, 1)` (`server/console.c:965`).
        let srv_sync = sync.create_internal_sync(true, true);
        let sidx = self.servers.insert(ConsoleServer {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            sync: srv_sync,
            fd_id: 0,
            console_idx: None,
            queue: VecDeque::new(),
            read_queue: VecDeque::new(),
            busy: false,
            once_input: false,
            term_fd: None,
            orig_termios: None,
        });
        let fd_id = fds.alloc_pseudo_fd(
            FdOwner::ConsoleServer(sidx),
            FILE_SYNCHRONOUS_IO_NONALERT,
            sync,
        );
        fds.set_fd_type(fd_id, FD_TYPE_CHAR);
        fds.allow_caching(fd_id);
        let obj = store.insert(
            ObjectKind::ConsoleServer(sidx),
            ObjectTypeId::File,
            false,
            Vec::new(),
        );
        if let Some(srv) = self.servers.get_mut(sidx) {
            srv.obj = obj;
            srv.fd_id = fd_id;
        }
        (sidx, obj)
    }

    fn create_console_connection_inner(
        &mut self,
        attach_console_obj: Option<ObjectId>,
        pid: u32,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        procs: &mut ProcessTable,
    ) -> Result<ObjectId, u32> {
        let proc = procs.get_mut(pid).ok_or(STATUS_INVALID_HANDLE)?;
        if proc.console.is_some() {
            return Err(STATUS_ACCESS_DENIED);
        }
        let conn_id = self.next_conn_id;
        self.next_conn_id = self.next_conn_id.wrapping_add(1).max(1);
        let fd_id = fds.alloc_pseudo_fd(FdOwner::DeviceFile(conn_id), 0, sync);
        fds.set_fd_type(fd_id, FD_TYPE_CHAR);
        let conn_obj = store.insert(
            ObjectKind::ConsoleDevice,
            ObjectTypeId::Device,
            false,
            Vec::new(),
        );
        self.connections.insert(conn_obj, fd_id);
        if let Some(con_obj) = attach_console_obj {
            store.grab(con_obj);
            proc.console = Some(con_obj);
        }
        Ok(conn_obj)
    }

    /// Creates a bare console attached directly to Unix pipe/TTY FDs (no `ConsoleServer`).
    #[allow(clippy::too_many_arguments)]
    pub fn create_bare_console(
        &mut self,
        unix_in_fd: Option<OwnedFd>,
        unix_out_fd: Option<OwnedFd>,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Result<(ObjectId, ObjectId), u32> {
        let (cidx, con_obj) = self.create_console_inner(unix_in_fd, store, fds, sync);
        let (_sb_idx, sb_obj, _w) =
            self.create_screen_buffer_inner(cidx, unix_out_fd, store, fds, sync, select)?;
        Ok((con_obj, sb_obj))
    }

    /// Opens a `\Device\ConDrv` object or subpath (`server/console.c`).
    #[allow(clippy::too_many_arguments)]
    pub fn open_console_object(
        &mut self,
        target_obj: ObjectId,
        subpath: Option<ConDrvSubpath>,
        access: u32,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        procs: &mut ProcessTable,
        cur_pid: u32,
    ) -> Result<(ObjectId, Vec<WaitWakeup>), u32> {
        // Case 1: Opening relative to a `ConsoleConnection`
        if self.connections.contains_key(&target_obj) {
            return match subpath {
                None => {
                    store.grab(target_obj);
                    Ok((target_obj, Vec::new()))
                }
                Some(ConDrvSubpath::Reference) => {
                    let con_obj = procs
                        .get(cur_pid)
                        .and_then(|p| p.console)
                        .ok_or(STATUS_INVALID_HANDLE)?;
                    store.grab(con_obj);
                    Ok((con_obj, Vec::new()))
                }
                _ => Err(STATUS_NOT_FOUND),
            };
        }

        let kind = store
            .get(target_obj)
            .map(|h| h.kind.clone())
            .ok_or(STATUS_INVALID_HANDLE)?;

        match (kind, subpath) {
            // `\Device\ConDrv` with no subpath -> open current console input or active output
            (ObjectKind::ConsoleDevice, None) => {
                let mapped = ObjectTypeId::Device.map_access(access);
                let is_output = (mapped & FILE_WRITE_DATA) != 0;
                let con_obj = procs
                    .get(cur_pid)
                    .and_then(|p| p.console)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                if is_output && (mapped & FILE_READ_DATA) != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if is_output {
                    let ObjectKind::Console(cidx) = store.get(con_obj).unwrap().kind else {
                        return Err(STATUS_INVALID_HANDLE);
                    };
                    let active_obj = self
                        .consoles
                        .get(cidx)
                        .and_then(|c| c.active_obj)
                        .ok_or(STATUS_INVALID_HANDLE)?;
                    store.grab(active_obj);
                    Ok((active_obj, Vec::new()))
                } else {
                    store.grab(con_obj);
                    Ok((con_obj, Vec::new()))
                }
            }
            // `\Device\ConDrv\Server`
            (ObjectKind::ConsoleDevice, Some(ConDrvSubpath::Server)) => {
                let (_sidx, srv_obj) = self.create_console_server_inner(store, fds, sync);
                Ok((srv_obj, Vec::new()))
            }
            // `\Device\ConDrv\Console`
            (ObjectKind::ConsoleDevice, Some(ConDrvSubpath::Console)) => {
                store.grab(target_obj);
                Ok((target_obj, Vec::new()))
            }
            // `\Device\ConDrv\Connection`
            (ObjectKind::ConsoleDevice, Some(ConDrvSubpath::Connect)) => {
                let conn_obj = self.create_console_connection_inner(
                    None, cur_pid, store, fds, sync, procs,
                )?;
                Ok((conn_obj, Vec::new()))
            }
            // `\Device\ConDrv\CurrentIn`
            (ObjectKind::ConsoleDevice, Some(ConDrvSubpath::CurrentIn)) => {
                let con_obj = procs
                    .get(cur_pid)
                    .and_then(|p| p.console)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                store.grab(con_obj);
                Ok((con_obj, Vec::new()))
            }
            // `\Device\ConDrv\CurrentOut`
            (ObjectKind::ConsoleDevice, Some(ConDrvSubpath::CurrentOut)) => {
                let con_obj = procs
                    .get(cur_pid)
                    .and_then(|p| p.console)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                let ObjectKind::Console(cidx) = store.get(con_obj).unwrap().kind else {
                    return Err(STATUS_INVALID_HANDLE);
                };
                let active_obj = self
                    .consoles
                    .get(cidx)
                    .and_then(|c| c.active_obj)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                store.grab(active_obj);
                Ok((active_obj, Vec::new()))
            }
            // `\Device\ConDrv\Input`
            (ObjectKind::ConsoleDevice, Some(ConDrvSubpath::Input)) => {
                let con_obj = procs
                    .get(cur_pid)
                    .and_then(|p| p.console)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                let ObjectKind::Console(cidx) = store.get(con_obj).unwrap().kind else {
                    return Err(STATUS_INVALID_HANDLE);
                };
                let ci_idx = self.inputs.insert(ConsoleInput {
                    obj: ObjectId {
                        index: 0,
                        generation: 0,
                    },
                    console_idx: Some(cidx),
                    fd_id: 0,
                });
                let fd_id = fds.alloc_pseudo_fd(
                    FdOwner::ConsoleInput(ci_idx),
                    FILE_SYNCHRONOUS_IO_NONALERT,
                    sync,
                );
                fds.set_fd_type(fd_id, FD_TYPE_CHAR);
                let ci_obj = store.insert(
                    ObjectKind::ConsoleInput(ci_idx),
                    ObjectTypeId::Device,
                    false,
                    Vec::new(),
                );
                if let Some(ci) = self.inputs.get_mut(ci_idx) {
                    ci.obj = ci_obj;
                    ci.fd_id = fd_id;
                }
                if let Some(con) = self.consoles.get_mut(cidx) {
                    con.inputs.push(ci_idx);
                }
                Ok((ci_obj, Vec::new()))
            }
            // `\Device\ConDrv\Output`
            (ObjectKind::ConsoleDevice, Some(ConDrvSubpath::Output)) => {
                let con_obj = procs
                    .get(cur_pid)
                    .and_then(|p| p.console)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                let ObjectKind::Console(cidx) = store.get(con_obj).unwrap().kind else {
                    return Err(STATUS_INVALID_HANDLE);
                };
                let co_idx = self.outputs.insert(ConsoleOutput {
                    obj: ObjectId {
                        index: 0,
                        generation: 0,
                    },
                    console_idx: Some(cidx),
                    fd_id: 0,
                });
                let fd_id = fds.alloc_pseudo_fd(
                    FdOwner::ConsoleOutput(co_idx),
                    FILE_SYNCHRONOUS_IO_NONALERT,
                    sync,
                );
                fds.set_fd_type(fd_id, FD_TYPE_CHAR);
                let co_obj = store.insert(
                    ObjectKind::ConsoleOutput(co_idx),
                    ObjectTypeId::Device,
                    false,
                    Vec::new(),
                );
                if let Some(co) = self.outputs.get_mut(co_idx) {
                    co.obj = co_obj;
                    co.fd_id = fd_id;
                }
                if let Some(con) = self.consoles.get_mut(cidx) {
                    con.outputs.push(co_idx);
                }
                Ok((co_obj, Vec::new()))
            }
            // `\Device\ConDrv\ScreenBuffer`
            (ObjectKind::ConsoleDevice, Some(ConDrvSubpath::ScreenBuffer)) => {
                let con_obj = procs
                    .get(cur_pid)
                    .and_then(|p| p.console)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                let ObjectKind::Console(cidx) = store.get(con_obj).unwrap().kind else {
                    return Err(STATUS_INVALID_HANDLE);
                };
                let (_sb_idx, sb_obj, wakeups) =
                    self.create_screen_buffer_inner(cidx, None, store, fds, sync, select)?;
                Ok((sb_obj, wakeups))
            }
            // `<server>\Reference`: binds a new `Console` + initial `ScreenBuffer` to `ConsoleServer`.
            (ObjectKind::ConsoleServer(sidx), Some(ConDrvSubpath::Reference)) => {
                if self.servers.get(sidx).and_then(|s| s.console_idx).is_some() {
                    return Err(STATUS_INVALID_HANDLE);
                }
                let (cidx, con_obj) = self.create_console_inner(None, store, fds, sync);
                let (_sb_idx, sb_obj, wakeups) = match self
                    .create_screen_buffer_inner(cidx, None, store, fds, sync, select)
                {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = store.release(con_obj);
                        return Err(e);
                    }
                };
                let _ = store.release(sb_obj); // console.active_obj owns the ref now
                if let Some(con) = self.consoles.get_mut(cidx) {
                    con.server_idx = Some(sidx);
                }
                if let Some(srv) = self.servers.get_mut(sidx) {
                    srv.console_idx = Some(cidx);
                    if srv.queue.is_empty() {
                        self.reset_server(sidx, sync, select);
                    }
                }
                // Match Wine C v932 `server/console.c:925-935`: no `IOCTL_CONDRV_INIT_OUTPUT`
                // is queued when creating the console's initial screen buffer on `Reference`.
                Ok((con_obj, wakeups))
            }
            // `<console>\Connection`
            (ObjectKind::Console(_), Some(ConDrvSubpath::Connect)) => {
                let conn_obj = self.create_console_connection_inner(
                    Some(target_obj),
                    cur_pid,
                    store,
                    fds,
                    sync,
                    procs,
                )?;
                Ok((conn_obj, Vec::new()))
            }
            // Re-opening existing console objects directly
            (
                ObjectKind::Console(_)
                | ObjectKind::ConsoleServer(_)
                | ObjectKind::ScreenBuffer(_)
                | ObjectKind::ConsoleInput(_)
                | ObjectKind::ConsoleOutput(_),
                None,
            ) => {
                store.grab(target_obj);
                Ok((target_obj, Vec::new()))
            }
            _ => Err(STATUS_NOT_FOUND),
        }
    }

    /// Reads from a `Console` or `ConsoleInput` object (bare Unix FD passthrough or `IOCTL_CONDRV_READ_FILE`).
    #[allow(clippy::too_many_arguments)]
    pub fn handle_console_read(
        &mut self,
        obj: ObjectId,
        max_len: usize,
        async_info: Option<ConsoleAsyncInfo>,
        store: &mut ObjectStore,
        fds: &FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        procs: &ProcessTable,
        cur_pid: u32,
    ) -> Result<ConsoleIoOutcome, u32> {
        let cidx = self.resolve_console_for_input(obj, store, procs, cur_pid)?;
        let (fd_id, server_idx) = {
            let con = self.consoles.get(cidx).ok_or(STATUS_INVALID_HANDLE)?;
            (con.fd_id, con.server_idx)
        };
        if let Some(sidx) = server_idx {
            let wakeups = self.queue_host_ioctl(
                sidx,
                IOCTL_CONDRV_READ_FILE,
                0,
                async_info,
                store,
                sync,
                select,
            );
            return Ok(ConsoleIoOutcome::Pending { wakeups });
        }
        if let Some(raw_fd) = fds.get_unix_fd(fd_id) {
            let mut buf = vec![0u8; max_len];
            let n = unsafe {
                libc::read(raw_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
            };
            if n < 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                return Err(errno_to_ntstatus(err));
            }
            buf.truncate(n as usize);
            return Ok(ConsoleIoOutcome::Immediate {
                status: STATUS_SUCCESS,
                result: n as u32,
                data: buf,
                wakeups: Vec::new(),
            });
        }
        Err(STATUS_INVALID_HANDLE)
    }

    /// Writes to a `ScreenBuffer` or `ConsoleOutput` object (bare Unix FD passthrough or `IOCTL_CONDRV_WRITE_FILE`).
    #[allow(clippy::too_many_arguments)]
    pub fn handle_console_write(
        &mut self,
        obj: ObjectId,
        data: &[u8],
        async_info: Option<ConsoleAsyncInfo>,
        store: &mut ObjectStore,
        fds: &FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        procs: &ProcessTable,
        cur_pid: u32,
    ) -> Result<ConsoleIoOutcome, u32> {
        let sb_idx = self.resolve_screen_buffer_for_output(obj, store, procs, cur_pid)?;
        let (cidx, sb_id, fd_id) = {
            let sb = self
                .screen_buffers
                .get(sb_idx)
                .ok_or(STATUS_INVALID_HANDLE)?;
            (sb.console_idx.ok_or(STATUS_INVALID_HANDLE)?, sb.id, sb.fd_id)
        };
        let server_idx = self.consoles.get(cidx).and_then(|c| c.server_idx);
        if let Some(sidx) = server_idx {
            let wakeups = self.queue_host_ioctl(
                sidx,
                IOCTL_CONDRV_WRITE_FILE,
                sb_id,
                async_info,
                store,
                sync,
                select,
            );
            return Ok(ConsoleIoOutcome::Pending { wakeups });
        }
        if let Some(raw_fd) = fds.get_unix_fd(fd_id) {
            let n = unsafe {
                libc::write(raw_fd, data.as_ptr() as *const libc::c_void, data.len())
            };
            if n < 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                return Err(errno_to_ntstatus(err));
            }
            return Ok(ConsoleIoOutcome::Immediate {
                status: STATUS_SUCCESS,
                result: n as u32,
                data: Vec::new(),
                wakeups: Vec::new(),
            });
        }
        Err(STATUS_INVALID_HANDLE)
    }

    /// Flushes a `Console` or `ConsoleInput` object (`IOCTL_CONDRV_FLUSH`, fire-and-forget).
    #[allow(clippy::too_many_arguments)]
    pub fn handle_console_flush(
        &mut self,
        obj: ObjectId,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        procs: &ProcessTable,
        cur_pid: u32,
    ) -> Result<Vec<WaitWakeup>, u32> {
        let cidx = self.resolve_console_for_input(obj, store, procs, cur_pid)?;
        let server_idx = self
            .consoles
            .get(cidx)
            .and_then(|c| c.server_idx)
            .ok_or(STATUS_INVALID_HANDLE)?;
        Ok(self.queue_host_ioctl(server_idx, IOCTL_CONDRV_FLUSH, 0, None, store, sync, select))
    }

    /// Dispatches `IOCTL_CONDRV_*` on `Console`, `ConsoleInput`, `ScreenBuffer`,
    /// `ConsoleOutput`, `ConsoleServer`, or `ConsoleConnection`.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_console_ioctl(
        &mut self,
        obj: ObjectId,
        code: u32,
        in_data: &[u8],
        max_reply_size: usize,
        async_info: Option<ConsoleAsyncInfo>,
        store: &mut ObjectStore,
        fds: &FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        cur_tid: u32,
    ) -> Result<ConsoleIoOutcome, u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;

        // Connection object: `IOCTL_CONDRV_BIND_PID`
        if self.connections.contains_key(&obj) {
            if code == IOCTL_CONDRV_BIND_PID {
                if in_data.len() != 4 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if procs.get(cur_pid).is_some_and(|p| p.console.is_some()) {
                    return Err(STATUS_INVALID_HANDLE);
                }
                let mut pid = u32::from_ne_bytes(in_data[..4].try_into().unwrap());
                if pid == ATTACH_PARENT_PROCESS {
                    pid = procs.get(cur_pid).map(|p| p.parent_id).unwrap_or(0);
                }
                let target_console = procs
                    .get(pid)
                    .ok_or(STATUS_INVALID_PARAMETER)?
                    .console
                    .ok_or(STATUS_ACCESS_DENIED)?;
                store.grab(target_console);
                if let Some(p) = procs.get_mut(cur_pid) {
                    p.console = Some(target_console);
                }
                return Ok(ConsoleIoOutcome::Immediate {
                    status: STATUS_SUCCESS,
                    result: 0,
                    data: Vec::new(),
                    wakeups: Vec::new(),
                });
            }
            return Err(STATUS_INVALID_DEVICE_REQUEST);
        }

        let kind = store
            .get(obj)
            .map(|h| h.kind.clone())
            .ok_or(STATUS_INVALID_HANDLE)?;

        match kind {
            ObjectKind::Console(_) | ObjectKind::ConsoleInput(_) => {
                let cidx = self.resolve_console_for_input(obj, store, procs, cur_pid)?;
                self.console_ioctl_inner(
                    cidx,
                    code,
                    in_data,
                    max_reply_size,
                    async_info,
                    store,
                    fds,
                    sync,
                    select,
                    procs,
                    cur_pid,
                )
            }
            ObjectKind::ScreenBuffer(_) | ObjectKind::ConsoleOutput(_) => {
                let sb_idx = self.resolve_screen_buffer_for_output(obj, store, procs, cur_pid)?;
                self.screen_buffer_ioctl_inner(
                    sb_idx,
                    code,
                    async_info,
                    store,
                    fds,
                    sync,
                    select,
                )
            }
            ObjectKind::ConsoleServer(sidx) => {
                self.server_ioctl_inner(
                    sidx,
                    code,
                    in_data,
                    max_reply_size,
                    store,
                    fds,
                    procs,
                    threads,
                    cur_tid,
                )
            }
            _ => Err(STATUS_INVALID_HANDLE),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn console_ioctl_inner(
        &mut self,
        cidx: ConsoleId,
        code: u32,
        in_data: &[u8],
        max_reply_size: usize,
        async_info: Option<ConsoleAsyncInfo>,
        store: &mut ObjectStore,
        fds: &FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        procs: &ProcessTable,
        cur_pid: u32,
    ) -> Result<ConsoleIoOutcome, u32> {
        match code {
            IOCTL_CONDRV_IS_UNIX => {
                let (fd_id, server_idx) = {
                    let con = self.consoles.get(cidx).ok_or(STATUS_INVALID_HANDLE)?;
                    (con.fd_id, con.server_idx)
                };
                let is_unix = fds.get_unix_fd(fd_id).is_some()
                    || server_idx
                        .and_then(|s| self.servers.get(s))
                        .is_some_and(|s| s.term_fd.is_some());
                if is_unix {
                    Ok(ConsoleIoOutcome::Immediate {
                        status: STATUS_SUCCESS,
                        result: 0,
                        data: Vec::new(),
                        wakeups: Vec::new(),
                    })
                } else if let Some(sidx) = server_idx {
                    // Forward to ConsoleServer matching `server/console.c:993-1024`.
                    let wakeups = self.queue_host_ioctl(
                        sidx, code, 0, async_info, store, sync, select,
                    );
                    Ok(ConsoleIoOutcome::Pending { wakeups })
                } else {
                    Err(STATUS_INVALID_HANDLE)
                }
            }
            IOCTL_CONDRV_CTRL_EVENT => {
                if in_data.len() != 8 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let event = i32::from_ne_bytes(in_data[..4].try_into().unwrap());
                let raw_group = u32::from_ne_bytes(in_data[4..8].try_into().unwrap());
                let group = if raw_group != 0 {
                    raw_group
                } else {
                    procs.get(cur_pid).map(|p| p.group_id).unwrap_or(0)
                };
                if group == 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let con_obj = self.consoles.get(cidx).ok_or(STATUS_INVALID_HANDLE)?.obj;
                Self::propagate_console_signal(con_obj, event, group, procs)?;
                Ok(ConsoleIoOutcome::Immediate {
                    status: STATUS_SUCCESS,
                    result: 0,
                    data: Vec::new(),
                    wakeups: Vec::new(),
                })
            }
            IOCTL_CONDRV_GET_PROCESS_LIST => {
                if max_reply_size < 4 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let con_obj = self.consoles.get(cidx).ok_or(STATUS_INVALID_HANDLE)?.obj;
                let pids: Vec<u32> = procs
                    .processes
                    .values()
                    .filter(|p| p.console == Some(con_obj))
                    .map(|p| p.pid)
                    .collect();
                let count = pids.len() as u32;
                if pids.len() * 4 > max_reply_size {
                    return Ok(ConsoleIoOutcome::Immediate {
                        status: STATUS_BUFFER_TOO_SMALL,
                        result: 4,
                        data: count.to_ne_bytes().to_vec(),
                        wakeups: Vec::new(),
                    });
                }
                let mut buf = Vec::with_capacity(pids.len() * 4);
                for pid in pids {
                    buf.extend_from_slice(&pid.to_ne_bytes());
                }
                Ok(ConsoleIoOutcome::Immediate {
                    status: STATUS_SUCCESS,
                    result: buf.len() as u32,
                    data: buf,
                    wakeups: Vec::new(),
                })
            }
            _ => {
                let sidx = self
                    .consoles
                    .get(cidx)
                    .and_then(|c| c.server_idx)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                if (code >> 16) != FILE_DEVICE_CONSOLE {
                    return Err(STATUS_INVALID_HANDLE);
                }
                let wakeups = self.queue_host_ioctl(
                    sidx, code, 0, async_info, store, sync, select,
                );
                Ok(ConsoleIoOutcome::Pending { wakeups })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn screen_buffer_ioctl_inner(
        &mut self,
        sb_idx: ScreenBufferId,
        code: u32,
        async_info: Option<ConsoleAsyncInfo>,
        store: &mut ObjectStore,
        fds: &FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Result<ConsoleIoOutcome, u32> {
        match code {
            IOCTL_CONDRV_ACTIVATE => {
                let cidx = self
                    .screen_buffers
                    .get(sb_idx)
                    .and_then(|sb| sb.console_idx)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                let wakeups = self.set_active_screen_buffer(cidx, sb_idx, store, sync, select);
                Ok(ConsoleIoOutcome::Immediate {
                    status: STATUS_SUCCESS,
                    result: 0,
                    data: Vec::new(),
                    wakeups,
                })
            }
            IOCTL_CONDRV_IS_UNIX => {
                let (cidx, sb_id, fd_id) = {
                    let sb = self
                        .screen_buffers
                        .get(sb_idx)
                        .ok_or(STATUS_INVALID_HANDLE)?;
                    (sb.console_idx, sb.id, sb.fd_id)
                };
                if fds.get_unix_fd(fd_id).is_some() {
                    Ok(ConsoleIoOutcome::Immediate {
                        status: STATUS_SUCCESS,
                        result: 0,
                        data: Vec::new(),
                        wakeups: Vec::new(),
                    })
                } else if let Some(sidx) = cidx
                    .and_then(|c| self.consoles.get(c))
                    .and_then(|c| c.server_idx)
                {
                    let wakeups = self.queue_host_ioctl(
                        sidx, code, sb_id, async_info, store, sync, select,
                    );
                    Ok(ConsoleIoOutcome::Pending { wakeups })
                } else {
                    Err(STATUS_INVALID_HANDLE)
                }
            }
            _ => {
                let (cidx, sb_id) = {
                    let sb = self
                        .screen_buffers
                        .get(sb_idx)
                        .ok_or(STATUS_INVALID_HANDLE)?;
                    (sb.console_idx.ok_or(STATUS_INVALID_HANDLE)?, sb.id)
                };
                let sidx = self
                    .consoles
                    .get(cidx)
                    .and_then(|c| c.server_idx)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                if (code >> 16) != FILE_DEVICE_CONSOLE || is_blocking_read_ioctl(code) {
                    return Err(STATUS_INVALID_HANDLE);
                }
                let wakeups = self.queue_host_ioctl(
                    sidx, code, sb_id, async_info, store, sync, select,
                );
                Ok(ConsoleIoOutcome::Pending { wakeups })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn server_ioctl_inner(
        &mut self,
        sidx: ConsoleServerId,
        code: u32,
        in_data: &[u8],
        max_reply_size: usize,
        store: &ObjectStore,
        fds: &FdCore,
        procs: &ProcessTable,
        threads: &ThreadTable,
        cur_tid: u32,
    ) -> Result<ConsoleIoOutcome, u32> {
        match code {
            IOCTL_CONDRV_CTRL_EVENT => {
                if in_data.len() != 8 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let cidx = self
                    .servers
                    .get(sidx)
                    .and_then(|s| s.console_idx)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                let con_obj = self.consoles.get(cidx).ok_or(STATUS_INVALID_HANDLE)?.obj;
                let event = i32::from_ne_bytes(in_data[..4].try_into().unwrap());
                let group = u32::from_ne_bytes(in_data[4..8].try_into().unwrap());
                Self::propagate_console_signal(con_obj, event, group, procs)?;
                Ok(ConsoleIoOutcome::Immediate {
                    status: STATUS_SUCCESS,
                    result: 0,
                    data: Vec::new(),
                    wakeups: Vec::new(),
                })
            }
            IOCTL_CONDRV_SETUP_INPUT => {
                if in_data.len() != 4 || max_reply_size != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                {
                    let srv = self.servers.get_mut(sidx).ok_or(STATUS_INVALID_HANDLE)?;
                    restore_and_close_term(srv);
                }
                let handle = u32::from_ne_bytes(in_data[..4].try_into().unwrap());
                if handle == 0 {
                    return Ok(ConsoleIoOutcome::Immediate {
                        status: STATUS_SUCCESS,
                        result: 0,
                        data: Vec::new(),
                        wakeups: Vec::new(),
                    });
                }
                let (file_obj, access) = resolve_handle(procs, threads, cur_tid, handle)?;
                if (access & FILE_READ_DATA) == 0 {
                    return Err(STATUS_ACCESS_DENIED);
                }
                let fd_id = match store.get(file_obj).map(|h| &h.kind) {
                    Some(ObjectKind::File(id)) => *id,
                    _ => return Err(STATUS_INVALID_HANDLE),
                };
                let unix_fd = fds.get_unix_fd(fd_id).ok_or(STATUS_INVALID_HANDLE)?;
                let mut orig: libc::termios = unsafe { std::mem::zeroed() };
                if unsafe { libc::tcgetattr(unix_fd, &mut orig) } != 0 {
                    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                    return Err(errno_to_ntstatus(err));
                }
                let mut term = orig;
                term.c_lflag &=
                    !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::IEXTEN | libc::ISIG);
                term.c_iflag &=
                    !(libc::BRKINT | libc::ICRNL | libc::INPCK | libc::ISTRIP | libc::IXON);
                term.c_cflag &= !(libc::CSIZE | libc::PARENB);
                term.c_cflag |= libc::CS8;
                term.c_cc[libc::VMIN] = 1;
                term.c_cc[libc::VTIME] = 0;
                if unsafe { libc::tcsetattr(unix_fd, libc::TCSANOW, &term) } != 0 {
                    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                    return Err(errno_to_ntstatus(err));
                }
                let dup_fd = unsafe { libc::fcntl(unix_fd, libc::F_DUPFD_CLOEXEC, 0) };
                if dup_fd < 0 {
                    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                    unsafe {
                        libc::tcsetattr(unix_fd, libc::TCSANOW, &orig);
                    }
                    return Err(errno_to_ntstatus(err));
                }
                use std::os::fd::FromRawFd;
                let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };
                if let Some(srv) = self.servers.get_mut(sidx) {
                    srv.term_fd = Some(owned);
                    srv.orig_termios = Some(orig);
                }
                Ok(ConsoleIoOutcome::Immediate {
                    status: STATUS_SUCCESS,
                    result: 0,
                    data: Vec::new(),
                    wakeups: Vec::new(),
                })
            }
            _ => Err(STATUS_INVALID_HANDLE),
        }
    }

    fn propagate_console_signal(
        con_obj: ObjectId,
        event: i32,
        group: u32,
        procs: &ProcessTable,
    ) -> Result<(), u32> {
        let sig = match event {
            CTRL_C_EVENT => libc::SIGINT,
            CTRL_BREAK_EVENT => libc::SIGQUIT,
            _ => return Err(STATUS_NOT_IMPLEMENTED),
        };
        for proc in procs.processes.values() {
            if proc.console == Some(con_obj) && (group == 0 || proc.group_id == group) && proc.unix_pid > 0
            {
                unsafe {
                    libc::kill(proc.unix_pid, sig);
                }
            }
        }
        Ok(())
    }

    fn resolve_console_for_input(
        &self,
        obj: ObjectId,
        store: &ObjectStore,
        procs: &ProcessTable,
        cur_pid: u32,
    ) -> Result<ConsoleId, u32> {
        match store.get(obj).map(|h| &h.kind) {
            Some(ObjectKind::Console(cidx)) => Ok(*cidx),
            Some(ObjectKind::ConsoleInput(_)) => {
                let con_obj = procs
                    .get(cur_pid)
                    .and_then(|p| p.console)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                match store.get(con_obj).map(|h| &h.kind) {
                    Some(ObjectKind::Console(cidx)) => Ok(*cidx),
                    _ => Err(STATUS_INVALID_HANDLE),
                }
            }
            _ => Err(STATUS_INVALID_HANDLE),
        }
    }

    fn resolve_screen_buffer_for_output(
        &self,
        obj: ObjectId,
        store: &ObjectStore,
        procs: &ProcessTable,
        cur_pid: u32,
    ) -> Result<ScreenBufferId, u32> {
        match store.get(obj).map(|h| &h.kind) {
            Some(ObjectKind::ScreenBuffer(sb_idx)) => Ok(*sb_idx),
            Some(ObjectKind::ConsoleOutput(_)) => {
                let con_obj = procs
                    .get(cur_pid)
                    .and_then(|p| p.console)
                    .ok_or(STATUS_INVALID_HANDLE)?;
                let ObjectKind::Console(cidx) = store.get(con_obj).unwrap().kind else {
                    return Err(STATUS_INVALID_HANDLE);
                };
                self.consoles
                    .get(cidx)
                    .and_then(|c| c.active_idx)
                    .ok_or(STATUS_INVALID_HANDLE)
            }
            _ => Err(STATUS_INVALID_HANDLE),
        }
    }

    /// `DECL_HANDLER(get_next_console_request)` (`server/console.c:1572`).
    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_next_console_request(
        &mut self,
        req: &GetNextConsoleRequestRequest,
        in_data: &[u8],
        max_reply_size: usize,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        cur_tid: u32,
    ) -> Result<NextConsoleRequest, NextConsoleRequestError> {
        let err = |status| NextConsoleRequestError {
            status,
            out_size: 0,
            wakeups: Vec::new(),
        };
        let (srv_obj, _) =
            resolve_handle(procs, threads, cur_tid, req.handle).map_err(err)?;
        let sidx = match store.get(srv_obj).map(|h| &h.kind) {
            Some(ObjectKind::ConsoleServer(idx)) => *idx,
            _ => return Err(err(STATUS_INVALID_HANDLE)),
        };
        let cidx = self
            .servers
            .get(sidx)
            .and_then(|s| s.console_idx)
            .ok_or_else(|| err(STATUS_INVALID_HANDLE))?;

        let mut wakeups = Vec::new();
        if let Some(con) = self.consoles.get_mut(cidx)
            && con.renderer_tid.is_none()
        {
            con.renderer_tid = Some(cur_tid);
        }

        if req.signal == 0 {
            self.reset_console(cidx, sync, select);
        } else {
            wakeups.extend(self.signal_console(cidx, store, sync, select));
        }

        // Complete previous request if `req.read != 0` or `server.busy`.
        let prev_ioctl = if req.read != 0 {
            let srv = self.servers.get_mut(sidx).ok_or_else(|| err(STATUS_INVALID_HANDLE))?;
            let Some(call) = srv.read_queue.pop_front() else {
                return Err(err(STATUS_INVALID_HANDLE));
            };
            while let Some(rem) = srv.read_queue.pop_front() {
                srv.queue.push_back(rem);
            }
            Some(call)
        } else {
            let srv = self.servers.get_mut(sidx).ok_or_else(|| err(STATUS_INVALID_HANDLE))?;
            if srv.busy {
                srv.queue.pop_front()
            } else {
                None
            }
        };

        if let Some(ioctl) = prev_ioctl {
            let status = if req.status == STATUS_PENDING {
                STATUS_INVALID_PARAMETER
            } else {
                req.status
            };
            if let (Some(aid), Some(aobj)) = (ioctl.async_id, ioctl.async_obj) {
                let is_pending = asyncs
                    .get(aid)
                    .and_then(|op| asyncs.get_iosb(op.iosb_id))
                    .is_some_and(|iosb| iosb.status == STATUS_PENDING);
                if is_pending {
                    let copy_len = in_data.len().min(ioctl.out_size as usize);
                    let result = if ioctl.code == IOCTL_CONDRV_WRITE_FILE {
                        ioctl.in_size
                    } else {
                        copy_len as u32
                    };
                    wakeups.extend(asyncs.terminate_async(
                        aid,
                        status,
                        result,
                        Some(in_data[..copy_len].to_vec()),
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    ));
                }
                if !asyncs.handoff_result_ref(aid) {
                    asyncs.release_async_obj_ref(aobj, store, sync, select, completions);
                }
            }
            if req.read != 0 {
                if self
                    .servers
                    .get(sidx)
                    .is_some_and(|s| s.queue.is_empty())
                {
                    self.reset_server(sidx, sync, select);
                }
                return Ok(NextConsoleRequest {
                    reply: GetNextConsoleRequestReply::default(),
                    payload: Vec::new(),
                    wakeups,
                });
            }
            if let Some(srv) = self.servers.get_mut(sidx) {
                srv.busy = false;
            }
        }

        // Preserve ordering of blocking reads when another blocking read is in flight.
        if let Some(srv) = self.servers.get_mut(sidx)
            && !srv.queue.is_empty()
            && !srv.read_queue.is_empty()
            && srv.queue.front().is_some_and(|i| is_blocking_read_ioctl(i.code))
        {
            let mut keep = VecDeque::new();
            while let Some(item) = srv.queue.pop_front() {
                if is_blocking_read_ioctl(item.code) {
                    srv.read_queue.push_back(item);
                } else {
                    keep.push_back(item);
                }
            }
            srv.queue = keep;
        }

        // Dispatch head of `server.queue`.
        let head_info = self
            .servers
            .get(sidx)
            .and_then(|s| s.queue.front())
            .map(|i| (i.code, i.output, i.async_id, i.out_size));
        let Some((code, output, async_id, out_size)) = head_info else {
            self.reset_server(sidx, sync, select);
            return Err(NextConsoleRequestError {
                status: STATUS_PENDING,
                out_size: 0,
                wakeups,
            });
        };

        let in_size = async_id
            .and_then(|aid| asyncs.get(aid))
            .and_then(|op| asyncs.get_iosb(op.iosb_id))
            .map(|iosb| iosb.in_data.len())
            .unwrap_or(0);
        if max_reply_size < in_size {
            return Err(NextConsoleRequestError {
                status: STATUS_BUFFER_OVERFLOW,
                out_size: in_size as u32,
                wakeups,
            });
        }

        let payload = async_id
            .and_then(|aid| asyncs.get(aid).map(|op| op.iosb_id))
            .and_then(|iid| asyncs.get_iosb_mut(iid))
            .map(|iosb| std::mem::take(&mut iosb.in_data))
            .unwrap_or_default();

        if let Some(srv) = self.servers.get_mut(sidx) {
            if is_blocking_read_ioctl(code) {
                if let Some(item) = srv.queue.pop_front() {
                    srv.read_queue.push_back(item);
                }
            } else {
                srv.busy = true;
            }
            if srv.queue.is_empty() {
                self.reset_server(sidx, sync, select);
            }
        }

        Ok(NextConsoleRequest {
            reply: GetNextConsoleRequestReply {
                code,
                output,
                out_size,
                ..Default::default()
            },
            payload,
            wakeups,
        })
    }

    /// Closes a `ConsoleConnection` handle, detaching `process.console` (`console.c:1249`).
    #[allow(clippy::too_many_arguments)]
    pub fn close_console_connection(
        &mut self,
        conn_obj: ObjectId,
        pid: u32,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = self.cleanup_process_console(
            pid,
            store,
            fds,
            sync,
            select,
            asyncs,
            completions,
            procs,
            threads,
        );
        if let Some(fd_id) = self.connections.remove(&conn_obj) {
            let _ = fds.close_fd(fd_id, Some(pid), store, sync, select, completions);
        }
        wakeups.shrink_to_fit();
        wakeups
    }

    /// Detaches and releases `process.console` on process exit or connection close.
    #[allow(clippy::too_many_arguments)]
    pub fn cleanup_process_console(
        &mut self,
        pid: u32,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let Some(con_obj) = procs.get_mut(pid).and_then(|p| p.console.take()) else {
            return Vec::new();
        };
        if let Some(removed) = store.release(con_obj)
            && let ObjectKind::Console(cidx) = removed.kind
        {
            return self.destroy_console_object(
                cidx,
                store,
                fds,
                sync,
                select,
                asyncs,
                completions,
                procs,
                threads,
            );
        }
        Vec::new()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn destroy_console_object(
        &mut self,
        cidx: ConsoleId,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let Some(con) = self.consoles.remove(cidx) else {
            return wakeups;
        };
        if let Some(sidx) = con.server_idx {
            wakeups.extend(self.disconnect_console_server(
                sidx,
                store,
                sync,
                select,
                asyncs,
                completions,
                procs,
                threads,
            ));
        }
        if let Some(active_obj) = con.active_obj
            && let Some(removed) = store.release(active_obj)
            && let ObjectKind::ScreenBuffer(sb_idx) = removed.kind
        {
            wakeups.extend(self.destroy_screen_buffer_object(sb_idx, store, fds, sync, select, completions));
        }
        for sb_idx in con.screen_buffers {
            if let Some(sb) = self.screen_buffers.get_mut(sb_idx) {
                sb.console_idx = None;
            }
        }
        for ci_idx in con.inputs {
            if let Some(ci) = self.inputs.get_mut(ci_idx) {
                ci.console_idx = None;
            }
        }
        for co_idx in con.outputs {
            if let Some(co) = self.outputs.get_mut(co_idx) {
                co.console_idx = None;
            }
        }
        select.clear_object_signaled(con.obj);
        if let Some(h) = con.sync {
            sync.destroy_inproc_sync(h);
        }
        let _ = fds.close_fd(con.fd_id, None, store, sync, select, completions);
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    pub fn destroy_console_server_object(
        &mut self,
        sidx: ConsoleServerId,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = self.disconnect_console_server(
            sidx,
            store,
            sync,
            select,
            asyncs,
            completions,
            procs,
            threads,
        );
        if let Some(mut srv) = self.servers.remove(sidx) {
            select.clear_object_signaled(srv.obj);
            restore_and_close_term(&mut srv);
            if let Some(h) = srv.sync {
                sync.destroy_inproc_sync(h);
            }
            let _ = fds.close_fd(srv.fd_id, None, store, sync, select, completions);
        }
        let _ = &mut wakeups;
        wakeups
    }

    pub fn destroy_screen_buffer_object(
        &mut self,
        sb_idx: ScreenBufferId,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let Some(sb) = self.screen_buffers.remove(sb_idx) else {
            return wakeups;
        };
        if let Some(cidx) = sb.console_idx {
            let server_idx = if let Some(con) = self.consoles.get_mut(cidx) {
                con.screen_buffers.retain(|&id| id != sb_idx);
                con.server_idx
            } else {
                None
            };
            if let Some(sidx) = server_idx {
                wakeups.extend(self.queue_host_ioctl(
                    sidx,
                    IOCTL_CONDRV_CLOSE_OUTPUT,
                    sb.id,
                    None,
                    store,
                    sync,
                    select,
                ));
            }
        }
        let _ = fds.close_fd(sb.fd_id, None, store, sync, select, completions);
        wakeups
    }

    pub fn destroy_console_input_object(
        &mut self,
        ci_idx: ConsoleInputId,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) {
        let Some(ci) = self.inputs.remove(ci_idx) else {
            return;
        };
        if let Some(cidx) = ci.console_idx
            && let Some(con) = self.consoles.get_mut(cidx)
        {
            con.inputs.retain(|&id| id != ci_idx);
        }
        let _ = fds.close_fd(ci.fd_id, None, store, sync, select, completions);
    }

    pub fn destroy_console_output_object(
        &mut self,
        co_idx: ConsoleOutputId,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) {
        let Some(co) = self.outputs.remove(co_idx) else {
            return;
        };
        if let Some(cidx) = co.console_idx
            && let Some(con) = self.consoles.get_mut(cidx)
        {
            con.outputs.retain(|&id| id != co_idx);
        }
        let _ = fds.close_fd(co.fd_id, None, store, sync, select, completions);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::AsyncData;
    use crate::registry::Registry;
    use crate::standalone::async_io::AsyncQueueType;
    use crate::standalone::token::TokenStore;
    use crate::wire::create_pipe_cloexec;

    struct Harness {
        store: ObjectStore,
        ns: Namespace,
        sync: SyncEngine,
        select: SelectEngine,
        fds: FdCore,
        asyncs: AsyncEngine,
        completions: CompletionEngine,
        procs: ProcessTable,
        threads: ThreadTable,
        consoles: ConsoleEngine,
        pid: u32,
        tid: u32,
    }

    impl Harness {
        fn new() -> Self {
            let mut store = ObjectStore::new();
            let registry = Registry::new_empty();
            let ns = Namespace::init(&mut store, &registry);
            let mut sync = SyncEngine::detect(0, true, true);
            let select = SelectEngine::new();
            let fds = FdCore::new();
            let asyncs = AsyncEngine::new();
            let completions = CompletionEngine::new();
            let mut tokens = TokenStore::new();
            let mut procs = ProcessTable::new(0x8664);
            let mut threads = ThreadTable::new();
            let (pid, _p_obj) =
                procs.create_bootstrap_process(&mut store, &mut sync, &mut tokens, None, 0x8664);
            let (tid, _t_obj) = threads
                .create_bootstrap_thread(&mut procs, &mut store, &mut sync, pid, None, false, false, false)
                .unwrap();
            Self {
                store,
                ns,
                sync,
                select,
                fds,
                asyncs,
                completions,
                procs,
                threads,
                consoles: ConsoleEngine::new(),
                pid,
                tid,
            }
        }
    }

    #[test]
    fn condrv_server_ioctl_queue_and_bare_console_passthrough() {
        let mut h = Harness::new();

        // 1. Init \Device\ConDrv and verify subpath lookup
        let dev_obj = h.consoles.init_device(&mut h.store, &h.ns).expect("init ConDrv");
        assert_eq!(
            ConsoleEngine::lookup_condrv_subpath(&ascii_to_utf16("Server")),
            Some(ConDrvSubpath::Server)
        );
        assert_eq!(
            ConsoleEngine::lookup_condrv_subpath(&ascii_to_utf16("Connection")),
            Some(ConDrvSubpath::Connect)
        );
        assert_eq!(
            ConsoleEngine::lookup_condrv_subpath(&ascii_to_utf16("ScreenBuffer")),
            Some(ConDrvSubpath::ScreenBuffer)
        );

        // 2. Open \Device\ConDrv\Server and bind Reference (creates Console + ScreenBuffer)
        let (srv_obj, _) = h
            .consoles
            .open_console_object(
                dev_obj,
                Some(ConDrvSubpath::Server),
                0x001F_01FF,
                &mut h.store,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                h.pid,
            )
            .expect("open Server");
        let srv_h = h
            .procs
            .get_mut(h.pid)
            .unwrap()
            .handles
            .alloc(srv_obj, 0x001F_01FF, 0)
            .unwrap();
        h.store.grab_for_handle(srv_obj);

        let (con_obj, _) = h
            .consoles
            .open_console_object(
                srv_obj,
                Some(ConDrvSubpath::Reference),
                0x001F_01FF,
                &mut h.store,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                h.pid,
            )
            .expect("open Server\\Reference");

        // Match Wine C v932 `server/console.c:925-935`: no `IOCTL_CONDRV_INIT_OUTPUT`
        // is queued on `<server>\Reference`; queue starts empty with STATUS_PENDING.
        let init_err = h
            .consoles
            .handle_get_next_console_request(
                &GetNextConsoleRequestRequest {
                    handle: srv_h,
                    signal: 1,
                    read: 0,
                    status: STATUS_SUCCESS,
                    ..Default::default()
                },
                &[],
                4096,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .err()
            .expect("queue must start empty after Server\\Reference");
        assert_eq!(init_err.status, STATUS_PENDING);

        // Bind console to current process via Connection
        let (conn_obj, _) = h
            .consoles
            .open_console_object(
                con_obj,
                Some(ConDrvSubpath::Connect),
                0x001F_01FF,
                &mut h.store,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                h.pid,
            )
            .expect("open Console\\Connection");
        assert_eq!(h.procs.get(h.pid).unwrap().console, Some(con_obj));

        // 3. Send WRITE_FILE on CurrentOut and verify get_next_console_request receives & completes it
        let (out_obj, _) = h
            .consoles
            .open_console_object(
                dev_obj,
                Some(ConDrvSubpath::CurrentOut),
                FILE_WRITE_DATA,
                &mut h.store,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                h.pid,
            )
            .expect("open CurrentOut");
        let out_fd = h.consoles.object_fd(&h.store, out_obj).unwrap();
        let (w_aid, w_aobj) = h.asyncs.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            out_fd,
            AsyncQueueType::Write,
            AsyncData::default(),
            b"hello".to_vec(),
            true,
            None,
            None,
        );
        let w_iid = h.asyncs.get(w_aid).unwrap().iosb_id;
        let w_out = h
            .consoles
            .handle_console_write(
                out_obj,
                b"hello",
                Some(ConsoleAsyncInfo {
                    async_id: w_aid,
                    async_obj: w_aobj,
                    in_size: 5,
                    out_size: 0,
                }),
                &mut h.store,
                &h.fds,
                &mut h.sync,
                &mut h.select,
                &h.procs,
                h.pid,
            )
            .expect("write console");
        assert!(matches!(w_out, ConsoleIoOutcome::Pending { .. }));

        // Pull WRITE_FILE from server
        let w_req = h
            .consoles
            .handle_get_next_console_request(
                &GetNextConsoleRequestRequest {
                    handle: srv_h,
                    signal: 0,
                    read: 0,
                    status: STATUS_SUCCESS,
                    ..Default::default()
                },
                &[],
                4096,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("get WRITE_FILE");
        assert_eq!(w_req.reply.code, IOCTL_CONDRV_WRITE_FILE);
        assert_eq!(w_req.payload, b"hello");

        // Send READ_FILE on console and pull it while completing WRITE_FILE in the same call
        let in_fd = h.consoles.object_fd(&h.store, con_obj).unwrap();
        let (r_aid, r_aobj) = h.asyncs.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            in_fd,
            AsyncQueueType::Read,
            AsyncData::default(),
            Vec::new(),
            true,
            None,
            None,
        );
        let r_iid = h.asyncs.get(r_aid).unwrap().iosb_id;
        let r_out = h
            .consoles
            .handle_console_read(
                con_obj,
                16,
                Some(ConsoleAsyncInfo {
                    async_id: r_aid,
                    async_obj: r_aobj,
                    in_size: 0,
                    out_size: 16,
                }),
                &mut h.store,
                &h.fds,
                &mut h.sync,
                &mut h.select,
                &h.procs,
                h.pid,
            )
            .expect("read console");
        assert!(matches!(r_out, ConsoleIoOutcome::Pending { .. }));

        let r_req = h
            .consoles
            .handle_get_next_console_request(
                &GetNextConsoleRequestRequest {
                    handle: srv_h,
                    signal: 0,
                    read: 0,
                    status: STATUS_SUCCESS,
                    ..Default::default()
                },
                &[],
                4096,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("get READ_FILE + complete WRITE_FILE");
        assert_eq!(r_req.reply.code, IOCTL_CONDRV_READ_FILE);
        assert_eq!(h.asyncs.get_iosb(w_iid).unwrap().status, STATUS_SUCCESS);
        assert_eq!(h.asyncs.get_iosb(w_iid).unwrap().result, 5);
        h.asyncs.release_async_obj_ref(
            w_aobj,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
        );

        // Complete blocking READ_FILE with payload "world"
        h.consoles
            .handle_get_next_console_request(
                &GetNextConsoleRequestRequest {
                    handle: srv_h,
                    signal: 1,
                    read: 1,
                    status: STATUS_SUCCESS,
                    ..Default::default()
                },
                b"world",
                4096,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("complete READ_FILE");
        assert_eq!(h.asyncs.get_iosb(r_iid).unwrap().status, STATUS_SUCCESS);
        assert_eq!(h.asyncs.get_iosb(r_iid).unwrap().result, 5);
        assert_eq!(h.asyncs.get_iosb(r_iid).unwrap().out_data, b"world");
        h.asyncs.release_async_obj_ref(
            r_aobj,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
        );

        // Verify IOCTL_CONDRV_GET_PROCESS_LIST & IOCTL_CONDRV_ACTIVATE
        let plist = h
            .consoles
            .handle_console_ioctl(
                con_obj,
                IOCTL_CONDRV_GET_PROCESS_LIST,
                &[],
                16,
                None,
                &mut h.store,
                &h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &h.threads,
                h.tid,
            )
            .expect("GET_PROCESS_LIST");
        assert_eq!(
            plist,
            ConsoleIoOutcome::Immediate {
                status: STATUS_SUCCESS,
                result: 4,
                data: h.pid.to_ne_bytes().to_vec(),
                wakeups: Vec::new(),
            }
        );

        // Verify IOCTL_CONDRV_IS_UNIX forwards to ConsoleServer on non-Unix server consoles.
        let is_unix_srv = h
            .consoles
            .handle_console_ioctl(
                con_obj,
                IOCTL_CONDRV_IS_UNIX,
                &[],
                0,
                None,
                &mut h.store,
                &h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &h.threads,
                h.tid,
            )
            .expect("IS_UNIX forwarded to ConsoleServer");
        assert!(matches!(is_unix_srv, ConsoleIoOutcome::Pending { .. }));
        let is_unix_req = h
            .consoles
            .handle_get_next_console_request(
                &GetNextConsoleRequestRequest {
                    handle: srv_h,
                    signal: 1,
                    read: 0,
                    status: STATUS_SUCCESS,
                    ..Default::default()
                },
                &[],
                4096,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("server receives forwarded IS_UNIX");
        assert_eq!(is_unix_req.reply.code, IOCTL_CONDRV_IS_UNIX);

        // Verify IOCTL_CONDRV_ACTIVATE on a second ScreenBuffer returns result == 0 with wakeups.
        let (sb2_obj, _) = h
            .consoles
            .open_console_object(
                dev_obj,
                Some(ConDrvSubpath::ScreenBuffer),
                FILE_WRITE_DATA,
                &mut h.store,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                h.pid,
            )
            .expect("open second ScreenBuffer");
        let act = h
            .consoles
            .handle_console_ioctl(
                sb2_obj,
                IOCTL_CONDRV_ACTIVATE,
                &[],
                0,
                None,
                &mut h.store,
                &h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &h.threads,
                h.tid,
            )
            .expect("ACTIVATE sb2");
        assert_eq!(
            act,
            ConsoleIoOutcome::Immediate {
                status: STATUS_SUCCESS,
                result: 0,
                data: Vec::new(),
                wakeups: Vec::new(),
            }
        );

        // Verify queue_host_ioctl checks server existence before grabbing async_obj.
        let (bogus_aid, bogus_aobj) = h.asyncs.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            out_fd,
            AsyncQueueType::Write,
            AsyncData::default(),
            Vec::new(),
            true,
            None,
            None,
        );
        let rc_before = h.store.get(bogus_aobj).unwrap().ref_count;
        let _ = h.consoles.queue_host_ioctl(
            9999,
            IOCTL_CONDRV_INIT_OUTPUT,
            1,
            Some(ConsoleAsyncInfo {
                async_id: bogus_aid,
                async_obj: bogus_aobj,
                in_size: 0,
                out_size: 0,
            }),
            &mut h.store,
            &mut h.sync,
            &mut h.select,
        );
        assert_eq!(h.store.get(bogus_aobj).unwrap().ref_count, rc_before);
        h.asyncs.release_async_obj_ref(
            bogus_aobj,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
        );

        // Verify STATUS_BUFFER_OVERFLOW reports required out_size
        let (ov_aid, ov_aobj) = h.asyncs.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            out_fd,
            AsyncQueueType::Write,
            AsyncData::default(),
            b"0123456789".to_vec(),
            true,
            None,
            None,
        );
        let _ = h.consoles.handle_console_write(
            out_obj,
            b"0123456789",
            Some(ConsoleAsyncInfo {
                async_id: ov_aid,
                async_obj: ov_aobj,
                in_size: 10,
                out_size: 0,
            }),
            &mut h.store,
            &h.fds,
            &mut h.sync,
            &mut h.select,
            &h.procs,
            h.pid,
        );
        // Drain INIT_OUTPUT(2) and ACTIVATE(2) until WRITE_FILE hits max_reply_size=4
        loop {
            match h.consoles.handle_get_next_console_request(
                &GetNextConsoleRequestRequest {
                    handle: srv_h,
                    signal: 1,
                    read: 0,
                    status: STATUS_SUCCESS,
                    ..Default::default()
                },
                &[],
                4,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            ) {
                Ok(_) => continue,
                Err(e) => {
                    assert_eq!(e.status, STATUS_BUFFER_OVERFLOW);
                    assert_eq!(e.out_size, 10);
                    break;
                }
            }
        }
        h.asyncs.release_async_obj_ref(
            ov_aobj,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
        );

        // Cleanup connection detaches process.console
        h.consoles.close_console_connection(
            conn_obj,
            h.pid,
            &mut h.store,
            &mut h.fds,
            &mut h.sync,
            &mut h.select,
            &mut h.asyncs,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        assert_eq!(h.procs.get(h.pid).unwrap().console, None);

        // 4. Bare-console mode attached to Unix pipe FDs
        let (in_rd, in_wr) = create_pipe_cloexec().expect("pipe in");
        let (out_rd, out_wr) = create_pipe_cloexec().expect("pipe out");
        let (bare_con, bare_sb) = h
            .consoles
            .create_bare_console(
                Some(in_rd),
                Some(out_wr),
                &mut h.store,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
            )
            .expect("create_bare_console");

        // Write via bare screen buffer -> read from pipe out_rd
        let w = h
            .consoles
            .handle_console_write(
                bare_sb,
                b"bare-out",
                None,
                &mut h.store,
                &h.fds,
                &mut h.sync,
                &mut h.select,
                &h.procs,
                h.pid,
            )
            .expect("bare write");
        assert_eq!(
            w,
            ConsoleIoOutcome::Immediate {
                status: STATUS_SUCCESS,
                result: 8,
                data: Vec::new(),
                wakeups: Vec::new(),
            }
        );
        let mut out_buf = [0u8; 16];
        let n = unsafe { libc::read(out_rd.as_raw_fd(), out_buf.as_mut_ptr() as *mut _, 16) };
        assert_eq!(&out_buf[..n as usize], b"bare-out");

        // Write into pipe in_wr -> read via bare console
        let wn = unsafe { libc::write(in_wr.as_raw_fd(), b"bare-in".as_ptr() as *const _, 7) };
        assert_eq!(wn, 7);
        let r = h
            .consoles
            .handle_console_read(
                bare_con,
                16,
                None,
                &mut h.store,
                &h.fds,
                &mut h.sync,
                &mut h.select,
                &h.procs,
                h.pid,
            )
            .expect("bare read");
        assert_eq!(
            r,
            ConsoleIoOutcome::Immediate {
                status: STATUS_SUCCESS,
                result: 7,
                data: b"bare-in".to_vec(),
                wakeups: Vec::new(),
            }
        );

        // IOCTL_CONDRV_IS_UNIX succeeds on bare console
        let is_unix = h
            .consoles
            .handle_console_ioctl(
                bare_con,
                IOCTL_CONDRV_IS_UNIX,
                &[],
                0,
                None,
                &mut h.store,
                &h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &h.threads,
                h.tid,
            )
            .expect("IS_UNIX");
        assert_eq!(
            is_unix,
            ConsoleIoOutcome::Immediate {
                status: STATUS_SUCCESS,
                result: 0,
                data: Vec::new(),
                wakeups: Vec::new(),
            }
        );
    }
}
