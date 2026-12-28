pub mod async_io;
pub mod atom;
pub mod change;
pub mod class;
pub mod clipboard;
pub mod completion;
pub mod console;
pub mod d3dkmt;
pub mod device;
pub mod dispatch;
pub mod fd;
pub mod file;
pub mod handle;
pub mod hook;
pub mod mapping;
pub mod named_pipe;
pub mod namespace;
pub mod object;
pub mod process;
pub mod ptrace;
pub mod queue;
pub mod region;
pub mod select;
pub mod shm;
pub mod sock;
pub mod sync;
pub mod thread;
pub mod token;
pub mod user;
pub mod window;
pub mod winstation;

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::protocol::{
    OpcodeStats, RawReply, RawRequest, RequestCode, SERVER_PROTOCOL_VERSION, STATUS_SUCCESS,
};
use crate::registry::{KeyId, Registry, StandaloneNotify, ascii_to_utf16};
use crate::server_dir::SERVER_SOCKET_NAME;
use crate::standalone::async_io::AsyncEngine;
use crate::standalone::atom::AtomTables;
use crate::standalone::change::{ChangeEngine, ChangeEpollOp};
use crate::standalone::class::ClassEngine;
use crate::standalone::clipboard::{ClipboardEngine, ClipboardPostMsg};
use crate::standalone::completion::CompletionEngine;
use crate::standalone::console::ConsoleEngine;
use crate::standalone::d3dkmt::D3dkmtEngine;
use crate::standalone::device::DeviceEngine;
use crate::standalone::fd::{FdCore, FdEpollOp, FdId, FdOwner};
use crate::standalone::hook::{HookCountUpdate, HookEngine, WinEventPost};
use crate::standalone::mapping::{MappingEngine, SessionShm, UserSharedData, load_intl_mapping};
use crate::standalone::named_pipe::NamedPipeEngine;
use crate::standalone::namespace::Namespace;
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};
use crate::standalone::process::{
    ProcessTable, StartupState, current_nt_time, drain_process_msg_fds, native_machine_for_prefix,
    read_parent_pid_from_proc, set_process_startup_state,
};
use crate::standalone::queue::{QueueEngine, QueueEpollOp};
use crate::standalone::select::{SelectEngine, WaitWakeup, clock_monotonic_ns};
use crate::standalone::sock::SocketEngine;
use crate::standalone::sync::SyncEngine;
use crate::standalone::thread::{
    ThreadState, ThreadTable, cleanup_exiting_thread, prepare_thread_wakeup,
    release_object_from_handle, release_object_ref,
};
use crate::standalone::token::TokenStore;
use crate::standalone::user::UserHandleTable;
use crate::standalone::window::{DestroyedWindow, PaintCountDelta, WindowEngine};
use crate::standalone::winstation::{DesktopId, WinStaEngine, WinStaId};
use crate::wire::{create_pipe_cloexec, send_fd_msg, set_nonblocking};

pub const EPOLL_GEN_MASK: u32 = 0x00FF_FFFF;
pub const INOTIFY_TARGET_ID: u32 = u32::MAX;
const MAX_VARARG_SIZE: usize = 64 * 1024 * 1024;
const IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

#[repr(u8)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum EpollKind {
    Listener = 1,
    SignalFd = 2,
    ClientMsgFd = 3,
    ThreadReqFd = 4,
    ServerFd = 5,
    QueueFd = 6,
}

#[inline]
pub const fn encode_epoll_tag(kind: u8, generation: u32, slot: u32) -> u64 {
    ((kind as u64) << 56) | (((generation & EPOLL_GEN_MASK) as u64) << 32) | (slot as u64)
}

#[inline]
pub const fn decode_epoll_tag(tag: u64) -> (u8, u32, u32) {
    (
        (tag >> 56) as u8,
        ((tag >> 32) as u32) & EPOLL_GEN_MASK,
        (tag & 0xFFFF_FFFF) as u32,
    )
}

#[inline]
pub const fn encode_obj_token(obj: ObjectId) -> u64 {
    ((obj.generation as u64) << 32) | (obj.index as u64)
}

#[inline]
pub const fn decode_obj_token(token: u64) -> ObjectId {
    ObjectId {
        index: token as u32,
        generation: (token >> 32) as u32,
    }
}

#[derive(Debug, Clone)]
pub struct StandaloneConfig {
    pub prefix: PathBuf,
    pub server_dir: PathBuf,
    pub debug_level: i32,
    /// `None` = exit when last non-system process exits; `Some(None)` = infinite `-p`;
    /// `Some(Some(secs))` = countdown `-p<secs>`.
    pub persistent: Option<Option<u64>>,
    pub stats_file: Option<PathBuf>,
    pub winearch: Option<String>,
    pub no_ntsync: bool,
    pub no_fsync: bool,
}

#[derive(Debug, Copy, Clone)]
struct EpollSlot {
    kind: EpollKind,
    generation: u32,
    target_id: u32,
    active: bool,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct TimerHeapEntry {
    deadline_ns: i64,
    timer_gen: u64,
    obj_index: u32,
    obj_gen: u32,
}

/// Binds a non-blocking, CLOEXEC Unix domain master socket at `path` with mode `0600`
/// and `listen(fd, 128)`.
pub fn bind_standalone_socket(path: &Path) -> io::Result<(OwnedFd, u64)> {
    let _ = fs::remove_file(path);
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in socket path"))?;
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = cpath.as_bytes_with_nul();
    if bytes.len() > addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("socket path too long: {}", path.display()),
        ));
    }
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            addr.sun_path.as_mut_ptr() as *mut u8,
            bytes.len(),
        );
    }
    let slen = (std::mem::size_of::<libc::sa_family_t>() + bytes.len()) as libc::socklen_t;
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            slen,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::chmod(cpath.as_ptr(), 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::listen(fd.as_raw_fd(), 128) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let ino = fs::symlink_metadata(path)?.ino();
    Ok((fd, ino))
}

fn create_signalfd() -> io::Result<OwnedFd> {
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGINT);
        libc::sigaddset(&mut mask, libc::SIGTERM);
        if libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let sfd = libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if sfd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(sfd))
    }
}

fn epoll_ctl_add(epoll_fd: RawFd, fd: RawFd, events: u32, tag: u64) -> io::Result<()> {
    let mut ev = libc::epoll_event {
        events,
        u64: tag,
    };
    if unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_ADD, fd, &mut ev) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn epoll_ctl_mod(epoll_fd: RawFd, fd: RawFd, events: u32, tag: u64) -> io::Result<()> {
    let mut ev = libc::epoll_event {
        events,
        u64: tag,
    };
    if unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_MOD, fd, &mut ev) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn epoll_ctl_del(epoll_fd: RawFd, fd: RawFd) {
    unsafe {
        let _ = libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_DEL, fd, std::ptr::null_mut());
    }
}

enum ReadRequestStatus {
    Ready,
    WouldBlock,
    Eof,
}

fn read_exact_or_eagain(fd: RawFd, buf: &mut [u8], allow_initial_eagain: bool) -> io::Result<ReadRequestStatus> {
    let mut total = 0usize;
    while total < buf.len() {
        let ret = unsafe {
            libc::read(
                fd,
                buf[total..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - total,
            )
        };
        if ret > 0 {
            total += ret as usize;
            continue;
        }
        if ret == 0 {
            if total == 0 {
                return Ok(ReadRequestStatus::Eof);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("partial request read ({total}/{})", buf.len()),
            ));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => {
                if total == 0 && allow_initial_eagain {
                    return Ok(ReadRequestStatus::WouldBlock);
                }
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                loop {
                    let pr = unsafe { libc::poll(&mut pfd, 1, 5000) };
                    if pr > 0 {
                        break;
                    }
                    if pr == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timed out waiting for partial request bytes",
                        ));
                    }
                    if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                        return Err(io::Error::last_os_error());
                    }
                }
            }
            _ => return Err(err),
        }
    }
    Ok(ReadRequestStatus::Ready)
}

fn read_raw_request_into(fd: RawFd, dst: &mut RawRequest) -> io::Result<ReadRequestStatus> {
    match read_exact_or_eagain(fd, &mut dst.fixed, true)? {
        ReadRequestStatus::Ready => {}
        other => {
            dst.data.clear();
            return Ok(other);
        }
    }
    let var_len = dst.request_size() as usize;
    if var_len > MAX_VARARG_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("request vararg too large: {var_len}"),
        ));
    }
    if var_len == 0 {
        dst.data.clear();
        return Ok(ReadRequestStatus::Ready);
    }
    dst.data.resize(var_len, 0);
    match read_exact_or_eagain(fd, &mut dst.data, false)? {
        ReadRequestStatus::Ready => Ok(ReadRequestStatus::Ready),
        ReadRequestStatus::Eof => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "EOF reading request vararg payload",
        )),
        ReadRequestStatus::WouldBlock => unreachable!(),
    }
}

fn write_all_fd_timeout(fd: RawFd, buf: &[u8], timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    let mut written = 0usize;
    while written < buf.len() {
        let ret = unsafe {
            libc::write(
                fd,
                buf[written..].as_ptr() as *const libc::c_void,
                buf.len() - written,
            )
        };
        if ret > 0 {
            written += ret as usize;
            continue;
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for POLLOUT",
                    ));
                };
                let timeout_ms = rem
                    .as_nanos()
                    .div_ceil(1_000_000)
                    .min(i32::MAX as u128) as i32;
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let pr = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                if pr == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for POLLOUT",
                    ));
                }
                if pr < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    return Err(io::Error::last_os_error());
                }
            }
            _ => return Err(err),
        }
    }
    Ok(())
}

fn write_raw_reply_best_effort(fd: RawFd, reply: &RawReply) {
    if write_all_fd_timeout(fd, &reply.fixed, IPC_WRITE_TIMEOUT).is_err() {
        return;
    }
    let data_len = reply.reply_size() as usize;
    if data_len > 0 && data_len <= reply.data.len() {
        let _ = write_all_fd_timeout(fd, &reply.data[..data_len], IPC_WRITE_TIMEOUT);
    }
}

pub struct StandaloneServer {
    pub config: StandaloneConfig,
    listener: Option<OwnedFd>,
    listener_ino: u64,
    epoll_fd: OwnedFd,
    signal_fd: Option<OwnedFd>,
    epoll_slots: Vec<EpollSlot>,
    epoll_freelist: Vec<u32>,
    proc_epoll_slots: HashMap<u32, u32>,
    thread_epoll_slots: HashMap<u32, u32>,
    server_fd_slots: HashMap<u32, u32>,
    queue_fd_slots: HashMap<RawFd, u32>,
    pub registry: Registry,
    pub store: ObjectStore,
    pub ns: Namespace,
    pub sync: SyncEngine,
    pub select: SelectEngine,
    pub tokens: TokenStore,
    pub atoms: AtomTables,
    pub procs: ProcessTable,
    pub threads: ThreadTable,
    pub completions: CompletionEngine,
    pub async_io: AsyncEngine,
    pub fds: FdCore,
    pub mappings: MappingEngine,
    pub user_shared_data: Option<UserSharedData>,
    pub session_shm: Option<SessionShm>,
    pub pipes: NamedPipeEngine,
    pub socks: SocketEngine,
    pub devices: DeviceEngine,
    pub consoles: ConsoleEngine,
    pub d3dkmt: D3dkmtEngine,
    pub changes: ChangeEngine,
    pub user_handles: UserHandleTable,
    pub winstas: WinStaEngine,
    pub classes: ClassEngine,
    pub windows: WindowEngine,
    pub hooks: HookEngine,
    pub clipboards: ClipboardEngine,
    pub queues: QueueEngine,
    pub null_device_obj: Option<ObjectId>,
    pub mailslot_device_obj: Option<ObjectId>,
    pub afd_device_obj: Option<ObjectId>,
    pub nls_mapping_obj: Option<ObjectId>,
    pub key_objects: HashMap<KeyId, ObjectId>,
    timer_heap: BinaryHeap<Reverse<TimerHeapEntry>>,
    timer_gens: HashMap<ObjectId, u64>,
    next_timer_gen: u64,
    had_client: bool,
    persist_deadline_ns: Option<i64>,
    should_exit: bool,
    kill_clients_on_exit: bool,
    cleaned_up: bool,
    req_buf: RawRequest,
    reply_buf: RawReply,
    pub stats: OpcodeStats,
}

impl StandaloneServer {
    pub fn new(
        config: StandaloneConfig,
        listener: OwnedFd,
        listener_ino: u64,
    ) -> io::Result<Self> {
        let registry =
            Registry::load_from_prefix_with_arch(&config.prefix, config.winearch.as_deref())?;
        let prefix_ino = fs::metadata(&config.prefix).map(|m| m.ino()).unwrap_or(0);
        let sync = SyncEngine::detect(prefix_ino, config.no_ntsync, config.no_fsync);
        let epoll_raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epoll_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let epoll_fd = unsafe { OwnedFd::from_raw_fd(epoll_raw) };
        let signal_fd = create_signalfd()?;

        let mut store = ObjectStore::new();
        let ns = Namespace::init(&mut store, &registry);
        let mut key_objects = HashMap::new();
        key_objects.insert(registry.root_key_id(), ns.registry_root);

        let native_machine = native_machine_for_prefix(registry.prefix_type());
        let mappings_dir = config.server_dir.clone();
        let mut server = Self {
            config,
            listener: Some(listener),
            listener_ino,
            epoll_fd,
            signal_fd: Some(signal_fd),
            epoll_slots: Vec::new(),
            epoll_freelist: Vec::new(),
            proc_epoll_slots: HashMap::new(),
            thread_epoll_slots: HashMap::new(),
            server_fd_slots: HashMap::new(),
            queue_fd_slots: HashMap::new(),
            registry,
            store,
            ns,
            sync,
            select: SelectEngine::new(),
            tokens: TokenStore::new(),
            atoms: AtomTables::new(),
            procs: ProcessTable::new(native_machine),
            threads: ThreadTable::new(),
            completions: CompletionEngine::new(),
            async_io: AsyncEngine::new(),
            fds: FdCore::new(),
            mappings: MappingEngine::new(mappings_dir),
            user_shared_data: None,
            session_shm: None,
            pipes: NamedPipeEngine::new(),
            socks: SocketEngine::new(),
            devices: DeviceEngine::new(),
            consoles: ConsoleEngine::new(),
            d3dkmt: D3dkmtEngine::new(),
            changes: ChangeEngine::new(),
            user_handles: UserHandleTable::new(),
            winstas: WinStaEngine::new(),
            classes: ClassEngine::new(),
            windows: WindowEngine::new(),
            hooks: HookEngine::new(),
            clipboards: ClipboardEngine::new(),
            queues: QueueEngine::new(),
            null_device_obj: None,
            mailslot_device_obj: None,
            afd_device_obj: None,
            nls_mapping_obj: None,
            key_objects,
            timer_heap: BinaryHeap::new(),
            timer_gens: HashMap::new(),
            next_timer_gen: 1,
            had_client: false,
            persist_deadline_ns: None,
            should_exit: false,
            kill_clients_on_exit: false,
            cleaned_up: false,
            req_buf: RawRequest::zeroed(),
            reply_buf: RawReply::zeroed(),
            stats: OpcodeStats::new(),
        };

        let allow_synthetic_nls =
            std::env::var_os("DOLPHIN_WINESERVER_ALLOW_SYNTHETIC_NLS").as_deref()
                == Some(std::ffi::OsStr::new("1"));
        server.populate_kernel_objects();
        server.populate_wave3b_objects(allow_synthetic_nls);
        server.set_current_time();
        server.sync_server_fd_epoll();

        let listener_slot = server.alloc_epoll_slot(EpollKind::Listener, 0);
        let listener_tag = encode_epoll_tag(
            EpollKind::Listener as u8,
            server.epoll_slots[listener_slot as usize].generation,
            listener_slot,
        );
        epoll_ctl_add(
            server.epoll_fd.as_raw_fd(),
            server.listener.as_ref().unwrap().as_raw_fd(),
            libc::EPOLLIN as u32,
            listener_tag,
        )?;

        let sig_slot = server.alloc_epoll_slot(EpollKind::SignalFd, 0);
        let sig_tag = encode_epoll_tag(
            EpollKind::SignalFd as u8,
            server.epoll_slots[sig_slot as usize].generation,
            sig_slot,
        );
        epoll_ctl_add(
            server.epoll_fd.as_raw_fd(),
            server.signal_fd.as_ref().unwrap().as_raw_fd(),
            libc::EPOLLIN as u32,
            sig_tag,
        )?;

        Ok(server)
    }

    #[cfg(test)]
    pub fn new_for_test() -> Self {
        let epoll_raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(epoll_raw >= 0);
        let epoll_fd = unsafe { OwnedFd::from_raw_fd(epoll_raw) };
        let registry = Registry::new_empty();
        let sync = SyncEngine::detect(0, true, true);
        let mut store = ObjectStore::new();
        let ns = Namespace::init(&mut store, &registry);
        let mut key_objects = HashMap::new();
        key_objects.insert(registry.root_key_id(), ns.registry_root);
        let native_machine = native_machine_for_prefix(registry.prefix_type());
        let mut server = Self {
            config: StandaloneConfig {
                prefix: PathBuf::new(),
                server_dir: PathBuf::from("/tmp"),
                debug_level: 0,
                persistent: None,
                stats_file: None,
                winearch: None,
                no_ntsync: true,
                no_fsync: true,
            },
            listener: None,
            listener_ino: 0,
            epoll_fd,
            signal_fd: None,
            epoll_slots: Vec::new(),
            epoll_freelist: Vec::new(),
            proc_epoll_slots: HashMap::new(),
            thread_epoll_slots: HashMap::new(),
            server_fd_slots: HashMap::new(),
            queue_fd_slots: HashMap::new(),
            registry,
            store,
            ns,
            sync,
            select: SelectEngine::new(),
            tokens: TokenStore::new(),
            atoms: AtomTables::new(),
            procs: ProcessTable::new(native_machine),
            threads: ThreadTable::new(),
            completions: CompletionEngine::new(),
            async_io: AsyncEngine::new(),
            fds: FdCore::new(),
            mappings: MappingEngine::new(PathBuf::from("/tmp")),
            user_shared_data: None,
            session_shm: None,
            pipes: NamedPipeEngine::new(),
            socks: SocketEngine::new(),
            devices: DeviceEngine::new(),
            consoles: ConsoleEngine::new(),
            d3dkmt: D3dkmtEngine::new(),
            changes: ChangeEngine::new(),
            user_handles: UserHandleTable::new(),
            winstas: WinStaEngine::new(),
            classes: ClassEngine::new(),
            windows: WindowEngine::new(),
            hooks: HookEngine::new(),
            clipboards: ClipboardEngine::new(),
            queues: QueueEngine::new(),
            null_device_obj: None,
            mailslot_device_obj: None,
            afd_device_obj: None,
            nls_mapping_obj: None,
            key_objects,
            timer_heap: BinaryHeap::new(),
            timer_gens: HashMap::new(),
            next_timer_gen: 1,
            had_client: false,
            persist_deadline_ns: None,
            should_exit: false,
            kill_clients_on_exit: false,
            cleaned_up: true,
            req_buf: RawRequest::zeroed(),
            reply_buf: RawReply::zeroed(),
            stats: OpcodeStats::new(),
        };
        server.populate_kernel_objects();
        server.populate_wave3b_objects(true);
        server.set_current_time();
        server.sync_server_fd_epoll();
        server
    }

    #[cfg(test)]
    pub fn spawn_test_thread(&mut self) -> u32 {
        let machine = self.procs.native_machine;
        let (pid, proc_obj) = self
            .procs
            .create_bootstrap_process(&mut self.store, &mut self.sync, &mut self.tokens, None, machine);
        let (tid, thr_obj) = self
            .threads
            .create_bootstrap_thread(
                &mut self.procs,
                &mut self.store,
                &mut self.sync,
                pid,
                None,
                false,
                false,
                false,
            )
            .expect("bootstrap test thread");
        if let Some(p) = self.procs.get_mut(pid) {
            p.start_time = current_nt_time();
        }
        let _ = (proc_obj, thr_obj);
        tid
    }

    fn populate_kernel_objects(&mut self) {
        const EVENTS: &[(&str, bool)] = &[
            ("LowMemoryCondition", false),
            ("LowPagedPoolCondition", false),
            ("LowNonPagedPoolCondition", false),
            ("HighMemoryCondition", true),
            ("HighPagedPoolCondition", true),
            ("HighNonPagedPoolCondition", true),
        ];
        for &(name, signaled) in EVENTS {
            if let Ok(ev_obj) = self.sync.create_event_object(&mut self.store, true, signaled) {
                self.store.make_permanent(ev_obj);
                let _ = self.ns.insert_named(
                    &mut self.store,
                    self.ns.kernel_objects,
                    ascii_to_utf16(name),
                    ev_obj,
                    true,
                );
            }
        }
        let keyed_obj = self.sync.create_keyed_event_object(&mut self.store);
        self.store.make_permanent(keyed_obj);
        let _ = self.ns.insert_named(
            &mut self.store,
            self.ns.kernel_objects,
            ascii_to_utf16("CritSecOutOfMemoryEvent"),
            keyed_obj,
            true,
        );
    }

    fn populate_wave3b_objects(&mut self, allow_synthetic_nls: bool) {
        // \Device\NamedPipe
        let _ = self.pipes.init_device(&mut self.store, &self.ns);

        // \Device\MailSlot (permanent placeholder device per spec §3 Non-Goals)
        let mailslot_obj = self.store.insert(
            ObjectKind::MailslotDevice,
            ObjectTypeId::Device,
            true,
            Vec::new(),
        );
        if self
            .ns
            .insert_named(
                &mut self.store,
                self.ns.device,
                ascii_to_utf16("MailSlot"),
                mailslot_obj,
                true,
            )
            .is_ok()
        {
            self.mailslot_device_obj = Some(mailslot_obj);
        }

        // \Device\ConDrv
        let _ = self.consoles.init_device(&mut self.store, &self.ns);

        // \Device\Null -> /dev/null
        if let Ok(null_obj) = self.devices.create_unix_device(
            self.ns.device,
            ascii_to_utf16("Null"),
            b"/dev/null".to_vec(),
            &mut self.store,
            &self.ns,
        ) {
            self.store.make_permanent(null_obj);
            self.null_device_obj = Some(null_obj);
        }

        // \Device\Afd
        let afd_obj = self.store.insert(
            ObjectKind::SocketDevice,
            ObjectTypeId::Device,
            true,
            Vec::new(),
        );
        if self
            .ns
            .insert_named(
                &mut self.store,
                self.ns.device,
                ascii_to_utf16("Afd"),
                afd_obj,
                true,
            )
            .is_ok()
        {
            self.socks.set_device_obj(afd_obj);
            self.afd_device_obj = Some(afd_obj);
        }

        // Startup kernel mappings:
        // 1. \NLS\NlsSectionLANG_INTL
        if let Ok(nls_obj) = load_intl_mapping(
            &self.config.prefix,
            &self.config.server_dir,
            allow_synthetic_nls,
            &mut self.mappings,
            &mut self.fds,
            &mut self.store,
            &self.ns,
            &mut self.sync,
        ) {
            self.nls_mapping_obj = Some(nls_obj);
        }

        // 2. \KernelObjects\__wine_user_shared_data
        if let Ok((_usd_obj, usd)) = UserSharedData::create_user_data_mapping(
            &self.config.server_dir,
            &mut self.mappings,
            &mut self.fds,
            &mut self.store,
            &self.ns,
            &mut self.sync,
        ) {
            self.user_shared_data = Some(usd);
        }

        // 3. \KernelObjects\__wine_session
        if let Ok((_sess_obj, sess)) = SessionShm::create_session_mapping(
            &self.config.server_dir,
            &mut self.mappings,
            &mut self.fds,
            &mut self.store,
            &self.ns,
            &mut self.sync,
        ) {
            self.session_shm = Some(sess);
        }
    }

    pub fn set_current_time(&mut self) {
        let nt_ticks = current_nt_time();
        let mono_ns = clock_monotonic_ns();
        if let Some(ref mut usd) = self.user_shared_data {
            usd.update_time(nt_ticks, mono_ns);
        }
    }

    /// Applies queued `FdCore` and `ChangeEngine` epoll ops on `EpollKind::ServerFd`
    /// **before** dropping closed `OwnedFd`s so every FD stays valid during `EPOLL_CTL_DEL`.
    pub fn sync_server_fd_epoll(&mut self) {
        let epoll_raw = self.epoll_fd.as_raw_fd();
        for op in self.fds.drain_epoll_ops() {
            match op {
                FdEpollOp::Add {
                    fd_id,
                    unix_fd,
                    events,
                } => {
                    let target_id = fd_id as u32;
                    if let Some(&slot) = self.server_fd_slots.get(&target_id) {
                        let tag = encode_epoll_tag(
                            EpollKind::ServerFd as u8,
                            self.epoll_slots[slot as usize].generation,
                            slot,
                        );
                        let _ = epoll_ctl_mod(epoll_raw, unix_fd, events, tag);
                    } else {
                        let slot = self.alloc_epoll_slot(EpollKind::ServerFd, target_id);
                        let tag = encode_epoll_tag(
                            EpollKind::ServerFd as u8,
                            self.epoll_slots[slot as usize].generation,
                            slot,
                        );
                        if epoll_ctl_add(epoll_raw, unix_fd, events, tag).is_ok() {
                            self.server_fd_slots.insert(target_id, slot);
                        } else {
                            self.release_epoll_slot(slot);
                        }
                    }
                }
                FdEpollOp::Mod {
                    fd_id,
                    unix_fd,
                    events,
                } => {
                    let target_id = fd_id as u32;
                    if let Some(&slot) = self.server_fd_slots.get(&target_id) {
                        let tag = encode_epoll_tag(
                            EpollKind::ServerFd as u8,
                            self.epoll_slots[slot as usize].generation,
                            slot,
                        );
                        let _ = epoll_ctl_mod(epoll_raw, unix_fd, events, tag);
                    } else {
                        let slot = self.alloc_epoll_slot(EpollKind::ServerFd, target_id);
                        let tag = encode_epoll_tag(
                            EpollKind::ServerFd as u8,
                            self.epoll_slots[slot as usize].generation,
                            slot,
                        );
                        if epoll_ctl_add(epoll_raw, unix_fd, events, tag).is_ok() {
                            self.server_fd_slots.insert(target_id, slot);
                        } else {
                            self.release_epoll_slot(slot);
                        }
                    }
                }
                FdEpollOp::Del { fd_id, unix_fd } => {
                    let target_id = fd_id as u32;
                    if let Some(slot) = self.server_fd_slots.remove(&target_id) {
                        epoll_ctl_del(epoll_raw, unix_fd);
                        self.release_epoll_slot(slot);
                    }
                }
            }
        }
        // Safe to drop closed OwnedFds only after EPOLL_CTL_DEL completed above.
        drop(self.fds.drain_closed_fds());

        for op in self.changes.drain_epoll_ops() {
            match op {
                ChangeEpollOp::Add { fd } => {
                    if let Some(&slot) = self.server_fd_slots.get(&INOTIFY_TARGET_ID) {
                        let tag = encode_epoll_tag(
                            EpollKind::ServerFd as u8,
                            self.epoll_slots[slot as usize].generation,
                            slot,
                        );
                        let _ = epoll_ctl_mod(epoll_raw, fd, libc::EPOLLIN as u32, tag);
                    } else {
                        let slot = self.alloc_epoll_slot(EpollKind::ServerFd, INOTIFY_TARGET_ID);
                        let tag = encode_epoll_tag(
                            EpollKind::ServerFd as u8,
                            self.epoll_slots[slot as usize].generation,
                            slot,
                        );
                        if epoll_ctl_add(epoll_raw, fd, libc::EPOLLIN as u32, tag).is_ok() {
                            self.server_fd_slots.insert(INOTIFY_TARGET_ID, slot);
                        } else {
                            self.release_epoll_slot(slot);
                        }
                    }
                }
                ChangeEpollOp::Del { fd } => {
                    if let Some(slot) = self.server_fd_slots.remove(&INOTIFY_TARGET_ID) {
                        epoll_ctl_del(epoll_raw, fd);
                        self.release_epoll_slot(slot);
                    }
                }
            }
        }
        drop(self.changes.drain_closed_fds());
    }

    /// Applies queued `QueueEngine` epoll ops on `EpollKind::QueueFd` using
    /// `EPOLLIN | EPOLLONESHOT` strictly **before** dropping closed `OwnedFd`s.
    pub fn sync_queue_fd_epoll(&mut self) {
        let epoll_raw = self.epoll_fd.as_raw_fd();
        let ev_mask = (libc::EPOLLIN | libc::EPOLLONESHOT) as u32;
        for op in self.queues.drain_epoll_ops() {
            match op {
                QueueEpollOp::Add { tid, fd } => {
                    if let Some(&slot) = self.queue_fd_slots.get(&fd) {
                        self.epoll_slots[slot as usize].target_id = tid;
                        let tag = encode_epoll_tag(
                            EpollKind::QueueFd as u8,
                            self.epoll_slots[slot as usize].generation,
                            slot,
                        );
                        let _ = epoll_ctl_mod(epoll_raw, fd, ev_mask, tag);
                    } else {
                        let slot = self.alloc_epoll_slot(EpollKind::QueueFd, tid);
                        let tag = encode_epoll_tag(
                            EpollKind::QueueFd as u8,
                            self.epoll_slots[slot as usize].generation,
                            slot,
                        );
                        if epoll_ctl_add(epoll_raw, fd, ev_mask, tag).is_ok() {
                            self.queue_fd_slots.insert(fd, slot);
                        } else {
                            self.release_epoll_slot(slot);
                        }
                    }
                }
                QueueEpollOp::Mod { tid, fd } => {
                    if let Some(&slot) = self.queue_fd_slots.get(&fd) {
                        self.epoll_slots[slot as usize].target_id = tid;
                        let tag = encode_epoll_tag(
                            EpollKind::QueueFd as u8,
                            self.epoll_slots[slot as usize].generation,
                            slot,
                        );
                        let _ = epoll_ctl_mod(epoll_raw, fd, ev_mask, tag);
                    }
                }
                QueueEpollOp::Del { fd } => {
                    if let Some(slot) = self.queue_fd_slots.remove(&fd) {
                        epoll_ctl_del(epoll_raw, fd);
                        self.release_epoll_slot(slot);
                    }
                }
            }
        }
        // Safe to drop closed OwnedFds only after EPOLL_CTL_DEL completed above.
        drop(self.queues.drain_pending_close_fds());
    }

    pub fn apply_paint_deltas(&mut self, deltas: &[PaintCountDelta]) {
        if deltas.is_empty() {
            return;
        }
        let wakeups =
            self.queues
                .apply_paint_count_deltas(deltas, &self.store, &mut self.sync, &mut self.select);
        self.flush_wakeups(wakeups);
    }

    pub fn apply_hook_updates(&mut self, updates: &[HookCountUpdate]) {
        if updates.is_empty() {
            return;
        }
        self.queues.apply_hook_count_updates(updates, &self.winstas);
    }

    pub fn apply_win_events(&mut self, current_tid: u32, posts: &[WinEventPost]) {
        if posts.is_empty() {
            return;
        }
        let mut wakeups = Vec::new();
        for post in posts {
            wakeups.extend(self.queues.post_win_event(
                current_tid,
                post,
                &self.user_handles,
                &self.store,
                &mut self.sync,
                &mut self.select,
            ));
        }
        self.flush_wakeups(wakeups);
    }

    pub fn apply_clipboard_posts(&mut self, posts: &[ClipboardPostMsg]) {
        if posts.is_empty() {
            return;
        }
        let mut wakeups = Vec::new();
        for m in posts {
            if m.is_send_notify {
                wakeups.extend(self.queues.send_notify_message(
                    m.window,
                    m.msg,
                    m.wparam,
                    m.lparam,
                    &self.windows,
                    &self.store,
                    &mut self.sync,
                    &mut self.select,
                ));
            } else {
                wakeups.extend(self.queues.post_message(
                    m.window,
                    m.msg,
                    m.wparam,
                    m.lparam,
                    &self.windows,
                    &self.store,
                    &mut self.sync,
                    &mut self.select,
                ));
            }
        }
        self.flush_wakeups(wakeups);
    }

    pub fn apply_destroyed_windows(&mut self, destroyed: &[DestroyedWindow]) {
        if destroyed.is_empty() {
            return;
        }
        let mut wakeups = Vec::new();
        let mut clip_posts = Vec::new();
        for d in destroyed {
            if let Some(ws_id) = self.winstas.get_desktop(d.desktop_id).map(|desk| desk.winstation)
            {
                clip_posts.extend(self.clipboards.cleanup_clipboard_window(ws_id, d.handle));
            }
            wakeups.extend(
                self.queues
                    .cleanup_window(d, &self.store, &mut self.sync, &mut self.select),
            );
        }
        self.flush_wakeups(wakeups);
        self.apply_clipboard_posts(&clip_posts);
    }

    fn handle_queue_fd_event(&mut self, tid: u32, events: u32) {
        let wakeups =
            self.queues
                .on_queue_fd_event(tid, events, &self.store, &mut self.sync, &mut self.select);
        self.flush_wakeups(wakeups);
        self.sync_queue_fd_epoll();
    }

    fn process_gui_timers(&mut self, now_mono_ns: i64) {
        let mut wakeups = self
            .queues
            .expire_timers(now_mono_ns, &self.store, &mut self.sync, &mut self.select);
        wakeups.extend(self.queues.expire_result_timeouts(
            now_mono_ns,
            &self.store,
            &mut self.sync,
            &mut self.select,
        ));
        let expired_desktops = self.winstas.expire_desktop_close_timeouts(now_mono_ns);
        const WM_CLOSE: u32 = 0x0010;
        for (_desk_id, top_window) in expired_desktops {
            if top_window != 0 {
                wakeups.extend(self.queues.post_message(
                    top_window,
                    WM_CLOSE,
                    0,
                    0,
                    &self.windows,
                    &self.store,
                    &mut self.sync,
                    &mut self.select,
                ));
            }
        }
        if !wakeups.is_empty() {
            self.flush_wakeups(wakeups);
        }
        self.sync_queue_fd_epoll();
    }

    fn handle_server_fd_event(&mut self, target_id: u32, events: u32) {
        if target_id == INOTIFY_TARGET_ID {
            let wakeups = self.changes.on_inotify_readable(
                &mut self.store,
                &mut self.sync,
                &mut self.select,
                &mut self.completions,
                &mut self.procs,
                &mut self.threads,
                &mut self.async_io,
            );
            self.flush_wakeups(wakeups);
            self.sync_server_fd_epoll();
            return;
        }
        let fd_id = target_id as FdId;
        let owner = self.fds.owner(fd_id);
        let wakeups = match owner {
            Some(FdOwner::PipeServer(_)) | Some(FdOwner::PipeEnd(_)) => self.pipes.on_poll_event(
                fd_id,
                events,
                &mut self.fds,
                &mut self.async_io,
                &mut self.store,
                &mut self.sync,
                &mut self.select,
                &mut self.completions,
                &mut self.procs,
                &mut self.threads,
            ),
            Some(FdOwner::Socket(sock_id)) => {
                let mut w = self.socks.on_poll_event(
                    sock_id,
                    events as i32,
                    &mut self.fds,
                    &mut self.async_io,
                    &mut self.store,
                    &mut self.sync,
                    &mut self.select,
                    &mut self.completions,
                    &mut self.procs,
                    &mut self.threads,
                );
                let sock_msgs = self
                    .socks
                    .drain_pending_messages(sock_id, &mut self.fds, &self.async_io);
                for m in sock_msgs {
                    w.extend(self.queues.post_message(
                        m.window,
                        m.message,
                        m.wparam,
                        m.lparam,
                        &self.windows,
                        &self.store,
                        &mut self.sync,
                        &mut self.select,
                    ));
                }
                w
            }
            _ => Vec::new(),
        };
        self.flush_wakeups(wakeups);
        self.sync_server_fd_epoll();
        self.sync_queue_fd_epoll();
    }

    pub fn release_handle_obj(&mut self, obj: ObjectId) {
        let Some(hdr) = self.store.get(obj) else {
            return;
        };
        let kind = hdr.kind.clone();
        let handle_count = hdr.handle_count;
        let ref_count = hdr.ref_count;
        let key_id = match kind {
            ObjectKind::Key(kid) => Some(kid),
            _ => None,
        };

        // Pre-release handle-close hooks (while handle_count still reflects closing handle).
        let mut wakeups = Vec::new();
        match &kind {
            ObjectKind::Socket(sock_id) if handle_count == 1 => {
                wakeups.extend(self.socks.on_last_handle_close(
                    *sock_id,
                    &mut self.fds,
                    &mut self.async_io,
                    &mut self.store,
                    &mut self.sync,
                    &mut self.select,
                    &mut self.completions,
                    &mut self.procs,
                    &mut self.threads,
                ));
            }
            ObjectKind::Dir(_) if handle_count == 1 => {
                self.changes.on_dir_handle_close(obj, &self.store);
            }
            ObjectKind::DeviceFile(_) if handle_count == 1 => {
                wakeups.extend(self.devices.close_device_file_handle(
                    obj,
                    handle_count,
                    &mut self.store,
                    &self.ns,
                    &mut self.fds,
                    &mut self.sync,
                    &mut self.select,
                    &mut self.async_io,
                    &mut self.completions,
                    0,
                ));
            }
            _ => {}
        }

        // If this is the final handle AND will drop the final object reference (non-permanent,
        // ref_count == 1), run Wave 3B destruction hooks while `obj` is still present in `store`.
        let will_destroy = handle_count == 1
            && ref_count == 1
            && self.store.get(obj).is_some_and(|h| !h.permanent);
        if will_destroy {
            match &kind {
                ObjectKind::Dir(fd_id) => {
                    wakeups.extend(self.changes.unregister_dir_obj(
                        obj,
                        &mut self.store,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                        &mut self.procs,
                        &mut self.threads,
                        &mut self.async_io,
                    ));
                    wakeups.extend(self.fds.close_fd(
                        *fd_id,
                        None,
                        &mut self.store,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                    ));
                }
                ObjectKind::File(fd_id) => {
                    let (_, cw) = self.async_io.cancel_async_for_fd(
                        *fd_id,
                        None,
                        0,
                        &mut self.store,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                        &mut self.procs,
                        &mut self.threads,
                    );
                    wakeups.extend(cw);
                    wakeups.extend(self.fds.close_fd(
                        *fd_id,
                        None,
                        &mut self.store,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                    ));
                }
                ObjectKind::Mapping(map_id) => {
                    wakeups.extend(self.mappings.destroy_mapping(
                        *map_id,
                        &mut self.fds,
                        &mut self.store,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                    ));
                }
                ObjectKind::PipeServer(_) | ObjectKind::PipeEnd(_) => {
                    wakeups.extend(self.pipes.close_pipe_obj(
                        obj,
                        &kind,
                        &mut self.fds,
                        &mut self.async_io,
                        &mut self.store,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                        &mut self.procs,
                        &mut self.threads,
                        &mut self.tokens,
                    ));
                }
                ObjectKind::Socket(sock_id) => {
                    wakeups.extend(self.socks.close_socket(
                        *sock_id,
                        &mut self.fds,
                        &mut self.async_io,
                        &mut self.store,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                        &mut self.procs,
                        &mut self.threads,
                    ));
                }
                ObjectKind::DeviceManager(mgr_idx) => {
                    wakeups.extend(self.devices.cleanup_device_manager(
                        *mgr_idx,
                        &mut self.store,
                        &self.ns,
                        &mut self.fds,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.async_io,
                        &mut self.completions,
                        &mut self.procs,
                        &mut self.threads,
                    ));
                }
                ObjectKind::Console(c_idx) => {
                    wakeups.extend(self.consoles.destroy_console_object(
                        *c_idx,
                        &mut self.store,
                        &mut self.fds,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.async_io,
                        &mut self.completions,
                        &mut self.procs,
                        &mut self.threads,
                    ));
                }
                ObjectKind::ConsoleServer(s_idx) => {
                    wakeups.extend(self.consoles.destroy_console_server_object(
                        *s_idx,
                        &mut self.store,
                        &mut self.fds,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.async_io,
                        &mut self.completions,
                        &mut self.procs,
                        &mut self.threads,
                    ));
                }
                ObjectKind::ScreenBuffer(sb_idx) => {
                    wakeups.extend(self.consoles.destroy_screen_buffer_object(
                        *sb_idx,
                        &mut self.store,
                        &mut self.fds,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                    ));
                }
                ObjectKind::ConsoleInput(ci_idx) => {
                    self.consoles.destroy_console_input_object(
                        *ci_idx,
                        &mut self.store,
                        &mut self.fds,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                    );
                }
                ObjectKind::ConsoleOutput(co_idx) => {
                    self.consoles.destroy_console_output_object(
                        *co_idx,
                        &mut self.store,
                        &mut self.fds,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                    );
                }
                ObjectKind::D3dkmtObject(_)
                | ObjectKind::D3dkmtMutex(_)
                | ObjectKind::D3dkmtSharedSync(_)
                | ObjectKind::D3dkmtSharedResource(_) => {
                    wakeups.extend(self.d3dkmt.destroy_object(
                        &kind,
                        &mut self.store,
                        &mut self.fds,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                    ));
                    wakeups.extend(self.d3dkmt.close_orphaned_fds(
                        &mut self.store,
                        &mut self.fds,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                    ));
                }
                ObjectKind::Async(idx) => {
                    let deps = self.async_io.destroy_async_object(*idx, &mut self.sync);
                    for dep in deps {
                        self.release_obj_ref_wave3b(dep);
                    }
                }
                ObjectKind::Iosb(idx) => {
                    self.async_io.destroy_iosb_object(*idx);
                }
                ObjectKind::WindowStation(ws_id) => {
                    self.winstas
                        .destroy_winstation_object(WinStaId(*ws_id), &mut self.store, &self.ns);
                }
                ObjectKind::Desktop(d_id) => {
                    if let Some(ref mut sess) = self.session_shm {
                        self.winstas.destroy_desktop_object(
                            DesktopId(*d_id),
                            sess,
                            &mut self.store,
                            &self.ns,
                        );
                    }
                }
                _ => {}
            }
        }

        let before_pids = self.live_process_set();
        let before_keys = self.snapshot_process_key_handles();
        wakeups.extend(release_object_from_handle(
            obj,
            &mut self.store,
            &mut self.procs,
            &mut self.threads,
            &mut self.sync,
            &mut self.select,
            &mut self.tokens,
            &mut self.completions,
        ));
        if let Some(kid) = key_id {
            self.registry.dec_key_handle_count(kid);
            if self.store.get(obj).is_none() {
                self.key_objects.remove(&kid);
            }
        }
        if self.store.get(obj).is_none() {
            self.cancel_timer_schedule(obj);
        }
        self.flush_wakeups(wakeups);
        self.reconcile_exited_processes(&before_keys, &before_pids);
        self.sync_server_fd_epoll();
    }

    pub fn release_obj_ref_wave3b(&mut self, obj: ObjectId) {
        let Some(hdr) = self.store.get(obj) else {
            return;
        };
        let kind = hdr.kind.clone();
        let will_destroy = hdr.ref_count == 1 && !hdr.permanent;
        let mut wakeups = Vec::new();
        if will_destroy {
            match &kind {
                ObjectKind::Async(idx) => {
                    let deps = self.async_io.destroy_async_object(*idx, &mut self.sync);
                    for dep in deps {
                        self.release_obj_ref_wave3b(dep);
                    }
                }
                ObjectKind::Iosb(idx) => {
                    self.async_io.destroy_iosb_object(*idx);
                }
                ObjectKind::File(fd_id) | ObjectKind::Dir(fd_id) => {
                    if matches!(&kind, ObjectKind::Dir(_)) {
                        wakeups.extend(self.changes.unregister_dir_obj(
                            obj,
                            &mut self.store,
                            &mut self.sync,
                            &mut self.select,
                            &mut self.completions,
                            &mut self.procs,
                            &mut self.threads,
                            &mut self.async_io,
                        ));
                    }
                    wakeups.extend(self.fds.close_fd(
                        *fd_id,
                        None,
                        &mut self.store,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                    ));
                }
                ObjectKind::Mapping(map_id) => {
                    wakeups.extend(self.mappings.destroy_mapping(
                        *map_id,
                        &mut self.fds,
                        &mut self.store,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                    ));
                }
                ObjectKind::D3dkmtObject(_)
                | ObjectKind::D3dkmtMutex(_)
                | ObjectKind::D3dkmtSharedSync(_)
                | ObjectKind::D3dkmtSharedResource(_) => {
                    wakeups.extend(self.d3dkmt.destroy_object(
                        &kind,
                        &mut self.store,
                        &mut self.fds,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                    ));
                    wakeups.extend(self.d3dkmt.close_orphaned_fds(
                        &mut self.store,
                        &mut self.fds,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.completions,
                    ));
                }
                _ => {}
            }
        }
        wakeups.extend(release_object_ref(
            obj,
            &mut self.store,
            &mut self.procs,
            &mut self.threads,
            &mut self.sync,
            &mut self.select,
            &mut self.tokens,
            &mut self.completions,
        ));
        self.flush_wakeups(wakeups);
        self.sync_server_fd_epoll();
    }

    pub fn cleanup_thread_wave3b(&mut self, tid: u32) {
        // Wave 3C GUI thread teardown order:
        // clipboard -> hooks -> windows -> msg_queue (wakes blocked senders) -> desktop.
        let ws_id = self
            .threads
            .get(tid)
            .map(|t| t.pid)
            .and_then(|pid| self.procs.get(pid).and_then(|p| p.winstation))
            .and_then(|ws_obj| match self.store.get(ws_obj).map(|h| &h.kind) {
                Some(ObjectKind::WindowStation(id)) => Some(WinStaId(*id)),
                _ => None,
            });
        if let Some(ws_id) = ws_id {
            let clip_posts = self.clipboards.cleanup_clipboard_thread(ws_id, tid);
            self.apply_clipboard_posts(&clip_posts);
        }
        let hook_updates = if let Some(ref sess) = self.session_shm {
            self.hooks.remove_thread_hooks(
                tid,
                &self.winstas,
                &mut self.threads,
                &self.store,
                &mut self.user_handles,
                sess,
            )
        } else {
            Vec::new()
        };
        self.apply_hook_updates(&hook_updates);
        let (destroyed_wins, paint_deltas) = if let Some(ref mut sess) = self.session_shm {
            self.windows.destroy_thread_windows(
                tid,
                &mut self.winstas,
                &mut self.classes,
                &mut self.user_handles,
                sess,
                &mut self.threads,
                &mut self.atoms,
            )
        } else {
            (Vec::new(), Vec::new())
        };
        self.apply_destroyed_windows(&destroyed_wins);
        self.apply_paint_deltas(&paint_deltas);
        let q_wakeups = if let Some(ref mut sess) = self.session_shm {
            self.queues.free_msg_queue(
                tid,
                &mut self.threads,
                &mut self.winstas,
                &mut self.store,
                &mut self.sync,
                &mut self.select,
                sess,
            )
        } else {
            Vec::new()
        };
        self.flush_wakeups(q_wakeups);
        if let Some(ref mut sess) = self.session_shm {
            self.winstas.detach_thread_desktop(
                tid,
                true,
                clock_monotonic_ns(),
                &mut self.procs,
                &mut self.threads,
                &mut self.store,
                sess,
                &self.ns,
            );
        }
        self.sync_queue_fd_epoll();

        // Task 2 hint: run cancel_all_for_thread BEFORE select.cleanup_thread.
        let mut wakeups = self.async_io.cancel_all_for_thread(
            tid,
            &mut self.store,
            &mut self.sync,
            &mut self.select,
            &mut self.completions,
            &mut self.procs,
            &mut self.threads,
        );
        // Task 8 hint: abandon thread D3dkmt mutexes and close orphaned FDs.
        wakeups.extend(self.d3dkmt.abandon_thread_mutexes(
            tid,
            &mut self.store,
            &mut self.sync,
            &mut self.select,
        ));
        wakeups.extend(self.d3dkmt.close_orphaned_fds(
            &mut self.store,
            &mut self.fds,
            &mut self.sync,
            &mut self.select,
            &mut self.completions,
        ));
        self.flush_wakeups(wakeups);
        self.sync_server_fd_epoll();
    }

    pub fn cleanup_process_wave3b(&mut self, pid: u32) {
        // Wave 3C GUI process teardown order:
        // user_handles -> classes (releasing user atom refs) -> hooks -> winstation -> rawinput_devices.
        let hook_updates = if let Some(ref mut sess) = self.session_shm {
            self.user_handles.free_process_handles(sess, pid);
            self.classes
                .destroy_process_classes_with_atoms(pid, sess, &mut self.atoms);
            let hu = self.hooks.remove_process_hooks(
                pid,
                &self.winstas,
                &mut self.threads,
                &mut self.user_handles,
                sess,
            );
            self.winstas.detach_process_winstation(
                pid,
                &mut self.procs,
                &mut self.store,
                sess,
                &self.ns,
            );
            hu
        } else {
            Vec::new()
        };
        self.apply_hook_updates(&hook_updates);
        if let Some(p) = self.procs.get_mut(pid) {
            p.rawinput_devices.clear();
        }
        self.sync_queue_fd_epoll();

        let mut wakeups = self.async_io.cancel_all_for_process(
            pid,
            &mut self.store,
            &mut self.sync,
            &mut self.select,
            &mut self.completions,
            &mut self.procs,
            &mut self.threads,
        );
        // Task 4 hint: free_process_views BEFORE destroy_process_object.
        wakeups.extend(self.mappings.free_process_views(
            pid,
            &mut self.procs,
            &mut self.fds,
            &mut self.store,
            &mut self.sync,
            &mut self.select,
            &mut self.completions,
        ));
        wakeups.extend(
            self.fds
                .remove_process_locks(pid, &mut self.store, &mut self.sync, &mut self.select),
        );
        self.changes.cleanup_process_cache(pid);
        wakeups.extend(self.consoles.cleanup_process_console(
            pid,
            &mut self.store,
            &mut self.fds,
            &mut self.sync,
            &mut self.select,
            &mut self.async_io,
            &mut self.completions,
            &mut self.procs,
            &mut self.threads,
        ));
        self.flush_wakeups(wakeups);

        let drained = self
            .procs
            .get_mut(pid)
            .map(|p| p.handles.drain_all())
            .unwrap_or_default();
        for obj in drained {
            self.release_handle_obj(obj);
        }
        self.sync_server_fd_epoll();
    }

    pub fn alloc_epoll_slot(&mut self, kind: EpollKind, target_id: u32) -> u32 {
        if let Some(idx) = self.epoll_freelist.pop() {
            let slot = &mut self.epoll_slots[idx as usize];
            slot.kind = kind;
            slot.target_id = target_id;
            slot.active = true;
            idx
        } else {
            let idx = self.epoll_slots.len() as u32;
            self.epoll_slots.push(EpollSlot {
                kind,
                generation: 1,
                target_id,
                active: true,
            });
            idx
        }
    }

    pub fn release_epoll_slot(&mut self, slot_idx: u32) {
        if let Some(slot) = self.epoll_slots.get_mut(slot_idx as usize)
            && slot.active
        {
            slot.active = false;
            let mut next_gen = slot.generation.wrapping_add(1) & EPOLL_GEN_MASK;
            if next_gen == 0 {
                next_gen = 1;
            }
            slot.generation = next_gen;
            self.epoll_freelist.push(slot_idx);
        }
    }

    pub fn is_tag_current(&self, tag: u64) -> bool {
        let (kind, generation, slot_idx) = decode_epoll_tag(tag);
        let Some(slot) = self.epoll_slots.get(slot_idx as usize) else {
            return false;
        };
        slot.active && (slot.kind as u8) == kind && slot.generation == generation
    }

    fn register_process_msg_fd(&mut self, pid: u32) {
        if self.proc_epoll_slots.contains_key(&pid) {
            return;
        }
        let Some(raw_fd) = self
            .procs
            .get(pid)
            .and_then(|p| p.msg_fd.as_ref().map(AsRawFd::as_raw_fd))
        else {
            return;
        };
        let slot = self.alloc_epoll_slot(EpollKind::ClientMsgFd, pid);
        let tag = encode_epoll_tag(
            EpollKind::ClientMsgFd as u8,
            self.epoll_slots[slot as usize].generation,
            slot,
        );
        if epoll_ctl_add(self.epoll_fd.as_raw_fd(), raw_fd, libc::EPOLLIN as u32, tag).is_ok() {
            self.proc_epoll_slots.insert(pid, slot);
        } else {
            self.release_epoll_slot(slot);
        }
    }

    fn register_thread_req_fd(&mut self, tid: u32) {
        if self.thread_epoll_slots.contains_key(&tid) {
            return;
        }
        let Some(raw_fd) = self
            .threads
            .get(tid)
            .and_then(|t| t.request_fd.as_ref().map(AsRawFd::as_raw_fd))
        else {
            return;
        };
        let slot = self.alloc_epoll_slot(EpollKind::ThreadReqFd, tid);
        let tag = encode_epoll_tag(
            EpollKind::ThreadReqFd as u8,
            self.epoll_slots[slot as usize].generation,
            slot,
        );
        if epoll_ctl_add(self.epoll_fd.as_raw_fd(), raw_fd, libc::EPOLLIN as u32, tag).is_ok() {
            self.thread_epoll_slots.insert(tid, slot);
        } else {
            self.release_epoll_slot(slot);
        }
    }

    fn unregister_process_msg_fd(&mut self, pid: u32) {
        if let Some(slot) = self.proc_epoll_slots.remove(&pid) {
            if let Some(fd) = self
                .procs
                .get(pid)
                .and_then(|p| p.msg_fd.as_ref().map(AsRawFd::as_raw_fd))
            {
                epoll_ctl_del(self.epoll_fd.as_raw_fd(), fd);
            }
            self.release_epoll_slot(slot);
        }
    }

    fn unregister_thread_req_fd(&mut self, tid: u32) {
        if let Some(slot) = self.thread_epoll_slots.remove(&tid) {
            if let Some(fd) = self
                .threads
                .get(tid)
                .and_then(|t| t.request_fd.as_ref().map(AsRawFd::as_raw_fd))
            {
                epoll_ctl_del(self.epoll_fd.as_raw_fd(), fd);
            }
            self.release_epoll_slot(slot);
        }
    }

    pub fn reconcile_epoll_fds(&mut self) {
        let stale_threads: Vec<u32> = self
            .thread_epoll_slots
            .keys()
            .copied()
            .filter(|&tid| {
                self.threads
                    .get(tid)
                    .and_then(|t| t.request_fd.as_ref())
                    .is_none()
            })
            .collect();
        for tid in stale_threads {
            self.unregister_thread_req_fd(tid);
        }
        let stale_procs: Vec<u32> = self
            .proc_epoll_slots
            .keys()
            .copied()
            .filter(|&pid| {
                self.procs
                    .get(pid)
                    .and_then(|p| p.msg_fd.as_ref())
                    .is_none()
            })
            .collect();
        for pid in stale_procs {
            self.unregister_process_msg_fd(pid);
        }
    }

    pub fn schedule_timer(&mut self, obj: ObjectId, deadline_mono_ticks: Option<i64>) {
        if let Some(ticks) = deadline_mono_ticks {
            let timer_gen = self.next_timer_gen;
            self.next_timer_gen = self.next_timer_gen.wrapping_add(1).max(1);
            self.timer_gens.insert(obj, timer_gen);
            self.timer_heap.push(Reverse(TimerHeapEntry {
                deadline_ns: ticks.saturating_mul(100),
                timer_gen,
                obj_index: obj.index,
                obj_gen: obj.generation,
            }));
        } else {
            self.timer_gens.remove(&obj);
        }
    }

    pub fn cancel_timer_schedule(&mut self, obj: ObjectId) {
        self.timer_gens.remove(&obj);
    }

    pub fn flush_wakeups(&mut self, wakeups: Vec<WaitWakeup>) {
        let mut queue: VecDeque<WaitWakeup> = wakeups.into();
        let mut processed = 0usize;
        while let Some(w_raw) = queue.pop_front() {
            processed += 1;
            if processed > 4096 {
                break;
            }
            let (w, extra) = prepare_thread_wakeup(
                w_raw,
                &mut self.procs,
                &mut self.threads,
                &mut self.store,
                &mut self.sync,
                &mut self.select,
                &mut self.tokens,
                &mut self.completions,
            );
            queue.extend(extra);
            let Some(wait_fd) = self
                .threads
                .get(w.tid)
                .and_then(|t| t.wait_fd.as_ref().map(AsRawFd::as_raw_fd))
            else {
                continue;
            };
            let mut bytes = [0u8; core::mem::size_of::<crate::protocol::WakeUpReply>()];
            // Safety: WakeUpReply is repr(C) POD (u64 + i32 + i32 = 16 bytes, no padding holes).
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (&w.reply as *const crate::protocol::WakeUpReply).cast::<u8>(),
                    bytes.as_mut_ptr(),
                    bytes.len(),
                );
            }
            let _ = write_all_fd_timeout(wait_fd, &bytes, IPC_WRITE_TIMEOUT);
        }
    }

    pub fn fire_registry_notifies(&mut self, notifies: Vec<StandaloneNotify>) {
        let mut wakeups = Vec::new();
        for n in notifies {
            let ev_obj = decode_obj_token(n.event_token);
            if let Some(out) = self.sync.signal_event_object(&self.store, ev_obj) {
                wakeups.extend(self.select.notify_object_signaled(
                    out.obj,
                    out.wake_count,
                    &self.store,
                    &mut self.sync,
                ));
            }
        }
        self.flush_wakeups(wakeups);
    }

    pub fn get_or_create_key_object(&mut self, key_id: KeyId) -> ObjectId {
        if let Some(&obj) = self.key_objects.get(&key_id)
            && self.store.get(obj).is_some()
        {
            return obj;
        }
        let sd = self.registry.key_sd(key_id);
        let obj = self.store.insert(
            ObjectKind::Key(key_id),
            crate::standalone::object::ObjectTypeId::Key,
            false,
            sd,
        );
        self.key_objects.insert(key_id, obj);
        obj
    }

    pub fn snapshot_process_key_handles(&self) -> HashMap<u32, Vec<KeyId>> {
        let mut map = HashMap::new();
        for (&pid, proc) in &self.procs.processes {
            if proc.end_time != 0 {
                continue;
            }
            let mut keys = Vec::new();
            for (_, entry) in proc.handles.entries() {
                if let Some(hdr) = self.store.get(entry.obj)
                    && let ObjectKind::Key(kid) = hdr.kind
                {
                    keys.push(kid);
                }
            }
            if !keys.is_empty() {
                map.insert(pid, keys);
            }
        }
        map
    }

    pub fn reconcile_exited_processes(&mut self, before: &HashMap<u32, Vec<KeyId>>, before_pids: &HashSet<u32>) {
        let live: HashSet<u32> = self
            .procs
            .processes
            .iter()
            .filter(|(_, p)| p.end_time == 0)
            .map(|(&pid, _)| pid)
            .collect();
        for &pid in before_pids {
            if !live.contains(&pid) {
                self.registry.remove_notify_owner(pid as u64);
                if let Some(keys) = before.get(&pid) {
                    for &kid in keys {
                        self.registry.dec_key_handle_count(kid);
                    }
                }
            }
        }
        self.key_objects
            .retain(|_, &mut obj| self.store.get(obj).is_some());
        self.timer_gens
            .retain(|obj, _| self.store.get(*obj).is_some());
    }

    pub fn live_process_set(&self) -> HashSet<u32> {
        self.procs
            .processes
            .iter()
            .filter(|(_, p)| p.end_time == 0)
            .map(|(&pid, _)| pid)
            .collect()
    }

    fn process_timers(&mut self, now_mono_ns: i64) {
        let now_mono_ticks = now_mono_ns.div_euclid(100);
        while let Some(Reverse(top)) = self.timer_heap.peek().copied() {
            if top.deadline_ns > now_mono_ns {
                break;
            }
            self.timer_heap.pop();
            let obj = ObjectId {
                index: top.obj_index,
                generation: top.obj_gen,
            };
            if self.timer_gens.get(&obj).copied() != Some(top.timer_gen) {
                continue;
            }
            let Some(expired) = self.sync.expire_timer(obj, &self.store, now_mono_ticks) else {
                self.timer_gens.remove(&obj);
                continue;
            };
            let mut wakeups = self.select.notify_object_signaled(
                expired.obj,
                usize::MAX,
                &self.store,
                &mut self.sync,
            );
            if expired.callback != 0
                && let Some(tid) = expired.thread_tid
                && let Some(thr_obj) = expired.thread_obj
                && matches!(
                    self.store.get(thr_obj).map(|h| &h.kind),
                    Some(ObjectKind::Thread(t)) if *t == tid
                )
                && self
                    .threads
                    .get(tid)
                    .is_some_and(|t| t.state != ThreadState::Terminated)
            {
                let call = crate::protocol::ApcCall {
                    user: crate::protocol::UserApc {
                        r#type: crate::protocol::ApcType::User as i32,
                        flags: 0,
                        func: expired.callback,
                        args: [
                            expired.arg,
                            (expired.when as u32) as u64,
                            (expired.when >> 32) as u64,
                        ],
                    },
                };
                if let Ok(Some(w)) = self.select.queue_user_apc(
                    tid,
                    0,
                    call,
                    0,
                    &mut self.store,
                    &mut self.sync,
                ) {
                    wakeups.push(w);
                }
            }
            self.flush_wakeups(wakeups);
            if let Some(next_ticks) = expired.next_deadline_mono {
                self.schedule_timer(expired.obj, Some(next_ticks));
            } else {
                self.timer_gens.remove(&expired.obj);
            }
        }
    }

    fn accept_clients(&mut self) {
        let Some(listener_raw) = self.listener.as_ref().map(AsRawFd::as_raw_fd) else {
            return;
        };
        loop {
            let client_raw = unsafe {
                libc::accept4(
                    listener_raw,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                )
            };
            if client_raw < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EAGAIN) {
                    break;
                }
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            let client_fd = unsafe { OwnedFd::from_raw_fd(client_raw) };

            let mut parent_pid: u32 = 0;
            let mut ucred = libc::ucred {
                pid: 0,
                uid: 0,
                gid: 0,
            };
            let mut ucred_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let getsock_ret = unsafe {
                libc::getsockopt(
                    client_fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut ucred as *mut libc::ucred).cast::<libc::c_void>(),
                    &mut ucred_len,
                )
            };
            if getsock_ret == 0
                && ucred.pid > 0
                && let Some(ppid) = read_parent_pid_from_proc(ucred.pid)
                && let Some(found) = self
                    .procs
                    .processes
                    .values()
                    .find(|p| !p.is_terminating && p.unix_pid == ppid)
                    .map(|p| p.pid)
            {
                parent_pid = found;
            }

            let Ok((req_r, req_w)) = create_pipe_cloexec() else {
                continue;
            };
            if set_nonblocking(req_r.as_raw_fd(), true).is_err() {
                continue;
            }
            let version_bytes = SERVER_PROTOCOL_VERSION.to_ne_bytes();
            if send_fd_msg(client_fd.as_raw_fd(), &version_bytes, Some(req_w.as_raw_fd())).is_err() {
                continue;
            }
            drop(req_w);

            let machine = self.procs.native_machine;
            let (pid, proc_obj) = self.procs.create_bootstrap_process(
                &mut self.store,
                &mut self.sync,
                &mut self.tokens,
                Some(client_fd),
                machine,
            );
            if let Some(p) = self.procs.get_mut(pid) {
                p.parent_id = parent_pid;
                p.start_time = current_nt_time();
            }
            let Ok((tid, _thr_obj)) = self.threads.create_bootstrap_thread(
                &mut self.procs,
                &mut self.store,
                &mut self.sync,
                pid,
                Some(req_r),
                false,
                false,
                false,
            ) else {
                let wakeups = release_object_ref(
                    proc_obj,
                    &mut self.store,
                    &mut self.procs,
                    &mut self.threads,
                    &mut self.sync,
                    &mut self.select,
                    &mut self.tokens,
                    &mut self.completions,
                );
                self.flush_wakeups(wakeups);
                continue;
            };
            self.had_client = true;
            self.persist_deadline_ns = None;
            self.register_process_msg_fd(pid);
            self.register_thread_req_fd(tid);
        }
    }

    fn handle_signal_fd(&mut self) {
        let Some(sfd) = self.signal_fd.as_ref().map(AsRawFd::as_raw_fd) else {
            return;
        };
        let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
        loop {
            let ret = unsafe {
                libc::read(
                    sfd,
                    (&mut info as *mut libc::signalfd_siginfo).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::signalfd_siginfo>(),
                )
            };
            if ret == std::mem::size_of::<libc::signalfd_siginfo>() as isize {
                if info.ssi_signo == libc::SIGINT as u32
                    || info.ssi_signo == libc::SIGTERM as u32
                {
                    self.kill_clients_on_exit = true;
                    self.should_exit = true;
                }
            } else {
                break;
            }
        }
    }

    fn process_async_timeouts(&mut self, now_mono_ns: i64) {
        let wakeups = self.async_io.expire_timeouts(
            now_mono_ns,
            &mut self.store,
            &mut self.sync,
            &mut self.select,
            &mut self.completions,
            &mut self.procs,
            &mut self.threads,
        );
        self.flush_wakeups(wakeups);
    }

    fn handle_client_msg_fd(&mut self, pid: u32) {
        let res = match self.procs.get_mut(pid) {
            Some(proc) => drain_process_msg_fds(proc),
            None => {
                self.unregister_process_msg_fd(pid);
                return;
            }
        };
        match res {
            Ok(true) => {}
            Ok(false) | Err(_) => {
                self.unregister_process_msg_fd(pid);
                let has_startup = if let Some(proc) = self.procs.get_mut(pid) {
                    proc.msg_fd = None;
                    proc.startup_info.is_some()
                } else {
                    false
                };
                // Wine C server/process.c:906-921: msg_fd EOF aborts StartupInfo.
                if has_startup {
                    let wakeups = set_process_startup_state(
                        &mut self.procs,
                        &mut self.store,
                        &mut self.threads,
                        &mut self.sync,
                        &mut self.select,
                        &mut self.tokens,
                        &mut self.completions,
                        pid,
                        StartupState::Aborted,
                    );
                    self.flush_wakeups(wakeups);
                }
            }
        }
    }

    fn handle_thread_eof(&mut self, tid: u32) {
        self.unregister_thread_req_fd(tid);
        let before_pids = self.live_process_set();
        let before_keys = self.snapshot_process_key_handles();
        let proc_info = self
            .threads
            .get(tid)
            .map(|t| (t.pid, t.state == ThreadState::Terminated));
        if let Some((pid, false)) = proc_info {
            self.cleanup_thread_wave3b(tid);
            let is_last_thread = self
                .procs
                .get(pid)
                .is_some_and(|p| p.running_threads <= 1);
            if is_last_thread {
                self.cleanup_process_wave3b(pid);
            }
        }
        let wakeups = cleanup_exiting_thread(
            tid,
            &mut self.procs,
            &mut self.threads,
            &mut self.store,
            &mut self.sync,
            &mut self.select,
            &mut self.tokens,
            &mut self.completions,
        );
        self.flush_wakeups(wakeups);
        self.reconcile_exited_processes(&before_keys, &before_pids);
        self.reconcile_epoll_fds();
        self.sync_server_fd_epoll();
        self.sync_queue_fd_epoll();
        self.update_persistence_state(clock_monotonic_ns());
    }

    fn handle_thread_req_fd(&mut self, tid: u32) {
        let Some(req_fd) = self
            .threads
            .get(tid)
            .and_then(|t| t.request_fd.as_ref().map(AsRawFd::as_raw_fd))
        else {
            self.unregister_thread_req_fd(tid);
            return;
        };

        // Drain pending SCM_RIGHTS FDs from this thread's process msg_fd before
        // dispatching so `init_first_thread`/`init_thread`/`new_process` always see
        // FDs that raced ahead of `epoll` readiness on `msg_fd`.
        if let Some(pid) = self.threads.get(tid).map(|t| t.pid) {
            self.handle_client_msg_fd(pid);
        }

        let mut req = std::mem::replace(&mut self.req_buf, RawRequest::zeroed());
        let read_res = read_raw_request_into(req_fd, &mut req);
        match read_res {
            Ok(ReadRequestStatus::WouldBlock) => {
                self.req_buf = req;
            }
            Ok(ReadRequestStatus::Eof) | Err(_) => {
                self.req_buf = req;
                self.handle_thread_eof(tid);
            }
            Ok(ReadRequestStatus::Ready) => {
                let mut reply = std::mem::replace(&mut self.reply_buf, RawReply::zeroed());
                reply.fixed.fill(0);
                reply.data.clear();
                let req_code = req.req_code();
                dispatch::dispatch_request(self, tid, &req, &mut reply);
                if self.config.debug_level >= 1 {
                    let err = reply.error();
                    let name = req_code.map_or("unknown", RequestCode::name);
                    match req_code {
                        Some(RequestCode::Select) | Some(RequestCode::GetInprocSyncFd) | Some(RequestCode::Ioctl) | Some(RequestCode::CreateEvent) | Some(RequestCode::EventOp) => {
                            let h0 = u32::from_le_bytes([req.fixed[12], req.fixed[13], req.fixed[14], req.fixed[15]]);
                            let h1 = u32::from_le_bytes([req.fixed[16], req.fixed[17], req.fixed[18], req.fixed[19]]);
                            let rh = u32::from_le_bytes([reply.fixed[8], reply.fixed[9], reply.fixed[10], reply.fixed[11]]);
                            eprintln!("[ws {tid:04x}] {name} -> {err:#010x} (req={h0:#x},{h1:#x} rep={rh:#x} data={})", reply.data.len());
                        }
                        _ => eprintln!("[ws {tid:04x}] {name} -> {err:#010x} (data={})", reply.data.len()),
                    }
                }

                // Register newly created process/thread FDs right away.
                if reply.error() == STATUS_SUCCESS {
                    match req_code {
                        Some(RequestCode::NewProcess) => {
                            let new_pid = reply.read_u32(crate::protocol::NEW_PROCESS_REPLY_PID_OFF);
                            self.register_process_msg_fd(new_pid);
                        }
                        Some(RequestCode::NewThread) => {
                            let new_tid = reply.read_u32(crate::protocol::NEW_THREAD_REPLY_TID_OFF);
                            self.register_thread_req_fd(new_tid);
                        }
                        _ => {}
                    }
                }

                // Guard reply write: `terminate_*` / `on_job_handle_close` may have exited `tid`.
                if let Some(reply_fd) = self
                    .threads
                    .get(tid)
                    .and_then(|t| t.reply_fd.as_ref().map(AsRawFd::as_raw_fd))
                {
                    write_raw_reply_best_effort(reply_fd, &reply);
                }
                self.req_buf = req;
                self.reply_buf = reply;
                self.reconcile_epoll_fds();
                self.sync_server_fd_epoll();
                self.sync_queue_fd_epoll();
                self.update_persistence_state(clock_monotonic_ns());
            }
        }
    }

    fn update_persistence_state(&mut self, now_mono_ns: i64) {
        if !self.had_client {
            return;
        }
        if self.procs.non_system_process_count > 0 {
            self.persist_deadline_ns = None;
            return;
        }
        match self.config.persistent {
            None => self.should_exit = true,
            Some(None) => {}
            Some(Some(secs)) => {
                if secs == 0 {
                    self.should_exit = true;
                } else if self.persist_deadline_ns.is_none() {
                    self.persist_deadline_ns =
                        Some(now_mono_ns.saturating_add((secs as i64).saturating_mul(1_000_000_000)));
                }
            }
        }
    }

    fn next_epoll_timeout_ms(&self, now_mono_ns: i64) -> i32 {
        let mut earliest: Option<i64> = None;
        let mut consider = |dl: i64| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(dl),
                None => dl,
            });
        };
        if let Some(Reverse(top)) = self.timer_heap.peek() {
            consider(top.deadline_ns);
        }
        if let Some(dl) = self.select.next_deadline_ns() {
            consider(dl);
        }
        if let Some(dl) = self.async_io.next_timeout_ns() {
            consider(dl);
        }
        if let Some(dl) = self.queues.next_timer_deadline_ns() {
            consider(dl);
        }
        if let Some(dl) = self.winstas.next_desktop_close_deadline_ns() {
            consider(dl);
        }
        if let Some(dl) = self.persist_deadline_ns {
            consider(dl);
        }
        // Wine C server/fd.c:356,905: wake at least every 16ms to tick KUSER_SHARED_DATA.
        if self.user_shared_data.is_some() {
            consider(now_mono_ns.saturating_add(16_000_000));
        }
        let Some(dl) = earliest else {
            return -1;
        };
        let delta_ns = dl.saturating_sub(now_mono_ns);
        if delta_ns <= 0 {
            0
        } else {
            // Round up so we don't spin waiting for sub-millisecond deadlines.
            let ms = (delta_ns + 999_999) / 1_000_000;
            ms.min(i32::MAX as i64) as i32
        }
    }

    pub fn run(&mut self) -> io::Result<()> {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
        while !self.should_exit {
            let now = clock_monotonic_ns();
            self.set_current_time();
            self.process_timers(now);
            self.process_async_timeouts(now);
            self.process_gui_timers(now);
            let expired_waits = self.select.expire_timeouts(now);
            if !expired_waits.is_empty() {
                self.flush_wakeups(expired_waits);
            }
            self.sync_server_fd_epoll();
            self.sync_queue_fd_epoll();
            if let Some(dl) = self.persist_deadline_ns
                && now >= dl
                && self.procs.non_system_process_count == 0
            {
                self.should_exit = true;
                break;
            }
            let timeout_ms = self.next_epoll_timeout_ms(clock_monotonic_ns());
            let n = unsafe {
                libc::epoll_wait(
                    self.epoll_fd.as_raw_fd(),
                    events.as_mut_ptr(),
                    events.len() as i32,
                    timeout_ms,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                self.cleanup_and_flush();
                return Err(err);
            }
            self.set_current_time();
            for ev in &events[..n as usize] {
                let tag = ev.u64;
                if !self.is_tag_current(tag) {
                    continue;
                }
                let (kind, _gen, slot_idx) = decode_epoll_tag(tag);
                let target_id = self.epoll_slots[slot_idx as usize].target_id;
                match kind {
                    x if x == EpollKind::Listener as u8 => self.accept_clients(),
                    x if x == EpollKind::SignalFd as u8 => self.handle_signal_fd(),
                    x if x == EpollKind::ClientMsgFd as u8 => self.handle_client_msg_fd(target_id),
                    x if x == EpollKind::ThreadReqFd as u8 => self.handle_thread_req_fd(target_id),
                    x if x == EpollKind::ServerFd as u8 => {
                        self.handle_server_fd_event(target_id, ev.events)
                    }
                    x if x == EpollKind::QueueFd as u8 => {
                        self.handle_queue_fd_event(target_id, ev.events)
                    }
                    _ => {}
                }
                if self.should_exit {
                    break;
                }
            }
        }
        self.cleanup_and_flush();
        Ok(())
    }

    pub fn cleanup_and_flush(&mut self) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;
        self.registry.flush_dirty_hives();
        if self.kill_clients_on_exit && self.had_client {
            let my_pid = std::process::id() as i32;
            let mut killed = std::collections::HashSet::new();
            for proc_state in self.procs.processes.values() {
                let upid = proc_state.unix_pid;
                if proc_state.msg_fd.is_some()
                    && upid > 1
                    && upid != my_pid
                    && killed.insert(upid)
                {
                    unsafe {
                        libc::kill(upid, libc::SIGKILL);
                    }
                }
            }
        }
        if let Some(ref path) = self.config.stats_file {
            let _ = self.stats.write_json(path);
        }
        let sock_path = self.config.server_dir.join(SERVER_SOCKET_NAME);
        if let Ok(meta) = fs::symlink_metadata(&sock_path)
            && meta.ino() == self.listener_ino
        {
            let _ = fs::remove_file(&sock_path);
        }
    }
}

impl Drop for StandaloneServer {
    fn drop(&mut self) {
        self.cleanup_and_flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_epoll_generation_ignored() {
        let mut server = StandaloneServer::new_for_test();
        let slot = server.alloc_epoll_slot(EpollKind::ThreadReqFd, 100);
        let stale_tag = encode_epoll_tag(EpollKind::ThreadReqFd as u8, 1, slot);
        assert_eq!(
            decode_epoll_tag(stale_tag),
            (EpollKind::ThreadReqFd as u8, 1, slot)
        );
        assert!(server.is_tag_current(stale_tag));

        server.release_epoll_slot(slot);
        let reused_slot = server.alloc_epoll_slot(EpollKind::ThreadReqFd, 200);
        assert_eq!(reused_slot, slot);
        let fresh_tag = encode_epoll_tag(EpollKind::ThreadReqFd as u8, 2, reused_slot);

        assert!(!server.is_tag_current(stale_tag));
        assert!(server.is_tag_current(fresh_tag));
    }

    #[test]
    fn process_counts_not_double_counted_on_bootstrap_and_eof() {
        let mut server = StandaloneServer::new_for_test();
        server.had_client = true;
        let tid = server.spawn_test_thread();
        assert_eq!(server.procs.process_order.len(), 1);
        assert_eq!(server.procs.running_process_count, 1);
        assert_eq!(server.procs.non_system_process_count, 1);

        server.handle_thread_eof(tid);
        assert!(server.procs.process_order.is_empty());
        assert_eq!(server.procs.running_process_count, 0);
        assert_eq!(server.procs.non_system_process_count, 0);
        assert!(server.should_exit);

        // Exercise accept_clients() over a real Unix domain socket too.
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("sock");
        let (listener, _ino) = bind_standalone_socket(&sock_path).unwrap();
        let mut live = StandaloneServer::new_for_test();
        live.listener = Some(listener);
        let client = unsafe {
            let raw = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            assert!(raw >= 0);
            let cpath = CString::new(sock_path.as_os_str().as_bytes()).unwrap();
            let mut addr: libc::sockaddr_un = std::mem::zeroed();
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            let bytes = cpath.as_bytes_with_nul();
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                addr.sun_path.as_mut_ptr() as *mut u8,
                bytes.len(),
            );
            let slen = (std::mem::size_of::<libc::sa_family_t>() + bytes.len()) as libc::socklen_t;
            assert_eq!(
                libc::connect(raw, &addr as *const libc::sockaddr_un as *const libc::sockaddr, slen),
                0
            );
            OwnedFd::from_raw_fd(raw)
        };
        live.accept_clients();
        assert_eq!(live.procs.process_order.len(), 1);
        assert_eq!(live.procs.running_process_count, 1);
        assert_eq!(live.procs.non_system_process_count, 1);
        let accepted_tid = *live.thread_epoll_slots.keys().next().unwrap();
        drop(client);
        live.handle_thread_eof(accepted_tid);
        assert!(live.procs.process_order.is_empty());
        assert_eq!(live.procs.running_process_count, 0);
        assert_eq!(live.procs.non_system_process_count, 0);
        assert!(live.should_exit);
    }

    #[test]
    fn write_all_fd_timeout_returns_timed_out_when_pipe_full() {
        let (_r, w) = create_pipe_cloexec().unwrap();
        set_nonblocking(w.as_raw_fd(), true).unwrap();
        let chunk = [0xABu8; 4096];
        loop {
            let ret = unsafe {
                libc::write(w.as_raw_fd(), chunk.as_ptr().cast::<libc::c_void>(), chunk.len())
            };
            if ret < 0 {
                assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EAGAIN));
                break;
            }
        }
        let err = write_all_fd_timeout(w.as_raw_fd(), &[1, 2, 3, 4], Duration::from_millis(20))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn timer_apc_skipped_when_arming_thread_terminated() {
        let mut server = StandaloneServer::new_for_test();
        let tid1 = server.spawn_test_thread();
        let pid = server.threads.get(tid1).unwrap().pid;
        let (tid2, _thr2_obj) = server
            .threads
            .create_bootstrap_thread(
                &mut server.procs,
                &mut server.store,
                &mut server.sync,
                pid,
                None,
                false,
                false,
                false,
            )
            .unwrap();
        let thr1_obj = server.threads.get(tid1).unwrap().obj;

        let tmr_obj = {
            let proc = server.procs.processes.get_mut(&pid).unwrap();
            server
                .sync
                .create_timer(&mut server.store, &server.ns, &mut proc.handles, 0x001F_0003, true, &[])
                .unwrap()
        };
        let now_mono = clock_monotonic_ns();
        let out = {
            let proc = server.procs.get(pid).unwrap();
            server
                .sync
                .set_timer(
                    &server.store,
                    &proc.handles,
                    tmr_obj.handle,
                    -100,
                    0,
                    0x1234_5678,
                    0xDEAD_BEEF,
                    tid1,
                    Some(thr1_obj),
                    now_mono.div_euclid(100),
                    current_nt_time(),
                )
                .unwrap()
        };
        server.schedule_timer(out.obj, out.deadline_mono);

        // Terminate thread 1 while thread 2 keeps the process and timer handle alive.
        server.handle_thread_eof(tid1);
        assert!(server.threads.get(tid1).is_some_and(|t| t.state == ThreadState::Terminated)
            || server.threads.get(tid1).is_none());

        server.process_timers(now_mono + 10_000_000);
        // Verify thread 2 still alive and no APC was delivered to terminated tid1.
        assert!(server.threads.get(tid2).is_some());
        assert!(server.select.pending_wait(tid1).is_none());
        assert_eq!(server.select.user_apc_count(tid1), 0);
    }

    #[test]
    fn timer_gens_pruned_on_cancel_expire_and_destroy() {
        let mut server = StandaloneServer::new_for_test();
        let tid = server.spawn_test_thread();
        let pid = server.threads.get(tid).unwrap().pid;
        let thr_obj = server.threads.get(tid).unwrap().obj;

        let tmr1 = {
            let proc = server.procs.processes.get_mut(&pid).unwrap();
            server
                .sync
                .create_timer(&mut server.store, &server.ns, &mut proc.handles, 0x001F_0003, true, &[])
                .unwrap()
        };
        let now_mono = clock_monotonic_ns();
        let out = {
            let proc = server.procs.get(pid).unwrap();
            server
                .sync
                .set_timer(
                    &server.store,
                    &proc.handles,
                    tmr1.handle,
                    -100_000,
                    0,
                    0,
                    0,
                    tid,
                    Some(thr_obj),
                    now_mono.div_euclid(100),
                    current_nt_time(),
                )
                .unwrap()
        };
        server.schedule_timer(out.obj, out.deadline_mono);
        assert!(server.timer_gens.contains_key(&out.obj));

        server.cancel_timer_schedule(out.obj);
        assert!(
            !server.timer_gens.contains_key(&out.obj),
            "cancel_timer_schedule must remove entry from timer_gens"
        );

        // Reschedule far in future and verify old heap entry (now past deadline) doesn't fire it.
        let far_out = {
            let proc = server.procs.get(pid).unwrap();
            server
                .sync
                .set_timer(
                    &server.store,
                    &proc.handles,
                    tmr1.handle,
                    -1_000_000_000,
                    0,
                    0,
                    0,
                    tid,
                    Some(thr_obj),
                    now_mono.div_euclid(100),
                    current_nt_time(),
                )
                .unwrap()
        };
        server.schedule_timer(far_out.obj, far_out.deadline_mono);
        server.process_timers(now_mono + 20_000_000);
        assert!(
            !server.sync.is_signaled(far_out.obj, &server.store, tid),
            "stale timer_heap entry must not collide with rescheduled generation"
        );
        // Fire the rescheduled one-shot timer and confirm timer_gens entry is pruned.
        server.process_timers(now_mono + 200_000_000_000);
        assert!(!server.timer_gens.contains_key(&far_out.obj));
    }

    #[test]
    fn startup_namespace_has_all_wave3b_devices_symlinks_and_mappings() {
        let server = StandaloneServer::new_for_test();
        let resolve = |path: &str, open_link: bool| {
            let u16p = ascii_to_utf16(path);
            server
                .ns
                .resolve_path(&server.store, None, &u16p, true, open_link)
        };

        // Startup devices under \Device\*
        for dev in [
            r"\Device\NamedPipe",
            r"\Device\MailSlot",
            r"\Device\ConDrv",
            r"\Device\Null",
            r"\Device\Afd",
        ] {
            let res = resolve(dev, false).unwrap_or_else(|e| panic!("failed to resolve {dev}: {e:#x}"));
            assert!(res.remaining.is_empty(), "{dev} had unexpected remaining {:?}", res.remaining);
        }

        // Startup symlinks under \??\*
        for link in [
            r"\??\NUL",
            r"\??\PIPE",
            r"\??\MAILSLOT",
            r"\??\CON",
            r"\??\CONIN$",
            r"\??\CONOUT$",
        ] {
            let res = resolve(link, true).unwrap_or_else(|e| panic!("failed to resolve {link}: {e:#x}"));
            assert!(
                matches!(server.store.get(res.object).map(|h| &h.kind), Some(ObjectKind::Symlink(_))),
                "{link} must be a Symlink"
            );
        }

        // Following \??\NUL, \??\PIPE, \??\MAILSLOT resolves to device objects.
        assert_eq!(resolve(r"\??\NUL", false).unwrap().object, server.null_device_obj.unwrap());
        assert_eq!(resolve(r"\??\PIPE", false).unwrap().object, server.pipes.device_obj().unwrap());
        assert_eq!(resolve(r"\??\MAILSLOT", false).unwrap().object, server.mailslot_device_obj.unwrap());

        // Following \??\CON, \??\CONIN$, \??\CONOUT$ hits \Device\ConDrv with remaining subpath.
        let con_res = resolve(r"\??\CON", false).unwrap();
        assert_eq!(con_res.object, server.consoles.device_obj().unwrap());
        assert_eq!(con_res.remaining, ascii_to_utf16("Console"));

        // Startup kernel mappings.
        for map_path in [
            r"\NLS\NlsSectionLANG_INTL",
            r"\KernelObjects\__wine_user_shared_data",
            r"\KernelObjects\__wine_session",
        ] {
            let res = resolve(map_path, false).unwrap_or_else(|e| panic!("failed to resolve {map_path}: {e:#x}"));
            assert!(
                matches!(server.store.get(res.object).map(|h| &h.kind), Some(ObjectKind::Mapping(_))),
                "{map_path} must resolve to a Mapping"
            );
        }
        assert!(server.user_shared_data.is_some());
        assert!(server.session_shm.is_some());
        assert!(server.nls_mapping_obj.is_some());
    }

    #[test]
    fn stale_server_fd_epoll_generation_ignored() {
        let mut server = StandaloneServer::new_for_test();
        let (r1, _w1) = create_pipe_cloexec().unwrap();
        let fd1 = server.fds.create_anonymous_fd(
            r1,
            FdOwner::PipeEnd(1),
            0,
            false,
            &mut server.sync,
        );
        server.fds.set_poll_events(fd1, libc::POLLIN as i32);
        server.sync_server_fd_epoll();

        let slot1 = *server.server_fd_slots.get(&(fd1 as u32)).expect("fd1 registered");
        let gen1 = server.epoll_slots[slot1 as usize].generation;
        let stale_tag = encode_epoll_tag(EpollKind::ServerFd as u8, gen1, slot1);
        assert!(server.is_tag_current(stale_tag));

        // Close fd1 -> EPOLL_CTL_DEL runs BEFORE dropping OwnedFd.
        let _ = server.fds.close_fd(
            fd1,
            None,
            &mut server.store,
            &mut server.sync,
            &mut server.select,
            &mut server.completions,
        );
        server.sync_server_fd_epoll();
        assert!(!server.server_fd_slots.contains_key(&(fd1 as u32)));
        assert!(!server.is_tag_current(stale_tag));

        // Allocate a new ServerFd reusing the same epoll slot.
        let (r2, w2) = create_pipe_cloexec().unwrap();
        let fd2 = server.fds.create_anonymous_fd(
            r2,
            FdOwner::PipeEnd(2),
            0,
            false,
            &mut server.sync,
        );
        server.fds.set_poll_events(fd2, libc::POLLIN as i32);
        server.sync_server_fd_epoll();

        let slot2 = *server.server_fd_slots.get(&(fd2 as u32)).expect("fd2 registered");
        assert_eq!(slot2, slot1, "freelist should reuse released ServerFd slot");
        let gen2 = server.epoll_slots[slot2 as usize].generation;
        assert_ne!(gen2, gen1);
        let fresh_tag = encode_epoll_tag(EpollKind::ServerFd as u8, gen2, slot2);
        assert!(!server.is_tag_current(stale_tag));
        assert!(server.is_tag_current(fresh_tag));

        // Delivering stale tag must be ignored cleanly without panicking or affecting fd2.
        if server.is_tag_current(stale_tag) {
            let (_k, _g, idx) = decode_epoll_tag(stale_tag);
            let tid_target = server.epoll_slots[idx as usize].target_id;
            server.handle_server_fd_event(tid_target, libc::EPOLLIN as u32);
        }
        assert!(server.fds.get_unix_fd(fd2).is_some());
        drop(w2);
        let _ = server.fds.close_fd(
            fd2,
            None,
            &mut server.store,
            &mut server.sync,
            &mut server.select,
            &mut server.completions,
        );
        server.sync_server_fd_epoll();
    }

    #[test]
    fn abrupt_exit_cleans_locks_asyncs_mutexes_and_delete_on_close() {
        use crate::protocol::{
            AsyncData, D3DKMT_MUTEX, D3dkmtMutexAcquireRequest, D3dkmtObjectCreateRequest,
            FILE_DELETE_ON_CLOSE, FILE_NON_DIRECTORY_FILE, FILE_READ_DATA, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA,
        };
        use crate::standalone::async_io::AsyncQueueType;

        let tmp = tempfile::tempdir().unwrap();
        let file_path = tmp.path().join("abrupt_exit.bin");
        fs::write(&file_path, b"0123456789abcdef").unwrap();

        let mut server = StandaloneServer::new_for_test();
        let tid1 = server.spawn_test_thread();
        let pid1 = server.threads.get(tid1).unwrap().pid;
        let tid2 = server.spawn_test_thread();
        let pid2 = server.threads.get(tid2).unwrap().pid;

        // 1. Open file with delete-on-close + hold byte-range lock in pid1.
        let fd1 = server
            .fds
            .open_unix_fd(
                None,
                &file_path,
                ascii_to_utf16(r"\??\C:\abrupt_exit.bin"),
                libc::O_RDWR,
                0o600,
                FILE_READ_DATA | FILE_WRITE_DATA | 0x0001_0000, // DELETE
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE,
                FdOwner::RegularFile,
                &mut server.sync,
            )
            .unwrap();
        let file_obj = server
            .store
            .insert(ObjectKind::File(fd1), ObjectTypeId::File, false, Vec::new());
        let _fh1 = server
            .procs
            .get_mut(pid1)
            .unwrap()
            .handles
            .alloc(file_obj, 0x001F_01FF, 0)
            .unwrap();
        server.store.grab_for_handle(file_obj);
        server.store.release(file_obj);
        assert!(
            server
                .fds
                .lock_fd(pid1, fd1, 0, 8, false, false, &mut server.store, &mut server.sync)
                .unwrap()
                .is_none()
        );

        // Open a second handle to verify byte-range lock conflicts BEFORE pid1 exits.
        let fd2 = server
            .fds
            .open_unix_fd(
                None,
                &file_path,
                ascii_to_utf16(r"\??\C:\abrupt_exit.bin"),
                libc::O_RDWR,
                0o600,
                FILE_READ_DATA | FILE_WRITE_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_NON_DIRECTORY_FILE,
                FdOwner::RegularFile,
                &mut server.sync,
            )
            .unwrap();
        let lock_conflict =
            server
                .fds
                .lock_fd(pid2, fd2, 0, 8, false, false, &mut server.store, &mut server.sync);
        assert_eq!(
            lock_conflict,
            Err(crate::protocol::STATUS_FILE_LOCK_CONFLICT)
        );

        // 2. Create a pending AsyncOp owned by tid1/pid1.
        let (async_id, _async_obj) = server.async_io.create_async(
            &mut server.store,
            &mut server.sync,
            tid1,
            fd1,
            AsyncQueueType::Read,
            AsyncData::default(),
            Vec::new(),
            false,
            None,
            None,
        );
        server.async_io.set_async_pid(async_id, pid1);

        // 3. Create and acquire a D3dkmtMutex in tid1/pid1.
        let mtx_create_req = D3dkmtObjectCreateRequest {
            r#type: D3DKMT_MUTEX,
            fd: -1,
            value: 0,
            ..Default::default()
        };
        let mtx_reply = server
            .d3dkmt
            .d3dkmt_object_create(
                &mtx_create_req,
                &[],
                tid1,
                &mut server.procs,
                &server.threads,
                &mut server.store,
                &mut server.fds,
                &mut server.sync,
            )
            .unwrap();
        let mtx_global = mtx_reply.global;
        let mtx_obj = server
            .procs
            .get(pid1)
            .unwrap()
            .handles
            .get(mtx_reply.handle)
            .unwrap()
            .obj;
        let _mtx_h2 = server
            .procs
            .get_mut(pid2)
            .unwrap()
            .handles
            .alloc(mtx_obj, 0x001F_0003, 0)
            .unwrap();
        server.store.grab_for_handle(mtx_obj);
        let (acq1_status, _acq1_reply) = server.d3dkmt.d3dkmt_mutex_acquire(
            &D3dkmtMutexAcquireRequest {
                mutex: mtx_global,
                wait_handle: 0,
                wait_status: 0,
                ..Default::default()
            },
            tid1,
            &mut server.procs,
            &server.threads,
            &mut server.store,
            &mut server.sync,
        );
        assert_eq!(acq1_status, STATUS_SUCCESS);

        // Abrupt exit of tid1 (last thread in pid1)!
        server.handle_thread_eof(tid1);

        // AsyncOp must be cancelled (no longer pending).
        let async_done = server
            .async_io
            .get(async_id)
            .is_none_or(|a| a.canceled || a.terminated || !a.pending);
        assert!(async_done, "abrupt exit must cancel pending AsyncOp");

        // D3dkmtMutex must be abandoned -> pid2 acquire returns STATUS_ABANDONED.
        let (acq2_status, _acq2_reply) = server.d3dkmt.d3dkmt_mutex_acquire(
            &D3dkmtMutexAcquireRequest {
                mutex: mtx_global,
                wait_handle: 0,
                wait_status: 0,
                ..Default::default()
            },
            tid2,
            &mut server.procs,
            &server.threads,
            &mut server.store,
            &mut server.sync,
        );
        assert_eq!(acq2_status, crate::protocol::STATUS_ABANDONED);

        // Byte-range lock must have been released -> pid2 can now acquire [0, 8).
        assert!(
            server
                .fds
                .lock_fd(pid2, fd2, 0, 8, false, false, &mut server.store, &mut server.sync)
                .unwrap()
                .is_none()
        );

        // File must be unlinked once the last inode ref (fd2) closes.
        let _ = server.fds.close_fd(
            fd2,
            Some(pid2),
            &mut server.store,
            &mut server.sync,
            &mut server.select,
            &mut server.completions,
        );
        server.sync_server_fd_epoll();
        assert!(!file_path.exists(), "delete-on-close file must be unlinked after exit");

        // Clean up remaining handle in pid2.
        server.handle_thread_eof(tid2);
        assert_eq!(server.store.type_info(ObjectTypeId::File).handle_count, 0);
        assert_eq!(server.store.type_info(ObjectTypeId::Section).handle_count, 0);
    }
}
