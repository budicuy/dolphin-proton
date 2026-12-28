pub mod async_io;
pub mod atom;
pub mod change;
pub mod completion;
pub mod console;
pub mod d3dkmt;
pub mod device;
pub mod dispatch;
pub mod fd;
pub mod file;
pub mod handle;
pub mod mapping;
pub mod named_pipe;
pub mod namespace;
pub mod object;
pub mod process;
pub mod ptrace;
pub mod select;
pub mod sock;
pub mod sync;
pub mod thread;
pub mod token;

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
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
use crate::standalone::completion::CompletionEngine;
use crate::standalone::namespace::Namespace;
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore};
use crate::standalone::process::{
    ProcessTable, current_nt_time, drain_process_msg_fds, native_machine_for_prefix,
    read_parent_pid_from_proc,
};
use crate::standalone::select::{SelectEngine, WaitWakeup, clock_monotonic_ns};
use crate::standalone::sync::SyncEngine;
use crate::standalone::thread::{
    ThreadState, ThreadTable, cleanup_exiting_thread, release_object_ref,
};
use crate::standalone::token::TokenStore;
use crate::wire::{create_pipe_cloexec, send_fd_msg, set_nonblocking};

pub const EPOLL_GEN_MASK: u32 = 0x00FF_FFFF;
const MAX_VARARG_SIZE: usize = 64 * 1024 * 1024;
const IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

#[repr(u8)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum EpollKind {
    Listener = 1,
    SignalFd = 2,
    ClientMsgFd = 3,
    ThreadReqFd = 4,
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
    pub key_objects: HashMap<KeyId, ObjectId>,
    timer_heap: BinaryHeap<Reverse<TimerHeapEntry>>,
    timer_gens: HashMap<ObjectId, u64>,
    next_timer_gen: u64,
    had_client: bool,
    persist_deadline_ns: Option<i64>,
    should_exit: bool,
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
            key_objects,
            timer_heap: BinaryHeap::new(),
            timer_gens: HashMap::new(),
            next_timer_gen: 1,
            had_client: false,
            persist_deadline_ns: None,
            should_exit: false,
            cleaned_up: false,
            req_buf: RawRequest::zeroed(),
            reply_buf: RawReply::zeroed(),
            stats: OpcodeStats::new(),
        };

        server.populate_kernel_objects();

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
                server_dir: PathBuf::new(),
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
            key_objects,
            timer_heap: BinaryHeap::new(),
            timer_gens: HashMap::new(),
            next_timer_gen: 1,
            had_client: false,
            persist_deadline_ns: None,
            should_exit: false,
            cleaned_up: true,
            req_buf: RawRequest::zeroed(),
            reply_buf: RawReply::zeroed(),
            stats: OpcodeStats::new(),
        };
        server.populate_kernel_objects();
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
        for w in wakeups {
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
                    self.should_exit = true;
                }
            } else {
                break;
            }
        }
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
                if let Some(proc) = self.procs.get_mut(pid) {
                    proc.msg_fd = None;
                }
            }
        }
    }

    fn handle_thread_eof(&mut self, tid: u32) {
        self.unregister_thread_req_fd(tid);
        let before_pids = self.live_process_set();
        let before_keys = self.snapshot_process_key_handles();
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
        if let Some(dl) = self.persist_deadline_ns {
            consider(dl);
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
            self.process_timers(now);
            let expired_waits = self.select.expire_timeouts(now);
            if !expired_waits.is_empty() {
                self.flush_wakeups(expired_waits);
            }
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
}
