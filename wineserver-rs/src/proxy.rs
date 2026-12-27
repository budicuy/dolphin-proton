use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crate::protocol::{
    ALLOC_LUID_REPLY_HIGH_OFF, ALLOC_LUID_REPLY_LOW_OFF, CLOSE_HANDLE_REQ_HANDLE_OFF,
    DUP_HANDLE_REQ_SRC_HANDLE_OFF, EVENT_OP_REQ_HANDLE_OFF, EVENT_OP_REQ_OP_OFF, EVENT_OP_RESET,
    EVENT_OP_SET, GET_OBJ_INFO_REQ_HANDLE_OFF, GET_OBJ_NAME_REQ_HANDLE_OFF,
    GET_OBJ_TYPE_REQ_HANDLE_OFF, GET_SEC_OBJ_REQ_HANDLE_OFF, INIT_FIRST_THREAD_REPLY_TID_OFF,
    INIT_FIRST_THREAD_REQ_REPLY_FD_OFF, INIT_THREAD_REQ_REPLY_FD_OFF,
    NEW_PROCESS_REQ_MACHINE_OFF, NEW_PROCESS_REQ_SOCKET_FD_OFF, NEW_THREAD_REPLY_TID_OFF,
    NEW_THREAD_REQ_REQUEST_FD_OFF, OpcodeStats, RawReply, RawRequest, RequestCode,
    SERVER_PROTOCOL_VERSION, SET_HANDLE_INFO_REQ_HANDLE_OFF, SET_SEC_OBJ_REQ_HANDLE_OFF,
};
use crate::registry::{Registry, TriggeredNotify, is_rust_key_handle};
use crate::server_dir::{SERVER_SOCKET_NAME, UPSTREAM_SOCKET_NAME, is_lock_held};
use crate::wire::{
    create_pipe_cloexec, create_unix_socketpair, read_raw_reply, read_raw_request,
    recv_client_fd_from_client, recv_server_fd_from_server, send_client_fd_to_server,
    send_server_fd_to_client, set_nonblocking, write_raw_reply, write_raw_request,
};

pub static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

struct InflightFd {
    tid: u32,
    fd_num: i32,
    unix_fd: Option<OwnedFd>,
}

struct ProcessSession {
    id: u64,
    machine: u16,
    client_msg_fd: OwnedFd,
    upstream_msg_fd: OwnedFd,
    initial_handshake_done: bool,
    inflight_fds: Vec<InflightFd>,
    dead: bool,
}

struct ThreadSession {
    process_id: u64,
    tid: u32,
    is_first_thread: bool,
    client_req_r: OwnedFd,
    upstream_req_w: OwnedFd,
    client_reply_w: Option<OwnedFd>,
    upstream_reply_r: Option<OwnedFd>,
    dead: bool,
}

pub struct ProxyConfig {
    pub prefix: PathBuf,
    pub server_dir: PathBuf,
    pub debug_level: i32,
    pub stats_file: Option<PathBuf>,
}

pub struct ProxyServer {
    config: ProxyConfig,
    listener: OwnedFd,
    listener_ino: u64,
    upstream_sock_path: PathBuf,
    upstream_lock: File,
    upstream_child: Child,
    next_process_id: u64,
    next_luid_low: u32,
    processes: Vec<ProcessSession>,
    threads: Vec<ThreadSession>,
    registry: Registry,
    pub stats: OpcodeStats,
}

fn connect_unix(path: &Path) -> io::Result<OwnedFd> {
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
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
    let ret = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            slen,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

pub fn bind_proxy_socket(path: &Path) -> io::Result<(OwnedFd, u64)> {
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
    let ret = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            slen,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    let ret = unsafe { libc::chmod(cpath.as_ptr(), 0o600) };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    let ret = unsafe { libc::listen(fd.as_raw_fd(), 64) };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    let ino = fs::symlink_metadata(path)?.ino();
    Ok((fd, ino))
}

fn accept_client(listener: RawFd) -> io::Result<Option<OwnedFd>> {
    let raw = unsafe {
        libc::accept4(
            listener,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
        )
    };
    if raw < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EAGAIN)
            || err.raw_os_error() == Some(libc::EINTR)
        {
            return Ok(None);
        }
        return Err(err);
    }
    Ok(Some(unsafe { OwnedFd::from_raw_fd(raw) }))
}

impl ProxyServer {
    pub fn new(
        config: ProxyConfig,
        listener: OwnedFd,
        listener_ino: u64,
        upstream_lock: File,
        upstream_child: Child,
    ) -> Result<Self, (io::Error, Child)> {
        let upstream_sock_path = config.server_dir.join(UPSTREAM_SOCKET_NAME);
        let registry = match Registry::load_from_prefix(&config.prefix) {
            Ok(reg) => reg,
            Err(err) => return Err((err, upstream_child)),
        };
        Ok(Self {
            config,
            listener,
            listener_ino,
            upstream_sock_path,
            upstream_lock,
            upstream_child,
            next_process_id: 1,
            next_luid_low: 0,
            processes: Vec::new(),
            threads: Vec::new(),
            registry,
            stats: OpcodeStats::new(),
        })
    }

    pub fn run(&mut self) -> io::Result<()> {
        while !SHUTDOWN_FLAG.load(Ordering::Relaxed) {
            let mut pollfds: Vec<libc::pollfd> = Vec::with_capacity(
                1 + self.processes.len() * 2 + self.threads.len(),
            );
            pollfds.push(libc::pollfd {
                fd: self.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            let proc_base = pollfds.len();
            for proc_s in &self.processes {
                pollfds.push(libc::pollfd {
                    fd: proc_s.client_msg_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                pollfds.push(libc::pollfd {
                    fd: proc_s.upstream_msg_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            let thr_base = pollfds.len();
            for thr in &self.threads {
                pollfds.push(libc::pollfd {
                    fd: thr.client_req_r.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }

            let proc_poll_count = self.processes.len();
            let thr_poll_count = self.threads.len();
            let timeout_ms = if proc_poll_count == 0 { 100 } else { 500 };
            let ready =
                unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, timeout_ms) };
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }

            if (pollfds[0].revents & libc::POLLIN) != 0 {
                while let Some(client_fd) = accept_client(self.listener.as_raw_fd())? {
                    if let Err(err) = self.register_accepted_client(client_fd) {
                        if self.config.debug_level > 0 {
                            eprintln!("[dolphin-wineserver] accept upstream connect failed: {err}");
                        }
                        if !is_lock_held(&self.upstream_lock).unwrap_or(false) {
                            self.cleanup_and_flush();
                            return Ok(());
                        }
                    }
                }
            }

            for i in 0..proc_poll_count {
                let c_rev = pollfds[proc_base + i * 2].revents;
                let u_rev = pollfds[proc_base + i * 2 + 1].revents;
                if (c_rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                    self.drain_client_msg_fds(i);
                }
                if (u_rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                    self.drain_upstream_msg_fds(i);
                }
            }

            for i in 0..thr_poll_count {
                if self.threads[i].dead {
                    continue;
                }
                let rev = pollfds[thr_base + i].revents;
                if (rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                    self.handle_thread_event(i);
                }
            }

            self.reap_dead();

            let upstream_exited = self.upstream_child.try_wait().ok().flatten().is_some();
            if self.processes.is_empty()
                && (upstream_exited || !is_lock_held(&self.upstream_lock).unwrap_or(false))
            {
                break;
            }
        }

        self.cleanup_and_flush();
        Ok(())
    }

    fn cleanup_and_flush(&mut self) {
        self.registry.flush_dirty_hives();
        if let Some(ref stats_path) = self.config.stats_file
            && let Err(err) = self.stats.write_json(stats_path)
        {
            eprintln!(
                "[dolphin-wineserver] failed to write stats to {}: {err}",
                stats_path.display()
            );
        }
        if self.config.debug_level > 0 {
            eprint!("[dolphin-wineserver] {}", self.stats.format_summary(15));
        }

        let sock_path = self.config.server_dir.join(SERVER_SOCKET_NAME);
        if let Ok(meta) = fs::symlink_metadata(&sock_path)
            && meta.ino() == self.listener_ino
        {
            let _ = fs::remove_file(&sock_path);
        }
        let _ = fs::remove_file(&self.upstream_sock_path);

        if self.upstream_child.try_wait().ok().flatten().is_none() {
            let pid = self.upstream_child.id() as libc::pid_t;
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            let mut exited = false;
            for _ in 0..100 {
                if self.upstream_child.try_wait().ok().flatten().is_some() {
                    exited = true;
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            if !exited {
                let _ = self.upstream_child.kill();
                let _ = self.upstream_child.wait();
            }
        }
    }

    fn connect_upstream_with_retry(&self) -> io::Result<OwnedFd> {
        connect_unix_with_retry(&self.upstream_sock_path, || {
            is_lock_held(&self.upstream_lock).unwrap_or(false)
        })
    }

    fn register_accepted_client(&mut self, client_msg_fd: OwnedFd) -> io::Result<()> {
        let upstream_msg_fd = self.connect_upstream_with_retry()?;
        set_nonblocking(client_msg_fd.as_raw_fd(), true)?;
        set_nonblocking(upstream_msg_fd.as_raw_fd(), true)?;
        let id = self.next_process_id;
        self.next_process_id += 1;
        self.processes.push(ProcessSession {
            id,
            machine: 0x8664,
            client_msg_fd,
            upstream_msg_fd,
            initial_handshake_done: false,
            inflight_fds: Vec::new(),
            dead: false,
        });
        Ok(())
    }

    fn find_process_idx(&self, process_id: u64) -> Option<usize> {
        self.processes.iter().position(|p| p.id == process_id)
    }

    fn drain_client_msg_fds(&mut self, proc_idx: usize) {
        if self.processes[proc_idx].dead {
            return;
        }
        let sock = self.processes[proc_idx].client_msg_fd.as_raw_fd();
        loop {
            match recv_client_fd_from_client(sock) {
                Ok(None) => break,
                Ok(Some(None)) => {
                    self.processes[proc_idx].dead = true;
                    break;
                }
                Ok(Some(Some((meta, unix_fd)))) => {
                    self.processes[proc_idx].inflight_fds.push(InflightFd {
                        tid: meta.tid,
                        fd_num: meta.fd,
                        unix_fd,
                    });
                }
                Err(err) => {
                    if self.config.debug_level > 0 {
                        eprintln!(
                            "[dolphin-wineserver] client msg_fd error (proc {}): {err}",
                            self.processes[proc_idx].id
                        );
                    }
                    self.processes[proc_idx].dead = true;
                    break;
                }
            }
        }
    }

    fn drain_upstream_msg_fds(&mut self, proc_idx: usize) {
        if self.processes[proc_idx].dead {
            return;
        }
        loop {
            let u_sock = self.processes[proc_idx].upstream_msg_fd.as_raw_fd();
            let c_sock = self.processes[proc_idx].client_msg_fd.as_raw_fd();
            match recv_server_fd_from_server(u_sock) {
                Ok(None) => break,
                Ok(Some(None)) => {
                    self.processes[proc_idx].dead = true;
                    break;
                }
                Ok(Some(Some((handle, unix_fd_opt)))) => {
                    if !self.processes[proc_idx].initial_handshake_done {
                        if handle != SERVER_PROTOCOL_VERSION && self.config.debug_level > 0 {
                            eprintln!(
                                "[dolphin-wineserver] WARNING: upstream protocol version {handle} != {SERVER_PROTOCOL_VERSION}"
                            );
                        }
                        let Some(upstream_req_w) = unix_fd_opt else {
                            self.processes[proc_idx].dead = true;
                            break;
                        };
                        let Ok((proxy_req_r, proxy_req_w)) = create_pipe_cloexec() else {
                            self.processes[proc_idx].dead = true;
                            break;
                        };
                        let _ = set_nonblocking(proxy_req_r.as_raw_fd(), true);
                        if send_server_fd_to_client(c_sock, handle, Some(proxy_req_w.as_raw_fd()))
                            .is_err()
                        {
                            self.processes[proc_idx].dead = true;
                            break;
                        }
                        drop(proxy_req_w);
                        let process_id = self.processes[proc_idx].id;
                        self.processes[proc_idx].initial_handshake_done = true;
                        self.threads.push(ThreadSession {
                            process_id,
                            tid: 0,
                            is_first_thread: true,
                            client_req_r: proxy_req_r,
                            upstream_req_w,
                            client_reply_w: None,
                            upstream_reply_r: None,
                            dead: false,
                        });
                    } else if send_server_fd_to_client(
                        c_sock,
                        handle,
                        unix_fd_opt.as_ref().map(AsRawFd::as_raw_fd),
                    )
                    .is_err()
                    {
                        self.processes[proc_idx].dead = true;
                        break;
                    }
                }
                Err(err) => {
                    if self.config.debug_level > 0 {
                        eprintln!(
                            "[dolphin-wineserver] upstream msg_fd error (proc {}): {err}",
                            self.processes[proc_idx].id
                        );
                    }
                    self.processes[proc_idx].dead = true;
                    break;
                }
            }
        }
    }

    fn pop_inflight_fd(&mut self, proc_idx: usize, thread_tid: u32, fd_num: i32) -> Option<InflightFd> {
        let queue = &mut self.processes[proc_idx].inflight_fds;
        if let Some(pos) = queue
            .iter()
            .position(|item| item.fd_num == fd_num && item.tid == thread_tid)
        {
            return Some(queue.remove(pos));
        }
        if let Some(pos) = queue
            .iter()
            .position(|item| item.fd_num == fd_num && item.tid == 0)
        {
            return Some(queue.remove(pos));
        }
        if let Some(pos) = queue.iter().position(|item| item.fd_num == fd_num) {
            return Some(queue.remove(pos));
        }
        None
    }

    fn flush_thread_inflight_fds(
        &mut self,
        proc_idx: usize,
        thread_tid: u32,
        is_first_thread: bool,
    ) -> io::Result<()> {
        let u_sock = self.processes[proc_idx].upstream_msg_fd.as_raw_fd();
        let mut to_send: Vec<InflightFd> = Vec::new();
        let mut keep: Vec<InflightFd> = Vec::new();
        for item in self.processes[proc_idx].inflight_fds.drain(..) {
            let matches = (thread_tid != 0 && item.tid == thread_tid)
                || (is_first_thread && item.tid == 0);
            if matches {
                to_send.push(item);
            } else {
                keep.push(item);
            }
        }
        self.processes[proc_idx].inflight_fds = keep;

        for item in to_send {
            send_client_fd_to_server(
                u_sock,
                item.tid,
                item.fd_num,
                item.unix_fd.as_ref().map(AsRawFd::as_raw_fd),
            )?;
        }
        Ok(())
    }

    fn handle_thread_event(&mut self, thr_idx: usize) {
        let process_id = self.threads[thr_idx].process_id;
        let Some(proc_idx) = self.find_process_idx(process_id) else {
            self.threads[thr_idx].dead = true;
            return;
        };
        if self.processes[proc_idx].dead {
            self.threads[thr_idx].dead = true;
            return;
        }

        // Ensure all client-sent SCM_RIGHTS FDs are queued before inspecting the request.
        self.drain_client_msg_fds(proc_idx);

        let req_opt = read_raw_request(self.threads[thr_idx].client_req_r.as_raw_fd());
        let req = match req_opt {
            Ok(Some(r)) => r,
            Ok(None) => {
                self.threads[thr_idx].dead = true;
                return;
            }
            Err(err) => {
                if self.config.debug_level > 0 {
                    eprintln!("[dolphin-wineserver] read_request error: {err}");
                }
                self.threads[thr_idx].dead = true;
                return;
            }
        };

        let result = self.dispatch_request(proc_idx, thr_idx, req);
        if let Err(err) = result {
            if self.config.debug_level > 0 {
                eprintln!("[dolphin-wineserver] dispatch error: {err}");
            }
            self.threads[thr_idx].dead = true;
        }
    }

    fn dispatch_request(
        &mut self,
        proc_idx: usize,
        thr_idx: usize,
        req: RawRequest,
    ) -> io::Result<()> {
        let raw_code = req.req_code_raw();
        let code = RequestCode::from_i32(raw_code);
        let proc_id = self.processes[proc_idx].id;
        let is_wow64 = !matches!(self.processes[proc_idx].machine, 0x8664 | 0xAA64);
        let thr_tid = self.threads[thr_idx].tid;
        let is_first = self.threads[thr_idx].is_first_thread;

        if self.threads[thr_idx].client_reply_w.is_some()
            && let Some(c) = code
            && self.try_dispatch_rust(proc_id, is_wow64, thr_idx, c, &req)?
        {
            return Ok(());
        }

        self.stats.record_proxied(raw_code);

        if matches!(
            code,
            Some(RequestCode::InitFirstThread) | Some(RequestCode::InitThread)
        ) {
            let reply_fd_off = if code == Some(RequestCode::InitFirstThread) {
                INIT_FIRST_THREAD_REQ_REPLY_FD_OFF
            } else {
                INIT_THREAD_REQ_REPLY_FD_OFF
            };
            let reply_fd_num = req.read_i32(reply_fd_off);
            let popped = self
                .pop_inflight_fd(proc_idx, thr_tid, reply_fd_num)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("missing inflight reply_fd {reply_fd_num} for {:?}", code),
                    )
                })?;
            let client_reply_w = popped.unix_fd.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "inflight reply_fd had no unix fd")
            })?;
            let (up_reply_r, up_reply_w) = create_pipe_cloexec()?;
            let u_sock = self.processes[proc_idx].upstream_msg_fd.as_raw_fd();
            send_client_fd_to_server(
                u_sock,
                popped.tid,
                reply_fd_num,
                Some(up_reply_w.as_raw_fd()),
            )?;
            drop(up_reply_w);
            self.threads[thr_idx].client_reply_w = Some(client_reply_w);
            self.threads[thr_idx].upstream_reply_r = Some(up_reply_r);

            self.flush_thread_inflight_fds(proc_idx, thr_tid, is_first)?;
            write_raw_request(self.threads[thr_idx].upstream_req_w.as_raw_fd(), &req)?;

            let reply = self.read_reply_and_drain(proc_idx, thr_idx)?;
            if code == Some(RequestCode::InitFirstThread) && reply.error() == 0 {
                self.threads[thr_idx].tid = reply.read_u32(INIT_FIRST_THREAD_REPLY_TID_OFF);
            }
            let cw = self.threads[thr_idx]
                .client_reply_w
                .as_ref()
                .unwrap()
                .as_raw_fd();
            write_raw_reply(cw, &reply)?;
            return Ok(());
        }

        if code == Some(RequestCode::NewThread) {
            let req_fd_num = req.read_i32(NEW_THREAD_REQ_REQUEST_FD_OFF);
            let mut pending_new_req_r: Option<OwnedFd> = None;
            let mut pending_up_req_w: Option<OwnedFd> = None;
            if req_fd_num != -1
                && let Some(popped) = self.pop_inflight_fd(proc_idx, thr_tid, req_fd_num)
                && let Some(client_req_r) = popped.unix_fd
            {
                let (up_req_r, up_req_w) = create_pipe_cloexec()?;
                let _ = set_nonblocking(client_req_r.as_raw_fd(), true);
                let u_sock = self.processes[proc_idx].upstream_msg_fd.as_raw_fd();
                send_client_fd_to_server(
                    u_sock,
                    popped.tid,
                    req_fd_num,
                    Some(up_req_r.as_raw_fd()),
                )?;
                drop(up_req_r);
                pending_new_req_r = Some(client_req_r);
                pending_up_req_w = Some(up_req_w);
            }

            self.flush_thread_inflight_fds(proc_idx, thr_tid, is_first)?;
            write_raw_request(self.threads[thr_idx].upstream_req_w.as_raw_fd(), &req)?;
            let reply = self.read_reply_and_drain(proc_idx, thr_idx)?;
            if reply.error() == 0
                && let (Some(client_req_r), Some(upstream_req_w)) =
                    (pending_new_req_r, pending_up_req_w)
            {
                let new_tid = reply.read_u32(NEW_THREAD_REPLY_TID_OFF);
                let process_id = self.threads[thr_idx].process_id;
                self.threads.push(ThreadSession {
                    process_id,
                    tid: new_tid,
                    is_first_thread: false,
                    client_req_r,
                    upstream_req_w,
                    client_reply_w: None,
                    upstream_reply_r: None,
                    dead: false,
                });
            }
            if let Some(cw) = self.threads[thr_idx].client_reply_w.as_ref() {
                write_raw_reply(cw.as_raw_fd(), &reply)?;
            }
            return Ok(());
        }

        if code == Some(RequestCode::NewProcess) {
            let sock_fd_num = req.read_i32(NEW_PROCESS_REQ_SOCKET_FD_OFF);
            let child_machine = match req.read_u16(NEW_PROCESS_REQ_MACHINE_OFF) {
                0 => 0x8664,
                m => m,
            };
            let mut pending_child: Option<(OwnedFd, OwnedFd)> = None;
            if let Some(popped) = self.pop_inflight_fd(proc_idx, thr_tid, sock_fd_num)
                && let Some(child_client_msg_fd) = popped.unix_fd
            {
                let (child_up_local, child_up_remote) = create_unix_socketpair()?;
                set_nonblocking(child_client_msg_fd.as_raw_fd(), true)?;
                set_nonblocking(child_up_local.as_raw_fd(), true)?;
                let u_sock = self.processes[proc_idx].upstream_msg_fd.as_raw_fd();
                send_client_fd_to_server(
                    u_sock,
                    popped.tid,
                    sock_fd_num,
                    Some(child_up_remote.as_raw_fd()),
                )?;
                drop(child_up_remote);
                pending_child = Some((child_client_msg_fd, child_up_local));
            }

            self.flush_thread_inflight_fds(proc_idx, thr_tid, is_first)?;
            write_raw_request(self.threads[thr_idx].upstream_req_w.as_raw_fd(), &req)?;
            let reply = self.read_reply_and_drain(proc_idx, thr_idx)?;
            if reply.error() == 0
                && let Some((child_client_msg_fd, child_up_local)) = pending_child
            {
                let child_id = self.next_process_id;
                self.next_process_id += 1;
                self.registry.inherit_handles(proc_id, child_id);
                self.processes.push(ProcessSession {
                    id: child_id,
                    machine: child_machine,
                    client_msg_fd: child_client_msg_fd,
                    upstream_msg_fd: child_up_local,
                    initial_handshake_done: false,
                    inflight_fds: Vec::new(),
                    dead: false,
                });
            }
            if let Some(cw) = self.threads[thr_idx].client_reply_w.as_ref() {
                write_raw_reply(cw.as_raw_fd(), &reply)?;
            }
            return Ok(());
        }

        // Default transparent forwarder for all remaining opcodes.
        self.flush_thread_inflight_fds(proc_idx, thr_tid, is_first)?;
        write_raw_request(self.threads[thr_idx].upstream_req_w.as_raw_fd(), &req)?;
        if self.threads[thr_idx].upstream_reply_r.is_some() {
            let reply = self.read_reply_and_drain(proc_idx, thr_idx)?;
            if let Some(cw) = self.threads[thr_idx].client_reply_w.as_ref() {
                write_raw_reply(cw.as_raw_fd(), &reply)?;
            }
        }
        Ok(())
    }

    fn try_dispatch_rust(
        &mut self,
        proc_id: u64,
        is_wow64: bool,
        thr_idx: usize,
        code: RequestCode,
        req: &RawRequest,
    ) -> io::Result<bool> {
        let mut triggered: Vec<TriggeredNotify> = Vec::new();
        let reply = match code {
            RequestCode::AllocateLocallyUniqueId => {
                self.next_luid_low = self.next_luid_low.wrapping_add(1).max(1);
                let mut r = RawReply::zeroed();
                r.set_error(0);
                r.set_reply_size(0);
                r.write_u32(ALLOC_LUID_REPLY_LOW_OFF, self.next_luid_low);
                // Disjoint high_part prevents collisions with upstream C wineserver LUIDs (high_part = 0).
                r.write_i32(ALLOC_LUID_REPLY_HIGH_OFF, 1);
                r
            }
            RequestCode::CreateKey => {
                let (r, t) = self.registry.handle_create_key(proc_id, is_wow64, req);
                triggered = t;
                r
            }
            RequestCode::OpenKey => self.registry.handle_open_key(proc_id, is_wow64, req),
            RequestCode::DeleteKey => {
                let (r, t) = self.registry.handle_delete_key(proc_id, req);
                triggered = t;
                r
            }
            RequestCode::EnumKey => self.registry.handle_enum_key(proc_id, req),
            RequestCode::SetKeyValue => {
                let (r, t) = self.registry.handle_set_key_value(proc_id, req);
                triggered = t;
                r
            }
            RequestCode::GetKeyValue => self.registry.handle_get_key_value(proc_id, req),
            RequestCode::EnumKeyValue => self.registry.handle_enum_key_value(proc_id, req),
            RequestCode::DeleteKeyValue => {
                let (r, t) = self.registry.handle_delete_key_value(proc_id, req);
                triggered = t;
                r
            }
            RequestCode::RenameKey => {
                let (r, t) = self.registry.handle_rename_key(proc_id, req);
                triggered = t;
                r
            }
            RequestCode::FlushKey => self.registry.handle_flush_key(proc_id, req),
            RequestCode::FlushKeyDone => self.registry.handle_flush_key_done(req),
            RequestCode::SaveRegistry => self.registry.handle_save_registry(proc_id, req),
            RequestCode::SetRegistryNotification => {
                let (r, reset_ev) = self.registry.handle_set_registry_notification(proc_id, req);
                if let Some(ev) = reset_ev {
                    self.send_upstream_event_op(proc_id, ev, EVENT_OP_RESET);
                }
                r
            }
            RequestCode::CloseHandle
                if is_rust_key_handle(req.read_u32(CLOSE_HANDLE_REQ_HANDLE_OFF)) =>
            {
                let (r, t) = self.registry.handle_close_handle(proc_id, req);
                triggered = t;
                r
            }
            RequestCode::SetHandleInfo
                if is_rust_key_handle(req.read_u32(SET_HANDLE_INFO_REQ_HANDLE_OFF)) =>
            {
                self.registry.handle_set_handle_info(proc_id, req)
            }
            RequestCode::DupHandle
                if is_rust_key_handle(req.read_u32(DUP_HANDLE_REQ_SRC_HANDLE_OFF)) =>
            {
                let (r, t) = self.registry.handle_dup_handle(proc_id, req);
                triggered = t;
                r
            }
            RequestCode::GetObjectInfo
                if is_rust_key_handle(req.read_u32(GET_OBJ_INFO_REQ_HANDLE_OFF)) =>
            {
                self.registry.handle_get_object_info(proc_id, req)
            }
            RequestCode::GetObjectName
                if is_rust_key_handle(req.read_u32(GET_OBJ_NAME_REQ_HANDLE_OFF)) =>
            {
                self.registry.handle_get_object_name(proc_id, req)
            }
            RequestCode::GetObjectType
                if is_rust_key_handle(req.read_u32(GET_OBJ_TYPE_REQ_HANDLE_OFF)) =>
            {
                self.registry.handle_get_object_type(proc_id, req)
            }
            RequestCode::GetSecurityObject
                if is_rust_key_handle(req.read_u32(GET_SEC_OBJ_REQ_HANDLE_OFF)) =>
            {
                self.registry.handle_get_security_object(proc_id, req)
            }
            RequestCode::SetSecurityObject
                if is_rust_key_handle(req.read_u32(SET_SEC_OBJ_REQ_HANDLE_OFF)) =>
            {
                self.registry.handle_set_security_object(proc_id, req)
            }
            _ => return Ok(false),
        };

        self.stats.record_rust(code);
        for notify in triggered {
            self.send_upstream_event_op(notify.proc_id, notify.event_handle, EVENT_OP_SET);
        }
        let cw = self.threads[thr_idx]
            .client_reply_w
            .as_ref()
            .unwrap()
            .as_raw_fd();
        write_raw_reply(cw, &reply)?;
        Ok(true)
    }

    fn send_upstream_event_op(&mut self, target_proc_id: u64, event_handle: u32, op: i32) {
        let Some(target_thr_idx) = self.threads.iter().position(|t| {
            !t.dead && t.process_id == target_proc_id && t.upstream_reply_r.is_some()
        }) else {
            return;
        };
        let Some(target_proc_idx) = self.find_process_idx(target_proc_id) else {
            return;
        };
        let mut req = RawRequest::zeroed();
        req.write_i32(0, RequestCode::EventOp as i32);
        req.write_u32(EVENT_OP_REQ_HANDLE_OFF, event_handle);
        req.write_i32(EVENT_OP_REQ_OP_OFF, op);
        let uw = self.threads[target_thr_idx].upstream_req_w.as_raw_fd();
        if write_raw_request(uw, &req).is_ok() {
            let _ = self.read_reply_and_drain(target_proc_idx, target_thr_idx);
        }
    }

    fn read_reply_and_drain(&mut self, proc_idx: usize, thr_idx: usize) -> io::Result<RawReply> {
        let ur = self.threads[thr_idx]
            .upstream_reply_r
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "missing upstream reply_r"))?
            .as_raw_fd();
        let reply = read_raw_reply(ur)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "upstream closed reply pipe"))?;
        self.drain_upstream_msg_fds(proc_idx);
        Ok(reply)
    }

    fn reap_dead(&mut self) {
        let dead_proc_ids: Vec<u64> = self
            .processes
            .iter()
            .filter(|p| p.dead)
            .map(|p| p.id)
            .collect();
        if !dead_proc_ids.is_empty() {
            for &pid in &dead_proc_ids {
                let _ = self.registry.close_process_handles(pid);
            }
            for thr in &mut self.threads {
                if dead_proc_ids.contains(&thr.process_id) {
                    thr.dead = true;
                }
            }
            self.processes.retain(|p| !p.dead);
        }
        self.threads.retain(|t| !t.dead);
    }
}

fn connect_unix_with_retry<F>(path: &Path, mut should_retry: F) -> io::Result<OwnedFd>
where
    F: FnMut() -> bool,
{
    let mut last_err = None;
    for _ in 0..50 {
        match connect_unix(path) {
            Ok(fd) => return Ok(fd),
            Err(err) if err.raw_os_error() == Some(libc::ECONNREFUSED) => {
                if !should_retry() {
                    return Err(err);
                }
                last_err = Some(err);
                thread::sleep(Duration::from_millis(2));
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "upstream wineserver socket refused connection",
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_unix_retries_until_listen() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("upstream.sock");

        let raw = unsafe {
            libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
        };
        assert!(raw >= 0);
        let listener = unsafe { OwnedFd::from_raw_fd(raw) };

        let cpath = CString::new(sock_path.as_os_str().as_bytes()).unwrap();
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = cpath.as_bytes_with_nul();
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                addr.sun_path.as_mut_ptr() as *mut u8,
                bytes.len(),
            );
        }
        let slen = (std::mem::size_of::<libc::sa_family_t>() + bytes.len()) as libc::socklen_t;
        let ret = unsafe {
            libc::bind(
                listener.as_raw_fd(),
                &addr as *const libc::sockaddr_un as *const libc::sockaddr,
                slen,
            )
        };
        assert_eq!(ret, 0);

        let listen_fd = listener.as_raw_fd();
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            let lret = unsafe { libc::listen(listen_fd, 4) };
            assert_eq!(lret, 0);
            let mut pfd = libc::pollfd {
                fd: listen_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            unsafe {
                libc::poll(&mut pfd, 1, 1000);
            }
            let accepted = unsafe {
                libc::accept4(
                    listen_fd,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_CLOEXEC,
                )
            };
            assert!(accepted >= 0);
            let _ = unsafe { OwnedFd::from_raw_fd(accepted) };
            drop(listener);
        });

        let client = connect_unix_with_retry(&sock_path, || true).unwrap();
        drop(client);
        handle.join().unwrap();
    }
}
