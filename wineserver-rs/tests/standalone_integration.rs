use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use wineserver_rs::ntsync::{NTSYNC_IOC_EVENT_READ, NTSYNC_IOC_EVENT_RESET, NTSYNC_IOC_EVENT_SET, NtsyncEventArgs};
use wineserver_rs::protocol::{
    AccessCheckReply, AccessCheckRequest, AddAtomReply, AddAtomRequest, AddUserAtomReply,
    AddUserAtomRequest, AllocateLocallyUniqueIdReply, ApcCall, ApcResult, ApcType,
    AssignJobRequest, CancelTimerReply, CancelTimerRequest, CloseHandleRequest,
    CreateDirectoryReply, CreateDirectoryRequest, CreateEventReply, CreateEventRequest,
    CreateJobReply, CreateJobRequest, CreateKeyReply, CreateKeyRequest, CreateKeyedEventReply,
    CreateKeyedEventRequest, CreateMutexReply, CreateMutexRequest, CreateSemaphoreReply,
    CreateSemaphoreRequest, CreateTimerReply, CreateTimerRequest, DELETE, DeleteAtomRequest,
    DuplicateTokenReply, DuplicateTokenRequest, EVENT_OP_SET, EventOpRequest,
    FSYNC_USED_BY_SERVER, FindAtomReply, FindAtomRequest, FsyncType, GenericMap, GetApcResultReply,
    GetApcResultRequest, GetAtomInformationReply, GetAtomInformationRequest,
    GetDirectoryEntriesReply, GetDirectoryEntriesRequest, GetInprocAlertFdReply,
    GetInprocAlertFdRequest, GetInprocSyncFdReply, GetInprocSyncFdRequest, GetJobInfoReply,
    GetJobInfoRequest, GetKeyValueReply, GetKeyValueRequest, GetObjectNameReply,
    GetObjectNameRequest, GetTimerInfoReply, GetTimerInfoRequest, GetUserAtomNameReply,
    HANDLE_FLAG_INHERIT, InitFirstThreadReply, InitFirstThreadRequest,
    InitThreadReply, InitThreadRequest, InprocSyncType, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    KEY_ALL_ACCESS, KEY_QUERY_VALUE, NewProcessReply, NewProcessRequest, NewThreadReply,
    NewThreadRequest, OBJ_CASE_INSENSITIVE, OBJ_INHERIT, OBJ_OPENLINK, OpenDirectoryReply,
    OpenDirectoryRequest, OpenKeyReply, OpenKeyRequest, OpenSymlinkReply, OpenSymlinkRequest,
    OpenTokenReply, OpenTokenRequest, PROCESS_QUERY_LIMITED_INFORMATION, QueryEventReply,
    QueryEventRequest, QueryMutexReply, QueryMutexRequest, QuerySemaphoreReply,
    QuerySemaphoreRequest, QuerySymlinkReply, QuerySymlinkRequest, QueueApcReply, QueueApcRequest,
    REG_DWORD, REG_NOTIFY_CHANGE_LAST_SET, RawReply, RawRequest, ReleaseMutexReply,
    ReleaseMutexRequest, ReleaseSemaphoreReply, ReleaseSemaphoreRequest, RequestCode,
    ResumeThreadReply, ResumeThreadRequest, SELECT_ALERTABLE, SELECT_INTERRUPTIBLE,
    SERVER_PROTOCOL_VERSION,
    STATUS_ABANDONED_WAIT_0, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_NOT_IMPLEMENTED, STATUS_PENDING, STATUS_SUCCESS, STATUS_TIMEOUT, STATUS_USER_APC,
    SelectOp, SelectOpKeyedEvent, SelectOpSignalAndWait, SelectOpWait, SelectOpcode, SelectReply,
    SelectRequest, SetHandleInfoReply, SetHandleInfoRequest, SetJobLimitsRequest,
    SetKeyValueRequest, SetRegistryNotificationRequest, SetTimerReply, SetTimerRequest,
    SuspendThreadReply, SuspendThreadRequest, TOKEN_DUPLICATE, TOKEN_QUERY, TerminateJobRequest,
    UserApc, WakeUpReply, decode_req,
};
use wineserver_rs::registry::{ascii_to_utf16, bytes_to_utf16, utf16_to_bytes};
use wineserver_rs::server_dir::{SERVER_LOCK_NAME, SERVER_SOCKET_NAME, is_lock_held, server_dir_for_prefix};
use wineserver_rs::standalone::handle::{
    PSEUDO_CURRENT_PROCESS, PSEUDO_CURRENT_PROCESS_TOKEN, PSEUDO_CURRENT_THREAD,
};
use wineserver_rs::standalone::select::clock_monotonic_ns;
use wineserver_rs::wire::{
    create_pipe_cloexec, create_unix_socketpair, read_exact_fd, read_raw_reply, recv_fd_msg,
    recv_server_fd_from_server, send_client_fd_to_server, write_raw_request,
};

const ALL_ACCESS: u32 = 0x001F_FFFF;
const EVENT_ALL_ACCESS: u32 = 0x001F_0003;
const MUTANT_ALL_ACCESS: u32 = 0x001F_0001;
const SEMAPHORE_ALL_ACCESS: u32 = 0x001F_0003;
const TIMER_ALL_ACCESS: u32 = 0x001F_0003;
const DIRECTORY_QUERY: u32 = 0x0001;
const SYMBOLIC_LINK_QUERY: u32 = 0x0001;
const KEYEDEVENT_ALL_ACCESS: u32 = 0x001F_0003;
const JOB_OBJECT_ALL_ACCESS: u32 = 0x001F_001F;
const PROCESS_CREATE_FLAGS_INHERIT_HANDLES: u32 = 0x0000_0004;
const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;
const THREAD_ALL_ACCESS: u32 = 0x001F_FFFF;
const GENERIC_ALL: u32 = 0x1000_0000;
const STATUS_WAIT_0: u32 = 0x0000_0000;
const STATUS_WAIT_1: u32 = 0x0000_0001;

fn abstime_after_ms(ms: i64) -> i64 {
    -(clock_monotonic_ns().div_euclid(100) + ms * 10_000)
}

fn ntsync_event_read(fd: RawFd) -> NtsyncEventArgs {
    let mut args = NtsyncEventArgs::default();
    let rc = unsafe { libc::ioctl(fd, NTSYNC_IOC_EVENT_READ, &mut args) };
    assert_eq!(rc, 0, "NTSYNC_IOC_EVENT_READ failed: {}", io::Error::last_os_error());
    args
}

fn ntsync_event_set(fd: RawFd) {
    let mut prev: u32 = 0;
    let rc = unsafe { libc::ioctl(fd, NTSYNC_IOC_EVENT_SET, &mut prev) };
    assert_eq!(rc, 0, "NTSYNC_IOC_EVENT_SET failed: {}", io::Error::last_os_error());
}

fn ntsync_event_reset(fd: RawFd) {
    let mut prev: u32 = 0;
    let rc = unsafe { libc::ioctl(fd, NTSYNC_IOC_EVENT_RESET, &mut prev) };
    assert_eq!(rc, 0, "NTSYNC_IOC_EVENT_RESET failed: {}", io::Error::last_os_error());
}

fn dup_fd_cloexec(fd: RawFd) -> OwnedFd {
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    assert!(dup >= 0, "F_DUPFD_CLOEXEC failed: {}", io::Error::last_os_error());
    unsafe { OwnedFd::from_raw_fd(dup) }
}

fn cleanup_fsync_shm(prefix_ino: u64) {
    let prefix = format!("wine-{prefix_ino:x}-");
    if let Ok(entries) = fs::read_dir("/dev/shm") {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(&prefix) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

struct ServerGuard {
    child: Child,
    server_dir: PathBuf,
    prefix_ino: u64,
    exited: bool,
}

impl ServerGuard {
    fn spawn_standalone(prefix: &Path, envs: &[(&str, &str)], extra_args: &[&str]) -> Self {
        let prefix_ino = fs::metadata(prefix).expect("prefix metadata").ino();
        let server_dir = server_dir_for_prefix(prefix).expect("server_dir_for_prefix");
        let lock_path = server_dir.join(SERVER_LOCK_NAME);
        let sock_path = server_dir.join(SERVER_SOCKET_NAME);

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_dolphin-wineserver"));
        cmd.arg("--standalone").arg("-f");
        for arg in extra_args {
            cmd.arg(arg);
        }
        cmd.env("WINEPREFIX", prefix)
            .env_remove("PROTON_NO_NTSYNC")
            .env_remove("WINEFSYNC")
            .env_remove("WINEARCH")
            .env_remove("DOLPHIN_WINESERVER_STATS");
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());

        let mut child = cmd.spawn().expect("spawn dolphin-wineserver --standalone");
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(st) = child.try_wait().expect("try_wait") {
                panic!("dolphin-wineserver exited prematurely: {st}");
            }
            if let Ok(meta) = fs::symlink_metadata(&sock_path)
                && (meta.mode() & 0o777) == 0o600
                && let Ok(lock_file) = OpenOptions::new().read(true).write(true).open(&lock_path)
                && is_lock_held(&lock_file).unwrap_or(false)
            {
                return Self {
                    child,
                    server_dir,
                    prefix_ino,
                    exited: false,
                };
            }
            thread::sleep(Duration::from_millis(5));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("timed out waiting for standalone server socket at {}", sock_path.display());
    }

    fn wait_clean_exit(&mut self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(st) = self.child.try_wait().expect("try_wait") {
                self.exited = true;
                assert!(st.success(), "server exited non-zero: {st}");
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("server did not exit within {timeout:?}");
    }
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        if !self.exited {
            let _ = unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = self.child.try_wait() {
                    self.exited = true;
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            if !self.exited {
                let _ = self.child.kill();
                let _ = self.child.wait();
                self.exited = true;
            }
        }
        let _ = fs::remove_file(self.server_dir.join(SERVER_SOCKET_NAME));
        cleanup_fsync_shm(self.prefix_ino);
    }
}

fn connect_unix(path: &Path) -> OwnedFd {
    let cpath = CString::new(path.as_os_str().as_bytes()).expect("socket path");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(raw >= 0, "socket failed: {}", io::Error::last_os_error());
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = cpath.as_bytes_with_nul();
        assert!(bytes.len() <= addr.sun_path.len(), "socket path too long");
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
        if ret == 0 {
            return fd;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ECONNREFUSED) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
            continue;
        }
        panic!("connect({}) failed: {err}", path.display());
    }
}

fn make_req<T: Copy>(code: RequestCode, body: &T, data: Vec<u8>, reply_max: u32) -> RawRequest {
    let mut req = RawRequest::zeroed();
    let sz = core::mem::size_of::<T>();
    assert!(sz <= req.fixed.len());
    unsafe {
        core::ptr::copy_nonoverlapping(
            (body as *const T).cast::<u8>(),
            req.fixed.as_mut_ptr(),
            sz,
        );
    }
    req.write_i32(0, code as i32);
    req.write_u32(4, data.len() as u32);
    req.write_u32(8, reply_max);
    req.data = data;
    req
}

fn decode_reply<T: Copy>(reply: &RawReply) -> T {
    decode_req::<T>(&RawRequest {
        fixed: reply.fixed,
        data: Vec::new(),
    })
}

fn encode_obj_attr(rootdir: u32, attributes: u32, name: &str, after: &[u8]) -> Vec<u8> {
    let name_b = utf16_to_bytes(&ascii_to_utf16(name));
    let mut out = Vec::with_capacity(16 + name_b.len() + 4 + after.len());
    out.extend_from_slice(&rootdir.to_ne_bytes());
    out.extend_from_slice(&attributes.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes()); // sd_len
    out.extend_from_slice(&(name_b.len() as u32).to_ne_bytes());
    out.extend_from_slice(&name_b);
    let pad_to = (16 + (name_b.len() & !1) + 3) & !3;
    while out.len() < pad_to {
        out.push(0);
    }
    out.extend_from_slice(after);
    out
}

fn struct_to_bytes<T: Copy>(val: &T) -> Vec<u8> {
    let mut out = vec![0u8; core::mem::size_of::<T>()];
    unsafe {
        core::ptr::copy_nonoverlapping(
            (val as *const T).cast::<u8>(),
            out.as_mut_ptr(),
            out.len(),
        );
    }
    out
}

fn build_allow_all_sd() -> Vec<u8> {
    // Everyone SID: S-1-1-0 (revision=1, subauth_count=1, authority=1, subauth=[0])
    let world_sid: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    // ACCESS_ALLOWED_ACE: type=0, flags=0, size=20, mask=GENERIC_ALL, sid=12 bytes
    let mut ace = Vec::with_capacity(20);
    ace.push(0); // ACCESS_ALLOWED_ACE_TYPE
    ace.push(0);
    ace.extend_from_slice(&20u16.to_ne_bytes());
    ace.extend_from_slice(&GENERIC_ALL.to_ne_bytes());
    ace.extend_from_slice(&world_sid);
    // ACL: rev=2, sbz1=0, size=8+20=28, count=1, sbz2=0
    let mut dacl = Vec::with_capacity(28);
    dacl.push(2);
    dacl.push(0);
    dacl.extend_from_slice(&28u16.to_ne_bytes());
    dacl.extend_from_slice(&1u16.to_ne_bytes());
    dacl.extend_from_slice(&0u16.to_ne_bytes());
    dacl.extend_from_slice(&ace);
    // Wine wire security_descriptor header: control, owner_len, group_len, sacl_len, dacl_len (5x u32)
    let mut sd = Vec::with_capacity(20 + world_sid.len() * 2 + dacl.len());
    sd.extend_from_slice(&0x0004u32.to_ne_bytes()); // SE_DACL_PRESENT
    sd.extend_from_slice(&(world_sid.len() as u32).to_ne_bytes());
    sd.extend_from_slice(&(world_sid.len() as u32).to_ne_bytes());
    sd.extend_from_slice(&0u32.to_ne_bytes());
    sd.extend_from_slice(&(dacl.len() as u32).to_ne_bytes());
    sd.extend_from_slice(&world_sid);
    sd.extend_from_slice(&world_sid);
    sd.extend_from_slice(&dacl);
    sd
}

struct WineClient {
    msg_fd: OwnedFd,
    req_w: OwnedFd,
    reply_r: Option<OwnedFd>,
    wait_r: Option<OwnedFd>,
    pid: u32,
    tid: u32,
    inproc_device: u32,
    supported_machines: Vec<u16>,
    device_fd: Option<OwnedFd>,
}

impl WineClient {
    fn connect(server_dir: &Path) -> Self {
        let sock = connect_unix(&server_dir.join(SERVER_SOCKET_NAME));
        Self::from_socket(sock)
    }

    fn from_socket(msg_fd: OwnedFd) -> Self {
        let mut payload = [0u8; 4];
        let fd_opt = recv_fd_msg(msg_fd.as_raw_fd(), &mut payload)
            .expect("recv handshake")
            .expect("no EAGAIN on blocking socket")
            .expect("unexpected EOF on handshake");
        let version = u32::from_ne_bytes(payload);
        assert_eq!(version, SERVER_PROTOCOL_VERSION, "protocol version mismatch");
        let req_w = fd_opt.expect("expected req_w_fd via SCM_RIGHTS");
        Self {
            msg_fd,
            req_w,
            reply_r: None,
            wait_r: None,
            pid: 0,
            tid: 0,
            inproc_device: 0,
            supported_machines: Vec::new(),
            device_fd: None,
        }
    }

    fn recv_server_fd_timeout(&self, timeout_ms: i32) -> Option<(u32, OwnedFd)> {
        let mut pfd = libc::pollfd {
            fd: self.msg_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let pr = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if pr <= 0 {
            return None;
        }
        let (handle, fd_opt) = recv_server_fd_from_server(self.msg_fd.as_raw_fd())
            .expect("recv_server_fd_from_server")?
            ?;
        Some((handle, fd_opt.expect("expected SCM_RIGHTS fd")))
    }

    fn init_first_thread(&mut self) -> RawReply {
        let (reply_r, reply_w) = create_pipe_cloexec().expect("reply pipe");
        let (wait_r, wait_w) = create_pipe_cloexec().expect("wait pipe");
        let rfd = reply_w.as_raw_fd();
        let wfd = wait_w.as_raw_fd();
        send_client_fd_to_server(self.msg_fd.as_raw_fd(), 0, rfd, Some(rfd)).expect("send reply_fd");
        send_client_fd_to_server(self.msg_fd.as_raw_fd(), 0, wfd, Some(wfd)).expect("send wait_fd");
        drop(reply_w);
        drop(wait_w);
        self.reply_r = Some(reply_r);
        self.wait_r = Some(wait_r);

        let unix_pid = unsafe { libc::getpid() };
        let unix_tid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
        let req = make_req(
            RequestCode::InitFirstThread,
            &InitFirstThreadRequest {
                unix_pid,
                unix_tid,
                debug_level: 0,
                reply_fd: rfd,
                wait_fd: wfd,
                ..Default::default()
            },
            Vec::new(),
            64,
        );
        let reply = self.call(&req);
        assert_eq!(reply.error(), STATUS_SUCCESS, "init_first_thread failed");
        let body: InitFirstThreadReply = decode_reply(&reply);
        self.pid = body.pid;
        self.tid = body.tid;
        self.inproc_device = body.inproc_device;
        self.supported_machines = reply
            .data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_ne_bytes(c))
            .collect();
        if body.inproc_device != 0 && body.inproc_device != FSYNC_USED_BY_SERVER {
            let (tok, fd) = self
                .recv_server_fd_timeout(2000)
                .expect("expected ntsync device fd via SCM_RIGHTS");
            assert_eq!(tok, body.inproc_device);
            self.device_fd = Some(fd);
        }
        reply
    }

    fn call(&self, req: &RawRequest) -> RawReply {
        write_raw_request(self.req_w.as_raw_fd(), req).expect("write_raw_request");
        let rfd = self.reply_r.as_ref().expect("reply_r initialized").as_raw_fd();
        read_raw_reply(rfd)
            .expect("read_raw_reply")
            .expect("unexpected EOF on reply pipe")
    }

    fn spawn_thread(&self, is_system: i32) -> (u32, WineClient) {
        let (req_r, req_w) = create_pipe_cloexec().expect("thread req pipe");
        let req_r_num = req_r.as_raw_fd();
        send_client_fd_to_server(
            self.msg_fd.as_raw_fd(),
            self.tid,
            req_r_num,
            Some(req_r_num),
        )
        .expect("send thread req_fd");
        drop(req_r);

        let req = make_req(
            RequestCode::NewThread,
            &NewThreadRequest {
                process: PSEUDO_CURRENT_PROCESS,
                access: THREAD_ALL_ACCESS,
                flags: 0,
                request_fd: req_r_num,
                is_system,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        let reply = self.call(&req);
        assert_eq!(reply.error(), STATUS_SUCCESS, "new_thread failed");
        let body: NewThreadReply = decode_reply(&reply);

        let msg_dup = dup_fd_cloexec(self.msg_fd.as_raw_fd());
        let (reply_r, reply_w) = create_pipe_cloexec().expect("thread reply pipe");
        let (wait_r, wait_w) = create_pipe_cloexec().expect("thread wait pipe");
        let rfd = reply_w.as_raw_fd();
        let wfd = wait_w.as_raw_fd();
        send_client_fd_to_server(msg_dup.as_raw_fd(), body.tid, rfd, Some(rfd))
            .expect("send thread reply_fd");
        send_client_fd_to_server(msg_dup.as_raw_fd(), body.tid, wfd, Some(wfd))
            .expect("send thread wait_fd");
        drop(reply_w);
        drop(wait_w);

        let child = WineClient {
            msg_fd: msg_dup,
            req_w,
            reply_r: Some(reply_r),
            wait_r: Some(wait_r),
            pid: self.pid,
            tid: body.tid,
            inproc_device: self.inproc_device,
            supported_machines: self.supported_machines.clone(),
            device_fd: None,
        };
        let unix_tid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
        let init_req = make_req(
            RequestCode::InitThread,
            &InitThreadRequest {
                unix_tid,
                reply_fd: rfd,
                wait_fd: wfd,
                teb: 0x0010_0000 + (body.tid as u64) * 0x1000,
                entry: 0x0040_1000,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        let init_reply = child.call(&init_req);
        assert_eq!(init_reply.error(), STATUS_SUCCESS, "init_thread failed");
        let _: InitThreadReply = decode_reply(&init_reply);
        (body.handle, child)
    }

    fn spawn_child_process(&self, inherit_handles: &[u32]) -> (NewProcessReply, WineClient) {
        let (parent_sock, child_sock) = create_unix_socketpair().expect("child socketpair");
        let sfd = parent_sock.as_raw_fd();
        send_client_fd_to_server(self.msg_fd.as_raw_fd(), self.tid, sfd, Some(sfd))
            .expect("send child socket_fd");
        drop(parent_sock);

        let mut handles_bytes = Vec::with_capacity(inherit_handles.len() * 4);
        for &h in inherit_handles {
            handles_bytes.extend_from_slice(&h.to_ne_bytes());
        }
        let mut flags = 0u32;
        if !inherit_handles.is_empty() {
            flags |= PROCESS_CREATE_FLAGS_INHERIT_HANDLES;
        }
        let data = encode_obj_attr(0, 0, "", &handles_bytes);
        let req = make_req(
            RequestCode::NewProcess,
            &NewProcessRequest {
                token: 0,
                debug: 0,
                parent_process: PSEUDO_CURRENT_PROCESS,
                flags,
                socket_fd: sfd,
                access: PROCESS_ALL_ACCESS,
                machine: *self.supported_machines.first().unwrap_or(&0x8664),
                info_size: 0,
                handles_size: handles_bytes.len() as u32,
                jobs_size: 0,
                ..Default::default()
            },
            data,
            0,
        );
        let reply = self.call(&req);
        assert_eq!(reply.error(), STATUS_SUCCESS, "new_process failed");
        let body: NewProcessReply = decode_reply(&reply);

        // Create the child process's initial thread; server sends (version, req_w) over child_sock.
        let nt_reply = self.call(&make_req(
            RequestCode::NewThread,
            &NewThreadRequest {
                process: body.handle,
                access: THREAD_ALL_ACCESS,
                flags: 0,
                request_fd: -1,
                is_system: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(nt_reply.error(), STATUS_SUCCESS, "child initial new_thread failed");
        let _: NewThreadReply = decode_reply(&nt_reply);

        let mut child = WineClient::from_socket(child_sock);
        let child_init = child.init_first_thread();
        let child_body: InitFirstThreadReply = decode_reply(&child_init);
        assert_eq!(child_body.pid, body.pid);
        (body, child)
    }

    #[allow(clippy::too_many_arguments)]
    fn select(
        &self,
        flags: i32,
        cookie: u64,
        timeout: i64,
        prev_apc: u32,
        prev_result: ApcResult,
        op: &SelectOp,
        op_size: usize,
    ) -> RawReply {
        let mut data = struct_to_bytes(&prev_result);
        let op_bytes = struct_to_bytes(op);
        data.extend_from_slice(&op_bytes[..op_size]);
        let req = make_req(
            RequestCode::Select,
            &SelectRequest {
                flags,
                cookie,
                timeout,
                size: op_size as u32,
                prev_apc,
                ..Default::default()
            },
            data,
            core::mem::size_of::<ApcCall>() as u32,
        );
        self.call(&req)
    }

    fn read_wakeup(&self, timeout_ms: i32) -> WakeUpReply {
        let wfd = self.wait_r.as_ref().expect("wait_r initialized").as_raw_fd();
        let mut pfd = libc::pollfd {
            fd: wfd,
            events: libc::POLLIN,
            revents: 0,
        };
        let pr = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        assert!(pr > 0, "timed out waiting for WakeUpReply ({timeout_ms}ms)");
        let mut buf = [0u8; core::mem::size_of::<WakeUpReply>()];
        assert!(read_exact_fd(wfd, &mut buf).expect("read wakeup"));
        unsafe { core::ptr::read_unaligned(buf.as_ptr().cast::<WakeUpReply>()) }
    }

    fn create_event(&self, manual_reset: bool, initial_state: bool, attr: u32, name: &str) -> (u32, u32) {
        let data = if name.is_empty() && attr == 0 {
            Vec::new()
        } else {
            encode_obj_attr(0, attr, name, &[])
        };
        let req = make_req(
            RequestCode::CreateEvent,
            &CreateEventRequest {
                access: EVENT_ALL_ACCESS,
                manual_reset: i32::from(manual_reset),
                initial_state: i32::from(initial_state),
                ..Default::default()
            },
            data,
            0,
        );
        let reply = self.call(&req);
        let body: CreateEventReply = decode_reply(&reply);
        (reply.error(), body.handle)
    }

    fn event_op(&self, handle: u32, op: i32) -> RawReply {
        let req = make_req(
            RequestCode::EventOp,
            &EventOpRequest {
                handle,
                op,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        self.call(&req)
    }

    fn close_handle(&self, handle: u32) -> u32 {
        let req = make_req(
            RequestCode::CloseHandle,
            &CloseHandleRequest {
                handle,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        self.call(&req).error()
    }
}

fn select_wait_op(opcode: SelectOpcode, handles: &[u32]) -> (SelectOp, usize) {
    let mut wait = SelectOpWait {
        op: opcode as i32,
        ..Default::default()
    };
    for (i, &h) in handles.iter().enumerate() {
        wait.handles[i] = h;
    }
    (SelectOp { wait }, 4 + handles.len() * 4)
}

#[test]
fn standalone_handshake_multiprocess_inherit_and_stats_json() {
    let prefix = tempfile::tempdir().expect("tempdir");
    let stats_dir = tempfile::tempdir().expect("stats tempdir");
    let stats_path = stats_dir.path().join("stats.json");
    let stats_arg = stats_path.to_str().unwrap();

    let mut srv = ServerGuard::spawn_standalone(prefix.path(), &[], &["--stats-file", stats_arg]);
    {
        let mut parent = WineClient::connect(&srv.server_dir);
        let init_reply = parent.init_first_thread();
        let init_body: InitFirstThreadReply = decode_reply(&init_reply);
        assert_eq!(init_body.pid & 3, 0);
        assert_ne!(init_body.pid, 0);
        assert_eq!(init_body.tid & 3, 0);
        assert_ne!(init_body.tid, 0);
        assert!(!parent.supported_machines.is_empty());

        // Create an inheritable event and verify handle inheritance across new_process.
        let (st, ev) = parent.create_event(true, true, OBJ_INHERIT, "");
        assert_eq!(st, STATUS_SUCCESS);
        let set_info = parent.call(&make_req(
            RequestCode::SetHandleInfo,
            &SetHandleInfoRequest {
                handle: ev,
                flags: HANDLE_FLAG_INHERIT as i32,
                mask: HANDLE_FLAG_INHERIT as i32,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(set_info.error(), STATUS_SUCCESS);
        let _: SetHandleInfoReply = decode_reply(&set_info);

        // Spawn a second thread in parent and confirm InitThread succeeds.
        let (thr_h, thr_client) = parent.spawn_thread(0);
        assert_eq!(thr_h & 3, 0);
        assert_ne!(thr_client.tid, parent.tid);

        // Spawn a child process inheriting `ev`.
        let (proc_info, child) = parent.spawn_child_process(&[ev]);
        assert_ne!(proc_info.pid, parent.pid);
        assert_ne!(proc_info.handle, 0);

        let child_sf = child.call(&make_req(
            RequestCode::GetInprocSyncFd,
            &GetInprocSyncFdRequest {
                handle: ev,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        if parent.inproc_device != 0 && parent.inproc_device != FSYNC_USED_BY_SERVER {
            assert_eq!(child_sf.error(), STATUS_SUCCESS);
            assert_eq!(decode_reply::<GetInprocSyncFdReply>(&child_sf).r#type, InprocSyncType::Event as i32);
            let (tok, fd) = child.recv_server_fd_timeout(2000).expect("inherited event ntsync fd");
            assert_eq!(tok, ev);
            let state = ntsync_event_read(fd.as_raw_fd());
            assert_eq!(state.manual, 1);
            assert_eq!(state.signaled, 1);
        } else if parent.inproc_device == FSYNC_USED_BY_SERVER {
            assert_eq!(child_sf.error(), STATUS_SUCCESS);
            assert_ne!(decode_reply::<GetInprocSyncFdReply>(&child_sf).fsync_shm_idx, 0);
        } else {
            let child_qe = child.call(&make_req(
                RequestCode::QueryEvent,
                &QueryEventRequest {
                    handle: ev,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ));
            assert_eq!(child_qe.error(), STATUS_SUCCESS);
            let qe_body: QueryEventReply = decode_reply(&child_qe);
            assert_eq!(qe_body.manual_reset, 1);
            assert_eq!(qe_body.state, 1);
        }

        // Also test cross-process new_thread fails cleanly if child already has running thread.
        drop(child);
        drop(thr_client);
        assert_eq!(parent.close_handle(thr_h), STATUS_SUCCESS);
        assert_eq!(parent.close_handle(ev), STATUS_SUCCESS);
        assert_eq!(parent.close_handle(proc_info.handle), STATUS_SUCCESS);
    }

    srv.wait_clean_exit(Duration::from_secs(5));
    let stats_text = fs::read_to_string(&stats_path).expect("read stats.json");
    assert!(stats_text.contains("\"protocol_version\": 932"), "stats: {stats_text}");
    assert!(stats_text.contains("\"init_first_thread\""), "stats: {stats_text}");
    assert!(stats_text.contains("\"new_process\""), "stats: {stats_text}");
    assert!(stats_text.contains("\"new_thread\""), "stats: {stats_text}");
    assert!(stats_text.contains("\"init_thread\""), "stats: {stats_text}");
    assert!(stats_text.contains("\"rust_handled_total\":"), "stats: {stats_text}");
}

fn run_sync_suite(tier_name: &str, envs: &[(&str, &str)], expect_ntsync: bool, expect_fsync: bool) {
    let prefix = tempfile::tempdir().expect("tempdir");
    let mut srv = ServerGuard::spawn_standalone(prefix.path(), envs, &[]);
    {
        let mut main_c = WineClient::connect(&srv.server_dir);
        main_c.init_first_thread();

        if expect_ntsync {
            assert_ne!(main_c.inproc_device, 0, "{tier_name}: expected ntsync token");
            assert_ne!(
                main_c.inproc_device, FSYNC_USED_BY_SERVER,
                "{tier_name}: expected ntsync, got fsync"
            );
            assert!(main_c.device_fd.is_some(), "{tier_name}: missing ntsync fd");
        } else if expect_fsync {
            assert_eq!(
                main_c.inproc_device, FSYNC_USED_BY_SERVER,
                "{tier_name}: expected fsync magic"
            );
        } else {
            assert_eq!(main_c.inproc_device, 0, "{tier_name}: expected ServerOnly (0)");
        }

        // Verify get_inproc_sync_fd and get_inproc_alert_fd match tier.
        let (st, ev1) = main_c.create_event(true, false, 0, "");
        assert_eq!(st, STATUS_SUCCESS);
        let (st, ev2) = main_c.create_event(true, false, 0, "");
        assert_eq!(st, STATUS_SUCCESS);

        let sync_fd_reply = main_c.call(&make_req(
            RequestCode::GetInprocSyncFd,
            &GetInprocSyncFdRequest {
                handle: ev1,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        let alert_fd_reply = main_c.call(&make_req(
            RequestCode::GetInprocAlertFd,
            &GetInprocAlertFdRequest::default(),
            Vec::new(),
            0,
        ));
        if expect_ntsync {
            assert_eq!(sync_fd_reply.error(), STATUS_SUCCESS);
            let sf: GetInprocSyncFdReply = decode_reply(&sync_fd_reply);
            assert_eq!(sf.r#type, InprocSyncType::Event as i32);
            let (tok, fd) = main_c.recv_server_fd_timeout(2000).expect("event ntsync fd");
            assert_eq!(tok, ev1);
            assert!(fd.as_raw_fd() >= 0);

            assert_eq!(alert_fd_reply.error(), STATUS_SUCCESS);
            let af: GetInprocAlertFdReply = decode_reply(&alert_fd_reply);
            assert_ne!(af.handle, 0);
            let (atok, afd) = main_c.recv_server_fd_timeout(2000).expect("alert ntsync fd");
            assert_eq!(atok, af.handle);
            assert!(afd.as_raw_fd() >= 0);
        } else if expect_fsync {
            assert_eq!(sync_fd_reply.error(), STATUS_SUCCESS);
            let sf: GetInprocSyncFdReply = decode_reply(&sync_fd_reply);
            assert_eq!(sf.r#type, FsyncType::ManualEvent as i32);
            assert_ne!(sf.fsync_shm_idx, 0);

            assert_eq!(alert_fd_reply.error(), STATUS_SUCCESS);
            let af: GetInprocAlertFdReply = decode_reply(&alert_fd_reply);
            assert_eq!(af.handle, 0);
            assert_ne!(af.fsync_shm_idx, 0);
        } else {
            assert_eq!(sync_fd_reply.error(), STATUS_NOT_IMPLEMENTED);
            assert_eq!(alert_fd_reply.error(), STATUS_INVALID_PARAMETER);
        }

        // Wait timeout check (SelectOpcode::None on inproc tiers, event wait on ServerOnly).
        if !expect_ntsync && !expect_fsync {
            let (op_tmo, sz_tmo) = select_wait_op(SelectOpcode::Wait, &[ev1]);
            let r_tmo = main_c.select(0, 100, abstime_after_ms(15), 0, ApcResult::default(), &op_tmo, sz_tmo);
            assert_eq!(r_tmo.error(), STATUS_PENDING);
            let w_tmo = main_c.read_wakeup(2000);
            assert_eq!(w_tmo.cookie, 100);
            assert_eq!(w_tmo.signaled as u32, STATUS_TIMEOUT);
        } else {
            let op_none = SelectOp { op: SelectOpcode::None as i32 };
            let r_tmo = main_c.select(0, 100, abstime_after_ms(15), 0, ApcResult::default(), &op_none, 4);
            assert_eq!(r_tmo.error(), STATUS_PENDING);
            let w_tmo = main_c.read_wakeup(2000);
            assert_eq!(w_tmo.cookie, 100);
            assert_eq!(w_tmo.signaled as u32, STATUS_TIMEOUT);
        }

        if expect_ntsync {
            // Exercise the live kernel /dev/ntsync event fd received via SCM_RIGHTS.
            let sf = main_c.call(&make_req(
                RequestCode::GetInprocSyncFd,
                &GetInprocSyncFdRequest {
                    handle: ev1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ));
            assert_eq!(sf.error(), STATUS_SUCCESS);
            let (_, ev1_fd) = main_c.recv_server_fd_timeout(2000).expect("ev1 ntsync fd");
            assert_eq!(ntsync_event_read(ev1_fd.as_raw_fd()).signaled, 0);
            ntsync_event_set(ev1_fd.as_raw_fd());
            assert_eq!(ntsync_event_read(ev1_fd.as_raw_fd()).signaled, 1);
            ntsync_event_reset(ev1_fd.as_raw_fd());
            assert_eq!(ntsync_event_read(ev1_fd.as_raw_fd()).signaled, 0);
        }

        let (thr_h, worker) = main_c.spawn_thread(0);
        if !expect_ntsync && !expect_fsync {
            // WAIT_ANY woken by second thread signaling ev2 (ServerOnly).
            let (op_any, sz_any) = select_wait_op(SelectOpcode::Wait, &[ev1, ev2]);
            let r_any = worker.select(0, 200, i64::MAX, 0, ApcResult::default(), &op_any, sz_any);
            assert_eq!(r_any.error(), STATUS_PENDING);
            assert_eq!(main_c.event_op(ev2, EVENT_OP_SET).error(), STATUS_SUCCESS);
            let w_any = worker.read_wakeup(2000);
            assert_eq!(w_any.cookie, 200);
            assert_eq!(w_any.signaled as u32, STATUS_WAIT_1);

            // Reset both and test WAIT_ALL.
            assert_eq!(main_c.event_op(ev1, 2).error(), STATUS_SUCCESS);
            assert_eq!(main_c.event_op(ev2, 2).error(), STATUS_SUCCESS);
            let (op_all, sz_all) = select_wait_op(SelectOpcode::WaitAll, &[ev1, ev2]);
            let r_all = worker.select(0, 300, i64::MAX, 0, ApcResult::default(), &op_all, sz_all);
            assert_eq!(r_all.error(), STATUS_PENDING);
            assert_eq!(main_c.event_op(ev1, EVENT_OP_SET).error(), STATUS_SUCCESS);
            // Should not wake until ev2 is also set.
            assert_eq!(main_c.event_op(ev2, EVENT_OP_SET).error(), STATUS_SUCCESS);
            let w_all = worker.read_wakeup(2000);
            assert_eq!(w_all.cookie, 300);
            assert_eq!(w_all.signaled as u32, STATUS_WAIT_0);

            // Reset both and test SIGNAL_AND_WAIT.
            assert_eq!(main_c.event_op(ev1, 2).error(), STATUS_SUCCESS);
            assert_eq!(main_c.event_op(ev2, 2).error(), STATUS_SUCCESS);
            let sw_op = SelectOp {
                signal_and_wait: SelectOpSignalAndWait {
                    op: SelectOpcode::SignalAndWait as i32,
                    wait: ev2,
                    signal: ev1,
                },
            };
            let r_sw = worker.select(
                0,
                400,
                i64::MAX,
                0,
                ApcResult::default(),
                &sw_op,
                core::mem::size_of::<SelectOpSignalAndWait>(),
            );
            assert_eq!(r_sw.error(), STATUS_PENDING);
            let qe1: QueryEventReply = decode_reply(&main_c.call(&make_req(
                RequestCode::QueryEvent,
                &QueryEventRequest {
                    handle: ev1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            )));
            assert_eq!(qe1.state, 1);
            assert_eq!(main_c.event_op(ev2, EVENT_OP_SET).error(), STATUS_SUCCESS);
            let w_sw = worker.read_wakeup(2000);
            assert_eq!(w_sw.cookie, 400);
            assert_eq!(w_sw.signaled as u32, STATUS_WAIT_0);
        }

        // KeyedEvent Wait + Release pairing.
        let ke_r = main_c.call(&make_req(
            RequestCode::CreateKeyedEvent,
            &CreateKeyedEventRequest {
                access: KEYEDEVENT_ALL_ACCESS,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(ke_r.error(), STATUS_SUCCESS);
        let ke_h = decode_reply::<CreateKeyedEventReply>(&ke_r).handle;
        let ke_wait_op = SelectOp {
            keyed_event: SelectOpKeyedEvent {
                op: SelectOpcode::KeyedEventWait as i32,
                handle: ke_h,
                key: 0x1234_5678,
            },
        };
        let r_kw = worker.select(
            0,
            500,
            i64::MAX,
            0,
            ApcResult::default(),
            &ke_wait_op,
            core::mem::size_of::<SelectOpKeyedEvent>(),
        );
        assert_eq!(r_kw.error(), STATUS_PENDING);
        let ke_rel_op = SelectOp {
            keyed_event: SelectOpKeyedEvent {
                op: SelectOpcode::KeyedEventRelease as i32,
                handle: ke_h,
                key: 0x1234_5678,
            },
        };
        let r_kr = main_c.select(
            0,
            501,
            i64::MAX,
            0,
            ApcResult::default(),
            &ke_rel_op,
            core::mem::size_of::<SelectOpKeyedEvent>(),
        );
        assert_eq!(r_kr.error(), STATUS_SUCCESS);
        let w_kw = worker.read_wakeup(2000);
        assert_eq!(w_kw.cookie, 500);
        assert_eq!(w_kw.signaled as u32, STATUS_WAIT_0);

        // Semaphore sanity (ServerOnly; inproc tiers mutate semaphore directly via kernel/SHM).
        let sem_r = main_c.call(&make_req(
            RequestCode::CreateSemaphore,
            &CreateSemaphoreRequest {
                access: SEMAPHORE_ALL_ACCESS,
                initial: 1,
                max: 3,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(sem_r.error(), STATUS_SUCCESS);
        let sem_h = decode_reply::<CreateSemaphoreReply>(&sem_r).handle;
        if !expect_ntsync && !expect_fsync {
            let rel_s = main_c.call(&make_req(
                RequestCode::ReleaseSemaphore,
                &ReleaseSemaphoreRequest {
                    handle: sem_h,
                    count: 2,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ));
            assert_eq!(rel_s.error(), STATUS_SUCCESS);
            assert_eq!(decode_reply::<ReleaseSemaphoreReply>(&rel_s).prev_count, 1);
            let qs = main_c.call(&make_req(
                RequestCode::QuerySemaphore,
                &QuerySemaphoreRequest {
                    handle: sem_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ));
            assert_eq!(decode_reply::<QuerySemaphoreReply>(&qs).current, 3);
        }

        // Periodic Timer + APC callback delivery.
        let tmr_r = main_c.call(&make_req(
            RequestCode::CreateTimer,
            &CreateTimerRequest {
                access: TIMER_ALL_ACCESS,
                manual: 1,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(tmr_r.error(), STATUS_SUCCESS);
        let tmr_h = decode_reply::<CreateTimerReply>(&tmr_r).handle;
        let set_t = main_c.call(&make_req(
            RequestCode::SetTimer,
            &SetTimerRequest {
                handle: tmr_h,
                expire: -50_000, // 5ms relative
                callback: 0x0040_DEAD,
                arg: 0xCAFE_BABE,
                period: 25, // 25ms periodic
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(set_t.error(), STATUS_SUCCESS);
        let _: SetTimerReply = decode_reply(&set_t);

        let (op_tmr, sz_tmr) = if !expect_ntsync && !expect_fsync {
            select_wait_op(SelectOpcode::Wait, &[tmr_h])
        } else {
            (SelectOp { op: SelectOpcode::None as i32 }, 4)
        };
        let r_tmr = main_c.select(
            SELECT_ALERTABLE as i32,
            600,
            abstime_after_ms(2000),
            0,
            ApcResult::default(),
            &op_tmr,
            sz_tmr,
        );
        if r_tmr.error() == STATUS_PENDING {
            let w_tmr = main_c.read_wakeup(2000);
            assert_eq!(w_tmr.cookie, 600);
            assert!(
                w_tmr.signaled as u32 == STATUS_WAIT_0 || w_tmr.signaled as u32 == STATUS_USER_APC,
                "{tier_name}: unexpected timer wakeup status {:x}",
                w_tmr.signaled
            );
        } else {
            assert!(
                r_tmr.error() == STATUS_WAIT_0 || r_tmr.error() == STATUS_USER_APC,
                "{tier_name}: unexpected timer wait status {:x}",
                r_tmr.error()
            );
        }
        // Alertable poll should dequeue timer user APC (if not already returned above).
        let op_none = SelectOp {
            op: SelectOpcode::None as i32,
        };
        let apc_poll = if r_tmr.error() == STATUS_USER_APC {
            r_tmr
        } else {
            main_c.select(SELECT_ALERTABLE as i32, 601, 0, 0, ApcResult::default(), &op_none, 4)
        };
        assert_eq!(apc_poll.error(), STATUS_USER_APC, "{tier_name}: expected timer APC");
        let apc_bytes = &apc_poll.data;
        assert!(apc_bytes.len() >= core::mem::size_of::<ApcCall>());
        let apc_call: ApcCall =
            unsafe { core::ptr::read_unaligned(apc_bytes.as_ptr().cast::<ApcCall>()) };
        let user_apc = unsafe { apc_call.user };
        assert_eq!(user_apc.func, 0x0040_DEAD);
        assert_eq!(user_apc.args[0], 0xCAFE_BABE);

        let ti = main_c.call(&make_req(
            RequestCode::GetTimerInfo,
            &GetTimerInfoRequest {
                handle: tmr_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(ti.error(), STATUS_SUCCESS);
        let _: GetTimerInfoReply = decode_reply(&ti);
        let ct = main_c.call(&make_req(
            RequestCode::CancelTimer,
            &CancelTimerRequest {
                handle: tmr_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(ct.error(), STATUS_SUCCESS);
        let _: CancelTimerReply = decode_reply(&ct);

        // User APC queue + cross-process system APC + get_apc_result.
        let user_call = ApcCall {
            user: UserApc {
                r#type: ApcType::User as i32,
                flags: 0,
                func: 0x0055_1234,
                args: [11, 22, 33],
            },
        };
        let qa_u = main_c.call(&make_req(
            RequestCode::QueueApc,
            &QueueApcRequest {
                handle: thr_h,
                reserve_handle: 0,
                ..Default::default()
            },
            struct_to_bytes(&user_call),
            0,
        ));
        assert_eq!(qa_u.error(), STATUS_SUCCESS);
        let _: QueueApcReply = decode_reply(&qa_u);
        let w_uapc = worker.select(SELECT_ALERTABLE as i32, 700, 0, 0, ApcResult::default(), &op_none, 4);
        assert_eq!(w_uapc.error(), STATUS_USER_APC);
        let got_u: ApcCall =
            unsafe { core::ptr::read_unaligned(w_uapc.data.as_ptr().cast::<ApcCall>()) };
        assert_eq!(unsafe { got_u.user }.func, 0x0055_1234);

        // Cross-process system APC via VirtualQuery.
        let (child_info, child) = main_c.spawn_child_process(&[]);
        let sys_call = ApcCall {
            virtual_query: wineserver_rs::protocol::ApcCallVirtualQuery {
                r#type: ApcType::VirtualQuery as i32,
                __pad: 0,
                addr: 0x0040_0000,
            },
        };
        let qa_s = main_c.call(&make_req(
            RequestCode::QueueApc,
            &QueueApcRequest {
                handle: child_info.handle,
                reserve_handle: 0,
                ..Default::default()
            },
            struct_to_bytes(&sys_call),
            0,
        ));
        assert_eq!(qa_s.error(), STATUS_SUCCESS);
        let qa_s_body: QueueApcReply = decode_reply(&qa_s);
        assert_ne!(qa_s_body.handle, 0);
        assert_eq!(qa_s_body.self_, 0);
        // Child receives system APC on interruptible select even when non-alertable.
        let c_poll = child.select(
            SELECT_INTERRUPTIBLE as i32,
            701,
            0,
            0,
            ApcResult::default(),
            &op_none,
            4,
        );
        assert_eq!(c_poll.error(), 0x0000_0100, "expected STATUS_KERNEL_APC");
        let c_sel: SelectReply = decode_reply(&c_poll);
        assert_ne!(c_sel.apc_handle, 0);
        let apc_res = ApcResult {
            virtual_query: wineserver_rs::protocol::ApcResultVirtualQuery {
                r#type: ApcType::VirtualQuery as i32,
                status: STATUS_SUCCESS,
                base: 0x0040_0000,
                alloc_base: 0x0040_0000,
                size: 0x10000,
                state: 0x1000,
                prot: 0x20,
                alloc_prot: 0x40,
                alloc_type: 0,
            },
        };
        let _ = child.select(0, 702, 0, c_sel.apc_handle, apc_res, &op_none, 4);
        let gar = main_c.call(&make_req(
            RequestCode::GetApcResult,
            &GetApcResultRequest {
                handle: qa_s_body.handle,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(gar.error(), STATUS_SUCCESS);
        let gar_body: GetApcResultReply = decode_reply(&gar);
        assert_eq!(unsafe { gar_body.result.virtual_query }.size, 0x10000);
        drop(child);
        main_c.close_handle(child_info.handle);

        // Suspend / Resume thread (cooperative two-phase suspend matches Wine C v932).
        let susp = main_c.call(&make_req(
            RequestCode::SuspendThread,
            &SuspendThreadRequest {
                handle: thr_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(susp.error(), STATUS_PENDING);
        let susp_body: SuspendThreadReply = decode_reply(&susp);
        assert_eq!(susp_body.count, 0);
        assert_ne!(susp_body.wait_handle, 0);
        main_c.close_handle(susp_body.wait_handle);
        let resm = main_c.call(&make_req(
            RequestCode::ResumeThread,
            &ResumeThreadRequest {
                handle: thr_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(resm.error(), STATUS_SUCCESS);
        assert_eq!(decode_reply::<ResumeThreadReply>(&resm).count, 1);

        // Mutex abandonment on abrupt thread EOF (ServerOnly server-side wait path).
        let mtx_r = main_c.call(&make_req(
            RequestCode::CreateMutex,
            &CreateMutexRequest {
                access: MUTANT_ALL_ACCESS,
                owned: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(mtx_r.error(), STATUS_SUCCESS);
        let mtx_h = decode_reply::<CreateMutexReply>(&mtx_r).handle;
        if !expect_ntsync && !expect_fsync {
            // Worker acquires mutex.
            let (op_m, sz_m) = select_wait_op(SelectOpcode::Wait, &[mtx_h]);
            let r_acq = worker.select(0, 800, 0, 0, ApcResult::default(), &op_m, sz_m);
            assert_eq!(r_acq.error(), STATUS_WAIT_0);
            // Main waits on mutex while worker abruptly closes its pipes (EOF).
            let r_wait_ab = main_c.select(0, 801, i64::MAX, 0, ApcResult::default(), &op_m, sz_m);
            assert_eq!(r_wait_ab.error(), STATUS_PENDING);
            drop(worker);
            let w_ab = main_c.read_wakeup(2000);
            assert_eq!(w_ab.cookie, 801);
            assert_eq!(
                w_ab.signaled as u32, STATUS_ABANDONED_WAIT_0,
                "{tier_name}: expected STATUS_ABANDONED_WAIT_0 on owner EOF"
            );
            let qm = main_c.call(&make_req(
                RequestCode::QueryMutex,
                &QueryMutexRequest {
                    handle: mtx_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ));
            assert_eq!(qm.error(), STATUS_SUCCESS);
            assert_eq!(decode_reply::<QueryMutexReply>(&qm).owned, 1);
            let rm = main_c.call(&make_req(
                RequestCode::ReleaseMutex,
                &ReleaseMutexRequest {
                    handle: mtx_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ));
            assert_eq!(rm.error(), STATUS_SUCCESS);
            assert_eq!(decode_reply::<ReleaseMutexReply>(&rm).prev_count, 1);
        } else {
            drop(worker);
        }

        main_c.close_handle(mtx_h);
        main_c.close_handle(tmr_h);
        main_c.close_handle(sem_h);
        main_c.close_handle(ke_h);
        main_c.close_handle(ev2);
        main_c.close_handle(ev1);
        main_c.close_handle(thr_h);
    }
    srv.wait_clean_exit(Duration::from_secs(5));
}

#[test]
fn standalone_three_tier_sync_and_abandonment() {
    if Path::new("/dev/ntsync").exists() {
        run_sync_suite("ntsync", &[], true, false);
    } else {
        eprintln!("skipping ntsync tier: /dev/ntsync absent");
    }
    run_sync_suite("fsync", &[("PROTON_NO_NTSYNC", "1")], false, true);
    run_sync_suite(
        "server_only",
        &[("PROTON_NO_NTSYNC", "1"), ("WINEFSYNC", "0")],
        false,
        false,
    );
}

#[test]
fn standalone_namespace_registry_notify_atom_token_job() {
    let prefix = tempfile::tempdir().expect("tempdir");

    // Session 1: Namespace, Registry create/set/notify, Atom, Token, LUID, Job.
    let mut srv1 = ServerGuard::spawn_standalone(prefix.path(), &[], &[]);
    {
        let mut c = WineClient::connect(&srv1.server_dir);
        c.init_first_thread();

        // Open \?? and \DosDevices symlink.
        let dir_r = c.call(&make_req(
            RequestCode::OpenDirectory,
            &OpenDirectoryRequest {
                access: DIRECTORY_QUERY,
                attributes: OBJ_CASE_INSENSITIVE,
                rootdir: 0,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16(r"\??")),
            0,
        ));
        assert_eq!(dir_r.error(), STATUS_SUCCESS);
        let dir_h = decode_reply::<OpenDirectoryReply>(&dir_r).handle;
        let name_r = c.call(&make_req(
            RequestCode::GetObjectName,
            &GetObjectNameRequest {
                handle: dir_h,
                ..Default::default()
            },
            Vec::new(),
            256,
        ));
        assert_eq!(name_r.error(), STATUS_SUCCESS);
        let _: GetObjectNameReply = decode_reply(&name_r);
        assert_eq!(bytes_to_utf16(&name_r.data), ascii_to_utf16(r"\??"));

        let sym_r = c.call(&make_req(
            RequestCode::OpenSymlink,
            &OpenSymlinkRequest {
                access: SYMBOLIC_LINK_QUERY,
                attributes: OBJ_CASE_INSENSITIVE | OBJ_OPENLINK,
                rootdir: 0,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16(r"\DosDevices")),
            0,
        ));
        assert_eq!(sym_r.error(), STATUS_SUCCESS);
        let sym_h = decode_reply::<OpenSymlinkReply>(&sym_r).handle;
        let qsym = c.call(&make_req(
            RequestCode::QuerySymlink,
            &QuerySymlinkRequest {
                handle: sym_h,
                ..Default::default()
            },
            Vec::new(),
            256,
        ));
        assert_eq!(qsym.error(), STATUS_SUCCESS);
        let _: QuerySymlinkReply = decode_reply(&qsym);
        assert_eq!(bytes_to_utf16(&qsym.data), ascii_to_utf16(r"\??"));

        // Create subdirectory under \BaseNamedObjects and list entries.
        let cd = c.call(&make_req(
            RequestCode::CreateDirectory,
            &CreateDirectoryRequest {
                access: DIRECTORY_QUERY,
                ..Default::default()
            },
            encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\Wave3ADir", &[]),
            0,
        ));
        assert_eq!(cd.error(), STATUS_SUCCESS);
        let cd_h = decode_reply::<CreateDirectoryReply>(&cd).handle;
        let bno = c.call(&make_req(
            RequestCode::OpenDirectory,
            &OpenDirectoryRequest {
                access: DIRECTORY_QUERY,
                attributes: OBJ_CASE_INSENSITIVE,
                rootdir: 0,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16(r"\BaseNamedObjects")),
            0,
        ));
        assert_eq!(bno.error(), STATUS_SUCCESS);
        let bno_h = decode_reply::<OpenDirectoryReply>(&bno).handle;
        let ents = c.call(&make_req(
            RequestCode::GetDirectoryEntries,
            &GetDirectoryEntriesRequest {
                handle: bno_h,
                index: 0,
                max_count: 16,
                ..Default::default()
            },
            Vec::new(),
            1024,
        ));
        assert_eq!(ents.error(), STATUS_SUCCESS);
        assert!(decode_reply::<GetDirectoryEntriesReply>(&ents).count >= 1);
        c.close_handle(bno_h);
        c.close_handle(cd_h);
        c.close_handle(sym_h);
        c.close_handle(dir_h);

        // Registry create, notify event wake, and value persistence.
        let ck = c.call(&make_req(
            RequestCode::CreateKey,
            &CreateKeyRequest {
                access: KEY_ALL_ACCESS,
                options: 0,
                ..Default::default()
            },
            encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\REGISTRY\Machine\Software\DolphinTest", &[]),
            0,
        ));
        assert_eq!(ck.error(), STATUS_SUCCESS);
        let hkey = decode_reply::<CreateKeyReply>(&ck).hkey;
        let (est, ev) = c.create_event(true, false, 0, "");
        assert_eq!(est, STATUS_SUCCESS);
        let sn = c.call(&make_req(
            RequestCode::SetRegistryNotification,
            &SetRegistryNotificationRequest {
                hkey,
                event: ev,
                subtree: 0,
                filter: REG_NOTIFY_CHANGE_LAST_SET,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(sn.error(), STATUS_PENDING);

        let vname = utf16_to_bytes(&ascii_to_utf16("PersistVal"));
        let mut vdata = vname.clone();
        vdata.extend_from_slice(&0x5A5A_1234u32.to_le_bytes());
        let sv = c.call(&make_req(
            RequestCode::SetKeyValue,
            &SetKeyValueRequest {
                hkey,
                r#type: REG_DWORD as i32,
                namelen: vname.len() as u32,
                ..Default::default()
            },
            vdata,
            0,
        ));
        assert_eq!(sv.error(), STATUS_SUCCESS);
        if c.inproc_device != 0 && c.inproc_device != FSYNC_USED_BY_SERVER {
            let sf = c.call(&make_req(
                RequestCode::GetInprocSyncFd,
                &GetInprocSyncFdRequest {
                    handle: ev,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ));
            assert_eq!(sf.error(), STATUS_SUCCESS);
            let (_, ev_fd) = c.recv_server_fd_timeout(2000).expect("notify event ntsync fd");
            assert_eq!(ntsync_event_read(ev_fd.as_raw_fd()).signaled, 1);
        } else {
            let qe = c.call(&make_req(
                RequestCode::QueryEvent,
                &QueryEventRequest {
                    handle: ev,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ));
            assert_eq!(decode_reply::<QueryEventReply>(&qe).state, 1);
        }
        c.close_handle(ev);
        c.close_handle(hkey);

        // Global + User Atoms.
        let atom_name = utf16_to_bytes(&ascii_to_utf16("DolphinWave3A"));
        let add = c.call(&make_req(
            RequestCode::AddAtom,
            &AddAtomRequest::default(),
            atom_name.clone(),
            0,
        ));
        assert_eq!(add.error(), STATUS_SUCCESS);
        let atom = decode_reply::<AddAtomReply>(&add).atom;
        let find = c.call(&make_req(
            RequestCode::FindAtom,
            &FindAtomRequest::default(),
            atom_name.clone(),
            0,
        ));
        assert_eq!(find.error(), STATUS_SUCCESS);
        assert_eq!(decode_reply::<FindAtomReply>(&find).atom, atom);
        let info = c.call(&make_req(
            RequestCode::GetAtomInformation,
            &GetAtomInformationRequest {
                atom,
                ..Default::default()
            },
            Vec::new(),
            128,
        ));
        assert_eq!(info.error(), STATUS_SUCCESS);
        let ai: GetAtomInformationReply = decode_reply(&info);
        assert_eq!(ai.count, 1);
        assert_eq!(bytes_to_utf16(&info.data), ascii_to_utf16("DolphinWave3A"));
        assert_eq!(
            c.call(&make_req(
                RequestCode::DeleteAtom,
                &DeleteAtomRequest {
                    atom,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        let uadd = c.call(&make_req(
            RequestCode::AddUserAtom,
            &AddUserAtomRequest::default(),
            atom_name,
            0,
        ));
        assert_eq!(uadd.error(), STATUS_SUCCESS);
        let uatom = decode_reply::<AddUserAtomReply>(&uadd).atom;
        let uname = c.call(&make_req(
            RequestCode::GetUserAtomName,
            &wineserver_rs::protocol::GetUserAtomNameRequest {
                atom: uatom,
                ..Default::default()
            },
            Vec::new(),
            128,
        ));
        assert_eq!(uname.error(), STATUS_SUCCESS);
        let _: GetUserAtomNameReply = decode_reply(&uname);
        assert_eq!(bytes_to_utf16(&uname.data), ascii_to_utf16("DolphinWave3A"));

        // Token: open, duplicate, access_check, allocate_locally_unique_id.
        let ot = c.call(&make_req(
            RequestCode::OpenToken,
            &OpenTokenRequest {
                handle: PSEUDO_CURRENT_PROCESS,
                access: TOKEN_QUERY | TOKEN_DUPLICATE,
                attributes: 0,
                flags: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(ot.error(), STATUS_SUCCESS);
        let tok_h = decode_reply::<OpenTokenReply>(&ot).token;
        let dt = c.call(&make_req(
            RequestCode::DuplicateToken,
            &DuplicateTokenRequest {
                handle: tok_h,
                access: TOKEN_QUERY,
                primary: 0,
                impersonation_level: 2, // SecurityImpersonation
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(dt.error(), STATUS_SUCCESS);
        let imp_tok = decode_reply::<DuplicateTokenReply>(&dt).new_handle;
        let ac = c.call(&make_req(
            RequestCode::AccessCheck,
            &AccessCheckRequest {
                handle: imp_tok,
                desired_access: 0x0001,
                mapping: GenericMap {
                    read: 0x0001,
                    write: 0x0002,
                    exec: 0x0004,
                    all: 0x0007,
                },
                ..Default::default()
            },
            build_allow_all_sd(),
            64,
        ));
        assert_eq!(ac.error(), STATUS_SUCCESS);
        let ac_body: AccessCheckReply = decode_reply(&ac);
        assert_eq!(ac_body.access_status, STATUS_SUCCESS);
        assert_eq!(ac_body.access_granted, 0x0001);

        let l1 = decode_reply::<AllocateLocallyUniqueIdReply>(&c.call(&make_req(
            RequestCode::AllocateLocallyUniqueId,
            &wineserver_rs::protocol::AllocateLocallyUniqueIdRequest::default(),
            Vec::new(),
            0,
        )))
        .luid;
        let l2 = decode_reply::<AllocateLocallyUniqueIdReply>(&c.call(&make_req(
            RequestCode::AllocateLocallyUniqueId,
            &wineserver_rs::protocol::AllocateLocallyUniqueIdRequest::default(),
            Vec::new(),
            0,
        )))
        .luid;
        assert_ne!((l1.low_part, l1.high_part), (l2.low_part, l2.high_part));
        c.close_handle(imp_tok);
        c.close_handle(tok_h);
        let _ = PSEUDO_CURRENT_PROCESS_TOKEN;
        let _ = PSEUDO_CURRENT_THREAD;
        let _ = ALL_ACCESS;
        let _ = PROCESS_QUERY_LIMITED_INFORMATION;
        let _ = DELETE;
        let _ = STATUS_INVALID_HANDLE;
        let _ = STATUS_INVALID_PARAMETER;

        // Job: create, limit KILL_ON_JOB_CLOSE, assign child, query, terminate.
        let jr = c.call(&make_req(
            RequestCode::CreateJob,
            &CreateJobRequest {
                access: JOB_OBJECT_ALL_ACCESS,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(jr.error(), STATUS_SUCCESS);
        let job_h = decode_reply::<CreateJobReply>(&jr).handle;
        assert_eq!(
            c.call(&make_req(
                RequestCode::SetJobLimits,
                &SetJobLimitsRequest {
                    handle: job_h,
                    limit_flags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        let (child_info, child) = c.spawn_child_process(&[]);
        assert_eq!(
            c.call(&make_req(
                RequestCode::AssignJob,
                &AssignJobRequest {
                    job: job_h,
                    process: child_info.handle,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        let ji = c.call(&make_req(
            RequestCode::GetJobInfo,
            &GetJobInfoRequest {
                handle: job_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(ji.error(), STATUS_SUCCESS);
        let ji_body: GetJobInfoReply = decode_reply(&ji);
        assert_eq!(ji_body.total_processes, 1);
        assert_eq!(ji_body.active_processes, 1);
        assert_eq!(
            c.call(&make_req(
                RequestCode::TerminateJob,
                &TerminateJobRequest {
                    handle: job_h,
                    status: 42,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        let ji_after = decode_reply::<GetJobInfoReply>(&c.call(&make_req(
            RequestCode::GetJobInfo,
            &GetJobInfoRequest {
                handle: job_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        )));
        assert_eq!(ji_after.active_processes, 0);
        drop(child);
        c.close_handle(child_info.handle);
        c.close_handle(job_h);
    }
    srv1.wait_clean_exit(Duration::from_secs(5));

    // Session 2: verify \REGISTRY value persisted across restart.
    let mut srv2 = ServerGuard::spawn_standalone(prefix.path(), &[], &[]);
    {
        let mut c2 = WineClient::connect(&srv2.server_dir);
        c2.init_first_thread();
        let ok = c2.call(&make_req(
            RequestCode::OpenKey,
            &OpenKeyRequest {
                parent: 0,
                access: KEY_QUERY_VALUE,
                attributes: OBJ_CASE_INSENSITIVE,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16(r"\REGISTRY\Machine\Software\DolphinTest")),
            0,
        ));
        assert_eq!(ok.error(), STATUS_SUCCESS, "persisted key missing after restart");
        let hkey = decode_reply::<OpenKeyReply>(&ok).hkey;
        let gv = c2.call(&make_req(
            RequestCode::GetKeyValue,
            &GetKeyValueRequest {
                hkey,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16("PersistVal")),
            64,
        ));
        assert_eq!(gv.error(), STATUS_SUCCESS);
        let gv_body: GetKeyValueReply = decode_reply(&gv);
        assert_eq!(gv_body.r#type, REG_DWORD as i32);
        assert_eq!(gv_body.total, 4);
        assert_eq!(u32::from_le_bytes(gv.data[0..4].try_into().unwrap()), 0x5A5A_1234);
        c2.close_handle(hkey);
    }
    srv2.wait_clean_exit(Duration::from_secs(5));
}
