use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use wineserver_rs::ntsync::{NTSYNC_IOC_EVENT_READ, NtsyncEventArgs};
use wineserver_rs::protocol::{
    AFD_POLL_READ, AddCompletionRequest, AdjustTokenPrivilegesRequest, ApcResult, AssignJobRequest,
    AsyncData, CloseHandleRequest, ContextData, CreateCompletionReply, CreateCompletionRequest,
    CreateDeviceManagerReply, CreateDeviceManagerRequest, CreateDeviceReply, CreateDeviceRequest,
    CreateEventReply, CreateEventRequest, CreateFileReply, CreateFileRequest, CreateJobReply,
    CreateJobRequest, CreateMappingReply, CreateMappingRequest, CreateNamedPipeReply,
    CreateNamedPipeRequest, D3DKMT_MUTEX, D3DKMT_RESOURCE, D3DKMT_SYNC, D3dkmtMutexAcquireReply,
    D3dkmtMutexAcquireRequest, D3dkmtMutexReleaseRequest, D3dkmtObjectCreateReply,
    D3dkmtObjectCreateRequest, D3dkmtObjectOpenNameReply, D3dkmtObjectOpenNameRequest,
    D3dkmtObjectOpenReply, D3dkmtObjectOpenRequest, D3dkmtObjectQueryReply,
    D3dkmtObjectQueryRequest, D3dkmtShareObjectsReply, D3dkmtShareObjectsRequest,
    FILE_ACTION_ADDED, FILE_DIRECTORY_FILE,
    FILE_NON_DIRECTORY_FILE, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_OPEN, FILE_OPEN_IF,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FSCTL_PIPE_LISTEN, FSYNC_USED_BY_SERVER,
    GetAsyncResultRequest, GetFileInfoRequest, GetHandleFdReply, GetHandleFdRequest,
    GetHandleUnixNameReply, GetHandleUnixNameRequest, GetKeyValueReply, GetKeyValueRequest,
    GetMappingFilenameReply, GetMappingFilenameRequest, GetMappingInfoReply, GetMappingInfoRequest,
    GetNextConsoleRequestReply, GetNextConsoleRequestRequest, GetNextDeviceRequestReply,
    GetNextDeviceRequestRequest, GetObjectTypeRequest, GetTcpConnectionsReply,
    GetTcpConnectionsRequest, GetThreadCompletionReply, GetThreadCompletionRequest,
    GetThreadContextReply, GetThreadContextRequest, GetVolumeInfoRequest,
    IOCTL_AFD_BIND, IOCTL_AFD_GETSOCKNAME, IOCTL_AFD_LISTEN, IOCTL_AFD_POLL, IOCTL_AFD_WINE_ACCEPT,
    IOCTL_AFD_WINE_CONNECT, IOCTL_AFD_WINE_CREATE, IoctlReply, InitFirstThreadReply, InitFirstThreadRequest,
    InitProcessDoneRequest, InitThreadReply, InitThreadRequest, IoctlRequest, IrpType,
    IsSameMappingRequest, JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, JOB_OBJECT_MSG_EXIT_PROCESS,
    JOB_OBJECT_MSG_NEW_PROCESS, KEY_ALL_ACCESS, LoadRegistryRequest, LockFileReply,
    LockFileRequest, Luid, LuidAttr, MapViewRequest, NewProcessReply, NewProcessRequest,
    NewThreadReply, NewThreadRequest, OBJ_CASE_INSENSITIVE, OpenFileObjectReply,
    OpenFileObjectRequest, OpenKeyReply, OpenKeyRequest,
    OpenMappingReply, OpenMappingRequest, OpenTokenReply, OpenTokenRequest,
    QueryCompletionReply, QueryCompletionRequest, QueryDirectoryFileReply,
    QueryDirectoryFileRequest, ReadChangeRequest, ReadDirectoryChangesRequest,
    ReadProcessMemoryRequest, ReadRequest, RemoveCompletionReply, RemoveCompletionRequest,
    RequestCode, RawReply, RawRequest, SEC_COMMIT, SERVER_PROTOCOL_VERSION,
    STATUS_ABANDONED_WAIT_0, STATUS_FILE_LOCK_CONFLICT, STATUS_INVALID_HANDLE, STATUS_PENDING,
    STATUS_PRIVILEGE_NOT_HELD, STATUS_SUCCESS, SelectOp, SelectOpWait, SelectOpcode, SelectRequest,
    SendSocketReply, SendSocketRequest, SetFdDispInfoRequest, SetIrpResultRequest,
    SetJobCompletionPortRequest, SetNamedPipeInfoRequest, SetThreadContextRequest,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY, TerminateJobRequest, UnlockFileRequest,
    UnmapViewRequest, WriteProcessMemoryReply, WriteProcessMemoryRequest, WriteRequest, decode_req,
};
use wineserver_rs::registry::{ascii_to_utf16, bytes_to_utf16, utf16_to_bytes};
use wineserver_rs::server_dir::{
    SERVER_LOCK_NAME, SERVER_SOCKET_NAME, is_lock_held, server_dir_for_prefix,
};
use wineserver_rs::standalone::completion::IO_COMPLETION_ALL_ACCESS;
use wineserver_rs::standalone::fd::{
    FILE_ACCESS_INFORMATION_CLASS, FILE_FS_ATTRIBUTE_INFORMATION_CLASS,
};
use wineserver_rs::standalone::handle::PSEUDO_CURRENT_PROCESS;
use wineserver_rs::standalone::mapping::{SECTION_ALL_ACCESS, SECTION_MAP_READ};
use wineserver_rs::standalone::named_pipe::{
    FILE_PIPE_BYTE_STREAM_MODE, FILE_PIPE_QUEUE_OPERATION,
};
use wineserver_rs::standalone::sock::{WS_AF_INET, WS_IPPROTO_TCP, WS_SOCK_STREAM};
use wineserver_rs::standalone::token::{SE_PRIVILEGE_ENABLED, SE_RESTORE_PRIVILEGE};
use wineserver_rs::wire::{
    create_pipe_cloexec, create_unix_socketpair, read_raw_reply, recv_fd_msg,
    recv_server_fd_from_server, send_client_fd_to_server, write_raw_request,
};

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const EVENT_ALL_ACCESS: u32 = 0x001F_0003;
const JOB_OBJECT_ALL_ACCESS: u32 = 0x001F_001F;
const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;
const THREAD_ALL_ACCESS: u32 = 0x001F_FFFF;
const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
const DELETE: u32 = 0x0001_0000;
const PAGE_READONLY: u32 = 0x0002;
const PAGE_READWRITE: u32 = 0x0004;
const STATUS_NOT_SAME_DEVICE: u32 = 0xC000_00D4;
const FILE_PIPE_BYTE_STREAM_TYPE: u32 = 0x0000_0000;
const TEST_DEVICE_IOCTL: u32 = 0x0022_2000;

const CONTEXT_AMD64: u32 = 0x0010_0000;
const CONTEXT_CONTROL: u32 = CONTEXT_AMD64 | 0x01;
const CONTEXT_INTEGER: u32 = CONTEXT_AMD64 | 0x02;
const SERVER_CTX_DEBUG_REGISTERS: u32 = 0x0000_0010;
const SERVER_CTX_CONTROL: u32 = 0x0000_0001;
const SERVER_CTX_INTEGER: u32 = 0x0000_0002;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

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
    fn spawn_standalone(prefix: &Path, envs: &[(&str, &str)]) -> Self {
        let prefix_ino = fs::metadata(prefix).expect("prefix metadata").ino();
        let server_dir = server_dir_for_prefix(prefix).expect("server_dir_for_prefix");
        let lock_path = server_dir.join(SERVER_LOCK_NAME);
        let sock_path = server_dir.join(SERVER_SOCKET_NAME);

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_dolphin-wineserver"));
        cmd.arg("--standalone")
            .arg("-f")
            .env("WINEPREFIX", prefix)
            .env_remove("PROTON_NO_NTSYNC")
            .env_remove("WINEFSYNC")
            .env_remove("WINEARCH")
            .env_remove("WINEDEBUG")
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
        assert!(raw >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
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

fn encode_obj_attr(rootdir: u32, attributes: u32, name: &str, after: &[u8]) -> Vec<u8> {
    let name_b = utf16_to_bytes(&ascii_to_utf16(name));
    let mut out = Vec::with_capacity(16 + name_b.len() + 4 + after.len());
    out.extend_from_slice(&rootdir.to_ne_bytes());
    out.extend_from_slice(&attributes.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(&(name_b.len() as u32).to_ne_bytes());
    out.extend_from_slice(&name_b);
    let pad_to = (16 + (name_b.len() & !1) + 3) & !3;
    while out.len() < pad_to {
        out.push(0);
    }
    out.extend_from_slice(after);
    out
}

fn read_u32_ne(buf: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap())
}

fn make_create_params(family: i32, sock_type: i32, protocol: i32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&family.to_ne_bytes());
    b[4..8].copy_from_slice(&sock_type.to_ne_bytes());
    b[8..12].copy_from_slice(&protocol.to_ne_bytes());
    b
}

fn make_sockaddr_in(ip: [u8; 4], port_host: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..2].copy_from_slice(&(WS_AF_INET as i16).to_ne_bytes());
    b[2..4].copy_from_slice(&port_host.to_be_bytes());
    b[4..8].copy_from_slice(&ip);
    b
}

fn make_bind_input(addr: &[u8]) -> (Vec<u8>, usize) {
    let mut v = Vec::with_capacity(4 + addr.len() + addr.len());
    v.extend_from_slice(&0i32.to_ne_bytes());
    v.extend_from_slice(addr);
    v.extend_from_slice(&vec![0u8; addr.len()]);
    (v, addr.len())
}

fn make_connect_input(addr: &[u8], synchronous: bool) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + addr.len());
    v.extend_from_slice(&(addr.len() as i32).to_ne_bytes());
    v.extend_from_slice(&i32::from(synchronous).to_ne_bytes());
    v.extend_from_slice(addr);
    v
}

fn make_poll_input_64(timeout: i64, exclusive: bool, sockets: &[(u32, u32)]) -> Vec<u8> {
    let mut v = Vec::with_capacity(16 + sockets.len() * 16);
    v.extend_from_slice(&timeout.to_ne_bytes());
    v.extend_from_slice(&(sockets.len() as u32).to_ne_bytes());
    v.push(u8::from(exclusive));
    v.extend_from_slice(&[0u8; 3]);
    for &(h, flags) in sockets {
        v.extend_from_slice(&(h as u64).to_ne_bytes());
        v.extend_from_slice(&flags.to_ne_bytes());
        v.extend_from_slice(&0u32.to_ne_bytes());
    }
    v
}

fn make_async_data(handle: u32, event: u32) -> AsyncData {
    AsyncData {
        handle,
        event,
        apc: 0,
        apc_context: 0,
        iosb: 0,
        user: 0,
    }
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
    _device_fd: Option<OwnedFd>,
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
            .expect("blocking handshake")
            .expect("EOF handshake");
        assert_eq!(u32::from_ne_bytes(payload), SERVER_PROTOCOL_VERSION);
        Self {
            msg_fd,
            req_w: fd_opt.expect("req_w fd"),
            reply_r: None,
            wait_r: None,
            pid: 0,
            tid: 0,
            inproc_device: 0,
            supported_machines: Vec::new(),
            _device_fd: None,
        }
    }

    fn recv_server_fd_timeout(&self, timeout_ms: i32) -> Option<(u32, OwnedFd)> {
        let mut pfd = libc::pollfd {
            fd: self.msg_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut pfd, 1, timeout_ms) } <= 0 {
            return None;
        }
        let (handle, fd_opt) = recv_server_fd_from_server(self.msg_fd.as_raw_fd()).ok()???;
        Some((handle, fd_opt?))
    }

    fn assert_no_unsolicited_fd(&self, context: &str) {
        assert!(
            self.recv_server_fd_timeout(30).is_none(),
            "unexpected unsolicited SCM_RIGHTS fd received after {context}"
        );
    }

    fn init_first_thread_with_ids(&mut self, unix_pid: i32, unix_tid: i32) -> RawReply {
        let (reply_r, reply_w) = create_pipe_cloexec().expect("reply pipe");
        let (wait_r, wait_w) = create_pipe_cloexec().expect("wait pipe");
        let rfd = reply_w.as_raw_fd();
        let wfd = wait_w.as_raw_fd();
        send_client_fd_to_server(self.msg_fd.as_raw_fd(), 0, rfd, Some(rfd)).unwrap();
        send_client_fd_to_server(self.msg_fd.as_raw_fd(), 0, wfd, Some(wfd)).unwrap();
        drop(reply_w);
        drop(wait_w);
        self.reply_r = Some(reply_r);
        self.wait_r = Some(wait_r);

        let reply = self.call(&make_req(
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
        ));
        assert_eq!(reply.error(), STATUS_SUCCESS, "init_first_thread");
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
        if body.inproc_device != 0
            && body.inproc_device != FSYNC_USED_BY_SERVER
            && let Some((_, fd)) = self.recv_server_fd_timeout(2000)
        {
            self._device_fd = Some(fd);
        }
        reply
    }

    fn init_first_thread(&mut self) -> RawReply {
        let pid = unsafe { libc::getpid() };
        let tid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
        self.init_first_thread_with_ids(pid, tid)
    }

    fn call(&self, req: &RawRequest) -> RawReply {
        write_raw_request(self.req_w.as_raw_fd(), req).expect("write_raw_request");
        let rfd = self.reply_r.as_ref().unwrap().as_raw_fd();
        read_raw_reply(rfd)
            .expect("read_raw_reply")
            .unwrap_or_else(|| panic!("EOF on reply pipe for {:?}", req.req_code()))
    }

    fn spawn_thread_with_tid(&self, unix_tid: i32) -> (u32, WineClient) {
        let (req_r, req_w) = create_pipe_cloexec().unwrap();
        let req_r_num = req_r.as_raw_fd();
        send_client_fd_to_server(self.msg_fd.as_raw_fd(), self.tid, req_r_num, Some(req_r_num))
            .unwrap();
        drop(req_r);
        let reply = self.call(&make_req(
            RequestCode::NewThread,
            &NewThreadRequest {
                process: PSEUDO_CURRENT_PROCESS,
                access: THREAD_ALL_ACCESS,
                flags: 0,
                request_fd: req_r_num,
                is_system: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(reply.error(), STATUS_SUCCESS, "new_thread");
        let body: NewThreadReply = decode_reply(&reply);

        let msg_dup = dup_fd_cloexec(self.msg_fd.as_raw_fd());
        let (reply_r, reply_w) = create_pipe_cloexec().unwrap();
        let (wait_r, wait_w) = create_pipe_cloexec().unwrap();
        let rfd = reply_w.as_raw_fd();
        let wfd = wait_w.as_raw_fd();
        send_client_fd_to_server(msg_dup.as_raw_fd(), body.tid, rfd, Some(rfd)).unwrap();
        send_client_fd_to_server(msg_dup.as_raw_fd(), body.tid, wfd, Some(wfd)).unwrap();
        drop(reply_w);
        drop(wait_w);

        let thr = WineClient {
            msg_fd: msg_dup,
            req_w,
            reply_r: Some(reply_r),
            wait_r: Some(wait_r),
            pid: self.pid,
            tid: body.tid,
            inproc_device: self.inproc_device,
            supported_machines: self.supported_machines.clone(),
            _device_fd: None,
        };
        let init_reply = thr.call(&make_req(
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
        ));
        assert_eq!(init_reply.error(), STATUS_SUCCESS, "init_thread");
        let _: InitThreadReply = decode_reply(&init_reply);
        (body.handle, thr)
    }

    fn spawn_thread(&self) -> (u32, WineClient) {
        let unix_tid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
        self.spawn_thread_with_tid(unix_tid)
    }

    fn spawn_child_process(&self) -> (NewProcessReply, WineClient) {
        let (parent_sock, child_sock) = create_unix_socketpair().unwrap();
        let sfd = parent_sock.as_raw_fd();
        send_client_fd_to_server(self.msg_fd.as_raw_fd(), self.tid, sfd, Some(sfd)).unwrap();
        drop(parent_sock);
        let data = encode_obj_attr(0, 0, "", &[]);
        let reply = self.call(&make_req(
            RequestCode::NewProcess,
            &NewProcessRequest {
                parent_process: PSEUDO_CURRENT_PROCESS,
                socket_fd: sfd,
                access: PROCESS_ALL_ACCESS,
                machine: *self.supported_machines.first().unwrap_or(&IMAGE_FILE_MACHINE_AMD64),
                ..Default::default()
            },
            data,
            0,
        ));
        assert_eq!(reply.error(), STATUS_SUCCESS, "new_process");
        let body: NewProcessReply = decode_reply(&reply);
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
        assert_eq!(nt_reply.error(), STATUS_SUCCESS, "child new_thread");
        let _: NewThreadReply = decode_reply(&nt_reply);
        let mut child = WineClient::from_socket(child_sock);
        child.init_first_thread();
        (body, child)
    }

    fn create_event(&self, manual: bool, initial: bool) -> u32 {
        let r = self.call(&make_req(
            RequestCode::CreateEvent,
            &CreateEventRequest {
                access: EVENT_ALL_ACCESS,
                manual_reset: i32::from(manual),
                initial_state: i32::from(initial),
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(r.error(), STATUS_SUCCESS, "create_event");
        decode_reply::<CreateEventReply>(&r).handle
    }

    fn get_handle_fd(&self, handle: u32) -> (GetHandleFdReply, OwnedFd) {
        let r = self.call(&make_req(
            RequestCode::GetHandleFd,
            &GetHandleFdRequest {
                handle,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(r.error(), STATUS_SUCCESS, "get_handle_fd({handle:#x})");
        let (tok, fd) = self
            .recv_server_fd_timeout(2000)
            .expect("expected SCM_RIGHTS fd for get_handle_fd");
        assert_eq!(tok, handle, "SCM_RIGHTS handle token mismatch");
        (decode_reply::<GetHandleFdReply>(&r), fd)
    }

    fn wait_event_signaled(&self, handle: u32, timeout_ms: i64) -> bool {
        if self.inproc_device != 0 && self.inproc_device != FSYNC_USED_BY_SERVER {
            let r = self.call(&make_req(
                RequestCode::GetInprocSyncFd,
                &wineserver_rs::protocol::GetInprocSyncFdRequest {
                    handle,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ));
            if r.error() != STATUS_SUCCESS {
                return false;
            }
            let (_, ev_fd) = self.recv_server_fd_timeout(2000).expect("ntsync event fd");
            let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
            while Instant::now() < deadline {
                let mut args = NtsyncEventArgs::default();
                let rc = unsafe { libc::ioctl(ev_fd.as_raw_fd(), NTSYNC_IOC_EVENT_READ, &mut args) };
                if rc == 0 && args.signaled != 0 {
                    return true;
                }
                thread::sleep(Duration::from_millis(5));
            }
            false
        } else {
            let mut wait = SelectOpWait {
                op: SelectOpcode::Wait as i32,
                ..Default::default()
            };
            wait.handles[0] = handle;
            let op = SelectOp { wait };
            let mut data = struct_to_bytes(&ApcResult::default());
            data.extend_from_slice(&struct_to_bytes(&op)[..8]);
            let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
            while Instant::now() < deadline {
                let r = self.call(&make_req(
                    RequestCode::Select,
                    &SelectRequest {
                        flags: 0,
                        cookie: 1,
                        timeout: 0,
                        size: 8,
                        prev_apc: 0,
                        ..Default::default()
                    },
                    data.clone(),
                    0,
                ));
                if r.error() == STATUS_SUCCESS {
                    return true;
                }
                thread::sleep(Duration::from_millis(5));
            }
            false
        }
    }

    fn close_handle(&self, handle: u32) -> u32 {
        self.call(&make_req(
            RequestCode::CloseHandle,
            &CloseHandleRequest {
                handle,
                ..Default::default()
            },
            Vec::new(),
            0,
        ))
        .error()
    }

    fn get_object_type_name(&self, handle: u32) -> String {
        let r = self.call(&make_req(
            RequestCode::GetObjectType,
            &GetObjectTypeRequest {
                handle,
                ..Default::default()
            },
            Vec::new(),
            256,
        ));
        assert_eq!(r.error(), STATUS_SUCCESS, "get_object_type");
        let name_len = read_u32_ne(&r.data, 0) as usize;
        let name_u16 = bytes_to_utf16(&r.data[44..44 + name_len]);
        String::from_utf16_lossy(&name_u16)
    }
}

#[allow(clippy::too_many_arguments)]
fn create_file_req(
    client: &WineClient,
    nt_name: &str,
    unix_path: &[u8],
    access: u32,
    sharing: u32,
    create_disposition: i32,
    options: u32,
    attrs: u32,
) -> RawReply {
    let data = encode_obj_attr(0, attrs, nt_name, unix_path);
    client.call(&make_req(
        RequestCode::CreateFile,
        &CreateFileRequest {
            access,
            sharing,
            create: create_disposition,
            options,
            attrs: 0x80,
            ..Default::default()
        },
        data,
        0,
    ))
}

fn open_file_object_req(
    client: &WineClient,
    nt_name: &str,
    access: u32,
    sharing: u32,
    options: u32,
    attrs: u32,
) -> RawReply {
    client.call(&make_req(
        RequestCode::OpenFileObject,
        &OpenFileObjectRequest {
            access,
            attributes: attrs,
            rootdir: 0,
            sharing,
            options,
            ..Default::default()
        },
        utf16_to_bytes(&ascii_to_utf16(nt_name)),
        0,
    ))
}

#[test]
fn wire_files_locks_mappings_and_user_shared_data() {
    let prefix = tempfile::tempdir().expect("tempdir");
    // Provide a minimal l_intl.nls like a real Wine prefix so \NLS\NlsSectionLANG_INTL is created.
    let nls_dir = prefix.path().join("drive_c/windows/system32");
    fs::create_dir_all(&nls_dir).expect("create system32");
    fs::write(nls_dir.join("l_intl.nls"), [0u8; 4096]).expect("write l_intl.nls");
    let mut srv = ServerGuard::spawn_standalone(prefix.path(), &[]);
    {
        let mut client = WineClient::connect(&srv.server_dir);
        client.init_first_thread();

        // 1. create_file + get_handle_fd (SCM_RIGHTS) + write + read + get_file_info + get_volume_info
        let file_path = prefix.path().join("wave3b_test.bin");
        let file_bytes = file_path.as_os_str().as_bytes();
        let r1 = create_file_req(
            &client,
            r"\??\C:\wave3b_test.bin",
            file_bytes,
            FILE_ALL_ACCESS | DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
            0,
        );
        assert_eq!(r1.error(), STATUS_SUCCESS, "create_file 1");
        let h1 = decode_reply::<CreateFileReply>(&r1).handle;

        let (fd_info, raw_fd) = client.get_handle_fd(h1);
        assert_eq!(fd_info.access, FILE_ALL_ACCESS | DELETE);
        let payload = b"Wave3B-File-Payload-0123456789";
        let nwritten = unsafe {
            libc::write(
                raw_fd.as_raw_fd(),
                payload.as_ptr() as *const libc::c_void,
                payload.len(),
            )
        };
        assert_eq!(nwritten, payload.len() as isize);
        drop(raw_fd);

        let unix_name_r = client.call(&make_req(
            RequestCode::GetHandleUnixName,
            &GetHandleUnixNameRequest {
                handle: h1,
                ..Default::default()
            },
            Vec::new(),
            512,
        ));
        assert_eq!(unix_name_r.error(), STATUS_SUCCESS);
        let uname_len = decode_reply::<GetHandleUnixNameReply>(&unix_name_r).name_len as usize;
        assert_eq!(&unix_name_r.data[..uname_len], file_bytes);

        let fi_r = client.call(&make_req(
            RequestCode::GetFileInfo,
            &GetFileInfoRequest {
                handle: h1,
                info_class: FILE_ACCESS_INFORMATION_CLASS,
                ..Default::default()
            },
            Vec::new(),
            64,
        ));
        assert_eq!(fi_r.error(), STATUS_SUCCESS);
        assert!(!fi_r.data.is_empty());

        let vi_r = client.call(&make_req(
            RequestCode::GetVolumeInfo,
            &GetVolumeInfoRequest {
                handle: h1,
                info_class: FILE_FS_ATTRIBUTE_INFORMATION_CLASS,
                ..Default::default()
            },
            Vec::new(),
            128,
        ));
        assert_eq!(vi_r.error(), STATUS_SUCCESS);
        assert!(!vi_r.data.is_empty());

        // 2. Open a second handle and verify lock_file / conflict / unlock_file
        let r2 = create_file_req(
            &client,
            "",
            file_bytes,
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
            0,
        );
        assert_eq!(r2.error(), STATUS_SUCCESS, "create_file 2");
        let h2 = decode_reply::<CreateFileReply>(&r2).handle;

        let l1 = client.call(&make_req(
            RequestCode::LockFile,
            &LockFileRequest {
                handle: h1,
                offset: 0,
                count: 16,
                shared: 0,
                wait: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(l1.error(), STATUS_SUCCESS);
        let l1_rep: LockFileReply = decode_reply(&l1);
        assert_eq!(l1_rep.handle, 0);

        let l2_conflict = client.call(&make_req(
            RequestCode::LockFile,
            &LockFileRequest {
                handle: h2,
                offset: 8,
                count: 16,
                shared: 0,
                wait: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(l2_conflict.error(), STATUS_FILE_LOCK_CONFLICT);

        let ul1 = client.call(&make_req(
            RequestCode::UnlockFile,
            &UnlockFileRequest {
                handle: h1,
                offset: 0,
                count: 16,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(ul1.error(), STATUS_SUCCESS);

        let l2_ok = client.call(&make_req(
            RequestCode::LockFile,
            &LockFileRequest {
                handle: h2,
                offset: 8,
                count: 16,
                shared: 0,
                wait: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(l2_ok.error(), STATUS_SUCCESS);
        let _ = client.call(&make_req(
            RequestCode::UnlockFile,
            &UnlockFileRequest {
                handle: h2,
                offset: 8,
                count: 16,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));

        // 3. create_mapping (file-backed) -> get_mapping_info -> map_view -> is_same_mapping -> unmap_view
        let cm_r = client.call(&make_req(
            RequestCode::CreateMapping,
            &CreateMappingRequest {
                access: SECTION_ALL_ACCESS,
                size: 4096,
                file_access: FILE_READ_DATA | FILE_WRITE_DATA,
                flags: SEC_COMMIT | PAGE_READWRITE,
                file_handle: h1,
                ..Default::default()
            },
            encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\Wave3bFileMap", &[]),
            0,
        ));
        assert_eq!(cm_r.error(), STATUS_SUCCESS, "create_mapping");
        let mh = decode_reply::<CreateMappingReply>(&cm_r).handle;

        let gmi_r = client.call(&make_req(
            RequestCode::GetMappingInfo,
            &GetMappingInfoRequest {
                handle: mh,
                access: SECTION_MAP_READ,
                ..Default::default()
            },
            Vec::new(),
            256,
        ));
        assert_eq!(gmi_r.error(), STATUS_SUCCESS);
        let gmi: GetMappingInfoReply = decode_reply(&gmi_r);
        assert!(gmi.size >= 4096);

        let map_base: u64 = 0x0000_0001_2000_0000;
        let mv_r = client.call(&make_req(
            RequestCode::MapView,
            &MapViewRequest {
                mapping: mh,
                access: SECTION_MAP_READ,
                base: map_base,
                size: 4096,
                start: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(mv_r.error(), STATUS_SUCCESS, "map_view");

        // Wine C server/mapping.c: is_same_mapping returns STATUS_NOT_SAME_DEVICE for non-SEC_IMAGE mappings.
        let ism_r = client.call(&make_req(
            RequestCode::IsSameMapping,
            &IsSameMappingRequest {
                base1: map_base,
                base2: map_base,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(ism_r.error(), STATUS_NOT_SAME_DEVICE);

        let gmf_r = client.call(&make_req(
            RequestCode::GetMappingFilename,
            &GetMappingFilenameRequest {
                process: PSEUDO_CURRENT_PROCESS,
                addr: map_base,
                ..Default::default()
            },
            Vec::new(),
            512,
        ));
        assert_eq!(gmf_r.error(), STATUS_SUCCESS);
        let gmf_len = decode_reply::<GetMappingFilenameReply>(&gmf_r).len as usize;
        assert!(gmf_len > 0);

        let uv_r = client.call(&make_req(
            RequestCode::UnmapView,
            &UnmapViewRequest {
                base: map_base,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(uv_r.error(), STATUS_SUCCESS);
        assert_eq!(client.close_handle(mh), STATUS_SUCCESS);

        // 4. Open 3 startup kernel mappings and mmap KUSER_SHARED_DATA to verify live clock ticks.
        for name in [
            r"\KernelObjects\__wine_user_shared_data",
            r"\NLS\NlsSectionLANG_INTL",
            r"\KernelObjects\__wine_session",
        ] {
            let om_r = client.call(&make_req(
                RequestCode::OpenMapping,
                &OpenMappingRequest {
                    access: SECTION_MAP_READ,
                    attributes: OBJ_CASE_INSENSITIVE,
                    rootdir: 0,
                    ..Default::default()
                },
                utf16_to_bytes(&ascii_to_utf16(name)),
                0,
            ));
            assert_eq!(om_r.error(), STATUS_SUCCESS, "open_mapping {name}");
            let omh = decode_reply::<OpenMappingReply>(&om_r).handle;
            let (_, mfd) = client.get_handle_fd(omh);
            if name == r"\KernelObjects\__wine_user_shared_data" {
                let ptr = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        4096,
                        libc::PROT_READ,
                        libc::MAP_SHARED,
                        mfd.as_raw_fd(),
                        0,
                    )
                };
                assert_ne!(ptr, libc::MAP_FAILED, "mmap KUSER_SHARED_DATA");
                // KUSER_SHARED_DATA offsets: InterruptTime @ 0x08 (Low1Time), SystemTime @ 0x14 (LowPart).
                let read_interrupt_time = || unsafe {
                    let base = ptr as *const u8;
                    let lo = std::ptr::read_volatile(base.add(0x08) as *const u32) as u64;
                    let hi = std::ptr::read_volatile(base.add(0x0c) as *const u32) as u64;
                    (hi << 32) | lo
                };
                let t0 = read_interrupt_time();
                let mut advanced = false;
                let deadline = Instant::now() + Duration::from_millis(500);
                while Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(15));
                    if read_interrupt_time() > t0 {
                        advanced = true;
                        break;
                    }
                }
                unsafe {
                    let _ = libc::munmap(ptr, 4096);
                }
                assert!(advanced, "KUSER_SHARED_DATA InterruptTime did not advance from {t0}");
            }
            drop(mfd);
            assert_eq!(client.close_handle(omh), STATUS_SUCCESS);
        }

        // 5. set_fd_disp_info delete-on-close actually unlinks file when last handle closes.
        assert!(file_path.exists());
        let disp_r = client.call(&make_req(
            RequestCode::SetFdDispInfo,
            &SetFdDispInfoRequest {
                handle: h1,
                flags: 1,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(disp_r.error(), STATUS_SUCCESS);
        assert_eq!(client.close_handle(h2), STATUS_SUCCESS);
        assert_eq!(client.close_handle(h1), STATUS_SUCCESS);
        assert!(!file_path.exists(), "file should be unlinked on close after set_fd_disp_info(unlink=1)");

        // Verify PAGE_READONLY anonymous mapping creation works too.
        let anon_r = client.call(&make_req(
            RequestCode::CreateMapping,
            &CreateMappingRequest {
                access: SECTION_ALL_ACCESS,
                size: 4096,
                file_access: 0,
                flags: SEC_COMMIT | PAGE_READONLY,
                file_handle: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(anon_r.error(), STATUS_SUCCESS);
        assert_eq!(
            client.close_handle(decode_reply::<CreateMappingReply>(&anon_r).handle),
            STATUS_SUCCESS
        );
    }
    srv.wait_clean_exit(Duration::from_secs(5));
}

#[test]
fn wire_named_pipe_socket_afd_and_iocp_job() {
    let prefix = tempfile::tempdir().expect("tempdir");
    let mut srv = ServerGuard::spawn_standalone(prefix.path(), &[]);
    {
        let mut client = WineClient::connect(&srv.server_dir);
        client.init_first_thread();

        // 1. NamedPipe server + client round-trip + query_directory_file.
        let pipe_name = r"\Device\NamedPipe\Wave3bTestPipe";
        let np_r = client.call(&make_req(
            RequestCode::CreateNamedPipe,
            &CreateNamedPipeRequest {
                access: GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
                options: 0,
                sharing: FILE_SHARE_READ | FILE_SHARE_WRITE,
                disposition: FILE_OPEN_IF as u32,
                maxinstances: 2,
                outsize: 4096,
                insize: 4096,
                timeout: -50_000_000,
                flags: FILE_PIPE_BYTE_STREAM_TYPE | FILE_PIPE_BYTE_STREAM_MODE | FILE_PIPE_QUEUE_OPERATION,
                ..Default::default()
            },
            encode_obj_attr(0, OBJ_CASE_INSENSITIVE, pipe_name, &[]),
            0,
        ));
        assert_eq!(np_r.error(), STATUS_SUCCESS, "create_named_pipe");
        let pipe_srv = decode_reply::<CreateNamedPipeReply>(&np_r).handle;

        let listen_ev = client.create_event(true, false);
        let listen_r = client.call(&make_req(
            RequestCode::Ioctl,
            &IoctlRequest {
                code: FSCTL_PIPE_LISTEN,
                r#async: make_async_data(pipe_srv, listen_ev),
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(listen_r.error(), STATUS_PENDING, "FSCTL_PIPE_LISTEN pending");

        let cli_r = open_file_object_req(
            &client,
            pipe_name,
            GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            0,
            OBJ_CASE_INSENSITIVE,
        );
        assert_eq!(cli_r.error(), STATUS_SUCCESS, "client open named pipe");
        let pipe_cli = decode_reply::<OpenFileObjectReply>(&cli_r).handle;
        assert!(client.wait_event_signaled(listen_ev, 2000), "listen_ev should signal");

        // Drain async listen result.
        let gar_r = client.call(&make_req(
            RequestCode::GetAsyncResult,
            &GetAsyncResultRequest {
                user_arg: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert!(gar_r.error() == STATUS_SUCCESS || gar_r.error() == STATUS_INVALID_HANDLE);

        // Configure client pipe info.
        let spi_r = client.call(&make_req(
            RequestCode::SetNamedPipeInfo,
            &SetNamedPipeInfoRequest {
                handle: pipe_cli,
                flags: FILE_PIPE_BYTE_STREAM_MODE | FILE_PIPE_QUEUE_OPERATION,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(spi_r.error(), STATUS_SUCCESS);

        // Write from client -> read on server.
        let msg = b"hello-named-pipe";
        let wr_r = client.call(&make_req(
            RequestCode::Write,
            &WriteRequest {
                r#async: make_async_data(pipe_cli, 0),
                ..Default::default()
            },
            msg.to_vec(),
            0,
        ));
        assert_eq!(wr_r.error(), STATUS_SUCCESS, "pipe client write");

        let rd_r = client.call(&make_req(
            RequestCode::Read,
            &ReadRequest {
                r#async: make_async_data(pipe_srv, 0),
                ..Default::default()
            },
            Vec::new(),
            64,
        ));
        assert_eq!(rd_r.error(), STATUS_SUCCESS, "pipe server read");
        assert_eq!(&rd_r.data, msg);

        // query_directory_file on \Device\NamedPipe\ root directory (trailing backslash per Wine C named_pipe.c:574).
        let dir_r = open_file_object_req(
            &client,
            r"\Device\NamedPipe\",
            FILE_READ_DATA | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_DIRECTORY_FILE,
            OBJ_CASE_INSENSITIVE,
        );
        assert_eq!(dir_r.error(), STATUS_SUCCESS, "open \\Device\\NamedPipe dir");
        let pipe_dir = decode_reply::<OpenFileObjectReply>(&dir_r).handle;
        let qdf_r = client.call(&make_req(
            RequestCode::QueryDirectoryFile,
            &QueryDirectoryFileRequest {
                handle: pipe_dir,
                restart_scan: 1,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16("*Wave3b*")),
            4096,
        ));
        assert_eq!(qdf_r.error(), STATUS_SUCCESS, "query_directory_file");
        let qdf_rep: QueryDirectoryFileReply = decode_reply(&qdf_r);
        assert!(qdf_rep.total_len >= 1, "expected Wave3bTestPipe entry");
        assert_eq!(client.close_handle(pipe_dir), STATUS_SUCCESS);
        assert_eq!(client.close_handle(pipe_cli), STATUS_SUCCESS);
        assert_eq!(client.close_handle(pipe_srv), STATUS_SUCCESS);
        assert_eq!(client.close_handle(listen_ev), STATUS_SUCCESS);

        // 2. AFD TCP loopback: CREATE/BIND/LISTEN/CONNECT/ACCEPT/send_socket/recv_socket/POLL/get_tcp_connections.
        let open_afd = |c: &WineClient| -> u32 {
            let r = open_file_object_req(
                c,
                r"\Device\Afd\Endpoint",
                GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                0,
                OBJ_CASE_INSENSITIVE,
            );
            assert_eq!(r.error(), STATUS_SUCCESS, "open \\Device\\Afd\\Endpoint");
            decode_reply::<OpenFileObjectReply>(&r).handle
        };
        let lsock = open_afd(&client);
        let csock = open_afd(&client);
        let create_tcp = make_create_params(WS_AF_INET, WS_SOCK_STREAM, WS_IPPROTO_TCP);
        assert_eq!(
            client
                .call(&make_req(
                    RequestCode::Ioctl,
                    &IoctlRequest {
                        code: IOCTL_AFD_WINE_CREATE,
                        r#async: make_async_data(lsock, 0),
                        ..Default::default()
                    },
                    create_tcp.to_vec(),
                    0,
                ))
                .error(),
            STATUS_SUCCESS
        );
        assert_eq!(
            client
                .call(&make_req(
                    RequestCode::Ioctl,
                    &IoctlRequest {
                        code: IOCTL_AFD_WINE_CREATE,
                        r#async: make_async_data(csock, 0),
                        ..Default::default()
                    },
                    create_tcp.to_vec(),
                    0,
                ))
                .error(),
            STATUS_SUCCESS
        );

        let loop_any = make_sockaddr_in([127, 0, 0, 1], 0);
        let (bind_in, bind_out) = make_bind_input(&loop_any);
        let bind_r = client.call(&make_req(
            RequestCode::Ioctl,
            &IoctlRequest {
                code: IOCTL_AFD_BIND,
                r#async: make_async_data(lsock, 0),
                ..Default::default()
            },
            bind_in,
            bind_out as u32,
        ));
        assert_eq!(bind_r.error(), STATUS_SUCCESS, "AFD BIND");

        let gsn_r = client.call(&make_req(
            RequestCode::Ioctl,
            &IoctlRequest {
                code: IOCTL_AFD_GETSOCKNAME,
                r#async: make_async_data(lsock, 0),
                ..Default::default()
            },
            Vec::new(),
            16,
        ));
        assert_eq!(gsn_r.error(), STATUS_SUCCESS, "AFD GETSOCKNAME");
        let port = u16::from_be_bytes([gsn_r.data[2], gsn_r.data[3]]);
        assert_ne!(port, 0);

        let mut listen_in = [0u8; 12];
        listen_in[4..8].copy_from_slice(&8i32.to_ne_bytes());
        assert_eq!(
            client
                .call(&make_req(
                    RequestCode::Ioctl,
                    &IoctlRequest {
                        code: IOCTL_AFD_LISTEN,
                        r#async: make_async_data(lsock, 0),
                        ..Default::default()
                    },
                    listen_in.to_vec(),
                    0,
                ))
                .error(),
            STATUS_SUCCESS
        );

        let target = make_sockaddr_in([127, 0, 0, 1], port);
        let conn_in = make_connect_input(&target, true);
        let conn_ev = client.create_event(true, false);
        let conn_r = client.call(&make_req(
            RequestCode::Ioctl,
            &IoctlRequest {
                code: IOCTL_AFD_WINE_CONNECT,
                r#async: make_async_data(csock, conn_ev),
                ..Default::default()
            },
            conn_in,
            0,
        ));
        assert!(
            conn_r.error() == STATUS_SUCCESS || conn_r.error() == STATUS_PENDING,
            "AFD CONNECT status={:#x}",
            conn_r.error()
        );
        if conn_r.error() == STATUS_PENDING {
            assert!(client.wait_event_signaled(conn_ev, 2000), "connect event");
        }

        // Wait briefly for listener backlog and accept.
        let mut asock = 0u32;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let acc_r = client.call(&make_req(
                RequestCode::Ioctl,
                &IoctlRequest {
                    code: IOCTL_AFD_WINE_ACCEPT,
                    r#async: make_async_data(lsock, 0),
                    ..Default::default()
                },
                Vec::new(),
                4,
            ));
            if acc_r.error() == STATUS_SUCCESS && acc_r.data.len() == 4 {
                asock = read_u32_ne(&acc_r.data, 0);
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert_ne!(asock, 0, "AFD ACCEPT failed to return accepted handle");

        // send_socket returns wait/ready info; send real bytes over the underlying fd and check IOCTL_AFD_POLL.
        let snd_r = client.call(&make_req(
            RequestCode::SendSocket,
            &SendSocketRequest {
                flags: 0,
                r#async: make_async_data(csock, 0),
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        let _: SendSocketReply = decode_reply(&snd_r);
        let (_, csock_fd) = client.get_handle_fd(csock);
        let sent = unsafe { libc::send(csock_fd.as_raw_fd(), b"PING".as_ptr() as *const _, 4, 0) };
        assert_eq!(sent, 4);
        drop(csock_fd);

        let poll_in = make_poll_input_64(0, false, &[(asock, AFD_POLL_READ)]);
        let poll_ev = client.create_event(true, false);
        let poll_user: u64 = 0x55AA_1234;
        let poll_r = client.call(&make_req(
            RequestCode::Ioctl,
            &IoctlRequest {
                code: IOCTL_AFD_POLL,
                r#async: AsyncData {
                    handle: asock,
                    event: poll_ev,
                    user: poll_user,
                    ..Default::default()
                },
                ..Default::default()
            },
            poll_in.clone(),
            poll_in.len() as u32,
        ));
        assert!(
            poll_r.error() == STATUS_SUCCESS || poll_r.error() == STATUS_PENDING,
            "IOCTL_AFD_POLL status={:#x}",
            poll_r.error()
        );
        let poll_wait = decode_reply::<IoctlReply>(&poll_r).wait;
        let poll_bytes = if poll_r.error() == STATUS_SUCCESS && !poll_r.data.is_empty() {
            poll_r.data
        } else {
            assert!(client.wait_event_signaled(poll_ev, 2000), "poll_ev should signal");
            let poll_res = client.call(&make_req(
                RequestCode::GetAsyncResult,
                &GetAsyncResultRequest {
                    user_arg: poll_user,
                    ..Default::default()
                },
                Vec::new(),
                poll_in.len() as u32,
            ));
            assert_eq!(poll_res.error(), STATUS_SUCCESS, "IOCTL_AFD_POLL get_async_result");
            poll_res.data
        };
        assert!(
            poll_bytes.len() >= 28
                && read_u32_ne(&poll_bytes, 8) == 1
                && (read_u32_ne(&poll_bytes, 24) & AFD_POLL_READ) != 0,
            "IOCTL_AFD_POLL should report AFD_POLL_READ, got {:?}",
            poll_bytes
        );
        if poll_wait != 0 {
            let _ = client.close_handle(poll_wait);
        }
        let _ = client.close_handle(poll_ev);

        let (_, asock_fd) = client.get_handle_fd(asock);
        let mut rbuf = [0u8; 4];
        let recvd = unsafe { libc::recv(asock_fd.as_raw_fd(), rbuf.as_mut_ptr() as *mut _, 4, 0) };
        assert_eq!(recvd, 4);
        assert_eq!(&rbuf, b"PING");
        drop(asock_fd);

        let tcp_r = client.call(&make_req(
            RequestCode::GetTcpConnections,
            &GetTcpConnectionsRequest {
                state_filter: 0,
                ..Default::default()
            },
            Vec::new(),
            65536,
        ));
        assert_eq!(tcp_r.error(), STATUS_SUCCESS, "get_tcp_connections");
        let tcp_rep: GetTcpConnectionsReply = decode_reply(&tcp_r);
        assert!(tcp_rep.count >= 1, "expected listening TCP connection");

        // 3. IOCP CRUD + get_thread_completion + Job completion notifications.
        let cc_r = client.call(&make_req(
            RequestCode::CreateCompletion,
            &CreateCompletionRequest {
                access: IO_COMPLETION_ALL_ACCESS,
                concurrent: 1,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(cc_r.error(), STATUS_SUCCESS, "create_completion");
        let iocp = decode_reply::<CreateCompletionReply>(&cc_r).handle;

        let qc_r = client.call(&make_req(
            RequestCode::QueryCompletion,
            &QueryCompletionRequest {
                handle: iocp,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(qc_r.error(), STATUS_SUCCESS);
        assert_eq!(decode_reply::<QueryCompletionReply>(&qc_r).depth, 0);

        assert_eq!(
            client
                .call(&make_req(
                    RequestCode::AddCompletion,
                    &AddCompletionRequest {
                        handle: iocp,
                        ckey: 0xCAFE_BABE,
                        cvalue: 0x1234,
                        information: 42,
                        status: STATUS_SUCCESS,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ))
                .error(),
            STATUS_SUCCESS
        );

        let rc_r = client.call(&make_req(
            RequestCode::RemoveCompletion,
            &RemoveCompletionRequest {
                handle: iocp,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(rc_r.error(), STATUS_SUCCESS, "remove_completion");
        let rc_rep: RemoveCompletionReply = decode_reply(&rc_r);
        assert_eq!(rc_rep.ckey, 0xCAFE_BABE);
        assert_eq!(rc_rep.cvalue, 0x1234);
        assert_eq!(rc_rep.information, 42);

        let gtc_r = client.call(&make_req(
            RequestCode::GetThreadCompletion,
            &GetThreadCompletionRequest::default(),
            Vec::new(),
            0,
        ));
        assert_eq!(gtc_r.error(), STATUS_INVALID_HANDLE, "get_thread_completion without pending waiter");
        let _: GetThreadCompletionReply = decode_reply(&gtc_r);

        let job = decode_reply::<CreateJobReply>(&client.call(&make_req(
            RequestCode::CreateJob,
            &CreateJobRequest {
                access: JOB_OBJECT_ALL_ACCESS,
                ..Default::default()
            },
            Vec::new(),
            0,
        )))
        .handle;
        assert_eq!(
            client
                .call(&make_req(
                    RequestCode::SetJobCompletionPort,
                    &SetJobCompletionPortRequest {
                        job,
                        port: iocp,
                        key: 0x7777,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ))
                .error(),
            STATUS_SUCCESS
        );

        let (child_info, child) = client.spawn_child_process();
        assert_eq!(
            client
                .call(&make_req(
                    RequestCode::AssignJob,
                    &AssignJobRequest {
                        job,
                        process: child_info.handle,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ))
                .error(),
            STATUS_SUCCESS
        );
        assert_eq!(
            client
                .call(&make_req(
                    RequestCode::TerminateJob,
                    &TerminateJobRequest {
                        handle: job,
                        status: 0,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ))
                .error(),
            STATUS_SUCCESS
        );
        drop(child);

        let mut job_msgs = Vec::new();
        for _ in 0..8 {
            let r = client.call(&make_req(
                RequestCode::RemoveCompletion,
                &RemoveCompletionRequest {
                    handle: iocp,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ));
            if r.error() != STATUS_SUCCESS {
                break;
            }
            let rep: RemoveCompletionReply = decode_reply(&r);
            assert_eq!(rep.ckey, 0x7777);
            job_msgs.push(rep.information as u32);
        }
        assert!(
            job_msgs.contains(&JOB_OBJECT_MSG_NEW_PROCESS),
            "expected JOB_OBJECT_MSG_NEW_PROCESS in {job_msgs:?}"
        );
        assert!(
            job_msgs.contains(&JOB_OBJECT_MSG_EXIT_PROCESS)
                || job_msgs.contains(&JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO),
            "expected job exit notification in {job_msgs:?}"
        );

        let _ = client.close_handle(child_info.handle);
        let _ = client.close_handle(job);
        let _ = client.close_handle(iocp);
        let _ = client.close_handle(conn_ev);
        let _ = client.close_handle(asock);
        let _ = client.close_handle(csock);
        let _ = client.close_handle(lsock);
    }
    srv.wait_clean_exit(Duration::from_secs(5));
}

static SIGUSR1_SEEN: AtomicBool = AtomicBool::new(false);

extern "C" fn test_sigusr1_handler(_sig: libc::c_int) {
    SIGUSR1_SEEN.store(true, Ordering::SeqCst);
}

#[test]
fn wire_device_irp_d3dkmt_change_console_ptrace_load_reg() {
    let prefix = tempfile::tempdir().expect("tempdir");
    let mut srv = ServerGuard::spawn_standalone(prefix.path(), &[]);
    {
        let mut client = WineClient::connect(&srv.server_dir);
        client.init_first_thread();

        // 1. DeviceManager IRP round-trip (CREATE + IOCTL).
        let dm_r = client.call(&make_req(
            RequestCode::CreateDeviceManager,
            &CreateDeviceManagerRequest {
                access: GENERIC_ALL,
                attributes: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(dm_r.error(), STATUS_SUCCESS, "create_device_manager");
        let dm = decode_reply::<CreateDeviceManagerReply>(&dm_r).handle;

        let dev_name = r"\Device\Wave3bTestDev";
        let cd_r = client.call(&make_req(
            RequestCode::CreateDevice,
            &CreateDeviceRequest {
                manager: dm,
                user_ptr: 0xDEAD_BEEF,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16(dev_name)),
            0,
        ));
        assert_eq!(cd_r.error(), STATUS_SUCCESS, "create_device");
        let _: CreateDeviceReply = decode_reply(&cd_r);

        let df_r = open_file_object_req(
            &client,
            dev_name,
            GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            0,
            OBJ_CASE_INSENSITIVE,
        );
        assert_eq!(df_r.error(), STATUS_SUCCESS, "open custom device");
        let dev_file = decode_reply::<OpenFileObjectReply>(&df_r).handle;

        let next_create = client.call(&make_req(
            RequestCode::GetNextDeviceRequest,
            &GetNextDeviceRequestRequest {
                manager: dm,
                prev: 0,
                status: STATUS_SUCCESS,
                ..Default::default()
            },
            Vec::new(),
            1024,
        ));
        assert_eq!(next_create.error(), STATUS_SUCCESS, "get_next_device_request CREATE");
        let nc_rep: GetNextDeviceRequestReply = decode_reply(&next_create);
        assert_eq!(unsafe { nc_rep.params.r#type }, IrpType::Create as i32);
        assert_ne!(nc_rep.next, 0);
        assert_eq!(
            client
                .call(&make_req(
                    RequestCode::SetIrpResult,
                    &SetIrpResultRequest {
                        handle: nc_rep.next,
                        status: STATUS_SUCCESS,
                        size: 0,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ))
                .error(),
            STATUS_SUCCESS
        );

        let ioctl_ev = client.create_event(true, false);
        let io_r = client.call(&make_req(
            RequestCode::Ioctl,
            &IoctlRequest {
                code: TEST_DEVICE_IOCTL,
                r#async: make_async_data(dev_file, ioctl_ev),
                ..Default::default()
            },
            b"ping-irp".to_vec(),
            64,
        ));
        assert_eq!(io_r.error(), STATUS_PENDING, "device ioctl pending");

        let next_io = client.call(&make_req(
            RequestCode::GetNextDeviceRequest,
            &GetNextDeviceRequestRequest {
                manager: dm,
                prev: 0,
                status: STATUS_SUCCESS,
                ..Default::default()
            },
            Vec::new(),
            1024,
        ));
        assert_eq!(next_io.error(), STATUS_SUCCESS, "get_next_device_request IOCTL");
        let ni_rep: GetNextDeviceRequestReply = decode_reply(&next_io);
        assert_eq!(unsafe { ni_rep.params.r#type }, IrpType::Ioctl as i32);
        assert_eq!(&next_io.data, b"ping-irp");
        assert_eq!(
            client
                .call(&make_req(
                    RequestCode::SetIrpResult,
                    &SetIrpResultRequest {
                        handle: ni_rep.next,
                        status: STATUS_SUCCESS,
                        size: 8,
                        ..Default::default()
                    },
                    b"pong-irp".to_vec(),
                    0,
                ))
                .error(),
            STATUS_SUCCESS
        );
        let gar = client.call(&make_req(
            RequestCode::GetAsyncResult,
            &GetAsyncResultRequest {
                user_arg: 0,
                ..Default::default()
            },
            Vec::new(),
            64,
        ));
        assert_eq!(gar.error(), STATUS_SUCCESS, "get_async_result for device ioctl");
        assert_eq!(&gar.data, b"pong-irp");
        assert!(client.wait_event_signaled(ioctl_ev, 2000), "ioctl_ev should signal after get_async_result drains out_data");
        assert_eq!(client.close_handle(ioctl_ev), STATUS_SUCCESS);
        assert_eq!(client.close_handle(dev_file), STATUS_SUCCESS);
        assert_eq!(client.close_handle(dm), STATUS_SUCCESS);

        // 2. D3dkmtObject + D3dkmtMutex keyed acquire/release + abandonment + NO unsolicited SCM_RIGHTS.
        let res_rep = decode_reply::<D3dkmtObjectCreateReply>(&client.call(&make_req(
            RequestCode::D3dkmtObjectCreate,
            &D3dkmtObjectCreateRequest {
                r#type: D3DKMT_RESOURCE,
                fd: -1,
                value: 0,
                ..Default::default()
            },
            b"res-meta".to_vec(),
            0,
        )));
        assert_ne!(res_rep.global, 0);
        let sync_rep = decode_reply::<D3dkmtObjectCreateReply>(&client.call(&make_req(
            RequestCode::D3dkmtObjectCreate,
            &D3dkmtObjectCreateRequest {
                r#type: D3DKMT_SYNC,
                fd: -1,
                value: 7,
                ..Default::default()
            },
            b"sync-meta".to_vec(),
            0,
        )));
        let mtx_rep = decode_reply::<D3dkmtObjectCreateReply>(&client.call(&make_req(
            RequestCode::D3dkmtObjectCreate,
            &D3dkmtObjectCreateRequest {
                r#type: D3DKMT_MUTEX,
                fd: -1,
                value: 0,
                ..Default::default()
            },
            b"mtx-meta".to_vec(),
            0,
        )));

        let q_r = client.call(&make_req(
            RequestCode::D3dkmtObjectQuery,
            &D3dkmtObjectQueryRequest {
                global: res_rep.global,
                r#type: D3DKMT_RESOURCE,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(q_r.error(), STATUS_SUCCESS);
        let _: D3dkmtObjectQueryReply = decode_reply(&q_r);
        client.assert_no_unsolicited_fd("d3dkmt_object_query");

        let o_r = client.call(&make_req(
            RequestCode::D3dkmtObjectOpen,
            &D3dkmtObjectOpenRequest {
                global: res_rep.global,
                r#type: D3DKMT_RESOURCE,
                ..Default::default()
            },
            Vec::new(),
            8,
        ));
        assert_eq!(o_r.error(), STATUS_SUCCESS);
        let o_rep: D3dkmtObjectOpenReply = decode_reply(&o_r);
        assert_eq!(o_rep.runtime_size, 8);
        assert_eq!(&o_r.data, b"res-meta");
        client.assert_no_unsolicited_fd("d3dkmt_object_open");

        let sr_r = client.call(&make_req(
            RequestCode::D3dkmtShareObjects,
            &D3dkmtShareObjectsRequest {
                resource: res_rep.global,
                mutex: mtx_rep.global,
                sync: sync_rep.global,
                access: 0x001F_0001,
                ..Default::default()
            },
            encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\Wave3bSharedRes", &[]),
            0,
        ));
        assert_eq!(sr_r.error(), STATUS_SUCCESS);
        let shared_res_h = decode_reply::<D3dkmtShareObjectsReply>(&sr_r).handle;
        assert_eq!(client.get_object_type_name(shared_res_h), "DxgkSharedResource");

        let ss_r = client.call(&make_req(
            RequestCode::D3dkmtShareObjects,
            &D3dkmtShareObjectsRequest {
                resource: 0,
                mutex: 0,
                sync: sync_rep.global,
                access: 0x001F_0003,
                ..Default::default()
            },
            encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\Wave3bSharedSync", &[]),
            0,
        ));
        assert_eq!(ss_r.error(), STATUS_SUCCESS);
        let shared_sync_h = decode_reply::<D3dkmtShareObjectsReply>(&ss_r).handle;
        assert_eq!(client.get_object_type_name(shared_sync_h), "DxgkSharedSyncObject");

        let open_name_r = client.call(&make_req(
            RequestCode::D3dkmtObjectOpenName,
            &D3dkmtObjectOpenNameRequest {
                access: 0x001F_0001,
                r#type: D3DKMT_RESOURCE,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16(r"\BaseNamedObjects\Wave3bSharedRes")),
            0,
        ));
        assert_eq!(open_name_r.error(), STATUS_SUCCESS);
        let opened_shared_h = decode_reply::<D3dkmtObjectOpenNameReply>(&open_name_r).handle;

        let (thr2_h, thr2) = client.spawn_thread();
        let acq1_r = client.call(&make_req(
            RequestCode::D3dkmtMutexAcquire,
            &D3dkmtMutexAcquireRequest {
                mutex: mtx_rep.global,
                key_value: 0,
                wait_handle: 0,
                wait_status: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(acq1_r.error(), STATUS_SUCCESS);

        let acq2_p1_r = thr2.call(&make_req(
            RequestCode::D3dkmtMutexAcquire,
            &D3dkmtMutexAcquireRequest {
                mutex: mtx_rep.global,
                key_value: 1,
                wait_handle: 0,
                wait_status: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(acq2_p1_r.error(), STATUS_PENDING);
        let wait_h = decode_reply::<D3dkmtMutexAcquireReply>(&acq2_p1_r).wait_handle;
        assert_ne!(wait_h, 0);

        assert_eq!(
            client
                .call(&make_req(
                    RequestCode::D3dkmtMutexRelease,
                    &D3dkmtMutexReleaseRequest {
                        mutex: mtx_rep.global,
                        key_value: 1,
                        fence_value: 99,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ))
                .error(),
            STATUS_SUCCESS
        );
        assert!(thr2.wait_event_signaled(wait_h, 2000), "d3dkmt mutex wait_handle should signal");
        let acq2_p2_r = thr2.call(&make_req(
            RequestCode::D3dkmtMutexAcquire,
            &D3dkmtMutexAcquireRequest {
                mutex: mtx_rep.global,
                key_value: 1,
                wait_handle: wait_h,
                wait_status: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(acq2_p2_r.error(), STATUS_SUCCESS);
        assert_eq!(decode_reply::<D3dkmtMutexAcquireReply>(&acq2_p2_r).fence_value, 99);

        // Close thr2 while owning the mutex -> abandonment wakes client waiter with STATUS_ABANDONED_WAIT_0.
        let acq3_p1_r = client.call(&make_req(
            RequestCode::D3dkmtMutexAcquire,
            &D3dkmtMutexAcquireRequest {
                mutex: mtx_rep.global,
                key_value: 2,
                wait_handle: 0,
                wait_status: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(acq3_p1_r.error(), STATUS_PENDING);
        let abandon_wait_h = decode_reply::<D3dkmtMutexAcquireReply>(&acq3_p1_r).wait_handle;
        drop(thr2);
        let _ = client.close_handle(thr2_h);
        // Server detects abandonment either via wait_handle wakeup or phase-2 acquire.
        let _ = client.wait_event_signaled(abandon_wait_h, 1000);
        let acq3_p2_r = client.call(&make_req(
            RequestCode::D3dkmtMutexAcquire,
            &D3dkmtMutexAcquireRequest {
                mutex: mtx_rep.global,
                key_value: 2,
                wait_handle: abandon_wait_h,
                wait_status: STATUS_ABANDONED_WAIT_0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert!(
            acq3_p2_r.error() == STATUS_ABANDONED_WAIT_0 || acq3_p2_r.error() == STATUS_SUCCESS,
            "unexpected abandon status {:#x}",
            acq3_p2_r.error()
        );
        let _ = client.close_handle(opened_shared_h);
        let _ = client.close_handle(shared_sync_h);
        let _ = client.close_handle(shared_res_h);

        // 3. read_directory_changes + real FS mutation -> read_change (inotify).
        let watch_dir = prefix.path().join("watch_dir");
        fs::create_dir(&watch_dir).expect("create watch_dir");
        let wd_r = create_file_req(
            &client,
            "",
            watch_dir.as_os_str().as_bytes(),
            FILE_READ_DATA | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE,
            0,
        );
        assert_eq!(wd_r.error(), STATUS_SUCCESS, "open watch_dir");
        let wd_h = decode_reply::<CreateFileReply>(&wd_r).handle;
        let chg_ev = client.create_event(true, false);

        let rdc_r = client.call(&make_req(
            RequestCode::ReadDirectoryChanges,
            &ReadDirectoryChangesRequest {
                filter: FILE_NOTIFY_CHANGE_FILE_NAME,
                subtree: 0,
                want_data: 1,
                r#async: make_async_data(wd_h, chg_ev),
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(rdc_r.error(), STATUS_PENDING, "read_directory_changes pending");

        fs::write(watch_dir.join("created_by_test.txt"), b"hello").expect("create watched file");
        // Wine C server/change.c wakes pending dir asyncs with STATUS_ALERTED (for read_changes_apc)
        // and encodes queued records as 4-byte-aligned `struct filesystem_event` (action: u32, len: u32, utf8 name).
        let mut rc_data = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && rc_data.is_empty() {
            let r = client.call(&make_req(
                RequestCode::ReadChange,
                &ReadChangeRequest {
                    handle: wd_h,
                    ..Default::default()
                },
                Vec::new(),
                4096,
            ));
            if r.error() == STATUS_SUCCESS && !r.data.is_empty() {
                rc_data = r.data;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(rc_data.len() >= 8, "expected filesystem_event record, got {rc_data:?}");
        let action = read_u32_ne(&rc_data, 0);
        assert_eq!(action, FILE_ACTION_ADDED);
        let name_len = read_u32_ne(&rc_data, 4) as usize;
        assert_eq!(&rc_data[8..8 + name_len], b"created_by_test.txt");
        let _ = client.close_handle(chg_ev);
        let _ = client.close_handle(wd_h);

        // 4. \Device\ConDrv\Server get_next_console_request (bind a Console child first, then poll with read=0).
        let con_r = open_file_object_req(
            &client,
            r"\Device\ConDrv\Server",
            GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            0,
            OBJ_CASE_INSENSITIVE,
        );
        assert_eq!(con_r.error(), STATUS_SUCCESS, "open \\Device\\ConDrv\\Server");
        let con_h = decode_reply::<OpenFileObjectReply>(&con_r).handle;
        let console_r = client.call(&make_req(
            RequestCode::OpenFileObject,
            &OpenFileObjectRequest {
                access: GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
                attributes: OBJ_CASE_INSENSITIVE,
                rootdir: con_h,
                sharing: FILE_SHARE_READ | FILE_SHARE_WRITE,
                options: 0,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16("Reference")),
            0,
        ));
        assert_eq!(console_r.error(), STATUS_SUCCESS, "open Reference under \\Device\\ConDrv\\Server");
        let console_h = decode_reply::<OpenFileObjectReply>(&console_r).handle;
        let gnc_r = client.call(&make_req(
            RequestCode::GetNextConsoleRequest,
            &GetNextConsoleRequestRequest {
                handle: con_h,
                signal: 0,
                read: 0,
                status: STATUS_SUCCESS,
                ..Default::default()
            },
            Vec::new(),
            256,
        ));
        assert_eq!(gnc_r.error(), STATUS_PENDING, "get_next_console_request pending when idle");
        let _: GetNextConsoleRequestReply = decode_reply(&gnc_r);
        let _ = client.close_handle(console_h);
        let _ = client.close_handle(con_h);

        // 5. read_process_memory / write_process_memory + get_thread_context / set_thread_context (fast-path + cooperative SIGUSR1).
        // Complete process initialization first (ptrace.rs requires StartupState::Done).
        let ipd_r = client.call(&make_req(
            RequestCode::InitProcessDone,
            &InitProcessDoneRequest {
                teb: 0x0010_0000,
                peb: 0x0020_0000,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(ipd_r.error(), STATUS_SUCCESS, "init_process_done");

        // Under Yama ptrace_scope=1, authorize only our spawned test server child to access this test process's VM.
        let pr_rc = unsafe { libc::prctl(libc::PR_SET_PTRACER, srv.child.id() as libc::c_ulong, 0, 0, 0) };
        assert_eq!(pr_rc, 0, "PR_SET_PTRACER failed: {}", io::Error::last_os_error());
        let mut target_buf = *b"BeforeWPM-123456";
        let target_addr = target_buf.as_mut_ptr() as u64;
        let wpm_r = client.call(&make_req(
            RequestCode::WriteProcessMemory,
            &WriteProcessMemoryRequest {
                handle: PSEUDO_CURRENT_PROCESS,
                addr: target_addr,
                ..Default::default()
            },
            b"After_WPM-654321".to_vec(),
            0,
        ));
        assert_eq!(wpm_r.error(), STATUS_SUCCESS, "write_process_memory");
        assert_eq!(decode_reply::<WriteProcessMemoryReply>(&wpm_r).written, 16);
        assert_eq!(&target_buf, b"After_WPM-654321");

        let rpm_r = client.call(&make_req(
            RequestCode::ReadProcessMemory,
            &ReadProcessMemoryRequest {
                handle: PSEUDO_CURRENT_PROCESS,
                addr: target_addr,
                ..Default::default()
            },
            Vec::new(),
            16,
        ));
        assert_eq!(rpm_r.error(), STATUS_SUCCESS, "read_process_memory");
        assert_eq!(&rpm_r.data, b"After_WPM-654321");

        // Self fast-path get_thread_context / set_thread_context.
        let ctx_size = core::mem::size_of::<ContextData>() as u32;
        let self_gt_r = client.call(&make_req(
            RequestCode::GetThreadContext,
            &GetThreadContextRequest {
                handle: 0xFFFF_FFFE, // PSEUDO_CURRENT_THREAD
                context: 0,
                flags: SERVER_CTX_DEBUG_REGISTERS,
                native_flags: 0,
                machine: IMAGE_FILE_MACHINE_AMD64,
                ..Default::default()
            },
            Vec::new(),
            ctx_size * 2,
        ));
        assert_eq!(self_gt_r.error(), STATUS_SUCCESS, "self get_thread_context");
        assert_eq!(decode_reply::<GetThreadContextReply>(&self_gt_r).self_, 1);

        // Cooperative SIGUSR1 get_thread_context (process already completed InitProcessDone above).

        SIGUSR1_SEEN.store(false, Ordering::SeqCst);
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = test_sigusr1_handler as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        let mut old_sa: libc::sigaction = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::sigaction(libc::SIGUSR1, &sa, &mut old_sa) }, 0);

        let barrier = Arc::new(Barrier::new(2));
        let b2 = Arc::clone(&barrier);
        let done = Arc::new(AtomicBool::new(false));
        let d2 = Arc::clone(&done);
        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let peer_join = thread::spawn(move || {
            let utid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
            tid_tx.send(utid).unwrap();
            b2.wait();
            while !d2.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(5));
            }
        });
        let peer_utid = tid_rx.recv().unwrap();
        let (peer_h, peer_client) = client.spawn_thread_with_tid(peer_utid);
        barrier.wait();

        let peer_gt_r = client.call(&make_req(
            RequestCode::GetThreadContext,
            &GetThreadContextRequest {
                handle: peer_h,
                context: 0,
                flags: SERVER_CTX_CONTROL | SERVER_CTX_INTEGER,
                native_flags: 0,
                machine: IMAGE_FILE_MACHINE_AMD64,
                ..Default::default()
            },
            Vec::new(),
            ctx_size * 2,
        ));
        assert_eq!(peer_gt_r.error(), STATUS_PENDING, "cooperative get_thread_context phase 1");
        let ctx_handle = decode_reply::<GetThreadContextReply>(&peer_gt_r).handle;
        assert_ne!(ctx_handle, 0);

        let deadline = Instant::now() + Duration::from_secs(2);
        while !SIGUSR1_SEEN.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(SIGUSR1_SEEN.load(Ordering::SeqCst), "server must deliver SIGUSR1 after InitProcessDone");

        let mut peer_ctx = ContextData {
            machine: IMAGE_FILE_MACHINE_AMD64 as u32,
            flags: SERVER_CTX_CONTROL | SERVER_CTX_INTEGER,
            ..Default::default()
        };
        peer_ctx.integer.x86_64_regs.rax = 0x1122_3344_5566_7788;
        peer_ctx.ctl.x86_64_regs.rip = 0x0040_1234;
        assert_eq!(
            client
                .call(&make_req(
                    RequestCode::SetThreadContext,
                    &SetThreadContextRequest {
                        handle: peer_h,
                        native_flags: 0,
                        ..Default::default()
                    },
                    struct_to_bytes(&peer_ctx),
                    0,
                ))
                .error(),
            STATUS_SUCCESS
        );
        let _ = (CONTEXT_CONTROL, CONTEXT_INTEGER);
        let _ = client.close_handle(ctx_handle);
        done.store(true, Ordering::SeqCst);
        peer_join.join().unwrap();
        drop(peer_client);
        let _ = client.close_handle(peer_h);
        unsafe {
            let _ = libc::sigaction(libc::SIGUSR1, &old_sa, std::ptr::null_mut());
            let _ = libc::prctl(libc::PR_SET_PTRACER, 0, 0, 0, 0);
        }

        // 6. load_registry without SeRestorePrivilege (must fail with STATUS_PRIVILEGE_NOT_HELD)
        //    and with SeRestorePrivilege enabled (must succeed and load values).
        let hive_path = prefix.path().join("wave3b_hive.reg");
        fs::write(
            &hive_path,
            "WINE REGISTRY Version 2\n\n[Sub]\n\"Answer\"=dword:0000002a\n",
        )
        .expect("write hive");
        let hf_r = create_file_req(
            &client,
            "",
            hive_path.as_os_str().as_bytes(),
            FILE_READ_DATA | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
            0,
        );
        assert_eq!(hf_r.error(), STATUS_SUCCESS, "open hive file");
        let hive_fd_h = decode_reply::<CreateFileReply>(&hf_r).handle;

        let lr_no_priv = client.call(&make_req(
            RequestCode::LoadRegistry,
            &LoadRegistryRequest {
                file: hive_fd_h,
                ..Default::default()
            },
            encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\REGISTRY\Machine\Software\Wave3bHive", &[]),
            0,
        ));
        assert_eq!(
            lr_no_priv.error(),
            STATUS_PRIVILEGE_NOT_HELD,
            "load_registry without SeRestorePrivilege must return STATUS_PRIVILEGE_NOT_HELD"
        );

        let tok_r = client.call(&make_req(
            RequestCode::OpenToken,
            &OpenTokenRequest {
                handle: PSEUDO_CURRENT_PROCESS,
                access: TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(tok_r.error(), STATUS_SUCCESS);
        let tok = decode_reply::<OpenTokenReply>(&tok_r).token;
        let priv_entry = LuidAttr {
            luid: Luid {
                low_part: SE_RESTORE_PRIVILEGE.low_part,
                high_part: SE_RESTORE_PRIVILEGE.high_part,
            },
            attrs: SE_PRIVILEGE_ENABLED,
        };
        let adj_r = client.call(&make_req(
            RequestCode::AdjustTokenPrivileges,
            &AdjustTokenPrivilegesRequest {
                handle: tok,
                disable_all: 0,
                get_modified_state: 0,
                ..Default::default()
            },
            struct_to_bytes(&priv_entry),
            0,
        ));
        assert_eq!(adj_r.error(), STATUS_SUCCESS, "enable SeRestorePrivilege");

        let lr_with_priv = client.call(&make_req(
            RequestCode::LoadRegistry,
            &LoadRegistryRequest {
                file: hive_fd_h,
                ..Default::default()
            },
            encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\REGISTRY\Machine\Software\Wave3bHive", &[]),
            0,
        ));
        assert_eq!(lr_with_priv.error(), STATUS_SUCCESS, "load_registry with SeRestorePrivilege");

        let ok_r = client.call(&make_req(
            RequestCode::OpenKey,
            &OpenKeyRequest {
                parent: 0,
                access: KEY_ALL_ACCESS,
                attributes: OBJ_CASE_INSENSITIVE,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16(r"\REGISTRY\Machine\Software\Wave3bHive\Sub")),
            0,
        ));
        assert_eq!(ok_r.error(), STATUS_SUCCESS, "open loaded hive subkey");
        let loaded_kh = decode_reply::<OpenKeyReply>(&ok_r).hkey;
        let gkv_r = client.call(&make_req(
            RequestCode::GetKeyValue,
            &GetKeyValueRequest {
                hkey: loaded_kh,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16("Answer")),
            64,
        ));
        assert_eq!(gkv_r.error(), STATUS_SUCCESS, "read loaded Answer value");
        assert_eq!(decode_reply::<GetKeyValueReply>(&gkv_r).total, 4);
        assert_eq!(u32::from_le_bytes(gkv_r.data[..4].try_into().unwrap()), 0x2a);

        let _ = client.close_handle(loaded_kh);
        let _ = client.close_handle(tok);
        let _ = client.close_handle(hive_fd_h);
    }
    srv.wait_clean_exit(Duration::from_secs(5));
}
