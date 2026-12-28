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

use wineserver_rs::ntsync::{NTSYNC_IOC_EVENT_READ, NtsyncEventArgs};
use wineserver_rs::protocol::{
    AccessCheckReply, AccessCheckRequest, AddAtomReply, AddAtomRequest, AddUserAtomReply,
    AddUserAtomRequest, AllocateLocallyUniqueIdReply, AllocateLocallyUniqueIdRequest, ApcCall,
    ApcCallVirtualQuery, ApcResult, ApcResultVirtualQuery, ApcType, CancelTimerReply,
    CancelTimerRequest, CloseHandleRequest, CompareObjectsRequest, CreateEventReply,
    CreateEventRequest, CreateJobReply, CreateJobRequest, CreateKeyReply, CreateKeyRequest,
    CreateKeyedEventReply, CreateKeyedEventRequest, CreateMutexReply, CreateMutexRequest,
    CreateSemaphoreReply, CreateSemaphoreRequest, CreateTimerReply, CreateTimerRequest,
    DELETE, DeleteAtomRequest, DeleteKeyRequest, DeleteKeyValueRequest, DupHandleReply,
    DupHandleRequest, DuplicateTokenReply, DuplicateTokenRequest, EVENT_OP_PULSE, EVENT_OP_RESET,
    EVENT_OP_SET, EnumKeyReply, EnumKeyRequest, EnumKeyValueReply, EnumKeyValueRequest,
    EventOpReply, EventOpRequest, FSYNC_USED_BY_SERVER, FindAtomReply, FindAtomRequest,
    GenericMap, GetApcResultReply, GetApcResultRequest, GetAtomInformationReply,
    GetAtomInformationRequest, GetDirectoryEntriesReply, GetDirectoryEntriesRequest,
    GetInprocAlertFdReply, GetInprocAlertFdRequest, GetInprocSyncFdReply, GetInprocSyncFdRequest,
    GetKeyValueReply, GetKeyValueRequest, GetObjectInfoReply, GetObjectInfoRequest,
    GetObjectNameReply, GetObjectNameRequest, GetObjectTypeRequest, GetTimerInfoReply,
    GetTimerInfoRequest, GetTokenGroupsReply, GetTokenGroupsRequest, GetTokenSidReply,
    GetTokenSidRequest, GetUserAtomNameReply, GetUserAtomNameRequest, HANDLE_FLAG_INHERIT,
    HANDLE_FLAG_PROTECT_FROM_CLOSE, InitFirstThreadReply, InitFirstThreadRequest,
    InitThreadReply, InitThreadRequest, KEY_ALL_ACCESS, KEY_BASIC_INFO, KEY_QUERY_VALUE,
    KEY_VALUE_PARTIAL_INFO, NewProcessReply, NewProcessRequest, NewThreadReply, NewThreadRequest,
    OBJ_CASE_INSENSITIVE, OBJ_OPENLINK, OpenDirectoryReply, OpenDirectoryRequest,
    OpenFileObjectReply, OpenFileObjectRequest, OpenKeyReply,
    OpenKeyRequest, OpenSymlinkReply, OpenSymlinkRequest, OpenTokenReply, OpenTokenRequest,
    QueryEventReply, QueryEventRequest, QueryMutexReply, QueryMutexRequest, QuerySemaphoreReply,
    QuerySemaphoreRequest, QuerySymlinkReply, QuerySymlinkRequest, QueueApcReply, QueueApcRequest,
    REG_DWORD, REG_NOTIFY_CHANGE_LAST_SET, RawReply, RawRequest, ReleaseMutexReply,
    ReleaseMutexRequest, ReleaseSemaphoreReply, ReleaseSemaphoreRequest, RenameKeyRequest,
    RequestCode, SELECT_ALERTABLE, SELECT_INTERRUPTIBLE, SERVER_PROTOCOL_VERSION,
    STATUS_HANDLE_NOT_CLOSABLE,
    STATUS_INVALID_HANDLE, STATUS_PENDING, STATUS_SUCCESS, STATUS_USER_APC,
    SelectOp, SelectOpKeyedEvent, SelectOpSignalAndWait, SelectOpWait, SelectOpcode, SelectReply,
    SelectRequest, SetFdDispInfoRequest, SetHandleInfoReply, SetHandleInfoRequest,
    SetIrpResultRequest, SetJobCompletionPortRequest, SetKeyValueRequest,
    SetNamedPipeInfoRequest, SetRegistryNotificationRequest, SetTimerReply, SetTimerRequest,
    TOKEN_DUPLICATE, TOKEN_QUERY, UserApc, WakeUpReply,
    AFD_POLL_READ, AddCompletionRequest, CreateCompletionReply, CreateCompletionRequest,
    CreateDeviceManagerReply, CreateDeviceManagerRequest, CreateDeviceReply, CreateDeviceRequest,
    CreateFileReply, CreateFileRequest, CreateMappingReply, CreateMappingRequest,
    CreateNamedPipeReply, CreateNamedPipeRequest, D3DKMT_MUTEX, D3DKMT_RESOURCE, D3DKMT_SYNC,
    D3dkmtMutexAcquireReply, D3dkmtMutexAcquireRequest, D3dkmtMutexReleaseRequest,
    D3dkmtObjectCreateReply, D3dkmtObjectCreateRequest, D3dkmtObjectOpenReply,
    D3dkmtObjectOpenRequest, D3dkmtObjectQueryReply, D3dkmtObjectQueryRequest,
    D3dkmtShareObjectsReply, D3dkmtShareObjectsRequest, FILE_DIRECTORY_FILE,
    FILE_NON_DIRECTORY_FILE, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_OPEN, FILE_OPEN_IF,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FSCTL_PIPE_LISTEN, GetDirectoryCacheEntryReply,
    GetDirectoryCacheEntryRequest, GetHandleFdReply, GetHandleFdRequest, GetHandleUnixNameReply,
    GetHandleUnixNameRequest, GetMappingInfoReply, GetMappingInfoRequest,
    GetNextDeviceRequestReply, GetNextDeviceRequestRequest, GetObjectTypesReply,
    GetObjectTypesRequest, GetTcpConnectionsReply, GetTcpConnectionsRequest,
    GetThreadCompletionReply, GetThreadCompletionRequest, IOCTL_AFD_BIND, IOCTL_AFD_GETSOCKNAME,
    IOCTL_AFD_LISTEN, IOCTL_AFD_POLL, IOCTL_AFD_WINE_ACCEPT, IOCTL_AFD_WINE_CONNECT,
    IOCTL_AFD_WINE_CREATE, IoctlRequest, IsSameMappingRequest, LoadRegistryRequest,
    LockFileReply, LockFileRequest, MapViewRequest, OpenMappingReply, OpenMappingRequest,
    QueryCompletionReply, QueryCompletionRequest, QueryDirectoryFileReply,
    QueryDirectoryFileRequest, ReadChangeRequest, ReadDirectoryChangesRequest, ReadRequest,
    RemoveCompletionReply, RemoveCompletionRequest, SEC_COMMIT, STATUS_FILE_LOCK_CONFLICT,
    STATUS_PRIVILEGE_NOT_HELD, SendSocketReply, SendSocketRequest, UnlockFileRequest,
    UnmapViewRequest, WriteRequest, AsyncData, decode_req,
};
use wineserver_rs::registry::{ascii_to_utf16, bytes_to_utf16, utf16_to_bytes};
use wineserver_rs::server_dir::{
    SERVER_LOCK_NAME, SERVER_SOCKET_NAME, is_lock_held, server_dir_for_prefix,
};
use wineserver_rs::standalone::completion::IO_COMPLETION_ALL_ACCESS;
use wineserver_rs::standalone::handle::PSEUDO_CURRENT_PROCESS;
use wineserver_rs::standalone::mapping::{SECTION_ALL_ACCESS, SECTION_MAP_READ};
use wineserver_rs::standalone::named_pipe::{
    FILE_PIPE_BYTE_STREAM_MODE, FILE_PIPE_QUEUE_OPERATION,
};
use wineserver_rs::standalone::select::clock_monotonic_ns;
use wineserver_rs::standalone::sock::{WS_AF_INET, WS_IPPROTO_TCP, WS_SOCK_STREAM};
use wineserver_rs::wire::{
    create_pipe_cloexec, create_unix_socketpair, read_exact_fd, read_raw_reply, recv_fd_msg,
    recv_server_fd_from_server, send_client_fd_to_server, write_raw_request,
};

const EVENT_ALL_ACCESS: u32 = 0x001F_0003;
const MUTANT_ALL_ACCESS: u32 = 0x001F_0001;
const SEMAPHORE_ALL_ACCESS: u32 = 0x001F_0003;
const TIMER_ALL_ACCESS: u32 = 0x001F_0003;
const KEYEDEVENT_ALL_ACCESS: u32 = 0x001F_0003;
const JOB_OBJECT_ALL_ACCESS: u32 = 0x001F_001F;
const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;
const THREAD_ALL_ACCESS: u32 = 0x001F_FFFF;
const DIRECTORY_QUERY: u32 = 0x0001;
const SYMBOLIC_LINK_QUERY: u32 = 0x0001;
const GENERIC_ALL: u32 = 0x1000_0000;
const STATUS_WAIT_0: u32 = 0x0000_0000;
const STATUS_WAIT_1: u32 = 0x0000_0001;
const DUPLICATE_SAME_ACCESS: u32 = 0x0000_0002;
const TOKEN_USER: u32 = 1;
const TOKEN_OWNER: u32 = 4;
const TOKEN_PRIMARY_GROUP: u32 = 5;

fn find_c_wineserver() -> Option<PathBuf> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        manifest.join("../dist/dolphin-proton-0.3.0/files/bin/wineserver"),
        manifest.join("../../../dist/dolphin-proton-0.3.0/files/bin/wineserver"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

fn abstime_after_ms(ms: i64) -> i64 {
    -(clock_monotonic_ns().div_euclid(100) + ms * 10_000)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyncTierMode {
    Auto,
    Fsync,
    ServerOnly,
}

impl SyncTierMode {
    fn name(self) -> &'static str {
        match self {
            SyncTierMode::Auto => "tier1-auto",
            SyncTierMode::Fsync => "tier2-fsync",
            SyncTierMode::ServerOnly => "tier3-server-only",
        }
    }

    fn apply(self, cmd: &mut Command) {
        match self {
            SyncTierMode::Auto => {
                cmd.env_remove("PROTON_NO_NTSYNC").env_remove("WINEFSYNC");
            }
            SyncTierMode::Fsync => {
                cmd.env("PROTON_NO_NTSYNC", "1").env("WINEFSYNC", "1");
            }
            SyncTierMode::ServerOnly => {
                cmd.env("PROTON_NO_NTSYNC", "1").env("WINEFSYNC", "0");
            }
        }
    }
}

struct ServerGuard {
    label: &'static str,
    child: Child,
    decoy: Child,
    server_dir: PathBuf,
    prefix_ino: u64,
    exited: bool,
}

impl ServerGuard {
    fn decoy_pid(&self) -> i32 {
        self.decoy.id() as i32
    }

    fn spawn_with_tier(
        label: &'static str,
        bin: &Path,
        args: &[&str],
        prefix: &Path,
        tier: SyncTierMode,
        envs: &[(&str, &str)],
    ) -> Self {
        let prefix_ino = fs::metadata(prefix).expect("prefix metadata").ino();
        let server_dir = server_dir_for_prefix(prefix).expect("server_dir_for_prefix");
        let lock_path = server_dir.join(SERVER_LOCK_NAME);
        let sock_path = server_dir.join(SERVER_SOCKET_NAME);
        let mut decoy = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn decoy sleep");

        let mut cmd = Command::new(bin);
        for arg in args {
            cmd.arg(arg);
        }
        cmd.env("WINEPREFIX", prefix)
            .env_remove("WINEARCH")
            .env_remove("WINEDEBUG")
            .env_remove("DOLPHIN_WINESERVER_STATS");
        tier.apply(&mut cmd);
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());

        let mut child = cmd.spawn().unwrap_or_else(|e| panic!("spawn {label}: {e}"));
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(st) = child.try_wait().expect("try_wait") {
                let _ = decoy.kill();
                let _ = decoy.wait();
                panic!("{label} exited prematurely: {st}");
            }
            if let Ok(meta) = fs::symlink_metadata(&sock_path)
                && (meta.mode() & 0o777) == 0o600
                && let Ok(lock_file) = OpenOptions::new().read(true).write(true).open(&lock_path)
                && is_lock_held(&lock_file).unwrap_or(false)
            {
                return Self {
                    label,
                    child,
                    decoy,
                    server_dir,
                    prefix_ino,
                    exited: false,
                };
            }
            thread::sleep(Duration::from_millis(5));
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = decoy.kill();
        let _ = decoy.wait();
        panic!("timed out waiting for {label} socket at {}", sock_path.display());
    }

    fn wait_exit(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                self.exited = true;
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = self.label;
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
        let _ = self.decoy.kill();
        let _ = self.decoy.wait();
    }
}

fn spawn_pair_tier(
    tier: SyncTierMode,
    envs: &[(&str, &str)],
) -> Option<(tempfile::TempDir, tempfile::TempDir, ServerGuard, ServerGuard)> {
    let Some(c_bin) = find_c_wineserver() else {
        eprintln!("skipping differential_oracle: C wineserver not found");
        return None;
    };
    let rs_prefix = tempfile::tempdir().expect("rs tempdir");
    let c_prefix = tempfile::tempdir().expect("c tempdir");
    let rs_srv = ServerGuard::spawn_with_tier(
        "rust",
        Path::new(env!("CARGO_BIN_EXE_dolphin-wineserver")),
        &["--standalone", "-f"],
        rs_prefix.path(),
        tier,
        envs,
    );
    let c_srv = ServerGuard::spawn_with_tier("c-oracle", &c_bin, &["-f"], c_prefix.path(), tier, envs);
    Some((rs_prefix, c_prefix, rs_srv, c_srv))
}

fn spawn_pair(envs: &[(&str, &str)]) -> Option<(tempfile::TempDir, tempfile::TempDir, ServerGuard, ServerGuard)> {
    spawn_pair_tier(SyncTierMode::Auto, envs)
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
    let world_sid: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    let mut ace = Vec::with_capacity(20);
    ace.push(0);
    ace.push(0);
    ace.extend_from_slice(&20u16.to_ne_bytes());
    ace.extend_from_slice(&GENERIC_ALL.to_ne_bytes());
    ace.extend_from_slice(&world_sid);
    let mut dacl = Vec::with_capacity(28);
    dacl.push(2);
    dacl.push(0);
    dacl.extend_from_slice(&28u16.to_ne_bytes());
    dacl.extend_from_slice(&1u16.to_ne_bytes());
    dacl.extend_from_slice(&0u16.to_ne_bytes());
    dacl.extend_from_slice(&ace);
    let mut sd = Vec::with_capacity(20 + world_sid.len() * 2 + dacl.len());
    sd.extend_from_slice(&0x0004u32.to_ne_bytes());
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
    label: &'static str,
    decoy_pid: i32,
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
    fn connect(label: &'static str, srv: &ServerGuard) -> Self {
        let sock = connect_unix(&srv.server_dir.join(SERVER_SOCKET_NAME));
        Self::from_socket(label, srv.decoy_pid(), sock)
    }

    fn from_socket(label: &'static str, decoy_pid: i32, msg_fd: OwnedFd) -> Self {
        let mut payload = [0u8; 4];
        let fd_opt = recv_fd_msg(msg_fd.as_raw_fd(), &mut payload)
            .expect("recv handshake")
            .expect("blocking handshake")
            .expect("EOF handshake");
        assert_eq!(u32::from_ne_bytes(payload), SERVER_PROTOCOL_VERSION, "{label} version");
        Self {
            label,
            decoy_pid,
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

    fn init_first_thread(&mut self) -> RawReply {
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

        let req = make_req(
            RequestCode::InitFirstThread,
            &InitFirstThreadRequest {
                unix_pid: self.decoy_pid,
                unix_tid: self.decoy_pid,
                debug_level: 0,
                reply_fd: rfd,
                wait_fd: wfd,
                ..Default::default()
            },
            Vec::new(),
            64,
        );
        let reply = self.call(&req);
        assert_eq!(reply.error(), STATUS_SUCCESS, "{} init_first_thread", self.label);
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

    fn call(&self, req: &RawRequest) -> RawReply {
        write_raw_request(self.req_w.as_raw_fd(), req).expect("write_raw_request");
        let rfd = self.reply_r.as_ref().unwrap().as_raw_fd();
        read_raw_reply(rfd)
            .expect("read_raw_reply")
            .unwrap_or_else(|| panic!("{} EOF on reply pipe for {:?}", self.label, req.req_code()))
    }

    fn spawn_thread(&self) -> (u32, WineClient) {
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
        assert_eq!(reply.error(), STATUS_SUCCESS, "{} new_thread", self.label);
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
            label: self.label,
            decoy_pid: self.decoy_pid,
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
                unix_tid: self.decoy_pid,
                reply_fd: rfd,
                wait_fd: wfd,
                teb: 0x0010_0000 + (body.tid as u64) * 0x1000,
                entry: 0x0040_1000,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(init_reply.error(), STATUS_SUCCESS, "{} init_thread", self.label);
        let _: InitThreadReply = decode_reply(&init_reply);
        (body.handle, thr)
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
                machine: *self.supported_machines.first().unwrap_or(&0x8664),
                ..Default::default()
            },
            data,
            0,
        ));
        assert_eq!(reply.error(), STATUS_SUCCESS, "{} new_process", self.label);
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
        assert_eq!(nt_reply.error(), STATUS_SUCCESS, "{} child new_thread", self.label);
        let _: NewThreadReply = decode_reply(&nt_reply);
        let mut child = WineClient::from_socket(self.label, self.decoy_pid, child_sock);
        child.init_first_thread();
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
        data.extend_from_slice(&struct_to_bytes(op)[..op_size]);
        self.call(&make_req(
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
        ))
    }

    fn read_wakeup(&self, timeout_ms: i32) -> WakeUpReply {
        let wfd = self.wait_r.as_ref().unwrap().as_raw_fd();
        let mut pfd = libc::pollfd {
            fd: wfd,
            events: libc::POLLIN,
            revents: 0,
        };
        assert!(unsafe { libc::poll(&mut pfd, 1, timeout_ms) } > 0, "{} wakeup timeout", self.label);
        let mut buf = [0u8; core::mem::size_of::<WakeUpReply>()];
        assert!(read_exact_fd(wfd, &mut buf).unwrap());
        unsafe { core::ptr::read_unaligned(buf.as_ptr().cast::<WakeUpReply>()) }
    }

    fn create_event(&self, manual: bool, initial: bool, name: &str) -> (u32, u32) {
        let data = if name.is_empty() {
            Vec::new()
        } else {
            encode_obj_attr(0, OBJ_CASE_INSENSITIVE, name, &[])
        };
        let r = self.call(&make_req(
            RequestCode::CreateEvent,
            &CreateEventRequest {
                access: EVENT_ALL_ACCESS,
                manual_reset: i32::from(manual),
                initial_state: i32::from(initial),
                ..Default::default()
            },
            data,
            0,
        ));
        (r.error(), decode_reply::<CreateEventReply>(&r).handle)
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

fn parse_dir_entry_names(data: &[u8], count: u32) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    for _ in 0..count {
        if off + 8 > data.len() {
            break;
        }
        let name_len = u32::from_ne_bytes(data[off..off + 4].try_into().unwrap()) as usize;
        let type_len = u32::from_ne_bytes(data[off + 4..off + 8].try_into().unwrap()) as usize;
        off += 8;
        let name_u16 = bytes_to_utf16(&data[off..off + name_len]);
        let type_u16 = bytes_to_utf16(&data[off + name_len..off + name_len + type_len]);
        let name_s = String::from_utf16_lossy(&name_u16);
        let type_s = String::from_utf16_lossy(&type_u16);
        out.push((name_s, type_s));
        let entry_sz = (8 + name_len + type_len + 3) & !3;
        off = off - 8 + entry_sz;
    }
    out
}

#[test]
fn oracle_init_handles_objects_and_dups() {
    // Win64 default.
    if let Some((_rp, _cp, mut rs_srv, mut c_srv)) = spawn_pair(&[]) {
        let mut rs = WineClient::connect("rust", &rs_srv);
        let mut c = WineClient::connect("c-oracle", &c_srv);
        rs.init_first_thread();
        c.init_first_thread();
        assert_eq!(rs.supported_machines, c.supported_machines, "win64 supported_machines");

        // Handle encoding: first two handles must be 0x0004 and 0x0008.
        let (rs_st1, rs_ev1) = rs.create_event(true, false, r"\BaseNamedObjects\OracleEv1");
        let (c_st1, c_ev1) = c.create_event(true, false, r"\BaseNamedObjects\OracleEv1");
        assert_eq!(rs_st1, c_st1);
        assert_eq!(rs_ev1, c_ev1);
        assert_eq!(rs_ev1, 0x0004);

        let (rs_st2, rs_ev2) = rs.create_event(false, true, "");
        let (c_st2, c_ev2) = c.create_event(false, true, "");
        assert_eq!(rs_st2, c_st2);
        assert_eq!(rs_ev2, c_ev2);
        assert_eq!(rs_ev2, 0x0008);

        // dup_handle
        let dup_req = DupHandleRequest {
            src_process: PSEUDO_CURRENT_PROCESS,
            src_handle: rs_ev1,
            dst_process: PSEUDO_CURRENT_PROCESS,
            access: 0,
            attributes: 0,
            options: DUPLICATE_SAME_ACCESS,
            ..Default::default()
        };
        let rs_dup = rs.call(&make_req(RequestCode::DupHandle, &dup_req, Vec::new(), 0));
        let c_dup = c.call(&make_req(RequestCode::DupHandle, &dup_req, Vec::new(), 0));
        assert_eq!(rs_dup.error(), c_dup.error());
        let rs_hdup = decode_reply::<DupHandleReply>(&rs_dup).handle;
        let c_hdup = decode_reply::<DupHandleReply>(&c_dup).handle;
        assert_eq!(rs_hdup, c_hdup);

        // compare_objects: same object and different object.
        let cmp_same_r = rs.call(&make_req(
            RequestCode::CompareObjects,
            &CompareObjectsRequest { first: rs_ev1, second: rs_hdup, ..Default::default() },
            Vec::new(),
            0,
        ));
        let cmp_same_c = c.call(&make_req(
            RequestCode::CompareObjects,
            &CompareObjectsRequest { first: c_ev1, second: c_hdup, ..Default::default() },
            Vec::new(),
            0,
        ));
        assert_eq!(cmp_same_r.error(), cmp_same_c.error());
        assert_eq!(cmp_same_r.error(), STATUS_SUCCESS);

        let cmp_diff_r = rs.call(&make_req(
            RequestCode::CompareObjects,
            &CompareObjectsRequest { first: rs_ev1, second: rs_ev2, ..Default::default() },
            Vec::new(),
            0,
        ));
        let cmp_diff_c = c.call(&make_req(
            RequestCode::CompareObjects,
            &CompareObjectsRequest { first: c_ev1, second: c_ev2, ..Default::default() },
            Vec::new(),
            0,
        ));
        assert_eq!(cmp_diff_r.error(), cmp_diff_c.error());

        // get_object_info.
        let oi_r = rs.call(&make_req(
            RequestCode::GetObjectInfo,
            &GetObjectInfoRequest { handle: rs_ev1, ..Default::default() },
            Vec::new(),
            0,
        ));
        let oi_c = c.call(&make_req(
            RequestCode::GetObjectInfo,
            &GetObjectInfoRequest { handle: c_ev1, ..Default::default() },
            Vec::new(),
            0,
        ));
        assert_eq!(oi_r.error(), oi_c.error());
        let oib_r: GetObjectInfoReply = decode_reply(&oi_r);
        let oib_c: GetObjectInfoReply = decode_reply(&oi_c);
        assert_eq!(oib_r.access, oib_c.access);
        assert_eq!(oib_r.handle_count, oib_c.handle_count);
        assert_eq!(oib_r.ref_count, oib_c.ref_count);

        // get_object_name.
        let on_r = rs.call(&make_req(
            RequestCode::GetObjectName,
            &GetObjectNameRequest { handle: rs_ev1, ..Default::default() },
            Vec::new(),
            256,
        ));
        let on_c = c.call(&make_req(
            RequestCode::GetObjectName,
            &GetObjectNameRequest { handle: c_ev1, ..Default::default() },
            Vec::new(),
            256,
        ));
        assert_eq!(on_r.error(), on_c.error());
        assert_eq!(decode_reply::<GetObjectNameReply>(&on_r).total, decode_reply::<GetObjectNameReply>(&on_c).total);
        assert_eq!(on_r.data, on_c.data);

        // get_object_type name suffix matches.
        let ot_r = rs.call(&make_req(
            RequestCode::GetObjectType,
            &GetObjectTypeRequest { handle: rs_ev1, ..Default::default() },
            Vec::new(),
            256,
        ));
        let ot_c = c.call(&make_req(
            RequestCode::GetObjectType,
            &GetObjectTypeRequest { handle: c_ev1, ..Default::default() },
            Vec::new(),
            256,
        ));
        assert_eq!(ot_r.error(), ot_c.error());
        assert_eq!(ot_r.data.len(), ot_c.data.len());
        let tname_len_r = u32::from_ne_bytes(ot_r.data[0..4].try_into().unwrap()) as usize;
        let tname_len_c = u32::from_ne_bytes(ot_c.data[0..4].try_into().unwrap()) as usize;
        assert_eq!(tname_len_r, tname_len_c);
        assert_eq!(&ot_r.data[44..44 + tname_len_r], &ot_c.data[44..44 + tname_len_c]);

        // set_handle_info: inherit + protect from close.
        let si1_r = rs.call(&make_req(
            RequestCode::SetHandleInfo,
            &SetHandleInfoRequest {
                handle: rs_ev1,
                flags: (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE) as i32,
                mask: (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE) as i32,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        let si1_c = c.call(&make_req(
            RequestCode::SetHandleInfo,
            &SetHandleInfoRequest {
                handle: c_ev1,
                flags: (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE) as i32,
                mask: (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE) as i32,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(si1_r.error(), si1_c.error());
        assert_eq!(
            decode_reply::<SetHandleInfoReply>(&si1_r).old_flags,
            decode_reply::<SetHandleInfoReply>(&si1_c).old_flags
        );
        assert_eq!(rs.close_handle(rs_ev1), c.close_handle(c_ev1));
        assert_eq!(rs.close_handle(rs_ev1), STATUS_HANDLE_NOT_CLOSABLE);

        // Unprotect and close + double close.
        let si2_r = rs.call(&make_req(
            RequestCode::SetHandleInfo,
            &SetHandleInfoRequest {
                handle: rs_ev1,
                flags: 0,
                mask: HANDLE_FLAG_PROTECT_FROM_CLOSE as i32,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        let si2_c = c.call(&make_req(
            RequestCode::SetHandleInfo,
            &SetHandleInfoRequest {
                handle: c_ev1,
                flags: 0,
                mask: HANDLE_FLAG_PROTECT_FROM_CLOSE as i32,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(
            decode_reply::<SetHandleInfoReply>(&si2_r).old_flags,
            decode_reply::<SetHandleInfoReply>(&si2_c).old_flags
        );
        assert_eq!(rs.close_handle(rs_ev1), c.close_handle(c_ev1));
        assert_eq!(rs.close_handle(rs_ev1), c.close_handle(c_ev1));
        assert_eq!(rs.close_handle(rs_ev1), STATUS_INVALID_HANDLE);
        assert_eq!(rs.close_handle(rs_hdup), c.close_handle(c_hdup));
        assert_eq!(rs.close_handle(rs_ev2), c.close_handle(c_ev2));

        drop(rs);
        drop(c);
        rs_srv.wait_exit();
        c_srv.wait_exit();
    }

    // WINEARCH=win32 supported_machines.
    if let Some((_rp, _cp, mut rs_srv, mut c_srv)) = spawn_pair(&[("WINEARCH", "win32")]) {
        let mut rs = WineClient::connect("rust-w32", &rs_srv);
        let mut c = WineClient::connect("c-w32", &c_srv);
        rs.init_first_thread();
        c.init_first_thread();
        assert_eq!(rs.supported_machines, c.supported_machines, "win32 supported_machines");
        drop(rs);
        drop(c);
        rs_srv.wait_exit();
        c_srv.wait_exit();
    }
}

#[test]
fn oracle_namespace_traversal_and_object_types() {
    let Some((_rp, _cp, mut rs_srv, mut c_srv)) = spawn_pair(&[]) else {
        return;
    };
    let mut rs = WineClient::connect("rust", &rs_srv);
    let mut c = WineClient::connect("c-oracle", &c_srv);
    rs.init_first_thread();
    c.init_first_thread();

    for path in [r"\", r"\??", r"\BaseNamedObjects", r"\ObjectTypes"] {
        let req = make_req(
            RequestCode::OpenDirectory,
            &OpenDirectoryRequest {
                access: DIRECTORY_QUERY,
                attributes: OBJ_CASE_INSENSITIVE,
                rootdir: 0,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16(path)),
            0,
        );
        let rr = rs.call(&req);
        let cr = c.call(&req);
        assert_eq!(rr.error(), cr.error(), "OpenDirectory {path}");
        if rr.error() == STATUS_SUCCESS {
            let rh = decode_reply::<OpenDirectoryReply>(&rr).handle;
            let ch = decode_reply::<OpenDirectoryReply>(&cr).handle;
            let rname = rs.call(&make_req(
                RequestCode::GetObjectName,
                &GetObjectNameRequest { handle: rh, ..Default::default() },
                Vec::new(),
                256,
            ));
            let cname = c.call(&make_req(
                RequestCode::GetObjectName,
                &GetObjectNameRequest { handle: ch, ..Default::default() },
                Vec::new(),
                256,
            ));
            assert_eq!(rname.error(), cname.error(), "GetObjectName {path}");
            assert_eq!(rname.data, cname.data, "GetObjectName bytes {path}");

            let rents = rs.call(&make_req(
                RequestCode::GetDirectoryEntries,
                &GetDirectoryEntriesRequest { handle: rh, index: 0, max_count: 64, ..Default::default() },
                Vec::new(),
                4096,
            ));
            let cents = c.call(&make_req(
                RequestCode::GetDirectoryEntries,
                &GetDirectoryEntriesRequest { handle: ch, index: 0, max_count: 64, ..Default::default() },
                Vec::new(),
                4096,
            ));
            assert_eq!(rents.error(), cents.error(), "GetDirectoryEntries {path}");
            let mut rlist = parse_dir_entry_names(&rents.data, decode_reply::<GetDirectoryEntriesReply>(&rents).count);
            let mut clist = parse_dir_entry_names(&cents.data, decode_reply::<GetDirectoryEntriesReply>(&cents).count);
            rlist.sort();
            clist.sort();
            assert_eq!(rlist, clist, "GetDirectoryEntries mismatch for {path}");

            rs.close_handle(rh);
            c.close_handle(ch);
        }
    }

    // \DosDevices symlink -> \??.
    let sreq = make_req(
        RequestCode::OpenSymlink,
        &OpenSymlinkRequest {
            access: SYMBOLIC_LINK_QUERY,
            attributes: OBJ_CASE_INSENSITIVE | OBJ_OPENLINK,
            rootdir: 0,
            ..Default::default()
        },
        utf16_to_bytes(&ascii_to_utf16(r"\DosDevices")),
        0,
    );
    let sr_r = rs.call(&sreq);
    let sr_c = c.call(&sreq);
    assert_eq!(sr_r.error(), sr_c.error());
    let sh_r = decode_reply::<OpenSymlinkReply>(&sr_r).handle;
    let sh_c = decode_reply::<OpenSymlinkReply>(&sr_c).handle;
    let qr_r = rs.call(&make_req(
        RequestCode::QuerySymlink,
        &QuerySymlinkRequest { handle: sh_r, ..Default::default() },
        Vec::new(),
        256,
    ));
    let qr_c = c.call(&make_req(
        RequestCode::QuerySymlink,
        &QuerySymlinkRequest { handle: sh_c, ..Default::default() },
        Vec::new(),
        256,
    ));
    assert_eq!(qr_r.error(), qr_c.error());
    assert_eq!(decode_reply::<QuerySymlinkReply>(&qr_r).total, decode_reply::<QuerySymlinkReply>(&qr_c).total);
    assert_eq!(qr_r.data, qr_c.data);
    rs.close_handle(sh_r);
    c.close_handle(sh_c);

    // \REGISTRY root key.
    let kreq = make_req(
        RequestCode::OpenKey,
        &OpenKeyRequest {
            parent: 0,
            access: KEY_QUERY_VALUE,
            attributes: OBJ_CASE_INSENSITIVE,
            ..Default::default()
        },
        utf16_to_bytes(&ascii_to_utf16(r"\REGISTRY")),
        0,
    );
    let kr_r = rs.call(&kreq);
    let kr_c = c.call(&kreq);
    assert_eq!(kr_r.error(), kr_c.error(), r"OpenKey \REGISTRY");
    if kr_r.error() == STATUS_SUCCESS {
        let kh_r = decode_reply::<OpenKeyReply>(&kr_r).hkey;
        let kh_c = decode_reply::<OpenKeyReply>(&kr_c).hkey;
        let kn_r = rs.call(&make_req(
            RequestCode::GetObjectName,
            &GetObjectNameRequest { handle: kh_r, ..Default::default() },
            Vec::new(),
            256,
        ));
        let kn_c = c.call(&make_req(
            RequestCode::GetObjectName,
            &GetObjectNameRequest { handle: kh_c, ..Default::default() },
            Vec::new(),
            256,
        ));
        assert_eq!(kn_r.error(), kn_c.error());
        assert_eq!(kn_r.data, kn_c.data);
        rs.close_handle(kh_r);
        c.close_handle(kh_c);
    }

    drop(rs);
    drop(c);
    rs_srv.wait_exit();
    c_srv.wait_exit();
}

#[test]
fn oracle_tier3_sync_select_and_timer() {
    let envs = [("PROTON_NO_NTSYNC", "1"), ("WINEFSYNC", "0")];
    let Some((_rp, _cp, mut rs_srv, mut c_srv)) = spawn_pair(&envs) else {
        return;
    };
    let mut rs = WineClient::connect("rust-t3", &rs_srv);
    let mut c = WineClient::connect("c-t3", &c_srv);
    rs.init_first_thread();
    c.init_first_thread();
    assert_eq!(rs.inproc_device, c.inproc_device, "Tier 3 inproc_device");
    assert_eq!(rs.inproc_device, 0);

    // Event ops + query.
    let (_, rev1) = rs.create_event(true, false, "");
    let (_, cev1) = c.create_event(true, false, "");
    let (_, rev2) = rs.create_event(true, false, "");
    let (_, cev2) = c.create_event(true, false, "");

    // get_inproc_sync_fd & get_inproc_alert_fd error parity on Tier 3.
    let rs_sf = rs.call(&make_req(RequestCode::GetInprocSyncFd, &GetInprocSyncFdRequest { handle: rev1, ..Default::default() }, Vec::new(), 0));
    let c_sf = c.call(&make_req(RequestCode::GetInprocSyncFd, &GetInprocSyncFdRequest { handle: cev1, ..Default::default() }, Vec::new(), 0));
    assert_eq!(rs_sf.error(), c_sf.error(), "Tier 3 get_inproc_sync_fd status");
    let rs_af = rs.call(&make_req(RequestCode::GetInprocAlertFd, &GetInprocAlertFdRequest::default(), Vec::new(), 0));
    let c_af = c.call(&make_req(RequestCode::GetInprocAlertFd, &GetInprocAlertFdRequest::default(), Vec::new(), 0));
    assert_eq!(rs_af.error(), c_af.error(), "Tier 3 get_inproc_alert_fd status");

    for op in [EVENT_OP_SET, EVENT_OP_PULSE, EVENT_OP_RESET] {
        let rr = rs.call(&make_req(RequestCode::EventOp, &EventOpRequest { handle: rev1, op, ..Default::default() }, Vec::new(), 0));
        let cr = c.call(&make_req(RequestCode::EventOp, &EventOpRequest { handle: cev1, op, ..Default::default() }, Vec::new(), 0));
        assert_eq!(rr.error(), cr.error(), "event_op {op}");
        assert_eq!(decode_reply::<EventOpReply>(&rr).state, decode_reply::<EventOpReply>(&cr).state, "event_op prev_state {op}");
        let qr = rs.call(&make_req(RequestCode::QueryEvent, &QueryEventRequest { handle: rev1, ..Default::default() }, Vec::new(), 0));
        let qc = c.call(&make_req(RequestCode::QueryEvent, &QueryEventRequest { handle: cev1, ..Default::default() }, Vec::new(), 0));
        assert_eq!(decode_reply::<QueryEventReply>(&qr).state, decode_reply::<QueryEventReply>(&qc).state);
    }

    // Mutex create, query, release, unowned release error.
    let mreq = CreateMutexRequest { access: MUTANT_ALL_ACCESS, owned: 1, ..Default::default() };
    let rm_c = rs.call(&make_req(RequestCode::CreateMutex, &mreq, Vec::new(), 0));
    let cm_c = c.call(&make_req(RequestCode::CreateMutex, &mreq, Vec::new(), 0));
    assert_eq!(rm_c.error(), cm_c.error());
    let rmtx = decode_reply::<CreateMutexReply>(&rm_c).handle;
    let cmtx = decode_reply::<CreateMutexReply>(&cm_c).handle;
    assert_eq!(rmtx, cmtx);
    let qm_r = decode_reply::<QueryMutexReply>(&rs.call(&make_req(RequestCode::QueryMutex, &QueryMutexRequest { handle: rmtx, ..Default::default() }, Vec::new(), 0)));
    let qm_c = decode_reply::<QueryMutexReply>(&c.call(&make_req(RequestCode::QueryMutex, &QueryMutexRequest { handle: cmtx, ..Default::default() }, Vec::new(), 0)));
    assert_eq!((qm_r.count, qm_r.owned, qm_r.abandoned), (qm_c.count, qm_c.owned, qm_c.abandoned));
    let rel1_r = rs.call(&make_req(RequestCode::ReleaseMutex, &ReleaseMutexRequest { handle: rmtx, ..Default::default() }, Vec::new(), 0));
    let rel1_c = c.call(&make_req(RequestCode::ReleaseMutex, &ReleaseMutexRequest { handle: cmtx, ..Default::default() }, Vec::new(), 0));
    assert_eq!(rel1_r.error(), rel1_c.error());
    assert_eq!(decode_reply::<ReleaseMutexReply>(&rel1_r).prev_count, decode_reply::<ReleaseMutexReply>(&rel1_c).prev_count);
    let rel2_r = rs.call(&make_req(RequestCode::ReleaseMutex, &ReleaseMutexRequest { handle: rmtx, ..Default::default() }, Vec::new(), 0));
    let rel2_c = c.call(&make_req(RequestCode::ReleaseMutex, &ReleaseMutexRequest { handle: cmtx, ..Default::default() }, Vec::new(), 0));
    assert_eq!(rel2_r.error(), rel2_c.error(), "unowned ReleaseMutex status");

    // Semaphore create, query, release, limit exceeded error.
    let sreq = CreateSemaphoreRequest { access: SEMAPHORE_ALL_ACCESS, initial: 1, max: 2, ..Default::default() };
    let rsem = decode_reply::<CreateSemaphoreReply>(&rs.call(&make_req(RequestCode::CreateSemaphore, &sreq, Vec::new(), 0))).handle;
    let csem = decode_reply::<CreateSemaphoreReply>(&c.call(&make_req(RequestCode::CreateSemaphore, &sreq, Vec::new(), 0))).handle;
    let rsr = rs.call(&make_req(RequestCode::ReleaseSemaphore, &ReleaseSemaphoreRequest { handle: rsem, count: 1, ..Default::default() }, Vec::new(), 0));
    let csr = c.call(&make_req(RequestCode::ReleaseSemaphore, &ReleaseSemaphoreRequest { handle: csem, count: 1, ..Default::default() }, Vec::new(), 0));
    assert_eq!(rsr.error(), csr.error());
    assert_eq!(decode_reply::<ReleaseSemaphoreReply>(&rsr).prev_count, decode_reply::<ReleaseSemaphoreReply>(&csr).prev_count);
    let qsr = decode_reply::<QuerySemaphoreReply>(&rs.call(&make_req(RequestCode::QuerySemaphore, &QuerySemaphoreRequest { handle: rsem, ..Default::default() }, Vec::new(), 0)));
    let qsc = decode_reply::<QuerySemaphoreReply>(&c.call(&make_req(RequestCode::QuerySemaphore, &QuerySemaphoreRequest { handle: csem, ..Default::default() }, Vec::new(), 0)));
    assert_eq!((qsr.current, qsr.max), (qsc.current, qsc.max));
    let over_r = rs.call(&make_req(RequestCode::ReleaseSemaphore, &ReleaseSemaphoreRequest { handle: rsem, count: 1, ..Default::default() }, Vec::new(), 0));
    let over_c = c.call(&make_req(RequestCode::ReleaseSemaphore, &ReleaseSemaphoreRequest { handle: csem, count: 1, ..Default::default() }, Vec::new(), 0));
    assert_eq!(over_r.error(), over_c.error(), "Semaphore limit exceeded");

    // Select: timeout, WAIT_ANY, WAIT_ALL, SIGNAL_AND_WAIT, KeyedEvent.
    let (op_tmo_r, sz_tmo_r) = select_wait_op(SelectOpcode::Wait, &[rev1]);
    let (op_tmo_c, sz_tmo_c) = select_wait_op(SelectOpcode::Wait, &[cev1]);
    let abs_tmo = abstime_after_ms(20);
    assert_eq!(rs.select(0, 1, abs_tmo, 0, ApcResult::default(), &op_tmo_r, sz_tmo_r).error(), STATUS_PENDING);
    assert_eq!(c.select(0, 1, abs_tmo, 0, ApcResult::default(), &op_tmo_c, sz_tmo_c).error(), STATUS_PENDING);
    assert_eq!(rs.read_wakeup(2000).signaled as u32, c.read_wakeup(2000).signaled as u32);
    assert_eq!(rs.read_wakeup_unused_check(), ());

    let (_, rthr) = rs.spawn_thread();
    let (_, cthr) = c.spawn_thread();
    let (op_any_r, sz_any) = select_wait_op(SelectOpcode::Wait, &[rev1, rev2]);
    let (op_any_c, _) = select_wait_op(SelectOpcode::Wait, &[cev1, cev2]);
    assert_eq!(rthr.select(0, 2, i64::MAX, 0, ApcResult::default(), &op_any_r, sz_any).error(), STATUS_PENDING);
    assert_eq!(cthr.select(0, 2, i64::MAX, 0, ApcResult::default(), &op_any_c, sz_any).error(), STATUS_PENDING);
    rs.call(&make_req(RequestCode::EventOp, &EventOpRequest { handle: rev2, op: EVENT_OP_SET, ..Default::default() }, Vec::new(), 0));
    c.call(&make_req(RequestCode::EventOp, &EventOpRequest { handle: cev2, op: EVENT_OP_SET, ..Default::default() }, Vec::new(), 0));
    let wr_any = rthr.read_wakeup(2000).signaled as u32;
    let wc_any = cthr.read_wakeup(2000).signaled as u32;
    assert_eq!(wr_any, wc_any);
    assert_eq!(wr_any, STATUS_WAIT_1);

    // WAIT_ALL immediate when both signaled.
    rs.call(&make_req(RequestCode::EventOp, &EventOpRequest { handle: rev1, op: EVENT_OP_SET, ..Default::default() }, Vec::new(), 0));
    c.call(&make_req(RequestCode::EventOp, &EventOpRequest { handle: cev1, op: EVENT_OP_SET, ..Default::default() }, Vec::new(), 0));
    let (op_all_r, sz_all) = select_wait_op(SelectOpcode::WaitAll, &[rev1, rev2]);
    let (op_all_c, _) = select_wait_op(SelectOpcode::WaitAll, &[cev1, cev2]);
    assert_eq!(
        rs.select(0, 3, 0, 0, ApcResult::default(), &op_all_r, sz_all).error(),
        c.select(0, 3, 0, 0, ApcResult::default(), &op_all_c, sz_all).error()
    );

    // SIGNAL_AND_WAIT.
    rs.call(&make_req(RequestCode::EventOp, &EventOpRequest { handle: rev1, op: EVENT_OP_RESET, ..Default::default() }, Vec::new(), 0));
    c.call(&make_req(RequestCode::EventOp, &EventOpRequest { handle: cev1, op: EVENT_OP_RESET, ..Default::default() }, Vec::new(), 0));
    let sw_r = SelectOp { signal_and_wait: SelectOpSignalAndWait { op: SelectOpcode::SignalAndWait as i32, wait: rev2, signal: rev1 } };
    let sw_c = SelectOp { signal_and_wait: SelectOpSignalAndWait { op: SelectOpcode::SignalAndWait as i32, wait: cev2, signal: cev1 } };
    let rsw = rs.select(0, 4, 0, 0, ApcResult::default(), &sw_r, core::mem::size_of::<SelectOpSignalAndWait>()).error();
    let csw = c.select(0, 4, 0, 0, ApcResult::default(), &sw_c, core::mem::size_of::<SelectOpSignalAndWait>()).error();
    assert_eq!(rsw, csw);
    assert_eq!(rsw, STATUS_WAIT_0);

    // KeyedEvent Wait + Release.
    let rke = decode_reply::<CreateKeyedEventReply>(&rs.call(&make_req(RequestCode::CreateKeyedEvent, &CreateKeyedEventRequest { access: KEYEDEVENT_ALL_ACCESS, ..Default::default() }, Vec::new(), 0))).handle;
    let cke = decode_reply::<CreateKeyedEventReply>(&c.call(&make_req(RequestCode::CreateKeyedEvent, &CreateKeyedEventRequest { access: KEYEDEVENT_ALL_ACCESS, ..Default::default() }, Vec::new(), 0))).handle;
    let kw_r = SelectOp { keyed_event: SelectOpKeyedEvent { op: SelectOpcode::KeyedEventWait as i32, handle: rke, key: 0x42 } };
    let kw_c = SelectOp { keyed_event: SelectOpKeyedEvent { op: SelectOpcode::KeyedEventWait as i32, handle: cke, key: 0x42 } };
    let kr_r = SelectOp { keyed_event: SelectOpKeyedEvent { op: SelectOpcode::KeyedEventRelease as i32, handle: rke, key: 0x42 } };
    let kr_c = SelectOp { keyed_event: SelectOpKeyedEvent { op: SelectOpcode::KeyedEventRelease as i32, handle: cke, key: 0x42 } };
    assert_eq!(rthr.select(0, 5, i64::MAX, 0, ApcResult::default(), &kw_r, core::mem::size_of::<SelectOpKeyedEvent>()).error(), STATUS_PENDING);
    assert_eq!(cthr.select(0, 5, i64::MAX, 0, ApcResult::default(), &kw_c, core::mem::size_of::<SelectOpKeyedEvent>()).error(), STATUS_PENDING);
    assert_eq!(
        rs.select(0, 6, i64::MAX, 0, ApcResult::default(), &kr_r, core::mem::size_of::<SelectOpKeyedEvent>()).error(),
        c.select(0, 6, i64::MAX, 0, ApcResult::default(), &kr_c, core::mem::size_of::<SelectOpKeyedEvent>()).error()
    );
    assert_eq!(rthr.read_wakeup(2000).signaled as u32, cthr.read_wakeup(2000).signaled as u32);

    // Timer CRUD.
    let treq = CreateTimerRequest { access: TIMER_ALL_ACCESS, manual: 1, ..Default::default() };
    let rtmr = decode_reply::<CreateTimerReply>(&rs.call(&make_req(RequestCode::CreateTimer, &treq, Vec::new(), 0))).handle;
    let ctmr = decode_reply::<CreateTimerReply>(&c.call(&make_req(RequestCode::CreateTimer, &treq, Vec::new(), 0))).handle;
    let r_st = rs.call(&make_req(RequestCode::SetTimer, &SetTimerRequest { handle: rtmr, expire: -10_000_000, period: 0, callback: 0, arg: 0, ..Default::default() }, Vec::new(), 0));
    let c_st = c.call(&make_req(RequestCode::SetTimer, &SetTimerRequest { handle: ctmr, expire: -10_000_000, period: 0, callback: 0, arg: 0, ..Default::default() }, Vec::new(), 0));
    assert_eq!(r_st.error(), c_st.error());
    assert_eq!(decode_reply::<SetTimerReply>(&r_st).signaled, decode_reply::<SetTimerReply>(&c_st).signaled);
    let r_ti = rs.call(&make_req(RequestCode::GetTimerInfo, &GetTimerInfoRequest { handle: rtmr, ..Default::default() }, Vec::new(), 0));
    let c_ti = c.call(&make_req(RequestCode::GetTimerInfo, &GetTimerInfoRequest { handle: ctmr, ..Default::default() }, Vec::new(), 0));
    assert_eq!(r_ti.error(), c_ti.error());
    assert_eq!(decode_reply::<GetTimerInfoReply>(&r_ti).signaled, decode_reply::<GetTimerInfoReply>(&c_ti).signaled);
    let r_ct = rs.call(&make_req(RequestCode::CancelTimer, &CancelTimerRequest { handle: rtmr, ..Default::default() }, Vec::new(), 0));
    let c_ct = c.call(&make_req(RequestCode::CancelTimer, &CancelTimerRequest { handle: ctmr, ..Default::default() }, Vec::new(), 0));
    assert_eq!(r_ct.error(), c_ct.error());
    assert_eq!(decode_reply::<CancelTimerReply>(&r_ct).signaled, decode_reply::<CancelTimerReply>(&c_ct).signaled);

    drop(rthr);
    drop(cthr);
    drop(rs);
    drop(c);
    rs_srv.wait_exit();
    c_srv.wait_exit();
}

impl WineClient {
    fn read_wakeup_unused_check(&self) {}
}

#[test]
fn oracle_tier1_and_tier2_inproc_sync_and_hybrid_objects() {
    type TierCfg = (&'static str, Vec<(&'static str, &'static str)>, bool);
    let mut configs: Vec<TierCfg> = Vec::new();
    if Path::new("/dev/ntsync").exists() {
        configs.push(("tier1-ntsync", vec![], true));
    }
    configs.push(("tier2-fsync", vec![("PROTON_NO_NTSYNC", "1")], false));

    for (name, envs, is_ntsync) in configs {
        let Some((_rp, _cp, mut rs_srv, mut c_srv)) = spawn_pair(&envs) else {
            return;
        };
        let mut rs = WineClient::connect("rust", &rs_srv);
        let mut c = WineClient::connect("c-oracle", &c_srv);
        rs.init_first_thread();
        c.init_first_thread();
        if is_ntsync {
            assert_ne!(rs.inproc_device, 0, "{name} rs inproc_device");
            assert_ne!(c.inproc_device, 0, "{name} c inproc_device");
            assert_ne!(rs.inproc_device, FSYNC_USED_BY_SERVER);
            assert_ne!(c.inproc_device, FSYNC_USED_BY_SERVER);
        } else {
            assert_eq!(rs.inproc_device, c.inproc_device, "{name} fsync magic");
            assert_eq!(rs.inproc_device, FSYNC_USED_BY_SERVER);
        }

        // Event, Mutex, Semaphore, Timer, Job, Process(pseudo), Thread(pseudo).
        let (_, rev) = rs.create_event(true, false, "");
        let (_, cev) = c.create_event(true, false, "");
        let rmtx = decode_reply::<CreateMutexReply>(&rs.call(&make_req(RequestCode::CreateMutex, &CreateMutexRequest { access: MUTANT_ALL_ACCESS, owned: 0, ..Default::default() }, Vec::new(), 0))).handle;
        let cmtx = decode_reply::<CreateMutexReply>(&c.call(&make_req(RequestCode::CreateMutex, &CreateMutexRequest { access: MUTANT_ALL_ACCESS, owned: 0, ..Default::default() }, Vec::new(), 0))).handle;
        let rsem = decode_reply::<CreateSemaphoreReply>(&rs.call(&make_req(RequestCode::CreateSemaphore, &CreateSemaphoreRequest { access: SEMAPHORE_ALL_ACCESS, initial: 1, max: 2, ..Default::default() }, Vec::new(), 0))).handle;
        let csem = decode_reply::<CreateSemaphoreReply>(&c.call(&make_req(RequestCode::CreateSemaphore, &CreateSemaphoreRequest { access: SEMAPHORE_ALL_ACCESS, initial: 1, max: 2, ..Default::default() }, Vec::new(), 0))).handle;
        let rtmr = decode_reply::<CreateTimerReply>(&rs.call(&make_req(RequestCode::CreateTimer, &CreateTimerRequest { access: TIMER_ALL_ACCESS, manual: 1, ..Default::default() }, Vec::new(), 0))).handle;
        let ctmr = decode_reply::<CreateTimerReply>(&c.call(&make_req(RequestCode::CreateTimer, &CreateTimerRequest { access: TIMER_ALL_ACCESS, manual: 1, ..Default::default() }, Vec::new(), 0))).handle;
        let rjob = decode_reply::<CreateJobReply>(&rs.call(&make_req(RequestCode::CreateJob, &CreateJobRequest { access: JOB_OBJECT_ALL_ACCESS, ..Default::default() }, Vec::new(), 0))).handle;
        let cjob = decode_reply::<CreateJobReply>(&c.call(&make_req(RequestCode::CreateJob, &CreateJobRequest { access: JOB_OBJECT_ALL_ACCESS, ..Default::default() }, Vec::new(), 0))).handle;

        let (rproc_info, rchild) = rs.spawn_child_process();
        let (cproc_info, cchild) = c.spawn_child_process();

        for (label, rh, ch) in [
            ("event", rev, cev),
            ("mutex", rmtx, cmtx),
            ("semaphore", rsem, csem),
            ("timer", rtmr, ctmr),
            ("job", rjob, cjob),
            ("process", rproc_info.handle, cproc_info.handle),
        ] {
            let rr = rs.call(&make_req(RequestCode::GetInprocSyncFd, &GetInprocSyncFdRequest { handle: rh, ..Default::default() }, Vec::new(), 0));
            let cr = c.call(&make_req(RequestCode::GetInprocSyncFd, &GetInprocSyncFdRequest { handle: ch, ..Default::default() }, Vec::new(), 0));
            assert_eq!(rr.error(), cr.error(), "{name} get_inproc_sync_fd status for {label}");
            if rr.error() == STATUS_SUCCESS {
                let rb: GetInprocSyncFdReply = decode_reply(&rr);
                let cb: GetInprocSyncFdReply = decode_reply(&cr);
                assert_eq!(rb.r#type, cb.r#type, "{name} sync type for {label}");
                assert_eq!(rb.access, cb.access, "{name} access for {label}");
                if is_ntsync {
                    assert_eq!(rb.fsync_shm_idx, 0);
                    assert_eq!(cb.fsync_shm_idx, 0);
                    assert!(rs.recv_server_fd_timeout(2000).is_some(), "{name} rust missing fd for {label}");
                    assert!(c.recv_server_fd_timeout(2000).is_some(), "{name} c missing fd for {label}");
                } else {
                    assert_ne!(rb.fsync_shm_idx, 0, "{name} rust fsync_shm_idx for {label}");
                    assert_ne!(cb.fsync_shm_idx, 0, "{name} c fsync_shm_idx for {label}");
                }
            }
        }

        // get_inproc_alert_fd parity.
        let raf = rs.call(&make_req(RequestCode::GetInprocAlertFd, &GetInprocAlertFdRequest::default(), Vec::new(), 0));
        let caf = c.call(&make_req(RequestCode::GetInprocAlertFd, &GetInprocAlertFdRequest::default(), Vec::new(), 0));
        assert_eq!(raf.error(), caf.error(), "{name} alert fd status");
        let rab: GetInprocAlertFdReply = decode_reply(&raf);
        let cab: GetInprocAlertFdReply = decode_reply(&caf);
        if is_ntsync {
            assert_ne!(rab.handle, 0);
            assert_ne!(cab.handle, 0);
            assert!(rs.recv_server_fd_timeout(2000).is_some());
            assert!(c.recv_server_fd_timeout(2000).is_some());
        } else {
            assert_eq!(rab.handle, cab.handle);
            assert_ne!(rab.fsync_shm_idx, 0);
            assert_ne!(cab.fsync_shm_idx, 0);
        }

        drop(rchild);
        drop(cchild);
        drop(rs);
        drop(c);
        rs_srv.wait_exit();
        c_srv.wait_exit();
    }
}

#[test]
fn oracle_apc_job_atom_registry_and_token() {
    let Some((_rp, _cp, mut rs_srv, mut c_srv)) = spawn_pair(&[]) else {
        return;
    };
    let mut rs = WineClient::connect("rust", &rs_srv);
    let mut c = WineClient::connect("c-oracle", &c_srv);
    rs.init_first_thread();
    c.init_first_thread();

    // Dual-queue: self-process system APC returns self_=1, cross-process delivers and returns result.
    let sys_call = ApcCall {
        virtual_query: ApcCallVirtualQuery {
            r#type: ApcType::VirtualQuery as i32,
            __pad: 0,
            addr: 0x0040_0000,
        },
    };
    let self_r = rs.call(&make_req(RequestCode::QueueApc, &QueueApcRequest { handle: PSEUDO_CURRENT_PROCESS, ..Default::default() }, struct_to_bytes(&sys_call), 0));
    let self_c = c.call(&make_req(RequestCode::QueueApc, &QueueApcRequest { handle: PSEUDO_CURRENT_PROCESS, ..Default::default() }, struct_to_bytes(&sys_call), 0));
    assert_eq!(self_r.error(), self_c.error());
    assert_eq!(decode_reply::<QueueApcReply>(&self_r).self_, decode_reply::<QueueApcReply>(&self_c).self_);

    let (rchild_info, rchild) = rs.spawn_child_process();
    let (cchild_info, cchild) = c.spawn_child_process();
    let qa_r = rs.call(&make_req(RequestCode::QueueApc, &QueueApcRequest { handle: rchild_info.handle, ..Default::default() }, struct_to_bytes(&sys_call), 0));
    let qa_c = c.call(&make_req(RequestCode::QueueApc, &QueueApcRequest { handle: cchild_info.handle, ..Default::default() }, struct_to_bytes(&sys_call), 0));
    assert_eq!(qa_r.error(), qa_c.error());
    let qab_r: QueueApcReply = decode_reply(&qa_r);
    let qab_c: QueueApcReply = decode_reply(&qa_c);
    assert_eq!(qab_r.self_, qab_c.self_);

    let op_none = SelectOp { op: SelectOpcode::None as i32 };
    let rc_sel = rchild.select(SELECT_INTERRUPTIBLE as i32, 1, 0, 0, ApcResult::default(), &op_none, 4);
    let cc_sel = cchild.select(SELECT_INTERRUPTIBLE as i32, 1, 0, 0, ApcResult::default(), &op_none, 4);
    assert_eq!(rc_sel.error(), cc_sel.error());
    let r_apch = decode_reply::<SelectReply>(&rc_sel).apc_handle;
    let c_apch = decode_reply::<SelectReply>(&cc_sel).apc_handle;
    assert_ne!(r_apch, 0);
    assert_ne!(c_apch, 0);
    let apc_res = ApcResult {
        virtual_query: ApcResultVirtualQuery {
            r#type: ApcType::VirtualQuery as i32,
            status: STATUS_SUCCESS,
            base: 0x0040_0000,
            alloc_base: 0x0040_0000,
            size: 0x2000,
            state: 0x1000,
            prot: 0x20,
            alloc_prot: 0x40,
            alloc_type: 0,
        },
    };
    let _ = rchild.select(0, 2, 0, r_apch, apc_res, &op_none, 4);
    let _ = cchild.select(0, 2, 0, c_apch, apc_res, &op_none, 4);
    let gar_r = rs.call(&make_req(RequestCode::GetApcResult, &GetApcResultRequest { handle: qab_r.handle, ..Default::default() }, Vec::new(), 0));
    let gar_c = c.call(&make_req(RequestCode::GetApcResult, &GetApcResultRequest { handle: qab_c.handle, ..Default::default() }, Vec::new(), 0));
    assert_eq!(gar_r.error(), gar_c.error());
    assert_eq!(
        unsafe { decode_reply::<GetApcResultReply>(&gar_r).result.virtual_query },
        unsafe { decode_reply::<GetApcResultReply>(&gar_c).result.virtual_query }
    );

    // User APC check.
    let (rthr_h, rthr) = rs.spawn_thread();
    let (cthr_h, cthr) = c.spawn_thread();
    let uapc = ApcCall { user: UserApc { r#type: ApcType::User as i32, flags: 0, func: 0x1234, args: [1, 2, 3] } };
    assert_eq!(
        rs.call(&make_req(RequestCode::QueueApc, &QueueApcRequest { handle: rthr_h, ..Default::default() }, struct_to_bytes(&uapc), 0)).error(),
        c.call(&make_req(RequestCode::QueueApc, &QueueApcRequest { handle: cthr_h, ..Default::default() }, struct_to_bytes(&uapc), 0)).error()
    );
    let ru_sel = rthr.select(SELECT_ALERTABLE as i32, 3, 0, 0, ApcResult::default(), &op_none, 4);
    let cu_sel = cthr.select(SELECT_ALERTABLE as i32, 3, 0, 0, ApcResult::default(), &op_none, 4);
    assert_eq!(ru_sel.error(), cu_sel.error());
    assert_eq!(ru_sel.error(), STATUS_USER_APC);

    // set_job_completion_port error parity.
    let rjob = decode_reply::<CreateJobReply>(&rs.call(&make_req(RequestCode::CreateJob, &CreateJobRequest { access: JOB_OBJECT_ALL_ACCESS, ..Default::default() }, Vec::new(), 0))).handle;
    let cjob = decode_reply::<CreateJobReply>(&c.call(&make_req(RequestCode::CreateJob, &CreateJobRequest { access: JOB_OBJECT_ALL_ACCESS, ..Default::default() }, Vec::new(), 0))).handle;
    let (_, rev) = rs.create_event(true, false, "");
    let (_, cev) = c.create_event(true, false, "");
    for (lbl, rp, cp) in [("zero", 0, 0), ("bad", 0xDEAD, 0xDEAD), ("event", rev, cev)] {
        let rr = rs.call(&make_req(RequestCode::SetJobCompletionPort, &SetJobCompletionPortRequest { job: rjob, port: rp, key: 1, ..Default::default() }, Vec::new(), 0));
        let cr = c.call(&make_req(RequestCode::SetJobCompletionPort, &SetJobCompletionPortRequest { job: cjob, port: cp, key: 1, ..Default::default() }, Vec::new(), 0));
        assert_eq!(rr.error(), cr.error(), "set_job_completion_port({lbl})");
    }

    // Atoms.
    let aname = utf16_to_bytes(&ascii_to_utf16("OracleAtomTest"));
    let ra = rs.call(&make_req(RequestCode::AddAtom, &AddAtomRequest::default(), aname.clone(), 0));
    let ca = c.call(&make_req(RequestCode::AddAtom, &AddAtomRequest::default(), aname.clone(), 0));
    assert_eq!(ra.error(), ca.error());
    let ra_id = decode_reply::<AddAtomReply>(&ra).atom;
    let ca_id = decode_reply::<AddAtomReply>(&ca).atom;
    assert_eq!(ra_id, ca_id);
    assert_eq!(
        decode_reply::<FindAtomReply>(&rs.call(&make_req(RequestCode::FindAtom, &FindAtomRequest::default(), aname.clone(), 0))).atom,
        decode_reply::<FindAtomReply>(&c.call(&make_req(RequestCode::FindAtom, &FindAtomRequest::default(), aname.clone(), 0))).atom
    );
    let r_ai = rs.call(&make_req(RequestCode::GetAtomInformation, &GetAtomInformationRequest { atom: ra_id, ..Default::default() }, Vec::new(), 128));
    let c_ai = c.call(&make_req(RequestCode::GetAtomInformation, &GetAtomInformationRequest { atom: ca_id, ..Default::default() }, Vec::new(), 128));
    assert_eq!(r_ai.error(), c_ai.error());
    let rab: GetAtomInformationReply = decode_reply(&r_ai);
    let cab: GetAtomInformationReply = decode_reply(&c_ai);
    assert_eq!((rab.count, rab.pinned, rab.total), (cab.count, cab.pinned, cab.total));
    assert_eq!(r_ai.data, c_ai.data);
    assert_eq!(
        rs.call(&make_req(RequestCode::DeleteAtom, &DeleteAtomRequest { atom: ra_id, ..Default::default() }, Vec::new(), 0)).error(),
        c.call(&make_req(RequestCode::DeleteAtom, &DeleteAtomRequest { atom: ca_id, ..Default::default() }, Vec::new(), 0)).error()
    );
    assert_eq!(
        rs.call(&make_req(RequestCode::FindAtom, &FindAtomRequest::default(), aname.clone(), 0)).error(),
        c.call(&make_req(RequestCode::FindAtom, &FindAtomRequest::default(), aname.clone(), 0)).error()
    );
    let rua = decode_reply::<AddUserAtomReply>(&rs.call(&make_req(RequestCode::AddUserAtom, &AddUserAtomRequest::default(), aname.clone(), 0))).atom;
    let cua = decode_reply::<AddUserAtomReply>(&c.call(&make_req(RequestCode::AddUserAtom, &AddUserAtomRequest::default(), aname.clone(), 0))).atom;
    assert_eq!(rua, cua);
    let run = rs.call(&make_req(RequestCode::GetUserAtomName, &GetUserAtomNameRequest { atom: rua, ..Default::default() }, Vec::new(), 128));
    let cun = c.call(&make_req(RequestCode::GetUserAtomName, &GetUserAtomNameRequest { atom: cua, ..Default::default() }, Vec::new(), 128));
    assert_eq!(run.error(), cun.error());
    assert_eq!(decode_reply::<GetUserAtomNameReply>(&run).total, decode_reply::<GetUserAtomNameReply>(&cun).total);
    assert_eq!(run.data, cun.data);

    // Registry CRUD + notify.
    let ck_req = make_req(
        RequestCode::CreateKey,
        &CreateKeyRequest { access: KEY_ALL_ACCESS | DELETE, options: 0, ..Default::default() },
        encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\REGISTRY\Machine\Software\OracleTest", &[]),
        0,
    );
    let rck = rs.call(&ck_req);
    let cck = c.call(&ck_req);
    assert_eq!(rck.error(), cck.error());
    let rhk = decode_reply::<CreateKeyReply>(&rck).hkey;
    let chk = decode_reply::<CreateKeyReply>(&cck).hkey;

    let rn_r = rs.call(&make_req(RequestCode::SetRegistryNotification, &SetRegistryNotificationRequest { hkey: rhk, event: rev, subtree: 0, filter: REG_NOTIFY_CHANGE_LAST_SET, ..Default::default() }, Vec::new(), 0));
    let rn_c = c.call(&make_req(RequestCode::SetRegistryNotification, &SetRegistryNotificationRequest { hkey: chk, event: cev, subtree: 0, filter: REG_NOTIFY_CHANGE_LAST_SET, ..Default::default() }, Vec::new(), 0));
    assert_eq!(rn_r.error(), rn_c.error());
    assert_eq!(rn_r.error(), STATUS_PENDING);

    let vname = utf16_to_bytes(&ascii_to_utf16("DwordVal"));
    let mut sv_data = vname.clone();
    sv_data.extend_from_slice(&0x1122_3344u32.to_le_bytes());
    assert_eq!(
        rs.call(&make_req(RequestCode::SetKeyValue, &SetKeyValueRequest { hkey: rhk, r#type: REG_DWORD as i32, namelen: vname.len() as u32, ..Default::default() }, sv_data.clone(), 0)).error(),
        c.call(&make_req(RequestCode::SetKeyValue, &SetKeyValueRequest { hkey: chk, r#type: REG_DWORD as i32, namelen: vname.len() as u32, ..Default::default() }, sv_data, 0)).error()
    );
    let rs_ntsync = rs.inproc_device != 0 && rs.inproc_device != FSYNC_USED_BY_SERVER;
    let c_ntsync = c.inproc_device != 0 && c.inproc_device != FSYNC_USED_BY_SERVER;
    if rs_ntsync && c_ntsync {
        // QueryEvent is invalid on inproc syncs (Wine C asserts in server/event.c:448);
        // verify the real /dev/ntsync event fd received via SCM_RIGHTS is signaled on both servers.
        let rs_sf = rs.call(&make_req(RequestCode::GetInprocSyncFd, &GetInprocSyncFdRequest { handle: rev, ..Default::default() }, Vec::new(), 0));
        let c_sf = c.call(&make_req(RequestCode::GetInprocSyncFd, &GetInprocSyncFdRequest { handle: cev, ..Default::default() }, Vec::new(), 0));
        assert_eq!(rs_sf.error(), STATUS_SUCCESS);
        assert_eq!(c_sf.error(), STATUS_SUCCESS);
        let (_, rs_ev_fd) = rs.recv_server_fd_timeout(2000).expect("rust notify ntsync fd");
        let (_, c_ev_fd) = c.recv_server_fd_timeout(2000).expect("c notify ntsync fd");
        let mut rs_ev_args = NtsyncEventArgs::default();
        let mut c_ev_args = NtsyncEventArgs::default();
        assert_eq!(unsafe { libc::ioctl(rs_ev_fd.as_raw_fd(), NTSYNC_IOC_EVENT_READ, &mut rs_ev_args) }, 0);
        assert_eq!(unsafe { libc::ioctl(c_ev_fd.as_raw_fd(), NTSYNC_IOC_EVENT_READ, &mut c_ev_args) }, 0);
        assert_eq!(rs_ev_args.signaled, c_ev_args.signaled);
        assert_eq!(rs_ev_args.signaled, 1);
    } else if rs.inproc_device == 0 && c.inproc_device == 0 {
        let rs_qe = rs.call(&make_req(RequestCode::QueryEvent, &QueryEventRequest { handle: rev, ..Default::default() }, Vec::new(), 0));
        let c_qe = c.call(&make_req(RequestCode::QueryEvent, &QueryEventRequest { handle: cev, ..Default::default() }, Vec::new(), 0));
        assert_eq!(rs_qe.error(), STATUS_SUCCESS);
        assert_eq!(c_qe.error(), STATUS_SUCCESS);
        let rs_state = decode_reply::<QueryEventReply>(&rs_qe).state;
        let c_state = decode_reply::<QueryEventReply>(&c_qe).state;
        assert_eq!(rs_state, c_state);
        assert_eq!(rs_state, 1);
    }

    let rgv = rs.call(&make_req(RequestCode::GetKeyValue, &GetKeyValueRequest { hkey: rhk, ..Default::default() }, vname.clone(), 64));
    let cgv = c.call(&make_req(RequestCode::GetKeyValue, &GetKeyValueRequest { hkey: chk, ..Default::default() }, vname.clone(), 64));
    assert_eq!(rgv.error(), cgv.error());
    let rgvb: GetKeyValueReply = decode_reply(&rgv);
    let cgvb: GetKeyValueReply = decode_reply(&cgv);
    assert_eq!((rgvb.r#type, rgvb.total), (cgvb.r#type, cgvb.total));
    assert_eq!(rgv.data, cgv.data);

    let revk = rs.call(&make_req(RequestCode::EnumKeyValue, &EnumKeyValueRequest { hkey: rhk, index: 0, info_class: KEY_VALUE_PARTIAL_INFO, ..Default::default() }, Vec::new(), 128));
    let cevk = c.call(&make_req(RequestCode::EnumKeyValue, &EnumKeyValueRequest { hkey: chk, index: 0, info_class: KEY_VALUE_PARTIAL_INFO, ..Default::default() }, Vec::new(), 128));
    assert_eq!(revk.error(), cevk.error());
    assert_eq!(decode_reply::<EnumKeyValueReply>(&revk).r#type, decode_reply::<EnumKeyValueReply>(&cevk).r#type);
    assert_eq!(decode_reply::<EnumKeyValueReply>(&revk).total, decode_reply::<EnumKeyValueReply>(&cevk).total);

    let rek = rs.call(&make_req(RequestCode::EnumKey, &EnumKeyRequest { hkey: rhk, index: -1, info_class: KEY_BASIC_INFO, ..Default::default() }, Vec::new(), 128));
    let cek = c.call(&make_req(RequestCode::EnumKey, &EnumKeyRequest { hkey: chk, index: -1, info_class: KEY_BASIC_INFO, ..Default::default() }, Vec::new(), 128));
    assert_eq!(rek.error(), cek.error());
    assert_eq!(decode_reply::<EnumKeyReply>(&rek).values, decode_reply::<EnumKeyReply>(&cek).values);

    assert_eq!(
        rs.call(&make_req(RequestCode::DeleteKeyValue, &DeleteKeyValueRequest { hkey: rhk, ..Default::default() }, vname, 0)).error(),
        c.call(&make_req(RequestCode::DeleteKeyValue, &DeleteKeyValueRequest { hkey: chk, ..Default::default() }, utf16_to_bytes(&ascii_to_utf16("DwordVal")), 0)).error()
    );
    assert_eq!(
        rs.call(&make_req(RequestCode::RenameKey, &RenameKeyRequest { hkey: rhk, ..Default::default() }, utf16_to_bytes(&ascii_to_utf16("OracleRenamed")), 0)).error(),
        c.call(&make_req(RequestCode::RenameKey, &RenameKeyRequest { hkey: chk, ..Default::default() }, utf16_to_bytes(&ascii_to_utf16("OracleRenamed")), 0)).error()
    );
    assert_eq!(
        rs.call(&make_req(RequestCode::DeleteKey, &DeleteKeyRequest { hkey: rhk, ..Default::default() }, Vec::new(), 0)).error(),
        c.call(&make_req(RequestCode::DeleteKey, &DeleteKeyRequest { hkey: chk, ..Default::default() }, Vec::new(), 0)).error()
    );

    // Token SID / Groups / LUID / Duplicate / AccessCheck.
    let ot_req = OpenTokenRequest { handle: PSEUDO_CURRENT_PROCESS, access: TOKEN_QUERY | TOKEN_DUPLICATE, ..Default::default() };
    let rtok = decode_reply::<OpenTokenReply>(&rs.call(&make_req(RequestCode::OpenToken, &ot_req, Vec::new(), 0))).token;
    let ctok = decode_reply::<OpenTokenReply>(&c.call(&make_req(RequestCode::OpenToken, &ot_req, Vec::new(), 0))).token;

    for which_sid in [TOKEN_USER, TOKEN_OWNER, TOKEN_PRIMARY_GROUP] {
        let rr = rs.call(&make_req(RequestCode::GetTokenSid, &GetTokenSidRequest { handle: rtok, which_sid, ..Default::default() }, Vec::new(), 128));
        let cr = c.call(&make_req(RequestCode::GetTokenSid, &GetTokenSidRequest { handle: ctok, which_sid, ..Default::default() }, Vec::new(), 128));
        assert_eq!(rr.error(), cr.error(), "GetTokenSid {which_sid}");
        assert_eq!(decode_reply::<GetTokenSidReply>(&rr).sid_len, decode_reply::<GetTokenSidReply>(&cr).sid_len, "GetTokenSid len {which_sid}");
        assert_eq!(rr.data, cr.data, "GetTokenSid bytes {which_sid}");
    }

    let rgr = rs.call(&make_req(RequestCode::GetTokenGroups, &GetTokenGroupsRequest { handle: rtok, attr_mask: 0, ..Default::default() }, Vec::new(), 2048));
    let cgr = c.call(&make_req(RequestCode::GetTokenGroups, &GetTokenGroupsRequest { handle: ctok, attr_mask: 0, ..Default::default() }, Vec::new(), 2048));
    assert_eq!(rgr.error(), cgr.error());
    let rgb: GetTokenGroupsReply = decode_reply(&rgr);
    let cgb: GetTokenGroupsReply = decode_reply(&cgr);
    assert_eq!((rgb.attr_len, rgb.sid_len), (cgb.attr_len, cgb.sid_len));
    assert_eq!(rgr.data, cgr.data);

    let rl1 = decode_reply::<AllocateLocallyUniqueIdReply>(&rs.call(&make_req(RequestCode::AllocateLocallyUniqueId, &AllocateLocallyUniqueIdRequest::default(), Vec::new(), 0))).luid;
    let cl1 = decode_reply::<AllocateLocallyUniqueIdReply>(&c.call(&make_req(RequestCode::AllocateLocallyUniqueId, &AllocateLocallyUniqueIdRequest::default(), Vec::new(), 0))).luid;
    assert!(rl1.low_part != 0 || rl1.high_part != 0);
    assert!(cl1.low_part != 0 || cl1.high_part != 0);

    let rimp = decode_reply::<DuplicateTokenReply>(&rs.call(&make_req(RequestCode::DuplicateToken, &DuplicateTokenRequest { handle: rtok, access: TOKEN_QUERY, primary: 0, impersonation_level: 2, ..Default::default() }, Vec::new(), 0))).new_handle;
    let cimp = decode_reply::<DuplicateTokenReply>(&c.call(&make_req(RequestCode::DuplicateToken, &DuplicateTokenRequest { handle: ctok, access: TOKEN_QUERY, primary: 0, impersonation_level: 2, ..Default::default() }, Vec::new(), 0))).new_handle;
    let sd = build_allow_all_sd();
    let gm = GenericMap { read: 1, write: 2, exec: 4, all: 7 };
    let rac = rs.call(&make_req(RequestCode::AccessCheck, &AccessCheckRequest { handle: rimp, desired_access: 1, mapping: gm, ..Default::default() }, sd.clone(), 64));
    let cac = c.call(&make_req(RequestCode::AccessCheck, &AccessCheckRequest { handle: cimp, desired_access: 1, mapping: gm, ..Default::default() }, sd, 64));
    assert_eq!(rac.error(), cac.error());
    let racb: AccessCheckReply = decode_reply(&rac);
    let cacb: AccessCheckReply = decode_reply(&cac);
    assert_eq!((racb.access_granted, racb.access_status), (cacb.access_granted, cacb.access_status));

    drop(rthr);
    drop(cthr);
    drop(rchild);
    drop(cchild);
    drop(rs);
    drop(c);
    rs_srv.wait_exit();
    c_srv.wait_exit();
}

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
const PAGE_READWRITE: u32 = 0x0004;
const FILE_PIPE_BYTE_STREAM_TYPE: u32 = 0x0000_0000;

fn oracle_read_u32_ne(buf: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap())
}

fn oracle_make_async(handle: u32, event: u32) -> AsyncData {
    AsyncData {
        handle,
        event,
        apc: 0,
        apc_context: 0,
        iosb: 0,
        user: 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn oracle_create_file(
    client: &WineClient,
    nt_name: &str,
    unix_path: &[u8],
    access: u32,
    sharing: u32,
    create_disp: i32,
    options: u32,
    attrs: u32,
) -> RawReply {
    client.call(&make_req(
        RequestCode::CreateFile,
        &CreateFileRequest {
            access,
            sharing,
            create: create_disp,
            options,
            attrs: 0x80,
            ..Default::default()
        },
        encode_obj_attr(0, attrs, nt_name, unix_path),
        0,
    ))
}

fn oracle_open_file_object(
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

fn oracle_afd_create_tcp() -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&WS_AF_INET.to_ne_bytes());
    b[4..8].copy_from_slice(&WS_SOCK_STREAM.to_ne_bytes());
    b[8..12].copy_from_slice(&WS_IPPROTO_TCP.to_ne_bytes());
    b
}

fn oracle_sockaddr_in(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..2].copy_from_slice(&(WS_AF_INET as i16).to_ne_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&ip);
    b
}

fn parse_object_type_names(data: &[u8], count: u32) -> Vec<String> {
    let mut out = Vec::with_capacity(count as usize);
    let mut off = 0usize;
    for _ in 0..count {
        if off + 44 > data.len() {
            break;
        }
        let name_len = oracle_read_u32_ne(data, off) as usize;
        if off + 44 + name_len > data.len() {
            break;
        }
        let name_u16 = bytes_to_utf16(&data[off + 44..off + 44 + name_len]);
        out.push(String::from_utf16_lossy(&name_u16));
        off += (44 + name_len + 3) & !3;
    }
    out
}

fn parse_single_object_type_name(data: &[u8]) -> String {
    let name_len = oracle_read_u32_ne(data, 0) as usize;
    String::from_utf16_lossy(&bytes_to_utf16(&data[44..44 + name_len]))
}

#[test]
fn oracle_wave3b_files_mappings_pipes_sockets_iocp() {
    let mut tiers = Vec::new();
    if Path::new("/dev/ntsync").exists() {
        tiers.push(SyncTierMode::Auto);
    }
    tiers.push(SyncTierMode::Fsync);
    tiers.push(SyncTierMode::ServerOnly);

    for tier in tiers {
        let Some((rs_prefix, c_prefix, mut rs_srv, mut c_srv)) = spawn_pair_tier(tier, &[]) else {
            return;
        };
        let tname = tier.name();
        let mut rs = WineClient::connect("rust", &rs_srv);
        let mut c = WineClient::connect("c-oracle", &c_srv);
        rs.init_first_thread();
        c.init_first_thread();
        match tier {
            SyncTierMode::Auto => {
                assert_ne!(rs.inproc_device, 0, "{tname} rs ntsync");
                assert_ne!(c.inproc_device, 0, "{tname} c ntsync");
                assert_ne!(rs.inproc_device, FSYNC_USED_BY_SERVER);
                assert_ne!(c.inproc_device, FSYNC_USED_BY_SERVER);
            }
            SyncTierMode::Fsync => {
                assert_eq!(rs.inproc_device, FSYNC_USED_BY_SERVER, "{tname} rs fsync");
                assert_eq!(c.inproc_device, FSYNC_USED_BY_SERVER, "{tname} c fsync");
            }
            SyncTierMode::ServerOnly => {
                assert_eq!(rs.inproc_device, 0, "{tname} rs server-only");
                assert_eq!(c.inproc_device, 0, "{tname} c server-only");
            }
        }

        // 1. Files + get_handle_fd + get_handle_unix_name + lock/unlock + set_fd_disp_info.
        let rs_file = rs_prefix.path().join("oracle_w3b.bin");
        let c_file = c_prefix.path().join("oracle_w3b.bin");
        let rf_r = oracle_create_file(
            &rs,
            "",
            rs_file.as_os_str().as_bytes(),
            FILE_ALL_ACCESS | DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
            0,
        );
        let cf_r = oracle_create_file(
            &c,
            "",
            c_file.as_os_str().as_bytes(),
            FILE_ALL_ACCESS | DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
            0,
        );
        assert_eq!(rf_r.error(), cf_r.error(), "{tname} create_file");
        let rfh1 = decode_reply::<CreateFileReply>(&rf_r).handle;
        let cfh1 = decode_reply::<CreateFileReply>(&cf_r).handle;

        let rfd_r = rs.call(&make_req(RequestCode::GetHandleFd, &GetHandleFdRequest { handle: rfh1, ..Default::default() }, Vec::new(), 0));
        let cfd_r = c.call(&make_req(RequestCode::GetHandleFd, &GetHandleFdRequest { handle: cfh1, ..Default::default() }, Vec::new(), 0));
        assert_eq!(rfd_r.error(), cfd_r.error(), "{tname} get_handle_fd");
        let rfd_rep: GetHandleFdReply = decode_reply(&rfd_r);
        let cfd_rep: GetHandleFdReply = decode_reply(&cfd_r);
        assert_eq!(
            (rfd_rep.r#type, rfd_rep.cacheable, rfd_rep.access, rfd_rep.options),
            (cfd_rep.r#type, cfd_rep.cacheable, cfd_rep.access, cfd_rep.options),
            "{tname} get_handle_fd header"
        );
        let (rtok, rs_fd) = rs.recv_server_fd_timeout(2000).expect("rs get_handle_fd scm_rights");
        let (ctok, c_fd) = c.recv_server_fd_timeout(2000).expect("c get_handle_fd scm_rights");
        assert_eq!(rtok, rfh1);
        assert_eq!(ctok, cfh1);
        unsafe {
            assert_eq!(libc::write(rs_fd.as_raw_fd(), b"0123456789abcdef".as_ptr() as *const _, 16), 16);
            assert_eq!(libc::write(c_fd.as_raw_fd(), b"0123456789abcdef".as_ptr() as *const _, 16), 16);
        }
        drop(rs_fd);
        drop(c_fd);

        let ru_r = rs.call(&make_req(RequestCode::GetHandleUnixName, &GetHandleUnixNameRequest { handle: rfh1, ..Default::default() }, Vec::new(), 512));
        let cu_r = c.call(&make_req(RequestCode::GetHandleUnixName, &GetHandleUnixNameRequest { handle: cfh1, ..Default::default() }, Vec::new(), 512));
        assert_eq!(ru_r.error(), cu_r.error(), "{tname} get_handle_unix_name");
        assert_eq!(
            &ru_r.data[..decode_reply::<GetHandleUnixNameReply>(&ru_r).name_len as usize],
            rs_file.as_os_str().as_bytes()
        );
        assert_eq!(
            &cu_r.data[..decode_reply::<GetHandleUnixNameReply>(&cu_r).name_len as usize],
            c_file.as_os_str().as_bytes()
        );

        let rfh2 = decode_reply::<CreateFileReply>(&oracle_create_file(
            &rs, "", rs_file.as_os_str().as_bytes(),
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, 0,
        )).handle;
        let cfh2 = decode_reply::<CreateFileReply>(&oracle_create_file(
            &c, "", c_file.as_os_str().as_bytes(),
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, 0,
        )).handle;

        let rl1 = rs.call(&make_req(RequestCode::LockFile, &LockFileRequest { handle: rfh1, offset: 0, count: 8, shared: 0, wait: 0, ..Default::default() }, Vec::new(), 0));
        let cl1 = c.call(&make_req(RequestCode::LockFile, &LockFileRequest { handle: cfh1, offset: 0, count: 8, shared: 0, wait: 0, ..Default::default() }, Vec::new(), 0));
        assert_eq!(rl1.error(), cl1.error(), "{tname} lock_file ok");
        assert_eq!(decode_reply::<LockFileReply>(&rl1).handle, decode_reply::<LockFileReply>(&cl1).handle);
        let rl2 = rs.call(&make_req(RequestCode::LockFile, &LockFileRequest { handle: rfh2, offset: 4, count: 8, shared: 0, wait: 0, ..Default::default() }, Vec::new(), 0));
        let cl2 = c.call(&make_req(RequestCode::LockFile, &LockFileRequest { handle: cfh2, offset: 4, count: 8, shared: 0, wait: 0, ..Default::default() }, Vec::new(), 0));
        assert_eq!(rl2.error(), cl2.error(), "{tname} lock_file conflict");
        assert_eq!(rl2.error(), STATUS_FILE_LOCK_CONFLICT);
        assert_eq!(
            rs.call(&make_req(RequestCode::UnlockFile, &UnlockFileRequest { handle: rfh1, offset: 0, count: 8, ..Default::default() }, Vec::new(), 0)).error(),
            c.call(&make_req(RequestCode::UnlockFile, &UnlockFileRequest { handle: cfh1, offset: 0, count: 8, ..Default::default() }, Vec::new(), 0)).error()
        );

        // 2. Mapping + __wine_user_shared_data.
        let rmap = rs.call(&make_req(
            RequestCode::CreateMapping,
            &CreateMappingRequest { access: SECTION_ALL_ACCESS, size: 4096, file_access: FILE_READ_DATA | FILE_WRITE_DATA, flags: SEC_COMMIT | PAGE_READWRITE, file_handle: rfh1, ..Default::default() },
            encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\OracleW3bMap", &[]),
            0,
        ));
        let cmap = c.call(&make_req(
            RequestCode::CreateMapping,
            &CreateMappingRequest { access: SECTION_ALL_ACCESS, size: 4096, file_access: FILE_READ_DATA | FILE_WRITE_DATA, flags: SEC_COMMIT | PAGE_READWRITE, file_handle: cfh1, ..Default::default() },
            encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\OracleW3bMap", &[]),
            0,
        ));
        assert_eq!(rmap.error(), cmap.error(), "{tname} create_mapping");
        let rmh = decode_reply::<CreateMappingReply>(&rmap).handle;
        let cmh = decode_reply::<CreateMappingReply>(&cmap).handle;
        let rgmi = rs.call(&make_req(RequestCode::GetMappingInfo, &GetMappingInfoRequest { handle: rmh, access: SECTION_MAP_READ, ..Default::default() }, Vec::new(), 256));
        let cgmi = c.call(&make_req(RequestCode::GetMappingInfo, &GetMappingInfoRequest { handle: cmh, access: SECTION_MAP_READ, ..Default::default() }, Vec::new(), 256));
        assert_eq!(rgmi.error(), cgmi.error(), "{tname} get_mapping_info");
        assert_eq!(decode_reply::<GetMappingInfoReply>(&rgmi).size, decode_reply::<GetMappingInfoReply>(&cgmi).size);

        let base = 0x0000_0001_3000_0000u64;
        assert_eq!(
            rs.call(&make_req(RequestCode::MapView, &MapViewRequest { mapping: rmh, access: SECTION_MAP_READ, base, size: 4096, start: 0, ..Default::default() }, Vec::new(), 0)).error(),
            c.call(&make_req(RequestCode::MapView, &MapViewRequest { mapping: cmh, access: SECTION_MAP_READ, base, size: 4096, start: 0, ..Default::default() }, Vec::new(), 0)).error(),
            "{tname} map_view"
        );
        assert_eq!(
            rs.call(&make_req(RequestCode::IsSameMapping, &IsSameMappingRequest { base1: base, base2: base, ..Default::default() }, Vec::new(), 0)).error(),
            c.call(&make_req(RequestCode::IsSameMapping, &IsSameMappingRequest { base1: base, base2: base, ..Default::default() }, Vec::new(), 0)).error(),
            "{tname} is_same_mapping"
        );
        assert_eq!(
            rs.call(&make_req(RequestCode::UnmapView, &UnmapViewRequest { base, ..Default::default() }, Vec::new(), 0)).error(),
            c.call(&make_req(RequestCode::UnmapView, &UnmapViewRequest { base, ..Default::default() }, Vec::new(), 0)).error(),
            "{tname} unmap_view"
        );

        let r_usd = rs.call(&make_req(RequestCode::OpenMapping, &OpenMappingRequest { access: SECTION_MAP_READ, attributes: OBJ_CASE_INSENSITIVE, ..Default::default() }, utf16_to_bytes(&ascii_to_utf16(r"\KernelObjects\__wine_user_shared_data")), 0));
        let c_usd = c.call(&make_req(RequestCode::OpenMapping, &OpenMappingRequest { access: SECTION_MAP_READ, attributes: OBJ_CASE_INSENSITIVE, ..Default::default() }, utf16_to_bytes(&ascii_to_utf16(r"\KernelObjects\__wine_user_shared_data")), 0));
        assert_eq!(r_usd.error(), c_usd.error(), "{tname} open __wine_user_shared_data");
        rs.close_handle(decode_reply::<OpenMappingReply>(&r_usd).handle);
        c.close_handle(decode_reply::<OpenMappingReply>(&c_usd).handle);
        rs.close_handle(rmh);
        c.close_handle(cmh);

        // Delete-on-close parity.
        assert_eq!(
            rs.call(&make_req(RequestCode::SetFdDispInfo, &SetFdDispInfoRequest { handle: rfh1, flags: 1, ..Default::default() }, Vec::new(), 0)).error(),
            c.call(&make_req(RequestCode::SetFdDispInfo, &SetFdDispInfoRequest { handle: cfh1, flags: 1, ..Default::default() }, Vec::new(), 0)).error(),
            "{tname} set_fd_disp_info"
        );
        rs.close_handle(rfh2);
        c.close_handle(cfh2);
        rs.close_handle(rfh1);
        c.close_handle(cfh1);
        assert_eq!(rs_file.exists(), c_file.exists(), "{tname} delete-on-close existence");

        // 3. NamedPipe create/listen/connect/rw/query_directory_file.
        let ppath = r"\Device\NamedPipe\OracleW3bPipe";
        let np_req = CreateNamedPipeRequest {
            access: GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
            sharing: FILE_SHARE_READ | FILE_SHARE_WRITE,
            disposition: FILE_OPEN_IF as u32,
            maxinstances: 2,
            outsize: 4096,
            insize: 4096,
            timeout: -50_000_000,
            flags: FILE_PIPE_BYTE_STREAM_TYPE | FILE_PIPE_BYTE_STREAM_MODE | FILE_PIPE_QUEUE_OPERATION,
            ..Default::default()
        };
        let rnp = rs.call(&make_req(RequestCode::CreateNamedPipe, &np_req, encode_obj_attr(0, OBJ_CASE_INSENSITIVE, ppath, &[]), 0));
        let cnp = c.call(&make_req(RequestCode::CreateNamedPipe, &np_req, encode_obj_attr(0, OBJ_CASE_INSENSITIVE, ppath, &[]), 0));
        assert_eq!(rnp.error(), cnp.error(), "{tname} create_named_pipe");
        let rps = decode_reply::<CreateNamedPipeReply>(&rnp).handle;
        let cps = decode_reply::<CreateNamedPipeReply>(&cnp).handle;
        assert_eq!(
            rs.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: FSCTL_PIPE_LISTEN, r#async: oracle_make_async(rps, 0), ..Default::default() }, Vec::new(), 0)).error(),
            c.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: FSCTL_PIPE_LISTEN, r#async: oracle_make_async(cps, 0), ..Default::default() }, Vec::new(), 0)).error(),
            "{tname} FSCTL_PIPE_LISTEN"
        );
        let rpc_r = oracle_open_file_object(&rs, ppath, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OBJ_CASE_INSENSITIVE);
        let cpc_r = oracle_open_file_object(&c, ppath, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OBJ_CASE_INSENSITIVE);
        assert_eq!(rpc_r.error(), cpc_r.error(), "{tname} open named pipe client");
        let rpc = decode_reply::<OpenFileObjectReply>(&rpc_r).handle;
        let cpc = decode_reply::<OpenFileObjectReply>(&cpc_r).handle;
        assert_eq!(
            rs.call(&make_req(RequestCode::SetNamedPipeInfo, &SetNamedPipeInfoRequest { handle: rpc, flags: FILE_PIPE_BYTE_STREAM_MODE | FILE_PIPE_QUEUE_OPERATION, ..Default::default() }, Vec::new(), 0)).error(),
            c.call(&make_req(RequestCode::SetNamedPipeInfo, &SetNamedPipeInfoRequest { handle: cpc, flags: FILE_PIPE_BYTE_STREAM_MODE | FILE_PIPE_QUEUE_OPERATION, ..Default::default() }, Vec::new(), 0)).error(),
            "{tname} set_named_pipe_info"
        );
        assert_eq!(
            rs.call(&make_req(RequestCode::Write, &WriteRequest { r#async: oracle_make_async(rpc, 0), ..Default::default() }, b"oracle!".to_vec(), 0)).error(),
            c.call(&make_req(RequestCode::Write, &WriteRequest { r#async: oracle_make_async(cpc, 0), ..Default::default() }, b"oracle!".to_vec(), 0)).error(),
            "{tname} pipe write"
        );
        let rrd = rs.call(&make_req(RequestCode::Read, &ReadRequest { r#async: oracle_make_async(rps, 0), ..Default::default() }, Vec::new(), 32));
        let crd = c.call(&make_req(RequestCode::Read, &ReadRequest { r#async: oracle_make_async(cps, 0), ..Default::default() }, Vec::new(), 32));
        assert_eq!(rrd.error(), crd.error(), "{tname} pipe read");
        assert_eq!(rrd.data, crd.data, "{tname} pipe read data");

        let rpd = decode_reply::<OpenFileObjectReply>(&oracle_open_file_object(&rs, r"\Device\NamedPipe\", FILE_READ_DATA | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_DIRECTORY_FILE, OBJ_CASE_INSENSITIVE)).handle;
        let cpd = decode_reply::<OpenFileObjectReply>(&oracle_open_file_object(&c, r"\Device\NamedPipe\", FILE_READ_DATA | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_DIRECTORY_FILE, OBJ_CASE_INSENSITIVE)).handle;
        let rqdf = rs.call(&make_req(RequestCode::QueryDirectoryFile, &QueryDirectoryFileRequest { handle: rpd, restart_scan: 1, ..Default::default() }, utf16_to_bytes(&ascii_to_utf16("*OracleW3b*")), 4096));
        let cqdf = c.call(&make_req(RequestCode::QueryDirectoryFile, &QueryDirectoryFileRequest { handle: cpd, restart_scan: 1, ..Default::default() }, utf16_to_bytes(&ascii_to_utf16("*OracleW3b*")), 4096));
        assert_eq!(rqdf.error(), cqdf.error(), "{tname} query_directory_file");
        assert_eq!(decode_reply::<QueryDirectoryFileReply>(&rqdf).total_len, decode_reply::<QueryDirectoryFileReply>(&cqdf).total_len);
        rs.close_handle(rpd);
        c.close_handle(cpd);
        rs.close_handle(rpc);
        c.close_handle(cpc);
        rs.close_handle(rps);
        c.close_handle(cps);

        // 4. AFD socket loopback parity.
        let rls = decode_reply::<OpenFileObjectReply>(&oracle_open_file_object(&rs, r"\Device\Afd\Endpoint", GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OBJ_CASE_INSENSITIVE)).handle;
        let cls = decode_reply::<OpenFileObjectReply>(&oracle_open_file_object(&c, r"\Device\Afd\Endpoint", GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OBJ_CASE_INSENSITIVE)).handle;
        let rcs = decode_reply::<OpenFileObjectReply>(&oracle_open_file_object(&rs, r"\Device\Afd\Endpoint", GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OBJ_CASE_INSENSITIVE)).handle;
        let ccs = decode_reply::<OpenFileObjectReply>(&oracle_open_file_object(&c, r"\Device\Afd\Endpoint", GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OBJ_CASE_INSENSITIVE)).handle;
        let tcp_params = oracle_afd_create_tcp().to_vec();
        for (lbl, rh, ch) in [("listen", rls, cls), ("client", rcs, ccs)] {
            assert_eq!(
                rs.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: IOCTL_AFD_WINE_CREATE, r#async: oracle_make_async(rh, 0), ..Default::default() }, tcp_params.clone(), 0)).error(),
                c.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: IOCTL_AFD_WINE_CREATE, r#async: oracle_make_async(ch, 0), ..Default::default() }, tcp_params.clone(), 0)).error(),
                "{tname} AFD CREATE {lbl}"
            );
        }
        let mut bind_in = Vec::with_capacity(36);
        bind_in.extend_from_slice(&0i32.to_ne_bytes());
        bind_in.extend_from_slice(&oracle_sockaddr_in([127, 0, 0, 1], 0));
        bind_in.extend_from_slice(&[0u8; 16]);
        let rbind = rs.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: IOCTL_AFD_BIND, r#async: oracle_make_async(rls, 0), ..Default::default() }, bind_in.clone(), 16));
        let cbind = c.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: IOCTL_AFD_BIND, r#async: oracle_make_async(cls, 0), ..Default::default() }, bind_in, 16));
        assert_eq!(rbind.error(), cbind.error(), "{tname} AFD BIND");
        let rgsn = rs.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: IOCTL_AFD_GETSOCKNAME, r#async: oracle_make_async(rls, 0), ..Default::default() }, Vec::new(), 16));
        let cgsn = c.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: IOCTL_AFD_GETSOCKNAME, r#async: oracle_make_async(cls, 0), ..Default::default() }, Vec::new(), 16));
        assert_eq!(rgsn.error(), cgsn.error(), "{tname} AFD GETSOCKNAME");
        let rport = u16::from_be_bytes([rgsn.data[2], rgsn.data[3]]);
        let cport = u16::from_be_bytes([cgsn.data[2], cgsn.data[3]]);
        let mut lparams = [0u8; 12];
        lparams[4..8].copy_from_slice(&4i32.to_ne_bytes());
        assert_eq!(
            rs.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: IOCTL_AFD_LISTEN, r#async: oracle_make_async(rls, 0), ..Default::default() }, lparams.to_vec(), 0)).error(),
            c.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: IOCTL_AFD_LISTEN, r#async: oracle_make_async(cls, 0), ..Default::default() }, lparams.to_vec(), 0)).error(),
            "{tname} AFD LISTEN"
        );
        let mk_conn = |port: u16| {
            let mut v = Vec::with_capacity(24);
            v.extend_from_slice(&16i32.to_ne_bytes());
            v.extend_from_slice(&1i32.to_ne_bytes());
            v.extend_from_slice(&oracle_sockaddr_in([127, 0, 0, 1], port));
            v
        };
        let rconn = rs.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: IOCTL_AFD_WINE_CONNECT, r#async: oracle_make_async(rcs, 0), ..Default::default() }, mk_conn(rport), 0));
        let cconn = c.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: IOCTL_AFD_WINE_CONNECT, r#async: oracle_make_async(ccs, 0), ..Default::default() }, mk_conn(cport), 0));
        assert!(rconn.error() == STATUS_SUCCESS || rconn.error() == STATUS_PENDING);
        assert!(cconn.error() == STATUS_SUCCESS || cconn.error() == STATUS_PENDING);
        let mut racc_h = 0u32;
        let mut cacc_h = 0u32;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && (racc_h == 0 || cacc_h == 0) {
            if racc_h == 0 {
                let r = rs.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: IOCTL_AFD_WINE_ACCEPT, r#async: oracle_make_async(rls, 0), ..Default::default() }, Vec::new(), 4));
                if r.error() == STATUS_SUCCESS && r.data.len() == 4 {
                    racc_h = oracle_read_u32_ne(&r.data, 0);
                }
            }
            if cacc_h == 0 {
                let r = c.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: IOCTL_AFD_WINE_ACCEPT, r#async: oracle_make_async(cls, 0), ..Default::default() }, Vec::new(), 4));
                if r.error() == STATUS_SUCCESS && r.data.len() == 4 {
                    cacc_h = oracle_read_u32_ne(&r.data, 0);
                }
            }
            if racc_h == 0 || cacc_h == 0 {
                thread::sleep(Duration::from_millis(5));
            }
        }
        assert_ne!(racc_h, 0, "{tname} rs AFD ACCEPT");
        assert_ne!(cacc_h, 0, "{tname} c AFD ACCEPT");

        let rsnd = rs.call(&make_req(RequestCode::SendSocket, &SendSocketRequest { flags: 0, r#async: oracle_make_async(rcs, 0), ..Default::default() }, Vec::new(), 0));
        let csnd = c.call(&make_req(RequestCode::SendSocket, &SendSocketRequest { flags: 0, r#async: oracle_make_async(ccs, 0), ..Default::default() }, Vec::new(), 0));
        assert_eq!(rsnd.error(), csnd.error(), "{tname} send_socket status");
        assert_eq!(
            decode_reply::<SendSocketReply>(&rsnd).wait != 0,
            decode_reply::<SendSocketReply>(&csnd).wait != 0,
            "{tname} send_socket wait handle presence"
        );

        let rpoll_in = {
            let mut v = Vec::with_capacity(32);
            v.extend_from_slice(&0i64.to_ne_bytes());
            v.extend_from_slice(&1u32.to_ne_bytes());
            v.extend_from_slice(&0u32.to_ne_bytes());
            v.extend_from_slice(&(racc_h as u64).to_ne_bytes());
            v.extend_from_slice(&AFD_POLL_READ.to_ne_bytes());
            v.extend_from_slice(&0u32.to_ne_bytes());
            v
        };
        let cpoll_in = {
            let mut v = rpoll_in.clone();
            v[16..24].copy_from_slice(&(cacc_h as u64).to_ne_bytes());
            v
        };
        let rpoll_r = rs.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: IOCTL_AFD_POLL, r#async: oracle_make_async(racc_h, 0), ..Default::default() }, rpoll_in.clone(), rpoll_in.len() as u32));
        let cpoll_r = c.call(&make_req(RequestCode::Ioctl, &IoctlRequest { code: IOCTL_AFD_POLL, r#async: oracle_make_async(cacc_h, 0), ..Default::default() }, cpoll_in.clone(), cpoll_in.len() as u32));
        assert_eq!(rpoll_r.error(), cpoll_r.error(), "{tname} IOCTL_AFD_POLL status");
        let r_tcp = rs.call(&make_req(RequestCode::GetTcpConnections, &GetTcpConnectionsRequest { state_filter: 0, ..Default::default() }, Vec::new(), 65536));
        let c_tcp = c.call(&make_req(RequestCode::GetTcpConnections, &GetTcpConnectionsRequest { state_filter: 0, ..Default::default() }, Vec::new(), 65536));
        assert_eq!(r_tcp.error(), c_tcp.error(), "{tname} get_tcp_connections");
        assert!(decode_reply::<GetTcpConnectionsReply>(&r_tcp).count >= 1);
        assert!(decode_reply::<GetTcpConnectionsReply>(&c_tcp).count >= 1);

        rs.close_handle(racc_h);
        c.close_handle(cacc_h);
        rs.close_handle(rcs);
        c.close_handle(ccs);
        rs.close_handle(rls);
        c.close_handle(cls);

        // 5. IOCP CRUD + job binding parity.
        let riocp = decode_reply::<CreateCompletionReply>(&rs.call(&make_req(RequestCode::CreateCompletion, &CreateCompletionRequest { access: IO_COMPLETION_ALL_ACCESS, concurrent: 1, ..Default::default() }, Vec::new(), 0))).handle;
        let ciocp = decode_reply::<CreateCompletionReply>(&c.call(&make_req(RequestCode::CreateCompletion, &CreateCompletionRequest { access: IO_COMPLETION_ALL_ACCESS, concurrent: 1, ..Default::default() }, Vec::new(), 0))).handle;
        assert_eq!(
            decode_reply::<QueryCompletionReply>(&rs.call(&make_req(RequestCode::QueryCompletion, &QueryCompletionRequest { handle: riocp, ..Default::default() }, Vec::new(), 0))).depth,
            decode_reply::<QueryCompletionReply>(&c.call(&make_req(RequestCode::QueryCompletion, &QueryCompletionRequest { handle: ciocp, ..Default::default() }, Vec::new(), 0))).depth
        );
        assert_eq!(
            rs.call(&make_req(RequestCode::AddCompletion, &AddCompletionRequest { handle: riocp, ckey: 0x11, cvalue: 0x22, information: 33, status: STATUS_SUCCESS, ..Default::default() }, Vec::new(), 0)).error(),
            c.call(&make_req(RequestCode::AddCompletion, &AddCompletionRequest { handle: ciocp, ckey: 0x11, cvalue: 0x22, information: 33, status: STATUS_SUCCESS, ..Default::default() }, Vec::new(), 0)).error()
        );
        let rrm = rs.call(&make_req(RequestCode::RemoveCompletion, &RemoveCompletionRequest { handle: riocp, ..Default::default() }, Vec::new(), 0));
        let crm = c.call(&make_req(RequestCode::RemoveCompletion, &RemoveCompletionRequest { handle: ciocp, ..Default::default() }, Vec::new(), 0));
        assert_eq!(rrm.error(), crm.error(), "{tname} remove_completion");
        let rrmb: RemoveCompletionReply = decode_reply(&rrm);
        let crmb: RemoveCompletionReply = decode_reply(&crm);
        assert_eq!((rrmb.ckey, rrmb.cvalue, rrmb.information, rrmb.status), (crmb.ckey, crmb.cvalue, crmb.information, crmb.status));
        let rgtc = rs.call(&make_req(RequestCode::GetThreadCompletion, &GetThreadCompletionRequest::default(), Vec::new(), 0));
        let cgtc = c.call(&make_req(RequestCode::GetThreadCompletion, &GetThreadCompletionRequest::default(), Vec::new(), 0));
        assert_eq!(rgtc.error(), cgtc.error(), "{tname} get_thread_completion");
        assert_eq!(decode_reply::<GetThreadCompletionReply>(&rgtc).ckey, decode_reply::<GetThreadCompletionReply>(&cgtc).ckey);

        let rjob = decode_reply::<CreateJobReply>(&rs.call(&make_req(RequestCode::CreateJob, &CreateJobRequest { access: JOB_OBJECT_ALL_ACCESS, ..Default::default() }, Vec::new(), 0))).handle;
        let cjob = decode_reply::<CreateJobReply>(&c.call(&make_req(RequestCode::CreateJob, &CreateJobRequest { access: JOB_OBJECT_ALL_ACCESS, ..Default::default() }, Vec::new(), 0))).handle;
        assert_eq!(
            rs.call(&make_req(RequestCode::SetJobCompletionPort, &SetJobCompletionPortRequest { job: rjob, port: riocp, key: 0x55, ..Default::default() }, Vec::new(), 0)).error(),
            c.call(&make_req(RequestCode::SetJobCompletionPort, &SetJobCompletionPortRequest { job: cjob, port: ciocp, key: 0x55, ..Default::default() }, Vec::new(), 0)).error(),
            "{tname} set_job_completion_port valid"
        );
        rs.close_handle(rjob);
        c.close_handle(cjob);
        rs.close_handle(riocp);
        c.close_handle(ciocp);

        drop(rs);
        drop(c);
        rs_srv.wait_exit();
        c_srv.wait_exit();
    }
}

#[test]
fn oracle_wave3b_device_d3dkmt_change_and_object_types() {
    let Some((rs_prefix, c_prefix, mut rs_srv, mut c_srv)) = spawn_pair_tier(SyncTierMode::Auto, &[]) else {
        return;
    };
    let mut rs = WineClient::connect("rust", &rs_srv);
    let mut c = WineClient::connect("c-oracle", &c_srv);
    rs.init_first_thread();
    c.init_first_thread();

    // 1. Exact 22-entry get_object_types parity vs C wineserver.
    let rot = rs.call(&make_req(RequestCode::GetObjectTypes, &GetObjectTypesRequest::default(), Vec::new(), 4096));
    let cot = c.call(&make_req(RequestCode::GetObjectTypes, &GetObjectTypesRequest::default(), Vec::new(), 4096));
    assert_eq!(rot.error(), cot.error(), "get_object_types status");
    let rot_rep: GetObjectTypesReply = decode_reply(&rot);
    let cot_rep: GetObjectTypesReply = decode_reply(&cot);
    assert_eq!(rot_rep.count, cot_rep.count, "get_object_types count");
    assert_eq!(rot_rep.count, 22, "expected exact 22 object types");
    let r_types = parse_object_type_names(&rot.data, rot_rep.count as u32);
    let c_types = parse_object_type_names(&cot.data, cot_rep.count as u32);
    assert_eq!(r_types, c_types, "get_object_types names/order mismatch vs C wineserver");

    // 2. Device manager + create_device + open + get_next_device_request + set_irp_result.
    let rdm = decode_reply::<CreateDeviceManagerReply>(&rs.call(&make_req(RequestCode::CreateDeviceManager, &CreateDeviceManagerRequest { access: GENERIC_ALL, ..Default::default() }, Vec::new(), 0))).handle;
    let cdm = decode_reply::<CreateDeviceManagerReply>(&c.call(&make_req(RequestCode::CreateDeviceManager, &CreateDeviceManagerRequest { access: GENERIC_ALL, ..Default::default() }, Vec::new(), 0))).handle;
    let dev_name = r"\Device\OracleW3bDev";
    let rcd = rs.call(&make_req(RequestCode::CreateDevice, &CreateDeviceRequest { manager: rdm, user_ptr: 0x1111, ..Default::default() }, utf16_to_bytes(&ascii_to_utf16(dev_name)), 0));
    let ccd = c.call(&make_req(RequestCode::CreateDevice, &CreateDeviceRequest { manager: cdm, user_ptr: 0x1111, ..Default::default() }, utf16_to_bytes(&ascii_to_utf16(dev_name)), 0));
    assert_eq!(rcd.error(), ccd.error(), "create_device");
    let _: CreateDeviceReply = decode_reply(&rcd);
    let rdf_r = oracle_open_file_object(&rs, dev_name, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OBJ_CASE_INSENSITIVE);
    let cdf_r = oracle_open_file_object(&c, dev_name, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OBJ_CASE_INSENSITIVE);
    assert_eq!(rdf_r.error(), cdf_r.error(), "open device");
    let rdf = decode_reply::<OpenFileObjectReply>(&rdf_r).handle;
    let cdf = decode_reply::<OpenFileObjectReply>(&cdf_r).handle;
    let rgn = rs.call(&make_req(RequestCode::GetNextDeviceRequest, &GetNextDeviceRequestRequest { manager: rdm, prev: 0, status: STATUS_SUCCESS, ..Default::default() }, Vec::new(), 512));
    let cgn = c.call(&make_req(RequestCode::GetNextDeviceRequest, &GetNextDeviceRequestRequest { manager: cdm, prev: 0, status: STATUS_SUCCESS, ..Default::default() }, Vec::new(), 512));
    assert_eq!(rgn.error(), cgn.error(), "get_next_device_request");
    let rgnb: GetNextDeviceRequestReply = decode_reply(&rgn);
    let cgnb: GetNextDeviceRequestReply = decode_reply(&cgn);
    assert_eq!(unsafe { rgnb.params.r#type }, unsafe { cgnb.params.r#type }, "IRP type");
    assert_eq!(
        rs.call(&make_req(RequestCode::SetIrpResult, &SetIrpResultRequest { handle: rgnb.next, status: STATUS_SUCCESS, ..Default::default() }, Vec::new(), 0)).error(),
        c.call(&make_req(RequestCode::SetIrpResult, &SetIrpResultRequest { handle: cgnb.next, status: STATUS_SUCCESS, ..Default::default() }, Vec::new(), 0)).error(),
        "set_irp_result"
    );
    rs.close_handle(rdf);
    c.close_handle(cdf);
    rs.close_handle(rdm);
    c.close_handle(cdm);

    // 3. D3DKMT object create/query/open/share/mutex + DxgkSharedResource / DxgkSharedSyncObject names.
    let mk_d3d = |cl: &WineClient, ty: u32, val: u32, meta: &[u8]| {
        let r = cl.call(&make_req(RequestCode::D3dkmtObjectCreate, &D3dkmtObjectCreateRequest { r#type: ty, fd: -1, value: val, ..Default::default() }, meta.to_vec(), 0));
        (r.error(), decode_reply::<D3dkmtObjectCreateReply>(&r))
    };
    let (r_st, r_res) = mk_d3d(&rs, D3DKMT_RESOURCE, 0, b"res!");
    let (c_st, c_res) = mk_d3d(&c, D3DKMT_RESOURCE, 0, b"res!");
    assert_eq!(r_st, c_st, "d3dkmt create resource");
    let (_, r_sync) = mk_d3d(&rs, D3DKMT_SYNC, 5, b"sync");
    let (_, c_sync) = mk_d3d(&c, D3DKMT_SYNC, 5, b"sync");
    let (_, r_mtx) = mk_d3d(&rs, D3DKMT_MUTEX, 0, b"mtx!");
    let (_, c_mtx) = mk_d3d(&c, D3DKMT_MUTEX, 0, b"mtx!");

    let r_dq = rs.call(&make_req(RequestCode::D3dkmtObjectQuery, &D3dkmtObjectQueryRequest { global: r_res.global, r#type: D3DKMT_RESOURCE, ..Default::default() }, Vec::new(), 0));
    let c_dq = c.call(&make_req(RequestCode::D3dkmtObjectQuery, &D3dkmtObjectQueryRequest { global: c_res.global, r#type: D3DKMT_RESOURCE, ..Default::default() }, Vec::new(), 0));
    assert_eq!(r_dq.error(), c_dq.error(), "d3dkmt_object_query");
    let r_dqb: D3dkmtObjectQueryReply = decode_reply(&r_dq);
    let c_dqb: D3dkmtObjectQueryReply = decode_reply(&c_dq);
    assert_eq!(r_dqb.runtime_size, c_dqb.runtime_size, "d3dkmt_object_query runtime_size");

    let r_do = rs.call(&make_req(RequestCode::D3dkmtObjectOpen, &D3dkmtObjectOpenRequest { global: r_res.global, r#type: D3DKMT_RESOURCE, ..Default::default() }, Vec::new(), 64));
    let c_do = c.call(&make_req(RequestCode::D3dkmtObjectOpen, &D3dkmtObjectOpenRequest { global: c_res.global, r#type: D3DKMT_RESOURCE, ..Default::default() }, Vec::new(), 64));
    assert_eq!(r_do.error(), c_do.error(), "d3dkmt_object_open");
    assert_eq!(decode_reply::<D3dkmtObjectOpenReply>(&r_do).runtime_size, decode_reply::<D3dkmtObjectOpenReply>(&c_do).runtime_size);
    assert_eq!(r_do.data, c_do.data);

    let r_sr = rs.call(&make_req(
        RequestCode::D3dkmtShareObjects,
        &D3dkmtShareObjectsRequest { resource: r_res.global, mutex: r_mtx.global, sync: r_sync.global, access: 0x001F_0001, ..Default::default() },
        encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\OracleSharedRes", &[]),
        0,
    ));
    let c_sr = c.call(&make_req(
        RequestCode::D3dkmtShareObjects,
        &D3dkmtShareObjectsRequest { resource: c_res.global, mutex: c_mtx.global, sync: c_sync.global, access: 0x001F_0001, ..Default::default() },
        encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\OracleSharedRes", &[]),
        0,
    ));
    assert_eq!(r_sr.error(), c_sr.error(), "d3dkmt_share_objects resource");
    let r_srh = decode_reply::<D3dkmtShareObjectsReply>(&r_sr).handle;
    let c_srh = decode_reply::<D3dkmtShareObjectsReply>(&c_sr).handle;
    let r_srt = rs.call(&make_req(RequestCode::GetObjectType, &GetObjectTypeRequest { handle: r_srh, ..Default::default() }, Vec::new(), 256));
    let c_srt = c.call(&make_req(RequestCode::GetObjectType, &GetObjectTypeRequest { handle: c_srh, ..Default::default() }, Vec::new(), 256));
    assert_eq!(parse_single_object_type_name(&r_srt.data), parse_single_object_type_name(&c_srt.data));
    assert_eq!(parse_single_object_type_name(&r_srt.data), "DxgkSharedResource");

    let r_ss = rs.call(&make_req(
        RequestCode::D3dkmtShareObjects,
        &D3dkmtShareObjectsRequest { resource: 0, mutex: 0, sync: r_sync.global, access: 0x001F_0003, ..Default::default() },
        encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\OracleSharedSync", &[]),
        0,
    ));
    let c_ss = c.call(&make_req(
        RequestCode::D3dkmtShareObjects,
        &D3dkmtShareObjectsRequest { resource: 0, mutex: 0, sync: c_sync.global, access: 0x001F_0003, ..Default::default() },
        encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\OracleSharedSync", &[]),
        0,
    ));
    assert_eq!(r_ss.error(), c_ss.error(), "d3dkmt_share_objects sync");
    let r_ssh = decode_reply::<D3dkmtShareObjectsReply>(&r_ss).handle;
    let c_ssh = decode_reply::<D3dkmtShareObjectsReply>(&c_ss).handle;
    let r_sst = rs.call(&make_req(RequestCode::GetObjectType, &GetObjectTypeRequest { handle: r_ssh, ..Default::default() }, Vec::new(), 256));
    let c_sst = c.call(&make_req(RequestCode::GetObjectType, &GetObjectTypeRequest { handle: c_ssh, ..Default::default() }, Vec::new(), 256));
    assert_eq!(parse_single_object_type_name(&r_sst.data), parse_single_object_type_name(&c_sst.data));
    assert_eq!(parse_single_object_type_name(&r_sst.data), "DxgkSharedSyncObject");

    let r_ma = rs.call(&make_req(RequestCode::D3dkmtMutexAcquire, &D3dkmtMutexAcquireRequest { mutex: r_mtx.global, key_value: 0, ..Default::default() }, Vec::new(), 0));
    let c_ma = c.call(&make_req(RequestCode::D3dkmtMutexAcquire, &D3dkmtMutexAcquireRequest { mutex: c_mtx.global, key_value: 0, ..Default::default() }, Vec::new(), 0));
    assert_eq!(r_ma.error(), c_ma.error(), "d3dkmt_mutex_acquire");
    assert_eq!(decode_reply::<D3dkmtMutexAcquireReply>(&r_ma).fence_value, decode_reply::<D3dkmtMutexAcquireReply>(&c_ma).fence_value);
    assert_eq!(
        rs.call(&make_req(RequestCode::D3dkmtMutexRelease, &D3dkmtMutexReleaseRequest { mutex: r_mtx.global, key_value: 1, fence_value: 7, ..Default::default() }, Vec::new(), 0)).error(),
        c.call(&make_req(RequestCode::D3dkmtMutexRelease, &D3dkmtMutexReleaseRequest { mutex: c_mtx.global, key_value: 1, fence_value: 7, ..Default::default() }, Vec::new(), 0)).error(),
        "d3dkmt_mutex_release"
    );
    rs.close_handle(r_ssh);
    c.close_handle(c_ssh);
    rs.close_handle(r_srh);
    c.close_handle(c_srh);

    // 4. Directory change + cache entry parity.
    let r_dir = rs_prefix.path().join("chg");
    let c_dir = c_prefix.path().join("chg");
    fs::create_dir(&r_dir).unwrap();
    fs::create_dir(&c_dir).unwrap();
    let rdh = decode_reply::<CreateFileReply>(&oracle_create_file(&rs, "", r_dir.as_os_str().as_bytes(), FILE_READ_DATA | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN, FILE_DIRECTORY_FILE, 0)).handle;
    let cdh = decode_reply::<CreateFileReply>(&oracle_create_file(&c, "", c_dir.as_os_str().as_bytes(), FILE_READ_DATA | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN, FILE_DIRECTORY_FILE, 0)).handle;
    let rdc_r = rs.call(&make_req(RequestCode::ReadDirectoryChanges, &ReadDirectoryChangesRequest { filter: FILE_NOTIFY_CHANGE_FILE_NAME, subtree: 0, want_data: 1, r#async: oracle_make_async(rdh, 0), ..Default::default() }, Vec::new(), 0));
    let cdc_r = c.call(&make_req(RequestCode::ReadDirectoryChanges, &ReadDirectoryChangesRequest { filter: FILE_NOTIFY_CHANGE_FILE_NAME, subtree: 0, want_data: 1, r#async: oracle_make_async(cdh, 0), ..Default::default() }, Vec::new(), 0));
    assert_eq!(rdc_r.error(), cdc_r.error(), "read_directory_changes");
    fs::write(r_dir.join("a.txt"), b"x").unwrap();
    fs::write(c_dir.join("a.txt"), b"x").unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut r_chg_data = Vec::new();
    let mut c_chg_data = Vec::new();
    while Instant::now() < deadline && (r_chg_data.is_empty() || c_chg_data.is_empty()) {
        if r_chg_data.is_empty() {
            let r = rs.call(&make_req(RequestCode::ReadChange, &ReadChangeRequest { handle: rdh, ..Default::default() }, Vec::new(), 4096));
            if r.error() == STATUS_SUCCESS && !r.data.is_empty() {
                r_chg_data = r.data;
            }
        }
        if c_chg_data.is_empty() {
            let r = c.call(&make_req(RequestCode::ReadChange, &ReadChangeRequest { handle: cdh, ..Default::default() }, Vec::new(), 4096));
            if r.error() == STATUS_SUCCESS && !r.data.is_empty() {
                c_chg_data = r.data;
            }
        }
        if r_chg_data.is_empty() || c_chg_data.is_empty() {
            thread::sleep(Duration::from_millis(5));
        }
    }
    assert_eq!(r_chg_data, c_chg_data, "read_change bytes mismatch vs C wineserver");

    let rgce = rs.call(&make_req(RequestCode::GetDirectoryCacheEntry, &GetDirectoryCacheEntryRequest { handle: rdh, ..Default::default() }, Vec::new(), 128));
    let cgce = c.call(&make_req(RequestCode::GetDirectoryCacheEntry, &GetDirectoryCacheEntryRequest { handle: cdh, ..Default::default() }, Vec::new(), 128));
    assert_eq!(rgce.error(), cgce.error(), "get_directory_cache_entry");
    assert_eq!(decode_reply::<GetDirectoryCacheEntryReply>(&rgce).entry, decode_reply::<GetDirectoryCacheEntryReply>(&cgce).entry);
    rs.close_handle(rdh);
    c.close_handle(cdh);

    // 5. load_registry without SeRestorePrivilege parity (must return STATUS_PRIVILEGE_NOT_HELD).
    let rhive = rs_prefix.path().join("h.reg");
    let chive = c_prefix.path().join("h.reg");
    fs::write(&rhive, "WINE REGISTRY Version 2\n").unwrap();
    fs::write(&chive, "WINE REGISTRY Version 2\n").unwrap();
    let rhfh = decode_reply::<CreateFileReply>(&oracle_create_file(&rs, "", rhive.as_os_str().as_bytes(), FILE_READ_DATA | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, 0)).handle;
    let chfh = decode_reply::<CreateFileReply>(&oracle_create_file(&c, "", chive.as_os_str().as_bytes(), FILE_READ_DATA | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, 0)).handle;
    let rlr = rs.call(&make_req(RequestCode::LoadRegistry, &LoadRegistryRequest { file: rhfh, ..Default::default() }, encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\REGISTRY\Machine\Software\OraclePrivCheck", &[]), 0));
    let clr = c.call(&make_req(RequestCode::LoadRegistry, &LoadRegistryRequest { file: chfh, ..Default::default() }, encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\REGISTRY\Machine\Software\OraclePrivCheck", &[]), 0));
    assert_eq!(rlr.error(), clr.error(), "load_registry without SeRestorePrivilege");
    assert_eq!(rlr.error(), STATUS_PRIVILEGE_NOT_HELD);
    rs.close_handle(rhfh);
    c.close_handle(chfh);

    drop(rs);
    drop(c);
    rs_srv.wait_exit();
    c_srv.wait_exit();
}
