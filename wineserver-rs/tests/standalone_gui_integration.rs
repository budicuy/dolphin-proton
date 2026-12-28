use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use wineserver_rs::protocol::{
    AddClipboardListenerRequest, AddUserAtomReply, AddUserAtomRequest, AllocFileHandleReply,
    AllocFileHandleRequest, CloseClipboardReply, CloseClipboardRequest, CloseHandleRequest,
    CreateClassReply, CreateClassRequest, CreateDesktopReply, CreateDesktopRequest,
    CreateWindowReply, CreateWindowRequest, CreateWinstationReply, CreateWinstationRequest,
    DestroyClassRequest, DupHandleReply, DupHandleRequest, EmptyClipboardRequest, EnumClipboardFormatsReply,
    EnumClipboardFormatsRequest, GetClipboardDataReply, GetClipboardDataRequest,
    GetDesktopWindowReply, GetDesktopWindowRequest, GetHandleFdReply, GetHandleFdRequest,
    GetMappingInfoReply, GetMappingInfoRequest, GetMessageReply, GetMessageReplyReply,
    GetMessageReplyRequest, GetMessageRequest, GetMsgQueueHandleReply, GetMsgQueueHandleRequest,
    GetMsgQueueReply, GetMsgQueueRequest, GetProcessIdleEventReply, GetProcessIdleEventRequest,
    GetQueueStatusReply, GetQueueStatusRequest, GetRawinputBufferReply, GetRawinputBufferRequest,
    GetUpdateRegionReply, GetUpdateRegionRequest, GetVisibleRegionReply, GetVisibleRegionRequest,
    GetWindowTreeReply, GetWindowTreeRequest, HidInput, HwInput, HwInputHw, InitFirstThreadReply,
    InitFirstThreadRequest, InitProcessDoneRequest, InitThreadReply, InitThreadRequest,
    KillWinTimerRequest,
    NewProcessReply, NewProcessRequest, NewThreadReply, NewThreadRequest, OBJ_CASE_INSENSITIVE,
    ObjLocator, OpenClipboardReply, OpenClipboardRequest, OpenMappingReply, OpenMappingRequest,
    PostQuitMessageRequest, RawReply,
    RawRequest, Rectangle, RedrawWindowRequest, RemoveClipboardListenerRequest, RemoveHookRequest,
    ReplyMessageRequest, RequestCode, SERVER_PROTOCOL_VERSION, STATUS_SUCCESS, SelectOp,
    SelectOpWait, SelectOpcode, SelectRequest, SendHardwareMessageReply,
    SendHardwareMessageRequest, SendMessageRequest, SetClassInfoRequest, SetClipboardDataReply,
    SetClipboardDataRequest, SetForegroundWindowRequest, SetHookReply, SetHookRequest,
    SetProcessWinstationRequest, SetQueueFdRequest, SetQueueMaskReply, SetQueueMaskRequest,
    SetThreadDesktopReply, SetThreadDesktopRequest, SetWinTimerReply, SetWinTimerRequest,
    SetWindowPosReply, SetWindowPosRequest, SetWinstationMonitorsReply,
    SetWinstationMonitorsRequest, WakeUpReply, decode_req,
};
use wineserver_rs::registry::{ascii_to_utf16, utf16_to_bytes};
use wineserver_rs::server_dir::{
    SERVER_LOCK_NAME, SERVER_SOCKET_NAME, is_lock_held, server_dir_for_prefix,
};
use wineserver_rs::standalone::class::ERROR_CLASS_HAS_WINDOWS;
use wineserver_rs::standalone::clipboard::{
    CF_UNICODETEXT, STATUS_INVALID_LOCK_SEQUENCE, WINSTA_ACCESSCLIPBOARD, WM_CLIPBOARDUPDATE,
};
use wineserver_rs::standalone::handle::PSEUDO_CURRENT_PROCESS;
use wineserver_rs::standalone::hook::{WH_GETMESSAGE, WH_MINHOOK};
use wineserver_rs::standalone::mapping::{
    SECTION_MAP_READ, SESSION_SHM_SIZE, SHARED_OBJECT_HEADER_SIZE,
};
use wineserver_rs::standalone::process::RawinputDevice;
use wineserver_rs::standalone::queue::{
    INPUT_HARDWARE, MSG_UNICODE, PM_NOREMOVE, PM_REMOVE, QS_ALLINPUT, QS_DRIVER, QS_PAINT,
    QS_POSTMESSAGE, QS_RAWINPUT, QS_TIMER, RAWHID_HEADER_SIZE,
    RAWINPUTHEADER_SIZE_64, RIDEV_INPUTSINK, RIM_INPUTSINK, RIM_TYPEHID, SEND_HWMSG_INJECTED,
    WM_INPUT, WM_PAINT, WM_QUIT, WM_TIMER,
};
use wineserver_rs::standalone::shm::{
    ClassShm, DesktopShm, FIRST_USER_HANDLE, MAX_USER_HANDLES, QueueShm, USER_HOOK, USER_WINDOW,
    UserEntry, WindowShm,
};
use wineserver_rs::standalone::winstation::{DESKTOP_ALL_ACCESS, WINSTA_ALL_ACCESS};
use wineserver_rs::wire::{
    create_pipe_cloexec, create_unix_socketpair, read_exact_fd, read_raw_reply, recv_fd_msg,
    recv_server_fd_from_server, send_client_fd_to_server, write_raw_request,
};

const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;

const THREAD_ALL_ACCESS: u32 = 0x001F_FFFF;
const GENERIC_READ: u32 = 0x8000_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const DESKTOP_ATOM: u32 = 0x8001;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const SWP_SHOWWINDOW: u16 = 0x0040;
const RDW_INVALIDATE: u32 = 0x0001;
const RDW_INTERNALPAINT: u32 = 0x0002;
const DCX_WINDOW: u32 = 0x0000_0001;
const WM_USER: u32 = 0x0400;
const STATUS_WIN32_CLASS_HAS_WINDOWS: u32 = 0xC001_0000 | ERROR_CLASS_HAS_WINDOWS;

fn dup_fd_cloexec(fd: RawFd) -> OwnedFd {
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    assert!(dup >= 0, "F_DUPFD_CLOEXEC failed: {}", io::Error::last_os_error());
    unsafe { OwnedFd::from_raw_fd(dup) }
}

fn count_fsync_shm(prefix_ino: u64) -> Vec<PathBuf> {
    let prefix = format!("wine-{prefix_ino:x}-");
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir("/dev/shm") {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(&prefix) {
                out.push(entry.path());
            }
        }
    }
    out
}

fn cleanup_fsync_shm(prefix_ino: u64) {
    for p in count_fsync_shm(prefix_ino) {
        let _ = fs::remove_file(p);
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
        let slen = (size_of::<libc::sa_family_t>() + bytes.len()) as libc::socklen_t;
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
    let sz = size_of::<T>();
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

fn encode_obj_attr(rootdir: u32, attributes: u32, name: &str) -> Vec<u8> {
    let name_b = utf16_to_bytes(&ascii_to_utf16(name));
    let mut out = Vec::with_capacity(16 + name_b.len() + 4);
    out.extend_from_slice(&rootdir.to_ne_bytes());
    out.extend_from_slice(&attributes.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(&(name_b.len() as u32).to_ne_bytes());
    out.extend_from_slice(&name_b);
    let pad_to = (16 + (name_b.len() & !1) + 3) & !3;
    while out.len() < pad_to {
        out.push(0);
    }
    out
}

fn struct_to_bytes<T: Copy>(val: &T) -> Vec<u8> {
    let mut out = vec![0u8; size_of::<T>()];
    unsafe {
        core::ptr::copy_nonoverlapping(
            (val as *const T).cast::<u8>(),
            out.as_mut_ptr(),
            out.len(),
        );
    }
    out
}

struct WineClient {
    msg_fd: OwnedFd,
    req_w: OwnedFd,
    reply_r: Option<OwnedFd>,
    wait_r: Option<OwnedFd>,
    pid: u32,
    tid: u32,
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

    fn init_first_thread(&mut self) {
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
                unix_pid: unsafe { libc::getpid() },
                unix_tid: unsafe { libc::syscall(libc::SYS_gettid) as i32 },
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
        if body.inproc_device != 0
            && body.inproc_device != wineserver_rs::protocol::FSYNC_USED_BY_SERVER
            && let Some((_, fd)) = self.recv_server_fd_timeout(2000)
        {
            self._device_fd = Some(fd);
        }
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
            _device_fd: None,
        };
        let init_reply = thr.call(&make_req(
            RequestCode::InitThread,
            &InitThreadRequest {
                unix_tid: unsafe { libc::syscall(libc::SYS_gettid) as i32 },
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

    fn spawn_child_process(&self) -> (u32, WineClient) {
        let (parent_sock, child_sock) = create_unix_socketpair().unwrap();
        let sfd = parent_sock.as_raw_fd();
        send_client_fd_to_server(self.msg_fd.as_raw_fd(), self.tid, sfd, Some(sfd)).unwrap();
        drop(parent_sock);
        let reply = self.call(&make_req(
            RequestCode::NewProcess,
            &NewProcessRequest {
                parent_process: PSEUDO_CURRENT_PROCESS,
                socket_fd: sfd,
                access: PROCESS_ALL_ACCESS,
                machine: 0x8664,
                ..Default::default()
            },
            encode_obj_attr(0, 0, ""),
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
        (body.handle, child)
    }

    fn call(&self, req: &RawRequest) -> RawReply {
        write_raw_request(self.req_w.as_raw_fd(), req).expect("write_raw_request");
        let rfd = self.reply_r.as_ref().unwrap().as_raw_fd();
        read_raw_reply(rfd)
            .expect("read_raw_reply")
            .unwrap_or_else(|| panic!("EOF on reply pipe for {:?}", req.req_code()))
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
            .expect("expected SCM_RIGHTS fd");
        assert_eq!(tok, handle);
        (decode_reply::<GetHandleFdReply>(&r), fd)
    }

    fn read_wakeup_timeout(&self, timeout_ms: i32) -> Option<WakeUpReply> {
        let wfd = self.wait_r.as_ref().unwrap().as_raw_fd();
        let mut pfd = libc::pollfd {
            fd: wfd,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut pfd, 1, timeout_ms) } <= 0 {
            return None;
        }
        let mut buf = [0u8; size_of::<WakeUpReply>()];
        if !read_exact_fd(wfd, &mut buf).ok()? {
            return None;
        }
        Some(unsafe { core::ptr::read_unaligned(buf.as_ptr().cast::<WakeUpReply>()) })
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

    fn add_user_atom(&self, name: &str) -> u32 {
        let r = self.call(&make_req(
            RequestCode::AddUserAtom,
            &AddUserAtomRequest::default(),
            utf16_to_bytes(&ascii_to_utf16(name)),
            0,
        ));
        assert_eq!(r.error(), STATUS_SUCCESS, "add_user_atom({name})");
        decode_reply::<AddUserAtomReply>(&r).atom
    }

    fn setup_desktop(&self, winsta_name: &str, desk_name: &str) -> (u32, u32, ObjLocator, u32) {
        let ws_r = self.call(&make_req(
            RequestCode::CreateWinstation,
            &CreateWinstationRequest {
                access: WINSTA_ALL_ACCESS | WINSTA_ACCESSCLIPBOARD,
                attributes: 0,
                flags: 0,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16(winsta_name)),
            0,
        ));
        assert_eq!(ws_r.error(), STATUS_SUCCESS, "create_winstation");
        let ws_h = decode_reply::<CreateWinstationReply>(&ws_r).handle;

        let spw = self.call(&make_req(
            RequestCode::SetProcessWinstation,
            &SetProcessWinstationRequest {
                handle: ws_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(spw.error(), STATUS_SUCCESS, "set_process_winstation");

        let d_r = self.call(&make_req(
            RequestCode::CreateDesktop,
            &CreateDesktopRequest {
                access: DESKTOP_ALL_ACCESS,
                attributes: 0,
                flags: 0,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16(desk_name)),
            0,
        ));
        assert_eq!(d_r.error(), STATUS_SUCCESS, "create_desktop");
        let desk_h = decode_reply::<CreateDesktopReply>(&d_r).handle;

        let std_r = self.call(&make_req(
            RequestCode::SetThreadDesktop,
            &SetThreadDesktopRequest {
                handle: desk_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(std_r.error(), STATUS_SUCCESS, "set_thread_desktop");
        let desk_loc = decode_reply::<SetThreadDesktopReply>(&std_r).locator;

        let dc_r = self.call(&make_req(
            RequestCode::CreateClass,
            &CreateClassRequest {
                local: 0,
                atom: DESKTOP_ATOM,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(dc_r.error(), STATUS_SUCCESS, "create desktop class");

        let gdw_r = self.call(&make_req(
            RequestCode::GetDesktopWindow,
            &GetDesktopWindowRequest {
                force: 1,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(gdw_r.error(), STATUS_SUCCESS, "get_desktop_window");
        let top_hwnd = decode_reply::<GetDesktopWindowReply>(&gdw_r).top_window;
        assert_ne!(top_hwnd, 0);
        (ws_h, desk_h, desk_loc, top_hwnd)
    }

    fn dup_handle_to(&self, dst_process: u32, src_handle: u32) -> u32 {
        let r = self.call(&make_req(
            RequestCode::DupHandle,
            &DupHandleRequest {
                src_process: PSEUDO_CURRENT_PROCESS,
                src_handle,
                dst_process,
                access: 0,
                attributes: 0,
                options: 0x0000_0002, // DUPLICATE_SAME_ACCESS
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(r.error(), STATUS_SUCCESS, "dup_handle({src_handle:#x})");
        decode_reply::<DupHandleReply>(&r).handle
    }

    fn set_process_winstation(&self, ws_h: u32) {
        let r = self.call(&make_req(
            RequestCode::SetProcessWinstation,
            &SetProcessWinstationRequest {
                handle: ws_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(r.error(), STATUS_SUCCESS, "set_process_winstation");
    }

    fn attach_desktop(&self, desk_h: u32) -> ObjLocator {
        let r = self.call(&make_req(
            RequestCode::SetThreadDesktop,
            &SetThreadDesktopRequest {
                handle: desk_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(r.error(), STATUS_SUCCESS, "attach_desktop");
        decode_reply::<SetThreadDesktopReply>(&r).locator
    }

    fn create_class(
        &self,
        name: &str,
        style: u32,
        instance: u64,
        cls_extra: i16,
        win_extra: i16,
    ) -> (u32, ObjLocator) {
        let atom = self.add_user_atom(name);
        let r = self.call(&make_req(
            RequestCode::CreateClass,
            &CreateClassRequest {
                local: 1,
                atom,
                style,
                instance,
                cls_extra,
                win_extra,
                client_ptr: instance + 0x100,
                name_offset: 0,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16(name)),
            0,
        ));
        assert_eq!(r.error(), STATUS_SUCCESS, "create_class({name})");
        let rep: CreateClassReply = decode_reply(&r);
        (rep.atom, rep.locator)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_window(
        &self,
        parent: u32,
        owner: u32,
        atom: u32,
        instance: u64,
        style: u32,
        ex_style: u32,
        dpi_context: u32,
    ) -> u32 {
        let r = self.call(&make_req(
            RequestCode::CreateWindow,
            &CreateWindowRequest {
                parent,
                owner,
                atom,
                class_instance: instance,
                instance,
                dpi_context,
                style,
                ex_style,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(r.error(), STATUS_SUCCESS, "create_window");
        decode_reply::<CreateWindowReply>(&r).handle
    }
}

struct SessionMap {
    ptr: *mut u8,
    len: usize,
}

impl SessionMap {
    fn open(client: &WineClient) -> (Self, u64) {
        let om_r = client.call(&make_req(
            RequestCode::OpenMapping,
            &OpenMappingRequest {
                access: SECTION_MAP_READ,
                attributes: OBJ_CASE_INSENSITIVE,
                rootdir: 0,
                ..Default::default()
            },
            utf16_to_bytes(&ascii_to_utf16(r"\KernelObjects\__wine_session")),
            0,
        ));
        assert_eq!(om_r.error(), STATUS_SUCCESS, "open __wine_session");
        let mh = decode_reply::<OpenMappingReply>(&om_r).handle;
        let mi_r = client.call(&make_req(
            RequestCode::GetMappingInfo,
            &GetMappingInfoRequest {
                handle: mh,
                access: SECTION_MAP_READ,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(mi_r.error(), STATUS_SUCCESS, "get_mapping_info __wine_session");
        let size = decode_reply::<GetMappingInfoReply>(&mi_r).size;
        let (_, mfd) = client.get_handle_fd(mh);
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size as usize,
                libc::PROT_READ,
                libc::MAP_SHARED,
                mfd.as_raw_fd(),
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED, "mmap __wine_session failed");
        client.close_handle(mh);
        (
            Self {
                ptr: ptr.cast::<u8>(),
                len: size as usize,
            },
            size,
        )
    }

    fn read_user_entry(&self, hwnd: u32) -> UserEntry {
        let idx = (((hwnd & 0xFFFF) - FIRST_USER_HANDLE) >> 1) as usize;
        assert!(idx < MAX_USER_HANDLES);
        assert!(SESSION_SHM_SIZE <= self.len);
        unsafe {
            let entry = self.ptr.cast::<UserEntry>().add(idx);
            let uniq =
                (*std::ptr::addr_of!((*entry).uniq).cast::<AtomicI64>()).load(Ordering::Acquire);
            UserEntry {
                offset: std::ptr::read_volatile(std::ptr::addr_of!((*entry).offset)),
                tid: std::ptr::read_volatile(std::ptr::addr_of!((*entry).tid)),
                pid: std::ptr::read_volatile(std::ptr::addr_of!((*entry).pid)),
                id: std::ptr::read_volatile(std::ptr::addr_of!((*entry).id)),
                uniq,
            }
        }
    }

    fn read_shared<T: Copy>(&self, loc: ObjLocator) -> T {
        let off = loc.offset as usize;
        let end = off + SHARED_OBJECT_HEADER_SIZE + size_of::<T>();
        assert!(
            end <= self.len,
            "shared object read [{off}..{end}] exceeds mapped length {}",
            self.len
        );
        unsafe {
            let hdr = self.ptr.add(off);
            let seq_ptr = hdr.cast::<AtomicI64>();
            let id_ptr = hdr.add(8).cast::<AtomicU64>();
            for _ in 0..1000 {
                let s1 = (*seq_ptr).load(Ordering::Acquire);
                if (s1 & 1) != 0 {
                    core::hint::spin_loop();
                    continue;
                }
                let id = (*id_ptr).load(Ordering::Acquire);
                let val = core::ptr::read_unaligned(hdr.add(SHARED_OBJECT_HEADER_SIZE).cast::<T>());
                let s2 = (*seq_ptr).load(Ordering::Acquire);
                if s1 == s2 {
                    assert_eq!(id, loc.id, "shared object id mismatch at offset {off:#x}");
                    return val;
                }
            }
            panic!("seqlock read timed out at offset {off:#x}");
        }
    }

    fn read_bytes(&self, loc: ObjLocator, extra_off: usize, len: usize) -> Vec<u8> {
        let off = loc.offset as usize;
        let start = off + SHARED_OBJECT_HEADER_SIZE + extra_off;
        let end = start + len;
        assert!(end <= self.len, "shared byte read out of bounds: {end} > {}", self.len);
        unsafe {
            let hdr = self.ptr.add(off);
            let seq_ptr = hdr.cast::<AtomicI64>();
            let id_ptr = hdr.add(8).cast::<AtomicU64>();
            let mut out = vec![0u8; len];
            for _ in 0..1000 {
                let s1 = (*seq_ptr).load(Ordering::Acquire);
                if (s1 & 1) != 0 {
                    core::hint::spin_loop();
                    continue;
                }
                let id = (*id_ptr).load(Ordering::Acquire);
                core::ptr::copy_nonoverlapping(self.ptr.add(start), out.as_mut_ptr(), len);
                let s2 = (*seq_ptr).load(Ordering::Acquire);
                if s1 == s2 {
                    assert_eq!(id, loc.id, "shared object id mismatch");
                    return out;
                }
            }
            panic!("seqlock byte read timed out");
        }
    }
}

impl Drop for SessionMap {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr.cast::<libc::c_void>(), self.len);
            }
        }
    }
}

#[test]
fn gui_session_shm_mmap_and_growth_visible_to_new_client() {
    let prefix = tempfile::tempdir().expect("tempdir");
    let mut srv = ServerGuard::spawn_standalone(prefix.path(), &[]);
    let prefix_ino = srv.prefix_ino;
    {
        let mut c1 = WineClient::connect(&srv.server_dir);
        c1.init_first_thread();
        assert_eq!(
            c1.call(&make_req(
                RequestCode::InitProcessDone,
                &InitProcessDoneRequest::default(),
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );

        // Measure initial __wine_session mapping size before growth.
        let (_map1, init_size) = SessionMap::open(&c1);
        drop(_map1);

        let (_ws_h, _desk_h, desk_loc, top_hwnd) = c1.setup_desktop("WinSta0", "Default");
        let mon_r = c1.call(&make_req(
            RequestCode::SetWinstationMonitors,
            &SetWinstationMonitorsRequest { increment: 1, ..Default::default() },
            Vec::new(),
            0,
        ));
        assert_eq!(mon_r.error(), STATUS_SUCCESS);
        let mon_serial = decode_reply::<SetWinstationMonitorsReply>(&mon_r).serial;
        assert!(mon_serial >= 1);

        // Allocate 96 classes with 4096-byte cls_extra each (~447 KiB > ~278 KiB initial free space)
        // to force SessionShm::grow().
        let mut last_cls = (0u32, ObjLocator::default(), 0u64);
        for i in 0..96u64 {
            let name = format!("GrowCls_{i}");
            let inst = 0x0040_0000 + i * 0x1000;
            let (atom, loc) = c1.create_class(&name, 0x0003, inst, 4096, 16);
            last_cls = (atom, loc, inst);
        }
        assert!(
            last_cls.1.offset >= init_size,
            "expected grown ClassShm offset ({:#x}) >= initial size ({init_size:#x})",
            last_cls.1.offset
        );

        let hwnd = c1.create_window(
            top_hwnd,
            0,
            last_cls.0,
            last_cls.2,
            WS_VISIBLE | WS_CHILD,
            0,
            0x0000_0012,
        );
        assert_ne!(hwnd, 0);

        // DestroyClass while a window exists must fail with ERROR_CLASS_HAS_WINDOWS (0xC001_0584).
        let dc_err = c1.call(&make_req(
            RequestCode::DestroyClass,
            &DestroyClassRequest {
                atom: last_cls.0,
                instance: last_cls.2,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(dc_err.error(), STATUS_WIN32_CLASS_HAS_WINDOWS);

        // Write a known 8-byte extra value into the grown ClassShm slot via SetClassInfo.
        let cls_extra_val: u64 = 0xCAFE_BABE_1234_5678;
        let sci_r = c1.call(&make_req(
            RequestCode::SetClassInfo,
            &SetClassInfoRequest {
                window: hwnd,
                offset: 16,
                size: 8,
                new_info: cls_extra_val,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(sci_r.error(), STATUS_SUCCESS, "set_class_info extra");

        // Connect a brand-new client 2, open & mmap __wine_session, verify growth & SHM reads.
        let mut c2 = WineClient::connect(&srv.server_dir);
        c2.init_first_thread();
        let (map2, grown_size) = SessionMap::open(&c2);
        assert!(
            grown_size > init_size,
            "expected SessionShm to grow: init={init_size}, grown={grown_size}"
        );

        let win_entry = map2.read_user_entry(hwnd);
        assert_eq!(win_entry.tid, c1.tid);
        assert_eq!(win_entry.pid, c1.pid);
        assert_eq!((win_entry.uniq as u32) & 0xFFFF, USER_WINDOW as u32);
        assert_eq!((win_entry.uniq as u32) >> 16, hwnd >> 16);
        assert!(
            win_entry.offset + (SHARED_OBJECT_HEADER_SIZE + size_of::<WindowShm>()) as u64
                <= grown_size,
            "window slot must fit within grown mapping size"
        );

        let desk_shm: DesktopShm = map2.read_shared(desk_loc);
        assert_eq!(desk_shm.monitor_serial, mon_serial);

        let cls_shm: ClassShm = map2.read_shared(last_cls.1);
        assert_eq!(cls_shm.atom, last_cls.0);
        assert_eq!(cls_shm.style, 0x0003);
        assert_eq!(cls_shm.cls_extra, 4096);
        assert_eq!(cls_shm.win_extra, 16);
        assert_eq!(cls_shm.instance, last_cls.2);
        let name_utf16: Vec<u16> = "GrowCls_95".encode_utf16().collect();
        assert_eq!(cls_shm.name_len as usize, name_utf16.len() * 2);
        assert_eq!(&cls_shm.name[..name_utf16.len()], name_utf16.as_slice());

        let extra_bytes = map2.read_bytes(last_cls.1, size_of::<ClassShm>() + 16, 8);
        assert_eq!(u64::from_ne_bytes(extra_bytes.try_into().unwrap()), cls_extra_val);

        let win_shm: WindowShm = map2.read_shared(ObjLocator {
            id: win_entry.id,
            offset: win_entry.offset,
        });
        assert_eq!(win_shm.class, last_cls.1);
        assert_eq!(win_shm.dpi_context, 0x0000_0012);

        drop(map2);
        drop(c2);
        drop(c1);
    }
    srv.wait_clean_exit(Duration::from_secs(5));
    assert!(
        count_fsync_shm(prefix_ino).is_empty(),
        "leftover /dev/shm/wine-* files: {:?}",
        count_fsync_shm(prefix_ino)
    );
}

#[test]
fn gui_window_tree_zorder_regions_and_cross_thread_messages() {
    let prefix = tempfile::tempdir().expect("tempdir");
    let mut srv = ServerGuard::spawn_standalone(prefix.path(), &[]);
    let prefix_ino = srv.prefix_ino;
    {
        let mut c1 = WineClient::connect(&srv.server_dir);
        c1.init_first_thread();
        assert_eq!(
            c1.call(&make_req(
                RequestCode::InitProcessDone,
                &InitProcessDoneRequest::default(),
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        let (_ws_h, desk_h, _desk_loc, top_hwnd) = c1.setup_desktop("WinSta0", "Default");
        let (atom, _cls_loc) = c1.create_class("TreeCls", 0, 0x0040_0000, 0, 0);

        let (_t2_h, c2) = c1.spawn_thread();
        c2.attach_desktop(desk_h);

        // Create window hierarchy: top_hwnd -> {win_a -> win_child, win_b, win_c (thread 2)}.
        let win_a = c1.create_window(top_hwnd, 0, atom, 0x0040_0000, WS_VISIBLE | WS_CHILD, 0, 0);
        let win_b = c1.create_window(top_hwnd, 0, atom, 0x0040_0000, WS_VISIBLE | WS_CHILD, 0, 0);
        let win_child =
            c1.create_window(win_a, 0, atom, 0x0040_0000, WS_VISIBLE | WS_CHILD, 0, 0);
        let win_c = c2.create_window(top_hwnd, 0, atom, 0x0040_0000, WS_VISIBLE | WS_CHILD, 0, 0);

        let tree_a_r = c1.call(&make_req(
            RequestCode::GetWindowTree,
            &GetWindowTreeRequest { handle: win_a, ..Default::default() },
            Vec::new(),
            0,
        ));
        assert_eq!(tree_a_r.error(), STATUS_SUCCESS, "get_window_tree(win_a={win_a:#x})");
        let tree_a: GetWindowTreeReply = decode_reply(&tree_a_r);
        // Verify newly created child starts unlinked (matching Wine C server/window.c:get_window_tree),
        // then link win_child, win_a, win_b via SetWindowPos and verify parent/child/Z-order.
        assert_eq!(tree_a.parent, top_hwnd);
        assert_eq!(tree_a.first_child, 0);
        let tree_child_unlinked: GetWindowTreeReply = decode_reply(&c1.call(&make_req(
            RequestCode::GetWindowTree,
            &GetWindowTreeRequest {
                handle: win_child,
                ..Default::default()
            },
            Vec::new(),
            0,
        )));
        assert_eq!(tree_child_unlinked.parent, win_a);

        // Set positions/sizes (including desktop top_hwnd so descendants are visible)
        // and move win_b to top of Z-order (previous = 0).
        for (h, r) in [
            (
                top_hwnd,
                Rectangle {
                    left: 0,
                    top: 0,
                    right: 1920,
                    bottom: 1080,
                },
            ),
            (
                win_child,
                Rectangle {
                    left: 5,
                    top: 5,
                    right: 55,
                    bottom: 55,
                },
            ),
            (
                win_a,
                Rectangle {
                    left: 10,
                    top: 10,
                    right: 210,
                    bottom: 210,
                },
            ),
            (
                win_b,
                Rectangle {
                    left: 50,
                    top: 50,
                    right: 250,
                    bottom: 250,
                },
            ),
        ] {
            let swp = c1.call(&make_req(
                RequestCode::SetWindowPos,
                &SetWindowPosRequest {
                    swp_flags: SWP_SHOWWINDOW,
                    paint_flags: 0,
                    monitor_dpi: 96,
                    handle: h,
                    previous: 0,
                    window: r,
                    client: r,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ));
            assert_eq!(swp.error(), STATUS_SUCCESS, "set_window_pos");
            assert_ne!(decode_reply::<SetWindowPosReply>(&swp).new_style & WS_VISIBLE, 0);
        }

        let tree_a_linked: GetWindowTreeReply = decode_reply(&c1.call(&make_req(
            RequestCode::GetWindowTree,
            &GetWindowTreeRequest {
                handle: win_a,
                ..Default::default()
            },
            Vec::new(),
            0,
        )));
        assert_eq!(tree_a_linked.first_child, win_child);
        assert_eq!(tree_a_linked.last_child, win_child);

        let tree_b: GetWindowTreeReply = decode_reply(&c1.call(&make_req(
            RequestCode::GetWindowTree,
            &GetWindowTreeRequest { handle: win_b, ..Default::default() },
            Vec::new(),
            0,
        )));
        assert_eq!(tree_b.first_sibling, win_b, "win_b should be first (topmost) sibling");

        // Visible region query returns non-empty region data.
        let vis_r = c1.call(&make_req(
            RequestCode::GetVisibleRegion,
            &GetVisibleRegionRequest {
                window: win_b,
                flags: DCX_WINDOW,
                ..Default::default()
            },
            Vec::new(),
            1024,
        ));
        assert_eq!(vis_r.error(), STATUS_SUCCESS, "get_visible_region");
        let vis: GetVisibleRegionReply = decode_reply(&vis_r);
        assert_eq!(vis.win_rect.right - vis.win_rect.left, 200);
        assert!(vis.total_size >= size_of::<Rectangle>() as u32);
        assert!(!vis_r.data.is_empty());

        // RedrawWindow -> GetUpdateRegion + WM_PAINT.
        let rdw = c1.call(&make_req(
            RequestCode::RedrawWindow,
            &RedrawWindowRequest {
                window: win_a,
                flags: RDW_INVALIDATE | RDW_INTERNALPAINT,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(rdw.error(), STATUS_SUCCESS);

        let upd = c1.call(&make_req(
            RequestCode::GetUpdateRegion,
            &GetUpdateRegionRequest {
                window: win_a,
                from_child: 0,
                flags: 0,
                ..Default::default()
            },
            Vec::new(),
            1024,
        ));
        assert_eq!(upd.error(), STATUS_SUCCESS);
        let _upd_rep: GetUpdateRegionReply = decode_reply(&upd);

        // SetWinTimer + PostQuitMessage + SendMessage -> verify priority:
        // SEND_MESSAGE > WM_QUIT > WM_PAINT > WM_TIMER.
        let timer_r = c1.call(&make_req(
            RequestCode::SetWinTimer,
            &SetWinTimerRequest {
                win: win_a,
                msg: WM_TIMER,
                rate: 10,
                id: 77,
                lparam: 0xDEAD,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(timer_r.error(), STATUS_SUCCESS);
        let tid_id = decode_reply::<SetWinTimerReply>(&timer_r).id;
        assert_eq!(tid_id, 77);
        thread::sleep(Duration::from_millis(30));

        assert_eq!(
            c1.call(&make_req(
                RequestCode::PostQuitMessage,
                &PostQuitMessageRequest { exit_code: 42, ..Default::default() },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );

        let payload = utf16_to_bytes(&ascii_to_utf16("HelloGUI"));
        let sm_r = c2.call(&make_req(
            RequestCode::SendMessage,
            &SendMessageRequest {
                id: c1.tid,
                r#type: MSG_UNICODE,
                flags: 0,
                win: win_a,
                msg: WM_USER + 10,
                wparam: 0x111,
                lparam: 0x222,
                timeout: i64::MAX, // TIMEOUT_INFINITE
                ..Default::default()
            },
            payload.clone(),
            0,
        ));
        assert_eq!(sm_r.error(), STATUS_SUCCESS, "send_message c2->c1");

        // 1st message: SEND_MESSAGE beats WM_QUIT / WM_PAINT / WM_TIMER.
        let gm1 = c1.call(&make_req(
            RequestCode::GetMessage,
            &GetMessageRequest {
                flags: PM_REMOVE,
                get_first: 0,
                get_last: u32::MAX,
                wake_mask: QS_ALLINPUT,
                changed_mask: QS_ALLINPUT,
                ..Default::default()
            },
            Vec::new(),
            256,
        ));
        assert_eq!(gm1.error(), STATUS_SUCCESS);
        let gm1_b: GetMessageReply = decode_reply(&gm1);
        assert_eq!(gm1_b.msg, WM_USER + 10);
        assert_eq!(gm1_b.wparam, 0x111);
        assert_eq!(gm1_b.lparam, 0x222);
        assert_eq!(gm1.data, payload);

        // ReplyMessage -> c2 GetMessageReply.
        assert_eq!(
            c1.call(&make_req(
                RequestCode::ReplyMessage,
                &ReplyMessageRequest {
                    remove: 1,
                    result: 0x1234_5678,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        let gmr = c2.call(&make_req(
            RequestCode::GetMessageReply,
            &GetMessageReplyRequest { cancel: 0, ..Default::default() },
            Vec::new(),
            0,
        ));
        assert_eq!(gmr.error(), STATUS_SUCCESS);
        assert_eq!(decode_reply::<GetMessageReplyReply>(&gmr).result, 0x1234_5678);

        // 2nd: WM_QUIT beats WM_PAINT / WM_TIMER.
        let gm2: GetMessageReply = decode_reply(&c1.call(&make_req(
            RequestCode::GetMessage,
            &GetMessageRequest {
                flags: PM_REMOVE,
                get_last: u32::MAX,
                wake_mask: QS_POSTMESSAGE | QS_PAINT | QS_TIMER,
                changed_mask: QS_ALLINPUT,
                ..Default::default()
            },
            Vec::new(),
            64,
        )));
        assert_eq!(gm2.msg, WM_QUIT);
        assert_eq!(gm2.wparam, 42);

        // 3rd: WM_PAINT beats WM_TIMER.
        let gm3: GetMessageReply = decode_reply(&c1.call(&make_req(
            RequestCode::GetMessage,
            &GetMessageRequest {
                flags: PM_REMOVE,
                get_last: u32::MAX,
                wake_mask: QS_PAINT | QS_TIMER,
                changed_mask: QS_ALLINPUT,
                ..Default::default()
            },
            Vec::new(),
            64,
        )));
        // Z-order topmost child window (win_b) is repainted before win_a.
        assert_eq!(gm3.msg, WM_PAINT);
        assert_eq!(gm3.win, win_b);

        // Validate win_b, then next WM_PAINT is win_a (still before WM_TIMER).
        assert_eq!(
            c1.call(&make_req(
                RequestCode::RedrawWindow,
                &RedrawWindowRequest {
                    window: win_b,
                    flags: 0x0008 /* RDW_VALIDATE */ | 0x0010 /* RDW_NOINTERNALPAINT */,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        let gm_paint_a: GetMessageReply = decode_reply(&c1.call(&make_req(
            RequestCode::GetMessage,
            &GetMessageRequest {
                flags: PM_REMOVE,
                get_last: u32::MAX,
                wake_mask: QS_PAINT | QS_TIMER,
                changed_mask: QS_ALLINPUT,
                ..Default::default()
            },
            Vec::new(),
            64,
        )));
        assert_eq!(gm_paint_a.msg, WM_PAINT);
        assert_eq!(gm_paint_a.win, win_a);

        let gm4: GetMessageReply = decode_reply(&c1.call(&make_req(
            RequestCode::GetMessage,
            &GetMessageRequest {
                flags: PM_REMOVE,
                get_first: WM_TIMER,
                get_last: WM_TIMER,
                wake_mask: QS_TIMER,
                changed_mask: QS_ALLINPUT,
                ..Default::default()
            },
            Vec::new(),
            64,
        )));
        assert_eq!(gm4.msg, WM_TIMER);
        assert_eq!(gm4.wparam, 77);
        assert_eq!(
            c1.call(&make_req(
                RequestCode::KillWinTimer,
                &KillWinTimerRequest {
                    win: win_a,
                    id: 77,
                    msg: WM_TIMER,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );

        // Abrupt target thread disconnect wakes blocked sender cleanly.
        let sm_hang = c1.call(&make_req(
            RequestCode::SendMessage,
            &SendMessageRequest {
                id: c2.tid,
                r#type: MSG_UNICODE,
                flags: 0,
                win: win_c,
                msg: WM_USER + 99,
                wparam: 1,
                lparam: 2,
                timeout: i64::MAX, // TIMEOUT_INFINITE
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(sm_hang.error(), STATUS_SUCCESS);

        // Wait on c1's reply or abort cleanly: drop c2 abruptly without replying!
        drop(c2);
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut woke = false;
        while Instant::now() < deadline {
            let r = c1.call(&make_req(
                RequestCode::GetMessageReply,
                &GetMessageReplyRequest { cancel: 0, ..Default::default() },
                Vec::new(),
                0,
            ));
            if r.error() == 0xC000_0022 /* STATUS_ACCESS_DENIED */ {
                woke = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(woke, "abrupt target disconnect must wake blocked SendMessage sender");

        drop(c1);
    }
    srv.wait_clean_exit(Duration::from_secs(5));
    assert!(count_fsync_shm(prefix_ino).is_empty());
}

#[test]
fn gui_queue_fd_epoll_hid_rawinput_hooks_and_clipboard() {
    let prefix = tempfile::tempdir().expect("tempdir");
    let mut srv = ServerGuard::spawn_standalone(prefix.path(), &[]);
    let prefix_ino = srv.prefix_ino;
    {
        let mut c1 = WineClient::connect(&srv.server_dir);
        c1.init_first_thread();
        assert_eq!(
            c1.call(&make_req(
                RequestCode::InitProcessDone,
                &InitProcessDoneRequest::default(),
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        let (ws_h, desk_h, _desk_loc, top_hwnd) = c1.setup_desktop("WinSta0", "Default");
        let (atom, _cls_loc) = c1.create_class("QueueCls", 0, 0x0040_0000, 0, 0);
        let win1 = c1.create_window(top_hwnd, 0, atom, 0x0040_0000, WS_VISIBLE, 0, 0);

        let (p2_h, c2) = c1.spawn_child_process();
        let ws_h2 = c1.dup_handle_to(p2_h, ws_h);
        let desk_h2 = c1.dup_handle_to(p2_h, desk_h);
        c2.set_process_winstation(ws_h2);
        c2.attach_desktop(desk_h2);
        let (atom2, _) = c2.create_class("QueueCls2", 0, 0x0040_0000, 0, 0);
        let win2 = c2.create_window(top_hwnd, 0, atom2, 0x0040_0000, WS_VISIBLE, 0, 0);

        // Ensure msg queue exists and grab locator + mmap view.
        let q1_loc = decode_reply::<GetMsgQueueReply>(&c1.call(&make_req(
            RequestCode::GetMsgQueue,
            &GetMsgQueueRequest::default(),
            Vec::new(),
            0,
        )))
        .locator;
        let qh1 = decode_reply::<GetMsgQueueHandleReply>(&c1.call(&make_req(
            RequestCode::GetMsgQueueHandle,
            &GetMsgQueueHandleRequest::default(),
            Vec::new(),
            0,
        )))
        .handle;
        let (smap, _) = SessionMap::open(&c1);

        // 1. set_queue_fd wakes MsgQueue with QS_DRIVER on peer pipe write (and respects EPOLLONESHOT).
        let (pipe_r, pipe_w) = create_pipe_cloexec().expect("queue pipe");
        let pfd_num = pipe_r.as_raw_fd();
        send_client_fd_to_server(c1.msg_fd.as_raw_fd(), c1.tid, pfd_num, Some(pfd_num)).unwrap();
        drop(pipe_r);
        let afh_r = c1.call(&make_req(
            RequestCode::AllocFileHandle,
            &AllocFileHandleRequest {
                access: GENERIC_READ | SYNCHRONIZE,
                attributes: 0,
                fd: pfd_num,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(afh_r.error(), STATUS_SUCCESS, "alloc_file_handle");
        let pipe_h = decode_reply::<AllocFileHandleReply>(&afh_r).handle;
        assert_eq!(
            c1.call(&make_req(
                RequestCode::SetQueueFd,
                &SetQueueFdRequest { handle: pipe_h, ..Default::default() },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        let mask_r: SetQueueMaskReply = decode_reply(&c1.call(&make_req(
            RequestCode::SetQueueMask,
            &SetQueueMaskRequest {
                wake_mask: QS_ALLINPUT,
                changed_mask: QS_ALLINPUT,
                poll_events: libc::POLLIN as i32,
                ..Default::default()
            },
            Vec::new(),
            0,
        )));
        let _ = mask_r;

        // Wait on qh1 via Select while writing a byte to pipe_w.
        let mut wait = SelectOpWait {
            op: SelectOpcode::Wait as i32,
            ..Default::default()
        };
        wait.handles[0] = qh1;
        let mut sel_data = struct_to_bytes(&wineserver_rs::protocol::ApcResult::default());
        sel_data.extend_from_slice(&struct_to_bytes(&SelectOp { wait })[..8]);
        let sel_r = c1.call(&make_req(
            RequestCode::Select,
            &SelectRequest {
                flags: 0,
                cookie: 0xBEEF,
                timeout: i64::MIN / 2,
                size: 8,
                prev_apc: 0,
                ..Default::default()
            },
            sel_data,
            0,
        ));
        assert_eq!(sel_r.error(), 0x0000_0103 /* STATUS_PENDING */);

        let b = [0x42u8];
        assert_eq!(
            unsafe { libc::write(pipe_w.as_raw_fd(), b.as_ptr().cast(), 1) },
            1
        );
        let wake = c1
            .read_wakeup_timeout(2000)
            .expect("set_queue_fd must wake waiting MsgQueue");
        assert_eq!(wake.cookie, 0xBEEF);
        let qshm: QueueShm = smap.read_shared(q1_loc);
        assert_ne!(
            qshm.internal_bits & QS_DRIVER,
            0,
            "expected QS_DRIVER set in QueueShm::internal_bits"
        );
        // Re-arm via set_queue_mask(poll_events = POLLIN).
        assert_eq!(
            c1.call(&make_req(
                RequestCode::SetQueueMask,
                &SetQueueMaskRequest {
                    wake_mask: QS_ALLINPUT,
                    changed_mask: QS_ALLINPUT,
                    poll_events: libc::POLLIN as i32,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        c1.close_handle(pipe_h);
        drop(pipe_w);

        // 2. Raw input HID (RIDEV_INPUTSINK) -> SendHardwareMessage -> WM_INPUT + GetRawinputBuffer.
        let dev = RawinputDevice {
            usage: 0x0001_0005,
            flags: RIDEV_INPUTSINK,
            target: win1,
        };
        assert_eq!(
            c1.call(&make_req(
                RequestCode::UpdateRawinputDevices,
                &0u32,
                struct_to_bytes(&dev),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        assert_eq!(
            c2.call(&make_req(
                RequestCode::SetForegroundWindow,
                &SetForegroundWindowRequest {
                    handle: win2,
                    internal: 1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );

        let hid_payload: Vec<u8> = (0u8..12).map(|i| 0xA0 + i).collect();
        let mut hw = HwInput::default();
        hw.hw = HwInputHw {
            r#type: INPUT_HARDWARE,
            msg: WM_INPUT,
            wparam: 0,
            lparam: 0,
            hid: HidInput {
                device: 7,
                usage: 0x0001_0005,
                count: 1,
                length: hid_payload.len() as u32,
            },
        };
        let sh_r = c2.call(&make_req(
            RequestCode::SendHardwareMessage,
            &SendHardwareMessageRequest {
                win: win2,
                input: hw,
                flags: SEND_HWMSG_INJECTED,
                ..Default::default()
            },
            hid_payload.clone(),
            0,
        ));
        assert_eq!(sh_r.error(), STATUS_SUCCESS);
        let _: SendHardwareMessageReply = decode_reply(&sh_r);

        let gm_raw = c1.call(&make_req(
            RequestCode::GetMessage,
            &GetMessageRequest {
                flags: PM_NOREMOVE,
                get_last: u32::MAX,
                wake_mask: QS_RAWINPUT | QS_ALLINPUT,
                changed_mask: QS_ALLINPUT,
                ..Default::default()
            },
            Vec::new(),
            256,
        ));
        assert_eq!(gm_raw.error(), STATUS_SUCCESS);
        let gm_raw_b: GetMessageReply = decode_reply(&gm_raw);
        assert_eq!(gm_raw_b.msg, WM_INPUT);
        assert_eq!(gm_raw_b.win, win1);
        assert_eq!(gm_raw_b.wparam, RIM_INPUTSINK as u64);

        let buf_r = c1.call(&make_req(
            RequestCode::GetRawinputBuffer,
            &GetRawinputBufferRequest {
                header_size: RAWINPUTHEADER_SIZE_64,
                read_data: 1,
                ..Default::default()
            },
            Vec::new(),
            256,
        ));
        assert_eq!(buf_r.error(), STATUS_SUCCESS);
        let br: GetRawinputBufferReply = decode_reply(&buf_r);
        assert_eq!(br.count, 1);
        let dw_type = u32::from_ne_bytes(buf_r.data[0..4].try_into().unwrap());
        let dw_size = u32::from_ne_bytes(buf_r.data[4..8].try_into().unwrap());
        assert_eq!(dw_type, RIM_TYPEHID as u32);
        assert_eq!(
            dw_size,
            RAWINPUTHEADER_SIZE_64 + RAWHID_HEADER_SIZE as u32 + hid_payload.len() as u32
        );
        assert_eq!(&buf_r.data[32..44], hid_payload.as_slice());

        // 3. SetHook updates USER_HOOK (0x0f) in user_entries & QueueShm::hooks_count in mmap.
        let hk_r = c1.call(&make_req(
            RequestCode::SetHook,
            &SetHookRequest {
                id: WH_GETMESSAGE,
                pid: c1.pid,
                tid: c1.tid,
                event_min: 0,
                event_max: 0,
                proc: 0x0040_5000,
                flags: 0,
                unicode: 1,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(hk_r.error(), STATUS_SUCCESS, "set_hook");
        let hk_h = decode_reply::<SetHookReply>(&hk_r).handle;
        let hk_entry = smap.read_user_entry(hk_h);
        assert_eq!(
            (hk_entry.uniq as u32) & 0xFFFF,
            USER_HOOK as u32,
            "hook user_entry type must be USER_HOOK (0x0f)"
        );
        let qshm_hk: QueueShm = smap.read_shared(q1_loc);
        assert_eq!(
            qshm_hk.hooks_count[(WH_GETMESSAGE - WH_MINHOOK) as usize],
            1,
            "QueueShm::hooks_count must reflect installed hook"
        );
        assert_eq!(
            c1.call(&make_req(
                RequestCode::RemoveHook,
                &RemoveHookRequest {
                    handle: hk_h,
                    proc: 0x0040_5000,
                    id: WH_GETMESSAGE,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        let qshm_hk_after: QueueShm = smap.read_shared(q1_loc);
        assert_eq!(qshm_hk_after.hooks_count[(WH_GETMESSAGE - WH_MINHOOK) as usize], 0);

        // 4. Clipboard open/empty/set/close/get/enum + concurrent lock error + WM_CLIPBOARDUPDATE.
        assert_eq!(
            c2.call(&make_req(
                RequestCode::AddClipboardListener,
                &AddClipboardListenerRequest { window: win2, ..Default::default() },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        let oc1 = c1.call(&make_req(
            RequestCode::OpenClipboard,
            &OpenClipboardRequest { window: win1, ..Default::default() },
            Vec::new(),
            0,
        ));
        assert_eq!(oc1.error(), STATUS_SUCCESS);
        let _: OpenClipboardReply = decode_reply(&oc1);

        // Concurrent OpenClipboard from another thread must fail with STATUS_INVALID_LOCK_SEQUENCE.
        let oc2 = c2.call(&make_req(
            RequestCode::OpenClipboard,
            &OpenClipboardRequest { window: win2, ..Default::default() },
            Vec::new(),
            0,
        ));
        assert_eq!(oc2.error(), STATUS_INVALID_LOCK_SEQUENCE);

        assert_eq!(
            c1.call(&make_req(
                RequestCode::EmptyClipboard,
                &EmptyClipboardRequest::default(),
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        let clip_bytes = utf16_to_bytes(&ascii_to_utf16("DolphinClip\0"));
        let scd = c1.call(&make_req(
            RequestCode::SetClipboardData,
            &SetClipboardDataRequest {
                format: CF_UNICODETEXT,
                lcid: 0x0409,
                ..Default::default()
            },
            clip_bytes.clone(),
            0,
        ));
        assert_eq!(scd.error(), STATUS_SUCCESS);
        let seqno = decode_reply::<SetClipboardDataReply>(&scd).seqno;
        assert!(seqno >= 1);

        let cc1 = c1.call(&make_req(
            RequestCode::CloseClipboard,
            &CloseClipboardRequest::default(),
            Vec::new(),
            0,
        ));
        assert_eq!(cc1.error(), STATUS_SUCCESS);
        let _: CloseClipboardReply = decode_reply(&cc1);

        // Listener thread receives WM_CLIPBOARDUPDATE.
        let gm_clip: GetMessageReply = decode_reply(&c2.call(&make_req(
            RequestCode::GetMessage,
            &GetMessageRequest {
                flags: PM_REMOVE,
                get_last: u32::MAX,
                wake_mask: QS_POSTMESSAGE,
                changed_mask: QS_ALLINPUT,
                ..Default::default()
            },
            Vec::new(),
            64,
        )));
        assert_eq!(gm_clip.msg, WM_CLIPBOARDUPDATE);
        assert_eq!(gm_clip.win, win2);

        // Re-open, enum, get, close, remove listener.
        assert_eq!(
            c2.call(&make_req(
                RequestCode::OpenClipboard,
                &OpenClipboardRequest { window: win2, ..Default::default() },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        let ef: EnumClipboardFormatsReply = decode_reply(&c2.call(&make_req(
            RequestCode::EnumClipboardFormats,
            &EnumClipboardFormatsRequest { previous: 0, ..Default::default() },
            Vec::new(),
            0,
        )));
        assert_eq!(ef.format, CF_UNICODETEXT);
        let gcd = c2.call(&make_req(
            RequestCode::GetClipboardData,
            &GetClipboardDataRequest {
                format: CF_UNICODETEXT,
                render: 0,
                cached: 0,
                seqno: 0,
                ..Default::default()
            },
            Vec::new(),
            256,
        ));
        assert_eq!(gcd.error(), STATUS_SUCCESS);
        let gcd_b: GetClipboardDataReply = decode_reply(&gcd);
        assert_eq!(gcd_b.total as usize, clip_bytes.len());
        assert_eq!(gcd.data, clip_bytes);
        assert_eq!(
            c2.call(&make_req(
                RequestCode::CloseClipboard,
                &CloseClipboardRequest::default(),
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );
        assert_eq!(
            c2.call(&make_req(
                RequestCode::RemoveClipboardListener,
                &RemoveClipboardListenerRequest { window: win2, ..Default::default() },
                Vec::new(),
                0,
            ))
            .error(),
            STATUS_SUCCESS
        );

        // 5. WaitForInputIdle (GetProcessIdleEvent).
        let idle_r = c1.call(&make_req(
            RequestCode::GetProcessIdleEvent,
            &GetProcessIdleEventRequest {
                handle: PSEUDO_CURRENT_PROCESS,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(idle_r.error(), STATUS_SUCCESS);
        let idle_ev = decode_reply::<GetProcessIdleEventReply>(&idle_r).event;
        assert_ne!(idle_ev, 0);
        c1.close_handle(idle_ev);

        // Sanity: GetQueueStatus responds cleanly.
        let qs_r = c1.call(&make_req(
            RequestCode::GetQueueStatus,
            &GetQueueStatusRequest { clear_bits: 0, ..Default::default() },
            Vec::new(),
            0,
        ));
        assert_eq!(qs_r.error(), STATUS_SUCCESS);
        let _: GetQueueStatusReply = decode_reply(&qs_r);

        drop(smap);
        drop(c2);
        drop(c1);
    }
    srv.wait_clean_exit(Duration::from_secs(5));
    assert!(
        count_fsync_shm(prefix_ino).is_empty(),
        "leftover /dev/shm/wine-* files: {:?}",
        count_fsync_shm(prefix_ino)
    );
}
