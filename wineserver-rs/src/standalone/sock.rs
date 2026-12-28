use std::collections::VecDeque;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::OnceLock;

use crate::protocol::{
    AFD_POLL_ACCEPT, AFD_POLL_CLOSE, AFD_POLL_CONNECT, AFD_POLL_CONNECT_ERR, AFD_POLL_HUP,
    AFD_POLL_OOB, AFD_POLL_READ, AFD_POLL_RESET, AFD_POLL_WRITE, EVENT_MODIFY_STATE,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, GENERIC_READ, GENERIC_WRITE,
    GetTcpConnectionsReply, GetUdpEndpointsReply, HANDLE_FLAG_INHERIT, IMAGE_FILE_MACHINE_AMD64,
    IOCTL_AFD_BIND, IOCTL_AFD_EVENT_SELECT, IOCTL_AFD_GETSOCKNAME, IOCTL_AFD_LISTEN,
    IOCTL_AFD_POLL, IOCTL_AFD_WINE_ACCEPT, IOCTL_AFD_WINE_ACCEPT_INTO,
    IOCTL_AFD_WINE_ADDRESS_LIST_CHANGE, IOCTL_AFD_WINE_CONNECT, IOCTL_AFD_WINE_CREATE,
    IOCTL_AFD_WINE_DEFER, IOCTL_AFD_WINE_FIONBIO, IOCTL_AFD_WINE_GET_INFO,
    IOCTL_AFD_WINE_GET_IPV6_RECVECN, IOCTL_AFD_WINE_GET_IPV6_RECVTCLASS,
    IOCTL_AFD_WINE_GET_IP_RECVECN, IOCTL_AFD_WINE_GET_IP_RECVTOS,
    IOCTL_AFD_WINE_GET_SO_ACCEPTCONN, IOCTL_AFD_WINE_GET_SO_CONNECT_TIME,
    IOCTL_AFD_WINE_GET_SO_ERROR, IOCTL_AFD_WINE_GET_SO_EXCLUSIVEADDRUSE,
    IOCTL_AFD_WINE_GET_SO_RCVBUF, IOCTL_AFD_WINE_GET_SO_RCVTIMEO,
    IOCTL_AFD_WINE_GET_SO_REUSEADDR, IOCTL_AFD_WINE_GET_SO_SNDBUF,
    IOCTL_AFD_WINE_GET_SO_SNDTIMEO, IOCTL_AFD_WINE_GETPEERNAME, IOCTL_AFD_WINE_MESSAGE_SELECT,
    IOCTL_AFD_WINE_SET_IPV6_RECVECN, IOCTL_AFD_WINE_SET_IPV6_RECVTCLASS,
    IOCTL_AFD_WINE_SET_IP_RECVECN, IOCTL_AFD_WINE_SET_IP_RECVTOS,
    IOCTL_AFD_WINE_SET_SO_EXCLUSIVEADDRUSE, IOCTL_AFD_WINE_SET_SO_RCVBUF,
    IOCTL_AFD_WINE_SET_SO_RCVTIMEO, IOCTL_AFD_WINE_SET_SO_REUSEADDR,
    IOCTL_AFD_WINE_SET_SO_SNDBUF, IOCTL_AFD_WINE_SET_SO_SNDTIMEO, IOCTL_AFD_WINE_SHUTDOWN,
    RecvSocketReply, RecvSocketRequest, ReplyHeader, STATUS_ACCESS_DENIED,
    STATUS_ACCESS_VIOLATION, STATUS_ALERTED, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
    STATUS_CANCELLED, STATUS_CONNECTION_ABORTED, STATUS_CONNECTION_REFUSED,
    STATUS_CONNECTION_RESET, STATUS_DEVICE_NOT_READY, STATUS_HOST_UNREACHABLE,
    STATUS_INVALID_ADDRESS, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_IO_TIMEOUT,
    STATUS_NETWORK_UNREACHABLE, STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED,
    STATUS_OBJECT_TYPE_MISMATCH, STATUS_PENDING, STATUS_PIPE_DISCONNECTED,
    STATUS_SHARING_VIOLATION, STATUS_SUCCESS, STATUS_TIMEOUT, STATUS_TOO_MANY_OPENED_FILES,
    STATUS_UNSUCCESSFUL, SYNCHRONIZE, SendSocketReply, SendSocketRequest, SocketGetEventsReply,
    SocketGetEventsRequest, SocketGetIcmpIdReply, SocketGetIcmpIdRequest,
    SocketSendIcmpIdRequest, TIMEOUT_INFINITE, TcpConnection, TcpConnectionCommon,
    TcpConnectionIpv4, TcpConnectionIpv6, UdpEndpoint, UdpEndpointCommon, UdpEndpointIpv4,
    UdpEndpointIpv6,
};
use crate::standalone::async_io::{
    AsyncCompletionInfo, AsyncEngine, AsyncId, AsyncQueueType,
};
use crate::standalone::completion::CompletionEngine;
use crate::standalone::fd::{FdCore, FdId, FdOwner};
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};
use crate::standalone::process::{ProcessTable, Slab, current_nt_time, resolve_handle};
use crate::standalone::select::{SelectEngine, WaitWakeup, clock_monotonic_ns};
use crate::standalone::sync::SyncEngine;
use crate::standalone::thread::ThreadTable;

pub type SocketId = usize;
type PollReqId = usize;

// Additional NTSTATUS constants matching `include/ntstatus.h`
const STATUS_DEVICE_BUSY: u32 = 0x8000_0011;
const STATUS_NETWORK_BUSY: u32 = 0xC000_00BF;
const STATUS_INVALID_CONNECTION: u32 = 0xC000_0140;
const STATUS_INVALID_ADDRESS_COMPONENT: u32 = 0xC000_0207;
const STATUS_ADDRESS_ALREADY_ASSOCIATED: u32 = 0xC000_0238;
const STATUS_CONNECTION_ACTIVE: u32 = 0xC000_023B;

// `set_win32_error` encoding from `server/thread.h:154`.
#[inline]
const fn win32_error_status(err: u32) -> u32 {
    0xC001_0000 | err
}

// Winsock address families (`include/ws2def.h`)
pub const WS_AF_UNSPEC: i32 = 0;
pub const WS_AF_UNIX: i32 = 1;
pub const WS_AF_INET: i32 = 2;
pub const WS_AF_INET6: i32 = 23;

// Winsock socket types (`include/winsock2.h`)
pub const WS_SOCK_STREAM: i32 = 1;
pub const WS_SOCK_DGRAM: i32 = 2;
pub const WS_SOCK_RAW: i32 = 3;

// Winsock protocols (`include/ws2def.h`, `include/wsipx.h`)
pub const WS_IPPROTO_IP: i32 = 0;
pub const WS_IPPROTO_ICMP: i32 = 1;
pub const WS_IPPROTO_IGMP: i32 = 2;
pub const WS_IPPROTO_IPV4: i32 = 4;
pub const WS_IPPROTO_TCP: i32 = 6;
pub const WS_IPPROTO_UDP: i32 = 17;
pub const WS_IPPROTO_IPV6: i32 = 41;
pub const WS_IPPROTO_ICMPV6: i32 = 58;
pub const WS_IPPROTO_RAW: i32 = 255;
const WS_NSPROTO_IPX: i32 = 1000;

// Shutdown modes (`include/winsock2.h`)
pub const SD_RECEIVE: u32 = 0;
pub const SD_SEND: u32 = 1;
pub const SD_BOTH: u32 = 2;

// `SERVER_SOCKET_RECV_*` (`include/wine/server_protocol.h`)
pub const SERVER_SOCKET_RECV_TOS: u32 = 0x0000_0001;
pub const SERVER_SOCKET_RECV_TCLASS: u32 = 0x0000_0002;
pub const SERVER_SOCKET_RECV_ECN: u32 = 0x0000_0004;

// `SERVER_SOCKET_IO_*` (`include/wine/server_protocol.h`)
pub const SERVER_SOCKET_IO_FORCE_ASYNC: u32 = 0x01;
pub const SERVER_SOCKET_IO_SYSTEM: u32 = 0x02;

// `enum afd_poll_bit` (`include/wine/afd.h`)
pub const AFD_POLL_BIT_READ: usize = 0;
pub const AFD_POLL_BIT_OOB: usize = 1;
pub const AFD_POLL_BIT_WRITE: usize = 2;
pub const AFD_POLL_BIT_HUP: usize = 3;
pub const AFD_POLL_BIT_RESET: usize = 4;
pub const AFD_POLL_BIT_CLOSE: usize = 5;
pub const AFD_POLL_BIT_CONNECT: usize = 6;
pub const AFD_POLL_BIT_ACCEPT: usize = 7;
pub const AFD_POLL_BIT_CONNECT_ERR: usize = 8;
pub const AFD_POLL_BIT_COUNT: usize = 13;

// `MIB_TCP_STATE` (`include/tcpmib.h`)
pub const MIB_TCP_STATE_CLOSED: u32 = 1;
pub const MIB_TCP_STATE_LISTEN: u32 = 2;
pub const MIB_TCP_STATE_SYN_SENT: u32 = 3;
pub const MIB_TCP_STATE_SYN_RCVD: u32 = 4;
pub const MIB_TCP_STATE_ESTAB: u32 = 5;
pub const MIB_TCP_STATE_FIN_WAIT1: u32 = 6;
pub const MIB_TCP_STATE_FIN_WAIT2: u32 = 7;
pub const MIB_TCP_STATE_CLOSE_WAIT: u32 = 8;
pub const MIB_TCP_STATE_CLOSING: u32 = 9;
pub const MIB_TCP_STATE_LAST_ACK: u32 = 10;
pub const MIB_TCP_STATE_TIME_WAIT: u32 = 11;

// Winsock error codes (`include/winerror.h`)
const WSABASEERR: u32 = 10000;
const WSAEINTR: u32 = WSABASEERR + 4;
const WSAEBADF: u32 = WSABASEERR + 9;
const WSAEACCES: u32 = WSABASEERR + 13;
const WSAEFAULT: u32 = WSABASEERR + 14;
const WSAEINVAL: u32 = WSABASEERR + 22;
const WSAEMFILE: u32 = WSABASEERR + 24;
const WSAEWOULDBLOCK: u32 = WSABASEERR + 35;
const WSAEALREADY: u32 = WSABASEERR + 37;
const WSAENOTSOCK: u32 = WSABASEERR + 38;
const WSAEDESTADDRREQ: u32 = WSABASEERR + 39;
const WSAEMSGSIZE: u32 = WSABASEERR + 40;
const WSAEPROTOTYPE: u32 = WSABASEERR + 41;
const WSAENOPROTOOPT: u32 = WSABASEERR + 42;
const WSAEPROTONOSUPPORT: u32 = WSABASEERR + 43;
const WSAESOCKTNOSUPPORT: u32 = WSABASEERR + 44;
const WSAEOPNOTSUPP: u32 = WSABASEERR + 45;
const WSAEPFNOSUPPORT: u32 = WSABASEERR + 46;
const WSAEAFNOSUPPORT: u32 = WSABASEERR + 47;
const WSAEADDRINUSE: u32 = WSABASEERR + 48;
const WSAEADDRNOTAVAIL: u32 = WSABASEERR + 49;
const WSAENETDOWN: u32 = WSABASEERR + 50;
const WSAENETUNREACH: u32 = WSABASEERR + 51;
const WSAENETRESET: u32 = WSABASEERR + 52;
const WSAECONNABORTED: u32 = WSABASEERR + 53;
const WSAECONNRESET: u32 = WSABASEERR + 54;
const WSAENOBUFS: u32 = WSABASEERR + 55;
const WSAEISCONN: u32 = WSABASEERR + 56;
const WSAENOTCONN: u32 = WSABASEERR + 57;
const WSAESHUTDOWN: u32 = WSABASEERR + 58;
const WSAETOOMANYREFS: u32 = WSABASEERR + 59;
const WSAETIMEDOUT: u32 = WSABASEERR + 60;
const WSAECONNREFUSED: u32 = WSABASEERR + 61;
const WSAELOOP: u32 = WSABASEERR + 62;
const WSAENAMETOOLONG: u32 = WSABASEERR + 63;
const WSAEHOSTDOWN: u32 = WSABASEERR + 64;
const WSAEHOSTUNREACH: u32 = WSABASEERR + 65;
const WSAENOTEMPTY: u32 = WSABASEERR + 66;
const WSAEUSERS: u32 = WSABASEERR + 68;
const WSAEDQUOT: u32 = WSABASEERR + 69;
const WSAESTALE: u32 = WSABASEERR + 70;
const WSAEREMOTE: u32 = WSABASEERR + 71;

// Linux socket constants matching `netinet/in.h`, `netinet/tcp.h`
const TCP_USER_TIMEOUT_OPT: libc::c_int = 18;
const TCP_INFO_OPT: libc::c_int = 11;
const IP_MTU_DISCOVER_OPT: libc::c_int = 10;
const IP_PMTUDISC_DONT_VAL: libc::c_int = 0;
const IP_PMTUDISC_DO_VAL: libc::c_int = 2;
const IP_RECVTOS_OPT: libc::c_int = 13;
const IPV6_MTU_DISCOVER_OPT: libc::c_int = 23;
const IPV6_PMTUDISC_DONT_VAL: libc::c_int = 0;
const IPV6_PMTUDISC_DO_VAL: libc::c_int = 2;
const IPV6_V6ONLY_OPT: libc::c_int = 26;
const IPV6_RECVTCLASS_OPT: libc::c_int = 66;

const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;
const MAX_ICMP_HISTORY_LENGTH: usize = 8;
const MIN_RCVBUF: u32 = 65536;
const MAGIC_LOOPBACK_ADDR: [u8; 4] = [127, 12, 34, 56];

const WS_SOCKADDR_IN_SIZE: usize = 16;
const WS_SOCKADDR_IN6_SIZE: usize = 28;
const WS_SOCKADDR_UN_SIZE: usize = 110;
const MAX_WS_SOCKADDR_SIZE: usize = WS_SOCKADDR_UN_SIZE;

const AFD_CREATE_PARAMS_SIZE: usize = 16;
const AFD_ACCEPT_INTO_PARAMS_SIZE: usize = 12;
const AFD_CONNECT_PARAMS_SIZE: usize = 8;
const AFD_LISTEN_PARAMS_SIZE: usize = 12;
const AFD_EVENT_SELECT_64_SIZE: usize = 16;
const AFD_EVENT_SELECT_32_SIZE: usize = 8;
const AFD_MESSAGE_SELECT_PARAMS_SIZE: usize = 16;
const AFD_POLL_HEADER_SIZE: usize = 16;
const AFD_POLL_SOCKET_64_SIZE: usize = 16;
const AFD_POLL_SOCKET_32_SIZE: usize = 12;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum SockState {
    Listening,
    Unconnected,
    Connecting,
    Connected,
    Connectionless,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum SockShutdownType {
    Eof,
    PollHup,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct IcmpEntry {
    icmp_id: u16,
    icmp_seq: u16,
}

#[derive(Debug, Copy, Clone)]
struct BoundAddr {
    family: i32,
    port: u16, // network byte order
    addr: [u8; 16],
    match_any_addr: bool,
    reuse_count: i32, // -1 = exclusive, > 0 = shared count
}

#[derive(Clone)]
struct AcceptReq {
    async_id: AsyncId,
    async_obj: ObjectId,
    accept_sock: Option<SocketId>,
    accepted: bool,
    recv_len: u32,
    local_len: u32,
    out_size: usize,
}

#[derive(Clone)]
struct ConnectReq {
    async_id: AsyncId,
    async_obj: ObjectId,
    send_data: Vec<u8>,
    send_cursor: usize,
}

struct PollSocketEntry {
    sock_id: SocketId,
    handle: u64,
    mask: u32,
    flags: u32,
    status: u32,
}

struct PollReq {
    poll_sock: SocketId,
    async_id: Option<AsyncId>,
    async_obj: Option<ObjectId>,
    orig_timeout: i64,
    exclusive: bool,
    is_64bit: bool,
    pending: bool,
    sockets: Vec<PollSocketEntry>,
}

struct QueuedAsync {
    async_id: AsyncId,
    async_obj: ObjectId,
    is_send: bool,
}

struct SocketObj {
    obj: ObjectId,
    fd_id: FdId,
    state: SockState,
    mask: u32,
    pending_events: u32,
    reported_events: u32,
    proto: u16,
    sock_type: u16,
    family: u16,
    event: Option<ObjectId>,
    window: u32,
    message: u32,
    wparam: u32,
    errors: [i32; AFD_POLL_BIT_COUNT],
    connect_time: i64,
    deferred: Option<(SocketId, ObjectId)>,
    read_q: VecDeque<QueuedAsync>,
    write_q: VecDeque<QueuedAsync>,
    accept_list: VecDeque<AcceptReq>,
    accept_pending_listener: Option<(SocketId, AsyncId)>,
    accept_recv_req: Option<AcceptReq>,
    connect_req: Option<ConnectReq>,
    main_poll: Option<PollReqId>,
    addr: [u8; MAX_WS_SOCKADDR_SIZE],
    addr_len: usize,
    peer_addr: [u8; MAX_WS_SOCKADDR_SIZE],
    peer_addr_len: usize,
    rcvbuf: u32,
    sndbuf: u32,
    rcvtimeo: u32,
    sndtimeo: u32,
    icmp_fixup: VecDeque<IcmpEntry>,
    bound_addrs: [Option<usize>; 2],
    ctrlrecv_options: u32,
    rd_shutdown: bool,
    wr_shutdown: bool,
    wr_shutdown_pending: bool,
    hangup: bool,
    aborted: bool,
    nonblocking: bool,
    bound: bool,
    reset: bool,
    reuseaddr: bool,
    exclusiveaddruse: bool,
}

/// Snapshot of `WSAAsyncSelect` state stored by `IOCTL_AFD_WINE_MESSAGE_SELECT`.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct MessageSelectState {
    pub window: u32,
    pub message: u32,
    pub wparam: u32,
    pub mask: u32,
}

/// Pending `WSAAsyncSelect` window message emitted after `on_poll_event`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SocketPostMsg {
    pub window: u32,
    pub message: u32,
    pub wparam: u64,
    pub lparam: u64,
}

const FD_READ: u32 = 0x0000_0001;
const FD_WRITE: u32 = 0x0000_0002;
const FD_OOB: u32 = 0x0000_0004;
const FD_ACCEPT: u32 = 0x0000_0008;
const FD_CONNECT: u32 = 0x0000_0010;
const FD_CLOSE: u32 = 0x0000_0020;

const EVENT_BITORDER: [usize; 9] = [
    AFD_POLL_BIT_CONNECT,
    AFD_POLL_BIT_CONNECT_ERR,
    AFD_POLL_BIT_ACCEPT,
    AFD_POLL_BIT_OOB,
    AFD_POLL_BIT_READ,
    AFD_POLL_BIT_WRITE,
    AFD_POLL_BIT_RESET,
    AFD_POLL_BIT_HUP,
    AFD_POLL_BIT_CLOSE,
];

fn afd_poll_flag_to_win32(flags: u32) -> u32 {
    const MAP: [u32; 9] = [
        FD_READ,    // READ
        FD_OOB,     // OOB
        FD_WRITE,   // WRITE
        FD_CLOSE,   // HUP
        FD_CLOSE,   // RESET
        0,          // CLOSE
        FD_CONNECT, // CONNECT
        FD_ACCEPT,  // ACCEPT
        FD_CONNECT, // CONNECT_ERR
    ];
    let mut ret = 0u32;
    for (i, &bit) in MAP.iter().enumerate() {
        if (flags & (1u32 << i)) != 0 {
            ret |= bit;
        }
    }
    ret
}

pub struct SocketEngine {
    device_obj: Option<ObjectId>,
    sockets: Slab<SocketObj>,
    bound_addrs: Slab<BoundAddr>,
    poll_reqs: Slab<PollReq>,
    poll_order: Vec<PollReqId>,
}

impl Default for SocketEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn is_machine_64bit(machine: u16) -> bool {
    matches!(machine, IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64)
}

#[inline]
fn is_tcp_family_type(family: i32, sock_type: i32) -> bool {
    sock_type == WS_SOCK_STREAM && (family == WS_AF_INET || family == WS_AF_INET6)
}

fn detect_sock_shutdown_type() -> SockShutdownType {
    static MODE: OnceLock<SockShutdownType> = OnceLock::new();
    *MODE.get_or_init(|| {
        let mut fds = [-1i32; 2];
        let ret = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if ret != 0 {
            return SockShutdownType::Eof;
        }
        let mode = unsafe {
            if libc::shutdown(fds[0], libc::SHUT_WR) != 0 {
                SockShutdownType::Eof
            } else {
                let mut pfd = libc::pollfd {
                    fd: fds[1],
                    events: libc::POLLIN,
                    revents: 0,
                };
                let n = libc::poll(&mut pfd, 1, 1);
                if n == 1 && (pfd.revents & libc::POLLHUP) != 0 {
                    SockShutdownType::PollHup
                } else {
                    SockShutdownType::Eof
                }
            }
        };
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        mode
    })
}

pub fn sock_id_from_obj(store: &ObjectStore, obj: ObjectId) -> Result<SocketId, u32> {
    let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    match hdr.kind {
        ObjectKind::Socket(id) => Ok(id),
        _ => Err(STATUS_OBJECT_TYPE_MISMATCH),
    }
}

fn resolve_socket_handle(
    store: &ObjectStore,
    procs: &ProcessTable,
    threads: &ThreadTable,
    cur_tid: u32,
    handle: u32,
    required_access: u32,
) -> Result<(SocketId, ObjectId), u32> {
    let (obj, access) = resolve_handle(procs, threads, cur_tid, handle)?;
    if required_access != 0 && (access & required_access) != required_access {
        return Err(STATUS_ACCESS_DENIED);
    }
    let sid = sock_id_from_obj(store, obj)?;
    Ok((sid, obj))
}

fn resolve_event_handle(
    store: &ObjectStore,
    procs: &ProcessTable,
    threads: &ThreadTable,
    cur_tid: u32,
    handle: u32,
    required_access: u32,
) -> Result<ObjectId, u32> {
    let (obj, access) = resolve_handle(procs, threads, cur_tid, handle)?;
    let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    if !matches!(hdr.kind, ObjectKind::Event(_)) {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    }
    if required_access != 0 && (access & required_access) != required_access {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(obj)
}

fn sock_get_error(err: i32) -> u32 {
    match err {
        0 => 0,
        libc::EINTR => WSAEINTR,
        libc::EBADF => WSAEBADF,
        libc::EPERM | libc::EACCES => WSAEACCES,
        libc::EFAULT => WSAEFAULT,
        libc::EINVAL => WSAEINVAL,
        libc::EMFILE => WSAEMFILE,
        libc::EINPROGRESS | libc::EWOULDBLOCK => WSAEWOULDBLOCK,
        libc::EALREADY => WSAEALREADY,
        libc::ENOTSOCK => WSAENOTSOCK,
        libc::EDESTADDRREQ => WSAEDESTADDRREQ,
        libc::EMSGSIZE => WSAEMSGSIZE,
        libc::EPROTOTYPE => WSAEPROTOTYPE,
        libc::ENOPROTOOPT => WSAENOPROTOOPT,
        libc::EPROTONOSUPPORT => WSAEPROTONOSUPPORT,
        libc::ESOCKTNOSUPPORT => WSAESOCKTNOSUPPORT,
        libc::EOPNOTSUPP => WSAEOPNOTSUPP,
        libc::EPFNOSUPPORT => WSAEPFNOSUPPORT,
        libc::EAFNOSUPPORT => WSAEAFNOSUPPORT,
        libc::EADDRINUSE => WSAEADDRINUSE,
        libc::EADDRNOTAVAIL => WSAEADDRNOTAVAIL,
        libc::ENETDOWN => WSAENETDOWN,
        libc::ENETUNREACH => WSAENETUNREACH,
        libc::ENETRESET => WSAENETRESET,
        libc::ECONNABORTED => WSAECONNABORTED,
        libc::EPIPE | libc::ECONNRESET => WSAECONNRESET,
        libc::ENOBUFS => WSAENOBUFS,
        libc::EISCONN => WSAEISCONN,
        libc::ENOTCONN => WSAENOTCONN,
        libc::ESHUTDOWN => WSAESHUTDOWN,
        libc::ETOOMANYREFS => WSAETOOMANYREFS,
        libc::ETIMEDOUT => WSAETIMEDOUT,
        libc::ECONNREFUSED => WSAECONNREFUSED,
        libc::ELOOP => WSAELOOP,
        libc::ENAMETOOLONG => WSAENAMETOOLONG,
        libc::EHOSTDOWN => WSAEHOSTDOWN,
        libc::EHOSTUNREACH => WSAEHOSTUNREACH,
        libc::ENOTEMPTY => WSAENOTEMPTY,
        libc::EUSERS => WSAEUSERS,
        libc::EDQUOT => WSAEDQUOT,
        libc::ESTALE => WSAESTALE,
        libc::EREMOTE => WSAEREMOTE,
        _ => WSAEFAULT,
    }
}

pub fn sock_get_ntstatus(err: i32) -> u32 {
    match err {
        0 => STATUS_SUCCESS,
        libc::EBADF => STATUS_INVALID_HANDLE,
        libc::EBUSY => STATUS_DEVICE_BUSY,
        libc::EPERM | libc::EACCES => STATUS_ACCESS_DENIED,
        libc::EFAULT => STATUS_ACCESS_VIOLATION,
        libc::EINVAL => STATUS_INVALID_PARAMETER,
        libc::ENFILE | libc::EMFILE => STATUS_TOO_MANY_OPENED_FILES,
        libc::EINPROGRESS | libc::EWOULDBLOCK => STATUS_DEVICE_NOT_READY,
        libc::EALREADY => STATUS_NETWORK_BUSY,
        libc::ENOTSOCK => STATUS_OBJECT_TYPE_MISMATCH,
        libc::EDESTADDRREQ => STATUS_INVALID_PARAMETER,
        libc::EMSGSIZE => STATUS_BUFFER_OVERFLOW,
        libc::EPROTONOSUPPORT
        | libc::ESOCKTNOSUPPORT
        | libc::EPFNOSUPPORT
        | libc::EAFNOSUPPORT
        | libc::EPROTOTYPE
        | libc::EOPNOTSUPP => STATUS_NOT_SUPPORTED,
        libc::ENOPROTOOPT => STATUS_INVALID_PARAMETER,
        libc::EADDRINUSE => STATUS_SHARING_VIOLATION,
        libc::ENODEV | libc::EADDRNOTAVAIL => STATUS_INVALID_ADDRESS_COMPONENT,
        libc::ECONNREFUSED => STATUS_CONNECTION_REFUSED,
        libc::ESHUTDOWN => STATUS_PIPE_DISCONNECTED,
        libc::ENOTCONN => STATUS_INVALID_CONNECTION,
        libc::ETIMEDOUT => STATUS_IO_TIMEOUT,
        libc::ENETUNREACH => STATUS_NETWORK_UNREACHABLE,
        libc::EHOSTUNREACH => STATUS_HOST_UNREACHABLE,
        libc::ENETDOWN => STATUS_NETWORK_BUSY,
        libc::EPIPE | libc::ECONNRESET => STATUS_CONNECTION_RESET,
        libc::ECONNABORTED => STATUS_CONNECTION_ABORTED,
        libc::EISCONN => STATUS_CONNECTION_ACTIVE,
        _ => STATUS_UNSUCCESSFUL,
    }
}

fn get_unix_family(family: i32) -> i32 {
    match family {
        WS_AF_UNSPEC => libc::AF_UNSPEC,
        WS_AF_UNIX => libc::AF_UNIX,
        WS_AF_INET => libc::AF_INET,
        WS_AF_INET6 => libc::AF_INET6,
        _ => -1,
    }
}

fn get_unix_type(sock_type: i32) -> i32 {
    match sock_type {
        WS_SOCK_STREAM => libc::SOCK_STREAM,
        WS_SOCK_DGRAM => libc::SOCK_DGRAM,
        WS_SOCK_RAW => libc::SOCK_RAW,
        _ => -1,
    }
}

fn get_unix_protocol(_family: i32, protocol: i32) -> i32 {
    if (WS_NSPROTO_IPX..=WS_NSPROTO_IPX + 255).contains(&protocol) {
        return protocol;
    }
    match protocol {
        WS_IPPROTO_IP => libc::IPPROTO_IP,
        WS_IPPROTO_ICMP => libc::IPPROTO_ICMP,
        WS_IPPROTO_IGMP => libc::IPPROTO_IGMP,
        WS_IPPROTO_IPV4 => libc::IPPROTO_IPIP,
        WS_IPPROTO_TCP => libc::IPPROTO_TCP,
        WS_IPPROTO_UDP => libc::IPPROTO_UDP,
        WS_IPPROTO_IPV6 => libc::IPPROTO_IPV6,
        WS_IPPROTO_ICMPV6 => libc::IPPROTO_ICMPV6,
        WS_IPPROTO_RAW => libc::IPPROTO_RAW,
        _ => -1,
    }
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

fn setsockopt_int(fd: RawFd, level: i32, optname: i32, value: i32) -> i32 {
    unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            &value as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    }
}

fn getsockopt_int(fd: RawFd, level: i32, optname: i32) -> Option<i32> {
    let mut val: i32 = 0;
    let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            level,
            optname,
            &mut val as *mut i32 as *mut libc::c_void,
            &mut len,
        )
    };
    if ret == 0 { Some(val) } else { None }
}

fn set_dont_fragment(fd: RawFd, level: i32, enable: bool) {
    let (optname, val) = if level == libc::IPPROTO_IP {
        (
            IP_MTU_DISCOVER_OPT,
            if enable {
                IP_PMTUDISC_DO_VAL
            } else {
                IP_PMTUDISC_DONT_VAL
            },
        )
    } else {
        (
            IPV6_MTU_DISCOVER_OPT,
            if enable {
                IPV6_PMTUDISC_DO_VAL
            } else {
                IPV6_PMTUDISC_DONT_VAL
            },
        )
    };
    let _ = setsockopt_int(fd, level, optname, val);
}

fn reset_tcp_user_timeout(fd: RawFd) {
    let _ = setsockopt_int(fd, libc::IPPROTO_TCP, TCP_USER_TIMEOUT_OPT, 0);
}

fn is_oobinline(fds: &FdCore, fd_id: FdId) -> bool {
    let Some(raw_fd) = fds.get_unix_fd(fd_id) else {
        return false;
    };
    getsockopt_int(raw_fd, libc::SOL_SOCKET, libc::SO_OOBINLINE).is_some_and(|v| v != 0)
}

fn check_fd_events(fds: &FdCore, fd_id: FdId, events: i16) -> bool {
    let Some(raw_fd) = fds.get_unix_fd(fd_id) else {
        return false;
    };
    let mut pfd = libc::pollfd {
        fd: raw_fd,
        events,
        revents: 0,
    };
    let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
    ret > 0 && (pfd.revents & events) != 0
}

fn sockaddr_from_unix(
    storage: &libc::sockaddr_storage,
    wsaddr: &mut [u8],
) -> Option<usize> {
    wsaddr.fill(0);
    match storage.ss_family as i32 {
        libc::AF_INET => {
            if wsaddr.len() < WS_SOCKADDR_IN_SIZE {
                return None;
            }
            let sin = unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
            wsaddr[0..2].copy_from_slice(&(WS_AF_INET as i16).to_ne_bytes());
            wsaddr[2..4].copy_from_slice(&sin.sin_port.to_ne_bytes());
            wsaddr[4..8].copy_from_slice(&sin.sin_addr.s_addr.to_ne_bytes());
            Some(WS_SOCKADDR_IN_SIZE)
        }
        libc::AF_INET6 => {
            if wsaddr.len() < WS_SOCKADDR_IN6_SIZE {
                return None;
            }
            let sin6 = unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in6) };
            wsaddr[0..2].copy_from_slice(&(WS_AF_INET6 as i16).to_ne_bytes());
            wsaddr[2..4].copy_from_slice(&sin6.sin6_port.to_ne_bytes());
            wsaddr[4..8].copy_from_slice(&sin6.sin6_flowinfo.to_ne_bytes());
            wsaddr[8..24].copy_from_slice(&sin6.sin6_addr.s6_addr);
            wsaddr[24..28].copy_from_slice(&sin6.sin6_scope_id.to_ne_bytes());
            Some(WS_SOCKADDR_IN6_SIZE)
        }
        libc::AF_UNSPEC => Some(0),
        _ => None,
    }
}

fn sockaddr_to_unix(
    wsaddr: &[u8],
) -> Option<(libc::sockaddr_storage, libc::socklen_t)> {
    if wsaddr.len() < 2 {
        return None;
    }
    let family = u16::from_ne_bytes([wsaddr[0], wsaddr[1]]) as i32;
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match family {
        WS_AF_INET => {
            if wsaddr.len() < WS_SOCKADDR_IN_SIZE {
                return None;
            }
            let sin = unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = u16::from_ne_bytes([wsaddr[2], wsaddr[3]]);
            sin.sin_addr.s_addr = u32::from_ne_bytes([wsaddr[4], wsaddr[5], wsaddr[6], wsaddr[7]]);
            Some((storage, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t))
        }
        WS_AF_INET6 => {
            if wsaddr.len() < WS_SOCKADDR_IN6_SIZE {
                return None;
            }
            let sin6 = unsafe { &mut *(&mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = u16::from_ne_bytes([wsaddr[2], wsaddr[3]]);
            sin6.sin6_flowinfo = u32::from_ne_bytes([wsaddr[4], wsaddr[5], wsaddr[6], wsaddr[7]]);
            sin6.sin6_addr.s6_addr.copy_from_slice(&wsaddr[8..24]);
            sin6.sin6_scope_id = u32::from_ne_bytes([wsaddr[24], wsaddr[25], wsaddr[26], wsaddr[27]]);
            Some((storage, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t))
        }
        WS_AF_UNSPEC => match wsaddr.len() {
            WS_SOCKADDR_IN6_SIZE => {
                Some((storage, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t))
            }
            _ => Some((storage, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)),
        },
        _ => None,
    }
}

fn unix_sockaddr_any(ws_family: i32) -> Option<(libc::sockaddr_storage, libc::socklen_t)> {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match ws_family {
        WS_AF_INET => {
            storage.ss_family = libc::AF_INET as libc::sa_family_t;
            Some((storage, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t))
        }
        WS_AF_INET6 => {
            storage.ss_family = libc::AF_INET6 as libc::sa_family_t;
            Some((storage, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t))
        }
        WS_AF_UNIX => {
            storage.ss_family = libc::AF_UNIX as libc::sa_family_t;
            Some((storage, std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t))
        }
        _ => None,
    }
}

fn bound_key_from_unix(storage: &libc::sockaddr_storage) -> Option<(i32, u16, [u8; 16])> {
    match storage.ss_family as i32 {
        libc::AF_INET => {
            let sin = unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
            let mut bytes = [0u8; 16];
            bytes[0..4].copy_from_slice(&sin.sin_addr.s_addr.to_ne_bytes());
            Some((libc::AF_INET, sin.sin_port, bytes))
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in6) };
            Some((libc::AF_INET6, sin6.sin6_port, sin6.sin6_addr.s6_addr))
        }
        _ => None,
    }
}

fn is_any_bound(family: i32, addr: &[u8; 16]) -> bool {
    if family == libc::AF_INET {
        addr[0..4] == [0; 4]
    } else if family == libc::AF_INET6 {
        *addr == [0; 16]
    } else {
        false
    }
}

fn ipv4_from_v6_bound(addr: &[u8; 16], port: u16, map_unspec: bool) -> Option<(i32, u16, [u8; 16])> {
    if map_unspec && *addr == [0; 16] {
        return Some((libc::AF_INET, port, [0; 16]));
    }
    let is_v4compat = addr[0..12] == [0; 12] && !(*addr == [0; 16] || (addr[12..15] == [0; 3] && addr[15] == 1));
    let is_v4mapped = addr[0..10] == [0; 10] && addr[10] == 0xff && addr[11] == 0xff;
    if is_v4compat || is_v4mapped {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&addr[12..16]);
        return Some((libc::AF_INET, port, out));
    }
    None
}

fn bound_addrs_match(
    a_fam: i32,
    a_port: u16,
    a_addr: &[u8; 16],
    a_any: bool,
    b: &BoundAddr,
) -> bool {
    if a_fam != b.family || a_port != b.port {
        return false;
    }
    if a_any || b.match_any_addr {
        return true;
    }
    if a_fam == libc::AF_INET {
        a_addr[0..4] == b.addr[0..4]
    } else {
        *a_addr == b.addr
    }
}

fn tcp_state_to_mib_state(state: u8) -> u32 {
    match state {
        1 => MIB_TCP_STATE_ESTAB,
        2 => MIB_TCP_STATE_SYN_SENT,
        3 => MIB_TCP_STATE_SYN_RCVD,
        4 => MIB_TCP_STATE_FIN_WAIT1,
        5 => MIB_TCP_STATE_FIN_WAIT2,
        6 => MIB_TCP_STATE_TIME_WAIT,
        7 => MIB_TCP_STATE_CLOSED,
        8 => MIB_TCP_STATE_CLOSE_WAIT,
        9 => MIB_TCP_STATE_LAST_ACK,
        10 => MIB_TCP_STATE_LISTEN,
        11 => MIB_TCP_STATE_CLOSING,
        _ => MIB_TCP_STATE_CLOSED,
    }
}

fn get_tcp_socket_state(fd: RawFd) -> u32 {
    // On Linux, `struct tcp_info` starts with `u8 tcpi_state`.
    let mut buf = [0u8; 256];
    let mut len = buf.len() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_INFO_OPT,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if ret == 0 && len >= 1 {
        tcp_state_to_mib_state(buf[0])
    } else {
        MIB_TCP_STATE_ESTAB
    }
}

fn timeout_nt_to_mono_ns(timeout: i64) -> Option<i64> {
    if timeout == 0 || timeout == TIMEOUT_INFINITE {
        return None;
    }
    if timeout < 0 {
        let rel_ns = timeout.checked_neg()?.saturating_mul(100);
        Some(clock_monotonic_ns().saturating_add(rel_ns))
    } else {
        let now_nt = current_nt_time();
        let diff_ticks = timeout.saturating_sub(now_nt).max(0);
        Some(clock_monotonic_ns().saturating_add(diff_ticks.saturating_mul(100)))
    }
}

fn read_u32_ne(buf: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_i32_ne(buf: &[u8], off: usize) -> i32 {
    i32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_i64_ne(buf: &[u8], off: usize) -> i64 {
    i64::from_ne_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn read_u64_ne(buf: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn pod_slice_to_bytes<T>(items: &[T]) -> Vec<u8> {
    let byte_len = std::mem::size_of_val(items);
    if byte_len == 0 {
        return Vec::new();
    }
    let mut out = vec![0u8; byte_len];
    unsafe {
        std::ptr::copy_nonoverlapping(items.as_ptr().cast::<u8>(), out.as_mut_ptr(), byte_len);
    }
    out
}

fn release_async_ref(
    async_obj: ObjectId,
    async_io: &mut AsyncEngine,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    completions: &mut CompletionEngine,
) {
    async_io.release_async_obj_ref(async_obj, store, sync, select, completions);
}

fn release_event_ref(event_obj: ObjectId, store: &mut ObjectStore, sync: &mut SyncEngine) {
    if let Some(removed) = store.release(event_obj) {
        sync.destroy_object(&removed.kind);
    }
}

impl SocketEngine {
    pub fn new() -> Self {
        let _ = detect_sock_shutdown_type();
        Self {
            device_obj: None,
            sockets: Slab::default(),
            bound_addrs: Slab::default(),
            poll_reqs: Slab::default(),
            poll_order: Vec::new(),
        }
    }

    pub fn device_obj(&self) -> Option<ObjectId> {
        self.device_obj
    }

    pub fn set_device_obj(&mut self, obj: ObjectId) {
        self.device_obj = Some(obj);
    }

    pub fn sock_fd_id(&self, sock_id: SocketId) -> Option<FdId> {
        self.sockets.get(sock_id).map(|s| s.fd_id)
    }

    pub fn sock_obj(&self, sock_id: SocketId) -> Option<ObjectId> {
        self.sockets.get(sock_id).map(|s| s.obj)
    }

    /// Reselects epoll interest for `fd_id` if it belongs to a socket (used after
    /// `AsyncEngine::handle_set_async_direct_result_with_fd` returns `Some(fd_id)`).
    pub fn reselect_by_fd(&self, fd_id: FdId, fds: &mut FdCore, async_io: &AsyncEngine) {
        if let Some(FdOwner::Socket(sock_id)) = fds.owner(fd_id) {
            self.reselect(sock_id, fds, async_io);
        }
    }

    pub fn message_select_state(&self, sock_id: SocketId) -> Option<MessageSelectState> {
        let s = self.sockets.get(sock_id)?;
        Some(MessageSelectState {
            window: s.window,
            message: s.message,
            wparam: s.wparam,
            mask: s.mask,
        })
    }

    /// Collects `WSAAsyncSelect` messages matching `pending_events & mask` and clears
    /// `pending_events`, matching Wine C `post_sock_messages` (`server/sock.c:875-899`).
    pub fn drain_pending_messages(
        &mut self,
        sock_id: SocketId,
        fds: &mut FdCore,
        async_io: &AsyncEngine,
    ) -> Vec<SocketPostMsg> {
        let msgs = {
            let Some(s) = self.sockets.get_mut(sock_id) else {
                return Vec::new();
            };
            if s.window == 0 {
                return Vec::new();
            }
            let events = s.pending_events & s.mask;
            if events == 0 {
                return Vec::new();
            }
            let mut out = Vec::new();
            for &event in &EVENT_BITORDER {
                let bit = 1u32 << event;
                if (events & bit) != 0 {
                    let lparam = if event == AFD_POLL_BIT_RESET {
                        FD_CLOSE | (WSAECONNABORTED << 16)
                    } else {
                        afd_poll_flag_to_win32(bit) | (sock_get_error(s.errors[event]) << 16)
                    };
                    out.push(SocketPostMsg {
                        window: s.window,
                        message: s.message,
                        wparam: s.wparam as u64,
                        lparam: lparam as u64,
                    });
                }
            }
            s.pending_events = 0;
            out
        };
        self.reselect(sock_id, fds, async_io);
        msgs
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn create_connected_unix_for_test(
        &mut self,
        raw_fd: RawFd,
        tid: u32,
        fds: &mut FdCore,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
    ) -> (u32, SocketId, FdId) {
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let fd_id = fds.create_anonymous_fd(owned, FdOwner::Socket(0), 0, false, sync);
        let (sock_id, sock_obj) = self.create_socket_with_fd(fd_id, store);
        fds.set_owner(fd_id, FdOwner::Socket(sock_id));
        if let Some(s) = self.sockets.get_mut(sock_id) {
            s.state = SockState::Connected;
            s.sock_type = WS_SOCK_STREAM as u16;
            s.family = WS_AF_INET as u16;
            s.nonblocking = true;
        }
        let pid = threads.get(tid).unwrap().pid;
        let handle = procs
            .get_mut(pid)
            .unwrap()
            .handles
            .alloc(sock_obj, crate::protocol::GENERIC_ALL, 0)
            .unwrap();
        (handle, sock_id, fd_id)
    }

    /// Creates an uninitialized socket object backed by a pseudo FD, matching
    /// Wine C `socket_device_open_file` (`server/sock.c:4268-4281`).
    /// Used for `\Device\Afd\Endpoint` and `\Device\Afd\AsyncConnectHlp`.
    /// Returns `ObjectId` holding the caller's initial refcount of 1.
    pub fn open_socket_endpoint(
        &mut self,
        options: u32,
        fds: &mut FdCore,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
    ) -> Result<ObjectId, u32> {
        let fd_id = fds.alloc_pseudo_fd(FdOwner::Socket(0), options, sync);
        let sock_id = self.sockets.insert(SocketObj {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            fd_id,
            state: SockState::Unconnected,
            mask: 0,
            pending_events: 0,
            reported_events: 0,
            proto: 0,
            sock_type: 0,
            family: 0,
            event: None,
            window: 0,
            message: 0,
            wparam: 0,
            errors: [0; AFD_POLL_BIT_COUNT],
            connect_time: 0,
            deferred: None,
            read_q: VecDeque::new(),
            write_q: VecDeque::new(),
            accept_list: VecDeque::new(),
            accept_pending_listener: None,
            accept_recv_req: None,
            connect_req: None,
            main_poll: None,
            addr: [0; MAX_WS_SOCKADDR_SIZE],
            addr_len: 0,
            peer_addr: [0; MAX_WS_SOCKADDR_SIZE],
            peer_addr_len: 0,
            rcvbuf: 0,
            sndbuf: 0,
            rcvtimeo: 0,
            sndtimeo: 0,
            icmp_fixup: VecDeque::new(),
            bound_addrs: [None, None],
            ctrlrecv_options: 0,
            rd_shutdown: false,
            wr_shutdown: false,
            wr_shutdown_pending: false,
            hangup: false,
            aborted: false,
            nonblocking: false,
            bound: false,
            reset: false,
            reuseaddr: false,
            exclusiveaddruse: false,
        });
        fds.set_owner(fd_id, FdOwner::Socket(sock_id));
        let obj = store.insert(
            ObjectKind::Socket(sock_id),
            ObjectTypeId::File,
            false,
            Vec::new(),
        );
        if let Some(s) = self.sockets.get_mut(sock_id) {
            s.obj = obj;
        }
        Ok(obj)
    }

    fn create_socket_with_fd(
        &mut self,
        fd_id: FdId,
        store: &mut ObjectStore,
    ) -> (SocketId, ObjectId) {
        let sock_id = self.sockets.insert(SocketObj {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            fd_id,
            state: SockState::Unconnected,
            mask: 0,
            pending_events: 0,
            reported_events: 0,
            proto: 0,
            sock_type: 0,
            family: 0,
            event: None,
            window: 0,
            message: 0,
            wparam: 0,
            errors: [0; AFD_POLL_BIT_COUNT],
            connect_time: 0,
            deferred: None,
            read_q: VecDeque::new(),
            write_q: VecDeque::new(),
            accept_list: VecDeque::new(),
            accept_pending_listener: None,
            accept_recv_req: None,
            connect_req: None,
            main_poll: None,
            addr: [0; MAX_WS_SOCKADDR_SIZE],
            addr_len: 0,
            peer_addr: [0; MAX_WS_SOCKADDR_SIZE],
            peer_addr_len: 0,
            rcvbuf: 0,
            sndbuf: 0,
            rcvtimeo: 0,
            sndtimeo: 0,
            icmp_fixup: VecDeque::new(),
            bound_addrs: [None, None],
            ctrlrecv_options: 0,
            rd_shutdown: false,
            wr_shutdown: false,
            wr_shutdown_pending: false,
            hangup: false,
            aborted: false,
            nonblocking: false,
            bound: false,
            reset: false,
            reuseaddr: false,
            exclusiveaddruse: false,
        });
        let obj = store.insert(
            ObjectKind::Socket(sock_id),
            ObjectTypeId::File,
            false,
            Vec::new(),
        );
        if let Some(s) = self.sockets.get_mut(sock_id) {
            s.obj = obj;
        }
        (sock_id, obj)
    }

    #[allow(clippy::too_many_arguments)]
    fn prune_io_queues(
        &mut self,
        sock_id: SocketId,
        fds: &FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) {
        let mut release_list = Vec::new();
        let mut clear_write_events = false;
        let mut run_wr_shutdown = None;

        if let Some(sock) = self.sockets.get_mut(sock_id) {
            let mut keep_read = VecDeque::with_capacity(sock.read_q.len());
            while let Some(item) = sock.read_q.pop_front() {
                let active = async_io
                    .get(item.async_id)
                    .is_some_and(|op| !op.terminated || op.unknown_status);
                if active {
                    keep_read.push_back(item);
                } else if !async_io.handoff_result_ref(item.async_id) {
                    release_list.push(item.async_obj);
                }
            }
            sock.read_q = keep_read;

            let mut keep_write = VecDeque::with_capacity(sock.write_q.len());
            while let Some(item) = sock.write_q.pop_front() {
                let active = async_io
                    .get(item.async_id)
                    .is_some_and(|op| !op.terminated || op.unknown_status);
                if active {
                    keep_write.push_back(item);
                } else {
                    if let Some(op) = async_io.get(item.async_id)
                        && let Some(iosb) = async_io.get_iosb(op.iosb_id)
                        && iosb.status != STATUS_SUCCESS
                        && item.is_send
                    {
                        clear_write_events = true;
                    }
                    if !async_io.handoff_result_ref(item.async_id) {
                        release_list.push(item.async_obj);
                    }
                }
            }
            sock.write_q = keep_write;

            if clear_write_events {
                sock.pending_events &= !AFD_POLL_WRITE;
                sock.reported_events &= !AFD_POLL_WRITE;
            }
            if sock.wr_shutdown_pending && sock.write_q.is_empty() {
                sock.wr_shutdown_pending = false;
                run_wr_shutdown = fds.get_unix_fd(sock.fd_id);
            }
        }

        if let Some(raw_fd) = run_wr_shutdown {
            unsafe {
                let _ = libc::shutdown(raw_fd, libc::SHUT_WR);
            }
        }
        for aobj in release_list {
            release_async_ref(aobj, async_io, store, sync, select, completions);
        }
    }

    fn has_waiting_async(queue: &VecDeque<QueuedAsync>, async_io: &AsyncEngine) -> bool {
        queue
            .iter()
            .any(|item| async_io.get(item.async_id).is_some_and(|op| !op.unknown_status))
    }

    fn head_is_waiting(queue: &VecDeque<QueuedAsync>, async_io: &AsyncEngine) -> bool {
        queue
            .front()
            .and_then(|item| async_io.get(item.async_id))
            .is_some_and(|op| !op.terminated)
    }

    fn poll_flags_from_afd(&self, sock: &SocketObj, flags: u32, fds: &FdCore) -> i32 {
        if sock.state == SockState::Unconnected {
            return -1;
        }
        let mut ev = 0i32;
        if (flags & (AFD_POLL_READ | AFD_POLL_ACCEPT)) != 0 {
            ev |= libc::POLLIN as i32;
        }
        if (flags & AFD_POLL_HUP) != 0 && sock.sock_type as i32 == WS_SOCK_STREAM {
            ev |= libc::POLLIN as i32;
        }
        if (flags & AFD_POLL_OOB) != 0 {
            ev |= if is_oobinline(fds, sock.fd_id) {
                libc::POLLIN as i32
            } else {
                libc::POLLPRI as i32
            };
        }
        if (flags & AFD_POLL_WRITE) != 0 {
            ev |= libc::POLLOUT as i32;
        }
        ev
    }

    fn get_poll_events(&self, sock_id: SocketId, fds: &FdCore, async_io: &AsyncEngine) -> i32 {
        let Some(sock) = self.sockets.get(sock_id) else {
            return -1;
        };
        if sock.sock_type == 0 {
            return -1;
        }
        let mask = sock.mask & !sock.reported_events;
        let mut ev = 0i32;

        for &req_id in &self.poll_order {
            let Some(req) = self.poll_reqs.get(req_id) else {
                continue;
            };
            for entry in &req.sockets {
                if entry.sock_id == sock_id {
                    let pe = self.poll_flags_from_afd(sock, entry.mask, fds);
                    if pe >= 0 {
                        ev |= pe;
                    }
                }
            }
        }

        match sock.state {
            SockState::Unconnected => -1,
            SockState::Connecting => libc::POLLOUT as i32,
            SockState::Listening => {
                if !sock.accept_list.is_empty() || (mask & AFD_POLL_ACCEPT) != 0 {
                    ev |= libc::POLLIN as i32;
                }
                ev
            }
            SockState::Connected | SockState::Connectionless => {
                if sock.hangup && sock.wr_shutdown && !sock.wr_shutdown_pending {
                    return -1;
                }
                if sock.aborted || sock.reset {
                    return -1;
                }

                if sock.accept_recv_req.is_some() {
                    ev |= libc::POLLIN as i32;
                } else if !sock.read_q.is_empty() {
                    if Self::head_is_waiting(&sock.read_q, async_io) {
                        ev |= (libc::POLLIN | libc::POLLPRI) as i32;
                    } else {
                        ev &= !((libc::POLLIN | libc::POLLPRI) as i32);
                    }
                } else {
                    if !sock.hangup {
                        if (mask & AFD_POLL_READ) != 0 {
                            ev |= libc::POLLIN as i32;
                        }
                        if (mask & AFD_POLL_OOB) != 0 {
                            ev |= libc::POLLPRI as i32;
                        }
                    }
                    if sock.state == SockState::Connected
                        && (mask & AFD_POLL_HUP) != 0
                        && (sock.reported_events & AFD_POLL_READ) == 0
                    {
                        ev |= libc::POLLIN as i32;
                    }
                }

                if !sock.write_q.is_empty() {
                    if Self::head_is_waiting(&sock.write_q, async_io) {
                        ev |= libc::POLLOUT as i32;
                    } else {
                        ev &= !(libc::POLLOUT as i32);
                    }
                } else if !sock.wr_shutdown && (mask & AFD_POLL_WRITE) != 0 {
                    ev |= libc::POLLOUT as i32;
                }
                if sock.connect_req.is_some() {
                    ev |= libc::POLLOUT as i32;
                }
                ev
            }
        }
    }

    pub fn reselect(&self, sock_id: SocketId, fds: &mut FdCore, async_io: &AsyncEngine) {
        let Some(sock) = self.sockets.get(sock_id) else {
            return;
        };
        let ev = self.get_poll_events(sock_id, fds, async_io);
        fds.set_poll_events(sock.fd_id, ev);
    }

    fn get_poll_flags(&self, sock: &SocketObj, mut event: i32, fds: &FdCore) -> u32 {
        let mut flags = 0u32;
        if sock.state == SockState::Unconnected {
            event &= !((libc::POLLOUT | libc::POLLHUP) as i32);
        }
        if (event & libc::POLLIN as i32) != 0 {
            if sock.state == SockState::Listening {
                flags |= AFD_POLL_ACCEPT;
            } else {
                flags |= AFD_POLL_READ;
            }
        }
        if (event & libc::POLLPRI as i32) != 0 {
            flags |= if is_oobinline(fds, sock.fd_id) {
                AFD_POLL_READ
            } else {
                AFD_POLL_OOB
            };
        }
        if (event & libc::POLLOUT as i32) != 0 {
            flags |= AFD_POLL_WRITE;
        }
        if sock.state == SockState::Connected {
            flags |= AFD_POLL_CONNECT;
        }
        if (event & libc::POLLHUP as i32) != 0 {
            flags |= AFD_POLL_HUP;
        }
        if (event & libc::POLLERR as i32) != 0 {
            flags |= AFD_POLL_CONNECT_ERR;
        }
        if sock.reset {
            flags |= AFD_POLL_RESET;
        }
        flags
    }

    fn read_sock_error(&mut self, sock_id: SocketId, fds: &FdCore, poll_event: Option<&mut i32>) -> i32 {
        let Some(sock) = self.sockets.get_mut(sock_id) else {
            return 0;
        };
        let error = fds
            .get_unix_fd(sock.fd_id)
            .and_then(|fd| getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_ERROR))
            .unwrap_or(0);

        match sock.state {
            SockState::Unconnected => error,
            SockState::Connecting => {
                if error != 0 {
                    sock.errors[AFD_POLL_BIT_CONNECT_ERR] = error;
                    error
                } else {
                    sock.errors[AFD_POLL_BIT_CONNECT_ERR]
                }
            }
            SockState::Listening => {
                if error != 0 {
                    sock.errors[AFD_POLL_BIT_ACCEPT] = error;
                    error
                } else {
                    sock.errors[AFD_POLL_BIT_ACCEPT]
                }
            }
            SockState::Connectionless => {
                if matches!(error, libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ECONNRESET) {
                    if let Some(ev) = poll_event {
                        *ev &= !(libc::POLLERR as i32);
                    }
                    return 0;
                }
                if error == libc::ECONNRESET || error == libc::EPIPE {
                    sock.reset = true;
                    0
                } else if error != 0 {
                    sock.errors[AFD_POLL_BIT_HUP] = error;
                    error
                } else {
                    sock.errors[AFD_POLL_BIT_HUP]
                }
            }
            SockState::Connected => {
                if error == libc::ECONNRESET || error == libc::EPIPE {
                    sock.reset = true;
                    0
                } else if error != 0 {
                    sock.errors[AFD_POLL_BIT_HUP] = error;
                    error
                } else {
                    sock.errors[AFD_POLL_BIT_HUP]
                }
            }
        }
    }

    fn post_socket_event(
        &mut self,
        sock_id: SocketId,
        event_bit: usize,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let bit = 1u32 << event_bit;
        let ev_to_signal = {
            let Some(sock) = self.sockets.get_mut(sock_id) else {
                return Vec::new();
            };
            if (sock.reported_events & bit) != 0 {
                return Vec::new();
            }
            sock.pending_events |= bit;
            sock.reported_events |= bit;
            if (sock.mask & bit) != 0 {
                sock.event
            } else {
                None
            }
        };
        if let Some(ev_obj) = ev_to_signal
            && let Some(out) = sync.signal_event_object(store, ev_obj)
        {
            return select.notify_object_signaled(out.obj, out.wake_count, store, sync);
        }
        Vec::new()
    }

    fn check_addr_usage(
        &self,
        sock: &SocketObj,
        storage: &libc::sockaddr_storage,
        v6only: bool,
    ) -> Result<(), u32> {
        if !is_tcp_family_type(sock.family as i32, sock.sock_type as i32) {
            return Ok(());
        }
        let Some((fam, port, addr)) = bound_key_from_unix(storage) else {
            return Ok(());
        };
        if port == 0 {
            return Ok(());
        }
        let any = sock.exclusiveaddruse && is_any_bound(fam, &addr);
        for b in self.bound_addrs.slots.iter().flatten() {
            if bound_addrs_match(fam, port, &addr, any, b) && (b.reuse_count == -1 || !sock.reuseaddr)
            {
                return Err(if sock.reuseaddr || b.match_any_addr {
                    STATUS_ACCESS_DENIED
                } else {
                    STATUS_SHARING_VIOLATION
                });
            }
        }
        if sock.family as i32 == WS_AF_INET6 && !v6only && fam == libc::AF_INET6
            && let Some((v4_fam, v4_port, v4_addr)) =
                ipv4_from_v6_bound(&addr, port, sock.exclusiveaddruse)
        {
            let v4_any = sock.exclusiveaddruse && is_any_bound(v4_fam, &v4_addr);
            for b in self.bound_addrs.slots.iter().flatten() {
                if bound_addrs_match(v4_fam, v4_port, &v4_addr, v4_any, b)
                    && (b.reuse_count == -1 || !sock.reuseaddr)
                {
                    return Err(if sock.reuseaddr || b.match_any_addr {
                        STATUS_ACCESS_DENIED
                    } else {
                        STATUS_SHARING_VIOLATION
                    });
                }
            }
        }
        Ok(())
    }

    fn register_bound_addr(
        &mut self,
        exclusiveaddruse: bool,
        reuseaddr: bool,
        fam: i32,
        port: u16,
        addr: [u8; 16],
    ) -> Option<usize> {
        let match_any = exclusiveaddruse && is_any_bound(fam, &addr);
        let existing_idx = self.bound_addrs.slots.iter().enumerate().find_map(|(i, slot)| {
            let b = slot.as_ref()?;
            if bound_addrs_match(fam, port, &addr, match_any, b) {
                Some(i)
            } else {
                None
            }
        });
        if let Some(idx) = existing_idx {
            let b = self.bound_addrs.get_mut(idx)?;
            if b.reuse_count == -1 {
                return None;
            }
            b.reuse_count += 1;
            return Some(idx);
        }
        Some(self.bound_addrs.insert(BoundAddr {
            family: fam,
            port,
            addr,
            match_any_addr: match_any,
            reuse_count: if reuseaddr { 1 } else { -1 },
        }))
    }

    fn update_addr_usage(&mut self, sock_id: SocketId, storage: &libc::sockaddr_storage, v6only: bool) {
        let Some((family, sock_type, exclusiveaddruse, reuseaddr)) = self.sockets.get(sock_id).map(|s| {
            (
                s.family as i32,
                s.sock_type as i32,
                s.exclusiveaddruse,
                s.reuseaddr,
            )
        }) else {
            return;
        };
        if !is_tcp_family_type(family, sock_type) {
            return;
        }
        let Some((fam, port, addr)) = bound_key_from_unix(storage) else {
            return;
        };
        if port == 0 {
            return;
        }
        let b0 = self.register_bound_addr(exclusiveaddruse, reuseaddr, fam, port, addr);
        let b1 = if family == WS_AF_INET6 && !v6only && fam == libc::AF_INET6 {
            ipv4_from_v6_bound(&addr, port, exclusiveaddruse)
                .and_then(|(vf, vp, va)| self.register_bound_addr(exclusiveaddruse, reuseaddr, vf, vp, va))
        } else {
            None
        };
        if let Some(s) = self.sockets.get_mut(sock_id) {
            s.bound_addrs = [b0, b1];
        }
    }

    fn release_bound_addrs(&mut self, sock_id: SocketId) {
        let addrs = match self.sockets.get_mut(sock_id) {
            Some(s) => std::mem::take(&mut s.bound_addrs),
            None => return,
        };
        for idx in addrs.into_iter().flatten() {
            let remove = if let Some(b) = self.bound_addrs.get_mut(idx) {
                b.reuse_count -= 1;
                b.reuse_count <= 0
            } else {
                false
            };
            if remove {
                let _ = self.bound_addrs.remove(idx);
            }
        }
    }

    fn populate_sock_addrs(&mut self, sock_id: SocketId, raw_fd: RawFd, listener_id: Option<SocketId>) {
        let family = self.sockets.get(sock_id).map(|s| s.family as i32).unwrap_or(0);
        if family == WS_AF_UNIX {
            if let Some(lid) = listener_id
                && let Some((l_addr, l_len, l_peer, l_peer_len)) =
                    self.sockets.get(lid).map(|l| (l.addr, l.addr_len, l.peer_addr, l.peer_addr_len))
                && let Some(s) = self.sockets.get_mut(sock_id)
            {
                s.addr = l_addr;
                s.addr_len = l_len;
                s.peer_addr = l_peer;
                s.peer_addr_len = l_peer_len;
            }
            return;
        }
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if unsafe {
            libc::getsockname(
                raw_fd,
                &mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr,
                &mut len,
            )
        } == 0
        {
            let mut ws = [0u8; MAX_WS_SOCKADDR_SIZE];
            if let Some(ws_len) = sockaddr_from_unix(&storage, &mut ws)
                && let Some(s) = self.sockets.get_mut(sock_id)
            {
                s.addr = ws;
                s.addr_len = ws_len;
            }
        }
        let mut peer_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut peer_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if unsafe {
            libc::getpeername(
                raw_fd,
                &mut peer_storage as *mut libc::sockaddr_storage as *mut libc::sockaddr,
                &mut peer_len,
            )
        } == 0
        {
            let mut ws = [0u8; MAX_WS_SOCKADDR_SIZE];
            if let Some(ws_len) = sockaddr_from_unix(&peer_storage, &mut ws)
                && let Some(s) = self.sockets.get_mut(sock_id)
            {
                s.peer_addr = ws;
                s.peer_addr_len = ws_len;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn init_socket(
        &mut self,
        sock_id: SocketId,
        family: i32,
        sock_type: i32,
        protocol: i32,
        fds: &mut FdCore,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) -> Result<(), u32> {
        let unix_family = get_unix_family(family);
        let unix_type = get_unix_type(sock_type);
        let unix_protocol = get_unix_protocol(family, protocol);

        if unix_protocol < 0 {
            if family != 0 && unix_family < 0 {
                return Err(win32_error_status(WSAEAFNOSUPPORT));
            } else if sock_type != 0 && unix_type < 0 {
                return Err(win32_error_status(WSAESOCKTNOSUPPORT));
            } else {
                return Err(win32_error_status(WSAEPROTONOSUPPORT));
            }
        }
        if unix_family < 0 {
            if family >= 0 && unix_type < 0 {
                return Err(win32_error_status(WSAESOCKTNOSUPPORT));
            }
            return Err(win32_error_status(WSAEAFNOSUPPORT));
        }
        if unix_family == libc::AF_UNIX && unix_type == libc::SOCK_DGRAM {
            return Err(win32_error_status(WSAEAFNOSUPPORT));
        }

        let mut raw_fd = unsafe {
            libc::socket(
                unix_family,
                unix_type | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                unix_protocol,
            )
        };
        if raw_fd == -1 {
            let err = last_errno();
            if err == libc::EPERM
                && unix_type == libc::SOCK_RAW
                && ((unix_family == libc::AF_INET && unix_protocol == libc::IPPROTO_ICMP)
                    || (unix_family == libc::AF_INET6 && unix_protocol == libc::IPPROTO_ICMPV6))
            {
                raw_fd = unsafe {
                    libc::socket(
                        unix_family,
                        libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                        unix_protocol,
                    )
                };
                if raw_fd != -1 {
                    if unix_family == libc::AF_INET6 {
                        let _ = setsockopt_int(raw_fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1);
                    } else {
                        let _ = setsockopt_int(raw_fd, libc::IPPROTO_IP, libc::IP_RECVTTL, 1);
                        let _ = setsockopt_int(raw_fd, libc::IPPROTO_IP, IP_RECVTOS_OPT, 1);
                        let _ = setsockopt_int(raw_fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1);
                    }
                }
            }
        }
        if raw_fd == -1 {
            let err = last_errno();
            return Err(win32_error_status(if err == libc::EINVAL {
                WSAESOCKTNOSUPPORT
            } else {
                sock_get_error(err)
            }));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        if unix_family == libc::AF_INET || unix_family == libc::AF_INET6 {
            let level = if unix_family == libc::AF_INET6 {
                libc::IPPROTO_IPV6
            } else {
                libc::IPPROTO_IP
            };
            if unix_type == libc::SOCK_DGRAM || unix_type == libc::SOCK_RAW {
                set_dont_fragment(raw_fd, level, false);
            } else if unix_type == libc::SOCK_STREAM {
                set_dont_fragment(raw_fd, level, true);
            }
        }
        if unix_family == libc::AF_INET6 {
            let _ = setsockopt_int(raw_fd, libc::IPPROTO_IPV6, IPV6_V6ONLY_OPT, 1);
        }

        let mut rcvbuf = 0u32;
        if let Some(v) = getsockopt_int(raw_fd, libc::SOL_SOCKET, libc::SO_RCVBUF) {
            let mut val = v as u32;
            if val < MIN_RCVBUF {
                val = MIN_RCVBUF;
                let _ = setsockopt_int(raw_fd, libc::SOL_SOCKET, libc::SO_RCVBUF, val as i32);
            }
            rcvbuf = val;
        }
        let sndbuf = getsockopt_int(raw_fd, libc::SOL_SOCKET, libc::SO_SNDBUF)
            .map(|v| v as u32)
            .unwrap_or(0);

        if is_tcp_family_type(family, sock_type) {
            let _ = setsockopt_int(raw_fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
            let _ = setsockopt_int(raw_fd, libc::IPPROTO_TCP, TCP_USER_TIMEOUT_OPT, 21_000);
        }

        let old_fd_id = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?.fd_id;
        let options = fds.options(old_fd_id);
        let cacheable = sock_type != WS_SOCK_STREAM;
        let new_fd_id = fds.create_anonymous_fd(owned, FdOwner::Socket(sock_id), options, cacheable, sync);
        fds.copy_completion(old_fd_id, new_fd_id, store);
        let _ = fds.close_fd(old_fd_id, None, store, sync, select, completions);

        if let Some(sock) = self.sockets.get_mut(sock_id) {
            sock.fd_id = new_fd_id;
            sock.state = if sock_type == WS_SOCK_STREAM {
                SockState::Unconnected
            } else {
                SockState::Connectionless
            };
            sock.proto = protocol as u16;
            sock.sock_type = sock_type as u16;
            sock.family = family as u16;
            sock.rcvbuf = rcvbuf;
            sock.sndbuf = sndbuf;
        }
        Ok(())
    }

    fn accept_new_fd(raw_fd: RawFd) -> Result<OwnedFd, u32> {
        let mut saddr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut slen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let fd = unsafe {
            libc::accept4(
                raw_fd,
                &mut saddr as *mut libc::sockaddr_storage as *mut libc::sockaddr,
                &mut slen,
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            )
        };
        if fd < 0 {
            Err(sock_get_ntstatus(last_errno()))
        } else {
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        }
    }

    fn accept_socket(
        &mut self,
        listener_id: SocketId,
        fds: &mut FdCore,
        async_io: &AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
    ) -> Result<(SocketId, ObjectId), u32> {
        let (listener_fd_id, deferred, props) = {
            let l = self.sockets.get(listener_id).ok_or(STATUS_INVALID_HANDLE)?;
            (
                l.fd_id,
                l.deferred,
                (
                    l.nonblocking,
                    l.mask,
                    l.proto,
                    l.sock_type,
                    l.family,
                    l.window,
                    l.message,
                    l.reuseaddr,
                    l.exclusiveaddruse,
                    l.sndbuf,
                    l.rcvbuf,
                    l.sndtimeo,
                    l.rcvtimeo,
                    l.event,
                ),
            )
        };
        let raw_fd = fds.get_unix_fd(listener_fd_id).ok_or(STATUS_INVALID_HANDLE)?;

        let (accept_id, accept_obj) = if let Some((def_id, def_obj)) = deferred {
            if let Some(l) = self.sockets.get_mut(listener_id) {
                l.deferred = None;
            }
            (def_id, def_obj)
        } else {
            let owned = Self::accept_new_fd(raw_fd)?;
            let accept_raw = owned.as_raw_fd();
            reset_tcp_user_timeout(accept_raw);
            let options = fds.options(listener_fd_id);
            let new_fd_id = fds.create_anonymous_fd(owned, FdOwner::Socket(0), options, true, sync);
            let (aid, aobj) = self.create_socket_with_fd(new_fd_id, store);
            fds.set_owner(new_fd_id, FdOwner::Socket(aid));

            if let Some(ev) = props.13 {
                store.grab(ev);
            }
            if let Some(a) = self.sockets.get_mut(aid) {
                a.state = SockState::Connected;
                a.bound = true;
                a.nonblocking = props.0;
                a.mask = props.1;
                a.proto = props.2;
                a.sock_type = props.3;
                a.family = props.4;
                a.window = props.5;
                a.message = props.6;
                a.reuseaddr = props.7;
                a.exclusiveaddruse = props.8;
                a.sndbuf = props.9;
                a.rcvbuf = props.10;
                a.sndtimeo = props.11;
                a.rcvtimeo = props.12;
                a.event = props.13;
                a.connect_time = current_nt_time();
            }
            self.populate_sock_addrs(aid, accept_raw, Some(listener_id));
            (aid, aobj)
        };

        if let Some(l) = self.sockets.get_mut(listener_id) {
            l.pending_events &= !AFD_POLL_ACCEPT;
            l.reported_events &= !AFD_POLL_ACCEPT;
        }
        self.reselect(listener_id, fds, async_io);
        Ok((accept_id, accept_obj))
    }

    #[allow(clippy::too_many_arguments)]
    fn accept_into_socket(
        &mut self,
        listener_id: SocketId,
        accept_id: SocketId,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<(), u32> {
        let (listener_fd_id, deferred, l_proto, l_type, l_family) = {
            let l = self.sockets.get(listener_id).ok_or(STATUS_INVALID_HANDLE)?;
            (l.fd_id, l.deferred, l.proto, l.sock_type, l.family)
        };
        let listener_raw = fds.get_unix_fd(listener_fd_id).ok_or(STATUS_INVALID_HANDLE)?;
        let (old_fd_id, old_options) = {
            let a = self.sockets.get(accept_id).ok_or(STATUS_INVALID_HANDLE)?;
            (a.fd_id, fds.options(a.fd_id))
        };

        let new_fd_id = if let Some((def_id, def_obj)) = deferred {
            let def_fd_id = self.sockets.get(def_id).ok_or(STATUS_INVALID_HANDLE)?.fd_id;
            let dup = fds.dup_fd_object(def_fd_id, 0, 0, old_options, sync)?;
            fds.set_owner(dup, FdOwner::Socket(accept_id));
            fds.allow_caching(dup);
            if let Some(l) = self.sockets.get_mut(listener_id) {
                l.deferred = None;
            }
            if let Some(removed) = store.release(def_obj)
                && let ObjectKind::Socket(sid) = removed.kind
            {
                let _ = self.close_socket(
                    sid,
                    fds,
                    async_io,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                );
            }
            dup
        } else {
            let owned = Self::accept_new_fd(listener_raw)?;
            fds.create_anonymous_fd(owned, FdOwner::Socket(accept_id), old_options, true, sync)
        };

        fds.copy_completion(old_fd_id, new_fd_id, store);
        let _ = fds.close_fd(old_fd_id, None, store, sync, select, completions);
        let accept_raw = fds.get_unix_fd(new_fd_id).ok_or(STATUS_INVALID_HANDLE)?;

        if let Some(a) = self.sockets.get_mut(accept_id) {
            a.fd_id = new_fd_id;
            a.state = SockState::Connected;
            a.bound = true;
            a.pending_events = 0;
            a.reported_events = 0;
            a.proto = l_proto;
            a.sock_type = l_type;
            a.family = l_family;
            a.wparam = 0;
            a.deferred = None;
            a.connect_time = current_nt_time();
        }
        self.populate_sock_addrs(accept_id, accept_raw, Some(listener_id));

        if let Some(l) = self.sockets.get_mut(listener_id) {
            l.pending_events &= !AFD_POLL_ACCEPT;
            l.reported_events &= !AFD_POLL_ACCEPT;
        }
        self.reselect(listener_id, fds, async_io);
        self.reselect(accept_id, fds, async_io);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn fill_accept_output(
        &mut self,
        req: AcceptReq,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let Some(accept_id) = req.accept_sock else {
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            return Vec::new();
        };
        let Some(accept_fd_id) = self.sockets.get(accept_id).map(|s| s.fd_id) else {
            let wakeups = async_io.terminate_async(
                req.async_id,
                STATUS_INVALID_HANDLE,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            return wakeups;
        };
        let Some(raw_fd) = fds.get_unix_fd(accept_fd_id) else {
            let wakeups = async_io.terminate_async(
                req.async_id,
                STATUS_INVALID_HANDLE,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            return wakeups;
        };

        let mut out_data = vec![0u8; req.out_size];
        let mut recvd = 0u32;
        if req.recv_len > 0 {
            let n = unsafe {
                libc::recv(
                    raw_fd,
                    out_data.as_mut_ptr() as *mut libc::c_void,
                    req.recv_len as usize,
                    0,
                )
            };
            if n < 0 {
                let err = last_errno();
                if !req.accepted && (err == libc::EAGAIN || err == libc::EWOULDBLOCK) {
                    let mut pending = req;
                    pending.accepted = true;
                    if let Some(a) = self.sockets.get_mut(accept_id) {
                        a.accept_recv_req = Some(pending);
                    }
                    self.reselect(accept_id, fds, async_io);
                    return Vec::new();
                }
                let wakeups = async_io.terminate_async(
                    req.async_id,
                    sock_get_ntstatus(err),
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                );
                release_async_ref(req.async_obj, async_io, store, sync, select, completions);
                return wakeups;
            }
            recvd = n as u32;
        }

        let rlen = req.recv_len as usize;
        let llen = req.local_len as usize;
        if llen > 0 {
            if llen < 4 || rlen + llen > out_data.len() {
                let wakeups = async_io.terminate_async(
                    req.async_id,
                    STATUS_BUFFER_TOO_SMALL,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                );
                release_async_ref(req.async_obj, async_io, store, sync, select, completions);
                return wakeups;
            }
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut slen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            if unsafe {
                libc::getsockname(
                    raw_fd,
                    &mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr,
                    &mut slen,
                )
            } < 0
            {
                let err = last_errno();
                let wakeups = async_io.terminate_async(
                    req.async_id,
                    sock_get_ntstatus(err),
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                );
                release_async_ref(req.async_obj, async_io, store, sync, select, completions);
                return wakeups;
            }
            let Some(win_len) = sockaddr_from_unix(&storage, &mut out_data[rlen + 4..rlen + llen]) else {
                let wakeups = async_io.terminate_async(
                    req.async_id,
                    STATUS_BUFFER_TOO_SMALL,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                );
                release_async_ref(req.async_obj, async_io, store, sync, select, completions);
                return wakeups;
            };
            out_data[rlen..rlen + 4].copy_from_slice(&(win_len as i32).to_ne_bytes());
        }

        let remote_off = rlen + llen;
        if remote_off + 4 > out_data.len() {
            let wakeups = async_io.terminate_async(
                req.async_id,
                STATUS_BUFFER_TOO_SMALL,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            return wakeups;
        }
        let mut peer_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut peer_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if unsafe {
            libc::getpeername(
                raw_fd,
                &mut peer_storage as *mut libc::sockaddr_storage as *mut libc::sockaddr,
                &mut peer_len,
            )
        } < 0
        {
            let err = last_errno();
            let wakeups = async_io.terminate_async(
                req.async_id,
                sock_get_ntstatus(err),
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            return wakeups;
        }
        let Some(win_len) = sockaddr_from_unix(&peer_storage, &mut out_data[remote_off + 4..]) else {
            let wakeups = async_io.terminate_async(
                req.async_id,
                STATUS_BUFFER_TOO_SMALL,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            return wakeups;
        };
        out_data[remote_off..remote_off + 4].copy_from_slice(&(win_len as i32).to_ne_bytes());

        let wakeups = async_io.terminate_async(
            req.async_id,
            STATUS_SUCCESS,
            recvd,
            Some(out_data),
            store,
            sync,
            select,
            completions,
            procs,
            threads,
        );
        release_async_ref(req.async_obj, async_io, store, sync, select, completions);
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_async_accept(
        &mut self,
        listener_id: SocketId,
        req: AcceptReq,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        if let Some(accept_id) = req.accept_sock {
            if let Some(a) = self.sockets.get_mut(accept_id)
                && a.accept_pending_listener == Some((listener_id, req.async_id))
            {
                a.accept_pending_listener = None;
            }
            if let Err(st) = self.accept_into_socket(
                listener_id,
                accept_id,
                fds,
                async_io,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ) {
                let wakeups = async_io.terminate_async(
                    req.async_id,
                    st,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                );
                release_async_ref(req.async_obj, async_io, store, sync, select, completions);
                return wakeups;
            }
            self.fill_accept_output(req, fds, async_io, store, sync, select, completions, procs, threads)
        } else {
            let (accept_id, accept_obj) = match self.accept_socket(listener_id, fds, async_io, store, sync) {
                Ok(pair) => pair,
                Err(st) => {
                    let wakeups = async_io.terminate_async(
                        req.async_id,
                        st,
                        0,
                        None,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    );
                    release_async_ref(req.async_obj, async_io, store, sync, select, completions);
                    return wakeups;
                }
            };
            let opid = async_io
                .get(req.async_id)
                .map(|op| {
                    if op.pid != 0 {
                        op.pid
                    } else {
                        threads.get(op.tid).map(|t| t.pid).unwrap_or(0)
                    }
                })
                .unwrap_or(0);
            let handle_res = procs
                .get_mut(opid)
                .ok_or(STATUS_INVALID_HANDLE)
                .and_then(|p| {
                    p.handles.alloc(
                        accept_obj,
                        ObjectTypeId::File.map_access(GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE),
                        HANDLE_FLAG_INHERIT,
                    )
                });
            let handle = match handle_res {
                Ok(h) => {
                    store.grab_for_handle(accept_obj);
                    h
                }
                Err(st) => {
                    let _ = store.release(accept_obj);
                    let _ = self.close_socket(
                        accept_id,
                        fds,
                        async_io,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    );
                    let wakeups = async_io.terminate_async(
                        req.async_id,
                        st,
                        0,
                        None,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    );
                    release_async_ref(req.async_obj, async_io, store, sync, select, completions);
                    return wakeups;
                }
            };
            if let Some(a) = self.sockets.get_mut(accept_id) {
                a.wparam = handle;
            }
            self.reselect(accept_id, fds, async_io);
            let _ = store.release(accept_obj);
            let wakeups = async_io.terminate_async(
                req.async_id,
                STATUS_SUCCESS,
                0,
                Some(handle.to_ne_bytes().to_vec()),
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            wakeups
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_async_connect(
        &mut self,
        sock_id: SocketId,
        fds: &FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let Some(mut req) = self.sockets.get_mut(sock_id).and_then(|s| s.connect_req.take()) else {
            return Vec::new();
        };
        if req.send_data.is_empty() {
            let wakeups = async_io.terminate_async(
                req.async_id,
                STATUS_SUCCESS,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            return wakeups;
        }
        let Some(raw_fd) = self.sockets.get(sock_id).and_then(|s| fds.get_unix_fd(s.fd_id)) else {
            let wakeups = async_io.terminate_async(
                req.async_id,
                STATUS_INVALID_HANDLE,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            return wakeups;
        };
        let remaining = &req.send_data[req.send_cursor..];
        let ret = unsafe {
            libc::send(
                raw_fd,
                remaining.as_ptr() as *const libc::c_void,
                remaining.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if ret < 0 {
            let err = last_errno();
            if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
                if let Some(s) = self.sockets.get_mut(sock_id) {
                    s.connect_req = Some(req);
                }
                return Vec::new();
            }
            let wakeups = async_io.terminate_async(
                req.async_id,
                sock_get_ntstatus(err),
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            wakeups
        } else if ret as usize == remaining.len() {
            let total = req.send_data.len() as u32;
            let wakeups = async_io.terminate_async(
                req.async_id,
                STATUS_SUCCESS,
                total,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            wakeups
        } else {
            req.send_cursor += ret as usize;
            if let Some(s) = self.sockets.get_mut(sock_id) {
                s.connect_req = Some(req);
            }
            Vec::new()
        }
    }

    fn format_poll_output(req: &PollReq, status: u32) -> Vec<u8> {
        let signaled: Vec<&PollSocketEntry> = if status == STATUS_SUCCESS {
            req.sockets.iter().filter(|e| e.flags != 0).collect()
        } else {
            Vec::new()
        };
        let entry_size = if req.is_64bit {
            AFD_POLL_SOCKET_64_SIZE
        } else {
            AFD_POLL_SOCKET_32_SIZE
        };
        let mut out = vec![0u8; AFD_POLL_HEADER_SIZE + signaled.len() * entry_size];
        out[0..8].copy_from_slice(&req.orig_timeout.to_ne_bytes());
        out[8..12].copy_from_slice(&(signaled.len() as u32).to_ne_bytes());
        out[12] = u8::from(req.exclusive);
        for (i, entry) in signaled.iter().enumerate() {
            let off = AFD_POLL_HEADER_SIZE + i * entry_size;
            if req.is_64bit {
                out[off..off + 8].copy_from_slice(&entry.handle.to_ne_bytes());
                out[off + 8..off + 12].copy_from_slice(&(entry.flags as i32).to_ne_bytes());
                out[off + 12..off + 16].copy_from_slice(&entry.status.to_ne_bytes());
            } else {
                out[off..off + 4].copy_from_slice(&(entry.handle as u32).to_ne_bytes());
                out[off + 4..off + 8].copy_from_slice(&(entry.flags as i32).to_ne_bytes());
                out[off + 8..off + 12].copy_from_slice(&entry.status.to_ne_bytes());
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_poll_req(
        &mut self,
        req_id: PollReqId,
        status: u32,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> (Vec<u8>, Vec<WaitWakeup>) {
        self.poll_order.retain(|&id| id != req_id);
        let Some(req) = self.poll_reqs.remove(req_id) else {
            return (Vec::new(), Vec::new());
        };
        for entry in &req.sockets {
            if let Some(s) = self.sockets.get_mut(entry.sock_id)
                && s.main_poll == Some(req_id)
            {
                s.main_poll = None;
            }
        }
        let out = Self::format_poll_output(&req, status);
        let wakeups = if let Some(aid) = req.async_id {
            let w = async_io.terminate_async(
                aid,
                status,
                out.len() as u32,
                Some(out.clone()),
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            if let Some(aobj) = req.async_obj {
                release_async_ref(aobj, async_io, store, sync, select, completions);
            }
            w
        } else {
            Vec::new()
        };
        (out, wakeups)
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_async_polls(
        &mut self,
        sock_id: SocketId,
        event: i32,
        error: i32,
        fds: &FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let Some(flags) = self.sockets.get(sock_id).map(|s| self.get_poll_flags(s, event, fds)) else {
            return Vec::new();
        };
        let mut to_complete = Vec::new();
        for &req_id in &self.poll_order {
            let Some(req) = self.poll_reqs.get_mut(req_id) else {
                continue;
            };
            let mut matched = false;
            for entry in &mut req.sockets {
                if entry.sock_id != sock_id {
                    continue;
                }
                if (entry.mask & flags) == 0 {
                    continue;
                }
                entry.flags = entry.mask & flags;
                entry.status = sock_get_ntstatus(error);
                matched = true;
            }
            if matched && req.pending {
                to_complete.push(req_id);
            }
        }
        let mut wakeups = Vec::new();
        for req_id in to_complete {
            let (_, w) = self.complete_poll_req(
                req_id,
                STATUS_SUCCESS,
                async_io,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            wakeups.extend(w);
        }
        wakeups
    }

    /// Dispatches epoll readiness events on `sock_id`, mirroring Wine C
    /// `sock_poll_event` (`server/sock.c:1456-1548`).
    #[allow(clippy::too_many_arguments)]
    pub fn on_poll_event(
        &mut self,
        sock_id: SocketId,
        mut revents: i32,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let Some((prev_state, sock_type, fd_id)) =
            self.sockets.get(sock_id).map(|s| (s.state, s.sock_type, s.fd_id))
        else {
            return Vec::new();
        };

        self.prune_io_queues(sock_id, fds, async_io, store, sync, select, completions);

        let mut error = 0i32;
        if (revents & (libc::POLLERR | libc::POLLHUP) as i32) != 0 {
            error = self.read_sock_error(sock_id, fds, Some(&mut revents));
        }

        match prev_state {
            SockState::Unconnected | SockState::Listening => {}
            SockState::Connecting => {
                if (revents & (libc::POLLERR | libc::POLLHUP) as i32) != 0 {
                    if let Some(s) = self.sockets.get_mut(sock_id) {
                        s.state = SockState::Unconnected;
                    }
                    revents &= !(libc::POLLOUT as i32);
                } else if (revents & libc::POLLOUT as i32) != 0 {
                    if let Some(s) = self.sockets.get_mut(sock_id) {
                        s.state = SockState::Connected;
                        s.connect_time = current_nt_time();
                        s.errors[AFD_POLL_BIT_CONNECT_ERR] = 0;
                    }
                    if let Some(raw_fd) = fds.get_unix_fd(fd_id) {
                        reset_tcp_user_timeout(raw_fd);
                    }
                }
            }
            SockState::Connected | SockState::Connectionless => {
                if self.sockets.get(sock_id).is_some_and(|s| s.reset) {
                    revents &= !((libc::POLLIN | libc::POLLERR | libc::POLLHUP) as i32);
                }
                let mut hangup_seen = false;
                if sock_type as i32 == WS_SOCK_STREAM && (revents & libc::POLLIN as i32) != 0
                    && let Some(raw_fd) = fds.get_unix_fd(fd_id)
                {
                    let mut dummy = 0u8;
                    let nr = unsafe {
                        libc::recv(raw_fd, &mut dummy as *mut u8 as *mut libc::c_void, 1, libc::MSG_PEEK)
                    };
                    if nr == 0 {
                        hangup_seen = true;
                        revents &= !(libc::POLLIN as i32);
                    } else if nr < 0 {
                        let err = last_errno();
                        revents &= !(libc::POLLIN as i32);
                        if err == libc::ECONNRESET || err == libc::EPIPE {
                            if let Some(s) = self.sockets.get_mut(sock_id) {
                                s.reset = true;
                            }
                        } else if err != libc::EAGAIN && err != libc::EWOULDBLOCK {
                            error = err;
                            revents |= libc::POLLERR as i32;
                            if let Some(s) = self.sockets.get_mut(sock_id) {
                                s.errors[AFD_POLL_BIT_HUP] = err;
                            }
                        }
                    }
                }

                if hangup_seen
                    || (detect_sock_shutdown_type() == SockShutdownType::PollHup
                        && (revents & libc::POLLHUP as i32) != 0)
                {
                    if let Some(s) = self.sockets.get_mut(sock_id) {
                        s.hangup = true;
                    }
                } else if (revents & (libc::POLLHUP | libc::POLLERR) as i32) != 0
                    && let Some(s) = self.sockets.get_mut(sock_id)
                {
                    s.aborted = true;
                }
                if hangup_seen {
                    revents |= libc::POLLHUP as i32;
                }
            }
        }

        let mut wakeups = Vec::new();

        // Dispatch async operations (`sock_dispatch_asyncs`).
        if (revents & (libc::POLLIN | libc::POLLPRI) as i32) != 0 {
            let pending_accept = self.sockets.get_mut(sock_id).and_then(|s| {
                let pos = s.accept_list.iter().position(|r| !r.accepted)?;
                s.accept_list.remove(pos)
            });
            if let Some(req) = pending_accept {
                wakeups.extend(self.complete_async_accept(
                    sock_id,
                    req,
                    fds,
                    async_io,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                revents &= !(libc::POLLIN as i32);
            }
            let accept_recv = self
                .sockets
                .get_mut(sock_id)
                .and_then(|s| s.accept_recv_req.take());
            if let Some(req) = accept_recv {
                wakeups.extend(self.fill_accept_output(
                    req,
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
        }

        if (revents & libc::POLLOUT as i32) != 0
            && self.sockets.get(sock_id).is_some_and(|s| s.connect_req.is_some())
        {
            wakeups.extend(self.complete_async_connect(
                sock_id,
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

        if (revents & (libc::POLLIN | libc::POLLPRI) as i32) != 0
            && let Some(s) = self.sockets.get_mut(sock_id)
            && !s.read_q.is_empty()
        {
            if Self::head_is_waiting(&s.read_q, async_io)
                && let Some(item) = s.read_q.pop_front()
            {
                wakeups.extend(async_io.terminate_async(
                    item.async_id,
                    STATUS_ALERTED,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                if !async_io.handoff_result_ref(item.async_id) {
                    release_async_ref(item.async_obj, async_io, store, sync, select, completions);
                }
            }
            revents &= !((libc::POLLIN | libc::POLLPRI) as i32);
        }

        if (revents & libc::POLLOUT as i32) != 0
            && let Some(s) = self.sockets.get_mut(sock_id)
            && Self::has_waiting_async(&s.write_q, async_io)
        {
            if Self::head_is_waiting(&s.write_q, async_io)
                && let Some(item) = s.write_q.pop_front()
            {
                wakeups.extend(async_io.terminate_async(
                    item.async_id,
                    STATUS_ALERTED,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                if !async_io.handoff_result_ref(item.async_id) {
                    release_async_ref(item.async_obj, async_io, store, sync, select, completions);
                }
            }
            revents &= !(libc::POLLOUT as i32);
        }

        if (revents & (libc::POLLERR | libc::POLLHUP) as i32) != 0 {
            let err_status = sock_get_ntstatus(error);
            let (reads, writes, accepts, accept_recv, pending_listener, connect_req) =
                match self.sockets.get_mut(sock_id) {
                    Some(s) => (
                        std::mem::take(&mut s.read_q),
                        std::mem::take(&mut s.write_q),
                        std::mem::take(&mut s.accept_list),
                        s.accept_recv_req.take(),
                        s.accept_pending_listener.take(),
                        s.connect_req.take(),
                    ),
                    None => (VecDeque::new(), VecDeque::new(), VecDeque::new(), None, None, None),
                };
            for item in reads {
                wakeups.extend(async_io.terminate_async(
                    item.async_id,
                    err_status,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                if !async_io.handoff_result_ref(item.async_id) {
                    release_async_ref(item.async_obj, async_io, store, sync, select, completions);
                }
            }
            for item in writes {
                wakeups.extend(async_io.terminate_async(
                    item.async_id,
                    err_status,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                if !async_io.handoff_result_ref(item.async_id) {
                    release_async_ref(item.async_obj, async_io, store, sync, select, completions);
                }
            }
            for req in accepts {
                if let Some(aid) = req.accept_sock
                    && let Some(a) = self.sockets.get_mut(aid)
                    && a.accept_pending_listener == Some((sock_id, req.async_id))
                {
                    a.accept_pending_listener = None;
                }
                wakeups.extend(async_io.terminate_async(
                    req.async_id,
                    err_status,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            }
            if let Some((lid, aid)) = pending_listener {
                if let Some(l) = self.sockets.get_mut(lid)
                    && let Some(pos) = l.accept_list.iter().position(|r| r.async_id == aid)
                    && let Some(req) = l.accept_list.remove(pos)
                {
                    wakeups.extend(async_io.terminate_async(
                        req.async_id,
                        err_status,
                        0,
                        None,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    ));
                    release_async_ref(req.async_obj, async_io, store, sync, select, completions);
                }
                self.reselect(lid, fds, async_io);
            }
            if let Some(req) = accept_recv {
                wakeups.extend(async_io.terminate_async(
                    req.async_id,
                    err_status,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            }
            if let Some(req) = connect_req {
                wakeups.extend(async_io.terminate_async(
                    req.async_id,
                    err_status,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            }
        }

        if self.sockets.get(sock_id).is_some_and(|s| s.reset) {
            let (reads, writes, accept_recv, pending_listener, connect_req) =
                match self.sockets.get_mut(sock_id) {
                    Some(s) => (
                        std::mem::take(&mut s.read_q),
                        std::mem::take(&mut s.write_q),
                        s.accept_recv_req.take(),
                        s.accept_pending_listener.take(),
                        s.connect_req.take(),
                    ),
                    None => (VecDeque::new(), VecDeque::new(), None, None, None),
                };
            for item in reads {
                wakeups.extend(async_io.terminate_async(
                    item.async_id,
                    STATUS_CONNECTION_RESET,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                if !async_io.handoff_result_ref(item.async_id) {
                    release_async_ref(item.async_obj, async_io, store, sync, select, completions);
                }
            }
            for item in writes {
                wakeups.extend(async_io.terminate_async(
                    item.async_id,
                    STATUS_CONNECTION_RESET,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                if !async_io.handoff_result_ref(item.async_id) {
                    release_async_ref(item.async_obj, async_io, store, sync, select, completions);
                }
            }
            if let Some((lid, aid)) = pending_listener {
                if let Some(l) = self.sockets.get_mut(lid)
                    && let Some(pos) = l.accept_list.iter().position(|r| r.async_id == aid)
                    && let Some(req) = l.accept_list.remove(pos)
                {
                    wakeups.extend(async_io.terminate_async(
                        req.async_id,
                        STATUS_CONNECTION_RESET,
                        0,
                        None,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    ));
                    release_async_ref(req.async_obj, async_io, store, sync, select, completions);
                }
                self.reselect(lid, fds, async_io);
            }
            if let Some(req) = accept_recv {
                wakeups.extend(async_io.terminate_async(
                    req.async_id,
                    STATUS_CONNECTION_RESET,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            }
            if let Some(req) = connect_req {
                wakeups.extend(async_io.terminate_async(
                    req.async_id,
                    STATUS_CONNECTION_RESET,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            }
        }

        // Dispatch AFD_POLL_* events (`sock_dispatch_events`).
        let is_reset = self.sockets.get(sock_id).is_some_and(|s| s.reset);
        match prev_state {
            SockState::Unconnected => {}
            SockState::Connecting => {
                if (revents & libc::POLLOUT as i32) != 0 {
                    wakeups.extend(self.post_socket_event(sock_id, AFD_POLL_BIT_CONNECT, store, sync, select));
                    wakeups.extend(self.post_socket_event(sock_id, AFD_POLL_BIT_WRITE, store, sync, select));
                }
                if (revents & (libc::POLLERR | libc::POLLHUP) as i32) != 0 {
                    wakeups.extend(self.post_socket_event(
                        sock_id,
                        AFD_POLL_BIT_CONNECT_ERR,
                        store,
                        sync,
                        select,
                    ));
                }
            }
            SockState::Listening => {
                if (revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) as i32) != 0 {
                    wakeups.extend(self.post_socket_event(sock_id, AFD_POLL_BIT_ACCEPT, store, sync, select));
                }
            }
            SockState::Connected | SockState::Connectionless => {
                if is_reset {
                    wakeups.extend(self.post_socket_event(sock_id, AFD_POLL_BIT_RESET, store, sync, select));
                }
                if (revents & libc::POLLIN as i32) != 0 {
                    wakeups.extend(self.post_socket_event(sock_id, AFD_POLL_BIT_READ, store, sync, select));
                }
                if (revents & libc::POLLOUT as i32) != 0 {
                    wakeups.extend(self.post_socket_event(sock_id, AFD_POLL_BIT_WRITE, store, sync, select));
                }
                if (revents & libc::POLLPRI as i32) != 0 {
                    wakeups.extend(self.post_socket_event(sock_id, AFD_POLL_BIT_OOB, store, sync, select));
                }
                if (revents & (libc::POLLERR | libc::POLLHUP) as i32) != 0 {
                    wakeups.extend(self.post_socket_event(sock_id, AFD_POLL_BIT_HUP, store, sync, select));
                }
            }
        }

        wakeups.extend(self.complete_async_polls(
            sock_id,
            revents,
            error,
            fds,
            async_io,
            store,
            sync,
            select,
            completions,
            procs,
            threads,
        ));
        self.prune_io_queues(sock_id, fds, async_io, store, sync, select, completions);
        self.reselect(sock_id, fds, async_io);
        wakeups
    }

    /// Handles Wine C `recv_socket` (`server/sock.c:4289-4355`).
    /// Readiness arbitration only — no data buffers are transferred by the server.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_recv_socket(
        &mut self,
        cur_tid: u32,
        req: &RecvSocketRequest,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<(RecvSocketReply, Vec<WaitWakeup>), u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let (sock_id, _) = resolve_socket_handle(store, procs, threads, cur_tid, req.r#async.handle, 0)?;

        self.prune_io_queues(sock_id, fds, async_io, store, sync, select, completions);

        let fd_id = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?.fd_id;
        let completion = fds.completion(fd_id).map(|(port_obj, key)| AsyncCompletionInfo {
            port_obj: Some(port_obj),
            key,
            flags: fds.comp_flags(fd_id),
        });
        if completion.and_then(|c| c.port_obj).is_some() && req.r#async.apc != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let event_obj = if req.r#async.event != 0 {
            Some(resolve_event_handle(
                store,
                procs,
                threads,
                cur_tid,
                req.r#async.event,
                EVENT_MODIFY_STATE,
            )?)
        } else {
            None
        };

        let force_async = req.force_async != 0;
        let oob = req.oob != 0;
        let (nonblocking, rd_shutdown, reset, read_q_empty, rcvtimeo, ctrlrecv_options) = {
            let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
            (
                s.nonblocking,
                s.rd_shutdown,
                s.reset,
                s.read_q.is_empty(),
                s.rcvtimeo,
                s.ctrlrecv_options,
            )
        };
        let options = fds.options(fd_id);
        let blocking = !fds.is_overlapped(fd_id);
        let timeout_ns = if !force_async && !nonblocking && !blocking && rcvtimeo != 0 {
            Some(clock_monotonic_ns().saturating_add((rcvtimeo as i64).saturating_mul(1_000_000)))
        } else {
            None
        };

        let mut status = STATUS_PENDING;
        if rd_shutdown {
            status = STATUS_PIPE_DISCONNECTED;
        } else if reset {
            status = STATUS_CONNECTION_RESET;
        } else if read_q_empty {
            let poll_ev = if oob && !is_oobinline(fds, fd_id) {
                libc::POLLPRI
            } else {
                libc::POLLIN
            };
            if (!force_async && nonblocking) || check_fd_events(fds, fd_id, poll_ev) {
                status = STATUS_ALERTED;
            }
        }
        if status == STATUS_PENDING && !force_async && nonblocking {
            status = STATUS_DEVICE_NOT_READY;
        }

        // `server/async.c:369` resets the caller event on all outcomes, including immediate errors.
        if let Some(ev) = event_obj {
            let _ = sync.reset_event_object(store, ev);
        }

        let bit = if oob { AFD_POLL_OOB } else { AFD_POLL_READ };
        if let Some(s) = self.sockets.get_mut(sock_id) {
            s.pending_events &= !bit;
            s.reported_events &= !bit;
        }

        let (wait, wakeups) = if status == STATUS_PENDING || status == STATUS_ALERTED {
            let is_alerted = status == STATUS_ALERTED;
            let (aid, aobj) = async_io.create_async(
                store,
                sync,
                cur_tid,
                fd_id,
                AsyncQueueType::Read,
                req.r#async,
                Vec::new(),
                is_alerted,
                completion,
                timeout_ns,
            );
            async_io.set_async_pid(aid, cur_pid);
            if let Some(op) = async_io.get_mut(aid) {
                op.blocking = blocking;
            }
            if let Some(ev) = event_obj {
                async_io.set_async_event(aid, ev, store, sync);
            }
            if timeout_ns.is_some() {
                async_io.set_async_timeout(aid, timeout_ns, STATUS_IO_TIMEOUT);
            }
            let mut wakeups = Vec::new();
            let wait_handle = if is_alerted || blocking {
                let wh = match procs
                    .get_mut(cur_pid)
                    .ok_or(STATUS_INVALID_HANDLE)
                    .and_then(|p| p.handles.alloc(aobj, SYNCHRONIZE, 0))
                {
                    Ok(h) => h,
                    Err(st) => {
                        release_async_ref(aobj, async_io, store, sync, select, completions);
                        return Err(st);
                    }
                };
                store.grab_for_handle(aobj);
                async_io.set_async_wait_handle(aid, wh);
                if is_alerted {
                    wakeups.extend(async_io.alert_for_direct_result(
                        aid,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    ));
                }
                wh
            } else {
                0
            };
            if let Some(s) = self.sockets.get_mut(sock_id) {
                s.read_q.push_back(QueuedAsync {
                    async_id: aid,
                    async_obj: aobj,
                    is_send: false,
                });
            }
            self.reselect(sock_id, fds, async_io);
            (wait_handle, wakeups)
        } else {
            self.reselect(sock_id, fds, async_io);
            (0, Vec::new())
        };

        Ok((
            RecvSocketReply {
                __header: ReplyHeader {
                    error: status,
                    reply_size: 0,
                },
                wait,
                options,
                nonblocking: i32::from(nonblocking),
                ctrlrecv_options,
            },
            wakeups,
        ))
    }

    /// Handles Wine C `send_socket` (`server/sock.c:4377-4481`).
    /// Readiness arbitration only — no data buffers are transferred by the server.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_send_socket(
        &mut self,
        cur_tid: u32,
        req: &SendSocketRequest,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<(SendSocketReply, Vec<WaitWakeup>), u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let (sock_id, _) = resolve_socket_handle(store, procs, threads, cur_tid, req.r#async.handle, 0)?;

        self.prune_io_queues(sock_id, fds, async_io, store, sync, select, completions);

        let (fd_id, sock_type, family, bound) = {
            let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
            (s.fd_id, s.sock_type, s.family, s.bound)
        };
        let completion = fds.completion(fd_id).map(|(port_obj, key)| AsyncCompletionInfo {
            port_obj: Some(port_obj),
            key,
            flags: fds.comp_flags(fd_id),
        });
        if completion.and_then(|c| c.port_obj).is_some() && req.r#async.apc != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let event_obj = if req.r#async.event != 0 {
            Some(resolve_event_handle(
                store,
                procs,
                threads,
                cur_tid,
                req.r#async.event,
                EVENT_MODIFY_STATE,
            )?)
        } else {
            None
        };

        let mut bind_errno = 0i32;
        if sock_type as i32 == WS_SOCK_DGRAM && !bound
            && let Some(raw_fd) = fds.get_unix_fd(fd_id)
            && let Some((mut storage, mut slen)) = unix_sockaddr_any(family as i32)
        {
            if unsafe {
                libc::bind(
                    raw_fd,
                    &storage as *const libc::sockaddr_storage as *const libc::sockaddr,
                    slen,
                )
            } < 0
            {
                bind_errno = last_errno();
            }
            slen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            if unsafe {
                libc::getsockname(
                    raw_fd,
                    &mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr,
                    &mut slen,
                )
            } >= 0
            {
                let mut ws = [0u8; MAX_WS_SOCKADDR_SIZE];
                if let Some(ws_len) = sockaddr_from_unix(&storage, &mut ws)
                    && let Some(s) = self.sockets.get_mut(sock_id)
                {
                    s.addr = ws;
                    s.addr_len = ws_len;
                    s.bound = true;
                }
            } else if bind_errno == 0 {
                bind_errno = last_errno();
            }
        }

        let force_async = (req.flags & SERVER_SOCKET_IO_FORCE_ASYNC) != 0;
        let is_system = (req.flags & SERVER_SOCKET_IO_SYSTEM) != 0;
        let (nonblocking, wr_shutdown, has_waiting, sndtimeo) = {
            let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
            (
                s.nonblocking,
                s.wr_shutdown,
                Self::has_waiting_async(&s.write_q, async_io),
                s.sndtimeo,
            )
        };
        let options = fds.options(fd_id);
        let blocking = !fds.is_overlapped(fd_id);
        let timeout_ns = if !force_async && !nonblocking && !blocking && sndtimeo != 0 {
            Some(clock_monotonic_ns().saturating_add((sndtimeo as i64).saturating_mul(1_000_000)))
        } else {
            None
        };

        let mut status = STATUS_PENDING;
        if bind_errno != 0 {
            status = sock_get_ntstatus(bind_errno);
        } else if wr_shutdown {
            status = STATUS_PIPE_DISCONNECTED;
        } else if !has_waiting
            && ((!force_async && nonblocking) || check_fd_events(fds, fd_id, libc::POLLOUT))
        {
            status = STATUS_ALERTED;
        }
        if status == STATUS_PENDING && !force_async && nonblocking {
            status = STATUS_DEVICE_NOT_READY;
        }

        // `server/async.c:369` resets the caller event on all outcomes, including immediate errors.
        if let Some(ev) = event_obj {
            let _ = sync.reset_event_object(store, ev);
        }

        let (wait, wakeups) = if status == STATUS_PENDING || status == STATUS_ALERTED {
            let is_alerted = status == STATUS_ALERTED;
            let (aid, aobj) = async_io.create_async(
                store,
                sync,
                cur_tid,
                fd_id,
                AsyncQueueType::Write,
                req.r#async,
                Vec::new(),
                is_alerted,
                completion,
                timeout_ns,
            );
            async_io.set_async_pid(aid, cur_pid);
            if let Some(op) = async_io.get_mut(aid) {
                op.is_system = is_system;
                op.blocking = blocking;
            }
            if let Some(ev) = event_obj {
                async_io.set_async_event(aid, ev, store, sync);
            }
            if timeout_ns.is_some() {
                async_io.set_async_timeout(aid, timeout_ns, STATUS_IO_TIMEOUT);
            }
            let mut wakeups = Vec::new();
            let wait_handle = if is_alerted || blocking {
                let wh = match procs
                    .get_mut(cur_pid)
                    .ok_or(STATUS_INVALID_HANDLE)
                    .and_then(|p| p.handles.alloc(aobj, SYNCHRONIZE, 0))
                {
                    Ok(h) => h,
                    Err(st) => {
                        release_async_ref(aobj, async_io, store, sync, select, completions);
                        return Err(st);
                    }
                };
                store.grab_for_handle(aobj);
                async_io.set_async_wait_handle(aid, wh);
                if is_alerted {
                    wakeups.extend(async_io.alert_for_direct_result(
                        aid,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    ));
                }
                wh
            } else {
                0
            };
            if let Some(s) = self.sockets.get_mut(sock_id) {
                s.write_q.push_back(QueuedAsync {
                    async_id: aid,
                    async_obj: aobj,
                    is_send: true,
                });
            }
            self.reselect(sock_id, fds, async_io);
            (wait_handle, wakeups)
        } else {
            // `send_socket_completion_callback` clears AFD_POLL_WRITE on failure.
            if let Some(s) = self.sockets.get_mut(sock_id) {
                s.pending_events &= !AFD_POLL_WRITE;
                s.reported_events &= !AFD_POLL_WRITE;
            }
            self.reselect(sock_id, fds, async_io);
            (0, Vec::new())
        };

        Ok((
            SendSocketReply {
                __header: ReplyHeader {
                    error: status,
                    reply_size: 0,
                },
                wait,
                options,
                nonblocking: i32::from(nonblocking),
                __pad_20: [0; 4],
            },
            wakeups,
        ))
    }

    /// Handles Wine C `socket_get_events` (`server/sock.c:4483-4523`).
    /// Returns `(reply, status_bytes)` where `status_bytes` contains 13 `u32` NTSTATUS values.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_socket_get_events(
        &mut self,
        cur_tid: u32,
        req: &SocketGetEventsRequest,
        max_reply: usize,
        fds: &mut FdCore,
        async_io: &AsyncEngine,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<(SocketGetEventsReply, Vec<u8>), u32> {
        let mut status_arr = [0u32; AFD_POLL_BIT_COUNT];
        let byte_len = std::mem::size_of_val(&status_arr);
        if max_reply < byte_len {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let (sock_id, _) = resolve_socket_handle(store, procs, threads, cur_tid, req.handle, 0)?;
        let ev_obj = if req.event != 0 {
            Some(resolve_event_handle(
                store,
                procs,
                threads,
                cur_tid,
                req.event,
                EVENT_MODIFY_STATE,
            )?)
        } else {
            None
        };

        let flags = {
            let s = self.sockets.get_mut(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
            let f = s.pending_events & s.mask;
            for (i, err) in s.errors.iter().enumerate() {
                status_arr[i] = sock_get_ntstatus(*err);
            }
            s.pending_events &= !s.mask;
            f
        };
        self.reselect(sock_id, fds, async_io);
        if let Some(ev) = ev_obj {
            let _ = sync.reset_event_object(store, ev);
        }
        Ok((
            SocketGetEventsReply {
                __header: ReplyHeader::default(),
                flags,
                __pad_12: [0; 4],
            },
            pod_slice_to_bytes(&status_arr),
        ))
    }

    pub fn handle_socket_send_icmp_id(
        &mut self,
        cur_tid: u32,
        req: &SocketSendIcmpIdRequest,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<(), u32> {
        let (sock_id, _) = resolve_socket_handle(store, procs, threads, cur_tid, req.handle, 0)?;
        let s = self.sockets.get_mut(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
        if s.icmp_fixup.len() == MAX_ICMP_HISTORY_LENGTH {
            s.icmp_fixup.pop_front();
        }
        s.icmp_fixup.push_back(IcmpEntry {
            icmp_id: req.icmp_id,
            icmp_seq: req.icmp_seq,
        });
        Ok(())
    }

    pub fn handle_socket_get_icmp_id(
        &mut self,
        cur_tid: u32,
        req: &SocketGetIcmpIdRequest,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<SocketGetIcmpIdReply, u32> {
        let (sock_id, _) = resolve_socket_handle(store, procs, threads, cur_tid, req.handle, 0)?;
        let s = self.sockets.get_mut(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
        let Some(pos) = s.icmp_fixup.iter().position(|e| e.icmp_seq == req.icmp_seq) else {
            return Err(STATUS_NOT_FOUND);
        };
        let entry = s.icmp_fixup.remove(pos).unwrap();
        Ok(SocketGetIcmpIdReply {
            __header: ReplyHeader::default(),
            icmp_id: entry.icmp_id,
            __pad_10: [0; 6],
        })
    }

    /// Enumerates server-owned TCP `Socket` handles across all processes, matching
    /// Wine C `get_tcp_connections` (`server/sock.c:4618-4690`).
    pub fn handle_get_tcp_connections(
        &self,
        state_filter: u32,
        max_reply: usize,
        fds: &FdCore,
        store: &ObjectStore,
        procs: &ProcessTable,
    ) -> (GetTcpConnectionsReply, Vec<u8>) {
        let mut conns = Vec::new();
        for (&pid, proc) in &procs.processes {
            for (_, entry) in proc.handles.entries() {
                let Some(ObjectKind::Socket(sock_id)) = store.get(entry.obj).map(|h| &h.kind) else {
                    continue;
                };
                let Some(sock) = self.sockets.get(*sock_id) else {
                    continue;
                };
                if sock.sock_type as i32 != WS_SOCK_STREAM
                    || !(sock.family as i32 == WS_AF_INET || sock.family as i32 == WS_AF_INET6)
                {
                    continue;
                }
                let Some(raw_fd) = fds.get_unix_fd(sock.fd_id) else {
                    continue;
                };
                let socket_state = get_tcp_socket_state(raw_fd);
                if state_filter != 0 && socket_state != state_filter {
                    continue;
                }
                let mut conn = TcpConnection::default();
                if sock.family as i32 == WS_AF_INET {
                    let local_port = u16::from_ne_bytes([sock.addr[2], sock.addr[3]]) as u32;
                    let local_addr = read_u32_ne(&sock.addr, 4);
                    let (remote_addr, remote_port) = if sock.peer_addr_len > 0 {
                        (
                            read_u32_ne(&sock.peer_addr, 4),
                            u16::from_ne_bytes([sock.peer_addr[2], sock.peer_addr[3]]) as u32,
                        )
                    } else {
                        (0, 0)
                    };
                    conn.ipv4 = TcpConnectionIpv4 {
                        family: sock.family as u32,
                        owner: pid,
                        state: socket_state,
                        local_addr,
                        local_port,
                        remote_addr,
                        remote_port,
                    };
                } else {
                    let mut local_addr = [0u8; 16];
                    local_addr.copy_from_slice(&sock.addr[8..24]);
                    let local_scope_id = read_u32_ne(&sock.addr, 24);
                    let local_port = u16::from_ne_bytes([sock.addr[2], sock.addr[3]]) as u32;
                    let (remote_addr, remote_scope_id, remote_port) = if sock.peer_addr_len > 0 {
                        let mut ra = [0u8; 16];
                        ra.copy_from_slice(&sock.peer_addr[8..24]);
                        (
                            ra,
                            read_u32_ne(&sock.peer_addr, 24),
                            u16::from_ne_bytes([sock.peer_addr[2], sock.peer_addr[3]]) as u32,
                        )
                    } else {
                        ([0u8; 16], 0, 0)
                    };
                    conn.ipv6 = TcpConnectionIpv6 {
                        family: sock.family as u32,
                        owner: pid,
                        state: socket_state,
                        local_addr,
                        local_scope_id,
                        local_port,
                        remote_addr,
                        remote_scope_id,
                        remote_port,
                    };
                }
                let _ = TcpConnectionCommon {
                    family: sock.family as u32,
                    owner: pid,
                    state: socket_state,
                };
                conns.push(conn);
            }
        }
        let max_conns = max_reply / std::mem::size_of::<TcpConnection>();
        let count = conns.len() as u32;
        if max_conns < conns.len() {
            (
                GetTcpConnectionsReply {
                    __header: ReplyHeader {
                        error: STATUS_BUFFER_TOO_SMALL,
                        reply_size: 0,
                    },
                    count,
                    __pad_12: [0; 4],
                },
                Vec::new(),
            )
        } else {
            (
                GetTcpConnectionsReply {
                    __header: ReplyHeader::default(),
                    count,
                    __pad_12: [0; 4],
                },
                pod_slice_to_bytes(&conns),
            )
        }
    }

    /// Enumerates server-owned UDP `Socket` handles across all processes, matching
    /// Wine C `get_udp_endpoints` (`server/sock.c:4698-4759`).
    pub fn handle_get_udp_endpoints(
        &self,
        max_reply: usize,
        store: &ObjectStore,
        procs: &ProcessTable,
    ) -> (GetUdpEndpointsReply, Vec<u8>) {
        let mut endpts = Vec::new();
        for (&pid, proc) in &procs.processes {
            for (_, entry) in proc.handles.entries() {
                let Some(ObjectKind::Socket(sock_id)) = store.get(entry.obj).map(|h| &h.kind) else {
                    continue;
                };
                let Some(sock) = self.sockets.get(*sock_id) else {
                    continue;
                };
                if sock.sock_type as i32 != WS_SOCK_DGRAM
                    || !(sock.family as i32 == WS_AF_INET || sock.family as i32 == WS_AF_INET6)
                {
                    continue;
                }
                let mut endpt = UdpEndpoint::default();
                if sock.family as i32 == WS_AF_INET {
                    let port = u16::from_ne_bytes([sock.addr[2], sock.addr[3]]) as u32;
                    let addr = read_u32_ne(&sock.addr, 4);
                    endpt.ipv4 = UdpEndpointIpv4 {
                        family: sock.family as u32,
                        owner: pid,
                        addr,
                        port,
                    };
                } else {
                    let mut addr = [0u8; 16];
                    addr.copy_from_slice(&sock.addr[8..24]);
                    let scope_id = read_u32_ne(&sock.addr, 24);
                    let port = u16::from_ne_bytes([sock.addr[2], sock.addr[3]]) as u32;
                    endpt.ipv6 = UdpEndpointIpv6 {
                        family: sock.family as u32,
                        owner: pid,
                        addr,
                        scope_id,
                        port,
                    };
                }
                let _ = UdpEndpointCommon {
                    family: sock.family as u32,
                    owner: pid,
                };
                endpts.push(endpt);
            }
        }
        let max_endpts = max_reply / std::mem::size_of::<UdpEndpoint>();
        let count = endpts.len() as u32;
        if max_endpts < endpts.len() {
            (
                GetUdpEndpointsReply {
                    __header: ReplyHeader {
                        error: STATUS_BUFFER_TOO_SMALL,
                        reply_size: 0,
                    },
                    count,
                    __pad_12: [0; 4],
                },
                Vec::new(),
            )
        } else {
            (
                GetUdpEndpointsReply {
                    __header: ReplyHeader::default(),
                    count,
                    __pad_12: [0; 4],
                },
                pod_slice_to_bytes(&endpts),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_socket_ioctl(
        &mut self,
        cur_tid: u32,
        sock_id: SocketId,
        code: u32,
        in_buf: &[u8],
        max_reply: usize,
        async_id: Option<AsyncId>,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<(u32, Vec<u8>, Vec<WaitWakeup>), u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let cur_machine = procs.get(cur_pid).map(|p| p.machine).unwrap_or(IMAGE_FILE_MACHINE_AMD64);
        let fd_id = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?.fd_id;

        let unix_fd = if code != IOCTL_AFD_WINE_CREATE && code != IOCTL_AFD_POLL {
            fds.get_unix_fd(fd_id).ok_or(STATUS_INVALID_HANDLE)?
        } else {
            -1
        };

        match code {
            IOCTL_AFD_WINE_CREATE => {
                if in_buf.len() != AFD_CREATE_PARAMS_SIZE {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let family = read_i32_ne(in_buf, 0);
                let sock_type = read_i32_ne(in_buf, 4);
                let protocol = read_i32_ne(in_buf, 8);
                self.init_socket(sock_id, family, sock_type, protocol, fds, store, sync, select, completions)?;
                Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_WINE_ACCEPT => {
                if max_reply != std::mem::size_of::<u32>() {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                match self.accept_socket(sock_id, fds, async_io, store, sync) {
                    Ok((accept_id, accept_obj)) => {
                        let handle = match procs.get_mut(cur_pid).ok_or(STATUS_INVALID_HANDLE)?.handles.alloc(
                            accept_obj,
                            ObjectTypeId::File.map_access(GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE),
                            HANDLE_FLAG_INHERIT,
                        ) {
                            Ok(h) => {
                                store.grab_for_handle(accept_obj);
                                h
                            }
                            Err(st) => {
                                let _ = store.release(accept_obj);
                                let _ = self.close_socket(
                                    accept_id,
                                    fds,
                                    async_io,
                                    store,
                                    sync,
                                    select,
                                    completions,
                                    procs,
                                    threads,
                                );
                                return Err(st);
                            }
                        };
                        if let Some(a) = self.sockets.get_mut(accept_id) {
                            a.wparam = handle;
                        }
                        self.reselect(accept_id, fds, async_io);
                        let _ = store.release(accept_obj);
                        Ok((STATUS_SUCCESS, handle.to_ne_bytes().to_vec(), Vec::new()))
                    }
                    Err(st) => {
                        let nonblocking = self.sockets.get(sock_id).is_some_and(|s| s.nonblocking);
                        if nonblocking || st != STATUS_DEVICE_NOT_READY {
                            return Err(st);
                        }
                        let Some(aid) = async_id else {
                            return Err(STATUS_DEVICE_NOT_READY);
                        };
                        let aobj = async_io.get(aid).ok_or(STATUS_INVALID_PARAMETER)?.obj;
                        store.grab(aobj);
                        if let Some(s) = self.sockets.get_mut(sock_id) {
                            s.accept_list.push_back(AcceptReq {
                                async_id: aid,
                                async_obj: aobj,
                                accept_sock: None,
                                accepted: false,
                                recv_len: 0,
                                local_len: 0,
                                out_size: 0,
                            });
                        }
                        self.reselect(sock_id, fds, async_io);
                        Ok((STATUS_PENDING, Vec::new(), Vec::new()))
                    }
                }
            }

            IOCTL_AFD_WINE_ACCEPT_INTO => {
                if in_buf.len() != AFD_ACCEPT_INTO_PARAMS_SIZE {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let accept_handle = read_u32_ne(in_buf, 0);
                let recv_len = read_u32_ne(in_buf, 4);
                let local_len = read_u32_ne(in_buf, 8);
                let recv_len_sz = recv_len as usize;
                let local_len_sz = local_len as usize;
                if max_reply < recv_len_sz || max_reply - recv_len_sz < local_len_sz {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let remote_len = max_reply - recv_len_sz - local_len_sz;
                if remote_len < 4 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let access = FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | FILE_READ_DATA;
                let (accept_id, _) = resolve_socket_handle(store, procs, threads, cur_tid, accept_handle, access)?;
                if accept_id == sock_id {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if self.sockets.get(accept_id).is_some_and(|a| {
                    a.accept_pending_listener.is_some() || a.accept_recv_req.is_some()
                }) {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let Some(aid) = async_id else {
                    return Err(STATUS_INVALID_PARAMETER);
                };
                let aobj = async_io.get(aid).ok_or(STATUS_INVALID_PARAMETER)?.obj;
                store.grab(aobj);
                let req = AcceptReq {
                    async_id: aid,
                    async_obj: aobj,
                    accept_sock: Some(accept_id),
                    accepted: false,
                    recv_len,
                    local_len,
                    out_size: max_reply,
                };
                if let Some(a) = self.sockets.get_mut(accept_id) {
                    a.accept_pending_listener = Some((sock_id, aid));
                    a.wparam = accept_handle;
                }
                if let Some(s) = self.sockets.get_mut(sock_id) {
                    s.accept_list.push_back(req);
                }
                self.reselect(sock_id, fds, async_io);
                Ok((STATUS_PENDING, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_LISTEN => {
                if in_buf.len() < AFD_LISTEN_PARAMS_SIZE {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let backlog = read_i32_ne(in_buf, 4);
                let (sock_type, family, bound, empty_unix_path) = {
                    let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                    (
                        s.sock_type as i32,
                        s.family as i32,
                        s.bound,
                        s.family as i32 == WS_AF_UNIX && s.addr[2] == 0,
                    )
                };
                if sock_type == WS_SOCK_DGRAM {
                    return Err(STATUS_NOT_SUPPORTED);
                }
                if !bound {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if unsafe { libc::listen(unix_fd, backlog) } < 0 {
                    let err = last_errno();
                    if !(err == libc::EINVAL && family == WS_AF_UNIX && empty_unix_path) {
                        return Err(sock_get_ntstatus(err));
                    }
                }
                if let Some(s) = self.sockets.get_mut(sock_id) {
                    s.state = SockState::Listening;
                }
                fds.allow_caching(fd_id);
                self.reselect(sock_id, fds, async_io);
                Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_WINE_CONNECT => {
                if in_buf.len() < AFD_CONNECT_PARAMS_SIZE {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let addr_len = read_i32_ne(in_buf, 0);
                let synchronous = read_i32_ne(in_buf, 4) != 0;
                if addr_len < 0 || in_buf.len() - AFD_CONNECT_PARAMS_SIZE < addr_len as usize {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let addr_end = AFD_CONNECT_PARAMS_SIZE + addr_len as usize;
                let wsaddr = &in_buf[AFD_CONNECT_PARAMS_SIZE..addr_end];
                let trailing = &in_buf[addr_end..];

                let (state, bound, family, sock_type, has_accept_recv, has_connect_req, nonblocking) = {
                    let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                    (
                        s.state,
                        s.bound,
                        s.family as i32,
                        s.sock_type as i32,
                        s.accept_recv_req.is_some(),
                        s.connect_req.is_some(),
                        s.nonblocking,
                    )
                };
                if !synchronous && !bound {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if has_accept_recv || has_connect_req {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                match state {
                    SockState::Listening => return Err(STATUS_INVALID_PARAMETER),
                    SockState::Connecting => {
                        return Err(if synchronous {
                            STATUS_ADDRESS_ALREADY_ASSOCIATED
                        } else {
                            STATUS_INVALID_PARAMETER
                        });
                    }
                    SockState::Connected => return Err(STATUS_CONNECTION_ACTIVE),
                    SockState::Unconnected | SockState::Connectionless => {}
                }

                let mut send_data = trailing.to_vec();
                let (mut unix_storage, unix_len) = if family == WS_AF_UNIX {
                    if wsaddr.len() < 3 || wsaddr[2] == 0 {
                        return Err(win32_error_status(WSAEINVAL));
                    }
                    let path_end = trailing.iter().position(|&b| b == 0).unwrap_or(trailing.len());
                    let path_bytes = &trailing[..path_end];
                    let mut sun: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                    sun.sun_family = libc::AF_UNIX as libc::sa_family_t;
                    if path_bytes.len() >= sun.sun_path.len() {
                        return Err(STATUS_INVALID_ADDRESS);
                    }
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            path_bytes.as_ptr(),
                            sun.sun_path.as_mut_ptr() as *mut u8,
                            path_bytes.len(),
                        );
                    }
                    send_data.clear();
                    let mut st: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            &sun as *const libc::sockaddr_un as *const u8,
                            &mut st as *mut libc::sockaddr_storage as *mut u8,
                            std::mem::size_of::<libc::sockaddr_un>(),
                        );
                    }
                    (st, std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t)
                } else {
                    sockaddr_to_unix(wsaddr).ok_or(STATUS_INVALID_ADDRESS)?
                };

                if unix_storage.ss_family as i32 == libc::AF_INET {
                    let sin = unsafe {
                        &mut *(&mut unix_storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in)
                    };
                    if sin.sin_addr.s_addr.to_ne_bytes() == MAGIC_LOOPBACK_ADDR {
                        sin.sin_addr.s_addr = libc::INADDR_LOOPBACK.to_be();
                    }
                }
                let peer_storage = unix_storage;

                let mut ret = unsafe {
                    libc::connect(
                        unix_fd,
                        &unix_storage as *const libc::sockaddr_storage as *const libc::sockaddr,
                        unix_len,
                    )
                };
                if ret < 0 && last_errno() == libc::ECONNABORTED {
                    ret = unsafe {
                        libc::connect(
                            unix_fd,
                            &unix_storage as *const libc::sockaddr_storage as *const libc::sockaddr,
                            unix_len,
                        )
                    };
                }
                let mut err = if ret < 0 { last_errno() } else { 0 };
                if ret < 0
                    && err == libc::EACCES
                    && state == SockState::Connectionless
                    && unix_storage.ss_family as i32 == libc::AF_INET
                {
                    let broadcast = getsockopt_int(unix_fd, libc::SOL_SOCKET, libc::SO_BROADCAST)
                        .unwrap_or(1);
                    if broadcast == 0 {
                        let _ = setsockopt_int(unix_fd, libc::SOL_SOCKET, libc::SO_BROADCAST, 1);
                        ret = unsafe {
                            libc::connect(
                                unix_fd,
                                &unix_storage as *const libc::sockaddr_storage as *const libc::sockaddr,
                                unix_len,
                            )
                        };
                        err = if ret < 0 { last_errno() } else { 0 };
                        let _ = setsockopt_int(unix_fd, libc::SOL_SOCKET, libc::SO_BROADCAST, 0);
                    }
                }
                if ret < 0 && err != libc::EINPROGRESS {
                    return Err(sock_get_ntstatus(err));
                }

                fds.allow_caching(fd_id);
                if family == WS_AF_UNIX {
                    if let Some(s) = self.sockets.get_mut(sock_id) {
                        let n = wsaddr.len().min(WS_SOCKADDR_UN_SIZE);
                        s.peer_addr.fill(0);
                        s.peer_addr[..n].copy_from_slice(&wsaddr[..n]);
                        s.peer_addr_len = WS_SOCKADDR_UN_SIZE;
                        s.bound = true;
                    }
                } else {
                    let mut local_st: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                    let mut local_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                    let got_local = unsafe {
                        libc::getsockname(
                            unix_fd,
                            &mut local_st as *mut libc::sockaddr_storage as *mut libc::sockaddr,
                            &mut local_len,
                        )
                    } == 0;
                    let mut local_ws = [0u8; MAX_WS_SOCKADDR_SIZE];
                    let mut peer_ws = [0u8; MAX_WS_SOCKADDR_SIZE];
                    let lws_len = if got_local {
                        sockaddr_from_unix(&local_st, &mut local_ws).unwrap_or(0)
                    } else {
                        0
                    };
                    let pws_len = sockaddr_from_unix(&peer_storage, &mut peer_ws).unwrap_or(0);
                    if let Some(s) = self.sockets.get_mut(sock_id) {
                        if got_local {
                            s.addr = local_ws;
                            s.addr_len = lws_len;
                        }
                        s.peer_addr = peer_ws;
                        s.peer_addr_len = pws_len;
                        s.bound = true;
                    }
                }

                if ret == 0 {
                    if sock_type != WS_SOCK_DGRAM {
                        if let Some(s) = self.sockets.get_mut(sock_id) {
                            s.state = SockState::Connected;
                            s.connect_time = current_nt_time();
                        }
                        reset_tcp_user_timeout(unix_fd);
                    }
                    if send_data.is_empty() {
                        return Ok((STATUS_SUCCESS, Vec::new(), Vec::new()));
                    }
                }

                if sock_type != WS_SOCK_DGRAM && ret != 0
                    && let Some(s) = self.sockets.get_mut(sock_id)
                {
                    s.state = SockState::Connecting;
                }

                if synchronous && nonblocking {
                    self.reselect(sock_id, fds, async_io);
                    return Err(STATUS_DEVICE_NOT_READY);
                }

                let Some(aid) = async_id else {
                    self.reselect(sock_id, fds, async_io);
                    return Ok((STATUS_PENDING, Vec::new(), Vec::new()));
                };
                let aobj = async_io.get(aid).ok_or(STATUS_INVALID_PARAMETER)?.obj;
                store.grab(aobj);
                if let Some(s) = self.sockets.get_mut(sock_id) {
                    s.connect_req = Some(ConnectReq {
                        async_id: aid,
                        async_obj: aobj,
                        send_data,
                        send_cursor: 0,
                    });
                }
                self.reselect(sock_id, fds, async_io);
                Ok((STATUS_PENDING, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_WINE_SHUTDOWN => {
                if in_buf.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let how = read_u32_ne(in_buf, 0);
                if how > SD_BOTH {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                self.prune_io_queues(sock_id, fds, async_io, store, sync, select, completions);
                let state = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?.state;
                if state != SockState::Connected && state != SockState::Connectionless {
                    return Err(STATUS_INVALID_CONNECTION);
                }
                let mut do_shut_wr = false;
                let mut old_ev = None;
                if let Some(s) = self.sockets.get_mut(sock_id) {
                    if how != SD_SEND {
                        s.rd_shutdown = true;
                    }
                    if how != SD_RECEIVE {
                        s.wr_shutdown = true;
                        if s.write_q.is_empty() {
                            do_shut_wr = true;
                        } else {
                            s.wr_shutdown_pending = true;
                        }
                    }
                    if how == SD_BOTH {
                        old_ev = s.event.take();
                        s.window = 0;
                        s.mask = 0;
                        s.nonblocking = true;
                    }
                }
                if do_shut_wr {
                    unsafe {
                        let _ = libc::shutdown(unix_fd, libc::SHUT_WR);
                    }
                }
                if let Some(ev) = old_ev {
                    release_event_ref(ev, store, sync);
                }
                self.reselect(sock_id, fds, async_io);
                Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_WINE_ADDRESS_LIST_CHANGE => {
                if in_buf.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let force_async = read_i32_ne(in_buf, 0) != 0;
                if self.sockets.get(sock_id).is_some_and(|s| s.nonblocking) && !force_async {
                    return Err(STATUS_DEVICE_NOT_READY);
                }
                // Netlink ifchange FD is not registered in standalone FdCore yet.
                Err(STATUS_NOT_SUPPORTED)
            }

            IOCTL_AFD_WINE_FIONBIO => {
                if in_buf.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let enable = read_i32_ne(in_buf, 0) != 0;
                let s = self.sockets.get_mut(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                if enable {
                    s.nonblocking = true;
                } else {
                    if s.mask != 0 {
                        return Err(STATUS_INVALID_PARAMETER);
                    }
                    s.nonblocking = false;
                }
                Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_EVENT_SELECT => {
                let (ev_handle, mask) = if is_machine_64bit(cur_machine) {
                    if in_buf.len() < AFD_EVENT_SELECT_64_SIZE {
                        return Err(STATUS_INVALID_PARAMETER);
                    }
                    (read_u64_ne(in_buf, 0) as u32, read_u32_ne(in_buf, 8))
                } else {
                    if in_buf.len() < AFD_EVENT_SELECT_32_SIZE {
                        return Err(STATUS_INVALID_PARAMETER);
                    }
                    (read_u32_ne(in_buf, 0), read_u32_ne(in_buf, 4))
                };
                let new_ev = if ev_handle != 0 || mask != 0 {
                    match resolve_event_handle(store, procs, threads, cur_tid, ev_handle, EVENT_MODIFY_STATE) {
                        Ok(ev) => Some(ev),
                        Err(_) => return Err(STATUS_INVALID_PARAMETER),
                    }
                } else {
                    None
                };
                if let Some(ev) = new_ev {
                    store.grab(ev);
                }
                let (old_ev, pending_events) = {
                    let s = self.sockets.get_mut(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                    let old = std::mem::replace(&mut s.event, new_ev);
                    s.mask = mask;
                    s.window = 0;
                    s.message = 0;
                    s.wparam = 0;
                    s.nonblocking = true;
                    (old, s.pending_events)
                };
                if let Some(old) = old_ev {
                    release_event_ref(old, store, sync);
                }
                self.reselect(sock_id, fds, async_io);
                let mut wakeups = Vec::new();
                if let Some(ev) = new_ev
                    && (pending_events & mask) != 0
                    && let Some(out) = sync.signal_event_object(store, ev)
                {
                    wakeups.extend(select.notify_object_signaled(out.obj, out.wake_count, store, sync));
                }
                Ok((STATUS_SUCCESS, Vec::new(), wakeups))
            }

            IOCTL_AFD_WINE_MESSAGE_SELECT => {
                if in_buf.len() < AFD_MESSAGE_SELECT_PARAMS_SIZE {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let handle = read_u32_ne(in_buf, 0);
                let window = read_u32_ne(in_buf, 4);
                let message = read_u32_ne(in_buf, 8);
                let mask = read_u32_ne(in_buf, 12);
                let old_ev = {
                    let s = self.sockets.get_mut(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                    if window != 0 {
                        s.pending_events = 0;
                        s.reported_events = 0;
                    }
                    s.mask = mask;
                    s.window = window;
                    s.message = message;
                    s.wparam = handle;
                    s.nonblocking = true;
                    s.event.take()
                };
                if let Some(old) = old_ev {
                    release_event_ref(old, store, sync);
                }
                self.reselect(sock_id, fds, async_io);
                Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_BIND => {
                if in_buf.len() < max_reply {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let in_size = in_buf.len() - max_reply;
                if in_size < 6 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let sa_family = u16::from_ne_bytes([in_buf[4], in_buf[5]]) as i32;
                let unix_path_len = if sa_family == WS_AF_UNIX {
                    let min_un = 4 + WS_SOCKADDR_UN_SIZE;
                    if in_size < min_un {
                        return Err(STATUS_INVALID_PARAMETER);
                    }
                    in_size - min_un
                } else {
                    0
                };
                if max_reply < in_size - 4 - unix_path_len {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let (bound, family, reuseaddr, exclusiveaddruse, sock_type) = {
                    let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                    (s.bound, s.family as i32, s.reuseaddr, s.exclusiveaddruse, s.sock_type as i32)
                };
                if bound {
                    return Err(STATUS_ADDRESS_ALREADY_ASSOCIATED);
                }

                let wsaddr = &in_buf[4..in_size];
                if (family == WS_AF_UNIX) != (sa_family == WS_AF_UNIX) {
                    return Err(STATUS_INVALID_ADDRESS);
                }
                let (unix_storage, unix_len) = if family == WS_AF_UNIX {
                    let mut sun: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                    sun.sun_family = libc::AF_UNIX as libc::sa_family_t;
                    if wsaddr.len() >= 3 && wsaddr[2] != 0 && unix_path_len > 0 {
                        let path_raw = &in_buf[4 + WS_SOCKADDR_UN_SIZE..in_size];
                        let path_end = path_raw.iter().position(|&b| b == 0).unwrap_or(path_raw.len());
                        let path_bytes = &path_raw[..path_end];
                        if path_bytes.len() >= sun.sun_path.len() {
                            return Err(STATUS_INVALID_ADDRESS);
                        }
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                path_bytes.as_ptr(),
                                sun.sun_path.as_mut_ptr() as *mut u8,
                                path_bytes.len(),
                            );
                        }
                    }
                    let mut st: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            &sun as *const libc::sockaddr_un as *const u8,
                            &mut st as *mut libc::sockaddr_storage as *mut u8,
                            std::mem::size_of::<libc::sockaddr_un>(),
                        );
                    }
                    (st, std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t)
                } else {
                    sockaddr_to_unix(wsaddr).ok_or(STATUS_INVALID_ADDRESS)?
                };
                let mut bind_storage = unix_storage;
                if unix_storage.ss_family as i32 == libc::AF_INET {
                    let sin = unsafe {
                        &mut *(&mut bind_storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in)
                    };
                    if sin.sin_addr.s_addr.to_ne_bytes() == MAGIC_LOOPBACK_ADDR {
                        sin.sin_addr.s_addr = libc::INADDR_ANY.to_be();
                    }
                }

                let v6only = if family == WS_AF_INET6 {
                    getsockopt_int(unix_fd, libc::IPPROTO_IPV6, IPV6_V6ONLY_OPT).unwrap_or(1) != 0
                } else {
                    true
                };
                {
                    let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                    self.check_addr_usage(s, &bind_storage, v6only)?;
                }

                let empty_unix = family == WS_AF_UNIX && (wsaddr.len() < 3 || wsaddr[2] == 0);
                if unsafe {
                    libc::bind(
                        unix_fd,
                        &bind_storage as *const libc::sockaddr_storage as *const libc::sockaddr,
                        unix_len,
                    )
                } < 0
                {
                    let mut err = last_errno();
                    if err == libc::EADDRINUSE && reuseaddr {
                        err = libc::EACCES;
                    }
                    if !(err == libc::EINVAL && empty_unix) {
                        return Err(sock_get_ntstatus(err));
                    }
                }

                let _ = (exclusiveaddruse, sock_type);
                let mut actual_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                let mut actual_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                if unsafe {
                    libc::getsockname(
                        unix_fd,
                        &mut actual_storage as *mut libc::sockaddr_storage as *mut libc::sockaddr,
                        &mut actual_len,
                    )
                } == 0
                {
                    if actual_storage.ss_family as i32 == libc::AF_INET {
                        let orig = unsafe {
                            &*(&unix_storage as *const libc::sockaddr_storage as *const libc::sockaddr_in)
                        };
                        let act = unsafe {
                            &mut *(&mut actual_storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in)
                        };
                        act.sin_addr = orig.sin_addr;
                    }
                    if actual_storage.ss_family as i32 == libc::AF_UNIX {
                        if let Some(s) = self.sockets.get_mut(sock_id) {
                            s.addr.fill(0);
                            s.addr[0..2].copy_from_slice(&(WS_AF_UNIX as u16).to_ne_bytes());
                            let copy_len = wsaddr.len().saturating_sub(2).min(108);
                            s.addr[2..2 + copy_len].copy_from_slice(&wsaddr[2..2 + copy_len]);
                            s.addr_len = WS_SOCKADDR_UN_SIZE;
                            s.bound = true;
                        }
                    } else {
                        let mut ws = [0u8; MAX_WS_SOCKADDR_SIZE];
                        if let Some(ws_len) = sockaddr_from_unix(&actual_storage, &mut ws)
                            && let Some(s) = self.sockets.get_mut(sock_id)
                        {
                            s.addr = ws;
                            s.addr_len = ws_len;
                            s.bound = true;
                        }
                    }
                    self.update_addr_usage(sock_id, &actual_storage, v6only);
                } else if let Some(s) = self.sockets.get_mut(sock_id) {
                    s.bound = true;
                }

                let out = if let Some(s) = self.sockets.get(sock_id)
                    && max_reply >= s.addr_len
                {
                    s.addr[..s.addr_len].to_vec()
                } else {
                    Vec::new()
                };
                Ok((STATUS_SUCCESS, out, Vec::new()))
            }

            IOCTL_AFD_GETSOCKNAME => {
                let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                if !s.bound {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if max_reply < s.addr_len {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let out_len = if s.family as i32 == WS_AF_UNIX && s.addr[2] != 0 {
                    let nul = s.addr[2..WS_SOCKADDR_UN_SIZE]
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(108);
                    2 + nul + 1
                } else {
                    s.addr_len
                };
                Ok((STATUS_SUCCESS, s.addr[..out_len].to_vec(), Vec::new()))
            }

            IOCTL_AFD_WINE_GETPEERNAME => {
                let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                if !matches!(
                    s.state,
                    SockState::Connected | SockState::Connecting | SockState::Connectionless
                ) {
                    return Err(STATUS_INVALID_CONNECTION);
                }
                if s.connect_req.is_some() {
                    return Err(STATUS_INVALID_CONNECTION);
                }
                if s.peer_addr_len == 0 && s.sock_type as i32 == WS_SOCK_DGRAM {
                    return Err(STATUS_INVALID_CONNECTION);
                }
                if max_reply < s.peer_addr_len {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                Ok((STATUS_SUCCESS, s.peer_addr[..s.peer_addr_len].to_vec(), Vec::new()))
            }

            IOCTL_AFD_WINE_DEFER => {
                if in_buf.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let handle = read_u32_ne(in_buf, 0);
                let (def_id, def_obj) = resolve_socket_handle(store, procs, threads, cur_tid, handle, 0)?;
                if def_id == sock_id {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                store.grab(def_obj);
                let old = self
                    .sockets
                    .get_mut(sock_id)
                    .ok_or(STATUS_INVALID_HANDLE)?
                    .deferred
                    .replace((def_id, def_obj));
                if let Some((old_id, old_obj)) = old
                    && let Some(removed) = store.release(old_obj)
                    && matches!(removed.kind, ObjectKind::Socket(_))
                {
                    let _ = self.close_socket(
                        old_id,
                        fds,
                        async_io,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    );
                }
                Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_WINE_GET_INFO => {
                if max_reply < 12 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                let mut out = Vec::with_capacity(12);
                out.extend_from_slice(&(s.family as i32).to_ne_bytes());
                out.extend_from_slice(&(s.sock_type as i32).to_ne_bytes());
                out.extend_from_slice(&(s.proto as i32).to_ne_bytes());
                Ok((STATUS_SUCCESS, out, Vec::new()))
            }

            IOCTL_AFD_WINE_GET_SO_ACCEPTCONN => {
                if max_reply < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let listening = i32::from(
                    self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?.state
                        == SockState::Listening,
                );
                Ok((STATUS_SUCCESS, listening.to_ne_bytes().to_vec(), Vec::new()))
            }

            IOCTL_AFD_WINE_GET_SO_ERROR => {
                if max_reply < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let mut error = self.read_sock_error(sock_id, fds, None);
                if error == 0
                    && let Some(s) = self.sockets.get(sock_id)
                {
                    for &e in &s.errors {
                        if e != 0 {
                            error = e;
                            break;
                        }
                    }
                }
                let wsa_err = sock_get_error(error);
                Ok((STATUS_SUCCESS, wsa_err.to_ne_bytes().to_vec(), Vec::new()))
            }

            IOCTL_AFD_WINE_GET_SO_RCVBUF => {
                if max_reply < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let rcvbuf = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?.rcvbuf;
                Ok((STATUS_SUCCESS, rcvbuf.to_ne_bytes().to_vec(), Vec::new()))
            }

            IOCTL_AFD_WINE_SET_SO_RCVBUF => {
                if in_buf.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let rcvbuf = read_u32_ne(in_buf, 0);
                let set_rcvbuf = rcvbuf.max(MIN_RCVBUF);
                if setsockopt_int(unix_fd, libc::SOL_SOCKET, libc::SO_RCVBUF, set_rcvbuf as i32) != 0 {
                    return Err(sock_get_ntstatus(last_errno()));
                }
                if let Some(s) = self.sockets.get_mut(sock_id) {
                    s.rcvbuf = rcvbuf;
                }
                Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_WINE_GET_SO_RCVTIMEO => {
                if max_reply < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let v = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?.rcvtimeo;
                Ok((STATUS_SUCCESS, v.to_ne_bytes().to_vec(), Vec::new()))
            }

            IOCTL_AFD_WINE_SET_SO_RCVTIMEO => {
                if in_buf.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let v = read_u32_ne(in_buf, 0);
                self.sockets.get_mut(sock_id).ok_or(STATUS_INVALID_HANDLE)?.rcvtimeo = v;
                Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_WINE_GET_SO_REUSEADDR => {
                if max_reply == 0 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let v = i32::from(self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?.reuseaddr);
                let bytes = v.to_ne_bytes();
                Ok((STATUS_SUCCESS, bytes[..max_reply.min(4)].to_vec(), Vec::new()))
            }

            IOCTL_AFD_WINE_SET_SO_REUSEADDR => {
                if in_buf.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let reuse = read_i32_ne(in_buf, 0) != 0;
                let (excl, family, sock_type) = {
                    let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                    (s.exclusiveaddruse, s.family as i32, s.sock_type as i32)
                };
                if reuse && excl {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if !is_tcp_family_type(family, sock_type)
                    && setsockopt_int(unix_fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, i32::from(reuse)) != 0
                {
                    return Err(sock_get_ntstatus(last_errno()));
                }
                self.sockets.get_mut(sock_id).ok_or(STATUS_INVALID_HANDLE)?.reuseaddr = reuse;
                Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_WINE_GET_SO_EXCLUSIVEADDRUSE => {
                if max_reply == 0 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let v = i32::from(self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?.exclusiveaddruse);
                let bytes = v.to_ne_bytes();
                Ok((STATUS_SUCCESS, bytes[..max_reply.min(4)].to_vec(), Vec::new()))
            }

            IOCTL_AFD_WINE_SET_SO_EXCLUSIVEADDRUSE => {
                if in_buf.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let exclusive = read_i32_ne(in_buf, 0) != 0;
                let s = self.sockets.get_mut(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                if exclusive && s.reuseaddr {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                s.exclusiveaddruse = exclusive;
                Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_WINE_GET_SO_SNDBUF => {
                if max_reply < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let sndbuf = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?.sndbuf;
                Ok((STATUS_SUCCESS, sndbuf.to_ne_bytes().to_vec(), Vec::new()))
            }

            IOCTL_AFD_WINE_SET_SO_SNDBUF => {
                if in_buf.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let sndbuf = read_u32_ne(in_buf, 0);
                if setsockopt_int(unix_fd, libc::SOL_SOCKET, libc::SO_SNDBUF, sndbuf as i32) != 0 {
                    return Err(sock_get_ntstatus(last_errno()));
                }
                if let Some(s) = self.sockets.get_mut(sock_id) {
                    s.sndbuf = sndbuf;
                }
                Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_WINE_GET_SO_SNDTIMEO => {
                if max_reply < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let v = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?.sndtimeo;
                Ok((STATUS_SUCCESS, v.to_ne_bytes().to_vec(), Vec::new()))
            }

            IOCTL_AFD_WINE_SET_SO_SNDTIMEO => {
                if in_buf.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let v = read_u32_ne(in_buf, 0);
                self.sockets.get_mut(sock_id).ok_or(STATUS_INVALID_HANDLE)?.sndtimeo = v;
                Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_WINE_GET_SO_CONNECT_TIME => {
                if max_reply < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                let secs = if s.state == SockState::Connected {
                    ((current_nt_time().saturating_sub(s.connect_time)) / 10_000_000) as u32
                } else {
                    u32::MAX
                };
                Ok((STATUS_SUCCESS, secs.to_ne_bytes().to_vec(), Vec::new()))
            }

            IOCTL_AFD_WINE_GET_IP_RECVECN | IOCTL_AFD_WINE_GET_IP_RECVTOS => {
                let flag = if code == IOCTL_AFD_WINE_GET_IP_RECVECN {
                    SERVER_SOCKET_RECV_ECN
                } else {
                    SERVER_SOCKET_RECV_TOS
                };
                let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                if (s.sock_type as i32 != WS_SOCK_DGRAM && s.sock_type as i32 != WS_SOCK_RAW)
                    || s.family as i32 != WS_AF_INET
                {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if max_reply < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let val = i32::from((s.ctrlrecv_options & flag) != 0);
                Ok((STATUS_SUCCESS, val.to_ne_bytes().to_vec(), Vec::new()))
            }

            IOCTL_AFD_WINE_SET_IP_RECVECN | IOCTL_AFD_WINE_SET_IP_RECVTOS => {
                let flag = if code == IOCTL_AFD_WINE_SET_IP_RECVECN {
                    SERVER_SOCKET_RECV_ECN
                } else {
                    SERVER_SOCKET_RECV_TOS
                };
                let (sock_type, family) = {
                    let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                    (s.sock_type as i32, s.family as i32)
                };
                if (sock_type != WS_SOCK_DGRAM && sock_type != WS_SOCK_RAW) || family != WS_AF_INET {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if in_buf.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let val = read_i32_ne(in_buf, 0);
                if setsockopt_int(unix_fd, libc::IPPROTO_IP, IP_RECVTOS_OPT, val) != 0 {
                    return Err(sock_get_ntstatus(last_errno()));
                }
                if let Some(s) = self.sockets.get_mut(sock_id) {
                    if val != 0 {
                        s.ctrlrecv_options |= flag;
                    } else {
                        s.ctrlrecv_options &= !flag;
                    }
                }
                Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_WINE_GET_IPV6_RECVECN | IOCTL_AFD_WINE_GET_IPV6_RECVTCLASS => {
                let flag = if code == IOCTL_AFD_WINE_GET_IPV6_RECVECN {
                    SERVER_SOCKET_RECV_ECN
                } else {
                    SERVER_SOCKET_RECV_TCLASS
                };
                let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                if (s.sock_type as i32 != WS_SOCK_DGRAM && s.sock_type as i32 != WS_SOCK_RAW)
                    || s.family as i32 != WS_AF_INET6
                {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if max_reply < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let val = i32::from((s.ctrlrecv_options & flag) != 0);
                Ok((STATUS_SUCCESS, val.to_ne_bytes().to_vec(), Vec::new()))
            }

            IOCTL_AFD_WINE_SET_IPV6_RECVECN | IOCTL_AFD_WINE_SET_IPV6_RECVTCLASS => {
                let flag = if code == IOCTL_AFD_WINE_SET_IPV6_RECVECN {
                    SERVER_SOCKET_RECV_ECN
                } else {
                    SERVER_SOCKET_RECV_TCLASS
                };
                let (sock_type, family) = {
                    let s = self.sockets.get(sock_id).ok_or(STATUS_INVALID_HANDLE)?;
                    (s.sock_type as i32, s.family as i32)
                };
                if (sock_type != WS_SOCK_DGRAM && sock_type != WS_SOCK_RAW) || family != WS_AF_INET6 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if in_buf.len() < 4 {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let val = read_i32_ne(in_buf, 0);
                if setsockopt_int(unix_fd, libc::IPPROTO_IPV6, IPV6_RECVTCLASS_OPT, val) != 0 {
                    return Err(sock_get_ntstatus(last_errno()));
                }
                if let Some(s) = self.sockets.get_mut(sock_id) {
                    if val != 0 {
                        s.ctrlrecv_options |= flag;
                    } else {
                        s.ctrlrecv_options &= !flag;
                    }
                }
                Ok((STATUS_SUCCESS, Vec::new(), Vec::new()))
            }

            IOCTL_AFD_POLL => {
                if max_reply < in_buf.len() {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let is_64bit = is_machine_64bit(cur_machine);
                let entry_size = if is_64bit {
                    AFD_POLL_SOCKET_64_SIZE
                } else {
                    AFD_POLL_SOCKET_32_SIZE
                };
                if in_buf.len() < AFD_POLL_HEADER_SIZE + entry_size {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let orig_timeout = read_i64_ne(in_buf, 0);
                let count = read_u32_ne(in_buf, 8);
                let exclusive = in_buf[12] != 0;
                if count == 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let needed = (count as usize)
                    .checked_mul(entry_size)
                    .and_then(|n| n.checked_add(AFD_POLL_HEADER_SIZE))
                    .ok_or(STATUS_INVALID_PARAMETER)?;
                if in_buf.len() < needed {
                    return Err(STATUS_INVALID_PARAMETER);
                }

                let mut entries = Vec::with_capacity(count as usize);
                for i in 0..count as usize {
                    let off = AFD_POLL_HEADER_SIZE + i * entry_size;
                    let (handle, flags) = if is_64bit {
                        (read_u64_ne(in_buf, off), read_u32_ne(in_buf, off + 8))
                    } else {
                        (read_u32_ne(in_buf, off) as u64, read_u32_ne(in_buf, off + 4))
                    };
                    let (target_id, _) = resolve_socket_handle(
                        store,
                        procs,
                        threads,
                        cur_tid,
                        handle as u32,
                        0,
                    )?;
                    entries.push(PollSocketEntry {
                        sock_id: target_id,
                        handle,
                        mask: flags,
                        flags: 0,
                        status: 0,
                    });
                }

                let async_obj = if let Some(aid) = async_id {
                    let obj = async_io.get(aid).ok_or(STATUS_INVALID_PARAMETER)?.obj;
                    store.grab(obj);
                    if let Some(deadline_ns) = timeout_nt_to_mono_ns(orig_timeout) {
                        async_io.set_async_timeout(aid, Some(deadline_ns), STATUS_TIMEOUT);
                    }
                    Some(obj)
                } else {
                    None
                };

                let req_id = self.poll_reqs.insert(PollReq {
                    poll_sock: sock_id,
                    async_id,
                    async_obj,
                    orig_timeout,
                    exclusive,
                    is_64bit,
                    pending: false,
                    sockets: entries,
                });
                self.poll_order.push(req_id);

                // Handle exclusive poll superseding (`sock.c:3894-3911`).
                let mut wakeups = Vec::new();
                let target_ids: Vec<SocketId> = self
                    .poll_reqs
                    .get(req_id)
                    .map(|r| r.sockets.iter().map(|e| e.sock_id).collect())
                    .unwrap_or_default();
                for tid in target_ids.iter().copied() {
                    let prev_main = self.sockets.get(tid).and_then(|s| s.main_poll);
                    if let Some(prev_id) = prev_main
                        && prev_id != req_id
                        && self.poll_reqs.get(prev_id).is_some_and(|p| p.exclusive && exclusive)
                    {
                        let (_, w) = self.complete_poll_req(
                            prev_id,
                            STATUS_SUCCESS,
                            async_io,
                            store,
                            sync,
                            select,
                            completions,
                            procs,
                            threads,
                        );
                        wakeups.extend(w);
                    }
                    if let Some(s) = self.sockets.get_mut(tid)
                        && s.main_poll.is_none()
                    {
                        s.main_poll = Some(req_id);
                    }
                }

                // Immediate poll probe (`sock.c:3953-3968`).
                let probe_items: Vec<(SocketId, u32)> = self
                    .poll_reqs
                    .get(req_id)
                    .map(|r| r.sockets.iter().map(|e| (e.sock_id, e.mask)).collect())
                    .unwrap_or_default();
                for (target_id, mask) in probe_items {
                    if let Some(s) = self.sockets.get(target_id) {
                        let ev = self.poll_flags_from_afd(s, mask, fds);
                        if ev >= 0
                            && let Some(raw_fd) = fds.get_unix_fd(s.fd_id)
                        {
                            let mut pfd = libc::pollfd {
                                fd: raw_fd,
                                events: ev as i16,
                                revents: 0,
                            };
                            if unsafe { libc::poll(&mut pfd, 1, 0) } >= 0 {
                                wakeups.extend(self.on_poll_event(
                                    target_id,
                                    pfd.revents as i32,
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
                        }
                    }
                    if let Some(s) = self.sockets.get(target_id)
                        && s.state != SockState::Connecting
                        && s.errors[AFD_POLL_BIT_CONNECT_ERR] != 0
                        && (mask & AFD_POLL_CONNECT_ERR) != 0
                    {
                        let st = sock_get_ntstatus(s.errors[AFD_POLL_BIT_CONNECT_ERR]);
                        if let Some(req) = self.poll_reqs.get_mut(req_id) {
                            for entry in &mut req.sockets {
                                if entry.sock_id == target_id && (entry.mask & AFD_POLL_CONNECT_ERR) != 0 {
                                    entry.flags |= AFD_POLL_CONNECT_ERR;
                                    entry.status = st;
                                }
                            }
                        }
                    }
                }

                let signaled = self
                    .poll_reqs
                    .get(req_id)
                    .is_some_and(|r| r.sockets.iter().any(|e| e.flags != 0));
                if orig_timeout == 0 || signaled {
                    let (out, w) = self.complete_poll_req(
                        req_id,
                        STATUS_SUCCESS,
                        async_io,
                        store,
                        sync,
                        select,
                        completions,
                        procs,
                        threads,
                    );
                    wakeups.extend(w);
                    for tid in target_ids {
                        self.reselect(tid, fds, async_io);
                    }
                    // Avoid dual completion when caller supplied an async request (`sock.c:3975`).
                    if async_id.is_some() {
                        Ok((STATUS_PENDING, Vec::new(), wakeups))
                    } else {
                        Ok((STATUS_SUCCESS, out, wakeups))
                    }
                } else {
                    if let Some(req) = self.poll_reqs.get_mut(req_id) {
                        req.pending = true;
                    }
                    for tid in target_ids {
                        self.reselect(tid, fds, async_io);
                    }
                    Ok((STATUS_PENDING, Vec::new(), wakeups))
                }
            }

            _ => Err(STATUS_NOT_SUPPORTED),
        }
    }

    /// Cancels an async operation belonging to `sock_id` (including poll requests).
    #[allow(clippy::too_many_arguments)]
    pub fn cancel_async(
        &mut self,
        sock_id: SocketId,
        async_id: AsyncId,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let matching_polls: Vec<PollReqId> = self
            .poll_order
            .iter()
            .copied()
            .filter(|&pid| self.poll_reqs.get(pid).is_some_and(|r| r.async_id == Some(async_id)))
            .collect();
        for pid in matching_polls {
            let (_, w) = self.complete_poll_req(
                pid,
                STATUS_CANCELLED,
                async_io,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            wakeups.extend(w);
        }
        let mut reselect_listeners = Vec::new();
        if let Some(s) = self.sockets.get_mut(sock_id) {
            let mut release_objs = Vec::new();
            s.read_q.retain(|q| {
                if q.async_id == async_id {
                    release_objs.push(q.async_obj);
                    false
                } else {
                    true
                }
            });
            s.write_q.retain(|q| {
                if q.async_id == async_id {
                    release_objs.push(q.async_obj);
                    false
                } else {
                    true
                }
            });
            let mut cleared_accept_socks = Vec::new();
            s.accept_list.retain(|r| {
                if r.async_id == async_id {
                    if let Some(aid) = r.accept_sock {
                        cleared_accept_socks.push(aid);
                    }
                    release_objs.push(r.async_obj);
                    false
                } else {
                    true
                }
            });
            if let Some((lid, aid)) = s.accept_pending_listener
                && aid == async_id
            {
                s.accept_pending_listener = None;
                reselect_listeners.push(lid);
            }
            if s.accept_recv_req.as_ref().is_some_and(|r| r.async_id == async_id)
                && let Some(r) = s.accept_recv_req.take()
            {
                release_objs.push(r.async_obj);
            }
            if s.connect_req.as_ref().is_some_and(|r| r.async_id == async_id)
                && let Some(r) = s.connect_req.take()
            {
                release_objs.push(r.async_obj);
            }
            for aid in cleared_accept_socks {
                if let Some(a) = self.sockets.get_mut(aid)
                    && a.accept_pending_listener == Some((sock_id, async_id))
                {
                    a.accept_pending_listener = None;
                }
            }
            for lid in reselect_listeners {
                if let Some(l) = self.sockets.get_mut(lid)
                    && let Some(pos) = l.accept_list.iter().position(|r| r.async_id == async_id)
                    && let Some(r) = l.accept_list.remove(pos)
                {
                    release_objs.push(r.async_obj);
                }
            }
            if let Some(op) = async_io.get_mut(async_id) {
                op.canceled = true;
            }
            wakeups.extend(async_io.terminate_async(
                async_id,
                STATUS_CANCELLED,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
            for obj in release_objs {
                release_async_ref(obj, async_io, store, sync, select, completions);
            }
        }
        wakeups
    }

    /// Signals `AFD_POLL_CLOSE` on pending `IOCTL_AFD_POLL` requests and cancels
    /// pending accept/connect asyncs when the last handle to `sock_id` closes
    /// (`sock.c:1671-1710`).
    #[allow(clippy::too_many_arguments)]
    pub fn on_last_handle_close(
        &mut self,
        sock_id: SocketId,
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
        let (accept_recv, accepts, pending_listener, connect_req) = match self.sockets.get_mut(sock_id) {
            Some(s) => (
                s.accept_recv_req.take(),
                std::mem::take(&mut s.accept_list),
                s.accept_pending_listener.take(),
                s.connect_req.take(),
            ),
            None => (None, VecDeque::new(), None, None),
        };
        if let Some(req) = accept_recv {
            if let Some(op) = async_io.get_mut(req.async_id) {
                op.canceled = true;
            }
            wakeups.extend(async_io.terminate_async(
                req.async_id,
                STATUS_CANCELLED,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
        }
        for req in accepts {
            if let Some(aid) = req.accept_sock
                && let Some(a) = self.sockets.get_mut(aid)
                && a.accept_pending_listener == Some((sock_id, req.async_id))
            {
                a.accept_pending_listener = None;
            }
            if let Some(op) = async_io.get_mut(req.async_id) {
                op.canceled = true;
            }
            wakeups.extend(async_io.terminate_async(
                req.async_id,
                STATUS_CANCELLED,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
        }
        if let Some((lid, aid)) = pending_listener {
            if let Some(l) = self.sockets.get_mut(lid)
                && let Some(pos) = l.accept_list.iter().position(|r| r.async_id == aid)
                && let Some(req) = l.accept_list.remove(pos)
            {
                if let Some(op) = async_io.get_mut(req.async_id) {
                    op.canceled = true;
                }
                wakeups.extend(async_io.terminate_async(
                    req.async_id,
                    STATUS_CANCELLED,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            }
            self.reselect(lid, fds, async_io);
        }
        if let Some(req) = connect_req {
            if let Some(op) = async_io.get_mut(req.async_id) {
                op.canceled = true;
            }
            wakeups.extend(async_io.terminate_async(
                req.async_id,
                STATUS_CANCELLED,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
        }

        let mut to_complete = Vec::new();
        for &req_id in &self.poll_order {
            let Some(req) = self.poll_reqs.get_mut(req_id) else {
                continue;
            };
            let mut signaled = false;
            for entry in &mut req.sockets {
                if entry.sock_id == sock_id {
                    entry.flags = AFD_POLL_CLOSE;
                    entry.status = STATUS_SUCCESS;
                    signaled = true;
                }
            }
            if signaled {
                to_complete.push(req_id);
            }
        }
        for req_id in to_complete {
            let (_, w) = self.complete_poll_req(
                req_id,
                STATUS_SUCCESS,
                async_io,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            wakeups.extend(w);
        }
        wakeups
    }

    /// Destroys `sock_id`, terminates any remaining queued async requests with
    /// `STATUS_CANCELLED`, clears accept back-pointers, releases bound address entries,
    /// drops event/deferred refs, and closes its `FdCore` entry.
    #[allow(clippy::too_many_arguments)]
    pub fn close_socket(
        &mut self,
        sock_id: SocketId,
        fds: &mut FdCore,
        async_io: &mut AsyncEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        self.release_bound_addrs(sock_id);
        let Some(sock) = self.sockets.remove(sock_id) else {
            return Vec::new();
        };

        let mut wakeups = Vec::new();
        let stale_polls: Vec<PollReqId> = self
            .poll_order
            .iter()
            .copied()
            .filter(|&pid| {
                self.poll_reqs
                    .get(pid)
                    .is_some_and(|r| r.poll_sock == sock_id || r.sockets.iter().any(|e| e.sock_id == sock_id))
            })
            .collect();
        for pid in stale_polls {
            let (_, w) = self.complete_poll_req(
                pid,
                STATUS_CANCELLED,
                async_io,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            );
            wakeups.extend(w);
        }

        for item in sock.read_q {
            if let Some(op) = async_io.get_mut(item.async_id) {
                op.canceled = true;
            }
            wakeups.extend(async_io.terminate_async(
                item.async_id,
                STATUS_CANCELLED,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
            release_async_ref(item.async_obj, async_io, store, sync, select, completions);
        }
        for item in sock.write_q {
            if let Some(op) = async_io.get_mut(item.async_id) {
                op.canceled = true;
            }
            wakeups.extend(async_io.terminate_async(
                item.async_id,
                STATUS_CANCELLED,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
            release_async_ref(item.async_obj, async_io, store, sync, select, completions);
        }
        for req in sock.accept_list {
            if let Some(aid) = req.accept_sock
                && let Some(a) = self.sockets.get_mut(aid)
                && a.accept_pending_listener == Some((sock_id, req.async_id))
            {
                a.accept_pending_listener = None;
            }
            if let Some(op) = async_io.get_mut(req.async_id) {
                op.canceled = true;
            }
            wakeups.extend(async_io.terminate_async(
                req.async_id,
                STATUS_CANCELLED,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
        }
        if let Some((lid, aid)) = sock.accept_pending_listener {
            if let Some(l) = self.sockets.get_mut(lid)
                && let Some(pos) = l.accept_list.iter().position(|r| r.async_id == aid)
                && let Some(req) = l.accept_list.remove(pos)
            {
                if let Some(op) = async_io.get_mut(req.async_id) {
                    op.canceled = true;
                }
                wakeups.extend(async_io.terminate_async(
                    req.async_id,
                    STATUS_CANCELLED,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                release_async_ref(req.async_obj, async_io, store, sync, select, completions);
            }
            self.reselect(lid, fds, async_io);
        }
        if let Some(req) = sock.accept_recv_req {
            if let Some(op) = async_io.get_mut(req.async_id) {
                op.canceled = true;
            }
            wakeups.extend(async_io.terminate_async(
                req.async_id,
                STATUS_CANCELLED,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
        }
        if let Some(req) = sock.connect_req {
            if let Some(op) = async_io.get_mut(req.async_id) {
                op.canceled = true;
            }
            wakeups.extend(async_io.terminate_async(
                req.async_id,
                STATUS_CANCELLED,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
            release_async_ref(req.async_obj, async_io, store, sync, select, completions);
        }
        if let Some(ev) = sock.event {
            release_event_ref(ev, store, sync);
        }
        if let Some((def_id, def_obj)) = sock.deferred
            && let Some(removed) = store.release(def_obj)
            && matches!(removed.kind, ObjectKind::Socket(_))
        {
            wakeups.extend(self.close_socket(
                def_id,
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
        wakeups.extend(fds.close_fd(sock.fd_id, None, store, sync, select, completions));
        wakeups
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        AsyncData, FILE_SYNCHRONOUS_IO_NONALERT, STATUS_INVALID_PARAMETER,
    };
    use crate::standalone::process::native_machine_for_prefix;
    use crate::standalone::token::TokenStore;
    use crate::registry::PrefixType;

    struct TestEnv {
        store: ObjectStore,
        sync: SyncEngine,
        select: SelectEngine,
        _tokens: TokenStore,
        procs: ProcessTable,
        threads: ThreadTable,
        fds: FdCore,
        completions: CompletionEngine,
        async_io: AsyncEngine,
        socks: SocketEngine,
        pid: u32,
        tid: u32,
    }

    impl TestEnv {
        fn new() -> Self {
            let mut store = ObjectStore::new();
            let mut sync = SyncEngine::detect(0, true, true);
            let mut tokens = TokenStore::new();
            let machine = native_machine_for_prefix(PrefixType::Win64);
            let mut procs = ProcessTable::new(machine);
            let mut threads = ThreadTable::new();
            let (pid, _) =
                procs.create_bootstrap_process(&mut store, &mut sync, &mut tokens, None, machine);
            let (tid, _) = threads
                .create_bootstrap_thread(
                    &mut procs, &mut store, &mut sync, pid, None, false, false, false,
                )
                .expect("bootstrap thread");
            Self {
                store,
                sync,
                select: SelectEngine::new(),
                _tokens: tokens,
                procs,
                threads,
                fds: FdCore::new(),
                completions: CompletionEngine::new(),
                async_io: AsyncEngine::new(),
                socks: SocketEngine::new(),
                pid,
                tid,
            }
        }

        fn open_socket_handle(&mut self) -> (u32, SocketId) {
            self.open_socket_handle_with_opts(FILE_SYNCHRONOUS_IO_NONALERT)
        }

        fn open_socket_handle_with_opts(&mut self, options: u32) -> (u32, SocketId) {
            let obj = self
                .socks
                .open_socket_endpoint(
                    options,
                    &mut self.fds,
                    &mut self.store,
                    &mut self.sync,
                )
                .expect("open socket endpoint");
            let sid = sock_id_from_obj(&self.store, obj).expect("socket id");
            let h = self
                .procs
                .get_mut(self.pid)
                .unwrap()
                .handles
                .alloc(
                    obj,
                    ObjectTypeId::File.map_access(GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE),
                    0,
                )
                .expect("alloc handle");
            self.store.grab_for_handle(obj);
            let _ = self.store.release(obj);
            (h, sid)
        }

        fn create_event_handle(&mut self, manual: bool, signaled: bool) -> (u32, ObjectId) {
            let obj = self
                .sync
                .create_event_object(&mut self.store, manual, signaled)
                .expect("create event");
            let h = self
                .procs
                .get_mut(self.pid)
                .unwrap()
                .handles
                .alloc(obj, EVENT_MODIFY_STATE | SYNCHRONIZE, 0)
                .expect("alloc event handle");
            self.store.grab_for_handle(obj);
            let _ = self.store.release(obj);
            (h, obj)
        }

        fn new_async(&mut self, sid: SocketId, queue: AsyncQueueType) -> AsyncId {
            let fd_id = self.socks.sock_fd_id(sid).unwrap();
            let (aid, _) = self.async_io.create_async(
                &mut self.store,
                &mut self.sync,
                self.tid,
                fd_id,
                queue,
                AsyncData::default(),
                Vec::new(),
                false,
                None,
                None,
            );
            self.async_io.set_async_pid(aid, self.pid);
            aid
        }

        fn ioctl(
            &mut self,
            sid: SocketId,
            code: u32,
            in_buf: &[u8],
            max_reply: usize,
            async_id: Option<AsyncId>,
        ) -> Result<(u32, Vec<u8>, Vec<WaitWakeup>), u32> {
            self.socks.handle_socket_ioctl(
                self.tid,
                sid,
                code,
                in_buf,
                max_reply,
                async_id,
                &mut self.fds,
                &mut self.async_io,
                &mut self.store,
                &mut self.sync,
                &mut self.select,
                &mut self.completions,
                &mut self.procs,
                &mut self.threads,
            )
        }

        fn close_handle_and_socket(&mut self, h: u32) {
            let obj = self.procs.get_mut(self.pid).unwrap().handles.close(h).unwrap();
            if let Some(removed) = self.store.release_from_handle(obj)
                && let ObjectKind::Socket(sid) = removed.kind
            {
                let _ = self.socks.close_socket(
                    sid,
                    &mut self.fds,
                    &mut self.async_io,
                    &mut self.store,
                    &mut self.sync,
                    &mut self.select,
                    &mut self.completions,
                    &mut self.procs,
                    &mut self.threads,
                );
            }
        }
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

    fn make_event_select_64(ev_handle: u32, mask: u32) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&(ev_handle as u64).to_ne_bytes());
        b[8..12].copy_from_slice(&mask.to_ne_bytes());
        b
    }

    fn make_async_data(handle: u32, event: u32, apc: u64) -> AsyncData {
        AsyncData {
            handle,
            event,
            apc,
            apc_context: 0,
            iosb: 0,
            user: 0,
        }
    }

    #[test]
    fn afd_tcp_loopback_lifecycle_poll_and_event_select() {
        let mut env = TestEnv::new();
        let (lh, lsid) = env.open_socket_handle();
        let (ch, csid) = env.open_socket_handle();

        let create_tcp = make_create_params(WS_AF_INET, WS_SOCK_STREAM, WS_IPPROTO_TCP);
        assert_eq!(env.ioctl(lsid, IOCTL_AFD_WINE_CREATE, &create_tcp, 0, None).unwrap().0, STATUS_SUCCESS);
        assert_eq!(env.ioctl(csid, IOCTL_AFD_WINE_CREATE, &create_tcp, 0, None).unwrap().0, STATUS_SUCCESS);

        // Bind listener to 127.0.0.1:0.
        let loop_any = make_sockaddr_in([127, 0, 0, 1], 0);
        let (bind_in, bind_out) = make_bind_input(&loop_any);
        let (st, bound_bytes, _) = env.ioctl(lsid, IOCTL_AFD_BIND, &bind_in, bind_out, None).unwrap();
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(bound_bytes.len(), 16);

        // GETSOCKNAME returns bound loopback port.
        let (st, name_bytes, _) = env.ioctl(lsid, IOCTL_AFD_GETSOCKNAME, &[], 16, None).unwrap();
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(name_bytes, bound_bytes);
        let port = u16::from_be_bytes([name_bytes[2], name_bytes[3]]);
        assert_ne!(port, 0);

        // Listen and register WSAEventSelect on listener for AFD_POLL_ACCEPT.
        let mut listen_in = [0u8; 12];
        listen_in[4..8].copy_from_slice(&8i32.to_ne_bytes());
        assert_eq!(env.ioctl(lsid, IOCTL_AFD_LISTEN, &listen_in, 0, None).unwrap().0, STATUS_SUCCESS);
        let (ev_h, ev_obj) = env.create_event_handle(true, false);
        let ev_sel = make_event_select_64(ev_h, AFD_POLL_ACCEPT);
        assert_eq!(env.ioctl(lsid, IOCTL_AFD_EVENT_SELECT, &ev_sel, 0, None).unwrap().0, STATUS_SUCCESS);

        // Non-blocking connect from client to listener.
        let target = make_sockaddr_in([127, 0, 0, 1], port);
        let conn_in = make_connect_input(&target, true);
        let conn_aid = env.new_async(csid, AsyncQueueType::Wait);
        let (conn_st, _, _) = env
            .ioctl(csid, IOCTL_AFD_WINE_CONNECT, &conn_in, 0, Some(conn_aid))
            .unwrap();
        assert!(conn_st == STATUS_PENDING || conn_st == STATUS_SUCCESS);
        if conn_st == STATUS_PENDING {
            let mut pfd = libc::pollfd {
                fd: env.fds.get_unix_fd(env.socks.sock_fd_id(csid).unwrap()).unwrap(),
                events: libc::POLLOUT,
                revents: 0,
            };
            assert!(unsafe { libc::poll(&mut pfd, 1, 1000) } > 0);
            let _ = env.socks.on_poll_event(
                csid,
                pfd.revents as i32,
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            );
        }

        // Wait for listener readiness and fire on_poll_event.
        let mut lpfd = libc::pollfd {
            fd: env.fds.get_unix_fd(env.socks.sock_fd_id(lsid).unwrap()).unwrap(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert!(unsafe { libc::poll(&mut lpfd, 1, 1000) } > 0);
        let _ = env.socks.on_poll_event(
            lsid,
            lpfd.revents as i32,
            &mut env.fds,
            &mut env.async_io,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
            &mut env.procs,
            &mut env.threads,
        );
        assert!(env.sync.is_signaled(ev_obj, &env.store, env.tid));

        // socket_get_events reports AFD_POLL_ACCEPT and resets the event.
        let (ev_reply, ev_statuses) = env
            .socks
            .handle_socket_get_events(
                env.tid,
                &SocketGetEventsRequest {
                    handle: lh,
                    event: ev_h,
                    ..Default::default()
                },
                52,
                &mut env.fds,
                &env.async_io,
                &env.store,
                &mut env.sync,
                &env.procs,
                &env.threads,
            )
            .unwrap();
        assert_eq!(ev_reply.flags & AFD_POLL_ACCEPT, AFD_POLL_ACCEPT);
        assert_eq!(ev_statuses.len(), 52);
        assert!(!env.sync.is_signaled(ev_obj, &env.store, env.tid));

        // IOCTL_AFD_WINE_ACCEPT accepts the loopback connection.
        let (st, acc_bytes, _) = env.ioctl(lsid, IOCTL_AFD_WINE_ACCEPT, &[], 4, None).unwrap();
        assert_eq!(st, STATUS_SUCCESS);
        let ah = u32::from_ne_bytes([acc_bytes[0], acc_bytes[1], acc_bytes[2], acc_bytes[3]]);
        let aobj = env.procs.get(env.pid).unwrap().handles.get(ah).unwrap().obj;
        let asid = sock_id_from_obj(&env.store, aobj).unwrap();

        // send_socket returns STATUS_ALERTED on writable blocking socket.
        let (send_reply, _) = env
            .socks
            .handle_send_socket(
                env.tid,
                &SendSocketRequest {
                    flags: 0,
                    r#async: make_async_data(ch, 0, 0),
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        assert_eq!(send_reply.__header.error, STATUS_ALERTED);
        assert_ne!(send_reply.wait, 0);

        // Complete direct result with STATUS_SUCCESS so write_q drains.
        let _ = env
            .async_io
            .handle_set_async_direct_result(
                env.tid,
                &crate::protocol::SetAsyncDirectResultRequest {
                    handle: send_reply.wait,
                    status: STATUS_SUCCESS,
                    information: 0,
                    mark_pending: 0,
                    ..Default::default()
                },
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();

        // Accepted socket inherits listener's nonblocking=true (Wine C sock.c:2076).
        // First recv_socket returns STATUS_ALERTED with a wait handle.
        let (recv_alert, _) = env
            .socks
            .handle_recv_socket(
                env.tid,
                &RecvSocketRequest {
                    oob: 0,
                    r#async: make_async_data(ah, 0, 0),
                    force_async: 0,
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        assert_eq!(recv_alert.__header.error, STATUS_ALERTED);
        assert_ne!(recv_alert.wait, 0);

        // Re-queue via set_async_direct_result(STATUS_PENDING); AsyncOp stays alive in read_q.
        let _ = env
            .async_io
            .handle_set_async_direct_result(
                env.tid,
                &crate::protocol::SetAsyncDirectResultRequest {
                    handle: recv_alert.wait,
                    status: STATUS_PENDING,
                    information: 0,
                    mark_pending: 0,
                    ..Default::default()
                },
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();

        // Nonblocking recv_socket while read_q is non-empty returns STATUS_DEVICE_NOT_READY.
        let (recv_busy, _) = env
            .socks
            .handle_recv_socket(
                env.tid,
                &RecvSocketRequest {
                    oob: 0,
                    r#async: make_async_data(ah, 0, 0),
                    force_async: 0,
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        assert_eq!(recv_busy.__header.error, STATUS_DEVICE_NOT_READY);
        assert_eq!(recv_busy.wait, 0);

        // Blocking client socket recv_socket returns STATUS_PENDING with a SYNCHRONIZE wait handle.
        let (recv_pending, _) = env
            .socks
            .handle_recv_socket(
                env.tid,
                &RecvSocketRequest {
                    oob: 0,
                    r#async: make_async_data(ch, 0, 0),
                    force_async: 0,
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        assert_eq!(recv_pending.__header.error, STATUS_PENDING);
        assert_ne!(recv_pending.wait, 0);

        // Send bytes from client to accepted server socket; on_poll_event wakes read_q,
        // and subsequent IOCTL_AFD_POLL reports AFD_POLL_READ.
        let cfd = env.fds.get_unix_fd(env.socks.sock_fd_id(csid).unwrap()).unwrap();
        assert_eq!(unsafe { libc::send(cfd, b"hi".as_ptr() as *const libc::c_void, 2, 0) }, 2);
        let mut apfd = libc::pollfd {
            fd: env.fds.get_unix_fd(env.socks.sock_fd_id(asid).unwrap()).unwrap(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert!(unsafe { libc::poll(&mut apfd, 1, 1000) } > 0);
        let _ = env.socks.on_poll_event(
            asid,
            apfd.revents as i32,
            &mut env.fds,
            &mut env.async_io,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
            &mut env.procs,
            &mut env.threads,
        );
        let poll_in = make_poll_input_64(0, false, &[(ah, AFD_POLL_READ)]);
        let (pst, pout, _) = env.ioctl(asid, IOCTL_AFD_POLL, &poll_in, poll_in.len(), None).unwrap();
        assert_eq!(pst, STATUS_SUCCESS);
        assert_eq!(read_u32_ne(&pout, 8), 1);
        assert_eq!(read_u32_ne(&pout, 24) & AFD_POLL_READ, AFD_POLL_READ);

        // Test IOCTL_AFD_WINE_ACCEPT_INTO with local_len=16, recv_len=2.
        let (ch2, csid2) = env.open_socket_handle();
        let (target_h, target_sid) = env.open_socket_handle();
        assert_eq!(env.ioctl(csid2, IOCTL_AFD_WINE_CREATE, &create_tcp, 0, None).unwrap().0, STATUS_SUCCESS);
        assert_eq!(env.ioctl(target_sid, IOCTL_AFD_WINE_CREATE, &create_tcp, 0, None).unwrap().0, STATUS_SUCCESS);
        let mut acc_into_in = [0u8; 12];
        acc_into_in[0..4].copy_from_slice(&target_h.to_ne_bytes());
        acc_into_in[4..8].copy_from_slice(&2u32.to_ne_bytes()); // recv_len
        acc_into_in[8..12].copy_from_slice(&20u32.to_ne_bytes()); // local_len (4 + 16)
        let acc_aid = env.new_async(lsid, AsyncQueueType::Read);
        let (ast, _, _) = env
            .ioctl(lsid, IOCTL_AFD_WINE_ACCEPT_INTO, &acc_into_in, 42, Some(acc_aid))
            .unwrap();
        assert_eq!(ast, STATUS_PENDING);

        let conn_in2 = make_connect_input(&target, true);
        let _ = env.ioctl(csid2, IOCTL_AFD_WINE_CONNECT, &conn_in2, 0, None);
        let cfd2 = env.fds.get_unix_fd(env.socks.sock_fd_id(csid2).unwrap()).unwrap();
        let _ = unsafe { libc::poll(&mut libc::pollfd { fd: cfd2, events: libc::POLLOUT, revents: 0 }, 1, 1000) };
        let _ = unsafe { libc::send(cfd2, b"ok".as_ptr() as *const libc::c_void, 2, 0) };
        let mut lpfd2 = libc::pollfd {
            fd: env.fds.get_unix_fd(env.socks.sock_fd_id(lsid).unwrap()).unwrap(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert!(unsafe { libc::poll(&mut lpfd2, 1, 1000) } > 0);
        let _ = env.socks.on_poll_event(
            lsid,
            lpfd2.revents as i32,
            &mut env.fds,
            &mut env.async_io,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
            &mut env.procs,
            &mut env.threads,
        );
        let tfd = env.fds.get_unix_fd(env.socks.sock_fd_id(target_sid).unwrap()).unwrap();
        let mut tpfd = libc::pollfd { fd: tfd, events: libc::POLLIN, revents: 0 };
        if env.async_io.get(acc_aid).is_some_and(|op| !op.terminated) {
            assert!(unsafe { libc::poll(&mut tpfd, 1, 1000) } > 0);
            let _ = env.socks.on_poll_event(
                target_sid,
                tpfd.revents as i32,
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            );
        }
        let acc_op = env.async_io.get(acc_aid).unwrap();
        let acc_iosb = env.async_io.get_iosb(acc_op.iosb_id).unwrap();
        assert_eq!(acc_iosb.status, STATUS_SUCCESS);
        assert_eq!(acc_iosb.result, 2);
        assert_eq!(&acc_iosb.out_data[0..2], b"ok");
        assert_eq!(read_i32_ne(&acc_iosb.out_data, 2), 16); // local win_len
        assert_eq!(read_i32_ne(&acc_iosb.out_data, 22), 16); // remote win_len

        // Message select stores (window, msg, wparam, mask) without panicking.
        let mut msg_sel = [0u8; 16];
        msg_sel[0..4].copy_from_slice(&ch.to_ne_bytes());
        msg_sel[4..8].copy_from_slice(&0x1234u32.to_ne_bytes());
        msg_sel[8..12].copy_from_slice(&0x0401u32.to_ne_bytes());
        msg_sel[12..16].copy_from_slice(&(AFD_POLL_READ | AFD_POLL_WRITE).to_ne_bytes());
        assert_eq!(env.ioctl(csid, IOCTL_AFD_WINE_MESSAGE_SELECT, &msg_sel, 0, None).unwrap().0, STATUS_SUCCESS);
        let ms = env.socks.message_select_state(csid).unwrap();
        assert_eq!(ms.window, 0x1234);
        assert_eq!(ms.message, 0x0401);
        assert_eq!(ms.wparam, ch);
        assert_eq!(ms.mask, AFD_POLL_READ | AFD_POLL_WRITE);

        // Shutdown SD_BOTH on client clears mask/event and sets rd/wr shutdown.
        let shut_in = SD_BOTH.to_ne_bytes();
        assert_eq!(env.ioctl(csid, IOCTL_AFD_WINE_SHUTDOWN, &shut_in, 0, None).unwrap().0, STATUS_SUCCESS);
        let (recv_shut, _) = env
            .socks
            .handle_recv_socket(
                env.tid,
                &RecvSocketRequest {
                    oob: 0,
                    r#async: make_async_data(ch, 0, 0),
                    force_async: 0,
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        assert_eq!(recv_shut.__header.error, STATUS_PIPE_DISCONNECTED);

        // Reject completion port + user APC on recv_socket/send_socket (overlapped socket).
        let ov_obj = env
            .socks
            .open_socket_endpoint(0, &mut env.fds, &mut env.store, &mut env.sync)
            .unwrap();
        let ov_sid = sock_id_from_obj(&env.store, ov_obj).unwrap();
        let ov_h = env
            .procs
            .get_mut(env.pid)
            .unwrap()
            .handles
            .alloc(
                ov_obj,
                ObjectTypeId::File.map_access(GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE),
                0,
            )
            .unwrap();
        env.store.grab_for_handle(ov_obj);
        let _ = env.store.release(ov_obj);
        assert_eq!(env.ioctl(ov_sid, IOCTL_AFD_WINE_CREATE, &create_tcp, 0, None).unwrap().0, STATUS_SUCCESS);
        let port_h = env
            .completions
            .create_completion(
                &mut env.store,
                &crate::standalone::namespace::Namespace::init(&mut ObjectStore::new(), &crate::registry::Registry::new_empty()),
                &mut env.procs,
                &env.threads,
                &mut env.sync,
                env.tid,
                0x001F_0003,
                0,
                &[0u8; 16],
            )
            .unwrap()
            .0;
        let ov_fd_id = env.socks.sock_fd_id(ov_sid).unwrap();
        let port_obj = env.procs.get(env.pid).unwrap().handles.get(port_h).unwrap().obj;
        env.fds
            .set_completion_info(ov_fd_id, port_obj, 0xBEEF, &mut env.store, &env.sync)
            .unwrap();
        let err = env
            .socks
            .handle_recv_socket(
                env.tid,
                &RecvSocketRequest {
                    oob: 0,
                    r#async: make_async_data(ov_h, 0, 0xDEAD_BEEF),
                    force_async: 0,
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap_err();
        assert_eq!(err, STATUS_INVALID_PARAMETER);
        let err_send = env
            .socks
            .handle_send_socket(
                env.tid,
                &SendSocketRequest {
                    flags: 0,
                    r#async: make_async_data(ov_h, 0, 0xDEAD_BEEF),
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap_err();
        assert_eq!(err_send, STATUS_INVALID_PARAMETER);
        env.close_handle_and_socket(ov_h);
        if let Ok(closed_port) = env.procs.get_mut(env.pid).unwrap().handles.close(port_h)
            && let Some(removed) = env.store.release_from_handle(closed_port)
            && let ObjectKind::IoCompletion(port_idx) = removed.kind
        {
            env.completions.destroy_completion_object(port_idx, &mut env.sync);
        }

        env.close_handle_and_socket(ch2);
        env.close_handle_and_socket(target_h);
        env.close_handle_and_socket(ah);
        env.close_handle_and_socket(ch);
        env.close_handle_and_socket(lh);
    }

    #[test]
    fn afd_sockopts_icmp_and_tcp_udp_table_enum() {
        let mut env = TestEnv::new();
        let (th, tsid) = env.open_socket_handle();
        let (uh4, usid4) = env.open_socket_handle();
        let (uh6, usid6) = env.open_socket_handle();

        let tcp4 = make_create_params(WS_AF_INET, WS_SOCK_STREAM, WS_IPPROTO_TCP);
        let udp4 = make_create_params(WS_AF_INET, WS_SOCK_DGRAM, WS_IPPROTO_UDP);
        let udp6 = make_create_params(WS_AF_INET6, WS_SOCK_DGRAM, WS_IPPROTO_UDP);
        assert_eq!(env.ioctl(tsid, IOCTL_AFD_WINE_CREATE, &tcp4, 0, None).unwrap().0, STATUS_SUCCESS);
        assert_eq!(env.ioctl(usid4, IOCTL_AFD_WINE_CREATE, &udp4, 0, None).unwrap().0, STATUS_SUCCESS);
        let has_ipv6 = env.ioctl(usid6, IOCTL_AFD_WINE_CREATE, &udp6, 0, None).is_ok();

        // SO_RCVBUF / SO_SNDBUF / SO_REUSEADDR / SO_EXCLUSIVEADDRUSE / SO_RCVTIMEO / FIONBIO.
        assert_eq!(env.ioctl(tsid, IOCTL_AFD_WINE_SET_SO_RCVBUF, &4096u32.to_ne_bytes(), 0, None).unwrap().0, STATUS_SUCCESS);
        let (_, rb, _) = env.ioctl(tsid, IOCTL_AFD_WINE_GET_SO_RCVBUF, &[], 4, None).unwrap();
        assert_eq!(read_u32_ne(&rb, 0), 4096); // Advisory value preserved verbatim.

        assert_eq!(env.ioctl(tsid, IOCTL_AFD_WINE_SET_SO_SNDBUF, &32768u32.to_ne_bytes(), 0, None).unwrap().0, STATUS_SUCCESS);
        let (_, sb, _) = env.ioctl(tsid, IOCTL_AFD_WINE_GET_SO_SNDBUF, &[], 4, None).unwrap();
        assert_eq!(read_u32_ne(&sb, 0), 32768);

        assert_eq!(env.ioctl(tsid, IOCTL_AFD_WINE_SET_SO_REUSEADDR, &1i32.to_ne_bytes(), 0, None).unwrap().0, STATUS_SUCCESS);
        let (_, ra, _) = env.ioctl(tsid, IOCTL_AFD_WINE_GET_SO_REUSEADDR, &[], 4, None).unwrap();
        assert_eq!(read_i32_ne(&ra, 0), 1);
        assert_eq!(
            env.ioctl(tsid, IOCTL_AFD_WINE_SET_SO_EXCLUSIVEADDRUSE, &1i32.to_ne_bytes(), 0, None).unwrap_err(),
            STATUS_INVALID_PARAMETER
        );

        assert_eq!(env.ioctl(tsid, IOCTL_AFD_WINE_SET_SO_RCVTIMEO, &1500u32.to_ne_bytes(), 0, None).unwrap().0, STATUS_SUCCESS);
        let (_, rt, _) = env.ioctl(tsid, IOCTL_AFD_WINE_GET_SO_RCVTIMEO, &[], 4, None).unwrap();
        assert_eq!(read_u32_ne(&rt, 0), 1500);

        assert_eq!(env.ioctl(tsid, IOCTL_AFD_WINE_FIONBIO, &1i32.to_ne_bytes(), 0, None).unwrap().0, STATUS_SUCCESS);
        assert_eq!(env.ioctl(tsid, IOCTL_AFD_WINE_FIONBIO, &0i32.to_ne_bytes(), 0, None).unwrap().0, STATUS_SUCCESS);

        // IP_RECVECN on UDPv4.
        assert_eq!(env.ioctl(usid4, IOCTL_AFD_WINE_SET_IP_RECVECN, &1i32.to_ne_bytes(), 0, None).unwrap().0, STATUS_SUCCESS);
        let (_, ecn4, _) = env.ioctl(usid4, IOCTL_AFD_WINE_GET_IP_RECVECN, &[], 4, None).unwrap();
        assert_eq!(read_i32_ne(&ecn4, 0), 1);
        // Reject IP_RECVECN on TCP.
        assert_eq!(
            env.ioctl(tsid, IOCTL_AFD_WINE_SET_IP_RECVECN, &1i32.to_ne_bytes(), 0, None).unwrap_err(),
            STATUS_INVALID_PARAMETER
        );

        // IPV6_RECVTCLASS on UDPv6 (when kernel supports IPv6).
        if has_ipv6 {
            assert_eq!(env.ioctl(usid6, IOCTL_AFD_WINE_SET_IPV6_RECVTCLASS, &1i32.to_ne_bytes(), 0, None).unwrap().0, STATUS_SUCCESS);
            let (_, tc6, _) = env.ioctl(usid6, IOCTL_AFD_WINE_GET_IPV6_RECVTCLASS, &[], 4, None).unwrap();
            assert_eq!(read_i32_ne(&tc6, 0), 1);
        }

        // Bind TCP listener and UDPv4 socket.
        let loop4 = make_sockaddr_in([127, 0, 0, 1], 0);
        let (tbind, tout) = make_bind_input(&loop4);
        let (_, tbound, _) = env.ioctl(tsid, IOCTL_AFD_BIND, &tbind, tout, None).unwrap();
        let tport = u16::from_ne_bytes([tbound[2], tbound[3]]);
        let mut lparams = [0u8; 12];
        lparams[4..8].copy_from_slice(&4i32.to_ne_bytes());
        assert_eq!(env.ioctl(tsid, IOCTL_AFD_LISTEN, &lparams, 0, None).unwrap().0, STATUS_SUCCESS);

        let (ubind, uout) = make_bind_input(&loop4);
        let (_, ubound, _) = env.ioctl(usid4, IOCTL_AFD_BIND, &ubind, uout, None).unwrap();
        let uport = u16::from_ne_bytes([ubound[2], ubound[3]]);

        // ICMP ID ring buffer (capacity 8, FIFO eviction).
        for seq in 1u16..=9u16 {
            env.socks
                .handle_socket_send_icmp_id(
                    env.tid,
                    &SocketSendIcmpIdRequest {
                        handle: uh4,
                        icmp_id: 100 + seq,
                        icmp_seq: seq,
                        ..Default::default()
                    },
                    &env.store,
                    &env.procs,
                    &env.threads,
                )
                .unwrap();
        }
        assert_eq!(
            env.socks
                .handle_socket_get_icmp_id(
                    env.tid,
                    &SocketGetIcmpIdRequest {
                        handle: uh4,
                        icmp_seq: 1,
                        ..Default::default()
                    },
                    &env.store,
                    &env.procs,
                    &env.threads,
                )
                .unwrap_err(),
            STATUS_NOT_FOUND
        );
        let icmp5 = env
            .socks
            .handle_socket_get_icmp_id(
                env.tid,
                &SocketGetIcmpIdRequest {
                    handle: uh4,
                    icmp_seq: 5,
                    ..Default::default()
                },
                &env.store,
                &env.procs,
                &env.threads,
            )
            .unwrap();
        assert_eq!(icmp5.icmp_id, 105);

        // get_tcp_connections: STATUS_BUFFER_TOO_SMALL, filter match, and exact owner/port.
        let (tcp_small, tcp_small_data) =
            env.socks.handle_get_tcp_connections(0, 0, &env.fds, &env.store, &env.procs);
        assert_eq!(tcp_small.__header.error, STATUS_BUFFER_TOO_SMALL);
        assert_eq!(tcp_small.count, 1);
        assert!(tcp_small_data.is_empty());

        let (tcp_ok, tcp_bytes) = env.socks.handle_get_tcp_connections(
            MIB_TCP_STATE_LISTEN,
            std::mem::size_of::<TcpConnection>() * 4,
            &env.fds,
            &env.store,
            &env.procs,
        );
        assert_eq!(tcp_ok.__header.error, STATUS_SUCCESS);
        assert_eq!(tcp_ok.count, 1);
        assert_eq!(tcp_bytes.len(), std::mem::size_of::<TcpConnection>());
        let mut conn = TcpConnection::default();
        unsafe {
            std::ptr::copy_nonoverlapping(
                tcp_bytes.as_ptr(),
                &mut conn as *mut TcpConnection as *mut u8,
                std::mem::size_of::<TcpConnection>(),
            );
            assert_eq!(conn.ipv4.family, WS_AF_INET as u32);
            assert_eq!(conn.ipv4.owner, env.pid);
            assert_eq!(conn.ipv4.state, MIB_TCP_STATE_LISTEN);
            assert_eq!(conn.ipv4.local_port, tport as u32);
        }

        let (tcp_miss, _) = env.socks.handle_get_tcp_connections(
            MIB_TCP_STATE_ESTAB,
            std::mem::size_of::<TcpConnection>() * 4,
            &env.fds,
            &env.store,
            &env.procs,
        );
        assert_eq!(tcp_miss.__header.error, STATUS_SUCCESS);
        assert_eq!(tcp_miss.count, 0);

        // get_udp_endpoints: STATUS_BUFFER_TOO_SMALL and exact owner/port.
        let expected_udp = if has_ipv6 { 2 } else { 1 };
        let (udp_small, _) = env.socks.handle_get_udp_endpoints(0, &env.store, &env.procs);
        assert_eq!(udp_small.__header.error, STATUS_BUFFER_TOO_SMALL);
        assert_eq!(udp_small.count, expected_udp);

        let (udp_ok, udp_bytes) = env.socks.handle_get_udp_endpoints(
            std::mem::size_of::<UdpEndpoint>() * 4,
            &env.store,
            &env.procs,
        );
        assert_eq!(udp_ok.__header.error, STATUS_SUCCESS);
        assert_eq!(udp_ok.count, expected_udp);
        let mut found_v4 = false;
        for i in 0..expected_udp as usize {
            let mut ep = UdpEndpoint::default();
            unsafe {
                std::ptr::copy_nonoverlapping(
                    udp_bytes[i * std::mem::size_of::<UdpEndpoint>()..].as_ptr(),
                    &mut ep as *mut UdpEndpoint as *mut u8,
                    std::mem::size_of::<UdpEndpoint>(),
                );
                if ep.common.family == WS_AF_INET as u32 {
                    assert_eq!(ep.ipv4.owner, env.pid);
                    assert_eq!(ep.ipv4.port, uport as u32);
                    found_v4 = true;
                }
            }
        }
        assert!(found_v4);

        // Double-bind with !reuseaddr against a reuseaddr socket enforces STATUS_SHARING_VIOLATION.
        let (th2, tsid2) = env.open_socket_handle();
        assert_eq!(env.ioctl(tsid2, IOCTL_AFD_WINE_CREATE, &tcp4, 0, None).unwrap().0, STATUS_SUCCESS);
        assert_eq!(env.ioctl(tsid2, IOCTL_AFD_WINE_SET_SO_EXCLUSIVEADDRUSE, &1i32.to_ne_bytes(), 0, None).unwrap().0, STATUS_SUCCESS);
        let (tbind2, tout2) = make_bind_input(&tbound);
        assert_eq!(
            env.ioctl(tsid2, IOCTL_AFD_BIND, &tbind2, tout2, None).unwrap_err(),
            STATUS_SHARING_VIOLATION
        );
        env.close_handle_and_socket(th2);
        env.close_handle_and_socket(uh6);
        env.close_handle_and_socket(uh4);
        env.close_handle_and_socket(th);
    }

    fn setup_tcp_pair(env: &mut TestEnv, opts: u32) -> (u32, SocketId, u32, SocketId, u32, SocketId, u16) {
        let (lh, lsid) = env.open_socket_handle_with_opts(opts);
        let (ch, csid) = env.open_socket_handle_with_opts(opts);
        let tcp4 = make_create_params(WS_AF_INET, WS_SOCK_STREAM, WS_IPPROTO_TCP);
        assert_eq!(env.ioctl(lsid, IOCTL_AFD_WINE_CREATE, &tcp4, 0, None).unwrap().0, STATUS_SUCCESS);
        assert_eq!(env.ioctl(csid, IOCTL_AFD_WINE_CREATE, &tcp4, 0, None).unwrap().0, STATUS_SUCCESS);

        let loop_any = make_sockaddr_in([127, 0, 0, 1], 0);
        let (bind_in, bind_out) = make_bind_input(&loop_any);
        let (_, bound, _) = env.ioctl(lsid, IOCTL_AFD_BIND, &bind_in, bind_out, None).unwrap();
        let port = u16::from_be_bytes([bound[2], bound[3]]);
        let mut lparams = [0u8; 12];
        lparams[4..8].copy_from_slice(&8i32.to_ne_bytes());
        assert_eq!(env.ioctl(lsid, IOCTL_AFD_LISTEN, &lparams, 0, None).unwrap().0, STATUS_SUCCESS);

        let target = make_sockaddr_in([127, 0, 0, 1], port);
        let conn_in = make_connect_input(&target, true);
        let (cst, _, _) = env.ioctl(csid, IOCTL_AFD_WINE_CONNECT, &conn_in, 0, None).unwrap();
        if cst == STATUS_PENDING {
            let mut pfd = libc::pollfd {
                fd: env.fds.get_unix_fd(env.socks.sock_fd_id(csid).unwrap()).unwrap(),
                events: libc::POLLOUT,
                revents: 0,
            };
            assert!(unsafe { libc::poll(&mut pfd, 1, 1000) } > 0);
            let _ = env.socks.on_poll_event(
                csid,
                pfd.revents as i32,
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            );
        }

        let mut lpfd = libc::pollfd {
            fd: env.fds.get_unix_fd(env.socks.sock_fd_id(lsid).unwrap()).unwrap(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert!(unsafe { libc::poll(&mut lpfd, 1, 1000) } > 0);
        let (_, abytes, _) = env.ioctl(lsid, IOCTL_AFD_WINE_ACCEPT, &[], 4, None).unwrap();
        let ah = read_u32_ne(&abytes, 0);
        let aobj = env.procs.get(env.pid).unwrap().handles.get(ah).unwrap().obj;
        let asid = sock_id_from_obj(&env.store, aobj).unwrap();
        (lh, lsid, ch, csid, ah, asid, port)
    }

    #[test]
    fn fix_r1_async_obj_zero_leak_on_poll_get_result_cancel_and_pollerr() {
        let mut env = TestEnv::new();
        let (lh, _lsid, ch, csid, ah, asid, _port) = setup_tcp_pair(&mut env, 0);

        // Case A: recv_socket STATUS_PENDING -> POLLIN wake -> get_async_result_with_cleanup releases all refs.
        let mut ad = make_async_data(ah, 0, 0);
        ad.user = 0x1111;
        let (rr, _) = env
            .socks
            .handle_recv_socket(
                env.tid,
                &RecvSocketRequest {
                    oob: 0,
                    r#async: ad,
                    force_async: 0,
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        assert_eq!(rr.__header.error, STATUS_PENDING);
        assert_eq!(rr.wait, 0);
        let (recv_aobj, recv_iosb_obj) = {
            let item = env.socks.sockets.get(asid).unwrap().read_q.front().unwrap();
            let op = env.async_io.get(item.async_id).unwrap();
            (item.async_obj, op.iosb_obj)
        };
        let cfd = env.fds.get_unix_fd(env.socks.sock_fd_id(csid).unwrap()).unwrap();
        assert_eq!(unsafe { libc::send(cfd, b"x".as_ptr() as *const libc::c_void, 1, 0) }, 1);
        let _ = env.socks.on_poll_event(
            asid,
            libc::POLLIN as i32,
            &mut env.fds,
            &mut env.async_io,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
            &mut env.procs,
            &mut env.threads,
        );
        // IOSB must still exist before get_async_result consumes it.
        assert!(env.store.get(recv_aobj).is_some());
        assert!(env.store.get(recv_iosb_obj).is_some());
        let (st, _, _) = env
            .async_io
            .handle_get_async_result_with_cleanup(
                env.tid,
                0x1111,
                0,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
            )
            .unwrap();
        assert_eq!(st, STATUS_ALERTED);
        assert!(env.store.get(recv_aobj).is_none());
        assert!(env.store.get(recv_iosb_obj).is_none());

        // Drain the byte sent above so subsequent recv_socket sees an empty socket buffer.
        let afd = env.fds.get_unix_fd(env.socks.sock_fd_id(asid).unwrap()).unwrap();
        let mut drain_buf = [0u8; 4];
        assert_eq!(unsafe { libc::recv(afd, drain_buf.as_mut_ptr() as *mut libc::c_void, 4, 0) }, 1);

        // Case B: send_socket ALERTED -> set_async_direct_result(STATUS_PENDING) -> POLLOUT wake
        // -> get_async_result_with_cleanup releases all refs.
        let mut sad = make_async_data(ch, 0, 0);
        sad.user = 0x1112;
        let (sr, _) = env
            .socks
            .handle_send_socket(
                env.tid,
                &SendSocketRequest {
                    flags: SERVER_SOCKET_IO_FORCE_ASYNC,
                    r#async: sad,
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        assert_eq!(sr.__header.error, STATUS_ALERTED);
        let (_, _, _) = env
            .async_io
            .handle_set_async_direct_result_with_fd(
                env.tid,
                &crate::protocol::SetAsyncDirectResultRequest {
                    handle: sr.wait,
                    status: STATUS_PENDING,
                    information: 0,
                    mark_pending: 0,
                    ..Default::default()
                },
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        let (send_aobj, send_iosb_obj) = {
            let item = env.socks.sockets.get(csid).unwrap().write_q.front().unwrap();
            let op = env.async_io.get(item.async_id).unwrap();
            (item.async_obj, op.iosb_obj)
        };
        let _ = env.socks.on_poll_event(
            csid,
            libc::POLLOUT as i32,
            &mut env.fds,
            &mut env.async_io,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
            &mut env.procs,
            &mut env.threads,
        );
        let (sst, _, _) = env
            .async_io
            .handle_get_async_result_with_cleanup(
                env.tid,
                0x1112,
                0,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
            )
            .unwrap();
        assert_eq!(sst, STATUS_ALERTED);
        assert!(env.store.get(send_aobj).is_none());
        assert!(env.store.get(send_iosb_obj).is_none());

        // Case C: cancel_async releases async_obj and iosb_obj immediately.
        let mut cad = make_async_data(ah, 0, 0);
        cad.user = 0x3333;
        let (cr, _) = env
            .socks
            .handle_recv_socket(
                env.tid,
                &RecvSocketRequest {
                    oob: 0,
                    r#async: cad,
                    force_async: SERVER_SOCKET_IO_FORCE_ASYNC as i32,
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        assert_eq!(cr.__header.error, STATUS_PENDING);
        let (can_aid, can_aobj, can_iosb_obj) = {
            let item = env.socks.sockets.get(asid).unwrap().read_q.front().unwrap();
            let op = env.async_io.get(item.async_id).unwrap();
            (item.async_id, item.async_obj, op.iosb_obj)
        };
        let _ = env.socks.cancel_async(
            asid,
            can_aid,
            &mut env.async_io,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
            &mut env.procs,
            &mut env.threads,
        );
        assert!(env.store.get(can_aobj).is_none());
        assert!(env.store.get(can_iosb_obj).is_none());

        // Case D: POLLERR preserves IOSB for get_async_result_with_cleanup, then releases cleanly.
        let mut ead = make_async_data(ah, 0, 0);
        ead.user = 0x2222;
        let (er, _) = env
            .socks
            .handle_recv_socket(
                env.tid,
                &RecvSocketRequest {
                    oob: 0,
                    r#async: ead,
                    force_async: SERVER_SOCKET_IO_FORCE_ASYNC as i32,
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        assert_eq!(er.__header.error, STATUS_PENDING);
        let (err_aobj, err_iosb_obj) = {
            let item = env.socks.sockets.get(asid).unwrap().read_q.front().unwrap();
            let op = env.async_io.get(item.async_id).unwrap();
            (item.async_obj, op.iosb_obj)
        };
        let _ = env.socks.on_poll_event(
            asid,
            libc::POLLERR as i32,
            &mut env.fds,
            &mut env.async_io,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
            &mut env.procs,
            &mut env.threads,
        );
        assert!(env.store.get(err_aobj).is_some());
        assert!(env.store.get(err_iosb_obj).is_some());
        let _ = env
            .async_io
            .handle_get_async_result_with_cleanup(
                env.tid,
                0x2222,
                0,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
            )
            .unwrap();
        assert!(env.store.get(err_aobj).is_none());
        assert!(env.store.get(err_iosb_obj).is_none());

        env.close_handle_and_socket(ah);
        env.close_handle_and_socket(ch);
        env.close_handle_and_socket(lh);
    }

    #[test]
    fn fix_r1_accept_into_zero_recv_len_no_dangling_req_or_double_release() {
        let mut env = TestEnv::new();
        let (lh, lsid) = env.open_socket_handle_with_opts(0);
        let (ch, csid) = env.open_socket_handle_with_opts(0);
        let (th, tsid) = env.open_socket_handle_with_opts(0);
        let (th_cancel, tsid_cancel) = env.open_socket_handle_with_opts(0);
        let tcp4 = make_create_params(WS_AF_INET, WS_SOCK_STREAM, WS_IPPROTO_TCP);
        assert_eq!(env.ioctl(lsid, IOCTL_AFD_WINE_CREATE, &tcp4, 0, None).unwrap().0, STATUS_SUCCESS);
        assert_eq!(env.ioctl(csid, IOCTL_AFD_WINE_CREATE, &tcp4, 0, None).unwrap().0, STATUS_SUCCESS);
        assert_eq!(env.ioctl(tsid, IOCTL_AFD_WINE_CREATE, &tcp4, 0, None).unwrap().0, STATUS_SUCCESS);
        assert_eq!(env.ioctl(tsid_cancel, IOCTL_AFD_WINE_CREATE, &tcp4, 0, None).unwrap().0, STATUS_SUCCESS);

        let loop_any = make_sockaddr_in([127, 0, 0, 1], 0);
        let (bind_in, bind_out) = make_bind_input(&loop_any);
        let (_, bound, _) = env.ioctl(lsid, IOCTL_AFD_BIND, &bind_in, bind_out, None).unwrap();
        let port = u16::from_be_bytes([bound[2], bound[3]]);
        let mut lparams = [0u8; 12];
        lparams[4..8].copy_from_slice(&8i32.to_ne_bytes());
        assert_eq!(env.ioctl(lsid, IOCTL_AFD_LISTEN, &lparams, 0, None).unwrap().0, STATUS_SUCCESS);

        // Queue AcceptEx with recv_len == 0, local_len == 20, remote_len == 20.
        let mut acc_in = [0u8; 12];
        acc_in[0..4].copy_from_slice(&th.to_ne_bytes());
        acc_in[4..8].copy_from_slice(&0u32.to_ne_bytes());
        acc_in[8..12].copy_from_slice(&20u32.to_ne_bytes());
        let acc_aid = env.new_async(lsid, AsyncQueueType::Read);
        assert_eq!(
            env.ioctl(lsid, IOCTL_AFD_WINE_ACCEPT_INTO, &acc_in, 40, Some(acc_aid))
                .unwrap()
                .0,
            STATUS_PENDING
        );
        assert!(env.socks.sockets.get(tsid).unwrap().accept_recv_req.is_none());
        assert!(env.socks.sockets.get(tsid).unwrap().accept_pending_listener.is_some());

        let target = make_sockaddr_in([127, 0, 0, 1], port);
        let conn_in = make_connect_input(&target, true);
        let _ = env.ioctl(csid, IOCTL_AFD_WINE_CONNECT, &conn_in, 0, None);
        let mut lpfd = libc::pollfd {
            fd: env.fds.get_unix_fd(env.socks.sock_fd_id(lsid).unwrap()).unwrap(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert!(unsafe { libc::poll(&mut lpfd, 1, 1000) } > 0);
        let _ = env.socks.on_poll_event(
            lsid,
            lpfd.revents as i32,
            &mut env.fds,
            &mut env.async_io,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
            &mut env.procs,
            &mut env.threads,
        );
        let op = env.async_io.get(acc_aid).unwrap();
        let iosb = env.async_io.get_iosb(op.iosb_id).unwrap();
        assert_eq!(iosb.status, STATUS_SUCCESS);
        assert_eq!(iosb.result, 0);
        assert!(env.socks.sockets.get(tsid).unwrap().accept_recv_req.is_none());
        assert!(env.socks.sockets.get(tsid).unwrap().accept_pending_listener.is_none());

        // Subsequent POLLIN must NOT steal stream data or double-release async_obj.
        let cfd = env.fds.get_unix_fd(env.socks.sock_fd_id(csid).unwrap()).unwrap();
        assert_eq!(unsafe { libc::send(cfd, b"XYZ".as_ptr() as *const libc::c_void, 3, 0) }, 3);
        let tfd = env.fds.get_unix_fd(env.socks.sock_fd_id(tsid).unwrap()).unwrap();
        let mut tpfd = libc::pollfd { fd: tfd, events: libc::POLLIN, revents: 0 };
        assert!(unsafe { libc::poll(&mut tpfd, 1, 1000) } > 0);
        let _ = env.socks.on_poll_event(
            tsid,
            libc::POLLIN as i32,
            &mut env.fds,
            &mut env.async_io,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
            &mut env.procs,
            &mut env.threads,
        );
        let mut peek = [0u8; 3];
        let n = unsafe { libc::recv(tfd, peek.as_mut_ptr() as *mut libc::c_void, 3, libc::MSG_PEEK) };
        assert_eq!(n, 3);
        assert_eq!(&peek, b"XYZ");

        // Closing accept_sock while Phase 1 pending cancels listener's accept_list entry.
        let mut acc_in2 = [0u8; 12];
        acc_in2[0..4].copy_from_slice(&th_cancel.to_ne_bytes());
        acc_in2[8..12].copy_from_slice(&20u32.to_ne_bytes());
        let acc_aid2 = env.new_async(lsid, AsyncQueueType::Read);
        assert_eq!(
            env.ioctl(lsid, IOCTL_AFD_WINE_ACCEPT_INTO, &acc_in2, 40, Some(acc_aid2))
                .unwrap()
                .0,
            STATUS_PENDING
        );
        env.close_handle_and_socket(th_cancel);
        assert!(env.socks.sockets.get(lsid).unwrap().accept_list.is_empty());
        let op2 = env.async_io.get(acc_aid2).unwrap();
        assert_eq!(env.async_io.get_iosb(op2.iosb_id).unwrap().status, STATUS_CANCELLED);

        env.close_handle_and_socket(th);
        env.close_handle_and_socket(ch);
        env.close_handle_and_socket(lh);
    }

    #[test]
    fn fix_r1_blocking_wait_handle_and_event_reset_on_immediate_error() {
        let mut env = TestEnv::new();
        let (bh, bsid) = env.open_socket_handle_with_opts(FILE_SYNCHRONOUS_IO_NONALERT);
        let (oh, osid) = env.open_socket_handle_with_opts(0);
        let tcp4 = make_create_params(WS_AF_INET, WS_SOCK_STREAM, WS_IPPROTO_TCP);
        assert_eq!(env.ioctl(bsid, IOCTL_AFD_WINE_CREATE, &tcp4, 0, None).unwrap().0, STATUS_SUCCESS);
        assert_eq!(env.ioctl(osid, IOCTL_AFD_WINE_CREATE, &tcp4, 0, None).unwrap().0, STATUS_SUCCESS);

        // Blocking socket STATUS_PENDING returns a non-zero SYNCHRONIZE wait handle.
        let (br, _) = env
            .socks
            .handle_recv_socket(
                env.tid,
                &RecvSocketRequest {
                    oob: 0,
                    r#async: make_async_data(bh, 0, 0),
                    force_async: 0,
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        assert_eq!(br.__header.error, STATUS_PENDING);
        assert_ne!(br.wait, 0);

        // Overlapped socket STATUS_PENDING returns wait == 0.
        let (or, _) = env
            .socks
            .handle_recv_socket(
                env.tid,
                &RecvSocketRequest {
                    oob: 0,
                    r#async: make_async_data(oh, 0, 0),
                    force_async: 0,
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        assert_eq!(or.__header.error, STATUS_PENDING);
        assert_eq!(or.wait, 0);

        // Immediate error (STATUS_DEVICE_NOT_READY on nonblocking socket with non-empty read_q)
        // must still reset the caller's pre-signaled event object (`server/async.c:369`).
        assert_eq!(env.ioctl(osid, IOCTL_AFD_WINE_FIONBIO, &1i32.to_ne_bytes(), 0, None).unwrap().0, STATUS_SUCCESS);
        let (ev_h, ev_obj) = env.create_event_handle(true, true);
        assert!(env.sync.is_signaled(ev_obj, &env.store, env.tid));
        let (er, _) = env
            .socks
            .handle_recv_socket(
                env.tid,
                &RecvSocketRequest {
                    oob: 0,
                    r#async: make_async_data(oh, ev_h, 0),
                    force_async: 0,
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        assert_eq!(er.__header.error, STATUS_DEVICE_NOT_READY);
        assert!(!env.sync.is_signaled(ev_obj, &env.store, env.tid));

        env.close_handle_and_socket(oh);
        env.close_handle_and_socket(bh);
    }

    #[test]
    fn fix_r1_connect_ex_pollout_and_reselect_after_direct_pending() {
        let mut env = TestEnv::new();
        let (lh, lsid) = env.open_socket_handle_with_opts(0);
        let (ch, csid) = env.open_socket_handle_with_opts(0);
        let tcp4 = make_create_params(WS_AF_INET, WS_SOCK_STREAM, WS_IPPROTO_TCP);
        assert_eq!(env.ioctl(lsid, IOCTL_AFD_WINE_CREATE, &tcp4, 0, None).unwrap().0, STATUS_SUCCESS);
        assert_eq!(env.ioctl(csid, IOCTL_AFD_WINE_CREATE, &tcp4, 0, None).unwrap().0, STATUS_SUCCESS);
        let loop_any = make_sockaddr_in([127, 0, 0, 1], 0);
        let (bind_in, bind_out) = make_bind_input(&loop_any);
        let (_, bound, _) = env.ioctl(lsid, IOCTL_AFD_BIND, &bind_in, bind_out, None).unwrap();
        let port = u16::from_be_bytes([bound[2], bound[3]]);
        let mut lparams = [0u8; 12];
        lparams[4..8].copy_from_slice(&8i32.to_ne_bytes());
        assert_eq!(env.ioctl(lsid, IOCTL_AFD_LISTEN, &lparams, 0, None).unwrap().0, STATUS_SUCCESS);

        // ConnectEx with trailing send_data: get_poll_events must include POLLOUT even if Connected.
        let target = make_sockaddr_in([127, 0, 0, 1], port);
        let mut conn_in = make_connect_input(&target, true);
        conn_in.extend_from_slice(b"hello");
        let conn_aid = env.new_async(csid, AsyncQueueType::Write);
        let (cst, _, _) = env
            .ioctl(csid, IOCTL_AFD_WINE_CONNECT, &conn_in, 0, Some(conn_aid))
            .unwrap();
        assert_eq!(cst, STATUS_PENDING);
        let evs = env.socks.get_poll_events(csid, &env.fds, &env.async_io);
        assert!(evs >= 0 && (evs & libc::POLLOUT as i32) != 0);

        let mut cpfd = libc::pollfd {
            fd: env.fds.get_unix_fd(env.socks.sock_fd_id(csid).unwrap()).unwrap(),
            events: libc::POLLOUT,
            revents: 0,
        };
        assert!(unsafe { libc::poll(&mut cpfd, 1, 1000) } > 0);
        let _ = env.socks.on_poll_event(
            csid,
            cpfd.revents as i32,
            &mut env.fds,
            &mut env.async_io,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
            &mut env.procs,
            &mut env.threads,
        );
        let cop = env.async_io.get(conn_aid).unwrap();
        let ciosb = env.async_io.get_iosb(cop.iosb_id).unwrap();
        assert_eq!(ciosb.status, STATUS_SUCCESS);
        assert_eq!(ciosb.result, 5);

        // STATUS_ALERTED -> set_async_direct_result_with_fd(STATUS_PENDING) -> reselect_by_fd arms POLLIN.
        assert_eq!(env.ioctl(csid, IOCTL_AFD_WINE_FIONBIO, &1i32.to_ne_bytes(), 0, None).unwrap().0, STATUS_SUCCESS);
        let (rr, _) = env
            .socks
            .handle_recv_socket(
                env.tid,
                &RecvSocketRequest {
                    oob: 0,
                    r#async: make_async_data(ch, 0, 0),
                    force_async: 0,
                    ..Default::default()
                },
                &mut env.fds,
                &mut env.async_io,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        assert_eq!(rr.__header.error, STATUS_ALERTED);
        assert_eq!(env.socks.get_poll_events(csid, &env.fds, &env.async_io) & libc::POLLIN as i32, 0);
        let (_, requeue_fd, _) = env
            .async_io
            .handle_set_async_direct_result_with_fd(
                env.tid,
                &crate::protocol::SetAsyncDirectResultRequest {
                    handle: rr.wait,
                    status: STATUS_PENDING,
                    information: 0,
                    mark_pending: 0,
                    ..Default::default()
                },
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.completions,
                &mut env.procs,
                &mut env.threads,
            )
            .unwrap();
        let fd_id = requeue_fd.expect("requeue fd_id");
        env.socks.reselect_by_fd(fd_id, &mut env.fds, &env.async_io);
        assert_ne!(env.socks.get_poll_events(csid, &env.fds, &env.async_io) & libc::POLLIN as i32, 0);

        env.close_handle_and_socket(ch);
        env.close_handle_and_socket(lh);
    }

    #[test]
    fn fix_r1_afd_poll_immediate_connect_no_dual_completion_and_guards() {
        let mut env = TestEnv::new();
        let (lh, lsid, ch, csid, ah, _asid, _port) = setup_tcp_pair(&mut env, 0);

        // IOCTL_AFD_POLL with async_id=Some and AFD_POLL_CONNECT on already-Connected socket:
        // returns STATUS_PENDING (no dual completion) and completes poll_aid immediately.
        let poll_in = make_poll_input_64(-10_000_000, false, &[(ch, AFD_POLL_CONNECT)]);
        let poll_aid = env.new_async(csid, AsyncQueueType::Wait);
        let (pst, pout, _) = env
            .ioctl(csid, IOCTL_AFD_POLL, &poll_in, poll_in.len(), Some(poll_aid))
            .unwrap();
        assert_eq!(pst, STATUS_PENDING);
        assert!(pout.is_empty());
        let pop = env.async_io.get(poll_aid).unwrap();
        let piosb = env.async_io.get_iosb(pop.iosb_id).unwrap();
        assert_eq!(piosb.status, STATUS_SUCCESS);
        assert_eq!(read_u32_ne(&piosb.out_data, 8), 1);
        assert_eq!(read_u32_ne(&piosb.out_data, 24) & AFD_POLL_CONNECT, AFD_POLL_CONNECT);

        // on_last_handle_close terminates pending accept_list entries with STATUS_CANCELLED.
        let acc_aid = env.new_async(lsid, AsyncQueueType::Read);
        assert_eq!(
            env.ioctl(lsid, IOCTL_AFD_WINE_ACCEPT, &[], 4, Some(acc_aid))
                .unwrap()
                .0,
            STATUS_PENDING
        );
        let _ = env.socks.on_last_handle_close(
            lsid,
            &mut env.fds,
            &mut env.async_io,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.completions,
            &mut env.procs,
            &mut env.threads,
        );
        let aop = env.async_io.get(acc_aid).unwrap();
        assert_eq!(env.async_io.get_iosb(aop.iosb_id).unwrap().status, STATUS_CANCELLED);

        // Guard: IOCTL_AFD_WINE_DEFER rejects self-deferral.
        assert_eq!(
            env.ioctl(lsid, IOCTL_AFD_WINE_DEFER, &lh.to_ne_bytes(), 0, None)
                .unwrap_err(),
            STATUS_INVALID_PARAMETER
        );

        // Guard: IOCTL_AFD_WINE_ACCEPT_INTO rejects accept_id == sock_id.
        let mut self_acc = [0u8; AFD_ACCEPT_INTO_PARAMS_SIZE];
        self_acc[0..4].copy_from_slice(&lh.to_ne_bytes());
        self_acc[4..8].copy_from_slice(&0u32.to_ne_bytes());
        self_acc[8..12].copy_from_slice(&20u32.to_ne_bytes());
        let self_acc_aid = env.new_async(lsid, AsyncQueueType::Read);
        assert_eq!(
            env.ioctl(lsid, IOCTL_AFD_WINE_ACCEPT_INTO, &self_acc, 40, Some(self_acc_aid))
                .unwrap_err(),
            STATUS_INVALID_PARAMETER
        );

        // Guard: IOCTL_AFD_BIND rejects AF_UNIX sockaddr on AF_INET socket.
        let (uh, usid) = env.open_socket_handle_with_opts(0);
        let tcp4 = make_create_params(WS_AF_INET, WS_SOCK_STREAM, WS_IPPROTO_TCP);
        assert_eq!(env.ioctl(usid, IOCTL_AFD_WINE_CREATE, &tcp4, 0, None).unwrap().0, STATUS_SUCCESS);
        let mut fake_un = [0u8; WS_SOCKADDR_UN_SIZE];
        fake_un[0..2].copy_from_slice(&(WS_AF_UNIX as u16).to_ne_bytes());
        let (bind_in, bind_out) = make_bind_input(&fake_un);
        assert_eq!(
            env.ioctl(usid, IOCTL_AFD_BIND, &bind_in, bind_out, None)
                .unwrap_err(),
            STATUS_INVALID_ADDRESS
        );

        env.close_handle_and_socket(uh);
        env.close_handle_and_socket(ah);
        env.close_handle_and_socket(ch);
        env.close_handle_and_socket(lh);
    }
}
