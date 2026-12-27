//! `#![no_std]` ICMPv4 / ICMPv6 echo implementation for Wine `nsiproxy.so`.
//!
//! Supports `SOCK_RAW` with automatic `SOCK_DGRAM` (`IPPROTO_ICMP` / `IPPROTO_ICMPV6`)
//! Linux ping-socket fallback when raw sockets return `EACCES`/`EPERM`.

use crate::abi::{
    AF_INET, AF_INET6, EAGAIN, EHOSTUNREACH, EINTR, ICMP4_DST_UNREACH, ICMP4_ECHO_REPLY,
    ICMP4_ECHO_REQUEST, ICMP4_PARAM_PROB, ICMP4_SOURCE_QUENCH, ICMP4_TIME_EXCEEDED,
    ICMP6_DST_UNREACH, ICMP6_ECHO_REPLY, ICMP6_ECHO_REQUEST, ICMP6_PACKET_TOO_BIG,
    ICMP6_PARAM_PROB, ICMP6_TIME_EXCEEDED, IP_BAD_HEADER, IP_BAD_ROUTE, IP_DEST_ADDR_UNREACHABLE,
    IP_DEST_HOST_UNREACHABLE, IP_DEST_NET_UNREACHABLE, IP_DEST_NO_ROUTE, IP_DEST_PORT_UNREACHABLE,
    IP_DEST_PROHIBITED, IP_DEST_PROT_UNREACHABLE, IP_DEST_SCOPE_MISMATCH, IP_DEST_UNREACHABLE,
    IP_GENERAL_FAILURE, IP_HOP_LIMIT_EXCEEDED, IP_ICMP_ERROR, IP_PACKET_TOO_BIG, IP_PARAM_PROBLEM,
    IP_PARAMETER_PROBLEM, IP_REASSEMBLY_TIME_EXCEEDED, IP_RECVERR, IP_RECVTOS, IP_RECVTTL,
    IP_REQ_TIMED_OUT,
    IP_SOURCE_QUENCH, IP_SUCCESS, IP_TIME_EXCEEDED, IP_TOS, IP_TTL, IP_TTL_EXPIRED_REASSEM,
    IP_TTL_EXPIRED_TRANSIT, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_IP, IPPROTO_IPV6,
    IPV6_RECVERR, IPV6_UNICAST_HOPS, IcmpEchoReply32, IcmpEchoReply64, IcmpGetReplyParams,
    IcmpSendEchoParams, IcmpV6EchoReplyExact, LinuxCmsghdr, LinuxIovec, LinuxMsghdr, LinuxPollFd,
    LinuxSockAddrIn, LinuxSockAddrIn6, LinuxSockAddrStorage, LinuxSockExtendedErr, MSG_ERRQUEUE,
    NtStatus, POLLERR, POLLIN, SO_EE_ORIGIN_ICMP, SO_EE_ORIGIN_ICMP6, SO_REUSEADDR, SOCK_DGRAM,
    SOCK_RAW, SOL_SOCKET, STATUS_ACCESS_DENIED, STATUS_INVALID_ADDRESS_COMPONENT,
    STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_PENDING, STATUS_SUCCESS, STATUS_TIMEOUT,
    STATUS_UNSUCCESSFUL, SockAddrInet, WS_AF_INET, WS_AF_INET6,
};
use crate::ntdll_bridge;
use crate::runtime::SpinLock;
use core::ffi::c_void;
use core::mem::{size_of, zeroed};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

const MAX_HANDLES: usize = 256;
const PACKET_BUF_SIZE: usize = 65536;

unsafe extern "C" {
    fn socket(domain: i32, sock_type: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
    fn connect(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
    fn getsockname(fd: i32, addr: *mut c_void, addrlen: *mut u32) -> i32;
    fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const c_void, optlen: u32) -> i32;
    fn sendto(
        fd: i32,
        buf: *const c_void,
        len: usize,
        flags: i32,
        dest: *const c_void,
        addrlen: u32,
    ) -> isize;
    fn recvmsg(fd: i32, msg: *mut LinuxMsghdr, flags: i32) -> isize;
    fn poll(fds: *mut LinuxPollFd, nfds: usize, timeout: i32) -> i32;
    fn pipe(fds: *mut i32) -> i32;
    fn read(fd: i32, buf: *mut u8, count: usize) -> isize;
    fn write(fd: i32, buf: *const u8, count: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn getpid() -> i32;
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn malloc(size: usize) -> *mut u8;
    fn realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn free(ptr: *mut c_void);
    fn __errno_location() -> *mut i32;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IcmpHdr {
    icmp_type: u8,
    code: u8,
    checksum: u16,
    id: u16,
    sequence: u16,
}

#[derive(Clone, Copy)]
struct ReplyMeta {
    addr: SockAddrInet,
    status: u32,
    round_trip_time: u32,
    data_size: i32,
    ttl: u8,
    tos: u8,
    flags: u8,
    options_size: u8,
    options_data_offset: usize,
    data_offset: usize,
    id: u16,
    sequence: u16,
    // Copied options + payload stored separately only when matched
    opt_buf: [u8; 64],
    payload_ptr: *mut u8,
    payload_len: usize,
}

impl ReplyMeta {
    fn empty() -> Self {
        Self {
            addr: SockAddrInet::zeroed(),
            status: 0,
            round_trip_time: 0,
            data_size: 0,
            ttl: 0,
            tos: 0,
            flags: 0,
            options_size: 0,
            options_data_offset: 0,
            data_offset: 0,
            id: 0,
            sequence: 0,
            opt_buf: [0; 64],
            payload_ptr: ptr::null_mut(),
            payload_len: 0,
        }
    }
}

struct IcmpSocket {
    next: *mut IcmpSocket,
    req_head: *mut IcmpData,
    refs: i32,
    fd: i32,
    family: i32,
    src_storage: LinuxSockAddrStorage,
    src_len: u32,
    hop_limit: i32,
    ttl: u8,
    tos: u8,
    ping_socket: bool,
    id: u16,
    polling: bool,
}

struct IcmpData {
    next: *mut IcmpData,
    send_time: i64,
    seq: u16,
    dst_storage: LinuxSockAddrStorage,
    dst_len: u32,
    sock: *mut IcmpSocket,
    reply: ReplyMeta,
    completion_event: *mut c_void,
    polling: bool,
    status: NtStatus,
}

static LISTEN_LOCK: SpinLock = SpinLock::new();
static mut SOCKET_HEAD: *mut IcmpSocket = ptr::null_mut();

static HANDLE_LOCK: SpinLock = SpinLock::new();
static mut HANDLE_TABLE: [*mut IcmpData; MAX_HANDLES] = [ptr::null_mut(); MAX_HANDLES];

static PIPE_INIT_LOCK: SpinLock = SpinLock::new();
static PIPE_READY: AtomicBool = AtomicBool::new(false);
static PIPE_RD: AtomicI32 = AtomicI32::new(-1);
static PIPE_WR: AtomicI32 = AtomicI32::new(-1);
static ICMP_SEQ: AtomicI32 = AtomicI32::new(0);

fn ensure_pipe() {
    if PIPE_READY.load(Ordering::Acquire) {
        return;
    }
    PIPE_INIT_LOCK.lock();
    if !PIPE_READY.load(Ordering::Relaxed) {
        let mut fds = [-1i32; 2];
        if unsafe { pipe(fds.as_mut_ptr()) } == 0 {
            PIPE_RD.store(fds[0], Ordering::Release);
            PIPE_WR.store(fds[1], Ordering::Release);
            PIPE_READY.store(true, Ordering::Release);
        }
    }
    PIPE_INIT_LOCK.unlock();
}

fn query_qpc() -> i64 {
    let Some(f) = ntdll_bridge::resolve_ntdll_symbol::<ntdll_bridge::NtQueryPerformanceCounterFn>(
        c"NtQueryPerformanceCounter",
    ) else {
        return 0;
    };
    let mut counter = 0i64;
    let _ = unsafe { f(&raw mut counter, ptr::null_mut()) };
    counter
}

fn set_nt_event(ev: *mut c_void) {
    if ev.is_null() {
        return;
    }
    if let Some(f) =
        ntdll_bridge::resolve_ntdll_symbol::<ntdll_bridge::NtSetEventFn>(c"NtSetEvent")
    {
        let _ = unsafe { f(ev, ptr::null_mut()) };
    }
}

fn handle_alloc(data: *mut IcmpData) -> u32 {
    HANDLE_LOCK.lock();
    let mut out = 0u32;
    unsafe {
        for (i, slot) in (*(&raw mut HANDLE_TABLE)).iter_mut().enumerate() {
            if slot.is_null() {
                *slot = data;
                out = (i + 1) as u32;
                break;
            }
        }
    }
    HANDLE_LOCK.unlock();
    out
}

fn handle_take(h: u32) -> *mut IcmpData {
    if h == 0 || (h as usize) > MAX_HANDLES {
        return ptr::null_mut();
    }
    HANDLE_LOCK.lock();
    let p = unsafe {
        let slot = &mut (*(&raw mut HANDLE_TABLE))[(h - 1) as usize];
        let p = *slot;
        *slot = ptr::null_mut();
        p
    };
    HANDLE_LOCK.unlock();
    p
}

fn rfc1071_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < data.len() {
        let word = u16::from_ne_bytes([data[i], data[i + 1]]) as u32;
        sum = sum.wrapping_add(word);
        if sum < word {
            sum = sum.wrapping_add(1);
        }
        i += 2;
    }
    if i < data.len() {
        sum = sum.wrapping_add(data[i] as u32);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

unsafe fn ipv6_checksum(
    sock: *mut IcmpSocket,
    dst: &LinuxSockAddrStorage,
    dst_len: u32,
    icmp_pkt: &[u8],
) -> u16 {
    if unsafe { (*sock).ping_socket } {
        return 0;
    }
    let mut probe_fd = unsafe { socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6) };
    if probe_fd < 0 {
        probe_fd = unsafe { socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6) };
        if probe_fd < 0 {
            return 0;
        }
    }
    let ok_bind = unsafe {
        bind(
            probe_fd,
            (&raw const (*sock).src_storage).cast::<c_void>(),
            (*sock).src_len,
        )
    } == 0;
    let ok_conn = ok_bind
        && unsafe { connect(probe_fd, (dst as *const LinuxSockAddrStorage).cast::<c_void>(), dst_len) }
            == 0;
    let mut local_addr: LinuxSockAddrIn6 = unsafe { zeroed() };
    let mut slen = size_of::<LinuxSockAddrIn6>() as u32;
    let ok_name = ok_conn
        && unsafe { getsockname(probe_fd, (&raw mut local_addr).cast::<c_void>(), &raw mut slen) }
            == 0;
    unsafe { close(probe_fd) };
    if !ok_name {
        return 0;
    }

    let total = 40 + icmp_pkt.len();
    let buf = unsafe { malloc(total) };
    if buf.is_null() {
        return 0;
    }
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, total) };
    slice[..40].fill(0);
    slice[0..16].copy_from_slice(&local_addr.sin6_addr);
    let dst6 = unsafe { &*(dst as *const LinuxSockAddrStorage as *const LinuxSockAddrIn6) };
    slice[16..32].copy_from_slice(&dst6.sin6_addr);
    slice[32..36].copy_from_slice(&(icmp_pkt.len() as u32).to_be_bytes());
    slice[39] = IPPROTO_ICMPV6 as u8;
    slice[40..].copy_from_slice(icmp_pkt);
    let csum = rfc1071_checksum(slice);
    unsafe { free(buf.cast::<c_void>()) };
    csum
}

unsafe fn sockaddr_inet_to_linux(input: &SockAddrInet, out: &mut LinuxSockAddrStorage) -> u32 {
    unsafe {
        ptr::write_bytes(out as *mut LinuxSockAddrStorage, 0, 1);
        match input.si_family {
            WS_AF_INET => {
                let sa = &mut *(out as *mut LinuxSockAddrStorage as *mut LinuxSockAddrIn);
                sa.sin_family = AF_INET as u16;
                sa.sin_port = input.ipv4.sin_port;
                sa.sin_addr = input.ipv4.sin_addr;
                size_of::<LinuxSockAddrIn>() as u32
            }
            WS_AF_INET6 => {
                let sa = &mut *(out as *mut LinuxSockAddrStorage as *mut LinuxSockAddrIn6);
                sa.sin6_family = AF_INET6 as u16;
                sa.sin6_port = input.ipv6.sin6_port;
                sa.sin6_flowinfo = input.ipv6.sin6_flowinfo;
                sa.sin6_addr = input.ipv6.sin6_addr;
                sa.sin6_scope_id = input.ipv6.sin6_scope_id;
                size_of::<LinuxSockAddrIn6>() as u32
            }
            _ => 0,
        }
    }
}

unsafe fn linux_to_sockaddr_inet(input: &LinuxSockAddrStorage, out: &mut SockAddrInet) -> bool {
    *out = SockAddrInet::zeroed();
    unsafe {
        match input.ss_family as i32 {
            AF_INET => {
                let sa = &*(input as *const LinuxSockAddrStorage as *const LinuxSockAddrIn);
                out.ipv4.sin_family = WS_AF_INET;
                out.ipv4.sin_port = sa.sin_port;
                out.ipv4.sin_addr = sa.sin_addr;
                true
            }
            AF_INET6 => {
                let sa = &*(input as *const LinuxSockAddrStorage as *const LinuxSockAddrIn6);
                out.ipv6.sin6_family = WS_AF_INET6;
                out.ipv6.sin6_port = sa.sin6_port;
                out.ipv6.sin6_flowinfo = sa.sin6_flowinfo;
                out.ipv6.sin6_addr = sa.sin6_addr;
                out.ipv6.sin6_scope_id = sa.sin6_scope_id;
                true
            }
            _ => false,
        }
    }
}

unsafe fn set_socket_opts(sock: *mut IcmpSocket) {
    let s = unsafe { &*sock };
    if s.family == AF_INET {
        if s.ttl != 0 {
            let val = s.ttl as i32;
            unsafe {
                setsockopt(
                    s.fd,
                    IPPROTO_IP,
                    IP_TTL,
                    (&raw const val).cast::<c_void>(),
                    size_of::<i32>() as u32,
                );
            }
        }
        if s.tos != 0 {
            let val = s.tos as i32;
            unsafe {
                setsockopt(
                    s.fd,
                    IPPROTO_IP,
                    IP_TOS,
                    (&raw const val).cast::<c_void>(),
                    size_of::<i32>() as u32,
                );
            }
        }
        if s.ping_socket {
            let one = 1i32;
            for opt in [IP_RECVTTL, IP_RECVTOS, IP_RECVERR] {
                unsafe {
                    setsockopt(
                        s.fd,
                        IPPROTO_IP,
                        opt,
                        (&raw const one).cast::<c_void>(),
                        size_of::<i32>() as u32,
                    );
                }
            }
        }
    } else {
        let hops = s.hop_limit;
        unsafe {
            setsockopt(
                s.fd,
                IPPROTO_IPV6,
                IPV6_UNICAST_HOPS,
                (&raw const hops).cast::<c_void>(),
                size_of::<i32>() as u32,
            );
        }
        if s.ping_socket {
            let one = 1i32;
            unsafe {
                setsockopt(
                    s.fd,
                    IPPROTO_IPV6,
                    IPV6_RECVERR,
                    (&raw const one).cast::<c_void>(),
                    size_of::<i32>() as u32,
                );
            }
        }
    }
}

unsafe fn remove_socket_locked(target: *mut IcmpSocket) {
    unsafe {
        let mut cur = &raw mut SOCKET_HEAD;
        while !(*cur).is_null() {
            if *cur == target {
                *cur = (*target).next;
                (*target).next = ptr::null_mut();
                return;
            }
            cur = &raw mut (*(*cur)).next;
        }
    }
}

unsafe fn remove_data_locked(sock: *mut IcmpSocket, target: *mut IcmpData) {
    unsafe {
        let mut cur = &raw mut (*sock).req_head;
        while !(*cur).is_null() {
            if *cur == target {
                *cur = (*target).next;
                (*target).next = ptr::null_mut();
                return;
            }
            cur = &raw mut (*(*cur)).next;
        }
    }
}

unsafe fn release_socket(sock: *mut IcmpSocket) {
    if sock.is_null() {
        return;
    }
    LISTEN_LOCK.lock();
    let do_free = unsafe {
        (*sock).refs -= 1;
        if (*sock).refs == 0 {
            if (*sock).polling {
                remove_socket_locked(sock);
                (*sock).polling = false;
            }
            true
        } else {
            false
        }
    };
    LISTEN_LOCK.unlock();
    if do_free {
        unsafe {
            if (*sock).fd >= 0 {
                close((*sock).fd);
            }
            free(sock.cast::<c_void>());
        }
    }
}

fn data_stop_polling(data: *mut IcmpData, status: NtStatus) -> bool {
    LISTEN_LOCK.lock();
    let was_polling = unsafe {
        if (*data).polling {
            remove_data_locked((*data).sock, data);
            (*data).polling = false;
            (*data).status = status;
            true
        } else {
            false
        }
    };
    LISTEN_LOCK.unlock();
    was_polling
}

unsafe fn free_data(data: *mut IcmpData) {
    if data.is_null() {
        return;
    }
    unsafe {
        if !(*data).reply.payload_ptr.is_null() {
            free((*data).reply.payload_ptr.cast::<c_void>());
            (*data).reply.payload_ptr = ptr::null_mut();
        }
        release_socket((*data).sock);
        free(data.cast::<c_void>());
    }
}

unsafe fn get_or_create_socket(params: &IcmpSendEchoParams) -> Result<*mut IcmpSocket, NtStatus> {
    let family = unsafe {
        match (*params.dst).si_family {
            WS_AF_INET => AF_INET,
            WS_AF_INET6 => AF_INET6,
            _ => return Err(STATUS_INVALID_PARAMETER),
        }
    };
    let proto = if family == AF_INET {
        IPPROTO_ICMP
    } else {
        IPPROTO_ICMPV6
    };

    let mut src_storage: LinuxSockAddrStorage = unsafe { zeroed() };
    let src_len = unsafe { sockaddr_inet_to_linux(&*params.src, &mut src_storage) };

    LISTEN_LOCK.lock();
    let mut cur = unsafe { SOCKET_HEAD };
    while !cur.is_null() {
        let s = unsafe { &mut *cur };
        if s.polling
            && s.family == family
            && s.hop_limit == params.hop_limit
            && s.ttl == params.ttl
            && s.tos == params.tos
            && s.src_len == src_len
        {
            let a = unsafe {
                core::slice::from_raw_parts(
                    (&raw const s.src_storage).cast::<u8>(),
                    src_len as usize,
                )
            };
            let b = unsafe {
                core::slice::from_raw_parts(
                    (&raw const src_storage).cast::<u8>(),
                    src_len as usize,
                )
            };
            if a == b {
                s.refs += 1;
                LISTEN_LOCK.unlock();
                return Ok(cur);
            }
        }
        cur = s.next;
    }

    ensure_pipe();

    let sock = unsafe { calloc(1, size_of::<IcmpSocket>()).cast::<IcmpSocket>() };
    if sock.is_null() {
        LISTEN_LOCK.unlock();
        return Err(STATUS_NO_MEMORY);
    }
    unsafe {
        (*sock).refs = 1;
        (*sock).fd = -1;
        (*sock).family = family;
        (*sock).id = (getpid() & 0xFFFF) as u16;
    }

    let mut fd = unsafe { socket(family, SOCK_RAW, proto) };
    let mut ping_socket = false;
    if fd < 0 {
        fd = unsafe { socket(family, SOCK_DGRAM, proto) };
        if fd < 0 {
            LISTEN_LOCK.unlock();
            unsafe { free(sock.cast::<c_void>()) };
            return Err(STATUS_ACCESS_DENIED);
        }
        let one = 1i32;
        unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_REUSEADDR,
                (&raw const one).cast::<c_void>(),
                size_of::<i32>() as u32,
            );
        }
        ping_socket = true;
    }

    unsafe {
        (*sock).fd = fd;
        (*sock).ping_socket = ping_socket;
        (*sock).hop_limit = params.hop_limit;
        (*sock).ttl = params.ttl;
        (*sock).tos = params.tos;
        (*sock).src_len = src_len;
        (*sock).src_storage = src_storage;
    }

    if unsafe {
        bind(
            fd,
            (&raw const (*sock).src_storage).cast::<c_void>(),
            src_len,
        )
    } != 0
    {
        LISTEN_LOCK.unlock();
        unsafe {
            close(fd);
            free(sock.cast::<c_void>());
        }
        return Err(STATUS_INVALID_ADDRESS_COMPONENT);
    }

    unsafe {
        set_socket_opts(sock);
        (*sock).next = SOCKET_HEAD;
        SOCKET_HEAD = sock;
        (*sock).polling = true;
    }
    LISTEN_LOCK.unlock();

    let wr = PIPE_WR.load(Ordering::Acquire);
    if wr >= 0 {
        let byte = b'x';
        let _ = unsafe { write(wr, &raw const byte, 1) };
    }
    Ok(sock)
}

fn set_reply_ip_status(family: i32, ip_status: u32, bits: u32, out: *mut c_void) -> u32 {
    if out.is_null() {
        return 0;
    }
    unsafe {
        if family == AF_INET6 {
            let r = out.cast::<IcmpV6EchoReplyExact>();
            ptr::write_bytes(r, 0, 1);
            (*r).status = ip_status;
            size_of::<IcmpV6EchoReplyExact>() as u32
        } else if bits == 32 {
            let r = out.cast::<IcmpEchoReply32>();
            ptr::write_bytes(r, 0, 1);
            (*r).status = ip_status;
            size_of::<IcmpEchoReply32>() as u32
        } else {
            let r = out.cast::<IcmpEchoReply64>();
            ptr::write_bytes(r, 0, 1);
            (*r).status = ip_status;
            size_of::<IcmpEchoReply64>() as u32
        }
    }
}

fn fill_reply(params: &mut IcmpGetReplyParams, family: i32, meta: &ReplyMeta) -> bool {
    if params.reply.is_null() {
        return false;
    }
    let payload = if !meta.payload_ptr.is_null() && meta.payload_len > 0 {
        unsafe { core::slice::from_raw_parts(meta.payload_ptr, meta.payload_len) }
    } else {
        &[]
    };

    if family == AF_INET6 {
        let hdr_sz = size_of::<IcmpV6EchoReplyExact>();
        if hdr_sz + payload.len() > params.reply_len as usize {
            return false;
        }
        unsafe {
            let r = params.reply.cast::<IcmpV6EchoReplyExact>();
            ptr::write_bytes(r, 0, 1);
            (*r).status = meta.status;
            (*r).round_trip_time = meta.round_trip_time;
            let addr_ptr = &raw mut (*r).address;
            ptr::write_unaligned(&raw mut (*addr_ptr).sin6_port, meta.addr.ipv6.sin6_port);
            ptr::write_unaligned(&raw mut (*addr_ptr).sin6_flowinfo, meta.addr.ipv6.sin6_flowinfo);
            ptr::write_unaligned(&raw mut (*addr_ptr).sin6_addr, meta.addr.ipv6.sin6_addr);
            ptr::write_unaligned(&raw mut (*addr_ptr).sin6_scope_id, meta.addr.ipv6.sin6_scope_id);
            if !payload.is_empty() {
                ptr::copy_nonoverlapping(
                    payload.as_ptr(),
                    params.reply.cast::<u8>().add(hdr_sz),
                    payload.len(),
                );
            }
        }
        params.reply_len = (hdr_sz + payload.len()) as u32;
        return true;
    }

    let opt_sz = (meta.options_size as usize).min(meta.opt_buf.len());
    let opt_padded = (opt_sz + 3) & !3;
    let hdr_sz = if params.bits == 32 {
        size_of::<IcmpEchoReply32>()
    } else {
        size_of::<IcmpEchoReply64>()
    };
    let data_off = hdr_sz + opt_padded;
    if data_off + payload.len() > params.reply_len as usize {
        return false;
    }

    unsafe {
        let dst_u8 = params.reply.cast::<u8>();
        if params.bits == 32 {
            let r = params.reply.cast::<IcmpEchoReply32>();
            ptr::write_bytes(r, 0, 1);
            (*r).addr = u32::from_ne_bytes(meta.addr.ipv4.sin_addr);
            (*r).status = meta.status;
            (*r).round_trip_time = meta.round_trip_time;
            (*r).data_size = payload.len() as u16;
            (*r).num_of_pkts = 1;
            (*r).data_ptr = params.user_reply_ptr.wrapping_add(data_off as u64) as u32;
            (*r).opts.ttl = meta.ttl;
            (*r).opts.tos = meta.tos;
            (*r).opts.flags = meta.flags;
            (*r).opts.options_size = opt_sz as u8;
            (*r).opts.options_ptr = params.user_reply_ptr.wrapping_add(hdr_sz as u64) as u32;
        } else {
            let r = params.reply.cast::<IcmpEchoReply64>();
            ptr::write_bytes(r, 0, 1);
            (*r).addr = u32::from_ne_bytes(meta.addr.ipv4.sin_addr);
            (*r).status = meta.status;
            (*r).round_trip_time = meta.round_trip_time;
            (*r).data_size = payload.len() as u16;
            (*r).num_of_pkts = 1;
            (*r).data_ptr = params.user_reply_ptr.wrapping_add(data_off as u64);
            (*r).opts.ttl = meta.ttl;
            (*r).opts.tos = meta.tos;
            (*r).opts.flags = meta.flags;
            (*r).opts.options_size = opt_sz as u8;
            (*r).opts.options_ptr = params.user_reply_ptr.wrapping_add(hdr_sz as u64);
        }
        if opt_sz > 0 {
            ptr::copy_nonoverlapping(meta.opt_buf.as_ptr(), dst_u8.add(hdr_sz), opt_sz);
        }
        if opt_padded > opt_sz {
            ptr::write_bytes(dst_u8.add(hdr_sz + opt_sz), 0, opt_padded - opt_sz);
        }
        if !payload.is_empty() {
            ptr::copy_nonoverlapping(payload.as_ptr(), dst_u8.add(data_off), payload.len());
        }
    }
    params.reply_len = (data_off + payload.len()) as u32;
    true
}

#[inline]
fn cmsg_align(n: usize) -> usize {
    (n + 7) & !7
}

fn parse_cmsgs_for_errqueue(
    cmsg_buf: &[u8],
    family: i32,
    pkt: &mut [u8; PACKET_BUF_SIZE],
    recvd: &mut usize,
    meta: &mut ReplyMeta,
) {
    let mut off = 0usize;
    let hdr_sz = size_of::<LinuxCmsghdr>();
    while off + hdr_sz <= cmsg_buf.len() {
        let ch = unsafe { ptr::read_unaligned(cmsg_buf.as_ptr().add(off).cast::<LinuxCmsghdr>()) };
        if ch.cmsg_len < hdr_sz || ch.cmsg_len > cmsg_buf.len() - off {
            break;
        }
        let data = &cmsg_buf[off + hdr_sz..off + ch.cmsg_len];
        if family == AF_INET && ch.cmsg_level == IPPROTO_IP {
            match ch.cmsg_type {
                IP_TTL => {
                    if let Some(&b) = data.first() {
                        meta.ttl = b;
                    }
                }
                IP_TOS => {
                    if let Some(&b) = data.first() {
                        meta.tos = b;
                    }
                }
                IP_RECVERR => {
                    if data.len() >= size_of::<LinuxSockExtendedErr>() {
                        let e = unsafe {
                            ptr::read_unaligned(data.as_ptr().cast::<LinuxSockExtendedErr>())
                        };
                        if e.ee_origin == SO_EE_ORIGIN_ICMP
                            && *recvd + size_of::<IcmpHdr>() <= PACKET_BUF_SIZE
                        {
                            pkt.copy_within(0..*recvd, size_of::<IcmpHdr>());
                            pkt[..size_of::<IcmpHdr>()].fill(0);
                            pkt[0] = e.ee_type;
                            pkt[1] = e.ee_code;
                            *recvd += size_of::<IcmpHdr>();
                        }
                    }
                }
                _ => {}
            }
        } else if family == AF_INET6 && ch.cmsg_level == IPPROTO_IPV6 && ch.cmsg_type == IPV6_RECVERR
            && data.len() >= size_of::<LinuxSockExtendedErr>()
        {
            let e = unsafe { ptr::read_unaligned(data.as_ptr().cast::<LinuxSockExtendedErr>()) };
            if e.ee_origin == SO_EE_ORIGIN_ICMP6 && *recvd + size_of::<IcmpHdr>() <= PACKET_BUF_SIZE
            {
                pkt.copy_within(0..*recvd, size_of::<IcmpHdr>());
                pkt[..size_of::<IcmpHdr>()].fill(0);
                pkt[0] = e.ee_type;
                pkt[1] = e.ee_code;
                *recvd += size_of::<IcmpHdr>();
            }
        }
        off += cmsg_align(ch.cmsg_len);
    }
}

fn parse_ip_hdr(
    family: i32,
    ping_socket: bool,
    cmsg_buf: &[u8],
    pkt: &mut [u8; PACKET_BUF_SIZE],
    recvd: &mut usize,
    meta: &mut ReplyMeta,
) -> Option<usize> {
    if family == AF_INET && !ping_socket {
        if *recvd < 20 {
            return None;
        }
        if (pkt[0] >> 4) != 4 || pkt[9] != IPPROTO_ICMP as u8 {
            return None;
        }
        let ip_len = ((pkt[0] & 0x0F) as usize) * 4;
        if ip_len < 20 || ip_len > *recvd {
            return None;
        }
        meta.options_data_offset = 20;
        meta.ttl = pkt[8];
        meta.tos = pkt[1];
        meta.flags = pkt[7] >> 5;
        meta.options_size = (ip_len - 20).min(64) as u8;
        if meta.options_size > 0 {
            let n = meta.options_size as usize;
            meta.opt_buf[..n].copy_from_slice(&pkt[20..20 + n]);
        }
        Some(ip_len)
    } else {
        meta.options_data_offset = 0;
        meta.options_size = 0;
        parse_cmsgs_for_errqueue(cmsg_buf, family, pkt, recvd, meta);
        Some(0)
    }
}

fn parse_icmp_hdr(
    family: i32,
    ping_socket: bool,
    icmp: &[u8],
    meta: &mut ReplyMeta,
) -> Option<i32> {
    if icmp.len() < 8 {
        return None;
    }
    let ty = icmp[0];
    let code = icmp[1];
    let id = u16::from_ne_bytes([icmp[4], icmp[5]]);
    let seq = u16::from_ne_bytes([icmp[6], icmp[7]]);
    let rest = &icmp[8..];

    if family == AF_INET {
        const UNREACH: [u32; 16] = [
            IP_DEST_NET_UNREACHABLE,
            IP_DEST_HOST_UNREACHABLE,
            IP_DEST_PROT_UNREACHABLE,
            IP_DEST_PORT_UNREACHABLE,
            IP_PACKET_TOO_BIG,
            IP_BAD_ROUTE,
            IP_DEST_NET_UNREACHABLE,
            IP_DEST_HOST_UNREACHABLE,
            IP_DEST_HOST_UNREACHABLE,
            IP_DEST_NET_UNREACHABLE,
            IP_DEST_HOST_UNREACHABLE,
            IP_DEST_NET_UNREACHABLE,
            IP_DEST_HOST_UNREACHABLE,
            IP_DEST_HOST_UNREACHABLE,
            IP_DEST_HOST_UNREACHABLE,
            IP_DEST_HOST_UNREACHABLE,
        ];
        let status = match ty {
            ICMP4_ECHO_REPLY => {
                meta.id = id;
                meta.sequence = seq;
                meta.status = IP_SUCCESS;
                return Some(rest.len() as i32);
            }
            ICMP4_DST_UNREACH => UNREACH
                .get(code as usize)
                .copied()
                .unwrap_or(IP_DEST_HOST_UNREACHABLE),
            ICMP4_TIME_EXCEEDED => {
                if code == 1 {
                    IP_TTL_EXPIRED_REASSEM
                } else {
                    IP_TTL_EXPIRED_TRANSIT
                }
            }
            ICMP4_PARAM_PROB => IP_PARAM_PROBLEM,
            ICMP4_SOURCE_QUENCH => IP_SOURCE_QUENCH,
            _ => return None,
        };
        let orig = if ping_socket {
            rest
        } else {
            if rest.len() < 20 || (rest[0] >> 4) != 4 || rest[9] != IPPROTO_ICMP as u8 {
                return None;
            }
            let ihl = ((rest[0] & 0x0F) as usize) * 4;
            rest.get(ihl..)?
        };
        if orig.len() < 8 || orig[0] != ICMP4_ECHO_REQUEST || orig[1] != 0 {
            return None;
        }
        meta.id = u16::from_ne_bytes([orig[4], orig[5]]);
        meta.sequence = u16::from_ne_bytes([orig[6], orig[7]]);
        meta.status = status;
        Some(0)
    } else {
        const UNREACH6: [u32; 8] = [
            IP_DEST_NO_ROUTE,
            IP_DEST_PROHIBITED,
            IP_DEST_SCOPE_MISMATCH,
            IP_DEST_ADDR_UNREACHABLE,
            IP_DEST_PORT_UNREACHABLE,
            IP_ICMP_ERROR,
            IP_DEST_UNREACHABLE,
            IP_BAD_HEADER,
        ];
        let status = match ty {
            ICMP6_ECHO_REPLY => {
                meta.id = id;
                meta.sequence = seq;
                meta.status = IP_SUCCESS;
                return Some(rest.len() as i32);
            }
            ICMP6_DST_UNREACH => UNREACH6
                .get(code as usize)
                .copied()
                .unwrap_or(IP_DEST_HOST_UNREACHABLE),
            ICMP6_PACKET_TOO_BIG => IP_PACKET_TOO_BIG,
            ICMP6_TIME_EXCEEDED => match code {
                0 => IP_HOP_LIMIT_EXCEEDED,
                1 => IP_REASSEMBLY_TIME_EXCEEDED,
                _ => IP_TIME_EXCEEDED,
            },
            ICMP6_PARAM_PROB => IP_PARAMETER_PROBLEM,
            _ => return None,
        };
        let orig = if ping_socket {
            rest
        } else {
            if rest.len() < 40 || (rest[0] >> 4) != 6 || rest[6] != IPPROTO_ICMPV6 as u8 {
                return None;
            }
            &rest[40..]
        };
        if orig.len() < 8 || orig[0] != ICMP6_ECHO_REQUEST || orig[1] != 0 {
            return None;
        }
        meta.id = u16::from_ne_bytes([orig[4], orig[5]]);
        meta.sequence = u16::from_ne_bytes([orig[6], orig[7]]);
        meta.status = status;
        Some(0)
    }
}

pub unsafe extern "C" fn icmp_send_echo(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *args.cast::<IcmpSendEchoParams>() };
    if params.src.is_null() || params.dst.is_null() || params.handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if params.request_size > 0 && params.request.is_null() {
        return STATUS_INVALID_PARAMETER;
    }

    let data = unsafe { calloc(1, size_of::<IcmpData>()).cast::<IcmpData>() };
    if data.is_null() {
        return STATUS_NO_MEMORY;
    }

    let sock = match unsafe { get_or_create_socket(params) } {
        Ok(s) => s,
        Err(st) => {
            unsafe { free(data.cast::<c_void>()) };
            return st;
        }
    };
    let family = unsafe { (*sock).family };
    let ping_socket = unsafe { (*sock).ping_socket };

    unsafe {
        (*data).sock = sock;
        (*data).completion_event = params.completion_event;
        (*data).reply = ReplyMeta::empty();
        (*data).dst_len = sockaddr_inet_to_linux(&*params.dst, &mut (*data).dst_storage);
    }

    let pkt_len = size_of::<IcmpHdr>() + params.request_size as usize;
    let pkt_ptr = unsafe { malloc(pkt_len) };
    if pkt_ptr.is_null() {
        unsafe { free_data(data) };
        return STATUS_NO_MEMORY;
    }
    let pkt = unsafe { core::slice::from_raw_parts_mut(pkt_ptr, pkt_len) };
    let seq_raw = (ICMP_SEQ.fetch_add(1, Ordering::Relaxed) + 1) as u16;
    if family == AF_INET {
        pkt[0] = ICMP4_ECHO_REQUEST;
        pkt[1] = 0;
        pkt[2] = 0;
        pkt[3] = 0;
        let id = 1u16.to_be();
        unsafe { (*sock).id = id };
        pkt[4..6].copy_from_slice(&id.to_ne_bytes());
        let seq = seq_raw.to_be();
        unsafe { (*data).seq = seq };
        pkt[6..8].copy_from_slice(&seq.to_ne_bytes());
    } else {
        pkt[0] = ICMP6_ECHO_REQUEST;
        pkt[1] = 0;
        pkt[2] = 0;
        pkt[3] = 0;
        let id = unsafe { (*sock).id };
        pkt[4..6].copy_from_slice(&id.to_ne_bytes());
        unsafe { (*data).seq = seq_raw };
        pkt[6..8].copy_from_slice(&seq_raw.to_ne_bytes());
    }
    if params.request_size > 0 {
        unsafe {
            ptr::copy_nonoverlapping(params.request, pkt_ptr.add(8), params.request_size as usize);
        }
    }
    let csum = if ping_socket {
        0
    } else if family == AF_INET {
        rfc1071_checksum(pkt)
    } else {
        unsafe { ipv6_checksum(sock, &(*data).dst_storage, (*data).dst_len, pkt) }
    };
    pkt[2..4].copy_from_slice(&csum.to_ne_bytes());

    LISTEN_LOCK.lock();
    unsafe {
        (*data).next = (*sock).req_head;
        (*sock).req_head = data;
        (*data).polling = true;
    }
    LISTEN_LOCK.unlock();

    unsafe { (*data).send_time = query_qpc() };
    let sent = unsafe {
        sendto(
            (*sock).fd,
            pkt_ptr.cast::<c_void>(),
            pkt_len,
            0,
            (&raw const (*data).dst_storage).cast::<c_void>(),
            (*data).dst_len,
        )
    };
    let err = if sent < 0 {
        unsafe { *__errno_location() }
    } else {
        0
    };
    unsafe { free(pkt_ptr.cast::<c_void>()) };

    if sent < 0 {
        let ip_st = if err == EHOSTUNREACH {
            IP_DEST_HOST_UNREACHABLE
        } else {
            IP_GENERAL_FAILURE
        };
        data_stop_polling(data, ip_st);
        params.reply_len = set_reply_ip_status(family, ip_st, params.bits as u32, params.reply);
        unsafe { free_data(data) };
        return STATUS_SUCCESS;
    }

    let h = handle_alloc(data);
    unsafe { *params.handle = h };
    if h == 0 {
        data_stop_polling(data, STATUS_NO_MEMORY);
        unsafe { free_data(data) };
        STATUS_NO_MEMORY
    } else {
        STATUS_PENDING
    }
}

pub unsafe extern "C" fn icmp_listen(_args: *mut c_void) -> NtStatus {
    ensure_pipe();
    let pkt_ptr = unsafe { malloc(PACKET_BUF_SIZE) };
    if pkt_ptr.is_null() {
        return STATUS_NO_MEMORY;
    }
    let pkt = unsafe { &mut *(pkt_ptr as *mut [u8; PACKET_BUF_SIZE]) };

    let mut fds_cap = 64usize;
    let mut fds_ptr = unsafe { malloc(fds_cap * size_of::<LinuxPollFd>()).cast::<LinuxPollFd>() };
    let mut socks_ptr =
        unsafe { malloc(fds_cap * size_of::<*mut IcmpSocket>()).cast::<*mut IcmpSocket>() };
    if fds_ptr.is_null() || socks_ptr.is_null() {
        unsafe {
            free(pkt_ptr.cast::<c_void>());
            if !fds_ptr.is_null() {
                free(fds_ptr.cast::<c_void>());
            }
            if !socks_ptr.is_null() {
                free(socks_ptr.cast::<c_void>());
            }
        }
        return STATUS_NO_MEMORY;
    }

    let mut cmsg_buf = [0u8; 1024];

    loop {
        let mut count = 0usize;
        LISTEN_LOCK.lock();
        let mut cur = unsafe { SOCKET_HEAD };
        while !cur.is_null() {
            if count + 1 >= fds_cap {
                let next_cap = fds_cap * 2;
                let nf = unsafe {
                    realloc(
                        fds_ptr.cast::<u8>(),
                        next_cap * size_of::<LinuxPollFd>(),
                    )
                    .cast::<LinuxPollFd>()
                };
                let ns = unsafe {
                    realloc(
                        socks_ptr.cast::<u8>(),
                        next_cap * size_of::<*mut IcmpSocket>(),
                    )
                    .cast::<*mut IcmpSocket>()
                };
                if nf.is_null() || ns.is_null() {
                    if !nf.is_null() {
                        fds_ptr = nf;
                    }
                    if !ns.is_null() {
                        socks_ptr = ns;
                    }
                    break;
                }
                fds_ptr = nf;
                socks_ptr = ns;
                fds_cap = next_cap;
            }
            unsafe {
                (*cur).refs += 1;
                *socks_ptr.add(count) = cur;
                *fds_ptr.add(count) = LinuxPollFd {
                    fd: (*cur).fd,
                    events: POLLIN,
                    revents: 0,
                };
            }
            count += 1;
            cur = unsafe { (*cur).next };
        }
        LISTEN_LOCK.unlock();

        let pipe_rd = PIPE_RD.load(Ordering::Acquire);
        unsafe {
            *fds_ptr.add(count) = LinuxPollFd {
                fd: pipe_rd,
                events: POLLIN,
                revents: 0,
            };
        }

        let mut ret;
        loop {
            ret = unsafe { poll(fds_ptr, count + 1, -1) };
            if ret >= 0 {
                break;
            }
            let e = unsafe { *__errno_location() };
            if e != EINTR && e != EAGAIN {
                break;
            }
        }
        if ret < 0 {
            for i in 0..count {
                unsafe { release_socket(*socks_ptr.add(i)) };
            }
            unsafe {
                free(pkt_ptr.cast::<c_void>());
                free(fds_ptr.cast::<c_void>());
                free(socks_ptr.cast::<c_void>());
            }
            return STATUS_UNSUCCESSFUL;
        }

        for i in 0..count {
            let revents = unsafe { (*fds_ptr.add(i)).revents };
            let sock = unsafe { *socks_ptr.add(i) };
            if (revents & (POLLIN | POLLERR)) == 0 {
                continue;
            }

            let mut addr: LinuxSockAddrStorage = unsafe { zeroed() };
            let mut iov = LinuxIovec {
                iov_base: pkt_ptr.cast::<c_void>(),
                iov_len: PACKET_BUF_SIZE,
            };
            let mut msg = LinuxMsghdr {
                msg_name: (&raw mut addr).cast::<c_void>(),
                msg_namelen: size_of::<LinuxSockAddrStorage>() as u32,
                _pad0: 0,
                msg_iov: &raw mut iov,
                msg_iovlen: 1,
                msg_control: cmsg_buf.as_mut_ptr().cast::<c_void>(),
                msg_controllen: cmsg_buf.len(),
                msg_flags: 0,
                _pad1: 0,
            };
            let fd = unsafe { (*sock).fd };
            let family = unsafe { (*sock).family };
            let ping_socket = unsafe { (*sock).ping_socket };
            let sock_id = unsafe { (*sock).id };

            let mut recvd = unsafe { recvmsg(fd, &raw mut msg, 0) };
            if recvd < 0 && ping_socket && (revents & POLLERR) != 0 {
                msg.msg_name = (&raw mut addr).cast::<c_void>();
                msg.msg_namelen = size_of::<LinuxSockAddrStorage>() as u32;
                msg.msg_control = cmsg_buf.as_mut_ptr().cast::<c_void>();
                msg.msg_controllen = cmsg_buf.len();
                recvd = unsafe { recvmsg(fd, &raw mut msg, MSG_ERRQUEUE) };
            }
            if recvd < 0 {
                continue;
            }
            let mut recvd_u = recvd as usize;
            let cmsg_len = msg.msg_controllen.min(cmsg_buf.len());
            let mut meta = ReplyMeta::empty();
            let Some(ip_hdr_len) =
                parse_ip_hdr(family, ping_socket, &cmsg_buf[..cmsg_len], pkt, &mut recvd_u, &mut meta)
            else {
                continue;
            };
            if recvd_u < ip_hdr_len + size_of::<IcmpHdr>() {
                continue;
            }
            let Some(data_sz) = parse_icmp_hdr(family, ping_socket, &pkt[ip_hdr_len..recvd_u], &mut meta)
            else {
                continue;
            };
            meta.data_size = data_sz;
            meta.data_offset = ip_hdr_len + size_of::<IcmpHdr>();
            unsafe { linux_to_sockaddr_inet(&addr, &mut meta.addr) };
            let (mut pbuf, plen) = if data_sz > 0 {
                let len = data_sz as usize;
                (unsafe { malloc(len) }, len)
            } else {
                (ptr::null_mut(), 0)
            };
            if !pbuf.is_null() {
                unsafe {
                    ptr::copy_nonoverlapping(pkt.as_ptr().add(meta.data_offset), pbuf, plen);
                }
            }
            let now = query_qpc();
            let mut completion_event: *mut c_void = ptr::null_mut();

            LISTEN_LOCK.lock();
            let mut d = unsafe { (*sock).req_head };
            while !d.is_null() {
                let dref = unsafe { &mut *d };
                let id_ok = ping_socket || meta.id == sock_id;
                if id_ok && meta.sequence == dref.seq {
                    dref.polling = false;
                    unsafe { remove_data_locked(sock, d) };
                    meta.round_trip_time = (now.wrapping_sub(dref.send_time) / 10000) as u32;
                    if !pbuf.is_null() {
                        meta.payload_ptr = pbuf;
                        meta.payload_len = plen;
                        pbuf = ptr::null_mut();
                    }
                    dref.reply = meta;
                    completion_event = dref.completion_event;
                    break;
                }
                d = dref.next;
            }
            LISTEN_LOCK.unlock();
            if !pbuf.is_null() {
                unsafe { free(pbuf.cast::<c_void>()) };
            }
            set_nt_event(completion_event);
        }

        if (unsafe { (*fds_ptr.add(count)).revents } & POLLIN) != 0 && pipe_rd >= 0 {
            let mut b = 0u8;
            let _ = unsafe { read(pipe_rd, &raw mut b, 1) };
        }
        for i in 0..count {
            unsafe { release_socket(*socks_ptr.add(i)) };
        }
    }
}

pub unsafe extern "C" fn icmp_get_reply(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *args.cast::<IcmpGetReplyParams>() };
    let data = handle_take(params.handle);
    if data.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let sock = unsafe { (*data).sock };
    let family = unsafe { (*sock).family };
    let hop_limit = unsafe { (*sock).hop_limit };
    let mut ret = STATUS_SUCCESS;

    if family == AF_INET6 && hop_limit == 0 {
        data_stop_polling(data, STATUS_SUCCESS);
        params.reply_len =
            set_reply_ip_status(family, IP_GENERAL_FAILURE, params.bits, params.reply);
    } else if data_stop_polling(data, STATUS_TIMEOUT) {
        params.reply_len = set_reply_ip_status(family, IP_REQ_TIMED_OUT, params.bits, params.reply);
    } else {
        ret = unsafe { (*data).status };
        if ret == STATUS_SUCCESS && !fill_reply(params, family, unsafe { &(*data).reply }) {
            params.reply_len =
                set_reply_ip_status(family, IP_GENERAL_FAILURE, params.bits, params.reply);
        }
    }

    unsafe { free_data(data) };
    ret
}
