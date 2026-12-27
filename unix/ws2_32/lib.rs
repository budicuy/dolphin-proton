//! `#![no_std]` Rust ELF replacement for Wine's `x86_64-unix/ws2_32.so`.
//!
//! Removes `ntdll.so` dependency (`DT_NEEDED: [libc.so.6]`) while preserving the full
//! 5-entry `__wine_unix_call_funcs` and `__wine_unix_call_wow64_funcs` ABI:
//! `getaddrinfo`, `gethostbyaddr`, `gethostbyname`, `gethostname`, `getnameinfo`.

#![no_std]
#![allow(non_camel_case_types, static_mut_refs)]

#[path = "../common/runtime.rs"]
mod runtime;

use core::ffi::{c_char, c_int, c_short, c_uint, c_void};
use core::mem::size_of;
use core::ptr;
use runtime::{NtStatus, Ptr32, SpinLock, UnixlibEntry, c_streq, c_strlen, ptr32_to_const_ptr, ptr32_to_ptr};

const STATUS_SUCCESS: NtStatus = 0;
const ERROR_INSUFFICIENT_BUFFER: NtStatus = 122;
const WSA_NOT_ENOUGH_MEMORY: NtStatus = 8;

const WSABASEERR: NtStatus = 10000;
const WSAEINTR: NtStatus = WSABASEERR + 4;
const WSAEBADF: NtStatus = WSABASEERR + 9;
const WSAEACCES: NtStatus = WSABASEERR + 13;
const WSAEFAULT: NtStatus = WSABASEERR + 14;
const WSAEINVAL: NtStatus = WSABASEERR + 22;
const WSAEMFILE: NtStatus = WSABASEERR + 24;
const WSAEWOULDBLOCK: NtStatus = WSABASEERR + 35;
const WSAEALREADY: NtStatus = WSABASEERR + 37;
const WSAENOTSOCK: NtStatus = WSABASEERR + 38;
const WSAEDESTADDRREQ: NtStatus = WSABASEERR + 39;
const WSAEMSGSIZE: NtStatus = WSABASEERR + 40;
const WSAEPROTOTYPE: NtStatus = WSABASEERR + 41;
const WSAENOPROTOOPT: NtStatus = WSABASEERR + 42;
const WSAEPROTONOSUPPORT: NtStatus = WSABASEERR + 43;
const WSAESOCKTNOSUPPORT: NtStatus = WSABASEERR + 44;
const WSAEOPNOTSUPP: NtStatus = WSABASEERR + 45;
const WSAEPFNOSUPPORT: NtStatus = WSABASEERR + 46;
const WSAEAFNOSUPPORT: NtStatus = WSABASEERR + 47;
const WSAEADDRINUSE: NtStatus = WSABASEERR + 48;
const WSAEADDRNOTAVAIL: NtStatus = WSABASEERR + 49;
const WSAENETDOWN: NtStatus = WSABASEERR + 50;
const WSAENETUNREACH: NtStatus = WSABASEERR + 51;
const WSAENETRESET: NtStatus = WSABASEERR + 52;
const WSAECONNABORTED: NtStatus = WSABASEERR + 53;
const WSAECONNRESET: NtStatus = WSABASEERR + 54;
const WSAENOBUFS: NtStatus = WSABASEERR + 55;
const WSAEISCONN: NtStatus = WSABASEERR + 56;
const WSAENOTCONN: NtStatus = WSABASEERR + 57;
const WSAESHUTDOWN: NtStatus = WSABASEERR + 58;
const WSAETOOMANYREFS: NtStatus = WSABASEERR + 59;
const WSAETIMEDOUT: NtStatus = WSABASEERR + 60;
const WSAECONNREFUSED: NtStatus = WSABASEERR + 61;
const WSAELOOP: NtStatus = WSABASEERR + 62;
const WSAENAMETOOLONG: NtStatus = WSABASEERR + 63;
const WSAEHOSTDOWN: NtStatus = WSABASEERR + 64;
const WSAEHOSTUNREACH: NtStatus = WSABASEERR + 65;
const WSAENOTEMPTY: NtStatus = WSABASEERR + 66;
const WSAEUSERS: NtStatus = WSABASEERR + 68;
const WSAEDQUOT: NtStatus = WSABASEERR + 69;
const WSAESTALE: NtStatus = WSABASEERR + 70;
const WSAEREMOTE: NtStatus = WSABASEERR + 71;
const WSATYPE_NOT_FOUND: NtStatus = 10109;
const WSAHOST_NOT_FOUND: NtStatus = WSABASEERR + 1001;
const WSATRY_AGAIN: NtStatus = WSABASEERR + 1002;
const WSANO_RECOVERY: NtStatus = WSABASEERR + 1003;
const WSANO_DATA: NtStatus = WSABASEERR + 1004;

const WS_EAI_AGAIN: c_int = WSATRY_AGAIN as c_int;
const WS_EAI_BADFLAGS: c_int = WSAEINVAL as c_int;
const WS_EAI_FAIL: c_int = WSANO_RECOVERY as c_int;
const WS_EAI_FAMILY: c_int = WSAEAFNOSUPPORT as c_int;
const WS_EAI_MEMORY: c_int = WSA_NOT_ENOUGH_MEMORY as c_int;
const WS_EAI_NONAME: c_int = WSAHOST_NOT_FOUND as c_int;
const WS_EAI_NODATA: c_int = WS_EAI_NONAME;
const WS_EAI_SERVICE: c_int = WSATYPE_NOT_FOUND as c_int;
const WS_EAI_SOCKTYPE: c_int = WSAESOCKTNOSUPPORT as c_int;

// Linux glibc errno values (x86_64)
const EPERM: c_int = 1;
const EINTR: c_int = 4;
const EBADF: c_int = 9;
const EAGAIN: c_int = 11;
const EACCES: c_int = 13;
const EFAULT: c_int = 14;
const EINVAL: c_int = 22;
const EMFILE: c_int = 24;
const EPIPE: c_int = 32;
const ERANGE: c_int = 34;
const ENAMETOOLONG: c_int = 36;
const ENOTEMPTY: c_int = 39;
const ELOOP: c_int = 40;
const EREMOTE: c_int = 66;
const EUSERS: c_int = 87;
const ENOTSOCK: c_int = 88;
const EDESTADDRREQ: c_int = 89;
const EMSGSIZE: c_int = 90;
const EPROTOTYPE: c_int = 91;
const ENOPROTOOPT: c_int = 92;
const EPROTONOSUPPORT: c_int = 93;
const ESOCKTNOSUPPORT: c_int = 94;
const EOPNOTSUPP: c_int = 95;
const EPFNOSUPPORT: c_int = 96;
const EAFNOSUPPORT: c_int = 97;
const EADDRINUSE: c_int = 98;
const EADDRNOTAVAIL: c_int = 99;
const ENETDOWN: c_int = 100;
const ENETUNREACH: c_int = 101;
const ENETRESET: c_int = 102;
const ECONNABORTED: c_int = 103;
const ECONNRESET: c_int = 104;
const ENOBUFS: c_int = 105;
const EISCONN: c_int = 106;
const ENOTCONN: c_int = 107;
const ESHUTDOWN: c_int = 108;
const ETOOMANYREFS: c_int = 109;
const ETIMEDOUT: c_int = 110;
const ECONNREFUSED: c_int = 111;
const EHOSTDOWN: c_int = 112;
const EHOSTUNREACH: c_int = 113;
const EALREADY: c_int = 114;
const EINPROGRESS: c_int = 115;
const ESTALE: c_int = 116;
const EDQUOT: c_int = 122;

// Linux h_errno values
const HOST_NOT_FOUND: c_int = 1;
const TRY_AGAIN: c_int = 2;
const NO_RECOVERY: c_int = 3;
const NO_DATA: c_int = 4;

// Linux EAI_* values (glibc)
const EAI_BADFLAGS: c_int = -1;
const EAI_NONAME: c_int = -2;
const EAI_AGAIN: c_int = -3;
const EAI_FAIL: c_int = -4;
const EAI_NODATA: c_int = -5;
const EAI_FAMILY: c_int = -6;
const EAI_SOCKTYPE: c_int = -7;
const EAI_SERVICE: c_int = -8;
const EAI_MEMORY: c_int = -10;
const EAI_SYSTEM: c_int = -11;

// Families, socktypes, protocols
const AF_UNSPEC: c_int = 0;
const AF_INET: c_int = 2;
const LINUX_AF_INET6: c_int = 10;
const WS_AF_INET6: c_int = 23;

const SOCK_STREAM: c_int = 1;
const SOCK_DGRAM: c_int = 2;
const SOCK_RAW: c_int = 3;
const SOCK_SEQPACKET: c_int = 5;

const IPPROTO_IP: c_int = 0;
const IPPROTO_ICMP: c_int = 1;
const IPPROTO_IGMP: c_int = 2;
const IPPROTO_IPIP: c_int = 4;
const WS_IPPROTO_IPV4: c_int = 4;
const IPPROTO_TCP: c_int = 6;
const IPPROTO_UDP: c_int = 17;
const IPPROTO_IPV6: c_int = 41;
const IPPROTO_RAW: c_int = 255;
const WS_NSPROTO_IPX: c_int = 1000;

const AI_FLAG_MAP: &[(c_int, c_int)] = &[
    (0x0001, 0x0001), // AI_PASSIVE
    (0x0002, 0x0002), // AI_CANONNAME
    (0x0004, 0x0004), // AI_NUMERICHOST
    (0x0008, 0x0400), // AI_NUMERICSERV
    (0x0800, 0x0008), // AI_V4MAPPED
    (0x0100, 0x0010), // AI_ALL
    (0x0400, 0x0020), // AI_ADDRCONFIG
];

const NI_FLAG_MAP: &[(c_int, c_int)] = &[
    (0x10, 0x10), // NI_DGRAM
    (0x04, 0x08), // NI_NAMEREQD
    (0x01, 0x04), // NI_NOFQDN
    (0x02, 0x01), // NI_NUMERICHOST
    (0x08, 0x02), // NI_NUMERICSERV
];

const MAGIC_LOOPBACK_ADDR: [u8; 4] = [127, 12, 34, 56];
const O_RDONLY: c_int = 0;

#[repr(C)]
struct LinuxAddrInfo {
    ai_flags: c_int,
    ai_family: c_int,
    ai_socktype: c_int,
    ai_protocol: c_int,
    ai_addrlen: u32,
    _pad: u32,
    ai_addr: *mut u8,
    ai_canonname: *mut c_char,
    ai_next: *mut LinuxAddrInfo,
}

#[repr(C)]
struct WsAddrInfo {
    ai_flags: c_int,
    ai_family: c_int,
    ai_socktype: c_int,
    ai_protocol: c_int,
    ai_addrlen: usize,
    ai_canonname: *mut c_char,
    ai_addr: *mut u8,
    ai_next: *mut WsAddrInfo,
}

#[repr(C)]
struct WsAddrInfo32 {
    ai_flags: c_int,
    ai_family: c_int,
    ai_socktype: c_int,
    ai_protocol: c_int,
    ai_addrlen: Ptr32,
    ai_canonname: Ptr32,
    ai_addr: Ptr32,
    ai_next: Ptr32,
}

#[repr(C)]
struct LinuxHostent {
    h_name: *mut c_char,
    h_aliases: *mut *mut c_char,
    h_addrtype: c_int,
    h_length: c_int,
    h_addr_list: *mut *mut u8,
}

#[repr(C)]
struct WsHostent {
    h_name: *mut c_char,
    h_aliases: *mut *mut c_char,
    h_addrtype: c_short,
    h_length: c_short,
    h_addr_list: *mut *mut u8,
}

#[repr(C)]
struct WsHostent32 {
    h_name: Ptr32,
    h_aliases: Ptr32,
    h_addrtype: c_short,
    h_length: c_short,
    h_addr_list: Ptr32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[repr(C)]
struct GetAddrInfoParams {
    node: *const c_char,
    service: *const c_char,
    hints: *const WsAddrInfo,
    info: *mut WsAddrInfo,
    size: *mut c_uint,
}

#[repr(C)]
struct GetHostByAddrParams {
    addr: *const u8,
    len: c_int,
    family: c_int,
    host: *mut WsHostent,
    size: *mut c_uint,
}

#[repr(C)]
struct GetHostByNameParams {
    name: *const c_char,
    host: *mut WsHostent,
    size: *mut c_uint,
}

#[repr(C)]
struct GetHostNameParams {
    name: *mut c_char,
    size: c_uint,
}

#[repr(C)]
struct GetNameInfoParams {
    addr: *const u8,
    addr_len: c_int,
    host: *mut c_char,
    host_len: u32,
    serv: *mut c_char,
    serv_len: u32,
    flags: c_int,
}

#[repr(C)]
struct Wow64GetAddrInfoParams {
    node: Ptr32,
    service: Ptr32,
    hints: Ptr32,
    info: Ptr32,
    size: Ptr32,
}

#[repr(C)]
struct Wow64GetHostByAddrParams {
    addr: Ptr32,
    len: c_int,
    family: c_int,
    host: Ptr32,
    size: Ptr32,
}

#[repr(C)]
struct Wow64GetHostByNameParams {
    name: Ptr32,
    host: Ptr32,
    size: Ptr32,
}

#[repr(C)]
struct Wow64GetHostNameParams {
    name: Ptr32,
    size: c_uint,
}

#[repr(C)]
struct Wow64GetNameInfoParams {
    addr: Ptr32,
    addr_len: c_int,
    host: Ptr32,
    host_len: u32,
    serv: Ptr32,
    serv_len: u32,
    flags: c_uint,
}

const _: () = {
    assert!(size_of::<LinuxAddrInfo>() == 48);
    assert!(core::mem::offset_of!(LinuxAddrInfo, ai_addr) == 24);
    assert!(core::mem::offset_of!(LinuxAddrInfo, ai_canonname) == 32);
    assert!(size_of::<WsAddrInfo>() == 48);
    assert!(core::mem::offset_of!(WsAddrInfo, ai_canonname) == 24);
    assert!(core::mem::offset_of!(WsAddrInfo, ai_addr) == 32);
    assert!(size_of::<WsAddrInfo32>() == 32);
    assert!(size_of::<LinuxHostent>() == 32);
    assert!(size_of::<WsHostent>() == 32);
    assert!(size_of::<WsHostent32>() == 16);
    assert!(size_of::<SockAddrIn>() == 16);
    assert!(size_of::<SockAddrIn6>() == 28);
};

unsafe extern "C" {
    fn getaddrinfo(
        node: *const c_char,
        service: *const c_char,
        hints: *const LinuxAddrInfo,
        res: *mut *mut LinuxAddrInfo,
    ) -> c_int;
    fn freeaddrinfo(res: *mut LinuxAddrInfo);
    fn getnameinfo(
        addr: *const u8,
        addrlen: u32,
        host: *mut c_char,
        hostlen: u32,
        serv: *mut c_char,
        servlen: u32,
        flags: c_int,
    ) -> c_int;
    fn gethostbyaddr_r(
        addr: *const u8,
        len: u32,
        af: c_int,
        ret: *mut LinuxHostent,
        buf: *mut u8,
        buflen: usize,
        result: *mut *mut LinuxHostent,
        h_errnop: *mut c_int,
    ) -> c_int;
    fn gethostbyname_r(
        name: *const c_char,
        ret: *mut LinuxHostent,
        buf: *mut u8,
        buflen: usize,
        result: *mut *mut LinuxHostent,
        h_errnop: *mut c_int,
    ) -> c_int;
    fn gethostname(name: *mut c_char, len: usize) -> c_int;
    fn __errno_location() -> *mut c_int;
    fn malloc(size: usize) -> *mut u8;
    fn realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn free(ptr: *mut u8);
    fn getrandom(buf: *mut c_void, buflen: usize, flags: c_uint) -> isize;
    fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn close(fd: c_int) -> c_int;
}

static HASH_LOCK: SpinLock = SpinLock::new();
static mut HASH_INITIALIZED: bool = false;
static mut BYTE_HASH: [u8; 256] = [0u8; 256];

unsafe fn init_hash_once() {
    HASH_LOCK.lock();
    unsafe {
        if !HASH_INITIALIZED {
            for (i, slot) in BYTE_HASH.iter_mut().enumerate() {
                *slot = i as u8;
            }
            let mut rnd = [0u8; 256];
            let got = getrandom(rnd.as_mut_ptr() as *mut c_void, rnd.len(), 0);
            if got != rnd.len() as isize {
                let fd = open(b"/dev/urandom\0".as_ptr() as *const c_char, O_RDONLY);
                if fd >= 0 {
                    let mut off = 0usize;
                    while off < rnd.len() {
                        let n = read(fd, rnd.as_mut_ptr().add(off) as *mut c_void, rnd.len() - off);
                        if n <= 0 {
                            break;
                        }
                        off += n as usize;
                    }
                    close(fd);
                }
            }
            for i in 0..255usize {
                let idx = i + (rnd[i] as usize % (256 - i));
                BYTE_HASH.swap(i, idx);
            }
            HASH_INITIALIZED = true;
        }
    }
    HASH_LOCK.unlock();
}

unsafe fn compare_addrs_hashed(a: *const u8, b: *const u8, len: usize) -> core::cmp::Ordering {
    for i in 0..len {
        let ha = unsafe { BYTE_HASH[*a.add(i) as usize] };
        let hb = unsafe { BYTE_HASH[*b.add(i) as usize] };
        if ha != hb {
            return ha.cmp(&hb);
        }
    }
    core::cmp::Ordering::Equal
}

unsafe fn sort_addrs_hashed(host: &mut LinuxHostent) {
    let addr_len = host.h_length;
    if addr_len <= 0 || addr_len > 16 || host.h_addr_list.is_null() {
        return;
    }
    unsafe { init_hash_once() };
    let mut count = 0usize;
    while !unsafe { *host.h_addr_list.add(count) }.is_null() {
        count += 1;
    }
    for i in 0..count {
        for j in (i + 1)..count {
            let ai = unsafe { *host.h_addr_list.add(i) };
            let aj = unsafe { *host.h_addr_list.add(j) };
            if unsafe { compare_addrs_hashed(aj, ai, addr_len as usize) } == core::cmp::Ordering::Less
            {
                unsafe {
                    *host.h_addr_list.add(i) = aj;
                    *host.h_addr_list.add(j) = ai;
                }
            }
        }
    }
}

fn map_flags(flags: c_int, table: &[(c_int, c_int)], to_unix: bool) -> c_int {
    let mut out = 0;
    for &(ws, ux) in table {
        let (src, dst) = if to_unix { (ws, ux) } else { (ux, ws) };
        if (flags & src) != 0 {
            out |= dst;
        }
    }
    out
}

fn family_from_unix(family: c_int) -> c_int {
    match family {
        AF_UNSPEC => AF_UNSPEC,
        AF_INET => AF_INET,
        LINUX_AF_INET6 => WS_AF_INET6,
        _ => -1,
    }
}

fn family_to_unix(family: c_int) -> c_int {
    match family {
        AF_UNSPEC => AF_UNSPEC,
        AF_INET => AF_INET,
        WS_AF_INET6 => LINUX_AF_INET6,
        _ => -1,
    }
}

fn socktype_roundtrip(t: c_int) -> c_int {
    match t {
        SOCK_STREAM | SOCK_DGRAM | SOCK_RAW => t,
        _ => -1,
    }
}

fn protocol_map(p: c_int) -> c_int {
    match p {
        IPPROTO_IP | IPPROTO_TCP | IPPROTO_UDP | IPPROTO_IPV6 | IPPROTO_ICMP | IPPROTO_IGMP
        | IPPROTO_RAW => p,
        WS_IPPROTO_IPV4 => IPPROTO_IPIP,
        x if (WS_NSPROTO_IPX..=WS_NSPROTO_IPX + 255).contains(&x) => x,
        _ => -1,
    }
}

fn errno_from_unix(err: c_int) -> NtStatus {
    match err {
        EINTR => WSAEINTR,
        EBADF => WSAEBADF,
        EPERM | EACCES => WSAEACCES,
        EFAULT => WSAEFAULT,
        EINVAL => WSAEINVAL,
        EMFILE => WSAEMFILE,
        EINPROGRESS | EAGAIN => WSAEWOULDBLOCK,
        EALREADY => WSAEALREADY,
        ENOTSOCK => WSAENOTSOCK,
        EDESTADDRREQ => WSAEDESTADDRREQ,
        EMSGSIZE => WSAEMSGSIZE,
        EPROTOTYPE => WSAEPROTOTYPE,
        ENOPROTOOPT => WSAENOPROTOOPT,
        EPROTONOSUPPORT => WSAEPROTONOSUPPORT,
        ESOCKTNOSUPPORT => WSAESOCKTNOSUPPORT,
        EOPNOTSUPP => WSAEOPNOTSUPP,
        EPFNOSUPPORT => WSAEPFNOSUPPORT,
        EAFNOSUPPORT => WSAEAFNOSUPPORT,
        EADDRINUSE => WSAEADDRINUSE,
        EADDRNOTAVAIL => WSAEADDRNOTAVAIL,
        ENETDOWN => WSAENETDOWN,
        ENETUNREACH => WSAENETUNREACH,
        ENETRESET => WSAENETRESET,
        ECONNABORTED => WSAECONNABORTED,
        EPIPE | ECONNRESET => WSAECONNRESET,
        ENOBUFS => WSAENOBUFS,
        EISCONN => WSAEISCONN,
        ENOTCONN => WSAENOTCONN,
        ESHUTDOWN => WSAESHUTDOWN,
        ETOOMANYREFS => WSAETOOMANYREFS,
        ETIMEDOUT => WSAETIMEDOUT,
        ECONNREFUSED => WSAECONNREFUSED,
        ELOOP => WSAELOOP,
        ENAMETOOLONG => WSAENAMETOOLONG,
        EHOSTDOWN => WSAEHOSTDOWN,
        EHOSTUNREACH => WSAEHOSTUNREACH,
        ENOTEMPTY => WSAENOTEMPTY,
        EUSERS => WSAEUSERS,
        EDQUOT => WSAEDQUOT,
        ESTALE => WSAESTALE,
        EREMOTE => WSAEREMOTE,
        _ => WSAEFAULT,
    }
}

fn host_errno_from_unix(err: c_int) -> NtStatus {
    match err {
        HOST_NOT_FOUND => WSAHOST_NOT_FOUND,
        TRY_AGAIN => WSATRY_AGAIN,
        NO_RECOVERY => WSANO_RECOVERY,
        NO_DATA => WSANO_DATA,
        ENOBUFS => WSAENOBUFS,
        0 => 0,
        _ => WSAEOPNOTSUPP,
    }
}

unsafe fn addrinfo_err_from_unix(err: c_int) -> NtStatus {
    match err {
        0 => 0,
        EAI_AGAIN => WS_EAI_AGAIN as NtStatus,
        EAI_BADFLAGS => WS_EAI_BADFLAGS as NtStatus,
        EAI_FAIL => WS_EAI_FAIL as NtStatus,
        EAI_FAMILY => WS_EAI_FAMILY as NtStatus,
        EAI_MEMORY => WS_EAI_MEMORY as NtStatus,
        EAI_NODATA | EAI_NONAME => WS_EAI_NODATA as NtStatus,
        EAI_SERVICE => WS_EAI_SERVICE as NtStatus,
        EAI_SOCKTYPE => WS_EAI_SOCKTYPE as NtStatus,
        EAI_SYSTEM => {
            let e = unsafe { *__errno_location() };
            if e != 0 {
                errno_from_unix(e)
            } else {
                WS_EAI_NONAME as NtStatus
            }
        }
        other => other as NtStatus,
    }
}

unsafe fn sockaddr_from_unix(uaddr: *const u8, wsaddr: *mut u8, wsaddrlen: usize) -> usize {
    if !wsaddr.is_null() && wsaddrlen > 0 {
        unsafe { ptr::write_bytes(wsaddr, 0, wsaddrlen) };
    }
    if uaddr.is_null() {
        return 0;
    }
    let family = unsafe { ptr::read_unaligned(uaddr as *const u16) } as c_int;
    match family {
        AF_INET => {
            let sz = size_of::<SockAddrIn>();
            if !wsaddr.is_null() && wsaddrlen >= sz {
                let src = unsafe { ptr::read_unaligned(uaddr as *const SockAddrIn) };
                let dst = SockAddrIn {
                    sin_family: AF_INET as u16,
                    sin_port: src.sin_port,
                    sin_addr: src.sin_addr,
                    sin_zero: [0; 8],
                };
                unsafe { ptr::write_unaligned(wsaddr as *mut SockAddrIn, dst) };
            }
            sz
        }
        LINUX_AF_INET6 => {
            let sz = size_of::<SockAddrIn6>();
            if !wsaddr.is_null() && wsaddrlen >= sz {
                let src = unsafe { ptr::read_unaligned(uaddr as *const SockAddrIn6) };
                let dst = SockAddrIn6 {
                    sin6_family: WS_AF_INET6 as u16,
                    sin6_port: src.sin6_port,
                    sin6_flowinfo: src.sin6_flowinfo,
                    sin6_addr: src.sin6_addr,
                    sin6_scope_id: src.sin6_scope_id,
                };
                unsafe { ptr::write_unaligned(wsaddr as *mut SockAddrIn6, dst) };
            }
            sz
        }
        _ => 0,
    }
}

unsafe fn sockaddr_to_unix(wsaddr: *const u8, wsaddrlen: c_int, out: &mut [u8; 28]) -> u32 {
    *out = [0u8; 28];
    if wsaddr.is_null() || wsaddrlen < 2 {
        return 0;
    }
    let family = unsafe { ptr::read_unaligned(wsaddr as *const u16) } as c_int;
    match family {
        AF_INET => {
            let sz = size_of::<SockAddrIn>();
            if (wsaddrlen as usize) < sz {
                return 0;
            }
            let src = unsafe { ptr::read_unaligned(wsaddr as *const SockAddrIn) };
            let dst = SockAddrIn {
                sin_family: AF_INET as u16,
                sin_port: src.sin_port,
                sin_addr: src.sin_addr,
                sin_zero: [0; 8],
            };
            unsafe { ptr::write_unaligned(out.as_mut_ptr() as *mut SockAddrIn, dst) };
            sz as u32
        }
        WS_AF_INET6 => {
            let sz = size_of::<SockAddrIn6>();
            if (wsaddrlen as usize) < sz {
                return 0;
            }
            let src = unsafe { ptr::read_unaligned(wsaddr as *const SockAddrIn6) };
            let dst = SockAddrIn6 {
                sin6_family: LINUX_AF_INET6 as u16,
                sin6_port: src.sin6_port,
                sin6_flowinfo: src.sin6_flowinfo,
                sin6_addr: src.sin6_addr,
                sin6_scope_id: src.sin6_scope_id,
            };
            unsafe { ptr::write_unaligned(out.as_mut_ptr() as *mut SockAddrIn6, dst) };
            sz as u32
        }
        AF_UNSPEC => {
            if wsaddrlen as usize == size_of::<SockAddrIn6>() {
                size_of::<SockAddrIn6>() as u32
            } else {
                size_of::<SockAddrIn>() as u32
            }
        }
        _ => 0,
    }
}

unsafe fn bytes_eq(a: *const u8, b: *const u8, len: usize) -> bool {
    for i in 0..len {
        if unsafe { *a.add(i) != *b.add(i) } {
            return false;
        }
    }
    true
}

unsafe fn addrinfo_in_list(list: *const WsAddrInfo, ai: *const WsAddrInfo) -> bool {
    let mut cur = list;
    let a = unsafe { &*ai };
    while !cur.is_null() {
        let c = unsafe { &*cur };
        let canon_eq = match (a.ai_canonname.is_null(), c.ai_canonname.is_null()) {
            (true, true) => true,
            (false, false) => unsafe { c_streq(a.ai_canonname as *const u8, c.ai_canonname as *const u8) },
            _ => false,
        };
        if a.ai_flags == c.ai_flags
            && a.ai_family == c.ai_family
            && a.ai_socktype == c.ai_socktype
            && a.ai_protocol == c.ai_protocol
            && a.ai_addrlen == c.ai_addrlen
            && unsafe { bytes_eq(a.ai_addr, c.ai_addr, a.ai_addrlen) }
            && canon_eq
        {
            return true;
        }
        cur = c.ai_next;
    }
    false
}

unsafe extern "C" fn unix_getaddrinfo(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return WS_EAI_FAIL as NtStatus;
    }
    let params = unsafe { &*(args as *const GetAddrInfoParams) };
    if params.size.is_null() {
        return WS_EAI_FAIL as NtStatus;
    }

    let mut service = params.service;
    if !service.is_null() && unsafe { *service } == 0 {
        service = b"0\0".as_ptr() as *const c_char;
    }

    let mut unix_hints = LinuxAddrInfo {
        ai_flags: 0,
        ai_family: 0,
        ai_socktype: 0,
        ai_protocol: 0,
        ai_addrlen: 0,
        _pad: 0,
        ai_addr: ptr::null_mut(),
        ai_canonname: ptr::null_mut(),
        ai_next: ptr::null_mut(),
    };

    let hints_ptr = if !params.hints.is_null() {
        let h = unsafe { &*params.hints };
        unix_hints.ai_flags = map_flags(h.ai_flags, AI_FLAG_MAP, true);
        if h.ai_family != 0 {
            unix_hints.ai_family = family_to_unix(h.ai_family);
        }
        if h.ai_socktype != 0 {
            let st = socktype_roundtrip(h.ai_socktype);
            if st < 0 {
                return WSAESOCKTNOSUPPORT;
            }
            unix_hints.ai_socktype = st;
        }
        if h.ai_protocol != 0 {
            let pr = protocol_map(h.ai_protocol);
            unix_hints.ai_protocol = if pr > 0 { pr } else { 0 };
        }
        if unix_hints.ai_protocol == IPPROTO_TCP
            && unix_hints.ai_socktype != SOCK_STREAM
            && unix_hints.ai_socktype != SOCK_SEQPACKET
        {
            unix_hints.ai_socktype = 0;
        } else if unix_hints.ai_protocol == IPPROTO_UDP && unix_hints.ai_socktype != SOCK_DGRAM {
            unix_hints.ai_socktype = 0;
        } else if (WS_NSPROTO_IPX..=WS_NSPROTO_IPX + 255).contains(&unix_hints.ai_protocol)
            && unix_hints.ai_socktype != SOCK_DGRAM
        {
            unix_hints.ai_socktype = 0;
        } else if unix_hints.ai_protocol == IPPROTO_IPV6 {
            unix_hints.ai_protocol = 0;
        }
        &unix_hints as *const LinuxAddrInfo
    } else {
        ptr::null()
    };

    let mut unix_info: *mut LinuxAddrInfo = ptr::null_mut();
    let ret = unsafe { getaddrinfo(params.node, service, hints_ptr, &mut unix_info) };
    if ret != 0 {
        return unsafe { addrinfo_err_from_unix(ret) };
    }

    let mut needed = 0usize;
    let mut src = unix_info;
    while !src.is_null() {
        let s = unsafe { &*src };
        needed += size_of::<WsAddrInfo>();
        if !s.ai_canonname.is_null() {
            needed += unsafe { c_strlen(s.ai_canonname as *const u8) } + 1;
        }
        needed += unsafe { sockaddr_from_unix(s.ai_addr, ptr::null_mut(), 0) };
        src = s.ai_next;
    }

    if (unsafe { *params.size } as usize) < needed || params.info.is_null() {
        unsafe {
            *params.size = needed as u32;
            freeaddrinfo(unix_info);
        }
        return ERROR_INSUFFICIENT_BUFFER;
    }

    unsafe { ptr::write_bytes(params.info as *mut u8, 0, needed) };
    let mut dst = params.info;
    let mut prev: *mut WsAddrInfo = ptr::null_mut();
    src = unix_info;
    while !src.is_null() {
        let s = unsafe { &*src };
        let d = unsafe { &mut *dst };
        let mut next = unsafe { (dst.add(1)) as *mut u8 };

        d.ai_flags = map_flags(s.ai_flags, AI_FLAG_MAP, false);
        d.ai_family = family_from_unix(s.ai_family);
        if !params.hints.is_null() {
            let h = unsafe { &*params.hints };
            d.ai_socktype = h.ai_socktype;
            d.ai_protocol = h.ai_protocol;
        } else {
            d.ai_socktype = socktype_roundtrip(s.ai_socktype);
            d.ai_protocol = protocol_map(s.ai_protocol);
        }
        if !s.ai_canonname.is_null() {
            let len = unsafe { c_strlen(s.ai_canonname as *const u8) } + 1;
            d.ai_canonname = next as *mut c_char;
            unsafe {
                ptr::copy_nonoverlapping(s.ai_canonname as *const u8, next, len);
                next = next.add(len);
            }
        }
        let alen = unsafe { sockaddr_from_unix(s.ai_addr, ptr::null_mut(), 0) };
        d.ai_addrlen = alen;
        d.ai_addr = next;
        unsafe {
            sockaddr_from_unix(s.ai_addr, next, alen);
            next = next.add(alen);
        }
        d.ai_next = ptr::null_mut();

        if dst == params.info || !unsafe { addrinfo_in_list(params.info, dst) } {
            if !prev.is_null() {
                unsafe { (*prev).ai_next = dst };
            }
            prev = dst;
            dst = next as *mut WsAddrInfo;
        }
        src = s.ai_next;
    }

    unsafe { freeaddrinfo(unix_info) };
    STATUS_SUCCESS
}

unsafe fn hostent_from_unix(
    unix_host: &LinuxHostent,
    host: *mut WsHostent,
    size: *mut c_uint,
) -> NtStatus {
    let name_len = unsafe { c_strlen(unix_host.h_name as *const u8) } + 1;
    let mut needed = size_of::<WsHostent>() + name_len;

    let mut alias_count = 0usize;
    if !unix_host.h_aliases.is_null() {
        while !unsafe { *unix_host.h_aliases.add(alias_count) }.is_null() {
            let a = unsafe { *unix_host.h_aliases.add(alias_count) };
            needed += size_of::<*mut u8>() + unsafe { c_strlen(a as *const u8) } + 1;
            alias_count += 1;
        }
    }
    needed += size_of::<*mut u8>();

    let addr_len = unix_host.h_length.max(0) as usize;
    let mut addr_count = 0usize;
    if !unix_host.h_addr_list.is_null() {
        while !unsafe { *unix_host.h_addr_list.add(addr_count) }.is_null() {
            needed += size_of::<*mut u8>() + addr_len;
            addr_count += 1;
        }
    }
    needed += size_of::<*mut u8>();

    if (unsafe { *size } as usize) < needed || host.is_null() {
        unsafe { *size = needed as u32 };
        return ERROR_INSUFFICIENT_BUFFER;
    }

    unsafe {
        ptr::write_bytes(host as *mut u8, 0, needed);
        let h = &mut *host;
        h.h_addrtype = family_from_unix(unix_host.h_addrtype) as c_short;
        h.h_length = unix_host.h_length as c_short;

        let mut p = host.add(1) as *mut u8;
        h.h_aliases = p as *mut *mut c_char;
        p = p.add((alias_count + 1) * size_of::<*mut c_char>());
        h.h_addr_list = p as *mut *mut u8;
        p = p.add((addr_count + 1) * size_of::<*mut u8>());

        for i in 0..addr_count {
            let src = *unix_host.h_addr_list.add(i);
            *h.h_addr_list.add(i) = p;
            ptr::copy_nonoverlapping(src, p, addr_len);
            p = p.add(addr_len);
        }
        for i in 0..alias_count {
            let src = *unix_host.h_aliases.add(i);
            let len = c_strlen(src as *const u8) + 1;
            *h.h_aliases.add(i) = p as *mut c_char;
            ptr::copy_nonoverlapping(src as *const u8, p, len);
            p = p.add(len);
        }
        h.h_name = p as *mut c_char;
        ptr::copy_nonoverlapping(unix_host.h_name as *const u8, p, name_len);
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn unix_gethostbyaddr(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return WSAEFAULT;
    }
    let params = unsafe { &*(args as *const GetHostByAddrParams) };
    if params.addr.is_null() || params.size.is_null() {
        return WSAEFAULT;
    }
    let loopback: [u8; 4] = [127, 0, 0, 1];
    let addr = if params.family == AF_INET
        && params.len == 4
        && unsafe { bytes_eq(params.addr, MAGIC_LOOPBACK_ADDR.as_ptr(), 4) }
    {
        loopback.as_ptr()
    } else {
        params.addr
    };
    let unix_family = family_to_unix(params.family);

    let mut buf_size = 1024usize;
    let mut buf = unsafe { malloc(buf_size) };
    if buf.is_null() {
        return WSAENOBUFS;
    }
    let mut stack_host = LinuxHostent {
        h_name: ptr::null_mut(),
        h_aliases: ptr::null_mut(),
        h_addrtype: 0,
        h_length: 0,
        h_addr_list: ptr::null_mut(),
    };
    let mut result: *mut LinuxHostent = ptr::null_mut();
    let mut locerr: c_int = 0;

    while unsafe {
        gethostbyaddr_r(
            addr,
            params.len as u32,
            unix_family,
            &mut stack_host,
            buf,
            buf_size,
            &mut result,
            &mut locerr,
        )
    } == ERANGE
    {
        buf_size *= 2;
        let new_buf = unsafe { realloc(buf, buf_size) };
        if new_buf.is_null() {
            unsafe { free(buf) };
            return WSAENOBUFS;
        }
        buf = new_buf;
    }

    let status = if result.is_null() {
        if locerr < 0 {
            errno_from_unix(unsafe { *__errno_location() })
        } else {
            host_errno_from_unix(locerr)
        }
    } else {
        unsafe { hostent_from_unix(&*result, params.host, params.size) }
    };
    unsafe { free(buf) };
    status
}

unsafe extern "C" fn unix_gethostbyname(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return WSAEFAULT;
    }
    let params = unsafe { &*(args as *const GetHostByNameParams) };
    if params.name.is_null() || params.size.is_null() {
        return WSAEFAULT;
    }

    let mut buf_size = 1024usize;
    let mut buf = unsafe { malloc(buf_size) };
    if buf.is_null() {
        return WSAENOBUFS;
    }
    let mut stack_host = LinuxHostent {
        h_name: ptr::null_mut(),
        h_aliases: ptr::null_mut(),
        h_addrtype: 0,
        h_length: 0,
        h_addr_list: ptr::null_mut(),
    };
    let mut result: *mut LinuxHostent = ptr::null_mut();
    let mut locerr: c_int = 0;

    while unsafe {
        gethostbyname_r(
            params.name,
            &mut stack_host,
            buf,
            buf_size,
            &mut result,
            &mut locerr,
        )
    } == ERANGE
    {
        buf_size *= 2;
        let new_buf = unsafe { realloc(buf, buf_size) };
        if new_buf.is_null() {
            unsafe { free(buf) };
            return WSAENOBUFS;
        }
        buf = new_buf;
    }

    let status = if result.is_null() {
        if locerr < 0 {
            errno_from_unix(unsafe { *__errno_location() })
        } else {
            host_errno_from_unix(locerr)
        }
    } else {
        unsafe {
            sort_addrs_hashed(&mut *result);
            hostent_from_unix(&*result, params.host, params.size)
        }
    };
    unsafe { free(buf) };
    status
}

unsafe extern "C" fn unix_gethostname(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return WSAEFAULT;
    }
    let params = unsafe { &*(args as *const GetHostNameParams) };
    if params.name.is_null() {
        return WSAEFAULT;
    }
    if unsafe { gethostname(params.name, params.size as usize) } == 0 {
        STATUS_SUCCESS
    } else {
        errno_from_unix(unsafe { *__errno_location() })
    }
}

unsafe extern "C" fn unix_getnameinfo(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return WS_EAI_FAIL as NtStatus;
    }
    let params = unsafe { &*(args as *const GetNameInfoParams) };
    let mut unix_addr = [0u8; 28];
    let unix_len = unsafe { sockaddr_to_unix(params.addr, params.addr_len, &mut unix_addr) };
    let flags = map_flags(params.flags, NI_FLAG_MAP, true);
    let ret = unsafe {
        getnameinfo(
            unix_addr.as_ptr(),
            unix_len,
            params.host,
            params.host_len,
            params.serv,
            params.serv_len,
            flags,
        )
    };
    unsafe { addrinfo_err_from_unix(ret) }
}

unsafe fn put_addrinfo32(
    info: *const WsAddrInfo,
    info32: *mut WsAddrInfo32,
    size: *mut c_uint,
) -> NtStatus {
    let mut needed = 0usize;
    let mut src = info;
    while !src.is_null() {
        let s = unsafe { &*src };
        needed += size_of::<WsAddrInfo32>();
        if !s.ai_canonname.is_null() {
            needed += unsafe { c_strlen(s.ai_canonname as *const u8) } + 1;
        }
        needed += s.ai_addrlen;
        src = s.ai_next;
    }
    if (unsafe { *size } as usize) < needed || info32.is_null() {
        unsafe { *size = needed as u32 };
        return ERROR_INSUFFICIENT_BUFFER;
    }
    unsafe { ptr::write_bytes(info32 as *mut u8, 0, needed) };
    let mut dst = info32;
    let mut prev: *mut WsAddrInfo32 = ptr::null_mut();
    src = info;
    while !src.is_null() {
        let s = unsafe { &*src };
        let d = unsafe { &mut *dst };
        let mut next = unsafe { dst.add(1) as *mut u8 };
        d.ai_flags = s.ai_flags;
        d.ai_family = s.ai_family;
        d.ai_socktype = s.ai_socktype;
        d.ai_protocol = s.ai_protocol;
        if !s.ai_canonname.is_null() {
            let len = unsafe { c_strlen(s.ai_canonname as *const u8) } + 1;
            d.ai_canonname = next as usize as Ptr32;
            unsafe {
                ptr::copy_nonoverlapping(s.ai_canonname as *const u8, next, len);
                next = next.add(len);
            }
        }
        d.ai_addrlen = s.ai_addrlen as Ptr32;
        d.ai_addr = next as usize as Ptr32;
        unsafe {
            ptr::copy_nonoverlapping(s.ai_addr, next, s.ai_addrlen);
            next = next.add(s.ai_addrlen);
        }
        if !prev.is_null() {
            unsafe { (*prev).ai_next = dst as usize as Ptr32 };
        }
        prev = dst;
        dst = next as *mut WsAddrInfo32;
        src = s.ai_next;
    }
    STATUS_SUCCESS
}

unsafe fn put_hostent32(
    host: *const WsHostent,
    host32: *mut WsHostent32,
    size: *mut c_uint,
) -> NtStatus {
    let h = unsafe { &*host };
    let name_len = unsafe { c_strlen(h.h_name as *const u8) } + 1;
    let mut needed = size_of::<WsHostent32>() + name_len;
    let mut alias_count = 0usize;
    if !h.h_aliases.is_null() {
        while !unsafe { *h.h_aliases.add(alias_count) }.is_null() {
            let a = unsafe { *h.h_aliases.add(alias_count) };
            needed += size_of::<Ptr32>() + unsafe { c_strlen(a as *const u8) } + 1;
            alias_count += 1;
        }
    }
    needed += size_of::<Ptr32>();
    let addr_len = h.h_length.max(0) as usize;
    let mut addr_count = 0usize;
    if !h.h_addr_list.is_null() {
        while !unsafe { *h.h_addr_list.add(addr_count) }.is_null() {
            needed += size_of::<Ptr32>() + addr_len;
            addr_count += 1;
        }
    }
    needed += size_of::<Ptr32>();

    if (unsafe { *size } as usize) < needed || host32.is_null() {
        unsafe { *size = needed as u32 };
        return ERROR_INSUFFICIENT_BUFFER;
    }

    unsafe {
        ptr::write_bytes(host32 as *mut u8, 0, needed);
        let d = &mut *host32;
        d.h_addrtype = h.h_addrtype;
        d.h_length = h.h_length;
        let aliases = host32.add(1) as *mut Ptr32;
        let addr_list = aliases.add(alias_count + 1);
        let mut p = addr_list.add(addr_count + 1) as *mut u8;
        d.h_aliases = aliases as usize as Ptr32;
        d.h_addr_list = addr_list as usize as Ptr32;
        for i in 0..addr_count {
            *addr_list.add(i) = p as usize as Ptr32;
            ptr::copy_nonoverlapping(*h.h_addr_list.add(i), p, addr_len);
            p = p.add(addr_len);
        }
        for i in 0..alias_count {
            let src = *h.h_aliases.add(i);
            let len = c_strlen(src as *const u8) + 1;
            *aliases.add(i) = p as usize as Ptr32;
            ptr::copy_nonoverlapping(src as *const u8, p, len);
            p = p.add(len);
        }
        d.h_name = p as usize as Ptr32;
        ptr::copy_nonoverlapping(h.h_name as *const u8, p, name_len);
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn wow64_unix_getaddrinfo(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return WS_EAI_FAIL as NtStatus;
    }
    let p32 = unsafe { &*(args as *const Wow64GetAddrInfoParams) };
    let size_ptr = ptr32_to_ptr::<c_uint>(p32.size);
    if size_ptr.is_null() {
        return WS_EAI_FAIL as NtStatus;
    }
    let mut hints = WsAddrInfo {
        ai_flags: 0,
        ai_family: 0,
        ai_socktype: 0,
        ai_protocol: 0,
        ai_addrlen: 0,
        ai_canonname: ptr::null_mut(),
        ai_addr: ptr::null_mut(),
        ai_next: ptr::null_mut(),
    };
    let hints_ptr = if p32.hints != 0 {
        let h32 = unsafe { &*ptr32_to_const_ptr::<WsAddrInfo32>(p32.hints) };
        hints.ai_flags = h32.ai_flags;
        hints.ai_family = h32.ai_family;
        hints.ai_socktype = h32.ai_socktype;
        hints.ai_protocol = h32.ai_protocol;
        &hints as *const WsAddrInfo
    } else {
        ptr::null()
    };
    let scratch_sz = (unsafe { *size_ptr } as usize).max(1);
    let scratch = unsafe { malloc(scratch_sz) };
    if scratch.is_null() {
        return WSAENOBUFS;
    }
    let mut params = GetAddrInfoParams {
        node: ptr32_to_const_ptr(p32.node),
        service: ptr32_to_const_ptr(p32.service),
        hints: hints_ptr,
        info: scratch as *mut WsAddrInfo,
        size: size_ptr,
    };
    let mut status = unsafe { unix_getaddrinfo(&mut params as *mut GetAddrInfoParams as *mut c_void) };
    if status == STATUS_SUCCESS {
        status = unsafe { put_addrinfo32(params.info, ptr32_to_ptr(p32.info), size_ptr) };
    }
    unsafe { free(scratch) };
    status
}

unsafe extern "C" fn wow64_unix_gethostbyaddr(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return WSAEFAULT;
    }
    let p32 = unsafe { &*(args as *const Wow64GetHostByAddrParams) };
    let size_ptr = ptr32_to_ptr::<c_uint>(p32.size);
    if size_ptr.is_null() {
        return WSAEFAULT;
    }
    let scratch_sz = (unsafe { *size_ptr } as usize).max(1);
    let scratch = unsafe { malloc(scratch_sz) };
    if scratch.is_null() {
        return WSAENOBUFS;
    }
    let mut params = GetHostByAddrParams {
        addr: ptr32_to_const_ptr(p32.addr),
        len: p32.len,
        family: p32.family,
        host: scratch as *mut WsHostent,
        size: size_ptr,
    };
    let mut status = unsafe { unix_gethostbyaddr(&mut params as *mut GetHostByAddrParams as *mut c_void) };
    if status == STATUS_SUCCESS {
        status = unsafe { put_hostent32(params.host, ptr32_to_ptr(p32.host), size_ptr) };
    }
    unsafe { free(scratch) };
    status
}

unsafe extern "C" fn wow64_unix_gethostbyname(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return WSAEFAULT;
    }
    let p32 = unsafe { &*(args as *const Wow64GetHostByNameParams) };
    let size_ptr = ptr32_to_ptr::<c_uint>(p32.size);
    if size_ptr.is_null() {
        return WSAEFAULT;
    }
    let scratch_sz = (unsafe { *size_ptr } as usize).max(1);
    let scratch = unsafe { malloc(scratch_sz) };
    if scratch.is_null() {
        return WSAENOBUFS;
    }
    let mut params = GetHostByNameParams {
        name: ptr32_to_const_ptr(p32.name),
        host: scratch as *mut WsHostent,
        size: size_ptr,
    };
    let mut status = unsafe { unix_gethostbyname(&mut params as *mut GetHostByNameParams as *mut c_void) };
    if status == STATUS_SUCCESS {
        status = unsafe { put_hostent32(params.host, ptr32_to_ptr(p32.host), size_ptr) };
    }
    unsafe { free(scratch) };
    status
}

unsafe extern "C" fn wow64_unix_gethostname(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return WSAEFAULT;
    }
    let p32 = unsafe { &*(args as *const Wow64GetHostNameParams) };
    let mut params = GetHostNameParams {
        name: ptr32_to_ptr(p32.name),
        size: p32.size,
    };
    unsafe { unix_gethostname(&mut params as *mut GetHostNameParams as *mut c_void) }
}

unsafe extern "C" fn wow64_unix_getnameinfo(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return WS_EAI_FAIL as NtStatus;
    }
    let p32 = unsafe { &*(args as *const Wow64GetNameInfoParams) };
    let mut params = GetNameInfoParams {
        addr: ptr32_to_const_ptr(p32.addr),
        addr_len: p32.addr_len,
        host: ptr32_to_ptr(p32.host),
        host_len: p32.host_len,
        serv: ptr32_to_ptr(p32.serv),
        serv_len: p32.serv_len,
        flags: p32.flags as c_int,
    };
    unsafe { unix_getnameinfo(&mut params as *mut GetNameInfoParams as *mut c_void) }
}

#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; 5] = [
    unix_getaddrinfo,
    unix_gethostbyaddr,
    unix_gethostbyname,
    unix_gethostname,
    unix_getnameinfo,
];

#[unsafe(no_mangle)]
pub static __wine_unix_call_wow64_funcs: [UnixlibEntry; 5] = [
    wow64_unix_getaddrinfo,
    wow64_unix_gethostbyaddr,
    wow64_unix_gethostbyname,
    wow64_unix_gethostname,
    wow64_unix_getnameinfo,
];
