//! Linux `NETLINK_ROUTE` message parsing and socket dump helpers.

#![allow(dead_code)]

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_NEWNEIGH: u16 = 28;
pub const RTM_GETNEIGH: u16 = 30;

pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLMSG_HDRLEN: usize = 16;
pub const NLM_F_REQUEST: u16 = 1;
pub const NLM_F_DUMP: u16 = 0x0300;
pub const NLM_F_MULTI: u16 = 2;

pub const IFLA_ADDRESS: u16 = 1;
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;
pub const IFLA_STATS: u16 = 7;
pub const IFLA_OPERSTATE: u16 = 16;
pub const IFLA_STATS64: u16 = 23;
pub const IFLA_CARRIER: u16 = 33;

pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const IFA_LABEL: u16 = 3;
pub const IFA_FLAGS: u16 = 8;

pub const RTA_DST: u16 = 1;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
pub const RTA_TABLE: u16 = 15;

pub const NDA_DST: u16 = 1;
pub const NDA_LLADDR: u16 = 2;

pub const NUD_INCOMPLETE: u16 = 1;
pub const NUD_REACHABLE: u16 = 2;
pub const NUD_STALE: u16 = 4;
pub const NUD_DELAY: u16 = 8;
pub const NUD_PROBE: u16 = 16;
pub const NUD_FAILED: u16 = 32;
pub const NUD_NOARP: u16 = 64;
pub const NUD_PERMANENT: u16 = 128;

pub const NTF_ROUTER: u8 = 0x80;

pub const RTN_UNICAST: u8 = 1;
pub const RTN_LOCAL: u8 = 2;
pub const RTN_BROADCAST: u8 = 3;
pub const RT_TABLE_MAIN: u32 = 254;
pub const RT_TABLE_LOCAL: u32 = 255;

pub const RTMGRP_IPV4_IFADDR: u32 = 0x10;
pub const RTMGRP_IPV6_IFADDR: u32 = 0x100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedLink {
    pub if_index: u32,
    pub ifi_type: u16,
    pub ifi_flags: u32,
    pub name: [u8; 16],
    pub name_len: usize,
    pub phys_addr: [u8; 32],
    pub phys_addr_len: usize,
    pub mtu: u32,
    pub operstate: Option<u8>,
    pub carrier: Option<u8>,
    pub has_stats: bool,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub multicast: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedAddr {
    pub family: u8,
    pub prefix_len: u8,
    pub flags: u32,
    pub scope: u8,
    pub if_index: u32,
    pub addr: [u8; 16],
    pub has_addr: bool,
    pub label: [u8; 16],
    pub label_len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedRoute {
    pub family: u8,
    pub dst_len: u8,
    pub table: u32,
    pub protocol: u8,
    pub route_type: u8,
    pub oif: u32,
    pub dst: [u8; 16],
    pub gateway: [u8; 16],
    pub has_gateway: bool,
    pub priority: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedNeigh {
    pub family: u8,
    pub if_index: u32,
    pub state: u16,
    pub flags: u8,
    pub dst: [u8; 16],
    pub has_dst: bool,
    pub lladdr: [u8; 32],
    pub lladdr_len: usize,
}

#[inline]
fn read_u16_ne(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_ne_bytes([b[0], b[1]]))
}

#[inline]
fn read_u32_ne(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
fn read_u64_ne(buf: &[u8], off: usize) -> Option<u64> {
    let b = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_ne_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

#[inline]
fn align4(n: usize) -> Option<usize> {
    n.checked_add(3).map(|v| v & !3)
}

fn for_each_rta(mut buf: &[u8], mut f: impl FnMut(u16, &[u8])) {
    while buf.len() >= 4 {
        let rta_len = match read_u16_ne(buf, 0) {
            Some(l) if l >= 4 => l as usize,
            _ => break,
        };
        let rta_type = match read_u16_ne(buf, 2) {
            Some(t) => t & 0x3FFF, // mask NLA_F_NESTED / NLA_F_NET_BYTEORDER
            None => break,
        };
        if rta_len > buf.len() {
            break;
        }
        f(rta_type, &buf[4..rta_len]);
        let step = match align4(rta_len) {
            Some(s) if s <= buf.len() => s,
            _ => break,
        };
        buf = &buf[step..];
    }
}

fn copy_cstr_name(dst: &mut [u8; 16], src: &[u8]) -> usize {
    let mut n = 0usize;
    while n < src.len() && n < dst.len() - 1 && src[n] != 0 {
        dst[n] = src[n];
        n += 1;
    }
    dst[n] = 0;
    n
}

fn copy_ip(dst: &mut [u8; 16], src: &[u8]) -> bool {
    if src.len() == 4 {
        dst[..4].copy_from_slice(src);
        dst[4..].fill(0);
        true
    } else if src.len() == 16 {
        dst.copy_from_slice(src);
        true
    } else {
        false
    }
}

pub fn parse_newlink_msg(payload: &[u8]) -> Option<ParsedLink> {
    if payload.len() < 16 {
        return None;
    }
    let ifi_type = read_u16_ne(payload, 2)?;
    let if_index_i = read_u32_ne(payload, 4)? as i32;
    if if_index_i <= 0 {
        return None;
    }
    let ifi_flags = read_u32_ne(payload, 8)?;
    let mut out = ParsedLink {
        if_index: if_index_i as u32,
        ifi_type,
        ifi_flags,
        name: [0; 16],
        name_len: 0,
        phys_addr: [0; 32],
        phys_addr_len: 0,
        mtu: 0,
        operstate: None,
        carrier: None,
        has_stats: false,
        rx_packets: 0,
        tx_packets: 0,
        rx_bytes: 0,
        tx_bytes: 0,
        rx_errors: 0,
        tx_errors: 0,
        rx_dropped: 0,
        tx_dropped: 0,
        multicast: 0,
    };
    let mut has_stats64 = false;

    for_each_rta(&payload[16..], |ty, data| match ty {
        IFLA_IFNAME => {
            out.name_len = copy_cstr_name(&mut out.name, data);
        }
        IFLA_MTU => {
            if let Some(m) = read_u32_ne(data, 0) {
                out.mtu = m;
            }
        }
        IFLA_OPERSTATE => {
            if let Some(&s) = data.first() {
                out.operstate = Some(s);
            }
        }
        IFLA_CARRIER => {
            if let Some(&c) = data.first() {
                out.carrier = Some(c);
            }
        }
        IFLA_ADDRESS => {
            let len = data.len().min(out.phys_addr.len());
            out.phys_addr[..len].copy_from_slice(&data[..len]);
            out.phys_addr_len = len;
        }
        IFLA_STATS64 => {
            if data.len() >= 72 {
                out.rx_packets = read_u64_ne(data, 0).unwrap_or(0);
                out.tx_packets = read_u64_ne(data, 8).unwrap_or(0);
                out.rx_bytes = read_u64_ne(data, 16).unwrap_or(0);
                out.tx_bytes = read_u64_ne(data, 24).unwrap_or(0);
                out.rx_errors = read_u64_ne(data, 32).unwrap_or(0);
                out.tx_errors = read_u64_ne(data, 40).unwrap_or(0);
                out.rx_dropped = read_u64_ne(data, 48).unwrap_or(0);
                out.tx_dropped = read_u64_ne(data, 56).unwrap_or(0);
                out.multicast = read_u64_ne(data, 64).unwrap_or(0);
                out.has_stats = true;
                has_stats64 = true;
            }
        }
        IFLA_STATS => {
            if !has_stats64 && data.len() >= 36 {
                out.rx_packets = read_u32_ne(data, 0).unwrap_or(0) as u64;
                out.tx_packets = read_u32_ne(data, 4).unwrap_or(0) as u64;
                out.rx_bytes = read_u32_ne(data, 8).unwrap_or(0) as u64;
                out.tx_bytes = read_u32_ne(data, 12).unwrap_or(0) as u64;
                out.rx_errors = read_u32_ne(data, 16).unwrap_or(0) as u64;
                out.tx_errors = read_u32_ne(data, 20).unwrap_or(0) as u64;
                out.rx_dropped = read_u32_ne(data, 24).unwrap_or(0) as u64;
                out.tx_dropped = read_u32_ne(data, 28).unwrap_or(0) as u64;
                out.multicast = read_u32_ne(data, 32).unwrap_or(0) as u64;
                out.has_stats = true;
            }
        }
        _ => {}
    });

    if out.name_len == 0 {
        return None;
    }
    Some(out)
}

pub fn parse_newaddr_msg(payload: &[u8]) -> Option<ParsedAddr> {
    if payload.len() < 8 {
        return None;
    }
    let family = payload[0];
    let prefix_len = payload[1];
    let flags = payload[2] as u32;
    let scope = payload[3];
    let if_index = read_u32_ne(payload, 4)?;
    let mut out = ParsedAddr {
        family,
        prefix_len,
        flags,
        scope,
        if_index,
        addr: [0; 16],
        has_addr: false,
        label: [0; 16],
        label_len: 0,
    };
    let mut saw_local = false;

    for_each_rta(&payload[8..], |ty, data| match ty {
        IFA_LOCAL => {
            if copy_ip(&mut out.addr, data) {
                out.has_addr = true;
                saw_local = true;
            }
        }
        IFA_ADDRESS => {
            if !saw_local && copy_ip(&mut out.addr, data) {
                out.has_addr = true;
            }
        }
        IFA_LABEL => {
            out.label_len = copy_cstr_name(&mut out.label, data);
        }
        IFA_FLAGS => {
            if let Some(f) = read_u32_ne(data, 0) {
                out.flags = f;
            }
        }
        _ => {}
    });

    if !out.has_addr {
        return None;
    }
    Some(out)
}

pub fn parse_newroute_msg(payload: &[u8]) -> Option<ParsedRoute> {
    if payload.len() < 12 {
        return None;
    }
    let mut out = ParsedRoute {
        family: payload[0],
        dst_len: payload[1],
        table: payload[4] as u32,
        protocol: payload[5],
        route_type: payload[7],
        oif: 0,
        dst: [0; 16],
        gateway: [0; 16],
        has_gateway: false,
        priority: 0,
    };

    for_each_rta(&payload[12..], |ty, data| match ty {
        RTA_TABLE => {
            if let Some(t) = read_u32_ne(data, 0) {
                out.table = t;
            }
        }
        RTA_DST => {
            let _ = copy_ip(&mut out.dst, data);
        }
        RTA_GATEWAY => {
            if copy_ip(&mut out.gateway, data) {
                out.has_gateway = true;
            }
        }
        RTA_OIF => {
            if let Some(o) = read_u32_ne(data, 0) {
                out.oif = o;
            }
        }
        RTA_PRIORITY => {
            if let Some(p) = read_u32_ne(data, 0) {
                out.priority = p;
            }
        }
        _ => {}
    });

    Some(out)
}

pub fn parse_newneigh_msg(payload: &[u8]) -> Option<ParsedNeigh> {
    if payload.len() < 12 {
        return None;
    }
    let family = payload[0];
    let if_index_i = read_u32_ne(payload, 4)? as i32;
    if if_index_i <= 0 {
        return None;
    }
    let state = read_u16_ne(payload, 8)?;
    let flags = payload[10];
    let mut out = ParsedNeigh {
        family,
        if_index: if_index_i as u32,
        state,
        flags,
        dst: [0; 16],
        has_dst: false,
        lladdr: [0; 32],
        lladdr_len: 0,
    };

    for_each_rta(&payload[12..], |ty, data| match ty {
        NDA_DST => {
            if copy_ip(&mut out.dst, data) {
                out.has_dst = true;
            }
        }
        NDA_LLADDR => {
            let len = data.len().min(out.lladdr.len());
            out.lladdr[..len].copy_from_slice(&data[..len]);
            out.lladdr_len = len;
        }
        _ => {}
    });

    if !out.has_dst {
        return None;
    }
    Some(out)
}

pub fn for_each_nlmsg(mut buf: &[u8], mut f: impl FnMut(u16, &[u8]) -> bool) -> bool {
    while buf.len() >= NLMSG_HDRLEN {
        let len = match read_u32_ne(buf, 0) {
            Some(l) if l as usize >= NLMSG_HDRLEN && (l as usize) <= buf.len() => l as usize,
            _ => break,
        };
        let msg_type = match read_u16_ne(buf, 4) {
            Some(t) => t,
            None => break,
        };
        if msg_type == NLMSG_DONE {
            return true;
        }
        if msg_type == NLMSG_ERROR {
            return true;
        }
        if !f(msg_type, &buf[NLMSG_HDRLEN..len]) {
            return true;
        }
        let step = match align4(len) {
            Some(s) if s <= buf.len() => s,
            _ => break,
        };
        buf = &buf[step..];
    }
    false
}

#[cfg(not(test))]
pub mod sys {
    use super::*;
    use crate::abi::{
        AF_NETLINK, EINTR, LinuxSockAddrNl, NETLINK_ROUTE, SOCK_RAW,
    };
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicI32, Ordering};

    unsafe extern "C" {
        fn socket(domain: i32, sock_type: i32, protocol: i32) -> i32;
        fn bind(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
        fn send(fd: i32, buf: *const c_void, len: usize, flags: i32) -> isize;
        fn recv(fd: i32, buf: *mut c_void, len: usize, flags: i32) -> isize;
        fn close(fd: i32) -> i32;
        fn malloc(size: usize) -> *mut u8;
        fn free(ptr: *mut c_void);
        fn __errno_location() -> *mut i32;
    }

    static NOTIFY_FD: AtomicI32 = AtomicI32::new(-1);

    pub fn dump(msg_type: u16, family: u8, mut on_msg: impl FnMut(u16, &[u8])) -> bool {
        let fd = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
        if fd < 0 {
            return false;
        }
        let addr = LinuxSockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        if unsafe {
            bind(
                fd,
                (&raw const addr).cast::<c_void>(),
                core::mem::size_of::<LinuxSockAddrNl>() as u32,
            )
        } != 0
        {
            unsafe { close(fd) };
            return false;
        }

        let mut req = [0u8; 20];
        req[0..4].copy_from_slice(&20u32.to_ne_bytes()); // nlmsg_len
        req[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        req[8..12].copy_from_slice(&1u32.to_ne_bytes()); // seq
        req[16] = family;

        let sent = unsafe { send(fd, req.as_ptr().cast::<c_void>(), req.len(), 0) };
        if sent != req.len() as isize {
            unsafe { close(fd) };
            return false;
        }

        const BUF_LEN: usize = 32768;
        let buf = unsafe { malloc(BUF_LEN) };
        if buf.is_null() {
            unsafe { close(fd) };
            return false;
        }

        let mut ok = false;
        loop {
            let n = unsafe { recv(fd, buf.cast::<c_void>(), BUF_LEN, 0) };
            if n < 0 {
                if unsafe { *__errno_location() } == EINTR {
                    continue;
                }
                break;
            }
            if n == 0 {
                ok = true;
                break;
            }
            let slice = unsafe { core::slice::from_raw_parts(buf, n as usize) };
            let done = for_each_nlmsg(slice, |ty, payload| {
                on_msg(ty, payload);
                true
            });
            if done {
                ok = true;
                break;
            }
        }

        unsafe {
            free(buf.cast::<c_void>());
            close(fd);
        }
        ok
    }

    /// Block on `RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR` until an address change arrives.
    /// Returns `Some(family)` (`AF_INET` or `AF_INET6`) on event, or `None` on socket error.
    pub fn wait_addr_event() -> Option<u8> {
        let mut fd = NOTIFY_FD.load(Ordering::Acquire);
        if fd < 0 {
            let new_fd = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
            if new_fd < 0 {
                return None;
            }
            let addr = LinuxSockAddrNl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR,
            };
            if unsafe {
                bind(
                    new_fd,
                    (&raw const addr).cast::<c_void>(),
                    core::mem::size_of::<LinuxSockAddrNl>() as u32,
                )
            } != 0
            {
                unsafe { close(new_fd) };
                return None;
            }
            match NOTIFY_FD.compare_exchange(-1, new_fd, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => fd = new_fd,
                Err(existing) => {
                    unsafe { close(new_fd) };
                    fd = existing;
                }
            }
        }

        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe { recv(fd, buf.as_mut_ptr().cast::<c_void>(), buf.len(), 0) };
            if n <= 0 {
                if n < 0 && unsafe { *__errno_location() } == EINTR {
                    continue;
                }
                return None;
            }
            let mut hit: Option<u8> = None;
            for_each_nlmsg(&buf[..n as usize], |ty, payload| {
                if (ty == RTM_NEWADDR || ty == RTM_DELADDR) && !payload.is_empty() {
                    let fam = payload[0];
                    if fam == 2 || fam == 10 {
                        hit = Some(fam);
                        return false;
                    }
                }
                true
            });
            if hit.is_some() {
                return hit;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_rta(buf: &mut Vec<u8>, rta_type: u16, data: &[u8]) {
        let len = (4 + data.len()) as u16;
        buf.extend_from_slice(&len.to_ne_bytes());
        buf.extend_from_slice(&rta_type.to_ne_bytes());
        buf.extend_from_slice(data);
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
    }

    #[test]
    fn parses_rtm_newlink_with_stats64() {
        let mut p = Vec::new();
        p.push(0);
        p.push(0);
        p.extend_from_slice(&772u16.to_ne_bytes());
        p.extend_from_slice(&1i32.to_ne_bytes());
        p.extend_from_slice(&0x49u32.to_ne_bytes());
        p.extend_from_slice(&0u32.to_ne_bytes());
        push_rta(&mut p, IFLA_IFNAME, b"lo\0");
        push_rta(&mut p, IFLA_MTU, &65536u32.to_ne_bytes());
        push_rta(&mut p, IFLA_OPERSTATE, &[6u8]);
        push_rta(&mut p, IFLA_CARRIER, &[1u8]);
        push_rta(&mut p, IFLA_ADDRESS, &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        let mut stats = [0u8; 200];
        stats[0..8].copy_from_slice(&11u64.to_ne_bytes());
        stats[8..16].copy_from_slice(&22u64.to_ne_bytes());
        stats[16..24].copy_from_slice(&333u64.to_ne_bytes());
        stats[24..32].copy_from_slice(&444u64.to_ne_bytes());
        stats[32..40].copy_from_slice(&5u64.to_ne_bytes());
        stats[40..48].copy_from_slice(&6u64.to_ne_bytes());
        stats[48..56].copy_from_slice(&7u64.to_ne_bytes());
        stats[56..64].copy_from_slice(&8u64.to_ne_bytes());
        stats[64..72].copy_from_slice(&9u64.to_ne_bytes());
        push_rta(&mut p, IFLA_STATS64, &stats);

        let link = parse_newlink_msg(&p).expect("link parsed");
        assert_eq!(link.if_index, 1);
        assert_eq!(link.ifi_type, 772);
        assert_eq!(&link.name[..link.name_len], b"lo");
        assert_eq!(link.mtu, 65536);
        assert_eq!(link.operstate, Some(6));
        assert_eq!(link.carrier, Some(1));
        assert_eq!(
            &link.phys_addr[..link.phys_addr_len],
            &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]
        );
        assert!(link.has_stats);
        assert_eq!(link.rx_packets, 11);
        assert_eq!(link.tx_packets, 22);
        assert_eq!(link.rx_bytes, 333);
        assert_eq!(link.tx_bytes, 444);
        assert_eq!(link.multicast, 9);
    }

    #[test]
    fn parses_rtm_newaddr_prefers_ifa_local_for_ipv4() {
        let mut p = Vec::new();
        p.extend_from_slice(&[2, 8, 0, 254]);
        p.extend_from_slice(&1u32.to_ne_bytes());
        push_rta(&mut p, IFA_ADDRESS, &[10, 0, 0, 2]);
        push_rta(&mut p, IFA_LOCAL, &[127, 0, 0, 1]);
        push_rta(&mut p, IFA_LABEL, b"lo\0");
        push_rta(&mut p, IFA_FLAGS, &0x80u32.to_ne_bytes());

        let addr = parse_newaddr_msg(&p).expect("addr parsed");
        assert_eq!(addr.family, 2);
        assert_eq!(addr.prefix_len, 8);
        assert_eq!(addr.if_index, 1);
        assert!(addr.has_addr);
        assert_eq!(&addr.addr[..4], &[127, 0, 0, 1]);
        assert_eq!(&addr.label[..addr.label_len], b"lo");
        assert_eq!(addr.flags, 0x80);
    }

    #[test]
    fn parses_rtm_newroute_with_rta_table_and_gateway() {
        let mut p = Vec::new();
        p.extend_from_slice(&[2, 24, 0, 0, 0, 2, 0, RTN_UNICAST]);
        p.extend_from_slice(&0u32.to_ne_bytes());
        push_rta(&mut p, RTA_TABLE, &RT_TABLE_MAIN.to_ne_bytes());
        push_rta(&mut p, RTA_DST, &[192, 168, 1, 0]);
        push_rta(&mut p, RTA_GATEWAY, &[192, 168, 1, 1]);
        push_rta(&mut p, RTA_OIF, &2u32.to_ne_bytes());
        push_rta(&mut p, RTA_PRIORITY, &100u32.to_ne_bytes());

        let rt = parse_newroute_msg(&p).expect("route parsed");
        assert_eq!(rt.family, 2);
        assert_eq!(rt.dst_len, 24);
        assert_eq!(rt.table, RT_TABLE_MAIN);
        assert_eq!(rt.route_type, RTN_UNICAST);
        assert_eq!(rt.oif, 2);
        assert_eq!(&rt.dst[..4], &[192, 168, 1, 0]);
        assert!(rt.has_gateway);
        assert_eq!(&rt.gateway[..4], &[192, 168, 1, 1]);
        assert_eq!(rt.priority, 100);
    }

    #[test]
    fn parses_rtm_newneigh_with_router_flag() {
        let mut p = Vec::new();
        p.extend_from_slice(&[2, 0, 0, 0]);
        p.extend_from_slice(&2i32.to_ne_bytes());
        p.extend_from_slice(&NUD_REACHABLE.to_ne_bytes());
        p.push(NTF_ROUTER);
        p.push(0);
        push_rta(&mut p, NDA_DST, &[192, 168, 1, 1]);
        push_rta(&mut p, NDA_LLADDR, &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);

        let neigh = parse_newneigh_msg(&p).expect("neigh parsed");
        assert_eq!(neigh.family, 2);
        assert_eq!(neigh.if_index, 2);
        assert_eq!(neigh.state, NUD_REACHABLE);
        assert_eq!(neigh.flags, NTF_ROUTER);
        assert!(neigh.has_dst);
        assert_eq!(&neigh.dst[..4], &[192, 168, 1, 1]);
        assert_eq!(
            &neigh.lladdr[..neigh.lladdr_len],
            &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]
        );
    }
}
