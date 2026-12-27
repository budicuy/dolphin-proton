//! Pure `#![no_std]` parsers for Linux `/proc/net/{tcp,tcp6,udp,udp6,dev,snmp,snmp6,if_inet6}`
//! and `/proc/sys/net/*` files.

#![allow(dead_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcDevStats {
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_dropped: u64,
    pub rx_multicast: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_dropped: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcTcpEntry {
    pub is_v6: bool,
    pub local_addr: [u8; 16],
    pub local_port: u16, // network byte order
    pub remote_addr: [u8; 16],
    pub remote_port: u16, // network byte order
    pub mib_state: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcUdpEntry {
    pub is_v6: bool,
    pub local_addr: [u8; 16],
    pub local_port: u16, // network byte order
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcIpv6Scope {
    pub addr: [u8; 16],
    pub scope: u32, // network byte order htons(scope), matching Wine tcp.c
}

#[inline]
pub fn ascii_eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i].to_ascii_lowercase() != b[i].to_ascii_lowercase() {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\r' || b == b'\n'
}

fn trim_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if is_ws(b) {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if is_ws(b) {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn next_token<'a>(s: &mut &'a [u8]) -> Option<&'a [u8]> {
    while let Some(&b) = s.first() {
        if is_ws(b) {
            *s = &s[1..];
        } else {
            break;
        }
    }
    if s.is_empty() {
        return None;
    }
    let mut end = 0;
    while end < s.len() && !is_ws(s[end]) {
        end += 1;
    }
    let tok = &s[..end];
    *s = &s[end..];
    Some(tok)
}

pub fn parse_dec_u64(s: &[u8]) -> Option<u64> {
    let s = trim_ws(s);
    if s.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(val)
}

pub fn parse_ascii_i32(s: &[u8]) -> Option<i32> {
    let s = trim_ws(s);
    if s.is_empty() {
        return None;
    }
    let (neg, digits) = if s[0] == b'-' {
        (true, &s[1..])
    } else {
        (false, s)
    };
    let mut val = 0i64;
    let mut saw = false;
    for &b in digits {
        if !b.is_ascii_digit() {
            break;
        }
        saw = true;
        val = val.checked_mul(10)?.checked_add((b - b'0') as i64)?;
        if val > (i32::MAX as i64) + 1 {
            return None;
        }
    }
    if !saw {
        return None;
    }
    if neg {
        (-val).try_into().ok()
    } else {
        val.try_into().ok()
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_u32(s: &[u8]) -> Option<u32> {
    if s.is_empty() || s.len() > 8 {
        return None;
    }
    let mut v = 0u32;
    for &b in s {
        v = (v << 4) | (hex_val(b)? as u32);
    }
    Some(v)
}

fn parse_proc_ip_port(tok: &[u8], is_v6: bool) -> Option<([u8; 16], u16)> {
    let colon = tok.iter().position(|&b| b == b':')?;
    let ip_hex = &tok[..colon];
    let port_hex = &tok[colon + 1..];
    let port = parse_hex_u32(port_hex)? as u16;
    let mut addr = [0u8; 16];
    if is_v6 {
        if ip_hex.len() != 32 {
            return None;
        }
        for i in 0..4 {
            let word = parse_hex_u32(&ip_hex[i * 8..(i + 1) * 8])?;
            addr[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
    } else {
        if ip_hex.len() != 8 {
            return None;
        }
        let word = parse_hex_u32(ip_hex)?;
        addr[..4].copy_from_slice(&word.to_ne_bytes());
    }
    Some((addr, port.to_be()))
}

fn linux_tcp_state_to_mib(st: u32) -> u32 {
    match st {
        1 => 5,  // TCP_ESTABLISHED -> MIB_TCP_STATE_ESTAB
        2 => 3,  // TCP_SYN_SENT -> MIB_TCP_STATE_SYN_SENT
        3 => 4,  // TCP_SYN_RECV -> MIB_TCP_STATE_SYN_RCVD
        4 => 6,  // TCP_FIN_WAIT1 -> MIB_TCP_STATE_FIN_WAIT1
        5 => 7,  // TCP_FIN_WAIT2 -> MIB_TCP_STATE_FIN_WAIT2
        6 => 11, // TCP_TIME_WAIT -> MIB_TCP_STATE_TIME_WAIT
        7 => 1,  // TCP_CLOSE -> MIB_TCP_STATE_CLOSED
        8 => 8,  // TCP_CLOSE_WAIT -> MIB_TCP_STATE_CLOSE_WAIT
        9 => 10, // TCP_LAST_ACK -> MIB_TCP_STATE_LAST_ACK
        10 => 2, // TCP_LISTEN -> MIB_TCP_STATE_LISTEN
        11 => 9, // TCP_CLOSING -> MIB_TCP_STATE_CLOSING
        _ => 1,
    }
}

pub fn parse_proc_net_dev(data: &[u8], if_name: &[u8]) -> Option<ProcDevStats> {
    for line in data.split(|&b| b == b'\n') {
        let mut s = trim_ws(line);
        let colon = match s.iter().position(|&b| b == b':') {
            Some(c) => c,
            None => continue,
        };
        let name = trim_ws(&s[..colon]);
        if !ascii_eq_ignore_case(name, if_name) {
            continue;
        }
        s = &s[colon + 1..];
        let mut vals = [0u64; 12];
        for slot in &mut vals {
            *slot = parse_dec_u64(next_token(&mut s)?)?;
        }
        return Some(ProcDevStats {
            rx_bytes: vals[0],
            rx_packets: vals[1],
            rx_errors: vals[2],
            rx_dropped: vals[3],
            rx_multicast: vals[7],
            tx_bytes: vals[8],
            tx_packets: vals[9],
            tx_errors: vals[10],
            tx_dropped: vals[11],
        });
    }
    None
}

pub fn parse_proc_net_tcp_line(line: &[u8], is_v6: bool) -> Option<ProcTcpEntry> {
    let mut s = line;
    let _slot = next_token(&mut s)?;
    let local_tok = next_token(&mut s)?;
    let rem_tok = next_token(&mut s)?;
    let st_tok = next_token(&mut s)?;
    let (local_addr, local_port) = parse_proc_ip_port(local_tok, is_v6)?;
    let (remote_addr, remote_port) = parse_proc_ip_port(rem_tok, is_v6)?;
    let st = parse_hex_u32(st_tok)?;
    Some(ProcTcpEntry {
        is_v6,
        local_addr,
        local_port,
        remote_addr,
        remote_port,
        mib_state: linux_tcp_state_to_mib(st),
    })
}

pub fn parse_proc_net_udp_line(line: &[u8], is_v6: bool) -> Option<ProcUdpEntry> {
    let mut s = line;
    let _slot = next_token(&mut s)?;
    let local_tok = next_token(&mut s)?;
    let (local_addr, local_port) = parse_proc_ip_port(local_tok, is_v6)?;
    Some(ProcUdpEntry {
        is_v6,
        local_addr,
        local_port,
    })
}

pub fn parse_if_inet6_line(line: &[u8]) -> Option<ProcIpv6Scope> {
    let mut s = line;
    let addr_hex = next_token(&mut s)?;
    if addr_hex.len() != 32 {
        return None;
    }
    let mut addr = [0u8; 16];
    for (i, byte) in addr.iter_mut().enumerate() {
        let hi = hex_val(addr_hex[i * 2])?;
        let lo = hex_val(addr_hex[i * 2 + 1])?;
        *byte = (hi << 4) | lo;
    }
    let _if_idx = next_token(&mut s)?;
    let _plen = next_token(&mut s)?;
    let scope_tok = next_token(&mut s)?;
    let scope = (parse_hex_u32(scope_tok)? as u16).to_be() as u32;
    Some(ProcIpv6Scope { addr, scope })
}

/// Extract numeric columns from the data line following the header line matching `prefix`
/// (e.g. `b"Ip:"`, `b"Icmp:"`, `b"Tcp:"`, `b"Udp:"`) in `/proc/net/snmp`.
pub fn parse_snmp_section(data: &[u8], prefix: &[u8], out: &mut [u32]) -> usize {
    let mut saw_header = false;
    for line in data.split(|&b| b == b'\n') {
        let trimmed = trim_ws(line);
        if trimmed.len() >= prefix.len()
            && ascii_eq_ignore_case(&trimmed[..prefix.len()], prefix)
        {
            if !saw_header {
                saw_header = true;
                continue;
            }
            let mut rest = &trimmed[prefix.len()..];
            let mut count = 0usize;
            while count < out.len() {
                let Some(tok) = next_token(&mut rest) else {
                    break;
                };
                out[count] = parse_dec_u64(tok).unwrap_or(0) as u32;
                count += 1;
            }
            return count;
        }
    }
    0
}

/// Iterate key/value pairs from `/proc/net/snmp6`.
pub fn for_each_snmp6_kv(data: &[u8], mut f: impl FnMut(&[u8], u64)) {
    for line in data.split(|&b| b == b'\n') {
        let mut s = trim_ws(line);
        let Some(k) = next_token(&mut s) else {
            continue;
        };
        let Some(v_tok) = next_token(&mut s) else {
            continue;
        };
        if let Some(v) = parse_dec_u64(v_tok) {
            f(k, v);
        }
    }
}

#[cfg(not(test))]
pub mod sys {
    use core::ffi::c_void;
    use crate::abi::{EINTR, O_RDONLY};

    unsafe extern "C" {
        fn open(path: *const u8, flags: i32, ...) -> i32;
        fn read(fd: i32, buf: *mut u8, count: usize) -> isize;
        fn close(fd: i32) -> i32;
        fn malloc(size: usize) -> *mut u8;
        fn realloc(ptr: *mut u8, size: usize) -> *mut u8;
        fn free(ptr: *mut c_void);
        fn __errno_location() -> *mut i32;
    }

    pub fn read_file_buf(path_c: *const u8, buf: &mut [u8]) -> Option<usize> {
        let fd = unsafe { open(path_c, O_RDONLY) };
        if fd < 0 {
            return None;
        }
        let mut total = 0usize;
        while total < buf.len() {
            let n = unsafe { read(fd, buf.as_mut_ptr().add(total), buf.len() - total) };
            if n < 0 {
                if unsafe { *__errno_location() } == EINTR {
                    continue;
                }
                unsafe { close(fd) };
                return None;
            }
            if n == 0 {
                break;
            }
            total += n as usize;
        }
        unsafe { close(fd) };
        Some(total)
    }

    pub struct OwnedBuf {
        ptr: *mut u8,
        len: usize,
    }

    impl OwnedBuf {
        pub fn as_slice(&self) -> &[u8] {
            if self.ptr.is_null() || self.len == 0 {
                &[]
            } else {
                unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
            }
        }
    }

    impl Drop for OwnedBuf {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe { free(self.ptr.cast::<c_void>()) };
            }
        }
    }

    pub fn read_file_alloc(path_c: *const u8) -> Option<OwnedBuf> {
        let fd = unsafe { open(path_c, O_RDONLY) };
        if fd < 0 {
            return None;
        }
        let mut cap = 8192usize;
        let mut ptr = unsafe { malloc(cap) };
        if ptr.is_null() {
            unsafe { close(fd) };
            return None;
        }
        let mut len = 0usize;
        loop {
            if len == cap {
                let Some(next_cap) = cap.checked_mul(2).filter(|&c| c <= 4 * 1024 * 1024) else {
                    break;
                };
                let new_ptr = unsafe { realloc(ptr, next_cap) };
                if new_ptr.is_null() {
                    unsafe {
                        free(ptr.cast::<c_void>());
                        close(fd);
                    }
                    return None;
                }
                ptr = new_ptr;
                cap = next_cap;
            }
            let n = unsafe { read(fd, ptr.add(len), cap - len) };
            if n < 0 {
                if unsafe { *__errno_location() } == EINTR {
                    continue;
                }
                unsafe {
                    free(ptr.cast::<c_void>());
                    close(fd);
                }
                return None;
            }
            if n == 0 {
                break;
            }
            len += n as usize;
        }
        unsafe { close(fd) };
        Some(OwnedBuf { ptr, len })
    }

    pub fn read_sysctl_int(path_c: *const u8) -> Option<i32> {
        let mut buf = [0u8; 64];
        let n = read_file_buf(path_c, &mut buf)?;
        super::parse_ascii_i32(&buf[..n])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_dev_entry() {
        let sample = b"\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 12345 100 1 2 0 0 0 3 67890 200 4 5 0 0 0 0
enp3s0: 10 2 0 0 0 0 0 7 20 3 0 0 0 0 0 0
";
        let lo = parse_proc_net_dev(sample, b"lo").expect("lo stats");
        assert_eq!(lo.rx_bytes, 12345);
        assert_eq!(lo.rx_packets, 100);
        assert_eq!(lo.rx_errors, 1);
        assert_eq!(lo.rx_dropped, 2);
        assert_eq!(lo.rx_multicast, 3);
        assert_eq!(lo.tx_bytes, 67890);
        assert_eq!(lo.tx_packets, 200);
        assert_eq!(lo.tx_errors, 4);
        assert_eq!(lo.tx_dropped, 5);
        assert!(parse_proc_net_dev(sample, b"missing").is_none());
    }

    #[test]
    fn parses_proc_net_tcp_and_tcp6_lines() {
        let v4 = b"   1: 0100007F:0050 04030201:3039 01 00000000:00000000 00:00000000 00000000 1000 0 123";
        let e4 = parse_proc_net_tcp_line(v4, false).expect("tcp4");
        assert!(!e4.is_v6);
        assert_eq!(&e4.local_addr[..4], &[127, 0, 0, 1]);
        assert_eq!(e4.local_port, 80u16.to_be());
        assert_eq!(&e4.remote_addr[..4], &[1, 2, 3, 4]);
        assert_eq!(e4.remote_port, 0x3039u16.to_be());
        assert_eq!(e4.mib_state, 5);

        let v6 = b"   0: 00000000000000000000000001000000:14EB 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 0";
        let e6 = parse_proc_net_tcp_line(v6, true).expect("tcp6");
        assert!(e6.is_v6);
        let mut expected_lo6 = [0u8; 16];
        expected_lo6[15] = 1;
        assert_eq!(e6.local_addr, expected_lo6);
        assert_eq!(e6.local_port, 0x14EBu16.to_be());
        assert_eq!(e6.mib_state, 2);
    }

    #[test]
    fn parses_proc_net_udp_and_udp6_lines() {
        let v4 = b" 3515: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000 974 0 7656";
        let u4 = parse_proc_net_udp_line(v4, false).expect("udp4");
        assert!(!u4.is_v6);
        assert_eq!(&u4.local_addr[..4], &[127, 0, 0, 1]);
        assert_eq!(u4.local_port, 53u16.to_be());

        let v6 = b" 8070: 00000000000000000000000001000000:06B4 00000000000000000000000000000000:0000 07 0:0 0:0 0 0 0 0";
        let u6 = parse_proc_net_udp_line(v6, true).expect("udp6");
        assert!(u6.is_v6);
        assert_eq!(u6.local_addr[15], 1);
        assert_eq!(u6.local_port, 0x06B4u16.to_be());
    }

    #[test]
    fn parses_if_inet6_scope_table_line() {
        let line = b"00000000000000000000000000000001 01 80 10 80       lo";
        let sc = parse_if_inet6_line(line).expect("if_inet6");
        assert_eq!(sc.addr[15], 1);
        assert_eq!(sc.scope, 0x1000);
    }

    #[test]
    fn parses_snmp_and_snmp6() {
        let snmp = b"Ip: Forwarding DefaultTTL\nIp: 2 64\n";
        let mut cols = [0u32; 4];
        assert_eq!(parse_snmp_section(snmp, b"Ip:", &mut cols), 2);
        assert_eq!(&cols[..2], &[2, 64]);

        let snmp6 = b"Ip6InReceives\t532\nUdp6OutDatagrams   19\n";
        let mut got = Vec::new();
        for_each_snmp6_kv(snmp6, |k, v| got.push((k.to_vec(), v)));
        assert_eq!(got, vec![(b"Ip6InReceives".to_vec(), 532), (b"Udp6OutDatagrams".to_vec(), 19)]);
    }
}
