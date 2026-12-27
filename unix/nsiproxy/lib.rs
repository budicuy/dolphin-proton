//! `#![no_std]` Rust replacement for Wine's `nsiproxy.so` Unixlib (`7/0` entry points).
//!
//! Uses Linux `NETLINK_ROUTE` directly for link/address/route/neighbor discovery and
//! change notifications, `/proc/net/*` for SNMP/dev/scope stats and standalone TCP/UDP
//! fallback, `ntdll_bridge` (`wine_server_call`, `NtQuerySystemInformation`,
//! `NtQueryPerformanceCounter`, `NtSetEvent`) when loaded inside Wine, and
//! `SOCK_RAW` / `SOCK_DGRAM` ICMPv4/v6 echo sockets.

#![no_std]

#[path = "../common/runtime.rs"]
mod runtime;
#[path = "../common/ntdll_bridge.rs"]
mod ntdll_bridge;
mod abi;
mod icmp;
mod netlink;
mod proc_net;

use abi::*;
use core::ffi::c_void;
use core::mem::{size_of, zeroed};
use core::ptr;
use netlink::{
    NTF_ROUTER, NUD_DELAY, NUD_FAILED, NUD_INCOMPLETE, NUD_PERMANENT, NUD_PROBE, NUD_REACHABLE,
    NUD_STALE, ParsedAddr, ParsedLink, ParsedNeigh, ParsedRoute, RT_TABLE_MAIN, RTN_UNICAST,
    RTM_GETADDR, RTM_GETLINK, RTM_GETNEIGH, RTM_GETROUTE, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWNEIGH,
    RTM_NEWROUTE,
};
use runtime::{SpinLock, UnixlibEntry, c_streq};

unsafe extern "C" {
    fn socket(domain: i32, sock_type: i32, protocol: i32) -> i32;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn getenv(name: *const u8) -> *const u8;
    fn malloc(size: usize) -> *mut u8;
    fn realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn free(ptr: *mut c_void);
}

struct RawVec<T: Copy> {
    ptr: *mut T,
    len: usize,
    cap: usize,
}

impl<T: Copy> RawVec<T> {
    const fn new() -> Self {
        Self {
            ptr: ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    fn as_slice(&self) -> &[T] {
        if self.ptr.is_null() || self.len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
        }
    }

    fn as_mut_slice(&mut self) -> &mut [T] {
        if self.ptr.is_null() || self.len == 0 {
            &mut []
        } else {
            unsafe { core::slice::from_raw_parts_mut(self.ptr, self.len) }
        }
    }

    fn push(&mut self, val: T) -> bool {
        if self.len == self.cap {
            let next = if self.cap == 0 { 16 } else { self.cap.saturating_mul(2) };
            let Some(bytes) = next.checked_mul(size_of::<T>()) else {
                return false;
            };
            let new_ptr = if self.ptr.is_null() {
                unsafe { malloc(bytes).cast::<T>() }
            } else {
                unsafe { realloc(self.ptr.cast::<u8>(), bytes).cast::<T>() }
            };
            if new_ptr.is_null() {
                return false;
            }
            self.ptr = new_ptr;
            self.cap = next;
        }
        unsafe { self.ptr.add(self.len).write(val) };
        self.len += 1;
        true
    }
}

impl<T: Copy> Drop for RawVec<T> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { free(self.ptr.cast::<c_void>()) };
        }
    }
}

#[derive(Clone, Copy)]
struct IfEntry {
    if_guid: Guid,
    if_luid: u64,
    if_name: [u8; IFNAMSIZ],
    if_name_len: usize,
    phys_addr: IfPhysicalAddress,
    if_index: u32,
    if_type: u32,
    flags: u32,
    mtu: u32,
    operstate: Option<u8>,
    carrier: Option<u8>,
    has_stats: bool,
    rx_packets: u64,
    tx_packets: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_errors: u64,
    tx_errors: u64,
    rx_dropped: u64,
    tx_dropped: u64,
    multicast: u64,
}

static IF_LOCK: SpinLock = SpinLock::new();
static mut IF_CACHE: RawVec<IfEntry> = RawVec::new();

fn fake_ethernet_adapter() -> bool {
    unsafe {
        let s = getenv(c"WINE_FAKE_ETH_PRESENCE".as_ptr().cast::<u8>());
        if !s.is_null() {
            let mut slice_len = 0usize;
            while *s.add(slice_len) != 0 && slice_len < 16 {
                slice_len += 1;
            }
            let bytes = core::slice::from_raw_parts(s, slice_len);
            return proc_net::parse_ascii_i32(bytes).unwrap_or(0) != 0;
        }
        let gid = getenv(c"SteamGameId".as_ptr().cast::<u8>());
        !gid.is_null() && c_streq(gid, c"1293830".as_ptr().cast::<u8>())
    }
}

fn classify_if_type(link: &ParsedLink) -> (u32, usize) {
    let (mut ty, mut addr_len) = match link.ifi_type {
        ARPHRD_LOOPBACK => (MIB_IF_TYPE_LOOPBACK, 0),
        ARPHRD_ETHER => (MIB_IF_TYPE_ETHERNET, 6),
        ARPHRD_FDDI => (MIB_IF_TYPE_FDDI, 6),
        ARPHRD_IEEE802 | ARPHRD_IEEE802_TR => (MIB_IF_TYPE_TOKENRING, 6),
        ARPHRD_SLIP => (MIB_IF_TYPE_SLIP, 0),
        ARPHRD_PPP => (MIB_IF_TYPE_PPP, 0),
        _ => (MIB_IF_TYPE_OTHER, 0),
    };
    if ty == MIB_IF_TYPE_OTHER && (link.ifi_flags & IFF_POINTOPOINT) != 0 {
        ty = MIB_IF_TYPE_PPP;
    }
    if ty == MIB_IF_TYPE_ETHERNET {
        let fd = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
        if fd >= 0 {
            let mut iwreq = [0u8; 40];
            iwreq[..link.name_len].copy_from_slice(&link.name[..link.name_len]);
            if unsafe { ioctl(fd, SIOCGIWNAME, iwreq.as_mut_ptr()) } != -1 {
                ty = IF_TYPE_IEEE80211;
            }
            unsafe { close(fd) };
        }
    }
    if addr_len > link.phys_addr_len {
        addr_len = link.phys_addr_len;
    }
    (ty, addr_len)
}

fn build_if_entry(link: &ParsedLink) -> IfEntry {
    let (if_type, addr_len) = classify_if_type(link);
    let mut phys = IfPhysicalAddress::zeroed();
    phys.length = addr_len as u16;
    phys.address[..addr_len].copy_from_slice(&link.phys_addr[..addr_len]);

    let mut guid = Guid::zeroed();
    guid.data1 = link.if_index;
    guid.data4[2..8].copy_from_slice(b"NetDev");

    IfEntry {
        if_guid: guid,
        if_luid: make_net_luid(if_type, link.if_index),
        if_name: link.name,
        if_name_len: link.name_len,
        phys_addr: phys,
        if_index: link.if_index,
        if_type,
        flags: link.ifi_flags,
        mtu: link.mtu,
        operstate: link.operstate,
        carrier: link.carrier,
        has_stats: link.has_stats,
        rx_packets: link.rx_packets,
        tx_packets: link.tx_packets,
        rx_bytes: link.rx_bytes,
        tx_bytes: link.tx_bytes,
        rx_errors: link.rx_errors,
        tx_errors: link.tx_errors,
        rx_dropped: link.rx_dropped,
        tx_dropped: link.tx_dropped,
        multicast: link.multicast,
    }
}

unsafe fn refresh_if_cache_locked() {
    let mut fresh = RawVec::<IfEntry>::new();
    let mut has_eth = false;

    let _ = netlink::sys::dump(RTM_GETLINK, 0, |ty, payload| {
        if ty != RTM_NEWLINK {
            return;
        }
        let Some(link) = netlink::parse_newlink_msg(payload) else {
            return;
        };
        let entry = build_if_entry(&link);
        if entry.if_type == MIB_IF_TYPE_ETHERNET {
            has_eth = true;
        }
        let _ = fresh.push(entry);
    });

    if !has_eth && fake_ethernet_adapter() {
        let mut name = [0u8; IFNAMSIZ];
        let src = b"eth0faked";
        name[..src.len()].copy_from_slice(src);
        let mut guid = Guid::zeroed();
        guid.data1 = 0xDEAD_BEEF;
        guid.data4[2..8].copy_from_slice(b"NetDev");
        let _ = fresh.push(IfEntry {
            if_guid: guid,
            if_luid: make_net_luid(MIB_IF_TYPE_ETHERNET, 0xDEAD_BEEF),
            if_name: name,
            if_name_len: src.len(),
            phys_addr: IfPhysicalAddress::zeroed(),
            if_index: 0xDEAD_BEEF,
            if_type: MIB_IF_TYPE_ETHERNET,
            flags: 0,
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
        });
    }

    // Preserve previous LUID cache entries that vanished? No — replace with live list,
    // except if netlink returned empty keep prior cache to avoid transient errors.
    if fresh.len > 0 {
        unsafe {
            *(&raw mut IF_CACHE) = fresh;
        }
    }
}

fn find_if_by_luid_locked(luid: u64) -> Option<IfEntry> {
    let cache = unsafe { (*(&raw const IF_CACHE)).as_slice() };
    cache.iter().copied().find(|e| e.if_luid == luid)
}

fn find_if_by_index_locked(idx: u32) -> Option<IfEntry> {
    let cache = unsafe { (*(&raw const IF_CACHE)).as_slice() };
    cache.iter().copied().find(|e| e.if_index == idx)
}

fn snapshot_interfaces() -> RawVec<IfEntry> {
    let mut out = RawVec::new();
    IF_LOCK.lock();
    unsafe { refresh_if_cache_locked() };
    for &e in unsafe { (*(&raw const IF_CACHE)).as_slice() } {
        let _ = out.push(e);
    }
    IF_LOCK.unlock();
    out
}

fn lookup_if_by_luid(luid: u64) -> Option<IfEntry> {
    IF_LOCK.lock();
    let mut found = find_if_by_luid_locked(luid);
    if found.is_none() {
        unsafe { refresh_if_cache_locked() };
        found = find_if_by_luid_locked(luid);
    }
    IF_LOCK.unlock();
    found
}

fn lookup_if_by_index(idx: u32) -> Option<IfEntry> {
    IF_LOCK.lock();
    let mut found = find_if_by_index_locked(idx);
    if found.is_none() {
        unsafe { refresh_if_cache_locked() };
        found = find_if_by_index_locked(idx);
    }
    IF_LOCK.unlock();
    found
}

fn read_carrier_sysfs(name: &[u8]) -> u32 {
    let prefix = b"/sys/class/net/";
    let suffix = b"/carrier\0";
    let mut path = [0u8; 64];
    if prefix.len() + name.len() + suffix.len() > path.len() {
        return MEDIA_CONNECT_STATE_UNKNOWN;
    }
    path[..prefix.len()].copy_from_slice(prefix);
    path[prefix.len()..prefix.len() + name.len()].copy_from_slice(name);
    path[prefix.len() + name.len()..prefix.len() + name.len() + suffix.len()]
        .copy_from_slice(suffix);
    let mut b = [0u8; 4];
    match proc_net::sys::read_file_buf(path.as_ptr(), &mut b) {
        Some(n) if n > 0 && b[0] == b'1' => MEDIA_CONNECT_STATE_CONNECTED,
        Some(_) => MEDIA_CONNECT_STATE_DISCONNECTED,
        None => MEDIA_CONNECT_STATE_UNKNOWN,
    }
}

fn build_ifinfo_dynamic(entry: &IfEntry) -> NsiNdisIfinfoDynamic {
    let mut d: NsiNdisIfinfoDynamic = unsafe { zeroed() };

    let mut flags = entry.flags;
    let mut mtu = entry.mtu;
    if flags == 0 || mtu == 0 {
        let fd = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
        if fd >= 0 {
            let mut ifr = [0u8; 40];
            ifr[..entry.if_name_len].copy_from_slice(&entry.if_name[..entry.if_name_len]);
            if flags == 0 && unsafe { ioctl(fd, SIOCGIFFLAGS, ifr.as_mut_ptr()) } == 0 {
                flags = u16::from_ne_bytes([ifr[16], ifr[17]]) as u32;
            }
            if mtu == 0 && unsafe { ioctl(fd, SIOCGIFMTU, ifr.as_mut_ptr()) } == 0 {
                mtu = u32::from_ne_bytes([ifr[16], ifr[17], ifr[18], ifr[19]]);
            }
            unsafe { close(fd) };
        }
    }

    d.oper_status = match entry.operstate {
        Some(IF_OPER_UP) => IF_OPER_STATUS_UP,
        Some(IF_OPER_DORMANT) => IF_OPER_STATUS_DORMANT,
        Some(IF_OPER_DOWN) => IF_OPER_STATUS_DOWN,
        _ => {
            if (flags & IFF_UP) != 0 {
                IF_OPER_STATUS_UP
            } else if (flags & IFF_DORMANT) != 0 {
                IF_OPER_STATUS_DORMANT
            } else if (flags & IFF_RUNNING) == 0 && entry.if_index == 0xDEAD_BEEF {
                IF_OPER_STATUS_UNKNOWN
            } else {
                IF_OPER_STATUS_DOWN
            }
        }
    };

    d.media_conn_state = match entry.carrier {
        Some(1) => MEDIA_CONNECT_STATE_CONNECTED,
        Some(_) => MEDIA_CONNECT_STATE_DISCONNECTED,
        None => read_carrier_sysfs(&entry.if_name[..entry.if_name_len]),
    };
    d.mtu = mtu;

    if entry.has_stats {
        d.in_octets = entry.rx_bytes;
        d.in_ucast_pkts = entry.rx_packets;
        d.in_errors = entry.rx_errors;
        d.in_discards = entry.rx_dropped;
        d.in_mcast_pkts = entry.multicast;
        d.out_octets = entry.tx_bytes;
        d.out_ucast_pkts = entry.tx_packets;
        d.out_errors = entry.tx_errors;
        d.out_discards = entry.tx_dropped;
        d.rcv_speed = 1_000_000;
        d.xmit_speed = 1_000_000;
    } else if let Some(buf) = proc_net::sys::read_file_alloc(c"/proc/net/dev".as_ptr().cast::<u8>())
        && let Some(st) =
            proc_net::parse_proc_net_dev(buf.as_slice(), &entry.if_name[..entry.if_name_len])
    {
        d.in_octets = st.rx_bytes;
        d.in_ucast_pkts = st.rx_packets;
        d.in_errors = st.rx_errors;
        d.in_discards = st.rx_dropped;
        d.in_mcast_pkts = st.rx_multicast;
        d.out_octets = st.tx_bytes;
        d.out_ucast_pkts = st.tx_packets;
        d.out_errors = st.tx_errors;
        d.out_discards = st.tx_dropped;
        d.rcv_speed = 1_000_000;
        d.xmit_speed = 1_000_000;
    }
    d
}

fn fill_ifinfo_entry(
    entry: &IfEntry,
    key_ptr: *mut u8,
    rw_ptr: *mut u8,
    dyn_ptr: *mut u8,
    stat_ptr: *mut u8,
) {
    unsafe {
        if !key_ptr.is_null() {
            ptr::write_unaligned(key_ptr.cast::<u64>(), entry.if_luid);
        }
        if !rw_ptr.is_null() {
            let mut rw: NsiNdisIfinfoRw = zeroed();
            rw.admin_status = MIB_IF_ADMIN_STATUS_UP;
            rw.alias.set_ascii_or_utf8(&entry.if_name[..entry.if_name_len]);
            rw.phys_addr = entry.phys_addr;
            ptr::write_unaligned(rw_ptr.cast::<NsiNdisIfinfoRw>(), rw);
        }
        if !dyn_ptr.is_null() {
            ptr::write_unaligned(
                dyn_ptr.cast::<NsiNdisIfinfoDynamic>(),
                build_ifinfo_dynamic(entry),
            );
        }
        if !stat_ptr.is_null() {
            let mut st: NsiNdisIfinfoStatic = zeroed();
            st.if_index = entry.if_index;
            st.descr.set_ascii_or_utf8(&entry.if_name[..entry.if_name_len]);
            st.if_type = entry.if_type;
            st.access_type = if entry.if_type == MIB_IF_TYPE_LOOPBACK {
                NET_IF_ACCESS_LOOPBACK
            } else {
                NET_IF_ACCESS_BROADCAST
            };
            st.conn_type = NET_IF_CONNECTION_DEDICATED;
            st.if_guid = entry.if_guid;
            st.conn_present = (entry.if_type != MIB_IF_TYPE_LOOPBACK) as u16;
            st.perm_phys_addr = entry.phys_addr;
            st.flags = (entry.if_type != MIB_IF_TYPE_LOOPBACK) as u32;
            ptr::write_unaligned(stat_ptr.cast::<NsiNdisIfinfoStatic>(), st);
        }
    }
}

fn finish_enum(
    want_data: bool,
    num: usize,
    count: &mut usize,
) -> NtStatus {
    if !want_data || num <= *count {
        *count = num;
        STATUS_SUCCESS
    } else {
        STATUS_BUFFER_OVERFLOW
    }
}

fn get_boot_time() -> u64 {
    let Some(f) = ntdll_bridge::resolve_ntdll_symbol::<ntdll_bridge::NtQuerySystemInformationFn>(
        c"NtQuerySystemInformation",
    ) else {
        return 0;
    };
    let mut ti: SystemTimeOfDayInformation = unsafe { zeroed() };
    let st = unsafe {
        f(
            SYSTEM_TIMEOFDAY_INFORMATION_CLASS,
            (&raw mut ti).cast::<c_void>(),
            size_of::<SystemTimeOfDayInformation>() as u32,
            ptr::null_mut(),
        )
    };
    if st == STATUS_SUCCESS {
        ti.boot_time
    } else {
        0
    }
}

fn load_ipv6_scopes() -> RawVec<proc_net::ProcIpv6Scope> {
    let mut out = RawVec::new();
    if let Some(buf) = proc_net::sys::read_file_alloc(c"/proc/net/if_inet6".as_ptr().cast::<u8>()) {
        for line in buf.as_slice().split(|&b| b == b'\n') {
            if let Some(sc) = proc_net::parse_if_inet6_line(line) {
                let _ = out.push(sc);
            }
        }
    }
    out
}

fn find_ipv6_scope(addr: &[u8; 16], table: &[proc_net::ProcIpv6Scope]) -> u32 {
    if *addr == [0; 16] {
        return 0;
    }
    if addr[0] == 0xFF {
        return ((addr[1] & 0x0F) as u16).to_be() as u32;
    }
    for entry in table {
        if entry.addr == *addr {
            return entry.scope;
        }
    }
    u32::MAX
}

fn dump_addrs(family: u8) -> RawVec<ParsedAddr> {
    let mut out = RawVec::new();
    let _ = netlink::sys::dump(RTM_GETADDR, family, |ty, payload| {
        if ty != RTM_NEWADDR {
            return;
        }
        if let Some(a) = netlink::parse_newaddr_msg(payload)
            && a.family == family
        {
            let _ = out.push(a);
        }
    });
    out
}

fn dump_routes(family: u8) -> RawVec<ParsedRoute> {
    let mut out = RawVec::new();
    let _ = netlink::sys::dump(RTM_GETROUTE, family, |ty, payload| {
        if ty != RTM_NEWROUTE {
            return;
        }
        if let Some(r) = netlink::parse_newroute_msg(payload)
            && r.family == family
        {
            let _ = out.push(r);
        }
    });
    out
}

fn dump_neighs(family: u8) -> RawVec<ParsedNeigh> {
    let mut out = RawVec::new();
    let _ = netlink::sys::dump(RTM_GETNEIGH, family, |ty, payload| {
        if ty != RTM_NEWNEIGH {
            return;
        }
        if let Some(n) = netlink::parse_newneigh_msg(payload)
            && n.family == family
        {
            let _ = out.push(n);
        }
    });
    out
}

fn format_proc_sys_path(prefix: &[u8], name: &[u8], suffix: &[u8], out: &mut [u8; 128]) -> Option<*const u8> {
    let total = prefix.len() + name.len() + suffix.len();
    if total > out.len() {
        return None;
    }
    out[..prefix.len()].copy_from_slice(prefix);
    out[prefix.len()..prefix.len() + name.len()].copy_from_slice(name);
    out[prefix.len() + name.len()..total].copy_from_slice(suffix);
    Some(out.as_ptr())
}

// ---------- NDIS handlers ----------

fn opt_offset(ptr: *mut u8, size: u32, idx: usize) -> *mut u8 {
    if size == 0 || ptr.is_null() {
        ptr::null_mut()
    } else {
        unsafe { ptr.add(idx * size as usize) }
    }
}

fn ndis_ifinfo_enum(
    key: *mut u8,
    ks: u32,
    rw: *mut u8,
    rs: u32,
    dyn_p: *mut u8,
    ds: u32,
    stat: *mut u8,
    ss: u32,
    count: &mut usize,
) -> NtStatus {
    let ifs = snapshot_interfaces();
    let want_data = ks != 0 || rs != 0 || ds != 0 || ss != 0;
    let mut num = 0usize;
    for e in ifs.as_slice() {
        if num < *count {
            fill_ifinfo_entry(
                e,
                opt_offset(key, ks, num),
                opt_offset(rw, rs, num),
                opt_offset(dyn_p, ds, num),
                opt_offset(stat, ss, num),
            );
        }
        num += 1;
    }
    finish_enum(want_data, num, count)
}

fn ndis_ifinfo_get_all(
    key: *const u8,
    _ks: u32,
    rw: *mut u8,
    _rs: u32,
    dyn_p: *mut u8,
    _ds: u32,
    stat: *mut u8,
    _ss: u32,
) -> NtStatus {
    if key.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let luid = unsafe { ptr::read_unaligned(key.cast::<u64>()) };
    let Some(entry) = lookup_if_by_luid(luid) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    fill_ifinfo_entry(&entry, ptr::null_mut(), rw, dyn_p, stat);
    STATUS_SUCCESS
}

fn ndis_ifinfo_get_param(
    key: *const u8,
    _ks: u32,
    param_type: u32,
    data: *mut u8,
    data_size: u32,
    data_offset: u32,
) -> NtStatus {
    if key.is_null() || data.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let luid = unsafe { ptr::read_unaligned(key.cast::<u64>()) };
    let Some(entry) = lookup_if_by_luid(luid) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    match (param_type, data_offset, data_size) {
        (NSI_PARAM_TYPE_RW, 20, 516) => {
            let mut s = IfCountedString::zeroed();
            s.set_ascii_or_utf8(&entry.if_name[..entry.if_name_len]);
            unsafe { ptr::write_unaligned(data.cast::<IfCountedString>(), s) };
            STATUS_SUCCESS
        }
        (NSI_PARAM_TYPE_STATIC, 0, 4) => {
            unsafe { ptr::write_unaligned(data.cast::<u32>(), entry.if_index) };
            STATUS_SUCCESS
        }
        (NSI_PARAM_TYPE_STATIC, 536, 16) => {
            unsafe { ptr::write_unaligned(data.cast::<Guid>(), entry.if_guid) };
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_PARAMETER,
    }
}

fn ndis_index_luid_get_param(
    key: *const u8,
    _ks: u32,
    param_type: u32,
    data: *mut u8,
    data_size: u32,
    data_offset: u32,
) -> NtStatus {
    if key.is_null() || data.is_null() || param_type != NSI_PARAM_TYPE_STATIC || data_size != 8 || data_offset != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let idx = unsafe { ptr::read_unaligned(key.cast::<u32>()) };
    let Some(entry) = lookup_if_by_index(idx) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    unsafe { ptr::write_unaligned(data.cast::<u64>(), entry.if_luid) };
    STATUS_SUCCESS
}

// ---------- IPv4 / IPv6 handlers ----------

fn ip_cmpt_get_all(
    family: u8,
    key: *const u8,
    rw: *mut u8,
    dyn_p: *mut u8,
) -> NtStatus {
    if key.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k = unsafe { ptr::read_unaligned(key.cast::<u32>()) };
    if k != 1 {
        return STATUS_NOT_SUPPORTED;
    }
    let mut r = NsiIpCmptRw::default();
    let (fwd_path, ttl_path) = if family == AF_INET as u8 {
        (
            c"/proc/sys/net/ipv4/conf/default/forwarding".as_ptr().cast::<u8>(),
            c"/proc/sys/net/ipv4/ip_default_ttl".as_ptr().cast::<u8>(),
        )
    } else {
        (
            c"/proc/sys/net/ipv6/conf/default/forwarding".as_ptr().cast::<u8>(),
            c"/proc/sys/net/ipv6/conf/default/hop_limit".as_ptr().cast::<u8>(),
        )
    };
    if let Some(v) = proc_net::sys::read_sysctl_int(fwd_path) {
        r.not_forwarding = (v == 0) as u32;
    }
    if let Some(v) = proc_net::sys::read_sysctl_int(ttl_path) {
        r.default_ttl = v as u32;
    }
    let mut d = NsiIpCmptDynamic::default();
    let mut c = 0usize;
    if ndis_ifinfo_enum(ptr::null_mut(), 0, ptr::null_mut(), 0, ptr::null_mut(), 0, ptr::null_mut(), 0, &mut c) == STATUS_SUCCESS {
        d.num_ifs = c as u32;
    }
    c = 0;
    if ip_forward_enum(family, ptr::null_mut(), 0, ptr::null_mut(), 0, ptr::null_mut(), 0, ptr::null_mut(), 0, &mut c) == STATUS_SUCCESS {
        d.num_routes = c as u32;
    }
    c = 0;
    if ip_unicast_enum(family, ptr::null_mut(), 0, ptr::null_mut(), 0, ptr::null_mut(), 0, ptr::null_mut(), 0, &mut c) == STATUS_SUCCESS {
        d.num_addrs = c as u32;
    }
    unsafe {
        if !rw.is_null() {
            ptr::write_unaligned(rw.cast::<NsiIpCmptRw>(), r);
        }
        if !dyn_p.is_null() {
            ptr::write_unaligned(dyn_p.cast::<NsiIpCmptDynamic>(), d);
        }
    }
    STATUS_SUCCESS
}

fn ipv4_icmpstats_get_all(dyn_p: *mut u8) -> NtStatus {
    let Some(buf) = proc_net::sys::read_file_alloc(c"/proc/net/snmp".as_ptr().cast::<u8>()) else {
        return STATUS_NOT_SUPPORTED;
    };
    let mut cols = [0u32; 32];
    let n = proc_net::parse_snmp_section(buf.as_slice(), b"Icmp:", &mut cols);
    if n < 27 {
        return STATUS_NOT_SUPPORTED;
    }
    let mut d = NsiIpIcmpstatsDynamic::zeroed();
    d.in_msgs = cols[0];
    d.in_errors = cols[1];
    // cols[2] is InCsumErrors
    let in_map = [
        ICMP4_DST_UNREACH,
        ICMP4_TIME_EXCEEDED,
        ICMP4_PARAM_PROB,
        ICMP4_SOURCE_QUENCH,
        ICMP4_REDIRECT,
        ICMP4_ECHO_REQUEST,
        ICMP4_ECHO_REPLY,
        ICMP4_TIMESTAMP_REQUEST,
        ICMP4_TIMESTAMP_REPLY,
        ICMP4_MASK_REQUEST,
        ICMP4_MASK_REPLY,
    ];
    for (i, &ty) in in_map.iter().enumerate() {
        d.in_type_counts[ty as usize] = cols[3 + i];
    }
    d.out_msgs = cols[14];
    d.out_errors = cols[15];
    let out_base = if n >= 29 { 18 } else { 16 };
    for (i, &ty) in in_map.iter().enumerate() {
        d.out_type_counts[ty as usize] = cols[out_base + i];
    }
    if !dyn_p.is_null() {
        unsafe { ptr::write_unaligned(dyn_p.cast::<NsiIpIcmpstatsDynamic>(), d) };
    }
    STATUS_SUCCESS
}

fn ipv6_icmpstats_get_all(dyn_p: *mut u8) -> NtStatus {
    let Some(buf) = proc_net::sys::read_file_alloc(c"/proc/net/snmp6".as_ptr().cast::<u8>()) else {
        return STATUS_NOT_SUPPORTED;
    };
    let mut d = NsiIpIcmpstatsDynamic::zeroed();
    const IN_MAP: &[(&[u8], u8)] = &[
        (b"Icmp6InDestUnreachs", ICMP6_DST_UNREACH),
        (b"Icmp6InPktTooBigs", ICMP6_PACKET_TOO_BIG),
        (b"Icmp6InTimeExcds", ICMP6_TIME_EXCEEDED),
        (b"Icmp6InParmProblems", ICMP6_PARAM_PROB),
        (b"Icmp6InEchos", ICMP6_ECHO_REQUEST),
        (b"Icmp6InEchoReplies", ICMP6_ECHO_REPLY),
        (b"Icmp6InGroupMembQueries", ICMP6_MEMBERSHIP_QUERY),
        (b"Icmp6InGroupMembResponses", ICMP6_MEMBERSHIP_REPORT),
        (b"Icmp6InGroupMembReductions", ICMP6_MEMBERSHIP_REDUCTION),
        (b"Icmp6InRouterSolicits", ND_ROUTER_SOLICIT),
        (b"Icmp6InRouterAdvertisements", ND_ROUTER_ADVERT),
        (b"Icmp6InNeighborSolicits", ND_NEIGHBOR_SOLICIT),
        (b"Icmp6InNeighborAdvertisements", ND_NEIGHBOR_ADVERT),
        (b"Icmp6InRedirects", ND_REDIRECT),
        (b"Icmp6InMLDv2Reports", ICMP6_V2_MEMBERSHIP_REPORT),
    ];
    const OUT_MAP: &[(&[u8], u8)] = &[
        (b"Icmp6OutDestUnreachs", ICMP6_DST_UNREACH),
        (b"Icmp6OutPktTooBigs", ICMP6_PACKET_TOO_BIG),
        (b"Icmp6OutTimeExcds", ICMP6_TIME_EXCEEDED),
        (b"Icmp6OutParmProblems", ICMP6_PARAM_PROB),
        (b"Icmp6OutEchos", ICMP6_ECHO_REQUEST),
        (b"Icmp6OutEchoReplies", ICMP6_ECHO_REPLY),
        (b"Icmp6OutGroupMembQueries", ICMP6_MEMBERSHIP_QUERY),
        (b"Icmp6OutGroupMembResponses", ICMP6_MEMBERSHIP_REPORT),
        (b"Icmp6OutGroupMembReductions", ICMP6_MEMBERSHIP_REDUCTION),
        (b"Icmp6OutRouterSolicits", ND_ROUTER_SOLICIT),
        (b"Icmp6OutRouterAdvertisements", ND_ROUTER_ADVERT),
        (b"Icmp6OutNeighborSolicits", ND_NEIGHBOR_SOLICIT),
        (b"Icmp6OutNeighborAdvertisements", ND_NEIGHBOR_ADVERT),
        (b"Icmp6OutRedirects", ND_REDIRECT),
        (b"Icmp6OutMLDv2Reports", ICMP6_V2_MEMBERSHIP_REPORT),
    ];
    proc_net::for_each_snmp6_kv(buf.as_slice(), |k, v| {
        if proc_net::ascii_eq_ignore_case(k, b"Icmp6InMsgs") {
            d.in_msgs = v as u32;
        } else if proc_net::ascii_eq_ignore_case(k, b"Icmp6InErrors") {
            d.in_errors = v as u32;
        } else if proc_net::ascii_eq_ignore_case(k, b"Icmp6OutMsgs") {
            d.out_msgs = v as u32;
        } else if proc_net::ascii_eq_ignore_case(k, b"Icmp6OutErrors") {
            d.out_errors = v as u32;
        } else {
            for &(name, idx) in IN_MAP {
                if proc_net::ascii_eq_ignore_case(k, name) {
                    d.in_type_counts[idx as usize] = v as u32;
                    return;
                }
            }
            for &(name, idx) in OUT_MAP {
                if proc_net::ascii_eq_ignore_case(k, name) {
                    d.out_type_counts[idx as usize] = v as u32;
                    return;
                }
            }
        }
    });
    if !dyn_p.is_null() {
        unsafe { ptr::write_unaligned(dyn_p.cast::<NsiIpIcmpstatsDynamic>(), d) };
    }
    STATUS_SUCCESS
}

fn ipv4_ipstats_get_all(dyn_p: *mut u8, stat: *mut u8) -> NtStatus {
    let Some(buf) = proc_net::sys::read_file_alloc(c"/proc/net/snmp".as_ptr().cast::<u8>()) else {
        return STATUS_NOT_SUPPORTED;
    };
    let mut c = [0u32; 24];
    if proc_net::parse_snmp_section(buf.as_slice(), b"Ip:", &mut c) < 19 {
        return STATUS_NOT_SUPPORTED;
    }
    let d = NsiIpIpstatsDynamic {
        in_recv: c[2] as u64,
        in_hdr_errs: c[3] as u64,
        in_addr_errs: c[4],
        fwd_dgrams: c[5] as u64,
        in_unk_protos: c[6],
        in_discards: c[7],
        in_delivers: c[8] as u64,
        out_reqs: c[9] as u64,
        out_discards: c[10],
        out_no_routes: c[11],
        reasm_reqds: c[13],
        reasm_oks: c[14],
        reasm_fails: c[15],
        frag_oks: c[16],
        frag_fails: c[17],
        frag_creates: c[18],
        ..NsiIpIpstatsDynamic::default()
    };
    let s = NsiIpIpstatsStatic {
        reasm_timeout: c[12],
    };
    unsafe {
        if !dyn_p.is_null() {
            ptr::write_unaligned(dyn_p.cast::<NsiIpIpstatsDynamic>(), d);
        }
        if !stat.is_null() {
            ptr::write_unaligned(stat.cast::<NsiIpIpstatsStatic>(), s);
        }
    }
    STATUS_SUCCESS
}

fn ipv6_ipstats_get_all(dyn_p: *mut u8, stat: *mut u8) -> NtStatus {
    let Some(buf) = proc_net::sys::read_file_alloc(c"/proc/net/snmp6".as_ptr().cast::<u8>()) else {
        return STATUS_NOT_SUPPORTED;
    };
    let mut d = NsiIpIpstatsDynamic::default();
    let mut s = NsiIpIpstatsStatic::default();
    let mut any = false;
    proc_net::for_each_snmp6_kv(buf.as_slice(), |k, v| {
        if proc_net::ascii_eq_ignore_case(k, b"Ip6InReceives") {
            d.in_recv = v;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6InHdrErrors") {
            d.in_hdr_errs = v;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6InAddrErrors") {
            d.in_addr_errs = v as u32;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6OutForwDatagrams") {
            d.fwd_dgrams = v;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6InUnknownProtos") {
            d.in_unk_protos = v as u32;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6InDiscards") {
            d.in_discards = v as u32;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6InDelivers") {
            d.in_delivers = v;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6OutRequests") {
            d.out_reqs = v;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6OutDiscards") {
            d.out_discards = v as u32;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6OutNoRoutes") {
            d.out_no_routes = v as u32;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6ReasmTimeout") {
            s.reasm_timeout = v as u32;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6ReasmReqds") {
            d.reasm_reqds = v as u32;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6ReasmOKs") {
            d.reasm_oks = v as u32;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6ReasmFails") {
            d.reasm_fails = v as u32;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6FragOKs") {
            d.frag_oks = v as u32;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6FragFails") {
            d.frag_fails = v as u32;
        } else if proc_net::ascii_eq_ignore_case(k, b"Ip6FragCreates") {
            d.frag_creates = v as u32;
        } else {
            return;
        }
        any = true;
    });
    if !any {
        return STATUS_NOT_SUPPORTED;
    }
    unsafe {
        if !dyn_p.is_null() {
            ptr::write_unaligned(dyn_p.cast::<NsiIpIpstatsDynamic>(), d);
        }
        if !stat.is_null() {
            ptr::write_unaligned(stat.cast::<NsiIpIpstatsStatic>(), s);
        }
    }
    STATUS_SUCCESS
}

fn ip_interface_fill(
    family: u8,
    filter_if_index: Option<u32>,
    key: *mut u8,
    ks: u32,
    rw: *mut u8,
    rs: u32,
    dyn_p: *mut u8,
    ds: u32,
    stat: *mut u8,
    ss: u32,
    mut count: Option<&mut usize>,
) -> NtStatus {
    let want_data = ks != 0 || rs != 0 || ds != 0 || ss != 0;
    let ifs = snapshot_interfaces();
    let addrs = dump_addrs(family);
    let scopes = if family == AF_INET6 as u8 {
        load_ipv6_scopes()
    } else {
        RawVec::new()
    };

    let mut seen = RawVec::<u32>::new();
    let mut num = 0usize;

    for a in addrs.as_slice() {
        if let Some(target_idx) = filter_if_index
            && a.if_index != target_idx
        {
            continue;
        }
        if family == AF_INET6 as u8 {
            let scope_id = find_ipv6_scope(&a.addr, scopes.as_slice());
            if scope_id != u32::MAX && scope_id != 0x1000 && scope_id != 0x2000 {
                continue;
            }
        }
        if seen.as_slice().contains(&a.if_index) {
            continue;
        }
        let Some(iface) = ifs.as_slice().iter().find(|e| e.if_index == a.if_index) else {
            continue;
        };
        let _ = seen.push(a.if_index);

        let do_fill = match count.as_ref() {
            None => true,
            Some(c) => num < **c,
        };
        if do_fill {
            let name = &iface.if_name[..iface.if_name_len];
            let mut base_reach = 0u32;
            let mut dad = if iface.if_type == MIB_IF_TYPE_LOOPBACK {
                0u32
            } else if family == AF_INET6 as u8 {
                1u32
            } else {
                3u32
            };
            let ifdyn = build_ifinfo_dynamic(iface);
            if rs != 0 || ds != 0 {
                let mut pbuf = [0u8; 128];
                let pfx = if family == AF_INET as u8 {
                    &b"/proc/sys/net/ipv4/neigh/"[..]
                } else {
                    &b"/proc/sys/net/ipv6/neigh/"[..]
                };
                if let Some(p) = format_proc_sys_path(pfx, name, b"/base_reachable_time_ms\0", &mut pbuf)
                    && let Some(v) = proc_net::sys::read_sysctl_int(p)
                {
                    base_reach = v as u32;
                }
            }
            if rs != 0 && family == AF_INET6 as u8 && iface.if_type != MIB_IF_TYPE_LOOPBACK {
                let mut pbuf = [0u8; 128];
                if let Some(p) = format_proc_sys_path(b"/proc/sys/net/ipv6/conf/", name, b"/dad_transmits\0", &mut pbuf)
                    && let Some(v) = proc_net::sys::read_sysctl_int(p)
                {
                    dad = v as u32;
                }
            }
            unsafe {
                if ks != 0 && !key.is_null() && count.is_some() {
                    ptr::write_unaligned(key.add(num * ks as usize).cast::<u64>(), iface.if_luid);
                }
                if rs != 0 && !rw.is_null() {
                    let mut r: NsiIpInterfaceRw = zeroed();
                    r.mtu = ifdyn.mtu;
                    r.site_prefix_len = if family == AF_INET6 as u8 && iface.if_type != MIB_IF_TYPE_LOOPBACK {
                        a.prefix_len as u32
                    } else {
                        64
                    };
                    r.base_reachable_time = base_reach;
                    r.dad_transmits = dad;
                    r.retransmit_time = 1000;
                    r.path_mtu_discovery_timeout = 600_000;
                    r.link_local_address_behavior = if family == AF_INET6 as u8 {
                        LINK_LOCAL_ALWAYS_ON
                    } else {
                        LINK_LOCAL_DELAYED
                    };
                    r.link_local_address_timeout = if family == AF_INET6 as u8 { 0 } else { 6500 };
                    ptr::write_unaligned(rw.add(num * rs as usize).cast::<NsiIpInterfaceRw>(), r);
                }
                if ds != 0 && !dyn_p.is_null() {
                    let mut d: NsiIpInterfaceDynamic = zeroed();
                    d.if_index = iface.if_index;
                    d.connected = (ifdyn.media_conn_state == MEDIA_CONNECT_STATE_CONNECTED) as u32;
                    d.reachable_time = base_reach;
                    ptr::write_unaligned(
                        dyn_p.add(num * ds as usize).cast::<NsiIpInterfaceDynamic>(),
                        d,
                    );
                }
                if ss != 0 && !stat.is_null() {
                    ptr::write_bytes(stat.add(num * ss as usize), 0, size_of::<NsiIpInterfaceStatic>());
                }
            }
        }
        if count.is_none() {
            return STATUS_SUCCESS;
        }
        num += 1;
    }

    match count.as_mut() {
        None => STATUS_NOT_FOUND,
        Some(c) => finish_enum(want_data, num, c),
    }
}

fn ip_interface_get_all(
    family: u8,
    key: *const u8,
    rw: *mut u8,
    rs: u32,
    dyn_p: *mut u8,
    ds: u32,
    stat: *mut u8,
    ss: u32,
) -> NtStatus {
    if key.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let luid = unsafe { ptr::read_unaligned(key.cast::<u64>()) };
    let Some(entry) = lookup_if_by_luid(luid) else {
        return STATUS_NOT_FOUND;
    };
    ip_interface_fill(
        family,
        Some(entry.if_index),
        ptr::null_mut(),
        0,
        rw,
        rs,
        dyn_p,
        ds,
        stat,
        ss,
        None,
    )
}

fn fill_unicast_entry(
    a: &ParsedAddr,
    luid: u64,
    scope_id: u32,
    boot_time: u64,
    key_ptr: *mut u8,
    rw_ptr: *mut u8,
    dyn_ptr: *mut u8,
    stat_ptr: *mut u8,
) {
    unsafe {
        if !key_ptr.is_null() {
            if a.family == AF_INET as u8 {
                let mut k = NsiIpv4UnicastKey {
                    luid,
                    addr: [0; 4],
                    pad: 0,
                };
                k.addr.copy_from_slice(&a.addr[..4]);
                ptr::write_unaligned(key_ptr.cast::<NsiIpv4UnicastKey>(), k);
            } else {
                let k = NsiIpv6UnicastKey {
                    luid,
                    addr: a.addr,
                };
                ptr::write_unaligned(key_ptr.cast::<NsiIpv6UnicastKey>(), k);
            }
        }
        if !rw_ptr.is_null() {
            let origin = if net_luid_if_type(luid) == MIB_IF_TYPE_LOOPBACK {
                (IP_PREFIX_ORIGIN_MANUAL, IP_SUFFIX_ORIGIN_MANUAL)
            } else {
                (IP_PREFIX_ORIGIN_DHCP, IP_SUFFIX_ORIGIN_DHCP)
            };
            let rw = NsiIpUnicastRw {
                preferred_lifetime: 60_000,
                valid_lifetime: 60_000,
                prefix_origin: origin.0,
                suffix_origin: origin.1,
                on_link_prefix: a.prefix_len as u32,
                unk: [0; 2],
            };
            ptr::write_unaligned(rw_ptr.cast::<NsiIpUnicastRw>(), rw);
        }
        if !dyn_ptr.is_null() {
            let dyn_v = NsiIpUnicastDynamic {
                scope_id,
                dad_state: IP_DAD_STATE_PREFERRED,
            };
            ptr::write_unaligned(dyn_ptr.cast::<NsiIpUnicastDynamic>(), dyn_v);
        }
        if !stat_ptr.is_null() {
            let st = NsiIpUnicastStatic {
                creation_time: boot_time,
            };
            ptr::write_unaligned(stat_ptr.cast::<NsiIpUnicastStatic>(), st);
        }
    }
}

fn unicast_ipv6_scope_id(addr: &[u8; 16], if_index: u32, scopes: &[proc_net::ProcIpv6Scope]) -> u32 {
    let sc = find_ipv6_scope(addr, scopes);
    let is_link_local =
        sc == (0x0020u16).to_be() as u32 || (addr[0] == 0xFE && (addr[1] & 0xC0) == 0x80);
    if is_link_local { if_index } else { 0 }
}

fn ip_unicast_enum(
    family: u8,
    key: *mut u8,
    ks: u32,
    rw: *mut u8,
    rs: u32,
    dyn_p: *mut u8,
    ds: u32,
    stat: *mut u8,
    ss: u32,
    count: &mut usize,
) -> NtStatus {
    let want_data = ks != 0 || rs != 0 || ds != 0 || ss != 0;
    let ifs = snapshot_interfaces();
    let addrs = dump_addrs(family);
    let scopes = if family == AF_INET6 as u8 {
        load_ipv6_scopes()
    } else {
        RawVec::new()
    };
    let boot_time = if ss != 0 { get_boot_time() } else { 0 };
    let mut num = 0usize;
    for a in addrs.as_slice() {
        let Some(iface) = ifs.as_slice().iter().find(|e| e.if_index == a.if_index) else {
            continue;
        };
        if num < *count {
            let scope_id = if family == AF_INET6 as u8 {
                unicast_ipv6_scope_id(&a.addr, a.if_index, scopes.as_slice())
            } else {
                0
            };
            fill_unicast_entry(
                a,
                iface.if_luid,
                scope_id,
                boot_time,
                opt_offset(key, ks, num),
                opt_offset(rw, rs, num),
                opt_offset(dyn_p, ds, num),
                opt_offset(stat, ss, num),
            );
        }
        num += 1;
    }
    finish_enum(want_data, num, count)
}

fn ip_unicast_get_all(
    family: u8,
    key: *const u8,
    rw: *mut u8,
    dyn_p: *mut u8,
    stat: *mut u8,
) -> NtStatus {
    if key.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (luid, target_ip) = unsafe {
        if family == AF_INET as u8 {
            let k = ptr::read_unaligned(key.cast::<NsiIpv4UnicastKey>());
            let mut ip = [0u8; 16];
            ip[..4].copy_from_slice(&k.addr);
            (k.luid, ip)
        } else {
            let k = ptr::read_unaligned(key.cast::<NsiIpv6UnicastKey>());
            (k.luid, k.addr)
        }
    };
    let Some(iface) = lookup_if_by_luid(luid) else {
        return STATUS_NOT_FOUND;
    };
    let addrs = dump_addrs(family);
    let scopes = if family == AF_INET6 as u8 {
        load_ipv6_scopes()
    } else {
        RawVec::new()
    };
    for a in addrs.as_slice() {
        if a.if_index != iface.if_index {
            continue;
        }
        let matched = if family == AF_INET as u8 {
            a.addr[..4] == target_ip[..4]
        } else {
            a.addr == target_ip
        };
        if matched {
            let scope_id = if family == AF_INET6 as u8 {
                unicast_ipv6_scope_id(&a.addr, a.if_index, scopes.as_slice())
            } else {
                0
            };
            let boot_time = if !stat.is_null() { get_boot_time() } else { 0 };
            fill_unicast_entry(a, luid, scope_id, boot_time, ptr::null_mut(), rw, dyn_p, stat);
            return STATUS_SUCCESS;
        }
    }
    STATUS_NOT_FOUND
}

fn nud_to_nlns(state: u16) -> (u32, u8) {
    let nlns = if (state & NUD_PERMANENT) != 0 {
        NLNS_PERMANENT
    } else if (state & NUD_REACHABLE) != 0 {
        NLNS_REACHABLE
    } else if (state & NUD_DELAY) != 0 {
        NLNS_DELAY
    } else if (state & NUD_PROBE) != 0 {
        NLNS_PROBE
    } else if (state & NUD_INCOMPLETE) != 0 {
        NLNS_INCOMPLETE
    } else if (state & NUD_FAILED) != 0 {
        NLNS_UNREACHABLE
    } else {
        NLNS_STALE
    };
    let reachable_mask = NUD_PERMANENT | NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE;
    let is_unreachable = ((state & reachable_mask) == 0) as u8;
    (nlns, is_unreachable)
}

fn fill_neigh_entry(
    family: u8,
    luid: u64,
    addr: &[u8; 16],
    lladdr: &[u8],
    state: u32,
    is_router: u8,
    is_unreachable: u8,
    key_ptr: *mut u8,
    rw_ptr: *mut u8,
    dyn_ptr: *mut u8,
) {
    let len = lladdr.len().min(IF_MAX_PHYS_ADDRESS_LENGTH);
    unsafe {
        if !key_ptr.is_null() {
            if family == AF_INET as u8 {
                let mut k = NsiIpv4NeighbourKey {
                    luid,
                    luid2: luid,
                    addr: [0; 4],
                    pad: 0,
                };
                k.addr.copy_from_slice(&addr[..4]);
                ptr::write_unaligned(key_ptr.cast::<NsiIpv4NeighbourKey>(), k);
            } else {
                let k = NsiIpv6NeighbourKey {
                    luid,
                    luid2: luid,
                    addr: *addr,
                };
                ptr::write_unaligned(key_ptr.cast::<NsiIpv6NeighbourKey>(), k);
            }
        }
        if !rw_ptr.is_null() {
            let mut r = NsiIpNeighbourRw {
                phys_addr: [0; IF_MAX_PHYS_ADDRESS_LENGTH],
            };
            r.phys_addr[..len].copy_from_slice(&lladdr[..len]);
            ptr::write_unaligned(rw_ptr.cast::<NsiIpNeighbourRw>(), r);
        }
        if !dyn_ptr.is_null() {
            let d = NsiIpNeighbourDynamic {
                state,
                time: 0,
                is_router,
                is_unreachable,
                phys_addr_len: len as u16,
                unk: 0,
            };
            ptr::write_unaligned(dyn_ptr.cast::<NsiIpNeighbourDynamic>(), d);
        }
    }
}

fn ip_neighbour_enum(
    family: u8,
    key: *mut u8,
    ks: u32,
    rw: *mut u8,
    rs: u32,
    dyn_p: *mut u8,
    ds: u32,
    count: &mut usize,
) -> NtStatus {
    const MANDATORY_MCAST: [[u8; 4]; 2] = [[224, 0, 0, 22], [239, 255, 255, 250]];
    let want_data = ks != 0 || rs != 0 || ds != 0;
    let ifs = snapshot_interfaces();
    let neighs = dump_neighs(family);

    let mut mcast_mask = RawVec::<u8>::new();
    for _ in ifs.as_slice() {
        let _ = mcast_mask.push(0);
    }

    let mut num = 0usize;
    for n in neighs.as_slice() {
        let Some(if_pos) = ifs.as_slice().iter().position(|e| e.if_index == n.if_index) else {
            continue;
        };
        let iface = &ifs.as_slice()[if_pos];
        if family == AF_INET as u8 && if_pos < mcast_mask.len {
            for (bit, mc) in MANDATORY_MCAST.iter().enumerate() {
                if n.dst[..4] == *mc {
                    mcast_mask.as_mut_slice()[if_pos] |= 1 << bit;
                }
            }
        }
        if num < *count {
            let (st, unreach) = nud_to_nlns(n.state);
            let is_router = ((n.flags & NTF_ROUTER) != 0) as u8;
            fill_neigh_entry(
                family,
                iface.if_luid,
                &n.dst,
                &n.lladdr[..n.lladdr_len],
                st,
                is_router,
                unreach,
                opt_offset(key, ks, num),
                opt_offset(rw, rs, num),
                opt_offset(dyn_p, ds, num),
            );
        }
        num += 1;
    }

    if family == AF_INET as u8 && (!want_data || num <= *count) {
        for (if_pos, iface) in ifs.as_slice().iter().enumerate() {
            let mask = mcast_mask.as_slice().get(if_pos).copied().unwrap_or(0);
            for (bit, mc) in MANDATORY_MCAST.iter().enumerate() {
                if (mask & (1 << bit)) != 0 {
                    continue;
                }
                if num < *count {
                    let mut addr = [0u8; 16];
                    addr[..4].copy_from_slice(mc);
                    fill_neigh_entry(
                        family,
                        iface.if_luid,
                        &addr,
                        &[],
                        NLNS_PERMANENT,
                        0,
                        0,
                        opt_offset(key, ks, num),
                        opt_offset(rw, rs, num),
                        opt_offset(dyn_p, ds, num),
                    );
                }
                num += 1;
            }
        }
    }

    finish_enum(want_data, num, count)
}

fn fill_forward_entry(
    family: u8,
    luid: u64,
    if_index: u32,
    prefix: &[u8; 16],
    prefix_len: u8,
    next_hop: &[u8; 16],
    metric: u32,
    protocol: u32,
    loopback: u8,
    key_ptr: *mut u8,
    rw_ptr: *mut u8,
    dyn_ptr: *mut u8,
    stat_ptr: *mut u8,
) {
    unsafe {
        if !key_ptr.is_null() {
            if family == AF_INET as u8 {
                let mut k: NsiIpv4ForwardKey = zeroed();
                k.prefix.copy_from_slice(&prefix[..4]);
                k.prefix_len = prefix_len;
                k.luid = luid;
                k.luid2 = luid;
                k.next_hop.copy_from_slice(&next_hop[..4]);
                ptr::write_unaligned(key_ptr.cast::<NsiIpv4ForwardKey>(), k);
            } else {
                let mut k: NsiIpv6ForwardKey = zeroed();
                k.prefix = *prefix;
                k.prefix_len = prefix_len;
                k.luid = luid;
                k.luid2 = luid;
                k.next_hop = *next_hop;
                ptr::write_unaligned(key_ptr.cast::<NsiIpv6ForwardKey>(), k);
            }
        }
        if !rw_ptr.is_null() {
            let rw = NsiIpForwardRw {
                site_prefix_len: 0,
                valid_lifetime: u32::MAX,
                preferred_lifetime: u32::MAX,
                metric,
                protocol,
                loopback,
                autoconf: 1,
                publish: 0,
                immortal: 1,
                unk: [0; 4],
                unk2: 0,
            };
            ptr::write_unaligned(rw_ptr.cast::<NsiIpForwardRw>(), rw);
        }
        if !dyn_ptr.is_null() {
            if family == AF_INET as u8 {
                ptr::write_bytes(dyn_ptr, 0, size_of::<NsiIpv4ForwardDynamic>());
            } else {
                ptr::write_bytes(dyn_ptr, 0, size_of::<NsiIpv6ForwardDynamic>());
            }
        }
        if !stat_ptr.is_null() {
            let st = NsiIpForwardStatic {
                origin: NLRO_MANUAL,
                if_index,
            };
            ptr::write_unaligned(stat_ptr.cast::<NsiIpForwardStatic>(), st);
        }
    }
}

fn ip_forward_enum(
    family: u8,
    key: *mut u8,
    ks: u32,
    rw: *mut u8,
    rs: u32,
    dyn_p: *mut u8,
    ds: u32,
    stat: *mut u8,
    ss: u32,
    count: &mut usize,
) -> NtStatus {
    let want_data = ks != 0 || rs != 0 || ds != 0 || ss != 0;
    let ifs = snapshot_interfaces();
    let routes = dump_routes(family);
    let mut num = 0usize;

    if family == AF_INET as u8 {
        if let Some(lo) = ifs.as_slice().iter().find(|e| (e.flags & IFF_LOOPBACK) != 0) {
            let zero = [0u8; 16];
            for (pfx, plen) in [([127, 0, 0, 0], 8u8), ([127, 0, 0, 1], 32u8)] {
                if num < *count {
                    let mut p16 = [0u8; 16];
                    p16[..4].copy_from_slice(&pfx);
                    fill_forward_entry(
                        family,
                        lo.if_luid,
                        lo.if_index,
                        &p16,
                        plen,
                        &zero,
                        u32::MAX,
                        MIB_IPPROTO_LOCAL,
                        1,
                        opt_offset(key, ks, num),
                        opt_offset(rw, rs, num),
                        opt_offset(dyn_p, ds, num),
                        opt_offset(stat, ss, num),
                    );
                }
                num += 1;
            }
        }
    }

    for rt in routes.as_slice() {
        if rt.table != RT_TABLE_MAIN || rt.route_type != RTN_UNICAST {
            continue;
        }
        let Some(iface) = ifs.as_slice().iter().find(|e| e.if_index == rt.oif) else {
            continue;
        };
        if num < *count {
            let protocol = if rt.has_gateway {
                MIB_IPPROTO_NETMGMT
            } else {
                MIB_IPPROTO_LOCAL
            };
            let loopback = if family == AF_INET as u8 {
                (protocol == MIB_IPPROTO_LOCAL && rt.dst_len == 32 && rt.dst[0] == 127) as u8
            } else {
                let mut lo6 = [0u8; 16];
                lo6[15] = 1;
                (rt.dst_len == 128 && rt.dst == lo6) as u8
            };
            fill_forward_entry(
                family,
                iface.if_luid,
                iface.if_index,
                &rt.dst,
                rt.dst_len,
                &rt.gateway,
                rt.priority,
                protocol,
                loopback,
                opt_offset(key, ks, num),
                opt_offset(rw, rs, num),
                opt_offset(dyn_p, ds, num),
                opt_offset(stat, ss, num),
            );
        }
        num += 1;
    }

    finish_enum(want_data, num, count)
}

// ---------- TCP handlers ----------

fn tcp_stats_get_all(key: *const u8, dyn_p: *mut u8, stat: *mut u8) -> NtStatus {
    if key.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let fam = unsafe { ptr::read_unaligned(key.cast::<u16>()) };
    if fam != WS_AF_INET && fam != WS_AF_INET6 {
        return STATUS_NOT_SUPPORTED;
    }
    let Some(buf) = proc_net::sys::read_file_alloc(c"/proc/net/snmp".as_ptr().cast::<u8>()) else {
        return STATUS_NOT_SUPPORTED;
    };
    let mut c = [0u32; 16];
    if proc_net::parse_snmp_section(buf.as_slice(), b"Tcp:", &mut c) < 14 {
        return STATUS_NOT_SUPPORTED;
    }
    let s = NsiTcpStatsStatic {
        rto_algo: c[0],
        rto_min: c[1],
        rto_max: c[2],
        max_conns: c[3],
        unk: 0,
    };
    let d = NsiTcpStatsDynamic {
        active_opens: c[4],
        passive_opens: c[5],
        attempt_fails: c[6],
        est_rsts: c[7],
        cur_est: c[8],
        pad: 0,
        in_segs: c[9] as u64,
        out_segs: c[10] as u64,
        retrans_segs: c[11],
        in_errs: c[12],
        out_rsts: c[13],
        num_conns: 0,
        unk: [0; 12],
    };
    unsafe {
        if !dyn_p.is_null() {
            ptr::write_unaligned(dyn_p.cast::<NsiTcpStatsDynamic>(), d);
        }
        if !stat.is_null() {
            ptr::write_unaligned(stat.cast::<NsiTcpStatsStatic>(), s);
        }
    }
    STATUS_SUCCESS
}

fn fill_tcp_conn_out(
    idx: usize,
    is_v6: bool,
    local_addr: &[u8; 16],
    local_port: u16,
    remote_addr: &[u8; 16],
    remote_port: u16,
    state: u32,
    owner: u32,
    scopes: &[proc_net::ProcIpv6Scope],
    key: *mut u8,
    ks: u32,
    dyn_p: *mut u8,
    ds: u32,
    stat: *mut u8,
    ss: u32,
) {
    unsafe {
        if ks != 0 && !key.is_null() {
            let mut k = NsiTcpConnKey {
                local: SockAddrInet::zeroed(),
                remote: SockAddrInet::zeroed(),
            };
            if !is_v6 {
                k.local.ipv4.sin_family = WS_AF_INET;
                k.local.ipv4.sin_port = local_port;
                k.local.ipv4.sin_addr.copy_from_slice(&local_addr[..4]);
                k.remote.ipv4.sin_family = WS_AF_INET;
                k.remote.ipv4.sin_port = remote_port;
                k.remote.ipv4.sin_addr.copy_from_slice(&remote_addr[..4]);
            } else {
                k.local.ipv6.sin6_family = WS_AF_INET6;
                k.local.ipv6.sin6_port = local_port;
                k.local.ipv6.sin6_addr = *local_addr;
                k.local.ipv6.sin6_scope_id = find_ipv6_scope(local_addr, scopes);
                k.remote.ipv6.sin6_family = WS_AF_INET6;
                k.remote.ipv6.sin6_port = remote_port;
                k.remote.ipv6.sin6_addr = *remote_addr;
                k.remote.ipv6.sin6_scope_id = find_ipv6_scope(remote_addr, scopes);
            }
            ptr::write_unaligned(key.add(idx * ks as usize).cast::<NsiTcpConnKey>(), k);
        }
        if ds != 0 && !dyn_p.is_null() {
            let d = NsiTcpConnDynamic {
                state,
                unk: [0; 5],
            };
            ptr::write_unaligned(dyn_p.add(idx * ds as usize).cast::<NsiTcpConnDynamic>(), d);
        }
        if ss != 0 && !stat.is_null() {
            let s = NsiTcpConnStatic {
                unk: [0; 3],
                pid: owner,
                create_time: 0,
                mod_info: 0,
            };
            ptr::write_unaligned(stat.add(idx * ss as usize).cast::<NsiTcpConnStatic>(), s);
        }
    }
}

fn tcp_conns_enum(
    filter: u32,
    key: *mut u8,
    ks: u32,
    dyn_p: *mut u8,
    ds: u32,
    stat: *mut u8,
    ss: u32,
    count: &mut usize,
) -> NtStatus {
    let want_data = ks != 0 || ds != 0 || ss != 0;

    if let Some(server_call) =
        ntdll_bridge::resolve_ntdll_symbol::<ntdll_bridge::WineServerCallFn>(c"wine_server_call")
    {
        let reply_bytes = if want_data {
            match (*count).checked_mul(size_of::<TcpConnectionRaw>()) {
                Some(b) if b <= u32::MAX as usize => b,
                _ => return STATUS_NO_MEMORY,
            }
        } else {
            0
        };
        let conns_ptr = if want_data && reply_bytes > 0 {
            let p = unsafe { malloc(reply_bytes).cast::<TcpConnectionRaw>() };
            if p.is_null() {
                return STATUS_NO_MEMORY;
            }
            p
        } else {
            ptr::null_mut()
        };

        let mut req: ServerRequestInfo = unsafe { zeroed() };
        req.u[0..4].copy_from_slice(&REQ_GET_TCP_CONNECTIONS.to_ne_bytes());
        req.u[8..12].copy_from_slice(&(reply_bytes as u32).to_ne_bytes());
        req.u[12..16].copy_from_slice(&filter.to_ne_bytes());
        req.reply_data = conns_ptr.cast::<c_void>();
        req.name = c"get_tcp_connections".as_ptr().cast::<u8>();

        let ret = unsafe { server_call((&raw mut req).cast::<c_void>()) };
        let reply_count = u32::from_ne_bytes([req.u[8], req.u[9], req.u[10], req.u[11]]) as usize;
        if ret == STATUS_BUFFER_TOO_SMALL {
            if !conns_ptr.is_null() {
                unsafe { free(conns_ptr.cast::<c_void>()) };
            }
            if !want_data {
                *count = reply_count;
                return STATUS_SUCCESS;
            }
            return STATUS_BUFFER_OVERFLOW;
        }
        if ret != STATUS_SUCCESS {
            if !conns_ptr.is_null() {
                unsafe { free(conns_ptr.cast::<c_void>()) };
            }
            return ret;
        }

        let scopes = load_ipv6_scopes();
        let n = if conns_ptr.is_null() { 0 } else { reply_count.min(*count) };
        for i in 0..n {
            let raw = unsafe { (*conns_ptr.add(i)).bytes };
            let fam = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]) as u16;
            let owner = u32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]);
            let state = u32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]);
            let mut laddr = [0u8; 16];
            let mut raddr = [0u8; 16];
            if fam == WS_AF_INET {
                laddr[..4].copy_from_slice(&raw[12..16]);
                let lport = u32::from_ne_bytes([raw[16], raw[17], raw[18], raw[19]]) as u16;
                raddr[..4].copy_from_slice(&raw[20..24]);
                let rport = u32::from_ne_bytes([raw[24], raw[25], raw[26], raw[27]]) as u16;
                fill_tcp_conn_out(i, false, &laddr, lport, &raddr, rport, state, owner, scopes.as_slice(), key, ks, dyn_p, ds, stat, ss);
            } else {
                laddr.copy_from_slice(&raw[12..28]);
                let lport = u32::from_ne_bytes([raw[32], raw[33], raw[34], raw[35]]) as u16;
                raddr.copy_from_slice(&raw[36..52]);
                let rport = u32::from_ne_bytes([raw[56], raw[57], raw[58], raw[59]]) as u16;
                fill_tcp_conn_out(i, true, &laddr, lport, &raddr, rport, state, owner, scopes.as_slice(), key, ks, dyn_p, ds, stat, ss);
            }
        }
        if !conns_ptr.is_null() {
            unsafe { free(conns_ptr.cast::<c_void>()) };
        }
        *count = reply_count;
        return STATUS_SUCCESS;
    }

    // Standalone Linux fallback when `ntdll.so` / `wine_server_call` is absent.
    let scopes = load_ipv6_scopes();
    let mut num = 0usize;
    for (path, is_v6) in [
        (c"/proc/net/tcp".as_ptr().cast::<u8>(), false),
        (c"/proc/net/tcp6".as_ptr().cast::<u8>(), true),
    ] {
        let Some(buf) = proc_net::sys::read_file_alloc(path) else {
            continue;
        };
        for line in buf.as_slice().split(|&b| b == b'\n').skip(1) {
            let Some(e) = proc_net::parse_proc_net_tcp_line(line, is_v6) else {
                continue;
            };
            if filter != 0 && e.mib_state != filter {
                continue;
            }
            if num < *count {
                fill_tcp_conn_out(
                    num,
                    e.is_v6,
                    &e.local_addr,
                    e.local_port,
                    &e.remote_addr,
                    e.remote_port,
                    e.mib_state,
                    0,
                    scopes.as_slice(),
                    key,
                    ks,
                    dyn_p,
                    ds,
                    stat,
                    ss,
                );
            }
            num += 1;
        }
    }
    finish_enum(want_data, num, count)
}

// ---------- UDP handlers ----------

fn udp_stats_get_all(key: *const u8, dyn_p: *mut u8) -> NtStatus {
    if key.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let fam = unsafe { ptr::read_unaligned(key.cast::<u16>()) };
    if fam != WS_AF_INET && fam != WS_AF_INET6 {
        return STATUS_NOT_SUPPORTED;
    }
    let mut d = NsiUdpStatsDynamic::default();
    let mut c = 0usize;
    if udp_endpoints_enum(ptr::null_mut(), 0, ptr::null_mut(), 0, &mut c) == STATUS_SUCCESS {
        d.num_addrs = c as u32;
    }
    if fam == WS_AF_INET {
        let Some(buf) = proc_net::sys::read_file_alloc(c"/proc/net/snmp".as_ptr().cast::<u8>()) else {
            return STATUS_NOT_SUPPORTED;
        };
        let mut cols = [0u32; 8];
        if proc_net::parse_snmp_section(buf.as_slice(), b"Udp:", &mut cols) < 5 {
            return STATUS_NOT_SUPPORTED;
        }
        d.in_dgrams = cols[0] as u64;
        d.no_ports = cols[1];
        d.in_errs = cols[2];
        d.out_dgrams = cols[3] as u64;
    } else {
        let Some(buf) = proc_net::sys::read_file_alloc(c"/proc/net/snmp6".as_ptr().cast::<u8>()) else {
            return STATUS_NOT_SUPPORTED;
        };
        proc_net::for_each_snmp6_kv(buf.as_slice(), |k, v| {
            if proc_net::ascii_eq_ignore_case(k, b"Udp6InDatagrams") {
                d.in_dgrams = v;
            } else if proc_net::ascii_eq_ignore_case(k, b"Udp6NoPorts") {
                d.no_ports = v as u32;
            } else if proc_net::ascii_eq_ignore_case(k, b"Udp6InErrors") {
                d.in_errs = v as u32;
            } else if proc_net::ascii_eq_ignore_case(k, b"Udp6OutDatagrams") {
                d.out_dgrams = v;
            }
        });
    }
    if !dyn_p.is_null() {
        unsafe { ptr::write_unaligned(dyn_p.cast::<NsiUdpStatsDynamic>(), d) };
    }
    STATUS_SUCCESS
}

fn fill_udp_endpoint_out(
    idx: usize,
    is_v6: bool,
    addr: &[u8; 16],
    port: u16,
    owner: u32,
    scopes: &[proc_net::ProcIpv6Scope],
    key: *mut u8,
    ks: u32,
    stat: *mut u8,
    ss: u32,
) {
    unsafe {
        if ks != 0 && !key.is_null() {
            let mut k = NsiUdpEndpointKey {
                local: SockAddrInet::zeroed(),
            };
            if !is_v6 {
                k.local.ipv4.sin_family = WS_AF_INET;
                k.local.ipv4.sin_port = port;
                k.local.ipv4.sin_addr.copy_from_slice(&addr[..4]);
            } else {
                k.local.ipv6.sin6_family = WS_AF_INET6;
                k.local.ipv6.sin6_port = port;
                k.local.ipv6.sin6_addr = *addr;
                k.local.ipv6.sin6_scope_id = find_ipv6_scope(addr, scopes);
            }
            ptr::write_unaligned(key.add(idx * ks as usize).cast::<NsiUdpEndpointKey>(), k);
        }
        if ss != 0 && !stat.is_null() {
            let s = NsiUdpEndpointStatic {
                pid: owner,
                unk: 0,
                create_time: 0,
                flags: 0,
                unk2: 0,
                mod_info: 0,
            };
            ptr::write_unaligned(stat.add(idx * ss as usize).cast::<NsiUdpEndpointStatic>(), s);
        }
    }
}

fn udp_endpoints_enum(
    key: *mut u8,
    ks: u32,
    stat: *mut u8,
    ss: u32,
    count: &mut usize,
) -> NtStatus {
    let want_data = ks != 0 || ss != 0;

    if let Some(server_call) =
        ntdll_bridge::resolve_ntdll_symbol::<ntdll_bridge::WineServerCallFn>(c"wine_server_call")
    {
        let reply_bytes = if want_data {
            match (*count).checked_mul(size_of::<UdpEndpointRaw>()) {
                Some(b) if b <= u32::MAX as usize => b,
                _ => return STATUS_NO_MEMORY,
            }
        } else {
            0
        };
        let eps_ptr = if want_data && reply_bytes > 0 {
            let p = unsafe { malloc(reply_bytes).cast::<UdpEndpointRaw>() };
            if p.is_null() {
                return STATUS_NO_MEMORY;
            }
            p
        } else {
            ptr::null_mut()
        };

        let mut req: ServerRequestInfo = unsafe { zeroed() };
        req.u[0..4].copy_from_slice(&REQ_GET_UDP_ENDPOINTS.to_ne_bytes());
        req.u[8..12].copy_from_slice(&(reply_bytes as u32).to_ne_bytes());
        req.reply_data = eps_ptr.cast::<c_void>();
        req.name = c"get_udp_endpoints".as_ptr().cast::<u8>();

        let ret = unsafe { server_call((&raw mut req).cast::<c_void>()) };
        let reply_count = u32::from_ne_bytes([req.u[8], req.u[9], req.u[10], req.u[11]]) as usize;
        if ret == STATUS_BUFFER_TOO_SMALL {
            if !eps_ptr.is_null() {
                unsafe { free(eps_ptr.cast::<c_void>()) };
            }
            if !want_data {
                *count = reply_count;
                return STATUS_SUCCESS;
            }
            return STATUS_BUFFER_OVERFLOW;
        }
        if ret != STATUS_SUCCESS {
            if !eps_ptr.is_null() {
                unsafe { free(eps_ptr.cast::<c_void>()) };
            }
            return ret;
        }

        let scopes = load_ipv6_scopes();
        let n = if eps_ptr.is_null() { 0 } else { reply_count.min(*count) };
        for i in 0..n {
            let raw = unsafe { (*eps_ptr.add(i)).bytes };
            let fam = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]) as u16;
            let owner = u32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]);
            let mut addr = [0u8; 16];
            if fam == WS_AF_INET {
                addr[..4].copy_from_slice(&raw[8..12]);
                let port = u32::from_ne_bytes([raw[12], raw[13], raw[14], raw[15]]) as u16;
                fill_udp_endpoint_out(i, false, &addr, port, owner, scopes.as_slice(), key, ks, stat, ss);
            } else {
                addr.copy_from_slice(&raw[8..24]);
                let port = u32::from_ne_bytes([raw[28], raw[29], raw[30], raw[31]]) as u16;
                fill_udp_endpoint_out(i, true, &addr, port, owner, scopes.as_slice(), key, ks, stat, ss);
            }
        }
        if !eps_ptr.is_null() {
            unsafe { free(eps_ptr.cast::<c_void>()) };
        }
        *count = reply_count;
        return STATUS_SUCCESS;
    }

    let scopes = load_ipv6_scopes();
    let mut num = 0usize;
    for (path, is_v6) in [
        (c"/proc/net/udp".as_ptr().cast::<u8>(), false),
        (c"/proc/net/udp6".as_ptr().cast::<u8>(), true),
    ] {
        let Some(buf) = proc_net::sys::read_file_alloc(path) else {
            continue;
        };
        for line in buf.as_slice().split(|&b| b == b'\n').skip(1) {
            let Some(e) = proc_net::parse_proc_net_udp_line(line, is_v6) else {
                continue;
            };
            if num < *count {
                fill_udp_endpoint_out(
                    num,
                    e.is_v6,
                    &e.local_addr,
                    e.local_port,
                    0,
                    scopes.as_slice(),
                    key,
                    ks,
                    stat,
                    ss,
                );
            }
            num += 1;
        }
    }
    finish_enum(want_data, num, count)
}

// ---------- Table dispatch ----------

#[derive(Clone, Copy)]
enum ModKind {
    Ndis,
    Ipv4,
    Ipv6,
    Tcp,
    Udp,
}

fn identify_module(mod_id: &NpiModuleId) -> Option<ModKind> {
    if npi_module_eq(mod_id, &NPI_MS_NDIS_MODULEID) {
        Some(ModKind::Ndis)
    } else if npi_module_eq(mod_id, &NPI_MS_IPV4_MODULEID) {
        Some(ModKind::Ipv4)
    } else if npi_module_eq(mod_id, &NPI_MS_IPV6_MODULEID) {
        Some(ModKind::Ipv6)
    } else if npi_module_eq(mod_id, &NPI_MS_TCP_MODULEID) {
        Some(ModKind::Tcp)
    } else if npi_module_eq(mod_id, &NPI_MS_UDP_MODULEID) {
        Some(ModKind::Udp)
    } else {
        None
    }
}

fn table_sizes(kind: ModKind, table: u32) -> Option<[u32; 4]> {
    let sz = match (kind, table) {
        (ModKind::Ndis, NSI_NDIS_IFINFO_TABLE) => [8, 1092, 216, 600],
        (ModKind::Ndis, NSI_NDIS_INDEX_LUID_TABLE) => [4, 0, 0, 8],
        (ModKind::Ipv4 | ModKind::Ipv6, NSI_IP_COMPARTMENT_TABLE) => [4, 16, 16, 0],
        (ModKind::Ipv4 | ModKind::Ipv6, NSI_IP_ICMPSTATS_TABLE) => [0, 0, 2064, 0],
        (ModKind::Ipv4 | ModKind::Ipv6, NSI_IP_IPSTATS_TABLE) => [0, 0, 216, 4],
        (ModKind::Ipv4 | ModKind::Ipv6, NSI_IP_INTERFACE_TABLE) => [8, 240, 88, 32],
        (ModKind::Ipv4, NSI_IP_UNICAST_TABLE) => [16, 28, 8, 8],
        (ModKind::Ipv6, NSI_IP_UNICAST_TABLE) => [24, 28, 8, 8],
        (ModKind::Ipv4, NSI_IP_NEIGHBOUR_TABLE) => [24, 32, 16, 0],
        (ModKind::Ipv6, NSI_IP_NEIGHBOUR_TABLE) => [32, 32, 16, 0],
        (ModKind::Ipv4, NSI_IP_FORWARD_TABLE) => [48, 32, 20, 8],
        (ModKind::Ipv6, NSI_IP_FORWARD_TABLE) => [72, 32, 32, 8],
        (ModKind::Tcp, NSI_TCP_STATS_TABLE) => [2, 0, 104, 20],
        (ModKind::Tcp, NSI_TCP_ALL_TABLE | NSI_TCP_ESTAB_TABLE | NSI_TCP_LISTEN_TABLE) => [56, 0, 24, 32],
        (ModKind::Udp, NSI_UDP_STATS_TABLE) => [2, 0, 48, 0],
        (ModKind::Udp, NSI_UDP_ENDPOINT_TABLE) => [28, 0, 0, 32],
        _ => return None,
    };
    Some(sz)
}

unsafe extern "C" fn unix_nsi_enumerate_all_ex(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &mut *args.cast::<NsiEnumerateAllEx>() };
    if p.module.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(kind) = identify_module(unsafe { &*p.module }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let table = p.table as u32;
    let Some(expected) = table_sizes(kind, table) else {
        return STATUS_INVALID_PARAMETER;
    };
    let sizes = [p.key_size, p.rw_size, p.dynamic_size, p.static_size];
    let mut ptrs = [
        p.key_data.cast::<u8>(),
        p.rw_data.cast::<u8>(),
        p.dynamic_data.cast::<u8>(),
        p.static_data.cast::<u8>(),
    ];
    for i in 0..4 {
        if sizes[i] == 0 {
            ptrs[i] = ptr::null_mut();
        } else if sizes[i] != expected[i] {
            return STATUS_INVALID_PARAMETER;
        }
    }
    match (kind, table) {
        (ModKind::Ndis, NSI_NDIS_IFINFO_TABLE) => ndis_ifinfo_enum(
            ptrs[0], sizes[0], ptrs[1], sizes[1], ptrs[2], sizes[2], ptrs[3], sizes[3], &mut p.count,
        ),
        (ModKind::Ipv4, NSI_IP_INTERFACE_TABLE) => ip_interface_fill(
            AF_INET as u8, None, ptrs[0], sizes[0], ptrs[1], sizes[1], ptrs[2], sizes[2], ptrs[3], sizes[3], Some(&mut p.count),
        ),
        (ModKind::Ipv6, NSI_IP_INTERFACE_TABLE) => ip_interface_fill(
            AF_INET6 as u8, None, ptrs[0], sizes[0], ptrs[1], sizes[1], ptrs[2], sizes[2], ptrs[3], sizes[3], Some(&mut p.count),
        ),
        (ModKind::Ipv4, NSI_IP_UNICAST_TABLE) => ip_unicast_enum(
            AF_INET as u8, ptrs[0], sizes[0], ptrs[1], sizes[1], ptrs[2], sizes[2], ptrs[3], sizes[3], &mut p.count,
        ),
        (ModKind::Ipv6, NSI_IP_UNICAST_TABLE) => ip_unicast_enum(
            AF_INET6 as u8, ptrs[0], sizes[0], ptrs[1], sizes[1], ptrs[2], sizes[2], ptrs[3], sizes[3], &mut p.count,
        ),
        (ModKind::Ipv4, NSI_IP_NEIGHBOUR_TABLE) => ip_neighbour_enum(
            AF_INET as u8, ptrs[0], sizes[0], ptrs[1], sizes[1], ptrs[2], sizes[2], &mut p.count,
        ),
        (ModKind::Ipv6, NSI_IP_NEIGHBOUR_TABLE) => ip_neighbour_enum(
            AF_INET6 as u8, ptrs[0], sizes[0], ptrs[1], sizes[1], ptrs[2], sizes[2], &mut p.count,
        ),
        (ModKind::Ipv4, NSI_IP_FORWARD_TABLE) => ip_forward_enum(
            AF_INET as u8, ptrs[0], sizes[0], ptrs[1], sizes[1], ptrs[2], sizes[2], ptrs[3], sizes[3], &mut p.count,
        ),
        (ModKind::Ipv6, NSI_IP_FORWARD_TABLE) => ip_forward_enum(
            AF_INET6 as u8, ptrs[0], sizes[0], ptrs[1], sizes[1], ptrs[2], sizes[2], ptrs[3], sizes[3], &mut p.count,
        ),
        (ModKind::Tcp, NSI_TCP_ALL_TABLE) => tcp_conns_enum(
            0, ptrs[0], sizes[0], ptrs[2], sizes[2], ptrs[3], sizes[3], &mut p.count,
        ),
        (ModKind::Tcp, NSI_TCP_ESTAB_TABLE) => tcp_conns_enum(
            MIB_TCP_STATE_ESTAB, ptrs[0], sizes[0], ptrs[2], sizes[2], ptrs[3], sizes[3], &mut p.count,
        ),
        (ModKind::Tcp, NSI_TCP_LISTEN_TABLE) => tcp_conns_enum(
            MIB_TCP_STATE_LISTEN, ptrs[0], sizes[0], ptrs[2], sizes[2], ptrs[3], sizes[3], &mut p.count,
        ),
        (ModKind::Udp, NSI_UDP_ENDPOINT_TABLE) => {
            udp_endpoints_enum(ptrs[0], sizes[0], ptrs[3], sizes[3], &mut p.count)
        }
        _ => STATUS_INVALID_PARAMETER,
    }
}

unsafe extern "C" fn unix_nsi_get_all_parameters_ex(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &*args.cast::<NsiGetAllParametersEx>() };
    if p.module.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(kind) = identify_module(unsafe { &*p.module }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let table = p.table as u32;
    let Some(expected) = table_sizes(kind, table) else {
        return STATUS_INVALID_PARAMETER;
    };
    if p.key_size != expected[0] {
        return STATUS_INVALID_PARAMETER;
    }
    let rw = if p.rw_size == 0 {
        ptr::null_mut()
    } else if p.rw_size == expected[1] {
        p.rw_data.cast::<u8>()
    } else {
        return STATUS_INVALID_PARAMETER;
    };
    let dyn_p = if p.dynamic_size == 0 {
        ptr::null_mut()
    } else if p.dynamic_size == expected[2] {
        p.dynamic_data.cast::<u8>()
    } else {
        return STATUS_INVALID_PARAMETER;
    };
    let stat = if p.static_size == 0 {
        ptr::null_mut()
    } else if p.static_size == expected[3] {
        p.static_data.cast::<u8>()
    } else {
        return STATUS_INVALID_PARAMETER;
    };
    let key = p.key.cast::<u8>();

    match (kind, table) {
        (ModKind::Ndis, NSI_NDIS_IFINFO_TABLE) => {
            ndis_ifinfo_get_all(key, p.key_size, rw, p.rw_size, dyn_p, p.dynamic_size, stat, p.static_size)
        }
        (ModKind::Ipv4, NSI_IP_COMPARTMENT_TABLE) => ip_cmpt_get_all(AF_INET as u8, key, rw, dyn_p),
        (ModKind::Ipv6, NSI_IP_COMPARTMENT_TABLE) => ip_cmpt_get_all(AF_INET6 as u8, key, rw, dyn_p),
        (ModKind::Ipv4, NSI_IP_ICMPSTATS_TABLE) => ipv4_icmpstats_get_all(dyn_p),
        (ModKind::Ipv6, NSI_IP_ICMPSTATS_TABLE) => ipv6_icmpstats_get_all(dyn_p),
        (ModKind::Ipv4, NSI_IP_IPSTATS_TABLE) => ipv4_ipstats_get_all(dyn_p, stat),
        (ModKind::Ipv6, NSI_IP_IPSTATS_TABLE) => ipv6_ipstats_get_all(dyn_p, stat),
        (ModKind::Ipv4, NSI_IP_INTERFACE_TABLE) => {
            ip_interface_get_all(AF_INET as u8, key, rw, p.rw_size, dyn_p, p.dynamic_size, stat, p.static_size)
        }
        (ModKind::Ipv6, NSI_IP_INTERFACE_TABLE) => {
            ip_interface_get_all(AF_INET6 as u8, key, rw, p.rw_size, dyn_p, p.dynamic_size, stat, p.static_size)
        }
        (ModKind::Ipv4, NSI_IP_UNICAST_TABLE) => ip_unicast_get_all(AF_INET as u8, key, rw, dyn_p, stat),
        (ModKind::Ipv6, NSI_IP_UNICAST_TABLE) => ip_unicast_get_all(AF_INET6 as u8, key, rw, dyn_p, stat),
        (ModKind::Tcp, NSI_TCP_STATS_TABLE) => tcp_stats_get_all(key, dyn_p, stat),
        (ModKind::Udp, NSI_UDP_STATS_TABLE) => udp_stats_get_all(key, dyn_p),
        _ => STATUS_INVALID_PARAMETER,
    }
}

unsafe extern "C" fn unix_nsi_get_parameter_ex(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &*args.cast::<NsiGetParameterEx>() };
    if p.module.is_null() || p.param_type > 2 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(kind) = identify_module(unsafe { &*p.module }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let table = p.table as u32;
    let Some(expected) = table_sizes(kind, table) else {
        return STATUS_INVALID_PARAMETER;
    };
    if p.key_size != expected[0] {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(end) = p.data_offset.checked_add(p.data_size) else {
        return STATUS_INVALID_PARAMETER;
    };
    if end > expected[p.param_type + 1] {
        return STATUS_INVALID_PARAMETER;
    }
    match (kind, table) {
        (ModKind::Ndis, NSI_NDIS_IFINFO_TABLE) => ndis_ifinfo_get_param(
            p.key.cast::<u8>(),
            p.key_size,
            p.param_type as u32,
            p.data.cast::<u8>(),
            p.data_size,
            p.data_offset,
        ),
        (ModKind::Ndis, NSI_NDIS_INDEX_LUID_TABLE) => ndis_index_luid_get_param(
            p.key.cast::<u8>(),
            p.key_size,
            p.param_type as u32,
            p.data.cast::<u8>(),
            p.data_size,
            p.data_offset,
        ),
        _ => STATUS_INVALID_PARAMETER,
    }
}

unsafe extern "C" fn unix_nsi_get_notification(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fam) = netlink::sys::wait_addr_event() else {
        return STATUS_NOT_IMPLEMENTED;
    };
    let out = unsafe { &mut *args.cast::<NsiGetNotificationParams>() };
    out.module = if fam == AF_INET as u8 {
        NPI_MS_IPV4_MODULEID
    } else {
        NPI_MS_IPV6_MODULEID
    };
    out.table = NSI_IP_UNICAST_TABLE;
    STATUS_SUCCESS
}

/// Native `__wine_unix_call_funcs` table (`7` slots, no WoW64 table — matches Wine `nsi.c`).
#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; 7] = [
    icmp::icmp_get_reply,
    icmp::icmp_listen,
    icmp::icmp_send_echo,
    unix_nsi_enumerate_all_ex,
    unix_nsi_get_all_parameters_ex,
    unix_nsi_get_parameter_ex,
    unix_nsi_get_notification,
];
