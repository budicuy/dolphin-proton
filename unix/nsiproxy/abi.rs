//! Exact C-ABI structures, constants, and compile-time layout assertions for Wine `nsiproxy.so`.
//!
//! All struct sizes and offsets verified via `clang` against Wine C headers
//! (`include/wine/nsi.h`, `include/wine/server_protocol.h`, `include/wine/server.h`,
//! `include/ifdef.h`, `include/netiodef.h`, `dlls/nsiproxy.sys/nsiproxy_private.h`).

#![allow(dead_code)]

use core::ffi::c_void;
use core::mem::{align_of, offset_of, size_of};

pub type NtStatus = u32;

pub const STATUS_SUCCESS: NtStatus = 0x0000_0000;
pub const STATUS_TIMEOUT: NtStatus = 0x0000_0102;
pub const STATUS_PENDING: NtStatus = 0x0000_0103;
pub const STATUS_BUFFER_OVERFLOW: NtStatus = 0x8000_0005;
pub const STATUS_NO_MORE_ENTRIES: NtStatus = 0x8000_001A;
pub const STATUS_UNSUCCESSFUL: NtStatus = 0xC000_0001;
pub const STATUS_NOT_IMPLEMENTED: NtStatus = 0xC000_0002;
pub const STATUS_INVALID_PARAMETER: NtStatus = 0xC000_000D;
pub const STATUS_NO_MEMORY: NtStatus = 0xC000_0017;
pub const STATUS_ACCESS_DENIED: NtStatus = 0xC000_0022;
pub const STATUS_BUFFER_TOO_SMALL: NtStatus = 0xC000_0023;
pub const STATUS_OBJECT_NAME_NOT_FOUND: NtStatus = 0xC000_0034;
pub const STATUS_NOT_SUPPORTED: NtStatus = 0xC000_00BB;
pub const STATUS_INVALID_ADDRESS_COMPONENT: NtStatus = 0xC000_0207;
pub const STATUS_NOT_FOUND: NtStatus = 0xC000_0225;

pub const NSI_PARAM_TYPE_RW: u32 = 0;
pub const NSI_PARAM_TYPE_DYNAMIC: u32 = 1;
pub const NSI_PARAM_TYPE_STATIC: u32 = 2;

pub const NSI_NDIS_IFINFO_TABLE: u32 = 0;
pub const NSI_NDIS_INDEX_LUID_TABLE: u32 = 2;

pub const NSI_IP_COMPARTMENT_TABLE: u32 = 2;
pub const NSI_IP_ICMPSTATS_TABLE: u32 = 3;
pub const NSI_IP_IPSTATS_TABLE: u32 = 6;
pub const NSI_IP_INTERFACE_TABLE: u32 = 7;
pub const NSI_IP_UNICAST_TABLE: u32 = 10;
pub const NSI_IP_NEIGHBOUR_TABLE: u32 = 11;
pub const NSI_IP_FORWARD_TABLE: u32 = 16;

pub const NSI_TCP_STATS_TABLE: u32 = 0;
pub const NSI_TCP_ALL_TABLE: u32 = 3;
pub const NSI_TCP_ESTAB_TABLE: u32 = 4;
pub const NSI_TCP_LISTEN_TABLE: u32 = 5;

pub const NSI_UDP_STATS_TABLE: u32 = 0;
pub const NSI_UDP_ENDPOINT_TABLE: u32 = 1;

pub const MIT_GUID: u32 = 1;

pub const WS_AF_INET: u16 = 2;
pub const WS_AF_INET6: u16 = 23;

pub const AF_INET: i32 = 2;
pub const AF_INET6: i32 = 10;
pub const AF_NETLINK: i32 = 16;

pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_RAW: i32 = 3;
pub const NETLINK_ROUTE: i32 = 0;

pub const IPPROTO_IP: i32 = 0;
pub const IPPROTO_ICMP: i32 = 1;
pub const IPPROTO_IPV6: i32 = 41;
pub const IPPROTO_ICMPV6: i32 = 58;
pub const SOL_SOCKET: i32 = 1;
pub const SO_REUSEADDR: i32 = 2;

pub const IP_TOS: i32 = 1;
pub const IP_TTL: i32 = 2;
pub const IP_RECVERR: i32 = 11;
pub const IP_RECVTTL: i32 = 12;
pub const IP_RECVTOS: i32 = 13;
pub const IPV6_UNICAST_HOPS: i32 = 16;
pub const IPV6_RECVERR: i32 = 25;

pub const MSG_ERRQUEUE: i32 = 0x2000;
pub const SO_EE_ORIGIN_ICMP: u8 = 2;
pub const SO_EE_ORIGIN_ICMP6: u8 = 3;

pub const POLLIN: i16 = 1;
pub const POLLERR: i16 = 8;

pub const O_RDONLY: i32 = 0;
pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const EHOSTUNREACH: i32 = 113;

pub const SIOCGIFFLAGS: u64 = 0x8913;
pub const SIOCGIFMTU: u64 = 0x8921;
pub const SIOCGIWNAME: u64 = 0x8B01;

pub const IFF_UP: u32 = 1;
pub const IFF_LOOPBACK: u32 = 8;
pub const IFF_POINTOPOINT: u32 = 16;
pub const IFF_RUNNING: u32 = 64;
pub const IFF_DORMANT: u32 = 0x2_0000;

pub const ARPHRD_ETHER: u16 = 1;
pub const ARPHRD_IEEE802: u16 = 6;
pub const ARPHRD_SLIP: u16 = 256;
pub const ARPHRD_PPP: u16 = 512;
pub const ARPHRD_LOOPBACK: u16 = 772;
pub const ARPHRD_FDDI: u16 = 774;
pub const ARPHRD_IEEE802_TR: u16 = 800;

pub const MIB_IF_TYPE_OTHER: u32 = 1;
pub const MIB_IF_TYPE_ETHERNET: u32 = 6;
pub const MIB_IF_TYPE_TOKENRING: u32 = 9;
pub const MIB_IF_TYPE_FDDI: u32 = 15;
pub const MIB_IF_TYPE_PPP: u32 = 23;
pub const MIB_IF_TYPE_LOOPBACK: u32 = 24;
pub const MIB_IF_TYPE_SLIP: u32 = 28;
pub const IF_TYPE_IEEE80211: u32 = 71;

pub const MIB_IF_ADMIN_STATUS_UP: u32 = 1;

pub const IF_OPER_STATUS_UP: u32 = 1;
pub const IF_OPER_STATUS_DOWN: u32 = 2;
pub const IF_OPER_STATUS_UNKNOWN: u32 = 4;
pub const IF_OPER_STATUS_DORMANT: u32 = 5;

pub const IF_OPER_UNKNOWN: u8 = 0;
pub const IF_OPER_DOWN: u8 = 2;
pub const IF_OPER_DORMANT: u8 = 5;
pub const IF_OPER_UP: u8 = 6;

pub const MEDIA_CONNECT_STATE_UNKNOWN: u32 = 0;
pub const MEDIA_CONNECT_STATE_CONNECTED: u32 = 1;
pub const MEDIA_CONNECT_STATE_DISCONNECTED: u32 = 2;

pub const NET_IF_ACCESS_LOOPBACK: u32 = 1;
pub const NET_IF_ACCESS_BROADCAST: u32 = 2;
pub const NET_IF_CONNECTION_DEDICATED: u32 = 1;

pub const NLNS_UNREACHABLE: u32 = 0;
pub const NLNS_INCOMPLETE: u32 = 1;
pub const NLNS_PROBE: u32 = 2;
pub const NLNS_DELAY: u32 = 3;
pub const NLNS_STALE: u32 = 4;
pub const NLNS_REACHABLE: u32 = 5;
pub const NLNS_PERMANENT: u32 = 6;

pub const MIB_IPPROTO_LOCAL: u32 = 2;
pub const MIB_IPPROTO_NETMGMT: u32 = 3;
pub const NLRO_MANUAL: u32 = 0;

pub const IP_PREFIX_ORIGIN_MANUAL: u32 = 1;
pub const IP_PREFIX_ORIGIN_DHCP: u32 = 3;
pub const IP_SUFFIX_ORIGIN_MANUAL: u32 = 1;
pub const IP_SUFFIX_ORIGIN_DHCP: u32 = 3;
pub const IP_DAD_STATE_PREFERRED: u32 = 4;

pub const LINK_LOCAL_DELAYED: u32 = 1;
pub const LINK_LOCAL_ALWAYS_ON: u32 = 2;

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

pub const ICMP4_ECHO_REPLY: u8 = 0;
pub const ICMP4_DST_UNREACH: u8 = 3;
pub const ICMP4_SOURCE_QUENCH: u8 = 4;
pub const ICMP4_REDIRECT: u8 = 5;
pub const ICMP4_ECHO_REQUEST: u8 = 8;
pub const ICMP4_TIME_EXCEEDED: u8 = 11;
pub const ICMP4_PARAM_PROB: u8 = 12;
pub const ICMP4_TIMESTAMP_REQUEST: u8 = 13;
pub const ICMP4_TIMESTAMP_REPLY: u8 = 14;
pub const ICMP4_MASK_REQUEST: u8 = 17;
pub const ICMP4_MASK_REPLY: u8 = 18;

pub const ICMP6_DST_UNREACH: u8 = 1;
pub const ICMP6_PACKET_TOO_BIG: u8 = 2;
pub const ICMP6_TIME_EXCEEDED: u8 = 3;
pub const ICMP6_PARAM_PROB: u8 = 4;
pub const ICMP6_ECHO_REQUEST: u8 = 128;
pub const ICMP6_ECHO_REPLY: u8 = 129;
pub const ICMP6_MEMBERSHIP_QUERY: u8 = 130;
pub const ICMP6_MEMBERSHIP_REPORT: u8 = 131;
pub const ICMP6_MEMBERSHIP_REDUCTION: u8 = 132;
pub const ND_ROUTER_SOLICIT: u8 = 133;
pub const ND_ROUTER_ADVERT: u8 = 134;
pub const ND_NEIGHBOR_SOLICIT: u8 = 135;
pub const ND_NEIGHBOR_ADVERT: u8 = 136;
pub const ND_REDIRECT: u8 = 137;
pub const ICMP6_V2_MEMBERSHIP_REPORT: u8 = 143;

pub const IP_STATUS_BASE: u32 = 11000;
pub const IP_SUCCESS: u32 = 0;
pub const IP_DEST_NET_UNREACHABLE: u32 = IP_STATUS_BASE + 2;
pub const IP_DEST_HOST_UNREACHABLE: u32 = IP_STATUS_BASE + 3;
pub const IP_DEST_PROT_UNREACHABLE: u32 = IP_STATUS_BASE + 4;
pub const IP_DEST_PORT_UNREACHABLE: u32 = IP_STATUS_BASE + 5;
pub const IP_PACKET_TOO_BIG: u32 = IP_STATUS_BASE + 9;
pub const IP_REQ_TIMED_OUT: u32 = IP_STATUS_BASE + 10;
pub const IP_BAD_ROUTE: u32 = IP_STATUS_BASE + 12;
pub const IP_TTL_EXPIRED_TRANSIT: u32 = IP_STATUS_BASE + 13;
pub const IP_TTL_EXPIRED_REASSEM: u32 = IP_STATUS_BASE + 14;
pub const IP_PARAM_PROBLEM: u32 = IP_STATUS_BASE + 15;
pub const IP_SOURCE_QUENCH: u32 = IP_STATUS_BASE + 16;
pub const IP_GENERAL_FAILURE: u32 = IP_STATUS_BASE + 50;

pub const IP_DEST_NO_ROUTE: u32 = IP_STATUS_BASE + 2;
pub const IP_DEST_ADDR_UNREACHABLE: u32 = IP_STATUS_BASE + 3;
pub const IP_DEST_PROHIBITED: u32 = IP_STATUS_BASE + 4;
pub const IP_HOP_LIMIT_EXCEEDED: u32 = IP_STATUS_BASE + 13;
pub const IP_REASSEMBLY_TIME_EXCEEDED: u32 = IP_STATUS_BASE + 14;
pub const IP_PARAMETER_PROBLEM: u32 = IP_STATUS_BASE + 15;
pub const IP_DEST_UNREACHABLE: u32 = IP_STATUS_BASE + 40;
pub const IP_TIME_EXCEEDED: u32 = IP_STATUS_BASE + 41;
pub const IP_BAD_HEADER: u32 = IP_STATUS_BASE + 42;
pub const IP_ICMP_ERROR: u32 = IP_STATUS_BASE + 44;
pub const IP_DEST_SCOPE_MISMATCH: u32 = IP_STATUS_BASE + 45;

pub const IFNAMSIZ: usize = 16;
pub const IF_MAX_STRING_SIZE: usize = 256;
pub const IF_MAX_PHYS_ADDRESS_LENGTH: usize = 32;
pub const SCOPE_LEVEL_COUNT: usize = 16;

pub const SYSTEM_TIMEOFDAY_INFORMATION_CLASS: u32 = 3;
pub const REQ_GET_TCP_CONNECTIONS: u32 = 239;
pub const REQ_GET_UDP_ENDPOINTS: u32 = 240;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn zeroed() -> Self {
        Self {
            data1: 0,
            data2: 0,
            data3: 0,
            data4: [0; 8],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NpiModuleId {
    pub length: u16,
    pub _pad: u16,
    pub module_type: u32,
    pub guid: Guid,
}

const fn ms_module_id(n: u32) -> NpiModuleId {
    NpiModuleId {
        length: 24,
        _pad: 0,
        module_type: MIT_GUID,
        guid: Guid {
            data1: 0xEB00_4A00 + n,
            data2: 0x9B1A,
            data3: 0x11D4,
            data4: [0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xBC],
        },
    }
}

pub const NPI_MS_IPV4_MODULEID: NpiModuleId = ms_module_id(0x00);
pub const NPI_MS_IPV6_MODULEID: NpiModuleId = ms_module_id(0x01);
pub const NPI_MS_UDP_MODULEID: NpiModuleId = ms_module_id(0x02);
pub const NPI_MS_TCP_MODULEID: NpiModuleId = ms_module_id(0x03);
pub const NPI_MS_NDIS_MODULEID: NpiModuleId = ms_module_id(0x11);

pub fn npi_module_eq(a: &NpiModuleId, b: &NpiModuleId) -> bool {
    a.length == b.length
        && a.module_type == b.module_type
        && a.module_type == MIT_GUID
        && a.guid == b.guid
}

#[inline]
pub const fn make_net_luid(if_type: u32, index: u32) -> u64 {
    ((if_type as u64 & 0xFFFF) << 48) | ((index as u64 & 0x00FF_FFFF) << 24)
}

#[inline]
pub const fn net_luid_if_type(luid: u64) -> u32 {
    ((luid >> 48) & 0xFFFF) as u32
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IfCountedString {
    pub length: u16,
    pub string: [u16; IF_MAX_STRING_SIZE + 1],
}

impl IfCountedString {
    pub const fn zeroed() -> Self {
        Self {
            length: 0,
            string: [0; IF_MAX_STRING_SIZE + 1],
        }
    }

    pub fn set_ascii_or_utf8(&mut self, bytes: &[u8]) {
        self.length = 0;
        self.string = [0; IF_MAX_STRING_SIZE + 1];
        let mut out_len = 0usize;
        let mut i = 0usize;
        while i < bytes.len() && out_len < IF_MAX_STRING_SIZE {
            let b = bytes[i];
            if b == 0 {
                break;
            }
            if b < 0x80 {
                self.string[out_len] = b as u16;
                out_len += 1;
                i += 1;
            } else {
                // Minimal UTF-8 decode for interface names.
                let (cp, adv) = if b & 0xE0 == 0xC0 && i + 1 < bytes.len() {
                    ((((b & 0x1F) as u32) << 6) | ((bytes[i + 1] & 0x3F) as u32), 2)
                } else if b & 0xF0 == 0xE0 && i + 2 < bytes.len() {
                    (
                        (((b & 0x0F) as u32) << 12)
                            | (((bytes[i + 1] & 0x3F) as u32) << 6)
                            | ((bytes[i + 2] & 0x3F) as u32),
                        3,
                    )
                } else {
                    (b as u32, 1)
                };
                self.string[out_len] = if cp <= 0xFFFF { cp as u16 } else { b'?' as u16 };
                out_len += 1;
                i += adv;
            }
        }
        self.length = (out_len * 2) as u16;
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IfPhysicalAddress {
    pub length: u16,
    pub address: [u8; IF_MAX_PHYS_ADDRESS_LENGTH],
}

impl IfPhysicalAddress {
    pub const fn zeroed() -> Self {
        Self {
            length: 0,
            address: [0; IF_MAX_PHYS_ADDRESS_LENGTH],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrIn4 {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: [u8; 4],
    pub sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrIn6 {
    pub sin6_family: u16,
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union SockAddrInet {
    pub ipv4: SockAddrIn4,
    pub ipv6: SockAddrIn6,
    pub si_family: u16,
}

impl SockAddrInet {
    pub const fn zeroed() -> Self {
        Self {
            ipv6: SockAddrIn6 {
                sin6_family: 0,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: [0; 16],
                sin6_scope_id: 0,
            },
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiNdisIfinfoRw {
    pub network_guid: Guid,
    pub admin_status: u32,
    pub alias: IfCountedString,
    pub phys_addr: IfPhysicalAddress,
    pub pad: u16,
    pub name2: IfCountedString,
    pub unk: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiNdisIfinfoDynamic {
    pub oper_status: u32,
    pub flags: u32,
    pub media_conn_state: u32,
    pub unk: u32,
    pub mtu: u32,
    pub _pad: u32,
    pub xmit_speed: u64,
    pub rcv_speed: u64,
    pub unk2: [u64; 3],
    pub in_discards: u64,
    pub in_errors: u64,
    pub in_octets: u64,
    pub in_ucast_pkts: u64,
    pub in_mcast_pkts: u64,
    pub in_bcast_pkts: u64,
    pub out_octets: u64,
    pub out_ucast_pkts: u64,
    pub out_mcast_pkts: u64,
    pub out_bcast_pkts: u64,
    pub out_errors: u64,
    pub out_discards: u64,
    pub in_ucast_octs: u64,
    pub in_mcast_octs: u64,
    pub in_bcast_octs: u64,
    pub out_ucast_octs: u64,
    pub out_mcast_octs: u64,
    pub out_bcast_octs: u64,
    pub unk4: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiNdisIfinfoStatic {
    pub if_index: u32,
    pub descr: IfCountedString,
    pub if_type: u32,
    pub access_type: u32,
    pub unk: u32,
    pub conn_type: u32,
    pub if_guid: Guid,
    pub conn_present: u16,
    pub perm_phys_addr: IfPhysicalAddress,
    pub flags: u32,
    pub media_type: u32,
    pub phys_medium_type: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiIpCmptRw {
    pub not_forwarding: u32,
    pub unk: u32,
    pub default_ttl: u32,
    pub unk2: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiIpCmptDynamic {
    pub num_ifs: u32,
    pub num_routes: u32,
    pub unk: u32,
    pub num_addrs: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiIpIcmpstatsDynamic {
    pub in_msgs: u32,
    pub in_errors: u32,
    pub in_type_counts: [u32; 256],
    pub out_msgs: u32,
    pub out_errors: u32,
    pub out_type_counts: [u32; 256],
}

impl NsiIpIcmpstatsDynamic {
    pub const fn zeroed() -> Self {
        Self {
            in_msgs: 0,
            in_errors: 0,
            in_type_counts: [0; 256],
            out_msgs: 0,
            out_errors: 0,
            out_type_counts: [0; 256],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiIpIpstatsDynamic {
    pub unk: [u32; 4],
    pub in_recv: u64,
    pub in_octets: u64,
    pub fwd_dgrams: u64,
    pub in_delivers: u64,
    pub out_reqs: u64,
    pub unk2: u64,
    pub unk3: u64,
    pub out_octets: u64,
    pub unk4: [u64; 6],
    pub in_hdr_errs: u64,
    pub in_addr_errs: u32,
    pub in_unk_protos: u32,
    pub unk5: u32,
    pub reasm_reqds: u32,
    pub reasm_oks: u32,
    pub reasm_fails: u32,
    pub in_discards: u32,
    pub out_no_routes: u32,
    pub out_discards: u32,
    pub routing_discards: u32,
    pub frag_oks: u32,
    pub frag_fails: u32,
    pub frag_creates: u32,
    pub unk6: [u32; 7],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiIpIpstatsStatic {
    pub reasm_timeout: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiIpInterfaceKey {
    pub luid: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiIpInterfaceRw {
    pub unk1: [u32; 5],
    pub router_discovery_behaviour: u32,
    pub unk2: u32,
    pub metric: u32,
    pub base_reachable_time: u32,
    pub retransmit_time: u32,
    pub path_mtu_discovery_timeout: u32,
    pub dad_transmits: u32,
    pub link_local_address_behavior: u32,
    pub link_local_address_timeout: u32,
    pub zone_indices: [u32; SCOPE_LEVEL_COUNT],
    pub mtu: u32,
    pub site_prefix_len: u32,
    pub unk3: [u32; 28],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiIpInterfaceDynamic {
    pub if_index: u32,
    pub unk1: u32,
    pub supports_wakeup_patterns: u32,
    pub reachable_time: u32,
    pub connected: u32,
    pub unk2: [u32; 3],
    pub transmit_offload: u32,
    pub unk3: [u32; 13],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiIpInterfaceStatic {
    pub unk: [u32; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiIpv4UnicastKey {
    pub luid: u64,
    pub addr: [u8; 4],
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiIpv6UnicastKey {
    pub luid: u64,
    pub addr: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiIpUnicastRw {
    pub preferred_lifetime: u32,
    pub valid_lifetime: u32,
    pub prefix_origin: u32,
    pub suffix_origin: u32,
    pub on_link_prefix: u32,
    pub unk: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiIpUnicastDynamic {
    pub scope_id: u32,
    pub dad_state: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiIpUnicastStatic {
    pub creation_time: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiIpv4NeighbourKey {
    pub luid: u64,
    pub luid2: u64,
    pub addr: [u8; 4],
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiIpv6NeighbourKey {
    pub luid: u64,
    pub luid2: u64,
    pub addr: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiIpNeighbourRw {
    pub phys_addr: [u8; IF_MAX_PHYS_ADDRESS_LENGTH],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiIpNeighbourDynamic {
    pub state: u32,
    pub time: u32,
    pub is_router: u8,
    pub is_unreachable: u8,
    pub phys_addr_len: u16,
    pub unk: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiIpv4ForwardKey {
    pub unk: u32,
    pub prefix: [u8; 4],
    pub prefix_len: u8,
    pub unk2: [u8; 3],
    pub unk3: [u32; 3],
    pub luid: u64,
    pub luid2: u64,
    pub next_hop: [u8; 4],
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiIpv6ForwardKey {
    pub unk: u32,
    pub prefix: [u8; 16],
    pub prefix_len: u8,
    pub unk2: [u8; 3],
    pub unk3: [u32; 3],
    pub pad: u32,
    pub luid: u64,
    pub luid2: u64,
    pub next_hop: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiIpForwardRw {
    pub site_prefix_len: u32,
    pub valid_lifetime: u32,
    pub preferred_lifetime: u32,
    pub metric: u32,
    pub protocol: u32,
    pub loopback: u8,
    pub autoconf: u8,
    pub publish: u8,
    pub immortal: u8,
    pub unk: [u8; 4],
    pub unk2: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiIpv4ForwardDynamic {
    pub age: u32,
    pub unk: [u32; 3],
    pub addr2: [u8; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiIpv6ForwardDynamic {
    pub age: u32,
    pub unk: [u32; 3],
    pub addr2: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiIpForwardStatic {
    pub origin: u32,
    pub if_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiTcpStatsDynamic {
    pub active_opens: u32,
    pub passive_opens: u32,
    pub attempt_fails: u32,
    pub est_rsts: u32,
    pub cur_est: u32,
    pub pad: u32,
    pub in_segs: u64,
    pub out_segs: u64,
    pub retrans_segs: u32,
    pub out_rsts: u32,
    pub in_errs: u32,
    pub num_conns: u32,
    pub unk: [u32; 12],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiTcpStatsStatic {
    pub rto_algo: u32,
    pub rto_min: u32,
    pub rto_max: u32,
    pub max_conns: u32,
    pub unk: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiTcpConnKey {
    pub local: SockAddrInet,
    pub remote: SockAddrInet,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiTcpConnDynamic {
    pub state: u32,
    pub unk: [u32; 5],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiTcpConnStatic {
    pub unk: [u32; 3],
    pub pid: u32,
    pub create_time: u64,
    pub mod_info: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiUdpStatsDynamic {
    pub in_dgrams: u64,
    pub no_ports: u32,
    pub in_errs: u32,
    pub out_dgrams: u64,
    pub num_addrs: u32,
    pub unk: [u32; 5],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NsiUdpEndpointKey {
    pub local: SockAddrInet,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NsiUdpEndpointStatic {
    pub pid: u32,
    pub unk: u32,
    pub create_time: u64,
    pub flags: u32,
    pub unk2: u32,
    pub mod_info: u64,
}

#[repr(C)]
pub struct NsiEnumerateAllEx {
    pub unknown: [*mut c_void; 2],
    pub module: *const NpiModuleId,
    pub table: usize,
    pub first_arg: u32,
    pub second_arg: u32,
    pub key_data: *mut c_void,
    pub key_size: u32,
    pub rw_data: *mut c_void,
    pub rw_size: u32,
    pub dynamic_data: *mut c_void,
    pub dynamic_size: u32,
    pub static_data: *mut c_void,
    pub static_size: u32,
    pub count: usize,
}

#[repr(C)]
pub struct NsiGetAllParametersEx {
    pub unknown: [*mut c_void; 2],
    pub module: *const NpiModuleId,
    pub table: usize,
    pub first_arg: u32,
    pub unknown2: u32,
    pub key: *const c_void,
    pub key_size: u32,
    pub rw_data: *mut c_void,
    pub rw_size: u32,
    pub dynamic_data: *mut c_void,
    pub dynamic_size: u32,
    pub static_data: *mut c_void,
    pub static_size: u32,
}

#[repr(C)]
pub struct NsiGetParameterEx {
    pub unknown: [*mut c_void; 2],
    pub module: *const NpiModuleId,
    pub table: usize,
    pub first_arg: u32,
    pub unknown2: u32,
    pub key: *const c_void,
    pub key_size: u32,
    pub param_type: usize,
    pub data: *mut c_void,
    pub data_size: u32,
    pub data_offset: u32,
}

#[repr(C)]
pub struct NsiGetNotificationParams {
    pub module: NpiModuleId,
    pub table: u32,
}

#[repr(C)]
pub struct IcmpGetReplyParams {
    pub handle: u32,
    pub reply: *mut c_void,
    pub user_reply_ptr: u64,
    pub bits: u32,
    pub reply_len: u32,
}

#[repr(C)]
pub struct IcmpSendEchoParams {
    pub src: *const SockAddrInet,
    pub dst: *const SockAddrInet,
    pub request: *const u8,
    pub reply: *mut c_void,
    pub request_size: u32,
    pub reply_len: u32,
    pub bits: u8,
    pub ttl: u8,
    pub tos: u8,
    pub _pad: u8,
    pub hop_limit: i32,
    pub completion_event: *mut c_void,
    pub handle: *mut u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IcmpEchoReplyOpts32 {
    pub ttl: u8,
    pub tos: u8,
    pub flags: u8,
    pub options_size: u8,
    pub options_ptr: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IcmpEchoReply32 {
    pub addr: u32,
    pub status: u32,
    pub round_trip_time: u32,
    pub data_size: u16,
    pub num_of_pkts: u16,
    pub data_ptr: u32,
    pub opts: IcmpEchoReplyOpts32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IcmpEchoReplyOpts64 {
    pub ttl: u8,
    pub tos: u8,
    pub flags: u8,
    pub options_size: u8,
    pub _pad: u32,
    pub options_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IcmpEchoReply64 {
    pub addr: u32,
    pub status: u32,
    pub round_trip_time: u32,
    pub data_size: u16,
    pub num_of_pkts: u16,
    pub data_ptr: u64,
    pub opts: IcmpEchoReplyOpts64,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct Ipv6AddressEx {
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IcmpV6EchoReplyExact {
    pub address: Ipv6AddressEx,
    pub _pad: u16,
    pub status: u32,
    pub round_trip_time: u32,
}

#[repr(C)]
pub struct ServerIovec {
    pub ptr: *const c_void,
    pub size: u32,
    pub _pad: u32,
}

#[repr(C)]
pub struct ServerRequestInfo {
    pub u: [u8; 64],
    pub data_count: u32,
    pub _pad0: u32,
    pub reply_data: *mut c_void,
    pub data: [ServerIovec; 5],
    pub name: *const u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SystemTimeOfDayInformation {
    pub boot_time: u64,
    pub _rest: [u8; 40],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TcpConnectionRaw {
    pub bytes: [u8; 60],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UdpEndpointRaw {
    pub bytes: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinuxSockAddrNl {
    pub nl_family: u16,
    pub nl_pad: u16,
    pub nl_pid: u32,
    pub nl_groups: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinuxSockAddrIn {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: [u8; 4],
    pub sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinuxSockAddrIn6 {
    pub sin6_family: u16,
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinuxSockAddrStorage {
    pub ss_family: u16,
    pub _pad: [u8; 126],
}

#[repr(C)]
pub struct LinuxIovec {
    pub iov_base: *mut c_void,
    pub iov_len: usize,
}

#[repr(C)]
pub struct LinuxMsghdr {
    pub msg_name: *mut c_void,
    pub msg_namelen: u32,
    pub _pad0: u32,
    pub msg_iov: *mut LinuxIovec,
    pub msg_iovlen: usize,
    pub msg_control: *mut c_void,
    pub msg_controllen: usize,
    pub msg_flags: i32,
    pub _pad1: i32,
}

#[repr(C)]
pub struct LinuxCmsghdr {
    pub cmsg_len: usize,
    pub cmsg_level: i32,
    pub cmsg_type: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinuxSockExtendedErr {
    pub ee_errno: u32,
    pub ee_origin: u8,
    pub ee_type: u8,
    pub ee_code: u8,
    pub ee_pad: u8,
    pub ee_info: u32,
    pub ee_data: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinuxPollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

// Compile-time layout assertions matching clang probe against Wine headers.
const _: () = {
    assert!(size_of::<NpiModuleId>() == 24);
    assert!(offset_of!(NpiModuleId, module_type) == 4);
    assert!(offset_of!(NpiModuleId, guid) == 8);
    assert!(size_of::<IfCountedString>() == 516);
    assert!(size_of::<IfPhysicalAddress>() == 34);
    assert!(size_of::<SockAddrInet>() == 28);
    assert!(size_of::<NsiNdisIfinfoRw>() == 1092);
    assert!(offset_of!(NsiNdisIfinfoRw, alias) == 20);
    assert!(offset_of!(NsiNdisIfinfoRw, phys_addr) == 536);
    assert!(offset_of!(NsiNdisIfinfoRw, name2) == 572);
    assert!(offset_of!(NsiNdisIfinfoRw, unk) == 1088);
    assert!(size_of::<NsiNdisIfinfoDynamic>() == 216);
    assert!(offset_of!(NsiNdisIfinfoDynamic, mtu) == 16);
    assert!(offset_of!(NsiNdisIfinfoDynamic, xmit_speed) == 24);
    assert!(offset_of!(NsiNdisIfinfoDynamic, in_discards) == 64);
    assert!(offset_of!(NsiNdisIfinfoDynamic, out_discards) == 152);
    assert!(size_of::<NsiNdisIfinfoStatic>() == 600);
    assert!(offset_of!(NsiNdisIfinfoStatic, if_type) == 520);
    assert!(offset_of!(NsiNdisIfinfoStatic, if_guid) == 536);
    assert!(offset_of!(NsiNdisIfinfoStatic, perm_phys_addr) == 554);
    assert!(offset_of!(NsiNdisIfinfoStatic, flags) == 588);
    assert!(size_of::<NsiIpCmptRw>() == 16);
    assert!(size_of::<NsiIpCmptDynamic>() == 16);
    assert!(size_of::<NsiIpIcmpstatsDynamic>() == 2064);
    assert!(size_of::<NsiIpIpstatsDynamic>() == 216);
    assert!(offset_of!(NsiIpIpstatsDynamic, in_recv) == 16);
    assert!(offset_of!(NsiIpIpstatsDynamic, in_hdr_errs) == 128);
    assert!(offset_of!(NsiIpIpstatsDynamic, in_addr_errs) == 136);
    assert!(offset_of!(NsiIpIpstatsDynamic, frag_creates) == 184);
    assert!(size_of::<NsiIpIpstatsStatic>() == 4);
    assert!(size_of::<NsiIpInterfaceKey>() == 8);
    assert!(size_of::<NsiIpInterfaceRw>() == 240);
    assert!(offset_of!(NsiIpInterfaceRw, base_reachable_time) == 32);
    assert!(offset_of!(NsiIpInterfaceRw, dad_transmits) == 44);
    assert!(offset_of!(NsiIpInterfaceRw, zone_indices) == 56);
    assert!(offset_of!(NsiIpInterfaceRw, mtu) == 120);
    assert!(offset_of!(NsiIpInterfaceRw, site_prefix_len) == 124);
    assert!(size_of::<NsiIpInterfaceDynamic>() == 88);
    assert!(offset_of!(NsiIpInterfaceDynamic, reachable_time) == 12);
    assert!(offset_of!(NsiIpInterfaceDynamic, connected) == 16);
    assert!(offset_of!(NsiIpInterfaceDynamic, transmit_offload) == 32);
    assert!(size_of::<NsiIpInterfaceStatic>() == 32);
    assert!(size_of::<NsiIpv4UnicastKey>() == 16);
    assert!(size_of::<NsiIpv6UnicastKey>() == 24);
    assert!(size_of::<NsiIpUnicastRw>() == 28);
    assert!(size_of::<NsiIpUnicastDynamic>() == 8);
    assert!(size_of::<NsiIpUnicastStatic>() == 8);
    assert!(size_of::<NsiIpv4NeighbourKey>() == 24);
    assert!(size_of::<NsiIpv6NeighbourKey>() == 32);
    assert!(size_of::<NsiIpNeighbourRw>() == 32);
    assert!(size_of::<NsiIpNeighbourDynamic>() == 16);
    assert!(offset_of!(NsiIpNeighbourDynamic, phys_addr_len) == 10);
    assert!(size_of::<NsiIpv4ForwardKey>() == 48);
    assert!(offset_of!(NsiIpv4ForwardKey, luid) == 24);
    assert!(offset_of!(NsiIpv4ForwardKey, next_hop) == 40);
    assert!(size_of::<NsiIpv6ForwardKey>() == 72);
    assert!(offset_of!(NsiIpv6ForwardKey, prefix_len) == 20);
    assert!(offset_of!(NsiIpv6ForwardKey, luid) == 40);
    assert!(offset_of!(NsiIpv6ForwardKey, next_hop) == 56);
    assert!(size_of::<NsiIpForwardRw>() == 32);
    assert!(size_of::<NsiIpv4ForwardDynamic>() == 20);
    assert!(size_of::<NsiIpv6ForwardDynamic>() == 32);
    assert!(size_of::<NsiIpForwardStatic>() == 8);
    assert!(size_of::<NsiTcpStatsDynamic>() == 104);
    assert!(offset_of!(NsiTcpStatsDynamic, in_segs) == 24);
    assert!(offset_of!(NsiTcpStatsDynamic, out_segs) == 32);
    assert!(offset_of!(NsiTcpStatsDynamic, retrans_segs) == 40);
    assert!(size_of::<NsiTcpStatsStatic>() == 20);
    assert!(size_of::<NsiTcpConnKey>() == 56);
    assert!(size_of::<NsiTcpConnDynamic>() == 24);
    assert!(size_of::<NsiTcpConnStatic>() == 32);
    assert!(size_of::<NsiUdpStatsDynamic>() == 48);
    assert!(offset_of!(NsiUdpStatsDynamic, out_dgrams) == 16);
    assert!(offset_of!(NsiUdpStatsDynamic, num_addrs) == 24);
    assert!(size_of::<NsiUdpEndpointKey>() == 28);
    assert!(size_of::<NsiUdpEndpointStatic>() == 32);
    assert!(size_of::<NsiEnumerateAllEx>() == 112);
    assert!(offset_of!(NsiEnumerateAllEx, module) == 16);
    assert!(offset_of!(NsiEnumerateAllEx, count) == 104);
    assert!(size_of::<NsiGetAllParametersEx>() == 104);
    assert!(size_of::<NsiGetParameterEx>() == 80);
    assert!(offset_of!(NsiGetParameterEx, data_offset) == 76);
    assert!(size_of::<NsiGetNotificationParams>() == 28);
    assert!(size_of::<IcmpGetReplyParams>() == 32);
    assert!(size_of::<IcmpSendEchoParams>() == 64);
    assert!(offset_of!(IcmpSendEchoParams, hop_limit) == 44);
    assert!(offset_of!(IcmpSendEchoParams, completion_event) == 48);
    assert!(offset_of!(IcmpSendEchoParams, handle) == 56);
    assert!(size_of::<IcmpEchoReply32>() == 28);
    assert!(size_of::<IcmpEchoReply64>() == 40);
    assert!(offset_of!(IcmpEchoReply64, data_ptr) == 16);
    assert!(offset_of!(IcmpEchoReply64, opts) == 24);
    assert!(size_of::<Ipv6AddressEx>() == 26);
    assert!(align_of::<Ipv6AddressEx>() == 1);
    assert!(offset_of!(Ipv6AddressEx, sin6_flowinfo) == 2);
    assert!(offset_of!(Ipv6AddressEx, sin6_addr) == 6);
    assert!(offset_of!(Ipv6AddressEx, sin6_scope_id) == 22);
    assert!(size_of::<IcmpV6EchoReplyExact>() == 36);
    assert!(offset_of!(IcmpV6EchoReplyExact, status) == 28);
    assert!(offset_of!(IcmpV6EchoReplyExact, round_trip_time) == 32);
    assert!(size_of::<ServerRequestInfo>() == 168);
    assert!(offset_of!(ServerRequestInfo, data_count) == 64);
    assert!(offset_of!(ServerRequestInfo, reply_data) == 72);
    assert!(offset_of!(ServerRequestInfo, data) == 80);
    assert!(offset_of!(ServerRequestInfo, name) == 160);
    assert!(size_of::<SystemTimeOfDayInformation>() == 48);
    assert!(size_of::<LinuxSockAddrNl>() == 12);
    assert!(size_of::<LinuxSockAddrStorage>() == 128);
    assert!(size_of::<LinuxMsghdr>() == 56);
    assert!(size_of::<LinuxCmsghdr>() == 16);
    assert!(size_of::<LinuxSockExtendedErr>() == 16);
    assert!(size_of::<LinuxPollFd>() == 8);
};
