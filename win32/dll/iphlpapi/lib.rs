//! `#![no_std]` Wine-builtin `iphlpapi.dll` for Dolphin Proton.
//!
//! Exports all 181 Win64 symbols matching baseline `iphlpapi.dll` (`@1..@181`)
//! on top of our `#![no_std]` Rust `nsi.dll`, with zero `ucrtbase` dependency.
//! - `adapters.rs`: adapter enumeration, name/LUID/GUID/mask conversions, DNS/network params.
//! - `tables.rs`: interface/IP/route/ARP/TCP/UDP tables, statistics, notifications, stubs.
//! - `icmp.rs`: ICMPv4/ICMPv6 echo over `\\.\Nsi` and `GetRTTAndHopCount`.

#![no_std]
#![cfg_attr(not(test), no_main)]
#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]

use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr;

#[cfg(not(test))]
#[path = "../../common/runtime.rs"]
mod runtime;

pub mod adapters;
pub mod icmp;
pub mod tables;

pub use adapters::{
    ConvertGuidToStringA, ConvertGuidToStringW, ConvertInterfaceAliasToLuid,
    ConvertInterfaceGuidToLuid, ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias,
    ConvertInterfaceLuidToGuid, ConvertInterfaceLuidToIndex, ConvertInterfaceLuidToNameA,
    ConvertInterfaceLuidToNameW, ConvertInterfaceNameToLuidA, ConvertInterfaceNameToLuidW,
    ConvertLengthToIpv4Mask, ConvertStringToGuidW, CreateSortedAddressPairs, FreeMibTable,
    GetAdapterIndex, GetAdaptersAddresses, GetAdaptersInfo, GetCurrentThreadCompartmentId,
    GetFriendlyIfIndex, GetInterfaceInfo, GetNetworkParams, GetNumberOfInterfaces,
    GetPerAdapterInfo, GetUniDirectionalAdapterInfo, IPHLP_if_indextoname, IPHLP_if_nametoindex,
    ParseNetworkString, SetCurrentThreadCompartmentId,
};
pub use icmp::{
    GetRTTAndHopCount, Icmp6CreateFile, Icmp6ParseReplies, Icmp6SendEcho2, IcmpCloseHandle,
    IcmpCreateFile, IcmpParseReplies, IcmpSendEcho, IcmpSendEcho2, IcmpSendEcho2Ex,
};
pub use tables::{
    AddIPAddress, AllocateAndGetIfTableFromStack, AllocateAndGetIpAddrTableFromStack,
    AllocateAndGetIpForwardTableFromStack, AllocateAndGetIpNetTableFromStack,
    AllocateAndGetTcpExTableFromStack, AllocateAndGetTcpTableFromStack,
    AllocateAndGetUdpTableFromStack, CancelIPChangeNotify, CancelMibChangeNotify2,
    CreateIpForwardEntry, CreateIpNetEntry, CreateProxyArpEntry, DeleteIPAddress,
    DeleteIpForwardEntry, DeleteIpNetEntry, DeleteProxyArpEntry, EnableRouter, FlushIpNetTable,
    GetAnycastIpAddressTable, GetBestInterface, GetBestInterfaceEx, GetBestRoute, GetBestRoute2,
    GetExtendedTcpTable, GetExtendedUdpTable, GetIcmpStatistics, GetIcmpStatisticsEx, GetIfEntry,
    GetIfEntry2, GetIfEntry2Ex, GetIfTable, GetIfTable2, GetIfTable2Ex, GetIpAddrTable,
    GetIpForwardTable, GetIpForwardTable2, GetIpInterfaceEntry, GetIpInterfaceTable,
    GetIpNetTable, GetIpNetTable2, GetIpStatistics, GetIpStatisticsEx, GetOwnerModuleFromTcp6Entry,
    GetOwnerModuleFromTcpEntry, GetPerTcp6ConnectionEStats, GetPerTcpConnectionEStats,
    GetTcp6Table, GetTcp6Table2, GetTcpStatistics, GetTcpStatisticsEx, GetTcpTable, GetTcpTable2,
    GetUdp6Table, GetUdpStatistics, GetUdpStatisticsEx, GetUdpTable, GetUnicastIpAddressEntry,
    GetUnicastIpAddressTable, IpReleaseAddress, IpRenewAddress, NotifyAddrChange,
    NotifyIpInterfaceChange, NotifyRouteChange, NotifyRouteChange2, NotifyUnicastIpAddressChange,
    PfBindInterfaceToIPAddress, PfCreateInterface, PfDeleteInterface, PfUnBindInterface, SendARP,
    SetIfEntry, SetIpForwardEntry, SetIpNetEntry, SetIpStatistics, SetIpTTL,
    SetPerTcp6ConnectionEStats, SetPerTcpConnectionEStats, SetTcpEntry, UnenableRouter,
};

// ---------------------------------------------------------------------------
// Win32 / Winsock / NSI constants
// ---------------------------------------------------------------------------

pub const DLL_PROCESS_ATTACH: u32 = 1;
pub const INVALID_HANDLE_VALUE: isize = -1;

pub const ERROR_SUCCESS: u32 = 0;
pub const ERROR_FILE_NOT_FOUND: u32 = 2;
pub const ERROR_PATH_NOT_FOUND: u32 = 3;
pub const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
pub const ERROR_OUTOFMEMORY: u32 = 14;
pub const ERROR_NOT_SUPPORTED: u32 = 50;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const ERROR_BUFFER_OVERFLOW: u32 = 111;
pub const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub const ERROR_INVALID_NAME: u32 = 123;
pub const ERROR_NO_DATA: u32 = 232;
pub const ERROR_MORE_DATA: u32 = 234;
pub const ERROR_NOT_FOUND: u32 = 1168;
pub const ERROR_NETWORK_UNREACHABLE: u32 = 1231;
pub const ERROR_HOST_UNREACHABLE: u32 = 1232;

pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_PENDING: i32 = 0x0000_0103;
pub const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
pub const STATUS_NO_MEMORY: i32 = 0xC000_0017u32 as i32;

pub const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
pub const CP_ACP: u32 = 0;
pub const FILE_SHARE_READ: u32 = 0x1;
pub const FILE_SHARE_WRITE: u32 = 0x2;
pub const OPEN_EXISTING: u32 = 3;
pub const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
pub const INFINITE: u32 = 0xFFFF_FFFF;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub const DUPLICATE_SAME_ACCESS: u32 = 0x0000_0002;
pub const MAX_PATH: usize = 260;

pub const HKEY_CURRENT_USER: *mut c_void = (-2147483647i32) as isize as *mut c_void;
pub const HKEY_LOCAL_MACHINE: *mut c_void = (-2147483646i32) as isize as *mut c_void;
pub const KEY_READ: u32 = 0x0002_0019;

pub const ComputerNameDnsHostname: u32 = 1;
pub const ComputerNameDnsDomain: u32 = 2;

pub const AF_UNSPEC: u16 = 0;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 23;
pub const SOCK_DGRAM: i32 = 2;
pub const IPPROTO_UDP: i32 = 17;
pub const INADDR_ANY: u32 = 0;
pub const INADDR_NONE: u32 = 0xFFFF_FFFF;

pub const CHARS_IN_GUID: usize = 39;
pub const MAX_ADAPTER_DESCRIPTION_LENGTH: usize = 128;
pub const MAX_ADAPTER_NAME_LENGTH: usize = 256;
pub const MAX_ADAPTER_ADDRESS_LENGTH: usize = 8;
pub const MAX_ADAPTER_NAME: usize = 128;
pub const MAX_HOSTNAME_LEN: usize = 128;
pub const MAX_DOMAIN_NAME_LEN: usize = 128;
pub const MAX_SCOPE_ID_LEN: usize = 256;
pub const MAX_DHCPV6_DUID_LENGTH: usize = 130;
pub const MAX_DNS_SUFFIX_STRING_LENGTH: usize = 256;
pub const MAX_INTERFACE_NAME_LEN: usize = 256;
pub const MAXLEN_PHYSADDR: usize = 8;
pub const MAXLEN_IFDESCR: usize = 256;
pub const IF_MAX_STRING_SIZE: usize = 256;
pub const IF_MAX_PHYS_ADDRESS_LENGTH: usize = 32;
pub const TCPIP_OWNING_MODULE_SIZE: usize = 16;
pub const SCOPE_LEVEL_COUNT: usize = 16;
pub const HYBRID_NODETYPE: u32 = 8;

pub const IF_TYPE_OTHER: u32 = 1;
pub const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
pub const IF_TYPE_ISO88025_TOKENRING: u32 = 9;
pub const IF_TYPE_PPP: u32 = 23;
pub const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
pub const IF_TYPE_ATM: u32 = 37;
pub const IF_TYPE_IEEE80211: u32 = 71;
pub const IF_TYPE_TUNNEL: u32 = 131;
pub const IF_TYPE_IEEE1394: u32 = 144;
pub const MIB_IF_TYPE_LOOPBACK: u16 = 24;

pub const IfOperStatusUp: u32 = 1;
pub const MIB_IF_OPER_STATUS_NON_OPERATIONAL: u32 = 0;
pub const MIB_IF_OPER_STATUS_OPERATIONAL: u32 = 5;
pub const TUNNEL_TYPE_NONE: u32 = 0;
pub const NET_IF_DIRECTION_SENDRECEIVE: u32 = 0;
pub const NET_IF_COMPARTMENT_ID_PRIMARY: u32 = 1;

pub const MIB_IPADDR_PRIMARY: u16 = 0x0001;
pub const MIB_IPROUTE_TYPE_INVALID: u32 = 2;
pub const MIB_IPROUTE_TYPE_DIRECT: u32 = 3;
pub const MIB_IPROUTE_TYPE_INDIRECT: u32 = 4;

pub const MIB_IPNET_TYPE_OTHER: u32 = 1;
pub const MIB_IPNET_TYPE_INVALID: u32 = 2;
pub const MIB_IPNET_TYPE_DYNAMIC: u32 = 3;
pub const MIB_IPNET_TYPE_STATIC: u32 = 4;

pub const NlnsUnreachable: u32 = 0;
pub const NlnsIncomplete: u32 = 1;
pub const NlnsProbe: u32 = 2;
pub const NlnsDelay: u32 = 3;
pub const NlnsStale: u32 = 4;
pub const NlnsReachable: u32 = 5;
pub const NlnsPermanent: u32 = 6;

pub const ICMP4_ECHO_REPLY: usize = 0;
pub const ICMP4_DST_UNREACH: usize = 3;
pub const ICMP4_SOURCE_QUENCH: usize = 4;
pub const ICMP4_REDIRECT: usize = 5;
pub const ICMP4_ECHO_REQUEST: usize = 8;
pub const ICMP4_TIME_EXCEEDED: usize = 11;
pub const ICMP4_PARAM_PROB: usize = 12;
pub const ICMP4_TIMESTAMP_REQUEST: usize = 13;
pub const ICMP4_TIMESTAMP_REPLY: usize = 14;
pub const ICMP4_MASK_REQUEST: usize = 17;
pub const ICMP4_MASK_REPLY: usize = 18;

pub const IP_SUCCESS: u32 = 0;
pub const IP_NO_RESOURCES: u32 = 11006;
pub const IP_REQ_TIMED_OUT: u32 = 11010;
pub const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;

pub const GAA_FLAG_SKIP_UNICAST: u32 = 0x0000_0001;
pub const GAA_FLAG_SKIP_DNS_SERVER: u32 = 0x0000_0008;
pub const GAA_FLAG_INCLUDE_PREFIX: u32 = 0x0000_0010;
pub const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x0000_0080;
pub const IP_ADAPTER_ADDRESS_DNS_ELIGIBLE: u32 = 0x0000_0001;

pub const DnsConfigDnsServerList: u32 = 6;
pub const DnsConfigSearchList: u32 = 7;
pub const DnsConfigDnsServersUnspec: u32 = 4144;
pub const DnsConfigDnsServersIpv4: u32 = 4145;
pub const DnsConfigDnsServersIpv6: u32 = 4146;

pub const NET_ADDRESS_FORMAT_UNSPECIFIED: u32 = 0;
pub const NET_ADDRESS_IPV4: u32 = 2;
pub const NET_ADDRESS_IPV6: u32 = 3;
pub const NET_STRING_IPV4_ADDRESS: u32 = 0x0000_0001;
pub const NET_STRING_IPV4_SERVICE: u32 = 0x0000_0002;
pub const NET_STRING_IPV6_ADDRESS: u32 = 0x0000_0008;
pub const NET_STRING_IPV6_SERVICE: u32 = 0x0000_0020;

pub const MibIfTableNormal: u32 = 0;
pub const MibIfTableNormalWithoutStatistics: u32 = 2;
pub const MibInitialNotification: u32 = 3;

pub const TCP_TABLE_BASIC_LISTENER: u32 = 0;
pub const TCP_TABLE_BASIC_CONNECTIONS: u32 = 1;
pub const TCP_TABLE_BASIC_ALL: u32 = 2;
pub const TCP_TABLE_OWNER_PID_LISTENER: u32 = 3;
pub const TCP_TABLE_OWNER_PID_CONNECTIONS: u32 = 4;
pub const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
pub const TCP_TABLE_OWNER_MODULE_LISTENER: u32 = 6;
pub const TCP_TABLE_OWNER_MODULE_CONNECTIONS: u32 = 7;
pub const TCP_TABLE_OWNER_MODULE_ALL: u32 = 8;
pub const TCP_TABLE2: u32 = !0u32;

pub const UDP_TABLE_BASIC: u32 = 0;
pub const UDP_TABLE_OWNER_PID: u32 = 1;
pub const UDP_TABLE_OWNER_MODULE: u32 = 2;
pub const TCPIP_OWNER_MODULE_INFO_BASIC: u32 = 0;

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

pub const NSI_PARAM_TYPE_RW: u32 = 0;
pub const NSI_PARAM_TYPE_STATIC: u32 = 2;
pub const IOCTL_NSIPROXY_WINE_ICMP_ECHO: u32 = 0x0012_100C;

// UTF-16 "\\DEVICE\\TCPIP_\0"
pub static DEVICE_TCPIP_W: [u16; 15] = [
    b'\\' as u16,
    b'D' as u16,
    b'E' as u16,
    b'V' as u16,
    b'I' as u16,
    b'C' as u16,
    b'E' as u16,
    b'\\' as u16,
    b'T' as u16,
    b'C' as u16,
    b'P' as u16,
    b'I' as u16,
    b'P' as u16,
    b'_' as u16,
    0,
];

// UTF-16 "\\\\.\\Nsi\0"
pub static NSI_DEVICE_PATH_W: [u16; 8] = [
    b'\\' as u16,
    b'\\' as u16,
    b'.' as u16,
    b'\\' as u16,
    b'N' as u16,
    b's' as u16,
    b'i' as u16,
    0,
];

// ---------------------------------------------------------------------------
// Core Win32 / Winsock / NSI ABI structs
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct GUID {
    pub Data1: u32,
    pub Data2: u16,
    pub Data3: u16,
    pub Data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct NET_LUID {
    pub Value: u64,
}

impl NET_LUID {
    #[inline]
    pub const fn from_parts(if_type: u16, net_luid_index: u32) -> Self {
        Self {
            Value: ((if_type as u64) << 48) | (((net_luid_index as u64) & 0x00FF_FFFF) << 24),
        }
    }

    #[inline]
    pub const fn reserved(self) -> u32 {
        (self.Value & 0x00FF_FFFF) as u32
    }

    #[inline]
    pub const fn net_luid_index(self) -> u32 {
        ((self.Value >> 24) & 0x00FF_FFFF) as u32
    }

    #[inline]
    pub const fn if_type(self) -> u16 {
        ((self.Value >> 48) & 0xFFFF) as u16
    }

    #[inline]
    pub fn set_net_luid_index(&mut self, index: u32) {
        self.Value = (self.Value & !(0x00FF_FFFFu64 << 24)) | (((index as u64) & 0x00FF_FFFF) << 24);
    }

    #[inline]
    pub fn set_if_type(&mut self, if_type: u16) {
        self.Value = (self.Value & !(0xFFFFu64 << 48)) | ((if_type as u64) << 48);
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NPI_MODULEID {
    pub Length: u16,
    pub _pad: u16,
    pub Type: u32,
    pub Guid: GUID,
}

const fn ms_module_id(n: u32) -> NPI_MODULEID {
    NPI_MODULEID {
        Length: size_of::<NPI_MODULEID>() as u16,
        _pad: 0,
        Type: 1, // MIT_GUID
        Guid: GUID {
            Data1: 0xEB00_4A00 + n,
            Data2: 0x9B1A,
            Data3: 0x11D4,
            Data4: [0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xBC],
        },
    }
}

pub static NPI_MS_IPV4_MODULEID: NPI_MODULEID = ms_module_id(0x00);
pub static NPI_MS_IPV6_MODULEID: NPI_MODULEID = ms_module_id(0x01);
pub static NPI_MS_UDP_MODULEID: NPI_MODULEID = ms_module_id(0x02);
pub static NPI_MS_TCP_MODULEID: NPI_MODULEID = ms_module_id(0x03);
pub static NPI_MS_NDIS_MODULEID: NPI_MODULEID = ms_module_id(0x11);

#[inline]
pub fn ip_module_id(family: u16) -> *const NPI_MODULEID {
    if family == AF_INET {
        &NPI_MS_IPV4_MODULEID
    } else if family == AF_INET6 {
        &NPI_MS_IPV6_MODULEID
    } else {
        ptr::null()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IN_ADDR {
    pub s_addr: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct IN6_ADDR {
    pub u: [u8; 16],
}

impl IN6_ADDR {
    #[inline]
    pub fn word_ne(&self, idx: usize) -> u16 {
        let base = idx * 2;
        match (self.u.get(base), self.u.get(base + 1)) {
            (Some(&lo), Some(&hi)) => u16::from_ne_bytes([lo, hi]),
            _ => 0,
        }
    }

    #[inline]
    pub fn is_unspecified(&self) -> bool {
        self.u == [0u8; 16]
    }

    #[inline]
    pub fn is_loopback(&self) -> bool {
        self.u == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    }

    #[inline]
    pub fn is_linklocal(&self) -> bool {
        self.u[0] == 0xFE && (self.u[1] & 0xC0) == 0x80
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SOCKADDR_IN {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: IN_ADDR,
    pub sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SOCKADDR_IN6 {
    pub sin6_family: u16,
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: IN6_ADDR,
    pub sin6_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union SOCKADDR_INET {
    pub Ipv4: SOCKADDR_IN,
    pub Ipv6: SOCKADDR_IN6,
    pub si_family: u16,
}

impl Default for SOCKADDR_INET {
    fn default() -> Self {
        Self {
            Ipv6: SOCKADDR_IN6::default(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SOCKET_ADDRESS {
    pub lpSockaddr: *mut u8,
    pub iSockaddrLength: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SOCKADDR_IN6_PAIR {
    pub SourceAddress: *mut SOCKADDR_IN6,
    pub DestinationAddress: *mut SOCKADDR_IN6,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UNICODE_STRING {
    pub Length: u16,
    pub MaximumLength: u16,
    pub Buffer: *mut u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IO_STATUS_BLOCK {
    pub Status: isize,
    pub Information: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WSADATA {
    pub wVersion: u16,
    pub wHighVersion: u16,
    pub iMaxSockets: u16,
    pub iMaxUdpDg: u16,
    pub lpVendorInfo: *mut u8,
    pub szDescription: [u8; 257],
    pub szSystemStatus: [u8; 129],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IF_COUNTED_STRING {
    pub Length: u16,
    pub String: [u16; IF_MAX_STRING_SIZE + 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IF_PHYSICAL_ADDRESS {
    pub Length: u16,
    pub Address: [u8; IF_MAX_PHYS_ADDRESS_LENGTH],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADDR_STRING {
    pub Next: *mut IP_ADDR_STRING,
    pub IpAddress: [u8; 16],
    pub IpMask: [u8; 16],
    pub Context: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_INFO {
    pub Next: *mut IP_ADAPTER_INFO,
    pub ComboIndex: u32,
    pub AdapterName: [u8; MAX_ADAPTER_NAME_LENGTH + 4],
    pub Description: [u8; MAX_ADAPTER_DESCRIPTION_LENGTH + 4],
    pub AddressLength: u32,
    pub Address: [u8; MAX_ADAPTER_ADDRESS_LENGTH],
    pub Index: u32,
    pub Type: u32,
    pub DhcpEnabled: u32,
    pub CurrentIpAddress: *mut IP_ADDR_STRING,
    pub IpAddressList: IP_ADDR_STRING,
    pub GatewayList: IP_ADDR_STRING,
    pub DhcpServer: IP_ADDR_STRING,
    pub HaveWins: i32,
    pub PrimaryWinsServer: IP_ADDR_STRING,
    pub SecondaryWinsServer: IP_ADDR_STRING,
    pub LeaseObtained: i64,
    pub LeaseExpires: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_PER_ADAPTER_INFO {
    pub AutoconfigEnabled: u32,
    pub AutoconfigActive: u32,
    pub CurrentDnsServer: *mut IP_ADDR_STRING,
    pub DnsServerList: IP_ADDR_STRING,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FIXED_INFO {
    pub HostName: [u8; MAX_HOSTNAME_LEN + 4],
    pub DomainName: [u8; MAX_DOMAIN_NAME_LEN + 4],
    pub CurrentDnsServer: *mut IP_ADDR_STRING,
    pub DnsServerList: IP_ADDR_STRING,
    pub NodeType: u32,
    pub ScopeId: [u8; MAX_SCOPE_ID_LEN + 4],
    pub EnableRouting: u32,
    pub EnableProxy: u32,
    pub EnableDns: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_UNICAST_ADDRESS_LH {
    pub Length: u32,
    pub Flags: u32,
    pub Next: *mut IP_ADAPTER_UNICAST_ADDRESS_LH,
    pub Address: SOCKET_ADDRESS,
    pub PrefixOrigin: u32,
    pub SuffixOrigin: u32,
    pub DadState: u32,
    pub ValidLifetime: u32,
    pub PreferredLifetime: u32,
    pub LeaseLifetime: u32,
    pub OnLinkPrefixLength: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_DNS_SERVER_ADDRESS {
    pub Length: u32,
    pub Reserved: u32,
    pub Next: *mut IP_ADAPTER_DNS_SERVER_ADDRESS,
    pub Address: SOCKET_ADDRESS,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_GATEWAY_ADDRESS_LH {
    pub Length: u32,
    pub Reserved: u32,
    pub Next: *mut IP_ADAPTER_GATEWAY_ADDRESS_LH,
    pub Address: SOCKET_ADDRESS,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_PREFIX {
    pub Length: u32,
    pub Flags: u32,
    pub Next: *mut IP_ADAPTER_PREFIX,
    pub Address: SOCKET_ADDRESS,
    pub PrefixLength: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_ADDRESSES_LH {
    pub Length: u32,
    pub IfIndex: u32,
    pub Next: *mut IP_ADAPTER_ADDRESSES_LH,
    pub AdapterName: *mut u8,
    pub FirstUnicastAddress: *mut IP_ADAPTER_UNICAST_ADDRESS_LH,
    pub FirstAnycastAddress: *mut c_void,
    pub FirstMulticastAddress: *mut c_void,
    pub FirstDnsServerAddress: *mut IP_ADAPTER_DNS_SERVER_ADDRESS,
    pub DnsSuffix: *mut u16,
    pub Description: *mut u16,
    pub FriendlyName: *mut u16,
    pub PhysicalAddress: [u8; MAX_ADAPTER_ADDRESS_LENGTH],
    pub PhysicalAddressLength: u32,
    pub Flags: u32,
    pub Mtu: u32,
    pub IfType: u32,
    pub OperStatus: u32,
    pub Ipv6IfIndex: u32,
    pub ZoneIndices: [u32; 16],
    pub FirstPrefix: *mut IP_ADAPTER_PREFIX,
    pub TransmitLinkSpeed: u64,
    pub ReceiveLinkSpeed: u64,
    pub FirstWinsServerAddress: *mut c_void,
    pub FirstGatewayAddress: *mut IP_ADAPTER_GATEWAY_ADDRESS_LH,
    pub Ipv4Metric: u32,
    pub Ipv6Metric: u32,
    pub Luid: NET_LUID,
    pub Dhcpv4Server: SOCKET_ADDRESS,
    pub CompartmentId: u32,
    pub NetworkGuid: GUID,
    pub ConnectionType: u32,
    pub TunnelType: u32,
    pub Dhcpv6Server: SOCKET_ADDRESS,
    pub Dhcpv6ClientDuid: [u8; MAX_DHCPV6_DUID_LENGTH],
    pub Dhcpv6ClientDuidLength: u32,
    pub Dhcpv6Iaid: u32,
    pub FirstDnsSuffix: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_INDEX_MAP {
    pub Index: u32,
    pub Name: [u16; MAX_ADAPTER_NAME],
}

#[repr(C)]
pub struct IP_INTERFACE_INFO {
    pub NumAdapters: i32,
    pub Adapter: [IP_ADAPTER_INDEX_MAP; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IFROW {
    pub wszName: [u16; MAX_INTERFACE_NAME_LEN],
    pub dwIndex: u32,
    pub dwType: u32,
    pub dwMtu: u32,
    pub dwSpeed: u32,
    pub dwPhysAddrLen: u32,
    pub bPhysAddr: [u8; MAXLEN_PHYSADDR],
    pub dwAdminStatus: u32,
    pub dwOperStatus: u32,
    pub dwLastChange: u32,
    pub dwInOctets: u32,
    pub dwInUcastPkts: u32,
    pub dwInNUcastPkts: u32,
    pub dwInDiscards: u32,
    pub dwInErrors: u32,
    pub dwInUnknownProtos: u32,
    pub dwOutOctets: u32,
    pub dwOutUcastPkts: u32,
    pub dwOutNUcastPkts: u32,
    pub dwOutDiscards: u32,
    pub dwOutErrors: u32,
    pub dwOutQLen: u32,
    pub dwDescrLen: u32,
    pub bDescr: [u8; MAXLEN_IFDESCR],
}

#[repr(C)]
pub struct MIB_IFTABLE {
    pub dwNumEntries: u32,
    pub table: [MIB_IFROW; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IF_ROW2 {
    pub InterfaceLuid: NET_LUID,
    pub InterfaceIndex: u32,
    pub InterfaceGuid: GUID,
    pub Alias: [u16; IF_MAX_STRING_SIZE + 1],
    pub Description: [u16; IF_MAX_STRING_SIZE + 1],
    pub PhysicalAddressLength: u32,
    pub PhysicalAddress: [u8; IF_MAX_PHYS_ADDRESS_LENGTH],
    pub PermanentPhysicalAddress: [u8; IF_MAX_PHYS_ADDRESS_LENGTH],
    pub Mtu: u32,
    pub Type: u32,
    pub TunnelType: u32,
    pub MediaType: u32,
    pub PhysicalMediumType: u32,
    pub AccessType: u32,
    pub DirectionType: u32,
    pub InterfaceAndOperStatusFlags: u8,
    pub _pad_flags: [u8; 3],
    pub OperStatus: u32,
    pub AdminStatus: u32,
    pub MediaConnectState: u32,
    pub NetworkGuid: GUID,
    pub ConnectionType: u32,
    pub TransmitLinkSpeed: u64,
    pub ReceiveLinkSpeed: u64,
    pub InOctets: u64,
    pub InUcastPkts: u64,
    pub InNUcastPkts: u64,
    pub InDiscards: u64,
    pub InErrors: u64,
    pub InUnknownProtos: u64,
    pub InUcastOctets: u64,
    pub InMulticastOctets: u64,
    pub InBroadcastOctets: u64,
    pub OutOctets: u64,
    pub OutUcastPkts: u64,
    pub OutNUcastPkts: u64,
    pub OutDiscards: u64,
    pub OutErrors: u64,
    pub OutUcastOctets: u64,
    pub OutMulticastOctets: u64,
    pub OutBroadcastOctets: u64,
    pub OutQLen: u64,
}

#[repr(C)]
pub struct MIB_IF_TABLE2 {
    pub NumEntries: u32,
    pub Table: [MIB_IF_ROW2; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IPADDRROW {
    pub dwAddr: u32,
    pub dwIndex: u32,
    pub dwMask: u32,
    pub dwBCastAddr: u32,
    pub dwReasmSize: u32,
    pub unused1: u16,
    pub wType: u16,
}

#[repr(C)]
pub struct MIB_IPADDRTABLE {
    pub dwNumEntries: u32,
    pub table: [MIB_IPADDRROW; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IPFORWARDROW {
    pub dwForwardDest: u32,
    pub dwForwardMask: u32,
    pub dwForwardPolicy: u32,
    pub dwForwardNextHop: u32,
    pub dwForwardIfIndex: u32,
    pub dwForwardType: u32,
    pub dwForwardProto: u32,
    pub dwForwardAge: u32,
    pub dwForwardNextHopAS: u32,
    pub dwForwardMetric1: u32,
    pub dwForwardMetric2: u32,
    pub dwForwardMetric3: u32,
    pub dwForwardMetric4: u32,
    pub dwForwardMetric5: u32,
}

#[repr(C)]
pub struct MIB_IPFORWARDTABLE {
    pub dwNumEntries: u32,
    pub table: [MIB_IPFORWARDROW; 1],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IP_ADDRESS_PREFIX {
    pub Prefix: SOCKADDR_INET,
    pub PrefixLength: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MIB_IPFORWARD_ROW2 {
    pub InterfaceLuid: NET_LUID,
    pub InterfaceIndex: u32,
    pub DestinationPrefix: IP_ADDRESS_PREFIX,
    pub NextHop: SOCKADDR_INET,
    pub SitePrefixLength: u8,
    pub ValidLifetime: u32,
    pub PreferredLifetime: u32,
    pub Metric: u32,
    pub Protocol: u32,
    pub Loopback: u8,
    pub AutoconfigureAddress: u8,
    pub Publish: u8,
    pub Immortal: u8,
    pub Age: u32,
    pub Origin: u32,
}

#[repr(C)]
pub struct MIB_IPFORWARD_TABLE2 {
    pub NumEntries: u32,
    pub Table: [MIB_IPFORWARD_ROW2; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IPNETROW {
    pub dwIndex: u32,
    pub dwPhysAddrLen: u32,
    pub bPhysAddr: [u8; MAXLEN_PHYSADDR],
    pub dwAddr: u32,
    pub dwType: u32,
}

#[repr(C)]
pub struct MIB_IPNETTABLE {
    pub dwNumEntries: u32,
    pub table: [MIB_IPNETROW; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IPNET_ROW2 {
    pub Address: SOCKADDR_INET,
    pub InterfaceIndex: u32,
    pub InterfaceLuid: NET_LUID,
    pub PhysicalAddress: [u8; IF_MAX_PHYS_ADDRESS_LENGTH],
    pub PhysicalAddressLength: u32,
    pub State: u32,
    pub Flags: u8,
    pub ReachabilityTime: u32,
}

#[repr(C)]
pub struct MIB_IPNET_TABLE2 {
    pub NumEntries: u32,
    pub Table: [MIB_IPNET_ROW2; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IPINTERFACE_ROW {
    pub Family: u16,
    pub InterfaceLuid: NET_LUID,
    pub InterfaceIndex: u32,
    pub MaxReassemblySize: u32,
    pub InterfaceIdentifier: u64,
    pub MinRouterAdvertisementInterval: u32,
    pub MaxRouterAdvertisementInterval: u32,
    pub AdvertisingEnabled: u8,
    pub ForwardingEnabled: u8,
    pub WeakHostSend: u8,
    pub WeakHostReceive: u8,
    pub UseAutomaticMetric: u8,
    pub UseNeighborUnreachabilityDetection: u8,
    pub ManagedAddressConfigurationSupported: u8,
    pub OtherStatefulConfigurationSupported: u8,
    pub AdvertiseDefaultRoute: u8,
    pub RouterDiscoveryBehavior: u32,
    pub DadTransmits: u32,
    pub BaseReachableTime: u32,
    pub RetransmitTime: u32,
    pub PathMtuDiscoveryTimeout: u32,
    pub LinkLocalAddressBehavior: u32,
    pub LinkLocalAddressTimeout: u32,
    pub ZoneIndices: [u32; SCOPE_LEVEL_COUNT],
    pub SitePrefixLength: u32,
    pub Metric: u32,
    pub NlMtu: u32,
    pub Connected: u8,
    pub SupportsWakeUpPatterns: u8,
    pub SupportsNeighborDiscovery: u8,
    pub SupportsRouterDiscovery: u8,
    pub ReachableTime: u32,
    pub TransmitOffload: u8,
    pub ReceiveOffload: u8,
    pub DisableDefaultRoutes: u8,
}

#[repr(C)]
pub struct MIB_IPINTERFACE_TABLE {
    pub NumEntries: u32,
    pub Table: [MIB_IPINTERFACE_ROW; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_UNICASTIPADDRESS_ROW {
    pub Address: SOCKADDR_INET,
    pub InterfaceLuid: NET_LUID,
    pub InterfaceIndex: u32,
    pub PrefixOrigin: u32,
    pub SuffixOrigin: u32,
    pub ValidLifetime: u32,
    pub PreferredLifetime: u32,
    pub OnLinkPrefixLength: u8,
    pub SkipAsSource: u8,
    pub DadState: u32,
    pub ScopeId: u32,
    pub CreationTimeStamp: i64,
}

#[repr(C)]
pub struct MIB_UNICASTIPADDRESS_TABLE {
    pub NumEntries: u32,
    pub Table: [MIB_UNICASTIPADDRESS_ROW; 1],
}

#[repr(C)]
pub struct MIB_ANYCASTIPADDRESS_ROW {
    pub Address: SOCKADDR_INET,
    pub InterfaceLuid: NET_LUID,
    pub InterfaceIndex: u32,
    pub ScopeId: u32,
}

#[repr(C)]
pub struct MIB_ANYCASTIPADDRESS_TABLE {
    pub NumEntries: u32,
    pub Table: [MIB_ANYCASTIPADDRESS_ROW; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IPSTATS {
    pub Forwarding: u32,
    pub dwDefaultTTL: u32,
    pub dwInReceives: u32,
    pub dwInHdrErrors: u32,
    pub dwInAddrErrors: u32,
    pub dwForwDatagrams: u32,
    pub dwInUnknownProtos: u32,
    pub dwInDiscards: u32,
    pub dwInDelivers: u32,
    pub dwOutRequests: u32,
    pub dwRoutingDiscards: u32,
    pub dwOutDiscards: u32,
    pub dwOutNoRoutes: u32,
    pub dwReasmTimeout: u32,
    pub dwReasmReqds: u32,
    pub dwReasmOks: u32,
    pub dwReasmFails: u32,
    pub dwFragOks: u32,
    pub dwFragFails: u32,
    pub dwFragCreates: u32,
    pub dwNumIf: u32,
    pub dwNumAddr: u32,
    pub dwNumRoutes: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIBICMPSTATS {
    pub dwMsgs: u32,
    pub dwErrors: u32,
    pub dwDestUnreachs: u32,
    pub dwTimeExcds: u32,
    pub dwParmProbs: u32,
    pub dwSrcQuenchs: u32,
    pub dwRedirects: u32,
    pub dwEchos: u32,
    pub dwEchoReps: u32,
    pub dwTimestamps: u32,
    pub dwTimestampReps: u32,
    pub dwAddrMasks: u32,
    pub dwAddrMaskReps: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_ICMP {
    pub icmpInStats: MIBICMPSTATS,
    pub icmpOutStats: MIBICMPSTATS,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIBICMPSTATS_EX {
    pub dwMsgs: u32,
    pub dwErrors: u32,
    pub rgdwTypeCount: [u32; 256],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_ICMP_EX {
    pub icmpInStats: MIBICMPSTATS_EX,
    pub icmpOutStats: MIBICMPSTATS_EX,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_TCPSTATS {
    pub RtoAlgorithm: u32,
    pub dwRtoMin: u32,
    pub dwRtoMax: u32,
    pub dwMaxConn: u32,
    pub dwActiveOpens: u32,
    pub dwPassiveOpens: u32,
    pub dwAttemptFails: u32,
    pub dwEstabResets: u32,
    pub dwCurrEstab: u32,
    pub dwInSegs: u32,
    pub dwOutSegs: u32,
    pub dwRetransSegs: u32,
    pub dwInErrs: u32,
    pub dwOutRsts: u32,
    pub dwNumConns: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_UDPSTATS {
    pub dwInDatagrams: u32,
    pub dwNoPorts: u32,
    pub dwInErrors: u32,
    pub dwOutDatagrams: u32,
    pub dwNumAddrs: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_TCPROW {
    pub dwState: u32,
    pub dwLocalAddr: u32,
    pub dwLocalPort: u32,
    pub dwRemoteAddr: u32,
    pub dwRemotePort: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_TCPROW_OWNER_PID {
    pub dwState: u32,
    pub dwLocalAddr: u32,
    pub dwLocalPort: u32,
    pub dwRemoteAddr: u32,
    pub dwRemotePort: u32,
    pub dwOwningPid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_TCPROW_OWNER_MODULE {
    pub dwState: u32,
    pub dwLocalAddr: u32,
    pub dwLocalPort: u32,
    pub dwRemoteAddr: u32,
    pub dwRemotePort: u32,
    pub dwOwningPid: u32,
    pub liCreateTimestamp: i64,
    pub OwningModuleInfo: [u64; TCPIP_OWNING_MODULE_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_TCPROW2 {
    pub dwState: u32,
    pub dwLocalAddr: u32,
    pub dwLocalPort: u32,
    pub dwRemoteAddr: u32,
    pub dwRemotePort: u32,
    pub dwOwningPid: u32,
    pub dwOffloadState: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_TCP6ROW {
    pub State: u32,
    pub LocalAddr: IN6_ADDR,
    pub dwLocalScopeId: u32,
    pub dwLocalPort: u32,
    pub RemoteAddr: IN6_ADDR,
    pub dwRemoteScopeId: u32,
    pub dwRemotePort: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_TCP6ROW_OWNER_PID {
    pub ucLocalAddr: [u8; 16],
    pub dwLocalScopeId: u32,
    pub dwLocalPort: u32,
    pub ucRemoteAddr: [u8; 16],
    pub dwRemoteScopeId: u32,
    pub dwRemotePort: u32,
    pub dwState: u32,
    pub dwOwningPid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_TCP6ROW_OWNER_MODULE {
    pub ucLocalAddr: [u8; 16],
    pub dwLocalScopeId: u32,
    pub dwLocalPort: u32,
    pub ucRemoteAddr: [u8; 16],
    pub dwRemoteScopeId: u32,
    pub dwRemotePort: u32,
    pub dwState: u32,
    pub dwOwningPid: u32,
    pub liCreateTimestamp: i64,
    pub OwningModuleInfo: [u64; TCPIP_OWNING_MODULE_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_TCP6ROW2 {
    pub LocalAddr: IN6_ADDR,
    pub dwLocalScopeId: u32,
    pub dwLocalPort: u32,
    pub RemoteAddr: IN6_ADDR,
    pub dwRemoteScopeId: u32,
    pub dwRemotePort: u32,
    pub State: u32,
    pub dwOwningPid: u32,
    pub dwOffloadState: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_UDPROW {
    pub dwLocalAddr: u32,
    pub dwLocalPort: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_UDPROW_OWNER_PID {
    pub dwLocalAddr: u32,
    pub dwLocalPort: u32,
    pub dwOwningPid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_UDPROW_OWNER_MODULE {
    pub dwLocalAddr: u32,
    pub dwLocalPort: u32,
    pub dwOwningPid: u32,
    pub liCreateTimestamp: i64,
    pub dwFlags: i32,
    pub OwningModuleInfo: [u64; TCPIP_OWNING_MODULE_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_UDP6ROW {
    pub dwLocalAddr: IN6_ADDR,
    pub dwLocalScopeId: u32,
    pub dwLocalPort: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_UDP6ROW_OWNER_PID {
    pub ucLocalAddr: [u8; 16],
    pub dwLocalScopeId: u32,
    pub dwLocalPort: u32,
    pub dwOwningPid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_UDP6ROW_OWNER_MODULE {
    pub ucLocalAddr: [u8; 16],
    pub dwLocalScopeId: u32,
    pub dwLocalPort: u32,
    pub dwOwningPid: u32,
    pub liCreateTimestamp: i64,
    pub dwFlags: i32,
    pub OwningModuleInfo: [u64; TCPIP_OWNING_MODULE_SIZE],
}

#[repr(C)]
pub struct TCPIP_OWNER_MODULE_BASIC_INFO {
    pub pModuleName: *mut u16,
    pub pModulePath: *mut u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NET_ADDRESS_INFO {
    pub Format: u32,
    pub Data: [u8; 524],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct DNS_ADDR {
    pub MaxSa: [u8; 32],
    pub DnsAddrUserDword: [u32; 8],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct DNS_ADDR_ARRAY {
    pub MaxCount: u32,
    pub AddrCount: u32,
    pub Tag: u32,
    pub Family: u16,
    pub WordReserved: u16,
    pub Flags: u32,
    pub MatchFlag: u32,
    pub Reserved1: u32,
    pub Reserved2: u32,
    pub AddrArray: [DNS_ADDR; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP4_ARRAY {
    pub AddrCount: u32,
    pub AddrArray: [u32; 1],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IP_OPTION_INFORMATION {
    pub Ttl: u8,
    pub Tos: u8,
    pub Flags: u8,
    pub OptionsSize: u8,
    pub OptionsData: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ICMP_ECHO_REPLY {
    pub Address: u32,
    pub Status: u32,
    pub RoundTripTime: u32,
    pub DataSize: u16,
    pub Reserved: u16,
    pub Data: *mut c_void,
    pub Options: IP_OPTION_INFORMATION,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct IPV6_ADDRESS_EX {
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u16; 8],
    pub sin6_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ICMPV6_ECHO_REPLY {
    pub Address: IPV6_ADDRESS_EX,
    pub Status: u32,
    pub RoundTripTime: u32,
}

// ---------------------------------------------------------------------------
// Undocumented NSI structs (exact match to Wine include/wine/nsi.h)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ndis_ifinfo_rw {
    pub network_guid: GUID,
    pub admin_status: u32,
    pub alias: IF_COUNTED_STRING,
    pub phys_addr: IF_PHYSICAL_ADDRESS,
    pub pad: u16,
    pub name2: IF_COUNTED_STRING,
    pub unk: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ndis_ifinfo_dynamic {
    pub oper_status: u32,
    pub flags: u32,
    pub media_conn_state: u32,
    pub unk: u32,
    pub mtu: u32,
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
pub struct nsi_ndis_ifinfo_static {
    pub if_index: u32,
    pub descr: IF_COUNTED_STRING,
    pub if_type: u32,
    pub access_type: u32,
    pub unk: u32,
    pub conn_type: u32,
    pub if_guid: GUID,
    pub conn_present: u16,
    pub perm_phys_addr: IF_PHYSICAL_ADDRESS,
    pub flags: u32,
    pub media_type: u32,
    pub phys_medium_type: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ip_cmpt_rw {
    pub not_forwarding: u32,
    pub unk: u32,
    pub default_ttl: u32,
    pub unk2: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ip_cmpt_dynamic {
    pub num_ifs: u32,
    pub num_routes: u32,
    pub unk: u32,
    pub num_addrs: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ip_icmpstats_dynamic {
    pub in_msgs: u32,
    pub in_errors: u32,
    pub in_type_counts: [u32; 256],
    pub out_msgs: u32,
    pub out_errors: u32,
    pub out_type_counts: [u32; 256],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ip_ipstats_dynamic {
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
#[derive(Clone, Copy)]
pub struct nsi_ip_ipstats_static {
    pub reasm_timeout: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ipv4_unicast_key {
    pub luid: NET_LUID,
    pub addr: IN_ADDR,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ipv6_unicast_key {
    pub luid: NET_LUID,
    pub addr: IN6_ADDR,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ip_unicast_rw {
    pub preferred_lifetime: u32,
    pub valid_lifetime: u32,
    pub prefix_origin: u32,
    pub suffix_origin: u32,
    pub on_link_prefix: u32,
    pub unk: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ip_unicast_dynamic {
    pub scope_id: u32,
    pub dad_state: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ip_unicast_static {
    pub creation_time: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ipv4_neighbour_key {
    pub luid: NET_LUID,
    pub luid2: NET_LUID,
    pub addr: IN_ADDR,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ipv6_neighbour_key {
    pub luid: NET_LUID,
    pub luid2: NET_LUID,
    pub addr: IN6_ADDR,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ip_neighbour_rw {
    pub phys_addr: [u8; IF_MAX_PHYS_ADDRESS_LENGTH],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ip_neighbour_dynamic {
    pub state: u32,
    pub time: u32,
    pub is_router: u8,
    pub is_unreachable: u8,
    pub phys_addr_len: u16,
    pub unk: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ipv4_forward_key {
    pub unk: u32,
    pub prefix: IN_ADDR,
    pub prefix_len: u8,
    pub unk2: [u8; 3],
    pub unk3: [u32; 3],
    pub luid: NET_LUID,
    pub luid2: NET_LUID,
    pub next_hop: IN_ADDR,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ipv6_forward_key {
    pub unk: u32,
    pub prefix: IN6_ADDR,
    pub prefix_len: u8,
    pub unk2: [u8; 3],
    pub unk3: [u32; 3],
    pub pad: u32,
    pub luid: NET_LUID,
    pub luid2: NET_LUID,
    pub next_hop: IN6_ADDR,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ip_forward_rw {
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
#[derive(Clone, Copy)]
pub struct nsi_ipv4_forward_dynamic {
    pub age: u32,
    pub unk: [u32; 3],
    pub addr2: IN_ADDR,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ipv6_forward_dynamic {
    pub age: u32,
    pub unk: [u32; 3],
    pub addr2: IN6_ADDR,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ip_forward_static {
    pub origin: u32,
    pub if_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ip_interface_key {
    pub luid: NET_LUID,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_ip_interface_rw {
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
pub struct nsi_ip_interface_dynamic {
    pub if_index: u32,
    pub unk1: u32,
    pub supports_wakeup_patterns: u32,
    pub reachable_time: u32,
    pub connected: u32,
    pub unk2: [u32; 3],
    pub transmit_offload: u8,
    pub _pad: [u8; 3],
    pub unk3: [u32; 13],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_tcp_stats_dynamic {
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
#[derive(Clone, Copy)]
pub struct nsi_tcp_stats_static {
    pub rto_algo: u32,
    pub rto_min: u32,
    pub rto_max: u32,
    pub max_conns: u32,
    pub unk: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_tcp_conn_key {
    pub local: SOCKADDR_INET,
    pub remote: SOCKADDR_INET,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_tcp_conn_dynamic {
    pub state: u32,
    pub unk: [u32; 5],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_tcp_conn_static {
    pub unk: [u32; 3],
    pub pid: u32,
    pub create_time: u64,
    pub mod_info: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_udp_stats_dynamic {
    pub in_dgrams: u64,
    pub no_ports: u32,
    pub in_errs: u32,
    pub out_dgrams: u64,
    pub num_addrs: u32,
    pub unk: [u32; 5],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_udp_endpoint_key {
    pub local: SOCKADDR_INET,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsi_udp_endpoint_static {
    pub pid: u32,
    pub unk: u32,
    pub create_time: u64,
    pub flags: u32,
    pub unk2: u32,
    pub mod_info: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct nsiproxy_icmp_echo {
    pub src: SOCKADDR_INET,
    pub dst: SOCKADDR_INET,
    pub user_reply_ptr: u64,
    pub bits: u8,
    pub ttl: u8,
    pub tos: u8,
    pub flags: u8,
    pub opt_size: u32,
    pub req_size: u32,
    pub timeout: u32,
    pub hop_limit: i32,
    pub data: [u8; 1],
}

// ---------------------------------------------------------------------------
// Compile-time ABI layout assertions (verified against Wine x64 headers)
// ---------------------------------------------------------------------------

const _: () = {
    assert!(size_of::<GUID>() == 16);
    assert!(size_of::<NET_LUID>() == 8);
    assert!(size_of::<NPI_MODULEID>() == 24);
    assert!(size_of::<SOCKADDR_IN>() == 16);
    assert!(size_of::<SOCKADDR_IN6>() == 28);
    assert!(size_of::<SOCKADDR_INET>() == 28);
    assert!(size_of::<SOCKET_ADDRESS>() == 16);
    assert!(size_of::<WSADATA>() == 408);
    assert!(size_of::<IF_COUNTED_STRING>() == 516);
    assert!(size_of::<IF_PHYSICAL_ADDRESS>() == 34);
    assert!(size_of::<IP_ADDR_STRING>() == 48);
    assert!(offset_of!(IP_ADDR_STRING, Context) == 40);

    assert!(size_of::<IP_ADAPTER_INFO>() == 704);
    assert!(offset_of!(IP_ADAPTER_INFO, AdapterName) == 12);
    assert!(offset_of!(IP_ADAPTER_INFO, Description) == 272);
    assert!(offset_of!(IP_ADAPTER_INFO, AddressLength) == 404);
    assert!(offset_of!(IP_ADAPTER_INFO, Address) == 408);
    assert!(offset_of!(IP_ADAPTER_INFO, Index) == 416);
    assert!(offset_of!(IP_ADAPTER_INFO, CurrentIpAddress) == 432);
    assert!(offset_of!(IP_ADAPTER_INFO, IpAddressList) == 440);
    assert!(offset_of!(IP_ADAPTER_INFO, GatewayList) == 488);
    assert!(offset_of!(IP_ADAPTER_INFO, DhcpServer) == 536);
    assert!(offset_of!(IP_ADAPTER_INFO, HaveWins) == 584);
    assert!(offset_of!(IP_ADAPTER_INFO, PrimaryWinsServer) == 592);
    assert!(offset_of!(IP_ADAPTER_INFO, SecondaryWinsServer) == 640);
    assert!(offset_of!(IP_ADAPTER_INFO, LeaseObtained) == 688);
    assert!(offset_of!(IP_ADAPTER_INFO, LeaseExpires) == 696);

    assert!(size_of::<IP_PER_ADAPTER_INFO>() == 64);
    assert!(size_of::<FIXED_INFO>() == 600);
    assert!(offset_of!(FIXED_INFO, CurrentDnsServer) == 264);
    assert!(offset_of!(FIXED_INFO, DnsServerList) == 272);
    assert!(offset_of!(FIXED_INFO, NodeType) == 320);
    assert!(offset_of!(FIXED_INFO, ScopeId) == 324);
    assert!(offset_of!(FIXED_INFO, EnableRouting) == 584);

    assert!(size_of::<IP_ADAPTER_UNICAST_ADDRESS_LH>() == 64);
    assert!(offset_of!(IP_ADAPTER_UNICAST_ADDRESS_LH, OnLinkPrefixLength) == 56);
    assert!(size_of::<IP_ADAPTER_DNS_SERVER_ADDRESS>() == 32);
    assert!(size_of::<IP_ADAPTER_GATEWAY_ADDRESS_LH>() == 32);
    assert!(size_of::<IP_ADAPTER_PREFIX>() == 40);
    assert!(offset_of!(IP_ADAPTER_PREFIX, PrefixLength) == 32);

    assert!(size_of::<IP_ADAPTER_ADDRESSES_LH>() == 448);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, Next) == 8);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, FirstUnicastAddress) == 24);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, FirstDnsServerAddress) == 48);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, DnsSuffix) == 56);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, Description) == 64);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, FriendlyName) == 72);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, PhysicalAddress) == 80);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, Flags) == 92);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, Mtu) == 96);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, ZoneIndices) == 112);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, FirstPrefix) == 176);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, TransmitLinkSpeed) == 184);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, FirstGatewayAddress) == 208);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, Ipv4Metric) == 216);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, Luid) == 224);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, CompartmentId) == 248);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, NetworkGuid) == 252);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, ConnectionType) == 268);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, TunnelType) == 272);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, Dhcpv6Server) == 280);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, Dhcpv6ClientDuid) == 296);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, Dhcpv6ClientDuidLength) == 428);
    assert!(offset_of!(IP_ADAPTER_ADDRESSES_LH, FirstDnsSuffix) == 440);

    assert!(size_of::<MIB_IFROW>() == 860);
    assert!(offset_of!(MIB_IFROW, dwIndex) == 512);
    assert!(offset_of!(MIB_IFROW, bPhysAddr) == 532);
    assert!(offset_of!(MIB_IFROW, dwOperStatus) == 544);
    assert!(offset_of!(MIB_IFROW, dwDescrLen) == 600);
    assert!(offset_of!(MIB_IFROW, bDescr) == 604);

    assert!(size_of::<MIB_IF_ROW2>() == 1352);
    assert!(offset_of!(MIB_IF_ROW2, InterfaceLuid) == 0);
    assert!(offset_of!(MIB_IF_ROW2, InterfaceIndex) == 8);
    assert!(offset_of!(MIB_IF_ROW2, InterfaceGuid) == 12);
    assert!(offset_of!(MIB_IF_ROW2, Alias) == 28);
    assert!(offset_of!(MIB_IF_ROW2, Description) == 542);
    assert!(offset_of!(MIB_IF_ROW2, PhysicalAddressLength) == 1056);
    assert!(offset_of!(MIB_IF_ROW2, InterfaceAndOperStatusFlags) == 1152);
    assert!(offset_of!(MIB_IF_ROW2, OperStatus) == 1156);
    assert!(offset_of!(MIB_IF_ROW2, NetworkGuid) == 1168);
    assert!(offset_of!(MIB_IF_ROW2, TransmitLinkSpeed) == 1192);
    assert!(offset_of!(MIB_IF_ROW2, InOctets) == 1208);
    assert!(offset_of!(MIB_IF_ROW2, OutQLen) == 1344);

    assert!(size_of::<MIB_IPADDRROW>() == 24);
    assert!(offset_of!(MIB_IPADDRROW, dwMask) == 8);
    assert!(offset_of!(MIB_IPADDRROW, wType) == 22);

    assert!(size_of::<MIB_IPFORWARDROW>() == 56);
    assert!(offset_of!(MIB_IPFORWARDROW, dwForwardIfIndex) == 16);
    assert!(offset_of!(MIB_IPFORWARDROW, dwForwardMetric5) == 52);

    assert!(size_of::<MIB_IPFORWARD_ROW2>() == 104);
    assert!(offset_of!(MIB_IPFORWARD_ROW2, DestinationPrefix) == 12);
    assert!(offset_of!(MIB_IPFORWARD_ROW2, NextHop) == 44);
    assert!(offset_of!(MIB_IPFORWARD_ROW2, SitePrefixLength) == 72);
    assert!(offset_of!(MIB_IPFORWARD_ROW2, ValidLifetime) == 76);
    assert!(offset_of!(MIB_IPFORWARD_ROW2, Loopback) == 92);
    assert!(offset_of!(MIB_IPFORWARD_ROW2, Age) == 96);
    assert!(offset_of!(MIB_IPFORWARD_ROW2, Origin) == 100);

    assert!(size_of::<MIB_IPNETROW>() == 24);
    assert!(offset_of!(MIB_IPNETROW, dwAddr) == 16);
    assert!(offset_of!(MIB_IPNETROW, dwType) == 20);

    assert!(size_of::<MIB_IPNET_ROW2>() == 88);
    assert!(offset_of!(MIB_IPNET_ROW2, InterfaceLuid) == 32);
    assert!(offset_of!(MIB_IPNET_ROW2, Flags) == 80);
    assert!(offset_of!(MIB_IPNET_ROW2, ReachabilityTime) == 84);

    assert!(size_of::<MIB_IPINTERFACE_ROW>() == 168);
    assert!(offset_of!(MIB_IPINTERFACE_ROW, RouterDiscoveryBehavior) == 52);
    assert!(offset_of!(MIB_IPINTERFACE_ROW, ZoneIndices) == 80);
    assert!(offset_of!(MIB_IPINTERFACE_ROW, NlMtu) == 152);
    assert!(offset_of!(MIB_IPINTERFACE_ROW, ReachableTime) == 160);
    assert!(offset_of!(MIB_IPINTERFACE_ROW, TransmitOffload) == 164);
    assert!(offset_of!(MIB_IPINTERFACE_ROW, DisableDefaultRoutes) == 166);

    assert!(size_of::<MIB_UNICASTIPADDRESS_ROW>() == 80);
    assert!(offset_of!(MIB_UNICASTIPADDRESS_ROW, InterfaceLuid) == 32);
    assert!(offset_of!(MIB_UNICASTIPADDRESS_ROW, OnLinkPrefixLength) == 60);
    assert!(offset_of!(MIB_UNICASTIPADDRESS_ROW, DadState) == 64);
    assert!(offset_of!(MIB_UNICASTIPADDRESS_ROW, CreationTimeStamp) == 72);

    assert!(size_of::<MIB_IPSTATS>() == 92);
    assert!(size_of::<MIB_ICMP>() == 104);
    assert!(size_of::<MIB_ICMP_EX>() == 2064);
    assert!(size_of::<MIB_TCPSTATS>() == 60);
    assert!(size_of::<MIB_UDPSTATS>() == 20);

    assert!(size_of::<MIB_TCPROW>() == 20);
    assert!(size_of::<MIB_TCPROW_OWNER_PID>() == 24);
    assert!(offset_of!(MIB_TCPROW_OWNER_PID, dwOwningPid) == 20);
    assert!(size_of::<MIB_TCPROW_OWNER_MODULE>() == 160);
    assert!(offset_of!(MIB_TCPROW_OWNER_MODULE, liCreateTimestamp) == 24);
    assert!(offset_of!(MIB_TCPROW_OWNER_MODULE, OwningModuleInfo) == 32);
    assert!(size_of::<MIB_TCPROW2>() == 28);
    assert!(size_of::<MIB_TCP6ROW>() == 52);
    assert!(size_of::<MIB_TCP6ROW_OWNER_PID>() == 56);
    assert!(size_of::<MIB_TCP6ROW_OWNER_MODULE>() == 192);
    assert!(offset_of!(MIB_TCP6ROW_OWNER_MODULE, liCreateTimestamp) == 56);
    assert!(size_of::<MIB_TCP6ROW2>() == 60);

    assert!(size_of::<MIB_UDPROW>() == 8);
    assert!(size_of::<MIB_UDPROW_OWNER_PID>() == 12);
    assert!(offset_of!(MIB_UDPROW_OWNER_PID, dwOwningPid) == 8);
    assert!(size_of::<MIB_UDPROW_OWNER_MODULE>() == 160);
    assert!(offset_of!(MIB_UDPROW_OWNER_MODULE, liCreateTimestamp) == 16);
    assert!(offset_of!(MIB_UDPROW_OWNER_MODULE, dwFlags) == 24);
    assert!(offset_of!(MIB_UDPROW_OWNER_MODULE, OwningModuleInfo) == 32);
    assert!(size_of::<MIB_UDP6ROW>() == 24);
    assert!(size_of::<MIB_UDP6ROW_OWNER_PID>() == 28);
    assert!(size_of::<MIB_UDP6ROW_OWNER_MODULE>() == 176);
    assert!(offset_of!(MIB_UDP6ROW_OWNER_MODULE, liCreateTimestamp) == 32);

    assert!(size_of::<IP_ADAPTER_INDEX_MAP>() == 260);
    assert!(size_of::<IP_INTERFACE_INFO>() == 264);
    assert!(size_of::<IP_OPTION_INFORMATION>() == 16);
    assert!(size_of::<ICMP_ECHO_REPLY>() == 40);
    assert!(size_of::<IPV6_ADDRESS_EX>() == 26);
    assert!(size_of::<ICMPV6_ECHO_REPLY>() == 36);
    assert!(size_of::<NET_ADDRESS_INFO>() == 528);
    assert!(size_of::<DNS_ADDR>() == 64);
    assert!(size_of::<DNS_ADDR_ARRAY>() == 96);
    assert!(offset_of!(DNS_ADDR_ARRAY, AddrArray) == 32);
    assert!(size_of::<IP4_ARRAY>() == 8);
    assert!(size_of::<IO_STATUS_BLOCK>() == 16);

    assert!(size_of::<nsi_ndis_ifinfo_rw>() == 1092);
    assert!(offset_of!(nsi_ndis_ifinfo_rw, alias) == 20);
    assert!(offset_of!(nsi_ndis_ifinfo_rw, phys_addr) == 536);
    assert!(size_of::<nsi_ndis_ifinfo_dynamic>() == 216);
    assert!(offset_of!(nsi_ndis_ifinfo_dynamic, mtu) == 16);
    assert!(offset_of!(nsi_ndis_ifinfo_dynamic, in_discards) == 64);
    assert!(size_of::<nsi_ndis_ifinfo_static>() == 600);
    assert!(offset_of!(nsi_ndis_ifinfo_static, if_guid) == 536);
    assert!(offset_of!(nsi_ndis_ifinfo_static, flags) == 588);
    assert!(size_of::<nsi_ip_cmpt_rw>() == 16);
    assert!(size_of::<nsi_ip_cmpt_dynamic>() == 16);
    assert!(size_of::<nsi_ip_icmpstats_dynamic>() == 2064);
    assert!(size_of::<nsi_ip_ipstats_dynamic>() == 216);
    assert!(offset_of!(nsi_ip_ipstats_dynamic, in_hdr_errs) == 128);
    assert!(size_of::<nsi_ip_ipstats_static>() == 4);
    assert!(size_of::<nsi_ipv4_unicast_key>() == 16);
    assert!(size_of::<nsi_ipv6_unicast_key>() == 24);
    assert!(size_of::<nsi_ip_unicast_rw>() == 28);
    assert!(size_of::<nsi_ip_unicast_dynamic>() == 8);
    assert!(size_of::<nsi_ip_unicast_static>() == 8);
    assert!(size_of::<nsi_ipv4_neighbour_key>() == 24);
    assert!(size_of::<nsi_ipv6_neighbour_key>() == 32);
    assert!(size_of::<nsi_ip_neighbour_rw>() == 32);
    assert!(size_of::<nsi_ip_neighbour_dynamic>() == 16);
    assert!(offset_of!(nsi_ip_neighbour_dynamic, phys_addr_len) == 10);
    assert!(size_of::<nsi_ipv4_forward_key>() == 48);
    assert!(offset_of!(nsi_ipv4_forward_key, luid) == 24);
    assert!(offset_of!(nsi_ipv4_forward_key, next_hop) == 40);
    assert!(size_of::<nsi_ipv6_forward_key>() == 72);
    assert!(offset_of!(nsi_ipv6_forward_key, luid) == 40);
    assert!(offset_of!(nsi_ipv6_forward_key, next_hop) == 56);
    assert!(size_of::<nsi_ip_forward_rw>() == 32);
    assert!(offset_of!(nsi_ip_forward_rw, loopback) == 20);
    assert!(size_of::<nsi_ipv4_forward_dynamic>() == 20);
    assert!(size_of::<nsi_ipv6_forward_dynamic>() == 32);
    assert!(size_of::<nsi_ip_forward_static>() == 8);
    assert!(size_of::<nsi_ip_interface_key>() == 8);
    assert!(size_of::<nsi_ip_interface_rw>() == 240);
    assert!(offset_of!(nsi_ip_interface_rw, zone_indices) == 56);
    assert!(offset_of!(nsi_ip_interface_rw, mtu) == 120);
    assert!(size_of::<nsi_ip_interface_dynamic>() == 88);
    assert!(offset_of!(nsi_ip_interface_dynamic, transmit_offload) == 32);
    assert!(size_of::<nsi_tcp_stats_dynamic>() == 104);
    assert!(offset_of!(nsi_tcp_stats_dynamic, in_segs) == 24);
    assert!(size_of::<nsi_tcp_stats_static>() == 20);
    assert!(size_of::<nsi_tcp_conn_key>() == 56);
    assert!(size_of::<nsi_tcp_conn_dynamic>() == 24);
    assert!(size_of::<nsi_tcp_conn_static>() == 32);
    assert!(offset_of!(nsi_tcp_conn_static, pid) == 12);
    assert!(offset_of!(nsi_tcp_conn_static, create_time) == 16);
    assert!(offset_of!(nsi_tcp_conn_static, mod_info) == 24);
    assert!(size_of::<nsi_udp_stats_dynamic>() == 48);
    assert!(size_of::<nsi_udp_endpoint_key>() == 28);
    assert!(size_of::<nsi_udp_endpoint_static>() == 32);
    assert!(offset_of!(nsi_udp_endpoint_static, create_time) == 8);
    assert!(offset_of!(nsi_udp_endpoint_static, mod_info) == 24);
    assert!(size_of::<nsiproxy_icmp_echo>() == 88);
    assert!(offset_of!(nsiproxy_icmp_echo, opt_size) == 68);
    assert!(offset_of!(nsiproxy_icmp_echo, data) == 84);
};

// ---------------------------------------------------------------------------
// External Win32 imports (compiled only on Windows target)
// ---------------------------------------------------------------------------

#[cfg(not(test))]
unsafe extern "system" {
    // kernel32.dll
    pub fn BindIoCompletionCallback(
        file_handle: *mut c_void,
        func: extern "system" fn(u32, u32, *mut c_void),
        flags: u32,
    ) -> i32;
    pub fn CloseHandle(h: *mut c_void) -> i32;
    pub fn CreateEventW(
        attrs: *const c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut c_void;
    pub fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sec: *const c_void,
        disp: u32,
        flags: u32,
        tmpl: *mut c_void,
    ) -> *mut c_void;
    pub fn DisableThreadLibraryCalls(hinst: *mut c_void) -> i32;
    pub fn DuplicateHandle(
        src_proc: *mut c_void,
        src_handle: *mut c_void,
        dst_proc: *mut c_void,
        dst_handle: *mut *mut c_void,
        desired_access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    pub fn GetComputerNameExA(name_type: u32, buf: *mut u8, size: *mut u32) -> i32;
    pub fn GetCurrentProcess() -> *mut c_void;
    pub fn GetCurrentThread() -> *mut c_void;
    pub fn GetLastError() -> u32;
    pub fn GetProcessHeap() -> *mut c_void;
    pub fn HeapAlloc(heap: *mut c_void, flags: u32, size: usize) -> *mut u8;
    pub fn HeapFree(heap: *mut c_void, flags: u32, mem: *mut c_void) -> i32;
    pub fn K32GetModuleFileNameExW(
        proc_handle: *mut c_void,
        module: *mut c_void,
        filename: *mut u16,
        size: u32,
    ) -> u32;
    pub fn MultiByteToWideChar(
        cp: u32,
        flags: u32,
        src: *const u8,
        src_len: i32,
        dst: *mut u16,
        dst_len: i32,
    ) -> i32;
    pub fn OpenProcess(desired_access: u32, inherit: i32, pid: u32) -> *mut c_void;
    pub fn QueueUserAPC(
        func: extern "system" fn(usize),
        thread: *mut c_void,
        data: usize,
    ) -> u32;
    pub fn SetEvent(event: *mut c_void) -> i32;
    pub fn SetLastError(err: u32);
    pub fn WaitForSingleObject(handle: *mut c_void, ms: u32) -> u32;
    pub fn WideCharToMultiByte(
        cp: u32,
        flags: u32,
        src: *const u16,
        src_len: i32,
        dst: *mut u8,
        dst_len: i32,
        def_char: *const u8,
        used_def: *mut i32,
    ) -> i32;

    // advapi32.dll
    pub fn RegCloseKey(key: *mut c_void) -> i32;
    pub fn RegOpenKeyA(key: *mut c_void, subkey: *const u8, out: *mut *mut c_void) -> i32;
    pub fn RegOpenKeyExA(
        key: *mut c_void,
        subkey: *const u8,
        options: u32,
        sam: u32,
        out: *mut *mut c_void,
    ) -> i32;
    pub fn RegQueryValueExA(
        key: *mut c_void,
        value_name: *const u8,
        reserved: *mut u32,
        val_type: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> i32;

    // dnsapi.dll
    pub fn DnsQueryConfig(
        config: u32,
        flag: u32,
        adapter_name: *const u16,
        reserved: *mut c_void,
        buf: *mut c_void,
        buf_len: *mut u32,
    ) -> i32;

    // nsi.dll
    pub fn NsiAllocateAndGetTable(
        unk: u32,
        module: *const NPI_MODULEID,
        table: u32,
        key_data: *mut *mut u8,
        key_size: u32,
        rw_data: *mut *mut u8,
        rw_size: u32,
        dynamic_data: *mut *mut u8,
        dynamic_size: u32,
        static_data: *mut *mut u8,
        static_size: u32,
        count: *mut u32,
        unk2: u32,
    ) -> u32;
    pub fn NsiCancelChangeNotification(ovr: *mut c_void) -> u32;
    pub fn NsiEnumerateObjectsAllParameters(
        unk: u32,
        unk2: u32,
        module: *const NPI_MODULEID,
        table: u32,
        key_data: *mut u8,
        key_size: u32,
        rw_data: *mut u8,
        rw_size: u32,
        dynamic_data: *mut u8,
        dynamic_size: u32,
        static_data: *mut u8,
        static_size: u32,
        count: *mut u32,
    ) -> u32;
    pub fn NsiFreeTable(
        key_data: *mut c_void,
        rw_data: *mut c_void,
        dynamic_data: *mut c_void,
        static_data: *mut c_void,
    );
    pub fn NsiGetAllParameters(
        unk: u32,
        module: *const NPI_MODULEID,
        table: u32,
        key: *const u8,
        key_size: u32,
        rw_data: *mut u8,
        rw_size: u32,
        dynamic_data: *mut u8,
        dynamic_size: u32,
        static_data: *mut u8,
        static_size: u32,
    ) -> u32;
    pub fn NsiGetParameter(
        unk: u32,
        module: *const NPI_MODULEID,
        table: u32,
        key: *const u8,
        key_size: u32,
        param_type: u32,
        data: *mut u8,
        data_size: u32,
        data_offset: u32,
    ) -> u32;
    pub fn NsiRequestChangeNotification(
        unk: u32,
        module: *const NPI_MODULEID,
        table: u32,
        ovr: *mut c_void,
        handle: *mut *mut c_void,
    ) -> u32;

    // ntdll.dll
    pub fn NtDeviceIoControlFile(
        file_handle: *mut c_void,
        event: *mut c_void,
        apc_routine: *mut c_void,
        apc_context: *mut c_void,
        io_status_block: *mut IO_STATUS_BLOCK,
        ioctl: u32,
        in_buf: *const c_void,
        in_len: u32,
        out_buf: *mut c_void,
        out_len: u32,
    ) -> i32;
    pub fn RtlGUIDFromString(guid_str: *const UNICODE_STRING, guid: *mut GUID) -> i32;
    pub fn RtlInitUnicodeString(dest: *mut UNICODE_STRING, src: *const u16);
    pub fn RtlIpv4AddressToStringA(addr: *const IN_ADDR, s: *mut u8) -> *mut u8;
    pub fn RtlIpv4StringToAddressA(
        s: *const u8,
        strict: u8,
        terminator: *mut *const u8,
        addr: *mut IN_ADDR,
    ) -> i32;
    pub fn RtlIpv4StringToAddressExW(
        s: *const u16,
        strict: u8,
        addr: *mut IN_ADDR,
        port: *mut u16,
    ) -> i32;
    pub fn RtlIpv6StringToAddressExW(
        s: *const u16,
        addr: *mut IN6_ADDR,
        scope_id: *mut u32,
        port: *mut u16,
    ) -> i32;
    pub fn RtlNtStatusToDosError(status: i32) -> u32;

    // ws2_32.dll
    pub fn WSAStartup(ver: u16, data: *mut WSADATA) -> i32;
    pub fn WSACleanup() -> i32;
    pub fn socket(af: i32, sock_type: i32, proto: i32) -> usize;
    pub fn connect(s: usize, name: *const u8, namelen: i32) -> i32;
    pub fn getsockname(s: usize, name: *mut u8, namelen: *mut i32) -> i32;
    pub fn closesocket(s: usize) -> i32;
}

// ---------------------------------------------------------------------------
// Entrypoint & generic stub export
// ---------------------------------------------------------------------------

#[cfg(not(test))]
#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    hinst: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        unsafe {
            let _ = DisableThreadLibraryCalls(hinst);
        }
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn iphlpapi_stub_not_impl() -> u32 {
    ERROR_CALL_NOT_IMPLEMENTED
}

// ---------------------------------------------------------------------------
// Freestanding string, heap, and sort helpers
// ---------------------------------------------------------------------------

#[inline]
pub unsafe fn heap_alloc(flags: u32, size: usize) -> *mut u8 {
    #[cfg(not(test))]
    unsafe {
        HeapAlloc(GetProcessHeap(), flags, size)
    }
    #[cfg(test)]
    {
        let _ = (flags, size);
        ptr::null_mut()
    }
}

#[inline]
pub unsafe fn heap_free(mem: *mut c_void) {
    if !mem.is_null() {
        #[cfg(not(test))]
        unsafe {
            let _ = HeapFree(GetProcessHeap(), 0, mem);
        }
        #[cfg(test)]
        {
            let _ = mem;
        }
    }
}

#[inline]
pub unsafe fn wcslen_volatile(s: *const u16) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    loop {
        let ch = unsafe { ptr::read_volatile(s.add(len)) };
        if ch == 0 {
            return len;
        }
        len += 1;
    }
}

#[inline]
pub unsafe fn strlen_volatile(s: *const u8) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    loop {
        let ch = unsafe { ptr::read_volatile(s.add(len)) };
        if ch == 0 {
            return len;
        }
        len += 1;
    }
}

#[inline]
pub fn cmp_u32(a: u32, b: u32) -> i32 {
    if a < b {
        -1
    } else if a > b {
        1
    } else {
        0
    }
}

#[inline]
pub fn cmp_u16(a: u16, b: u16) -> i32 {
    if a < b {
        -1
    } else if a > b {
        1
    } else {
        0
    }
}

/// Non-recursive in-place heapsort (O(n log n) worst-case, O(1) stack).
pub unsafe fn sort_items<T: Copy>(base: *mut T, count: usize, cmp: fn(&T, &T) -> i32) {
    if base.is_null() || count <= 1 {
        return;
    }
    unsafe fn sift_down<T: Copy>(
        base: *mut T,
        mut root: usize,
        end: usize,
        cmp: fn(&T, &T) -> i32,
    ) {
        loop {
            let mut child = root.saturating_mul(2).saturating_add(1);
            if child >= end {
                break;
            }
            if child + 1 < end {
                let c_ref = unsafe { &*base.add(child) };
                let r_ref = unsafe { &*base.add(child + 1) };
                if cmp(c_ref, r_ref) < 0 {
                    child += 1;
                }
            }
            let root_val = unsafe { *base.add(root) };
            let child_val = unsafe { *base.add(child) };
            if cmp(&root_val, &child_val) < 0 {
                unsafe {
                    *base.add(root) = child_val;
                    *base.add(child) = root_val;
                }
                root = child;
            } else {
                break;
            }
        }
    }

    let mut start = count / 2;
    while start > 0 {
        start -= 1;
        unsafe { sift_down(base, start, count, cmp) };
    }
    let mut end = count;
    while end > 1 {
        end -= 1;
        unsafe {
            let tmp = *base;
            *base = *base.add(end);
            *base.add(end) = tmp;
            sift_down(base, 0, end, cmp);
        }
    }
}

/// Copies an `IF_COUNTED_STRING` into a NUL-terminated UTF-16 destination buffer.
pub unsafe fn if_counted_string_copy(dst: *mut u16, len: usize, src: *const IF_COUNTED_STRING) {
    if dst.is_null() || len == 0 {
        return;
    }
    let max_bytes = len.saturating_mul(2);
    let mut copy_bytes = if src.is_null() {
        0
    } else {
        unsafe { (*src).Length as usize }
    };
    if copy_bytes >= max_bytes || copy_bytes > IF_MAX_STRING_SIZE.saturating_mul(2) + 2 {
        copy_bytes = 0;
    }
    if copy_bytes > 0 {
        unsafe {
            ptr::copy_nonoverlapping((*src).String.as_ptr() as *const u8, dst as *mut u8, copy_bytes);
        }
    }
    unsafe {
        ptr::write_bytes((dst as *mut u8).add(copy_bytes), 0, max_bytes - copy_bytes);
    }
}

#[inline]
pub fn mem_cmp_bytes(a: *const u8, b: *const u8, n: usize) -> i32 {
    let mut i = 0usize;
    while i < n {
        let (x, y) = unsafe { (*a.add(i), *b.add(i)) };
        if x != y {
            return (x as i32) - (y as i32);
        }
        i += 1;
    }
    0
}

#[inline]
pub fn format_hex_upper(val: u32, digits: usize, out: &mut [u8], pos: &mut usize) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut i = digits;
    while i > 0 {
        i -= 1;
        let nibble = ((val >> (i * 4)) & 0xF) as usize;
        if let (Some(dst), Some(&ch)) = (out.get_mut(*pos), HEX.get(nibble)) {
            *dst = ch;
            *pos += 1;
        }
    }
}

#[inline]
pub fn push_dec_u32(mut val: u32, out: &mut [u16], pos: &mut usize) {
    let mut tmp = [0u16; 10];
    let mut n = 0usize;
    if val == 0 {
        tmp[0] = b'0' as u16;
        n = 1;
    } else {
        while val > 0 {
            if let Some(slot) = tmp.get_mut(n) {
                *slot = (b'0' as u32 + (val % 10)) as u16;
                val /= 10;
                n += 1;
            } else {
                break;
            }
        }
    }
    while n > 0 {
        n -= 1;
        if let (Some(dst), Some(&ch)) = (out.get_mut(*pos), tmp.get(n)) {
            *dst = ch;
            *pos += 1;
        }
    }
}

pub fn format_guid_bytes(guid: &GUID) -> [u8; CHARS_IN_GUID] {
    let mut out = [0u8; CHARS_IN_GUID];
    out[0] = b'{';
    let mut p = 1usize;
    format_hex_upper(guid.Data1, 8, &mut out, &mut p);
    if let Some(dst) = out.get_mut(p) {
        *dst = b'-';
        p += 1;
    }
    format_hex_upper(guid.Data2 as u32, 4, &mut out, &mut p);
    if let Some(dst) = out.get_mut(p) {
        *dst = b'-';
        p += 1;
    }
    format_hex_upper(guid.Data3 as u32, 4, &mut out, &mut p);
    if let Some(dst) = out.get_mut(p) {
        *dst = b'-';
        p += 1;
    }
    format_hex_upper(guid.Data4[0] as u32, 2, &mut out, &mut p);
    format_hex_upper(guid.Data4[1] as u32, 2, &mut out, &mut p);
    if let Some(dst) = out.get_mut(p) {
        *dst = b'-';
        p += 1;
    }
    let mut i = 2usize;
    while i < 8 {
        if let Some(&b) = guid.Data4.get(i) {
            format_hex_upper(b as u32, 2, &mut out, &mut p);
        }
        i += 1;
    }
    out[37] = b'}';
    out[38] = 0;
    out
}

/// Parses an ASCII-range decimal integer from a UTF-16 buffer (matching `wcstol(..., 10)`).
pub fn parse_dec_u16(slice: &[u16]) -> u32 {
    let mut i = 0usize;
    while i < slice.len() {
        let ch = slice[i];
        if ch == b' ' as u16 || ch == b'\t' as u16 || ch == b'\r' as u16 || ch == b'\n' as u16 {
            i += 1;
        } else {
            break;
        }
    }
    let mut neg = false;
    if let Some(&ch) = slice.get(i) {
        if ch == b'-' as u16 {
            neg = true;
            i += 1;
        } else if ch == b'+' as u16 {
            i += 1;
        }
    }
    let mut acc = 0u32;
    while i < slice.len() {
        let ch = slice[i];
        if ch >= b'0' as u16 && ch <= b'9' as u16 {
            acc = acc.wrapping_mul(10).wrapping_add((ch - b'0' as u16) as u32);
            i += 1;
        } else {
            break;
        }
    }
    if neg {
        acc.wrapping_neg()
    } else {
        acc
    }
}

#[inline]
pub fn table_byte_size(header_size: usize, elem_size: usize, count: usize) -> Option<usize> {
    elem_size.checked_mul(count)?.checked_add(header_size)
}

// ---------------------------------------------------------------------------
// Host unit tests (Step 3)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_convert_length_to_ipv4_mask() {
        let mut mask = 0x1234_5678u32;
        assert_eq!(
            unsafe { ConvertLengthToIpv4Mask(0, &mut mask) },
            ERROR_SUCCESS
        );
        assert_eq!(mask, 0x0000_0000);

        assert_eq!(
            unsafe { ConvertLengthToIpv4Mask(8, &mut mask) },
            ERROR_SUCCESS
        );
        assert_eq!(mask, 0xFF00_0000u32.to_be());

        assert_eq!(
            unsafe { ConvertLengthToIpv4Mask(24, &mut mask) },
            ERROR_SUCCESS
        );
        assert_eq!(mask, 0xFFFF_FF00u32.to_be());

        assert_eq!(
            unsafe { ConvertLengthToIpv4Mask(32, &mut mask) },
            ERROR_SUCCESS
        );
        assert_eq!(mask, 0xFFFF_FFFFu32);

        assert_eq!(
            unsafe { ConvertLengthToIpv4Mask(33, &mut mask) },
            ERROR_INVALID_PARAMETER
        );
        assert_eq!(mask, INADDR_NONE);
    }

    #[test]
    fn test_net_luid_bitfield_packing() {
        let luid = NET_LUID::from_parts(IF_TYPE_ETHERNET_CSMACD as u16, 0x12_3456);
        assert_eq!(luid.reserved(), 0);
        assert_eq!(luid.net_luid_index(), 0x12_3456);
        assert_eq!(luid.if_type(), 6);
        assert_eq!(luid.Value, (6u64 << 48) | (0x12_3456u64 << 24));

        let mut mut_luid = NET_LUID { Value: 0x00AB_CDEF };
        mut_luid.set_net_luid_index(32768);
        mut_luid.set_if_type(IF_TYPE_SOFTWARE_LOOPBACK as u16);
        assert_eq!(mut_luid.reserved(), 0x00AB_CDEF);
        assert_eq!(mut_luid.net_luid_index(), 32768);
        assert_eq!(mut_luid.if_type(), 24);
    }

    #[test]
    fn test_luid_name_round_trip() {
        let cases = [
            (IF_TYPE_OTHER as u16, 1u32, "other_1"),
            (IF_TYPE_ETHERNET_CSMACD as u16, 32768u32, "ethernet_32768"),
            (IF_TYPE_SOFTWARE_LOOPBACK as u16, 0u32, "loopback_0"),
            (IF_TYPE_IEEE80211 as u16, 42u32, "wireless_42"),
            (161u16, 7u32, "iftype161_7"),
        ];
        for (if_type, idx, expected) in cases {
            let luid = NET_LUID::from_parts(if_type, idx);
            let mut buf = [0u16; IF_MAX_STRING_SIZE + 1];
            let err = unsafe { ConvertInterfaceLuidToNameW(&luid, buf.as_mut_ptr(), buf.len()) };
            assert_eq!(err, ERROR_SUCCESS);

            let mut expected_w = [0u16; 64];
            for (i, b) in expected.bytes().enumerate() {
                expected_w[i] = b as u16;
            }
            let len = unsafe { wcslen_volatile(buf.as_ptr()) };
            assert_eq!(&buf[..len], &expected_w[..expected.len()]);

            let mut parsed = NET_LUID { Value: u64::MAX };
            let err2 = unsafe { ConvertInterfaceNameToLuidW(buf.as_ptr(), &mut parsed) };
            assert_eq!(err2, ERROR_SUCCESS);
            assert_eq!(parsed.if_type(), if_type);
            assert_eq!(parsed.net_luid_index(), idx);
            assert_eq!(parsed.reserved(), 0);
        }

        // Invalid names and small buffer checks.
        let mut parsed = NET_LUID::default();
        let bad: [u16; 4] = [b'b' as u16, b'a' as u16, b'd' as u16, 0];
        assert_eq!(
            unsafe { ConvertInterfaceNameToLuidW(bad.as_ptr(), &mut parsed) },
            ERROR_INVALID_NAME
        );
        let luid = NET_LUID::from_parts(6, 32768);
        let mut tiny = [0u16; 4];
        assert_eq!(
            unsafe { ConvertInterfaceLuidToNameW(&luid, tiny.as_mut_ptr(), tiny.len()) },
            ERROR_NOT_ENOUGH_MEMORY
        );
    }

    #[test]
    fn test_guid_format_and_sort() {
        let g = GUID {
            Data1: 0x0123_4567,
            Data2: 0x89AB,
            Data3: 0xCDEF,
            Data4: [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF],
        };
        let mut s = [0u8; CHARS_IN_GUID];
        assert_eq!(
            unsafe { ConvertGuidToStringA(&g, s.as_mut_ptr(), s.len() as u32) },
            ERROR_SUCCESS
        );
        assert_eq!(&s[..38], b"{01234567-89AB-CDEF-0123-456789ABCDEF}");
        assert_eq!(s[38], 0);
        assert_eq!(
            unsafe { ConvertGuidToStringA(&g, s.as_mut_ptr(), 38) },
            ERROR_INSUFFICIENT_BUFFER
        );

        let mut arr = [9u32, 1, 5, 3, 7, 2, 8, 4, 6, 0];
        unsafe { sort_items(arr.as_mut_ptr(), arr.len(), |a, b| cmp_u32(*a, *b)) };
        assert_eq!(arr, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    }

    #[test]
    fn test_map_6to4() {
        let mut a6 = SOCKADDR_IN6::default();
        a6.sin6_family = AF_INET6;
        a6.sin6_port = 8080u16.to_be();
        a6.sin6_addr.u = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 1, 2, 3, 4];
        let mapped = adapters::map_6to4(&a6).expect("valid v4-mapped v6");
        assert_eq!(mapped.sin_family, AF_INET);
        assert_eq!(mapped.sin_port, 8080u16.to_be());
        assert_eq!(mapped.sin_addr.s_addr, u32::from_ne_bytes([1, 2, 3, 4]));

        a6.sin6_addr.u[0] = 0x20;
        assert!(adapters::map_6to4(&a6).is_none());

        a6.sin6_addr.u[0] = 0;
        a6.sin6_family = AF_INET;
        assert!(adapters::map_6to4(&a6).is_none());
    }

    #[test]
    fn test_tcp_row_cmp() {
        let mk = |la: [u8; 4], lp: u16, ra: [u8; 4], rp: u16| MIB_TCPROW {
            dwState: 5,
            dwLocalAddr: u32::from_ne_bytes(la),
            dwLocalPort: lp.to_be() as u32,
            dwRemoteAddr: u32::from_ne_bytes(ra),
            dwRemotePort: rp.to_be() as u32,
        };
        // Same high octets, differ in 3rd octet (where low-16-bit comparison fails).
        let a = mk([10, 0, 1, 2], 443, [192, 0, 2, 1], 1000);
        let b = mk([10, 0, 2, 2], 443, [192, 0, 2, 1], 1000);
        assert!(tables::tcp_row_cmp(&a, &b) < 0);
        assert!(tables::tcp_row_cmp(&b, &a) > 0);
        // Same local addr & port, differ in remote high octet.
        let c = mk([10, 0, 1, 2], 443, [192, 0, 3, 1], 1000);
        assert!(tables::tcp_row_cmp(&a, &c) < 0);
        assert_eq!(tables::tcp_row_cmp(&a, &a), 0);
        // Port tie-break.
        let d = mk([10, 0, 1, 2], 444, [192, 0, 2, 1], 1000);
        assert!(tables::tcp_row_cmp(&a, &d) < 0);
    }

    #[test]
    fn test_ipv4_mask_prefix_len() {
        assert_eq!(tables::ipv4_mask_prefix_len(0x0000_0000u32.to_be()), 0);
        assert_eq!(tables::ipv4_mask_prefix_len(0xFF00_0000u32.to_be()), 8);
        assert_eq!(tables::ipv4_mask_prefix_len(0xFFFF_FF00u32.to_be()), 24);
        assert_eq!(tables::ipv4_mask_prefix_len(0xFFFF_FF80u32.to_be()), 25);
        assert_eq!(tables::ipv4_mask_prefix_len(0xFFFF_FFFFu32.to_be()), 32);
    }

    #[test]
    fn test_dns_addr_count_clamped() {
        // Header offset is 32, each DNS_ADDR is 64 B -> 224 B holds exactly 3 entries.
        let buf_3 = offset_of!(DNS_ADDR_ARRAY, AddrArray) + 3 * size_of::<DNS_ADDR>();
        assert_eq!(adapters::dns_addr_count_clamped(5, 0), 0);
        assert_eq!(adapters::dns_addr_count_clamped(5, 16), 0);
        assert_eq!(adapters::dns_addr_count_clamped(1, buf_3), 1);
        assert_eq!(adapters::dns_addr_count_clamped(3, buf_3), 3);
        assert_eq!(adapters::dns_addr_count_clamped(999, buf_3), 3);
    }
}
