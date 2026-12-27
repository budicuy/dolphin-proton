//! MIB tables, statistics, notifications, owner module lookups, and Wine-matching stubs.

use core::ffi::c_void;
#[cfg(not(test))]
use core::mem::{offset_of, size_of};
use core::ptr;

#[cfg(not(test))]
use crate::{
    AF_INET, AF_INET6, AF_UNSPEC, CHARS_IN_GUID, CP_ACP, CloseHandle, DEVICE_TCPIP_W,
    ERROR_FILE_NOT_FOUND, ERROR_HOST_UNREACHABLE, ERROR_INSUFFICIENT_BUFFER,
    ERROR_NETWORK_UNREACHABLE, ERROR_NO_DATA, ERROR_NOT_ENOUGH_MEMORY, ERROR_NOT_FOUND,
    ERROR_OUTOFMEMORY, ERROR_PATH_NOT_FOUND, GetLastError, GetProcessHeap, HEAP_ZERO_MEMORY, HeapAlloc, HeapFree,
    ICMP4_DST_UNREACH, ICMP4_ECHO_REPLY, ICMP4_ECHO_REQUEST, ICMP4_MASK_REPLY, ICMP4_MASK_REQUEST,
    ICMP4_PARAM_PROB, ICMP4_REDIRECT, ICMP4_SOURCE_QUENCH, ICMP4_TIME_EXCEEDED,
    ICMP4_TIMESTAMP_REPLY, ICMP4_TIMESTAMP_REQUEST, IF_MAX_STRING_SIZE, IP_ADDRESS_PREFIX,
    IPPROTO_UDP,
    IfOperStatusUp, K32GetModuleFileNameExW, MAX_PATH, MIB_ANYCASTIPADDRESS_TABLE,
    MIB_ICMP_EX, MIB_IF_OPER_STATUS_NON_OPERATIONAL, MIB_IF_OPER_STATUS_OPERATIONAL,
    MIB_IF_ROW2, MIB_IF_TABLE2, MIB_IFROW, MIB_IFTABLE, MIB_IPADDR_PRIMARY, MIB_IPADDRROW,
    MIB_IPADDRTABLE, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPFORWARDROW,
    MIB_IPFORWARDTABLE, MIB_IPINTERFACE_ROW, MIB_IPINTERFACE_TABLE, MIB_IPNET_ROW2,
    MIB_IPNET_TABLE2, MIB_IPNET_TYPE_DYNAMIC, MIB_IPNET_TYPE_INVALID, MIB_IPNET_TYPE_OTHER,
    MIB_IPNET_TYPE_STATIC, MIB_IPNETROW, MIB_IPNETTABLE, MIB_IPROUTE_TYPE_DIRECT,
    MIB_IPROUTE_TYPE_INDIRECT, MIB_IPROUTE_TYPE_INVALID, MIB_IPSTATS, MIB_TCP6ROW,
    MIB_TCP6ROW_OWNER_MODULE, MIB_TCP6ROW_OWNER_PID, MIB_TCP6ROW2,
    MIB_TCPROW_OWNER_MODULE, MIB_TCPROW_OWNER_PID, MIB_TCPROW2, MIB_TCPSTATS, MIB_UDP6ROW,
    MIB_UDP6ROW_OWNER_MODULE, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW, MIB_UDPROW_OWNER_MODULE,
    MIB_UDPROW_OWNER_PID, MIB_UDPSTATS, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
    MibIfTableNormal, MibIfTableNormalWithoutStatistics, NET_IF_DIRECTION_SENDRECEIVE,
    NPI_MS_IPV4_MODULEID, NPI_MS_NDIS_MODULEID, NPI_MS_TCP_MODULEID, NPI_MS_UDP_MODULEID,
    NSI_IP_COMPARTMENT_TABLE, NSI_IP_FORWARD_TABLE, NSI_IP_ICMPSTATS_TABLE,
    NSI_IP_INTERFACE_TABLE, NSI_IP_IPSTATS_TABLE, NSI_IP_NEIGHBOUR_TABLE, NSI_IP_UNICAST_TABLE,
    NSI_NDIS_IFINFO_TABLE, NSI_TCP_ALL_TABLE, NSI_TCP_ESTAB_TABLE, NSI_TCP_LISTEN_TABLE,
    NSI_TCP_STATS_TABLE, NSI_UDP_ENDPOINT_TABLE, NSI_UDP_STATS_TABLE, NlnsDelay,
    NlnsIncomplete, NlnsPermanent, NlnsProbe, NlnsReachable, NlnsStale, NlnsUnreachable,
    NsiAllocateAndGetTable, NsiCancelChangeNotification, NsiFreeTable, NsiGetAllParameters,
    NsiRequestChangeNotification, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    SOCK_DGRAM, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET, SetLastError,
    TCP_TABLE_BASIC_ALL, TCP_TABLE_BASIC_CONNECTIONS, TCP_TABLE_BASIC_LISTENER,
    TCP_TABLE_OWNER_MODULE_ALL, TCP_TABLE_OWNER_MODULE_CONNECTIONS,
    TCP_TABLE_OWNER_MODULE_LISTENER, TCP_TABLE_OWNER_PID_ALL, TCP_TABLE_OWNER_PID_CONNECTIONS,
    TCP_TABLE_OWNER_PID_LISTENER, TCP_TABLE2, TCPIP_OWNER_MODULE_BASIC_INFO,
    TCPIP_OWNER_MODULE_INFO_BASIC, TUNNEL_TYPE_NONE, UDP_TABLE_BASIC, UDP_TABLE_OWNER_MODULE,
    UDP_TABLE_OWNER_PID, WSACleanup, WSADATA, WSAStartup, WideCharToMultiByte,
    adapters::{
        ConvertGuidToStringW, ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToIndex,
        ConvertLengthToIpv4Mask, FreeMibTable,
    },
    closesocket, connect, getsockname, heap_alloc, heap_free,
    if_counted_string_copy, ip_module_id, mem_cmp_bytes, nsi_ip_cmpt_dynamic, nsi_ip_cmpt_rw,
    nsi_ip_forward_rw, nsi_ip_forward_static, nsi_ip_icmpstats_dynamic, nsi_ip_interface_dynamic,
    nsi_ip_interface_key, nsi_ip_interface_rw, nsi_ip_ipstats_dynamic, nsi_ip_ipstats_static,
    nsi_ip_neighbour_dynamic, nsi_ip_neighbour_rw, nsi_ip_unicast_dynamic, nsi_ip_unicast_rw,
    nsi_ip_unicast_static, nsi_ipv4_forward_dynamic, nsi_ipv4_forward_key,
    nsi_ipv4_neighbour_key, nsi_ipv4_unicast_key, nsi_ipv6_forward_dynamic, nsi_ipv6_forward_key,
    nsi_ipv6_neighbour_key, nsi_ipv6_unicast_key, nsi_ndis_ifinfo_dynamic, nsi_ndis_ifinfo_rw,
    nsi_ndis_ifinfo_static, nsi_tcp_conn_dynamic, nsi_tcp_conn_key, nsi_tcp_conn_static,
    nsi_tcp_stats_dynamic, nsi_tcp_stats_static, nsi_udp_endpoint_key, nsi_udp_endpoint_static,
    nsi_udp_stats_dynamic, socket, sort_items, table_byte_size, wcslen_volatile,
};
use crate::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, ERROR_SUCCESS,
    MIB_TCP6ROW_OWNER_MODULE as Tcp6ModRow, MIB_TCPROW, MIB_TCPROW_OWNER_MODULE as TcpModRow,
    MibInitialNotification, NET_LUID, cmp_u16, cmp_u32,
};

// ---------------------------------------------------------------------------
// Interface rows / tables
// ---------------------------------------------------------------------------

#[cfg(not(test))]
unsafe fn if_row_fill(
    row: *mut MIB_IFROW,
    rw: &nsi_ndis_ifinfo_rw,
    dyn_p: &nsi_ndis_ifinfo_dynamic,
    stat: &nsi_ndis_ifinfo_static,
) {
    let prefix_len = DEVICE_TCPIP_W.len() - 1;
    unsafe {
        ptr::copy_nonoverlapping(DEVICE_TCPIP_W.as_ptr(), (*row).wszName.as_mut_ptr(), prefix_len);
        let _ = ConvertGuidToStringW(
            &stat.if_guid,
            (*row).wszName.as_mut_ptr().add(prefix_len),
            CHARS_IN_GUID as u32,
        );
        (*row).dwIndex = stat.if_index;
        (*row).dwType = stat.if_type;
        (*row).dwMtu = dyn_p.mtu;
        (*row).dwSpeed = dyn_p.rcv_speed as u32;
        let mut phys_len = rw.phys_addr.Length as usize;
        if phys_len > (*row).bPhysAddr.len() {
            phys_len = 0;
        }
        (*row).dwPhysAddrLen = phys_len as u32;
        ptr::copy_nonoverlapping(
            rw.phys_addr.Address.as_ptr(),
            (*row).bPhysAddr.as_mut_ptr(),
            phys_len,
        );
        (*row).dwAdminStatus = rw.admin_status;
        (*row).dwOperStatus = if dyn_p.oper_status == IfOperStatusUp {
            MIB_IF_OPER_STATUS_OPERATIONAL
        } else {
            MIB_IF_OPER_STATUS_NON_OPERATIONAL
        };
        (*row).dwLastChange = 0;
        (*row).dwInOctets = dyn_p.in_octets as u32;
        (*row).dwInUcastPkts = dyn_p.in_ucast_pkts as u32;
        (*row).dwInNUcastPkts = dyn_p.in_bcast_pkts.wrapping_add(dyn_p.in_mcast_pkts) as u32;
        (*row).dwInDiscards = dyn_p.in_discards as u32;
        (*row).dwInErrors = dyn_p.in_errors as u32;
        (*row).dwInUnknownProtos = 0;
        (*row).dwOutOctets = dyn_p.out_octets as u32;
        (*row).dwOutUcastPkts = dyn_p.out_ucast_pkts as u32;
        (*row).dwOutNUcastPkts = dyn_p.out_bcast_pkts.wrapping_add(dyn_p.out_mcast_pkts) as u32;
        (*row).dwOutDiscards = dyn_p.out_discards as u32;
        (*row).dwOutErrors = dyn_p.out_errors as u32;
        (*row).dwOutQLen = 0;
        let descr_bytes = (stat.descr.Length as usize).min(IF_MAX_STRING_SIZE * 2 + 2);
        let dlen = WideCharToMultiByte(
            CP_ACP,
            0,
            stat.descr.String.as_ptr(),
            (descr_bytes / 2) as i32,
            (*row).bDescr.as_mut_ptr(),
            ((*row).bDescr.len() - 1) as i32,
            ptr::null(),
            ptr::null_mut(),
        ) as u32;
        (*row).dwDescrLen = dlen;
        if (dlen as usize) < (*row).bDescr.len() {
            (*row).bDescr[dlen as usize] = 0;
        }
    }
}

#[cfg(not(test))]
fn ifrow_cmp(a: &MIB_IFROW, b: &MIB_IFROW) -> i32 {
    cmp_u32(a.dwIndex, b.dwIndex)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIfEntry(row: *mut crate::MIB_IFROW) -> u32 {
    #[cfg(test)]
    {
        let _ = row;
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if row.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut luid = NET_LUID::default();
        let err = unsafe { ConvertInterfaceIndexToLuid((*row).dwIndex, &mut luid) };
        if err != ERROR_SUCCESS {
            return err;
        }
        let rw = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<nsi_ndis_ifinfo_rw>()) };
        let dyn_p = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<nsi_ndis_ifinfo_dynamic>()) };
        let stat = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<nsi_ndis_ifinfo_static>()) };
        if rw.is_null() || dyn_p.is_null() || stat.is_null() {
            unsafe {
                heap_free(rw as *mut c_void);
                heap_free(dyn_p as *mut c_void);
                heap_free(stat as *mut c_void);
            }
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        let err = unsafe {
            NsiGetAllParameters(
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_IFINFO_TABLE,
                &luid as *const _ as *const u8,
                size_of::<NET_LUID>() as u32,
                rw,
                size_of::<nsi_ndis_ifinfo_rw>() as u32,
                dyn_p,
                size_of::<nsi_ndis_ifinfo_dynamic>() as u32,
                stat,
                size_of::<nsi_ndis_ifinfo_static>() as u32,
            )
        };
        if err == ERROR_SUCCESS {
            unsafe {
                if_row_fill(
                    row,
                    &*(rw as *const nsi_ndis_ifinfo_rw),
                    &*(dyn_p as *const nsi_ndis_ifinfo_dynamic),
                    &*(stat as *const nsi_ndis_ifinfo_static),
                );
            }
        }
        unsafe {
            heap_free(rw as *mut c_void);
            heap_free(dyn_p as *mut c_void);
            heap_free(stat as *mut c_void);
        }
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIfTable(
    table: *mut crate::MIB_IFTABLE,
    size: *mut u32,
    sort: i32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, size, sort);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if size.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut keys: *mut u8 = ptr::null_mut();
        let mut rw: *mut u8 = ptr::null_mut();
        let mut dyn_p: *mut u8 = ptr::null_mut();
        let mut stat: *mut u8 = ptr::null_mut();
        let mut count = 0u32;
        let err = unsafe {
            NsiAllocateAndGetTable(
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_IFINFO_TABLE,
                &mut keys,
                size_of::<NET_LUID>() as u32,
                &mut rw,
                size_of::<nsi_ndis_ifinfo_rw>() as u32,
                &mut dyn_p,
                size_of::<nsi_ndis_ifinfo_dynamic>() as u32,
                &mut stat,
                size_of::<nsi_ndis_ifinfo_static>() as u32,
                &mut count,
                0,
            )
        };
        if err != ERROR_SUCCESS {
            return err;
        }
        let Some(needed) = table_byte_size(
            offset_of!(MIB_IFTABLE, table),
            size_of::<MIB_IFROW>(),
            count as usize,
        ) else {
            unsafe {
                NsiFreeTable(keys as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, stat as *mut c_void);
            }
            return ERROR_NOT_ENOUGH_MEMORY;
        };
        let mut res = ERROR_SUCCESS;
        if table.is_null() || (unsafe { *size } as usize) < needed {
            unsafe { *size = needed as u32 };
            res = ERROR_INSUFFICIENT_BUFFER;
        } else {
            unsafe {
                (*table).dwNumEntries = count;
                let out = (*table).table.as_mut_ptr();
                let mut i = 0usize;
                while i < count as usize {
                    if_row_fill(
                        out.add(i),
                        &*(rw as *const nsi_ndis_ifinfo_rw).add(i),
                        &*(dyn_p as *const nsi_ndis_ifinfo_dynamic).add(i),
                        &*(stat as *const nsi_ndis_ifinfo_static).add(i),
                    );
                    i += 1;
                }
                if sort != 0 {
                    sort_items(out, count as usize, ifrow_cmp);
                }
            }
        }
        unsafe {
            NsiFreeTable(keys as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, stat as *mut c_void);
        }
        res
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AllocateAndGetIfTableFromStack(
    table: *mut *mut crate::MIB_IFTABLE,
    sort: i32,
    heap: *mut c_void,
    flags: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, sort, heap, flags);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if table.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut keys: *mut u8 = ptr::null_mut();
        let mut rw: *mut u8 = ptr::null_mut();
        let mut dyn_p: *mut u8 = ptr::null_mut();
        let mut stat: *mut u8 = ptr::null_mut();
        let mut count = 0u32;
        let err = unsafe {
            NsiAllocateAndGetTable(
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_IFINFO_TABLE,
                &mut keys,
                size_of::<NET_LUID>() as u32,
                &mut rw,
                size_of::<nsi_ndis_ifinfo_rw>() as u32,
                &mut dyn_p,
                size_of::<nsi_ndis_ifinfo_dynamic>() as u32,
                &mut stat,
                size_of::<nsi_ndis_ifinfo_static>() as u32,
                &mut count,
                0,
            )
        };
        if err != ERROR_SUCCESS {
            return err;
        }
        let Some(sz) = table_byte_size(
            offset_of!(MIB_IFTABLE, table),
            size_of::<MIB_IFROW>(),
            count as usize,
        ) else {
            unsafe {
                NsiFreeTable(keys as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, stat as *mut c_void);
            }
            return ERROR_NOT_ENOUGH_MEMORY;
        };
        let buf = unsafe { HeapAlloc(heap, flags, sz) } as *mut MIB_IFTABLE;
        let mut res = ERROR_SUCCESS;
        if buf.is_null() {
            res = ERROR_NOT_ENOUGH_MEMORY;
        } else {
            unsafe {
                *table = buf;
                (*buf).dwNumEntries = count;
                let out = (*buf).table.as_mut_ptr();
                let mut i = 0usize;
                while i < count as usize {
                    if_row_fill(
                        out.add(i),
                        &*(rw as *const nsi_ndis_ifinfo_rw).add(i),
                        &*(dyn_p as *const nsi_ndis_ifinfo_dynamic).add(i),
                        &*(stat as *const nsi_ndis_ifinfo_static).add(i),
                    );
                    i += 1;
                }
                if sort != 0 {
                    sort_items(out, count as usize, ifrow_cmp);
                }
            }
        }
        unsafe {
            NsiFreeTable(keys as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, stat as *mut c_void);
        }
        res
    }
}

#[cfg(not(test))]
unsafe fn if_row2_fill(
    row: *mut MIB_IF_ROW2,
    rw: &nsi_ndis_ifinfo_rw,
    dyn_p: &nsi_ndis_ifinfo_dynamic,
    stat: &nsi_ndis_ifinfo_static,
) {
    unsafe {
        (*row).InterfaceIndex = stat.if_index;
        (*row).InterfaceGuid = stat.if_guid;
        if_counted_string_copy((*row).Alias.as_mut_ptr(), (*row).Alias.len(), &rw.alias);
        if_counted_string_copy(
            (*row).Description.as_mut_ptr(),
            (*row).Description.len(),
            &stat.descr,
        );
        let mut phys_len = rw.phys_addr.Length as usize;
        if phys_len > (*row).PhysicalAddress.len() {
            phys_len = 0;
        }
        (*row).PhysicalAddressLength = phys_len as u32;
        ptr::copy_nonoverlapping(
            rw.phys_addr.Address.as_ptr(),
            (*row).PhysicalAddress.as_mut_ptr(),
            phys_len,
        );
        ptr::copy_nonoverlapping(
            stat.perm_phys_addr.Address.as_ptr(),
            (*row).PermanentPhysicalAddress.as_mut_ptr(),
            phys_len,
        );
        (*row).Mtu = dyn_p.mtu;
        (*row).Type = stat.if_type;
        (*row).TunnelType = TUNNEL_TYPE_NONE;
        (*row).MediaType = stat.media_type;
        (*row).PhysicalMediumType = stat.phys_medium_type;
        (*row).AccessType = stat.access_type;
        (*row).DirectionType = NET_IF_DIRECTION_SENDRECEIVE;
        let mut f = 0u8;
        if (stat.flags & 1) != 0 {
            f |= 1 << 0; // HardwareInterface
        }
        if (stat.flags & 2) != 0 {
            f |= 1 << 1; // FilterInterface
        }
        if stat.conn_present != 0 {
            f |= 1 << 2; // ConnectorPresent
        }
        if (dyn_p.flags & 2) != 0 {
            f |= 1 << 4; // NotMediaConnected
        }
        (*row).InterfaceAndOperStatusFlags = f;
        (*row).OperStatus = dyn_p.oper_status;
        (*row).AdminStatus = rw.admin_status;
        (*row).MediaConnectState = dyn_p.media_conn_state;
        (*row).NetworkGuid = rw.network_guid;
        (*row).ConnectionType = stat.conn_type;
        (*row).TransmitLinkSpeed = dyn_p.xmit_speed;
        (*row).ReceiveLinkSpeed = dyn_p.rcv_speed;
        (*row).InOctets = dyn_p.in_octets;
        (*row).InUcastPkts = dyn_p.in_ucast_pkts;
        (*row).InNUcastPkts = dyn_p.in_bcast_pkts.wrapping_add(dyn_p.in_mcast_pkts);
        (*row).InDiscards = dyn_p.in_discards;
        (*row).InErrors = dyn_p.in_errors;
        (*row).InUnknownProtos = 0;
        (*row).InUcastOctets = dyn_p.in_ucast_octs;
        (*row).InMulticastOctets = dyn_p.in_mcast_octs;
        (*row).InBroadcastOctets = dyn_p.in_bcast_octs;
        (*row).OutOctets = dyn_p.out_octets;
        (*row).OutUcastPkts = dyn_p.out_ucast_pkts;
        (*row).OutNUcastPkts = dyn_p.out_bcast_pkts.wrapping_add(dyn_p.out_mcast_pkts);
        (*row).OutDiscards = dyn_p.out_discards;
        (*row).OutErrors = dyn_p.out_errors;
        (*row).OutUcastOctets = dyn_p.out_ucast_octs;
        (*row).OutMulticastOctets = dyn_p.out_mcast_octs;
        (*row).OutBroadcastOctets = dyn_p.out_bcast_octs;
        (*row).OutQLen = 0;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIfEntry2Ex(_level: u32, row: *mut crate::MIB_IF_ROW2) -> u32 {
    #[cfg(test)]
    {
        let _ = row;
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if row.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        unsafe {
            if (*row).InterfaceLuid.Value == 0 {
                if (*row).InterfaceIndex == 0 {
                    return ERROR_INVALID_PARAMETER;
                }
                let err = ConvertInterfaceIndexToLuid((*row).InterfaceIndex, &mut (*row).InterfaceLuid);
                if err != ERROR_SUCCESS {
                    return err;
                }
            }
        }
        let rw = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<nsi_ndis_ifinfo_rw>()) };
        let dyn_p = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<nsi_ndis_ifinfo_dynamic>()) };
        let stat = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<nsi_ndis_ifinfo_static>()) };
        if rw.is_null() || dyn_p.is_null() || stat.is_null() {
            unsafe {
                heap_free(rw as *mut c_void);
                heap_free(dyn_p as *mut c_void);
                heap_free(stat as *mut c_void);
            }
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        let err = unsafe {
            NsiGetAllParameters(
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_IFINFO_TABLE,
                &(*row).InterfaceLuid as *const _ as *const u8,
                size_of::<NET_LUID>() as u32,
                rw,
                size_of::<nsi_ndis_ifinfo_rw>() as u32,
                dyn_p,
                size_of::<nsi_ndis_ifinfo_dynamic>() as u32,
                stat,
                size_of::<nsi_ndis_ifinfo_static>() as u32,
            )
        };
        if err == ERROR_SUCCESS {
            unsafe {
                if_row2_fill(
                    row,
                    &*(rw as *const nsi_ndis_ifinfo_rw),
                    &*(dyn_p as *const nsi_ndis_ifinfo_dynamic),
                    &*(stat as *const nsi_ndis_ifinfo_static),
                );
            }
        }
        unsafe {
            heap_free(rw as *mut c_void);
            heap_free(dyn_p as *mut c_void);
            heap_free(stat as *mut c_void);
        }
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIfEntry2(row: *mut crate::MIB_IF_ROW2) -> u32 {
    unsafe { GetIfEntry2Ex(0, row) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIfTable2Ex(
    level: u32,
    table: *mut *mut crate::MIB_IF_TABLE2,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (level, table);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if table.is_null() || level > MibIfTableNormalWithoutStatistics {
            return ERROR_INVALID_PARAMETER;
        }
        let mut keys: *mut u8 = ptr::null_mut();
        let mut rw: *mut u8 = ptr::null_mut();
        let mut dyn_p: *mut u8 = ptr::null_mut();
        let mut stat: *mut u8 = ptr::null_mut();
        let mut count = 0u32;
        let err = unsafe {
            NsiAllocateAndGetTable(
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_IFINFO_TABLE,
                &mut keys,
                size_of::<NET_LUID>() as u32,
                &mut rw,
                size_of::<nsi_ndis_ifinfo_rw>() as u32,
                &mut dyn_p,
                size_of::<nsi_ndis_ifinfo_dynamic>() as u32,
                &mut stat,
                size_of::<nsi_ndis_ifinfo_static>() as u32,
                &mut count,
                0,
            )
        };
        if err != ERROR_SUCCESS {
            return err;
        }
        let Some(sz) = table_byte_size(
            offset_of!(MIB_IF_TABLE2, Table),
            size_of::<MIB_IF_ROW2>(),
            count as usize,
        ) else {
            unsafe {
                NsiFreeTable(keys as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, stat as *mut c_void);
            }
            return ERROR_NOT_ENOUGH_MEMORY;
        };
        let buf = unsafe { heap_alloc(HEAP_ZERO_MEMORY, sz) } as *mut MIB_IF_TABLE2;
        let mut res = ERROR_SUCCESS;
        if buf.is_null() {
            res = ERROR_OUTOFMEMORY;
        } else {
            unsafe {
                *table = buf;
                (*buf).NumEntries = count;
                let out = (*buf).Table.as_mut_ptr();
                let mut i = 0usize;
                while i < count as usize {
                    let row = out.add(i);
                    (*row).InterfaceLuid.Value = (*(keys as *const NET_LUID).add(i)).Value;
                    if_row2_fill(
                        row,
                        &*(rw as *const nsi_ndis_ifinfo_rw).add(i),
                        &*(dyn_p as *const nsi_ndis_ifinfo_dynamic).add(i),
                        &*(stat as *const nsi_ndis_ifinfo_static).add(i),
                    );
                    i += 1;
                }
            }
        }
        unsafe {
            NsiFreeTable(keys as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, stat as *mut c_void);
        }
        let _ = MibIfTableNormal;
        res
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIfTable2(table: *mut *mut crate::MIB_IF_TABLE2) -> u32 {
    unsafe { GetIfTable2Ex(0, table) }
}

// ---------------------------------------------------------------------------
// IP address table
// ---------------------------------------------------------------------------

#[cfg(not(test))]
fn ipaddrrow_cmp(a: &MIB_IPADDRROW, b: &MIB_IPADDRROW) -> i32 {
    cmp_u32(a.dwAddr.swap_bytes(), b.dwAddr.swap_bytes())
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIpAddrTable(
    table: *mut crate::MIB_IPADDRTABLE,
    size: *mut u32,
    sort: i32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, size, sort);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if size.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut keys: *mut u8 = ptr::null_mut();
        let mut rw: *mut u8 = ptr::null_mut();
        let mut count = 0u32;
        let err = unsafe {
            NsiAllocateAndGetTable(
                1,
                &NPI_MS_IPV4_MODULEID,
                NSI_IP_UNICAST_TABLE,
                &mut keys,
                size_of::<nsi_ipv4_unicast_key>() as u32,
                &mut rw,
                size_of::<nsi_ip_unicast_rw>() as u32,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
                &mut count,
                0,
            )
        };
        if err != ERROR_SUCCESS {
            return err;
        }
        let Some(needed) = table_byte_size(
            offset_of!(MIB_IPADDRTABLE, table),
            size_of::<MIB_IPADDRROW>(),
            count as usize,
        ) else {
            unsafe {
                NsiFreeTable(keys as *mut c_void, rw as *mut c_void, ptr::null_mut(), ptr::null_mut());
            }
            return ERROR_NOT_ENOUGH_MEMORY;
        };
        let mut res = ERROR_SUCCESS;
        if table.is_null() || (unsafe { *size } as usize) < needed {
            unsafe { *size = needed as u32 };
            res = ERROR_INSUFFICIENT_BUFFER;
        } else {
            unsafe {
                (*table).dwNumEntries = count;
                let out = (*table).table.as_mut_ptr();
                let mut row_num = 0usize;
                let mut lb = 0u32;
                while lb < 2 {
                    let mut i = 0usize;
                    while i < count as usize {
                        let k = &*(keys as *const nsi_ipv4_unicast_key).add(i);
                        let is_lb = k.luid.if_type() == crate::MIB_IF_TYPE_LOOPBACK;
                        if (lb != 0) != is_lb {
                            i += 1;
                            continue;
                        }
                        let row = &mut *out.add(row_num);
                        row.dwAddr = k.addr.s_addr;
                        let _ = ConvertInterfaceLuidToIndex(&k.luid, &mut row.dwIndex);
                        let _ = ConvertLengthToIpv4Mask(
                            (*(rw as *const nsi_ip_unicast_rw).add(i)).on_link_prefix,
                            &mut row.dwMask,
                        );
                        row.dwBCastAddr = 1;
                        row.dwReasmSize = 0xFFFF;
                        row.unused1 = 0;
                        row.wType = MIB_IPADDR_PRIMARY;
                        row_num += 1;
                        i += 1;
                    }
                    lb += 1;
                }
                if sort != 0 {
                    sort_items(out, count as usize, ipaddrrow_cmp);
                }
            }
        }
        unsafe {
            NsiFreeTable(keys as *mut c_void, rw as *mut c_void, ptr::null_mut(), ptr::null_mut());
        }
        res
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AllocateAndGetIpAddrTableFromStack(
    table: *mut *mut crate::MIB_IPADDRTABLE,
    sort: i32,
    heap: *mut c_void,
    flags: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, sort, heap, flags);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if table.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut size = (offset_of!(MIB_IPADDRTABLE, table) + size_of::<MIB_IPADDRROW>() * 2) as u32;
        let mut err = ERROR_INSUFFICIENT_BUFFER;
        let mut attempt = 0;
        while attempt < 5 {
            let mem = unsafe { HeapAlloc(heap, flags, size as usize) } as *mut MIB_IPADDRTABLE;
            if mem.is_null() {
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            unsafe { *table = mem };
            err = unsafe { GetIpAddrTable(mem, &mut size, sort) };
            if err == ERROR_SUCCESS {
                break;
            }
            unsafe {
                let _ = HeapFree(heap, 0, mem as *mut c_void);
                *table = ptr::null_mut();
            }
            if err != ERROR_INSUFFICIENT_BUFFER {
                break;
            }
            attempt += 1;
        }
        err
    }
}

// ---------------------------------------------------------------------------
// IP forward (route) tables & best interface/route
// ---------------------------------------------------------------------------

#[cfg(not(test))]
fn ipforward_row_cmp(a: &MIB_IPFORWARDROW, b: &MIB_IPFORWARDROW) -> i32 {
    let r = cmp_u32(a.dwForwardDest.swap_bytes(), b.dwForwardDest.swap_bytes());
    if r != 0 {
        return r;
    }
    let r = cmp_u32(a.dwForwardProto, b.dwForwardProto);
    if r != 0 {
        return r;
    }
    let r = cmp_u32(a.dwForwardPolicy, b.dwForwardPolicy);
    if r != 0 {
        return r;
    }
    cmp_u32(a.dwForwardNextHop.swap_bytes(), b.dwForwardNextHop.swap_bytes())
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIpForwardTable(
    table: *mut crate::MIB_IPFORWARDTABLE,
    size: *mut u32,
    sort: i32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, size, sort);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if size.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut keys: *mut u8 = ptr::null_mut();
        let mut rw: *mut u8 = ptr::null_mut();
        let mut dyn_p: *mut u8 = ptr::null_mut();
        let mut stat: *mut u8 = ptr::null_mut();
        let mut count = 0u32;
        let err = unsafe {
            NsiAllocateAndGetTable(
                1,
                &NPI_MS_IPV4_MODULEID,
                NSI_IP_FORWARD_TABLE,
                &mut keys,
                size_of::<nsi_ipv4_forward_key>() as u32,
                &mut rw,
                size_of::<nsi_ip_forward_rw>() as u32,
                &mut dyn_p,
                size_of::<nsi_ipv4_forward_dynamic>() as u32,
                &mut stat,
                size_of::<nsi_ip_forward_static>() as u32,
                &mut count,
                0,
            )
        };
        if err != ERROR_SUCCESS {
            return err;
        }
        let Some(needed) = table_byte_size(
            offset_of!(MIB_IPFORWARDTABLE, table),
            size_of::<MIB_IPFORWARDROW>(),
            count as usize,
        ) else {
            unsafe {
                NsiFreeTable(keys as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, stat as *mut c_void);
            }
            return ERROR_NOT_ENOUGH_MEMORY;
        };
        let mut uni_keys: *mut u8 = ptr::null_mut();
        let res;
        if table.is_null() || (unsafe { *size } as usize) < needed {
            unsafe { *size = needed as u32 };
            res = ERROR_INSUFFICIENT_BUFFER;
        } else {
            let mut uni_count = 0u32;
            res = unsafe {
                NsiAllocateAndGetTable(
                    1,
                    &NPI_MS_IPV4_MODULEID,
                    NSI_IP_UNICAST_TABLE,
                    &mut uni_keys,
                    size_of::<nsi_ipv4_unicast_key>() as u32,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    0,
                    &mut uni_count,
                    0,
                )
            };
            if res == ERROR_SUCCESS {
                unsafe {
                    (*table).dwNumEntries = count;
                    let out = (*table).table.as_mut_ptr();
                    let mut i = 0usize;
                    while i < count as usize {
                        let k = &*(keys as *const nsi_ipv4_forward_key).add(i);
                        let r = &*(rw as *const nsi_ip_forward_rw).add(i);
                        let d = &*(dyn_p as *const nsi_ipv4_forward_dynamic).add(i);
                        let s = &*(stat as *const nsi_ip_forward_static).add(i);
                        let row = &mut *out.add(i);
                        row.dwForwardDest = k.prefix.s_addr;
                        let _ = ConvertLengthToIpv4Mask(k.prefix_len as u32, &mut row.dwForwardMask);
                        row.dwForwardPolicy = 0;
                        row.dwForwardNextHop = k.next_hop.s_addr;
                        row.dwForwardType = if row.dwForwardNextHop != 0 {
                            MIB_IPROUTE_TYPE_INDIRECT
                        } else {
                            MIB_IPROUTE_TYPE_DIRECT
                        };
                        if row.dwForwardNextHop == 0 {
                            let mut a = 0usize;
                            while a < uni_count as usize {
                                let uk = &*(uni_keys as *const nsi_ipv4_unicast_key).add(a);
                                if uk.luid.Value == k.luid.Value {
                                    row.dwForwardNextHop = uk.addr.s_addr;
                                    break;
                                }
                                a += 1;
                            }
                        }
                        row.dwForwardIfIndex = s.if_index;
                        row.dwForwardProto = r.protocol;
                        row.dwForwardAge = d.age;
                        row.dwForwardNextHopAS = 0;
                        row.dwForwardMetric1 = r.metric;
                        row.dwForwardMetric2 = 0;
                        row.dwForwardMetric3 = 0;
                        row.dwForwardMetric4 = 0;
                        row.dwForwardMetric5 = 0;
                        i += 1;
                    }
                    if sort != 0 {
                        sort_items(out, count as usize, ipforward_row_cmp);
                    }
                }
            }
        }
        unsafe {
            NsiFreeTable(uni_keys as *mut c_void, ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
            NsiFreeTable(keys as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, stat as *mut c_void);
        }
        res
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AllocateAndGetIpForwardTableFromStack(
    table: *mut *mut crate::MIB_IPFORWARDTABLE,
    sort: i32,
    heap: *mut c_void,
    flags: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, sort, heap, flags);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if table.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut size =
            (offset_of!(MIB_IPFORWARDTABLE, table) + size_of::<MIB_IPFORWARDROW>() * 2) as u32;
        let mut err = ERROR_INSUFFICIENT_BUFFER;
        let mut attempt = 0;
        while attempt < 5 {
            let mem = unsafe { HeapAlloc(heap, flags, size as usize) } as *mut MIB_IPFORWARDTABLE;
            if mem.is_null() {
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            unsafe { *table = mem };
            err = unsafe { GetIpForwardTable(mem, &mut size, sort) };
            if err == ERROR_SUCCESS {
                break;
            }
            unsafe {
                let _ = HeapFree(heap, 0, mem as *mut c_void);
                *table = ptr::null_mut();
            }
            if err != ERROR_INSUFFICIENT_BUFFER {
                break;
            }
            attempt += 1;
        }
        err
    }
}

#[cfg(not(test))]
unsafe fn forward_row2_fill(
    row: *mut MIB_IPFORWARD_ROW2,
    fam: u16,
    key: *const u8,
    rw: &nsi_ip_forward_rw,
    dyn_p: *const u8,
    stat: &nsi_ip_forward_static,
) {
    unsafe {
        if fam == AF_INET {
            let k4 = &*(key as *const nsi_ipv4_forward_key);
            let d4 = &*(dyn_p as *const nsi_ipv4_forward_dynamic);
            (*row).InterfaceLuid = k4.luid;
            (*row).DestinationPrefix.Prefix.Ipv4 = SOCKADDR_IN {
                sin_family: fam,
                sin_port: 0,
                sin_addr: k4.prefix,
                sin_zero: [0; 8],
            };
            (*row).DestinationPrefix.PrefixLength = k4.prefix_len;
            (*row).NextHop.Ipv4 = SOCKADDR_IN {
                sin_family: fam,
                sin_port: 0,
                sin_addr: k4.next_hop,
                sin_zero: [0; 8],
            };
            (*row).Age = d4.age;
        } else {
            let k6 = &*(key as *const nsi_ipv6_forward_key);
            let d6 = &*(dyn_p as *const nsi_ipv6_forward_dynamic);
            (*row).InterfaceLuid = k6.luid;
            (*row).DestinationPrefix.Prefix.Ipv6 = SOCKADDR_IN6 {
                sin6_family: fam,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: k6.prefix,
                sin6_scope_id: 0,
            };
            (*row).DestinationPrefix.PrefixLength = k6.prefix_len;
            (*row).NextHop.Ipv6 = SOCKADDR_IN6 {
                sin6_family: fam,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: k6.next_hop,
                sin6_scope_id: 0,
            };
            (*row).Age = d6.age;
        }
        (*row).InterfaceIndex = stat.if_index;
        (*row).SitePrefixLength = rw.site_prefix_len as u8;
        (*row).ValidLifetime = rw.valid_lifetime;
        (*row).PreferredLifetime = rw.preferred_lifetime;
        (*row).Metric = rw.metric;
        (*row).Protocol = rw.protocol;
        (*row).Loopback = rw.loopback;
        (*row).AutoconfigureAddress = rw.autoconf;
        (*row).Publish = rw.publish;
        (*row).Immortal = rw.immortal;
        (*row).Origin = stat.origin;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIpForwardTable2(
    family: u16,
    table: *mut *mut crate::MIB_IPFORWARD_TABLE2,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (family, table);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if table.is_null() || (family != AF_INET && family != AF_INET6 && family != AF_UNSPEC) {
            return ERROR_INVALID_PARAMETER;
        }
        let fams = [AF_INET, AF_INET6];
        let ksizes = [size_of::<nsi_ipv4_forward_key>(), size_of::<nsi_ipv6_forward_key>()];
        let dsizes = [
            size_of::<nsi_ipv4_forward_dynamic>(),
            size_of::<nsi_ipv6_forward_dynamic>(),
        ];
        let mut keys: [*mut u8; 2] = [ptr::null_mut(); 2];
        let mut rws: [*mut u8; 2] = [ptr::null_mut(); 2];
        let mut dyns: [*mut u8; 2] = [ptr::null_mut(); 2];
        let mut stats: [*mut u8; 2] = [ptr::null_mut(); 2];
        let mut counts = [0u32; 2];
        let mut err = ERROR_SUCCESS;

        let mut i = 0usize;
        while i < 2 {
            if family == AF_UNSPEC || family == fams[i] {
                err = unsafe {
                    NsiAllocateAndGetTable(
                        1,
                        ip_module_id(fams[i]),
                        NSI_IP_FORWARD_TABLE,
                        &mut keys[i],
                        ksizes[i] as u32,
                        &mut rws[i],
                        size_of::<nsi_ip_forward_rw>() as u32,
                        &mut dyns[i],
                        dsizes[i] as u32,
                        &mut stats[i],
                        size_of::<nsi_ip_forward_static>() as u32,
                        &mut counts[i],
                        0,
                    )
                };
                if err != ERROR_SUCCESS {
                    counts[i] = 0;
                    break;
                }
            }
            i += 1;
        }

        if err == ERROR_SUCCESS {
            let total = (counts[0] as usize).checked_add(counts[1] as usize);
            let sz_opt = total.and_then(|t| {
                table_byte_size(
                    offset_of!(MIB_IPFORWARD_TABLE2, Table),
                    size_of::<MIB_IPFORWARD_ROW2>(),
                    t,
                )
            });
            if let Some(sz) = sz_opt {
                let mem = unsafe { heap_alloc(0, sz) } as *mut MIB_IPFORWARD_TABLE2;
                if mem.is_null() {
                    err = ERROR_NOT_ENOUGH_MEMORY;
                } else {
                    unsafe {
                        *table = mem;
                        (*mem).NumEntries = counts[0] + counts[1];
                        let out = (*mem).Table.as_mut_ptr();
                        let mut j = 0usize;
                        while j < counts[0] as usize {
                            forward_row2_fill(
                                out.add(j),
                                AF_INET,
                                keys[0].add(j * ksizes[0]),
                                &*(rws[0] as *const nsi_ip_forward_rw).add(j),
                                dyns[0].add(j * dsizes[0]),
                                &*(stats[0] as *const nsi_ip_forward_static).add(j),
                            );
                            j += 1;
                        }
                        let base = counts[0] as usize;
                        let mut j = 0usize;
                        while j < counts[1] as usize {
                            forward_row2_fill(
                                out.add(base + j),
                                AF_INET6,
                                keys[1].add(j * ksizes[1]),
                                &*(rws[1] as *const nsi_ip_forward_rw).add(j),
                                dyns[1].add(j * dsizes[1]),
                                &*(stats[1] as *const nsi_ip_forward_static).add(j),
                            );
                            j += 1;
                        }
                    }
                }
            } else {
                err = ERROR_NOT_ENOUGH_MEMORY;
            }
        }
        let mut i = 0usize;
        while i < 2 {
            unsafe {
                NsiFreeTable(
                    keys[i] as *mut c_void,
                    rws[i] as *mut c_void,
                    dyns[i] as *mut c_void,
                    stats[i] as *mut c_void,
                );
            }
            i += 1;
        }
        err
    }
}

/// Returns the CIDR prefix length of a network-byte-order IPv4 subnet mask.
#[inline]
pub fn ipv4_mask_prefix_len(mask: u32) -> u32 {
    u32::from_be(mask).leading_ones()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetBestRoute(
    dst_addr: u32,
    _src_addr: u32,
    best_route: *mut crate::MIB_IPFORWARDROW,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (dst_addr, best_route);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if best_route.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut table: *mut MIB_IPFORWARDTABLE = ptr::null_mut();
        let mut ret = unsafe { AllocateAndGetIpForwardTableFromStack(&mut table, 0, GetProcessHeap(), 0) };
        if ret == ERROR_SUCCESS {
            unsafe {
                let cnt = (*table).dwNumEntries as usize;
                let rows = (*table).table.as_ptr();
                let mut matched_bits = 0u32;
                let mut matched_idx = cnt;
                let mut i = 0usize;
                while i < cnt {
                    let row = &*rows.add(i);
                    if row.dwForwardType != MIB_IPROUTE_TYPE_INVALID
                        && (dst_addr & row.dwForwardMask) == (row.dwForwardDest & row.dwForwardMask)
                    {
                        let shifts = ipv4_mask_prefix_len(row.dwForwardMask);
                        if shifts > matched_bits {
                            matched_bits = shifts;
                            matched_idx = i;
                        } else if matched_bits == 0 {
                            matched_idx = i;
                        }
                    }
                    i += 1;
                }
                if matched_idx < cnt {
                    *best_route = *rows.add(matched_idx);
                    ret = ERROR_SUCCESS;
                } else {
                    ret = ERROR_HOST_UNREACHABLE;
                }
                heap_free(table as *mut c_void);
            }
        }
        ret
    }
}

#[cfg(not(test))]
unsafe fn match_ip_address_with_prefix(addr: &SOCKADDR_INET, pfx: &IP_ADDRESS_PREFIX) -> bool {
    let af = unsafe { addr.si_family };
    if af != unsafe { pfx.Prefix.si_family } {
        return false;
    }
    let len = pfx.PrefixLength as usize;
    if len == 0 {
        return true;
    }
    let (p1, p2) = if af == AF_INET6 {
        if len > 128 {
            return false;
        }
        unsafe { (addr.Ipv6.sin6_addr.u.as_ptr(), pfx.Prefix.Ipv6.sin6_addr.u.as_ptr()) }
    } else {
        if len > 32 {
            return false;
        }
        unsafe {
            (
                &addr.Ipv4.sin_addr.s_addr as *const u32 as *const u8,
                &pfx.Prefix.Ipv4.sin_addr.s_addr as *const u32 as *const u8,
            )
        }
    };
    let full = len / 8;
    if mem_cmp_bytes(p1, p2, full) != 0 {
        return false;
    }
    let rem = len % 8;
    if rem == 0 {
        return true;
    }
    let mask = 0xFFu8 << (8 - rem);
    unsafe { (*p1.add(full) & mask) == (*p2.add(full) & mask) }
}

#[cfg(not(test))]
unsafe fn is_addr_unspecified(addr: &SOCKADDR_INET, v6: bool) -> bool {
    if v6 {
        unsafe { addr.Ipv6.sin6_addr.is_unspecified() }
    } else {
        unsafe { addr.Ipv4.sin_addr.s_addr == 0 }
    }
}

#[cfg(not(test))]
unsafe fn find_first_matching_unicast(
    uni: *const MIB_UNICASTIPADDRESS_TABLE,
    v6: bool,
    src: *const SOCKADDR_INET,
    dst: *const SOCKADDR_INET,
    if_index: u32,
) -> *mut MIB_UNICASTIPADDRESS_ROW {
    let cnt = unsafe { (*uni).NumEntries as usize };
    let rows = unsafe { (*uni).Table.as_ptr() };
    let mut i = 0usize;
    while i < cnt {
        let row = unsafe { &*rows.add(i) };
        if if_index != 0 && row.InterfaceIndex != if_index {
            i += 1;
            continue;
        }
        if !src.is_null() {
            if v6 {
                let s6 = unsafe { &(*src).Ipv6 };
                if s6.sin6_scope_id != 0
                    && s6.sin6_addr.is_linklocal()
                    && s6.sin6_scope_id != row.InterfaceIndex
                {
                    i += 1;
                    continue;
                }
                if s6.sin6_addr != unsafe { row.Address.Ipv6.sin6_addr } {
                    i += 1;
                    continue;
                }
            } else if unsafe { (*src).Ipv4.sin_addr.s_addr != row.Address.Ipv4.sin_addr.s_addr } {
                i += 1;
                continue;
            }
        }
        if v6 && !dst.is_null() {
            let d_ll = unsafe { (*dst).Ipv6.sin6_addr.is_linklocal() };
            let r_ll = unsafe { row.Address.Ipv6.sin6_addr.is_linklocal() };
            if d_ll != r_ll {
                i += 1;
                continue;
            }
        }
        return unsafe { rows.add(i) as *mut MIB_UNICASTIPADDRESS_ROW };
    }
    ptr::null_mut()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetBestRoute2(
    luid: *mut NET_LUID,
    #[cfg_attr(test, allow(unused_mut))] mut index: u32,
    #[cfg_attr(test, allow(unused_mut))] mut src: *const crate::SOCKADDR_INET,
    dst: *const crate::SOCKADDR_INET,
    _options: u32,
    best_route: *mut crate::MIB_IPFORWARD_ROW2,
    best_addr: *mut crate::SOCKADDR_INET,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (luid, index, src, dst, best_route, best_addr);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if dst.is_null() || best_route.is_null() || best_addr.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        unsafe {
            ptr::write_bytes(best_route as *mut u8, 0, size_of::<MIB_IPFORWARD_ROW2>());
            ptr::write_bytes(best_addr as *mut u8, 0, size_of::<SOCKADDR_INET>());
        }
        let af = unsafe { (*dst).si_family };
        if af != AF_INET && af != AF_INET6 {
            return ERROR_INVALID_PARAMETER;
        }
        let v6 = af == AF_INET6;
        if !src.is_null() {
            if unsafe { (*src).si_family } != af || unsafe { is_addr_unspecified(&*src, v6) } {
                src = ptr::null();
            }
        }
        if v6 && unsafe { !(*dst).Ipv6.sin6_addr.is_linklocal() && (*dst).Ipv6.sin6_scope_id != 0 } {
            return ERROR_INVALID_PARAMETER;
        }
        if v6
            && !src.is_null()
            && unsafe { !(*src).Ipv6.sin6_addr.is_linklocal() && (*src).Ipv6.sin6_scope_id != 0 }
        {
            return ERROR_INVALID_PARAMETER;
        }

        let mut uni: *mut MIB_UNICASTIPADDRESS_TABLE = ptr::null_mut();
        let ret = unsafe { GetUnicastIpAddressTable(af, &mut uni) };
        if ret != ERROR_SUCCESS {
            return ret;
        }
        let mut fwd: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
        let ret = unsafe { GetIpForwardTable2(af, &mut fwd) };
        if ret != ERROR_SUCCESS {
            FreeMibTable(uni as *mut c_void);
            return ret;
        }

        let mut luid_ptr = luid;
        let mut uni_row: *mut MIB_UNICASTIPADDRESS_ROW = ptr::null_mut();
        let mut res = ERROR_SUCCESS;

        let ucnt = unsafe { (*uni).NumEntries as usize };
        let urows = unsafe { (*uni).Table.as_mut_ptr() };

        if luid_ptr.is_null() && index != 0 {
            let mut i = 0usize;
            while i < ucnt {
                if unsafe { (*urows.add(i)).InterfaceIndex } == index {
                    break;
                }
                i += 1;
            }
            if i == ucnt {
                res = ERROR_FILE_NOT_FOUND;
            } else {
                luid_ptr = unsafe { &mut (*urows.add(i)).InterfaceLuid };
            }
        }
        if res == ERROR_SUCCESS && !src.is_null() {
            uni_row = unsafe { find_first_matching_unicast(uni, v6, src, ptr::null(), 0) };
            if uni_row.is_null() {
                res = ERROR_NOT_FOUND;
            }
        }
        if res == ERROR_SUCCESS && uni_row.is_null() && !luid_ptr.is_null() && unsafe { (*luid_ptr).Value } != 0 {
            let target = unsafe { (*luid_ptr).Value };
            let mut i = 0usize;
            while i < ucnt {
                if unsafe { (*urows.add(i)).InterfaceLuid.Value } == target {
                    break;
                }
                i += 1;
            }
            if i == ucnt {
                res = ERROR_NOT_FOUND;
            } else {
                uni_row = unsafe { urows.add(i) };
            }
        }

        if res == ERROR_SUCCESS {
            index = if !uni_row.is_null() {
                unsafe { (*uni_row).InterfaceIndex }
            } else {
                0
            };
            if v6 {
                let dst_scope = unsafe { (*dst).Ipv6.sin6_scope_id };
                if index == 0 {
                    index = dst_scope;
                }
                if unsafe { (*dst).Ipv6.sin6_addr.is_linklocal() }
                    && dst_scope != 0
                    && dst_scope != index
                {
                    res = ERROR_INVALID_PARAMETER;
                }
            }
        }

        if res == ERROR_SUCCESS {
            uni_row = ptr::null_mut();
            if src.is_null() && !(v6 && unsafe { (*dst).Ipv6.sin6_addr.is_linklocal() }) {
                let mut wsa = unsafe { core::mem::zeroed::<WSADATA>() };
                let wsa_ok = unsafe { WSAStartup(0x0202, &mut wsa) } == 0;
                if wsa_ok {
                    let s = unsafe { socket(af as i32, SOCK_DGRAM, IPPROTO_UDP) };
                    if s != usize::MAX {
                        let mut dst_addr = unsafe { *dst };
                        if unsafe { is_addr_unspecified(&dst_addr, v6) } {
                            if v6 {
                                dst_addr.Ipv6.sin6_addr.u =
                                    [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                            } else {
                                dst_addr.Ipv4.sin_addr.s_addr = 0x0101_0101;
                            }
                        }
                        if unsafe {
                            connect(
                                s,
                                &dst_addr as *const _ as *const u8,
                                size_of::<SOCKADDR_INET>() as i32,
                            )
                        } != -1
                        {
                            let mut src_addr = SOCKADDR_INET::default();
                            let mut len = size_of::<SOCKADDR_INET>() as i32;
                            if unsafe {
                                getsockname(s, &mut src_addr as *mut _ as *mut u8, &mut len)
                            } == 0
                            {
                                let found = unsafe {
                                    find_first_matching_unicast(
                                        uni, v6, &src_addr, &dst_addr, index,
                                    )
                                };
                                if !found.is_null()
                                    && (index == 0 || unsafe { (*found).InterfaceIndex } == index)
                                {
                                    uni_row = found;
                                    index = unsafe { (*found).InterfaceIndex };
                                }
                            }
                        }
                        unsafe {
                            let _ = closesocket(s);
                        }
                    }
                    unsafe {
                        let _ = WSACleanup();
                    }
                }
            }

            let fcnt = unsafe { (*fwd).NumEntries as usize };
            let frows = unsafe { (*fwd).Table.as_ptr() };
            let mut max_pfx: i32 = -1;
            let mut best_idx = 0usize;
            let mut i = 0usize;
            while i < fcnt {
                let row = unsafe { &*frows.add(i) };
                if (index == 0 || row.InterfaceIndex == index)
                    && unsafe { match_ip_address_with_prefix(&*dst, &row.DestinationPrefix) }
                    && max_pfx < row.DestinationPrefix.PrefixLength as i32
                {
                    max_pfx = row.DestinationPrefix.PrefixLength as i32;
                    best_idx = i;
                }
                i += 1;
            }
            if max_pfx == -1 {
                res = ERROR_NETWORK_UNREACHABLE;
            } else {
                let chosen = unsafe { &*frows.add(best_idx) };
                index = chosen.InterfaceIndex;
                let dst_is_lb = if v6 {
                    unsafe { (*dst).Ipv6.sin6_addr.is_loopback() }
                } else {
                    unsafe { ((*dst).Ipv4.sin_addr.s_addr & 0xFF) == 127 }
                };
                if chosen.Loopback == 0 && dst_is_lb {
                    res = ERROR_INVALID_PARAMETER;
                } else {
                    if uni_row.is_null() {
                        uni_row = unsafe { find_first_matching_unicast(uni, v6, src, dst, index) };
                    }
                    if uni_row.is_null() {
                        res = ERROR_NOT_FOUND;
                    } else {
                        unsafe {
                            *best_addr = (*uni_row).Address;
                            *best_route = *chosen;
                        }
                        res = ERROR_SUCCESS;
                    }
                }
            }
        }

        FreeMibTable(fwd as *mut c_void);
        FreeMibTable(uni as *mut c_void);
        res
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetBestInterface(dst_addr: u32, best_if_index: *mut u32) -> u32 {
    #[cfg(test)]
    {
        let _ = (dst_addr, best_if_index);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        let sa = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: crate::IN_ADDR { s_addr: dst_addr },
            sin_zero: [0; 8],
        };
        unsafe { GetBestInterfaceEx(&sa as *const _ as *const u8, best_if_index) }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetBestInterfaceEx(dst: *const u8, best_index: *mut u32) -> u32 {
    #[cfg(test)]
    {
        let _ = (dst, best_index);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if dst.is_null() || best_index.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let af = unsafe { ptr::read_unaligned(dst as *const u16) };
        if af != AF_INET && af != AF_INET6 {
            return ERROR_INVALID_PARAMETER;
        }
        let mut dst_sa = SOCKADDR_INET::default();
        if af == AF_INET6 {
            unsafe {
                ptr::copy_nonoverlapping(dst, &mut dst_sa.Ipv6 as *mut _ as *mut u8, size_of::<SOCKADDR_IN6>());
            }
        } else {
            unsafe {
                ptr::copy_nonoverlapping(dst, &mut dst_sa.Ipv4 as *mut _ as *mut u8, size_of::<SOCKADDR_IN>());
            }
        }
        let mut row = MIB_IPFORWARD_ROW2::default();
        let mut best_addr = SOCKADDR_INET::default();
        let ret = unsafe { GetBestRoute2(ptr::null_mut(), 0, ptr::null(), &dst_sa, 0, &mut row, &mut best_addr) };
        if ret == ERROR_SUCCESS {
            unsafe { *best_index = row.InterfaceIndex };
        }
        ret
    }
}

// ---------------------------------------------------------------------------
// IP net (ARP/neighbour) tables
// ---------------------------------------------------------------------------

#[cfg(not(test))]
fn ipnetrow_cmp(a: &MIB_IPNETROW, b: &MIB_IPNETROW) -> i32 {
    if a.dwIndex != b.dwIndex {
        return cmp_u32(a.dwIndex, b.dwIndex);
    }
    cmp_u32(a.dwAddr.swap_bytes(), b.dwAddr.swap_bytes())
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIpNetTable(
    table: *mut crate::MIB_IPNETTABLE,
    size: *mut u32,
    sort: i32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, size, sort);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if size.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut keys: *mut u8 = ptr::null_mut();
        let mut rw: *mut u8 = ptr::null_mut();
        let mut dyn_p: *mut u8 = ptr::null_mut();
        let mut count = 0u32;
        let err = unsafe {
            NsiAllocateAndGetTable(
                1,
                &NPI_MS_IPV4_MODULEID,
                NSI_IP_NEIGHBOUR_TABLE,
                &mut keys,
                size_of::<nsi_ipv4_neighbour_key>() as u32,
                &mut rw,
                size_of::<nsi_ip_neighbour_rw>() as u32,
                &mut dyn_p,
                size_of::<nsi_ip_neighbour_dynamic>() as u32,
                ptr::null_mut(),
                0,
                &mut count,
                0,
            )
        };
        if err != ERROR_SUCCESS {
            return err;
        }
        let Some(needed) = table_byte_size(
            offset_of!(MIB_IPNETTABLE, table),
            size_of::<MIB_IPNETROW>(),
            count as usize,
        ) else {
            unsafe {
                NsiFreeTable(keys as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, ptr::null_mut());
            }
            return ERROR_NOT_ENOUGH_MEMORY;
        };
        let mut res = ERROR_SUCCESS;
        if table.is_null() || (unsafe { *size } as usize) < needed {
            unsafe { *size = needed as u32 };
            res = ERROR_INSUFFICIENT_BUFFER;
        } else {
            unsafe {
                (*table).dwNumEntries = count;
            }
            if count == 0 {
                res = ERROR_NO_DATA;
            } else {
                unsafe {
                    let out = (*table).table.as_mut_ptr();
                    let mut i = 0usize;
                    while i < count as usize {
                        let k = &*(keys as *const nsi_ipv4_neighbour_key).add(i);
                        let r = &*(rw as *const nsi_ip_neighbour_rw).add(i);
                        let d = &*(dyn_p as *const nsi_ip_neighbour_dynamic).add(i);
                        let row = &mut *out.add(i);
                        let _ = ConvertInterfaceLuidToIndex(&k.luid, &mut row.dwIndex);
                        let mut plen = d.phys_addr_len as usize;
                        if plen > row.bPhysAddr.len() {
                            plen = 0;
                        }
                        row.dwPhysAddrLen = plen as u32;
                        ptr::copy_nonoverlapping(r.phys_addr.as_ptr(), row.bPhysAddr.as_mut_ptr(), plen);
                        ptr::write_bytes(
                            row.bPhysAddr.as_mut_ptr().add(plen),
                            0,
                            row.bPhysAddr.len() - plen,
                        );
                        row.dwAddr = k.addr.s_addr;
                        row.dwType = match d.state {
                            NlnsUnreachable | NlnsIncomplete => MIB_IPNET_TYPE_INVALID,
                            NlnsProbe | NlnsDelay | NlnsStale | NlnsReachable => MIB_IPNET_TYPE_DYNAMIC,
                            NlnsPermanent => MIB_IPNET_TYPE_STATIC,
                            _ => MIB_IPNET_TYPE_OTHER,
                        };
                        i += 1;
                    }
                    if sort != 0 {
                        sort_items(out, count as usize, ipnetrow_cmp);
                    }
                }
            }
        }
        unsafe {
            NsiFreeTable(keys as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, ptr::null_mut());
        }
        res
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AllocateAndGetIpNetTableFromStack(
    table: *mut *mut crate::MIB_IPNETTABLE,
    sort: i32,
    heap: *mut c_void,
    flags: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, sort, heap, flags);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if table.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut size = (offset_of!(MIB_IPNETTABLE, table) + size_of::<MIB_IPNETROW>() * 2) as u32;
        let mut err = ERROR_INSUFFICIENT_BUFFER;
        let mut attempt = 0;
        while attempt < 5 {
            let mem = unsafe { HeapAlloc(heap, flags, size as usize) } as *mut MIB_IPNETTABLE;
            if mem.is_null() {
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            unsafe { *table = mem };
            err = unsafe { GetIpNetTable(mem, &mut size, sort) };
            if err == ERROR_SUCCESS {
                break;
            }
            unsafe {
                let _ = HeapFree(heap, 0, mem as *mut c_void);
                *table = ptr::null_mut();
            }
            if err != ERROR_INSUFFICIENT_BUFFER {
                break;
            }
            attempt += 1;
        }
        err
    }
}

#[cfg(not(test))]
unsafe fn ipnet_row2_fill(
    row: *mut MIB_IPNET_ROW2,
    fam: u16,
    key: *const u8,
    rw: &nsi_ip_neighbour_rw,
    dyn_p: &nsi_ip_neighbour_dynamic,
) {
    unsafe {
        if fam == AF_INET {
            let k4 = &*(key as *const nsi_ipv4_neighbour_key);
            (*row).Address.Ipv4 = SOCKADDR_IN {
                sin_family: fam,
                sin_port: 0,
                sin_addr: k4.addr,
                sin_zero: [0; 8],
            };
            (*row).InterfaceLuid = k4.luid;
        } else {
            let k6 = &*(key as *const nsi_ipv6_neighbour_key);
            (*row).Address.Ipv6 = SOCKADDR_IN6 {
                sin6_family: fam,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: k6.addr,
                sin6_scope_id: 0,
            };
            (*row).InterfaceLuid = k6.luid;
        }
        let _ = ConvertInterfaceLuidToIndex(&(*row).InterfaceLuid, &mut (*row).InterfaceIndex);
        let mut plen = dyn_p.phys_addr_len as usize;
        if plen > (*row).PhysicalAddress.len() {
            plen = 0;
        }
        (*row).PhysicalAddressLength = plen as u32;
        ptr::copy_nonoverlapping(rw.phys_addr.as_ptr(), (*row).PhysicalAddress.as_mut_ptr(), plen);
        ptr::write_bytes(
            (*row).PhysicalAddress.as_mut_ptr().add(plen),
            0,
            (*row).PhysicalAddress.len() - plen,
        );
        (*row).State = dyn_p.state;
        let mut flags = 0u8;
        if dyn_p.is_router != 0 {
            flags |= 1 << 0;
        }
        if dyn_p.is_unreachable != 0 {
            flags |= 1 << 1;
        }
        (*row).Flags = flags;
        (*row).ReachabilityTime = dyn_p.time;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIpNetTable2(
    family: u16,
    table: *mut *mut crate::MIB_IPNET_TABLE2,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (family, table);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if table.is_null() || (family != AF_INET && family != AF_INET6 && family != AF_UNSPEC) {
            return ERROR_INVALID_PARAMETER;
        }
        let fams = [AF_INET, AF_INET6];
        let ksizes = [size_of::<nsi_ipv4_neighbour_key>(), size_of::<nsi_ipv6_neighbour_key>()];
        let mut keys: [*mut u8; 2] = [ptr::null_mut(); 2];
        let mut rws: [*mut u8; 2] = [ptr::null_mut(); 2];
        let mut dyns: [*mut u8; 2] = [ptr::null_mut(); 2];
        let mut counts = [0u32; 2];
        let mut err = ERROR_SUCCESS;

        let mut i = 0usize;
        while i < 2 {
            if family == AF_UNSPEC || family == fams[i] {
                err = unsafe {
                    NsiAllocateAndGetTable(
                        1,
                        ip_module_id(fams[i]),
                        NSI_IP_NEIGHBOUR_TABLE,
                        &mut keys[i],
                        ksizes[i] as u32,
                        &mut rws[i],
                        size_of::<nsi_ip_neighbour_rw>() as u32,
                        &mut dyns[i],
                        size_of::<nsi_ip_neighbour_dynamic>() as u32,
                        ptr::null_mut(),
                        0,
                        &mut counts[i],
                        0,
                    )
                };
                if err != ERROR_SUCCESS {
                    counts[i] = 0;
                    break;
                }
            }
            i += 1;
        }

        if err == ERROR_SUCCESS {
            let sz_opt = (counts[0] as usize).checked_add(counts[1] as usize).and_then(|t| {
                table_byte_size(
                    offset_of!(MIB_IPNET_TABLE2, Table),
                    size_of::<MIB_IPNET_ROW2>(),
                    t,
                )
            });
            if let Some(sz) = sz_opt {
                let mem = unsafe { heap_alloc(0, sz) } as *mut MIB_IPNET_TABLE2;
                if mem.is_null() {
                    err = ERROR_NOT_ENOUGH_MEMORY;
                } else {
                    unsafe {
                        *table = mem;
                        (*mem).NumEntries = counts[0] + counts[1];
                        let out = (*mem).Table.as_mut_ptr();
                        let mut j = 0usize;
                        while j < counts[0] as usize {
                            ipnet_row2_fill(
                                out.add(j),
                                AF_INET,
                                keys[0].add(j * ksizes[0]),
                                &*(rws[0] as *const nsi_ip_neighbour_rw).add(j),
                                &*(dyns[0] as *const nsi_ip_neighbour_dynamic).add(j),
                            );
                            j += 1;
                        }
                        let base = counts[0] as usize;
                        let mut j = 0usize;
                        while j < counts[1] as usize {
                            ipnet_row2_fill(
                                out.add(base + j),
                                AF_INET6,
                                keys[1].add(j * ksizes[1]),
                                &*(rws[1] as *const nsi_ip_neighbour_rw).add(j),
                                &*(dyns[1] as *const nsi_ip_neighbour_dynamic).add(j),
                            );
                            j += 1;
                        }
                    }
                }
            } else {
                err = ERROR_NOT_ENOUGH_MEMORY;
            }
        }
        let mut i = 0usize;
        while i < 2 {
            unsafe {
                NsiFreeTable(
                    keys[i] as *mut c_void,
                    rws[i] as *mut c_void,
                    dyns[i] as *mut c_void,
                    ptr::null_mut(),
                );
            }
            i += 1;
        }
        err
    }
}

// ---------------------------------------------------------------------------
// IP interface / unicast / anycast tables
// ---------------------------------------------------------------------------

#[cfg(not(test))]
unsafe fn fill_ip_interface_row(
    fam: u16,
    row: *mut MIB_IPINTERFACE_ROW,
    key: &nsi_ip_interface_key,
    rw: &nsi_ip_interface_rw,
    dyn_p: &nsi_ip_interface_dynamic,
) {
    unsafe {
        (*row).Family = fam;
        (*row).InterfaceLuid = key.luid;
        (*row).InterfaceIndex = dyn_p.if_index;
        (*row).RouterDiscoveryBehavior = rw.router_discovery_behaviour;
        (*row).DadTransmits = rw.dad_transmits;
        (*row).BaseReachableTime = rw.base_reachable_time;
        (*row).RetransmitTime = rw.retransmit_time;
        (*row).PathMtuDiscoveryTimeout = rw.path_mtu_discovery_timeout;
        (*row).LinkLocalAddressBehavior = rw.link_local_address_behavior;
        (*row).LinkLocalAddressTimeout = rw.link_local_address_timeout;
        (*row).ZoneIndices = rw.zone_indices;
        (*row).SitePrefixLength = rw.site_prefix_len;
        (*row).Metric = rw.metric;
        (*row).NlMtu = rw.mtu;
        (*row).Connected = dyn_p.connected as u8;
        (*row).SupportsWakeUpPatterns = dyn_p.supports_wakeup_patterns as u8;
        (*row).ReachableTime = dyn_p.reachable_time;
        (*row).TransmitOffload = dyn_p.transmit_offload;
        (*row).MinRouterAdvertisementInterval = 200;
        (*row).MaxRouterAdvertisementInterval = 600;
        (*row).UseAutomaticMetric = 1;
        (*row).UseNeighborUnreachabilityDetection = 1;
        (*row).SupportsNeighborDiscovery = 1;
        (*row).SupportsRouterDiscovery = 1;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIpInterfaceTable(
    family: u16,
    table: *mut *mut crate::MIB_IPINTERFACE_TABLE,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (family, table);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if table.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let fams: [u16; 2] = if family == AF_UNSPEC {
            [AF_INET, AF_INET6]
        } else {
            [family, 0]
        };
        unsafe { *table = ptr::null_mut() };
        let mut total_count = 0usize;
        let mut fidx = 0usize;
        while fidx < 2 && fams[fidx] != 0 {
            let fam = fams[fidx];
            let mut keys: *mut u8 = ptr::null_mut();
            let mut rw: *mut u8 = ptr::null_mut();
            let mut dyn_p: *mut u8 = ptr::null_mut();
            let mut count = 0u32;
            let err = unsafe {
                NsiAllocateAndGetTable(
                    1,
                    ip_module_id(fam),
                    NSI_IP_INTERFACE_TABLE,
                    &mut keys,
                    size_of::<nsi_ip_interface_key>() as u32,
                    &mut rw,
                    size_of::<nsi_ip_interface_rw>() as u32,
                    &mut dyn_p,
                    size_of::<nsi_ip_interface_dynamic>() as u32,
                    ptr::null_mut(),
                    0,
                    &mut count,
                    0,
                )
            };
            if err != ERROR_SUCCESS {
                unsafe { heap_free(*table as *mut c_void) };
                unsafe { *table = ptr::null_mut() };
                return err;
            }
            let Some(next_total) = total_count.checked_add(count as usize) else {
                unsafe {
                    heap_free(*table as *mut c_void);
                    *table = ptr::null_mut();
                    NsiFreeTable(keys as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, ptr::null_mut());
                }
                return ERROR_NOT_ENOUGH_MEMORY;
            };
            let Some(sz) = table_byte_size(
                offset_of!(MIB_IPINTERFACE_TABLE, Table),
                size_of::<MIB_IPINTERFACE_ROW>(),
                next_total,
            ) else {
                unsafe {
                    heap_free(*table as *mut c_void);
                    *table = ptr::null_mut();
                    NsiFreeTable(keys as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, ptr::null_mut());
                }
                return ERROR_NOT_ENOUGH_MEMORY;
            };
            let new_alloc = unsafe { heap_alloc(HEAP_ZERO_MEMORY, sz) } as *mut MIB_IPINTERFACE_TABLE;
            if new_alloc.is_null() {
                unsafe {
                    heap_free(*table as *mut c_void);
                    *table = ptr::null_mut();
                    NsiFreeTable(keys as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, ptr::null_mut());
                }
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            unsafe {
                if !(*table).is_null() {
                    let old_bytes = offset_of!(MIB_IPINTERFACE_TABLE, Table)
                        + ((**table).NumEntries as usize) * size_of::<MIB_IPINTERFACE_ROW>();
                    ptr::copy_nonoverlapping(*table as *const u8, new_alloc as *mut u8, old_bytes);
                    heap_free(*table as *mut c_void);
                }
                *table = new_alloc;
                let out = (*new_alloc).Table.as_mut_ptr();
                let mut i = 0usize;
                while i < count as usize {
                    let dst_idx = (*new_alloc).NumEntries as usize;
                    fill_ip_interface_row(
                        fam,
                        out.add(dst_idx),
                        &*(keys as *const nsi_ip_interface_key).add(i),
                        &*(rw as *const nsi_ip_interface_rw).add(i),
                        &*(dyn_p as *const nsi_ip_interface_dynamic).add(i),
                    );
                    (*new_alloc).NumEntries += 1;
                    i += 1;
                }
                NsiFreeTable(keys as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, ptr::null_mut());
            }
            total_count = next_total;
            fidx += 1;
        }
        ERROR_SUCCESS
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIpInterfaceEntry(row: *mut crate::MIB_IPINTERFACE_ROW) -> u32 {
    #[cfg(test)]
    {
        let _ = row;
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if row.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let fam = unsafe { (*row).Family };
        if fam != AF_INET && fam != AF_INET6 {
            return ERROR_INVALID_PARAMETER;
        }
        let mut key = nsi_ip_interface_key {
            luid: unsafe { (*row).InterfaceLuid },
        };
        if key.luid.Value == 0
            && unsafe { ConvertInterfaceIndexToLuid((*row).InterfaceIndex, &mut key.luid) }
                != ERROR_SUCCESS
        {
            return ERROR_NOT_FOUND;
        }
        let rw = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<nsi_ip_interface_rw>()) };
        let dyn_p = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<nsi_ip_interface_dynamic>()) };
        if rw.is_null() || dyn_p.is_null() {
            unsafe {
                heap_free(rw as *mut c_void);
                heap_free(dyn_p as *mut c_void);
            }
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        let err = unsafe {
            NsiGetAllParameters(
                1,
                ip_module_id(fam),
                NSI_IP_INTERFACE_TABLE,
                &key as *const _ as *const u8,
                size_of::<nsi_ip_interface_key>() as u32,
                rw,
                size_of::<nsi_ip_interface_rw>() as u32,
                dyn_p,
                size_of::<nsi_ip_interface_dynamic>() as u32,
                ptr::null_mut(),
                0,
            )
        };
        if err == ERROR_SUCCESS {
            unsafe {
                fill_ip_interface_row(
                    fam,
                    row,
                    &key,
                    &*(rw as *const nsi_ip_interface_rw),
                    &*(dyn_p as *const nsi_ip_interface_dynamic),
                );
            }
        }
        unsafe {
            heap_free(rw as *mut c_void);
            heap_free(dyn_p as *mut c_void);
        }
        err
    }
}

#[cfg(not(test))]
unsafe fn unicast_row_fill(
    row: *mut MIB_UNICASTIPADDRESS_ROW,
    fam: u16,
    key: *const u8,
    rw: &nsi_ip_unicast_rw,
    dyn_p: &nsi_ip_unicast_dynamic,
    stat: &nsi_ip_unicast_static,
) {
    unsafe {
        (*row).Address = SOCKADDR_INET::default();
        if fam == AF_INET {
            let k4 = &*(key as *const nsi_ipv4_unicast_key);
            (*row).Address.Ipv4.sin_family = fam;
            (*row).Address.Ipv4.sin_addr = k4.addr;
            (*row).InterfaceLuid = k4.luid;
        } else {
            let k6 = &*(key as *const nsi_ipv6_unicast_key);
            (*row).Address.Ipv6.sin6_family = fam;
            (*row).Address.Ipv6.sin6_addr = k6.addr;
            (*row).Address.Ipv6.sin6_scope_id = dyn_p.scope_id;
            (*row).InterfaceLuid = k6.luid;
        }
        let _ = ConvertInterfaceLuidToIndex(&(*row).InterfaceLuid, &mut (*row).InterfaceIndex);
        (*row).PrefixOrigin = rw.prefix_origin;
        (*row).SuffixOrigin = rw.suffix_origin;
        (*row).ValidLifetime = rw.valid_lifetime;
        (*row).PreferredLifetime = rw.preferred_lifetime;
        (*row).OnLinkPrefixLength = rw.on_link_prefix as u8;
        (*row).SkipAsSource = 0;
        (*row).DadState = dyn_p.dad_state;
        (*row).ScopeId = dyn_p.scope_id;
        (*row).CreationTimeStamp = stat.creation_time as i64;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetUnicastIpAddressEntry(
    row: *mut crate::MIB_UNICASTIPADDRESS_ROW,
) -> u32 {
    #[cfg(test)]
    {
        let _ = row;
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if row.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let af = unsafe { (*row).Address.si_family };
        let mod_id = ip_module_id(af);
        if mod_id.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        unsafe {
            if (*row).InterfaceLuid.Value == 0 {
                let err = ConvertInterfaceIndexToLuid((*row).InterfaceIndex, &mut (*row).InterfaceLuid);
                if err != ERROR_SUCCESS {
                    return err;
                }
            }
        }
        let mut key4 = nsi_ipv4_unicast_key {
            luid: unsafe { (*row).InterfaceLuid },
            addr: unsafe { (*row).Address.Ipv4.sin_addr },
            pad: 0,
        };
        let mut key6 = nsi_ipv6_unicast_key {
            luid: unsafe { (*row).InterfaceLuid },
            addr: unsafe { (*row).Address.Ipv6.sin6_addr },
        };
        let (key_ptr, key_sz) = if af == AF_INET {
            (&mut key4 as *mut _ as *const u8, size_of::<nsi_ipv4_unicast_key>() as u32)
        } else {
            (&mut key6 as *mut _ as *const u8, size_of::<nsi_ipv6_unicast_key>() as u32)
        };
        let mut rw = nsi_ip_unicast_rw {
            preferred_lifetime: 0,
            valid_lifetime: 0,
            prefix_origin: 0,
            suffix_origin: 0,
            on_link_prefix: 0,
            unk: [0; 2],
        };
        let mut dyn_p = nsi_ip_unicast_dynamic {
            scope_id: 0,
            dad_state: 0,
        };
        let mut stat = nsi_ip_unicast_static { creation_time: 0 };
        let err = unsafe {
            NsiGetAllParameters(
                1,
                mod_id,
                NSI_IP_UNICAST_TABLE,
                key_ptr,
                key_sz,
                &mut rw as *mut _ as *mut u8,
                size_of::<nsi_ip_unicast_rw>() as u32,
                &mut dyn_p as *mut _ as *mut u8,
                size_of::<nsi_ip_unicast_dynamic>() as u32,
                &mut stat as *mut _ as *mut u8,
                size_of::<nsi_ip_unicast_static>() as u32,
            )
        };
        if err == ERROR_SUCCESS {
            unsafe { unicast_row_fill(row, af, key_ptr, &rw, &dyn_p, &stat) };
        }
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetUnicastIpAddressTable(
    family: u16,
    table: *mut *mut crate::MIB_UNICASTIPADDRESS_TABLE,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (family, table);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if table.is_null() || (family != AF_INET && family != AF_INET6 && family != AF_UNSPEC) {
            return ERROR_INVALID_PARAMETER;
        }
        let fams = [AF_INET, AF_INET6];
        let ksizes = [size_of::<nsi_ipv4_unicast_key>(), size_of::<nsi_ipv6_unicast_key>()];
        let mut keys: [*mut u8; 2] = [ptr::null_mut(); 2];
        let mut rws: [*mut u8; 2] = [ptr::null_mut(); 2];
        let mut dyns: [*mut u8; 2] = [ptr::null_mut(); 2];
        let mut stats: [*mut u8; 2] = [ptr::null_mut(); 2];
        let mut counts = [0u32; 2];
        let mut err = ERROR_SUCCESS;

        let mut i = 0usize;
        while i < 2 {
            if family == AF_UNSPEC || family == fams[i] {
                err = unsafe {
                    NsiAllocateAndGetTable(
                        1,
                        ip_module_id(fams[i]),
                        NSI_IP_UNICAST_TABLE,
                        &mut keys[i],
                        ksizes[i] as u32,
                        &mut rws[i],
                        size_of::<nsi_ip_unicast_rw>() as u32,
                        &mut dyns[i],
                        size_of::<nsi_ip_unicast_dynamic>() as u32,
                        &mut stats[i],
                        size_of::<nsi_ip_unicast_static>() as u32,
                        &mut counts[i],
                        0,
                    )
                };
                if err != ERROR_SUCCESS {
                    break;
                }
            }
            i += 1;
        }
        if err == ERROR_SUCCESS {
            let sz_opt = (counts[0] as usize).checked_add(counts[1] as usize).and_then(|t| {
                table_byte_size(
                    offset_of!(MIB_UNICASTIPADDRESS_TABLE, Table),
                    size_of::<MIB_UNICASTIPADDRESS_ROW>(),
                    t,
                )
            });
            if let Some(sz) = sz_opt {
                let mem = unsafe { heap_alloc(0, sz) } as *mut MIB_UNICASTIPADDRESS_TABLE;
                if mem.is_null() {
                    err = ERROR_NOT_ENOUGH_MEMORY;
                } else {
                    unsafe {
                        *table = mem;
                        (*mem).NumEntries = counts[0] + counts[1];
                        let out = (*mem).Table.as_mut_ptr();
                        let mut j = 0usize;
                        while j < counts[0] as usize {
                            unicast_row_fill(
                                out.add(j),
                                AF_INET,
                                keys[0].add(j * ksizes[0]),
                                &*(rws[0] as *const nsi_ip_unicast_rw).add(j),
                                &*(dyns[0] as *const nsi_ip_unicast_dynamic).add(j),
                                &*(stats[0] as *const nsi_ip_unicast_static).add(j),
                            );
                            j += 1;
                        }
                        let base = counts[0] as usize;
                        let mut j = 0usize;
                        while j < counts[1] as usize {
                            unicast_row_fill(
                                out.add(base + j),
                                AF_INET6,
                                keys[1].add(j * ksizes[1]),
                                &*(rws[1] as *const nsi_ip_unicast_rw).add(j),
                                &*(dyns[1] as *const nsi_ip_unicast_dynamic).add(j),
                                &*(stats[1] as *const nsi_ip_unicast_static).add(j),
                            );
                            j += 1;
                        }
                    }
                }
            } else {
                err = ERROR_NOT_ENOUGH_MEMORY;
            }
        }
        let mut i = 0usize;
        while i < 2 {
            unsafe {
                NsiFreeTable(
                    keys[i] as *mut c_void,
                    rws[i] as *mut c_void,
                    dyns[i] as *mut c_void,
                    stats[i] as *mut c_void,
                );
            }
            i += 1;
        }
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetAnycastIpAddressTable(
    family: u16,
    table: *mut *mut crate::MIB_ANYCASTIPADDRESS_TABLE,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (family, table);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if table.is_null() || (family != AF_INET && family != AF_INET6 && family != AF_UNSPEC) {
            return ERROR_INVALID_PARAMETER;
        }
        let mem = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<MIB_ANYCASTIPADDRESS_TABLE>()) }
            as *mut MIB_ANYCASTIPADDRESS_TABLE;
        if mem.is_null() {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        unsafe {
            (*mem).NumEntries = 0;
            *table = mem;
        }
        ERROR_SUCCESS
    }
}

// ---------------------------------------------------------------------------
// TCP tables & owner module
// ---------------------------------------------------------------------------

#[cfg(not(test))]
fn tcp_table_id(class: u32) -> u32 {
    match class {
        TCP_TABLE_BASIC_LISTENER | TCP_TABLE_OWNER_PID_LISTENER | TCP_TABLE_OWNER_MODULE_LISTENER => {
            NSI_TCP_LISTEN_TABLE
        }
        TCP_TABLE_BASIC_CONNECTIONS
        | TCP_TABLE_OWNER_PID_CONNECTIONS
        | TCP_TABLE_OWNER_MODULE_CONNECTIONS => NSI_TCP_ESTAB_TABLE,
        TCP_TABLE_BASIC_ALL
        | TCP_TABLE_OWNER_PID_ALL
        | TCP_TABLE_OWNER_MODULE_ALL
        | TCP_TABLE2 => NSI_TCP_ALL_TABLE,
        _ => !0u32,
    }
}

#[cfg(not(test))]
fn tcp_table_layout(family: u16, class: u32) -> Option<(usize, usize)> {
    match class {
        TCP_TABLE_BASIC_LISTENER | TCP_TABLE_BASIC_CONNECTIONS | TCP_TABLE_BASIC_ALL => {
            if family == AF_INET {
                Some((4, size_of::<MIB_TCPROW>()))
            } else {
                Some((4, size_of::<MIB_TCP6ROW>()))
            }
        }
        TCP_TABLE_OWNER_PID_LISTENER
        | TCP_TABLE_OWNER_PID_CONNECTIONS
        | TCP_TABLE_OWNER_PID_ALL => {
            if family == AF_INET {
                Some((4, size_of::<MIB_TCPROW_OWNER_PID>()))
            } else {
                Some((4, size_of::<MIB_TCP6ROW_OWNER_PID>()))
            }
        }
        TCP_TABLE_OWNER_MODULE_LISTENER
        | TCP_TABLE_OWNER_MODULE_CONNECTIONS
        | TCP_TABLE_OWNER_MODULE_ALL => {
            if family == AF_INET {
                Some((8, size_of::<MIB_TCPROW_OWNER_MODULE>()))
            } else {
                Some((8, size_of::<MIB_TCP6ROW_OWNER_MODULE>()))
            }
        }
        TCP_TABLE2 => {
            if family == AF_INET {
                Some((4, size_of::<MIB_TCPROW2>()))
            } else {
                Some((4, size_of::<MIB_TCP6ROW2>()))
            }
        }
        _ => None,
    }
}

/// Compares two IPv4 `MIB_TCPROW` entries by local addr/port, then remote addr/port.
#[inline]
pub fn tcp_row_cmp(a: &MIB_TCPROW, b: &MIB_TCPROW) -> i32 {
    let r = cmp_u32(a.dwLocalAddr.swap_bytes(), b.dwLocalAddr.swap_bytes());
    if r != 0 {
        return r;
    }
    let r = cmp_u16((a.dwLocalPort as u16).swap_bytes(), (b.dwLocalPort as u16).swap_bytes());
    if r != 0 {
        return r;
    }
    let r = cmp_u32(a.dwRemoteAddr.swap_bytes(), b.dwRemoteAddr.swap_bytes());
    if r != 0 {
        return r;
    }
    cmp_u16((a.dwRemotePort as u16).swap_bytes(), (b.dwRemotePort as u16).swap_bytes())
}

#[cfg(not(test))]
fn tcp6_basic_cmp(a: &MIB_TCP6ROW, b: &MIB_TCP6ROW) -> i32 {
    let r = mem_cmp_bytes(a.LocalAddr.u.as_ptr(), b.LocalAddr.u.as_ptr(), 16);
    if r != 0 {
        return r;
    }
    let r = cmp_u32(a.dwLocalScopeId, b.dwLocalScopeId);
    if r != 0 {
        return r;
    }
    let r = cmp_u16((a.dwLocalPort as u16).swap_bytes(), (b.dwLocalPort as u16).swap_bytes());
    if r != 0 {
        return r;
    }
    let r = mem_cmp_bytes(a.RemoteAddr.u.as_ptr(), b.RemoteAddr.u.as_ptr(), 16);
    if r != 0 {
        return r;
    }
    let r = cmp_u32(a.dwRemoteScopeId, b.dwRemoteScopeId);
    if r != 0 {
        return r;
    }
    cmp_u16((a.dwRemotePort as u16).swap_bytes(), (b.dwRemotePort as u16).swap_bytes())
}

#[cfg(not(test))]
fn tcp6_owner_cmp(a: &MIB_TCP6ROW_OWNER_PID, b: &MIB_TCP6ROW_OWNER_PID) -> i32 {
    let r = mem_cmp_bytes(a.ucLocalAddr.as_ptr(), b.ucLocalAddr.as_ptr(), 16);
    if r != 0 {
        return r;
    }
    let r = cmp_u32(a.dwLocalScopeId, b.dwLocalScopeId);
    if r != 0 {
        return r;
    }
    let r = cmp_u16((a.dwLocalPort as u16).swap_bytes(), (b.dwLocalPort as u16).swap_bytes());
    if r != 0 {
        return r;
    }
    let r = mem_cmp_bytes(a.ucRemoteAddr.as_ptr(), b.ucRemoteAddr.as_ptr(), 16);
    if r != 0 {
        return r;
    }
    let r = cmp_u32(a.dwRemoteScopeId, b.dwRemoteScopeId);
    if r != 0 {
        return r;
    }
    cmp_u16((a.dwRemotePort as u16).swap_bytes(), (b.dwRemotePort as u16).swap_bytes())
}

#[cfg(not(test))]
unsafe fn get_extended_tcp_table_impl(
    table: *mut c_void,
    size: *mut u32,
    sort: i32,
    family: u16,
    class: u32,
) -> u32 {
    if size.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let Some((hdr_off, row_sz)) = tcp_table_layout(family, class) else {
        return ERROR_INVALID_PARAMETER;
    };
    let needs_pid = !matches!(
        class,
        TCP_TABLE_BASIC_LISTENER | TCP_TABLE_BASIC_CONNECTIONS | TCP_TABLE_BASIC_ALL
    );
    let mut keys: *mut u8 = ptr::null_mut();
    let mut dyns: *mut u8 = ptr::null_mut();
    let mut stats: *mut u8 = ptr::null_mut();
    let mut count = 0u32;
    let err = unsafe {
        NsiAllocateAndGetTable(
            1,
            &NPI_MS_TCP_MODULEID,
            tcp_table_id(class),
            &mut keys,
            size_of::<nsi_tcp_conn_key>() as u32,
            ptr::null_mut(),
            0,
            &mut dyns,
            size_of::<nsi_tcp_conn_dynamic>() as u32,
            if needs_pid { &mut stats } else { ptr::null_mut() },
            if needs_pid {
                size_of::<nsi_tcp_conn_static>() as u32
            } else {
                0
            },
            &mut count,
            0,
        )
    };
    if err != ERROR_SUCCESS {
        return err;
    }

    let mut num = 0usize;
    let mut i = 0usize;
    while i < count as usize {
        let k = unsafe { &*(keys as *const nsi_tcp_conn_key).add(i) };
        if unsafe { k.local.si_family } == family {
            num += 1;
        }
        i += 1;
    }
    let Some(needed) = table_byte_size(hdr_off, row_sz, num) else {
        unsafe {
            NsiFreeTable(keys as *mut c_void, ptr::null_mut(), dyns as *mut c_void, stats as *mut c_void);
        }
        return ERROR_NOT_ENOUGH_MEMORY;
    };
    let mut res = ERROR_SUCCESS;
    if table.is_null() || (unsafe { *size } as usize) < needed {
        unsafe { *size = needed as u32 };
        res = ERROR_INSUFFICIENT_BUFFER;
    } else {
        unsafe {
            *size = needed as u32;
            *(table as *mut u32) = num as u32;
            let base = (table as *mut u8).add(hdr_off);
            let mut out_i = 0usize;
            let mut i = 0usize;
            while i < count as usize {
                let k = &*(keys as *const nsi_tcp_conn_key).add(i);
                if k.local.si_family != family {
                    i += 1;
                    continue;
                }
                let d = &*(dyns as *const nsi_tcp_conn_dynamic).add(i);
                let s_ptr = if needs_pid && !stats.is_null() {
                    Some(&*(stats as *const nsi_tcp_conn_static).add(i))
                } else {
                    None
                };
                let dst = base.add(out_i * row_sz);
                if family == AF_INET {
                    match class {
                        TCP_TABLE_BASIC_LISTENER
                        | TCP_TABLE_BASIC_CONNECTIONS
                        | TCP_TABLE_BASIC_ALL => {
                            *(dst as *mut MIB_TCPROW) = MIB_TCPROW {
                                dwState: d.state,
                                dwLocalAddr: k.local.Ipv4.sin_addr.s_addr,
                                dwLocalPort: k.local.Ipv4.sin_port as u32,
                                dwRemoteAddr: k.remote.Ipv4.sin_addr.s_addr,
                                dwRemotePort: k.remote.Ipv4.sin_port as u32,
                            };
                        }
                        TCP_TABLE_OWNER_PID_LISTENER
                        | TCP_TABLE_OWNER_PID_CONNECTIONS
                        | TCP_TABLE_OWNER_PID_ALL => {
                            *(dst as *mut MIB_TCPROW_OWNER_PID) = MIB_TCPROW_OWNER_PID {
                                dwState: d.state,
                                dwLocalAddr: k.local.Ipv4.sin_addr.s_addr,
                                dwLocalPort: k.local.Ipv4.sin_port as u32,
                                dwRemoteAddr: k.remote.Ipv4.sin_addr.s_addr,
                                dwRemotePort: k.remote.Ipv4.sin_port as u32,
                                dwOwningPid: s_ptr.map_or(0, |s| s.pid),
                            };
                        }
                        TCP_TABLE_OWNER_MODULE_LISTENER
                        | TCP_TABLE_OWNER_MODULE_CONNECTIONS
                        | TCP_TABLE_OWNER_MODULE_ALL => {
                            let mut mod_info = [0u64; 16];
                            mod_info[0] = s_ptr.map_or(0, |s| s.mod_info);
                            *(dst as *mut MIB_TCPROW_OWNER_MODULE) = MIB_TCPROW_OWNER_MODULE {
                                dwState: d.state,
                                dwLocalAddr: k.local.Ipv4.sin_addr.s_addr,
                                dwLocalPort: k.local.Ipv4.sin_port as u32,
                                dwRemoteAddr: k.remote.Ipv4.sin_addr.s_addr,
                                dwRemotePort: k.remote.Ipv4.sin_port as u32,
                                dwOwningPid: s_ptr.map_or(0, |s| s.pid),
                                liCreateTimestamp: s_ptr.map_or(0, |s| s.create_time as i64),
                                OwningModuleInfo: mod_info,
                            };
                        }
                        TCP_TABLE2 => {
                            *(dst as *mut MIB_TCPROW2) = MIB_TCPROW2 {
                                dwState: d.state,
                                dwLocalAddr: k.local.Ipv4.sin_addr.s_addr,
                                dwLocalPort: k.local.Ipv4.sin_port as u32,
                                dwRemoteAddr: k.remote.Ipv4.sin_addr.s_addr,
                                dwRemotePort: k.remote.Ipv4.sin_port as u32,
                                dwOwningPid: s_ptr.map_or(0, |s| s.pid),
                                dwOffloadState: 0,
                            };
                        }
                        _ => {}
                    }
                } else {
                    match class {
                        TCP_TABLE_BASIC_LISTENER
                        | TCP_TABLE_BASIC_CONNECTIONS
                        | TCP_TABLE_BASIC_ALL => {
                            *(dst as *mut MIB_TCP6ROW) = MIB_TCP6ROW {
                                State: d.state,
                                LocalAddr: k.local.Ipv6.sin6_addr,
                                dwLocalScopeId: k.local.Ipv6.sin6_scope_id,
                                dwLocalPort: k.local.Ipv6.sin6_port as u32,
                                RemoteAddr: k.remote.Ipv6.sin6_addr,
                                dwRemoteScopeId: k.remote.Ipv6.sin6_scope_id,
                                dwRemotePort: k.remote.Ipv6.sin6_port as u32,
                            };
                        }
                        TCP_TABLE_OWNER_PID_LISTENER
                        | TCP_TABLE_OWNER_PID_CONNECTIONS
                        | TCP_TABLE_OWNER_PID_ALL => {
                            *(dst as *mut MIB_TCP6ROW_OWNER_PID) = MIB_TCP6ROW_OWNER_PID {
                                ucLocalAddr: k.local.Ipv6.sin6_addr.u,
                                dwLocalScopeId: k.local.Ipv6.sin6_scope_id,
                                dwLocalPort: k.local.Ipv6.sin6_port as u32,
                                ucRemoteAddr: k.remote.Ipv6.sin6_addr.u,
                                dwRemoteScopeId: k.remote.Ipv6.sin6_scope_id,
                                dwRemotePort: k.remote.Ipv6.sin6_port as u32,
                                dwState: d.state,
                                dwOwningPid: s_ptr.map_or(0, |s| s.pid),
                            };
                        }
                        TCP_TABLE_OWNER_MODULE_LISTENER
                        | TCP_TABLE_OWNER_MODULE_CONNECTIONS
                        | TCP_TABLE_OWNER_MODULE_ALL => {
                            let mut mod_info = [0u64; 16];
                            mod_info[0] = s_ptr.map_or(0, |s| s.mod_info);
                            *(dst as *mut MIB_TCP6ROW_OWNER_MODULE) = MIB_TCP6ROW_OWNER_MODULE {
                                ucLocalAddr: k.local.Ipv6.sin6_addr.u,
                                dwLocalScopeId: k.local.Ipv6.sin6_scope_id,
                                dwLocalPort: k.local.Ipv6.sin6_port as u32,
                                ucRemoteAddr: k.remote.Ipv6.sin6_addr.u,
                                dwRemoteScopeId: k.remote.Ipv6.sin6_scope_id,
                                dwRemotePort: k.remote.Ipv6.sin6_port as u32,
                                dwState: d.state,
                                dwOwningPid: s_ptr.map_or(0, |s| s.pid),
                                liCreateTimestamp: s_ptr.map_or(0, |s| s.create_time as i64),
                                OwningModuleInfo: mod_info,
                            };
                        }
                        TCP_TABLE2 => {
                            *(dst as *mut MIB_TCP6ROW2) = MIB_TCP6ROW2 {
                                LocalAddr: k.local.Ipv6.sin6_addr,
                                dwLocalScopeId: k.local.Ipv6.sin6_scope_id,
                                dwLocalPort: k.local.Ipv6.sin6_port as u32,
                                RemoteAddr: k.remote.Ipv6.sin6_addr,
                                dwRemoteScopeId: k.remote.Ipv6.sin6_scope_id,
                                dwRemotePort: k.remote.Ipv6.sin6_port as u32,
                                State: d.state,
                                dwOwningPid: s_ptr.map_or(0, |s| s.pid),
                                dwOffloadState: 0,
                            };
                        }
                        _ => {}
                    }
                }
                out_i += 1;
                i += 1;
            }
            if sort != 0 {
                if family == AF_INET {
                    match row_sz {
                        20 => sort_items(base as *mut MIB_TCPROW, out_i, tcp_row_cmp),
                        24 => sort_items(base as *mut MIB_TCPROW_OWNER_PID, out_i, |a, b| {
                            tcp_row_cmp(
                                &MIB_TCPROW {
                                    dwState: a.dwState,
                                    dwLocalAddr: a.dwLocalAddr,
                                    dwLocalPort: a.dwLocalPort,
                                    dwRemoteAddr: a.dwRemoteAddr,
                                    dwRemotePort: a.dwRemotePort,
                                },
                                &MIB_TCPROW {
                                    dwState: b.dwState,
                                    dwLocalAddr: b.dwLocalAddr,
                                    dwLocalPort: b.dwLocalPort,
                                    dwRemoteAddr: b.dwRemoteAddr,
                                    dwRemotePort: b.dwRemotePort,
                                },
                            )
                        }),
                        28 => sort_items(base as *mut MIB_TCPROW2, out_i, |a, b| {
                            tcp_row_cmp(
                                &MIB_TCPROW {
                                    dwState: a.dwState,
                                    dwLocalAddr: a.dwLocalAddr,
                                    dwLocalPort: a.dwLocalPort,
                                    dwRemoteAddr: a.dwRemoteAddr,
                                    dwRemotePort: a.dwRemotePort,
                                },
                                &MIB_TCPROW {
                                    dwState: b.dwState,
                                    dwLocalAddr: b.dwLocalAddr,
                                    dwLocalPort: b.dwLocalPort,
                                    dwRemoteAddr: b.dwRemoteAddr,
                                    dwRemotePort: b.dwRemotePort,
                                },
                            )
                        }),
                        160 => sort_items(base as *mut MIB_TCPROW_OWNER_MODULE, out_i, |a, b| {
                            tcp_row_cmp(
                                &MIB_TCPROW {
                                    dwState: a.dwState,
                                    dwLocalAddr: a.dwLocalAddr,
                                    dwLocalPort: a.dwLocalPort,
                                    dwRemoteAddr: a.dwRemoteAddr,
                                    dwRemotePort: a.dwRemotePort,
                                },
                                &MIB_TCPROW {
                                    dwState: b.dwState,
                                    dwLocalAddr: b.dwLocalAddr,
                                    dwLocalPort: b.dwLocalPort,
                                    dwRemoteAddr: b.dwRemoteAddr,
                                    dwRemotePort: b.dwRemotePort,
                                },
                            )
                        }),
                        _ => {}
                    }
                } else {
                    match row_sz {
                        52 => sort_items(base as *mut MIB_TCP6ROW, out_i, tcp6_basic_cmp),
                        56 => sort_items(base as *mut MIB_TCP6ROW_OWNER_PID, out_i, tcp6_owner_cmp),
                        60 => sort_items(base as *mut MIB_TCP6ROW2, out_i, |a, b| {
                            tcp6_owner_cmp(
                                &MIB_TCP6ROW_OWNER_PID {
                                    ucLocalAddr: a.LocalAddr.u,
                                    dwLocalScopeId: a.dwLocalScopeId,
                                    dwLocalPort: a.dwLocalPort,
                                    ucRemoteAddr: a.RemoteAddr.u,
                                    dwRemoteScopeId: a.dwRemoteScopeId,
                                    dwRemotePort: a.dwRemotePort,
                                    dwState: a.State,
                                    dwOwningPid: a.dwOwningPid,
                                },
                                &MIB_TCP6ROW_OWNER_PID {
                                    ucLocalAddr: b.LocalAddr.u,
                                    dwLocalScopeId: b.dwLocalScopeId,
                                    dwLocalPort: b.dwLocalPort,
                                    ucRemoteAddr: b.RemoteAddr.u,
                                    dwRemoteScopeId: b.dwRemoteScopeId,
                                    dwRemotePort: b.dwRemotePort,
                                    dwState: b.State,
                                    dwOwningPid: b.dwOwningPid,
                                },
                            )
                        }),
                        192 => sort_items(base as *mut MIB_TCP6ROW_OWNER_MODULE, out_i, |a, b| {
                            tcp6_owner_cmp(
                                &MIB_TCP6ROW_OWNER_PID {
                                    ucLocalAddr: a.ucLocalAddr,
                                    dwLocalScopeId: a.dwLocalScopeId,
                                    dwLocalPort: a.dwLocalPort,
                                    ucRemoteAddr: a.ucRemoteAddr,
                                    dwRemoteScopeId: a.dwRemoteScopeId,
                                    dwRemotePort: a.dwRemotePort,
                                    dwState: a.dwState,
                                    dwOwningPid: a.dwOwningPid,
                                },
                                &MIB_TCP6ROW_OWNER_PID {
                                    ucLocalAddr: b.ucLocalAddr,
                                    dwLocalScopeId: b.dwLocalScopeId,
                                    dwLocalPort: b.dwLocalPort,
                                    ucRemoteAddr: b.ucRemoteAddr,
                                    dwRemoteScopeId: b.dwRemoteScopeId,
                                    dwRemotePort: b.dwRemotePort,
                                    dwState: b.dwState,
                                    dwOwningPid: b.dwOwningPid,
                                },
                            )
                        }),
                        _ => {}
                    }
                }
            }
        }
    }
    unsafe {
        NsiFreeTable(keys as *mut c_void, ptr::null_mut(), dyns as *mut c_void, stats as *mut c_void);
    }
    res
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetExtendedTcpTable(
    table: *mut c_void,
    size: *mut u32,
    sort: i32,
    family: u32,
    table_class: u32,
    _reserved: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, size, sort, family, table_class);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if ip_module_id(family as u16).is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        unsafe { get_extended_tcp_table_impl(table, size, sort, family as u16, table_class) }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetTcpTable(table: *mut c_void, size: *mut u32, sort: i32) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, size, sort);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    unsafe {
        get_extended_tcp_table_impl(table, size, sort, AF_INET, TCP_TABLE_BASIC_ALL)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetTcp6Table(table: *mut c_void, size: *mut u32, sort: i32) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, size, sort);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    unsafe {
        get_extended_tcp_table_impl(table, size, sort, AF_INET6, TCP_TABLE_BASIC_ALL)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetTcpTable2(table: *mut c_void, size: *mut u32, sort: i32) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, size, sort);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    unsafe {
        get_extended_tcp_table_impl(table, size, sort, AF_INET, TCP_TABLE2)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetTcp6Table2(table: *mut c_void, size: *mut u32, sort: i32) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, size, sort);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    unsafe {
        get_extended_tcp_table_impl(table, size, sort, AF_INET6, TCP_TABLE2)
    }
}

#[cfg(not(test))]
unsafe fn allocate_tcp_table(
    table: *mut *mut c_void,
    sort: i32,
    heap: *mut c_void,
    flags: u32,
    family: u16,
    class: u32,
) -> u32 {
    let mut size = 0x100u32;
    let mut err = ERROR_INSUFFICIENT_BUFFER;
    let mut attempt = 0;
    while attempt < 5 {
        let mem = unsafe { HeapAlloc(heap, flags, size as usize) } as *mut c_void;
        if mem.is_null() {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        unsafe { *table = mem };
        err = unsafe { get_extended_tcp_table_impl(mem, &mut size, sort, family, class) };
        if err == ERROR_SUCCESS {
            break;
        }
        unsafe {
            let _ = HeapFree(heap, 0, mem);
            *table = ptr::null_mut();
        }
        if err != ERROR_INSUFFICIENT_BUFFER {
            break;
        }
        attempt += 1;
    }
    err
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AllocateAndGetTcpTableFromStack(
    table: *mut *mut c_void,
    sort: i32,
    heap: *mut c_void,
    flags: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, sort, heap, flags);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if table.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        unsafe { allocate_tcp_table(table, sort, heap, flags, AF_INET, TCP_TABLE_BASIC_ALL) }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AllocateAndGetTcpExTableFromStack(
    table: *mut *mut c_void,
    sort: i32,
    heap: *mut c_void,
    flags: u32,
    family: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, sort, heap, flags, family);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if table.is_null() || ip_module_id(family as u16).is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        if family as u16 == AF_INET6 {
            return crate::ERROR_NOT_SUPPORTED;
        }
        unsafe { allocate_tcp_table(table, sort, heap, flags, family as u16, TCP_TABLE_OWNER_PID_ALL) }
    }
}

#[cfg(not(test))]
unsafe fn get_owner_module_from_pid(
    class: u32,
    buffer: *mut c_void,
    size: *mut u32,
    pid: u32,
) -> u32 {
    if class != TCPIP_OWNER_MODULE_INFO_BASIC || size.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    if pid == 0 {
        return ERROR_NOT_FOUND;
    }
    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc_handle.is_null() {
        return unsafe { GetLastError() };
    }
    let path_chars = MAX_PATH + 1;
    let path = unsafe { heap_alloc(HEAP_ZERO_MEMORY, path_chars * 2) } as *mut u16;
    if path.is_null() {
        unsafe { CloseHandle(proc_handle) };
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    let len = unsafe { K32GetModuleFileNameExW(proc_handle, ptr::null_mut(), path, path_chars as u32) } as usize;
    unsafe { CloseHandle(proc_handle) };
    if len == 0 {
        unsafe { heap_free(path as *mut c_void) };
        return ERROR_NOT_FOUND;
    }
    if len >= path_chars {
        unsafe { heap_free(path as *mut c_void) };
        return ERROR_PATH_NOT_FOUND;
    }
    let mut name_idx: Option<usize> = None;
    let mut i = len;
    while i > 0 {
        i -= 1;
        if unsafe { *path.add(i) } == b'\\' as u16 {
            name_idx = Some(i + 1);
            break;
        }
    }
    let Some(ni) = name_idx else {
        unsafe { heap_free(path as *mut c_void) };
        return ERROR_PATH_NOT_FOUND;
    };
    let name_ptr = unsafe { path.add(ni) };
    let name_len = unsafe { wcslen_volatile(name_ptr) } + 1;
    let path_len = unsafe { wcslen_volatile(path) } + 1;
    let ret_size = size_of::<TCPIP_OWNER_MODULE_BASIC_INFO>() + (name_len + path_len) * 2;
    let mut res = ERROR_SUCCESS;
    if buffer.is_null() || (unsafe { *size } as usize) < ret_size {
        unsafe { *size = ret_size as u32 };
        res = ERROR_INSUFFICIENT_BUFFER;
    } else {
        unsafe {
            let info = buffer as *mut TCPIP_OWNER_MODULE_BASIC_INFO;
            let p_name = info.add(1) as *mut u16;
            let p_path = p_name.add(name_len);
            (*info).pModuleName = p_name;
            (*info).pModulePath = p_path;
            ptr::copy_nonoverlapping(name_ptr, p_name, name_len);
            ptr::copy_nonoverlapping(path, p_path, path_len);
        }
    }
    unsafe { heap_free(path as *mut c_void) };
    res
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetOwnerModuleFromTcpEntry(
    entry: *mut TcpModRow,
    class: u32,
    buffer: *mut c_void,
    size: *mut u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (entry, class, buffer, size);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if entry.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        unsafe { get_owner_module_from_pid(class, buffer, size, (*entry).dwOwningPid) }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetOwnerModuleFromTcp6Entry(
    entry: *mut Tcp6ModRow,
    class: u32,
    buffer: *mut c_void,
    size: *mut u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (entry, class, buffer, size);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if entry.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        unsafe { get_owner_module_from_pid(class, buffer, size, (*entry).dwOwningPid) }
    }
}

// ---------------------------------------------------------------------------
// UDP tables
// ---------------------------------------------------------------------------

#[cfg(not(test))]
fn udp_table_layout(family: u16, class: u32) -> Option<(usize, usize)> {
    match class {
        UDP_TABLE_BASIC => {
            if family == AF_INET {
                Some((4, size_of::<MIB_UDPROW>()))
            } else {
                Some((4, size_of::<MIB_UDP6ROW>()))
            }
        }
        UDP_TABLE_OWNER_PID => {
            if family == AF_INET {
                Some((4, size_of::<MIB_UDPROW_OWNER_PID>()))
            } else {
                Some((4, size_of::<MIB_UDP6ROW_OWNER_PID>()))
            }
        }
        UDP_TABLE_OWNER_MODULE => {
            if family == AF_INET {
                Some((8, size_of::<MIB_UDPROW_OWNER_MODULE>()))
            } else {
                Some((8, size_of::<MIB_UDP6ROW_OWNER_MODULE>()))
            }
        }
        _ => None,
    }
}

#[cfg(not(test))]
fn udp_row_cmp(a: &MIB_UDPROW, b: &MIB_UDPROW) -> i32 {
    let r = cmp_u32(a.dwLocalAddr.swap_bytes(), b.dwLocalAddr.swap_bytes());
    if r != 0 {
        return r;
    }
    cmp_u16((a.dwLocalPort as u16).swap_bytes(), (b.dwLocalPort as u16).swap_bytes())
}

#[cfg(not(test))]
fn udp6_row_cmp(a: &MIB_UDP6ROW, b: &MIB_UDP6ROW) -> i32 {
    let r = mem_cmp_bytes(a.dwLocalAddr.u.as_ptr(), b.dwLocalAddr.u.as_ptr(), 16);
    if r != 0 {
        return r;
    }
    let r = cmp_u32(a.dwLocalScopeId, b.dwLocalScopeId);
    if r != 0 {
        return r;
    }
    cmp_u16((a.dwLocalPort as u16).swap_bytes(), (b.dwLocalPort as u16).swap_bytes())
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetExtendedUdpTable(
    table: *mut c_void,
    size: *mut u32,
    sort: i32,
    family: u32,
    table_class: u32,
    _reserved: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, size, sort, family, table_class);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        let fam = family as u16;
        if size.is_null() || ip_module_id(fam).is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let Some((hdr_off, row_sz)) = udp_table_layout(fam, table_class) else {
            return ERROR_INVALID_PARAMETER;
        };
        let mut keys: *mut u8 = ptr::null_mut();
        let mut stats: *mut u8 = ptr::null_mut();
        let mut count = 0u32;
        let err = unsafe {
            NsiAllocateAndGetTable(
                1,
                &NPI_MS_UDP_MODULEID,
                NSI_UDP_ENDPOINT_TABLE,
                &mut keys,
                size_of::<nsi_udp_endpoint_key>() as u32,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
                &mut stats,
                size_of::<nsi_udp_endpoint_static>() as u32,
                &mut count,
                0,
            )
        };
        if err != ERROR_SUCCESS {
            return err;
        }

        let mut num = 0usize;
        let mut i = 0usize;
        while i < count as usize {
            if unsafe { (*(keys as *const nsi_udp_endpoint_key).add(i)).local.si_family } == fam {
                num += 1;
            }
            i += 1;
        }
        let Some(needed) = table_byte_size(hdr_off, row_sz, num) else {
            unsafe {
                NsiFreeTable(keys as *mut c_void, ptr::null_mut(), ptr::null_mut(), stats as *mut c_void);
            }
            return ERROR_NOT_ENOUGH_MEMORY;
        };
        let mut res = ERROR_SUCCESS;
        if table.is_null() || (unsafe { *size } as usize) < needed {
            unsafe { *size = needed as u32 };
            res = ERROR_INSUFFICIENT_BUFFER;
        } else {
            unsafe {
                *size = needed as u32;
                *(table as *mut u32) = num as u32;
                let base = (table as *mut u8).add(hdr_off);
                let mut out_i = 0usize;
                let mut i = 0usize;
                while i < count as usize {
                    let k = &*(keys as *const nsi_udp_endpoint_key).add(i);
                    if k.local.si_family != fam {
                        i += 1;
                        continue;
                    }
                    let s = &*(stats as *const nsi_udp_endpoint_static).add(i);
                    let dst = base.add(out_i * row_sz);
                    if fam == AF_INET {
                        match table_class {
                            UDP_TABLE_BASIC => {
                                *(dst as *mut MIB_UDPROW) = MIB_UDPROW {
                                    dwLocalAddr: k.local.Ipv4.sin_addr.s_addr,
                                    dwLocalPort: k.local.Ipv4.sin_port as u32,
                                };
                            }
                            UDP_TABLE_OWNER_PID => {
                                *(dst as *mut MIB_UDPROW_OWNER_PID) = MIB_UDPROW_OWNER_PID {
                                    dwLocalAddr: k.local.Ipv4.sin_addr.s_addr,
                                    dwLocalPort: k.local.Ipv4.sin_port as u32,
                                    dwOwningPid: s.pid,
                                };
                            }
                            UDP_TABLE_OWNER_MODULE => {
                                let mut mod_info = [0u64; 16];
                                mod_info[0] = s.mod_info;
                                *(dst as *mut MIB_UDPROW_OWNER_MODULE) = MIB_UDPROW_OWNER_MODULE {
                                    dwLocalAddr: k.local.Ipv4.sin_addr.s_addr,
                                    dwLocalPort: k.local.Ipv4.sin_port as u32,
                                    dwOwningPid: s.pid,
                                    liCreateTimestamp: s.create_time as i64,
                                    dwFlags: s.flags as i32,
                                    OwningModuleInfo: mod_info,
                                };
                            }
                            _ => {}
                        }
                    } else {
                        match table_class {
                            UDP_TABLE_BASIC => {
                                *(dst as *mut MIB_UDP6ROW) = MIB_UDP6ROW {
                                    dwLocalAddr: k.local.Ipv6.sin6_addr,
                                    dwLocalScopeId: k.local.Ipv6.sin6_scope_id,
                                    dwLocalPort: k.local.Ipv6.sin6_port as u32,
                                };
                            }
                            UDP_TABLE_OWNER_PID => {
                                *(dst as *mut MIB_UDP6ROW_OWNER_PID) = MIB_UDP6ROW_OWNER_PID {
                                    ucLocalAddr: k.local.Ipv6.sin6_addr.u,
                                    dwLocalScopeId: k.local.Ipv6.sin6_scope_id,
                                    dwLocalPort: k.local.Ipv6.sin6_port as u32,
                                    dwOwningPid: s.pid,
                                };
                            }
                            UDP_TABLE_OWNER_MODULE => {
                                let mut mod_info = [0u64; 16];
                                mod_info[0] = s.mod_info;
                                *(dst as *mut MIB_UDP6ROW_OWNER_MODULE) = MIB_UDP6ROW_OWNER_MODULE {
                                    ucLocalAddr: k.local.Ipv6.sin6_addr.u,
                                    dwLocalScopeId: k.local.Ipv6.sin6_scope_id,
                                    dwLocalPort: k.local.Ipv6.sin6_port as u32,
                                    dwOwningPid: s.pid,
                                    liCreateTimestamp: s.create_time as i64,
                                    dwFlags: s.flags as i32,
                                    OwningModuleInfo: mod_info,
                                };
                            }
                            _ => {}
                        }
                    }
                    out_i += 1;
                    i += 1;
                }
                if sort != 0 {
                    if fam == AF_INET {
                        match row_sz {
                            8 => sort_items(base as *mut MIB_UDPROW, out_i, udp_row_cmp),
                            12 => sort_items(base as *mut MIB_UDPROW_OWNER_PID, out_i, |a, b| {
                                udp_row_cmp(
                                    &MIB_UDPROW {
                                        dwLocalAddr: a.dwLocalAddr,
                                        dwLocalPort: a.dwLocalPort,
                                    },
                                    &MIB_UDPROW {
                                        dwLocalAddr: b.dwLocalAddr,
                                        dwLocalPort: b.dwLocalPort,
                                    },
                                )
                            }),
                            160 => sort_items(base as *mut MIB_UDPROW_OWNER_MODULE, out_i, |a, b| {
                                udp_row_cmp(
                                    &MIB_UDPROW {
                                        dwLocalAddr: a.dwLocalAddr,
                                        dwLocalPort: a.dwLocalPort,
                                    },
                                    &MIB_UDPROW {
                                        dwLocalAddr: b.dwLocalAddr,
                                        dwLocalPort: b.dwLocalPort,
                                    },
                                )
                            }),
                            _ => {}
                        }
                    } else {
                        match row_sz {
                            24 => sort_items(base as *mut MIB_UDP6ROW, out_i, udp6_row_cmp),
                            28 => sort_items(base as *mut MIB_UDP6ROW_OWNER_PID, out_i, |a, b| {
                                udp6_row_cmp(
                                    &MIB_UDP6ROW {
                                        dwLocalAddr: crate::IN6_ADDR { u: a.ucLocalAddr },
                                        dwLocalScopeId: a.dwLocalScopeId,
                                        dwLocalPort: a.dwLocalPort,
                                    },
                                    &MIB_UDP6ROW {
                                        dwLocalAddr: crate::IN6_ADDR { u: b.ucLocalAddr },
                                        dwLocalScopeId: b.dwLocalScopeId,
                                        dwLocalPort: b.dwLocalPort,
                                    },
                                )
                            }),
                            176 => sort_items(base as *mut MIB_UDP6ROW_OWNER_MODULE, out_i, |a, b| {
                                udp6_row_cmp(
                                    &MIB_UDP6ROW {
                                        dwLocalAddr: crate::IN6_ADDR { u: a.ucLocalAddr },
                                        dwLocalScopeId: a.dwLocalScopeId,
                                        dwLocalPort: a.dwLocalPort,
                                    },
                                    &MIB_UDP6ROW {
                                        dwLocalAddr: crate::IN6_ADDR { u: b.ucLocalAddr },
                                        dwLocalScopeId: b.dwLocalScopeId,
                                        dwLocalPort: b.dwLocalPort,
                                    },
                                )
                            }),
                            _ => {}
                        }
                    }
                }
            }
        }
        unsafe {
            NsiFreeTable(keys as *mut c_void, ptr::null_mut(), ptr::null_mut(), stats as *mut c_void);
        }
        res
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetUdpTable(table: *mut c_void, size: *mut u32, sort: i32) -> u32 {
    unsafe { GetExtendedUdpTable(table, size, sort, 2, 0, 0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetUdp6Table(table: *mut c_void, size: *mut u32, sort: i32) -> u32 {
    unsafe { GetExtendedUdpTable(table, size, sort, 23, 0, 0) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn AllocateAndGetUdpTableFromStack(
    table: *mut *mut c_void,
    sort: i32,
    heap: *mut c_void,
    flags: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, sort, heap, flags);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if table.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut size = 0x100u32;
        let mut err = ERROR_INSUFFICIENT_BUFFER;
        let mut attempt = 0;
        while attempt < 5 {
            let mem = unsafe { HeapAlloc(heap, flags, size as usize) } as *mut c_void;
            if mem.is_null() {
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            unsafe { *table = mem };
            err = unsafe { GetExtendedUdpTable(mem, &mut size, sort, AF_INET as u32, UDP_TABLE_BASIC, 0) };
            if err == ERROR_SUCCESS {
                break;
            }
            unsafe {
                let _ = HeapFree(heap, 0, mem);
                *table = ptr::null_mut();
            }
            if err != ERROR_INSUFFICIENT_BUFFER {
                break;
            }
            attempt += 1;
        }
        err
    }
}

// ---------------------------------------------------------------------------
// Statistics (ICMP, IP, TCP, UDP)
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIcmpStatisticsEx(
    stats: *mut crate::MIB_ICMP_EX,
    family: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (stats, family);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        let mod_id = ip_module_id(family as u16);
        if stats.is_null() || mod_id.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        unsafe {
            ptr::write_bytes(stats as *mut u8, 0, size_of::<MIB_ICMP_EX>());
        }
        let dyn_buf = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<nsi_ip_icmpstats_dynamic>()) };
        if dyn_buf.is_null() {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        let err = unsafe {
            NsiGetAllParameters(
                1,
                mod_id,
                NSI_IP_ICMPSTATS_TABLE,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                dyn_buf,
                size_of::<nsi_ip_icmpstats_dynamic>() as u32,
                ptr::null_mut(),
                0,
            )
        };
        if err == ERROR_SUCCESS {
            unsafe {
                let d = &*(dyn_buf as *const nsi_ip_icmpstats_dynamic);
                (*stats).icmpInStats.dwMsgs = d.in_msgs;
                (*stats).icmpInStats.dwErrors = d.in_errors;
                (*stats).icmpInStats.rgdwTypeCount = d.in_type_counts;
                (*stats).icmpOutStats.dwMsgs = d.out_msgs;
                (*stats).icmpOutStats.dwErrors = d.out_errors;
                (*stats).icmpOutStats.rgdwTypeCount = d.out_type_counts;
            }
        }
        unsafe { heap_free(dyn_buf as *mut c_void) };
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIcmpStatistics(stats: *mut crate::MIB_ICMP) -> u32 {
    #[cfg(test)]
    {
        let _ = stats;
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if stats.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let ex_buf = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<MIB_ICMP_EX>()) } as *mut MIB_ICMP_EX;
        if ex_buf.is_null() {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        let err = unsafe { GetIcmpStatisticsEx(ex_buf, AF_INET as u32) };
        if err == ERROR_SUCCESS {
            unsafe {
                let copy_one = |src: &crate::MIBICMPSTATS_EX, dst: &mut crate::MIBICMPSTATS| {
                    dst.dwMsgs = src.dwMsgs;
                    dst.dwErrors = src.dwErrors;
                    dst.dwDestUnreachs = src.rgdwTypeCount[ICMP4_DST_UNREACH];
                    dst.dwTimeExcds = src.rgdwTypeCount[ICMP4_TIME_EXCEEDED];
                    dst.dwParmProbs = src.rgdwTypeCount[ICMP4_PARAM_PROB];
                    dst.dwSrcQuenchs = src.rgdwTypeCount[ICMP4_SOURCE_QUENCH];
                    dst.dwRedirects = src.rgdwTypeCount[ICMP4_REDIRECT];
                    dst.dwEchos = src.rgdwTypeCount[ICMP4_ECHO_REQUEST];
                    dst.dwEchoReps = src.rgdwTypeCount[ICMP4_ECHO_REPLY];
                    dst.dwTimestamps = src.rgdwTypeCount[ICMP4_TIMESTAMP_REQUEST];
                    dst.dwTimestampReps = src.rgdwTypeCount[ICMP4_TIMESTAMP_REPLY];
                    dst.dwAddrMasks = src.rgdwTypeCount[ICMP4_MASK_REQUEST];
                    dst.dwAddrMaskReps = src.rgdwTypeCount[ICMP4_MASK_REPLY];
                };
                copy_one(&(*ex_buf).icmpInStats, &mut (*stats).icmpInStats);
                copy_one(&(*ex_buf).icmpOutStats, &mut (*stats).icmpOutStats);
            }
        }
        unsafe { heap_free(ex_buf as *mut c_void) };
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIpStatisticsEx(
    stats: *mut crate::MIB_IPSTATS,
    family: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (stats, family);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        let mod_id = ip_module_id(family as u16);
        if stats.is_null() || mod_id.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        unsafe {
            ptr::write_bytes(stats as *mut u8, 0, size_of::<MIB_IPSTATS>());
        }
        let dyn_buf = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<nsi_ip_ipstats_dynamic>()) };
        if dyn_buf.is_null() {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        let mut stat = nsi_ip_ipstats_static { reasm_timeout: 0 };
        let err = unsafe {
            NsiGetAllParameters(
                1,
                mod_id,
                NSI_IP_IPSTATS_TABLE,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                dyn_buf,
                size_of::<nsi_ip_ipstats_dynamic>() as u32,
                &mut stat as *mut _ as *mut u8,
                size_of::<nsi_ip_ipstats_static>() as u32,
            )
        };
        if err != ERROR_SUCCESS {
            unsafe { heap_free(dyn_buf as *mut c_void) };
            return err;
        }
        let cmpt = 1u32;
        let mut cmpt_rw = nsi_ip_cmpt_rw {
            not_forwarding: 0,
            unk: 0,
            default_ttl: 0,
            unk2: 0,
        };
        let mut cmpt_dyn = nsi_ip_cmpt_dynamic {
            num_ifs: 0,
            num_routes: 0,
            unk: 0,
            num_addrs: 0,
        };
        let err = unsafe {
            NsiGetAllParameters(
                1,
                mod_id,
                NSI_IP_COMPARTMENT_TABLE,
                &cmpt as *const _ as *const u8,
                size_of::<u32>() as u32,
                &mut cmpt_rw as *mut _ as *mut u8,
                size_of::<nsi_ip_cmpt_rw>() as u32,
                &mut cmpt_dyn as *mut _ as *mut u8,
                size_of::<nsi_ip_cmpt_dynamic>() as u32,
                ptr::null_mut(),
                0,
            )
        };
        if err == ERROR_SUCCESS {
            unsafe {
                let d = &*(dyn_buf as *const nsi_ip_ipstats_dynamic);
                (*stats).Forwarding = cmpt_rw.not_forwarding.wrapping_add(1);
                (*stats).dwDefaultTTL = cmpt_rw.default_ttl;
                (*stats).dwInReceives = d.in_recv as u32;
                (*stats).dwInHdrErrors = d.in_hdr_errs as u32;
                (*stats).dwInAddrErrors = d.in_addr_errs;
                (*stats).dwForwDatagrams = d.fwd_dgrams as u32;
                (*stats).dwInUnknownProtos = d.in_unk_protos;
                (*stats).dwInDiscards = d.in_discards;
                (*stats).dwInDelivers = d.in_delivers as u32;
                (*stats).dwOutRequests = d.out_reqs as u32;
                (*stats).dwRoutingDiscards = d.routing_discards;
                (*stats).dwOutDiscards = d.out_discards;
                (*stats).dwOutNoRoutes = d.out_no_routes;
                (*stats).dwReasmTimeout = stat.reasm_timeout;
                (*stats).dwReasmReqds = d.reasm_reqds;
                (*stats).dwReasmOks = d.reasm_oks;
                (*stats).dwReasmFails = d.reasm_fails;
                (*stats).dwFragOks = d.frag_oks;
                (*stats).dwFragFails = d.frag_fails;
                (*stats).dwFragCreates = d.frag_creates;
                (*stats).dwNumIf = cmpt_dyn.num_ifs;
                (*stats).dwNumAddr = cmpt_dyn.num_addrs;
                (*stats).dwNumRoutes = cmpt_dyn.num_routes;
            }
        }
        unsafe { heap_free(dyn_buf as *mut c_void) };
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetIpStatistics(stats: *mut crate::MIB_IPSTATS) -> u32 {
    unsafe { GetIpStatisticsEx(stats, 2) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetTcpStatisticsEx(
    stats: *mut crate::MIB_TCPSTATS,
    family: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (stats, family);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if stats.is_null() || ip_module_id(family as u16).is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        unsafe { ptr::write_bytes(stats as *mut u8, 0, size_of::<MIB_TCPSTATS>()) };
        let key = family as u16;
        let dyn_buf = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<nsi_tcp_stats_dynamic>()) };
        if dyn_buf.is_null() {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        let mut stat = nsi_tcp_stats_static {
            rto_algo: 0,
            rto_min: 0,
            rto_max: 0,
            max_conns: 0,
            unk: 0,
        };
        let err = unsafe {
            NsiGetAllParameters(
                1,
                &NPI_MS_TCP_MODULEID,
                NSI_TCP_STATS_TABLE,
                &key as *const _ as *const u8,
                size_of::<u16>() as u32,
                ptr::null_mut(),
                0,
                dyn_buf,
                size_of::<nsi_tcp_stats_dynamic>() as u32,
                &mut stat as *mut _ as *mut u8,
                size_of::<nsi_tcp_stats_static>() as u32,
            )
        };
        if err == ERROR_SUCCESS {
            unsafe {
                let d = &*(dyn_buf as *const nsi_tcp_stats_dynamic);
                (*stats).RtoAlgorithm = stat.rto_algo;
                (*stats).dwRtoMin = stat.rto_min;
                (*stats).dwRtoMax = stat.rto_max;
                (*stats).dwMaxConn = stat.max_conns;
                (*stats).dwActiveOpens = d.active_opens;
                (*stats).dwPassiveOpens = d.passive_opens;
                (*stats).dwAttemptFails = d.attempt_fails;
                (*stats).dwEstabResets = d.est_rsts;
                (*stats).dwCurrEstab = d.cur_est;
                (*stats).dwInSegs = d.in_segs as u32;
                (*stats).dwOutSegs = d.out_segs as u32;
                (*stats).dwRetransSegs = d.retrans_segs;
                (*stats).dwInErrs = d.in_errs;
                (*stats).dwOutRsts = d.out_rsts;
                (*stats).dwNumConns = d.num_conns;
            }
        }
        unsafe { heap_free(dyn_buf as *mut c_void) };
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetTcpStatistics(stats: *mut crate::MIB_TCPSTATS) -> u32 {
    unsafe { GetTcpStatisticsEx(stats, 2) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetUdpStatisticsEx(
    stats: *mut crate::MIB_UDPSTATS,
    family: u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (stats, family);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if stats.is_null() || ip_module_id(family as u16).is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        unsafe { ptr::write_bytes(stats as *mut u8, 0, size_of::<MIB_UDPSTATS>()) };
        let key = family as u16;
        let mut dyn_p = nsi_udp_stats_dynamic {
            in_dgrams: 0,
            no_ports: 0,
            in_errs: 0,
            out_dgrams: 0,
            num_addrs: 0,
            unk: [0; 5],
        };
        let err = unsafe {
            NsiGetAllParameters(
                1,
                &NPI_MS_UDP_MODULEID,
                NSI_UDP_STATS_TABLE,
                &key as *const _ as *const u8,
                size_of::<u16>() as u32,
                ptr::null_mut(),
                0,
                &mut dyn_p as *mut _ as *mut u8,
                size_of::<nsi_udp_stats_dynamic>() as u32,
                ptr::null_mut(),
                0,
            )
        };
        if err == ERROR_SUCCESS {
            unsafe {
                (*stats).dwInDatagrams = dyn_p.in_dgrams as u32;
                (*stats).dwNoPorts = dyn_p.no_ports;
                (*stats).dwInErrors = dyn_p.in_errs;
                (*stats).dwOutDatagrams = dyn_p.out_dgrams as u32;
                (*stats).dwNumAddrs = dyn_p.num_addrs;
            }
        }
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetUdpStatistics(stats: *mut crate::MIB_UDPSTATS) -> u32 {
    unsafe { GetUdpStatisticsEx(stats, 2) }
}

// ---------------------------------------------------------------------------
// Change notifications
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CancelIPChangeNotify(overlapped: *mut c_void) -> i32 {
    #[cfg(test)]
    {
        let _ = overlapped;
        return 0;
    }
    #[cfg(not(test))]
    {
        let err = unsafe { NsiCancelChangeNotification(overlapped) };
        if err != ERROR_SUCCESS {
            unsafe { SetLastError(err) };
            0
        } else {
            1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn CancelMibChangeNotify2(_handle: *mut c_void) -> u32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn NotifyAddrChange(
    handle: *mut *mut c_void,
    overlapped: *mut c_void,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (handle, overlapped);
        return ERROR_NOT_SUPPORTED;
    }
    #[cfg(not(test))]
    unsafe {
        NsiRequestChangeNotification(
            0,
            &NPI_MS_IPV4_MODULEID,
            NSI_IP_UNICAST_TABLE,
            overlapped,
            handle,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn NotifyIpInterfaceChange(
    _family: u16,
    _callback: *mut c_void,
    _context: *mut c_void,
    _init_notify: u8,
    handle: *mut *mut c_void,
) -> u32 {
    if !handle.is_null() {
        unsafe { *handle = ptr::null_mut() };
    }
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn NotifyRouteChange2(
    _family: u16,
    _callback: *mut c_void,
    _context: *mut c_void,
    _init_notify: u8,
    handle: *mut *mut c_void,
) -> u32 {
    if !handle.is_null() {
        unsafe { *handle = ptr::null_mut() };
    }
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn NotifyRouteChange(_handle: *mut *mut c_void, _ovr: *mut c_void) -> u32 {
    ERROR_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn NotifyUnicastIpAddressChange(
    _family: u16,
    callback: Option<extern "system" fn(*mut c_void, *mut c_void, u32)>,
    context: *mut c_void,
    init_notify: u8,
    handle: *mut *mut c_void,
) -> u32 {
    if !handle.is_null() {
        unsafe { *handle = ptr::null_mut() };
    }
    if init_notify != 0 {
        if let Some(cb) = callback {
            cb(context, ptr::null_mut(), MibInitialNotification);
        }
    }
    ERROR_SUCCESS
}

// ---------------------------------------------------------------------------
// Explicit Wine stub functions (exact return codes matching iphlpapi_main.c)
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "system" fn AddIPAddress(_a: u32, _m: u32, _i: u32, _c: *mut u32, _n: *mut u32) -> u32 {
    ERROR_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub extern "system" fn CreateIpForwardEntry(_r: *mut c_void) -> u32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn CreateIpNetEntry(_e: *mut c_void) -> u32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn CreateProxyArpEntry(_a: u32, _m: u32, _i: u32) -> u32 {
    ERROR_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub extern "system" fn DeleteIPAddress(_c: u32) -> u32 {
    ERROR_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub extern "system" fn DeleteIpForwardEntry(_r: *mut c_void) -> u32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn DeleteIpNetEntry(_e: *mut c_void) -> u32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn DeleteProxyArpEntry(_a: u32, _m: u32, _i: u32) -> u32 {
    ERROR_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub extern "system" fn EnableRouter(_h: *mut *mut c_void, _o: *mut c_void) -> u32 {
    ERROR_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub extern "system" fn UnenableRouter(_o: *mut c_void, _c: *mut u32) -> u32 {
    ERROR_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub extern "system" fn FlushIpNetTable(_i: u32) -> u32 {
    ERROR_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub extern "system" fn IpReleaseAddress(_info: *mut c_void) -> u32 {
    ERROR_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub extern "system" fn IpRenewAddress(_info: *mut c_void) -> u32 {
    ERROR_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub extern "system" fn SendARP(_d: u32, _s: u32, _m: *mut u32, _l: *mut u32) -> u32 {
    ERROR_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub extern "system" fn SetIfEntry(_r: *mut c_void) -> u32 {
    ERROR_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub extern "system" fn SetIpForwardEntry(_r: *mut c_void) -> u32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn SetIpNetEntry(_e: *mut c_void) -> u32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn SetIpStatistics(_s: *mut c_void) -> u32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn SetIpTTL(_t: u32) -> u32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn SetTcpEntry(_r: *mut c_void) -> u32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn GetPerTcpConnectionEStats(
    _row: *mut c_void,
    _stats: u32,
    _rw: *mut u8,
    _rw_ver: u32,
    _rw_sz: u32,
    _ro_stat: *mut u8,
    _ro_stat_ver: u32,
    _ro_stat_sz: u32,
    _ro_dyn: *mut u8,
    _ro_dyn_ver: u32,
    _ro_dyn_sz: u32,
) -> u32 {
    ERROR_CALL_NOT_IMPLEMENTED
}

#[unsafe(no_mangle)]
pub extern "system" fn GetPerTcp6ConnectionEStats(
    _row: *mut c_void,
    _stats: u32,
    _rw: *mut u8,
    _rw_ver: u32,
    _rw_sz: u32,
    _ro_stat: *mut u8,
    _ro_stat_ver: u32,
    _ro_stat_sz: u32,
    _ro_dyn: *mut u8,
    _ro_dyn_ver: u32,
    _ro_dyn_sz: u32,
) -> u32 {
    ERROR_CALL_NOT_IMPLEMENTED
}

#[unsafe(no_mangle)]
pub extern "system" fn SetPerTcpConnectionEStats(
    _row: *mut c_void,
    _state: u32,
    _rw: *mut u8,
    _ver: u32,
    _sz: u32,
    _off: u32,
) -> u32 {
    ERROR_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub extern "system" fn SetPerTcp6ConnectionEStats(
    _row: *mut c_void,
    _state: u32,
    _rw: *mut u8,
    _ver: u32,
    _sz: u32,
    _off: u32,
) -> u32 {
    ERROR_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub extern "system" fn PfCreateInterface(
    _name: u32,
    _in_act: u32,
    _out_act: u32,
    _use_log: i32,
    _unique: i32,
    _pp_if: *mut *mut c_void,
) -> u32 {
    ERROR_CALL_NOT_IMPLEMENTED
}

#[unsafe(no_mangle)]
pub extern "system" fn PfUnBindInterface(_iface: *mut c_void) -> u32 {
    ERROR_CALL_NOT_IMPLEMENTED
}

#[unsafe(no_mangle)]
pub extern "system" fn PfDeleteInterface(_iface: *mut c_void) -> u32 {
    ERROR_CALL_NOT_IMPLEMENTED
}

#[unsafe(no_mangle)]
pub extern "system" fn PfBindInterfaceToIPAddress(
    _iface: *mut c_void,
    _ty: u32,
    _ip: *mut u8,
) -> u32 {
    ERROR_CALL_NOT_IMPLEMENTED
}
