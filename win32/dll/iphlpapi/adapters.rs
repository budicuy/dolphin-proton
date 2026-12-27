//! Adapter enumeration, interface name/LUID/GUID/mask conversions, and DNS/network params.

use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr;

#[cfg(not(test))]
use crate::{
    CP_ACP, ComputerNameDnsDomain, ComputerNameDnsHostname, DEVICE_TCPIP_W,
    DnsConfigDnsServerList, DnsConfigDnsServersIpv4, DnsConfigDnsServersIpv6,
    DnsConfigDnsServersUnspec, DnsConfigSearchList, DnsQueryConfig, ERROR_BUFFER_OVERFLOW,
    ERROR_MORE_DATA, ERROR_NO_DATA, ERROR_NOT_SUPPORTED, ERROR_OUTOFMEMORY,
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_DNS_SERVER,
    GAA_FLAG_SKIP_UNICAST, GetComputerNameExA, GetLastError, HEAP_ZERO_MEMORY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, HYBRID_NODETYPE, IF_COUNTED_STRING, IF_TYPE_SOFTWARE_LOOPBACK, IN6_ADDR, INADDR_ANY,
    IP_ADAPTER_ADDRESS_DNS_ELIGIBLE, IP_ADAPTER_DNS_SERVER_ADDRESS, IP_ADAPTER_GATEWAY_ADDRESS_LH,
    IP_ADAPTER_INDEX_MAP, IP_ADAPTER_PREFIX, IP_ADAPTER_UNICAST_ADDRESS_LH, IP_ADDR_STRING,
    IP_PER_ADAPTER_INFO, KEY_READ, MAX_ADAPTER_NAME_LENGTH, MAX_DNS_SUFFIX_STRING_LENGTH,
    MIB_IPFORWARDROW, MIB_IPSTATS, MultiByteToWideChar, NET_ADDRESS_FORMAT_UNSPECIFIED,
    NET_ADDRESS_IPV4, NET_ADDRESS_IPV6, NET_STRING_IPV4_ADDRESS, NET_STRING_IPV4_SERVICE,
    NET_STRING_IPV6_ADDRESS, NET_STRING_IPV6_SERVICE, NPI_MS_NDIS_MODULEID,
    NSI_NDIS_IFINFO_TABLE, NSI_NDIS_INDEX_LUID_TABLE, NSI_PARAM_TYPE_RW, NSI_PARAM_TYPE_STATIC,
    NsiAllocateAndGetTable, NsiEnumerateObjectsAllParameters, NsiFreeTable, NsiGetParameter,
    RegCloseKey, RegOpenKeyA, RegOpenKeyExA, RegQueryValueExA, RtlGUIDFromString,
    RtlInitUnicodeString, RtlIpv4AddressToStringA, RtlIpv4StringToAddressA,
    RtlIpv4StringToAddressExW, RtlIpv6StringToAddressExW, RtlNtStatusToDosError, SOCKADDR_INET,
    UNICODE_STRING, WideCharToMultiByte, cmp_u32, heap_alloc, if_counted_string_copy,
    ip_module_id, mem_cmp_bytes, nsi_ip_forward_rw, nsi_ip_unicast_dynamic, nsi_ip_unicast_rw,
    nsi_ip_unicast_static, nsi_ipv4_forward_key, nsi_ipv4_unicast_key, nsi_ipv6_forward_key,
    nsi_ipv6_unicast_key, nsi_ndis_ifinfo_dynamic, nsi_ndis_ifinfo_rw, nsi_ndis_ifinfo_static,
    sort_items, strlen_volatile, table_byte_size,
    tables::{AllocateAndGetIpAddrTableFromStack, GetBestRoute, GetIpStatistics},
    wcslen_volatile,
};
use crate::{
    AF_INET, AF_INET6, CHARS_IN_GUID, DNS_ADDR, DNS_ADDR_ARRAY, ERROR_INSUFFICIENT_BUFFER,
    ERROR_INVALID_NAME, ERROR_INVALID_PARAMETER, ERROR_NOT_ENOUGH_MEMORY, ERROR_SUCCESS,
    FIXED_INFO, GUID, IF_MAX_STRING_SIZE, IF_TYPE_ATM, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE1394,
    IF_TYPE_IEEE80211, IF_TYPE_ISO88025_TOKENRING, IF_TYPE_OTHER, IF_TYPE_PPP,
    IF_TYPE_SOFTWARE_LOOPBACK as IF_LOOPBACK_TYPE, IF_TYPE_TUNNEL, IN_ADDR, INADDR_NONE,
    IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_INFO, IP_INTERFACE_INFO, NET_IF_COMPARTMENT_ID_PRIMARY,
    NET_LUID, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_PAIR, format_guid_bytes, heap_free,
    parse_dec_u16, push_dec_u32,
};

struct NamePrefix {
    prefix: &'static [u8],
    if_type: u32,
}

const NAME_PREFIXES: &[NamePrefix] = &[
    NamePrefix {
        prefix: b"other",
        if_type: IF_TYPE_OTHER,
    },
    NamePrefix {
        prefix: b"ethernet",
        if_type: IF_TYPE_ETHERNET_CSMACD,
    },
    NamePrefix {
        prefix: b"tokenring",
        if_type: IF_TYPE_ISO88025_TOKENRING,
    },
    NamePrefix {
        prefix: b"ppp",
        if_type: IF_TYPE_PPP,
    },
    NamePrefix {
        prefix: b"loopback",
        if_type: IF_LOOPBACK_TYPE,
    },
    NamePrefix {
        prefix: b"atm",
        if_type: IF_TYPE_ATM,
    },
    NamePrefix {
        prefix: b"wireless",
        if_type: IF_TYPE_IEEE80211,
    },
    NamePrefix {
        prefix: b"tunnel",
        if_type: IF_TYPE_TUNNEL,
    },
    NamePrefix {
        prefix: b"ieee1394",
        if_type: IF_TYPE_IEEE1394,
    },
];

// ---------------------------------------------------------------------------
// Pure / shared conversion helpers (host-testable)
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertGuidToStringA(
    guid: *const GUID,
    s: *mut u8,
    len: u32,
) -> u32 {
    if (len as usize) < CHARS_IN_GUID {
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if guid.is_null() || s.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let formatted = format_guid_bytes(unsafe { &*guid });
    unsafe {
        ptr::copy_nonoverlapping(formatted.as_ptr(), s, CHARS_IN_GUID);
    }
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertGuidToStringW(
    guid: *const GUID,
    s: *mut u16,
    len: u32,
) -> u32 {
    if (len as usize) < CHARS_IN_GUID {
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if guid.is_null() || s.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let formatted = format_guid_bytes(unsafe { &*guid });
    let mut i = 0usize;
    while i < CHARS_IN_GUID {
        unsafe {
            *s.add(i) = formatted[i] as u16;
        }
        i += 1;
    }
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertLengthToIpv4Mask(mask_len: u32, mask: *mut u32) -> u32 {
    if mask.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    if mask_len > 32 {
        unsafe {
            *mask = INADDR_NONE;
        }
        return ERROR_INVALID_PARAMETER;
    }
    unsafe {
        *mask = if mask_len == 0 {
            0
        } else {
            ((!0u32) << (32 - mask_len)).to_be()
        };
    }
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertInterfaceLuidToNameW(
    luid: *const NET_LUID,
    name: *mut u16,
    len: usize,
) -> u32 {
    if luid.is_null() || name.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let val = unsafe { *luid };
    let if_type = val.if_type() as u32;
    let net_idx = val.net_luid_index();

    let mut matched_prefix: Option<&[u8]> = None;
    for entry in NAME_PREFIXES {
        if entry.if_type == if_type {
            matched_prefix = Some(entry.prefix);
            break;
        }
    }

    // Format into a small stack buffer (< 128 B; max name is ~24 UTF-16 chars).
    let mut buf = [0u16; 64];
    let mut pos = 0usize;
    match matched_prefix {
        Some(prefix) => {
            for &b in prefix {
                if let Some(dst) = buf.get_mut(pos) {
                    *dst = b as u16;
                    pos += 1;
                }
            }
        }
        None => {
            for &b in b"iftype" {
                if let Some(dst) = buf.get_mut(pos) {
                    *dst = b as u16;
                    pos += 1;
                }
            }
            push_dec_u32(if_type, &mut buf, &mut pos);
        }
    }
    if let Some(dst) = buf.get_mut(pos) {
        *dst = b'_' as u16;
        pos += 1;
    }
    push_dec_u32(net_idx, &mut buf, &mut pos);
    if pos >= len {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    if let Some(dst) = buf.get_mut(pos) {
        *dst = 0;
    }
    unsafe {
        ptr::copy_nonoverlapping(buf.as_ptr(), name, pos + 1);
    }
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertInterfaceNameToLuidW(
    name: *const u16,
    luid: *mut NET_LUID,
) -> u32 {
    if luid.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    unsafe {
        (*luid).Value = 0;
    }
    if name.is_null() {
        return ERROR_INVALID_NAME;
    }
    // Scan for '_' within 257 chars (stack buffer 128 u16s covers every valid prefix).
    let max_scan = 257usize;
    let mut sep_pos: Option<usize> = None;
    let mut i = 0usize;
    while i < max_scan {
        let ch = unsafe { ptr::read_volatile(name.add(i)) };
        if ch == 0 {
            break;
        }
        if ch == b'_' as u16 {
            sep_pos = Some(i);
            break;
        }
        i += 1;
    }
    let Some(sep) = sep_pos else {
        return ERROR_INVALID_NAME;
    };
    if sep == 0 || sep > 32 {
        return ERROR_INVALID_NAME;
    }

    let mut prefix_buf = [0u16; 32];
    let mut k = 0usize;
    while k < sep {
        prefix_buf[k] = unsafe { ptr::read_volatile(name.add(k)) };
        k += 1;
    }

    let mut found_type: Option<u32> = None;
    let iftype_tag = b"iftype";
    if sep > iftype_tag.len() {
        let mut is_iftype = true;
        let mut j = 0usize;
        while j < iftype_tag.len() {
            if prefix_buf[j] != iftype_tag[j] as u16 {
                is_iftype = false;
                break;
            }
            j += 1;
        }
        if is_iftype {
            found_type = Some(parse_dec_u16(&prefix_buf[iftype_tag.len()..sep]));
        }
    }
    if found_type.is_none() {
        for entry in NAME_PREFIXES {
            if entry.prefix.len() == sep {
                let mut eq = true;
                let mut j = 0usize;
                while j < sep {
                    if prefix_buf[j] != entry.prefix[j] as u16 {
                        eq = false;
                        break;
                    }
                    j += 1;
                }
                if eq {
                    found_type = Some(entry.if_type);
                    break;
                }
            }
        }
    }
    let Some(if_type) = found_type else {
        return ERROR_INVALID_NAME;
    };

    let mut idx_buf = [0u16; 32];
    let mut idx_len = 0usize;
    while idx_len < idx_buf.len() {
        let ch = unsafe { ptr::read_volatile(name.add(sep + 1 + idx_len)) };
        if ch == 0 {
            break;
        }
        idx_buf[idx_len] = ch;
        idx_len += 1;
    }
    let net_idx = parse_dec_u16(&idx_buf[..idx_len]);
    unsafe {
        (*luid).set_net_luid_index(net_idx);
        (*luid).set_if_type(if_type as u16);
    }
    ERROR_SUCCESS
}

// ---------------------------------------------------------------------------
// Windows-only exports depending on kernel32 / advapi32 / dnsapi / nsi / ntdll
// ---------------------------------------------------------------------------

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertStringToGuidW(s: *const u16, guid: *mut GUID) -> u32 {
    if s.is_null() || guid.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let mut ustr = UNICODE_STRING {
        Length: 0,
        MaximumLength: 0,
        Buffer: ptr::null_mut(),
    };
    unsafe {
        RtlInitUnicodeString(&mut ustr, s);
        RtlNtStatusToDosError(RtlGUIDFromString(&ustr, guid))
    }
}

#[cfg(test)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertStringToGuidW(_s: *const u16, _guid: *mut GUID) -> u32 {
    ERROR_INVALID_PARAMETER
}

#[unsafe(no_mangle)]
pub extern "system" fn FreeMibTable(ptr_val: *mut c_void) {
    unsafe { heap_free(ptr_val) };
}

#[unsafe(no_mangle)]
pub extern "system" fn GetCurrentThreadCompartmentId() -> u32 {
    NET_IF_COMPARTMENT_ID_PRIMARY
}

#[unsafe(no_mangle)]
pub extern "system" fn SetCurrentThreadCompartmentId(_id: u32) -> u32 {
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn GetFriendlyIfIndex(if_index: u32) -> u32 {
    if_index
}

#[unsafe(no_mangle)]
pub extern "system" fn GetUniDirectionalAdapterInfo(
    _info: *mut c_void,
    _out_len: *mut u32,
) -> u32 {
    #[cfg(not(test))]
    {
        ERROR_NOT_SUPPORTED
    }
    #[cfg(test)]
    {
        50
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertInterfaceAliasToLuid(
    alias: *const u16,
    luid: *mut NET_LUID,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (alias, luid);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if alias.is_null() || luid.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        unsafe {
            if ptr::read_volatile(alias) == 0 {
                return ERROR_INVALID_PARAMETER;
            }
            (*luid).Value = 0;
        }
        let len = unsafe { wcslen_volatile(alias) };
        let mut keys: *mut u8 = ptr::null_mut();
        let mut data: *mut u8 = ptr::null_mut();
        let mut count = 0u32;
        let err = unsafe {
            NsiAllocateAndGetTable(
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_IFINFO_TABLE,
                &mut keys,
                size_of::<NET_LUID>() as u32,
                &mut data,
                size_of::<nsi_ndis_ifinfo_rw>() as u32,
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
        let mut res = ERROR_INVALID_PARAMETER;
        let byte_len = len.saturating_mul(2);
        let max_alias_bytes = IF_MAX_STRING_SIZE * 2;
        if byte_len <= max_alias_bytes {
            let mut i = 0usize;
            while i < count as usize {
                let row = unsafe { &*(data as *const nsi_ndis_ifinfo_rw).add(i) };
                if (row.alias.Length as usize) == byte_len
                    && mem_cmp_bytes(
                        row.alias.String.as_ptr() as *const u8,
                        alias as *const u8,
                        byte_len,
                    ) == 0
                {
                    unsafe {
                        (*luid).Value = (*(keys as *const NET_LUID).add(i)).Value;
                    }
                    res = ERROR_SUCCESS;
                    break;
                }
                i += 1;
            }
        }
        unsafe {
            NsiFreeTable(
                keys as *mut c_void,
                data as *mut c_void,
                ptr::null_mut(),
                ptr::null_mut(),
            );
        }
        res
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertInterfaceGuidToLuid(
    guid: *const GUID,
    luid: *mut NET_LUID,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (guid, luid);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if guid.is_null() || luid.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        unsafe {
            (*luid).Value = 0;
        }
        let mut keys: *mut u8 = ptr::null_mut();
        let mut data: *mut u8 = ptr::null_mut();
        let mut count = 0u32;
        let err = unsafe {
            NsiAllocateAndGetTable(
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_IFINFO_TABLE,
                &mut keys,
                size_of::<NET_LUID>() as u32,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
                &mut data,
                size_of::<nsi_ndis_ifinfo_static>() as u32,
                &mut count,
                0,
            )
        };
        if err != ERROR_SUCCESS {
            return err;
        }
        let target = unsafe { *guid };
        let mut res = ERROR_INVALID_PARAMETER;
        let mut i = 0usize;
        while i < count as usize {
            let row = unsafe { &*(data as *const nsi_ndis_ifinfo_static).add(i) };
            if row.if_guid == target {
                unsafe {
                    (*luid).Value = (*(keys as *const NET_LUID).add(i)).Value;
                }
                res = ERROR_SUCCESS;
                break;
            }
            i += 1;
        }
        unsafe {
            NsiFreeTable(
                keys as *mut c_void,
                ptr::null_mut(),
                ptr::null_mut(),
                data as *mut c_void,
            );
        }
        res
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertInterfaceIndexToLuid(
    index: u32,
    luid: *mut NET_LUID,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (index, luid);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if luid.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let err = unsafe {
            NsiGetParameter(
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_INDEX_LUID_TABLE,
                &index as *const u32 as *const u8,
                size_of::<u32>() as u32,
                NSI_PARAM_TYPE_STATIC,
                luid as *mut u8,
                size_of::<NET_LUID>() as u32,
                0,
            )
        };
        if err != ERROR_SUCCESS {
            unsafe {
                (*luid).Value = 0;
            }
        }
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertInterfaceLuidToAlias(
    luid: *const NET_LUID,
    alias: *mut u16,
    len: usize,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (luid, alias, len);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if luid.is_null() || alias.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let buf = unsafe { heap_alloc(HEAP_ZERO_MEMORY, size_of::<IF_COUNTED_STRING>()) };
        if buf.is_null() {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        let err = unsafe {
            NsiGetParameter(
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_IFINFO_TABLE,
                luid as *const u8,
                size_of::<NET_LUID>() as u32,
                NSI_PARAM_TYPE_RW,
                buf,
                size_of::<IF_COUNTED_STRING>() as u32,
                offset_of!(nsi_ndis_ifinfo_rw, alias) as u32,
            )
        };
        if err == ERROR_SUCCESS {
            let cs = unsafe { &*(buf as *const IF_COUNTED_STRING) };
            let chars = (cs.Length as usize) / 2;
            if len <= chars || chars > IF_MAX_STRING_SIZE {
                unsafe { heap_free(buf as *mut c_void) };
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            unsafe {
                ptr::copy_nonoverlapping(cs.String.as_ptr(), alias, chars);
                *alias.add(chars) = 0;
            }
        }
        unsafe { heap_free(buf as *mut c_void) };
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertInterfaceLuidToGuid(
    luid: *const NET_LUID,
    guid: *mut GUID,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (luid, guid);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if luid.is_null() || guid.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let err = unsafe {
            NsiGetParameter(
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_IFINFO_TABLE,
                luid as *const u8,
                size_of::<NET_LUID>() as u32,
                NSI_PARAM_TYPE_STATIC,
                guid as *mut u8,
                size_of::<GUID>() as u32,
                offset_of!(nsi_ndis_ifinfo_static, if_guid) as u32,
            )
        };
        if err != ERROR_SUCCESS {
            unsafe {
                ptr::write_bytes(guid as *mut u8, 0, size_of::<GUID>());
            }
        }
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertInterfaceLuidToIndex(
    luid: *const NET_LUID,
    index: *mut u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (luid, index);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if luid.is_null() || index.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let err = unsafe {
            NsiGetParameter(
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_IFINFO_TABLE,
                luid as *const u8,
                size_of::<NET_LUID>() as u32,
                NSI_PARAM_TYPE_STATIC,
                index as *mut u8,
                size_of::<u32>() as u32,
                offset_of!(nsi_ndis_ifinfo_static, if_index) as u32,
            )
        };
        if err != ERROR_SUCCESS {
            unsafe {
                *index = 0;
            }
        }
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertInterfaceLuidToNameA(
    luid: *const NET_LUID,
    name: *mut u8,
    len: usize,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (luid, name, len);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if luid.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        if name.is_null() || len == 0 {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        let name_w = unsafe { heap_alloc(HEAP_ZERO_MEMORY, (IF_MAX_STRING_SIZE + 1) * 2) } as *mut u16;
        if name_w.is_null() {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        let mut err = unsafe { ConvertInterfaceLuidToNameW(luid, name_w, IF_MAX_STRING_SIZE + 1) };
        if err == ERROR_SUCCESS {
            let n = unsafe {
                WideCharToMultiByte(CP_ACP, 0, name_w, -1, name, len as i32, ptr::null(), ptr::null_mut())
            };
            if n == 0 {
                err = unsafe { GetLastError() };
            }
        }
        unsafe { heap_free(name_w as *mut c_void) };
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ConvertInterfaceNameToLuidA(
    name: *const u8,
    luid: *mut NET_LUID,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (name, luid);
        return ERROR_INVALID_NAME;
    }
    #[cfg(not(test))]
    {
        if name.is_null() {
            return ERROR_INVALID_NAME;
        }
        let name_w = unsafe { heap_alloc(HEAP_ZERO_MEMORY, IF_MAX_STRING_SIZE * 2) } as *mut u16;
        if name_w.is_null() {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        let n = unsafe {
            MultiByteToWideChar(CP_ACP, 0, name, -1, name_w, IF_MAX_STRING_SIZE as i32)
        };
        let err = if n == 0 {
            unsafe { GetLastError() }
        } else {
            unsafe { ConvertInterfaceNameToLuidW(name_w, luid) }
        };
        unsafe { heap_free(name_w as *mut c_void) };
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn IPHLP_if_nametoindex(name: *const u8) -> u32 {
    let mut luid = NET_LUID::default();
    if unsafe { ConvertInterfaceNameToLuidA(name, &mut luid) } != ERROR_SUCCESS {
        return 0;
    }
    let mut index = 0u32;
    if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) } != ERROR_SUCCESS {
        return 0;
    }
    index
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn IPHLP_if_indextoname(index: u32, name: *mut u8) -> *mut u8 {
    let mut luid = NET_LUID::default();
    if unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) } != ERROR_SUCCESS {
        return ptr::null_mut();
    }
    if unsafe { ConvertInterfaceLuidToNameA(&luid, name, IF_MAX_STRING_SIZE) } != ERROR_SUCCESS {
        return ptr::null_mut();
    }
    name
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetAdapterIndex(adapter_name: *mut u16, index: *mut u32) -> u32 {
    #[cfg(test)]
    {
        let _ = (adapter_name, index);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        let prefix_len = DEVICE_TCPIP_W.len() - 1;
        if adapter_name.is_null() || index.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        if unsafe { wcslen_volatile(adapter_name) } < prefix_len {
            return ERROR_INVALID_PARAMETER;
        }
        let mut guid = GUID::default();
        let err = unsafe { ConvertStringToGuidW(adapter_name.add(prefix_len), &mut guid) };
        if err != ERROR_SUCCESS {
            return err;
        }
        let mut luid = NET_LUID::default();
        let err = unsafe { ConvertInterfaceGuidToLuid(&guid, &mut luid) };
        if err != ERROR_SUCCESS {
            return err;
        }
        unsafe { ConvertInterfaceLuidToIndex(&luid, index) }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetNumberOfInterfaces(count: *mut u32) -> u32 {
    #[cfg(test)]
    {
        let _ = count;
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if count.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut num = 0u32;
        let err = unsafe {
            NsiEnumerateObjectsAllParameters(
                1,
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_IFINFO_TABLE,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
                &mut num,
            )
        };
        unsafe {
            *count = if err == ERROR_SUCCESS { num } else { 0 };
        }
        err
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetInterfaceInfo(table: *mut IP_INTERFACE_INFO, size: *mut u32) -> u32 {
    #[cfg(test)]
    {
        let _ = (table, size);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if size.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut keys: *mut u8 = ptr::null_mut();
        let mut stat: *mut u8 = ptr::null_mut();
        let mut count = 0u32;
        let err = unsafe {
            NsiAllocateAndGetTable(
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_IFINFO_TABLE,
                &mut keys,
                size_of::<NET_LUID>() as u32,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
                &mut stat,
                size_of::<nsi_ndis_ifinfo_static>() as u32,
                &mut count,
                0,
            )
        };
        if err != ERROR_SUCCESS {
            return err;
        }
        let stat_ptr = stat as *const nsi_ndis_ifinfo_static;
        let mut num = 0usize;
        let mut i = 0usize;
        while i < count as usize {
            if unsafe { (*stat_ptr.add(i)).if_type } != IF_TYPE_SOFTWARE_LOOPBACK {
                num += 1;
            }
            i += 1;
        }
        let Some(needed) = table_byte_size(
            offset_of!(IP_INTERFACE_INFO, Adapter),
            size_of::<IP_ADAPTER_INDEX_MAP>(),
            num,
        ) else {
            unsafe {
                NsiFreeTable(keys as *mut c_void, ptr::null_mut(), ptr::null_mut(), stat as *mut c_void);
            }
            return ERROR_NOT_ENOUGH_MEMORY;
        };
        let mut res = ERROR_SUCCESS;
        if table.is_null() || (unsafe { *size } as usize) < needed {
            unsafe {
                *size = needed as u32;
            }
            res = ERROR_INSUFFICIENT_BUFFER;
        } else {
            unsafe {
                (*table).NumAdapters = num as i32;
            }
            let prefix_len = DEVICE_TCPIP_W.len() - 1;
            let mut out_idx = 0usize;
            let mut i = 0usize;
            while i < count as usize {
                let srow = unsafe { &*stat_ptr.add(i) };
                if srow.if_type != IF_TYPE_SOFTWARE_LOOPBACK {
                    let row = unsafe { &mut *(*table).Adapter.as_mut_ptr().add(out_idx) };
                    row.Index = srow.if_index;
                    unsafe {
                        ptr::copy_nonoverlapping(DEVICE_TCPIP_W.as_ptr(), row.Name.as_mut_ptr(), prefix_len);
                        ConvertGuidToStringW(
                            &srow.if_guid,
                            row.Name.as_mut_ptr().add(prefix_len),
                            CHARS_IN_GUID as u32,
                        );
                    }
                    out_idx += 1;
                }
                i += 1;
            }
        }
        unsafe {
            NsiFreeTable(keys as *mut c_void, ptr::null_mut(), ptr::null_mut(), stat as *mut c_void);
        }
        res
    }
}

#[cfg(not(test))]
unsafe fn ip_addr_string_init(
    s: *mut IP_ADDR_STRING,
    addr: *const IN_ADDR,
    mask: *const IN_ADDR,
    ctxt: u32,
) {
    unsafe {
        (*s).Next = ptr::null_mut();
        if !addr.is_null() {
            let _ = RtlIpv4AddressToStringA(addr, (*s).IpAddress.as_mut_ptr());
        } else {
            (*s).IpAddress[0] = 0;
        }
        if !mask.is_null() {
            let _ = RtlIpv4AddressToStringA(mask, (*s).IpMask.as_mut_ptr());
        } else {
            (*s).IpMask[0] = 0;
        }
        (*s).Context = ctxt;
    }
}

#[cfg(not(test))]
unsafe fn get_wins_servers(servers: *mut *mut SOCKADDR_INET) -> usize {
    unsafe {
        *servers = ptr::null_mut();
    }
    let mut key: *mut c_void = ptr::null_mut();
    if unsafe { RegOpenKeyA(HKEY_CURRENT_USER, b"Software\\Wine\\Network\0".as_ptr(), &mut key) }
        != 0
    {
        return 0;
    }
    let values: [*const u8; 2] = [b"WinsServer\0".as_ptr(), b"BackupWinsServer\0".as_ptr()];
    let mut addrs = [IN_ADDR::default(); 2];
    let mut count = 0usize;
    let mut buf = [0u8; 17];
    for &val_name in &values {
        unsafe {
            ptr::write_bytes(buf.as_mut_ptr(), 0, buf.len());
        }
        let mut sz = 16u32;
        if unsafe {
            RegQueryValueExA(
                key,
                val_name,
                ptr::null_mut(),
                ptr::null_mut(),
                buf.as_mut_ptr(),
                &mut sz,
            )
        } == 0
        {
            let nul_idx = (sz as usize).min(16);
            if let Some(slot) = buf.get_mut(nul_idx) {
                *slot = 0;
            }
            let mut tmp = IN_ADDR::default();
            if unsafe { RtlIpv4StringToAddressA(buf.as_ptr(), 1, ptr::null_mut(), &mut tmp) } == 0
                && tmp.s_addr != INADDR_NONE
                && tmp.s_addr != INADDR_ANY
            {
                if let Some(slot) = addrs.get_mut(count) {
                    *slot = tmp;
                    count += 1;
                }
            }
        }
    }
    unsafe {
        let _ = RegCloseKey(key);
    }
    if count > 0 {
        let mem = unsafe { heap_alloc(HEAP_ZERO_MEMORY, count * size_of::<SOCKADDR_INET>()) }
            as *mut SOCKADDR_INET;
        if mem.is_null() {
            return 0;
        }
        let mut j = 0usize;
        while j < count {
            if let Some(&addr) = addrs.get(j) {
                unsafe {
                    (*mem.add(j)).Ipv4.sin_family = AF_INET;
                    (*mem.add(j)).Ipv4.sin_addr = addr;
                }
            }
            j += 1;
        }
        unsafe {
            *servers = mem;
        }
    }
    count
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetAdaptersInfo(info: *mut IP_ADAPTER_INFO, size: *mut u32) -> u32 {
    #[cfg(test)]
    {
        let _ = (info, size);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if size.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut if_keys: *mut u8 = ptr::null_mut();
        let mut if_rw: *mut u8 = ptr::null_mut();
        let mut if_stat: *mut u8 = ptr::null_mut();
        let mut if_count = 0u32;
        let err = unsafe {
            NsiAllocateAndGetTable(
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_IFINFO_TABLE,
                &mut if_keys,
                size_of::<NET_LUID>() as u32,
                &mut if_rw,
                size_of::<nsi_ndis_ifinfo_rw>() as u32,
                ptr::null_mut(),
                0,
                &mut if_stat,
                size_of::<nsi_ndis_ifinfo_static>() as u32,
                &mut if_count,
                0,
            )
        };
        if err != ERROR_SUCCESS {
            return err;
        }

        let mut uni_keys: *mut u8 = ptr::null_mut();
        let mut uni_rw: *mut u8 = ptr::null_mut();
        let mut fwd_keys: *mut u8 = ptr::null_mut();
        let mut wins_servers: *mut SOCKADDR_INET = ptr::null_mut();
        let mut res;

        let if_stat_p = if_stat as *const nsi_ndis_ifinfo_static;
        let if_rw_p = if_rw as *const nsi_ndis_ifinfo_rw;
        let if_keys_p = if_keys as *const NET_LUID;

        let mut if_num = 0usize;
        let mut i = 0usize;
        while i < if_count as usize {
            if unsafe { (*if_stat_p.add(i)).if_type } != IF_TYPE_SOFTWARE_LOOPBACK {
                if_num += 1;
            }
            i += 1;
        }
        if if_num == 0 {
            res = ERROR_NO_DATA;
        } else {
            let mut uni_count = 0u32;
            res = unsafe {
                NsiAllocateAndGetTable(
                    1,
                    ip_module_id(AF_INET),
                    crate::NSI_IP_UNICAST_TABLE,
                    &mut uni_keys,
                    size_of::<nsi_ipv4_unicast_key>() as u32,
                    &mut uni_rw,
                    size_of::<nsi_ip_unicast_rw>() as u32,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    0,
                    &mut uni_count,
                    0,
                )
            };
            if res == ERROR_SUCCESS {
                let needed_opt = if_num
                    .checked_mul(size_of::<IP_ADAPTER_INFO>())
                    .and_then(|a| (uni_count as usize).checked_mul(size_of::<IP_ADDR_STRING>()).and_then(|b| a.checked_add(b)));
                let Some(needed) = needed_opt else {
                    res = ERROR_NOT_ENOUGH_MEMORY;
                    unsafe {
                        NsiFreeTable(uni_keys as *mut c_void, uni_rw as *mut c_void, ptr::null_mut(), ptr::null_mut());
                        NsiFreeTable(if_keys as *mut c_void, if_rw as *mut c_void, ptr::null_mut(), if_stat as *mut c_void);
                    }
                    return res;
                };
                if info.is_null() || (unsafe { *size } as usize) < needed {
                    unsafe {
                        *size = needed as u32;
                    }
                    res = ERROR_BUFFER_OVERFLOW;
                } else {
                    let mut fwd_count = 0u32;
                    res = unsafe {
                        NsiAllocateAndGetTable(
                            1,
                            ip_module_id(AF_INET),
                            crate::NSI_IP_FORWARD_TABLE,
                            &mut fwd_keys,
                            size_of::<nsi_ipv4_forward_key>() as u32,
                            ptr::null_mut(),
                            0,
                            ptr::null_mut(),
                            0,
                            ptr::null_mut(),
                            0,
                            &mut fwd_count,
                            0,
                        )
                    };
                    if res == ERROR_SUCCESS {
                        let wins_count = unsafe { get_wins_servers(&mut wins_servers) };
                        let uni_keys_p = uni_keys as *const nsi_ipv4_unicast_key;
                        let uni_rw_p = uni_rw as *const nsi_ip_unicast_rw;
                        let fwd_keys_p = fwd_keys as *const nsi_ipv4_forward_key;
                        let mut extra_ips = unsafe { info.add(if_num) as *mut IP_ADDR_STRING };
                        let mut cur_info = info;
                        let mut i = 0usize;
                        while i < if_count as usize {
                            let st = unsafe { &*if_stat_p.add(i) };
                            if st.if_type == IF_TYPE_SOFTWARE_LOOPBACK {
                                i += 1;
                                continue;
                            }
                            let rw = unsafe { &*if_rw_p.add(i) };
                            let luid_val = unsafe { (*if_keys_p.add(i)).Value };
                            unsafe {
                                (*cur_info).Next = cur_info.add(1);
                                (*cur_info).ComboIndex = 0;
                                ConvertGuidToStringA(
                                    &st.if_guid,
                                    (*cur_info).AdapterName.as_mut_ptr(),
                                    (*cur_info).AdapterName.len() as u32,
                                );
                                let descr_bytes =
                                    (st.descr.Length as usize).min(IF_MAX_STRING_SIZE * 2 + 2);
                                let len = WideCharToMultiByte(
                                    CP_ACP,
                                    0,
                                    st.descr.String.as_ptr(),
                                    (descr_bytes / 2) as i32,
                                    (*cur_info).Description.as_mut_ptr(),
                                    ((*cur_info).Description.len() - 1) as i32,
                                    ptr::null(),
                                    ptr::null_mut(),
                                ) as usize;
                                if len < (*cur_info).Description.len() {
                                    ptr::write((*cur_info).Description.as_mut_ptr().add(len), 0);
                                }
                                let mut addr_len = rw.phys_addr.Length as usize;
                                if addr_len > (*cur_info).Address.len() {
                                    addr_len = 0;
                                }
                                (*cur_info).AddressLength = addr_len as u32;
                                ptr::copy_nonoverlapping(
                                    rw.phys_addr.Address.as_ptr(),
                                    (*cur_info).Address.as_mut_ptr(),
                                    addr_len,
                                );
                                ptr::write_bytes(
                                    (*cur_info).Address.as_mut_ptr().add(addr_len),
                                    0,
                                    (*cur_info).Address.len() - addr_len,
                                );
                                (*cur_info).Index = st.if_index;
                                (*cur_info).Type = st.if_type;
                                (*cur_info).DhcpEnabled = 1;
                                (*cur_info).CurrentIpAddress = ptr::null_mut();

                                let mut cursor: *mut IP_ADDR_STRING = ptr::null_mut();
                                let mut uni = 0usize;
                                while uni < uni_count as usize {
                                    let uk = &*uni_keys_p.add(uni);
                                    if uk.luid.Value == luid_val {
                                        if cursor.is_null() {
                                            cursor = &mut (*cur_info).IpAddressList;
                                        } else {
                                            (*cursor).Next = extra_ips;
                                            cursor = extra_ips;
                                            extra_ips = extra_ips.add(1);
                                        }
                                        let mut mask = IN_ADDR::default();
                                        let _ = ConvertLengthToIpv4Mask(
                                            (*uni_rw_p.add(uni)).on_link_prefix,
                                            &mut mask.s_addr,
                                        );
                                        ip_addr_string_init(cursor, &uk.addr, &mask, 0);
                                    }
                                    uni += 1;
                                }
                                if cursor.is_null() {
                                    let zero = IN_ADDR { s_addr: INADDR_ANY };
                                    ip_addr_string_init(&mut (*cur_info).IpAddressList, &zero, &zero, 0);
                                }

                                let mut gw = IN_ADDR { s_addr: INADDR_ANY };
                                let mask_all = IN_ADDR { s_addr: INADDR_NONE };
                                let mut fwd = 0usize;
                                while fwd < fwd_count as usize {
                                    let fk = &*fwd_keys_p.add(fwd);
                                    if fk.luid.Value == luid_val
                                        && fk.next_hop.s_addr != INADDR_ANY
                                        && fk.prefix_len == 0
                                    {
                                        gw = fk.next_hop;
                                        break;
                                    }
                                    fwd += 1;
                                }
                                ip_addr_string_init(&mut (*cur_info).GatewayList, &gw, &mask_all, 0);
                                ip_addr_string_init(
                                    &mut (*cur_info).DhcpServer,
                                    ptr::null(),
                                    ptr::null(),
                                    0,
                                );
                                (*cur_info).HaveWins = if wins_count > 0 { 1 } else { 0 };
                                ip_addr_string_init(
                                    &mut (*cur_info).PrimaryWinsServer,
                                    ptr::null(),
                                    ptr::null(),
                                    0,
                                );
                                ip_addr_string_init(
                                    &mut (*cur_info).SecondaryWinsServer,
                                    ptr::null(),
                                    ptr::null(),
                                    0,
                                );
                                if wins_count > 0 {
                                    ip_addr_string_init(
                                        &mut (*cur_info).PrimaryWinsServer,
                                        &(*wins_servers).Ipv4.sin_addr,
                                        &mask_all,
                                        0,
                                    );
                                    if wins_count > 1 {
                                        ip_addr_string_init(
                                            &mut (*cur_info).SecondaryWinsServer,
                                            &(*wins_servers.add(1)).Ipv4.sin_addr,
                                            &mask_all,
                                            0,
                                        );
                                    }
                                }
                                (*cur_info).LeaseObtained = 0;
                                (*cur_info).LeaseExpires = 0;
                                cur_info = cur_info.add(1);
                            }
                            i += 1;
                        }
                        unsafe {
                            (*cur_info.sub(1)).Next = ptr::null_mut();
                        }
                    }
                }
            }
        }
        unsafe {
            heap_free(wins_servers as *mut c_void);
            NsiFreeTable(fwd_keys as *mut c_void, ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
            NsiFreeTable(uni_keys as *mut c_void, uni_rw as *mut c_void, ptr::null_mut(), ptr::null_mut());
            NsiFreeTable(if_keys as *mut c_void, if_rw as *mut c_void, ptr::null_mut(), if_stat as *mut c_void);
        }
        res
    }
}

#[cfg(not(test))]
unsafe fn get_dns_server_list(
    luid: *const NET_LUID,
    list: *mut IP_ADDR_STRING,
    second: *mut IP_ADDR_STRING,
    len: *mut u32,
) -> u32 {
    if !luid.is_null() && unsafe { (*luid).if_type() } == crate::MIB_IF_TYPE_LOOPBACK {
        return ERROR_NO_DATA;
    }
    let mut stack_buf = [0u32; 4]; // 16 B, 4-byte aligned for IP4_ARRAY (AddrArray[3])
    let mut servers = stack_buf.as_mut_ptr() as *mut crate::IP4_ARRAY;
    let mut array_len = (stack_buf.len() * size_of::<u32>()) as u32;
    let mut on_heap = false;
    let mut num = 0usize;
    let mut needed = 0usize;
    let mut err = ERROR_MORE_DATA;

    let mut attempt = 0u32;
    while attempt < 5 {
        err = unsafe {
            DnsQueryConfig(
                DnsConfigDnsServerList,
                0,
                ptr::null(),
                ptr::null_mut(),
                servers as *mut c_void,
                &mut array_len,
            ) as u32
        };
        if err != ERROR_SUCCESS && err != ERROR_MORE_DATA {
            if on_heap {
                unsafe { heap_free(servers as *mut c_void) };
            }
            return err;
        }
        let avail = (array_len as usize)
            .saturating_sub(offset_of!(crate::IP4_ARRAY, AddrArray))
            / size_of::<u32>();
        let cnt = if err == ERROR_SUCCESS {
            let hdr_cnt = unsafe { (*servers).AddrCount as usize };
            if hdr_cnt < avail { hdr_cnt } else { avail }
        } else {
            avail
        };
        let req = cnt.saturating_mul(size_of::<IP_ADDR_STRING>());
        if list.is_null() || (unsafe { *len } as usize) < req {
            unsafe {
                *len = req as u32;
            }
            if on_heap {
                unsafe { heap_free(servers as *mut c_void) };
            }
            return ERROR_BUFFER_OVERFLOW;
        }
        if err == ERROR_SUCCESS {
            num = cnt;
            needed = req;
            break;
        }
        if on_heap {
            unsafe { heap_free(servers as *mut c_void) };
        }
        let next = unsafe { heap_alloc(0, array_len as usize) } as *mut crate::IP4_ARRAY;
        if next.is_null() {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        servers = next;
        on_heap = true;
        attempt += 1;
    }

    if err != ERROR_SUCCESS {
        if on_heap {
            unsafe { heap_free(servers as *mut c_void) };
        }
        return err;
    }

    unsafe {
        *len = needed as u32;
    }
    let mut cur = list;
    let mut i = 0usize;
    while i < num {
        unsafe {
            let addr_ptr = (*servers).AddrArray.as_ptr().add(i) as *const IN_ADDR;
            let _ = RtlIpv4AddressToStringA(addr_ptr, (*cur).IpAddress.as_mut_ptr());
            if i + 1 == num {
                (*cur).Next = ptr::null_mut();
            } else if i == 0 {
                (*cur).Next = second;
            } else {
                (*cur).Next = cur.add(1);
            }
            cur = (*cur).Next;
        }
        i += 1;
    }
    if on_heap {
        unsafe { heap_free(servers as *mut c_void) };
    }
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetNetworkParams(info: *mut FIXED_INFO, size: *mut u32) -> u32 {
    #[cfg(test)]
    {
        let _ = (info, size);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if size.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut needed = size_of::<FIXED_INFO>();
        let mut dns_size = 0u32;
        if unsafe { get_dns_server_list(ptr::null(), ptr::null_mut(), ptr::null_mut(), &mut dns_size) }
            == ERROR_BUFFER_OVERFLOW
        {
            needed = needed.saturating_add((dns_size as usize).saturating_sub(size_of::<IP_ADDR_STRING>()));
        }
        if info.is_null() || (unsafe { *size } as usize) < needed {
            unsafe {
                *size = needed as u32;
            }
            return ERROR_BUFFER_OVERFLOW;
        }
        unsafe {
            *size = needed as u32;
            ptr::write_bytes(info as *mut u8, 0, needed);
            let mut n = (*info).HostName.len() as u32;
            let _ = GetComputerNameExA(ComputerNameDnsHostname, (*info).HostName.as_mut_ptr(), &mut n);
            n = (*info).DomainName.len() as u32;
            let _ = GetComputerNameExA(ComputerNameDnsDomain, (*info).DomainName.as_mut_ptr(), &mut n);
            let dns_err = get_dns_server_list(
                ptr::null(),
                &mut (*info).DnsServerList,
                info.add(1) as *mut IP_ADDR_STRING,
                &mut dns_size,
            );
            if dns_err == ERROR_BUFFER_OVERFLOW {
                *size = size_of::<FIXED_INFO>()
                    .saturating_add((dns_size as usize).saturating_sub(size_of::<IP_ADDR_STRING>()))
                    as u32;
                return ERROR_BUFFER_OVERFLOW;
            }
            if dns_err != ERROR_SUCCESS && dns_err != ERROR_NO_DATA {
                return dns_err;
            }
            (*info).CurrentDnsServer = &mut (*info).DnsServerList;
            (*info).NodeType = HYBRID_NODETYPE;

            let mut key: *mut c_void = ptr::null_mut();
            let mut err = RegOpenKeyExA(
                HKEY_LOCAL_MACHINE,
                b"SYSTEM\\CurrentControlSet\\Services\\VxD\\MSTCP\0".as_ptr(),
                0,
                KEY_READ,
                &mut key,
            );
            if err != 0 {
                err = RegOpenKeyExA(
                    HKEY_LOCAL_MACHINE,
                    b"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\0".as_ptr(),
                    0,
                    KEY_READ,
                    &mut key,
                );
            }
            if err == 0 {
                n = (*info).ScopeId.len() as u32;
                let _ = RegQueryValueExA(
                    key,
                    b"ScopeID\0".as_ptr(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    (*info).ScopeId.as_mut_ptr(),
                    &mut n,
                );
                let _ = RegCloseKey(key);
            }

            let mut ip_stats = core::mem::zeroed::<MIB_IPSTATS>();
            if GetIpStatistics(&mut ip_stats) == ERROR_SUCCESS {
                (*info).EnableRouting = if ip_stats.Forwarding == 1 { 1 } else { 0 };
            }
        }
        ERROR_SUCCESS
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetPerAdapterInfo(
    index: u32,
    info: *mut crate::IP_PER_ADAPTER_INFO,
    size: *mut u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (index, info, size);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if size.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut luid = NET_LUID::default();
        if unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) } != ERROR_SUCCESS {
            return ERROR_NO_DATA;
        }
        let mut needed = size_of::<IP_PER_ADAPTER_INFO>();
        let mut dns_size = 0u32;
        if unsafe { get_dns_server_list(&luid, ptr::null_mut(), ptr::null_mut(), &mut dns_size) }
            == ERROR_BUFFER_OVERFLOW
        {
            needed = needed.saturating_add((dns_size as usize).saturating_sub(size_of::<IP_ADDR_STRING>()));
        }
        if info.is_null() || (unsafe { *size } as usize) < needed {
            unsafe {
                *size = needed as u32;
            }
            return ERROR_BUFFER_OVERFLOW;
        }
        unsafe {
            ptr::write_bytes(info as *mut u8, 0, needed);
            let dns_err = get_dns_server_list(
                &luid,
                &mut (*info).DnsServerList,
                info.add(1) as *mut IP_ADDR_STRING,
                &mut dns_size,
            );
            if dns_err == ERROR_BUFFER_OVERFLOW {
                *size = size_of::<IP_PER_ADAPTER_INFO>()
                    .saturating_add((dns_size as usize).saturating_sub(size_of::<IP_ADDR_STRING>()))
                    as u32;
                return ERROR_BUFFER_OVERFLOW;
            }
            if dns_err != ERROR_SUCCESS && dns_err != ERROR_NO_DATA {
                return dns_err;
            }
            (*info).CurrentDnsServer = &mut (*info).DnsServerList;
        }
        ERROR_SUCCESS
    }
}

// ---------------------------------------------------------------------------
// GetAdaptersAddresses implementation (faithful to Wine iphlpapi_main.c)
// ---------------------------------------------------------------------------

#[cfg(not(test))]
unsafe fn address_lists_iterate(
    aa: *mut IP_ADAPTER_ADDRESSES_LH,
    func: unsafe fn(*mut c_void, usize, *mut c_void),
    ctxt: *mut c_void,
) {
    let mut uni = unsafe { (*aa).FirstUnicastAddress };
    while !uni.is_null() {
        let next = unsafe { (*uni).Next };
        unsafe {
            func(
                uni as *mut c_void,
                offset_of!(IP_ADAPTER_ADDRESSES_LH, FirstUnicastAddress),
                ctxt,
            );
        }
        uni = next;
    }
    let mut dns = unsafe { (*aa).FirstDnsServerAddress };
    while !dns.is_null() {
        let next = unsafe { (*dns).Next };
        unsafe {
            func(
                dns as *mut c_void,
                offset_of!(IP_ADAPTER_ADDRESSES_LH, FirstDnsServerAddress),
                ctxt,
            );
        }
        dns = next;
    }
    let mut gw = unsafe { (*aa).FirstGatewayAddress };
    while !gw.is_null() {
        let next = unsafe { (*gw).Next };
        unsafe {
            func(
                gw as *mut c_void,
                offset_of!(IP_ADAPTER_ADDRESSES_LH, FirstGatewayAddress),
                ctxt,
            );
        }
        gw = next;
    }
    let mut pfx = unsafe { (*aa).FirstPrefix };
    while !pfx.is_null() {
        let next = unsafe { (*pfx).Next };
        unsafe {
            func(
                pfx as *mut c_void,
                offset_of!(IP_ADAPTER_ADDRESSES_LH, FirstPrefix),
                ctxt,
            );
        }
        pfx = next;
    }
}

#[cfg(not(test))]
unsafe fn address_entry_free(ptr_val: *mut c_void, _offset: usize, _ctxt: *mut c_void) {
    unsafe { heap_free(ptr_val) };
}

#[cfg(not(test))]
unsafe fn address_entry_size(ptr_val: *mut c_void, _offset: usize, ctxt: *mut c_void) {
    let src = unsafe { &*(ptr_val as *const IP_ADAPTER_DNS_SERVER_ADDRESS) };
    let total = unsafe { &mut *(ctxt as *mut usize) };
    let align = size_of::<u64>() - 1;
    let entry_bytes = (src.Length as usize).saturating_add(src.Address.iSockaddrLength as usize);
    *total = (*total).saturating_add(entry_bytes).saturating_add(align) & !align;
}

#[cfg(not(test))]
struct AddressEntryCopyParams {
    dst: *mut IP_ADAPTER_ADDRESSES_LH,
    ptr_cur: *mut u8,
    next: *mut *mut IP_ADAPTER_DNS_SERVER_ADDRESS,
    cur_offset: usize,
}

#[cfg(not(test))]
unsafe fn address_entry_copy(ptr_val: *mut c_void, offset: usize, ctxt: *mut c_void) {
    let params = unsafe { &mut *(ctxt as *mut AddressEntryCopyParams) };
    let src = unsafe { &*(ptr_val as *const IP_ADAPTER_DNS_SERVER_ADDRESS) };
    let dst_addr = params.ptr_cur as *mut IP_ADAPTER_DNS_SERVER_ADDRESS;
    let align = size_of::<u64>() - 1;
    unsafe {
        ptr::copy_nonoverlapping(src as *const _ as *const u8, dst_addr as *mut u8, src.Length as usize);
        params.ptr_cur = params.ptr_cur.add(src.Length as usize);
        (*dst_addr).Address.lpSockaddr = params.ptr_cur;
        let sa_len = src.Address.iSockaddrLength as usize;
        ptr::copy_nonoverlapping(src.Address.lpSockaddr, params.ptr_cur, sa_len);
        params.ptr_cur = params.ptr_cur.add((sa_len + align) & !align);
        if params.cur_offset != offset {
            params.next = (params.dst as *mut u8).add(offset) as *mut *mut IP_ADAPTER_DNS_SERVER_ADDRESS;
            params.cur_offset = offset;
        }
        *params.next = dst_addr;
        params.next = &mut (*dst_addr).Next;
    }
}

#[cfg(not(test))]
unsafe fn adapters_addresses_free(info: *mut IP_ADAPTER_ADDRESSES_LH) {
    let mut aa = info;
    while !aa.is_null() {
        unsafe {
            address_lists_iterate(aa, address_entry_free, ptr::null_mut());
            heap_free((*aa).DnsSuffix as *mut c_void);
            aa = (*aa).Next;
        }
    }
    unsafe { heap_free(info as *mut c_void) };
}

#[cfg(not(test))]
unsafe fn adapters_addresses_size(info: *mut IP_ADAPTER_ADDRESSES_LH) -> usize {
    let mut size = 0usize;
    let align = size_of::<u64>() - 1;
    let mut aa = info;
    while !aa.is_null() {
        unsafe {
            size += size_of::<IP_ADAPTER_ADDRESSES_LH>();
            size += (strlen_volatile((*aa).AdapterName) + 1 + 1) & !1;
            size += (wcslen_volatile((*aa).Description) + 1 + wcslen_volatile((*aa).DnsSuffix) + 1) * 2;
            if !(*aa).FriendlyName.is_null() {
                size += (wcslen_volatile((*aa).FriendlyName) + 1) * 2;
            }
            size = (size + align) & !align;
            address_lists_iterate(aa, address_entry_size, &mut size as *mut usize as *mut c_void);
            aa = (*aa).Next;
        }
    }
    size
}

#[cfg(not(test))]
fn aa_metric_cmp(a: &*mut IP_ADAPTER_ADDRESSES_LH, b: &*mut IP_ADAPTER_ADDRESSES_LH) -> i32 {
    let aa = unsafe { &**a };
    let bb = unsafe { &**b };
    let m1 = if aa.Ipv4Metric < aa.Ipv6Metric { aa.Ipv4Metric } else { aa.Ipv6Metric };
    let m2 = if bb.Ipv4Metric < bb.Ipv6Metric { bb.Ipv4Metric } else { bb.Ipv6Metric };
    cmp_u32(m1, m2)
}

#[cfg(not(test))]
unsafe fn adapters_addresses_copy(
    mut dst: *mut IP_ADAPTER_ADDRESSES_LH,
    src: *const *mut IP_ADAPTER_ADDRESSES_LH,
    count: usize,
) {
    let align = size_of::<u64>() - 1;
    let mut i = 0usize;
    while i < count {
        unsafe {
            let cur = *src.add(i);
            let mut p = dst.add(1) as *mut u8;
            *dst = *cur;
            (*dst).AdapterName = p;
            let mut len = strlen_volatile((*cur).AdapterName) + 1;
            ptr::copy_nonoverlapping((*cur).AdapterName, p, len);
            p = p.add((len + 1) & !1);
            (*dst).Description = p as *mut u16;
            len = (wcslen_volatile((*cur).Description) + 1) * 2;
            ptr::copy_nonoverlapping((*cur).Description as *const u8, p, len);
            p = p.add(len);
            (*dst).DnsSuffix = p as *mut u16;
            len = (wcslen_volatile((*cur).DnsSuffix) + 1) * 2;
            ptr::copy_nonoverlapping((*cur).DnsSuffix as *const u8, p, len);
            p = p.add(len);
            if !(*cur).FriendlyName.is_null() {
                (*dst).FriendlyName = p as *mut u16;
                len = (wcslen_volatile((*cur).FriendlyName) + 1) * 2;
                ptr::copy_nonoverlapping((*cur).FriendlyName as *const u8, p, len);
                p = p.add(len);
            }
            p = (((p as usize) + align) & !align) as *mut u8;

            let mut params = AddressEntryCopyParams {
                dst,
                ptr_cur: p,
                next: ptr::null_mut(),
                cur_offset: !0usize,
            };
            address_lists_iterate(cur, address_entry_copy, &mut params as *mut _ as *mut c_void);
            p = params.ptr_cur;

            if i + 1 < count {
                (*dst).Next = p as *mut IP_ADAPTER_ADDRESSES_LH;
                dst = (*dst).Next;
            } else {
                (*dst).Next = ptr::null_mut();
            }
        }
        i += 1;
    }
}

#[cfg(not(test))]
unsafe fn unicast_addresses_alloc(
    mut aa: *mut IP_ADAPTER_ADDRESSES_LH,
    family: u16,
    _flags: u32,
) -> u32 {
    let key_size = if family == AF_INET {
        size_of::<nsi_ipv4_unicast_key>()
    } else {
        size_of::<nsi_ipv6_unicast_key>()
    };
    let sa_size = if family == AF_INET {
        size_of::<SOCKADDR_IN>()
    } else {
        size_of::<SOCKADDR_IN6>()
    };
    let mut key: *mut u8 = ptr::null_mut();
    let mut rw: *mut u8 = ptr::null_mut();
    let mut dyn_p: *mut u8 = ptr::null_mut();
    let mut stat_p: *mut u8 = ptr::null_mut();
    let mut count = 0u32;
    let mut err = unsafe {
        NsiAllocateAndGetTable(
            1,
            ip_module_id(family),
            crate::NSI_IP_UNICAST_TABLE,
            &mut key,
            key_size as u32,
            &mut rw,
            size_of::<nsi_ip_unicast_rw>() as u32,
            &mut dyn_p,
            size_of::<nsi_ip_unicast_dynamic>() as u32,
            &mut stat_p,
            size_of::<nsi_ip_unicast_static>() as u32,
            &mut count,
            0,
        )
    };
    if err != ERROR_SUCCESS {
        return err;
    }

    let rw_p = rw as *const nsi_ip_unicast_rw;
    let dyn_arr = dyn_p as *const nsi_ip_unicast_dynamic;
    while !aa.is_null() {
        let mut next = unsafe { &mut (*aa).FirstUnicastAddress as *mut *mut IP_ADAPTER_UNICAST_ADDRESS_LH };
        unsafe {
            while !(*next).is_null() {
                next = &mut (**next).Next;
            }
        }
        let mut i = 0usize;
        while i < count as usize {
            let matches = if family == AF_INET {
                let k4 = unsafe { &*(key as *const nsi_ipv4_unicast_key).add(i) };
                k4.luid.Value == unsafe { (*aa).Luid.Value }
            } else {
                let k6 = unsafe { &*(key as *const nsi_ipv6_unicast_key).add(i) };
                k6.luid.Value == unsafe { (*aa).Luid.Value }
            };
            if !matches {
                i += 1;
                continue;
            }
            let addr = unsafe {
                heap_alloc(HEAP_ZERO_MEMORY, size_of::<IP_ADAPTER_UNICAST_ADDRESS_LH>() + sa_size)
            } as *mut IP_ADAPTER_UNICAST_ADDRESS_LH;
            if addr.is_null() {
                err = ERROR_NOT_ENOUGH_MEMORY;
                unsafe {
                    NsiFreeTable(key as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, stat_p as *mut c_void);
                }
                return err;
            }
            unsafe {
                (*addr).Length = size_of::<IP_ADAPTER_UNICAST_ADDRESS_LH>() as u32;
                let sa_ptr = addr.add(1) as *mut u8;
                (*addr).Address.lpSockaddr = sa_ptr;
                (*addr).Address.iSockaddrLength = sa_size as i32;
                let dns_eligible;
                if family == AF_INET {
                    let sin = sa_ptr as *mut SOCKADDR_IN;
                    let k4 = &*(key as *const nsi_ipv4_unicast_key).add(i);
                    (*sin).sin_family = AF_INET;
                    (*sin).sin_addr = k4.addr;
                    (*aa).Flags |= 1 << 7; // Ipv4Enabled
                    dns_eligible = (k4.addr.s_addr & 0xFF) != 127;
                } else {
                    let sin6 = sa_ptr as *mut SOCKADDR_IN6;
                    let k6 = &*(key as *const nsi_ipv6_unicast_key).add(i);
                    (*sin6).sin6_family = AF_INET6;
                    (*sin6).sin6_addr = k6.addr;
                    (*sin6).sin6_scope_id = (*dyn_arr.add(i)).scope_id;
                    (*aa).Flags |= 1 << 8; // Ipv6Enabled
                    dns_eligible = !k6.addr.is_loopback() && !k6.addr.is_linklocal();
                }
                let r = &*rw_p.add(i);
                let d = &*dyn_arr.add(i);
                (*addr).PrefixOrigin = r.prefix_origin;
                (*addr).SuffixOrigin = r.suffix_origin;
                (*addr).DadState = d.dad_state;
                (*addr).ValidLifetime = r.valid_lifetime;
                (*addr).PreferredLifetime = r.preferred_lifetime;
                (*addr).LeaseLifetime = r.valid_lifetime;
                (*addr).OnLinkPrefixLength = r.on_link_prefix as u8;
                if dns_eligible {
                    (*addr).Flags |= IP_ADAPTER_ADDRESS_DNS_ELIGIBLE;
                }
                *next = addr;
                next = &mut (*addr).Next;
            }
            i += 1;
        }
        aa = unsafe { (*aa).Next };
    }
    unsafe {
        NsiFreeTable(key as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, stat_p as *mut c_void);
    }
    ERROR_SUCCESS
}

#[cfg(not(test))]
unsafe fn gateway_and_prefix_addresses_alloc(
    mut aa: *mut IP_ADAPTER_ADDRESSES_LH,
    family: u16,
    flags: u32,
) -> u32 {
    let key_size = if family == AF_INET {
        size_of::<nsi_ipv4_forward_key>()
    } else {
        size_of::<nsi_ipv6_forward_key>()
    };
    let sa_size = if family == AF_INET {
        size_of::<SOCKADDR_IN>()
    } else {
        size_of::<SOCKADDR_IN6>()
    };
    let mut key: *mut u8 = ptr::null_mut();
    let mut rw: *mut u8 = ptr::null_mut();
    let mut count = 0u32;
    let err = unsafe {
        NsiAllocateAndGetTable(
            1,
            ip_module_id(family),
            crate::NSI_IP_FORWARD_TABLE,
            &mut key,
            key_size as u32,
            &mut rw,
            size_of::<nsi_ip_forward_rw>() as u32,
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

    let rw_p = rw as *const nsi_ip_forward_rw;
    while !aa.is_null() {
        unsafe {
            if family == AF_INET {
                (*aa).Ipv4Metric = !0u32;
            } else {
                (*aa).Ipv6Metric = !0u32;
            }
            let mut gw_next = &mut (*aa).FirstGatewayAddress as *mut *mut IP_ADAPTER_GATEWAY_ADDRESS_LH;
            while !(*gw_next).is_null() {
                gw_next = &mut (**gw_next).Next;
            }
            let mut pfx_next = &mut (*aa).FirstPrefix as *mut *mut IP_ADAPTER_PREFIX;
            while !(*pfx_next).is_null() {
                pfx_next = &mut (**pfx_next).Next;
            }

            let mut i = 0usize;
            while i < count as usize {
                let luid_val = if family == AF_INET {
                    (*(key as *const nsi_ipv4_forward_key).add(i)).luid.Value
                } else {
                    (*(key as *const nsi_ipv6_forward_key).add(i)).luid.Value
                };
                if luid_val != (*aa).Luid.Value {
                    i += 1;
                    continue;
                }
                let metric = (*rw_p.add(i)).metric;
                if metric != 0 {
                    if family == AF_INET {
                        if metric < (*aa).Ipv4Metric {
                            (*aa).Ipv4Metric = metric;
                        }
                    } else if metric < (*aa).Ipv6Metric {
                        (*aa).Ipv6Metric = metric;
                    }
                }

                if (flags & GAA_FLAG_INCLUDE_GATEWAYS) != 0 {
                    let mut sa = SOCKADDR_INET::default();
                    let mut has_gw = false;
                    if family == AF_INET {
                        let k4 = &*(key as *const nsi_ipv4_forward_key).add(i);
                        if k4.next_hop.s_addr != 0 {
                            sa.Ipv4.sin_family = AF_INET;
                            sa.Ipv4.sin_addr = k4.next_hop;
                            has_gw = true;
                        }
                    } else {
                        let k6 = &*(key as *const nsi_ipv6_forward_key).add(i);
                        if !k6.next_hop.is_unspecified() {
                            sa.Ipv6.sin6_family = AF_INET6;
                            sa.Ipv6.sin6_addr = k6.next_hop;
                            has_gw = true;
                        }
                    }
                    if has_gw {
                        let gw = heap_alloc(
                            HEAP_ZERO_MEMORY,
                            size_of::<IP_ADAPTER_GATEWAY_ADDRESS_LH>() + sa_size,
                        ) as *mut IP_ADAPTER_GATEWAY_ADDRESS_LH;
                        if gw.is_null() {
                            NsiFreeTable(key as *mut c_void, rw as *mut c_void, ptr::null_mut(), ptr::null_mut());
                            return ERROR_NOT_ENOUGH_MEMORY;
                        }
                        (*gw).Length = size_of::<IP_ADAPTER_GATEWAY_ADDRESS_LH>() as u32;
                        let sa_ptr = gw.add(1) as *mut u8;
                        (*gw).Address.lpSockaddr = sa_ptr;
                        (*gw).Address.iSockaddrLength = sa_size as i32;
                        ptr::copy_nonoverlapping(&sa as *const _ as *const u8, sa_ptr, sa_size);
                        *gw_next = gw;
                        gw_next = &mut (*gw).Next;
                    }
                }

                if (flags & GAA_FLAG_INCLUDE_PREFIX) != 0 {
                    let mut sa = SOCKADDR_INET::default();
                    let mut pfx_len = 0u32;
                    let mut has_pfx = false;
                    if family == AF_INET {
                        let k4 = &*(key as *const nsi_ipv4_forward_key).add(i);
                        if k4.next_hop.s_addr == 0 {
                            sa.Ipv4.sin_family = AF_INET;
                            sa.Ipv4.sin_addr = k4.prefix;
                            pfx_len = k4.prefix_len as u32;
                            has_pfx = true;
                        }
                    } else {
                        let k6 = &*(key as *const nsi_ipv6_forward_key).add(i);
                        if k6.next_hop.is_unspecified() {
                            sa.Ipv6.sin6_family = AF_INET6;
                            sa.Ipv6.sin6_addr = k6.prefix;
                            pfx_len = k6.prefix_len as u32;
                            has_pfx = true;
                        }
                    }
                    if has_pfx {
                        let pfx = heap_alloc(
                            HEAP_ZERO_MEMORY,
                            size_of::<IP_ADAPTER_PREFIX>() + sa_size,
                        ) as *mut IP_ADAPTER_PREFIX;
                        if pfx.is_null() {
                            NsiFreeTable(key as *mut c_void, rw as *mut c_void, ptr::null_mut(), ptr::null_mut());
                            return ERROR_NOT_ENOUGH_MEMORY;
                        }
                        (*pfx).Length = size_of::<IP_ADAPTER_PREFIX>() as u32;
                        let sa_ptr = pfx.add(1) as *mut u8;
                        (*pfx).Address.lpSockaddr = sa_ptr;
                        (*pfx).Address.iSockaddrLength = sa_size as i32;
                        ptr::copy_nonoverlapping(&sa as *const _ as *const u8, sa_ptr, sa_size);
                        (*pfx).PrefixLength = pfx_len;
                        *pfx_next = pfx;
                        pfx_next = &mut (*pfx).Next;
                    }
                }
                i += 1;
            }
            aa = (*aa).Next;
        }
    }
    unsafe {
        NsiFreeTable(key as *mut c_void, rw as *mut c_void, ptr::null_mut(), ptr::null_mut());
    }
    ERROR_SUCCESS
}

#[cfg(not(test))]
unsafe fn call_families(
    func: unsafe fn(*mut IP_ADAPTER_ADDRESSES_LH, u16, u32) -> u32,
    aa: *mut IP_ADAPTER_ADDRESSES_LH,
    family: u32,
    flags: u32,
) -> u32 {
    let mut err = ERROR_SUCCESS;
    if family != AF_INET as u32 {
        err = unsafe { func(aa, AF_INET6, flags) };
        if err != ERROR_SUCCESS {
            return err;
        }
    }
    if family != AF_INET6 as u32 {
        err = unsafe { func(aa, AF_INET, flags) };
    }
    err
}

#[cfg(not(test))]
unsafe fn dns_info_alloc(
    mut aa: *mut IP_ADAPTER_ADDRESSES_LH,
    family: u32,
    flags: u32,
) -> u32 {
    let query = if family == AF_INET as u32 {
        DnsConfigDnsServersIpv4
    } else if family == AF_INET6 as u32 {
        DnsConfigDnsServersIpv6
    } else {
        DnsConfigDnsServersUnspec
    };
    let name_buf = unsafe { heap_alloc(HEAP_ZERO_MEMORY, (MAX_ADAPTER_NAME_LENGTH + 1) * 2) } as *mut u16;
    if name_buf.is_null() {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    let stack_dns = [0u8; 32 + 3 * size_of::<DNS_ADDR>()]; // 224 B (< 512 B)
    while !aa.is_null() {
        unsafe {
            MultiByteToWideChar(
                CP_ACP,
                0,
                (*aa).AdapterName,
                -1,
                name_buf,
                (MAX_ADAPTER_NAME_LENGTH + 1) as i32,
            );
            if (flags & GAA_FLAG_SKIP_DNS_SERVER) == 0 {
                let mut local_buf = stack_dns;
                let mut servers = local_buf.as_mut_ptr() as *mut DNS_ADDR_ARRAY;
                let mut on_heap = false;
                let mut size = local_buf.len() as u32;
                let mut err = ERROR_MORE_DATA;
                let mut attempt = 0;
                while attempt < 5 {
                    err = DnsQueryConfig(
                        query,
                        0,
                        name_buf,
                        ptr::null_mut(),
                        servers as *mut c_void,
                        &mut size,
                    ) as u32;
                    if err != ERROR_MORE_DATA {
                        break;
                    }
                    if on_heap {
                        heap_free(servers as *mut c_void);
                    }
                    let next = heap_alloc(0, size as usize) as *mut DNS_ADDR_ARRAY;
                    if next.is_null() {
                        on_heap = false;
                        err = ERROR_NOT_ENOUGH_MEMORY;
                        break;
                    }
                    servers = next;
                    on_heap = true;
                    attempt += 1;
                }
                if err == ERROR_SUCCESS {
                    let raw_count = ptr::read_unaligned(ptr::addr_of!((*servers).AddrCount));
                    let addr_count = dns_addr_count_clamped(raw_count, size as usize);
                    let base_arr = ptr::addr_of!((*servers).AddrArray) as *const DNS_ADDR;
                    let mut next = &mut (*aa).FirstDnsServerAddress as *mut *mut IP_ADAPTER_DNS_SERVER_ADDRESS;
                    let mut i = 0usize;
                    while i < addr_count {
                        let entry = base_arr.add(i);
                        let mut sa_len = ptr::read_unaligned(ptr::addr_of!((*entry).DnsAddrUserDword[0])) as usize;
                        if sa_len > 32 {
                            sa_len = 32;
                        }
                        let dns = heap_alloc(
                            HEAP_ZERO_MEMORY,
                            size_of::<IP_ADAPTER_DNS_SERVER_ADDRESS>() + sa_len,
                        ) as *mut IP_ADAPTER_DNS_SERVER_ADDRESS;
                        if dns.is_null() {
                            err = ERROR_NOT_ENOUGH_MEMORY;
                            break;
                        }
                        (*dns).Length = size_of::<IP_ADAPTER_DNS_SERVER_ADDRESS>() as u32;
                        let sa_ptr = dns.add(1) as *mut u8;
                        (*dns).Address.lpSockaddr = sa_ptr;
                        (*dns).Address.iSockaddrLength = sa_len as i32;
                        ptr::copy_nonoverlapping(ptr::addr_of!((*entry).MaxSa) as *const u8, sa_ptr, sa_len);
                        *next = dns;
                        next = &mut (*dns).Next;
                        i += 1;
                    }
                }
                if on_heap {
                    heap_free(servers as *mut c_void);
                }
                if err != ERROR_SUCCESS {
                    heap_free(name_buf as *mut c_void);
                    return err;
                }
            }

            let suffix = heap_alloc(HEAP_ZERO_MEMORY, MAX_DNS_SUFFIX_STRING_LENGTH * 2) as *mut u16;
            if suffix.is_null() {
                heap_free(name_buf as *mut c_void);
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            (*aa).DnsSuffix = suffix;
            let mut size = 0u32;
            if DnsQueryConfig(
                DnsConfigSearchList,
                0,
                name_buf,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut size,
            ) == 0
                && size >= 2
            {
                let search = heap_alloc(HEAP_ZERO_MEMORY, (size as usize).saturating_add(2)) as *mut u16;
                if !search.is_null() {
                    if DnsQueryConfig(
                        DnsConfigSearchList,
                        0,
                        name_buf,
                        ptr::null_mut(),
                        search as *mut c_void,
                        &mut size,
                    ) == 0
                        && ptr::read_volatile(search) != 0
                    {
                        let slen = wcslen_volatile(search);
                        if slen < MAX_DNS_SUFFIX_STRING_LENGTH {
                            ptr::copy_nonoverlapping(search, suffix, slen + 1);
                        }
                    }
                    heap_free(search as *mut c_void);
                }
            }
            aa = (*aa).Next;
        }
    }
    unsafe { heap_free(name_buf as *mut c_void) };
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetAdaptersAddresses(
    family: u32,
    flags: u32,
    _reserved: *mut c_void,
    aa: *mut IP_ADAPTER_ADDRESSES_LH,
    size: *mut u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (family, flags, aa, size);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if size.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut luids: *mut u8 = ptr::null_mut();
        let mut rw: *mut u8 = ptr::null_mut();
        let mut dyn_p: *mut u8 = ptr::null_mut();
        let mut stat: *mut u8 = ptr::null_mut();
        let mut count = 0u32;
        let err = unsafe {
            NsiAllocateAndGetTable(
                1,
                &NPI_MS_NDIS_MODULEID,
                NSI_NDIS_IFINFO_TABLE,
                &mut luids,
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
        let cnt = count as usize;
        if cnt == 0 {
            unsafe {
                NsiFreeTable(
                    luids as *mut c_void,
                    rw as *mut c_void,
                    dyn_p as *mut c_void,
                    stat as *mut c_void,
                );
                *size = 0;
            }
            return ERROR_NO_DATA;
        }
        let str_stride = ((CHARS_IN_GUID + 1) & !1)
            + size_of::<[u16; IF_MAX_STRING_SIZE + 1]>() * 2;
        let Some(alloc_bytes) = cnt.checked_mul(size_of::<IP_ADAPTER_ADDRESSES_LH>() + str_stride) else {
            unsafe {
                NsiFreeTable(luids as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, stat as *mut c_void);
            }
            return ERROR_NOT_ENOUGH_MEMORY;
        };
        let info = unsafe { heap_alloc(HEAP_ZERO_MEMORY, alloc_bytes) } as *mut IP_ADAPTER_ADDRESSES_LH;
        if info.is_null() {
            unsafe {
                NsiFreeTable(luids as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, stat as *mut c_void);
            }
            return ERROR_NOT_ENOUGH_MEMORY;
        }

        let luids_p = luids as *const NET_LUID;
        let rw_p = rw as *const nsi_ndis_ifinfo_rw;
        let dyn_arr = dyn_p as *const nsi_ndis_ifinfo_dynamic;
        let stat_p = stat as *const nsi_ndis_ifinfo_static;
        let mut str_ptr = unsafe { info.add(cnt) as *mut u8 };
        let mut i = 0usize;
        while i < cnt {
            unsafe {
                let cur = info.add(i);
                let l = &*luids_p.add(i);
                let r = &*rw_p.add(i);
                let d = &*dyn_arr.add(i);
                let s = &*stat_p.add(i);
                (*cur).Length = size_of::<IP_ADAPTER_ADDRESSES_LH>() as u32;
                (*cur).IfIndex = s.if_index;
                if i + 1 < cnt {
                    (*cur).Next = info.add(i + 1);
                }
                let mut guid = GUID::default();
                let _ = ConvertInterfaceLuidToGuid(l, &mut guid);
                let _ = ConvertGuidToStringA(&guid, str_ptr, CHARS_IN_GUID as u32);
                (*cur).AdapterName = str_ptr;
                str_ptr = str_ptr.add((CHARS_IN_GUID + 1) & !1);
                if_counted_string_copy(str_ptr as *mut u16, IF_MAX_STRING_SIZE + 1, &s.descr);
                (*cur).Description = str_ptr as *mut u16;
                str_ptr = str_ptr.add((IF_MAX_STRING_SIZE + 1) * 2);
                if_counted_string_copy(str_ptr as *mut u16, IF_MAX_STRING_SIZE + 1, &r.alias);
                (*cur).FriendlyName = str_ptr as *mut u16;
                str_ptr = str_ptr.add((IF_MAX_STRING_SIZE + 1) * 2);

                let mut phys_len = r.phys_addr.Length as usize;
                if phys_len > (*cur).PhysicalAddress.len() {
                    phys_len = 0;
                }
                (*cur).PhysicalAddressLength = phys_len as u32;
                ptr::copy_nonoverlapping(
                    r.phys_addr.Address.as_ptr(),
                    (*cur).PhysicalAddress.as_mut_ptr(),
                    phys_len,
                );
                (*cur).Mtu = d.mtu;
                (*cur).IfType = s.if_type;
                (*cur).OperStatus = d.oper_status;
                (*cur).TransmitLinkSpeed = d.xmit_speed;
                (*cur).ReceiveLinkSpeed = d.rcv_speed;
                (*cur).Luid = *l;
                (*cur).NetworkGuid = r.network_guid;
                (*cur).ConnectionType = s.conn_type;
            }
            i += 1;
        }

        let mut res = ERROR_SUCCESS;
        if cnt > 0 {
            if (flags & GAA_FLAG_SKIP_UNICAST) == 0 {
                res = unsafe { call_families(unicast_addresses_alloc, info, family, flags) };
            }
            if res == ERROR_SUCCESS {
                res = unsafe { call_families(gateway_and_prefix_addresses_alloc, info, family, flags) };
            }
            if res == ERROR_SUCCESS {
                res = unsafe { dns_info_alloc(info, family, flags) };
            }
        }
        unsafe {
            NsiFreeTable(luids as *mut c_void, rw as *mut c_void, dyn_p as *mut c_void, stat as *mut c_void);
        }
        if res != ERROR_SUCCESS {
            unsafe { adapters_addresses_free(info) };
            return res;
        }

        let needed = unsafe { adapters_addresses_size(info) };
        if aa.is_null() || (unsafe { *size } as usize) < needed {
            unsafe {
                *size = needed as u32;
            }
            res = ERROR_BUFFER_OVERFLOW;
        } else if cnt > 0 {
            let sorted = unsafe { heap_alloc(0, cnt * size_of::<*mut IP_ADAPTER_ADDRESSES_LH>()) }
                as *mut *mut IP_ADAPTER_ADDRESSES_LH;
            if sorted.is_null() {
                res = ERROR_OUTOFMEMORY;
            } else {
                let mut cur = info;
                let mut j = 0usize;
                while !cur.is_null() && j < cnt {
                    unsafe {
                        *sorted.add(j) = cur;
                        cur = (*cur).Next;
                    }
                    j += 1;
                }
                unsafe {
                    sort_items(sorted, j, aa_metric_cmp);
                    adapters_addresses_copy(aa, sorted, j);
                    heap_free(sorted as *mut c_void);
                }
            }
        }
        unsafe { adapters_addresses_free(info) };
        res
    }
}

/// Clamps `DNS_ADDR_ARRAY.AddrCount` to the number of `DNS_ADDR` records fitting in `buf_size`.
#[inline]
pub fn dns_addr_count_clamped(raw_count: u32, buf_size: usize) -> usize {
    let max_entries = buf_size
        .saturating_sub(offset_of!(DNS_ADDR_ARRAY, AddrArray))
        / size_of::<DNS_ADDR>();
    let raw = raw_count as usize;
    if raw < max_entries { raw } else { max_entries }
}

/// Maps an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to an IPv4 `SOCKADDR_IN`.
#[inline]
pub fn map_6to4(a6: &SOCKADDR_IN6) -> Option<SOCKADDR_IN> {
    if a6.sin6_family != AF_INET6 {
        return None;
    }
    let mut k = 0usize;
    while k < 10 {
        if a6.sin6_addr.u[k] != 0 {
            return None;
        }
        k += 1;
    }
    if a6.sin6_addr.u[10] != 0xFF || a6.sin6_addr.u[11] != 0xFF {
        return None;
    }
    Some(SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: a6.sin6_port,
        sin_addr: IN_ADDR {
            s_addr: u32::from_ne_bytes([
                a6.sin6_addr.u[12],
                a6.sin6_addr.u[13],
                a6.sin6_addr.u[14],
                a6.sin6_addr.u[15],
            ]),
        },
        sin_zero: [0; 8],
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateSortedAddressPairs(
    src_list: *const SOCKADDR_IN6,
    src_count: u32,
    dst_list: *const SOCKADDR_IN6,
    dst_count: u32,
    _options: u32,
    pair_list: *mut *mut SOCKADDR_IN6_PAIR,
    pair_count: *mut u32,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (src_list, src_count, dst_list, dst_count, pair_list, pair_count);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if !src_list.is_null()
            || src_count != 0
            || dst_list.is_null()
            || pair_list.is_null()
            || pair_count.is_null()
            || dst_count > 500
        {
            return ERROR_INVALID_PARAMETER;
        }

        let cnt = dst_count as usize;
        let mut i = 0usize;
        while i < cnt {
            if map_6to4(unsafe { &*dst_list.add(i) }).is_none() {
                return ERROR_NOT_SUPPORTED;
            }
            i += 1;
        }

        let total_bytes = cnt
            .saturating_mul(size_of::<SOCKADDR_IN6_PAIR>() + size_of::<SOCKADDR_IN6>() * 2);
        let pairs = unsafe { heap_alloc(0, total_bytes) } as *mut SOCKADDR_IN6_PAIR;
        if pairs.is_null() {
            return ERROR_NOT_ENOUGH_MEMORY;
        }

        let mut table: *mut crate::MIB_IPADDRTABLE = ptr::null_mut();
        let ret = unsafe { AllocateAndGetIpAddrTableFromStack(&mut table, 0, crate::GetProcessHeap(), 0) };
        if ret != ERROR_SUCCESS {
            unsafe { heap_free(pairs as *mut c_void) };
            return ret;
        }

        let mut sa_ptr = unsafe { pairs.add(cnt) as *mut SOCKADDR_IN6 };
        let mut i = 0usize;
        while i < cnt {
            let dst = unsafe { &*dst_list.add(i) };
            unsafe {
                let src_out = sa_ptr;
                sa_ptr = sa_ptr.add(1);
                (*pairs.add(i)).SourceAddress = src_out;
                let mut found = false;
                if let Some(addr4) = map_6to4(dst) {
                    let mut route = core::mem::zeroed::<MIB_IPFORWARDROW>();
                    if GetBestRoute(addr4.sin_addr.s_addr, 0, &mut route) == ERROR_SUCCESS {
                        let t_cnt = (*table).dwNumEntries as usize;
                        let rows = (*table).table.as_ptr();
                        let mut r = 0usize;
                        while r < t_cnt {
                            let row = &*rows.add(r);
                            if row.dwIndex == route.dwForwardIfIndex {
                                *src_out = SOCKADDR_IN6::default();
                                (*src_out).sin6_family = AF_INET6;
                                (*src_out).sin6_addr.u[10] = 0xFF;
                                (*src_out).sin6_addr.u[11] = 0xFF;
                                let lo = (row.dwAddr & 0xFFFF) as u16;
                                let hi = (row.dwAddr >> 16) as u16;
                                let lb = lo.to_ne_bytes();
                                let hb = hi.to_ne_bytes();
                                (*src_out).sin6_addr.u[12] = lb[0];
                                (*src_out).sin6_addr.u[13] = lb[1];
                                (*src_out).sin6_addr.u[14] = hb[0];
                                (*src_out).sin6_addr.u[15] = hb[1];
                                found = true;
                                break;
                            }
                            r += 1;
                        }
                    }
                }
                if !found {
                    *src_out = SOCKADDR_IN6::default();
                    (*src_out).sin6_family = AF_INET6;
                }
                let dst_out = sa_ptr;
                sa_ptr = sa_ptr.add(1);
                (*pairs.add(i)).DestinationAddress = dst_out;
                *dst_out = *dst;
            }
            i += 1;
        }
        unsafe {
            *pair_list = pairs;
            *pair_count = dst_count;
            heap_free(table as *mut c_void);
        }
        ERROR_SUCCESS
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn ParseNetworkString(
    s: *const u16,
    str_type: u32,
    info: *mut crate::NET_ADDRESS_INFO,
    port: *mut u16,
    prefix_len: *mut u8,
) -> u32 {
    #[cfg(test)]
    {
        let _ = (s, str_type, info, port, prefix_len);
        return ERROR_INVALID_PARAMETER;
    }
    #[cfg(not(test))]
    {
        if s.is_null() {
            return ERROR_INVALID_PARAMETER;
        }
        let mut addr4 = IN_ADDR::default();
        let mut addr6 = IN6_ADDR::default();
        let mut scope = 0u32;
        let mut tmp_port = 0u16;

        if (str_type & NET_STRING_IPV4_ADDRESS) != 0 {
            if unsafe { RtlIpv4StringToAddressExW(s, 1, &mut addr4, &mut tmp_port) } >= 0
                && tmp_port == 0
            {
                if !info.is_null() {
                    unsafe {
                        (*info).Format = NET_ADDRESS_IPV4;
                        let dst = (*info).Data.as_mut_ptr() as *mut SOCKADDR_IN;
                        *dst = SOCKADDR_IN {
                            sin_family: AF_INET,
                            sin_port: 0,
                            sin_addr: addr4,
                            sin_zero: [0; 8],
                        };
                    }
                }
                if !port.is_null() {
                    unsafe { *port = 0 };
                }
                if !prefix_len.is_null() {
                    unsafe { *prefix_len = 255 };
                }
                return ERROR_SUCCESS;
            }
        }
        if (str_type & NET_STRING_IPV4_SERVICE) != 0 {
            if unsafe { RtlIpv4StringToAddressExW(s, 1, &mut addr4, &mut tmp_port) } >= 0
                && tmp_port != 0
            {
                if !info.is_null() {
                    unsafe {
                        (*info).Format = NET_ADDRESS_IPV4;
                        let dst = (*info).Data.as_mut_ptr() as *mut SOCKADDR_IN;
                        *dst = SOCKADDR_IN {
                            sin_family: AF_INET,
                            sin_port: tmp_port,
                            sin_addr: addr4,
                            sin_zero: [0; 8],
                        };
                    }
                }
                if !port.is_null() {
                    unsafe { *port = u16::from_be(tmp_port) };
                }
                if !prefix_len.is_null() {
                    unsafe { *prefix_len = 255 };
                }
                return ERROR_SUCCESS;
            }
        }
        if (str_type & NET_STRING_IPV6_ADDRESS) != 0 {
            if unsafe { RtlIpv6StringToAddressExW(s, &mut addr6, &mut scope, &mut tmp_port) } >= 0
                && tmp_port == 0
            {
                if !info.is_null() {
                    unsafe {
                        (*info).Format = NET_ADDRESS_IPV6;
                        let dst = (*info).Data.as_mut_ptr() as *mut SOCKADDR_IN6;
                        *dst = SOCKADDR_IN6 {
                            sin6_family: AF_INET6,
                            sin6_port: 0,
                            sin6_flowinfo: 0,
                            sin6_addr: addr6,
                            sin6_scope_id: scope,
                        };
                    }
                }
                if !port.is_null() {
                    unsafe { *port = 0 };
                }
                if !prefix_len.is_null() {
                    unsafe { *prefix_len = 255 };
                }
                return ERROR_SUCCESS;
            }
        }
        if (str_type & NET_STRING_IPV6_SERVICE) != 0 {
            if unsafe { RtlIpv6StringToAddressExW(s, &mut addr6, &mut scope, &mut tmp_port) } >= 0
                && tmp_port != 0
            {
                if !info.is_null() {
                    unsafe {
                        (*info).Format = NET_ADDRESS_IPV6;
                        let dst = (*info).Data.as_mut_ptr() as *mut SOCKADDR_IN6;
                        *dst = SOCKADDR_IN6 {
                            sin6_family: AF_INET6,
                            sin6_port: tmp_port,
                            sin6_flowinfo: 0,
                            sin6_addr: addr6,
                            sin6_scope_id: scope,
                        };
                    }
                }
                if !port.is_null() {
                    unsafe { *port = u16::from_be(tmp_port) };
                }
                if !prefix_len.is_null() {
                    unsafe { *prefix_len = 255 };
                }
                return ERROR_SUCCESS;
            }
        }
        if !info.is_null() {
            unsafe { (*info).Format = NET_ADDRESS_FORMAT_UNSPECIFIED };
        }
        let supported = NET_STRING_IPV4_ADDRESS
            | NET_STRING_IPV4_SERVICE
            | NET_STRING_IPV6_ADDRESS
            | NET_STRING_IPV6_SERVICE;
        if (str_type & !supported) != 0 {
            return ERROR_NOT_SUPPORTED;
        }
        ERROR_INVALID_PARAMETER
    }
}
