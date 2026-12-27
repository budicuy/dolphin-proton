//! `#![no_std]` Wine-builtin `wldap32.dll` for Dolphin Proton.
//!
//! Offline LDAP shim with zero imports: connection constructors return null,
//! `LdapGetLastError` returns `LDAP_LOCAL_ERROR` (`0x52`), `LdapMapErrorToWin32`
//! maps standard LDAP codes to Win32 error codes, free/unbind are safe no-ops
//! returning `0`, and remaining `ldap_*`/`ber_*` APIs return `LDAP_NOT_SUPPORTED` (`0x5c`).

#![no_std]
#![cfg_attr(not(test), no_main)]

use core::ffi::c_void;

#[cfg(not(test))]
#[path = "../../common/runtime.rs"]
mod runtime;

const LDAP_LOCAL_ERROR: u32 = 0x52;
const LDAP_NOT_SUPPORTED: u32 = 0x5C;

const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_NOT_SUPPORTED: u32 = 50;
const ERROR_DEV_NOT_EXIST: u32 = 55;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_OPEN_FAILED: u32 = 110;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_INVALID_NAME: u32 = 123;
const ERROR_INVALID_LEVEL: u32 = 124;
const ERROR_BUSY: u32 = 170;
const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_CAN_NOT_COMPLETE: u32 = 1003;
const ERROR_NOT_FOUND: u32 = 1168;
const ERROR_CONNECTION_REFUSED: u32 = 1225;
const ERROR_CANCELLED: u32 = 1223;
const ERROR_WRONG_PASSWORD: u32 = 1323;
const ERROR_TIMEOUT: u32 = 1460;
const ERROR_SERVICE_REQUEST_TIMEOUT: u32 = 1053;
const ERROR_NOT_ENOUGH_QUOTA: u32 = 1816;
const ERROR_UNEXP_NET_ERR: u32 = 59;
const ERROR_DS_GENERIC_ERROR: u32 = 8341;

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

#[unsafe(no_mangle)]
extern "system" fn wldap32_stub_null() -> usize {
    0
}

#[unsafe(no_mangle)]
extern "system" fn wldap32_stub_zero() -> u32 {
    0
}

#[unsafe(no_mangle)]
extern "system" fn wldap32_stub_not_supported() -> u32 {
    LDAP_NOT_SUPPORTED
}

#[unsafe(no_mangle)]
pub extern "system" fn LdapGetLastError() -> u32 {
    LDAP_LOCAL_ERROR
}

#[unsafe(no_mangle)]
pub extern "system" fn LdapMapErrorToWin32(err: u32) -> u32 {
    match err {
        0x00 => ERROR_SUCCESS,                 // LDAP_SUCCESS
        0x01 => ERROR_OPEN_FAILED,             // LDAP_OPERATIONS_ERROR
        0x02 => ERROR_INVALID_LEVEL,           // LDAP_PROTOCOL_ERROR
        0x03 => ERROR_TIMEOUT,                 // LDAP_TIMELIMIT_EXCEEDED
        0x04 => ERROR_MORE_DATA,               // LDAP_SIZELIMIT_EXCEEDED
        0x05 | 0x06 => ERROR_DS_GENERIC_ERROR, // LDAP_COMPARE_{FALSE,TRUE}
        0x07 | 0x08 => ERROR_ACCESS_DENIED,    // LDAP_AUTH_METHOD_NOT_SUPPORTED / STRONG_AUTH_REQUIRED
        0x09 | 0x0A => ERROR_MORE_DATA,        // LDAP_REFERRAL_V2 / LDAP_REFERRAL
        0x0B => ERROR_NOT_ENOUGH_QUOTA,        // LDAP_ADMIN_LIMIT_EXCEEDED
        0x0C => ERROR_CAN_NOT_COMPLETE,        // LDAP_UNAVAILABLE_CRIT_EXTENSION
        0x10 => ERROR_INVALID_PARAMETER,       // LDAP_NO_SUCH_ATTRIBUTE
        0x12 | 0x13 => ERROR_INVALID_PARAMETER,// LDAP_INAPPROPRIATE_MATCHING / CONSTRAINT_VIOLATION
        0x14 => ERROR_ALREADY_EXISTS,          // LDAP_ATTRIBUTE_OR_VALUE_EXISTS
        0x15 => ERROR_INVALID_NAME,            // LDAP_INVALID_SYNTAX
        0x20 => ERROR_FILE_NOT_FOUND,          // LDAP_NO_SUCH_OBJECT
        0x22 => ERROR_INVALID_PARAMETER,       // LDAP_INVALID_DN_SYNTAX
        0x30 => ERROR_ACCESS_DENIED,           // LDAP_INAPPROPRIATE_AUTH
        0x31 => ERROR_WRONG_PASSWORD,          // LDAP_INVALID_CREDENTIALS
        0x32 => ERROR_ACCESS_DENIED,           // LDAP_INSUFFICIENT_RIGHTS
        0x33 => ERROR_BUSY,                    // LDAP_BUSY
        0x34 => ERROR_DEV_NOT_EXIST,           // LDAP_UNAVAILABLE
        0x35 => ERROR_CAN_NOT_COMPLETE,        // LDAP_UNWILLING_TO_PERFORM
        0x3C => 8261,                          // LDAP_SORT_CONTROL_MISSING
        0x3D => 8262,                          // LDAP_OFFSET_RANGE_ERROR
        0x40 | 0x41 => ERROR_INVALID_PARAMETER,// LDAP_NAMING_VIOLATION / OBJECT_CLASS_VIOLATION
        0x42 => ERROR_CAN_NOT_COMPLETE,        // LDAP_NOT_ALLOWED_ON_NONLEAF
        0x43 | 0x45 => ERROR_ACCESS_DENIED,    // LDAP_NOT_ALLOWED_ON_RDN / NO_OBJECT_CLASS_MODS
        0x44 => ERROR_ALREADY_EXISTS,          // LDAP_ALREADY_EXISTS
        0x46 => ERROR_INSUFFICIENT_BUFFER,     // LDAP_RESULTS_TOO_LARGE
        0x47 => ERROR_CAN_NOT_COMPLETE,        // LDAP_AFFECTS_MULTIPLE_DSAS
        0x51 => ERROR_CONNECTION_REFUSED,      // LDAP_SERVER_DOWN -> 1225
        0x52 => LDAP_LOCAL_ERROR,              // LDAP_LOCAL_ERROR -> 0x52
        0x53 | 0x54 => ERROR_UNEXP_NET_ERR,    // LDAP_{ENCODING,DECODING}_ERROR
        0x55 => ERROR_SERVICE_REQUEST_TIMEOUT, // LDAP_TIMEOUT
        0x56 => ERROR_WRONG_PASSWORD,          // LDAP_AUTH_UNKNOWN
        0x57 => ERROR_INVALID_PARAMETER,       // LDAP_FILTER_ERROR
        0x58 => ERROR_CANCELLED,               // LDAP_USER_CANCELLED
        0x59 => ERROR_INVALID_PARAMETER,       // LDAP_PARAM_ERROR
        0x5A => ERROR_NOT_ENOUGH_MEMORY,       // LDAP_NO_MEMORY
        0x5B => ERROR_CONNECTION_REFUSED,      // LDAP_CONNECT_ERROR
        0x5C => ERROR_NOT_SUPPORTED,           // LDAP_NOT_SUPPORTED -> 50
        0x5D => ERROR_NOT_FOUND,               // LDAP_CONTROL_NOT_FOUND
        0x5E | 0x5F => ERROR_MORE_DATA,        // LDAP_NO_RESULTS_RETURNED / MORE_RESULTS_TO_RETURN
        _ => ERROR_DS_GENERIC_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_error_codes() {
        assert_eq!(LdapMapErrorToWin32(0), 0);
        assert_eq!(LdapMapErrorToWin32(0x51), 1225);
        assert_eq!(LdapMapErrorToWin32(0x52), 0x52);
        assert_eq!(LdapMapErrorToWin32(0x5C), 50);
        assert_eq!(LdapGetLastError(), 0x52);
        assert_eq!(LdapMapErrorToWin32(0x5A), 8);
        assert_eq!(LdapMapErrorToWin32(0x99), 8341);
    }
}
