use crate::protocol::{
    AccessCheckReply, AccessCheckRequest, AdjustTokenPrivilegesReply,
    AdjustTokenPrivilegesRequest, AllocateLocallyUniqueIdReply, CheckTokenPrivilegesReply,
    CheckTokenPrivilegesRequest, CreateLinkedTokenReply, CreateLinkedTokenRequest,
    CreateTokenReply, CreateTokenRequest, DuplicateTokenReply, DuplicateTokenRequest,
    FilterTokenReply, FilterTokenRequest, GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ,
    GENERIC_WRITE, GenericMap, GetTokenDefaultDaclReply, GetTokenDefaultDaclRequest,
    GetTokenGroupsReply, GetTokenGroupsRequest, GetTokenInfoReply, GetTokenInfoRequest,
    GetTokenPrivilegesReply, GetTokenPrivilegesRequest, GetTokenSidReply, GetTokenSidRequest,
    HANDLE_FLAG_INHERIT, Luid, LuidAttr, OBJ_INHERIT, OPEN_TOKEN_THREAD, OpenTokenReply,
    OpenTokenRequest, RawReply, RawRequest, READ_CONTROL, STATUS_ACCESS_DENIED,
    STATUS_BAD_IMPERSONATION_LEVEL, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
    STATUS_CANT_OPEN_ANONYMOUS, STATUS_INVALID_ACL, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER, STATUS_INVALID_SECURITY_DESCR, STATUS_INVALID_SID,
    STATUS_NOT_ALL_ASSIGNED, STATUS_NO_TOKEN, STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_PRIVILEGE_NOT_HELD, STATUS_SUCCESS, SetTokenDefaultDaclReply,
    SetTokenDefaultDaclRequest, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES, TOKEN_DUPLICATE,
    TOKEN_QUERY, WRITE_DAC, decode_req, encode_reply, parse_object_attributes,
};
use crate::standalone::handle::HandleTable;
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};

pub const SE_INCREASE_QUOTA_PRIVILEGE: Luid = Luid { low_part: 5, high_part: 0 };
pub const SE_TCB_PRIVILEGE: Luid = Luid { low_part: 7, high_part: 0 };
pub const SE_SECURITY_PRIVILEGE: Luid = Luid { low_part: 8, high_part: 0 };
pub const SE_TAKE_OWNERSHIP_PRIVILEGE: Luid = Luid { low_part: 9, high_part: 0 };
pub const SE_LOAD_DRIVER_PRIVILEGE: Luid = Luid { low_part: 10, high_part: 0 };
pub const SE_SYSTEM_PROFILE_PRIVILEGE: Luid = Luid { low_part: 11, high_part: 0 };
pub const SE_SYSTEMTIME_PRIVILEGE: Luid = Luid { low_part: 12, high_part: 0 };
pub const SE_PROFILE_SINGLE_PROCESS_PRIVILEGE: Luid = Luid { low_part: 13, high_part: 0 };
pub const SE_INCREASE_BASE_PRIORITY_PRIVILEGE: Luid = Luid { low_part: 14, high_part: 0 };
pub const SE_CREATE_PAGEFILE_PRIVILEGE: Luid = Luid { low_part: 15, high_part: 0 };
pub const SE_BACKUP_PRIVILEGE: Luid = Luid { low_part: 17, high_part: 0 };
pub const SE_RESTORE_PRIVILEGE: Luid = Luid { low_part: 18, high_part: 0 };
pub const SE_SHUTDOWN_PRIVILEGE: Luid = Luid { low_part: 19, high_part: 0 };
pub const SE_DEBUG_PRIVILEGE: Luid = Luid { low_part: 20, high_part: 0 };
pub const SE_SYSTEM_ENVIRONMENT_PRIVILEGE: Luid = Luid { low_part: 22, high_part: 0 };
pub const SE_CHANGE_NOTIFY_PRIVILEGE: Luid = Luid { low_part: 23, high_part: 0 };
pub const SE_REMOTE_SHUTDOWN_PRIVILEGE: Luid = Luid { low_part: 24, high_part: 0 };
pub const SE_UNDOCK_PRIVILEGE: Luid = Luid { low_part: 25, high_part: 0 };
pub const SE_MANAGE_VOLUME_PRIVILEGE: Luid = Luid { low_part: 28, high_part: 0 };
pub const SE_IMPERSONATE_PRIVILEGE: Luid = Luid { low_part: 29, high_part: 0 };
pub const SE_CREATE_GLOBAL_PRIVILEGE: Luid = Luid { low_part: 30, high_part: 0 };

pub const SE_PRIVILEGE_ENABLED_BY_DEFAULT: u32 = 0x0000_0001;
pub const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;
pub const SE_PRIVILEGE_REMOVED: u32 = 0x0000_0004;
pub const SE_PRIVILEGE_USED_FOR_ACCESS: u32 = 0x8000_0000;

pub const SE_GROUP_MANDATORY: u32 = 0x0000_0001;
pub const SE_GROUP_ENABLED_BY_DEFAULT: u32 = 0x0000_0002;
pub const SE_GROUP_ENABLED: u32 = 0x0000_0004;
pub const SE_GROUP_OWNER: u32 = 0x0000_0008;
pub const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x0000_0010;
pub const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;

pub const SID_REVISION: u8 = 1;
pub const ACL_REVISION: u8 = 2;
pub const ACL_REVISION_DS: u8 = 4;
pub const MAX_ACL_LEN: usize = 65535;
pub const MAX_SID_LEN: usize = 8 + 255 * 4;
pub const DISABLE_MAX_PRIVILEGE: u32 = 0x0000_0001;

pub const SE_DACL_PRESENT: u32 = 0x0004;
pub const SE_SACL_PRESENT: u32 = 0x0010;
pub const SE_SELF_RELATIVE: u32 = 0x8000;

pub const ACCESS_ALLOWED_ACE_TYPE: u8 = 0x00;
pub const ACCESS_DENIED_ACE_TYPE: u8 = 0x01;
pub const SYSTEM_AUDIT_ACE_TYPE: u8 = 0x02;
pub const SYSTEM_ALARM_ACE_TYPE: u8 = 0x03;
pub const SYSTEM_MANDATORY_LABEL_ACE_TYPE: u8 = 0x11;
pub const INHERIT_ONLY_ACE: u8 = 0x08;
pub const SYSTEM_MANDATORY_LABEL_NO_WRITE_UP: u32 = 0x01;

pub const STANDARD_RIGHTS_REQUIRED: u32 = 0x000F_0000;
pub const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
pub const TOKEN_ALL_ACCESS: u32 = 0x000F_01FF;

pub const TOKEN_USER: u32 = 1;
pub const TOKEN_OWNER: u32 = 4;
pub const TOKEN_PRIMARY_GROUP: u32 = 5;

pub const SECURITY_ANONYMOUS: i32 = 0;
pub const SECURITY_IDENTIFICATION: i32 = 1;
pub const SECURITY_IMPERSONATION: i32 = 2;
pub const SECURITY_DELEGATION: i32 = 3;

pub const TOKEN_ELEVATION_TYPE_DEFAULT: i32 = 1;
pub const TOKEN_ELEVATION_TYPE_FULL: i32 = 2;
pub const TOKEN_ELEVATION_TYPE_LIMITED: i32 = 3;

pub const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
pub const STATUS_NO_IMPERSONATION_TOKEN: u32 = 0xC000_005C;
pub const STATUS_GENERIC_NOT_MAPPED: u32 = 0xC000_00E6;

const DEFAULT_SESSION_ID: u32 = 1;
const LUID_ATTR_WIRE_SIZE: usize = 12;
const SD_HEADER_SIZE: usize = 20;
const ACL_HEADER_SIZE: usize = 8;
const ACE_HEADER_SIZE: usize = 8;
const SID_HEADER_SIZE: usize = 8;

const ADMIN_PRIVILEGES: &[(Luid, bool)] = &[
    (SE_CHANGE_NOTIFY_PRIVILEGE, true),
    (SE_TCB_PRIVILEGE, false),
    (SE_SECURITY_PRIVILEGE, false),
    (SE_BACKUP_PRIVILEGE, false),
    (SE_RESTORE_PRIVILEGE, false),
    (SE_SYSTEMTIME_PRIVILEGE, false),
    (SE_SHUTDOWN_PRIVILEGE, false),
    (SE_REMOTE_SHUTDOWN_PRIVILEGE, false),
    (SE_TAKE_OWNERSHIP_PRIVILEGE, false),
    (SE_DEBUG_PRIVILEGE, false),
    (SE_SYSTEM_ENVIRONMENT_PRIVILEGE, false),
    (SE_SYSTEM_PROFILE_PRIVILEGE, false),
    (SE_PROFILE_SINGLE_PROCESS_PRIVILEGE, false),
    (SE_INCREASE_BASE_PRIORITY_PRIVILEGE, false),
    (SE_LOAD_DRIVER_PRIVILEGE, true),
    (SE_CREATE_PAGEFILE_PRIVILEGE, false),
    (SE_INCREASE_QUOTA_PRIVILEGE, false),
    (SE_UNDOCK_PRIVILEGE, false),
    (SE_MANAGE_VOLUME_PRIVILEGE, false),
    (SE_IMPERSONATE_PRIVILEGE, true),
    (SE_CREATE_GLOBAL_PRIVILEGE, true),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sid {
    pub revision: u8,
    pub id_auth: [u8; 6],
    pub sub_auth: Vec<u32>,
}

impl Sid {
    pub fn new(id_auth: [u8; 6], sub_auth: &[u32]) -> Self {
        Self {
            revision: SID_REVISION,
            id_auth,
            sub_auth: sub_auth.to_vec(),
        }
    }

    /// Mirrors Wine C `init_user_sid()` (`server/token.c:224-251`): derives domain
    /// subauthorities from the first 16 hex chars of `/etc/machine-id` and `getuid()`.
    pub fn local_user() -> Self {
        static SUBS: std::sync::OnceLock<(u32, u32, u32)> = std::sync::OnceLock::new();
        let &(sub1, sub2, uid) = SUBS.get_or_init(|| {
            let mut s1 = 0u32;
            let mut s2 = 0u32;
            if let Ok(text) = std::fs::read_to_string("/etc/machine-id") {
                let hex: String = text.trim().chars().take(16).collect();
                if hex.len() == 16
                    && let Ok(id) = u64::from_str_radix(&hex, 16)
                {
                    s1 = (id >> 32) as u32;
                    s2 = (id & 0xFFFF_FFFF) as u32;
                }
            }
            (s1, s2, unsafe { libc::getuid() })
        });
        Self::new([0, 0, 0, 0, 0, 5], &[21, sub1, sub2, uid, 1000])
    }

    pub fn builtin_admins() -> Self {
        Self::new([0, 0, 0, 0, 0, 5], &[32, 544])
    }

    pub fn builtin_users() -> Self {
        Self::new([0, 0, 0, 0, 0, 5], &[32, 545])
    }

    pub fn domain_users() -> Self {
        Self::new([0, 0, 0, 0, 0, 5], &[21, 0, 0, 0, 513])
    }

    pub fn world() -> Self {
        Self::new([0, 0, 0, 0, 0, 1], &[0])
    }

    pub fn local() -> Self {
        Self::new([0, 0, 0, 0, 0, 2], &[0])
    }

    pub fn interactive() -> Self {
        Self::new([0, 0, 0, 0, 0, 5], &[4])
    }

    pub fn authenticated_user() -> Self {
        Self::new([0, 0, 0, 0, 0, 5], &[11])
    }

    pub fn local_system() -> Self {
        Self::new([0, 0, 0, 0, 0, 5], &[18])
    }

    pub fn logon_sid() -> Self {
        Self::new([0, 0, 0, 0, 0, 5], &[5, 0, 0])
    }

    pub fn high_label() -> Self {
        Self::new([0, 0, 0, 0, 0, 16], &[0x3000])
    }

    pub fn byte_len(&self) -> usize {
        SID_HEADER_SIZE + self.sub_auth.len() * 4
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.byte_len());
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        assert!(self.sub_auth.len() <= u8::MAX as usize);
        out.push(self.revision);
        out.push(self.sub_auth.len() as u8);
        out.extend_from_slice(&self.id_auth);
        for &sub in &self.sub_auth {
            out.extend_from_slice(&sub.to_ne_bytes());
        }
    }

    pub fn parse(data: &[u8]) -> Option<(Self, usize)> {
        if data.len() < SID_HEADER_SIZE {
            return None;
        }
        let revision = data[0];
        if revision != SID_REVISION {
            return None;
        }
        let sub_count = data[1] as usize;
        let len = SID_HEADER_SIZE + sub_count * 4;
        if len > data.len() {
            return None;
        }
        let mut id_auth = [0u8; 6];
        id_auth.copy_from_slice(&data[2..8]);
        let mut sub_auth = Vec::with_capacity(sub_count);
        for i in 0..sub_count {
            let off = SID_HEADER_SIZE + i * 4;
            sub_auth.push(u32::from_ne_bytes([
                data[off],
                data[off + 1],
                data[off + 2],
                data[off + 3],
            ]));
        }
        Some((
            Self {
                revision,
                id_auth,
                sub_auth,
            },
            len,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    pub ace_type: u8,
    pub flags: u8,
    pub mask: u32,
    pub sid: Sid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenGroup {
    pub sid: Sid,
    pub attrs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenPrivilege {
    pub luid: Luid,
    pub enabled: bool,
    pub enabled_by_default: bool,
}

impl TokenPrivilege {
    fn to_luid_attr(&self) -> LuidAttr {
        let attrs = (if self.enabled { SE_PRIVILEGE_ENABLED } else { 0 })
            | (if self.enabled_by_default {
                SE_PRIVILEGE_ENABLED_BY_DEFAULT
            } else {
                0
            });
        LuidAttr {
            luid: self.luid,
            attrs,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Token {
    pub token_id: Luid,
    pub modified_id: Luid,
    pub user: Sid,
    pub groups: Vec<TokenGroup>,
    pub owner_idx: usize,
    pub primary_group_idx: usize,
    pub privileges: Vec<TokenPrivilege>,
    pub primary: bool,
    pub session_id: u32,
    pub default_dacl: Option<Vec<u8>>,
    pub impersonation_level: i32,
    pub elevation: i32,
    pub label_sd: Option<Vec<u8>>,
}

impl Token {
    pub fn sid_present(&self, sid: &Sid, deny: bool) -> bool {
        if &self.user == sid {
            return true;
        }
        for group in &self.groups {
            // Windows semantics: SE_GROUP_USE_FOR_DENY_ONLY groups still match
            // ACCESS_DENIED ACEs even after filter_token clears SE_GROUP_ENABLED.
            if deny {
                if (group.attrs & (SE_GROUP_ENABLED | SE_GROUP_USE_FOR_DENY_ONLY)) == 0 {
                    continue;
                }
            } else if (group.attrs & SE_GROUP_ENABLED) == 0
                || (group.attrs & SE_GROUP_USE_FOR_DENY_ONLY) != 0
            {
                continue;
            }
            if &group.sid == sid {
                return true;
            }
        }
        false
    }

    pub fn check_privileges(
        &self,
        all_required: bool,
        req_privs: &[LuidAttr],
    ) -> (bool, Vec<LuidAttr>) {
        let mut enabled_count = 0usize;
        let mut used = Vec::with_capacity(req_privs.len());
        for req in req_privs {
            let mut out = *req;
            if let Some(p) = self.privileges.iter().find(|p| p.luid == req.luid && p.enabled) {
                let _ = p;
                enabled_count += 1;
                out.attrs |= SE_PRIVILEGE_USED_FOR_ACCESS;
            }
            used.push(out);
        }
        let ok = if all_required {
            enabled_count == req_privs.len()
        } else {
            enabled_count > 0
        };
        (ok, used)
    }
}

pub fn encode_acl(aces: &[Ace]) -> Vec<u8> {
    let total_size: usize = ACL_HEADER_SIZE
        + aces
            .iter()
            .map(|a| ACE_HEADER_SIZE + a.sid.byte_len())
            .sum::<usize>();
    assert!(total_size <= MAX_ACL_LEN && aces.len() <= u16::MAX as usize);
    let mut out = Vec::with_capacity(total_size);
    out.push(ACL_REVISION);
    out.push(0); // pad1
    out.extend_from_slice(&(total_size as u16).to_ne_bytes());
    out.extend_from_slice(&(aces.len() as u16).to_ne_bytes());
    out.extend_from_slice(&0u16.to_ne_bytes()); // pad2
    for ace in aces {
        let ace_size = (ACE_HEADER_SIZE + ace.sid.byte_len()) as u16;
        out.push(ace.ace_type);
        out.push(ace.flags);
        out.extend_from_slice(&ace_size.to_ne_bytes());
        out.extend_from_slice(&ace.mask.to_ne_bytes());
        ace.sid.encode_into(&mut out);
    }
    out
}

pub fn encode_sd(
    control: u32,
    owner: Option<&Sid>,
    group: Option<&Sid>,
    sacl: Option<&[u8]>,
    dacl: Option<&[u8]>,
) -> Vec<u8> {
    let owner_len = owner.map_or(0, Sid::byte_len);
    let group_len = group.map_or(0, Sid::byte_len);
    let sacl_len = sacl.map_or(0, |b| b.len());
    let dacl_len = dacl.map_or(0, |b| b.len());
    let mut out = Vec::with_capacity(SD_HEADER_SIZE + owner_len + group_len + sacl_len + dacl_len);
    out.extend_from_slice(&control.to_ne_bytes());
    out.extend_from_slice(&(owner_len as u32).to_ne_bytes());
    out.extend_from_slice(&(group_len as u32).to_ne_bytes());
    out.extend_from_slice(&(sacl_len as u32).to_ne_bytes());
    out.extend_from_slice(&(dacl_len as u32).to_ne_bytes());
    if let Some(s) = owner {
        s.encode_into(&mut out);
    }
    if let Some(s) = group {
        s.encode_into(&mut out);
    }
    if let Some(b) = sacl {
        out.extend_from_slice(b);
    }
    if let Some(b) = dacl {
        out.extend_from_slice(b);
    }
    out
}

fn parse_acl_aces(data: &[u8]) -> Option<Vec<Ace>> {
    if data.len() < ACL_HEADER_SIZE || data.len() > MAX_ACL_LEN {
        return None;
    }
    let revision = data[0];
    if revision != ACL_REVISION && revision != ACL_REVISION_DS {
        return None;
    }
    let acl_size = u16::from_ne_bytes([data[2], data[3]]) as usize;
    if acl_size < ACL_HEADER_SIZE || acl_size > data.len() {
        return None;
    }
    let count = u16::from_ne_bytes([data[4], data[5]]) as usize;
    let mut rem = acl_size - ACL_HEADER_SIZE;
    let mut off = ACL_HEADER_SIZE;
    let mut aces = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        if rem < ACE_HEADER_SIZE {
            return None;
        }
        let ace_type = data[off];
        let flags = data[off + 1];
        let ace_size = u16::from_ne_bytes([data[off + 2], data[off + 3]]) as usize;
        let mask = u32::from_ne_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]]);
        if ace_size < ACE_HEADER_SIZE || ace_size > rem {
            return None;
        }
        if !matches!(
            ace_type,
            ACCESS_ALLOWED_ACE_TYPE
                | ACCESS_DENIED_ACE_TYPE
                | SYSTEM_AUDIT_ACE_TYPE
                | SYSTEM_ALARM_ACE_TYPE
                | SYSTEM_MANDATORY_LABEL_ACE_TYPE
        ) {
            return None;
        }
        let (sid, _) = Sid::parse(&data[off + ACE_HEADER_SIZE..off + ace_size])?;
        aces.push(Ace {
            ace_type,
            flags,
            mask,
            sid,
        });
        rem -= ace_size;
        off += ace_size;
    }
    Some(aces)
}

pub fn acl_is_valid(data: &[u8]) -> bool {
    parse_acl_aces(data).is_some()
}

struct ParsedSd {
    control: u32,
    owner: Option<Sid>,
    group: Option<Sid>,
    dacl: Option<Vec<Ace>>,
}

fn parse_sd(data: &[u8]) -> Option<ParsedSd> {
    if data.len() < SD_HEADER_SIZE {
        return None;
    }
    let read_u32 = |off: usize| u32::from_ne_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
    let control = read_u32(0);
    let owner_len = read_u32(4) as usize;
    let group_len = read_u32(8) as usize;
    let sacl_len = read_u32(12) as usize;
    let dacl_len = read_u32(16) as usize;

    let mut off = SD_HEADER_SIZE;
    if owner_len > MAX_SID_LEN || off.checked_add(owner_len)? > data.len() {
        return None;
    }
    let owner = if owner_len > 0 {
        let (s, consumed) = Sid::parse(&data[off..off + owner_len])?;
        if consumed != owner_len {
            return None;
        }
        Some(s)
    } else {
        None
    };
    off += owner_len;

    if group_len > MAX_SID_LEN || off.checked_add(group_len)? > data.len() {
        return None;
    }
    let group = if group_len > 0 {
        let (s, consumed) = Sid::parse(&data[off..off + group_len])?;
        if consumed != group_len {
            return None;
        }
        Some(s)
    } else {
        None
    };
    off += group_len;

    if sacl_len > MAX_ACL_LEN || off.checked_add(sacl_len)? > data.len() {
        return None;
    }
    if sacl_len > 0 && !acl_is_valid(&data[off..off + sacl_len]) {
        return None;
    }
    off += sacl_len;

    if dacl_len > MAX_ACL_LEN || off.checked_add(dacl_len)? > data.len() {
        return None;
    }
    let dacl = if dacl_len > 0 {
        Some(parse_acl_aces(&data[off..off + dacl_len])?)
    } else {
        None
    };

    Some(ParsedSd {
        control,
        owner,
        group,
        dacl,
    })
}

fn create_default_dacl(user: &Sid) -> Vec<u8> {
    encode_acl(&[
        Ace {
            ace_type: ACCESS_ALLOWED_ACE_TYPE,
            flags: 0,
            mask: GENERIC_ALL,
            sid: Sid::local_system(),
        },
        Ace {
            ace_type: ACCESS_ALLOWED_ACE_TYPE,
            flags: 0,
            mask: GENERIC_ALL,
            sid: user.clone(),
        },
    ])
}

fn create_security_label_sd(label_sid: &Sid) -> Vec<u8> {
    let sacl = encode_acl(&[Ace {
        ace_type: SYSTEM_MANDATORY_LABEL_ACE_TYPE,
        flags: 0,
        mask: SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
        sid: label_sid.clone(),
    }]);
    encode_sd(SE_SACL_PRESENT, None, None, Some(&sacl), None)
}

fn map_generic_mask(mut access: u32, mapping: &GenericMap) -> u32 {
    if (access & GENERIC_READ) != 0 {
        access |= mapping.read;
    }
    if (access & GENERIC_WRITE) != 0 {
        access |= mapping.write;
    }
    if (access & GENERIC_EXECUTE) != 0 {
        access |= mapping.exec;
    }
    if (access & GENERIC_ALL) != 0 {
        access |= mapping.all;
    }
    access & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL)
}

fn token_access_check(
    token: &Token,
    sd: &ParsedSd,
    desired_access: u32,
    mapping: &GenericMap,
) -> (u32, u32, u32, Vec<LuidAttr>) {
    if (desired_access & (GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL)) != 0 {
        return (STATUS_GENERIC_NOT_MAPPED, 0, 0, Vec::new());
    }
    let Some(owner) = sd.owner.as_ref() else {
        return (STATUS_INVALID_SECURITY_DESCR, 0, 0, Vec::new());
    };
    if sd.group.is_none() {
        return (STATUS_INVALID_SECURITY_DESCR, 0, 0, Vec::new());
    }

    let mut current_access = 0u32;
    let mut denied_access = 0u32;
    let mut used_privs = Vec::new();
    let explicit_desired = desired_access & !MAXIMUM_ALLOWED;

    // ACCESS_SYSTEM_SECURITY always requires SeSecurityPrivilege, even for a NULL/absent DACL.
    if (desired_access & ACCESS_SYSTEM_SECURITY) != 0 {
        let sec_req = [LuidAttr {
            luid: SE_SECURITY_PRIVILEGE,
            attrs: 0,
        }];
        let (has_sec, ret_privs) = token.check_privileges(true, &sec_req);
        if has_sec {
            used_privs = ret_privs;
            current_access |= ACCESS_SYSTEM_SECURITY;
            if desired_access == current_access {
                return (STATUS_SUCCESS, current_access, STATUS_SUCCESS, used_privs);
            }
        } else {
            return (STATUS_SUCCESS, 0, STATUS_PRIVILEGE_NOT_HELD, Vec::new());
        }
    }

    let dacl_present = (sd.control & SE_DACL_PRESENT) != 0;
    let Some(dacl) = sd.dacl.as_ref().filter(|_| dacl_present) else {
        let granted = if (desired_access & MAXIMUM_ALLOWED) != 0 {
            mapping.all | current_access | explicit_desired
        } else {
            desired_access
        };
        return (STATUS_SUCCESS, granted, STATUS_SUCCESS, used_privs);
    };

    // NT object ownership grants only READ_CONTROL | WRITE_DAC (never DELETE/WRITE_OWNER/SYNCHRONIZE).
    if token.sid_present(owner, false) {
        current_access |= READ_CONTROL | WRITE_DAC;
    }

    for ace in dacl {
        if (ace.flags & INHERIT_ONLY_ACE) != 0 {
            continue;
        }
        match ace.ace_type {
            ACCESS_DENIED_ACE_TYPE => {
                if token.sid_present(&ace.sid, true) {
                    let access = map_generic_mask(ace.mask, mapping);
                    denied_access |= access & !current_access;
                    if (desired_access & MAXIMUM_ALLOWED) == 0 && (desired_access & denied_access) != 0
                    {
                        break;
                    }
                }
            }
            ACCESS_ALLOWED_ACE_TYPE if token.sid_present(&ace.sid, false) => {
                let access = map_generic_mask(ace.mask, mapping);
                current_access |= access & !denied_access;
            }
            _ => {}
        }
    }

    if desired_access == 0 {
        return (STATUS_SUCCESS, 0, STATUS_SUCCESS, used_privs);
    }

    let (granted, access_status) = if (desired_access & MAXIMUM_ALLOWED) != 0 {
        let allowed = current_access & !denied_access;
        if allowed != 0 && (allowed & explicit_desired) == explicit_desired {
            (allowed, STATUS_SUCCESS)
        } else {
            (0, STATUS_ACCESS_DENIED)
        }
    } else if (current_access & desired_access) == desired_access {
        (desired_access, STATUS_SUCCESS)
    } else {
        (0, STATUS_ACCESS_DENIED)
    };
    (STATUS_SUCCESS, granted, access_status, used_privs)
}

fn encode_luid_attrs(items: &[LuidAttr]) -> Vec<u8> {
    let mut out = Vec::with_capacity(items.len() * LUID_ATTR_WIRE_SIZE);
    for item in items {
        out.extend_from_slice(&item.luid.low_part.to_ne_bytes());
        out.extend_from_slice(&item.luid.high_part.to_ne_bytes());
        out.extend_from_slice(&item.attrs.to_ne_bytes());
    }
    out
}

fn decode_luid_attrs(data: &[u8]) -> Vec<LuidAttr> {
    let count = data.len() / LUID_ATTR_WIRE_SIZE;
    let mut out = Vec::with_capacity(count);
    for c in data[..count * LUID_ATTR_WIRE_SIZE]
        .as_chunks::<LUID_ATTR_WIRE_SIZE>()
        .0
    {
        out.push(LuidAttr {
            luid: Luid {
                low_part: u32::from_ne_bytes([c[0], c[1], c[2], c[3]]),
                high_part: i32::from_ne_bytes([c[4], c[5], c[6], c[7]]),
            },
            attrs: u32::from_ne_bytes([c[8], c[9], c[10], c[11]]),
        });
    }
    out
}

fn err_reply(status: u32) -> RawReply {
    let mut reply = RawReply::zeroed();
    reply.set_error(status);
    reply
}

fn resolve_token_handle_with_pseudo(
    objects: &ObjectStore,
    handles: &HandleTable,
    handle: u32,
    access: u32,
    pseudo: Option<(ObjectId, u32)>,
) -> Result<(usize, u32), u32> {
    if let Some((obj, pseudo_access)) = pseudo {
        let hdr = objects.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::Token(token_idx) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        let capped = pseudo_access & ObjectTypeId::Token.valid_access();
        if (capped & access) != access {
            return Err(STATUS_ACCESS_DENIED);
        }
        return Ok((token_idx, capped));
    }
    resolve_token_handle(objects, handles, handle, access)
}

fn resolve_token_handle(
    objects: &ObjectStore,
    handles: &HandleTable,
    handle: u32,
    access: u32,
) -> Result<(usize, u32), u32> {
    let entry = handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?;
    let hdr = objects.get(entry.obj).ok_or(STATUS_INVALID_HANDLE)?;
    let ObjectKind::Token(token_idx) = hdr.kind else {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    };
    if (entry.access & access) != access {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok((token_idx, entry.access))
}

pub struct TokenStore {
    tokens: Vec<Option<Token>>,
    freelist: Vec<usize>,
    prev_luid_value: Luid,
}

impl Default for TokenStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenStore {
    pub fn new() -> Self {
        Self {
            tokens: Vec::new(),
            freelist: Vec::new(),
            prev_luid_value: Luid {
                low_part: 1000,
                high_part: 0,
            },
        }
    }

    pub fn allocate_luid(&mut self) -> Luid {
        let next_low = self.prev_luid_value.low_part.wrapping_add(1);
        self.prev_luid_value.low_part = next_low;
        if next_low == 0 {
            self.prev_luid_value.high_part = self.prev_luid_value.high_part.wrapping_add(1);
        }
        self.prev_luid_value
    }

    fn insert_token(&mut self, token: Token) -> usize {
        if let Some(idx) = self.freelist.pop() {
            self.tokens[idx] = Some(token);
            idx
        } else {
            let idx = self.tokens.len();
            self.tokens.push(Some(token));
            idx
        }
    }

    fn alloc_new_token_handle(
        &mut self,
        objects: &mut ObjectStore,
        handles: &mut HandleTable,
        token_idx: usize,
        access: u32,
        flags: u32,
        sd: Vec<u8>,
    ) -> Result<u32, u32> {
        let obj = objects.insert(ObjectKind::Token(token_idx), ObjectTypeId::Token, false, sd);
        match handles.alloc(obj, access, flags) {
            Ok(h) => {
                objects.grab_for_handle(obj);
                objects.release(obj);
                Ok(h)
            }
            Err(status) => {
                objects.release(obj);
                self.remove(token_idx);
                Err(status)
            }
        }
    }

    pub fn create_default_admin_token(&mut self) -> usize {
        self.create_admin_token(true, -1, TOKEN_ELEVATION_TYPE_DEFAULT, DEFAULT_SESSION_ID)
    }

    pub fn duplicate_primary(&mut self, src_idx: usize) -> Result<usize, u32> {
        self.duplicate_token_inner(src_idx, true, 0, false, &[], &[])
    }

    pub fn create_admin_token(
        &mut self,
        primary: bool,
        impersonation_level: i32,
        elevation: i32,
        session_id: u32,
    ) -> usize {
        let token_id = self.allocate_luid();
        let modified_id = self.allocate_luid();
        let std_grp = SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_MANDATORY;
        let groups = vec![
            TokenGroup { sid: Sid::world(), attrs: std_grp },
            TokenGroup { sid: Sid::local(), attrs: std_grp },
            TokenGroup { sid: Sid::interactive(), attrs: std_grp },
            TokenGroup { sid: Sid::authenticated_user(), attrs: std_grp },
            TokenGroup { sid: Sid::domain_users(), attrs: std_grp | SE_GROUP_OWNER },
            TokenGroup { sid: Sid::builtin_admins(), attrs: std_grp | SE_GROUP_OWNER },
            TokenGroup { sid: Sid::builtin_users(), attrs: std_grp },
            TokenGroup { sid: Sid::logon_sid(), attrs: std_grp | SE_GROUP_LOGON_ID },
        ];
        let privileges = ADMIN_PRIVILEGES
            .iter()
            .map(|&(luid, enabled)| TokenPrivilege {
                luid,
                enabled,
                enabled_by_default: enabled,
            })
            .collect();
        let token = Token {
            token_id,
            modified_id,
            user: Sid::local_user(),
            groups,
            owner_idx: 4,
            primary_group_idx: 4,
            privileges,
            primary,
            session_id,
            default_dacl: Some(create_default_dacl(&Sid::domain_users())),
            impersonation_level: if primary { -1 } else { impersonation_level },
            elevation,
            label_sd: Some(create_security_label_sd(&Sid::high_label())),
        };
        self.insert_token(token)
    }

    #[allow(clippy::too_many_arguments)]
    fn duplicate_token_inner(
        &mut self,
        src_idx: usize,
        primary: bool,
        impersonation_level: i32,
        disable_max_privilege: bool,
        remove_privs: &[LuidAttr],
        remove_groups: &[Sid],
    ) -> Result<usize, u32> {
        let src = self.get(src_idx).ok_or(STATUS_INVALID_HANDLE)?.clone();
        if !primary
            && (!(SECURITY_ANONYMOUS..=SECURITY_DELEGATION).contains(&impersonation_level)
                || (!src.primary && impersonation_level > src.impersonation_level))
        {
            return Err(STATUS_BAD_IMPERSONATION_LEVEL);
        }
        let token_id = self.allocate_luid();
        let modified_id = if primary || impersonation_level == src.impersonation_level {
            src.modified_id
        } else {
            self.allocate_luid()
        };
        let groups = src
            .groups
            .into_iter()
            .map(|mut g| {
                if remove_groups.iter().any(|rg| rg == &g.sid) {
                    g.attrs &= !(SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT);
                    g.attrs |= SE_GROUP_USE_FOR_DENY_ONLY;
                }
                g
            })
            .collect();
        let privileges = src
            .privileges
            .into_iter()
            .filter(|p| {
                if disable_max_privilege && p.luid != SE_CHANGE_NOTIFY_PRIVILEGE {
                    return false;
                }
                !remove_privs.iter().any(|rp| rp.luid == p.luid)
            })
            .map(|p| TokenPrivilege {
                luid: p.luid,
                enabled: p.enabled,
                enabled_by_default: p.enabled,
            })
            .collect();
        let new_tok = Token {
            token_id,
            modified_id,
            user: src.user,
            groups,
            owner_idx: src.primary_group_idx,
            primary_group_idx: src.primary_group_idx,
            privileges,
            primary,
            session_id: src.session_id,
            default_dacl: src.default_dacl,
            impersonation_level: if primary { -1 } else { impersonation_level },
            elevation: src.elevation,
            label_sd: src.label_sd,
        };
        Ok(self.insert_token(new_tok))
    }

    pub fn get(&self, id: usize) -> Option<&Token> {
        self.tokens.get(id)?.as_ref()
    }

    pub fn get_mut(&mut self, id: usize) -> Option<&mut Token> {
        self.tokens.get_mut(id)?.as_mut()
    }

    pub fn remove(&mut self, id: usize) -> Option<Token> {
        let tok = self.tokens.get_mut(id)?.take()?;
        self.freelist.push(id);
        Some(tok)
    }

    pub fn handle_allocate_locally_unique_id(&mut self, _req: &RawRequest) -> RawReply {
        let luid = self.allocate_luid();
        encode_reply(
            &AllocateLocallyUniqueIdReply {
                luid,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_create_token(
        &mut self,
        objects: &mut ObjectStore,
        handles: &mut HandleTable,
        req: &RawRequest,
    ) -> RawReply {
        let body: CreateTokenRequest = decode_req(req);
        let (objattr, sd, _name, after) = match parse_object_attributes(&req.data) {
            Ok(parsed) => parsed,
            Err(status) => return err_reply(status),
        };
        let primary = body.primary != 0;
        if !primary && !(SECURITY_ANONYMOUS..=SECURITY_DELEGATION).contains(&body.impersonation_level)
        {
            return err_reply(STATUS_BAD_IMPERSONATION_LEVEL);
        }
        let Some((user, user_len)) = Sid::parse(after) else {
            return err_reply(STATUS_INVALID_PARAMETER);
        };
        if body.group_count < 0 || body.priv_count < 0 {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        if body.primary_group < 0 || body.primary_group >= body.group_count {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        let group_count = body.group_count as usize;
        let priv_count = body.priv_count as usize;
        let rest = &after[user_len..];
        let Some(attrs_bytes) = group_count.checked_mul(4) else {
            return err_reply(STATUS_INVALID_PARAMETER);
        };
        if rest.len() < attrs_bytes {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        let mut groups = Vec::with_capacity(group_count);
        let mut sid_off = attrs_bytes;
        for i in 0..group_count {
            let ao = i * 4;
            let attrs = u32::from_ne_bytes([rest[ao], rest[ao + 1], rest[ao + 2], rest[ao + 3]]);
            let Some((sid, slen)) = Sid::parse(&rest[sid_off..]) else {
                return err_reply(STATUS_INVALID_PARAMETER);
            };
            groups.push(TokenGroup { sid, attrs });
            sid_off += slen;
        }
        let priv_rest = &rest[sid_off..];
        let Some(priv_bytes) = priv_count.checked_mul(LUID_ATTR_WIRE_SIZE) else {
            return err_reply(STATUS_INVALID_PARAMETER);
        };
        if priv_rest.len() < priv_bytes {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        let privileges = decode_luid_attrs(&priv_rest[..priv_bytes])
            .into_iter()
            .map(|p| {
                let enabled = (p.attrs & SE_PRIVILEGE_ENABLED) != 0;
                TokenPrivilege {
                    luid: p.luid,
                    enabled,
                    enabled_by_default: enabled,
                }
            })
            .collect();
        let dacl_rest = &priv_rest[priv_bytes..];
        let default_dacl = if !dacl_rest.is_empty() {
            if !acl_is_valid(dacl_rest) {
                return err_reply(STATUS_INVALID_ACL);
            }
            Some(dacl_rest.to_vec())
        } else {
            None
        };

        let token_id = if body.token_id.low_part != 0 || body.token_id.high_part != 0 {
            body.token_id
        } else {
            self.allocate_luid()
        };
        let modified_id = self.allocate_luid();
        let primary_group_idx = body.primary_group as usize;
        let token = Token {
            token_id,
            modified_id,
            user,
            groups,
            owner_idx: primary_group_idx,
            primary_group_idx,
            privileges,
            primary,
            session_id: DEFAULT_SESSION_ID,
            default_dacl,
            impersonation_level: if primary { -1 } else { body.impersonation_level },
            elevation: 0,
            label_sd: None,
        };
        let token_idx = self.insert_token(token);
        let mapped_access = ObjectTypeId::Token.map_access(body.access);
        let flags = if (objattr.attributes & OBJ_INHERIT) != 0 {
            HANDLE_FLAG_INHERIT
        } else {
            0
        };
        match self.alloc_new_token_handle(
            objects,
            handles,
            token_idx,
            mapped_access,
            flags,
            sd.to_vec(),
        ) {
            Ok(h) => encode_reply(
                &CreateTokenReply {
                    token: h,
                    ..Default::default()
                },
                Vec::new(),
            ),
            Err(status) => err_reply(status),
        }
    }

    pub fn handle_open_token(
        &self,
        objects: &mut ObjectStore,
        handles: &mut HandleTable,
        req: &RawRequest,
        target_token: Result<Option<ObjectId>, u32>,
    ) -> RawReply {
        let body: OpenTokenRequest = decode_req(req);
        let tok_obj = match target_token {
            Ok(Some(obj)) => obj,
            Ok(None) => return err_reply(STATUS_NO_TOKEN),
            Err(status) => return err_reply(status),
        };
        let Some(hdr) = objects.get(tok_obj) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let ObjectKind::Token(tok_idx) = hdr.kind else {
            return err_reply(STATUS_OBJECT_TYPE_MISMATCH);
        };
        let Some(tok) = self.get(tok_idx) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        if (body.flags & OPEN_TOKEN_THREAD) != 0
            && !tok.primary
            && tok.impersonation_level <= SECURITY_ANONYMOUS
        {
            return err_reply(STATUS_CANT_OPEN_ANONYMOUS);
        }
        let mapped_access = ObjectTypeId::Token.map_access(body.access);
        let flags = if (body.attributes & OBJ_INHERIT) != 0 {
            HANDLE_FLAG_INHERIT
        } else {
            0
        };
        match handles.alloc(tok_obj, mapped_access, flags) {
            Ok(h) => {
                objects.grab_for_handle(tok_obj);
                encode_reply(
                    &OpenTokenReply {
                        token: h,
                        ..Default::default()
                    },
                    Vec::new(),
                )
            }
            Err(status) => err_reply(status),
        }
    }

    pub fn handle_adjust_token_privileges(
        &mut self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
    ) -> RawReply {
        self.handle_adjust_token_privileges_with_pseudo(objects, handles, req, None)
    }

    pub fn handle_adjust_token_privileges_with_pseudo(
        &mut self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
        pseudo: Option<(ObjectId, u32)>,
    ) -> RawReply {
        let body: AdjustTokenPrivilegesRequest = decode_req(req);
        let mut needed = TOKEN_ADJUST_PRIVILEGES;
        if body.get_modified_state != 0 {
            needed |= TOKEN_QUERY;
        }
        let (tok_idx, _) =
            match resolve_token_handle_with_pseudo(objects, handles, body.handle, needed, pseudo) {
                Ok(v) => v,
                Err(status) => return err_reply(status),
            };
        let want_saved = body.get_modified_state != 0;
        let mut saved = Vec::new();
        let mut status = STATUS_SUCCESS;

        // First compute exact modified-privilege count against a scratch snapshot so
        // STATUS_BUFFER_TOO_SMALL probes (e.g. reply_max_size = 0) never mutate the token.
        let mut staged = match self.get(tok_idx) {
            Some(tok) => tok.privileges.clone(),
            None => return err_reply(STATUS_INVALID_HANDLE),
        };

        if body.disable_all != 0 {
            for p in &mut staged {
                if p.enabled {
                    if want_saved {
                        saved.push(p.to_luid_attr());
                    }
                    p.enabled = false;
                }
            }
        } else {
            for req_p in decode_luid_attrs(&req.data) {
                let Some(pos) = staged.iter().position(|p| p.luid == req_p.luid) else {
                    status = STATUS_NOT_ALL_ASSIGNED;
                    continue;
                };
                if (req_p.attrs & SE_PRIVILEGE_REMOVED) != 0 {
                    if want_saved {
                        saved.push(staged[pos].to_luid_attr());
                    }
                    staged.remove(pos);
                } else {
                    let new_enabled = (req_p.attrs & SE_PRIVILEGE_ENABLED) != 0;
                    if staged[pos].enabled != new_enabled {
                        if want_saved {
                            saved.push(staged[pos].to_luid_attr());
                        }
                        staged[pos].enabled = new_enabled;
                    }
                }
            }
        }

        let needed_len = (saved.len() * LUID_ATTR_WIRE_SIZE) as u32;
        if want_saved && needed_len as usize > req.reply_max_size() as usize {
            let mut reply = encode_reply(
                &AdjustTokenPrivilegesReply {
                    len: needed_len,
                    ..Default::default()
                },
                Vec::new(),
            );
            reply.set_error(STATUS_BUFFER_TOO_SMALL);
            return reply;
        }

        let new_modified_id = self.allocate_luid();
        let tok = self.get_mut(tok_idx).expect("token verified above");
        tok.modified_id = new_modified_id;
        tok.privileges = staged;

        let data = encode_luid_attrs(&saved);
        let mut reply = encode_reply(
            &AdjustTokenPrivilegesReply {
                len: needed_len,
                ..Default::default()
            },
            data,
        );
        reply.set_error(status);
        reply
    }

    pub fn handle_get_token_privileges(
        &self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
    ) -> RawReply {
        self.handle_get_token_privileges_with_pseudo(objects, handles, req, None)
    }

    pub fn handle_get_token_privileges_with_pseudo(
        &self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
        pseudo: Option<(ObjectId, u32)>,
    ) -> RawReply {
        let body: GetTokenPrivilegesRequest = decode_req(req);
        let (tok_idx, _) = match resolve_token_handle_with_pseudo(
            objects,
            handles,
            body.handle,
            TOKEN_QUERY,
            pseudo,
        ) {
            Ok(v) => v,
            Err(status) => return err_reply(status),
        };
        let Some(tok) = self.get(tok_idx) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let len = (tok.privileges.len() * LUID_ATTR_WIRE_SIZE) as u32;
        if (len as usize) <= req.reply_max_size() as usize {
            let items: Vec<LuidAttr> = tok.privileges.iter().map(TokenPrivilege::to_luid_attr).collect();
            encode_reply(
                &GetTokenPrivilegesReply {
                    len,
                    ..Default::default()
                },
                encode_luid_attrs(&items),
            )
        } else {
            let mut reply = encode_reply(
                &GetTokenPrivilegesReply {
                    len,
                    ..Default::default()
                },
                Vec::new(),
            );
            reply.set_error(STATUS_BUFFER_TOO_SMALL);
            reply
        }
    }

    pub fn handle_check_token_privileges(
        &self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
    ) -> RawReply {
        self.handle_check_token_privileges_with_pseudo(objects, handles, req, None)
    }

    pub fn handle_check_token_privileges_with_pseudo(
        &self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
        pseudo: Option<(ObjectId, u32)>,
    ) -> RawReply {
        let body: CheckTokenPrivilegesRequest = decode_req(req);
        let (tok_idx, _) = match resolve_token_handle_with_pseudo(
            objects,
            handles,
            body.handle,
            TOKEN_QUERY,
            pseudo,
        ) {
            Ok(v) => v,
            Err(status) => return err_reply(status),
        };
        let Some(tok) = self.get(tok_idx) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        if !tok.primary && tok.impersonation_level <= SECURITY_ANONYMOUS {
            return err_reply(STATUS_BAD_IMPERSONATION_LEVEL);
        }
        let req_privs = decode_luid_attrs(&req.data);
        if (req.reply_max_size() as usize) < req_privs.len() * LUID_ATTR_WIRE_SIZE {
            return err_reply(STATUS_BUFFER_OVERFLOW);
        }
        let (has_privs, used) = tok.check_privileges(body.all_required != 0, &req_privs);
        encode_reply(
            &CheckTokenPrivilegesReply {
                has_privileges: i32::from(has_privs),
                ..Default::default()
            },
            encode_luid_attrs(&used),
        )
    }

    pub fn handle_duplicate_token(
        &mut self,
        objects: &mut ObjectStore,
        handles: &mut HandleTable,
        req: &RawRequest,
    ) -> RawReply {
        self.handle_duplicate_token_with_pseudo(objects, handles, req, None)
    }

    pub fn handle_duplicate_token_with_pseudo(
        &mut self,
        objects: &mut ObjectStore,
        handles: &mut HandleTable,
        req: &RawRequest,
        pseudo: Option<(ObjectId, u32)>,
    ) -> RawReply {
        let body: DuplicateTokenRequest = decode_req(req);
        let (objattr, sd, _name, _after) = match parse_object_attributes(&req.data) {
            Ok(parsed) => parsed,
            Err(status) => return err_reply(status),
        };
        let (src_idx, src_access) = match resolve_token_handle_with_pseudo(
            objects,
            handles,
            body.handle,
            TOKEN_DUPLICATE,
            pseudo,
        ) {
            Ok(v) => v,
            Err(status) => return err_reply(status),
        };
        let new_idx = match self.duplicate_token_inner(
            src_idx,
            body.primary != 0,
            body.impersonation_level,
            false,
            &[],
            &[],
        ) {
            Ok(i) => i,
            Err(status) => return err_reply(status),
        };
        let access = if body.access != 0 {
            ObjectTypeId::Token.map_access(body.access) & ObjectTypeId::Token.valid_access()
        } else {
            src_access & ObjectTypeId::Token.valid_access()
        };
        let flags = if (objattr.attributes & OBJ_INHERIT) != 0 {
            HANDLE_FLAG_INHERIT
        } else {
            0
        };
        match self.alloc_new_token_handle(objects, handles, new_idx, access, flags, sd.to_vec()) {
            Ok(new_handle) => encode_reply(
                &DuplicateTokenReply {
                    new_handle,
                    ..Default::default()
                },
                Vec::new(),
            ),
            Err(status) => err_reply(status),
        }
    }

    pub fn handle_filter_token(
        &mut self,
        objects: &mut ObjectStore,
        handles: &mut HandleTable,
        req: &RawRequest,
    ) -> RawReply {
        self.handle_filter_token_with_pseudo(objects, handles, req, None)
    }

    pub fn handle_filter_token_with_pseudo(
        &mut self,
        objects: &mut ObjectStore,
        handles: &mut HandleTable,
        req: &RawRequest,
        pseudo: Option<(ObjectId, u32)>,
    ) -> RawReply {
        let body: FilterTokenRequest = decode_req(req);
        let (src_idx, src_access) = match resolve_token_handle_with_pseudo(
            objects,
            handles,
            body.handle,
            TOKEN_DUPLICATE,
            pseudo,
        ) {
            Ok(v) => v,
            Err(status) => return err_reply(status),
        };
        let Some(src) = self.get(src_idx) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let src_primary = src.primary;
        let src_imp_level = src.impersonation_level;

        let priv_bytes = body.privileges_size as usize;
        if priv_bytes > req.data.len() || !priv_bytes.is_multiple_of(LUID_ATTR_WIRE_SIZE) {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        let remove_privs = decode_luid_attrs(&req.data[..priv_bytes]);

        let mut remove_groups = Vec::new();
        let mut off = priv_bytes;
        while off < req.data.len() {
            let Some((sid, len)) = Sid::parse(&req.data[off..]) else {
                return err_reply(STATUS_INVALID_SID);
            };
            remove_groups.push(sid);
            off += len;
        }

        let new_idx = match self.duplicate_token_inner(
            src_idx,
            src_primary,
            src_imp_level,
            (body.flags & DISABLE_MAX_PRIVILEGE) != 0,
            &remove_privs,
            &remove_groups,
        ) {
            Ok(i) => i,
            Err(status) => return err_reply(status),
        };
        let access = src_access & ObjectTypeId::Token.valid_access();
        match self.alloc_new_token_handle(objects, handles, new_idx, access, 0, Vec::new()) {
            Ok(new_handle) => encode_reply(
                &FilterTokenReply {
                    new_handle,
                    ..Default::default()
                },
                Vec::new(),
            ),
            Err(status) => err_reply(status),
        }
    }

    pub fn handle_access_check(
        &self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
    ) -> RawReply {
        self.handle_access_check_with_pseudo(objects, handles, req, None)
    }

    pub fn handle_access_check_with_pseudo(
        &self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
        pseudo: Option<(ObjectId, u32)>,
    ) -> RawReply {
        let body: AccessCheckRequest = decode_req(req);
        let Some(sd) = parse_sd(&req.data) else {
            return err_reply(STATUS_ACCESS_VIOLATION);
        };
        let (tok_idx, _) = match resolve_token_handle_with_pseudo(
            objects,
            handles,
            body.handle,
            TOKEN_QUERY,
            pseudo,
        ) {
            Ok(v) => v,
            Err(status) => return err_reply(status),
        };
        let Some(tok) = self.get(tok_idx) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        if tok.primary {
            return err_reply(STATUS_NO_IMPERSONATION_TOKEN);
        }
        if tok.impersonation_level <= SECURITY_ANONYMOUS {
            return err_reply(STATUS_BAD_IMPERSONATION_LEVEL);
        }
        let (status, access_granted, access_status, used_privs) =
            token_access_check(tok, &sd, body.desired_access, &body.mapping);
        let privileges_len = (used_privs.len() * LUID_ATTR_WIRE_SIZE) as u32;
        let data = if !used_privs.is_empty()
            && (privileges_len as usize) <= req.reply_max_size() as usize
        {
            encode_luid_attrs(&used_privs)
        } else {
            Vec::new()
        };
        let mut reply = encode_reply(
            &AccessCheckReply {
                access_granted,
                access_status,
                privileges_len,
                ..Default::default()
            },
            data,
        );
        reply.set_error(status);
        reply
    }

    pub fn handle_get_token_sid(
        &self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
    ) -> RawReply {
        self.handle_get_token_sid_with_pseudo(objects, handles, req, None)
    }

    pub fn handle_get_token_sid_with_pseudo(
        &self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
        pseudo: Option<(ObjectId, u32)>,
    ) -> RawReply {
        let body: GetTokenSidRequest = decode_req(req);
        let (tok_idx, _) = match resolve_token_handle_with_pseudo(
            objects,
            handles,
            body.handle,
            TOKEN_QUERY,
            pseudo,
        ) {
            Ok(v) => v,
            Err(status) => return err_reply(status),
        };
        let Some(tok) = self.get(tok_idx) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let sid = match body.which_sid {
            TOKEN_USER => &tok.user,
            TOKEN_PRIMARY_GROUP => &tok.groups[tok.primary_group_idx].sid,
            TOKEN_OWNER => &tok.groups[tok.owner_idx].sid,
            _ => return err_reply(STATUS_INVALID_PARAMETER),
        };
        let sid_bytes = sid.to_bytes();
        let sid_len = sid_bytes.len() as u32;
        if sid_bytes.len() <= req.reply_max_size() as usize {
            encode_reply(
                &GetTokenSidReply {
                    sid_len,
                    ..Default::default()
                },
                sid_bytes,
            )
        } else {
            let mut reply = encode_reply(
                &GetTokenSidReply {
                    sid_len,
                    ..Default::default()
                },
                Vec::new(),
            );
            reply.set_error(STATUS_BUFFER_TOO_SMALL);
            reply
        }
    }

    pub fn handle_get_token_groups(
        &self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
    ) -> RawReply {
        self.handle_get_token_groups_with_pseudo(objects, handles, req, None)
    }

    pub fn handle_get_token_groups_with_pseudo(
        &self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
        pseudo: Option<(ObjectId, u32)>,
    ) -> RawReply {
        let body: GetTokenGroupsRequest = decode_req(req);
        let (tok_idx, _) = match resolve_token_handle_with_pseudo(
            objects,
            handles,
            body.handle,
            TOKEN_QUERY,
            pseudo,
        ) {
            Ok(v) => v,
            Err(status) => return err_reply(status),
        };
        let Some(tok) = self.get(tok_idx) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let matching: Vec<&TokenGroup> = tok
            .groups
            .iter()
            .filter(|g| body.attr_mask == 0 || (g.attrs & body.attr_mask) != 0)
            .collect();
        let attr_len = (matching.len() * 4) as u32;
        let sid_len: u32 = matching.iter().map(|g| g.sid.byte_len() as u32).sum();
        if (attr_len + sid_len) as usize <= req.reply_max_size() as usize {
            let mut out = Vec::with_capacity((attr_len + sid_len) as usize);
            for g in &matching {
                out.extend_from_slice(&g.attrs.to_ne_bytes());
            }
            for g in &matching {
                g.sid.encode_into(&mut out);
            }
            encode_reply(
                &GetTokenGroupsReply {
                    attr_len,
                    sid_len,
                    ..Default::default()
                },
                out,
            )
        } else {
            let mut reply = encode_reply(
                &GetTokenGroupsReply {
                    attr_len,
                    sid_len,
                    ..Default::default()
                },
                Vec::new(),
            );
            reply.set_error(STATUS_BUFFER_TOO_SMALL);
            reply
        }
    }

    pub fn handle_get_token_default_dacl(
        &self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
    ) -> RawReply {
        self.handle_get_token_default_dacl_with_pseudo(objects, handles, req, None)
    }

    pub fn handle_get_token_default_dacl_with_pseudo(
        &self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
        pseudo: Option<(ObjectId, u32)>,
    ) -> RawReply {
        let body: GetTokenDefaultDaclRequest = decode_req(req);
        let (tok_idx, _) = match resolve_token_handle_with_pseudo(
            objects,
            handles,
            body.handle,
            TOKEN_QUERY,
            pseudo,
        ) {
            Ok(v) => v,
            Err(status) => return err_reply(status),
        };
        let Some(tok) = self.get(tok_idx) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let Some(dacl) = tok.default_dacl.as_ref() else {
            return encode_reply(&GetTokenDefaultDaclReply::default(), Vec::new());
        };
        let acl_len = dacl.len() as u32;
        if dacl.len() <= req.reply_max_size() as usize {
            encode_reply(
                &GetTokenDefaultDaclReply {
                    acl_len,
                    ..Default::default()
                },
                dacl.clone(),
            )
        } else {
            let mut reply = encode_reply(
                &GetTokenDefaultDaclReply {
                    acl_len,
                    ..Default::default()
                },
                Vec::new(),
            );
            reply.set_error(STATUS_BUFFER_TOO_SMALL);
            reply
        }
    }

    pub fn handle_set_token_default_dacl(
        &mut self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
    ) -> RawReply {
        self.handle_set_token_default_dacl_with_pseudo(objects, handles, req, None)
    }

    pub fn handle_set_token_default_dacl_with_pseudo(
        &mut self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
        pseudo: Option<(ObjectId, u32)>,
    ) -> RawReply {
        let body: SetTokenDefaultDaclRequest = decode_req(req);
        if !req.data.is_empty() && !acl_is_valid(&req.data) {
            return err_reply(STATUS_INVALID_ACL);
        }
        let (tok_idx, _) = match resolve_token_handle_with_pseudo(
            objects,
            handles,
            body.handle,
            TOKEN_ADJUST_DEFAULT,
            pseudo,
        ) {
            Ok(v) => v,
            Err(status) => return err_reply(status),
        };
        let Some(tok) = self.get_mut(tok_idx) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        tok.default_dacl = if req.data.is_empty() {
            None
        } else {
            Some(req.data.clone())
        };
        encode_reply(&SetTokenDefaultDaclReply::default(), Vec::new())
    }

    pub fn handle_get_token_info(
        &self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
    ) -> RawReply {
        self.handle_get_token_info_with_pseudo(objects, handles, req, None)
    }

    pub fn handle_get_token_info_with_pseudo(
        &self,
        objects: &ObjectStore,
        handles: &HandleTable,
        req: &RawRequest,
        pseudo: Option<(ObjectId, u32)>,
    ) -> RawReply {
        let body: GetTokenInfoRequest = decode_req(req);
        let (tok_idx, _) = match resolve_token_handle_with_pseudo(
            objects,
            handles,
            body.handle,
            TOKEN_QUERY,
            pseudo,
        ) {
            Ok(v) => v,
            Err(status) => return err_reply(status),
        };
        let Some(tok) = self.get(tok_idx) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let is_elevated = if tok.elevation == TOKEN_ELEVATION_TYPE_DEFAULT {
            tok.sid_present(&Sid::builtin_admins(), false)
        } else {
            tok.elevation == TOKEN_ELEVATION_TYPE_FULL
        };
        encode_reply(
            &GetTokenInfoReply {
                token_id: tok.token_id,
                modified_id: tok.modified_id,
                session_id: tok.session_id,
                primary: i32::from(tok.primary),
                impersonation_level: tok.impersonation_level,
                elevation_type: tok.elevation,
                is_elevated: i32::from(is_elevated),
                group_count: tok.groups.len() as i32,
                privilege_count: tok.privileges.len() as i32,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_create_linked_token(
        &mut self,
        objects: &mut ObjectStore,
        handles: &mut HandleTable,
        req: &RawRequest,
    ) -> RawReply {
        self.handle_create_linked_token_with_pseudo(objects, handles, req, None)
    }

    pub fn handle_create_linked_token_with_pseudo(
        &mut self,
        objects: &mut ObjectStore,
        handles: &mut HandleTable,
        req: &RawRequest,
        pseudo: Option<(ObjectId, u32)>,
    ) -> RawReply {
        let body: CreateLinkedTokenRequest = decode_req(req);
        let (tok_idx, _) = match resolve_token_handle_with_pseudo(
            objects,
            handles,
            body.handle,
            TOKEN_QUERY,
            pseudo,
        ) {
            Ok(v) => v,
            Err(status) => return err_reply(status),
        };
        let Some(tok) = self.get(tok_idx) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let elevation = match tok.elevation {
            TOKEN_ELEVATION_TYPE_FULL => TOKEN_ELEVATION_TYPE_LIMITED,
            TOKEN_ELEVATION_TYPE_LIMITED => TOKEN_ELEVATION_TYPE_FULL,
            _ => return encode_reply(&CreateLinkedTokenReply::default(), Vec::new()),
        };
        let session_id = tok.session_id;
        let linked_idx = self.create_admin_token(false, SECURITY_IDENTIFICATION, elevation, session_id);
        match self.alloc_new_token_handle(
            objects,
            handles,
            linked_idx,
            TOKEN_ALL_ACCESS,
            0,
            Vec::new(),
        ) {
            Ok(linked) => encode_reply(
                &CreateLinkedTokenReply {
                    linked,
                    ..Default::default()
                },
                Vec::new(),
            ),
            Err(status) => err_reply(status),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::RequestCode;

    fn make_req<T: Copy>(code: RequestCode, body: &T, data: Vec<u8>, max_reply: u32) -> RawRequest {
        let encoded = encode_reply(body, Vec::new());
        let mut req = RawRequest::zeroed();
        req.fixed = encoded.fixed;
        req.write_i32(0, code as i32);
        req.write_u32(4, data.len() as u32);
        req.write_u32(8, max_reply);
        req.data = data;
        req
    }

    fn decode_rep<T: Copy>(rep: &RawReply) -> T {
        decode_req(&RawRequest {
            fixed: rep.fixed,
            data: Vec::new(),
        })
    }

    fn empty_objattr(attributes: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&attributes.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out
    }

    #[test]
    fn token_admin_sids_privileges_duplicate_and_access_check() {
        let mut tokens = TokenStore::new();
        let mut objects = ObjectStore::new();
        let mut handles = HandleTable::new();

        // Monotonic LUID allocation.
        let l1 = tokens.allocate_luid();
        let l2 = tokens.allocate_luid();
        assert_eq!(l1, Luid { low_part: 1001, high_part: 0 });
        assert_eq!(l2, Luid { low_part: 1002, high_part: 0 });
        let l3_rep = tokens.handle_allocate_locally_unique_id(&make_req(
            RequestCode::AllocateLocallyUniqueId,
            &0u32,
            Vec::new(),
            0,
        ));
        assert_eq!(l3_rep.error(), STATUS_SUCCESS);
        let l3 = decode_rep::<AllocateLocallyUniqueIdReply>(&l3_rep).luid;
        assert_eq!(l3, Luid { low_part: 1003, high_part: 0 });

        // Default admin token with required SIDs and High Integrity label.
        let admin_idx = tokens.create_default_admin_token();
        let admin_obj = objects.insert(
            ObjectKind::Token(admin_idx),
            ObjectTypeId::Token,
            false,
            Vec::new(),
        );
        let admin_h = handles.alloc(admin_obj, TOKEN_ALL_ACCESS, 0).unwrap();
        assert!(objects.grab_for_handle(admin_obj));

        // get_token_sid (TokenUser, TokenOwner, TokenPrimaryGroup)
        let user_rep = tokens.handle_get_token_sid(
            &objects,
            &handles,
            &make_req(
                RequestCode::GetTokenSid,
                &GetTokenSidRequest {
                    handle: admin_h,
                    which_sid: TOKEN_USER,
                    ..Default::default()
                },
                Vec::new(),
                64,
            ),
        );
        assert_eq!(user_rep.error(), STATUS_SUCCESS);
        let (parsed_user, consumed) = Sid::parse(&user_rep.data).unwrap();
        assert_eq!(consumed, user_rep.data.len());
        assert_eq!(parsed_user, Sid::local_user());

        // Check BUFFER_TOO_SMALL on undersized get_token_sid.
        let small_rep = tokens.handle_get_token_sid(
            &objects,
            &handles,
            &make_req(
                RequestCode::GetTokenSid,
                &GetTokenSidRequest {
                    handle: admin_h,
                    which_sid: TOKEN_USER,
                    ..Default::default()
                },
                Vec::new(),
                4,
            ),
        );
        assert_eq!(small_rep.error(), STATUS_BUFFER_TOO_SMALL);
        assert_eq!(
            decode_rep::<GetTokenSidReply>(&small_rep).sid_len as usize,
            Sid::local_user().byte_len()
        );

        // get_token_groups: check Everyone, Authenticated Users, Builtin Admins.
        let grp_rep = tokens.handle_get_token_groups(
            &objects,
            &handles,
            &make_req(
                RequestCode::GetTokenGroups,
                &GetTokenGroupsRequest {
                    handle: admin_h,
                    attr_mask: 0,
                    ..Default::default()
                },
                Vec::new(),
                1024,
            ),
        );
        assert_eq!(grp_rep.error(), STATUS_SUCCESS);
        let grp_hdr: GetTokenGroupsReply = decode_rep(&grp_rep);
        let count = (grp_hdr.attr_len / 4) as usize;
        assert_eq!(grp_rep.data.len(), (grp_hdr.attr_len + grp_hdr.sid_len) as usize);
        let mut sids = Vec::new();
        let mut off = grp_hdr.attr_len as usize;
        for _ in 0..count {
            let (s, len) = Sid::parse(&grp_rep.data[off..]).unwrap();
            sids.push(s);
            off += len;
        }
        assert!(sids.contains(&Sid::world()));
        assert!(sids.contains(&Sid::authenticated_user()));
        assert!(sids.contains(&Sid::builtin_admins()));

        // Verify High Integrity label on default admin token.
        let admin_tok = tokens.get(admin_idx).unwrap();
        let label_bytes = admin_tok.label_sd.as_ref().expect("high integrity label");
        let high_bytes = Sid::high_label().to_bytes();
        assert!(label_bytes.windows(high_bytes.len()).any(|w| w == high_bytes));

        // get_token_info verifies elevated default admin token.
        let info_rep = tokens.handle_get_token_info(
            &objects,
            &handles,
            &make_req(
                RequestCode::GetTokenInfo,
                &GetTokenInfoRequest {
                    handle: admin_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(info_rep.error(), STATUS_SUCCESS);
        let info: GetTokenInfoReply = decode_rep(&info_rep);
        assert_eq!(info.primary, 1);
        assert_eq!(info.is_elevated, 1);
        assert_eq!(info.group_count as usize, count);
        assert_eq!(info.privilege_count, 21);

        // open_token (success, STATUS_NO_TOKEN, STATUS_CANT_OPEN_ANONYMOUS).
        let open_rep = tokens.handle_open_token(
            &mut objects,
            &mut handles,
            &make_req(
                RequestCode::OpenToken,
                &OpenTokenRequest {
                    handle: 0x4,
                    access: TOKEN_ALL_ACCESS,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
            Ok(Some(admin_obj)),
        );
        assert_eq!(open_rep.error(), STATUS_SUCCESS);
        assert_ne!(decode_rep::<OpenTokenReply>(&open_rep).token, 0);

        let no_tok = tokens.handle_open_token(
            &mut objects,
            &mut handles,
            &make_req(RequestCode::OpenToken, &OpenTokenRequest::default(), Vec::new(), 0),
            Ok(None),
        );
        assert_eq!(no_tok.error(), STATUS_NO_TOKEN);

        let anon_idx = tokens.create_admin_token(false, SECURITY_ANONYMOUS, TOKEN_ELEVATION_TYPE_DEFAULT, 1);
        let anon_obj = objects.insert(ObjectKind::Token(anon_idx), ObjectTypeId::Token, false, Vec::new());
        let anon_open = tokens.handle_open_token(
            &mut objects,
            &mut handles,
            &make_req(
                RequestCode::OpenToken,
                &OpenTokenRequest {
                    flags: OPEN_TOKEN_THREAD,
                    access: TOKEN_ALL_ACCESS,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
            Ok(Some(anon_obj)),
        );
        assert_eq!(anon_open.error(), STATUS_CANT_OPEN_ANONYMOUS);

        // Adjust privileges: enable SeDebugPrivilege, query previous state, and verify missing priv returns STATUS_NOT_ALL_ASSIGNED.
        let adj_data = encode_luid_attrs(&[
            LuidAttr {
                luid: SE_DEBUG_PRIVILEGE,
                attrs: SE_PRIVILEGE_ENABLED,
            },
            LuidAttr {
                luid: Luid { low_part: 9999, high_part: 0 },
                attrs: SE_PRIVILEGE_ENABLED,
            },
        ]);
        let adj_rep = tokens.handle_adjust_token_privileges(
            &objects,
            &handles,
            &make_req(
                RequestCode::AdjustTokenPrivileges,
                &AdjustTokenPrivilegesRequest {
                    handle: admin_h,
                    disable_all: 0,
                    get_modified_state: 1,
                    ..Default::default()
                },
                adj_data,
                128,
            ),
        );
        assert_eq!(adj_rep.error(), STATUS_NOT_ALL_ASSIGNED);
        let adj_hdr: AdjustTokenPrivilegesReply = decode_rep(&adj_rep);
        assert_eq!(adj_hdr.len, 12);
        let prev = decode_luid_attrs(&adj_rep.data);
        assert_eq!(prev[0].luid, SE_DEBUG_PRIVILEGE);
        assert_eq!(prev[0].attrs & SE_PRIVILEGE_ENABLED, 0);

        // check_token_privileges confirms SeDebugPrivilege is now enabled.
        let chk_rep = tokens.handle_check_token_privileges(
            &objects,
            &handles,
            &make_req(
                RequestCode::CheckTokenPrivileges,
                &CheckTokenPrivilegesRequest {
                    handle: admin_h,
                    all_required: 1,
                    ..Default::default()
                },
                encode_luid_attrs(&[LuidAttr {
                    luid: SE_DEBUG_PRIVILEGE,
                    attrs: 0,
                }]),
                64,
            ),
        );
        assert_eq!(chk_rep.error(), STATUS_SUCCESS);
        assert_eq!(decode_rep::<CheckTokenPrivilegesReply>(&chk_rep).has_privileges, 1);
        let used = decode_luid_attrs(&chk_rep.data);
        assert_ne!(used[0].attrs & SE_PRIVILEGE_USED_FOR_ACCESS, 0);

        // get_token_privileges lists all 21 privileges.
        let privs_rep = tokens.handle_get_token_privileges(
            &objects,
            &handles,
            &make_req(
                RequestCode::GetTokenPrivileges,
                &GetTokenPrivilegesRequest {
                    handle: admin_h,
                    ..Default::default()
                },
                Vec::new(),
                1024,
            ),
        );
        assert_eq!(privs_rep.error(), STATUS_SUCCESS);
        assert_eq!(decode_rep::<GetTokenPrivilegesReply>(&privs_rep).len as usize, 21 * 12);

        // duplicate_token: impersonation token (SecurityImpersonation) succeeds; bad level fails.
        let bad_dup = tokens.handle_duplicate_token(
            &mut objects,
            &mut handles,
            &make_req(
                RequestCode::DuplicateToken,
                &DuplicateTokenRequest {
                    handle: admin_h,
                    access: TOKEN_ALL_ACCESS,
                    primary: 0,
                    impersonation_level: 99,
                    ..Default::default()
                },
                empty_objattr(0),
                0,
            ),
        );
        assert_eq!(bad_dup.error(), STATUS_BAD_IMPERSONATION_LEVEL);

        let dup_rep = tokens.handle_duplicate_token(
            &mut objects,
            &mut handles,
            &make_req(
                RequestCode::DuplicateToken,
                &DuplicateTokenRequest {
                    handle: admin_h,
                    access: TOKEN_ALL_ACCESS,
                    primary: 0,
                    impersonation_level: SECURITY_IMPERSONATION,
                    ..Default::default()
                },
                empty_objattr(0),
                0,
            ),
        );
        assert_eq!(dup_rep.error(), STATUS_SUCCESS);
        let imp_h = decode_rep::<DuplicateTokenReply>(&dup_rep).new_handle;

        // filter_token: strip SeDebugPrivilege and mark Builtin Admins as USE_FOR_DENY_ONLY.
        let mut filter_data = encode_luid_attrs(&[LuidAttr {
            luid: SE_DEBUG_PRIVILEGE,
            attrs: 0,
        }]);
        let privs_sz = filter_data.len() as u32;
        filter_data.extend_from_slice(&Sid::builtin_admins().to_bytes());
        let flt_rep = tokens.handle_filter_token(
            &mut objects,
            &mut handles,
            &make_req(
                RequestCode::FilterToken,
                &FilterTokenRequest {
                    handle: imp_h,
                    flags: 0,
                    privileges_size: privs_sz,
                    ..Default::default()
                },
                filter_data,
                0,
            ),
        );
        assert_eq!(flt_rep.error(), STATUS_SUCCESS);
        let flt_h = decode_rep::<FilterTokenReply>(&flt_rep).new_handle;
        let flt_chk = tokens.handle_check_token_privileges(
            &objects,
            &handles,
            &make_req(
                RequestCode::CheckTokenPrivileges,
                &CheckTokenPrivilegesRequest {
                    handle: flt_h,
                    all_required: 1,
                    ..Default::default()
                },
                encode_luid_attrs(&[LuidAttr {
                    luid: SE_DEBUG_PRIVILEGE,
                    attrs: 0,
                }]),
                64,
            ),
        );
        assert_eq!(decode_rep::<CheckTokenPrivilegesReply>(&flt_chk).has_privileges, 0);

        // access_check: allow ACE grants access; explicit ACCESS_DENIED_ACE_TYPE denies even on primary match.
        let mapping = GenericMap {
            read: 0x0002_0001,
            write: 0x0002_0002,
            exec: 0x0002_0004,
            all: 0x001F_0007,
        };
        let allow_dacl = encode_acl(&[Ace {
            ace_type: ACCESS_ALLOWED_ACE_TYPE,
            flags: 0,
            mask: 0x0000_0001,
            sid: Sid::world(),
        }]);
        let allow_sd = encode_sd(
            SE_DACL_PRESENT,
            Some(&Sid::local_system()),
            Some(&Sid::builtin_admins()),
            None,
            Some(&allow_dacl),
        );
        let ac_allow = tokens.handle_access_check(
            &objects,
            &handles,
            &make_req(
                RequestCode::AccessCheck,
                &AccessCheckRequest {
                    handle: imp_h,
                    desired_access: 0x0000_0001,
                    mapping,
                    ..Default::default()
                },
                allow_sd,
                64,
            ),
        );
        assert_eq!(ac_allow.error(), STATUS_SUCCESS);
        let ac_allow_r: AccessCheckReply = decode_rep(&ac_allow);
        assert_eq!(ac_allow_r.access_status, STATUS_SUCCESS);
        assert_eq!(ac_allow_r.access_granted, 0x0000_0001);

        // Explicit deny on Builtin Admins denies `flt_h` too because SE_GROUP_USE_FOR_DENY_ONLY still matches deny ACEs.
        let deny_dacl = encode_acl(&[
            Ace {
                ace_type: ACCESS_DENIED_ACE_TYPE,
                flags: 0,
                mask: 0x0000_0001,
                sid: Sid::builtin_admins(),
            },
            Ace {
                ace_type: ACCESS_ALLOWED_ACE_TYPE,
                flags: 0,
                mask: 0x0000_0001,
                sid: Sid::world(),
            },
        ]);
        let deny_sd = encode_sd(
            SE_DACL_PRESENT,
            Some(&Sid::local_system()),
            Some(&Sid::builtin_admins()),
            None,
            Some(&deny_dacl),
        );
        let ac_deny = tokens.handle_access_check(
            &objects,
            &handles,
            &make_req(
                RequestCode::AccessCheck,
                &AccessCheckRequest {
                    handle: flt_h,
                    desired_access: 0x0000_0001,
                    mapping,
                    ..Default::default()
                },
                deny_sd.clone(),
                64,
            ),
        );
        assert_eq!(ac_deny.error(), STATUS_SUCCESS);
        let ac_deny_r: AccessCheckReply = decode_rep(&ac_deny);
        assert_eq!(ac_deny_r.access_status, STATUS_ACCESS_DENIED);
        assert_eq!(ac_deny_r.access_granted, 0);

        // Primary token cannot be used in access_check.
        let ac_primary = tokens.handle_access_check(
            &objects,
            &handles,
            &make_req(
                RequestCode::AccessCheck,
                &AccessCheckRequest {
                    handle: admin_h,
                    desired_access: 0x0000_0001,
                    mapping,
                    ..Default::default()
                },
                deny_sd,
                64,
            ),
        );
        assert_eq!(ac_primary.error(), STATUS_NO_IMPERSONATION_TOKEN);

        // ACCESS_SYSTEM_SECURITY denied without SeSecurityPrivilege.
        let ac_sec = tokens.handle_access_check(
            &objects,
            &handles,
            &make_req(
                RequestCode::AccessCheck,
                &AccessCheckRequest {
                    handle: imp_h,
                    desired_access: ACCESS_SYSTEM_SECURITY,
                    mapping,
                    ..Default::default()
                },
                encode_sd(
                    SE_DACL_PRESENT,
                    Some(&Sid::local_system()),
                    Some(&Sid::builtin_admins()),
                    None,
                    Some(&allow_dacl),
                ),
                64,
            ),
        );
        assert_eq!(ac_sec.error(), STATUS_SUCCESS);
        assert_eq!(decode_rep::<AccessCheckReply>(&ac_sec).access_status, STATUS_PRIVILEGE_NOT_HELD);

        // create_linked_token flips Full <-> Limited; Default returns 0 handle.
        let default_link = tokens.handle_create_linked_token(
            &mut objects,
            &mut handles,
            &make_req(
                RequestCode::CreateLinkedToken,
                &CreateLinkedTokenRequest {
                    handle: admin_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(default_link.error(), STATUS_SUCCESS);
        assert_eq!(decode_rep::<CreateLinkedTokenReply>(&default_link).linked, 0);

        let full_idx = tokens.create_admin_token(true, -1, TOKEN_ELEVATION_TYPE_FULL, 1);
        let full_obj = objects.insert(ObjectKind::Token(full_idx), ObjectTypeId::Token, false, Vec::new());
        let full_h = handles.alloc(full_obj, TOKEN_ALL_ACCESS, 0).unwrap();
        assert!(objects.grab_for_handle(full_obj));
        let linked_rep = tokens.handle_create_linked_token(
            &mut objects,
            &mut handles,
            &make_req(
                RequestCode::CreateLinkedToken,
                &CreateLinkedTokenRequest {
                    handle: full_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(linked_rep.error(), STATUS_SUCCESS);
        let linked_h = decode_rep::<CreateLinkedTokenReply>(&linked_rep).linked;
        let linked_info = decode_rep::<GetTokenInfoReply>(&tokens.handle_get_token_info(
            &objects,
            &handles,
            &make_req(
                RequestCode::GetTokenInfo,
                &GetTokenInfoRequest {
                    handle: linked_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        ));
        assert_eq!(linked_info.primary, 0);
        assert_eq!(linked_info.impersonation_level, SECURITY_IDENTIFICATION);
        assert_eq!(linked_info.elevation_type, TOKEN_ELEVATION_TYPE_LIMITED);
        assert_eq!(linked_info.is_elevated, 0);

        // get_token_default_dacl / set_token_default_dacl (valid and invalid ACL).
        let get_dacl = tokens.handle_get_token_default_dacl(
            &objects,
            &handles,
            &make_req(
                RequestCode::GetTokenDefaultDacl,
                &GetTokenDefaultDaclRequest {
                    handle: admin_h,
                    ..Default::default()
                },
                Vec::new(),
                256,
            ),
        );
        assert_eq!(get_dacl.error(), STATUS_SUCCESS);
        assert!(decode_rep::<GetTokenDefaultDaclReply>(&get_dacl).acl_len > 8);

        let bad_acl = tokens.handle_set_token_default_dacl(
            &objects,
            &handles,
            &make_req(
                RequestCode::SetTokenDefaultDacl,
                &SetTokenDefaultDaclRequest {
                    handle: admin_h,
                    ..Default::default()
                },
                vec![1, 2, 3],
                0,
            ),
        );
        assert_eq!(bad_acl.error(), STATUS_INVALID_ACL);

        let set_dacl = tokens.handle_set_token_default_dacl(
            &objects,
            &handles,
            &make_req(
                RequestCode::SetTokenDefaultDacl,
                &SetTokenDefaultDaclRequest {
                    handle: admin_h,
                    ..Default::default()
                },
                allow_dacl.clone(),
                0,
            ),
        );
        assert_eq!(set_dacl.error(), STATUS_SUCCESS);
        let get_dacl2 = tokens.handle_get_token_default_dacl(
            &objects,
            &handles,
            &make_req(
                RequestCode::GetTokenDefaultDacl,
                &GetTokenDefaultDaclRequest {
                    handle: admin_h,
                    ..Default::default()
                },
                Vec::new(),
                256,
            ),
        );
        assert_eq!(get_dacl2.data, allow_dacl);

        // create_token end-to-end with user SID, 1 group, 1 priv, and default DACL.
        let mut ct_data = empty_objattr(0);
        ct_data.extend_from_slice(&Sid::local_user().to_bytes());
        ct_data.extend_from_slice(&(SE_GROUP_ENABLED | SE_GROUP_MANDATORY).to_ne_bytes());
        ct_data.extend_from_slice(&Sid::world().to_bytes());
        ct_data.extend_from_slice(&encode_luid_attrs(&[LuidAttr {
            luid: SE_CHANGE_NOTIFY_PRIVILEGE,
            attrs: SE_PRIVILEGE_ENABLED,
        }]));
        let ct_rep = tokens.handle_create_token(
            &mut objects,
            &mut handles,
            &make_req(
                RequestCode::CreateToken,
                &CreateTokenRequest {
                    access: TOKEN_ALL_ACCESS,
                    primary: 1,
                    impersonation_level: -1,
                    group_count: 1,
                    primary_group: 0,
                    priv_count: 1,
                    ..Default::default()
                },
                ct_data,
                0,
            ),
        );
        assert_eq!(ct_rep.error(), STATUS_SUCCESS);
        let ct_h = decode_rep::<CreateTokenReply>(&ct_rep).token;
        let ct_info = decode_rep::<GetTokenInfoReply>(&tokens.handle_get_token_info(
            &objects,
            &handles,
            &make_req(
                RequestCode::GetTokenInfo,
                &GetTokenInfoRequest {
                    handle: ct_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        ));
        assert_eq!(ct_info.group_count, 1);
        assert_eq!(ct_info.privilege_count, 1);
        assert_eq!(ct_info.primary, 1);
    }

    #[test]
    fn token_security_regressions_r1() {
        use crate::protocol::{DELETE, WRITE_OWNER};

        let mut tokens = TokenStore::new();
        let mut objects = ObjectStore::new();
        let mut handles = HandleTable::new();

        let admin_idx = tokens.create_default_admin_token();
        let admin_obj = objects.insert(
            ObjectKind::Token(admin_idx),
            ObjectTypeId::Token,
            false,
            Vec::new(),
        );
        let admin_h = handles.alloc(admin_obj, TOKEN_ALL_ACCESS, 0).unwrap();
        assert!(objects.grab_for_handle(admin_obj));

        let dup_rep = tokens.handle_duplicate_token(
            &mut objects,
            &mut handles,
            &make_req(
                RequestCode::DuplicateToken,
                &DuplicateTokenRequest {
                    handle: admin_h,
                    access: TOKEN_ALL_ACCESS,
                    primary: 0,
                    impersonation_level: SECURITY_IMPERSONATION,
                    ..Default::default()
                },
                empty_objattr(0),
                0,
            ),
        );
        assert_eq!(dup_rep.error(), STATUS_SUCCESS);
        let imp_h = decode_rep::<DuplicateTokenReply>(&dup_rep).new_handle;

        let mapping = GenericMap {
            read: 0x0002_0001,
            write: 0x0002_0002,
            exec: 0x0002_0004,
            all: 0x001F_0007,
        };

        // 1. ACCESS_SYSTEM_SECURITY on NULL/absent DACL without SeSecurityPrivilege.
        let null_dacl_sd = encode_sd(
            0,
            Some(&Sid::local_system()),
            Some(&Sid::builtin_admins()),
            None,
            None,
        );
        for desired in [ACCESS_SYSTEM_SECURITY, MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY] {
            let ac = tokens.handle_access_check(
                &objects,
                &handles,
                &make_req(
                    RequestCode::AccessCheck,
                    &AccessCheckRequest {
                        handle: imp_h,
                        desired_access: desired,
                        mapping,
                        ..Default::default()
                    },
                    null_dacl_sd.clone(),
                    64,
                ),
            );
            assert_eq!(ac.error(), STATUS_SUCCESS);
            assert_eq!(
                decode_rep::<AccessCheckReply>(&ac).access_status,
                STATUS_PRIVILEGE_NOT_HELD
            );
        }

        // 2. Owner rights grant only READ_CONTROL | WRITE_DAC (not DELETE / WRITE_OWNER).
        let empty_dacl = encode_acl(&[]);
        let owner_sd = encode_sd(
            SE_DACL_PRESENT,
            Some(&Sid::local_user()),
            Some(&Sid::builtin_admins()),
            None,
            Some(&empty_dacl),
        );
        let ac_owner_ok = decode_rep::<AccessCheckReply>(&tokens.handle_access_check(
            &objects,
            &handles,
            &make_req(
                RequestCode::AccessCheck,
                &AccessCheckRequest {
                    handle: imp_h,
                    desired_access: READ_CONTROL | WRITE_DAC,
                    mapping,
                    ..Default::default()
                },
                owner_sd.clone(),
                64,
            ),
        ));
        assert_eq!(ac_owner_ok.access_status, STATUS_SUCCESS);
        assert_eq!(ac_owner_ok.access_granted, READ_CONTROL | WRITE_DAC);

        for denied in [DELETE, WRITE_OWNER] {
            let ac_owner_deny = decode_rep::<AccessCheckReply>(&tokens.handle_access_check(
                &objects,
                &handles,
                &make_req(
                    RequestCode::AccessCheck,
                    &AccessCheckRequest {
                        handle: imp_h,
                        desired_access: denied,
                        mapping,
                        ..Default::default()
                    },
                    owner_sd.clone(),
                    64,
                ),
            ));
            assert_eq!(ac_owner_deny.access_status, STATUS_ACCESS_DENIED);
            assert_eq!(ac_owner_deny.access_granted, 0);
        }

        // 3. Non-canonical [ALLOW 0x1, DENY 0x1, ALLOW 0x2] grants 0x3.
        let non_canon_dacl = encode_acl(&[
            Ace {
                ace_type: ACCESS_ALLOWED_ACE_TYPE,
                flags: 0,
                mask: 0x1,
                sid: Sid::world(),
            },
            Ace {
                ace_type: ACCESS_DENIED_ACE_TYPE,
                flags: 0,
                mask: 0x1,
                sid: Sid::builtin_admins(),
            },
            Ace {
                ace_type: ACCESS_ALLOWED_ACE_TYPE,
                flags: 0,
                mask: 0x2,
                sid: Sid::world(),
            },
        ]);
        let non_canon_sd = encode_sd(
            SE_DACL_PRESENT,
            Some(&Sid::local_system()),
            Some(&Sid::builtin_admins()),
            None,
            Some(&non_canon_dacl),
        );
        let ac_nc = decode_rep::<AccessCheckReply>(&tokens.handle_access_check(
            &objects,
            &handles,
            &make_req(
                RequestCode::AccessCheck,
                &AccessCheckRequest {
                    handle: imp_h,
                    desired_access: 0x3,
                    mapping,
                    ..Default::default()
                },
                non_canon_sd.clone(),
                64,
            ),
        ));
        assert_eq!(ac_nc.access_status, STATUS_SUCCESS);
        assert_eq!(ac_nc.access_granted, 0x3);

        // 4. desired_access == 0 succeeds; MAXIMUM_ALLOWED | ungranted explicit bit fails.
        let ac_zero = decode_rep::<AccessCheckReply>(&tokens.handle_access_check(
            &objects,
            &handles,
            &make_req(
                RequestCode::AccessCheck,
                &AccessCheckRequest {
                    handle: imp_h,
                    desired_access: 0,
                    mapping,
                    ..Default::default()
                },
                owner_sd,
                64,
            ),
        ));
        assert_eq!(ac_zero.access_status, STATUS_SUCCESS);
        assert_eq!(ac_zero.access_granted, 0);

        let ac_max_explicit = decode_rep::<AccessCheckReply>(&tokens.handle_access_check(
            &objects,
            &handles,
            &make_req(
                RequestCode::AccessCheck,
                &AccessCheckRequest {
                    handle: imp_h,
                    desired_access: MAXIMUM_ALLOWED | 0x4,
                    mapping,
                    ..Default::default()
                },
                non_canon_sd,
                64,
            ),
        ));
        assert_eq!(ac_max_explicit.access_status, STATUS_ACCESS_DENIED);
        assert_eq!(ac_max_explicit.access_granted, 0);

        // 5. Malformed ACL [0u8; 8], oversized ACL, wrong SID revision, and trailing owner bytes.
        assert!(!acl_is_valid(&[0u8; 8]));
        let mut oversized = vec![0u8; MAX_ACL_LEN + 1];
        oversized[0] = ACL_REVISION;
        oversized[2..4].copy_from_slice(&8u16.to_ne_bytes());
        assert!(!acl_is_valid(&oversized));
        let mut bad_sid_bytes = Sid::world().to_bytes();
        bad_sid_bytes[0] = 2; // invalid SID revision
        assert!(Sid::parse(&bad_sid_bytes).is_none());
        let mut bad_owner_sd = Vec::new();
        let owner_bytes = Sid::local_user().to_bytes();
        let grp_bytes = Sid::builtin_admins().to_bytes();
        bad_owner_sd.extend_from_slice(&0u32.to_ne_bytes());
        bad_owner_sd.extend_from_slice(&((owner_bytes.len() + 4) as u32).to_ne_bytes());
        bad_owner_sd.extend_from_slice(&(grp_bytes.len() as u32).to_ne_bytes());
        bad_owner_sd.extend_from_slice(&0u32.to_ne_bytes());
        bad_owner_sd.extend_from_slice(&0u32.to_ne_bytes());
        bad_owner_sd.extend_from_slice(&owner_bytes);
        bad_owner_sd.extend_from_slice(&[0u8; 4]);
        bad_owner_sd.extend_from_slice(&grp_bytes);
        assert!(parse_sd(&bad_owner_sd).is_none());

        // 6. adjust_token_privileges: probe reply_max_size=0, skip unchanged, disable_all+get_modified_state.
        let unchanged = tokens.handle_adjust_token_privileges(
            &objects,
            &handles,
            &make_req(
                RequestCode::AdjustTokenPrivileges,
                &AdjustTokenPrivilegesRequest {
                    handle: admin_h,
                    disable_all: 0,
                    get_modified_state: 1,
                    ..Default::default()
                },
                encode_luid_attrs(&[LuidAttr {
                    luid: SE_CHANGE_NOTIFY_PRIVILEGE,
                    attrs: SE_PRIVILEGE_ENABLED,
                }]),
                64,
            ),
        );
        assert_eq!(unchanged.error(), STATUS_SUCCESS);
        assert_eq!(decode_rep::<AdjustTokenPrivilegesReply>(&unchanged).len, 0);

        let probe_disable = tokens.handle_adjust_token_privileges(
            &objects,
            &handles,
            &make_req(
                RequestCode::AdjustTokenPrivileges,
                &AdjustTokenPrivilegesRequest {
                    handle: admin_h,
                    disable_all: 1,
                    get_modified_state: 1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(probe_disable.error(), STATUS_BUFFER_TOO_SMALL);
        // Default admin token has 4 enabled privileges (4 * 12 = 48 bytes).
        assert_eq!(decode_rep::<AdjustTokenPrivilegesReply>(&probe_disable).len, 48);

        let do_disable = tokens.handle_adjust_token_privileges(
            &objects,
            &handles,
            &make_req(
                RequestCode::AdjustTokenPrivileges,
                &AdjustTokenPrivilegesRequest {
                    handle: admin_h,
                    disable_all: 1,
                    get_modified_state: 1,
                    ..Default::default()
                },
                Vec::new(),
                48,
            ),
        );
        assert_eq!(do_disable.error(), STATUS_SUCCESS);
        assert_eq!(decode_rep::<AdjustTokenPrivilegesReply>(&do_disable).len, 48);
        assert_eq!(decode_luid_attrs(&do_disable.data).len(), 4);

        // 7. create_token: SD preservation, token_id honoring, None default_dacl, invalid ACL & level.
        let mut objattr_with_sd = Vec::new();
        objattr_with_sd.extend_from_slice(&0u32.to_ne_bytes());
        objattr_with_sd.extend_from_slice(&0u32.to_ne_bytes());
        objattr_with_sd.extend_from_slice(&(null_dacl_sd.len() as u32).to_ne_bytes());
        objattr_with_sd.extend_from_slice(&0u32.to_ne_bytes());
        objattr_with_sd.extend_from_slice(&null_dacl_sd);
        while objattr_with_sd.len() % 4 != 0 {
            objattr_with_sd.push(0);
        }
        objattr_with_sd.extend_from_slice(&Sid::local_user().to_bytes());
        objattr_with_sd.extend_from_slice(&(SE_GROUP_ENABLED | SE_GROUP_MANDATORY).to_ne_bytes());
        objattr_with_sd.extend_from_slice(&Sid::world().to_bytes());
        let custom_id = Luid {
            low_part: 0xDEAD_BEEF,
            high_part: 7,
        };
        let ct_ok = tokens.handle_create_token(
            &mut objects,
            &mut handles,
            &make_req(
                RequestCode::CreateToken,
                &CreateTokenRequest {
                    token_id: custom_id,
                    access: TOKEN_ALL_ACCESS,
                    primary: 1,
                    impersonation_level: -1,
                    group_count: 1,
                    primary_group: 0,
                    priv_count: 0,
                    ..Default::default()
                },
                objattr_with_sd.clone(),
                0,
            ),
        );
        assert_eq!(ct_ok.error(), STATUS_SUCCESS);
        let ct_h = decode_rep::<CreateTokenReply>(&ct_ok).token;
        let ct_obj = handles.get(ct_h).unwrap().obj;
        assert_eq!(objects.get(ct_obj).unwrap().sd, null_dacl_sd);
        let ct_info = decode_rep::<GetTokenInfoReply>(&tokens.handle_get_token_info(
            &objects,
            &handles,
            &make_req(
                RequestCode::GetTokenInfo,
                &GetTokenInfoRequest {
                    handle: ct_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        ));
        assert_eq!(ct_info.token_id, custom_id);
        let ct_dacl = tokens.handle_get_token_default_dacl(
            &objects,
            &handles,
            &make_req(
                RequestCode::GetTokenDefaultDacl,
                &GetTokenDefaultDaclRequest {
                    handle: ct_h,
                    ..Default::default()
                },
                Vec::new(),
                64,
            ),
        );
        assert_eq!(ct_dacl.error(), STATUS_SUCCESS);
        assert_eq!(decode_rep::<GetTokenDefaultDaclReply>(&ct_dacl).acl_len, 0);

        let mut ct_bad_acl = objattr_with_sd.clone();
        ct_bad_acl.extend_from_slice(&[0u8; 8]);
        assert_eq!(
            tokens
                .handle_create_token(
                    &mut objects,
                    &mut handles,
                    &make_req(
                        RequestCode::CreateToken,
                        &CreateTokenRequest {
                            access: TOKEN_ALL_ACCESS,
                            primary: 1,
                            group_count: 1,
                            primary_group: 0,
                            ..Default::default()
                        },
                        ct_bad_acl,
                        0,
                    ),
                )
                .error(),
            STATUS_INVALID_ACL
        );

        assert_eq!(
            tokens
                .handle_create_token(
                    &mut objects,
                    &mut handles,
                    &make_req(
                        RequestCode::CreateToken,
                        &CreateTokenRequest {
                            access: TOKEN_ALL_ACCESS,
                            primary: 0,
                            impersonation_level: 99,
                            group_count: 1,
                            primary_group: 0,
                            ..Default::default()
                        },
                        objattr_with_sd,
                        0,
                    ),
                )
                .error(),
            STATUS_BAD_IMPERSONATION_LEVEL
        );

        // 8. filter_token: invalid privileges_size, trailing invalid SID, and DISABLE_MAX_PRIVILEGE.
        assert_eq!(
            tokens
                .handle_filter_token(
                    &mut objects,
                    &mut handles,
                    &make_req(
                        RequestCode::FilterToken,
                        &FilterTokenRequest {
                            handle: imp_h,
                            flags: 0,
                            privileges_size: 24,
                            ..Default::default()
                        },
                        vec![0u8; 12],
                        0,
                    ),
                )
                .error(),
            STATUS_INVALID_PARAMETER
        );
        assert_eq!(
            tokens
                .handle_filter_token(
                    &mut objects,
                    &mut handles,
                    &make_req(
                        RequestCode::FilterToken,
                        &FilterTokenRequest {
                            handle: imp_h,
                            flags: 0,
                            privileges_size: 5,
                            ..Default::default()
                        },
                        vec![0u8; 12],
                        0,
                    ),
                )
                .error(),
            STATUS_INVALID_PARAMETER
        );
        assert_eq!(
            tokens
                .handle_filter_token(
                    &mut objects,
                    &mut handles,
                    &make_req(
                        RequestCode::FilterToken,
                        &FilterTokenRequest {
                            handle: imp_h,
                            flags: 0,
                            privileges_size: 0,
                            ..Default::default()
                        },
                        vec![99, 1, 2, 3, 4, 5, 6, 7],
                        0,
                    ),
                )
                .error(),
            STATUS_INVALID_SID
        );
        let max_flt = tokens.handle_filter_token(
            &mut objects,
            &mut handles,
            &make_req(
                RequestCode::FilterToken,
                &FilterTokenRequest {
                    handle: imp_h,
                    flags: DISABLE_MAX_PRIVILEGE,
                    privileges_size: 0,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(max_flt.error(), STATUS_SUCCESS);
        let max_flt_h = decode_rep::<FilterTokenReply>(&max_flt).new_handle;
        let max_privs = tokens.handle_get_token_privileges(
            &objects,
            &handles,
            &make_req(
                RequestCode::GetTokenPrivileges,
                &GetTokenPrivilegesRequest {
                    handle: max_flt_h,
                    ..Default::default()
                },
                Vec::new(),
                128,
            ),
        );
        assert_eq!(max_privs.error(), STATUS_SUCCESS);
        let remaining = decode_luid_attrs(&max_privs.data);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].luid, SE_CHANGE_NOTIFY_PRIVILEGE);
    }

    #[test]
    fn maximum_allowed_respects_nt_ace_ordering() {
        let mut tokens = TokenStore::new();
        let mut objects = ObjectStore::new();
        let mut handles = HandleTable::new();

        let admin_idx = tokens.create_default_admin_token();
        let admin_obj = objects.insert(
            ObjectKind::Token(admin_idx),
            ObjectTypeId::Token,
            false,
            Vec::new(),
        );
        let admin_h = handles.alloc(admin_obj, TOKEN_ALL_ACCESS, 0).unwrap();
        assert!(objects.grab_for_handle(admin_obj));

        let dup_rep = tokens.handle_duplicate_token(
            &mut objects,
            &mut handles,
            &make_req(
                RequestCode::DuplicateToken,
                &DuplicateTokenRequest {
                    handle: admin_h,
                    access: TOKEN_ALL_ACCESS,
                    primary: 0,
                    impersonation_level: SECURITY_IMPERSONATION,
                    ..Default::default()
                },
                empty_objattr(0),
                0,
            ),
        );
        assert_eq!(dup_rep.error(), STATUS_SUCCESS);
        let imp_h = decode_rep::<DuplicateTokenReply>(&dup_rep).new_handle;

        let mapping = GenericMap {
            read: 0x0002_0001,
            write: 0x0002_0002,
            exec: 0x0002_0004,
            all: 0x001F_0007,
        };

        // 1. Non-canonical [ALLOW 0x1, DENY 0x1|0x4, ALLOW 0x2|0x4] with MAXIMUM_ALLOWED grants 0x3.
        let non_canon_dacl = encode_acl(&[
            Ace {
                ace_type: ACCESS_ALLOWED_ACE_TYPE,
                flags: 0,
                mask: 0x1,
                sid: Sid::world(),
            },
            Ace {
                ace_type: ACCESS_DENIED_ACE_TYPE,
                flags: 0,
                mask: 0x1 | 0x4,
                sid: Sid::builtin_admins(),
            },
            Ace {
                ace_type: ACCESS_ALLOWED_ACE_TYPE,
                flags: 0,
                mask: 0x2 | 0x4,
                sid: Sid::world(),
            },
        ]);
        let non_canon_sd = encode_sd(
            SE_DACL_PRESENT,
            Some(&Sid::local_system()),
            Some(&Sid::builtin_admins()),
            None,
            Some(&non_canon_dacl),
        );
        let ac_nc = decode_rep::<AccessCheckReply>(&tokens.handle_access_check(
            &objects,
            &handles,
            &make_req(
                RequestCode::AccessCheck,
                &AccessCheckRequest {
                    handle: imp_h,
                    desired_access: MAXIMUM_ALLOWED,
                    mapping,
                    ..Default::default()
                },
                non_canon_sd,
                64,
            ),
        ));
        assert_eq!(ac_nc.access_status, STATUS_SUCCESS);
        assert_eq!(ac_nc.access_granted, 0x3);

        // 2. DENY ACE must not strip owner rights (READ_CONTROL | WRITE_DAC).
        let owner_dacl = encode_acl(&[
            Ace {
                ace_type: ACCESS_DENIED_ACE_TYPE,
                flags: 0,
                mask: READ_CONTROL | WRITE_DAC | 0x4,
                sid: Sid::builtin_admins(),
            },
            Ace {
                ace_type: ACCESS_ALLOWED_ACE_TYPE,
                flags: 0,
                mask: 0x2 | 0x4,
                sid: Sid::world(),
            },
        ]);
        let owner_sd = encode_sd(
            SE_DACL_PRESENT,
            Some(&Sid::local_user()),
            Some(&Sid::builtin_admins()),
            None,
            Some(&owner_dacl),
        );
        let ac_owner = decode_rep::<AccessCheckReply>(&tokens.handle_access_check(
            &objects,
            &handles,
            &make_req(
                RequestCode::AccessCheck,
                &AccessCheckRequest {
                    handle: imp_h,
                    desired_access: MAXIMUM_ALLOWED,
                    mapping,
                    ..Default::default()
                },
                owner_sd,
                64,
            ),
        ));
        assert_eq!(ac_owner.access_status, STATUS_SUCCESS);
        assert_eq!(ac_owner.access_granted, READ_CONTROL | WRITE_DAC | 0x2);

        // 3. DENY ACE must not strip ACCESS_SYSTEM_SECURITY granted via SeSecurityPrivilege.
        let mut ct_data = empty_objattr(0);
        ct_data.extend_from_slice(&Sid::local_user().to_bytes());
        ct_data.extend_from_slice(&(SE_GROUP_ENABLED | SE_GROUP_MANDATORY).to_ne_bytes());
        ct_data.extend_from_slice(&Sid::world().to_bytes());
        ct_data.extend_from_slice(&encode_luid_attrs(&[LuidAttr {
            luid: SE_SECURITY_PRIVILEGE,
            attrs: SE_PRIVILEGE_ENABLED,
        }]));
        let ct_rep = tokens.handle_create_token(
            &mut objects,
            &mut handles,
            &make_req(
                RequestCode::CreateToken,
                &CreateTokenRequest {
                    access: TOKEN_ALL_ACCESS,
                    primary: 0,
                    impersonation_level: SECURITY_IMPERSONATION,
                    group_count: 1,
                    primary_group: 0,
                    priv_count: 1,
                    ..Default::default()
                },
                ct_data,
                0,
            ),
        );
        assert_eq!(ct_rep.error(), STATUS_SUCCESS);
        let sec_h = decode_rep::<CreateTokenReply>(&ct_rep).token;
        let sec_dacl = encode_acl(&[
            Ace {
                ace_type: ACCESS_DENIED_ACE_TYPE,
                flags: 0,
                mask: ACCESS_SYSTEM_SECURITY | 0x4,
                sid: Sid::world(),
            },
            Ace {
                ace_type: ACCESS_ALLOWED_ACE_TYPE,
                flags: 0,
                mask: 0x1 | 0x4,
                sid: Sid::world(),
            },
        ]);
        let sec_sd = encode_sd(
            SE_DACL_PRESENT,
            Some(&Sid::local_system()),
            Some(&Sid::builtin_admins()),
            None,
            Some(&sec_dacl),
        );
        let ac_sec = decode_rep::<AccessCheckReply>(&tokens.handle_access_check(
            &objects,
            &handles,
            &make_req(
                RequestCode::AccessCheck,
                &AccessCheckRequest {
                    handle: sec_h,
                    desired_access: MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY,
                    mapping,
                    ..Default::default()
                },
                sec_sd,
                64,
            ),
        ));
        assert_eq!(ac_sec.access_status, STATUS_SUCCESS);
        assert_eq!(ac_sec.access_granted, ACCESS_SYSTEM_SECURITY | 0x1);
    }
}
