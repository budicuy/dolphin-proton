use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::protocol::{
    CLOSE_HANDLE_REQ_HANDLE_OFF, CREATE_KEY_REPLY_HKEY_OFF, CREATE_KEY_REQ_ACCESS_OFF,
    CREATE_KEY_REQ_OPTIONS_OFF, DELETE_KEY_REQ_HKEY_OFF, DELETE_KEY_VALUE_REQ_HKEY_OFF,
    DUP_HANDLE_REPLY_HANDLE_OFF, DUP_HANDLE_REQ_ACCESS_OFF, DUP_HANDLE_REQ_ATTRIBUTES_OFF,
    DUP_HANDLE_REQ_DST_PROC_OFF, DUP_HANDLE_REQ_OPTIONS_OFF, DUP_HANDLE_REQ_SRC_HANDLE_OFF,
    DUP_HANDLE_REQ_SRC_PROC_OFF, DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS,
    DUPLICATE_SAME_ATTRIBUTES, ENUM_KEY_REPLY_MAX_CLASS_OFF, ENUM_KEY_REPLY_MAX_DATA_OFF,
    ENUM_KEY_REPLY_MAX_SUBKEY_OFF, ENUM_KEY_REPLY_MAX_VALUE_OFF, ENUM_KEY_REPLY_MODIF_OFF,
    ENUM_KEY_REPLY_NAMELEN_OFF, ENUM_KEY_REPLY_SUBKEYS_OFF, ENUM_KEY_REPLY_TOTAL_OFF,
    ENUM_KEY_REPLY_VALUES_OFF, ENUM_KEY_REQ_HKEY_OFF, ENUM_KEY_REQ_INDEX_OFF,
    ENUM_KEY_REQ_INFO_CLASS_OFF, ENUM_KEY_VALUE_REPLY_NAMELEN_OFF, ENUM_KEY_VALUE_REPLY_TOTAL_OFF,
    ENUM_KEY_VALUE_REPLY_TYPE_OFF, ENUM_KEY_VALUE_REQ_HKEY_OFF, ENUM_KEY_VALUE_REQ_INDEX_OFF,
    ENUM_KEY_VALUE_REQ_INFO_CLASS_OFF, FLUSH_KEY_DONE_REQ_BRANCH_OFF, FLUSH_KEY_DONE_REQ_TS_OFF,
    FLUSH_KEY_REPLY_BRANCH_COUNT_OFF, FLUSH_KEY_REPLY_TOTAL_OFF, FLUSH_KEY_REPLY_TS_OFF,
    FLUSH_KEY_REQ_HKEY_OFF, GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE,
    GET_KEY_VALUE_REPLY_TOTAL_OFF, GET_KEY_VALUE_REPLY_TYPE_OFF, GET_KEY_VALUE_REQ_HKEY_OFF,
    GET_OBJ_INFO_REPLY_ACCESS_OFF, GET_OBJ_INFO_REPLY_HANDLE_COUNT_OFF,
    GET_OBJ_INFO_REPLY_REF_COUNT_OFF, GET_OBJ_INFO_REQ_HANDLE_OFF, GET_OBJ_NAME_REPLY_TOTAL_OFF,
    GET_OBJ_NAME_REQ_HANDLE_OFF, GET_OBJ_TYPE_REQ_HANDLE_OFF, GET_SEC_OBJ_REPLY_SD_LEN_OFF,
    GET_SEC_OBJ_REQ_HANDLE_OFF, KEY_ALL_ACCESS, KEY_BASIC_INFO, KEY_CACHED_INFO,
    KEY_ENUMERATE_SUB_KEYS, KEY_FULL_INFO, KEY_NAME_INFO, KEY_NODE_INFO, KEY_NOTIFY,
    KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, KEY_VALUE_BASIC_INFO, KEY_VALUE_FULL_INFO,
    KEY_VALUE_PARTIAL_INFO, KEY_WOW64_32KEY, KEY_WOW64_64KEY, KEY_WRITE, OBJ_INHERIT, OBJ_OPENLINK,
    OPEN_KEY_REPLY_HKEY_OFF, OPEN_KEY_REQ_ACCESS_OFF, OPEN_KEY_REQ_ATTRIBUTES_OFF,
    OPEN_KEY_REQ_PARENT_OFF, REG_LINK, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
    REG_OPTION_CREATE_LINK, REG_OPTION_VOLATILE, RENAME_KEY_REQ_HKEY_OFF, RawReply, RawRequest,
    SAVE_REGISTRY_REPLY_TOTAL_OFF, SAVE_REGISTRY_REQ_HKEY_OFF, SET_HANDLE_INFO_REPLY_OLD_FLAGS_OFF,
    SET_HANDLE_INFO_REQ_FLAGS_OFF, SET_HANDLE_INFO_REQ_HANDLE_OFF, SET_HANDLE_INFO_REQ_MASK_OFF,
    SET_KEY_VALUE_REQ_HKEY_OFF, SET_KEY_VALUE_REQ_NAMELEN_OFF, SET_KEY_VALUE_REQ_TYPE_OFF,
    SET_REG_NOTIFY_REQ_EVENT_OFF, SET_REG_NOTIFY_REQ_FILTER_OFF, SET_REG_NOTIFY_REQ_HKEY_OFF,
    SET_REG_NOTIFY_REQ_SUBTREE_OFF, SET_SEC_OBJ_REQ_HANDLE_OFF, STATUS_ACCESS_DENIED,
    STATUS_BUFFER_TOO_SMALL, STATUS_CANNOT_DELETE, STATUS_CHILD_MUST_BE_VOLATILE,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_KEY_DELETED, STATUS_NAME_TOO_LONG,
    STATUS_NO_MORE_ENTRIES, STATUS_OBJECT_NAME_EXISTS, STATUS_OBJECT_NAME_INVALID,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_PENDING, STATUS_PREDEFINED_HANDLE, STATUS_SUCCESS,
    SYNCHRONIZE, parse_object_attributes,
};
use crate::registry_format::{format_reg_v2, load_reg_v2_into, serialize_registry_branch};

pub const RUST_KEY_HANDLE_BASE: u32 = 0x2000_0000;

pub const KEY_VOLATILE: u32 = 0x0001;
pub const KEY_DELETED: u32 = 0x0002;
pub const KEY_DIRTY: u32 = 0x0004;
pub const KEY_SYMLINK: u32 = 0x0008;
pub const KEY_WOWREFLECT: u32 = 0x0010;
pub const KEY_PREDEF: u32 = 0x0020;
pub const KEY_WOWSHARE: u32 = 0x0040;

pub const TICKS_1601_TO_1970: i64 = 86_400 * (369 * 365 + 89) * 10_000_000;

const MAX_KEY_NAME_CHARS: usize = 256;
const MAX_VALUE_NAME_CHARS: usize = 16_383;
const MAX_SYMLINK_DEPTH: usize = 16;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

pub type KeyId = usize;

#[inline]
pub fn is_rust_key_handle(handle: u32) -> bool {
    (handle & 0xF000_0003) == RUST_KEY_HANDLE_BASE && (handle & 0x0FFF_FFFC) != 0
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PrefixType {
    Unknown,
    Win32,
    Win64,
}

#[derive(Debug, Clone)]
pub struct KeyValue {
    pub name: Vec<u16>,
    pub val_type: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct NotifyEntry {
    pub owner_tag: u64,
    pub hkey: u32,
    pub event_token: u64,
    pub subtree: bool,
    pub filter: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StandaloneNotify {
    pub owner_tag: u64,
    pub event_token: u64,
}

#[derive(Debug, Clone)]
pub struct TriggeredNotify {
    pub proc_id: u64,
    pub event_handle: u32,
}

#[derive(Debug, Clone)]
pub struct KeyNode {
    pub name: Vec<u16>,
    pub parent: Option<KeyId>,
    pub subkeys: Vec<KeyId>,
    pub wow6432node: Option<KeyId>,
    pub values: Vec<KeyValue>,
    pub class: Vec<u8>,
    pub sd: Vec<u8>,
    pub flags: u32,
    pub modif: i64,
    pub timestamp_counter: i64,
    pub handle_count: u32,
    pub notifies: Vec<NotifyEntry>,
}

#[derive(Debug, Copy, Clone)]
struct KeyHandleEntry {
    key_id: KeyId,
    access: u32,
    attributes: u32,
}

#[derive(Default)]
struct KeyHandleTable {
    slots: Vec<Option<KeyHandleEntry>>,
}

struct SaveBranch {
    key_id: KeyId,
    filename: &'static str,
}

pub struct Registry {
    prefix: PathBuf,
    nodes: Vec<KeyNode>,
    root_id: KeyId,
    hklm_id: KeyId,
    save_branches: Vec<SaveBranch>,
    prefix_type: PrefixType,
    change_ts: i64,
    proc_handles: HashMap<u64, KeyHandleTable>,
    max_handles: u32,
    flush_counter: u32,
}

pub fn utf16_to_bytes(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(units.len() * 2);
    for &u in units {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

pub fn bytes_to_utf16(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect()
}

pub fn ascii_to_utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[inline]
fn to_lower_utf16(u: u16) -> u16 {
    if (b'A' as u16..=b'Z' as u16).contains(&u) {
        u + 32
    } else if u < 128 {
        u
    } else {
        char::from_u32(u as u32)
            .and_then(|c| c.to_lowercase().next())
            .and_then(|c| u16::try_from(c as u32).ok())
            .unwrap_or(u)
    }
}

pub fn cmp_utf16_ci(a: &[u16], b: &[u16]) -> Ordering {
    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        let la = to_lower_utf16(a[i]);
        let lb = to_lower_utf16(b[i]);
        match la.cmp(&lb) {
            Ordering::Equal => continue,
            ord => return ord,
        }
    }
    a.len().cmp(&b.len())
}

fn is_wow6432node_elem(name: &[u16]) -> bool {
    const TARGET: [u16; 11] = [
        b'W' as u16,
        b'o' as u16,
        b'w' as u16,
        b'6' as u16,
        b'4' as u16,
        b'3' as u16,
        b'2' as u16,
        b'N' as u16,
        b'o' as u16,
        b'd' as u16,
        b'e' as u16,
    ];
    let elem = first_path_element(name);
    cmp_utf16_ci(elem, &TARGET) == Ordering::Equal
}

fn is_symlink_value_name(name: &[u16]) -> bool {
    const TARGET: [u16; 17] = [
        b'S' as u16,
        b'y' as u16,
        b'm' as u16,
        b'b' as u16,
        b'o' as u16,
        b'l' as u16,
        b'i' as u16,
        b'c' as u16,
        b'L' as u16,
        b'i' as u16,
        b'n' as u16,
        b'k' as u16,
        b'V' as u16,
        b'a' as u16,
        b'l' as u16,
        b'u' as u16,
        b'e' as u16,
    ];
    cmp_utf16_ci(name, &TARGET) == Ordering::Equal
}

fn first_path_element(path: &[u16]) -> &[u16] {
    match path.iter().position(|&c| c == b'\\' as u16) {
        Some(pos) => &path[..pos],
        None => path,
    }
}

fn skip_backslashes(path: &[u16]) -> &[u16] {
    let mut i = 0;
    while i < path.len() && path[i] == b'\\' as u16 {
        i += 1;
    }
    &path[i..]
}

fn current_nt_time() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (dur.as_secs() as i64)
        .saturating_mul(10_000_000)
        .saturating_add((dur.subsec_nanos() / 100) as i64)
        .saturating_add(TICKS_1601_TO_1970)
}

fn map_key_access(mut access: u32) -> u32 {
    if (access & MAXIMUM_ALLOWED) != 0 {
        access = (access & !MAXIMUM_ALLOWED) | KEY_ALL_ACCESS | SYNCHRONIZE;
    }
    if (access & GENERIC_READ) != 0 {
        access = (access & !GENERIC_READ) | KEY_READ;
    }
    if (access & GENERIC_WRITE) != 0 {
        access = (access & !GENERIC_WRITE) | KEY_WRITE;
    }
    if (access & GENERIC_EXECUTE) != 0 {
        access = (access & !GENERIC_EXECUTE) | KEY_READ;
    }
    if (access & GENERIC_ALL) != 0 {
        access = (access & !GENERIC_ALL) | KEY_ALL_ACCESS;
    }
    access & !(KEY_WOW64_64KEY | KEY_WOW64_32KEY)
}

fn local_user_sid_path() -> String {
    let mut sub1: u32 = 0;
    let mut sub2: u32 = 0;
    if let Ok(text) = fs::read_to_string("/etc/machine-id") {
        let hex: String = text.trim().chars().take(16).collect();
        if hex.len() == 16
            && let Ok(id) = u64::from_str_radix(&hex, 16)
        {
            sub1 = (id >> 32) as u32;
            sub2 = (id & 0xFFFF_FFFF) as u32;
        }
    }
    let uid = unsafe { libc::getuid() };
    format!("User\\S-1-5-21-{sub1}-{sub2}-{uid}-1000")
}

fn default_wire_sd() -> Vec<u8> {
    // Minimal valid Wine wire security_descriptor (SE_DACL_PRESENT = 4, zero-len SIDs/ACLs).
    let mut sd = vec![0u8; 20];
    sd[0..4].copy_from_slice(&4u32.to_ne_bytes());
    sd
}

impl Registry {
    pub fn new_empty() -> Self {
        let now = current_nt_time();
        let root = KeyNode {
            name: ascii_to_utf16("\\REGISTRY"),
            parent: None,
            subkeys: Vec::new(),
            wow6432node: None,
            values: Vec::new(),
            class: Vec::new(),
            sd: Vec::new(),
            flags: 0,
            modif: now,
            timestamp_counter: 0,
            handle_count: 0,
            notifies: Vec::new(),
        };
        let mut reg = Self {
            prefix: PathBuf::new(),
            nodes: vec![root],
            root_id: 0,
            hklm_id: 0,
            save_branches: Vec::new(),
            prefix_type: PrefixType::Win64,
            change_ts: 0,
            proc_handles: HashMap::new(),
            max_handles: 0,
            flush_counter: 0,
        };
        let hklm = reg.create_key_recursive_raw(0, &ascii_to_utf16("Machine"), now);
        reg.hklm_id = hklm;
        reg
    }

    pub fn load_from_prefix(prefix: &Path) -> std::io::Result<Self> {
        let winearch = std::env::var("WINEARCH").ok();
        Self::load_from_prefix_with_arch(prefix, winearch.as_deref())
    }

    pub fn load_from_prefix_with_arch(
        prefix: &Path,
        winearch: Option<&str>,
    ) -> std::io::Result<Self> {
        let now = current_nt_time();
        let mut reg = Self::new_empty();
        reg.prefix = prefix.to_path_buf();
        let hklm = reg.hklm_id;

        // 1. system.reg -> \REGISTRY\Machine
        let sys_path = prefix.join("system.reg");
        if let Ok(text) = fs::read_to_string(&sys_path) {
            if let Err(err) = load_reg_v2_into(&mut reg, hklm, &text, Some(0), now) {
                eprintln!(
                    "[dolphin-wineserver] warning: failed loading {}: 0x{err:08x}",
                    sys_path.display()
                );
            }
        } else {
            reg.prefix_type = if winearch == Some("win32") {
                PrefixType::Win32
            } else {
                PrefixType::Win64
            };
            let cs = reg.create_key_recursive_raw(
                hklm,
                &ascii_to_utf16("System\\CurrentControlSet"),
                now,
            );
            reg.set_key_flag_raw(cs, KEY_SYMLINK);
            let target = ascii_to_utf16("\\Registry\\Machine\\System\\ControlSet001");
            reg.set_value_raw(
                cs,
                ascii_to_utf16("SymbolicLinkValue"),
                REG_LINK,
                utf16_to_bytes(&target),
            );
        }
        reg.save_branches.push(SaveBranch {
            key_id: hklm,
            filename: "system.reg",
        });

        // 2. userdef.reg -> \REGISTRY\User\.Default
        let hku_def = reg.create_key_recursive_raw(0, &ascii_to_utf16("User\\.Default"), now);
        let userdef_path = prefix.join("userdef.reg");
        if let Ok(text) = fs::read_to_string(&userdef_path) {
            let _ = load_reg_v2_into(&mut reg, hku_def, &text, Some(0), now);
        }
        reg.save_branches.push(SaveBranch {
            key_id: hku_def,
            filename: "userdef.reg",
        });

        // 3. user.reg -> \REGISTRY\User\S-1-5-21-...
        let hkcu_rel = local_user_sid_path();
        let hkcu = reg.create_key_recursive_raw(0, &ascii_to_utf16(&hkcu_rel), now);
        let user_path = prefix.join("user.reg");
        if let Ok(text) = fs::read_to_string(&user_path) {
            let _ = load_reg_v2_into(&mut reg, hkcu, &text, Some(0), now);
        }
        reg.save_branches.push(SaveBranch {
            key_id: hkcu,
            filename: "user.reg",
        });

        // Match Wine's special key flags.
        let wow_reflect = reg.create_key_recursive_raw(
            hklm,
            &ascii_to_utf16("Software\\Classes\\Wow6432Node"),
            now,
        );
        reg.set_key_flag_raw(wow_reflect, KEY_WOWREFLECT);

        let hkcu_sw = reg.create_key_recursive_raw(hkcu, &ascii_to_utf16("Software"), now);
        reg.set_key_flag_raw(hkcu_sw, KEY_WOWSHARE);
        reg.nodes[hkcu_sw].wow6432node = None;

        let perflib = reg.create_key_recursive_raw(
            hklm,
            &ascii_to_utf16("Software\\Microsoft\\Windows NT\\CurrentVersion\\Perflib\\009"),
            now,
        );
        reg.set_key_flag_raw(perflib, KEY_PREDEF);

        // Clear all dirty bits after initial hive load so untouched hives never rewrite disk.
        for node in &mut reg.nodes {
            node.flags &= !KEY_DIRTY;
            node.timestamp_counter = 0;
        }
        reg.change_ts = 0;
        Ok(reg)
    }

    pub fn root_key_id(&self) -> KeyId {
        self.root_id
    }

    pub fn hklm_id(&self) -> KeyId {
        self.hklm_id
    }

    pub fn prefix_type(&self) -> PrefixType {
        self.prefix_type
    }

    pub fn set_prefix_type(&mut self, pt: PrefixType) {
        self.prefix_type = pt;
    }

    pub fn node(&self, id: KeyId) -> &KeyNode {
        &self.nodes[id]
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    fn validate_key_id(&self, key_id: KeyId) -> Result<(), u32> {
        let node = self.nodes.get(key_id).ok_or(STATUS_INVALID_HANDLE)?;
        if (node.flags & KEY_DELETED) != 0 {
            return Err(STATUS_KEY_DELETED);
        }
        Ok(())
    }

    pub fn query_key_full_name_utf16(&self, key_id: KeyId) -> Vec<u16> {
        if key_id >= self.nodes.len() {
            return Vec::new();
        }
        self.full_key_name_utf16(key_id)
    }

    pub fn key_sd(&self, key_id: KeyId) -> Vec<u8> {
        let Some(node) = self.nodes.get(key_id) else {
            return default_wire_sd();
        };
        if node.sd.is_empty() {
            default_wire_sd()
        } else {
            node.sd.clone()
        }
    }

    pub fn set_key_sd(&mut self, key_id: KeyId, sd: Vec<u8>) {
        if let Some(node) = self.nodes.get_mut(key_id) {
            node.sd = sd;
        }
    }

    pub fn inc_key_handle_count(&mut self, key_id: KeyId) {
        if let Some(node) = self.nodes.get_mut(key_id) {
            node.handle_count = node.handle_count.saturating_add(1);
        }
    }

    pub fn dec_key_handle_count(&mut self, key_id: KeyId) {
        if let Some(node) = self.nodes.get_mut(key_id) {
            node.handle_count = node.handle_count.saturating_sub(1);
        }
    }

    pub fn key_handle_count(&self, key_id: KeyId) -> u32 {
        self.nodes.get(key_id).map_or(0, |n| n.handle_count)
    }

    pub fn set_key_flag_raw(&mut self, id: KeyId, flag: u32) {
        self.nodes[id].flags |= flag;
    }

    pub fn set_key_class_raw(&mut self, id: KeyId, class: Vec<u8>) {
        self.nodes[id].class = class;
    }

    pub fn update_key_time_if_zero(&mut self, id: KeyId, modif: i64) {
        let mut cur = Some(id);
        while let Some(k) = cur {
            if self.nodes[k].modif != 0 {
                break;
            }
            self.nodes[k].modif = modif;
            cur = self.nodes[k].parent;
        }
    }

    pub fn detect_prefix_skip(&self, base_key: KeyId, first_elem: &[u16]) -> usize {
        let mut skip = 1usize;
        let mut cur = base_key;
        while cur != self.root_id {
            if cmp_utf16_ci(&self.nodes[cur].name, first_elem) == Ordering::Equal {
                return skip;
            }
            match self.nodes[cur].parent {
                Some(p) => cur = p,
                None => break,
            }
            skip += 1;
        }
        0
    }

    fn find_subkey(&self, parent: KeyId, name: &[u16]) -> Result<usize, usize> {
        self.nodes[parent]
            .subkeys
            .binary_search_by(|&id| cmp_utf16_ci(&self.nodes[id].name, name))
    }

    fn insert_child_raw(&mut self, parent: KeyId, name: Vec<u16>, modif: i64) -> KeyId {
        match self.find_subkey(parent, &name) {
            Ok(idx) => self.nodes[parent].subkeys[idx],
            Err(idx) => {
                let id = self.nodes.len();
                let is_wow_node = (self.nodes[parent].flags & KEY_WOWSHARE) == 0
                    && is_wow6432node_elem(&name)
                    && !is_wow6432node_elem(&self.nodes[parent].name);
                self.nodes.push(KeyNode {
                    name,
                    parent: Some(parent),
                    subkeys: Vec::new(),
                    wow6432node: None,
                    values: Vec::new(),
                    class: Vec::new(),
                    sd: Vec::new(),
                    flags: 0,
                    modif,
                    timestamp_counter: 0,
                    handle_count: 0,
                    notifies: Vec::new(),
                });
                self.nodes[parent].subkeys.insert(idx, id);
                if is_wow_node {
                    self.nodes[parent].wow6432node = Some(id);
                }
                id
            }
        }
    }

    pub fn create_key_recursive_raw(&mut self, base: KeyId, rel_path: &[u16], modif: i64) -> KeyId {
        let mut cur = base;
        let mut rest = skip_backslashes(rel_path);
        while !rest.is_empty() {
            let elem = first_path_element(rest);
            cur = self.insert_child_raw(cur, elem.to_vec(), modif);
            rest = skip_backslashes(&rest[elem.len()..]);
        }
        cur
    }

    fn find_value(&self, key_id: KeyId, name: &[u16]) -> Result<usize, usize> {
        self.nodes[key_id]
            .values
            .binary_search_by(|v| cmp_utf16_ci(&v.name, name))
    }

    pub fn set_value_raw(&mut self, key_id: KeyId, name: Vec<u16>, val_type: u32, data: Vec<u8>) {
        match self.find_value(key_id, &name) {
            Ok(idx) => {
                let v = &mut self.nodes[key_id].values[idx];
                v.val_type = val_type;
                v.data = data;
            }
            Err(idx) => {
                self.nodes[key_id].values.insert(
                    idx,
                    KeyValue {
                        name,
                        val_type,
                        data,
                    },
                );
            }
        }
    }

    pub fn collect_path_from_root(&self, key_id: KeyId) -> Vec<Vec<u16>> {
        let mut segs = Vec::new();
        let mut cur = Some(key_id);
        while let Some(id) = cur {
            segs.push(self.nodes[id].name.clone());
            cur = self.nodes[id].parent;
        }
        segs.reverse();
        segs
    }

    pub fn collect_path_relative_to(&self, key_id: KeyId, base_id: KeyId) -> Vec<Vec<u16>> {
        let mut segs = Vec::new();
        let mut cur = key_id;
        while cur != base_id {
            segs.push(self.nodes[cur].name.clone());
            match self.nodes[cur].parent {
                Some(p) => cur = p,
                None => break,
            }
        }
        segs.reverse();
        segs
    }

    pub fn collect_parent_names_leaf_to_root(&self, key_id: KeyId) -> Vec<Vec<u16>> {
        let mut out = Vec::new();
        let mut cur = Some(key_id);
        while let Some(id) = cur {
            out.push(self.nodes[id].name.clone());
            cur = self.nodes[id].parent;
        }
        out
    }

    fn full_key_name_utf16(&self, key_id: KeyId) -> Vec<u16> {
        let segs = self.collect_path_from_root(key_id);
        let mut out = Vec::new();
        for (i, seg) in segs.iter().enumerate() {
            if i > 0 {
                out.push(b'\\' as u16);
            }
            out.extend_from_slice(seg);
        }
        out
    }

    // --- Handle table helpers ---

    fn alloc_handle(&mut self, proc_id: u64, key_id: KeyId, access: u32, attributes: u32) -> u32 {
        let clean_access = map_key_access(access);
        let table = self.proc_handles.entry(proc_id).or_default();
        let entry = KeyHandleEntry {
            key_id,
            access: clean_access,
            attributes,
        };
        let slot_idx = if let Some(pos) = table.slots.iter().position(Option::is_none) {
            table.slots[pos] = Some(entry);
            pos
        } else {
            let pos = table.slots.len();
            table.slots.push(Some(entry));
            pos
        };
        self.nodes[key_id].handle_count = self.nodes[key_id].handle_count.saturating_add(1);
        let total_open: u32 = self
            .proc_handles
            .values()
            .map(|t| t.slots.iter().filter(|s| s.is_some()).count() as u32)
            .sum();
        if total_open > self.max_handles {
            self.max_handles = total_open;
        }
        RUST_KEY_HANDLE_BASE | (((slot_idx as u32) + 1) << 2)
    }

    fn lookup_handle(&self, proc_id: u64, handle: u32) -> Option<KeyHandleEntry> {
        if !is_rust_key_handle(handle) {
            return None;
        }
        let idx = ((handle & 0x0FFF_FFFF) >> 2).checked_sub(1)? as usize;
        self.proc_handles.get(&proc_id)?.slots.get(idx)?.as_ref().copied()
    }

    fn lookup_hkey(&self, proc_id: u64, handle: u32, _required_access: u32) -> Result<KeyHandleEntry, u32> {
        let entry = self
            .lookup_handle(proc_id, handle)
            .ok_or(STATUS_INVALID_HANDLE)?;
        if (self.nodes[entry.key_id].flags & KEY_DELETED) != 0 {
            return Err(STATUS_KEY_DELETED);
        }
        Ok(entry)
    }

    pub fn inherit_handles(&mut self, parent_proc_id: u64, child_proc_id: u64) {
        let Some(parent_table) = self.proc_handles.get(&parent_proc_id) else {
            return;
        };
        let mut inherited = Vec::with_capacity(parent_table.slots.len());
        let mut inc_keys = Vec::new();
        for slot in &parent_table.slots {
            if let Some(entry) = slot
                && (entry.attributes & OBJ_INHERIT) != 0
            {
                inherited.push(Some(*entry));
                inc_keys.push(entry.key_id);
            } else {
                inherited.push(None);
            }
        }
        for k in inc_keys {
            self.nodes[k].handle_count = self.nodes[k].handle_count.saturating_add(1);
        }
        self.proc_handles.insert(
            child_proc_id,
            KeyHandleTable { slots: inherited },
        );
    }

    pub fn close_process_handles(&mut self, proc_id: u64) -> Vec<TriggeredNotify> {
        let mut triggered = Vec::new();
        let Some(table) = self.proc_handles.remove(&proc_id) else {
            return triggered;
        };
        for (slot_idx, slot) in table.slots.into_iter().enumerate() {
            if let Some(entry) = slot {
                let handle = RUST_KEY_HANDLE_BASE | (((slot_idx as u32) + 1) << 2);
                self.nodes[entry.key_id].handle_count =
                    self.nodes[entry.key_id].handle_count.saturating_sub(1);
                triggered.extend(self.drain_matching_notifies(entry.key_id, proc_id, handle));
            }
        }
        triggered
    }

    // --- Dirty tracking & notifications ---

    fn mark_dirty(&mut self, mut key_id: KeyId) {
        self.change_ts += 1;
        let ts = self.change_ts;
        loop {
            let flags = self.nodes[key_id].flags;
            if (flags & (KEY_DIRTY | KEY_VOLATILE)) != 0 {
                break;
            }
            self.nodes[key_id].flags |= KEY_DIRTY;
            self.nodes[key_id].timestamp_counter = ts;
            match self.nodes[key_id].parent {
                Some(p) => key_id = p,
                None => break,
            }
        }
    }

    fn make_clean(&mut self, key_id: KeyId, ts: i64) {
        let flags = self.nodes[key_id].flags;
        if (flags & KEY_VOLATILE) != 0 || (flags & KEY_DIRTY) == 0 {
            return;
        }
        if self.nodes[key_id].timestamp_counter <= ts {
            self.nodes[key_id].flags &= !KEY_DIRTY;
        }
        let subs = self.nodes[key_id].subkeys.clone();
        for s in subs {
            self.make_clean(s, ts);
        }
    }

    fn drain_matching_notifies(
        &mut self,
        key_id: KeyId,
        owner_tag: u64,
        hkey: u32,
    ) -> Vec<TriggeredNotify> {
        let mut out = Vec::new();
        let mut keep = Vec::new();
        for n in self.nodes[key_id].notifies.drain(..) {
            if n.owner_tag == owner_tag && n.hkey == hkey {
                out.push(TriggeredNotify {
                    proc_id: n.owner_tag,
                    event_handle: n.event_token as u32,
                });
            } else {
                keep.push(n);
            }
        }
        self.nodes[key_id].notifies = keep;
        out
    }

    pub fn remove_notify_owner(&mut self, owner_tag: u64) {
        for node in &mut self.nodes {
            node.notifies.retain(|n| n.owner_tag != owner_tag);
        }
    }

    fn check_notifies(
        &mut self,
        key_id: KeyId,
        change: u32,
        direct: bool,
        out: &mut Vec<StandaloneNotify>,
    ) {
        let mut keep = Vec::new();
        for n in self.nodes[key_id].notifies.drain(..) {
            if (direct || n.subtree) && (change & n.filter) != 0 {
                out.push(StandaloneNotify {
                    owner_tag: n.owner_tag,
                    event_token: n.event_token,
                });
            } else {
                keep.push(n);
            }
        }
        self.nodes[key_id].notifies = keep;
    }

    fn touch_key_core(&mut self, key_id: KeyId, change: u32) -> Vec<StandaloneNotify> {
        self.nodes[key_id].modif = current_nt_time();
        self.mark_dirty(key_id);
        let mut out = Vec::new();
        self.check_notifies(key_id, change, true, &mut out);
        let mut cur = self.nodes[key_id].parent;
        while let Some(p) = cur {
            self.check_notifies(p, change, false, &mut out);
            cur = self.nodes[p].parent;
        }
        out
    }

    fn to_triggered(notifies: Vec<StandaloneNotify>) -> Vec<TriggeredNotify> {
        notifies
            .into_iter()
            .map(|n| TriggeredNotify {
                proc_id: n.owner_tag,
                event_handle: n.event_token as u32,
            })
            .collect()
    }

    // --- Path & symlink resolution ---

    fn grab_wow6432node(&self, key_id: KeyId) -> KeyId {
        if let Some(wow) = self.nodes[key_id].wow6432node
            && (self.nodes[wow].flags & KEY_WOWREFLECT) == 0
        {
            return wow;
        }
        key_id
    }

    fn get_wow6432node(&self, key_id: KeyId) -> Option<KeyId> {
        if let Some(wow) = self.nodes[key_id].wow6432node {
            return Some(wow);
        }
        let parent = self.nodes[key_id].parent?;
        if self.nodes[parent].wow6432node == Some(key_id) {
            return Some(key_id);
        }
        let pw = self.get_wow6432node(parent)?;
        if pw == parent {
            return Some(key_id);
        }
        let idx = self.find_subkey(pw, &self.nodes[key_id].name).ok()?;
        Some(self.nodes[pw].subkeys[idx])
    }

    fn symlink_target(&self, key_id: KeyId) -> Option<Vec<u16>> {
        const SYMLINK_VAL: [u16; 17] = [
            b'S' as u16,
            b'y' as u16,
            b'm' as u16,
            b'b' as u16,
            b'o' as u16,
            b'l' as u16,
            b'i' as u16,
            b'c' as u16,
            b'L' as u16,
            b'i' as u16,
            b'n' as u16,
            b'k' as u16,
            b'V' as u16,
            b'a' as u16,
            b'l' as u16,
            b'u' as u16,
            b'e' as u16,
        ];
        let idx = self.find_value(key_id, &SYMLINK_VAL).ok()?;
        let data = &self.nodes[key_id].values[idx].data;
        if data.len() < 2 {
            return None;
        }
        let mut units = bytes_to_utf16(data);
        while units.last() == Some(&0) {
            units.pop();
        }
        if units.first() != Some(&(b'\\' as u16)) {
            return None;
        }
        Some(units)
    }

    /// Resolve a registry path. If `create_leaf` is false, returns the existing `KeyId`.
    /// If `create_leaf` is true, returns `(parent_id, remaining_leaf_name)` if the final
    /// element does not exist, or `(existing_id, None)` if it already exists.
    fn resolve_path(
        &self,
        start_parent: Option<KeyId>,
        raw_path: &[u16],
        access: u32,
        attributes: u32,
        create_leaf: bool,
    ) -> Result<(KeyId, Option<Vec<u16>>), u32> {
        let mut cur = match start_parent {
            Some(p) => {
                if (self.nodes[p].flags & KEY_DELETED) != 0 {
                    return Err(STATUS_KEY_DELETED);
                }
                p
            }
            None => self.root_id,
        };
        let wow64_redir = (access & KEY_WOW64_64KEY) == 0;
        let open_link = (attributes & OBJ_OPENLINK) != 0;

        let mut remaining: Vec<u16> = skip_backslashes(raw_path).to_vec();
        if start_parent.is_none() {
            const REG_NAME: [u16; 8] = [
                b'R' as u16,
                b'E' as u16,
                b'G' as u16,
                b'I' as u16,
                b'S' as u16,
                b'T' as u16,
                b'R' as u16,
                b'Y' as u16,
            ];
            let first = first_path_element(&remaining);
            if cmp_utf16_ci(first, &REG_NAME) == Ordering::Equal {
                let tail = skip_backslashes(&remaining[first.len()..]).to_vec();
                remaining = tail;
            } else if !remaining.is_empty() {
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            }
        } else if wow64_redir
            && !remaining.is_empty()
            && !is_wow6432node_elem(&remaining)
            && let Some(wow_parent) = self.get_wow6432node(cur)
            && ((access & KEY_WOW64_32KEY) != 0 || (self.nodes[wow_parent].flags & KEY_WOWREFLECT) != 0)
        {
            cur = wow_parent;
        }

        let mut depth = 0usize;
        while !remaining.is_empty() {
            if (self.nodes[cur].flags & KEY_DELETED) != 0 {
                return Err(STATUS_KEY_DELETED);
            }
            if (self.nodes[cur].flags & KEY_SYMLINK) != 0 {
                depth += 1;
                if depth > MAX_SYMLINK_DEPTH {
                    return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                }
                let target = self
                    .symlink_target(cur)
                    .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
                let mut combined = target;
                combined.push(b'\\' as u16);
                combined.extend_from_slice(&remaining);
                // Re-resolve from root with remaining suffix attached.
                let stripped = skip_backslashes(&combined);
                const REG_NAME: [u16; 8] = [
                    b'R' as u16,
                    b'E' as u16,
                    b'G' as u16,
                    b'I' as u16,
                    b'S' as u16,
                    b'T' as u16,
                    b'R' as u16,
                    b'Y' as u16,
                ];
                let first = first_path_element(stripped);
                if cmp_utf16_ci(first, &REG_NAME) != Ordering::Equal {
                    return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                }
                cur = self.root_id;
                remaining = skip_backslashes(&stripped[first.len()..]).to_vec();
                continue;
            }

            let elem = first_path_element(&remaining).to_vec();
            if elem.len() > MAX_KEY_NAME_CHARS {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let tail = skip_backslashes(&remaining[elem.len()..]).to_vec();

            let found = match self.find_subkey(cur, &elem) {
                Ok(idx) => Some(self.nodes[cur].subkeys[idx]),
                Err(_) => {
                    if (self.nodes[cur].flags & KEY_WOWREFLECT) != 0 && wow64_redir {
                        if let Some(p) = self.nodes[cur].parent {
                            match self.find_subkey(p, &elem) {
                                Ok(idx) => Some(self.nodes[p].subkeys[idx]),
                                Err(_) => None,
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
            };

            let Some(mut next_id) = found else {
                if create_leaf && tail.is_empty() {
                    return Ok((cur, Some(elem)));
                }
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            };

            if !tail.is_empty() {
                if wow64_redir
                    && let Some(wow) = self.nodes[next_id].wow6432node
                    && !is_wow6432node_elem(&tail)
                {
                    next_id = wow;
                }
                cur = next_id;
                remaining = tail;
            } else {
                // Terminal element reached.
                if (self.nodes[next_id].flags & KEY_SYMLINK) != 0 && !open_link {
                    depth += 1;
                    if depth > MAX_SYMLINK_DEPTH {
                        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                    }
                    let target = self
                        .symlink_target(next_id)
                        .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
                    let stripped = skip_backslashes(&target);
                    const REG_NAME: [u16; 8] = [
                        b'R' as u16,
                        b'E' as u16,
                        b'G' as u16,
                        b'I' as u16,
                        b'S' as u16,
                        b'T' as u16,
                        b'R' as u16,
                        b'Y' as u16,
                    ];
                    let first = first_path_element(stripped);
                    if cmp_utf16_ci(first, &REG_NAME) != Ordering::Equal {
                        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                    }
                    cur = self.root_id;
                    remaining = skip_backslashes(&stripped[first.len()..]).to_vec();
                    continue;
                }
                cur = next_id;
                remaining = Vec::new();
            }
        }

        if wow64_redir {
            cur = self.grab_wow6432node(cur);
        }
        Ok((cur, None))
    }

    // --- KeyId-based Core API (shared by standalone & proxy handlers) ---

    #[allow(clippy::too_many_arguments)]
    fn create_key_inner(
        &mut self,
        parent_key: Option<KeyId>,
        name_utf16: &[u16],
        class: &[u8],
        sd: &[u8],
        access: u32,
        options: u32,
        attributes: u32,
        is_wow64: bool,
        fire_notifies: bool,
    ) -> Result<(KeyId, u32, Vec<StandaloneNotify>), u32> {
        if let Some(p) = parent_key {
            self.validate_key_id(p)?;
        }
        let mut access = access;
        if !is_wow64 {
            access = (access & !KEY_WOW64_32KEY) | KEY_WOW64_64KEY;
        }
        let effective_attrs = if (options & REG_OPTION_CREATE_LINK) != 0 {
            attributes | OBJ_OPENLINK
        } else {
            attributes
        };
        let (target_or_parent, leaf_opt) =
            self.resolve_path(parent_key, name_utf16, access, effective_attrs, true)?;

        if let Some(leaf_name) = leaf_opt {
            if (options & REG_OPTION_VOLATILE) == 0
                && (self.nodes[target_or_parent].flags & KEY_VOLATILE) != 0
            {
                return Err(STATUS_CHILD_MUST_BE_VOLATILE);
            }
            let now = current_nt_time();
            let id = self.insert_child_raw(target_or_parent, leaf_name, now);
            if (options & REG_OPTION_CREATE_LINK) != 0 {
                self.nodes[id].flags |= KEY_SYMLINK;
            }
            if (options & REG_OPTION_VOLATILE) != 0 {
                self.nodes[id].flags |= KEY_VOLATILE;
            } else {
                self.nodes[id].flags |= KEY_DIRTY;
            }
            if !sd.is_empty() {
                self.nodes[id].sd = sd.to_vec();
            }
            if !class.is_empty() {
                let even = class.len() & !1;
                self.nodes[id].class = class[..even].to_vec();
            }
            let triggered = if fire_notifies {
                self.touch_key_core(target_or_parent, REG_NOTIFY_CHANGE_NAME)
            } else {
                self.nodes[target_or_parent].modif = current_nt_time();
                self.mark_dirty(target_or_parent);
                Vec::new()
            };
            Ok((id, STATUS_SUCCESS, triggered))
        } else {
            let st = if (self.nodes[target_or_parent].flags & KEY_PREDEF) != 0 {
                STATUS_PREDEFINED_HANDLE
            } else {
                STATUS_OBJECT_NAME_EXISTS
            };
            if !class.is_empty() {
                let even = class.len() & !1;
                self.nodes[target_or_parent].class = class[..even].to_vec();
            }
            Ok((target_or_parent, st, Vec::new()))
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_key_core(
        &mut self,
        parent_key: Option<KeyId>,
        name_utf16: &[u16],
        class: &[u8],
        sd: &[u8],
        access: u32,
        options: u32,
        attributes: u32,
        is_wow64: bool,
    ) -> Result<(KeyId, u32), u32> {
        let (key_id, status, _) = self.create_key_inner(
            parent_key, name_utf16, class, sd, access, options, attributes, is_wow64, false,
        )?;
        Ok((key_id, status))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_key_core_with_notifies(
        &mut self,
        parent_key: Option<KeyId>,
        name_utf16: &[u16],
        class: &[u8],
        sd: &[u8],
        access: u32,
        options: u32,
        attributes: u32,
        is_wow64: bool,
    ) -> Result<(KeyId, u32, Vec<StandaloneNotify>), u32> {
        self.create_key_inner(
            parent_key, name_utf16, class, sd, access, options, attributes, is_wow64, true,
        )
    }

    pub fn open_key_core(
        &mut self,
        parent_key: Option<KeyId>,
        name_utf16: &[u16],
        access: u32,
        attributes: u32,
        is_wow64: bool,
    ) -> Result<KeyId, u32> {
        if let Some(p) = parent_key {
            self.validate_key_id(p)?;
        }
        let mut access = access;
        if !is_wow64 {
            access = (access & !KEY_WOW64_32KEY) | KEY_WOW64_64KEY;
        }
        if name_utf16.len() * 2 >= 65534 {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let (key_id, _) = self.resolve_path(parent_key, name_utf16, access, attributes, false)?;
        Ok(key_id)
    }

    pub fn delete_key_core(&mut self, key_id: KeyId) -> Result<Vec<StandaloneNotify>, u32> {
        self.validate_key_id(key_id)?;
        let Some(parent_id) = self.nodes[key_id].parent else {
            return Err(STATUS_ACCESS_DENIED);
        };
        if (self.nodes[key_id].flags & KEY_PREDEF) != 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        if !self.nodes[key_id].subkeys.is_empty() {
            return Err(STATUS_ACCESS_DENIED);
        }
        self.nodes[key_id].flags |= KEY_DELETED;
        if let Some(pos) = self.nodes[parent_id].subkeys.iter().position(|&id| id == key_id) {
            self.nodes[parent_id].subkeys.remove(pos);
        }
        if self.nodes[parent_id].wow6432node == Some(key_id) {
            self.nodes[parent_id].wow6432node = None;
        }
        self.nodes[key_id].parent = None;
        Ok(self.touch_key_core(parent_id, REG_NOTIFY_CHANGE_NAME))
    }

    pub fn enum_key_core(
        &self,
        mut key_id: KeyId,
        index: i32,
        info_class: i32,
        max_reply: usize,
    ) -> RawReply {
        let mut reply = RawReply::zeroed();
        if let Err(status) = self.validate_key_id(key_id) {
            reply.set_error(status);
            return reply;
        }
        if (self.nodes[key_id].flags & KEY_PREDEF) != 0 {
            reply.set_error(STATUS_INVALID_HANDLE);
            return reply;
        }
        if index != -1 {
            if index < 0 || (index as usize) >= self.nodes[key_id].subkeys.len() {
                reply.set_error(STATUS_NO_MORE_ENTRIES);
                return reply;
            }
            key_id = self.nodes[key_id].subkeys[index as usize];
        }
        let node = &self.nodes[key_id];
        let name_bytes = utf16_to_bytes(&node.name);
        let mut namelen = name_bytes.len();
        let mut classlen = node.class.len();
        let mut full_bytes = Vec::new();
        let mut max_subkey = 0usize;
        let mut max_class = 0usize;
        let mut max_value = 0usize;
        let mut max_data = 0usize;

        match info_class {
            KEY_NAME_INFO => {
                full_bytes = utf16_to_bytes(&self.full_key_name_utf16(key_id));
                namelen = full_bytes.len();
                classlen = 0;
            }
            KEY_BASIC_INFO => {
                classlen = 0;
            }
            KEY_NODE_INFO => {}
            KEY_FULL_INFO | KEY_CACHED_INFO => {
                for &sub_id in &node.subkeys {
                    let s = &self.nodes[sub_id];
                    max_subkey = max_subkey.max(s.name.len() * 2);
                    max_class = max_class.max(s.class.len());
                }
                for v in &node.values {
                    max_value = max_value.max(v.name.len() * 2);
                    max_data = max_data.max(v.data.len());
                }
                reply.write_u32(ENUM_KEY_REPLY_NAMELEN_OFF, namelen as u32);
                if info_class == KEY_CACHED_INFO {
                    classlen = 0;
                }
                namelen = 0;
            }
            _ => {
                reply.set_error(STATUS_INVALID_PARAMETER);
                return reply;
            }
        }

        let total = namelen + classlen;
        reply.write_i32(ENUM_KEY_REPLY_SUBKEYS_OFF, node.subkeys.len() as i32);
        reply.write_i32(ENUM_KEY_REPLY_MAX_SUBKEY_OFF, max_subkey as i32);
        reply.write_i32(ENUM_KEY_REPLY_MAX_CLASS_OFF, max_class as i32);
        reply.write_i32(ENUM_KEY_REPLY_VALUES_OFF, node.values.len() as i32);
        reply.write_i32(ENUM_KEY_REPLY_MAX_VALUE_OFF, max_value as i32);
        reply.write_i32(ENUM_KEY_REPLY_MAX_DATA_OFF, max_data as i32);
        reply.write_i64(ENUM_KEY_REPLY_MODIF_OFF, node.modif);
        reply.write_u32(ENUM_KEY_REPLY_TOTAL_OFF, total as u32);

        let out_len = total.min(max_reply);
        if out_len > 0 {
            let mut data = Vec::with_capacity(out_len);
            if out_len > namelen {
                reply.write_u32(ENUM_KEY_REPLY_NAMELEN_OFF, namelen as u32);
                data.extend_from_slice(&name_bytes);
                data.extend_from_slice(&node.class[..out_len - namelen]);
            } else if info_class == KEY_NAME_INFO {
                reply.write_u32(ENUM_KEY_REPLY_NAMELEN_OFF, namelen as u32);
                data.extend_from_slice(&full_bytes[..out_len]);
            } else {
                reply.write_u32(ENUM_KEY_REPLY_NAMELEN_OFF, out_len as u32);
                data.extend_from_slice(&name_bytes[..out_len]);
            }
            reply.set_data(data);
        }
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    pub fn set_value_core(
        &mut self,
        key_id: KeyId,
        name_utf16: &[u16],
        val_type: u32,
        data: &[u8],
    ) -> Result<Vec<StandaloneNotify>, u32> {
        self.validate_key_id(key_id)?;
        if (self.nodes[key_id].flags & KEY_PREDEF) != 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        if name_utf16.len() > MAX_VALUE_NAME_CHARS {
            return Err(STATUS_NAME_TOO_LONG);
        }
        if (self.nodes[key_id].flags & KEY_SYMLINK) != 0
            && (val_type != REG_LINK || !is_symlink_value_name(name_utf16))
        {
            return Err(STATUS_ACCESS_DENIED);
        }
        if let Ok(idx) = self.find_value(key_id, name_utf16) {
            let cur = &self.nodes[key_id].values[idx];
            if cur.val_type == val_type && cur.data == data {
                return Ok(Vec::new());
            }
        }
        self.set_value_raw(key_id, name_utf16.to_vec(), val_type, data.to_vec());
        Ok(self.touch_key_core(key_id, REG_NOTIFY_CHANGE_LAST_SET))
    }

    pub fn get_value_core(&self, key_id: KeyId, name_utf16: &[u16], max_reply: usize) -> RawReply {
        let mut reply = RawReply::zeroed();
        if let Err(status) = self.validate_key_id(key_id) {
            reply.set_error(status);
            return reply;
        }
        if (self.nodes[key_id].flags & KEY_PREDEF) != 0 {
            reply.set_error(STATUS_INVALID_HANDLE);
            return reply;
        }
        match self.find_value(key_id, name_utf16) {
            Ok(idx) => {
                let v = &self.nodes[key_id].values[idx];
                reply.write_u32(GET_KEY_VALUE_REPLY_TYPE_OFF, v.val_type);
                reply.write_u32(GET_KEY_VALUE_REPLY_TOTAL_OFF, v.data.len() as u32);
                let out_len = v.data.len().min(max_reply);
                if out_len > 0 {
                    reply.set_data(v.data[..out_len].to_vec());
                }
                reply.set_error(STATUS_SUCCESS);
            }
            Err(_) => {
                reply.write_i32(GET_KEY_VALUE_REPLY_TYPE_OFF, -1);
                reply.set_error(STATUS_OBJECT_NAME_NOT_FOUND);
            }
        }
        reply
    }

    pub fn enum_value_core(
        &self,
        key_id: KeyId,
        index: i32,
        info_class: i32,
        max_reply: usize,
    ) -> RawReply {
        let mut reply = RawReply::zeroed();
        if let Err(status) = self.validate_key_id(key_id) {
            reply.set_error(status);
            return reply;
        }
        if (self.nodes[key_id].flags & KEY_PREDEF) != 0 {
            reply.set_error(STATUS_INVALID_HANDLE);
            return reply;
        }
        if index < 0 || (index as usize) >= self.nodes[key_id].values.len() {
            reply.set_error(STATUS_NO_MORE_ENTRIES);
            return reply;
        }
        let v = &self.nodes[key_id].values[index as usize];
        let name_bytes = utf16_to_bytes(&v.name);
        let mut namelen = name_bytes.len();
        let total = match info_class {
            KEY_VALUE_BASIC_INFO => namelen,
            KEY_VALUE_FULL_INFO => namelen + v.data.len(),
            KEY_VALUE_PARTIAL_INFO => {
                namelen = 0;
                v.data.len()
            }
            _ => {
                reply.set_error(STATUS_INVALID_PARAMETER);
                return reply;
            }
        };
        reply.write_u32(ENUM_KEY_VALUE_REPLY_TYPE_OFF, v.val_type);
        reply.write_u32(ENUM_KEY_VALUE_REPLY_TOTAL_OFF, total as u32);
        let out_len = total.min(max_reply);
        if out_len > 0 {
            let mut data = Vec::with_capacity(out_len);
            if out_len > namelen {
                reply.write_u32(ENUM_KEY_VALUE_REPLY_NAMELEN_OFF, namelen as u32);
                data.extend_from_slice(&name_bytes);
                data.extend_from_slice(&v.data[..out_len - namelen]);
            } else {
                reply.write_u32(ENUM_KEY_VALUE_REPLY_NAMELEN_OFF, out_len as u32);
                data.extend_from_slice(&name_bytes[..out_len]);
            }
            reply.set_data(data);
        }
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    pub fn delete_value_core(
        &mut self,
        key_id: KeyId,
        name_utf16: &[u16],
    ) -> Result<Vec<StandaloneNotify>, u32> {
        self.validate_key_id(key_id)?;
        if (self.nodes[key_id].flags & KEY_PREDEF) != 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        match self.find_value(key_id, name_utf16) {
            Ok(idx) => {
                self.nodes[key_id].values.remove(idx);
                Ok(self.touch_key_core(key_id, REG_NOTIFY_CHANGE_LAST_SET))
            }
            Err(_) => Err(STATUS_OBJECT_NAME_NOT_FOUND),
        }
    }

    pub fn rename_key_core(
        &mut self,
        key_id: KeyId,
        new_name_utf16: &[u16],
    ) -> Result<Vec<StandaloneNotify>, u32> {
        self.validate_key_id(key_id)?;
        if new_name_utf16.is_empty()
            || new_name_utf16.len() > MAX_KEY_NAME_CHARS
            || new_name_utf16.contains(&(b'\\' as u16))
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let Some(parent_id) = self.nodes[key_id].parent else {
            return Err(STATUS_CANNOT_DELETE);
        };
        if self.find_subkey(parent_id, new_name_utf16).is_ok() {
            return Err(STATUS_CANNOT_DELETE);
        }
        if self.nodes[parent_id].wow6432node == Some(key_id) || is_wow6432node_elem(new_name_utf16) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if let Some(pos) = self.nodes[parent_id].subkeys.iter().position(|&id| id == key_id) {
            self.nodes[parent_id].subkeys.remove(pos);
        }
        self.nodes[key_id].name = new_name_utf16.to_vec();
        let insert_at = self.find_subkey(parent_id, new_name_utf16).unwrap_err();
        self.nodes[parent_id].subkeys.insert(insert_at, key_id);
        Ok(self.touch_key_core(key_id, REG_NOTIFY_CHANGE_NAME))
    }

    fn flush_key_inner(&self, key_id: KeyId) -> Result<(i64, u32, u32, Vec<u8>), u32> {
        self.validate_key_id(key_id)?;
        let node = &self.nodes[key_id];
        if (node.flags & KEY_DIRTY) == 0 || (node.flags & KEY_VOLATILE) != 0 {
            return Ok((self.change_ts, 0, 0, Vec::new()));
        }

        let branches = self.find_branches_for_key(key_id);
        let mut payloads = Vec::new();
        let mut total = 0usize;
        for br_idx in branches {
            let br = &self.save_branches[br_idx];
            if (self.nodes[br.key_id].flags & KEY_DIRTY) == 0 {
                continue;
            }
            let path_bytes = br.filename.as_bytes();
            let path_len = path_bytes.len() + 1;
            let bin = serialize_registry_branch(self, br.key_id);
            total += 4 + 4 + path_len + bin.len();
            payloads.push((br_idx, path_bytes, bin));
        }

        let branch_count = payloads.len() as u32;
        let mut buf = Vec::with_capacity(total);
        for (br_idx, path_bytes, bin) in payloads {
            buf.extend_from_slice(&(br_idx as i32).to_ne_bytes());
            buf.extend_from_slice(&((path_bytes.len() + 1) as i32).to_ne_bytes());
            buf.extend_from_slice(path_bytes);
            buf.push(0);
            buf.extend_from_slice(&bin);
        }
        Ok((self.change_ts, total as u32, branch_count, buf))
    }

    /// Returns `(ts, total_bytes, branch_count, payload)` for dirty save branches under `key_id`.
    pub fn flush_key_core(&mut self, key_id: KeyId) -> Result<(i64, u32, u32, Vec<u8>), u32> {
        self.flush_key_inner(key_id)
    }

    pub fn flush_key_done_core(&mut self, ts: i64, branch: u32) -> Result<(), u32> {
        let Some(br) = self.save_branches.get(branch as usize) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let br_key = br.key_id;
        self.make_clean(br_key, ts);
        Ok(())
    }

    pub fn save_registry_core(&self, key_id: KeyId, max_reply: usize) -> RawReply {
        let mut reply = RawReply::zeroed();
        if let Err(status) = self.validate_key_id(key_id) {
            reply.set_error(status);
            return reply;
        }
        let bin = serialize_registry_branch(self, key_id);
        reply.write_u32(SAVE_REGISTRY_REPLY_TOTAL_OFF, bin.len() as u32);
        if bin.len() > max_reply {
            reply.set_error(STATUS_BUFFER_TOO_SMALL);
            return reply;
        }
        reply.set_data(bin);
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    fn check_unload_subtree(&self, id: KeyId, is_root: bool) -> Result<(), u32> {
        if self.save_branches.iter().any(|br| br.key_id == id) {
            return Err(STATUS_ACCESS_DENIED);
        }
        let node = &self.nodes[id];
        if (node.flags & KEY_PREDEF) != 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        let max_handles = if is_root { 1 } else { 0 };
        if node.handle_count > max_handles {
            return Err(STATUS_CANNOT_DELETE);
        }
        for &sub in &node.subkeys {
            self.check_unload_subtree(sub, false)?;
        }
        Ok(())
    }

    fn mark_subtree_deleted(&mut self, id: KeyId) {
        self.nodes[id].flags |= KEY_DELETED;
        self.nodes[id].parent = None;
        self.nodes[id].notifies.clear();
        self.nodes[id].wow6432node = None;
        let subs = std::mem::take(&mut self.nodes[id].subkeys);
        for sub in subs {
            self.mark_subtree_deleted(sub);
        }
    }

    /// Load a Wine `.reg` v2 hive from an open Unix file descriptor into `target_key`.
    /// Duplicates `unix_fd` with `O_CLOEXEC` (matching Wine C `server/registry.c:load_registry`)
    /// so the caller retains ownership of the original descriptor.
    pub fn load_registry_from_fd(
        &mut self,
        target_key: KeyId,
        unix_fd: std::os::fd::RawFd,
    ) -> Result<(), u32> {
        use std::io::Read;
        use std::os::fd::FromRawFd;

        self.validate_key_id(target_key)?;
        if unix_fd < 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        let dup_fd = unsafe { libc::fcntl(unix_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            return Err(crate::protocol::errno_to_ntstatus(err));
        }
        let mut file = unsafe { File::from_raw_fd(dup_fd) };
        let mut text = String::new();
        if let Err(err) = file.read_to_string(&mut text) {
            return Err(match err.raw_os_error() {
                Some(code) => crate::protocol::errno_to_ntstatus(code),
                None => crate::protocol::STATUS_NOT_REGISTRY_FILE,
            });
        }
        let now = current_nt_time();
        load_reg_v2_into(self, target_key, &text, None, now)?;
        self.mark_dirty(target_key);
        Ok(())
    }

    pub fn unload_registry_core(&mut self, key_id: KeyId) -> Result<(), u32> {
        self.validate_key_id(key_id)?;
        let Some(parent_id) = self.nodes[key_id].parent else {
            return Err(STATUS_ACCESS_DENIED);
        };
        self.check_unload_subtree(key_id, true)?;
        if let Some(pos) = self.nodes[parent_id].subkeys.iter().position(|&id| id == key_id) {
            self.nodes[parent_id].subkeys.remove(pos);
        }
        if self.nodes[parent_id].wow6432node == Some(key_id) {
            self.nodes[parent_id].wow6432node = None;
        }
        self.mark_subtree_deleted(key_id);
        self.nodes[parent_id].modif = current_nt_time();
        self.mark_dirty(parent_id);
        Ok(())
    }

    pub fn set_notify_core(
        &mut self,
        key_id: KeyId,
        owner_tag: u64,
        event_token: u64,
        subtree: bool,
        filter: u32,
    ) -> Result<(), u32> {
        self.validate_key_id(key_id)?;
        self.nodes[key_id].notifies.push(NotifyEntry {
            owner_tag,
            hkey: 0,
            event_token,
            subtree,
            filter,
        });
        Ok(())
    }

    // --- Protocol Request Handlers ---

    pub fn handle_create_key(
        &mut self,
        proc_id: u64,
        is_wow64: bool,
        req: &RawRequest,
    ) -> (RawReply, Vec<TriggeredNotify>) {
        let mut reply = RawReply::zeroed();
        let access = req.read_u32(CREATE_KEY_REQ_ACCESS_OFF);
        let options = req.read_u32(CREATE_KEY_REQ_OPTIONS_OFF);
        let (attr, sd, name_bytes, after_data) = match parse_object_attributes(&req.data) {
            Ok(parts) => parts,
            Err(status) => {
                reply.set_error(status);
                return (reply, Vec::new());
            }
        };
        let parent = if attr.rootdir != 0 {
            match self.lookup_hkey(proc_id, attr.rootdir, 0) {
                Ok(entry) => Some(entry.key_id),
                Err(status) => {
                    reply.set_error(status);
                    return (reply, Vec::new());
                }
            }
        } else {
            None
        };
        let name = bytes_to_utf16(name_bytes);
        let (key_id, status, triggered) = match self.create_key_inner(
            parent,
            &name,
            after_data,
            sd,
            access,
            options,
            attr.attributes,
            is_wow64,
            true,
        ) {
            Ok(res) => res,
            Err(status) => {
                reply.set_error(status);
                return (reply, Vec::new());
            }
        };
        let effective_access = if !is_wow64 {
            (access & !KEY_WOW64_32KEY) | KEY_WOW64_64KEY
        } else {
            access
        };
        let hkey = self.alloc_handle(proc_id, key_id, effective_access, attr.attributes);
        reply.set_error(status);
        reply.write_u32(CREATE_KEY_REPLY_HKEY_OFF, hkey);
        (reply, Self::to_triggered(triggered))
    }

    pub fn handle_open_key(&mut self, proc_id: u64, is_wow64: bool, req: &RawRequest) -> RawReply {
        let mut reply = RawReply::zeroed();
        let parent_handle = req.read_u32(OPEN_KEY_REQ_PARENT_OFF);
        let access = req.read_u32(OPEN_KEY_REQ_ACCESS_OFF);
        let attributes = req.read_u32(OPEN_KEY_REQ_ATTRIBUTES_OFF);
        if req.data.len() >= 65534 {
            reply.set_error(STATUS_OBJECT_NAME_INVALID);
            return reply;
        }
        let parent = if parent_handle != 0 {
            match self.lookup_hkey(proc_id, parent_handle, 0) {
                Ok(entry) => Some(entry.key_id),
                Err(status) => {
                    reply.set_error(status);
                    return reply;
                }
            }
        } else {
            None
        };
        let name = bytes_to_utf16(&req.data);
        let key_id = match self.open_key_core(parent, &name, access, attributes, is_wow64) {
            Ok(id) => id,
            Err(status) => {
                reply.set_error(status);
                return reply;
            }
        };
        let effective_access = if !is_wow64 {
            (access & !KEY_WOW64_32KEY) | KEY_WOW64_64KEY
        } else {
            access
        };
        let hkey = self.alloc_handle(proc_id, key_id, effective_access, attributes);
        let status = if (self.nodes[key_id].flags & KEY_PREDEF) != 0 {
            STATUS_PREDEFINED_HANDLE
        } else {
            STATUS_SUCCESS
        };
        reply.set_error(status);
        reply.write_u32(OPEN_KEY_REPLY_HKEY_OFF, hkey);
        reply
    }

    pub fn handle_delete_key(
        &mut self,
        proc_id: u64,
        req: &RawRequest,
    ) -> (RawReply, Vec<TriggeredNotify>) {
        let mut reply = RawReply::zeroed();
        let hkey = req.read_u32(DELETE_KEY_REQ_HKEY_OFF);
        let entry = match self.lookup_hkey(proc_id, hkey, 0) {
            Ok(e) => e,
            Err(status) => {
                reply.set_error(status);
                return (reply, Vec::new());
            }
        };
        match self.delete_key_core(entry.key_id) {
            Ok(triggered) => {
                reply.set_error(STATUS_SUCCESS);
                (reply, Self::to_triggered(triggered))
            }
            Err(status) => {
                reply.set_error(status);
                (reply, Vec::new())
            }
        }
    }

    pub fn handle_enum_key(&self, proc_id: u64, req: &RawRequest) -> RawReply {
        let hkey = req.read_u32(ENUM_KEY_REQ_HKEY_OFF);
        let index = req.read_i32(ENUM_KEY_REQ_INDEX_OFF);
        let info_class = req.read_i32(ENUM_KEY_REQ_INFO_CLASS_OFF);
        let required = if index == -1 { 0 } else { KEY_ENUMERATE_SUB_KEYS };
        let entry = match self.lookup_hkey(proc_id, hkey, required) {
            Ok(e) => e,
            Err(status) => {
                let mut reply = RawReply::zeroed();
                reply.set_error(status);
                return reply;
            }
        };
        self.enum_key_core(entry.key_id, index, info_class, req.reply_max_size() as usize)
    }

    pub fn handle_set_key_value(
        &mut self,
        proc_id: u64,
        req: &RawRequest,
    ) -> (RawReply, Vec<TriggeredNotify>) {
        let mut reply = RawReply::zeroed();
        let hkey = req.read_u32(SET_KEY_VALUE_REQ_HKEY_OFF);
        let val_type = req.read_u32(SET_KEY_VALUE_REQ_TYPE_OFF);
        let namelen = req.read_u32(SET_KEY_VALUE_REQ_NAMELEN_OFF) as usize;
        if namelen > req.data.len() {
            reply.set_error(STATUS_INVALID_PARAMETER);
            return (reply, Vec::new());
        }
        let even_namelen = namelen & !1;
        let name = bytes_to_utf16(&req.data[..even_namelen]);
        let val_data = &req.data[namelen..];

        let entry = match self.lookup_hkey(proc_id, hkey, KEY_SET_VALUE) {
            Ok(e) => e,
            Err(status) => {
                reply.set_error(status);
                return (reply, Vec::new());
            }
        };
        match self.set_value_core(entry.key_id, &name, val_type, val_data) {
            Ok(triggered) => {
                reply.set_error(STATUS_SUCCESS);
                (reply, Self::to_triggered(triggered))
            }
            Err(status) => {
                reply.set_error(status);
                (reply, Vec::new())
            }
        }
    }

    pub fn handle_get_key_value(&self, proc_id: u64, req: &RawRequest) -> RawReply {
        let hkey = req.read_u32(GET_KEY_VALUE_REQ_HKEY_OFF);
        let entry = match self.lookup_hkey(proc_id, hkey, KEY_QUERY_VALUE) {
            Ok(e) => e,
            Err(status) => {
                let mut reply = RawReply::zeroed();
                reply.set_error(status);
                return reply;
            }
        };
        let name = bytes_to_utf16(&req.data);
        self.get_value_core(entry.key_id, &name, req.reply_max_size() as usize)
    }

    pub fn handle_enum_key_value(&self, proc_id: u64, req: &RawRequest) -> RawReply {
        let hkey = req.read_u32(ENUM_KEY_VALUE_REQ_HKEY_OFF);
        let index = req.read_i32(ENUM_KEY_VALUE_REQ_INDEX_OFF);
        let info_class = req.read_i32(ENUM_KEY_VALUE_REQ_INFO_CLASS_OFF);
        let entry = match self.lookup_hkey(proc_id, hkey, KEY_QUERY_VALUE) {
            Ok(e) => e,
            Err(status) => {
                let mut reply = RawReply::zeroed();
                reply.set_error(status);
                return reply;
            }
        };
        self.enum_value_core(entry.key_id, index, info_class, req.reply_max_size() as usize)
    }

    pub fn handle_delete_key_value(
        &mut self,
        proc_id: u64,
        req: &RawRequest,
    ) -> (RawReply, Vec<TriggeredNotify>) {
        let mut reply = RawReply::zeroed();
        let hkey = req.read_u32(DELETE_KEY_VALUE_REQ_HKEY_OFF);
        let entry = match self.lookup_hkey(proc_id, hkey, KEY_SET_VALUE) {
            Ok(e) => e,
            Err(status) => {
                reply.set_error(status);
                return (reply, Vec::new());
            }
        };
        let name = bytes_to_utf16(&req.data);
        match self.delete_value_core(entry.key_id, &name) {
            Ok(triggered) => {
                reply.set_error(STATUS_SUCCESS);
                (reply, Self::to_triggered(triggered))
            }
            Err(status) => {
                reply.set_error(status);
                (reply, Vec::new())
            }
        }
    }

    pub fn handle_rename_key(
        &mut self,
        proc_id: u64,
        req: &RawRequest,
    ) -> (RawReply, Vec<TriggeredNotify>) {
        let mut reply = RawReply::zeroed();
        let hkey = req.read_u32(RENAME_KEY_REQ_HKEY_OFF);
        let entry = match self.lookup_hkey(proc_id, hkey, KEY_WRITE) {
            Ok(e) => e,
            Err(status) => {
                reply.set_error(status);
                return (reply, Vec::new());
            }
        };
        let new_name = bytes_to_utf16(&req.data);
        match self.rename_key_core(entry.key_id, &new_name) {
            Ok(triggered) => {
                reply.set_error(STATUS_SUCCESS);
                (reply, Self::to_triggered(triggered))
            }
            Err(status) => {
                reply.set_error(status);
                (reply, Vec::new())
            }
        }
    }

    fn find_branches_for_key(&self, key_id: KeyId) -> Vec<usize> {
        let mut out = Vec::new();
        for (idx, br) in self.save_branches.iter().enumerate() {
            let mut cur = self.nodes[br.key_id].parent;
            while let Some(p) = cur {
                if p == key_id {
                    out.push(idx);
                    break;
                }
                cur = self.nodes[p].parent;
            }
        }
        if !out.is_empty() {
            return out;
        }
        let mut cur = Some(key_id);
        while let Some(k) = cur {
            if let Some(idx) = self.save_branches.iter().position(|br| br.key_id == k) {
                out.push(idx);
                break;
            }
            cur = self.nodes[k].parent;
        }
        out
    }

    pub fn handle_flush_key(&self, proc_id: u64, req: &RawRequest) -> RawReply {
        let mut reply = RawReply::zeroed();
        let hkey = req.read_u32(FLUSH_KEY_REQ_HKEY_OFF);
        let entry = match self.lookup_hkey(proc_id, hkey, 0) {
            Ok(e) => e,
            Err(status) => {
                reply.set_error(status);
                return reply;
            }
        };
        let (ts, total, branch_count, buf) = match self.flush_key_inner(entry.key_id) {
            Ok(res) => res,
            Err(status) => {
                reply.set_error(status);
                return reply;
            }
        };
        reply.write_i64(FLUSH_KEY_REPLY_TS_OFF, ts);
        reply.write_i32(FLUSH_KEY_REPLY_BRANCH_COUNT_OFF, branch_count as i32);
        reply.write_u32(FLUSH_KEY_REPLY_TOTAL_OFF, total);
        if (total as usize) > req.reply_max_size() as usize {
            reply.set_error(STATUS_BUFFER_TOO_SMALL);
            return reply;
        }
        if !buf.is_empty() {
            reply.set_data(buf);
        }
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    pub fn handle_flush_key_done(&mut self, req: &RawRequest) -> RawReply {
        let mut reply = RawReply::zeroed();
        let ts = req.read_i64(FLUSH_KEY_DONE_REQ_TS_OFF);
        let branch = req.read_i32(FLUSH_KEY_DONE_REQ_BRANCH_OFF);
        if branch < 0 {
            reply.set_error(STATUS_INVALID_PARAMETER);
            return reply;
        }
        match self.flush_key_done_core(ts, branch as u32) {
            Ok(()) => reply.set_error(STATUS_SUCCESS),
            Err(status) => reply.set_error(status),
        }
        reply
    }

    pub fn handle_save_registry(&self, proc_id: u64, req: &RawRequest) -> RawReply {
        let hkey = req.read_u32(SAVE_REGISTRY_REQ_HKEY_OFF);
        let entry = match self.lookup_hkey(proc_id, hkey, 0) {
            Ok(e) => e,
            Err(status) => {
                let mut reply = RawReply::zeroed();
                reply.set_error(status);
                return reply;
            }
        };
        self.save_registry_core(entry.key_id, req.reply_max_size() as usize)
    }

    pub fn handle_set_registry_notification(
        &mut self,
        proc_id: u64,
        req: &RawRequest,
    ) -> (RawReply, Option<u32>) {
        let mut reply = RawReply::zeroed();
        let hkey = req.read_u32(SET_REG_NOTIFY_REQ_HKEY_OFF);
        let event = req.read_u32(SET_REG_NOTIFY_REQ_EVENT_OFF);
        let subtree = req.read_i32(SET_REG_NOTIFY_REQ_SUBTREE_OFF) != 0;
        let filter = req.read_u32(SET_REG_NOTIFY_REQ_FILTER_OFF);
        let entry = match self.lookup_hkey(proc_id, hkey, KEY_NOTIFY) {
            Ok(e) => e,
            Err(status) => {
                reply.set_error(status);
                return (reply, None);
            }
        };
        let notifies = &mut self.nodes[entry.key_id].notifies;
        let (eff_subtree, eff_filter) = if let Some(existing) = notifies
            .iter()
            .find(|n| n.owner_tag == proc_id && n.hkey == hkey)
        {
            (existing.subtree, existing.filter)
        } else {
            (subtree, filter)
        };
        notifies.push(NotifyEntry {
            owner_tag: proc_id,
            hkey,
            event_token: event as u64,
            subtree: eff_subtree,
            filter: eff_filter,
        });
        reply.set_error(STATUS_PENDING);
        (reply, Some(event))
    }

    // --- Object handle operations for Rust key handles ---

    pub fn handle_close_handle(
        &mut self,
        proc_id: u64,
        req: &RawRequest,
    ) -> (RawReply, Vec<TriggeredNotify>) {
        let mut reply = RawReply::zeroed();
        let handle = req.read_u32(CLOSE_HANDLE_REQ_HANDLE_OFF);
        let Some(idx) = ((handle & 0x0FFF_FFFF) >> 2).checked_sub(1).map(|v| v as usize) else {
            reply.set_error(STATUS_INVALID_HANDLE);
            return (reply, Vec::new());
        };
        let Some(table) = self.proc_handles.get_mut(&proc_id) else {
            reply.set_error(STATUS_INVALID_HANDLE);
            return (reply, Vec::new());
        };
        let Some(entry) = table.slots.get_mut(idx).and_then(Option::take) else {
            reply.set_error(STATUS_INVALID_HANDLE);
            return (reply, Vec::new());
        };
        self.nodes[entry.key_id].handle_count =
            self.nodes[entry.key_id].handle_count.saturating_sub(1);
        let triggered = self.drain_matching_notifies(entry.key_id, proc_id, handle);
        reply.set_error(STATUS_SUCCESS);
        (reply, triggered)
    }

    pub fn handle_set_handle_info(&mut self, proc_id: u64, req: &RawRequest) -> RawReply {
        let mut reply = RawReply::zeroed();
        let handle = req.read_u32(SET_HANDLE_INFO_REQ_HANDLE_OFF);
        let flags = req.read_u32(SET_HANDLE_INFO_REQ_FLAGS_OFF);
        let mask = req.read_u32(SET_HANDLE_INFO_REQ_MASK_OFF);
        let Some(idx) = ((handle & 0x0FFF_FFFF) >> 2).checked_sub(1).map(|v| v as usize) else {
            reply.set_error(STATUS_INVALID_HANDLE);
            return reply;
        };
        let Some(entry) = self
            .proc_handles
            .get_mut(&proc_id)
            .and_then(|t| t.slots.get_mut(idx))
            .and_then(Option::as_mut)
        else {
            reply.set_error(STATUS_INVALID_HANDLE);
            return reply;
        };
        reply.write_u32(SET_HANDLE_INFO_REPLY_OLD_FLAGS_OFF, entry.attributes);
        entry.attributes = (entry.attributes & !mask) | (flags & mask);
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    pub fn handle_dup_handle(
        &mut self,
        proc_id: u64,
        req: &RawRequest,
    ) -> (RawReply, Vec<TriggeredNotify>) {
        let mut reply = RawReply::zeroed();
        let src_proc = req.read_u32(DUP_HANDLE_REQ_SRC_PROC_OFF);
        let src_handle = req.read_u32(DUP_HANDLE_REQ_SRC_HANDLE_OFF);
        let dst_proc = req.read_u32(DUP_HANDLE_REQ_DST_PROC_OFF);
        let req_access = req.read_u32(DUP_HANDLE_REQ_ACCESS_OFF);
        let req_attrs = req.read_u32(DUP_HANDLE_REQ_ATTRIBUTES_OFF);
        let options = req.read_u32(DUP_HANDLE_REQ_OPTIONS_OFF);

        let is_self = |p: u32| p == 0 || p == u32::MAX;
        if !is_self(src_proc) || !is_self(dst_proc) {
            reply.set_error(STATUS_INVALID_HANDLE);
            return (reply, Vec::new());
        }
        let Some(entry) = self.lookup_handle(proc_id, src_handle) else {
            reply.set_error(STATUS_INVALID_HANDLE);
            return (reply, Vec::new());
        };
        let access = if (options & DUPLICATE_SAME_ACCESS) != 0 {
            entry.access
        } else {
            map_key_access(req_access)
        };
        let attrs = if (options & DUPLICATE_SAME_ATTRIBUTES) != 0 {
            entry.attributes
        } else {
            req_attrs
        };
        let new_handle = self.alloc_handle(proc_id, entry.key_id, access, attrs);
        let mut triggered = Vec::new();
        if (options & DUPLICATE_CLOSE_SOURCE) != 0
            && let Some(idx) = ((src_handle & 0x0FFF_FFFF) >> 2)
                .checked_sub(1)
                .map(|v| v as usize)
            && let Some(table) = self.proc_handles.get_mut(&proc_id)
            && let Some(old) = table.slots.get_mut(idx).and_then(Option::take)
        {
            self.nodes[old.key_id].handle_count =
                self.nodes[old.key_id].handle_count.saturating_sub(1);
            triggered = self.drain_matching_notifies(old.key_id, proc_id, src_handle);
        }
        reply.write_u32(DUP_HANDLE_REPLY_HANDLE_OFF, new_handle);
        reply.set_error(STATUS_SUCCESS);
        (reply, triggered)
    }

    pub fn handle_get_object_info(&self, proc_id: u64, req: &RawRequest) -> RawReply {
        let mut reply = RawReply::zeroed();
        let handle = req.read_u32(GET_OBJ_INFO_REQ_HANDLE_OFF);
        let Some(entry) = self.lookup_handle(proc_id, handle) else {
            reply.set_error(STATUS_INVALID_HANDLE);
            return reply;
        };
        let hc = self.nodes[entry.key_id].handle_count;
        reply.write_u32(GET_OBJ_INFO_REPLY_ACCESS_OFF, entry.access);
        reply.write_u32(GET_OBJ_INFO_REPLY_REF_COUNT_OFF, hc + 1);
        reply.write_u32(GET_OBJ_INFO_REPLY_HANDLE_COUNT_OFF, hc);
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    pub fn handle_get_object_name(&self, proc_id: u64, req: &RawRequest) -> RawReply {
        let mut reply = RawReply::zeroed();
        let handle = req.read_u32(GET_OBJ_NAME_REQ_HANDLE_OFF);
        let Some(entry) = self.lookup_handle(proc_id, handle) else {
            reply.set_error(STATUS_INVALID_HANDLE);
            return reply;
        };
        if (self.nodes[entry.key_id].flags & KEY_DELETED) != 0 {
            reply.set_error(STATUS_KEY_DELETED);
            return reply;
        }
        let name_bytes = utf16_to_bytes(&self.query_key_full_name_utf16(entry.key_id));
        reply.write_u32(GET_OBJ_NAME_REPLY_TOTAL_OFF, name_bytes.len() as u32);
        let out_len = name_bytes.len().min(req.reply_max_size() as usize);
        if out_len > 0 {
            reply.set_data(name_bytes[..out_len].to_vec());
        }
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    pub fn handle_get_object_type(&self, proc_id: u64, req: &RawRequest) -> RawReply {
        let mut reply = RawReply::zeroed();
        let handle = req.read_u32(GET_OBJ_TYPE_REQ_HANDLE_OFF);
        if self.lookup_handle(proc_id, handle).is_none() {
            reply.set_error(STATUS_INVALID_HANDLE);
            return reply;
        }
        let type_name = utf16_to_bytes(&ascii_to_utf16("Key"));
        let total = 44 + type_name.len();
        if total > req.reply_max_size() as usize {
            reply.set_error(STATUS_BUFFER_TOO_SMALL);
            return reply;
        }
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&(type_name.len() as u32).to_ne_bytes()); // name_len
        buf.extend_from_slice(&0u32.to_ne_bytes()); // index
        buf.extend_from_slice(&(self.nodes.len() as u32).to_ne_bytes()); // obj_count
        let hc: u32 = self.nodes.iter().map(|n| n.handle_count).sum();
        buf.extend_from_slice(&hc.to_ne_bytes()); // handle_count
        buf.extend_from_slice(&(self.nodes.len() as u32).to_ne_bytes()); // obj_max
        buf.extend_from_slice(&self.max_handles.to_ne_bytes()); // handle_max
        buf.extend_from_slice(&(KEY_ALL_ACCESS | SYNCHRONIZE).to_ne_bytes()); // valid_access
        buf.extend_from_slice(&KEY_READ.to_ne_bytes());
        buf.extend_from_slice(&KEY_WRITE.to_ne_bytes());
        buf.extend_from_slice(&KEY_READ.to_ne_bytes());
        buf.extend_from_slice(&KEY_ALL_ACCESS.to_ne_bytes());
        buf.extend_from_slice(&type_name);
        reply.set_data(buf);
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    pub fn handle_get_security_object(&self, proc_id: u64, req: &RawRequest) -> RawReply {
        let mut reply = RawReply::zeroed();
        let handle = req.read_u32(GET_SEC_OBJ_REQ_HANDLE_OFF);
        let Some(entry) = self.lookup_handle(proc_id, handle) else {
            reply.set_error(STATUS_INVALID_HANDLE);
            return reply;
        };
        let sd = self.key_sd(entry.key_id);
        reply.write_u32(GET_SEC_OBJ_REPLY_SD_LEN_OFF, sd.len() as u32);
        if sd.len() > req.reply_max_size() as usize {
            reply.set_error(STATUS_BUFFER_TOO_SMALL);
            return reply;
        }
        reply.set_data(sd);
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    pub fn handle_set_security_object(&mut self, proc_id: u64, req: &RawRequest) -> RawReply {
        let mut reply = RawReply::zeroed();
        let handle = req.read_u32(SET_SEC_OBJ_REQ_HANDLE_OFF);
        let Some(entry) = self.lookup_handle(proc_id, handle) else {
            reply.set_error(STATUS_INVALID_HANDLE);
            return reply;
        };
        if req.data.len() >= 20 {
            self.set_key_sd(entry.key_id, req.data.clone());
        }
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    // --- Disk persistence ---

    pub fn flush_dirty_hives(&mut self) {
        if self.prefix.as_os_str().is_empty() {
            return;
        }
        let pid = std::process::id();
        let dirty_branches: Vec<(KeyId, &'static str)> = self
            .save_branches
            .iter()
            .filter(|br| (self.nodes[br.key_id].flags & KEY_DIRTY) != 0)
            .map(|br| (br.key_id, br.filename))
            .collect();

        for (key_id, filename) in dirty_branches {
            let content = format_reg_v2(self, key_id);
            let target = self.prefix.join(filename);
            self.flush_counter = self.flush_counter.wrapping_add(1);
            let tmp = self
                .prefix
                .join(format!("reg{pid:x}{:04x}.tmp", self.flush_counter));
            let written = File::create(&tmp).and_then(|mut f| {
                f.write_all(content.as_bytes())?;
                f.flush()
            });
            if written.is_ok() && fs::rename(&tmp, &target).is_ok() {
                self.make_clean(key_id, self.change_ts);
            } else {
                let _ = fs::remove_file(&tmp);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{OBJ_CASE_INSENSITIVE, REG_DWORD, REG_SZ};

    fn make_objattr(rootdir: u32, name: &str, attrs: u32) -> Vec<u8> {
        let name_bytes = utf16_to_bytes(&ascii_to_utf16(name));
        let mut out = Vec::new();
        out.extend_from_slice(&rootdir.to_ne_bytes());
        out.extend_from_slice(&attrs.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&(name_bytes.len() as u32).to_ne_bytes());
        out.extend_from_slice(&name_bytes);
        out
    }

    #[test]
    fn handle_bit_layout_is_disjoint_and_valid() {
        assert!(!is_rust_key_handle(0));
        assert!(!is_rust_key_handle(0x0000_0004));
        assert!(!is_rust_key_handle(0x544A_4DEF));
        assert!(is_rust_key_handle(0x2000_0004));
        assert!(is_rust_key_handle(0x2FFF_FFFC));
        assert!(!is_rust_key_handle(0x2000_0005));
    }

    #[test]
    fn full_registry_crud_symlink_wow64_and_flush_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let mut reg = Registry::load_from_prefix(tmp.path()).unwrap();

        // Create HKLM\Software\TestApp
        let mut req = RawRequest::zeroed();
        req.write_u32(CREATE_KEY_REQ_ACCESS_OFF, KEY_ALL_ACCESS);
        req.data = make_objattr(0, "\\Registry\\Machine\\Software\\TestApp", OBJ_CASE_INSENSITIVE);
        let (rep, _) = reg.handle_create_key(1, false, &req);
        assert_eq!(rep.error(), STATUS_SUCCESS);
        let hkey = rep.read_u32(CREATE_KEY_REPLY_HKEY_OFF);
        assert!(is_rust_key_handle(hkey));

        // Open symlink CurrentControlSet -> ControlSet001
        let mut open_cs = RawRequest::zeroed();
        open_cs.write_u32(OPEN_KEY_REQ_ACCESS_OFF, KEY_READ);
        open_cs.data = utf16_to_bytes(&ascii_to_utf16("\\Registry\\Machine\\System\\CurrentControlSet"));
        let cs_rep = reg.handle_open_key(1, false, &open_cs);
        // Target ControlSet001 doesn't exist until created; create it and re-open via symlink!
        assert_eq!(cs_rep.error(), STATUS_OBJECT_NAME_NOT_FOUND);
        let mut mk_cs1 = RawRequest::zeroed();
        mk_cs1.write_u32(CREATE_KEY_REQ_ACCESS_OFF, KEY_ALL_ACCESS);
        mk_cs1.data = make_objattr(0, "\\Registry\\Machine\\System\\ControlSet001", OBJ_CASE_INSENSITIVE);
        assert_eq!(reg.handle_create_key(1, false, &mk_cs1).0.error(), STATUS_SUCCESS);
        let cs_rep2 = reg.handle_open_key(1, false, &open_cs);
        assert_eq!(cs_rep2.error(), STATUS_SUCCESS);

        // Set & get REG_SZ and REG_DWORD
        let vname = utf16_to_bytes(&ascii_to_utf16("Greeting"));
        let mut vdata = utf16_to_bytes(&ascii_to_utf16("Hello"));
        vdata.extend_from_slice(&[0, 0]);
        let mut set_req = RawRequest::zeroed();
        set_req.write_u32(SET_KEY_VALUE_REQ_HKEY_OFF, hkey);
        set_req.write_u32(SET_KEY_VALUE_REQ_TYPE_OFF, REG_SZ);
        set_req.write_u32(SET_KEY_VALUE_REQ_NAMELEN_OFF, vname.len() as u32);
        set_req.data.extend_from_slice(&vname);
        set_req.data.extend_from_slice(&vdata);
        assert_eq!(reg.handle_set_key_value(1, &set_req).0.error(), STATUS_SUCCESS);

        let mut get_req = RawRequest::zeroed();
        get_req.write_u32(GET_KEY_VALUE_REQ_HKEY_OFF, hkey);
        get_req.write_u32(8, 256);
        get_req.data = utf16_to_bytes(&ascii_to_utf16("greeting")); // case-insensitive!
        let get_rep = reg.handle_get_key_value(1, &get_req);
        assert_eq!(get_rep.error(), STATUS_SUCCESS);
        assert_eq!(get_rep.read_u32(GET_KEY_VALUE_REPLY_TYPE_OFF), REG_SZ);
        assert_eq!(get_rep.data, vdata);

        // Dup & close handle
        let mut dup_req = RawRequest::zeroed();
        dup_req.write_u32(DUP_HANDLE_REQ_SRC_PROC_OFF, u32::MAX);
        dup_req.write_u32(DUP_HANDLE_REQ_SRC_HANDLE_OFF, hkey);
        dup_req.write_u32(DUP_HANDLE_REQ_DST_PROC_OFF, u32::MAX);
        dup_req.write_u32(DUP_HANDLE_REQ_OPTIONS_OFF, DUPLICATE_SAME_ACCESS);
        let (dup_rep, _) = reg.handle_dup_handle(1, &dup_req);
        assert_eq!(dup_rep.error(), STATUS_SUCCESS);
        let hdup = dup_rep.read_u32(DUP_HANDLE_REPLY_HANDLE_OFF);
        assert_ne!(hdup, hkey);

        // Flush dirty hive to disk and reload in a fresh Registry!
        let dname = utf16_to_bytes(&ascii_to_utf16("Answer"));
        let mut set_dw = RawRequest::zeroed();
        set_dw.write_u32(SET_KEY_VALUE_REQ_HKEY_OFF, hdup);
        set_dw.write_u32(SET_KEY_VALUE_REQ_TYPE_OFF, REG_DWORD);
        set_dw.write_u32(SET_KEY_VALUE_REQ_NAMELEN_OFF, dname.len() as u32);
        set_dw.data.extend_from_slice(&dname);
        set_dw.data.extend_from_slice(&42u32.to_le_bytes());
        assert_eq!(reg.handle_set_key_value(1, &set_dw).0.error(), STATUS_SUCCESS);

        reg.flush_dirty_hives();
        assert!(tmp.path().join("system.reg").is_file());

        let mut reg2 = Registry::load_from_prefix(tmp.path()).unwrap();
        let mut open_app = RawRequest::zeroed();
        open_app.write_u32(OPEN_KEY_REQ_ACCESS_OFF, KEY_READ);
        open_app.data = utf16_to_bytes(&ascii_to_utf16("\\Registry\\Machine\\Software\\TestApp"));
        let rep2 = reg2.handle_open_key(2, false, &open_app);
        assert_eq!(rep2.error(), STATUS_SUCCESS);
        let h2 = rep2.read_u32(OPEN_KEY_REPLY_HKEY_OFF);
        let mut get_dw = RawRequest::zeroed();
        get_dw.write_u32(GET_KEY_VALUE_REQ_HKEY_OFF, h2);
        get_dw.write_u32(8, 16);
        get_dw.data = dname;
        let g2 = reg2.handle_get_key_value(2, &get_dw);
        assert_eq!(g2.error(), STATUS_SUCCESS);
        assert_eq!(g2.data, 42u32.to_le_bytes());
    }

    #[test]
    fn registry_core_key_id_crud_and_notify() {
        let mut reg = Registry::new_empty();
        let root = reg.root_key_id();
        assert_eq!(reg.node(root).name, ascii_to_utf16("\\REGISTRY"));

        assert_eq!(
            reg.create_key_core(
                None,
                &ascii_to_utf16("\\Registry\\Machine\\Software\\CoreTest"),
                &[],
                &[],
                KEY_ALL_ACCESS,
                0,
                OBJ_CASE_INSENSITIVE,
                false,
            )
            .unwrap_err(),
            STATUS_OBJECT_NAME_NOT_FOUND
        );
        let (_, sw_status) = reg
            .create_key_core(
                None,
                &ascii_to_utf16("\\Registry\\Machine\\Software"),
                &[],
                &[],
                KEY_ALL_ACCESS,
                0,
                OBJ_CASE_INSENSITIVE,
                false,
            )
            .unwrap();
        assert_eq!(sw_status, STATUS_SUCCESS);

        let (app_id, status) = reg
            .create_key_core(
                None,
                &ascii_to_utf16("\\Registry\\Machine\\Software\\CoreTest"),
                &[],
                &[],
                KEY_ALL_ACCESS,
                0,
                OBJ_CASE_INSENSITIVE,
                false,
            )
            .unwrap();
        assert_eq!(status, STATUS_SUCCESS);
        let (_, dup_status) = reg
            .create_key_core(
                None,
                &ascii_to_utf16("\\Registry\\Machine\\Software\\CoreTest"),
                &[],
                &[],
                KEY_ALL_ACCESS,
                0,
                OBJ_CASE_INSENSITIVE,
                false,
            )
            .unwrap();
        assert_eq!(dup_status, STATUS_OBJECT_NAME_EXISTS);

        let opened = reg
            .open_key_core(
                None,
                &ascii_to_utf16("\\registry\\machine\\software\\coretest"),
                KEY_READ,
                OBJ_CASE_INSENSITIVE,
                false,
            )
            .unwrap();
        assert_eq!(opened, app_id);

        assert_eq!(
            reg.query_key_full_name_utf16(app_id),
            ascii_to_utf16("\\REGISTRY\\Machine\\Software\\CoreTest")
        );

        // Handle count and SD helpers
        reg.inc_key_handle_count(app_id);
        assert_eq!(reg.node(app_id).handle_count, 1);
        reg.dec_key_handle_count(app_id);
        assert_eq!(reg.node(app_id).handle_count, 0);
        let mut sd = vec![0u8; 20];
        sd[0..4].copy_from_slice(&4u32.to_ne_bytes());
        sd[4..8].copy_from_slice(&1u32.to_ne_bytes());
        reg.set_key_sd(app_id, sd.clone());
        assert_eq!(reg.key_sd(app_id), sd);

        // Create child key
        let (child_id, child_status) = reg
            .create_key_core(
                Some(app_id),
                &ascii_to_utf16("Child"),
                &[],
                &[],
                KEY_ALL_ACCESS,
                0,
                OBJ_CASE_INSENSITIVE,
                false,
            )
            .unwrap();
        assert_eq!(child_status, STATUS_SUCCESS);

        // Notifications: value change on app_id, subtree name change on app_id
        reg.set_notify_core(app_id, 10, 0x101, false, REG_NOTIFY_CHANGE_LAST_SET)
            .unwrap();
        reg.set_notify_core(app_id, 20, 0x202, true, REG_NOTIFY_CHANGE_NAME)
            .unwrap();

        let vname = ascii_to_utf16("Greeting");
        let mut vdata = utf16_to_bytes(&ascii_to_utf16("Hi"));
        vdata.extend_from_slice(&[0, 0]);
        let fired = reg
            .set_value_core(app_id, &vname, REG_SZ, &vdata)
            .unwrap();
        assert_eq!(
            fired,
            vec![StandaloneNotify {
                owner_tag: 10,
                event_token: 0x101,
            }]
        );

        // Setting identical value does not trigger dirty/notify
        reg.set_notify_core(app_id, 11, 0x111, false, REG_NOTIFY_CHANGE_LAST_SET)
            .unwrap();
        let fired_noop = reg
            .set_value_core(app_id, &vname, REG_SZ, &vdata)
            .unwrap();
        assert!(fired_noop.is_empty());

        let get_rep = reg.get_value_core(app_id, &ascii_to_utf16("greeting"), 64);
        assert_eq!(get_rep.error(), STATUS_SUCCESS);
        assert_eq!(get_rep.read_u32(GET_KEY_VALUE_REPLY_TYPE_OFF), REG_SZ);
        assert_eq!(get_rep.data, vdata);

        let enum_key_rep = reg.enum_key_core(app_id, 0, KEY_BASIC_INFO, 64);
        assert_eq!(enum_key_rep.error(), STATUS_SUCCESS);
        assert_eq!(bytes_to_utf16(&enum_key_rep.data), ascii_to_utf16("Child"));
        assert_eq!(
            reg.enum_key_core(app_id, 1, KEY_BASIC_INFO, 64).error(),
            STATUS_NO_MORE_ENTRIES
        );

        let enum_val_rep = reg.enum_value_core(app_id, 0, KEY_VALUE_FULL_INFO, 64);
        assert_eq!(enum_val_rep.error(), STATUS_SUCCESS);
        assert_eq!(enum_val_rep.read_u32(ENUM_KEY_VALUE_REPLY_TYPE_OFF), REG_SZ);
        assert_eq!(
            reg.enum_value_core(app_id, 1, KEY_VALUE_FULL_INFO, 64)
                .error(),
            STATUS_NO_MORE_ENTRIES
        );

        // Rename child triggers subtree name notify on parent
        let fired_rename = reg
            .rename_key_core(child_id, &ascii_to_utf16("Renamed"))
            .unwrap();
        assert_eq!(
            fired_rename,
            vec![StandaloneNotify {
                owner_tag: 20,
                event_token: 0x202,
            }]
        );
        assert_eq!(
            reg.enum_key_core(app_id, 0, KEY_BASIC_INFO, 64).data,
            utf16_to_bytes(&ascii_to_utf16("Renamed"))
        );

        // Delete value triggers pending LAST_SET notify
        let fired_del_val = reg.delete_value_core(app_id, &vname).unwrap();
        assert_eq!(
            fired_del_val,
            vec![StandaloneNotify {
                owner_tag: 11,
                event_token: 0x111,
            }]
        );
        assert_eq!(
            reg.get_value_core(app_id, &vname, 64).error(),
            STATUS_OBJECT_NAME_NOT_FOUND
        );

        // Delete child triggers newly registered NAME notify on parent
        reg.set_notify_core(app_id, 30, 0x303, false, REG_NOTIFY_CHANGE_NAME)
            .unwrap();
        let fired_del_key = reg.delete_key_core(child_id).unwrap();
        assert_eq!(
            fired_del_key,
            vec![StandaloneNotify {
                owner_tag: 30,
                event_token: 0x303,
            }]
        );

        // remove_notify_owner removes entries for matching owner only
        reg.set_notify_core(app_id, 40, 0x404, false, REG_NOTIFY_CHANGE_LAST_SET)
            .unwrap();
        reg.set_notify_core(app_id, 50, 0x505, false, REG_NOTIFY_CHANGE_LAST_SET)
            .unwrap();
        reg.remove_notify_owner(40);
        let fired_after_remove = reg
            .set_value_core(app_id, &ascii_to_utf16("After"), REG_DWORD, &7u32.to_le_bytes())
            .unwrap();
        assert_eq!(
            fired_after_remove,
            vec![StandaloneNotify {
                owner_tag: 50,
                event_token: 0x505,
            }]
        );

        // Save, flush, and unload
        let save_rep = reg.save_registry_core(app_id, 4096);
        assert_eq!(save_rep.error(), STATUS_SUCCESS);
        assert!(!save_rep.data.is_empty());

        let (ts, total, branch_count, payload) = reg.flush_key_core(app_id).unwrap();
        assert!(ts > 0);
        assert_eq!(total as usize, payload.len());
        assert_eq!(branch_count, 0); // new_empty has no save_branches

        let tmp = tempfile::tempdir().unwrap();
        let mut reg_disk = Registry::load_from_prefix_with_arch(tmp.path(), None).unwrap();
        let (k_disk, _) = reg_disk
            .create_key_core(
                None,
                &ascii_to_utf16("\\Registry\\Machine\\Software\\FlushTest"),
                &[],
                &[],
                KEY_ALL_ACCESS,
                0,
                OBJ_CASE_INSENSITIVE,
                false,
            )
            .unwrap();
        let _ = reg_disk
            .set_value_core(k_disk, &ascii_to_utf16("V"), REG_DWORD, &1u32.to_le_bytes())
            .unwrap();
        let (fts, ftotal, fcount, fdata) = reg_disk.flush_key_core(k_disk).unwrap();
        assert!(fts > 0);
        assert_eq!(fcount, 1);
        assert_eq!(ftotal as usize, fdata.len());
        reg_disk.flush_key_done_core(fts, 0).unwrap();
        assert_eq!(
            reg_disk.flush_key_done_core(fts, 99).unwrap_err(),
            STATUS_INVALID_PARAMETER
        );
        // Save branch roots cannot be unloaded
        assert_eq!(
            reg_disk.unload_registry_core(reg_disk.hklm_id()).unwrap_err(),
            STATUS_ACCESS_DENIED
        );
        // Ordinary key can be unloaded when handle count <= 1
        reg_disk.unload_registry_core(k_disk).unwrap();
        assert_eq!(
            reg_disk
                .open_key_core(
                    None,
                    &ascii_to_utf16("\\Registry\\Machine\\Software\\FlushTest"),
                    KEY_READ,
                    OBJ_CASE_INSENSITIVE,
                    false,
                )
                .unwrap_err(),
            STATUS_OBJECT_NAME_NOT_FOUND
        );
    }

    #[test]
    fn registry_fresh_prefix_respects_winearch_win32() {
        let tmp = tempfile::tempdir().unwrap();
        let reg32 = Registry::load_from_prefix_with_arch(tmp.path(), Some("win32")).unwrap();
        assert_eq!(reg32.prefix_type(), PrefixType::Win32);

        let reg_default = Registry::load_from_prefix_with_arch(tmp.path(), None).unwrap();
        assert_eq!(reg_default.prefix_type(), PrefixType::Win64);

        let reg64 = Registry::load_from_prefix_with_arch(tmp.path(), Some("win64")).unwrap();
        assert_eq!(reg64.prefix_type(), PrefixType::Win64);
    }

    #[test]
    fn load_registry_from_fd_parses_reg_hive() {
        use std::os::fd::AsRawFd;

        let tmp = tempfile::tempdir().unwrap();
        let hive_path = tmp.path().join("hive.reg");
        let reg_text = "\
WINE REGISTRY Version 2
;; All keys relative to \\\\REGISTRY\\\\Machine

[SubA\\\\SubB] 1700000000
@=\"root_default\"
\"Greeting\"=\"hello\"
\"Count\"=dword:0000002a
\"Raw\"=hex:de,ad,be,ef
";
        fs::write(&hive_path, reg_text).unwrap();

        let mut reg = Registry::new_empty();
        let target = reg
            .create_key_core(
                Some(reg.hklm_id()),
                &ascii_to_utf16("LoadedHive"),
                &[],
                &[],
                KEY_ALL_ACCESS,
                0,
                OBJ_CASE_INSENSITIVE,
                false,
            )
            .unwrap()
            .0;

        let file = File::open(&hive_path).unwrap();
        reg.load_registry_from_fd(target, file.as_raw_fd()).unwrap();

        let sub_b = reg
            .open_key_core(
                Some(target),
                &ascii_to_utf16("SubA\\SubB"),
                KEY_READ,
                OBJ_CASE_INSENSITIVE,
                false,
            )
            .unwrap();
        let greeting_reply = reg.get_value_core(sub_b, &ascii_to_utf16("Greeting"), 64);
        assert_eq!(greeting_reply.error(), STATUS_SUCCESS);
        let mut expected_sz = utf16_to_bytes(&ascii_to_utf16("hello"));
        expected_sz.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(greeting_reply.data, expected_sz);

        let count_reply = reg.get_value_core(sub_b, &ascii_to_utf16("Count"), 64);
        assert_eq!(count_reply.error(), STATUS_SUCCESS);
        assert_eq!(count_reply.data, 0x2au32.to_le_bytes());

        let raw_reply = reg.get_value_core(sub_b, &ascii_to_utf16("Raw"), 64);
        assert_eq!(raw_reply.error(), STATUS_SUCCESS);
        assert_eq!(raw_reply.data, vec![0xde, 0xad, 0xbe, 0xef]);

        let def_reply = reg.get_value_core(sub_b, &[], 64);
        assert_eq!(def_reply.error(), STATUS_SUCCESS);
        let mut expected_def = utf16_to_bytes(&ascii_to_utf16("root_default"));
        expected_def.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(def_reply.data, expected_def);

        // Invalid key ID fails cleanly.
        assert_eq!(
            reg.load_registry_from_fd(999_999, file.as_raw_fd())
                .unwrap_err(),
            STATUS_INVALID_HANDLE
        );

        // Invalid header returns STATUS_NOT_REGISTRY_FILE.
        let bad_path = tmp.path().join("bad.reg");
        fs::write(&bad_path, "NOT A REGISTRY FILE\n").unwrap();
        let bad_file = File::open(&bad_path).unwrap();
        assert_eq!(
            reg.load_registry_from_fd(target, bad_file.as_raw_fd())
                .unwrap_err(),
            crate::protocol::STATUS_NOT_REGISTRY_FILE
        );
    }
}
