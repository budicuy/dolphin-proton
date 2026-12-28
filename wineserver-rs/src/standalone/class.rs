use std::cmp::Ordering;
use std::collections::HashMap;
use std::mem::size_of;

use crate::protocol::{
    CreateClassReply, CreateClassRequest, DestroyClassReply, DestroyClassRequest,
    GetClassInfoRequest, ObjLocator, RawReply, RawRequest, STATUS_ACCESS_DENIED,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_SUCCESS,
    SetClassInfoReply, SetClassInfoRequest, decode_req, encode_reply,
};
use crate::registry::cmp_utf16_ci;
use crate::standalone::atom::AtomTables;
use crate::standalone::mapping::{MappingEngine, SessionShm, SharedObjRef};
use crate::standalone::shm::{
    ClassShm, MAX_ATOM_LEN, read_class_shm_extra, write_class_shm_extra, write_shm_struct,
};

/// `DESKTOP_ATOM` from `server/user.h:37`.
pub const DESKTOP_ATOM: u32 = 32769;

/// `MAX_EXTRA_BYTES` enforced by `server/class.c` (`create_class`, `set_class_info`).
const MAX_EXTRA_BYTES: i32 = 4096;

/// `GCL_*` / `GCLP_*` constants from `include/winuser.h:1332-1343`.
pub const GCL_CBWNDEXTRA: i32 = -18;
pub const GCL_CBCLSEXTRA: i32 = -20;
pub const GCL_STYLE: i32 = -26;
pub const GCLP_MENUNAME: i32 = -8;
pub const GCLP_HBRBACKGROUND: i32 = -10;
pub const GCLP_HCURSOR: i32 = -12;
pub const GCLP_HICON: i32 = -14;
pub const GCLP_HMODULE: i32 = -16;
pub const GCLP_WNDPROC: i32 = -24;
pub const GCLP_HICONSM: i32 = -34;

/// Win32 error codes from `include/winerror.h`.
pub const ERROR_INVALID_HANDLE: u32 = 6;
pub const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
pub const ERROR_CLASS_ALREADY_EXISTS: u32 = 1410;
pub const ERROR_CLASS_DOES_NOT_EXIST: u32 = 1411;
pub const ERROR_CLASS_HAS_WINDOWS: u32 = 1412;
pub const ERROR_INVALID_INDEX: u32 = 1413;

/// `set_win32_error` encoding from `server/thread.h:154`.
#[inline]
pub const fn win32_error_status(err: u32) -> u32 {
    0xC001_0000 | err
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ClassId(pub u32);

struct WindowClass {
    pid: u32,
    count: u32,
    local: bool,
    atom: u32,
    base_atom: u32,
    style: u32,
    instance: u64,
    cls_extra: i32,
    win_extra: i32,
    client_ptr: u64,
    name: Vec<u16>,
    shared: SharedObjRef,
}

pub struct ClassEngine {
    classes: Vec<Option<WindowClass>>,
    freelist: Vec<u32>,
    by_process: HashMap<u32, Vec<ClassId>>,
}

impl Default for ClassEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn err_reply(status: u32) -> RawReply {
    let mut reply = RawReply::zeroed();
    reply.set_error(status);
    reply
}

fn decode_utf16_even(data: &[u8]) -> Vec<u16> {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect()
}

fn integral_atom_name(atom: u16) -> Vec<u16> {
    format!("#{atom}").encode_utf16().collect()
}

impl ClassEngine {
    pub fn new() -> Self {
        Self {
            classes: Vec::new(),
            freelist: Vec::new(),
            by_process: HashMap::new(),
        }
    }

    fn get(&self, class_id: ClassId) -> Option<&WindowClass> {
        self.classes.get(class_id.0 as usize)?.as_ref()
    }

    fn get_mut(&mut self, class_id: ClassId) -> Option<&mut WindowClass> {
        self.classes.get_mut(class_id.0 as usize)?.as_mut()
    }

    fn find_class_id(
        &self,
        pid: u32,
        atom: u32,
        instance: u64,
        name: &[u16],
    ) -> Option<ClassId> {
        if atom == 0 && name.is_empty() {
            return None;
        }
        let list = self.by_process.get(&pid)?;
        for &id in list {
            let Some(cls) = self.get(id) else {
                continue;
            };
            if atom != 0 {
                if cls.atom != atom {
                    continue;
                }
            } else if cmp_utf16_ci(&cls.name, name) != Ordering::Equal {
                continue;
            }
            let is_win16 = (cls.instance >> 16) == 0;
            if instance == 0
                || !cls.local
                || cls.instance == instance
                || (!is_win16 && ((cls.instance & !0xFFFF) == (instance & !0xFFFF)))
            {
                return Some(id);
            }
        }
        None
    }

    fn destroy_class_slot(
        &mut self,
        class_id: ClassId,
        sess: &mut SessionShm,
        atoms: Option<&mut AtomTables>,
    ) -> Option<WindowClass> {
        let cls = self
            .classes
            .get_mut(class_id.0 as usize)
            .and_then(Option::take)?;
        self.freelist.push(class_id.0);
        if let Some(list) = self.by_process.get_mut(&cls.pid) {
            if let Some(pos) = list.iter().position(|&id| id == class_id) {
                list.remove(pos);
            }
            if list.is_empty() {
                self.by_process.remove(&cls.pid);
            }
        }
        if let Some(atoms) = atoms {
            let _ = atoms.user.release_atom(cls.atom as u16);
            let _ = atoms.user.release_atom(cls.base_atom as u16);
        }
        sess.free_shared_object(&cls.shared);
        Some(cls)
    }

    pub fn grab_class(
        &mut self,
        pid: u32,
        atom: u32,
        instance: u64,
        name: &[u16],
    ) -> Option<ClassId> {
        let id = self.find_class_id(pid, atom, instance, name)?;
        let cls = self.get_mut(id)?;
        cls.count = cls.count.saturating_add(1);
        Some(id)
    }

    pub fn release_class(&mut self, class_id: ClassId, _sess: &mut SessionShm) {
        if let Some(cls) = self.get_mut(class_id) {
            debug_assert!(cls.count > 0, "release_class underflow for {class_id:?}");
            cls.count = cls.count.saturating_sub(1);
        }
    }

    pub fn class_locator(&self, class_id: ClassId) -> ObjLocator {
        self.get(class_id)
            .map(|c| c.shared.locator())
            .unwrap_or_default()
    }

    pub fn class_atom(&self, class_id: ClassId) -> u32 {
        self.get(class_id).map(|c| c.base_atom).unwrap_or(0)
    }

    pub fn class_win_extra(&self, class_id: ClassId) -> i32 {
        self.get(class_id).map(|c| c.win_extra).unwrap_or(0)
    }

    pub fn class_client_ptr(&self, class_id: ClassId) -> u64 {
        self.get(class_id).map(|c| c.client_ptr).unwrap_or(0)
    }

    pub fn class_style(&self, class_id: ClassId) -> u32 {
        self.get(class_id).map(|c| c.style).unwrap_or(0)
    }

    pub fn is_desktop_class(&self, class_id: ClassId) -> bool {
        self.get(class_id)
            .is_some_and(|c| !c.local && c.base_atom == DESKTOP_ATOM)
    }

    pub fn is_message_class(&self, class_id: ClassId, atoms: &AtomTables) -> bool {
        let Some(cls) = self.get(class_id) else {
            return false;
        };
        if cls.local {
            return false;
        }
        const MESSAGE_W: [u16; 7] = [
            b'M' as u16,
            b'e' as u16,
            b's' as u16,
            b's' as u16,
            b'a' as u16,
            b'g' as u16,
            b'e' as u16,
        ];
        atoms
            .user
            .find_atom(&MESSAGE_W)
            .is_ok_and(|a| cls.base_atom == a as u32)
    }

    pub fn destroy_process_classes(&mut self, pid: u32, sess: &mut SessionShm) {
        self.destroy_process_classes_inner(pid, sess, None);
    }

    pub fn destroy_process_classes_with_atoms(
        &mut self,
        pid: u32,
        sess: &mut SessionShm,
        atoms: &mut AtomTables,
    ) {
        self.destroy_process_classes_inner(pid, sess, Some(atoms));
    }

    fn destroy_process_classes_inner(
        &mut self,
        pid: u32,
        sess: &mut SessionShm,
        mut atoms: Option<&mut AtomTables>,
    ) {
        let Some(ids) = self.by_process.remove(&pid) else {
            return;
        };
        for id in ids {
            if let Some(cls) = self.classes.get_mut(id.0 as usize).and_then(Option::take) {
                self.freelist.push(id.0);
                if let Some(ref mut a) = atoms {
                    let _ = a.user.release_atom(cls.atom as u16);
                    let _ = a.user.release_atom(cls.base_atom as u16);
                }
                sess.free_shared_object(&cls.shared);
            }
        }
    }

    #[cfg(test)]
    fn shared_ref(&self, class_id: ClassId) -> Option<&SharedObjRef> {
        self.get(class_id).map(|c| &c.shared)
    }

    pub fn handle_create_class(
        &mut self,
        pid: u32,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        atoms: &mut AtomTables,
        req: &RawRequest,
    ) -> RawReply {
        let body: CreateClassRequest = decode_req(req);
        if body.atom > u16::MAX as u32 {
            return err_reply(STATUS_INVALID_HANDLE);
        }

        let mut name = decode_utf16_even(&req.data);
        let mut atom_u16 = body.atom as u16;
        if atom_u16 != 0 && name.is_empty() {
            name = integral_atom_name(atom_u16);
        }
        if atom_u16 == 0 {
            atom_u16 = match atoms.user.add_atom(&name) {
                Ok(a) => a,
                Err(status) => return err_reply(status),
            };
        }
        if name.len() > MAX_ATOM_LEN {
            let _ = atoms.user.release_atom(atom_u16);
            return err_reply(STATUS_INVALID_PARAMETER);
        }

        let (name_offset, base_atom_u16) =
            if body.name_offset != 0 && (body.name_offset as usize) < name.len() {
                let offset = body.name_offset as usize;
                let base = match atoms.user.add_atom(&name[offset..]) {
                    Ok(a) => a,
                    Err(status) => {
                        let _ = atoms.user.release_atom(atom_u16);
                        return err_reply(status);
                    }
                };
                (body.name_offset, base)
            } else {
                let base = match atoms.user.grab_atom(atom_u16) {
                    Ok(a) => a,
                    Err(status) => {
                        let _ = atoms.user.release_atom(atom_u16);
                        return err_reply(status);
                    }
                };
                (0, base)
            };

        let local = body.local != 0;
        let atom = atom_u16 as u32;
        let base_atom = base_atom_u16 as u32;

        if let Some(existing_id) = self.find_class_id(pid, atom, body.instance, &[])
            && self
                .get(existing_id)
                .is_some_and(|existing| existing.local == local)
        {
            let _ = atoms.user.release_atom(atom_u16);
            let _ = atoms.user.release_atom(base_atom_u16);
            return err_reply(win32_error_status(ERROR_CLASS_ALREADY_EXISTS));
        }

        let cls_extra = body.cls_extra as i32;
        let win_extra = body.win_extra as i32;
        if !(0..=MAX_EXTRA_BYTES).contains(&cls_extra) || !(0..=MAX_EXTRA_BYTES).contains(&win_extra)
        {
            let _ = atoms.user.release_atom(atom_u16);
            let _ = atoms.user.release_atom(base_atom_u16);
            return err_reply(STATUS_INVALID_PARAMETER);
        }

        let shm_size = size_of::<ClassShm>() + cls_extra as usize;
        let Some(shared) = sess.alloc_shared_object_synced(shm_size, mappings) else {
            let _ = atoms.user.release_atom(atom_u16);
            let _ = atoms.user.release_atom(base_atom_u16);
            return err_reply(STATUS_NO_MEMORY);
        };

        let name_len_bytes = (name.len() * 2) as u32;
        write_shm_struct::<ClassShm>(&shared, |c| {
            c.name = [0u16; MAX_ATOM_LEN];
            c.name[..name.len()].copy_from_slice(&name);
            c.name_offset = name_offset;
            c.name_len = name_len_bytes;
            c.atom = base_atom;
            c.instance = body.instance;
            c.style = body.style;
            c.win_extra = win_extra as u32;
            c.cls_extra = cls_extra as u32;
        });

        let locator = shared.locator();
        let entry = WindowClass {
            pid,
            count: 0,
            local,
            atom,
            base_atom,
            style: body.style,
            instance: body.instance,
            cls_extra,
            win_extra,
            client_ptr: body.client_ptr,
            name,
            shared,
        };

        let idx = if let Some(slot_idx) = self.freelist.pop() {
            self.classes[slot_idx as usize] = Some(entry);
            slot_idx
        } else {
            let slot_idx = self.classes.len() as u32;
            self.classes.push(Some(entry));
            slot_idx
        };
        let id = ClassId(idx);

        // Local classes have priority so they are inserted at the head (`server/class.c:83-85`).
        let list = self.by_process.entry(pid).or_default();
        if local {
            list.insert(0, id);
        } else {
            list.push(id);
        }

        let mut reply = encode_reply(
            &CreateClassReply {
                locator,
                atom: base_atom,
                ..Default::default()
            },
            Vec::new(),
        );
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    pub fn handle_destroy_class(
        &mut self,
        pid: u32,
        sess: &mut SessionShm,
        atoms: &mut AtomTables,
        req: &RawRequest,
    ) -> RawReply {
        let body: DestroyClassRequest = decode_req(req);
        let atom = if body.atom != 0 {
            if body.atom > u16::MAX as u32 {
                return err_reply(win32_error_status(ERROR_CLASS_DOES_NOT_EXIST));
            }
            body.atom
        } else {
            let name = decode_utf16_even(&req.data);
            atoms.user.find_atom(&name).map(u32::from).unwrap_or(0)
        };

        let Some(class_id) = self.find_class_id(pid, atom, body.instance, &[]) else {
            return err_reply(win32_error_status(ERROR_CLASS_DOES_NOT_EXIST));
        };
        if self.get(class_id).is_some_and(|c| c.count > 0) {
            return err_reply(win32_error_status(ERROR_CLASS_HAS_WINDOWS));
        }

        let client_ptr = self
            .destroy_class_slot(class_id, sess, Some(atoms))
            .map(|c| c.client_ptr)
            .unwrap_or(0);
        let mut reply = encode_reply(
            &DestroyClassReply {
                client_ptr,
                ..Default::default()
            },
            Vec::new(),
        );
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    pub fn handle_set_class_info(
        &mut self,
        pid: u32,
        target_class: Option<ClassId>,
        req: &RawRequest,
    ) -> RawReply {
        let body: SetClassInfoRequest = decode_req(req);
        let Some(class_id) = target_class else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let Some(cls) = self.get_mut(class_id) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        if cls.pid != pid {
            return err_reply(STATUS_ACCESS_DENIED);
        }

        let old_info = match body.offset {
            GCL_STYLE => {
                let prev = cls.style as u64;
                let new_style = body.new_info as u32;
                cls.style = new_style;
                write_shm_struct::<ClassShm>(&cls.shared, |c| {
                    c.style = new_style;
                });
                prev
            }
            GCL_CBWNDEXTRA => {
                if body.new_info > MAX_EXTRA_BYTES as u64 {
                    return err_reply(STATUS_INVALID_PARAMETER);
                }
                let prev = cls.win_extra as u64;
                let new_extra = body.new_info as u32;
                cls.win_extra = new_extra as i32;
                write_shm_struct::<ClassShm>(&cls.shared, |c| {
                    c.win_extra = new_extra;
                });
                prev
            }
            GCL_CBCLSEXTRA => {
                return err_reply(win32_error_status(ERROR_INVALID_INDEX));
            }
            GCLP_HMODULE => {
                let prev = cls.instance;
                cls.instance = body.new_info;
                write_shm_struct::<ClassShm>(&cls.shared, |c| {
                    c.instance = body.new_info;
                });
                prev
            }
            offset => {
                let size = body.size as usize;
                if size > size_of::<u64>() || offset < 0 {
                    return err_reply(win32_error_status(ERROR_INVALID_INDEX));
                }
                let off = offset as usize;
                if off
                    .checked_add(size)
                    .is_none_or(|e| e > cls.cls_extra as usize)
                {
                    return err_reply(win32_error_status(ERROR_INVALID_INDEX));
                }
                let mut old_bytes = [0u8; 8];
                read_class_shm_extra(&cls.shared, off, &mut old_bytes[..size]);
                let new_bytes = body.new_info.to_le_bytes();
                write_class_shm_extra(&cls.shared, off, &new_bytes[..size]);
                u64::from_le_bytes(old_bytes)
            }
        };

        let mut reply = encode_reply(
            &SetClassInfoReply {
                old_info,
                ..Default::default()
            },
            Vec::new(),
        );
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    pub fn handle_get_class_info(
        &self,
        target_class: Option<ClassId>,
        req: &RawRequest,
    ) -> RawReply {
        let body: GetClassInfoRequest = decode_req(req);
        if target_class.and_then(|id| self.get(id)).is_none() {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        }

        // Mirrors `server/class.c:get_class_info` verbatim: SHM-backed offsets are read
        // client-side in win32u, and pointer offsets are unsupported cross-process.
        match body.offset {
            GCLP_HBRBACKGROUND | GCLP_HCURSOR | GCLP_HICON | GCLP_HICONSM | GCLP_WNDPROC
            | GCLP_MENUNAME => err_reply(win32_error_status(ERROR_INVALID_HANDLE)),
            _ => err_reply(win32_error_status(ERROR_INVALID_INDEX)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        CreateClassReply, CreateClassRequest, DestroyClassReply, DestroyClassRequest,
        GetClassInfoRequest, RequestCode, STATUS_ACCESS_DENIED, STATUS_INVALID_PARAMETER,
        STATUS_SUCCESS, SetClassInfoReply, SetClassInfoRequest, decode_req, encode_reply,
    };
    use crate::standalone::fd::FdCore;
    use crate::standalone::mapping::{MappingEngine, SessionShm};
    use crate::standalone::namespace::Namespace;
    use crate::standalone::object::ObjectStore;
    use crate::standalone::shm::{ClassShm, read_class_shm_extra, read_shm_struct};
    use crate::standalone::sync::SyncEngine;

    fn utf16_vec(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn utf16_bytes(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    fn make_req<T: Copy>(code: RequestCode, body: &T, data: Vec<u8>) -> RawRequest {
        let encoded = encode_reply(body, Vec::new());
        let mut req = RawRequest::zeroed();
        req.fixed = encoded.fixed;
        req.write_i32(0, code as i32);
        req.write_u32(4, data.len() as u32);
        req.write_u32(8, 0);
        req.data = data;
        req
    }

    fn decode_reply_fixed<T: Copy>(reply: &RawReply) -> T {
        decode_req(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
    }

    fn make_session(dir: &std::path::Path) -> (MappingEngine, SessionShm) {
        let mut mappings = MappingEngine::new(dir.to_path_buf());
        let mut fd_core = FdCore::new();
        let mut store = ObjectStore::new();
        let registry = crate::registry::Registry::new_empty();
        let ns = Namespace::init(&mut store, &registry);
        let mut sync = SyncEngine::detect(0, true, true);
        let (_obj, sess) = SessionShm::create_session_mapping(
            dir,
            &mut mappings,
            &mut fd_core,
            &mut store,
            &ns,
            &mut sync,
        )
        .expect("create session mapping");
        (mappings, sess)
    }

    #[test]
    fn create_get_set_destroy_class_updates_variable_class_shm() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (mut mappings, mut sess) = make_session(tmp.path());
        let mut atoms = AtomTables::new();
        let mut engine = ClassEngine::new();
        let pid = 0x100;

        let full_name = "1.0!MyWidget";
        let base_name = "MyWidget";
        let create_req = make_req(
            RequestCode::CreateClass,
            &CreateClassRequest {
                local: 1,
                atom: 0,
                style: 0x0003,
                instance: 0x0040_0000,
                client_ptr: 0xDEAD_BEEF_1234_5678,
                cls_extra: 32,
                win_extra: 16,
                name_offset: 4,
                ..Default::default()
            },
            utf16_bytes(full_name),
        );
        let create_rep =
            engine.handle_create_class(pid, &mut sess, &mut mappings, &mut atoms, &create_req);
        assert_eq!(create_rep.error(), STATUS_SUCCESS);
        let created: CreateClassReply = decode_reply_fixed(&create_rep);
        assert_ne!(created.locator.id, 0);

        let full_atom = atoms.user.find_atom(&utf16_vec(full_name)).unwrap() as u32;
        let base_atom = atoms.user.find_atom(&utf16_vec(base_name)).unwrap() as u32;
        assert_ne!(full_atom, base_atom);
        assert_eq!(created.atom, base_atom);

        // Grab class (nb_windows = 1).
        let cid = engine
            .grab_class(pid, full_atom, 0x0040_0000, &[])
            .expect("grab_class");
        assert_eq!(engine.class_locator(cid), created.locator);
        assert_eq!(engine.class_atom(cid), base_atom);
        assert_eq!(engine.class_win_extra(cid), 16);
        assert_eq!(engine.class_client_ptr(cid), 0xDEAD_BEEF_1234_5678);

        // Verify ClassShm header fields in SessionShm.
        let shm_ref = engine.shared_ref(cid).expect("shared_ref");
        assert_eq!(shm_ref.read_seq() & 1, 0);
        let hdr = read_shm_struct::<ClassShm>(shm_ref);
        assert_eq!(hdr.atom, base_atom);
        assert_eq!(hdr.style, 0x0003);
        assert_eq!(hdr.cls_extra, 32);
        assert_eq!(hdr.win_extra, 16);
        assert_eq!(hdr.instance, 0x0040_0000);
        assert_eq!(hdr.name_offset, 4);
        assert_eq!(hdr.name_len, (full_name.len() * 2) as u32);
        let expected_w = utf16_vec(full_name);
        assert_eq!(&hdr.name[..expected_w.len()], expected_w.as_slice());

        // set_class_info extra bytes at offset 16 (size 8), then overwrite and check old_info.
        let set_extra_1 = make_req(
            RequestCode::SetClassInfo,
            &SetClassInfoRequest {
                window: 0x0001_0020,
                offset: 16,
                size: 8,
                new_info: 0x1122_3344_5566_7788,
                ..Default::default()
            },
            Vec::new(),
        );
        let rep1 = engine.handle_set_class_info(pid, Some(cid), &set_extra_1);
        assert_eq!(rep1.error(), STATUS_SUCCESS);
        let r1: SetClassInfoReply = decode_reply_fixed(&rep1);
        assert_eq!(r1.old_info, 0);
        let shm_ref = engine.shared_ref(cid).expect("shared_ref");
        assert_eq!(shm_ref.read_seq() & 1, 0);

        let mut extra_bytes = [0u8; 8];
        read_class_shm_extra(shm_ref, 16, &mut extra_bytes);
        assert_eq!(u64::from_le_bytes(extra_bytes), 0x1122_3344_5566_7788);

        let set_extra_2 = make_req(
            RequestCode::SetClassInfo,
            &SetClassInfoRequest {
                window: 0x0001_0020,
                offset: 16,
                size: 4,
                new_info: 0xAABB_CCDD,
                ..Default::default()
            },
            Vec::new(),
        );
        let rep2 = engine.handle_set_class_info(pid, Some(cid), &set_extra_2);
        assert_eq!(rep2.error(), STATUS_SUCCESS);
        let r2: SetClassInfoReply = decode_reply_fixed(&rep2);
        assert_eq!(r2.old_info, 0x5566_7788);

        // Out-of-bounds extra offset, GCL_CBCLSEXTRA, wrong pid, win_extra > 4096.
        let oob = make_req(
            RequestCode::SetClassInfo,
            &SetClassInfoRequest {
                window: 0x0001_0020,
                offset: 28,
                size: 8,
                new_info: 1,
                ..Default::default()
            },
            Vec::new(),
        );
        assert_eq!(
            engine.handle_set_class_info(pid, Some(cid), &oob).error(),
            win32_error_status(ERROR_INVALID_INDEX)
        );
        let cls_extra_err = make_req(
            RequestCode::SetClassInfo,
            &SetClassInfoRequest {
                window: 0x0001_0020,
                offset: GCL_CBCLSEXTRA,
                size: 4,
                new_info: 64,
                ..Default::default()
            },
            Vec::new(),
        );
        assert_eq!(
            engine
                .handle_set_class_info(pid, Some(cid), &cls_extra_err)
                .error(),
            win32_error_status(ERROR_INVALID_INDEX)
        );
        assert_eq!(
            engine
                .handle_set_class_info(pid + 4, Some(cid), &set_extra_1)
                .error(),
            STATUS_ACCESS_DENIED
        );
        let bad_win_extra = make_req(
            RequestCode::SetClassInfo,
            &SetClassInfoRequest {
                window: 0x0001_0020,
                offset: GCL_CBWNDEXTRA,
                size: 4,
                new_info: 4097,
                ..Default::default()
            },
            Vec::new(),
        );
        assert_eq!(
            engine
                .handle_set_class_info(pid, Some(cid), &bad_win_extra)
                .error(),
            STATUS_INVALID_PARAMETER
        );

        // GCL_STYLE, GCL_CBWNDEXTRA, GCLP_HMODULE updates sync to ClassShm.
        let set_style = make_req(
            RequestCode::SetClassInfo,
            &SetClassInfoRequest {
                window: 0x0001_0020,
                offset: GCL_STYLE,
                size: 4,
                new_info: 0x0043,
                ..Default::default()
            },
            Vec::new(),
        );
        let style_rep = engine.handle_set_class_info(pid, Some(cid), &set_style);
        assert_eq!(style_rep.error(), STATUS_SUCCESS);
        assert_eq!(
            decode_reply_fixed::<SetClassInfoReply>(&style_rep).old_info,
            0x0003
        );

        let set_wext = make_req(
            RequestCode::SetClassInfo,
            &SetClassInfoRequest {
                window: 0x0001_0020,
                offset: GCL_CBWNDEXTRA,
                size: 4,
                new_info: 24,
                ..Default::default()
            },
            Vec::new(),
        );
        assert_eq!(
            engine
                .handle_set_class_info(pid, Some(cid), &set_wext)
                .error(),
            STATUS_SUCCESS
        );
        assert_eq!(engine.class_win_extra(cid), 24);

        let set_mod = make_req(
            RequestCode::SetClassInfo,
            &SetClassInfoRequest {
                window: 0x0001_0020,
                offset: GCLP_HMODULE,
                size: 8,
                new_info: 0x0050_0000,
                ..Default::default()
            },
            Vec::new(),
        );
        let mod_rep = engine.handle_set_class_info(pid, Some(cid), &set_mod);
        assert_eq!(mod_rep.error(), STATUS_SUCCESS);
        assert_eq!(
            decode_reply_fixed::<SetClassInfoReply>(&mod_rep).old_info,
            0x0040_0000
        );

        let hdr2 = read_shm_struct::<ClassShm>(engine.shared_ref(cid).unwrap());
        assert_eq!(hdr2.style, 0x0043);
        assert_eq!(hdr2.win_extra, 24);
        assert_eq!(hdr2.instance, 0x0050_0000);

        // get_class_info mirrors Wine server/class.c exactly.
        let gci_wndproc = make_req(
            RequestCode::GetClassInfo,
            &GetClassInfoRequest {
                window: 0x0001_0020,
                offset: GCLP_WNDPROC,
                size: 8,
                ..Default::default()
            },
            Vec::new(),
        );
        assert_eq!(
            engine.handle_get_class_info(Some(cid), &gci_wndproc).error(),
            win32_error_status(ERROR_INVALID_HANDLE)
        );
        let gci_style = make_req(
            RequestCode::GetClassInfo,
            &GetClassInfoRequest {
                window: 0x0001_0020,
                offset: GCL_STYLE,
                size: 4,
                ..Default::default()
            },
            Vec::new(),
        );
        assert_eq!(
            engine.handle_get_class_info(Some(cid), &gci_style).error(),
            win32_error_status(ERROR_INVALID_INDEX)
        );
        assert_eq!(
            engine.handle_get_class_info(None, &gci_wndproc).error(),
            win32_error_status(ERROR_INVALID_WINDOW_HANDLE)
        );

        // destroy_class fails with ERROR_CLASS_HAS_WINDOWS while nb_windows > 0.
        let destroy_req = make_req(
            RequestCode::DestroyClass,
            &DestroyClassRequest {
                atom: 0,
                instance: 0x0050_0000,
                ..Default::default()
            },
            utf16_bytes(full_name),
        );
        assert_eq!(
            engine
                .handle_destroy_class(pid, &mut sess, &mut atoms, &destroy_req)
                .error(),
            win32_error_status(ERROR_CLASS_HAS_WINDOWS)
        );

        // Release refcount -> destroy_class succeeds and frees ClassShm slot.
        let freed_offset = created.locator.offset;
        engine.release_class(cid, &mut sess);
        let drep = engine.handle_destroy_class(pid, &mut sess, &mut atoms, &destroy_req);
        assert_eq!(drep.error(), STATUS_SUCCESS);
        assert_eq!(
            decode_reply_fixed::<DestroyClassReply>(&drep).client_ptr,
            0xDEAD_BEEF_1234_5678
        );

        // Subsequent allocation of same size reuses freed SHM slot with a newer id.
        let reused = sess
            .alloc_shared_object_synced(core::mem::size_of::<ClassShm>() + 32, &mut mappings)
            .expect("reuse freed slot");
        assert_eq!(reused.offset(), freed_offset);
        assert!(reused.id() > created.locator.id);
    }

    #[test]
    fn local_vs_global_class_lookup_and_process_cleanup() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (mut mappings, mut sess) = make_session(tmp.path());
        let mut atoms = AtomTables::new();
        let mut engine = ClassEngine::new();
        let pid_a = 0x10;
        let pid_b = 0x20;

        // Global class on pid_a.
        let global_req = make_req(
            RequestCode::CreateClass,
            &CreateClassRequest {
                local: 0,
                atom: 0,
                style: 0x0001,
                instance: 0x0010_0000,
                client_ptr: 0x1111,
                cls_extra: 0,
                win_extra: 4,
                name_offset: 0,
                ..Default::default()
            },
            utf16_bytes("DualWidget"),
        );
        let global_rep =
            engine.handle_create_class(pid_a, &mut sess, &mut mappings, &mut atoms, &global_req);
        assert_eq!(global_rep.error(), STATUS_SUCCESS);
        let global_created: CreateClassReply = decode_reply_fixed(&global_rep);
        let dual_atom = global_created.atom;

        // Local class with same name shadows global for matching instance.
        let local_req = make_req(
            RequestCode::CreateClass,
            &CreateClassRequest {
                local: 1,
                atom: 0,
                style: 0x0002,
                instance: 0x0040_0000,
                client_ptr: 0x2222,
                cls_extra: 0,
                win_extra: 8,
                name_offset: 0,
                ..Default::default()
            },
            utf16_bytes("DualWidget"),
        );
        let local_rep =
            engine.handle_create_class(pid_a, &mut sess, &mut mappings, &mut atoms, &local_req);
        assert_eq!(local_rep.error(), STATUS_SUCCESS);
        let local_created: CreateClassReply = decode_reply_fixed(&local_rep);

        // Duplicate local class with matching instance -> ERROR_CLASS_ALREADY_EXISTS.
        assert_eq!(
            engine
                .handle_create_class(pid_a, &mut sess, &mut mappings, &mut atoms, &local_req)
                .error(),
            win32_error_status(ERROR_CLASS_ALREADY_EXISTS)
        );

        // Exact instance matches local; same 64KB non-win16 segment matches local.
        let c_local = engine
            .grab_class(pid_a, dual_atom, 0x0040_0000, &[])
            .expect("local exact");
        assert_eq!(engine.class_client_ptr(c_local), 0x2222);
        let c_local_seg = engine
            .grab_class(pid_a, dual_atom, 0x0040_1234, &[])
            .expect("local same 64K seg");
        assert_eq!(engine.class_client_ptr(c_local_seg), 0x2222);
        // Zero instance matches local (head of list).
        let c_zero = engine
            .grab_class(pid_a, dual_atom, 0, &[])
            .expect("instance 0");
        assert_eq!(engine.class_client_ptr(c_zero), 0x2222);
        // Non-matching instance falls back to global.
        let c_global = engine
            .grab_class(pid_a, dual_atom, 0x0050_0000, &[])
            .expect("global fallback");
        assert_eq!(engine.class_client_ptr(c_global), 0x1111);

        // Name-based fallback lookup when atom == 0.
        let c_by_name = engine
            .grab_class(pid_a, 0, 0x0050_0000, &utf16_vec("dualwidget"))
            .expect("name fallback");
        assert_eq!(engine.class_client_ptr(c_by_name), 0x1111);

        // Integer atom desktop class on pid_b (empty vararg -> "#32769").
        let desktop_req = make_req(
            RequestCode::CreateClass,
            &CreateClassRequest {
                local: 0,
                atom: DESKTOP_ATOM,
                style: 0,
                instance: 0,
                client_ptr: 0x3333,
                cls_extra: 0,
                win_extra: 0,
                name_offset: 0,
                ..Default::default()
            },
            Vec::new(),
        );
        let desktop_rep =
            engine.handle_create_class(pid_b, &mut sess, &mut mappings, &mut atoms, &desktop_req);
        assert_eq!(desktop_rep.error(), STATUS_SUCCESS);
        let c_desktop = engine
            .grab_class(pid_b, DESKTOP_ATOM, 0, &[])
            .expect("desktop class");
        assert!(engine.is_desktop_class(c_desktop));
        let d_hdr = read_shm_struct::<ClassShm>(engine.shared_ref(c_desktop).unwrap());
        let expected_dname = utf16_vec("#32769");
        assert_eq!(d_hdr.name_len, (expected_dname.len() * 2) as u32);
        assert_eq!(
            &d_hdr.name[..expected_dname.len()],
            expected_dname.as_slice()
        );

        // Non-existent class destroy returns ERROR_CLASS_DOES_NOT_EXIST.
        let missing = make_req(
            RequestCode::DestroyClass,
            &DestroyClassRequest {
                atom: 0,
                instance: 0,
                ..Default::default()
            },
            utf16_bytes("NoSuchClass"),
        );
        assert_eq!(
            engine
                .handle_destroy_class(pid_a, &mut sess, &mut atoms, &missing)
                .error(),
            win32_error_status(ERROR_CLASS_DOES_NOT_EXIST)
        );

        // destroy_process_classes frees all SHM slots for pid_a and preserves pid_b.
        let offsets_a = [global_created.locator.offset, local_created.locator.offset];
        engine.destroy_process_classes(pid_a, &mut sess);
        assert!(engine.grab_class(pid_a, dual_atom, 0, &[]).is_none());
        assert_eq!(engine.class_client_ptr(c_desktop), 0x3333);

        let slot1 = sess
            .alloc_shared_object_synced(core::mem::size_of::<ClassShm>(), &mut mappings)
            .expect("realloc 1");
        let slot2 = sess
            .alloc_shared_object_synced(core::mem::size_of::<ClassShm>(), &mut mappings)
            .expect("realloc 2");
        assert!(offsets_a.contains(&slot1.offset()));
        assert!(offsets_a.contains(&slot2.offset()));
        assert_ne!(slot1.offset(), slot2.offset());
    }
}
