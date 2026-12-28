use std::cmp::Ordering;

use crate::protocol::{
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_OBJECT_TYPE_MISMATCH,
};
use crate::registry::{Registry, ascii_to_utf16, cmp_utf16_ci};
use crate::standalone::object::{
    DirectoryData, ObjectId, ObjectKind, ObjectStore, ObjectTypeId, SymlinkData,
};

pub const MAX_SYMLINK_HOPS: usize = 16;
const BACKSLASH: u16 = b'\\' as u16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPath {
    pub object: ObjectId,
    /// Unparsed trailing subpath (without a leading backslash) when traversal
    /// stops at a non-directory object such as `\REGISTRY`.
    pub remaining: Vec<u16>,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Namespace {
    pub root: ObjectId,
    pub device: ObjectId,
    pub dos_devices: ObjectId,
    pub nls: ObjectId,
    pub base_named_objects: ObjectId,
    pub sessions: ObjectId,
    pub object_types: ObjectId,
    pub kernel_objects: ObjectId,
    pub registry_root: ObjectId,
}

fn names_match(a: &[u16], b: &[u16], case_insensitive: bool) -> bool {
    if case_insensitive {
        cmp_utf16_ci(a, b) == Ordering::Equal
    } else {
        a == b
    }
}

fn split_first_element(path: &[u16]) -> (&[u16], &[u16], bool) {
    if let Some(pos) = path.iter().position(|&ch| ch == BACKSLASH) {
        (&path[..pos], &path[pos + 1..], true)
    } else {
        (path, &[], false)
    }
}

fn join_symlink_target(target: &[u16], after: &[u16], has_more: bool) -> Vec<u16> {
    let mut out = Vec::with_capacity(target.len() + if has_more { 1 + after.len() } else { 0 });
    out.extend_from_slice(target);
    if has_more && !after.is_empty() {
        if !out.is_empty() && *out.last().unwrap() != BACKSLASH {
            out.push(BACKSLASH);
        }
        out.extend_from_slice(after);
    }
    out
}

impl Namespace {
    fn create_dir(store: &mut ObjectStore, parent: ObjectId, name: &str) -> ObjectId {
        let dir = store.insert(
            ObjectKind::Directory(DirectoryData::default()),
            ObjectTypeId::Directory,
            true,
            Vec::new(),
        );
        Self::insert_named_raw(store, parent, ascii_to_utf16(name), dir, true)
            .expect("startup namespace directory must not collide");
        dir
    }

    fn create_link(store: &mut ObjectStore, parent: ObjectId, name: &str, target: &str) -> ObjectId {
        let link = store.insert(
            ObjectKind::Symlink(SymlinkData {
                target: ascii_to_utf16(target),
            }),
            ObjectTypeId::SymbolicLink,
            true,
            Vec::new(),
        );
        Self::insert_named_raw(store, parent, ascii_to_utf16(name), link, true)
            .expect("startup namespace symlink must not collide");
        link
    }

    fn insert_named_raw(
        store: &mut ObjectStore,
        dir_obj: ObjectId,
        name: Vec<u16>,
        obj: ObjectId,
        case_insensitive: bool,
    ) -> Result<(), u32> {
        if name.is_empty() || name.contains(&BACKSLASH) {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        match store.get(obj) {
            None => return Err(STATUS_INVALID_PARAMETER),
            Some(hdr) if hdr.parent_dir.is_some() => return Err(STATUS_INVALID_PARAMETER),
            Some(_) => {}
        }
        let Some(dir_hdr) = store.get_mut(dir_obj) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let ObjectKind::Directory(dir_data) = &mut dir_hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if dir_data
            .entries
            .iter()
            .any(|(existing, _)| names_match(existing, &name, case_insensitive))
        {
            return Err(STATUS_OBJECT_NAME_COLLISION);
        }
        dir_data.entries.push((name.clone(), obj));
        let obj_hdr = store.get_mut(obj).unwrap();
        obj_hdr.parent_dir = Some(dir_obj);
        obj_hdr.name = name;
        Ok(())
    }

    /// Initializes the Wine C `server/directory.c` namespace layout and links
    /// `\REGISTRY` directly to `registry.root_key_id()`.
    ///
    /// Note: `\KernelObjects` is initialized as an empty permanent directory so
    /// the sync subsystem can populate kernel events and keyed events with live
    /// sync indices. `\GLOBAL??` and `\RPC Control` are intentionally omitted to
    /// match Wine C.
    pub fn init(store: &mut ObjectStore, registry: &Registry) -> Self {
        let root = store.insert(
            ObjectKind::Directory(DirectoryData::default()),
            ObjectTypeId::Directory,
            true,
            Vec::new(),
        );

        let _driver = Self::create_dir(store, root, "Driver");
        let device = Self::create_dir(store, root, "Device");
        let object_types = Self::create_dir(store, root, "ObjectTypes");
        let kernel_objects = Self::create_dir(store, root, "KernelObjects");
        let dos_devices = Self::create_dir(store, root, "??");
        let nls = Self::create_dir(store, root, "NLS");

        // create_session(0)
        let base_named_objects = Self::create_dir(store, root, "BaseNamedObjects");
        let sessions = Self::create_dir(store, root, "Sessions");
        let bnolinks = Self::create_dir(store, sessions, "BNOLINKS");

        let s0 = Self::create_dir(store, sessions, "0");
        let _s0_dosdev = Self::create_dir(store, s0, "DosDevices");
        let s0_win = Self::create_dir(store, root, "Windows");
        let _s0_winsta = Self::create_dir(store, s0_win, "WindowStations");
        Self::create_link(store, s0, "BaseNamedObjects", r"\BaseNamedObjects");
        Self::create_link(store, s0, "Windows", r"\Windows");
        Self::create_link(store, base_named_objects, "Global", r"\BaseNamedObjects");
        Self::create_link(store, base_named_objects, "Local", r"\BaseNamedObjects");
        Self::create_link(store, base_named_objects, "Session", r"\Sessions\BNOLINKS");
        Self::create_link(store, bnolinks, "0", r"\BaseNamedObjects");

        // create_session(1)
        let s1 = Self::create_dir(store, sessions, "1");
        let _s1_dosdev = Self::create_dir(store, s1, "DosDevices");
        let s1_bno = Self::create_dir(store, s1, "BaseNamedObjects");
        let s1_win = Self::create_dir(store, s1, "Windows");
        let _s1_winsta = Self::create_dir(store, s1_win, "WindowStations");
        Self::create_link(store, s1_bno, "Global", r"\BaseNamedObjects");
        Self::create_link(store, s1_bno, "Local", r"\Sessions\1\BaseNamedObjects");
        Self::create_link(store, s1_bno, "Session", r"\Sessions\BNOLINKS");
        Self::create_link(store, bnolinks, "1", r"\Sessions\1\BaseNamedObjects");

        // All 22 Wine C object types under \ObjectTypes.
        for ty in ObjectTypeId::ALL {
            let type_obj = store.insert(
                ObjectKind::ObjectType(ty),
                ObjectTypeId::Type,
                true,
                Vec::new(),
            );
            Self::insert_named_raw(store, object_types, ascii_to_utf16(ty.name()), type_obj, true)
                .expect("object type name must be unique");
        }

        // Core root and \?? symlinks.
        Self::create_link(store, root, "DosDevices", r"\??");
        Self::create_link(store, dos_devices, "GLOBALROOT", r"\");
        Self::create_link(store, dos_devices, "Global", r"\??");
        // Wave 3B device symlinks under \??.
        Self::create_link(store, dos_devices, "NUL", r"\Device\Null");
        Self::create_link(store, dos_devices, "PIPE", r"\Device\NamedPipe");
        Self::create_link(store, dos_devices, "MAILSLOT", r"\Device\MailSlot");
        Self::create_link(store, dos_devices, "CON", r"\Device\ConDrv\Console");
        Self::create_link(store, dos_devices, "CONIN$", r"\Device\ConDrv\CurrentIn");
        Self::create_link(store, dos_devices, "CONOUT$", r"\Device\ConDrv\CurrentOut");

        // Link \REGISTRY directly to RegistryCore's root Key node.
        let registry_root = store.insert(
            ObjectKind::Key(registry.root_key_id()),
            ObjectTypeId::Key,
            true,
            Vec::new(),
        );
        Self::insert_named_raw(store, root, ascii_to_utf16("REGISTRY"), registry_root, true)
            .expect("REGISTRY link must not collide");

        Self {
            root,
            device,
            dos_devices,
            nls,
            base_named_objects,
            sessions,
            object_types,
            kernel_objects,
            registry_root,
        }
    }

    pub fn resolve_path(
        &self,
        store: &ObjectStore,
        root_dir: Option<ObjectId>,
        path_utf16: &[u16],
        case_insensitive: bool,
        open_link: bool,
    ) -> Result<ResolvedPath, u32> {
        let (mut cur, mut rem) = if let Some(dir) = root_dir {
            if path_utf16.first().copied() == Some(BACKSLASH) {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            (dir, path_utf16.to_vec())
        } else {
            if path_utf16.first().copied() != Some(BACKSLASH) {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            (self.root, path_utf16[1..].to_vec())
        };

        let mut hops = 0usize;

        loop {
            if rem.is_empty() {
                if store.get(cur).is_none() {
                    return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                }
                return Ok(ResolvedPath {
                    object: cur,
                    remaining: Vec::new(),
                });
            }

            let Some(cur_hdr) = store.get(cur) else {
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            };

            match &cur_hdr.kind {
                ObjectKind::Directory(dir_data) => {
                    let (elem, after, has_more) = split_first_element(&rem);
                    if elem.is_empty() {
                        return Err(STATUS_OBJECT_NAME_INVALID);
                    }
                    let Some((_, next_id)) = dir_data
                        .entries
                        .iter()
                        .find(|(name, _)| names_match(name, elem, case_insensitive))
                    else {
                        return Err(if has_more {
                            STATUS_OBJECT_PATH_NOT_FOUND
                        } else {
                            STATUS_OBJECT_NAME_NOT_FOUND
                        });
                    };
                    let next_id = *next_id;
                    let after_owned = after.to_vec();

                    if let Some(next_hdr) = store.get(next_id)
                        && let ObjectKind::Symlink(sym) = &next_hdr.kind
                        && (has_more || !open_link)
                    {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(STATUS_INVALID_PARAMETER);
                        }
                        if sym.target.is_empty() || sym.target == [BACKSLASH] {
                            cur = self.root;
                            rem = after_owned;
                        } else if sym.target[0] == BACKSLASH {
                            cur = self.root;
                            rem = join_symlink_target(&sym.target[1..], &after_owned, has_more);
                        } else {
                            rem = join_symlink_target(&sym.target, &after_owned, has_more);
                        }
                        continue;
                    }

                    cur = next_id;
                    rem = after_owned;
                }
                ObjectKind::Symlink(sym) => {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Err(STATUS_INVALID_PARAMETER);
                    }
                    let after_owned = rem;
                    let sym_parent = cur_hdr.parent_dir.unwrap_or(self.root);
                    if sym.target.is_empty() || sym.target == [BACKSLASH] {
                        cur = self.root;
                        rem = after_owned;
                    } else if sym.target[0] == BACKSLASH {
                        cur = self.root;
                        rem = join_symlink_target(&sym.target[1..], &after_owned, true);
                    } else {
                        cur = sym_parent;
                        rem = join_symlink_target(&sym.target, &after_owned, true);
                    }
                }
                _ => {
                    return Ok(ResolvedPath {
                        object: cur,
                        remaining: rem,
                    });
                }
            }
        }
    }

    pub fn insert_named(
        &self,
        store: &mut ObjectStore,
        dir_obj: ObjectId,
        name: Vec<u16>,
        obj: ObjectId,
        case_insensitive: bool,
    ) -> Result<(), u32> {
        Self::insert_named_raw(store, dir_obj, name, obj, case_insensitive)
    }

    pub fn unlink_named(&self, store: &mut ObjectStore, obj: ObjectId) -> bool {
        let Some(hdr) = store.get_mut(obj) else {
            return false;
        };
        let parent_dir = hdr.parent_dir.take();
        hdr.name.clear();
        if let Some(dir_id) = parent_dir
            && let Some(dir_hdr) = store.get_mut(dir_id)
            && let ObjectKind::Directory(dir_data) = &mut dir_hdr.kind
        {
            let before = dir_data.entries.len();
            dir_data.entries.retain(|(_, id)| *id != obj);
            return dir_data.entries.len() != before;
        }
        false
    }

    pub fn full_object_name(&self, store: &ObjectStore, mut obj: ObjectId) -> Vec<u16> {
        if obj == self.root {
            // Wine C default_get_full_name (server/object.c:280-286): root has NULL name.
            return Vec::new();
        }
        let mut parts: Vec<&[u16]> = Vec::new();
        let mut steps = 0usize;
        while steps < 128 {
            steps += 1;
            let Some(hdr) = store.get(obj) else {
                break;
            };
            if hdr.name.is_empty() {
                break;
            }
            parts.push(&hdr.name);
            let Some(parent) = hdr.parent_dir else {
                break;
            };
            obj = parent;
        }
        if parts.is_empty() {
            return Vec::new();
        }
        let total: usize = parts.iter().map(|p| 1 + p.len()).sum();
        let mut out = Vec::with_capacity(total);
        for part in parts.into_iter().rev() {
            out.push(BACKSLASH);
            out.extend_from_slice(part);
        }
        out
    }

    #[allow(clippy::type_complexity)]
    pub fn list_directory_entries(
        &self,
        store: &ObjectStore,
        dir_obj: ObjectId,
        index: usize,
    ) -> Result<Vec<(Vec<u16>, Vec<u16>)>, u32> {
        let Some(hdr) = store.get(dir_obj) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let ObjectKind::Directory(dir_data) = &hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        let mut out = Vec::new();
        for (name, child_id) in dir_data.entries.iter().skip(index) {
            if let Some(child_hdr) = store.get(*child_id) {
                out.push((name.clone(), ascii_to_utf16(child_hdr.type_id.name())));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::STATUS_OBJECT_NAME_NOT_FOUND;
    use crate::registry::{Registry, ascii_to_utf16};
    use crate::standalone::object::{ObjectKind, ObjectStore, ObjectTypeId, SymlinkData};

    fn resolve(
        ns: &Namespace,
        store: &ObjectStore,
        path: &str,
        ci: bool,
        open_link: bool,
    ) -> Result<ResolvedPath, u32> {
        let p = ascii_to_utf16(path);
        ns.resolve_path(store, None, &p, ci, open_link)
    }

    #[test]
    fn wine_c_directory_layout_exact() {
        let reg = Registry::new_empty();
        let mut store = ObjectStore::new();
        let ns = Namespace::init(&mut store, &reg);

        let dos = resolve(&ns, &store, r"\??", true, false).unwrap();
        assert_eq!(dos.object, ns.dos_devices);
        assert!(dos.remaining.is_empty());

        let dos_link = resolve(&ns, &store, r"\DosDevices", true, false).unwrap();
        assert_eq!(dos_link.object, ns.dos_devices);
        let dos_link_raw = resolve(&ns, &store, r"\DosDevices", true, true).unwrap();
        assert!(matches!(
            store.get(dos_link_raw.object).unwrap().kind,
            ObjectKind::Symlink(_)
        ));

        let globalroot = resolve(&ns, &store, r"\??\GLOBALROOT", true, false).unwrap();
        assert_eq!(globalroot.object, ns.root);
        let global_alias = resolve(&ns, &store, r"\??\Global", true, false).unwrap();
        assert_eq!(global_alias.object, ns.dos_devices);

        let bno_global = resolve(&ns, &store, r"\BaseNamedObjects\Global", true, false).unwrap();
        assert_eq!(bno_global.object, ns.base_named_objects);
        let bno_local = resolve(&ns, &store, r"\BaseNamedObjects\Local", true, false).unwrap();
        assert_eq!(bno_local.object, ns.base_named_objects);
        let bno_session = resolve(&ns, &store, r"\BaseNamedObjects\Session", true, false).unwrap();
        assert_eq!(
            bno_session.object,
            resolve(&ns, &store, r"\Sessions\BNOLINKS", true, false)
                .unwrap()
                .object
        );

        assert!(resolve(&ns, &store, r"\Sessions\0", true, false).is_ok());
        let s1_bno = resolve(&ns, &store, r"\Sessions\1\BaseNamedObjects", true, false).unwrap();
        assert_eq!(
            resolve(&ns, &store, r"\Sessions\BNOLINKS\1", true, false)
                .unwrap()
                .object,
            s1_bno.object
        );
        assert!(resolve(&ns, &store, r"\Windows\WindowStations", true, false).is_ok());
        assert!(resolve(&ns, &store, r"\Sessions\1\Windows\WindowStations", true, false).is_ok());
        assert!(resolve(&ns, &store, r"\Driver", true, false).is_ok());
        assert!(resolve(&ns, &store, r"\Device", true, false).is_ok());
        assert!(resolve(&ns, &store, r"\NLS", true, false).is_ok());
        assert_eq!(
            resolve(&ns, &store, r"\KernelObjects", true, false)
                .unwrap()
                .object,
            ns.kernel_objects
        );

        let obj_types = ns.list_directory_entries(&store, ns.object_types, 0).unwrap();
        assert_eq!(obj_types.len(), 22);
        let type_names: Vec<String> = obj_types
            .iter()
            .map(|(n, t)| {
                assert_eq!(t, &ascii_to_utf16("Type"));
                n.iter().map(|&c| c as u8 as char).collect()
            })
            .collect();
        for expected in ObjectTypeId::ALL {
            assert!(type_names.contains(&expected.name().to_string()));
        }

        // Wine C does not create \GLOBAL?? or \RPC Control.
        assert_eq!(
            resolve(&ns, &store, r"\GLOBAL??", true, false),
            Err(STATUS_OBJECT_NAME_NOT_FOUND)
        );
        assert_eq!(
            resolve(&ns, &store, r"\RPC Control", true, false),
            Err(STATUS_OBJECT_NAME_NOT_FOUND)
        );

        assert_eq!(
            ns.full_object_name(&store, s1_bno.object),
            ascii_to_utf16(r"\Sessions\1\BaseNamedObjects")
        );
        assert!(ns.full_object_name(&store, ns.root).is_empty());
    }

    #[test]
    fn symlink_loop_capped_and_registry_root_coexists() {
        let reg = Registry::new_empty();
        let mut store = ObjectStore::new();
        let ns = Namespace::init(&mut store, &reg);

        let loop_a = store.insert(
            ObjectKind::Symlink(SymlinkData {
                target: ascii_to_utf16(r"\??\LoopB"),
            }),
            ObjectTypeId::SymbolicLink,
            false,
            Vec::new(),
        );
        let loop_b = store.insert(
            ObjectKind::Symlink(SymlinkData {
                target: ascii_to_utf16(r"\??\LoopA"),
            }),
            ObjectTypeId::SymbolicLink,
            false,
            Vec::new(),
        );
        ns.insert_named(&mut store, ns.dos_devices, ascii_to_utf16("LoopA"), loop_a, true)
            .unwrap();
        ns.insert_named(&mut store, ns.dos_devices, ascii_to_utf16("LoopB"), loop_b, true)
            .unwrap();

        let err = resolve(&ns, &store, r"\??\LoopA", true, false).unwrap_err();
        assert_eq!(err, crate::protocol::STATUS_INVALID_PARAMETER);
        // Verify exact hop cap: 16 hops succeed, 17 hops fail.
        let mut prev_name = r"\??\Global".to_string(); // resolves to \?? in 1 hop
        let mut last_target = r"\??".to_string();
        for i in 1..=MAX_SYMLINK_HOPS {
            let name = format!("Hop{i}");
            let sym = store.insert(
                ObjectKind::Symlink(SymlinkData {
                    target: ascii_to_utf16(&last_target),
                }),
                ObjectTypeId::SymbolicLink,
                false,
                Vec::new(),
            );
            ns.insert_named(&mut store, ns.dos_devices, ascii_to_utf16(&name), sym, true)
                .unwrap();
            last_target = format!(r"\??\{name}");
            if i == MAX_SYMLINK_HOPS - 1 {
                prev_name = last_target.clone();
            }
        }
        assert_eq!(resolve(&ns, &store, &last_target, true, false).unwrap().object, ns.dos_devices);
        let hop17 = store.insert(
            ObjectKind::Symlink(SymlinkData {
                target: ascii_to_utf16(&last_target),
            }),
            ObjectTypeId::SymbolicLink,
            false,
            Vec::new(),
        );
        ns.insert_named(&mut store, ns.dos_devices, ascii_to_utf16("Hop17"), hop17, true)
            .unwrap();
        assert_eq!(
            resolve(&ns, &store, r"\??\Hop17", true, false),
            Err(crate::protocol::STATUS_INVALID_PARAMETER)
        );
        assert_eq!(resolve(&ns, &store, &prev_name, true, false).unwrap().object, ns.dos_devices);
        // open_link = true stops on LoopA without dereferencing.
        let opened_link = resolve(&ns, &store, r"\??\LoopA", true, true).unwrap();
        assert_eq!(opened_link.object, loop_a);
        assert!(opened_link.remaining.is_empty());

        // Case sensitivity check.
        assert_eq!(
            resolve(&ns, &store, r"\??\loopa", false, true),
            Err(STATUS_OBJECT_NAME_NOT_FOUND)
        );
        assert!(ns.unlink_named(&mut store, loop_b));
        assert_eq!(
            resolve(&ns, &store, r"\??\LoopB", true, true),
            Err(STATUS_OBJECT_NAME_NOT_FOUND)
        );

        // \ lists REGISTRY with type Key and resolves subpath remainder cleanly.
        let root_entries = ns.list_directory_entries(&store, ns.root, 0).unwrap();
        assert!(root_entries
            .iter()
            .any(|(n, t)| n == &ascii_to_utf16("REGISTRY") && t == &ascii_to_utf16("Key")));

        let reg_res = resolve(&ns, &store, r"\REGISTRY\Machine", true, false).unwrap();
        assert_eq!(reg_res.object, ns.registry_root);
        assert_eq!(reg_res.remaining, ascii_to_utf16("Machine"));
        assert!(matches!(
            store.get(reg_res.object).unwrap().kind,
            ObjectKind::Key(id) if id == reg.root_key_id()
        ));
    }
}
