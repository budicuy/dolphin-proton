pub use crate::protocol::{HANDLE_FLAG_INHERIT, HANDLE_FLAG_PROTECT_FROM_CLOSE};
use crate::protocol::{
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DUPLICATE_SAME_ATTRIBUTES, OBJ_INHERIT,
    STATUS_ACCESS_DENIED, STATUS_HANDLE_NOT_CLOSABLE, STATUS_INVALID_HANDLE, STATUS_NO_MEMORY,
};
use crate::standalone::object::ObjectId;

pub const PSEUDO_CURRENT_PROCESS: u32 = 0xFFFF_FFFF;
pub const PSEUDO_CURRENT_THREAD: u32 = 0xFFFF_FFFE;
pub const PSEUDO_CURRENT_PROCESS_TOKEN: u32 = 0xFFFF_FFFC;
pub const PSEUDO_CURRENT_THREAD_TOKEN: u32 = 0xFFFF_FFFB;
pub const PSEUDO_CURRENT_EFFECTIVE_TOKEN: u32 = 0xFFFF_FFFA;

const PSEUDO_CURRENT_PROCESS_ALT: u32 = 0x7FFF_FFFF;
const MAX_HANDLE_ENTRIES: usize = 0x00FF_FFFF;
const VALID_HANDLE_FLAGS: u32 = HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE;

#[derive(Debug, Copy, Clone, Default)]
pub struct PseudoHandleContext {
    pub process: Option<ObjectId>,
    pub thread: Option<ObjectId>,
    pub process_token: Option<ObjectId>,
    pub thread_token: Option<ObjectId>,
    pub effective_token: Option<ObjectId>,
}

#[inline]
pub fn is_pseudo_handle(handle: u32) -> bool {
    matches!(
        handle,
        PSEUDO_CURRENT_PROCESS
            | PSEUDO_CURRENT_PROCESS_ALT
            | PSEUDO_CURRENT_THREAD
            | PSEUDO_CURRENT_PROCESS_TOKEN
            | PSEUDO_CURRENT_THREAD_TOKEN
            | PSEUDO_CURRENT_EFFECTIVE_TOKEN
    )
}

#[inline]
pub fn resolve_pseudo_handle(handle: u32, ctx: &PseudoHandleContext) -> Option<ObjectId> {
    match handle {
        PSEUDO_CURRENT_PROCESS | PSEUDO_CURRENT_PROCESS_ALT => ctx.process,
        PSEUDO_CURRENT_THREAD => ctx.thread,
        PSEUDO_CURRENT_PROCESS_TOKEN => ctx.process_token,
        PSEUDO_CURRENT_THREAD_TOKEN => ctx.thread_token,
        PSEUDO_CURRENT_EFFECTIVE_TOKEN => ctx.effective_token,
        _ => None,
    }
}

#[inline]
fn index_to_handle(index: usize) -> u32 {
    ((index + 1) << 2) as u32
}

#[inline]
fn handle_to_index(handle: u32) -> Option<usize> {
    if handle == 0 || (handle & 3) != 0 {
        return None;
    }
    Some(((handle >> 2) - 1) as usize)
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct HandleEntry {
    pub obj: ObjectId,
    pub access: u32,
    pub flags: u32,
}

#[derive(Debug, Clone)]
pub struct HandleTable {
    slots: Vec<Option<HandleEntry>>,
    free_hint: usize,
    max_entries: usize,
}

impl Default for HandleTable {
    fn default() -> Self {
        Self::new()
    }
}

impl HandleTable {
    pub fn new() -> Self {
        Self::with_max_entries(MAX_HANDLE_ENTRIES)
    }

    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            slots: Vec::new(),
            free_hint: 0,
            max_entries: max_entries.min(MAX_HANDLE_ENTRIES),
        }
    }

    pub fn alloc(&mut self, obj: ObjectId, access: u32, flags: u32) -> Result<u32, u32> {
        let entry = HandleEntry {
            obj,
            access,
            flags: flags & VALID_HANDLE_FLAGS,
        };
        let start = self.free_hint.min(self.slots.len());
        for idx in start..self.slots.len() {
            if self.slots[idx].is_none() {
                self.slots[idx] = Some(entry);
                self.free_hint = idx + 1;
                return Ok(index_to_handle(idx));
            }
        }
        if self.slots.len() >= self.max_entries {
            return Err(STATUS_NO_MEMORY);
        }
        let idx = self.slots.len();
        self.slots.push(Some(entry));
        self.free_hint = idx + 1;
        Ok(index_to_handle(idx))
    }

    pub fn get(&self, handle: u32) -> Option<&HandleEntry> {
        let idx = handle_to_index(handle)?;
        self.slots.get(idx)?.as_ref()
    }

    pub fn close(&mut self, handle: u32) -> Result<ObjectId, u32> {
        let Some(idx) = handle_to_index(handle) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let Some(slot) = self.slots.get_mut(idx) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let Some(entry) = slot.as_ref() else {
            return Err(STATUS_INVALID_HANDLE);
        };
        if (entry.flags & HANDLE_FLAG_PROTECT_FROM_CLOSE) != 0 {
            return Err(STATUS_HANDLE_NOT_CLOSABLE);
        }
        let obj = entry.obj;
        *slot = None;
        if idx < self.free_hint {
            self.free_hint = idx;
        }
        Ok(obj)
    }

    pub fn set_info(&mut self, handle: u32, mask: u32, flags: u32) -> Result<u32, u32> {
        if is_pseudo_handle(handle) {
            return if mask != 0 {
                Err(STATUS_ACCESS_DENIED)
            } else {
                Ok(0)
            };
        }
        let Some(idx) = handle_to_index(handle) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let Some(Some(entry)) = self.slots.get_mut(idx) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let old = entry.flags;
        let eff_mask = mask & VALID_HANDLE_FLAGS;
        entry.flags = (entry.flags & !eff_mask) | (flags & eff_mask);
        Ok(old)
    }

    /// Duplicates `src_handle` from `self` into `dst_table`.
    ///
    /// Matches Wine C `server/handle.c` (`dup_handle`): when `DUPLICATE_CLOSE_SOURCE`
    /// is set, an unprotected `src_handle` is closed even if allocation in `dst_table`
    /// fails. On `Ok((new_handle, closed_obj))`, `closed_obj` is `Some` iff the source
    /// handle was removed. On `Err`, `self.get(src_handle)` is already `None` if the
    /// source was closed, so callers releasing `ObjectStore` handle counts MUST snapshot
    /// `let src_obj = self.get(src_handle).map(|e| e.obj);` before calling `dup_into`.
    pub fn dup_into(
        &mut self,
        src_handle: u32,
        dst_table: &mut HandleTable,
        access: u32,
        attr: u32,
        options: u32,
    ) -> Result<(u32, Option<ObjectId>), u32> {
        let Some(src) = self.get(src_handle).copied() else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let new_access = if (options & DUPLICATE_SAME_ACCESS) != 0 {
            src.access
        } else {
            access
        };
        let new_flags = if (options & DUPLICATE_SAME_ATTRIBUTES) != 0 {
            src.flags
        } else if (attr & OBJ_INHERIT) != 0 {
            HANDLE_FLAG_INHERIT
        } else {
            0
        };

        let new_handle = match dst_table.alloc(src.obj, new_access, new_flags) {
            Ok(h) => h,
            Err(err) => {
                if (options & DUPLICATE_CLOSE_SOURCE) != 0 {
                    let _ = self.close(src_handle);
                }
                return Err(err);
            }
        };

        let closed = if (options & DUPLICATE_CLOSE_SOURCE) != 0 {
            self.close(src_handle).ok()
        } else {
            None
        };
        Ok((new_handle, closed))
    }

    /// Same-process handle duplication matching `server/handle.c`: when
    /// `DUPLICATE_CLOSE_SOURCE` is set on an unprotected handle, updates the
    /// existing slot in place and returns `(src_handle, None)`.
    ///
    /// On `Err` with `DUPLICATE_CLOSE_SOURCE` set, callers releasing `ObjectStore`
    /// handle counts MUST snapshot `let src_obj = self.get(src_handle).map(|e| e.obj);`
    /// before calling `dup_same` (if `self.get(src_handle)` is `None` afterward, the
    /// source handle was closed).
    pub fn dup_same(
        &mut self,
        src_handle: u32,
        access: u32,
        attr: u32,
        options: u32,
    ) -> Result<(u32, Option<ObjectId>), u32> {
        let Some(src) = self.get(src_handle).copied() else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let new_access = if (options & DUPLICATE_SAME_ACCESS) != 0 {
            src.access
        } else {
            access
        };
        let new_flags = if (options & DUPLICATE_SAME_ATTRIBUTES) != 0 {
            src.flags
        } else if (attr & OBJ_INHERIT) != 0 {
            HANDLE_FLAG_INHERIT
        } else {
            0
        };

        if (options & DUPLICATE_CLOSE_SOURCE) != 0
            && (src.flags & HANDLE_FLAG_PROTECT_FROM_CLOSE) == 0
        {
            let idx = handle_to_index(src_handle).unwrap();
            self.slots[idx] = Some(HandleEntry {
                obj: src.obj,
                access: new_access,
                flags: new_flags & VALID_HANDLE_FLAGS,
            });
            return Ok((src_handle, None));
        }

        let new_handle = match self.alloc(src.obj, new_access, new_flags) {
            Ok(h) => h,
            Err(err) => {
                if (options & DUPLICATE_CLOSE_SOURCE) != 0 {
                    let _ = self.close(src_handle);
                }
                return Err(err);
            }
        };
        let closed = if (options & DUPLICATE_CLOSE_SOURCE) != 0 {
            self.close(src_handle).ok()
        } else {
            None
        };
        Ok((new_handle, closed))
    }

    /// Copies all inheritable handles into `dst_table`, preserving exact handle values.
    /// Returns the inherited `ObjectId`s so the caller can increment `handle_count`.
    pub fn inherit_into(&self, dst_table: &mut HandleTable) -> Vec<ObjectId> {
        if dst_table.slots.len() < self.slots.len() {
            dst_table.slots.resize(self.slots.len().min(dst_table.max_entries), None);
        }
        let mut inherited = Vec::new();
        for (idx, slot) in self.slots.iter().enumerate() {
            if idx >= dst_table.slots.len() {
                break;
            }
            if let Some(entry) = slot
                && (entry.flags & HANDLE_FLAG_INHERIT) != 0
                && dst_table.slots[idx].is_none()
            {
                dst_table.slots[idx] = Some(*entry);
                inherited.push(entry.obj);
            }
        }
        dst_table.free_hint = 0;
        inherited
    }

    /// Copies only the specified inheritable handles into `dst_table`, preserving
    /// exact handle values (matching Wine C `copy_handle_table` with explicit handle list).
    pub fn inherit_handles_into(&self, dst_table: &mut HandleTable, handles: &[u32]) -> Vec<ObjectId> {
        if dst_table.slots.len() < self.slots.len() {
            dst_table.slots.resize(self.slots.len().min(dst_table.max_entries), None);
        }
        let mut inherited = Vec::new();
        for &h in handles {
            let Some(idx) = handle_to_index(h) else {
                continue;
            };
            if idx >= self.slots.len() || idx >= dst_table.slots.len() {
                continue;
            }
            if let Some(entry) = self.slots[idx]
                && (entry.flags & HANDLE_FLAG_INHERIT) != 0
                && dst_table.slots[idx].is_none()
            {
                dst_table.slots[idx] = Some(entry);
                inherited.push(entry.obj);
            }
        }
        dst_table.free_hint = 0;
        inherited
    }

    /// Closes all entries unconditionally (used during process teardown).
    pub fn drain_all(&mut self) -> Vec<ObjectId> {
        let mut objs = Vec::new();
        for entry in self.slots.drain(..).flatten() {
            objs.push(entry.obj);
        }
        self.free_hint = 0;
        objs
    }

    pub fn entries(&self) -> impl Iterator<Item = (u32, &HandleEntry)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| slot.as_ref().map(|e| (index_to_handle(idx), e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DUPLICATE_SAME_ATTRIBUTES, OBJ_INHERIT,
        STATUS_ACCESS_DENIED, STATUS_HANDLE_NOT_CLOSABLE, STATUS_INVALID_HANDLE,
    };
    use crate::standalone::object::{ObjectKind, ObjectStore, ObjectTypeId};

    #[test]
    fn handle_encoding_and_pseudo_handles() {
        let mut store = ObjectStore::new();
        let proc_obj = store.insert(ObjectKind::Process(1), ObjectTypeId::Process, false, Vec::new());
        let thr_obj = store.insert(ObjectKind::Thread(2), ObjectTypeId::Thread, false, Vec::new());
        let ptok_obj = store.insert(ObjectKind::Token(1), ObjectTypeId::Token, false, Vec::new());
        let ttok_obj = store.insert(ObjectKind::Token(2), ObjectTypeId::Token, false, Vec::new());
        let etok_obj = store.insert(ObjectKind::Token(3), ObjectTypeId::Token, false, Vec::new());

        let mut table = HandleTable::new();
        let h1 = table.alloc(proc_obj, 0x001F_FFFF, 0).unwrap();
        let h2 = table.alloc(thr_obj, 0x001F_FFFF, HANDLE_FLAG_INHERIT).unwrap();
        let h3 = table.alloc(ptok_obj, 0x000F_01FF, 0).unwrap();
        assert_eq!((h1, h2, h3), (0x0004, 0x0008, 0x000c));

        assert_eq!(table.close(h2), Ok(thr_obj));
        assert!(table.get(h2).is_none());
        let h_reused = table.alloc(ttok_obj, 0x0002_0008, 0).unwrap();
        assert_eq!(h_reused, 0x0008);

        let ctx = PseudoHandleContext {
            process: Some(proc_obj),
            thread: Some(thr_obj),
            process_token: Some(ptok_obj),
            thread_token: Some(ttok_obj),
            effective_token: Some(etok_obj),
        };
        assert_eq!(resolve_pseudo_handle(PSEUDO_CURRENT_PROCESS, &ctx), Some(proc_obj));
        assert_eq!(resolve_pseudo_handle(PSEUDO_CURRENT_THREAD, &ctx), Some(thr_obj));
        assert_eq!(resolve_pseudo_handle(PSEUDO_CURRENT_PROCESS_TOKEN, &ctx), Some(ptok_obj));
        assert_eq!(resolve_pseudo_handle(PSEUDO_CURRENT_THREAD_TOKEN, &ctx), Some(ttok_obj));
        assert_eq!(resolve_pseudo_handle(PSEUDO_CURRENT_EFFECTIVE_TOKEN, &ctx), Some(etok_obj));
        assert_eq!(resolve_pseudo_handle(h1, &ctx), None);
        assert_eq!(table.set_info(PSEUDO_CURRENT_PROCESS, 0, 0), Ok(0));
        assert_eq!(
            table.set_info(PSEUDO_CURRENT_PROCESS, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT),
            Err(STATUS_ACCESS_DENIED)
        );

        let mut child = HandleTable::new();
        let inherited = table.inherit_into(&mut child);
        assert!(inherited.is_empty());
        assert_eq!(table.set_info(h1, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), Ok(0));
        let inherited = table.inherit_into(&mut child);
        assert_eq!(inherited, vec![proc_obj]);
        assert_eq!(child.get(h1).unwrap().obj, proc_obj);
        assert!(child.get(h3).is_none());
    }

    #[test]
    fn protected_handle_and_dup_close_source_semantics() {
        let mut store = ObjectStore::new();
        let ev = store.insert(ObjectKind::Event(0), ObjectTypeId::Event, false, Vec::new());

        let mut src = HandleTable::new();
        let h_prot = src.alloc(ev, 0x001F_0003, HANDLE_FLAG_INHERIT).unwrap();
        assert!(store.grab_for_handle(ev));
        assert_eq!(store.get(ev).unwrap().handle_count, 1);

        let old = src
            .set_info(h_prot, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE)
            .unwrap();
        assert_eq!(old, HANDLE_FLAG_INHERIT);
        assert_eq!(src.close(h_prot), Err(STATUS_HANDLE_NOT_CLOSABLE));
        assert_eq!(store.get(ev).unwrap().handle_count, 1);
        assert!(src.get(h_prot).is_some());

        // Clear protection and duplicate into a capped destination table that fails allocation.
        let h_src = src.alloc(ev, 0x0002_0001, HANDLE_FLAG_INHERIT).unwrap();
        assert!(store.grab_for_handle(ev));
        let mut full_dst = HandleTable::with_max_entries(1);
        let _occupied = full_dst.alloc(ev, 0x0002_0001, 0).unwrap();
        assert!(store.grab_for_handle(ev));

        let src_obj = src.get(h_src).map(|e| e.obj).expect("h_src must exist");
        assert_eq!(store.get(ev).unwrap().handle_count, 3);
        let res = src.dup_into(
            h_src,
            &mut full_dst,
            0,
            0,
            DUPLICATE_SAME_ACCESS | DUPLICATE_SAME_ATTRIBUTES | DUPLICATE_CLOSE_SOURCE,
        );
        assert!(res.is_err());
        assert!(src.get(h_src).is_none(), "source handle must be closed even when dst dup fails");
        assert_eq!(src.close(h_src), Err(STATUS_INVALID_HANDLE));
        if src.get(h_src).is_none() {
            assert!(store.release_from_handle(src_obj).is_none());
        }
        assert_eq!(store.get(ev).unwrap().handle_count, 2);

        // Protected handle survives failed dup even with DUPLICATE_CLOSE_SOURCE.
        let res_prot = src.dup_into(
            h_prot,
            &mut full_dst,
            0,
            OBJ_INHERIT,
            DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE,
        );
        assert!(res_prot.is_err());
        assert!(src.get(h_prot).is_some(), "protected source handle must remain open");
        assert_eq!(store.get(ev).unwrap().handle_count, 2);

        // Normal dup_into succeeds and closes unprotected source.
        let h_src2 = src.alloc(ev, 0x0002_0002, HANDLE_FLAG_INHERIT).unwrap();
        let mut dst = HandleTable::new();
        let (h_dst, closed) = src
            .dup_into(
                h_src2,
                &mut dst,
                0x0002_0001,
                0,
                DUPLICATE_SAME_ATTRIBUTES | DUPLICATE_CLOSE_SOURCE,
            )
            .unwrap();
        assert_eq!(closed, Some(ev));
        assert!(src.get(h_src2).is_none());
        let entry = dst.get(h_dst).unwrap();
        assert_eq!(entry.obj, ev);
        assert_eq!(entry.access, 0x0002_0001);
        assert_eq!(entry.flags, HANDLE_FLAG_INHERIT);

        // Same-table dup with DUPLICATE_CLOSE_SOURCE updates entry in place.
        let (h_same, closed_same) = dst
            .dup_same(h_dst, 0x001F_0003, 0, DUPLICATE_CLOSE_SOURCE)
            .unwrap();
        assert_eq!(h_same, h_dst);
        assert_eq!(closed_same, None);
        assert_eq!(dst.get(h_same).unwrap().access, 0x001F_0003);
        assert_eq!(dst.get(h_same).unwrap().flags, 0);
    }
}
