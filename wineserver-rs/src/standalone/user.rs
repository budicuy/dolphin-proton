use std::sync::atomic::{AtomicI64, Ordering};

use crate::protocol::{
    AllocUserHandleReply, AllocUserHandleRequest, FreeUserHandleReply, FreeUserHandleRequest,
    RawReply, RawRequest, STATUS_INVALID_HANDLE, decode_req, encode_reply,
};
use crate::standalone::mapping::{SessionShm, SharedObjRef};
use crate::standalone::shm::{FIRST_USER_HANDLE, MAX_USER_HANDLES, UserEntry, write_user_entry};

/// Client-side USER object type constants (`include/ntuser.h`).
pub const USER_MENU: u16 = 0x02;
pub const USER_ICON: u16 = 0x03;
pub const USER_WINPOS: u16 = 0x04;
pub const USER_ACCEL: u16 = 0x08;
pub const USER_IMC: u16 = 0x11;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum UserObjectRef {
    Window(u32),
    Hook(u32),
    Custom,
}

#[derive(Debug, Copy, Clone)]
struct Slot {
    obj: Option<UserObjectRef>,
    obj_type: u16,
    generation: u16,
    next_free: Option<usize>,
}

#[inline]
const fn entry_to_handle(index: usize, generation: u16) -> u32 {
    ((index as u32) << 1) + FIRST_USER_HANDLE + ((generation as u32) << 16)
}

#[inline]
const fn makelong_i64(low: u16, high: u16) -> i64 {
    ((((high as u32) << 16) | (low as u32)) as i32) as i64
}

/// Clears a `user_entry` slot in lock-free reader order matching `server/user.c:free_user_entry`:
/// Release-store `uniq` with `type = 0` (preserving `generation`) BEFORE overwriting `offset` with `freelist`.
///
/// # Safety
/// `base` must point to a valid mapped `session_shm_t.user_entries` array of length
/// `MAX_USER_HANDLES`, and `index < MAX_USER_HANDLES`.
unsafe fn clear_user_entry(base: *mut UserEntry, index: usize, next_free: u64, generation: u16) {
    assert!(
        index < MAX_USER_HANDLES,
        "user_entry index {index} >= MAX_USER_HANDLES ({MAX_USER_HANDLES})"
    );
    let uniq = makelong_i64(0, generation);
    unsafe {
        let entry = base.add(index);
        let uniq_ptr = std::ptr::addr_of!((*entry).uniq).cast::<AtomicI64>();
        (*uniq_ptr).store(uniq, Ordering::Release);
        std::ptr::write_volatile(std::ptr::addr_of_mut!((*entry).offset), next_free);
    }
}

pub struct UserHandleTable {
    slots: Vec<Slot>,
    freelist: Option<usize>,
}

impl Default for UserHandleTable {
    fn default() -> Self {
        Self::new()
    }
}

impl UserHandleTable {
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            freelist: None,
        }
    }

    fn handle_to_index(&self, handle: u32) -> Option<usize> {
        let low = handle & 0xFFFF;
        if low < FIRST_USER_HANDLE {
            return None;
        }
        let idx = ((low - FIRST_USER_HANDLE) >> 1) as usize;
        if idx >= self.slots.len() {
            return None;
        }
        Some(idx)
    }

    fn handle_to_slot(&self, handle: u32) -> Option<(usize, &Slot)> {
        let idx = self.handle_to_index(handle)?;
        let slot = &self.slots[idx];
        if slot.obj_type == 0 {
            return None;
        }
        let generation = (handle >> 16) as u16;
        if generation == 0 || generation == 0xFFFF || generation == slot.generation {
            Some((idx, slot))
        } else {
            None
        }
    }

    fn free_slot(&mut self, sess: &SessionShm, idx: usize) -> Option<UserObjectRef> {
        let prev_free = self.freelist;
        let slot = &mut self.slots[idx];
        let obj = slot.obj.take();
        let generation = slot.generation;
        slot.obj_type = 0;
        slot.next_free = prev_free;
        self.freelist = Some(idx);

        let freelist_val = prev_free.map_or(u64::MAX, |i| i as u64);
        unsafe {
            clear_user_entry(sess.user_entries_base(), idx, freelist_val, generation);
        }
        obj
    }

    pub fn alloc(
        &mut self,
        sess: &SessionShm,
        obj: UserObjectRef,
        obj_type: u16,
        tid: u32,
        pid: u32,
        shm: Option<&SharedObjRef>,
    ) -> Option<u32> {
        if obj_type == 0 {
            return None;
        }

        let (idx, generation) = if let Some(idx) = self.freelist {
            let slot = &mut self.slots[idx];
            self.freelist = slot.next_free;
            let mut generation = slot.generation.wrapping_add(1);
            if generation == 0 || generation == 0xFFFF {
                generation = 1;
            }
            slot.obj = Some(obj);
            slot.obj_type = obj_type;
            slot.generation = generation;
            slot.next_free = None;
            (idx, generation)
        } else {
            if self.slots.len() >= MAX_USER_HANDLES {
                return None;
            }
            let idx = self.slots.len();
            let generation = 1u16;
            self.slots.push(Slot {
                obj: Some(obj),
                obj_type,
                generation,
                next_free: None,
            });
            (idx, generation)
        };

        let (offset, id) = match shm {
            Some(s) => (s.offset(), s.id()),
            None => (0, 0),
        };
        unsafe {
            write_user_entry(
                sess.user_entries_base(),
                idx,
                offset,
                tid,
                pid,
                id,
                obj_type,
                generation,
            );
        }
        Some(entry_to_handle(idx, generation))
    }

    pub fn free(&mut self, sess: &SessionShm, handle: u32) -> Option<UserObjectRef> {
        let (idx, _) = self.handle_to_slot(handle)?;
        self.free_slot(sess, idx)
    }

    pub fn get(&self, handle: u32) -> Option<(u32, UserObjectRef, u16)> {
        let (idx, slot) = self.handle_to_slot(handle)?;
        Some((entry_to_handle(idx, slot.generation), slot.obj?, slot.obj_type))
    }

    pub fn get_full_handle(&self, handle: u32) -> u32 {
        if (handle >> 16) != 0 {
            return handle;
        }
        match self.handle_to_slot(handle) {
            Some((idx, slot)) => entry_to_handle(idx, slot.generation),
            None => handle,
        }
    }

    pub fn update_entry_owner(&self, sess: &SessionShm, handle: u32, tid: u32, pid: u32) {
        let Some((idx, _)) = self.handle_to_slot(handle) else {
            return;
        };
        let base = sess.user_entries_base();
        unsafe {
            let entry = base.add(idx);
            std::ptr::write_volatile(std::ptr::addr_of_mut!((*entry).tid), tid);
            std::ptr::write_volatile(std::ptr::addr_of_mut!((*entry).pid), pid);
        }
    }

    /// Frees client-side USER handles owned by `pid` matching `server/user.c:free_process_user_handles`.
    pub fn free_process_handles(&mut self, sess: &SessionShm, pid: u32) {
        let base = sess.user_entries_base();
        for idx in 0..self.slots.len() {
            let is_client_obj = matches!(
                self.slots[idx].obj_type,
                USER_MENU | USER_ICON | USER_WINPOS | USER_ACCEL | USER_IMC
            );
            if !is_client_obj {
                continue;
            }
            let entry_pid =
                unsafe { std::ptr::read_volatile(std::ptr::addr_of!((*base.add(idx)).pid)) };
            if entry_pid == pid {
                let _ = self.free_slot(sess, idx);
            }
        }
    }

    #[cfg(test)]
    fn set_slot_generation_for_test(&mut self, idx: usize, generation: u16) {
        self.slots[idx].generation = generation;
    }
}

fn err_reply(status: u32) -> RawReply {
    let mut reply = RawReply::zeroed();
    reply.set_error(status);
    reply
}

pub fn handle_alloc_user_handle(
    table: &mut UserHandleTable,
    sess: &SessionShm,
    tid: u32,
    pid: u32,
    req: &RawRequest,
) -> RawReply {
    let parsed: AllocUserHandleRequest = decode_req(req);
    let handle = table
        .alloc(sess, UserObjectRef::Custom, parsed.r#type, tid, pid, None)
        .unwrap_or(0);
    encode_reply(
        &AllocUserHandleReply {
            handle,
            ..Default::default()
        },
        Vec::new(),
    )
}

pub fn handle_free_user_handle(
    table: &mut UserHandleTable,
    sess: &SessionShm,
    req: &RawRequest,
) -> RawReply {
    let parsed: FreeUserHandleRequest = decode_req(req);
    if let Some((_, _, obj_type)) = table.get(parsed.handle)
        && obj_type == parsed.r#type
    {
        let _ = table.free(sess, parsed.handle);
        encode_reply(&FreeUserHandleReply::default(), Vec::new())
    } else {
        err_reply(STATUS_INVALID_HANDLE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{RequestCode, STATUS_SUCCESS};
    use crate::standalone::fd::FdCore;
    use crate::standalone::mapping::MappingEngine;
    use crate::standalone::namespace::Namespace;
    use crate::standalone::object::ObjectStore;
    use crate::standalone::shm::{USER_HOOK, USER_WINDOW, WindowShm, read_user_entry};
    use crate::standalone::sync::SyncEngine;

    fn make_req<T: Copy>(code: RequestCode, body: &T) -> RawRequest {
        let encoded = encode_reply(body, Vec::new());
        let mut req = RawRequest::zeroed();
        req.fixed = encoded.fixed;
        req.write_i32(0, code as i32);
        req.write_u32(4, 0);
        req.write_u32(8, 0);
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
    fn alloc_lookup_truncated_16bit_and_generation_wrap() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (mut mappings, mut sess) = make_session(tmp.path());
        let win_slot = sess
            .alloc_shared_object_synced(core::mem::size_of::<WindowShm>(), &mut mappings)
            .expect("alloc WindowShm");

        let mut table = UserHandleTable::new();
        let h0 = table
            .alloc(
                &sess,
                UserObjectRef::Window(42),
                USER_WINDOW,
                0x11,
                0x22,
                Some(&win_slot),
            )
            .expect("alloc h0");

        let idx = ((h0 & 0xFFFF) - FIRST_USER_HANDLE) >> 1;
        assert_eq!(idx, 0);
        assert_eq!(h0, ((idx << 1) + FIRST_USER_HANDLE) | (1 << 16));

        let base = sess.user_entries_base();
        let e0 = unsafe { read_user_entry(base, idx as usize) };
        assert_eq!(e0.offset, win_slot.offset());
        assert_eq!(e0.id, win_slot.id());
        assert_eq!(e0.tid, 0x11);
        assert_eq!(e0.pid, 0x22);
        assert_eq!(e0.uniq, ((1u32 << 16) | (USER_WINDOW as u32)) as i64);

        // Full, truncated 16-bit, and 0xFFFF-generation lookups all resolve to full handle.
        assert_eq!(
            table.get(h0),
            Some((h0, UserObjectRef::Window(42), USER_WINDOW))
        );
        let trunc = h0 & 0xFFFF;
        assert_eq!(
            table.get(trunc),
            Some((h0, UserObjectRef::Window(42), USER_WINDOW))
        );
        let wild = trunc | 0xFFFF_0000;
        assert_eq!(
            table.get(wild),
            Some((h0, UserObjectRef::Window(42), USER_WINDOW))
        );
        assert_eq!(table.get_full_handle(trunc), h0);
        assert_eq!(table.get_full_handle(h0), h0);
        assert_eq!(table.get_full_handle(wild), wild);

        // update_entry_owner updates SHM tid/pid in-place.
        table.update_entry_owner(&sess, trunc, 0x33, 0x44);
        let e0_upd = unsafe { read_user_entry(base, idx as usize) };
        assert_eq!(e0_upd.tid, 0x33);
        assert_eq!(e0_upd.pid, 0x44);
        assert_eq!(e0_upd.uniq, e0.uniq);

        // Free clears uniq low 16 bits (type == 0) immediately while preserving generation.
        assert_eq!(table.free(&sess, h0), Some(UserObjectRef::Window(42)));
        let e0_freed = unsafe { read_user_entry(base, idx as usize) };
        assert_eq!((e0_freed.uniq as u64) & 0xFFFF, 0);
        assert_eq!(((e0_freed.uniq as u64) >> 16) & 0xFFFF, 1);
        assert_eq!(table.get(h0), None);
        assert_eq!(table.get(trunc), None);
        assert_eq!(table.free(&sess, h0), None);

        // Re-allocate same slot via freelist (generation 2).
        let h1 = table
            .alloc(&sess, UserObjectRef::Hook(7), USER_HOOK, 0x55, 0x66, None)
            .expect("alloc gen 2");
        assert_eq!(h1, ((idx << 1) + FIRST_USER_HANDLE) | (2 << 16));
        assert_eq!(table.free(&sess, h1), Some(UserObjectRef::Hook(7)));

        // Exercise alloc_user_handle / free_user_handle request handlers (generation 3).
        let req = make_req(
            RequestCode::AllocUserHandle,
            &AllocUserHandleRequest {
                r#type: USER_MENU,
                ..Default::default()
            },
        );
        let rep = handle_alloc_user_handle(&mut table, &sess, 0x77, 0x88, &req);
        assert_eq!(rep.error(), STATUS_SUCCESS);
        let decoded: AllocUserHandleReply = decode_reply_fixed(&rep);
        let prev_h = decoded.handle;
        assert_eq!(prev_h, ((idx << 1) + FIRST_USER_HANDLE) | (3 << 16));

        // Mismatched type on free_user_handle fails with STATUS_INVALID_HANDLE.
        let bad_free = make_req(
            RequestCode::FreeUserHandle,
            &FreeUserHandleRequest {
                r#type: USER_ICON,
                handle: prev_h,
                ..Default::default()
            },
        );
        assert_eq!(
            handle_free_user_handle(&mut table, &sess, &bad_free).error(),
            STATUS_INVALID_HANDLE
        );
        assert!(table.get(prev_h).is_some());

        // Matching type succeeds.
        let good_free = make_req(
            RequestCode::FreeUserHandle,
            &FreeUserHandleRequest {
                r#type: USER_MENU,
                handle: prev_h,
                ..Default::default()
            },
        );
        assert_eq!(
            handle_free_user_handle(&mut table, &sess, &good_free).error(),
            STATUS_SUCCESS
        );
        assert_eq!(table.get(prev_h), None);

        // Verify generation wrap 0x7FFF -> 0x8000 (MAKELONG sign-extended) -> 0xFFFE -> 1.
        let h_7fff = table
            .alloc(&sess, UserObjectRef::Window(99), USER_WINDOW, 1, 2, None)
            .expect("alloc for wrap test");
        assert_eq!(table.free(&sess, h_7fff), Some(UserObjectRef::Window(99)));
        table.set_slot_generation_for_test(0, 0x7FFF);
        let h_8000 = table
            .alloc(&sess, UserObjectRef::Window(100), USER_WINDOW, 1, 2, None)
            .expect("alloc 0x8000");
        assert_eq!(h_8000, FIRST_USER_HANDLE | (0x8000 << 16));
        let e_8000 = unsafe { read_user_entry(base, 0) };
        assert_eq!(
            e_8000.uniq,
            ((((0x8000u32) << 16) | (USER_WINDOW as u32)) as i32) as i64
        );
        assert_eq!(table.free(&sess, h_8000), Some(UserObjectRef::Window(100)));

        table.set_slot_generation_for_test(0, 0xFFFE);
        let h_wrap = table
            .alloc(&sess, UserObjectRef::Window(101), USER_WINDOW, 1, 2, None)
            .expect("alloc wrap 0xFFFE -> 1");
        assert_eq!(h_wrap, FIRST_USER_HANDLE | (1 << 16));
        assert_eq!(table.get(h_8000), None);
        assert_eq!(table.get(FIRST_USER_HANDLE | (0xFFFE << 16)), None);
        assert_eq!(
            table.get(h_wrap),
            Some((h_wrap, UserObjectRef::Window(101), USER_WINDOW))
        );
    }

    #[test]
    fn free_process_handles_only_clears_target_pid() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (_mappings, sess) = make_session(tmp.path());
        let mut table = UserHandleTable::new();

        let p8_menu = table
            .alloc(&sess, UserObjectRef::Custom, USER_MENU, 100, 8, None)
            .expect("p8 menu");
        let p8_icon = table
            .alloc(&sess, UserObjectRef::Custom, USER_ICON, 100, 8, None)
            .expect("p8 icon");
        let p8_win = table
            .alloc(&sess, UserObjectRef::Window(1), USER_WINDOW, 100, 8, None)
            .expect("p8 window");
        let p8_hook = table
            .alloc(&sess, UserObjectRef::Hook(2), USER_HOOK, 100, 8, None)
            .expect("p8 hook");
        let p12_menu = table
            .alloc(&sess, UserObjectRef::Custom, USER_MENU, 200, 12, None)
            .expect("p12 menu");
        let p12_accel = table
            .alloc(&sess, UserObjectRef::Custom, USER_ACCEL, 200, 12, None)
            .expect("p12 accel");

        table.free_process_handles(&sess, 8);

        let base = sess.user_entries_base();
        let idx_of = |h: u32| (((h & 0xFFFF) - FIRST_USER_HANDLE) >> 1) as usize;

        // PID 8 client-side handles are freed in both table and SHM.
        assert_eq!(table.get(p8_menu), None);
        assert_eq!(table.get(p8_icon), None);
        assert_eq!(
            (unsafe { read_user_entry(base, idx_of(p8_menu)) }.uniq as u64) & 0xFFFF,
            0
        );
        assert_eq!(
            (unsafe { read_user_entry(base, idx_of(p8_icon)) }.uniq as u64) & 0xFFFF,
            0
        );

        // PID 8 server-side handles (window/hook) are preserved per server/user.c:free_process_user_handles.
        assert_eq!(
            table.get(p8_win),
            Some((p8_win, UserObjectRef::Window(1), USER_WINDOW))
        );
        assert_eq!(
            table.get(p8_hook),
            Some((p8_hook, UserObjectRef::Hook(2), USER_HOOK))
        );

        // PID 12 handles remain completely intact.
        assert_eq!(
            table.get(p12_menu),
            Some((p12_menu, UserObjectRef::Custom, USER_MENU))
        );
        assert_eq!(
            table.get(p12_accel),
            Some((p12_accel, UserObjectRef::Custom, USER_ACCEL))
        );
        assert_eq!(
            (unsafe { read_user_entry(base, idx_of(p12_menu)) }.uniq as u64) & 0xFFFF,
            USER_MENU as u64
        );
    }
}
