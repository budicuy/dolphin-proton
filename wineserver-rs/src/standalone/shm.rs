use std::mem::{MaybeUninit, size_of};
use std::sync::atomic::{AtomicI64, Ordering};

use crate::protocol::{ObjLocator, Rectangle};
use crate::standalone::mapping::{MappingEngine, SessionShm, SharedObjRef};

// Exact Wine v932 constants (`include/wine/server_protocol.h`, `include/ntuser.h`).
pub const MAX_USER_HANDLES: usize = 32744;
pub const FIRST_USER_HANDLE: u32 = 0x0020;
pub const NB_HOOKS: usize = 17;
pub const MAX_ATOM_LEN: usize = 255;

/// `NTUSER_OBJ_WINDOW` from `include/ntuser.h:477`.
pub const USER_WINDOW: u16 = 0x01;
/// `NTUSER_OBJ_HOOK` from `include/ntuser.h:482` (note: `0x02` is `NTUSER_OBJ_MENU`).
pub const USER_HOOK: u16 = 0x0f;

/// `struct user_entry` (`include/ntuser.h:50-65`).
#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct UserEntry {
    pub offset: u64,
    pub tid: u32,
    pub pid: u32,
    pub id: u64,
    pub uniq: i64,
}
const _: () = assert!(size_of::<UserEntry>() == 32);

/// `struct shared_cursor` (`include/wine/server_protocol.h:992-998`).
#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct SharedCursor {
    pub x: i32,
    pub y: i32,
    pub last_change: u32,
    pub clip: Rectangle,
}

/// `desktop_shm_t` (`include/wine/server_protocol.h:1000-1007`).
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DesktopShm {
    pub flags: u32,
    pub cursor: SharedCursor,
    pub keystate: [u8; 256],
    pub monitor_serial: u64,
    pub keystate_serial: u64,
}

impl Default for DesktopShm {
    fn default() -> Self {
        // Safety: plain-old-data SHM layout where zero is valid.
        unsafe { core::mem::zeroed() }
    }
}

/// `queue_shm_t` (`include/wine/server_protocol.h:1009-1018`).
#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct QueueShm {
    pub access_time: i64,
    pub wake_mask: u32,
    pub wake_bits: u32,
    pub changed_mask: u32,
    pub changed_bits: u32,
    pub internal_bits: u32,
    pub hooks_count: [i32; NB_HOOKS],
}

/// `input_shm_t` (`include/wine/server_protocol.h:1020-1035`).
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct InputShm {
    pub foreground: i32,
    pub active: u32,
    pub focus: u32,
    pub capture: u32,
    pub menu_owner: u32,
    pub move_size: u32,
    pub caret: u32,
    pub caret_rect: Rectangle,
    pub cursor: u32,
    pub cursor_count: i32,
    pub keystate: [u8; 256],
    pub keystate_lock: i32,
    pub keystate_serial: u64,
}

impl Default for InputShm {
    fn default() -> Self {
        // Safety: plain-old-data SHM layout where zero is valid.
        unsafe { core::mem::zeroed() }
    }
}

/// `class_shm_t` prefix before flexible array `extra[]` (`include/wine/server_protocol.h:1037-1049`).
#[repr(C)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ClassShm {
    pub atom: u32,
    pub style: u32,
    pub cls_extra: u32,
    pub win_extra: u32,
    pub instance: u64,
    pub name_offset: u32,
    pub name_len: u32,
    pub name: [u16; MAX_ATOM_LEN],
    pub __pad: u16,
}

impl Default for ClassShm {
    fn default() -> Self {
        // Safety: plain-old-data SHM layout where zero is valid.
        unsafe { core::mem::zeroed() }
    }
}
const _: () = assert!(size_of::<ClassShm>() == 544);

/// `window_shm_t` (`include/wine/server_protocol.h:1051-1055`).
#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct WindowShm {
    pub class: ObjLocator,
    pub dpi_context: u32,
}

/// Header prefix of `shared_object_t` before `object_shm_t shm` (`include/wine/server_protocol.h:1066-1071`).
#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct SharedObjectHeader {
    pub seq: i64,
    pub id: u64,
}
const _: () = assert!(size_of::<SharedObjectHeader>() == 16);

pub fn write_shm_struct<T: Copy>(obj: &SharedObjRef, f: impl FnOnce(&mut T)) {
    let sz = size_of::<T>();
    assert!(
        sz <= obj.shm_size(),
        "shm struct size {sz} exceeds slot size {}",
        obj.shm_size()
    );
    obj.write_with(|payload| {
        let mut val = MaybeUninit::<T>::uninit();
        unsafe {
            std::ptr::copy_nonoverlapping(payload.as_ptr(), val.as_mut_ptr().cast::<u8>(), sz);
            f(val.assume_init_mut());
            std::ptr::copy_nonoverlapping(val.as_ptr().cast::<u8>(), payload.as_mut_ptr(), sz);
        }
    });
}

pub fn read_shm_struct<T: Copy>(obj: &SharedObjRef) -> T {
    let sz = size_of::<T>();
    assert!(
        sz <= obj.shm_size(),
        "shm struct size {sz} exceeds slot size {}",
        obj.shm_size()
    );
    obj.read_with(|payload| unsafe { std::ptr::read_unaligned(payload.as_ptr().cast::<T>()) })
}

pub fn write_class_shm_extra(obj: &SharedObjRef, offset: usize, bytes: &[u8]) {
    let start = size_of::<ClassShm>()
        .checked_add(offset)
        .expect("class_shm extra offset overflow");
    let end = start
        .checked_add(bytes.len())
        .expect("class_shm extra length overflow");
    assert!(
        end <= obj.shm_size(),
        "class_shm extra write [{start}..{end}] exceeds slot size {}",
        obj.shm_size()
    );
    obj.write_with(|payload| {
        payload[start..end].copy_from_slice(bytes);
    });
}

pub fn read_class_shm_extra(obj: &SharedObjRef, offset: usize, out: &mut [u8]) {
    let start = size_of::<ClassShm>()
        .checked_add(offset)
        .expect("class_shm extra offset overflow");
    let end = start
        .checked_add(out.len())
        .expect("class_shm extra length overflow");
    assert!(
        end <= obj.shm_size(),
        "class_shm extra read [{start}..{end}] exceeds slot size {}",
        obj.shm_size()
    );
    obj.read_with(|payload| {
        out.copy_from_slice(&payload[start..end]);
    });
}

/// Writes a `struct user_entry` slot in `session_shm_t` matching Wine C `server/user.c:alloc_user_entry`.
///
/// # Safety
/// `base` must point to a valid mapped `session_shm_t.user_entries` array of length
/// `MAX_USER_HANDLES`, and `index < MAX_USER_HANDLES`.
#[allow(clippy::too_many_arguments)]
pub unsafe fn write_user_entry(
    base: *mut UserEntry,
    index: usize,
    offset: u64,
    tid: u32,
    pid: u32,
    id: u64,
    obj_type: u16,
    generation: u16,
) {
    assert!(
        index < MAX_USER_HANDLES,
        "user_entry index {index} >= MAX_USER_HANDLES ({MAX_USER_HANDLES})"
    );
    // Wine writes `(LONG64)MAKELONG(type, generation)`: MAKELONG is signed 32-bit `LONG`,
    // so generation >= 0x8000 sign-extends into the upper 32 bits of `uniq`.
    // Client `dlls/win32u/window.c:is_valid_entry_uniq` compares `UINT64 uniq == MAKELONG(type, HIWORD(handle))`.
    let uniq = ((((generation as u32) << 16) | (obj_type as u32)) as i32) as i64;
    unsafe {
        let entry = base.add(index);
        std::ptr::write_volatile(std::ptr::addr_of_mut!((*entry).offset), offset);
        std::ptr::write_volatile(std::ptr::addr_of_mut!((*entry).tid), tid);
        std::ptr::write_volatile(std::ptr::addr_of_mut!((*entry).pid), pid);
        std::ptr::write_volatile(std::ptr::addr_of_mut!((*entry).id), id);
        let uniq_ptr = std::ptr::addr_of!((*entry).uniq).cast::<AtomicI64>();
        (*uniq_ptr).store(uniq, Ordering::Release);
    }
}

/// Helper to read a `UserEntry` safely in tests or diagnostics.
///
/// # Safety
/// `base` must point to a valid mapped `session_shm_t.user_entries` array of length
/// `MAX_USER_HANDLES`, and `index < MAX_USER_HANDLES`.
pub unsafe fn read_user_entry(base: *const UserEntry, index: usize) -> UserEntry {
    assert!(
        index < MAX_USER_HANDLES,
        "user_entry index {index} >= MAX_USER_HANDLES ({MAX_USER_HANDLES})"
    );
    unsafe {
        let entry = base.add(index);
        let uniq = (*std::ptr::addr_of!((*entry).uniq).cast::<AtomicI64>()).load(Ordering::Acquire);
        UserEntry {
            offset: std::ptr::read_volatile(std::ptr::addr_of!((*entry).offset)),
            tid: std::ptr::read_volatile(std::ptr::addr_of!((*entry).tid)),
            pid: std::ptr::read_volatile(std::ptr::addr_of!((*entry).pid)),
            id: std::ptr::read_volatile(std::ptr::addr_of!((*entry).id)),
            uniq,
        }
    }
}

/// Allocates a `SessionShm` slot and keeps `MappingEngine`'s reported size synchronized on growth.
pub fn alloc_shared_object_synced(
    sess: &mut SessionShm,
    shm_size: usize,
    mappings: &mut MappingEngine,
) -> Option<SharedObjRef> {
    sess.alloc_shared_object_synced(shm_size, mappings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::standalone::fd::FdCore;
    use crate::standalone::namespace::Namespace;
    use crate::standalone::object::ObjectStore;
    use crate::standalone::sync::SyncEngine;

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
    fn session_shm_grow_syncs_mapping_size() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (mut mappings, mut sess) = make_session(tmp.path());
        let initial_size = sess.size();
        assert_eq!(mappings.mapping_size(sess.map_id()), Some(initial_size));

        // Allocate > 2 MiB worth of ClassShm/WindowShm slots to force at least one grow().
        let class_slot_size = size_of::<ClassShm>() + 1024;
        let win_slot_size = size_of::<WindowShm>();
        let mut allocated = 0usize;
        let mut slots = Vec::new();
        while allocated < 2 * 1024 * 1024 + 256 * 1024 {
            let sz = if slots.len() % 2 == 0 {
                class_slot_size
            } else {
                win_slot_size
            };
            let slot = sess
                .alloc_shared_object_synced(sz, &mut mappings)
                .expect("alloc synced shared object");
            allocated += slot.shm_size();
            slots.push(slot);
        }

        assert!(
            sess.size() > initial_size,
            "expected SessionShm to grow: initial={initial_size}, final={}",
            sess.size()
        );
        assert_eq!(mappings.mapping_size(sess.map_id()), Some(sess.size()));
    }

    #[test]
    fn shm_struct_seqlock_and_class_extra_roundtrip() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (mut mappings, mut sess) = make_session(tmp.path());

        let cls_slot = sess
            .alloc_shared_object_synced(size_of::<ClassShm>() + 32, &mut mappings)
            .expect("alloc ClassShm");
        write_shm_struct::<ClassShm>(&cls_slot, |c| {
            c.atom = 0xC001;
            c.style = 0x0003;
            c.cls_extra = 16;
            c.win_extra = 8;
            c.instance = 0x0040_0000;
            c.name_offset = 0;
            c.name_len = 10;
        });
        assert_eq!(cls_slot.read_seq() & 1, 0);

        let cls = read_shm_struct::<ClassShm>(&cls_slot);
        assert_eq!(cls.atom, 0xC001);
        assert_eq!(cls.style, 0x0003);
        assert_eq!(cls.instance, 0x0040_0000);

        let extra_in = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        write_class_shm_extra(&cls_slot, 8, &extra_in);
        let mut extra_out = [0u8; 8];
        read_class_shm_extra(&cls_slot, 8, &mut extra_out);
        assert_eq!(extra_out, extra_in);

        // Partial update preserves existing fields.
        write_shm_struct::<ClassShm>(&cls_slot, |c| {
            c.style = 0x0042;
        });
        let cls2 = read_shm_struct::<ClassShm>(&cls_slot);
        assert_eq!(cls2.atom, 0xC001);
        assert_eq!(cls2.style, 0x0042);

        let base = sess.user_entries_base();
        unsafe {
            write_user_entry(
                base,
                5,
                cls_slot.offset(),
                0x123,
                0x456,
                cls_slot.id(),
                USER_WINDOW,
                7,
            );
            let e = read_user_entry(base, 5);
            assert_eq!(e.offset, cls_slot.offset());
            assert_eq!(e.tid, 0x123);
            assert_eq!(e.pid, 0x456);
            assert_eq!(e.id, cls_slot.id());
            assert_eq!(e.uniq, ((7u32 << 16) | (USER_WINDOW as u32)) as i64);

            write_user_entry(base, 6, 0, 0x123, 0x456, 0, USER_HOOK, 3);
            let h = read_user_entry(base, 6);
            assert_eq!(h.uniq, ((3u32 << 16) | (USER_HOOK as u32)) as i64);
        }
    }
}
