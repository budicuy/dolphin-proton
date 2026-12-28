use crate::protocol::{
    GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE, GenericMap,
};
use crate::registry::KeyId;

const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct ObjectId {
    pub index: u32,
    pub generation: u32,
}

/// The 22 Wine C object types in exact `server/directory.c` (`types[]`) order.
#[repr(u32)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum ObjectTypeId {
    Type = 0,
    Directory = 1,
    SymbolicLink = 2,
    Token = 3,
    Job = 4,
    Process = 5,
    Thread = 6,
    DebugObject = 7,
    Event = 8,
    Mutant = 9,
    Semaphore = 10,
    Timer = 11,
    KeyedEvent = 12,
    WindowStation = 13,
    Desktop = 14,
    Device = 15,
    IoCompletion = 16,
    File = 17,
    Section = 18,
    Key = 19,
    UserApcReserve = 20,
    IoCompletionReserve = 21,
}

impl ObjectTypeId {
    pub const COUNT: usize = 22;

    pub const ALL: [ObjectTypeId; Self::COUNT] = [
        Self::Type,
        Self::Directory,
        Self::SymbolicLink,
        Self::Token,
        Self::Job,
        Self::Process,
        Self::Thread,
        Self::DebugObject,
        Self::Event,
        Self::Mutant,
        Self::Semaphore,
        Self::Timer,
        Self::KeyedEvent,
        Self::WindowStation,
        Self::Desktop,
        Self::Device,
        Self::IoCompletion,
        Self::File,
        Self::Section,
        Self::Key,
        Self::UserApcReserve,
        Self::IoCompletionReserve,
    ];

    pub const fn index(self) -> u32 {
        self as u32
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Type => "Type",
            Self::Directory => "Directory",
            Self::SymbolicLink => "SymbolicLink",
            Self::Token => "Token",
            Self::Job => "Job",
            Self::Process => "Process",
            Self::Thread => "Thread",
            Self::DebugObject => "DebugObject",
            Self::Event => "Event",
            Self::Mutant => "Mutant",
            Self::Semaphore => "Semaphore",
            Self::Timer => "Timer",
            Self::KeyedEvent => "KeyedEvent",
            Self::WindowStation => "WindowStation",
            Self::Desktop => "Desktop",
            Self::Device => "Device",
            Self::IoCompletion => "IoCompletion",
            Self::File => "File",
            Self::Section => "Section",
            Self::Key => "Key",
            Self::UserApcReserve => "UserApcReserve",
            Self::IoCompletionReserve => "IoCompletionReserve",
        }
    }

    /// Valid access mask matching Wine C `server/*.c` `type_descr.valid_access`.
    pub const fn valid_access(self) -> u32 {
        match self {
            Self::Type => 0x001F_0001,
            Self::Directory => 0x000F_000F,
            Self::SymbolicLink => 0x000F_0001,
            Self::Token => 0x001F_01FF,
            Self::Job => 0x001F_003F,
            Self::Process => 0x001F_FFFF,
            Self::Thread => 0x001F_FFFF,
            Self::DebugObject => 0x001F_000F,
            Self::Event => 0x001F_0003,
            Self::Mutant => 0x001F_0001,
            Self::Semaphore => 0x001F_0003,
            Self::Timer => 0x001F_0003,
            Self::KeyedEvent => 0x001F_0003,
            Self::WindowStation => 0x000F_037F,
            Self::Desktop => 0x000F_01FF,
            Self::Device => 0x001F_01FF,
            Self::IoCompletion => 0x001F_0003,
            Self::File => 0x001F_01FF,
            Self::Section => 0x001F_001F,
            Self::Key => 0x001F_003F,
            Self::UserApcReserve => 0x000F_0003,
            Self::IoCompletionReserve => 0x000F_0003,
        }
    }

    /// Generic access mapping matching Wine C `server/*.c` `type_descr.mapping`.
    pub const fn generic_mapping(self) -> GenericMap {
        let (read, write, exec, all) = match self {
            Self::Type => (0x0002_0000, 0x0002_0000, 0x0002_0000, 0x000F_0001),
            Self::Directory => (0x0002_0003, 0x0002_000C, 0x0002_0003, 0x000F_000F),
            Self::SymbolicLink => (0x0002_0001, 0x0002_0000, 0x0002_0001, 0x000F_0001),
            Self::Token => (0x0002_001A, 0x0002_01E0, 0x0002_0005, 0x000F_01FF),
            Self::Job => (0x0002_0004, 0x0002_000B, 0x0012_0000, 0x001F_003F),
            Self::Process => (0x0002_0410, 0x0002_0BEA, 0x0012_1001, 0x001F_FFFF),
            Self::Thread => (0x0002_0048, 0x0002_0437, 0x0012_1800, 0x001F_FFFF),
            Self::DebugObject => (0x0002_0001, 0x0002_0002, 0x0012_0000, 0x001F_000F),
            Self::Event => (0x0002_0001, 0x0002_0002, 0x0012_0000, 0x001F_0003),
            Self::Mutant => (0x0002_0001, 0x0002_0000, 0x0012_0000, 0x001F_0001),
            Self::Semaphore => (0x0002_0001, 0x0002_0002, 0x0012_0000, 0x001F_0003),
            Self::Timer => (0x0002_0001, 0x0002_0002, 0x0012_0000, 0x001F_0003),
            Self::KeyedEvent => (0x0002_0001, 0x0002_0002, 0x0002_0000, 0x000F_0003),
            Self::WindowStation => (0x0002_0303, 0x0002_001C, 0x0002_0060, 0x000F_037F),
            Self::Desktop => (0x0002_0041, 0x0002_00BE, 0x0002_0100, 0x000F_01FF),
            Self::Device => (0x0012_0089, 0x0012_0116, 0x0012_00A0, 0x001F_01FF),
            Self::IoCompletion => (0x0002_0001, 0x0002_0002, 0x0012_0000, 0x001F_0003),
            Self::File => (0x0012_0089, 0x0012_0116, 0x0012_00A0, 0x001F_01FF),
            Self::Section => (0x0002_0005, 0x0002_0002, 0x0002_0008, 0x000F_001F),
            Self::Key => (0x0002_0019, 0x0002_0006, 0x0002_0039, 0x000F_003F),
            Self::UserApcReserve => (0x0002_0001, 0x0002_0002, 0x0002_0000, 0x000F_0003),
            Self::IoCompletionReserve => (0x0002_0001, 0x0002_0002, 0x0002_0000, 0x000F_0003),
        };
        GenericMap {
            read,
            write,
            exec,
            all,
        }
    }

    pub fn map_access(self, mut access: u32) -> u32 {
        if (access & MAXIMUM_ALLOWED) != 0 {
            access = (access & !MAXIMUM_ALLOWED) | GENERIC_ALL;
        }
        let m = self.generic_mapping();
        if (access & GENERIC_READ) != 0 {
            access |= m.read;
        }
        if (access & GENERIC_WRITE) != 0 {
            access |= m.write;
        }
        if (access & GENERIC_EXECUTE) != 0 {
            access |= m.exec;
        }
        if (access & GENERIC_ALL) != 0 {
            access |= m.all;
        }
        access & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL)
    }
}

#[derive(Debug, Clone, Default)]
pub struct DirectoryData {
    pub entries: Vec<(Vec<u16>, ObjectId)>,
}

#[derive(Debug, Clone, Default)]
pub struct SymlinkData {
    /// Target UTF-16 path. Empty or `"\\"` refers to the namespace root directory.
    pub target: Vec<u16>,
}

#[derive(Debug, Clone)]
pub enum ObjectKind {
    ObjectType(ObjectTypeId),
    Directory(DirectoryData),
    Symlink(SymlinkData),
    Event(usize),
    KeyedEvent(usize),
    Mutex(usize),
    Semaphore(usize),
    Timer(usize),
    Process(u32),
    Thread(u32),
    Job(usize),
    Token(usize),
    Key(KeyId),
    StartupInfo(usize),
    ThreadApc(usize),
    // Wave 3B object kinds
    File(usize),
    Dir(usize),
    Mapping(usize),
    IoCompletion(usize),
    NamedPipeDevice,
    PipeServer(usize),
    PipeEnd(usize),
    MailslotDevice,
    SocketDevice,
    Socket(usize),
    ConsoleDevice,
    Console(usize),
    ConsoleServer(usize),
    ScreenBuffer(usize),
    ConsoleInput(usize),
    ConsoleOutput(usize),
    DeviceManager(usize),
    Device(usize),
    DeviceFile(usize),
    IrpCall(usize),
    D3dkmtObject(usize),
    D3dkmtMutex(usize),
    D3dkmtSharedSync(usize),
    D3dkmtSharedResource(usize),
    ThreadContext(usize),
    Async(usize),
    Iosb(usize),
    // Wave 3C GUI/User32 object kinds
    WindowStation(u32),
    Desktop(u32),
    MsgQueue(u32),
    ThreadInput(u32),
}

const STANDARD_RIGHTS_REQUIRED: u32 = 0x000F_0000;
const DXGK_SHARED_SYNC_QUERY_STATE: u32 = 0x0001;
const DXGK_SHARED_SYNC_MODIFY_STATE: u32 = 0x0002;
const DXGK_SHARED_SYNC_ALL_ACCESS: u32 =
    STANDARD_RIGHTS_REQUIRED | crate::protocol::SYNCHRONIZE | 0x3;
const DXGK_SHARED_RESOURCE_MODIFY_STATE: u32 = 0x0001;
const DXGK_SHARED_RESOURCE_ALL_ACCESS: u32 =
    STANDARD_RIGHTS_REQUIRED | crate::protocol::SYNCHRONIZE | 0x1;

/// Returns `(name, index, valid_access, generic_map)` for `get_object_type`.
/// Preserves exact `DxgkSharedSyncObject`/`DxgkSharedResource` descriptors from
/// Wine C `server/d3dkmt.c:145-245` while keeping `ObjectTypeId::ALL.len() == 22`
/// for `get_object_types`.
pub fn object_type_descriptor(
    kind: &ObjectKind,
    type_id: ObjectTypeId,
) -> (&'static str, u32, u32, GenericMap) {
    match kind {
        ObjectKind::D3dkmtSharedSync(_) => (
            "DxgkSharedSyncObject",
            0,
            DXGK_SHARED_SYNC_ALL_ACCESS,
            GenericMap {
                read: crate::protocol::READ_CONTROL | DXGK_SHARED_SYNC_QUERY_STATE,
                write: crate::protocol::READ_CONTROL | DXGK_SHARED_SYNC_MODIFY_STATE,
                exec: crate::protocol::READ_CONTROL | crate::protocol::SYNCHRONIZE,
                all: DXGK_SHARED_SYNC_ALL_ACCESS,
            },
        ),
        ObjectKind::D3dkmtSharedResource(_) => (
            "DxgkSharedResource",
            0,
            DXGK_SHARED_RESOURCE_ALL_ACCESS,
            GenericMap {
                read: crate::protocol::READ_CONTROL,
                write: crate::protocol::READ_CONTROL | DXGK_SHARED_RESOURCE_MODIFY_STATE,
                exec: crate::protocol::READ_CONTROL,
                all: STANDARD_RIGHTS_REQUIRED | DXGK_SHARED_RESOURCE_MODIFY_STATE,
            },
        ),
        _ => (
            type_id.name(),
            type_id.index(),
            type_id.valid_access(),
            type_id.generic_mapping(),
        ),
    }
}

#[derive(Debug, Clone)]
pub struct ObjectHeader {
    pub kind: ObjectKind,
    pub type_id: ObjectTypeId,
    pub ref_count: u32,
    pub handle_count: u32,
    pub permanent: bool,
    pub parent_dir: Option<ObjectId>,
    pub name: Vec<u16>,
    pub sd: Vec<u8>,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ObjectTypeInfo {
    pub type_id: ObjectTypeId,
    pub index: u32,
    pub obj_count: u32,
    pub handle_count: u32,
    pub obj_max: u32,
    pub handle_max: u32,
    pub valid_access: u32,
    pub mapping: GenericMap,
}

impl ObjectTypeInfo {
    const fn new(type_id: ObjectTypeId) -> Self {
        Self {
            type_id,
            index: type_id.index(),
            obj_count: 0,
            handle_count: 0,
            obj_max: 0,
            handle_max: 0,
            valid_access: type_id.valid_access(),
            mapping: type_id.generic_mapping(),
        }
    }
}

struct ObjectSlot {
    generation: u32,
    header: Option<ObjectHeader>,
}

pub struct ObjectStore {
    slots: Vec<ObjectSlot>,
    freelist: Vec<u32>,
    types: [ObjectTypeInfo; ObjectTypeId::COUNT],
}

impl Default for ObjectStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ObjectStore {
    pub fn new() -> Self {
        let mut i = 0;
        let types = [(); ObjectTypeId::COUNT].map(|()| {
            let tid = ObjectTypeId::ALL[i];
            i += 1;
            ObjectTypeInfo::new(tid)
        });
        Self {
            slots: Vec::new(),
            freelist: Vec::new(),
            types,
        }
    }

    pub fn insert(
        &mut self,
        kind: ObjectKind,
        type_id: ObjectTypeId,
        permanent: bool,
        sd: Vec<u8>,
    ) -> ObjectId {
        let header = ObjectHeader {
            kind,
            type_id,
            ref_count: 1,
            handle_count: 0,
            permanent,
            parent_dir: None,
            name: Vec::new(),
            sd,
        };
        let ti = &mut self.types[type_id.index() as usize];
        ti.obj_count += 1;
        if ti.obj_count > ti.obj_max {
            ti.obj_max = ti.obj_count;
        }

        if let Some(index) = self.freelist.pop() {
            let slot = &mut self.slots[index as usize];
            slot.header = Some(header);
            ObjectId {
                index,
                generation: slot.generation,
            }
        } else {
            let index = self.slots.len() as u32;
            let generation = 1;
            self.slots.push(ObjectSlot {
                generation,
                header: Some(header),
            });
            ObjectId { index, generation }
        }
    }

    pub fn get(&self, id: ObjectId) -> Option<&ObjectHeader> {
        let slot = self.slots.get(id.index as usize)?;
        if slot.generation != id.generation {
            return None;
        }
        slot.header.as_ref()
    }

    pub fn get_mut(&mut self, id: ObjectId) -> Option<&mut ObjectHeader> {
        let slot = self.slots.get_mut(id.index as usize)?;
        if slot.generation != id.generation {
            return None;
        }
        slot.header.as_mut()
    }

    pub fn grab(&mut self, id: ObjectId) -> bool {
        if let Some(hdr) = self.get_mut(id) {
            hdr.ref_count = hdr.ref_count.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn grab_for_handle(&mut self, id: ObjectId) -> bool {
        let Some(hdr) = self.get_mut(id) else {
            return false;
        };
        hdr.ref_count = hdr.ref_count.saturating_add(1);
        hdr.handle_count = hdr.handle_count.saturating_add(1);
        let ti = &mut self.types[hdr.type_id.index() as usize];
        ti.handle_count = ti.handle_count.saturating_add(1);
        if ti.handle_count > ti.handle_max {
            ti.handle_max = ti.handle_count;
        }
        true
    }

    pub fn release_from_handle(&mut self, id: ObjectId) -> Option<ObjectHeader> {
        let type_id = {
            let hdr = self.get_mut(id)?;
            if hdr.handle_count > 0 {
                hdr.handle_count -= 1;
            }
            hdr.type_id
        };
        let ti = &mut self.types[type_id.index() as usize];
        if ti.handle_count > 0 {
            ti.handle_count -= 1;
        }
        self.release(id)
    }

    pub fn release(&mut self, id: ObjectId) -> Option<ObjectHeader> {
        let slot = self.slots.get_mut(id.index as usize)?;
        if slot.generation != id.generation {
            return None;
        }
        let hdr = slot.header.as_mut()?;
        if hdr.permanent && hdr.ref_count <= 1 {
            return None;
        }
        hdr.ref_count = hdr.ref_count.saturating_sub(1);
        if hdr.ref_count > 0 {
            return None;
        }
        let removed = slot.header.take()?;
        let mut next_gen = slot.generation.wrapping_add(1);
        if next_gen == 0 {
            next_gen = 1;
        }
        slot.generation = next_gen;
        self.freelist.push(id.index);

        let ti = &mut self.types[removed.type_id.index() as usize];
        if ti.obj_count > 0 {
            ti.obj_count -= 1;
        }

        if let Some(parent_id) = removed.parent_dir
            && let Some(parent) = self.get_mut(parent_id)
            && let ObjectKind::Directory(dir) = &mut parent.kind
        {
            dir.entries.retain(|(_, entry_id)| *entry_id != id);
        }

        Some(removed)
    }

    pub fn make_permanent(&mut self, id: ObjectId) -> bool {
        if let Some(hdr) = self.get_mut(id) {
            hdr.permanent = true;
            true
        } else {
            false
        }
    }

    pub fn make_temporary(&mut self, id: ObjectId) -> bool {
        if let Some(hdr) = self.get_mut(id) {
            hdr.permanent = false;
            true
        } else {
            false
        }
    }

    pub fn map_access(&self, id: ObjectId, access: u32) -> Option<u32> {
        Some(self.get(id)?.type_id.map_access(access))
    }

    pub fn iter_live(&self) -> impl Iterator<Item = (ObjectId, &ObjectHeader)> {
        self.slots.iter().enumerate().filter_map(|(idx, slot)| {
            slot.header.as_ref().map(|hdr| {
                (
                    ObjectId {
                        index: idx as u32,
                        generation: slot.generation,
                    },
                    hdr,
                )
            })
        })
    }

    pub fn type_info(&self, type_id: ObjectTypeId) -> &ObjectTypeInfo {
        &self.types[type_id.index() as usize]
    }

    pub fn all_types(&self) -> &[ObjectTypeInfo; ObjectTypeId::COUNT] {
        &self.types
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_store_generational_refcount_and_type_stats() {
        let mut store = ObjectStore::new();
        let id1 = store.insert(ObjectKind::Event(7), ObjectTypeId::Event, false, Vec::new());
        assert_eq!(store.type_info(ObjectTypeId::Event).obj_count, 1);
        assert_eq!(store.type_info(ObjectTypeId::Event).obj_max, 1);
        assert_eq!(store.get(id1).unwrap().ref_count, 1);

        assert!(store.grab(id1));
        assert_eq!(store.get(id1).unwrap().ref_count, 2);
        assert!(store.release(id1).is_none());
        assert_eq!(store.get(id1).unwrap().ref_count, 1);

        assert!(store.grab_for_handle(id1));
        assert_eq!(store.get(id1).unwrap().handle_count, 1);
        assert_eq!(store.type_info(ObjectTypeId::Event).handle_count, 1);
        assert!(store.release_from_handle(id1).is_none());
        assert_eq!(store.get(id1).unwrap().handle_count, 0);
        assert_eq!(store.type_info(ObjectTypeId::Event).handle_count, 0);
        assert_eq!(store.type_info(ObjectTypeId::Event).handle_max, 1);

        let removed = store.release(id1).expect("last release frees object");
        assert!(matches!(removed.kind, ObjectKind::Event(7)));
        assert!(store.get(id1).is_none());
        assert_eq!(store.type_info(ObjectTypeId::Event).obj_count, 0);

        let id2 = store.insert(ObjectKind::Event(9), ObjectTypeId::Event, false, Vec::new());
        assert_eq!(id2.index, id1.index);
        assert_ne!(id2.generation, id1.generation);
        assert!(store.get(id1).is_none());
        assert!(store.get(id2).is_some());
        assert_eq!(store.all_types().len(), 22);
        assert_eq!(ObjectTypeId::UserApcReserve.name(), "UserApcReserve");
        assert_eq!(ObjectTypeId::IoCompletionReserve.name(), "IoCompletionReserve");
    }

    #[test]
    fn permanent_object_survives_release() {
        let mut store = ObjectStore::new();
        let id = store.insert(
            ObjectKind::Directory(DirectoryData::default()),
            ObjectTypeId::Directory,
            true,
            Vec::new(),
        );
        assert!(store.release(id).is_none());
        assert_eq!(store.get(id).unwrap().ref_count, 1);
        assert!(store.make_temporary(id));
        assert!(store.release(id).is_some());
        assert!(store.get(id).is_none());
    }

    #[test]
    fn map_access_preserves_explicit_bits_with_maximum_allowed() {
        const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
        let mapped = ObjectTypeId::Key.map_access(
            MAXIMUM_ALLOWED | crate::protocol::SYNCHRONIZE | ACCESS_SYSTEM_SECURITY,
        );
        assert_eq!(
            mapped,
            ObjectTypeId::Key.generic_mapping().all
                | crate::protocol::SYNCHRONIZE
                | ACCESS_SYSTEM_SECURITY
        );
        assert_eq!(mapped & (MAXIMUM_ALLOWED | GENERIC_ALL), 0);
    }

    #[test]
    fn dxgk_custom_type_descriptors_preserve_22_global_types() {
        let store = ObjectStore::new();
        assert_eq!(ObjectTypeId::ALL.len(), 22);
        assert_eq!(store.all_types().len(), 22);

        let (sync_name, sync_idx, sync_valid, sync_map) =
            object_type_descriptor(&ObjectKind::D3dkmtSharedSync(0), ObjectTypeId::Type);
        assert_eq!(sync_name, "DxgkSharedSyncObject");
        assert_eq!(sync_idx, 0);
        assert_eq!(sync_valid, 0x001F_0003);
        assert_eq!(
            sync_map,
            GenericMap {
                read: 0x0002_0001,
                write: 0x0002_0002,
                exec: 0x0012_0000,
                all: 0x001F_0003,
            }
        );

        let (res_name, res_idx, res_valid, res_map) =
            object_type_descriptor(&ObjectKind::D3dkmtSharedResource(0), ObjectTypeId::Type);
        assert_eq!(res_name, "DxgkSharedResource");
        assert_eq!(res_idx, 0);
        assert_eq!(res_valid, 0x001F_0001);
        assert_eq!(
            res_map,
            GenericMap {
                read: 0x0002_0000,
                write: 0x0002_0001,
                exec: 0x0002_0000,
                all: 0x000F_0001,
            }
        );

        let (ev_name, ev_idx, ev_valid, ev_map) =
            object_type_descriptor(&ObjectKind::Event(0), ObjectTypeId::Event);
        assert_eq!(ev_name, "Event");
        assert_eq!(ev_idx, ObjectTypeId::Event.index());
        assert_eq!(ev_valid, ObjectTypeId::Event.valid_access());
        assert_eq!(ev_map, ObjectTypeId::Event.generic_mapping());
    }
}
