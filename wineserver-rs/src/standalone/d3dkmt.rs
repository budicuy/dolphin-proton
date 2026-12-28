use std::collections::HashMap;

use crate::protocol::{
    D3DKMT_MUTEX, D3DKMT_RESOURCE, D3DKMT_SYNC, D3dkmtMutexAcquireReply, D3dkmtMutexAcquireRequest,
    D3dkmtMutexReleaseRequest, D3dkmtObjectCreateReply, D3dkmtObjectCreateRequest,
    D3dkmtObjectOpenNameReply, D3dkmtObjectOpenNameRequest, D3dkmtObjectOpenReply,
    D3dkmtObjectOpenRequest, D3dkmtObjectQueryReply, D3dkmtObjectQueryRequest,
    D3dkmtObjectUpdateRequest, D3dkmtShareObjectsReply, D3dkmtShareObjectsRequest,
    GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE, HANDLE_FLAG_INHERIT,
    OBJ_CASE_INSENSITIVE, OBJ_INHERIT, STANDARD_RIGHTS_ALL, STATUS_ABANDONED,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_OBJECT_NAME_EXISTS,
    STATUS_OBJECT_TYPE_MISMATCH, STATUS_PENDING, STATUS_SUCCESS, SYNCHRONIZE,
    parse_object_attributes,
};
use crate::standalone::completion::CompletionEngine;
use crate::standalone::fd::{FD_TYPE_INVALID, FdCore, FdId, FdOwner};
use crate::standalone::namespace::Namespace;
use crate::standalone::object::{
    ObjectId, ObjectKind, ObjectStore, ObjectTypeId, object_type_descriptor,
};
use crate::standalone::process::{ProcessTable, Slab, resolve_handle};
use crate::standalone::select::{SelectEngine, WaitWakeup};
use crate::standalone::sync::{NamedSlot, SyncEngine, prepare_named_slot};
use crate::standalone::thread::ThreadTable;

const D3DKMT_HANDLE_BIT: u32 = 0x4000_0000;
const INITIAL_GLOBAL_CAPACITY: usize = 1024;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

#[inline]
const fn index_to_handle(index: usize) -> u32 {
    ((index as u32) << 6) | D3DKMT_HANDLE_BIT | 2
}

#[inline]
const fn handle_to_index(handle: u32) -> usize {
    ((handle & !0xC000_003F) >> 6) as usize
}

const MAX_GLOBAL_HANDLES: usize = handle_to_index(D3DKMT_HANDLE_BIT - 1);

#[derive(Debug, Copy, Clone)]
struct GlobalSlot {
    global: u32,
    d3dkmt_type: u32,
    is_mutex: bool,
    idx: usize,
}

struct D3dkmtObjData {
    obj: ObjectId,
    d3dkmt_type: u32,
    global: u32,
    runtime: Vec<u8>,
    fd_id: Option<FdId>,
}

struct KeyedWait {
    key: u32,
    waiters: u32,
    sync_obj: ObjectId,
}

struct D3dkmtMutexData {
    obj: ObjectId,
    global: u32,
    runtime: Vec<u8>,
    fd_id: Option<FdId>,
    key_value: u32,
    fence_value: u64,
    abandoned: bool,
    owner_tid: Option<u32>,
    waits: Vec<KeyedWait>,
}

struct SharedSyncData {
    sync_obj: ObjectId,
}

struct SharedResourceData {
    resource_obj: ObjectId,
    mutex_obj: Option<ObjectId>,
    sync_obj: Option<ObjectId>,
}

enum OpenTarget {
    Object(usize),
    Mutex(usize),
}

fn decode_utf16_bytes(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&b| u16::from_ne_bytes(b))
        .collect()
}

fn map_shared_access(kind: &ObjectKind, type_id: ObjectTypeId, mut access: u32) -> u32 {
    let (_, _, _, m) = object_type_descriptor(kind, type_id);
    if (access & MAXIMUM_ALLOWED) != 0 {
        access = (access & !MAXIMUM_ALLOWED) | GENERIC_ALL;
    }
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

fn alloc_handle_in_proc(
    procs: &mut ProcessTable,
    store: &mut ObjectStore,
    pid: u32,
    obj: ObjectId,
    access: u32,
    flags: u32,
) -> Result<u32, u32> {
    let h = procs
        .get_mut(pid)
        .ok_or(STATUS_INVALID_HANDLE)?
        .handles
        .alloc(obj, access, flags)?;
    store.grab_for_handle(obj);
    Ok(h)
}

/// Vendor-neutral D3DKMT object and keyed-mutex broker matching Wine C v932 `server/d3dkmt.c`.
///
/// Never opens `/dev/dri/*` or performs DRM ioctls, and never sends unsolicited `SCM_RIGHTS` FDs.
pub struct D3dkmtEngine {
    objects: Slab<D3dkmtObjData>,
    mutexes: Slab<D3dkmtMutexData>,
    shared_syncs: Slab<SharedSyncData>,
    shared_resources: Slab<SharedResourceData>,
    global_table: Vec<Option<GlobalSlot>>,
    next_scan: usize,
    thread_mutexes: HashMap<u32, Vec<usize>>,
    pending_close_fd_ids: Vec<FdId>,
}

impl Default for D3dkmtEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl D3dkmtEngine {
    pub fn new() -> Self {
        Self {
            objects: Slab::default(),
            mutexes: Slab::default(),
            shared_syncs: Slab::default(),
            shared_resources: Slab::default(),
            global_table: Vec::new(),
            next_scan: 0,
            thread_mutexes: HashMap::new(),
            pending_close_fd_ids: Vec::new(),
        }
    }

    pub fn drain_orphaned_fds(&mut self) -> Vec<FdId> {
        std::mem::take(&mut self.pending_close_fd_ids)
    }

    pub fn close_orphaned_fds(
        &mut self,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        for fd_id in self.drain_orphaned_fds() {
            wakeups.extend(fds.close_fd(fd_id, None, store, sync, select, completions));
        }
        wakeups
    }

    fn alloc_global_handle(
        &mut self,
        d3dkmt_type: u32,
        is_mutex: bool,
        idx: usize,
    ) -> Result<u32, u32> {
        if self.global_table.is_empty() {
            self.global_table.resize(INITIAL_GLOBAL_CAPACITY, None);
            self.next_scan = 0;
        }
        let len = self.global_table.len();
        let found = (self.next_scan..len)
            .find(|&i| self.global_table[i].is_none())
            .or_else(|| (0..self.next_scan).find(|&i| self.global_table[i].is_none()));
        let slot_idx = match found {
            Some(i) => i,
            None => {
                let mut new_cap = len.saturating_mul(3) / 2;
                if new_cap > MAX_GLOBAL_HANDLES {
                    new_cap = MAX_GLOBAL_HANDLES;
                }
                if new_cap <= len {
                    return Err(STATUS_NO_MEMORY);
                }
                self.global_table.resize(new_cap, None);
                len
            }
        };
        let global = index_to_handle(slot_idx);
        self.next_scan = slot_idx + 1;
        self.global_table[slot_idx] = Some(GlobalSlot {
            global,
            d3dkmt_type,
            is_mutex,
            idx,
        });
        Ok(global)
    }

    fn free_global_handle(&mut self, global: u32) {
        if global == 0 {
            return;
        }
        let idx = handle_to_index(global);
        if let Some(slot) = self.global_table.get_mut(idx)
            && slot.is_some_and(|s| s.global == global)
        {
            *slot = None;
        }
    }

    fn lookup_global(&self, global: u32, expected_type: u32) -> Option<GlobalSlot> {
        let idx = handle_to_index(global);
        let slot = (*self.global_table.get(idx)?)?;
        if slot.global == global && slot.d3dkmt_type == expected_type {
            Some(slot)
        } else {
            None
        }
    }

    fn open_target(&self, global: u32, expected_type: u32) -> Result<OpenTarget, u32> {
        let slot = self
            .lookup_global(global, expected_type)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        if slot.is_mutex {
            if self.mutexes.get(slot.idx).is_some() {
                Ok(OpenTarget::Mutex(slot.idx))
            } else {
                Err(STATUS_INVALID_PARAMETER)
            }
        } else if self.objects.get(slot.idx).is_some() {
            Ok(OpenTarget::Object(slot.idx))
        } else {
            Err(STATUS_INVALID_PARAMETER)
        }
    }

    fn open_shared_target(
        &self,
        handle: u32,
        expected_type: u32,
        cur_tid: u32,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
    ) -> Result<OpenTarget, u32> {
        let (obj, _) = resolve_handle(procs, threads, cur_tid, handle)?;
        let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
        let target_obj = match hdr.kind {
            ObjectKind::D3dkmtSharedResource(idx) => {
                let shared = self.shared_resources.get(idx).ok_or(STATUS_INVALID_HANDLE)?;
                match expected_type {
                    D3DKMT_RESOURCE => Some(shared.resource_obj),
                    D3DKMT_MUTEX => shared.mutex_obj,
                    D3DKMT_SYNC => shared.sync_obj,
                    _ => None,
                }
                .ok_or(STATUS_INVALID_PARAMETER)?
            }
            ObjectKind::D3dkmtSharedSync(idx) if expected_type == D3DKMT_SYNC => {
                let shared = self.shared_syncs.get(idx).ok_or(STATUS_INVALID_HANDLE)?;
                shared.sync_obj
            }
            _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
        };
        let target_hdr = store.get(target_obj).ok_or(STATUS_INVALID_PARAMETER)?;
        match target_hdr.kind {
            ObjectKind::D3dkmtObject(idx) => Ok(OpenTarget::Object(idx)),
            ObjectKind::D3dkmtMutex(idx) => Ok(OpenTarget::Mutex(idx)),
            _ => Err(STATUS_INVALID_PARAMETER),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_query_or_open(
        &self,
        global: u32,
        handle: u32,
        d3dkmt_type: u32,
        cur_tid: u32,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
    ) -> Result<OpenTarget, u32> {
        if global != 0 {
            self.open_target(global, d3dkmt_type)
        } else {
            self.open_shared_target(handle, d3dkmt_type, cur_tid, procs, threads, store)
        }
    }

    fn target_info(&self, target: OpenTarget) -> Result<(ObjectId, u32, u32, &[u8]), u32> {
        match target {
            OpenTarget::Object(idx) => {
                let o = self.objects.get(idx).ok_or(STATUS_INVALID_PARAMETER)?;
                Ok((o.obj, o.d3dkmt_type, o.global, &o.runtime))
            }
            OpenTarget::Mutex(idx) => {
                let m = self.mutexes.get(idx).ok_or(STATUS_INVALID_PARAMETER)?;
                Ok((m.obj, D3DKMT_MUTEX, m.global, &m.runtime))
            }
        }
    }

    /// Returns the attached `FdId` for `get_handle_fd` on `D3dkmtObject` handles.
    /// `D3dkmtMutex` uses `no_get_fd` in Wine C (`server/d3dkmt.c:127`).
    pub fn get_fd_id(&self, store: &ObjectStore, obj: ObjectId) -> Option<FdId> {
        let hdr = store.get(obj)?;
        match hdr.kind {
            ObjectKind::D3dkmtObject(idx) => self.objects.get(idx)?.fd_id,
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn d3dkmt_object_create(
        &mut self,
        req: &D3dkmtObjectCreateRequest,
        runtime: &[u8],
        cur_tid: u32,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
    ) -> Result<D3dkmtObjectCreateReply, u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let fd_id = if req.fd >= 0 {
            let unix_fd = procs
                .get_mut(cur_pid)
                .ok_or(STATUS_INVALID_HANDLE)?
                .take_pending_fd(req.fd)
                .ok_or(STATUS_INVALID_HANDLE)?;
            let id = fds.create_anonymous_fd(unix_fd, FdOwner::D3dkmt(0), 0, false, sync);
            fds.set_fd_type(id, FD_TYPE_INVALID);
            Some(id)
        } else {
            None
        };

        let (obj, global) = if req.r#type == D3DKMT_MUTEX {
            let idx = self.mutexes.insert(D3dkmtMutexData {
                obj: ObjectId {
                    index: 0,
                    generation: 0,
                },
                global: 0,
                runtime: runtime.to_vec(),
                fd_id,
                key_value: req.value,
                fence_value: 0,
                abandoned: false,
                owner_tid: None,
                waits: Vec::new(),
            });
            let obj = store.insert(
                ObjectKind::D3dkmtMutex(idx),
                ObjectTypeId::Type,
                false,
                Vec::new(),
            );
            if let Some(m) = self.mutexes.get_mut(idx) {
                m.obj = obj;
            }
            let global = match self.alloc_global_handle(D3DKMT_MUTEX, true, idx) {
                Ok(g) => g,
                Err(err) => {
                    if let Some(id) = fd_id {
                        let mut dummy_select = SelectEngine::new();
                        let mut dummy_comp = CompletionEngine::new();
                        let _ = fds.close_fd(id, None, store, sync, &mut dummy_select, &mut dummy_comp);
                    }
                    self.mutexes.remove(idx);
                    let _ = store.release(obj);
                    return Err(err);
                }
            };
            if let Some(m) = self.mutexes.get_mut(idx) {
                m.global = global;
            }
            if let Some(id) = fd_id {
                fds.set_owner(id, FdOwner::D3dkmt(idx));
            }
            (obj, global)
        } else {
            let idx = self.objects.insert(D3dkmtObjData {
                obj: ObjectId {
                    index: 0,
                    generation: 0,
                },
                d3dkmt_type: req.r#type,
                global: 0,
                runtime: runtime.to_vec(),
                fd_id,
            });
            let obj = store.insert(
                ObjectKind::D3dkmtObject(idx),
                ObjectTypeId::Type,
                false,
                Vec::new(),
            );
            if let Some(o) = self.objects.get_mut(idx) {
                o.obj = obj;
            }
            let global = match self.alloc_global_handle(req.r#type, false, idx) {
                Ok(g) => g,
                Err(err) => {
                    if let Some(id) = fd_id {
                        let mut dummy_select = SelectEngine::new();
                        let mut dummy_comp = CompletionEngine::new();
                        let _ = fds.close_fd(id, None, store, sync, &mut dummy_select, &mut dummy_comp);
                    }
                    self.objects.remove(idx);
                    let _ = store.release(obj);
                    return Err(err);
                }
            };
            if let Some(o) = self.objects.get_mut(idx) {
                o.global = global;
            }
            if let Some(id) = fd_id {
                fds.set_owner(id, FdOwner::D3dkmt(idx));
            }
            (obj, global)
        };

        let handle = match alloc_handle_in_proc(
            procs,
            store,
            cur_pid,
            obj,
            STANDARD_RIGHTS_ALL,
            HANDLE_FLAG_INHERIT,
        ) {
            Ok(h) => h,
            Err(err) => {
                self.release_obj_tree(
                    obj,
                    store,
                    fds,
                    sync,
                    &mut SelectEngine::new(),
                    &mut CompletionEngine::new(),
                );
                return Err(err);
            }
        };
        let _ = store.release(obj);

        Ok(D3dkmtObjectCreateReply {
            global,
            handle,
            ..Default::default()
        })
    }

    pub fn d3dkmt_object_update(
        &mut self,
        req: &D3dkmtObjectUpdateRequest,
        runtime: &[u8],
    ) -> Result<(), u32> {
        let target = self.open_target(req.global, req.r#type)?;
        match target {
            OpenTarget::Object(idx) => {
                let obj = self.objects.get_mut(idx).ok_or(STATUS_INVALID_PARAMETER)?;
                obj.runtime = runtime.to_vec();
            }
            OpenTarget::Mutex(idx) => {
                let mtx = self.mutexes.get_mut(idx).ok_or(STATUS_INVALID_PARAMETER)?;
                mtx.runtime = runtime.to_vec();
            }
        }
        Ok(())
    }

    pub fn d3dkmt_object_query(
        &self,
        req: &D3dkmtObjectQueryRequest,
        cur_tid: u32,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
    ) -> Result<D3dkmtObjectQueryReply, u32> {
        let target = self.resolve_query_or_open(
            req.global,
            req.handle,
            req.r#type,
            cur_tid,
            procs,
            threads,
            store,
        )?;
        let (_, _, _, runtime) = self.target_info(target)?;
        Ok(D3dkmtObjectQueryReply {
            runtime_size: runtime.len() as u32,
            ..Default::default()
        })
    }

    pub fn d3dkmt_object_open(
        &self,
        req: &D3dkmtObjectOpenRequest,
        max_reply_size: usize,
        cur_tid: u32,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        store: &mut ObjectStore,
    ) -> Result<(D3dkmtObjectOpenReply, Vec<u8>), u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let target = self.resolve_query_or_open(
            req.global,
            req.handle,
            req.r#type,
            cur_tid,
            procs,
            threads,
            store,
        )?;
        let (obj, d3dkmt_type, global, runtime) = self.target_info(target)?;

        // Exact Wine C rule (`server/d3dkmt.c:663-666`): only D3DKMT_RESOURCE requires exact buffer size match.
        let mut runtime_size = max_reply_size;
        if d3dkmt_type != D3DKMT_RESOURCE && runtime_size > runtime.len() {
            runtime_size = runtime.len();
        }
        if runtime_size != 0 && runtime.len() != runtime_size {
            return Err(STATUS_INVALID_PARAMETER);
        }

        let payload = if runtime_size != 0 {
            runtime.to_vec()
        } else {
            Vec::new()
        };
        let rt_len = runtime.len() as u32;
        let handle = alloc_handle_in_proc(
            procs,
            store,
            cur_pid,
            obj,
            STANDARD_RIGHTS_ALL,
            HANDLE_FLAG_INHERIT,
        )?;

        Ok((
            D3dkmtObjectOpenReply {
                global,
                handle,
                runtime_size: rt_len,
                ..Default::default()
            },
            payload,
        ))
    }

    /// Returns `Ok((status, reply))` where `status` is `STATUS_SUCCESS` or
    /// `STATUS_OBJECT_NAME_EXISTS` (when `OBJ_OPENIF` matched an existing object).
    #[allow(clippy::too_many_arguments)]
    pub fn d3dkmt_share_objects(
        &mut self,
        req: &D3dkmtShareObjectsRequest,
        obj_attr_data: &[u8],
        cur_tid: u32,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        store: &mut ObjectStore,
        ns: &Namespace,
    ) -> Result<(u32, D3dkmtShareObjectsReply), u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let (attr, _sd, name_bytes, _) = parse_object_attributes(obj_attr_data)?;
        let name = decode_utf16_bytes(name_bytes);
        let attributes = attr.attributes | OBJ_CASE_INSENSITIVE;

        let slot = {
            let proc = procs.get(cur_pid).ok_or(STATUS_INVALID_HANDLE)?;
            prepare_named_slot(
                store,
                ns,
                &proc.handles,
                attr.rootdir,
                attributes,
                &name,
                ObjectTypeId::Type,
            )?
        };

        let shared_obj = if req.resource != 0 {
            let resource_obj = self
                .open_target(req.resource, D3DKMT_RESOURCE)
                .and_then(|t| self.target_info(t).map(|(o, _, _, _)| o))?;
            let mutex_obj = if req.mutex != 0 {
                Some(
                    self.open_target(req.mutex, D3DKMT_MUTEX)
                        .and_then(|t| self.target_info(t).map(|(o, _, _, _)| o))?,
                )
            } else {
                None
            };
            let sync_obj = if req.sync != 0 {
                Some(
                    self.open_target(req.sync, D3DKMT_SYNC)
                        .and_then(|t| self.target_info(t).map(|(o, _, _, _)| o))?,
                )
            } else {
                None
            };

            match slot {
                NamedSlot::Existing(existing) => {
                    let hdr = store.get(existing).ok_or(STATUS_INVALID_HANDLE)?;
                    if !matches!(hdr.kind, ObjectKind::D3dkmtSharedResource(_)) {
                        return Err(STATUS_OBJECT_TYPE_MISMATCH);
                    }
                    let handle = alloc_handle_in_proc(
                        procs,
                        store,
                        cur_pid,
                        existing,
                        req.access,
                        HANDLE_FLAG_INHERIT,
                    )?;
                    return Ok((
                        STATUS_OBJECT_NAME_EXISTS,
                        D3dkmtShareObjectsReply {
                            handle,
                            ..Default::default()
                        },
                    ));
                }
                NamedSlot::New {
                    parent_dir,
                    leaf,
                    case_insensitive,
                } => {
                    store.grab(resource_obj);
                    if let Some(m) = mutex_obj {
                        store.grab(m);
                    }
                    if let Some(s) = sync_obj {
                        store.grab(s);
                    }
                    let idx = self.shared_resources.insert(SharedResourceData {
                        resource_obj,
                        mutex_obj,
                        sync_obj,
                    });
                    let obj = store.insert(
                        ObjectKind::D3dkmtSharedResource(idx),
                        ObjectTypeId::Type,
                        false,
                        Vec::new(),
                    );
                    if let Err(err) = ns.insert_named(store, parent_dir, leaf, obj, case_insensitive)
                    {
                        self.shared_resources.remove(idx);
                        let _ = store.release(resource_obj);
                        if let Some(m) = mutex_obj {
                            let _ = store.release(m);
                        }
                        if let Some(s) = sync_obj {
                            let _ = store.release(s);
                        }
                        let _ = store.release(obj);
                        return Err(err);
                    }
                    obj
                }
                NamedSlot::Unnamed => {
                    store.grab(resource_obj);
                    if let Some(m) = mutex_obj {
                        store.grab(m);
                    }
                    if let Some(s) = sync_obj {
                        store.grab(s);
                    }
                    let idx = self.shared_resources.insert(SharedResourceData {
                        resource_obj,
                        mutex_obj,
                        sync_obj,
                    });
                    store.insert(
                        ObjectKind::D3dkmtSharedResource(idx),
                        ObjectTypeId::Type,
                        false,
                        Vec::new(),
                    )
                }
            }
        } else {
            let sync_obj = self
                .open_target(req.sync, D3DKMT_SYNC)
                .and_then(|t| self.target_info(t).map(|(o, _, _, _)| o))?;

            match slot {
                NamedSlot::Existing(existing) => {
                    let hdr = store.get(existing).ok_or(STATUS_INVALID_HANDLE)?;
                    if !matches!(hdr.kind, ObjectKind::D3dkmtSharedSync(_)) {
                        return Err(STATUS_OBJECT_TYPE_MISMATCH);
                    }
                    let handle = alloc_handle_in_proc(
                        procs,
                        store,
                        cur_pid,
                        existing,
                        req.access,
                        HANDLE_FLAG_INHERIT,
                    )?;
                    return Ok((
                        STATUS_OBJECT_NAME_EXISTS,
                        D3dkmtShareObjectsReply {
                            handle,
                            ..Default::default()
                        },
                    ));
                }
                NamedSlot::New {
                    parent_dir,
                    leaf,
                    case_insensitive,
                } => {
                    store.grab(sync_obj);
                    let idx = self.shared_syncs.insert(SharedSyncData { sync_obj });
                    let obj = store.insert(
                        ObjectKind::D3dkmtSharedSync(idx),
                        ObjectTypeId::Type,
                        false,
                        Vec::new(),
                    );
                    if let Err(err) = ns.insert_named(store, parent_dir, leaf, obj, case_insensitive)
                    {
                        self.shared_syncs.remove(idx);
                        let _ = store.release(sync_obj);
                        let _ = store.release(obj);
                        return Err(err);
                    }
                    obj
                }
                NamedSlot::Unnamed => {
                    store.grab(sync_obj);
                    let idx = self.shared_syncs.insert(SharedSyncData { sync_obj });
                    store.insert(
                        ObjectKind::D3dkmtSharedSync(idx),
                        ObjectTypeId::Type,
                        false,
                        Vec::new(),
                    )
                }
            }
        };

        let handle = match alloc_handle_in_proc(
            procs,
            store,
            cur_pid,
            shared_obj,
            req.access,
            HANDLE_FLAG_INHERIT,
        ) {
            Ok(h) => h,
            Err(err) => {
                if store.get(shared_obj).is_some_and(|h| h.parent_dir.is_some()) {
                    ns.unlink_named(store, shared_obj);
                }
                if let Some(removed) = store.release(shared_obj) {
                    self.drop_shared_refs(&removed.kind, store);
                }
                return Err(err);
            }
        };
        let _ = store.release(shared_obj);

        Ok((
            STATUS_SUCCESS,
            D3dkmtShareObjectsReply {
                handle,
                ..Default::default()
            },
        ))
    }

    fn drop_shared_refs(&mut self, kind: &ObjectKind, store: &mut ObjectStore) {
        match *kind {
            ObjectKind::D3dkmtSharedSync(idx) => {
                if let Some(s) = self.shared_syncs.remove(idx) {
                    let _ = store.release(s.sync_obj);
                }
            }
            ObjectKind::D3dkmtSharedResource(idx) => {
                if let Some(r) = self.shared_resources.remove(idx) {
                    let _ = store.release(r.resource_obj);
                    if let Some(m) = r.mutex_obj {
                        let _ = store.release(m);
                    }
                    if let Some(s) = r.sync_obj {
                        let _ = store.release(s);
                    }
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn d3dkmt_object_open_name(
        &self,
        req: &D3dkmtObjectOpenNameRequest,
        name_bytes: &[u8],
        cur_tid: u32,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        store: &mut ObjectStore,
        ns: &Namespace,
    ) -> Result<D3dkmtObjectOpenNameReply, u32> {
        if !matches!(req.r#type, D3DKMT_SYNC | D3DKMT_RESOURCE) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let root_obj = if req.rootdir != 0 {
            let (obj, _) = resolve_handle(procs, threads, cur_tid, req.rootdir)?;
            Some(obj)
        } else {
            None
        };
        let name = decode_utf16_bytes(name_bytes);
        let resolved = ns.resolve_path(store, root_obj, &name, true, false)?;
        if !resolved.remaining.is_empty() {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        let hdr = store.get(resolved.object).ok_or(STATUS_INVALID_HANDLE)?;
        let type_ok = matches!(
            (req.r#type, &hdr.kind),
            (D3DKMT_SYNC, ObjectKind::D3dkmtSharedSync(_))
                | (D3DKMT_RESOURCE, ObjectKind::D3dkmtSharedResource(_))
        );
        if !type_ok {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        let mapped_access = map_shared_access(&hdr.kind, hdr.type_id, req.access);
        let flags = if (req.attributes & OBJ_INHERIT) != 0 {
            HANDLE_FLAG_INHERIT
        } else {
            0
        };
        let handle = alloc_handle_in_proc(
            procs,
            store,
            cur_pid,
            resolved.object,
            mapped_access,
            flags,
        )?;
        Ok(D3dkmtObjectOpenNameReply {
            handle,
            ..Default::default()
        })
    }

    fn keyed_wait_grab(
        &mut self,
        mutex_idx: usize,
        key: u32,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
    ) -> Result<ObjectId, u32> {
        let mtx = self.mutexes.get_mut(mutex_idx).ok_or(STATUS_INVALID_PARAMETER)?;
        if let Some(wait) = mtx.waits.iter_mut().find(|w| w.key == key) {
            wait.waiters = wait.waiters.saturating_add(1);
            store.grab(wait.sync_obj);
            return Ok(wait.sync_obj);
        }
        // `create_internal_sync(0, 0)` = auto-reset, initially unsignaled event.
        let sync_obj = sync.create_event_object(store, false, false)?;
        store.grab(sync_obj);
        self.mutexes
            .get_mut(mutex_idx)
            .ok_or(STATUS_INVALID_PARAMETER)?
            .waits
            .push(KeyedWait {
                key,
                waiters: 1,
                sync_obj,
            });
        Ok(sync_obj)
    }

    fn keyed_wait_release(
        &mut self,
        mutex_idx: usize,
        key: u32,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
    ) {
        let Some(mtx) = self.mutexes.get_mut(mutex_idx) else {
            return;
        };
        if let Some(pos) = mtx.waits.iter().position(|w| w.key == key) {
            mtx.waits[pos].waiters = mtx.waits[pos].waiters.saturating_sub(1);
            if mtx.waits[pos].waiters == 0 {
                let wait = mtx.waits.remove(pos);
                if let Some(removed) = store.release(wait.sync_obj) {
                    sync.destroy_object(&removed.kind);
                }
            }
        }
    }

    fn mutex_grab(&mut self, mutex_idx: usize, tid: u32, store: &mut ObjectStore) {
        let Some(mtx) = self.mutexes.get_mut(mutex_idx) else {
            return;
        };
        let obj = mtx.obj;
        mtx.owner_tid = Some(tid);
        store.grab(obj);
        self.thread_mutexes.entry(tid).or_default().push(mutex_idx);
    }

    fn mutex_release_inner(
        &mut self,
        mutex_idx: usize,
        abandon: bool,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let Some(mtx) = self.mutexes.get_mut(mutex_idx) else {
            return wakeups;
        };
        let key_value = mtx.key_value;
        let sync_objs: Vec<ObjectId> = if abandon {
            mtx.waits.iter().map(|w| w.sync_obj).collect()
        } else {
            mtx.waits
                .iter()
                .find(|w| w.key == key_value)
                .map(|w| vec![w.sync_obj])
                .unwrap_or_default()
        };
        if abandon {
            mtx.abandoned = true;
        }
        let old_owner = mtx.owner_tid.take();
        let mutex_obj = mtx.obj;

        for sync_obj in sync_objs {
            if let Some(out) = sync.signal_event_object(store, sync_obj) {
                wakeups.extend(select.notify_object_signaled(out.obj, out.wake_count, store, sync));
            }
        }

        if let Some(owner_tid) = old_owner
            && let Some(list) = self.thread_mutexes.get_mut(&owner_tid)
        {
            if let Some(pos) = list.iter().position(|&m| m == mutex_idx) {
                list.swap_remove(pos);
            }
            if list.is_empty() {
                self.thread_mutexes.remove(&owner_tid);
            }
        }

        if let Some(removed) = store.release(mutex_obj) {
            wakeups.extend(self.destroy_object_no_fds(&removed.kind, store, sync));
        }

        wakeups
    }

    fn destroy_object_no_fds(
        &mut self,
        kind: &ObjectKind,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
    ) -> Vec<WaitWakeup> {
        let wakeups = Vec::new();
        if let ObjectKind::D3dkmtMutex(idx) = *kind
            && let Some(mtx) = self.mutexes.remove(idx)
        {
            if let Some(owner_tid) = mtx.owner_tid
                && let Some(list) = self.thread_mutexes.get_mut(&owner_tid)
            {
                if let Some(pos) = list.iter().position(|&m| m == idx) {
                    list.swap_remove(pos);
                }
                if list.is_empty() {
                    self.thread_mutexes.remove(&owner_tid);
                }
            }
            for wait in mtx.waits {
                if let Some(removed) = store.release(wait.sync_obj) {
                    sync.destroy_object(&removed.kind);
                }
            }
            self.free_global_handle(mtx.global);
            if let Some(fd_id) = mtx.fd_id {
                self.pending_close_fd_ids.push(fd_id);
            }
        }
        wakeups
    }

    /// Two-phase keyed-mutex acquire matching Wine C v932 `server/d3dkmt.c:747-774`.
    ///
    /// Returns `(status, reply)`. Callers MUST serialize `reply.wait_handle` even when
    /// `status == STATUS_PENDING`.
    #[allow(clippy::too_many_arguments)]
    pub fn d3dkmt_mutex_acquire(
        &mut self,
        req: &D3dkmtMutexAcquireRequest,
        cur_tid: u32,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
    ) -> (u32, D3dkmtMutexAcquireReply) {
        let mut reply = D3dkmtMutexAcquireReply::default();
        let Ok(cur_pid) = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE) else {
            return (STATUS_INVALID_HANDLE, reply);
        };
        let Ok(OpenTarget::Mutex(mutex_idx)) = self.open_target(req.mutex, D3DKMT_MUTEX) else {
            return (STATUS_INVALID_PARAMETER, reply);
        };
        let (abandoned, key_value, has_owner, fence_value) = {
            let Some(mtx) = self.mutexes.get(mutex_idx) else {
                return (STATUS_INVALID_PARAMETER, reply);
            };
            (mtx.abandoned, mtx.key_value, mtx.owner_tid.is_some(), mtx.fence_value)
        };

        let status = if req.wait_status != 0 {
            req.wait_status
        } else if abandoned {
            STATUS_ABANDONED
        } else if key_value == req.key_value && !has_owner {
            reply.fence_value = fence_value;
            self.mutex_grab(mutex_idx, cur_tid, store);
            STATUS_SUCCESS
        } else if req.wait_handle != 0 {
            reply.wait_handle = req.wait_handle;
            STATUS_PENDING
        } else {
            match self.keyed_wait_grab(mutex_idx, req.key_value, store, sync) {
                Ok(sync_obj) => {
                    let st = match alloc_handle_in_proc(
                        procs,
                        store,
                        cur_pid,
                        sync_obj,
                        SYNCHRONIZE,
                        0,
                    ) {
                        Ok(h) => {
                            reply.wait_handle = h;
                            STATUS_PENDING
                        }
                        Err(err) => {
                            self.keyed_wait_release(mutex_idx, req.key_value, store, sync);
                            err
                        }
                    };
                    if let Some(removed) = store.release(sync_obj) {
                        sync.destroy_object(&removed.kind);
                    }
                    st
                }
                Err(err) => err,
            }
        };

        if status != STATUS_PENDING && req.wait_handle != 0 {
            self.keyed_wait_release(mutex_idx, req.key_value, store, sync);
        }

        (status, reply)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn d3dkmt_mutex_release(
        &mut self,
        req: &D3dkmtMutexReleaseRequest,
        cur_tid: u32,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Result<Vec<WaitWakeup>, u32> {
        let OpenTarget::Mutex(mutex_idx) = self.open_target(req.mutex, D3DKMT_MUTEX)? else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        {
            let mtx = self.mutexes.get_mut(mutex_idx).ok_or(STATUS_INVALID_PARAMETER)?;
            if mtx.abandoned {
                return Err(STATUS_ABANDONED);
            }
            if mtx.owner_tid != Some(cur_tid) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            mtx.key_value = req.key_value;
            mtx.fence_value = req.fence_value;
        }
        Ok(self.mutex_release_inner(mutex_idx, req.abandon != 0, store, sync, select))
    }

    pub fn abandon_thread_mutexes(
        &mut self,
        tid: u32,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let Some(owned) = self.thread_mutexes.remove(&tid) else {
            return wakeups;
        };
        for mutex_idx in owned {
            wakeups.extend(self.mutex_release_inner(mutex_idx, true, store, sync, select));
        }
        wakeups
    }

    fn release_obj_tree(
        &mut self,
        root: ObjectId,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let mut stack = vec![root];
        while let Some(obj) = stack.pop() {
            if let Some(removed) = store.release(obj) {
                wakeups.extend(self.destroy_removed_kind(
                    &removed.kind,
                    &mut stack,
                    store,
                    fds,
                    sync,
                    select,
                    completions,
                ));
            }
        }
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    fn destroy_removed_kind(
        &mut self,
        kind: &ObjectKind,
        release_stack: &mut Vec<ObjectId>,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        match *kind {
            ObjectKind::D3dkmtObject(idx) => {
                if let Some(obj_data) = self.objects.remove(idx) {
                    self.free_global_handle(obj_data.global);
                    if let Some(fd_id) = obj_data.fd_id {
                        wakeups.extend(fds.close_fd(fd_id, None, store, sync, select, completions));
                    }
                }
            }
            ObjectKind::D3dkmtMutex(idx) => {
                if let Some(mtx) = self.mutexes.remove(idx) {
                    if let Some(owner_tid) = mtx.owner_tid
                        && let Some(list) = self.thread_mutexes.get_mut(&owner_tid)
                    {
                        if let Some(pos) = list.iter().position(|&m| m == idx) {
                            list.swap_remove(pos);
                        }
                        if list.is_empty() {
                            self.thread_mutexes.remove(&owner_tid);
                        }
                    }
                    for wait in mtx.waits {
                        if let Some(removed) = store.release(wait.sync_obj) {
                            sync.destroy_object(&removed.kind);
                        }
                    }
                    self.free_global_handle(mtx.global);
                    if let Some(fd_id) = mtx.fd_id {
                        wakeups.extend(fds.close_fd(fd_id, None, store, sync, select, completions));
                    }
                }
            }
            ObjectKind::D3dkmtSharedSync(idx) => {
                if let Some(s) = self.shared_syncs.remove(idx) {
                    release_stack.push(s.sync_obj);
                }
            }
            ObjectKind::D3dkmtSharedResource(idx) => {
                if let Some(r) = self.shared_resources.remove(idx) {
                    release_stack.push(r.resource_obj);
                    if let Some(m) = r.mutex_obj {
                        release_stack.push(m);
                    }
                    if let Some(s) = r.sync_obj {
                        release_stack.push(s);
                    }
                }
            }
            _ => {}
        }
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    pub fn destroy_object(
        &mut self,
        kind: &ObjectKind,
        store: &mut ObjectStore,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) -> Vec<WaitWakeup> {
        let mut stack = Vec::new();
        let mut wakeups =
            self.destroy_removed_kind(kind, &mut stack, store, fds, sync, select, completions);
        while let Some(obj) = stack.pop() {
            if let Some(removed) = store.release(obj) {
                wakeups.extend(self.destroy_removed_kind(
                    &removed.kind,
                    &mut stack,
                    store,
                    fds,
                    sync,
                    select,
                    completions,
                ));
            }
        }
        wakeups
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{FromRawFd, OwnedFd};

    use crate::protocol::{
        D3DKMT_MUTEX, D3DKMT_RESOURCE, D3DKMT_SYNC, OBJ_CASE_INSENSITIVE, STATUS_ABANDONED,
        STATUS_INVALID_PARAMETER, STATUS_PENDING, STATUS_SUCCESS,
    };
    use crate::registry::{Registry, ascii_to_utf16};
    use crate::standalone::object::{ObjectKind, object_type_descriptor};
    use crate::standalone::process::resolve_handle;
    use crate::standalone::token::TokenStore;

    struct Harness {
        store: ObjectStore,
        ns: Namespace,
        sync: SyncEngine,
        select: SelectEngine,
        fds: FdCore,
        procs: ProcessTable,
        threads: ThreadTable,
        d3dkmt: D3dkmtEngine,
        pid: u32,
        tid1: u32,
        tid2: u32,
    }

    impl Harness {
        fn new() -> Self {
            let registry = Registry::new_empty();
            let mut store = ObjectStore::new();
            let ns = Namespace::init(&mut store, &registry);
            let mut sync = SyncEngine::detect(0, true, true);
            let select = SelectEngine::new();
            let fds = FdCore::new();
            let mut tokens = TokenStore::new();
            let mut procs = ProcessTable::new(0x8664);
            let mut threads = ThreadTable::new();
            let (pid, _proc_obj) =
                procs.create_bootstrap_process(&mut store, &mut sync, &mut tokens, None, 0x8664);
            let (tid1, _) = threads
                .create_bootstrap_thread(&mut procs, &mut store, &mut sync, pid, None, false, false, false)
                .unwrap();
            let (tid2, _) = threads
                .create_bootstrap_thread(&mut procs, &mut store, &mut sync, pid, None, false, false, false)
                .unwrap();
            Self {
                store,
                ns,
                sync,
                select,
                fds,
                procs,
                threads,
                d3dkmt: D3dkmtEngine::new(),
                pid,
                tid1,
                tid2,
            }
        }
    }

    fn make_pipe_fd() -> OwnedFd {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        unsafe {
            libc::close(fds[1]);
            OwnedFd::from_raw_fd(fds[0])
        }
    }

    fn encode_obj_attr(rootdir: u32, attributes: u32, name: &str) -> Vec<u8> {
        let name_u16 = ascii_to_utf16(name);
        let name_bytes_len = (name_u16.len() * 2) as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&rootdir.to_ne_bytes());
        out.extend_from_slice(&attributes.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&name_bytes_len.to_ne_bytes());
        for ch in name_u16 {
            out.extend_from_slice(&ch.to_ne_bytes());
        }
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    fn encode_utf16_bytes(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for ch in ascii_to_utf16(s) {
            out.extend_from_slice(&ch.to_ne_bytes());
        }
        out
    }

    #[test]
    fn d3dkmt_open_and_query_do_not_send_scm_rights() {
        let mut h = Harness::new();

        let client_fd = 42;
        h.procs
            .get_mut(h.pid)
            .unwrap()
            .push_pending_fd(client_fd, make_pipe_fd());

        let res_reply = h
            .d3dkmt
            .d3dkmt_object_create(
                &D3dkmtObjectCreateRequest {
                    r#type: D3DKMT_RESOURCE,
                    fd: client_fd,
                    value: 0,
                    ..Default::default()
                },
                b"res-v1",
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
                &mut h.fds,
                &mut h.sync,
            )
            .expect("create resource");
        assert_eq!(res_reply.global & 0x4000_003F, 0x4000_0002);
        assert_ne!(res_reply.handle, 0);

        let (res_obj, _) = resolve_handle(&h.procs, &h.threads, h.tid1, res_reply.handle).unwrap();
        let attached_fd_id = h
            .d3dkmt
            .get_fd_id(&h.store, res_obj)
            .expect("resource must expose attached FdId for get_handle_fd");
        assert!(h.fds.get_unix_fd(attached_fd_id).is_some());

        // Update runtime blob ONLY — must preserve attached FdId.
        h.d3dkmt
            .d3dkmt_object_update(
                &D3dkmtObjectUpdateRequest {
                    r#type: D3DKMT_RESOURCE,
                    global: res_reply.global,
                    ..Default::default()
                },
                b"res-v2-up",
            )
            .expect("update resource");
        assert_eq!(h.d3dkmt.get_fd_id(&h.store, res_obj), Some(attached_fd_id));

        // Query returns runtime_size ONLY (no FD).
        let q = h
            .d3dkmt
            .d3dkmt_object_query(
                &D3dkmtObjectQueryRequest {
                    r#type: D3DKMT_RESOURCE,
                    global: res_reply.global,
                    handle: 0,
                    ..Default::default()
                },
                h.tid1,
                &h.procs,
                &h.threads,
                &h.store,
            )
            .expect("query resource");
        assert_eq!(q.runtime_size, 9);

        // Open RESOURCE requires exact buffer size match when non-zero.
        let err_small = h.d3dkmt.d3dkmt_object_open(
            &D3dkmtObjectOpenRequest {
                r#type: D3DKMT_RESOURCE,
                global: res_reply.global,
                handle: 0,
                ..Default::default()
            },
            4,
            h.tid1,
            &mut h.procs,
            &h.threads,
            &mut h.store,
        );
        assert_eq!(err_small.unwrap_err(), STATUS_INVALID_PARAMETER);

        let err_large = h.d3dkmt.d3dkmt_object_open(
            &D3dkmtObjectOpenRequest {
                r#type: D3DKMT_RESOURCE,
                global: res_reply.global,
                handle: 0,
                ..Default::default()
            },
            16,
            h.tid1,
            &mut h.procs,
            &h.threads,
            &mut h.store,
        );
        assert_eq!(err_large.unwrap_err(), STATUS_INVALID_PARAMETER);

        // Open RESOURCE with exact size returns handle + global + runtime (no unsolicited SCM_RIGHTS).
        let (open_reply, open_rt) = h
            .d3dkmt
            .d3dkmt_object_open(
                &D3dkmtObjectOpenRequest {
                    r#type: D3DKMT_RESOURCE,
                    global: res_reply.global,
                    handle: 0,
                    ..Default::default()
                },
                9,
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
            )
            .expect("open resource exact size");
        assert_eq!(open_reply.global, res_reply.global);
        assert_eq!(open_reply.runtime_size, 9);
        assert_eq!(open_rt, b"res-v2-up");
        let (opened_obj, _) =
            resolve_handle(&h.procs, &h.threads, h.tid1, open_reply.handle).unwrap();
        assert_eq!(h.d3dkmt.get_fd_id(&h.store, opened_obj), Some(attached_fd_id));

        // Create D3DKMT_SYNC and D3DKMT_MUTEX for share_objects.
        let sync_reply = h
            .d3dkmt
            .d3dkmt_object_create(
                &D3dkmtObjectCreateRequest {
                    r#type: D3DKMT_SYNC,
                    fd: -1,
                    value: 0,
                    ..Default::default()
                },
                b"sync",
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
                &mut h.fds,
                &mut h.sync,
            )
            .expect("create sync");

        // Non-RESOURCE open truncates reply_max_size downward cleanly.
        let (sync_open, sync_rt) = h
            .d3dkmt
            .d3dkmt_object_open(
                &D3dkmtObjectOpenRequest {
                    r#type: D3DKMT_SYNC,
                    global: sync_reply.global,
                    handle: 0,
                    ..Default::default()
                },
                64,
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
            )
            .expect("open sync larger buffer");
        assert_eq!(sync_open.runtime_size, 4);
        assert_eq!(sync_rt, b"sync");

        let mutex_reply = h
            .d3dkmt
            .d3dkmt_object_create(
                &D3dkmtObjectCreateRequest {
                    r#type: D3DKMT_MUTEX,
                    fd: -1,
                    value: 0,
                    ..Default::default()
                },
                b"mtx",
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
                &mut h.fds,
                &mut h.sync,
            )
            .expect("create mutex");

        // Share resource + mutex + sync as DxgkSharedResource.
        let res_attr = encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\SharedRes1");
        let (st_sres, shared_res) = h
            .d3dkmt
            .d3dkmt_share_objects(
                &D3dkmtShareObjectsRequest {
                    resource: res_reply.global,
                    mutex: mutex_reply.global,
                    sync: sync_reply.global,
                    access: 0x001F_0001,
                    ..Default::default()
                },
                &res_attr,
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
                &h.ns,
            )
            .expect("share resource");
        assert_eq!(st_sres, STATUS_SUCCESS);
        let (sres_obj, _) =
            resolve_handle(&h.procs, &h.threads, h.tid1, shared_res.handle).unwrap();
        let sres_hdr = h.store.get(sres_obj).unwrap();
        assert!(sres_hdr.sd.is_empty());
        assert!(matches!(sres_hdr.kind, ObjectKind::D3dkmtSharedResource(_)));
        assert_eq!(
            object_type_descriptor(&sres_hdr.kind, sres_hdr.type_id).0,
            "DxgkSharedResource"
        );

        // Share sync alone as DxgkSharedSyncObject.
        let sync_attr = encode_obj_attr(0, OBJ_CASE_INSENSITIVE, r"\BaseNamedObjects\SharedSync1");
        let (st_ssync, shared_sync) = h
            .d3dkmt
            .d3dkmt_share_objects(
                &D3dkmtShareObjectsRequest {
                    resource: 0,
                    mutex: 0,
                    sync: sync_reply.global,
                    access: 0x001F_0003,
                    ..Default::default()
                },
                &sync_attr,
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
                &h.ns,
            )
            .expect("share sync");
        assert_eq!(st_ssync, STATUS_SUCCESS);
        let (ssync_obj, _) =
            resolve_handle(&h.procs, &h.threads, h.tid1, shared_sync.handle).unwrap();
        let ssync_hdr = h.store.get(ssync_obj).unwrap();
        assert!(matches!(ssync_hdr.kind, ObjectKind::D3dkmtSharedSync(_)));
        assert_eq!(
            object_type_descriptor(&ssync_hdr.kind, ssync_hdr.type_id).0,
            "DxgkSharedSyncObject"
        );

        // Open both by name (case-insensitive) and open underlying objects via shared handle.
        let open_res_name = h
            .d3dkmt
            .d3dkmt_object_open_name(
                &D3dkmtObjectOpenNameRequest {
                    r#type: D3DKMT_RESOURCE,
                    access: 0x001F_0001,
                    attributes: OBJ_CASE_INSENSITIVE,
                    rootdir: 0,
                    ..Default::default()
                },
                &encode_utf16_bytes(r"\basenamedobjects\sharedres1"),
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
                &h.ns,
            )
            .expect("open shared resource by name");
        let (ro, rt) = h
            .d3dkmt
            .d3dkmt_object_open(
                &D3dkmtObjectOpenRequest {
                    r#type: D3DKMT_RESOURCE,
                    global: 0,
                    handle: open_res_name.handle,
                    ..Default::default()
                },
                9,
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
            )
            .expect("open resource from shared handle");
        assert_eq!(ro.global, res_reply.global);
        assert_eq!(rt, b"res-v2-up");

        let open_sync_name = h
            .d3dkmt
            .d3dkmt_object_open_name(
                &D3dkmtObjectOpenNameRequest {
                    r#type: D3DKMT_SYNC,
                    access: 0x001F_0003,
                    attributes: OBJ_CASE_INSENSITIVE,
                    rootdir: 0,
                    ..Default::default()
                },
                &encode_utf16_bytes(r"\basenamedobjects\sharedsync1"),
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
                &h.ns,
            )
            .expect("open shared sync by name");
        let sq = h
            .d3dkmt
            .d3dkmt_object_query(
                &D3dkmtObjectQueryRequest {
                    r#type: D3DKMT_SYNC,
                    global: 0,
                    handle: open_sync_name.handle,
                    ..Default::default()
                },
                h.tid1,
                &h.procs,
                &h.threads,
                &h.store,
            )
            .expect("query sync from shared handle");
        assert_eq!(sq.runtime_size, 4);
    }

    #[test]
    fn d3dkmt_keyed_mutex_two_phase_acquire_release_and_abandon() {
        let mut h = Harness::new();
        let mtx = h
            .d3dkmt
            .d3dkmt_object_create(
                &D3dkmtObjectCreateRequest {
                    r#type: D3DKMT_MUTEX,
                    fd: -1,
                    value: 0,
                    ..Default::default()
                },
                b"kmtx",
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
                &mut h.fds,
                &mut h.sync,
            )
            .expect("create keyed mutex");

        // Thread 1 acquires key 0 immediately.
        let (st1, acq1) = h.d3dkmt.d3dkmt_mutex_acquire(
            &D3dkmtMutexAcquireRequest {
                mutex: mtx.global,
                key_value: 0,
                wait_handle: 0,
                wait_status: 0,
                ..Default::default()
            },
            h.tid1,
            &mut h.procs,
            &h.threads,
            &mut h.store,
            &mut h.sync,
        );
        assert_eq!(st1, STATUS_SUCCESS);
        assert_eq!(acq1.fence_value, 0);
        assert_eq!(acq1.wait_handle, 0);

        // Thread 2 phase-1 acquire for key 1 -> STATUS_PENDING + wait_handle.
        let (st2_p1, acq2_p1) = h.d3dkmt.d3dkmt_mutex_acquire(
            &D3dkmtMutexAcquireRequest {
                mutex: mtx.global,
                key_value: 1,
                wait_handle: 0,
                wait_status: 0,
                ..Default::default()
            },
            h.tid2,
            &mut h.procs,
            &h.threads,
            &mut h.store,
            &mut h.sync,
        );
        assert_eq!(st2_p1, STATUS_PENDING);
        assert_ne!(acq2_p1.wait_handle, 0);
        let (wait_obj, _) =
            resolve_handle(&h.procs, &h.threads, h.tid2, acq2_p1.wait_handle).unwrap();
        assert!(!h.sync.is_signaled(wait_obj, &h.store, h.tid2));

        // Thread 1 releases to key 1 with fence_value = 42 -> signals thread 2's waiter.
        let _wakeups = h
            .d3dkmt
            .d3dkmt_mutex_release(
                &D3dkmtMutexReleaseRequest {
                    mutex: mtx.global,
                    abandon: 0,
                    key_value: 1,
                    fence_value: 42,
                    ..Default::default()
                },
                h.tid1,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
            )
            .expect("release key 1");
        assert!(h.sync.is_signaled(wait_obj, &h.store, h.tid2));

        // Thread 2 phase-2 acquire succeeds with fence_value == 42.
        let (st2_p2, acq2_p2) = h.d3dkmt.d3dkmt_mutex_acquire(
            &D3dkmtMutexAcquireRequest {
                mutex: mtx.global,
                key_value: 1,
                wait_handle: acq2_p1.wait_handle,
                wait_status: 0,
                ..Default::default()
            },
            h.tid2,
            &mut h.procs,
            &h.threads,
            &mut h.store,
            &mut h.sync,
        );
        assert_eq!(st2_p2, STATUS_SUCCESS);
        assert_eq!(acq2_p2.fence_value, 42);

        // Thread 1 is not the owner, so release fails.
        let bad_rel = h.d3dkmt.d3dkmt_mutex_release(
            &D3dkmtMutexReleaseRequest {
                mutex: mtx.global,
                abandon: 0,
                key_value: 0,
                fence_value: 99,
                ..Default::default()
            },
            h.tid1,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
        );
        assert_eq!(bad_rel.unwrap_err(), STATUS_INVALID_PARAMETER);

        // Thread 1 waits on key 2.
        let (st1_wait, acq1_wait) = h.d3dkmt.d3dkmt_mutex_acquire(
            &D3dkmtMutexAcquireRequest {
                mutex: mtx.global,
                key_value: 2,
                wait_handle: 0,
                wait_status: 0,
                ..Default::default()
            },
            h.tid1,
            &mut h.procs,
            &h.threads,
            &mut h.store,
            &mut h.sync,
        );
        assert_eq!(st1_wait, STATUS_PENDING);
        let (wait_obj2, _) =
            resolve_handle(&h.procs, &h.threads, h.tid1, acq1_wait.wait_handle).unwrap();
        assert!(!h.sync.is_signaled(wait_obj2, &h.store, h.tid1));

        // Thread 2 exits while holding mutex -> abandon marks abandoned and wakes waiter.
        let _abandon_wakeups = h
            .d3dkmt
            .abandon_thread_mutexes(h.tid2, &mut h.store, &mut h.sync, &mut h.select);
        assert!(h.sync.is_signaled(wait_obj2, &h.store, h.tid1));

        // Subsequent acquire returns STATUS_ABANDONED (0x80) without granting ownership.
        let (st_ab1, _) = h.d3dkmt.d3dkmt_mutex_acquire(
            &D3dkmtMutexAcquireRequest {
                mutex: mtx.global,
                key_value: 2,
                wait_handle: acq1_wait.wait_handle,
                wait_status: 0,
                ..Default::default()
            },
            h.tid1,
            &mut h.procs,
            &h.threads,
            &mut h.store,
            &mut h.sync,
        );
        assert_eq!(st_ab1, STATUS_ABANDONED);

        let (st_ab2, _) = h.d3dkmt.d3dkmt_mutex_acquire(
            &D3dkmtMutexAcquireRequest {
                mutex: mtx.global,
                key_value: 1,
                wait_handle: 0,
                wait_status: 0,
                ..Default::default()
            },
            h.tid1,
            &mut h.procs,
            &h.threads,
            &mut h.store,
            &mut h.sync,
        );
        assert_eq!(st_ab2, STATUS_ABANDONED);

        // Release on abandoned mutex also returns STATUS_ABANDONED (ownership was NOT granted).
        let rel_ab = h.d3dkmt.d3dkmt_mutex_release(
            &D3dkmtMutexReleaseRequest {
                mutex: mtx.global,
                abandon: 0,
                key_value: 0,
                fence_value: 0,
                ..Default::default()
            },
            h.tid1,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
        );
        assert_eq!(rel_ab.unwrap_err(), STATUS_ABANDONED);
    }

    #[test]
    fn d3dkmt_mutex_last_ref_release_closes_attached_fd_and_share_openif() {
        let mut h = Harness::new();
        let mut completions = CompletionEngine::new();

        // 1. Mutex created with attached unix_fd; grab via acquire, close NT handle, then release.
        let client_fd = 77;
        h.procs
            .get_mut(h.pid)
            .unwrap()
            .push_pending_fd(client_fd, make_pipe_fd());
        let mtx = h
            .d3dkmt
            .d3dkmt_object_create(
                &D3dkmtObjectCreateRequest {
                    r#type: D3DKMT_MUTEX,
                    fd: client_fd,
                    value: 0,
                    ..Default::default()
                },
                b"kmtx-fd",
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
                &mut h.fds,
                &mut h.sync,
            )
            .expect("create mutex with fd");

        let (mtx_obj, _) = resolve_handle(&h.procs, &h.threads, h.tid1, mtx.handle).unwrap();
        let mtx_fd_id = match h.store.get(mtx_obj).unwrap().kind {
            ObjectKind::D3dkmtMutex(idx) => h.d3dkmt.mutexes.get(idx).unwrap().fd_id.unwrap(),
            _ => unreachable!(),
        };
        assert!(h.fds.get_unix_fd(mtx_fd_id).is_some());

        // Acquire holds a kernel ref (`mutex_grab`).
        let (st_acq, _) = h.d3dkmt.d3dkmt_mutex_acquire(
            &D3dkmtMutexAcquireRequest {
                mutex: mtx.global,
                key_value: 0,
                wait_handle: 0,
                wait_status: 0,
                ..Default::default()
            },
            h.tid1,
            &mut h.procs,
            &h.threads,
            &mut h.store,
            &mut h.sync,
        );
        assert_eq!(st_acq, STATUS_SUCCESS);

        // Close handle — mutex stays alive solely because of `mutex_grab`.
        let closed_obj = h.procs.get_mut(h.pid).unwrap().handles.close(mtx.handle).unwrap();
        assert!(h.store.release_from_handle(closed_obj).is_none());

        // Release drops the last ref -> queues mtx.fd_id for deferred close in FdCore.
        let _ = h
            .d3dkmt
            .d3dkmt_mutex_release(
                &D3dkmtMutexReleaseRequest {
                    mutex: mtx.global,
                    abandon: 0,
                    key_value: 0,
                    fence_value: 0,
                    ..Default::default()
                },
                h.tid1,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
            )
            .expect("release last ref");
        assert!(h.fds.get_unix_fd(mtx_fd_id).is_some());
        let _ = h.d3dkmt.close_orphaned_fds(
            &mut h.store,
            &mut h.fds,
            &mut h.sync,
            &mut h.select,
            &mut completions,
        );
        assert!(h.fds.get_unix_fd(mtx_fd_id).is_none());

        // 2. d3dkmt_share_objects preserves empty SD and STATUS_OBJECT_NAME_EXISTS on OBJ_OPENIF.
        let sync_reply = h
            .d3dkmt
            .d3dkmt_object_create(
                &D3dkmtObjectCreateRequest {
                    r#type: D3DKMT_SYNC,
                    fd: -1,
                    value: 0,
                    ..Default::default()
                },
                b"s",
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
                &mut h.fds,
                &mut h.sync,
            )
            .expect("create sync");

        const OBJ_OPENIF: u32 = 0x0000_0080;
        let mut sd_attr = Vec::new();
        let name_u16 = ascii_to_utf16(r"\BaseNamedObjects\SharedSyncOpenIf");
        let dummy_sd = [1u8, 0, 4, 128, 0, 0, 0, 0];
        sd_attr.extend_from_slice(&0u32.to_ne_bytes());
        sd_attr.extend_from_slice(&(OBJ_CASE_INSENSITIVE | OBJ_OPENIF).to_ne_bytes());
        sd_attr.extend_from_slice(&(dummy_sd.len() as u32).to_ne_bytes());
        sd_attr.extend_from_slice(&((name_u16.len() * 2) as u32).to_ne_bytes());
        sd_attr.extend_from_slice(&dummy_sd);
        for ch in name_u16 {
            sd_attr.extend_from_slice(&ch.to_ne_bytes());
        }
        while sd_attr.len() % 4 != 0 {
            sd_attr.push(0);
        }

        let (st_first, rep_first) = h
            .d3dkmt
            .d3dkmt_share_objects(
                &D3dkmtShareObjectsRequest {
                    sync: sync_reply.global,
                    access: 0x001F_0003,
                    ..Default::default()
                },
                &sd_attr,
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
                &h.ns,
            )
            .expect("create shared sync with dummy sd");
        assert_eq!(st_first, STATUS_SUCCESS);
        let (shared_obj, _) =
            resolve_handle(&h.procs, &h.threads, h.tid1, rep_first.handle).unwrap();
        assert!(h.store.get(shared_obj).unwrap().sd.is_empty());

        let (st_second, rep_second) = h
            .d3dkmt
            .d3dkmt_share_objects(
                &D3dkmtShareObjectsRequest {
                    sync: sync_reply.global,
                    access: 0x001F_0003,
                    ..Default::default()
                },
                &sd_attr,
                h.tid1,
                &mut h.procs,
                &h.threads,
                &mut h.store,
                &h.ns,
            )
            .expect("open existing shared sync via OBJ_OPENIF");
        assert_eq!(st_second, STATUS_OBJECT_NAME_EXISTS);
        let (shared_obj2, _) =
            resolve_handle(&h.procs, &h.threads, h.tid1, rep_second.handle).unwrap();
        assert_eq!(shared_obj2, shared_obj);
    }
}
