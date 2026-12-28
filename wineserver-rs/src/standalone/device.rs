use std::collections::{HashMap, VecDeque};

use crate::protocol::{
    CreateDeviceManagerRequest, CreateDeviceRequest, DeleteDeviceRequest,
    GetKernelObjectHandleRequest, GetKernelObjectPtrRequest, GetNextDeviceRequestReply,
    GetNextDeviceRequestRequest, GrabKernelObjectRequest, HANDLE_FLAG_INHERIT, IrpParams,
    IrpParamsCancel, IrpParamsClose, IrpParamsCreate, IrpParamsFlush, IrpParamsFree,
    IrpParamsIoctl, IrpParamsRead, IrpParamsVolume, IrpParamsWrite, IrpType, OBJ_INHERIT,
    ReleaseKernelObjectRequest, STATUS_BUFFER_OVERFLOW, STATUS_CANCELLED,
    STATUS_INVALID_HANDLE, STATUS_NO_MEMORY, STATUS_PENDING, SetIrpResultRequest,
    SetKernelObjectPtrRequest,
};
use crate::standalone::async_io::{AsyncEngine, AsyncId, IosbId};
use crate::standalone::completion::CompletionEngine;
use crate::standalone::fd::{FD_TYPE_DEVICE, FdCore, FdId, FdOwner};
use crate::standalone::namespace::Namespace;
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};
use crate::standalone::process::{ProcessTable, Slab, resolve_handle};
use crate::standalone::select::{SelectEngine, WaitWakeup};
use crate::standalone::sync::{InprocSyncHandle, NamedSlot, SyncEngine, prepare_named_slot};
use crate::standalone::thread::ThreadTable;

pub const STATUS_FILE_DELETED: u32 = 0xC000_0123;

pub type DeviceManagerId = usize;
pub type DeviceId = usize;
pub type DeviceFileId = usize;
pub type IrpId = usize;

/// Wine C v932 objects implementing `get_kernel_obj_list` (`server/{change,device,event,file,process,thread,token}.c`).
#[inline]
pub fn supports_kernel_object(kind: &ObjectKind) -> bool {
    matches!(
        kind,
        ObjectKind::Dir(_)
            | ObjectKind::Device(_)
            | ObjectKind::DeviceFile(_)
            | ObjectKind::Event(_)
            | ObjectKind::File(_)
            | ObjectKind::Process(_)
            | ObjectKind::Thread(_)
            | ObjectKind::Token(_)
    )
}

#[derive(Debug, Copy, Clone)]
struct KernelObjectEntry {
    user_ptr: u64,
    obj: ObjectId,
    owned: bool,
}

struct IrpCall {
    obj: ObjectId,
    file_idx: Option<DeviceFileId>,
    file_obj: Option<ObjectId>,
    thread_tid: Option<u32>,
    async_id: Option<AsyncId>,
    async_obj: Option<ObjectId>,
    iosb_id: Option<IosbId>,
    out_size: u32,
    params: IrpParams,
    canceled: bool,
    user_ptr: u64,
    in_mgr_queue: bool,
    in_dev_queue: bool,
}

struct DeviceManager {
    obj: ObjectId,
    sync: Option<InprocSyncHandle>,
    devices: Vec<DeviceId>,
    requests: VecDeque<IrpId>,
    current_call: Option<IrpId>,
    kernel_objects: HashMap<u64, KernelObjectEntry>,
}

struct Device {
    obj: ObjectId,
    manager_idx: Option<DeviceManagerId>,
    unix_path: Option<Vec<u8>>,
    files: Vec<DeviceFileId>,
}

struct DeviceFile {
    obj: ObjectId,
    device_idx: DeviceId,
    device_obj: ObjectId,
    fd_id: FdId,
    closed: bool,
    requests: VecDeque<IrpId>,
}

/// Request kind passed to `DeviceEngine::queue_device_irp`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum DeviceIrpKind {
    Read { pos: u64, out_size: u32 },
    Write { pos: u64 },
    Flush,
    Ioctl { code: u32, out_size: u32 },
    Volume { info_class: u32, out_size: u32 },
}

/// Output of `get_next_device_request`.
pub struct NextDeviceRequest {
    pub reply: GetNextDeviceRequestReply,
    pub payload: Vec<u8>,
    pub wakeups: Vec<WaitWakeup>,
}

/// Error from `get_next_device_request`, preserving wakeups emitted while finishing
/// the previous call and overflow metadata (`server/device.c:1007-1022`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextDeviceRequestError {
    pub status: u32,
    pub in_size: u32,
    pub client_tid: u32,
    pub client_thread: u64,
    pub wakeups: Vec<WaitWakeup>,
}

impl NextDeviceRequestError {
    fn simple(status: u32, wakeups: Vec<WaitWakeup>) -> Self {
        Self {
            status,
            in_size: 0,
            client_tid: 0,
            client_thread: 0,
            wakeups,
        }
    }
}

/// Standalone kernel device manager & IRP broker matching Wine C v932 `server/device.c`.
pub struct DeviceEngine {
    managers: Slab<DeviceManager>,
    devices: Slab<Device>,
    files: Slab<DeviceFile>,
    irps: Slab<IrpCall>,
    /// Reverse index matching `obj->ops->get_kernel_obj_list(obj)`.
    obj_kernel_map: HashMap<ObjectId, Vec<(DeviceManagerId, u64)>>,
}

impl Default for DeviceEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn decode_utf16_bytes(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&b| u16::from_ne_bytes(b))
        .collect()
}

fn manager_idx_from_obj(store: &ObjectStore, obj: ObjectId) -> Result<DeviceManagerId, u32> {
    let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    match hdr.kind {
        ObjectKind::DeviceManager(idx) => Ok(idx),
        _ => Err(STATUS_INVALID_HANDLE),
    }
}

fn irp_idx_from_obj(store: &ObjectStore, obj: ObjectId) -> Result<IrpId, u32> {
    let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    match hdr.kind {
        ObjectKind::IrpCall(idx) => Ok(idx),
        _ => Err(STATUS_INVALID_HANDLE),
    }
}

fn device_idx_from_obj(store: &ObjectStore, obj: ObjectId) -> Result<DeviceId, u32> {
    let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    match hdr.kind {
        ObjectKind::Device(idx) => Ok(idx),
        _ => Err(STATUS_INVALID_HANDLE),
    }
}

fn file_idx_from_obj(store: &ObjectStore, obj: ObjectId) -> Result<DeviceFileId, u32> {
    let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    match hdr.kind {
        ObjectKind::DeviceFile(idx) => Ok(idx),
        _ => Err(STATUS_INVALID_HANDLE),
    }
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

fn close_handle_in_proc(
    procs: &mut ProcessTable,
    pid: u32,
    handle: u32,
) -> Option<ObjectId> {
    if handle == 0 {
        return None;
    }
    let closed_obj = procs.get_mut(pid)?.handles.close(handle).ok()?;
    Some(closed_obj)
}

#[inline]
fn irp_type(params: &IrpParams) -> Option<IrpType> {
    // Safety: `type` is the common leading i32 tag in every variant of `IrpParams`.
    IrpType::from_i32(unsafe { params.r#type })
}

impl DeviceEngine {
    pub fn new() -> Self {
        Self {
            managers: Slab::default(),
            devices: Slab::default(),
            files: Slab::default(),
            irps: Slab::default(),
            obj_kernel_map: HashMap::new(),
        }
    }

    pub fn device_file_fd(&self, file_idx: DeviceFileId) -> Option<FdId> {
        self.files.get(file_idx).map(|f| f.fd_id)
    }

    pub fn device_manager_obj(&self, mgr_idx: DeviceManagerId) -> Option<ObjectId> {
        self.managers.get(mgr_idx).map(|m| m.obj)
    }

    pub fn manager_inproc_sync(&self, idx: DeviceManagerId) -> Option<&InprocSyncHandle> {
        self.managers.get(idx).and_then(|m| m.sync.as_ref())
    }

    fn resolve_manager(
        &self,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
        cur_tid: u32,
        handle: u32,
    ) -> Result<DeviceManagerId, u32> {
        let (obj, _) = resolve_handle(procs, threads, cur_tid, handle)?;
        manager_idx_from_obj(store, obj)
    }

    fn signal_manager(
        &self,
        mgr_idx: DeviceManagerId,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(mgr) = self.managers.get(mgr_idx) else {
            return Vec::new();
        };
        if let Some(h) = &mgr.sync {
            sync.signal_inproc(h);
        }
        select.mark_object_signaled(mgr.obj, store, sync)
    }

    fn reset_manager(
        &self,
        mgr_idx: DeviceManagerId,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) {
        let Some(mgr) = self.managers.get(mgr_idx) else {
            return;
        };
        if let Some(h) = &mgr.sync {
            sync.reset_inproc(h);
        }
        select.clear_object_signaled(mgr.obj);
    }

    fn get_kernel_ptr_inner(&self, mgr_idx: DeviceManagerId, obj: ObjectId) -> u64 {
        let Some(entries) = self.obj_kernel_map.get(&obj) else {
            return 0;
        };
        entries
            .iter()
            .find(|(m, _)| *m == mgr_idx)
            .map(|(_, ptr)| *ptr)
            .unwrap_or(0)
    }

    fn set_kernel_ptr_inner(
        &mut self,
        mgr_idx: DeviceManagerId,
        store: &ObjectStore,
        obj: ObjectId,
        user_ptr: u64,
    ) -> Result<(), u32> {
        let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
        if !supports_kernel_object(&hdr.kind) {
            return Err(STATUS_INVALID_HANDLE);
        }
        let mgr = self.managers.get_mut(mgr_idx).ok_or(STATUS_INVALID_HANDLE)?;
        if mgr.kernel_objects.contains_key(&user_ptr) {
            return Err(STATUS_INVALID_HANDLE);
        }
        mgr.kernel_objects.insert(
            user_ptr,
            KernelObjectEntry {
                user_ptr,
                obj,
                owned: false,
            },
        );
        self.obj_kernel_map
            .entry(obj)
            .or_default()
            .push((mgr_idx, user_ptr));
        Ok(())
    }

    fn grab_kernel_obj_inner(
        &mut self,
        mgr_idx: DeviceManagerId,
        user_ptr: u64,
        store: &mut ObjectStore,
    ) -> Result<(), u32> {
        let mgr = self.managers.get_mut(mgr_idx).ok_or(STATUS_INVALID_HANDLE)?;
        let entry = mgr
            .kernel_objects
            .get_mut(&user_ptr)
            .ok_or(STATUS_INVALID_HANDLE)?;
        if entry.owned {
            return Err(STATUS_INVALID_HANDLE);
        }
        entry.owned = true;
        store.grab(entry.obj);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn release_kernel_obj_inner(
        &mut self,
        mgr_idx: DeviceManagerId,
        user_ptr: u64,
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<Vec<WaitWakeup>, u32> {
        let obj = {
            let mgr = self.managers.get_mut(mgr_idx).ok_or(STATUS_INVALID_HANDLE)?;
            let entry = mgr
                .kernel_objects
                .get_mut(&user_ptr)
                .ok_or(STATUS_INVALID_HANDLE)?;
            if !entry.owned {
                return Err(STATUS_INVALID_HANDLE);
            }
            entry.owned = false;
            entry.obj
        };
        Ok(self.release_obj_ref(
            obj,
            store,
            ns,
            fds,
            sync,
            select,
            asyncs,
            completions,
            procs,
            threads,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn destroy_released_obj(
        &mut self,
        obj: ObjectId,
        removed: crate::standalone::object::ObjectHeader,
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        match removed.kind {
            ObjectKind::IrpCall(irp_idx) => {
                wakeups.extend(self.destroy_irp_object(
                    irp_idx,
                    store,
                    ns,
                    fds,
                    sync,
                    select,
                    asyncs,
                    completions,
                    procs,
                    threads,
                ));
            }
            ObjectKind::DeviceFile(file_idx) => {
                wakeups.extend(self.destroy_device_file_object(
                    file_idx,
                    store,
                    ns,
                    fds,
                    sync,
                    select,
                    asyncs,
                    completions,
                    procs,
                    threads,
                ));
            }
            ObjectKind::Device(dev_idx) => {
                self.destroy_device_object(dev_idx);
            }
            ObjectKind::DeviceManager(mgr_idx) => {
                wakeups.extend(self.cleanup_device_manager(
                    mgr_idx,
                    store,
                    ns,
                    fds,
                    sync,
                    select,
                    asyncs,
                    completions,
                    procs,
                    threads,
                ));
            }
            ObjectKind::Async(_) => {
                // Should normally go through `release_async_obj_ref`; handle cleanly.
                let ObjectKind::Async(idx) = removed.kind else {
                    unreachable!()
                };
                select.clear_object_signaled(obj);
                for dep in asyncs.destroy_async_object(idx, sync) {
                    if let Some(dep_rm) = store.release(dep) {
                        match dep_rm.kind {
                            ObjectKind::Iosb(iosb_idx) => asyncs.destroy_iosb_object(iosb_idx),
                            ObjectKind::IoCompletion(port_idx) => {
                                select.clear_object_signaled(dep);
                                completions.destroy_completion_object(port_idx, sync);
                            }
                            ObjectKind::Event(_)
                            | ObjectKind::KeyedEvent(_)
                            | ObjectKind::Mutex(_)
                            | ObjectKind::Semaphore(_)
                            | ObjectKind::Timer(_) => sync.destroy_object(&dep_rm.kind),
                            _ => {}
                        }
                    }
                }
            }
            ObjectKind::Event(_)
            | ObjectKind::KeyedEvent(_)
            | ObjectKind::Mutex(_)
            | ObjectKind::Semaphore(_)
            | ObjectKind::Timer(_) => sync.destroy_object(&removed.kind),
            _ => {}
        }
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    fn release_obj_ref(
        &mut self,
        obj: ObjectId,
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let Some(removed) = store.release(obj) else {
            return Vec::new();
        };
        self.destroy_released_obj(
            obj,
            removed,
            store,
            ns,
            fds,
            sync,
            select,
            asyncs,
            completions,
            procs,
            threads,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn release_handle_obj_ref(
        &mut self,
        obj: ObjectId,
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let Some(removed) = store.release_from_handle(obj) else {
            return Vec::new();
        };
        self.destroy_released_obj(
            obj,
            removed,
            store,
            ns,
            fds,
            sync,
            select,
            asyncs,
            completions,
            procs,
            threads,
        )
    }

    fn create_irp_inner(
        &mut self,
        file_idx: Option<DeviceFileId>,
        params: IrpParams,
        async_info: Option<(AsyncId, ObjectId, IosbId, u32)>,
        store: &mut ObjectStore,
    ) -> Result<(IrpId, ObjectId), u32> {
        let file_obj = if let Some(fidx) = file_idx {
            let f = self.files.get(fidx).ok_or(STATUS_INVALID_HANDLE)?;
            let dev = self.devices.get(f.device_idx).ok_or(STATUS_FILE_DELETED)?;
            if dev.manager_idx.is_none() {
                return Err(STATUS_FILE_DELETED);
            }
            store.grab(f.obj);
            Some(f.obj)
        } else {
            None
        };

        let (async_id, iosb_id, out_size) = match async_info {
            Some((aid, _aobj, iid, osz)) => (Some(aid), Some(iid), osz),
            None => (None, None, 0),
        };

        let irp_idx = self.irps.insert(IrpCall {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            file_idx,
            file_obj,
            thread_tid: None,
            async_id,
            async_obj: None,
            iosb_id,
            out_size,
            params,
            canceled: false,
            user_ptr: 0,
            in_mgr_queue: false,
            in_dev_queue: false,
        });
        let irp_obj = store.insert(
            ObjectKind::IrpCall(irp_idx),
            ObjectTypeId::Type,
            false,
            Vec::new(),
        );
        if let Some(irp) = self.irps.get_mut(irp_idx) {
            irp.obj = irp_obj;
        }
        Ok((irp_idx, irp_obj))
    }

    fn add_irp_to_queue(
        &mut self,
        mgr_idx: DeviceManagerId,
        irp_idx: IrpId,
        thread_tid: Option<u32>,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let (_irp_obj, file_idx) = {
            let Some(irp) = self.irps.get_mut(irp_idx) else {
                return Vec::new();
            };
            store.grab(irp.obj); // queue reference
            irp.thread_tid = thread_tid;
            irp.in_mgr_queue = true;
            if irp.file_idx.is_some() {
                irp.in_dev_queue = true;
            }
            (irp.obj, irp.file_idx)
        };
        if let Some(fidx) = file_idx
            && let Some(file) = self.files.get_mut(fidx)
        {
            file.requests.push_back(irp_idx);
        }
        let become_non_empty = if let Some(mgr) = self.managers.get_mut(mgr_idx) {
            let was_empty = mgr.requests.is_empty();
            mgr.requests.push_back(irp_idx);
            was_empty
        } else {
            false
        };
        if become_non_empty {
            self.signal_manager(mgr_idx, store, sync, select)
        } else {
            Vec::new()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn set_irp_result_inner(
        &mut self,
        irp_idx: IrpId,
        status: u32,
        out_data: &[u8],
        result: u32,
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let (irp_obj, file_idx, file_obj, async_pair, out_size, was_in_dev) = {
            let Some(irp) = self.irps.get_mut(irp_idx) else {
                return wakeups;
            };
            let Some(fobj) = irp.file_obj.take() else {
                return wakeups; // already finished
            };
            let fidx = irp.file_idx.take();
            let was_in_dev = irp.in_dev_queue;
            irp.in_dev_queue = false;
            let async_pair = irp.async_id.take().zip(irp.async_obj.take());
            (irp.obj, fidx, fobj, async_pair, irp.out_size, was_in_dev)
        };

        if was_in_dev
            && let Some(fidx) = file_idx
            && let Some(file) = self.files.get_mut(fidx)
        {
            file.requests.retain(|&id| id != irp_idx);
        }

        if let Some((aid, aobj)) = async_pair {
            let copy_len = out_data.len().min(out_size as usize);
            let payload = out_data[..copy_len].to_vec();
            wakeups.extend(asyncs.terminate_async(
                aid,
                status,
                result,
                Some(payload),
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
            if !asyncs.handoff_result_ref(aid) {
                asyncs.release_async_obj_ref(aobj, store, sync, select, completions);
            }
        }

        // Release the queue ref (if not already dropped by device_file_destroy) and file ref.
        wakeups.extend(self.release_obj_ref(
            irp_obj,
            store,
            ns,
            fds,
            sync,
            select,
            asyncs,
            completions,
            procs,
            threads,
        ));
        wakeups.extend(self.release_obj_ref(
            file_obj,
            store,
            ns,
            fds,
            sync,
            select,
            asyncs,
            completions,
            procs,
            threads,
        ));
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    fn cancel_irp_call(
        &mut self,
        irp_idx: IrpId,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let (user_ptr, file_idx) = {
            let Some(irp) = self.irps.get_mut(irp_idx) else {
                return Vec::new();
            };
            irp.canceled = true;
            if irp.user_ptr == 0 {
                return Vec::new();
            }
            (irp.user_ptr, irp.file_idx)
        };
        let Some(fidx) = file_idx else {
            return Vec::new();
        };
        let Some(mgr_idx) = self
            .files
            .get(fidx)
            .and_then(|f| self.devices.get(f.device_idx))
            .and_then(|d| d.manager_idx)
        else {
            return Vec::new();
        };
        let mut params = IrpParams::default();
        params.cancel = IrpParamsCancel {
            r#type: IrpType::Cancel as i32,
            __pad: 0,
            irp: user_ptr,
        };
        let Ok((cancel_idx, cancel_obj)) = self.create_irp_inner(None, params, None, store) else {
            return Vec::new();
        };
        let wakeups = self.add_irp_to_queue(mgr_idx, cancel_idx, None, store, sync, select);
        // Drop local creator ref; manager queue owns the remaining ref.
        let _ = store.release(cancel_obj);
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    fn delete_file_inner(
        &mut self,
        file_idx: DeviceFileId,
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let Some((file_obj, mgr_idx)) = self.files.get(file_idx).map(|f| {
            let mgr = self.devices.get(f.device_idx).and_then(|d| d.manager_idx);
            (f.obj, mgr)
        }) else {
            return wakeups;
        };
        let Some(mgr_idx) = mgr_idx else {
            return wakeups;
        };
        store.grab(file_obj); // pending requests may hold the only ref to file

        loop {
            let next_irp = self
                .files
                .get(file_idx)
                .and_then(|f| f.requests.front().copied());
            let Some(irp_idx) = next_irp else {
                break;
            };
            if let Some(irp) = self.irps.get_mut(irp_idx)
                && irp.in_mgr_queue
            {
                irp.in_mgr_queue = false;
                if let Some(mgr) = self.managers.get_mut(mgr_idx) {
                    mgr.requests.retain(|&id| id != irp_idx);
                }
            }
            wakeups.extend(self.set_irp_result_inner(
                irp_idx,
                STATUS_FILE_DELETED,
                &[],
                0,
                store,
                ns,
                fds,
                sync,
                select,
                asyncs,
                completions,
                procs,
                threads,
            ));
        }

        if self
            .managers
            .get(mgr_idx)
            .is_some_and(|m| m.requests.is_empty())
        {
            self.reset_manager(mgr_idx, sync, select);
        }
        wakeups.extend(self.release_obj_ref(
            file_obj,
            store,
            ns,
            fds,
            sync,
            select,
            asyncs,
            completions,
            procs,
            threads,
        ));
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    fn delete_device_inner(
        &mut self,
        dev_idx: DeviceId,
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let (dev_obj, mgr_idx, file_ids) = {
            let Some(dev) = self.devices.get(dev_idx) else {
                return wakeups;
            };
            let Some(mgr_idx) = dev.manager_idx else {
                return wakeups; // already deleted
            };
            (dev.obj, mgr_idx, dev.files.clone())
        };

        for fidx in file_ids {
            wakeups.extend(self.delete_file_inner(
                fidx,
                store,
                ns,
                fds,
                sync,
                select,
                asyncs,
                completions,
                procs,
                threads,
            ));
        }

        ns.unlink_named(store, dev_obj);
        if let Some(mgr) = self.managers.get_mut(mgr_idx) {
            mgr.devices.retain(|&id| id != dev_idx);
        }
        if let Some(dev) = self.devices.get_mut(dev_idx) {
            dev.manager_idx = None;
        }
        wakeups.extend(self.release_obj_ref(
            dev_obj,
            store,
            ns,
            fds,
            sync,
            select,
            asyncs,
            completions,
            procs,
            threads,
        ));
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    fn destroy_irp_object(
        &mut self,
        irp_idx: IrpId,
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let Some(irp) = self.irps.remove(irp_idx) else {
            return wakeups;
        };
        if let Some(aobj) = irp.async_obj {
            if let Some(aid) = irp.async_id {
                wakeups.extend(asyncs.terminate_async(
                    aid,
                    STATUS_CANCELLED,
                    0,
                    None,
                    store,
                    sync,
                    select,
                    completions,
                    procs,
                    threads,
                ));
                if !asyncs.handoff_result_ref(aid) {
                    asyncs.release_async_obj_ref(aobj, store, sync, select, completions);
                }
            } else {
                asyncs.release_async_obj_ref(aobj, store, sync, select, completions);
            }
        }
        if let Some(fobj) = irp.file_obj {
            wakeups.extend(self.release_obj_ref(
                fobj,
                store,
                ns,
                fds,
                sync,
                select,
                asyncs,
                completions,
                procs,
                threads,
            ));
        }
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    fn destroy_device_file_object(
        &mut self,
        file_idx: DeviceFileId,
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let Some(file) = self.files.remove(file_idx) else {
            return wakeups;
        };
        for irp_idx in file.requests {
            let irp_obj = if let Some(irp) = self.irps.get_mut(irp_idx) {
                irp.in_dev_queue = false;
                Some(irp.obj)
            } else {
                None
            };
            if let Some(iobj) = irp_obj {
                wakeups.extend(self.release_obj_ref(
                    iobj,
                    store,
                    ns,
                    fds,
                    sync,
                    select,
                    asyncs,
                    completions,
                    procs,
                    threads,
                ));
            }
        }
        let _ = fds.close_fd(file.fd_id, None, store, sync, select, completions);
        if let Some(dev) = self.devices.get_mut(file.device_idx) {
            dev.files.retain(|&id| id != file_idx);
        }
        wakeups.extend(self.release_obj_ref(
            file.device_obj,
            store,
            ns,
            fds,
            sync,
            select,
            asyncs,
            completions,
            procs,
            threads,
        ));
        wakeups
    }

    fn destroy_device_object(&mut self, dev_idx: DeviceId) {
        let Some(dev) = self.devices.remove(dev_idx) else {
            return;
        };
        if let Some(mgr_idx) = dev.manager_idx
            && let Some(mgr) = self.managers.get_mut(mgr_idx)
        {
            mgr.devices.retain(|&id| id != dev_idx);
        }
    }

    // -----------------------------------------------------------------------
    // 10 Wine C v932 `server/device.c` handlers + open/queue/cancel/cleanup
    // -----------------------------------------------------------------------

    /// `DECL_HANDLER(create_device_manager)`
    #[allow(clippy::too_many_arguments)]
    pub fn create_device_manager(
        &mut self,
        req: &CreateDeviceManagerRequest,
        store: &mut ObjectStore,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        sync: &mut SyncEngine,
        cur_tid: u32,
    ) -> Result<u32, u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let mgr_sync = sync.create_internal_sync(true, false);
        let mgr_idx = self.managers.insert(DeviceManager {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            sync: mgr_sync,
            devices: Vec::new(),
            requests: VecDeque::new(),
            current_call: None,
            kernel_objects: HashMap::new(),
        });
        let mgr_obj = store.insert(
            ObjectKind::DeviceManager(mgr_idx),
            ObjectTypeId::Type,
            false,
            Vec::new(),
        );
        if let Some(mgr) = self.managers.get_mut(mgr_idx) {
            mgr.obj = mgr_obj;
        }
        let flags = if (req.attributes & OBJ_INHERIT) != 0 {
            HANDLE_FLAG_INHERIT
        } else {
            0
        };
        let mapped = ObjectTypeId::Type.map_access(req.access);
        let handle = match alloc_handle_in_proc(procs, store, cur_pid, mgr_obj, mapped, flags) {
            Ok(h) => h,
            Err(e) => {
                if let Some(mgr) = self.managers.remove(mgr_idx)
                    && let Some(h) = mgr.sync
                {
                    sync.destroy_inproc_sync(h);
                }
                let _ = store.release(mgr_obj);
                return Err(e);
            }
        };
        // Drop creator's local reference; handle table owns the object now.
        let _ = store.release(mgr_obj);
        Ok(handle)
    }

    /// `DECL_HANDLER(create_device)`
    #[allow(clippy::too_many_arguments)]
    pub fn create_device(
        &mut self,
        req: &CreateDeviceRequest,
        name_bytes: &[u8],
        store: &mut ObjectStore,
        ns: &Namespace,
        procs: &ProcessTable,
        threads: &ThreadTable,
        cur_tid: u32,
    ) -> Result<ObjectId, u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let mgr_idx = self.resolve_manager(store, procs, threads, cur_tid, req.manager)?;
        let name = decode_utf16_bytes(name_bytes);
        let slot = {
            let cur_proc = procs.get(cur_pid).ok_or(STATUS_INVALID_HANDLE)?;
            prepare_named_slot(
                store,
                ns,
                &cur_proc.handles,
                req.rootdir,
                0,
                &name,
                ObjectTypeId::Device,
            )?
        };
        let NamedSlot::New {
            parent_dir,
            leaf,
            case_insensitive,
        } = slot
        else {
            return match slot {
                NamedSlot::Existing(_) => Err(crate::protocol::STATUS_OBJECT_NAME_COLLISION),
                NamedSlot::Unnamed => self.create_device_unnamed(mgr_idx, req.user_ptr, store),
                NamedSlot::New { .. } => unreachable!(),
            };
        };

        let dev_idx = self.devices.insert(Device {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            manager_idx: Some(mgr_idx),
            unix_path: None,
            files: Vec::new(),
        });
        let dev_obj = store.insert(
            ObjectKind::Device(dev_idx),
            ObjectTypeId::Device,
            false,
            Vec::new(),
        );
        if let Some(dev) = self.devices.get_mut(dev_idx) {
            dev.obj = dev_obj;
        }
        if let Err(e) = ns.insert_named(store, parent_dir, leaf, dev_obj, case_insensitive) {
            self.devices.remove(dev_idx);
            let _ = store.release(dev_obj);
            return Err(e);
        }
        // Manager device list owns a reference (`device.c:734`).
        store.grab(dev_obj);
        if let Some(mgr) = self.managers.get_mut(mgr_idx) {
            mgr.devices.push(dev_idx);
        }
        if self
            .set_kernel_ptr_inner(mgr_idx, store, dev_obj, req.user_ptr)
            .is_err()
        {
            let _ = store.release(dev_obj);
            return Err(STATUS_NO_MEMORY);
        }
        let _ = self.grab_kernel_obj_inner(mgr_idx, req.user_ptr, store);
        let _ = store.release(dev_obj); // drop local creator ref
        Ok(dev_obj)
    }

    fn create_device_unnamed(
        &mut self,
        mgr_idx: DeviceManagerId,
        user_ptr: u64,
        store: &mut ObjectStore,
    ) -> Result<ObjectId, u32> {
        let dev_idx = self.devices.insert(Device {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            manager_idx: Some(mgr_idx),
            unix_path: None,
            files: Vec::new(),
        });
        let dev_obj = store.insert(
            ObjectKind::Device(dev_idx),
            ObjectTypeId::Device,
            false,
            Vec::new(),
        );
        if let Some(dev) = self.devices.get_mut(dev_idx) {
            dev.obj = dev_obj;
        }
        store.grab(dev_obj);
        if let Some(mgr) = self.managers.get_mut(mgr_idx) {
            mgr.devices.push(dev_idx);
        }
        if self
            .set_kernel_ptr_inner(mgr_idx, store, dev_obj, user_ptr)
            .is_err()
        {
            let _ = store.release(dev_obj);
            return Err(STATUS_NO_MEMORY);
        }
        let _ = self.grab_kernel_obj_inner(mgr_idx, user_ptr, store);
        let _ = store.release(dev_obj);
        Ok(dev_obj)
    }

    /// Creates a named Unix-backed device with no manager (`server/device.c:create_unix_device`).
    pub fn create_unix_device(
        &mut self,
        parent_dir: ObjectId,
        name: Vec<u16>,
        unix_path: Vec<u8>,
        store: &mut ObjectStore,
        ns: &Namespace,
    ) -> Result<ObjectId, u32> {
        let dev_idx = self.devices.insert(Device {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            manager_idx: None,
            unix_path: Some(unix_path),
            files: Vec::new(),
        });
        let dev_obj = store.insert(
            ObjectKind::Device(dev_idx),
            ObjectTypeId::Device,
            false,
            Vec::new(),
        );
        if let Some(dev) = self.devices.get_mut(dev_idx) {
            dev.obj = dev_obj;
        }
        if let Err(e) = ns.insert_named(store, parent_dir, name, dev_obj, true) {
            self.devices.remove(dev_idx);
            let _ = store.release(dev_obj);
            return Err(e);
        }
        Ok(dev_obj)
    }

    /// `DECL_HANDLER(delete_device)`
    #[allow(clippy::too_many_arguments)]
    pub fn delete_device(
        &mut self,
        req: &DeleteDeviceRequest,
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        cur_tid: u32,
    ) -> Result<Vec<WaitWakeup>, u32> {
        let mgr_idx = self.resolve_manager(store, procs, threads, cur_tid, req.manager)?;
        let dev_obj = self
            .managers
            .get(mgr_idx)
            .and_then(|m| m.kernel_objects.get(&req.device))
            .map(|e| e.obj)
            .ok_or(STATUS_INVALID_HANDLE)?;
        let dev_idx = device_idx_from_obj(store, dev_obj)?;
        store.grab(dev_obj);
        let mut wakeups = self.delete_device_inner(
            dev_idx,
            store,
            ns,
            fds,
            sync,
            select,
            asyncs,
            completions,
            procs,
            threads,
        );
        wakeups.extend(self.release_obj_ref(
            dev_obj,
            store,
            ns,
            fds,
            sync,
            select,
            asyncs,
            completions,
            procs,
            threads,
        ));
        Ok(wakeups)
    }

    /// Opens a `DeviceFile` on a `Device` and queues `IrpType::Create` when managed.
    #[allow(clippy::too_many_arguments)]
    pub fn open_device_file(
        &mut self,
        dev_obj: ObjectId,
        access: u32,
        sharing: u32,
        options: u32,
        store: &mut ObjectStore,
        _ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        _asyncs: &mut AsyncEngine,
        _completions: &mut CompletionEngine,
        cur_tid: u32,
    ) -> Result<(ObjectId, Vec<WaitWakeup>), u32> {
        let dev_idx = device_idx_from_obj(store, dev_obj)?;
        let (mgr_idx, _unix_path) = {
            let dev = self.devices.get(dev_idx).ok_or(STATUS_INVALID_HANDLE)?;
            (dev.manager_idx, dev.unix_path.clone())
        };
        let mapped_access = ObjectTypeId::Device.map_access(access);
        let file_idx = self.files.insert(DeviceFile {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            device_idx: dev_idx,
            device_obj: dev_obj,
            fd_id: 0,
            closed: false,
            requests: VecDeque::new(),
        });
        let fd_id = fds.alloc_pseudo_fd(FdOwner::DeviceFile(file_idx), options, sync);
        fds.set_fd_type(fd_id, FD_TYPE_DEVICE);
        fds.allow_caching(fd_id);
        let file_obj = store.insert(
            ObjectKind::DeviceFile(file_idx),
            ObjectTypeId::File,
            false,
            Vec::new(),
        );
        if let Some(f) = self.files.get_mut(file_idx) {
            f.obj = file_obj;
            f.fd_id = fd_id;
        }
        store.grab(dev_obj);
        if let Some(dev) = self.devices.get_mut(dev_idx) {
            dev.files.push(file_idx);
        }

        let mut wakeups = Vec::new();
        if let Some(mgr_idx) = mgr_idx {
            let mut params = IrpParams::default();
            params.create = IrpParamsCreate {
                r#type: IrpType::Create as i32,
                access: mapped_access,
                sharing,
                options,
                device: self.get_kernel_ptr_inner(mgr_idx, dev_obj),
                file: 0,
            };
            if let Ok((irp_idx, irp_obj)) =
                self.create_irp_inner(Some(file_idx), params, None, store)
            {
                wakeups.extend(self.add_irp_to_queue(
                    mgr_idx,
                    irp_idx,
                    Some(cur_tid),
                    store,
                    sync,
                    select,
                ));
                let _ = store.release(irp_obj); // drop creator ref; manager queue owns remaining ref
            }
        }
        Ok((file_obj, wakeups))
    }

    /// Queues an async device IRP (`Read`/`Write`/`Flush`/`Ioctl`/`Volume`).
    #[allow(clippy::too_many_arguments)]
    pub fn queue_device_irp(
        &mut self,
        file_obj: ObjectId,
        kind: DeviceIrpKind,
        async_id: AsyncId,
        async_obj: ObjectId,
        iosb_id: IosbId,
        store: &mut ObjectStore,
        _ns: &Namespace,
        _fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        _completions: &mut CompletionEngine,
        cur_tid: u32,
    ) -> Result<Vec<WaitWakeup>, u32> {
        let file_idx = file_idx_from_obj(store, file_obj)?;
        let mgr_idx = self
            .files
            .get(file_idx)
            .and_then(|f| self.devices.get(f.device_idx))
            .and_then(|d| d.manager_idx)
            .ok_or(STATUS_FILE_DELETED)?;

        let mut params = IrpParams::default();
        let out_size = match kind {
            DeviceIrpKind::Read { pos, out_size } => {
                params.read = IrpParamsRead {
                    r#type: IrpType::Read as i32,
                    key: 0,
                    out_size,
                    __pad: 0,
                    file: 0,
                    pos,
                };
                out_size
            }
            DeviceIrpKind::Write { pos } => {
                params.write = IrpParamsWrite {
                    r#type: IrpType::Write as i32,
                    key: 0,
                    file: 0,
                    pos,
                };
                0
            }
            DeviceIrpKind::Flush => {
                params.flush = IrpParamsFlush {
                    r#type: IrpType::Flush as i32,
                    __pad: 0,
                    file: 0,
                };
                0
            }
            DeviceIrpKind::Ioctl { code, out_size } => {
                params.ioctl = IrpParamsIoctl {
                    r#type: IrpType::Ioctl as i32,
                    code,
                    out_size,
                    __pad: 0,
                    file: 0,
                };
                out_size
            }
            DeviceIrpKind::Volume {
                info_class,
                out_size,
            } => {
                params.volume = IrpParamsVolume {
                    r#type: IrpType::Volume as i32,
                    info_class,
                    out_size,
                    __pad: 0,
                    file: 0,
                };
                out_size
            }
        };

        let (irp_idx, irp_obj) = self.create_irp_inner(
            Some(file_idx),
            params,
            Some((async_id, async_obj, iosb_id, out_size)),
            store,
        )?;
        store.grab(async_obj);
        if let Some(irp) = self.irps.get_mut(irp_idx) {
            irp.async_obj = Some(async_obj);
        }
        if let Some(op) = asyncs.get_mut(async_id) {
            // Wine C `server/async.c`: `async_set_unknown_status()` also clears `direct_result`
            // so `terminate_async` always delivers `APC_ASYNC_IO` when the driver completes the IRP.
            op.unknown_status = true;
            op.direct_result = false;
        }
        let wakeups = self.add_irp_to_queue(mgr_idx, irp_idx, Some(cur_tid), store, sync, select);
        let _ = store.release(irp_obj); // drop creator ref; manager queue owns remaining ref
        Ok(wakeups)
    }

    /// Cancels a pending async IRP on `file_obj` (matches `device_file_cancel_async`).
    #[allow(clippy::too_many_arguments)]
    pub fn cancel_device_async(
        &mut self,
        file_obj: ObjectId,
        async_id: AsyncId,
        store: &mut ObjectStore,
        _ns: &Namespace,
        _fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        _asyncs: &mut AsyncEngine,
        _completions: &mut CompletionEngine,
    ) -> Vec<WaitWakeup> {
        let Ok(file_idx) = file_idx_from_obj(store, file_obj) else {
            return Vec::new();
        };
        let target = self.files.get(file_idx).and_then(|f| {
            f.requests
                .iter()
                .copied()
                .find(|&id| self.irps.get(id).is_some_and(|irp| irp.async_id == Some(async_id)))
        });
        let Some(irp_idx) = target else {
            return Vec::new();
        };
        self.cancel_irp_call(irp_idx, store, sync, select)
    }

    /// Called when a handle to a `DeviceFile` is closed; queues `IrpType::Close` on last handle.
    #[allow(clippy::too_many_arguments)]
    pub fn close_device_file_handle(
        &mut self,
        file_obj: ObjectId,
        handle_count_before_close: u32,
        store: &mut ObjectStore,
        _ns: &Namespace,
        _fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        _asyncs: &mut AsyncEngine,
        _completions: &mut CompletionEngine,
        cur_tid: u32,
    ) -> Vec<WaitWakeup> {
        let Ok(file_idx) = file_idx_from_obj(store, file_obj) else {
            return Vec::new();
        };
        if handle_count_before_close != 1 {
            return Vec::new();
        }
        let mgr_idx = {
            let Some(file) = self.files.get_mut(file_idx) else {
                return Vec::new();
            };
            if file.closed {
                return Vec::new();
            }
            let Some(mgr_idx) = self.devices.get(file.device_idx).and_then(|d| d.manager_idx)
            else {
                return Vec::new();
            };
            file.closed = true;
            mgr_idx
        };
        let mut params = IrpParams::default();
        params.close = IrpParamsClose {
            r#type: IrpType::Close as i32,
            __pad: 0,
            file: 0,
        };
        let Ok((irp_idx, irp_obj)) = self.create_irp_inner(Some(file_idx), params, None, store)
        else {
            return Vec::new();
        };
        let wakeups = self.add_irp_to_queue(mgr_idx, irp_idx, Some(cur_tid), store, sync, select);
        let _ = store.release(irp_obj); // drop creator ref; manager queue owns remaining ref
        wakeups
    }

    /// `DECL_HANDLER(get_next_device_request)`
    #[allow(clippy::too_many_arguments)]
    pub fn get_next_device_request(
        &mut self,
        req: &GetNextDeviceRequestRequest,
        in_data: &[u8],
        max_reply_size: usize,
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        cur_tid: u32,
    ) -> Result<NextDeviceRequest, NextDeviceRequestError> {
        let cur_pid = threads
            .get(cur_tid)
            .map(|t| t.pid)
            .ok_or_else(|| NextDeviceRequestError::simple(STATUS_INVALID_HANDLE, Vec::new()))?;
        let mgr_idx = self
            .resolve_manager(store, procs, threads, cur_tid, req.manager)
            .map_err(|s| NextDeviceRequestError::simple(s, Vec::new()))?;
        let mut wakeups = Vec::new();

        // Step 1: Process result of previous call (`manager->current_call`).
        let prev_irp_idx = self.managers.get_mut(mgr_idx).and_then(|m| m.current_call.take());
        if let Some(prev_idx) = prev_irp_idx {
            let (prev_obj, prev_async, prev_params) = {
                let irp = self.irps.get_mut(prev_idx).expect("current_call must exist");
                irp.user_ptr = req.user_ptr;
                (irp.obj, irp.async_id.zip(irp.async_obj), irp.params)
            };

            if let Some((aid, aobj)) = prev_async {
                if let Some(op) = asyncs.get_mut(aid) {
                    if req.pending != 0 && !op.terminated {
                        op.pending = true;
                    }
                    op.initial_status = req.status;
                    op.unknown_status = false;
                }
                if req.prev != 0 {
                    wakeups.extend(self.set_irp_result_inner(
                        prev_idx,
                        req.iosb_status,
                        in_data,
                        req.result,
                        store,
                        ns,
                        fds,
                        sync,
                        select,
                        asyncs,
                        completions,
                        procs,
                        threads,
                    ));
                } else {
                    // `async_wake_obj` (`server/async.c:396`): wake waiters if non-blocking.
                    let should_wake = asyncs.get(aid).is_some_and(|op| !op.blocking);
                    if should_wake {
                        if let Some(op) = asyncs.get_mut(aid) {
                            op.signaled = true;
                        }
                        wakeups.extend(select.mark_object_signaled(aobj, store, sync));
                    }
                    if self.irps.get(prev_idx).is_some_and(|irp| irp.canceled) {
                        wakeups.extend(self.cancel_irp_call(prev_idx, store, sync, select));
                    }
                }
            } else {
                wakeups.extend(self.set_irp_result_inner(
                    prev_idx,
                    req.status,
                    &[],
                    0,
                    store,
                    ns,
                    fds,
                    sync,
                    select,
                    asyncs,
                    completions,
                    procs,
                    threads,
                ));
            }

            if req.prev != 0
                && let Some(closed_obj) = close_handle_in_proc(procs, cur_pid, req.prev)
            {
                wakeups.extend(self.release_handle_obj_ref(
                    closed_obj,
                    store,
                    ns,
                    fds,
                    sync,
                    select,
                    asyncs,
                    completions,
                    procs,
                    threads,
                ));
            }

            // `free_irp_params`: close temporary Create file handle allocated for the driver.
            if irp_type(&prev_params) == Some(IrpType::Create) {
                let create_h = unsafe { prev_params.create.file };
                if let Some(closed_obj) = close_handle_in_proc(procs, cur_pid, create_h) {
                    wakeups.extend(self.release_handle_obj_ref(
                        closed_obj,
                        store,
                        ns,
                        fds,
                        sync,
                        select,
                        asyncs,
                        completions,
                        procs,
                        threads,
                    ));
                }
            }

            wakeups.extend(self.release_obj_ref(
                prev_obj,
                store,
                ns,
                fds,
                sync,
                select,
                asyncs,
                completions,
                procs,
                threads,
            ));
        }

        // Step 2: Peek head of `manager->requests`.
        let Some(irp_idx) = self.managers.get(mgr_idx).and_then(|m| m.requests.front().copied())
        else {
            return Err(NextDeviceRequestError::simple(STATUS_PENDING, wakeups));
        };

        let (irp_obj, has_file, file_obj, thread_tid, iosb_id, out_size) = {
            let Some(irp) = self.irps.get(irp_idx) else {
                return Err(NextDeviceRequestError::simple(STATUS_INVALID_HANDLE, wakeups));
            };
            // Fallback to `cur_tid` if the originating thread has already exited so
            // `ntoskrnl.exe`'s `open_thread(client_tid)` never gets `STATUS_INVALID_CID`
            // and dereferences a NULL `ETHREAD` (`+0x30`).
            let thread_tid = irp
                .thread_tid
                .filter(|t| threads.get(*t).is_some())
                .unwrap_or(cur_tid);
            (
                irp.obj,
                irp.file_obj.is_some(),
                irp.file_obj,
                thread_tid,
                irp.iosb_id,
                irp.out_size,
            )
        };

        let client_thread = threads
            .get(thread_tid)
            .map(|t| self.get_kernel_ptr_inner(mgr_idx, t.obj))
            .unwrap_or(0);

        let in_size = iosb_id
            .and_then(|iid| asyncs.get_iosb(iid))
            .map(|iosb| iosb.in_data.len())
            .unwrap_or(0);
        if in_size > max_reply_size {
            return Err(NextDeviceRequestError {
                status: STATUS_BUFFER_OVERFLOW,
                in_size: in_size as u32,
                client_tid: thread_tid,
                client_thread,
                wakeups,
            });
        }

        let next_handle = if has_file {
            match alloc_handle_in_proc(procs, store, cur_pid, irp_obj, 0, 0) {
                Ok(h) => h,
                Err(e) => return Err(NextDeviceRequestError::simple(e, wakeups)),
            }
        } else {
            0
        };

        let fill_res = self.fill_irp_params(
            mgr_idx, irp_idx, file_obj, out_size, cur_pid, procs, store,
        );
        let params = match fill_res {
            Ok(p) => p,
            Err(e) => {
                if next_handle != 0
                    && let Some(closed_obj) = close_handle_in_proc(procs, cur_pid, next_handle)
                {
                    wakeups.extend(self.release_handle_obj_ref(
                        closed_obj,
                        store,
                        ns,
                        fds,
                        sync,
                        select,
                        asyncs,
                        completions,
                        procs,
                        threads,
                    ));
                }
                return Err(NextDeviceRequestError::simple(e, wakeups));
            }
        };

        let payload = iosb_id
            .and_then(|iid| asyncs.get_iosb_mut(iid))
            .map(|iosb| std::mem::take(&mut iosb.in_data))
            .unwrap_or_default();

        if let Some(irp) = self.irps.get_mut(irp_idx) {
            irp.in_mgr_queue = false;
        }
        let became_empty = if let Some(mgr) = self.managers.get_mut(mgr_idx) {
            mgr.requests.pop_front();
            // If `irp->file` is set, grab a ref for `current_call` (`device.c:1042`).
            // Otherwise the queue ref transfers directly to `current_call`.
            if has_file {
                store.grab(irp_obj);
            }
            mgr.current_call = Some(irp_idx);
            mgr.requests.is_empty()
        } else {
            false
        };
        if became_empty {
            self.reset_manager(mgr_idx, sync, select);
        }

        let reply = GetNextDeviceRequestReply {
            params,
            next: next_handle,
            client_tid: thread_tid,
            client_thread,
            in_size: in_size as u32,
            ..Default::default()
        };

        Ok(NextDeviceRequest {
            reply,
            payload,
            wakeups,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn fill_irp_params(
        &mut self,
        mgr_idx: DeviceManagerId,
        irp_idx: IrpId,
        file_obj: Option<ObjectId>,
        out_size: u32,
        cur_pid: u32,
        procs: &mut ProcessTable,
        store: &mut ObjectStore,
    ) -> Result<IrpParams, u32> {
        let irp = self.irps.get_mut(irp_idx).ok_or(STATUS_INVALID_HANDLE)?;
        let kind = irp_type(&irp.params).unwrap_or(IrpType::None);
        match kind {
            IrpType::None | IrpType::Free | IrpType::Cancel => {}
            IrpType::Create => {
                let fobj = file_obj.ok_or(STATUS_INVALID_HANDLE)?;
                let access = unsafe { irp.params.create.access };
                let fh = alloc_handle_in_proc(procs, store, cur_pid, fobj, access, 0)?;
                irp.params.create.file = fh;
            }
            IrpType::Close => {
                let ptr = file_obj
                    .map(|fobj| self.get_kernel_ptr_inner(mgr_idx, fobj))
                    .unwrap_or(0);
                let irp = self.irps.get_mut(irp_idx).ok_or(STATUS_INVALID_HANDLE)?;
                irp.params.close.file = ptr;
            }
            IrpType::Read => {
                let ptr = file_obj
                    .map(|fobj| self.get_kernel_ptr_inner(mgr_idx, fobj))
                    .unwrap_or(0);
                let irp = self.irps.get_mut(irp_idx).ok_or(STATUS_INVALID_HANDLE)?;
                irp.params.read.file = ptr;
                irp.params.read.out_size = out_size;
            }
            IrpType::Write => {
                let ptr = file_obj
                    .map(|fobj| self.get_kernel_ptr_inner(mgr_idx, fobj))
                    .unwrap_or(0);
                let irp = self.irps.get_mut(irp_idx).ok_or(STATUS_INVALID_HANDLE)?;
                irp.params.write.file = ptr;
            }
            IrpType::Flush => {
                let ptr = file_obj
                    .map(|fobj| self.get_kernel_ptr_inner(mgr_idx, fobj))
                    .unwrap_or(0);
                let irp = self.irps.get_mut(irp_idx).ok_or(STATUS_INVALID_HANDLE)?;
                irp.params.flush.file = ptr;
            }
            IrpType::Ioctl => {
                let ptr = file_obj
                    .map(|fobj| self.get_kernel_ptr_inner(mgr_idx, fobj))
                    .unwrap_or(0);
                let irp = self.irps.get_mut(irp_idx).ok_or(STATUS_INVALID_HANDLE)?;
                irp.params.ioctl.file = ptr;
                irp.params.ioctl.out_size = out_size;
            }
            IrpType::Volume => {
                let ptr = file_obj
                    .map(|fobj| self.get_kernel_ptr_inner(mgr_idx, fobj))
                    .unwrap_or(0);
                let irp = self.irps.get_mut(irp_idx).ok_or(STATUS_INVALID_HANDLE)?;
                irp.params.volume.file = ptr;
                irp.params.volume.out_size = out_size;
            }
        }
        Ok(self.irps.get(irp_idx).unwrap().params)
    }

    /// `DECL_HANDLER(set_irp_result)`
    #[allow(clippy::too_many_arguments)]
    pub fn set_irp_result(
        &mut self,
        req: &SetIrpResultRequest,
        out_data: &[u8],
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        cur_tid: u32,
    ) -> Result<Vec<WaitWakeup>, u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let (irp_obj, _) = resolve_handle(procs, threads, cur_tid, req.handle)?;
        let irp_idx = irp_idx_from_obj(store, irp_obj)?;
        let mut wakeups = self.set_irp_result_inner(
            irp_idx,
            req.status,
            out_data,
            req.size,
            store,
            ns,
            fds,
            sync,
            select,
            asyncs,
            completions,
            procs,
            threads,
        );
        if let Some(closed_obj) = close_handle_in_proc(procs, cur_pid, req.handle) {
            wakeups.extend(self.release_handle_obj_ref(
                closed_obj,
                store,
                ns,
                fds,
                sync,
                select,
                asyncs,
                completions,
                procs,
                threads,
            ));
        }
        Ok(wakeups)
    }

    /// `DECL_HANDLER(get_kernel_object_ptr)`
    pub fn get_kernel_object_ptr(
        &self,
        req: &GetKernelObjectPtrRequest,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
        cur_tid: u32,
    ) -> Result<u64, u32> {
        let mgr_idx = self.resolve_manager(store, procs, threads, cur_tid, req.manager)?;
        let (obj, _) = resolve_handle(procs, threads, cur_tid, req.handle)?;
        Ok(self.get_kernel_ptr_inner(mgr_idx, obj))
    }

    /// `DECL_HANDLER(set_kernel_object_ptr)`
    pub fn set_kernel_object_ptr(
        &mut self,
        req: &SetKernelObjectPtrRequest,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
        cur_tid: u32,
    ) -> Result<(), u32> {
        let mgr_idx = self.resolve_manager(store, procs, threads, cur_tid, req.manager)?;
        let (obj, _) = resolve_handle(procs, threads, cur_tid, req.handle)?;
        self.set_kernel_ptr_inner(mgr_idx, store, obj, req.user_ptr)
    }

    /// `DECL_HANDLER(grab_kernel_object)`
    pub fn grab_kernel_object(
        &mut self,
        req: &GrabKernelObjectRequest,
        store: &mut ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
        cur_tid: u32,
    ) -> Result<(), u32> {
        let mgr_idx = self.resolve_manager(store, procs, threads, cur_tid, req.manager)?;
        self.grab_kernel_obj_inner(mgr_idx, req.user_ptr, store)
    }

    /// `DECL_HANDLER(release_kernel_object)`
    #[allow(clippy::too_many_arguments)]
    pub fn release_kernel_object(
        &mut self,
        req: &ReleaseKernelObjectRequest,
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        cur_tid: u32,
    ) -> Result<Vec<WaitWakeup>, u32> {
        let mgr_idx = self.resolve_manager(store, procs, threads, cur_tid, req.manager)?;
        self.release_kernel_obj_inner(
            mgr_idx,
            req.user_ptr,
            store,
            ns,
            fds,
            sync,
            select,
            asyncs,
            completions,
            procs,
            threads,
        )
    }

    /// `DECL_HANDLER(get_kernel_object_handle)`
    pub fn get_kernel_object_handle(
        &self,
        req: &GetKernelObjectHandleRequest,
        store: &mut ObjectStore,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        cur_tid: u32,
    ) -> Result<u32, u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let mgr_idx = self.resolve_manager(store, procs, threads, cur_tid, req.manager)?;
        let obj = self
            .managers
            .get(mgr_idx)
            .and_then(|m| m.kernel_objects.get(&req.user_ptr))
            .map(|e| e.obj)
            .ok_or(STATUS_INVALID_HANDLE)?;
        alloc_handle_in_proc(procs, store, cur_pid, obj, req.access, 0)
    }

    /// Notifies all device managers associated with `obj` when `obj` is destroyed (`free_kernel_objects`).
    #[allow(clippy::too_many_arguments)]
    pub fn free_kernel_objects(
        &mut self,
        obj: ObjectId,
        store: &mut ObjectStore,
        _ns: &Namespace,
        _fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        _asyncs: &mut AsyncEngine,
        _completions: &mut CompletionEngine,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let Some(entries) = self.obj_kernel_map.remove(&obj) else {
            return wakeups;
        };
        for (mgr_idx, user_ptr) in entries {
            if let Some(mgr) = self.managers.get_mut(mgr_idx) {
                mgr.kernel_objects.remove(&user_ptr);
            }
            let mut params = IrpParams::default();
            params.free = IrpParamsFree {
                r#type: IrpType::Free as i32,
                __pad: 0,
                obj: user_ptr,
            };
            if let Ok((irp_idx, irp_obj)) = self.create_irp_inner(None, params, None, store) {
                wakeups.extend(self.add_irp_to_queue(mgr_idx, irp_idx, None, store, sync, select));
                let _ = store.release(irp_obj); // drop creator ref; manager queue owns remaining ref
            }
        }
        wakeups
    }

    /// Cleans up a `DeviceManager` when destroyed (`device_manager_destroy`).
    #[allow(clippy::too_many_arguments)]
    pub fn cleanup_device_manager(
        &mut self,
        mgr_idx: DeviceManagerId,
        store: &mut ObjectStore,
        ns: &Namespace,
        fds: &mut FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        asyncs: &mut AsyncEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let Some(mut mgr) = self.managers.remove(mgr_idx) else {
            return wakeups;
        };
        select.clear_object_signaled(mgr.obj);

        if let Some(cur_irp_idx) = mgr.current_call.take()
            && let Some(cur_obj) = self.irps.get(cur_irp_idx).map(|i| i.obj)
        {
            wakeups.extend(self.release_obj_ref(
                cur_obj,
                store,
                ns,
                fds,
                sync,
                select,
                asyncs,
                completions,
                procs,
                threads,
            ));
        }

        let kobjs: Vec<KernelObjectEntry> = mgr.kernel_objects.drain().map(|(_, v)| v).collect();
        for entry in kobjs {
            if let Some(list) = self.obj_kernel_map.get_mut(&entry.obj) {
                list.retain(|&(m, p)| !(m == mgr_idx && p == entry.user_ptr));
                if list.is_empty() {
                    self.obj_kernel_map.remove(&entry.obj);
                }
            }
            if entry.owned {
                wakeups.extend(self.release_obj_ref(
                    entry.obj,
                    store,
                    ns,
                    fds,
                    sync,
                    select,
                    asyncs,
                    completions,
                    procs,
                    threads,
                ));
            }
        }

        // Delete every device owned by this manager (terminates pending IRPs with STATUS_FILE_DELETED).
        for dev_idx in mgr.devices.drain(..) {
            let file_ids = self
                .devices
                .get(dev_idx)
                .map(|d| d.files.clone())
                .unwrap_or_default();
            for fidx in file_ids {
                let irp_ids: Vec<IrpId> = self
                    .files
                    .get(fidx)
                    .map(|f| f.requests.iter().copied().collect())
                    .unwrap_or_default();
                for irp_idx in irp_ids {
                    if let Some(irp) = self.irps.get_mut(irp_idx) {
                        irp.in_mgr_queue = false;
                    }
                    mgr.requests.retain(|&id| id != irp_idx);
                    if let Some(irp_obj) = self.irps.get(irp_idx).map(|i| i.obj) {
                        let (file_obj, async_pair) = if let Some(irp) = self.irps.get_mut(irp_idx) {
                            irp.in_dev_queue = false;
                            irp.file_idx = None;
                            (irp.file_obj.take(), irp.async_id.take().zip(irp.async_obj.take()))
                        } else {
                            (None, None)
                        };
                        if let Some(f) = self.files.get_mut(fidx) {
                            f.requests.retain(|&id| id != irp_idx);
                        }
                        if let Some((aid, aobj)) = async_pair {
                            wakeups.extend(asyncs.terminate_async(
                                aid,
                                STATUS_FILE_DELETED,
                                0,
                                None,
                                store,
                                sync,
                                select,
                                completions,
                                procs,
                                threads,
                            ));
                            if !asyncs.handoff_result_ref(aid) {
                                asyncs.release_async_obj_ref(aobj, store, sync, select, completions);
                            }
                        }
                        wakeups.extend(self.release_obj_ref(
                            irp_obj,
                            store,
                            ns,
                            fds,
                            sync,
                            select,
                            asyncs,
                            completions,
                            procs,
                            threads,
                        ));
                        if let Some(fobj) = file_obj {
                            wakeups.extend(self.release_obj_ref(
                                fobj,
                                store,
                                ns,
                                fds,
                                sync,
                                select,
                                asyncs,
                                completions,
                                procs,
                                threads,
                            ));
                        }
                    }
                }
            }
            if let Some(dev_obj) = self.devices.get_mut(dev_idx).map(|d| {
                d.manager_idx = None;
                d.obj
            }) {
                ns.unlink_named(store, dev_obj);
                wakeups.extend(self.release_obj_ref(
                    dev_obj,
                    store,
                    ns,
                    fds,
                    sync,
                    select,
                    asyncs,
                    completions,
                    procs,
                    threads,
                ));
            }
        }

        // Release remaining non-file IRPs (`Free`, `Cancel`) on manager queue.
        for irp_idx in mgr.requests.drain(..) {
            if let Some(irp_obj) = self.irps.get_mut(irp_idx).map(|i| {
                i.in_mgr_queue = false;
                i.obj
            }) {
                wakeups.extend(self.release_obj_ref(
                    irp_obj,
                    store,
                    ns,
                    fds,
                    sync,
                    select,
                    asyncs,
                    completions,
                    procs,
                    threads,
                ));
            }
        }

        if let Some(h) = mgr.sync {
            sync.destroy_inproc_sync(h);
        }
        wakeups
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        AsyncData, FILE_READ_DATA, FILE_WRITE_DATA, STATUS_CANCELLED, STATUS_SUCCESS,
    };
    use crate::registry::{Registry, ascii_to_utf16};
    use crate::standalone::async_io::AsyncQueueType;
    use crate::standalone::process::ProcessTable;
    use crate::standalone::thread::ThreadTable;
    use crate::standalone::token::TokenStore;

    fn utf16_bytes(s: &str) -> Vec<u8> {
        ascii_to_utf16(s)
            .into_iter()
            .flat_map(u16::to_ne_bytes)
            .collect()
    }

    struct Harness {
        store: ObjectStore,
        ns: Namespace,
        sync: SyncEngine,
        select: SelectEngine,
        fds: FdCore,
        asyncs: AsyncEngine,
        completions: CompletionEngine,
        procs: ProcessTable,
        threads: ThreadTable,
        devices: DeviceEngine,
        pid: u32,
        tid: u32,
    }

    impl Harness {
        fn new() -> Self {
            let mut store = ObjectStore::new();
            let registry = Registry::new_empty();
            let ns = Namespace::init(&mut store, &registry);
            let mut sync = SyncEngine::detect(0, true, true);
            let select = SelectEngine::new();
            let fds = FdCore::new();
            let asyncs = AsyncEngine::new();
            let completions = CompletionEngine::new();
            let mut tokens = TokenStore::new();
            let mut procs = ProcessTable::new(0x8664);
            let mut threads = ThreadTable::new();
            let (pid, proc_obj) =
                procs.create_bootstrap_process(&mut store, &mut sync, &mut tokens, None, 0x8664);
            let (tid, _t_obj) = threads
                .create_bootstrap_thread(&mut procs, &mut store, &mut sync, pid, None, false, false, false)
                .unwrap();
            let _ = proc_obj;
            Self {
                store,
                ns,
                sync,
                select,
                fds,
                asyncs,
                completions,
                procs,
                threads,
                devices: DeviceEngine::new(),
                pid,
                tid,
            }
        }
    }

    #[test]
    fn device_manager_irp_roundtrip_and_kernel_obj_ptrs() {
        let mut h = Harness::new();

        // 1. Create DeviceManager
        let mgr_req = CreateDeviceManagerRequest {
            access: 0x001F_0003,
            attributes: 0,
            ..Default::default()
        };
        let mgr_h = h
            .devices
            .create_device_manager(&mgr_req, &mut h.store, &mut h.procs, &h.threads, &mut h.sync, h.tid)
            .expect("create_device_manager");
        let mgr_obj = h.procs.get(h.pid).unwrap().handles.get(mgr_h).unwrap().obj;

        // 2. Create named Device `\Device\TestDev`
        let dev_user_ptr = 0xDEAD_BEEF_0001_0000u64;
        let create_dev_req = CreateDeviceRequest {
            rootdir: 0,
            user_ptr: dev_user_ptr,
            manager: mgr_h,
            ..Default::default()
        };
        let dev_obj = h
            .devices
            .create_device(
                &create_dev_req,
                &utf16_bytes(r"\Device\TestDev"),
                &mut h.store,
                &h.ns,
                &h.procs,
                &h.threads,
                h.tid,
            )
            .expect("create_device");

        // Verify kernel object ptr lifecycle on Device (grabbed at create_device)
        let get_ptr_req = GetKernelObjectPtrRequest {
            manager: mgr_h,
            handle: 0,
            ..Default::default()
        };
        let _ = get_ptr_req;
        let dev_h = h
            .devices
            .get_kernel_object_handle(
                &GetKernelObjectHandleRequest {
                    manager: mgr_h,
                    user_ptr: dev_user_ptr,
                    access: FILE_READ_DATA | FILE_WRITE_DATA,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.procs,
                &h.threads,
                h.tid,
            )
            .expect("get_kernel_object_handle");
        assert_eq!(
            h.devices
                .get_kernel_object_ptr(
                    &GetKernelObjectPtrRequest {
                        manager: mgr_h,
                        handle: dev_h,
                        ..Default::default()
                    },
                    &h.store,
                    &h.procs,
                    &h.threads,
                    h.tid,
                )
                .unwrap(),
            dev_user_ptr
        );
        // Release & re-grab kernel object ptr
        h.devices
            .release_kernel_object(
                &ReleaseKernelObjectRequest {
                    manager: mgr_h,
                    user_ptr: dev_user_ptr,
                    ..Default::default()
                },
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("release_kernel_object");
        h.devices
            .grab_kernel_object(
                &GrabKernelObjectRequest {
                    manager: mgr_h,
                    user_ptr: dev_user_ptr,
                    ..Default::default()
                },
                &mut h.store,
                &h.procs,
                &h.threads,
                h.tid,
            )
            .expect("grab_kernel_object");

        // 3. Open DeviceFile (queues IrpType::Create and signals manager)
        let (file_obj, _w) = h
            .devices
            .open_device_file(
                dev_obj,
                FILE_READ_DATA | FILE_WRITE_DATA,
                0,
                0,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                h.tid,
            )
            .expect("open_device_file");
        assert!(h.select.is_external_signaled(mgr_obj));

        // 4. get_next_device_request pops IrpType::Create
        let next = h
            .devices
            .get_next_device_request(
                &GetNextDeviceRequestRequest {
                    manager: mgr_h,
                    ..Default::default()
                },
                &[],
                4096,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("get_next Create");
        assert_eq!(unsafe { next.reply.params.r#type }, IrpType::Create as i32);
        assert_eq!(unsafe { next.reply.params.create.device }, dev_user_ptr);
        assert_ne!(next.reply.next, 0);
        let create_file_h = unsafe { next.reply.params.create.file };
        assert_ne!(create_file_h, 0);
        assert!(!h.select.is_external_signaled(mgr_obj));

        // Associate kernel pointer with the opened DeviceFile
        let file_user_ptr = 0xCAFE_BABE_0002_0000u64;
        h.devices
            .set_kernel_object_ptr(
                &SetKernelObjectPtrRequest {
                    manager: mgr_h,
                    handle: create_file_h,
                    user_ptr: file_user_ptr,
                    ..Default::default()
                },
                &h.store,
                &h.procs,
                &h.threads,
                h.tid,
            )
            .expect("set_kernel_object_ptr on file");

        // Complete Create via next get_next_device_request (which returns STATUS_PENDING)
        let err = h
            .devices
            .get_next_device_request(
                &GetNextDeviceRequestRequest {
                    manager: mgr_h,
                    prev: next.reply.next,
                    status: STATUS_SUCCESS,
                    user_ptr: 0x1111,
                    ..Default::default()
                },
                &[],
                4096,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .err()
            .expect("expected STATUS_PENDING");
        assert_eq!(err.status, STATUS_PENDING);

        // 5. Queue IRP_MJ_DEVICE_CONTROL and complete via set_irp_result with payload
        let file_fd = h.devices.device_file_fd(match h.store.get(file_obj).unwrap().kind {
            ObjectKind::DeviceFile(idx) => idx,
            _ => unreachable!(),
        }).unwrap();
        let (aid, aobj) = h.asyncs.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            file_fd,
            AsyncQueueType::Wait,
            AsyncData::default(),
            b"ping".to_vec(),
            true,
            None,
            None,
        );
        let iid = h.asyncs.get(aid).unwrap().iosb_id;
        h.devices
            .queue_device_irp(
                file_obj,
                DeviceIrpKind::Ioctl {
                    code: 0x0022_0004,
                    out_size: 16,
                },
                aid,
                aobj,
                iid,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                h.tid,
            )
            .expect("queue_device_irp ioctl");
        assert!(h.select.is_external_signaled(mgr_obj));

        let ioctl_req = h
            .devices
            .get_next_device_request(
                &GetNextDeviceRequestRequest {
                    manager: mgr_h,
                    ..Default::default()
                },
                &[],
                4096,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("get_next ioctl");
        assert_eq!(unsafe { ioctl_req.reply.params.r#type }, IrpType::Ioctl as i32);
        assert_eq!(unsafe { ioctl_req.reply.params.ioctl.code }, 0x0022_0004);
        assert_eq!(unsafe { ioctl_req.reply.params.ioctl.file }, file_user_ptr);
        assert_eq!(ioctl_req.payload, b"ping");

        // Mark pending on driver side (prev == 0)
        let _ = h.devices.get_next_device_request(
            &GetNextDeviceRequestRequest {
                manager: mgr_h,
                prev: 0,
                status: STATUS_PENDING,
                pending: 1,
                user_ptr: 0x2222,
                ..Default::default()
            },
            &[],
            4096,
            &mut h.store,
            &h.ns,
            &mut h.fds,
            &mut h.sync,
            &mut h.select,
            &mut h.asyncs,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
            h.tid,
        );

        // Complete via set_irp_result with payload "pong!"
        h.devices
            .set_irp_result(
                &SetIrpResultRequest {
                    handle: ioctl_req.reply.next,
                    status: STATUS_SUCCESS,
                    size: 5,
                    ..Default::default()
                },
                b"pong!",
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("set_irp_result");
        let iosb = h.asyncs.get_iosb(iid).unwrap();
        assert_eq!(iosb.status, STATUS_SUCCESS);
        assert_eq!(iosb.result, 5);
        assert_eq!(iosb.out_data, b"pong!");
        h.asyncs.release_async_obj_ref(
            aobj,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
        );

        // 6. Queue another IRP and verify delete_device cancels it with STATUS_FILE_DELETED
        let (aid2, aobj2) = h.asyncs.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            file_fd,
            AsyncQueueType::Wait,
            AsyncData::default(),
            Vec::new(),
            true,
            None,
            None,
        );
        let iid2 = h.asyncs.get(aid2).unwrap().iosb_id;
        h.devices
            .queue_device_irp(
                file_obj,
                DeviceIrpKind::Read {
                    pos: 0,
                    out_size: 32,
                },
                aid2,
                aobj2,
                iid2,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                h.tid,
            )
            .expect("queue read");

        h.devices
            .delete_device(
                &DeleteDeviceRequest {
                    manager: mgr_h,
                    device: dev_user_ptr,
                    ..Default::default()
                },
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("delete_device");

        let iosb2 = h.asyncs.get_iosb(iid2).unwrap();
        assert_eq!(iosb2.status, STATUS_FILE_DELETED);
        assert_ne!(iosb2.status, STATUS_CANCELLED);
        assert!(!h.select.is_external_signaled(mgr_obj));
        h.asyncs.release_async_obj_ref(
            aobj2,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
        );

        // 7. Verify cancel_device_async queues IrpType::Cancel when user_ptr is known
        let dev_user_ptr2 = 0xDEAD_BEEF_0003_0000u64;
        let dev_obj2 = h
            .devices
            .create_device(
                &CreateDeviceRequest {
                    rootdir: 0,
                    user_ptr: dev_user_ptr2,
                    manager: mgr_h,
                    ..Default::default()
                },
                &utf16_bytes(r"\Device\TestDev2"),
                &mut h.store,
                &h.ns,
                &h.procs,
                &h.threads,
                h.tid,
            )
            .expect("create_device 2");
        let (file_obj2, _) = h
            .devices
            .open_device_file(
                dev_obj2,
                FILE_READ_DATA | FILE_WRITE_DATA,
                0,
                0,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                h.tid,
            )
            .expect("open_device_file 2");
        let file_fd2 = h
            .devices
            .device_file_fd(match h.store.get(file_obj2).unwrap().kind {
                ObjectKind::DeviceFile(idx) => idx,
                _ => unreachable!(),
            })
            .unwrap();
        let (aid3, aobj3) = h.asyncs.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            file_fd2,
            AsyncQueueType::Wait,
            AsyncData::default(),
            Vec::new(),
            true,
            None,
            None,
        );
        let iid3 = h.asyncs.get(aid3).unwrap().iosb_id;
        h.devices
            .queue_device_irp(
                file_obj2,
                DeviceIrpKind::Read {
                    pos: 0,
                    out_size: 16,
                },
                aid3,
                aobj3,
                iid3,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                h.tid,
            )
            .expect("queue read 3");
        // Drain Create then Read (marking Read pending with user_ptr = 0x7777)
        let cr2 = h
            .devices
            .get_next_device_request(
                &GetNextDeviceRequestRequest {
                    manager: mgr_h,
                    ..Default::default()
                },
                &[],
                4096,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("pop Create 2");
        let rd3 = h
            .devices
            .get_next_device_request(
                &GetNextDeviceRequestRequest {
                    manager: mgr_h,
                    prev: cr2.reply.next,
                    status: STATUS_SUCCESS,
                    ..Default::default()
                },
                &[],
                4096,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("pop Read 3");
        // Deferred cancel during dispatch (before user_ptr is known) must fire once prev==0 reports user_ptr
        let _ = h.devices.cancel_device_async(
            file_obj2,
            aid3,
            &mut h.store,
            &h.ns,
            &mut h.fds,
            &mut h.sync,
            &mut h.select,
            &mut h.asyncs,
            &mut h.completions,
        );
        let cancel_req = h
            .devices
            .get_next_device_request(
                &GetNextDeviceRequestRequest {
                    manager: mgr_h,
                    prev: 0,
                    status: STATUS_PENDING,
                    pending: 1,
                    user_ptr: 0x7777,
                    ..Default::default()
                },
                &[],
                4096,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("deferred IrpType::Cancel should be dequeued");
        assert_eq!(unsafe { cancel_req.reply.params.r#type }, IrpType::Cancel as i32);
        assert_eq!(unsafe { cancel_req.reply.params.cancel.irp }, 0x7777);
        assert_eq!(cancel_req.reply.next, 0);
        // Complete rd3 with STATUS_CANCELLED
        h.devices
            .set_irp_result(
                &SetIrpResultRequest {
                    handle: rd3.reply.next,
                    status: STATUS_CANCELLED,
                    size: 0,
                    ..Default::default()
                },
                &[],
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("cancel set_irp_result");
        assert_eq!(h.asyncs.get_iosb(iid3).unwrap().status, STATUS_CANCELLED);
        h.asyncs.release_async_obj_ref(
            aobj3,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
        );
    }

    #[test]
    fn fix_r1_handle_counts_overflow_destroy_irp_and_cleanup_manager() {
        let mut h = Harness::new();

        let type_hc_before = h.store.type_info(ObjectTypeId::Type).handle_count;
        let file_hc_before = h.store.type_info(ObjectTypeId::File).handle_count;

        let mgr_h = h
            .devices
            .create_device_manager(
                &CreateDeviceManagerRequest {
                    access: 0x001F_0003,
                    attributes: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.procs,
                &h.threads,
                &mut h.sync,
                h.tid,
            )
            .expect("create_device_manager");
        let mgr_obj = h.procs.get(h.pid).unwrap().handles.get(mgr_h).unwrap().obj;
        let mgr_idx = match h.store.get(mgr_obj).unwrap().kind {
            ObjectKind::DeviceManager(idx) => idx,
            _ => unreachable!(),
        };

        let dev_ptr = 0x1000_2000_3000_4000u64;
        let dev_obj = h
            .devices
            .create_device(
                &CreateDeviceRequest {
                    rootdir: 0,
                    user_ptr: dev_ptr,
                    manager: mgr_h,
                    ..Default::default()
                },
                &utf16_bytes(r"\Device\FixR1"),
                &mut h.store,
                &h.ns,
                &h.procs,
                &h.threads,
                h.tid,
            )
            .expect("create_device");

        // Associate thread kernel ptr so overflow reply populates `client_thread`.
        let thread_ptr = 0x0BAD_F00D_0000_0001u64;
        let thr_obj = h.threads.get(h.tid).unwrap().obj;
        let thr_h = h
            .procs
            .get_mut(h.pid)
            .unwrap()
            .handles
            .alloc(thr_obj, 0, 0)
            .unwrap();
        h.store.grab_for_handle(thr_obj);
        h.devices
            .set_kernel_object_ptr(
                &SetKernelObjectPtrRequest {
                    manager: mgr_h,
                    handle: thr_h,
                    user_ptr: thread_ptr,
                    ..Default::default()
                },
                &h.store,
                &h.procs,
                &h.threads,
                h.tid,
            )
            .expect("set thread ptr");

        // Fix #2: handle_count returns cleanly after Create (`prev` + `create.file`) and `set_irp_result`.
        let (file_obj, _) = h
            .devices
            .open_device_file(
                dev_obj,
                FILE_READ_DATA | FILE_WRITE_DATA,
                0,
                0,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                h.tid,
            )
            .expect("open_device_file");
        let cr = h
            .devices
            .get_next_device_request(
                &GetNextDeviceRequestRequest {
                    manager: mgr_h,
                    ..Default::default()
                },
                &[],
                4096,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("pop Create");
        // Both `cr.reply.next` (IrpCall, Type) and `create.file` (DeviceFile, File) raised handle_count.
        assert_eq!(h.store.type_info(ObjectTypeId::File).handle_count, file_hc_before + 1);
        assert_eq!(h.store.get(file_obj).unwrap().handle_count, 1);

        let err = h
            .devices
            .get_next_device_request(
                &GetNextDeviceRequestRequest {
                    manager: mgr_h,
                    prev: cr.reply.next,
                    status: STATUS_SUCCESS,
                    ..Default::default()
                },
                &[],
                4096,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .err()
            .expect("expected STATUS_PENDING");
        assert_eq!(err.status, STATUS_PENDING);
        assert_eq!(h.store.type_info(ObjectTypeId::File).handle_count, file_hc_before);
        assert_eq!(h.store.get(file_obj).unwrap().handle_count, 0);
        // Only `mgr_h` remains on `ObjectTypeId::Type`.
        assert_eq!(h.store.type_info(ObjectTypeId::Type).handle_count, type_hc_before + 1);

        // Fix #4: STATUS_BUFFER_OVERFLOW returns in_size, client_tid, client_thread.
        let file_fd = h
            .devices
            .device_file_fd(match h.store.get(file_obj).unwrap().kind {
                ObjectKind::DeviceFile(idx) => idx,
                _ => unreachable!(),
            })
            .unwrap();
        let (ov_aid, ov_aobj) = h.asyncs.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            file_fd,
            AsyncQueueType::Wait,
            AsyncData::default(),
            b"0123456789ABCDEF".to_vec(),
            false,
            None,
            None,
        );
        let ov_iid = h.asyncs.get(ov_aid).unwrap().iosb_id;
        h.devices
            .queue_device_irp(
                file_obj,
                DeviceIrpKind::Write { pos: 0 },
                ov_aid,
                ov_aobj,
                ov_iid,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                h.tid,
            )
            .expect("queue overflow write");

        let ov_err = h
            .devices
            .get_next_device_request(
                &GetNextDeviceRequestRequest {
                    manager: mgr_h,
                    ..Default::default()
                },
                &[],
                4,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .err()
            .expect("expected STATUS_BUFFER_OVERFLOW");
        assert_eq!(ov_err.status, STATUS_BUFFER_OVERFLOW);
        assert_eq!(ov_err.in_size, 16);
        assert_eq!(ov_err.client_tid, h.tid);
        assert_eq!(ov_err.client_thread, thread_ptr);

        // Pop overflow IRP and complete via `set_irp_result`, verifying Type handle_count drops back.
        let wr = h
            .devices
            .get_next_device_request(
                &GetNextDeviceRequestRequest {
                    manager: mgr_h,
                    ..Default::default()
                },
                &[],
                4096,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("pop write");
        assert_eq!(h.store.type_info(ObjectTypeId::Type).handle_count, type_hc_before + 2);
        h.devices
            .set_irp_result(
                &SetIrpResultRequest {
                    handle: wr.reply.next,
                    status: STATUS_SUCCESS,
                    size: 16,
                    ..Default::default()
                },
                &[],
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
                h.tid,
            )
            .expect("set_irp_result");
        assert_eq!(h.store.type_info(ObjectTypeId::Type).handle_count, type_hc_before + 1);
        // Verify handed-off result ref stays alive (ref=2: creator + result ref) until both release.
        assert!(h.asyncs.get(ov_aid).unwrap().result_ref_owned);
        assert_eq!(h.store.get(ov_aobj).unwrap().ref_count, 2);
        // Drop creator ref -> result ref remains (ref=1).
        h.asyncs.release_async_obj_ref(
            ov_aobj,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
        );
        assert_eq!(h.store.get(ov_aobj).unwrap().ref_count, 1);
        // Drop handed-off result ref -> destroyed cleanly.
        h.asyncs.release_async_obj_ref(
            ov_aobj,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
        );
        assert!(h.store.get(ov_aobj).is_none());

        // Fix #3: destroy_irp_object terminates pending non-direct async with STATUS_CANCELLED
        // and hands off result ref without double-release.
        let (d_aid, d_aobj) = h.asyncs.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            file_fd,
            AsyncQueueType::Wait,
            AsyncData::default(),
            Vec::new(),
            false,
            None,
            None,
        );
        let d_iid = h.asyncs.get(d_aid).unwrap().iosb_id;
        let (d_irp_idx, d_irp_obj) = h
            .devices
            .create_irp_inner(Some(match h.store.get(file_obj).unwrap().kind {
                ObjectKind::DeviceFile(idx) => idx,
                _ => unreachable!(),
            }), IrpParams::default(), Some((d_aid, d_aobj, d_iid, 8)), &mut h.store)
            .expect("create_irp_inner");
        h.store.grab(d_aobj);
        h.devices.irps.get_mut(d_irp_idx).unwrap().async_obj = Some(d_aobj);
        let _ = h.devices.release_obj_ref(
            d_irp_obj,
            &mut h.store,
            &h.ns,
            &mut h.fds,
            &mut h.sync,
            &mut h.select,
            &mut h.asyncs,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        // Release creator ref first -> handed-off result ref remains (ref=1), then destroy.
        assert_eq!(h.asyncs.get_iosb(d_iid).unwrap().status, STATUS_CANCELLED);
        assert!(h.asyncs.get(d_aid).unwrap().result_ref_owned);
        assert_eq!(h.store.get(d_aobj).unwrap().ref_count, 2);
        h.asyncs.release_async_obj_ref(
            d_aobj,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
        );
        assert_eq!(h.store.get(d_aobj).unwrap().ref_count, 1);
        h.asyncs.release_async_obj_ref(
            d_aobj,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
        );
        assert!(h.store.get(d_aobj).is_none());

        // Fix #1: cleanup_device_manager terminates pending non-direct async with STATUS_FILE_DELETED
        // and hands off result ref without double-release.
        let (c_aid, c_aobj) = h.asyncs.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            file_fd,
            AsyncQueueType::Wait,
            AsyncData::default(),
            Vec::new(),
            false,
            None,
            None,
        );
        let c_iid = h.asyncs.get(c_aid).unwrap().iosb_id;
        h.devices
            .queue_device_irp(
                file_obj,
                DeviceIrpKind::Read {
                    pos: 0,
                    out_size: 8,
                },
                c_aid,
                c_aobj,
                c_iid,
                &mut h.store,
                &h.ns,
                &mut h.fds,
                &mut h.sync,
                &mut h.select,
                &mut h.asyncs,
                &mut h.completions,
                h.tid,
            )
            .expect("queue read before cleanup");
        let _ = h.devices.cleanup_device_manager(
            mgr_idx,
            &mut h.store,
            &h.ns,
            &mut h.fds,
            &mut h.sync,
            &mut h.select,
            &mut h.asyncs,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        assert_eq!(h.asyncs.get_iosb(c_iid).unwrap().status, STATUS_FILE_DELETED);
        assert!(h.asyncs.get(c_aid).unwrap().result_ref_owned);
        assert_eq!(h.store.get(c_aobj).unwrap().ref_count, 2);
        h.asyncs.release_async_obj_ref(
            c_aobj,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
        );
        assert_eq!(h.store.get(c_aobj).unwrap().ref_count, 1);
        h.asyncs.release_async_obj_ref(
            c_aobj,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
        );
        assert!(h.store.get(c_aobj).is_none());
    }
}
