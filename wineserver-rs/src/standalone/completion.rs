use std::collections::VecDeque;

use crate::protocol::{
    AddCompletionRequest, HANDLE_FLAG_INHERIT, OBJ_CASE_INSENSITIVE, OBJ_INHERIT, OBJ_PERMANENT,
    RemoveCompletionRequest, STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_OBJECT_NAME_EXISTS, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_SUCCESS, STATUS_USER_APC, SYNCHRONIZE, parse_object_attributes,
};
use crate::standalone::namespace::Namespace;
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};
use crate::standalone::process::{ProcessTable, Slab, resolve_handle};
use crate::standalone::select::{SelectEngine, WaitWakeup};
use crate::standalone::sync::{InprocSyncHandle, NamedSlot, SyncEngine, prepare_named_slot, resolve_root_dir};
use crate::standalone::thread::ThreadTable;

pub const IO_COMPLETION_QUERY_STATE: u32 = 0x0001;
pub const IO_COMPLETION_MODIFY_STATE: u32 = 0x0002;
pub const IO_COMPLETION_ALL_ACCESS: u32 = 0x001F_0003;

#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct CompletionPacket {
    pub ckey: u64,
    pub cvalue: u64,
    pub status: u32,
    pub information: u64,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CompletionWaitState {
    pub completion: Option<ObjectId>,
    pub waiter_obj: ObjectId,
    pub wait_handle: u32,
    /// True after `remove_completion` returned `STATUS_PENDING` until a packet is
    /// handed off to this thread (either before or during `select`).
    pub awaiting_wait: bool,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum RemoveCompletionOutcome {
    Immediate(CompletionPacket),
    Pending { wait_handle: u32 },
}

struct CompletionPort {
    sync: Option<InprocSyncHandle>,
    queue: VecDeque<CompletionPacket>,
    /// Waiting thread IDs ordered LIFO (front = most recently queued), matching
    /// Wine C `server/completion.c:395` (`list_add_head`).
    wait_queue: VecDeque<u32>,
}

pub struct CompletionEngine {
    ports: Slab<CompletionPort>,
}

impl Default for CompletionEngine {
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

fn port_idx_from_obj(store: &ObjectStore, obj: ObjectId) -> Result<usize, u32> {
    let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    match hdr.kind {
        ObjectKind::IoCompletion(idx) => Ok(idx),
        _ => Err(STATUS_OBJECT_TYPE_MISMATCH),
    }
}

fn resolve_completion_handle(
    store: &ObjectStore,
    procs: &ProcessTable,
    threads: &ThreadTable,
    cur_tid: u32,
    handle: u32,
    required_access: u32,
) -> Result<(usize, ObjectId), u32> {
    let (obj, access) = resolve_handle(procs, threads, cur_tid, handle)?;
    let idx = port_idx_from_obj(store, obj)?;
    if required_access != 0 && (access & required_access) != required_access {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok((idx, obj))
}

fn alloc_completion_handle(
    procs: &mut ProcessTable,
    store: &mut ObjectStore,
    pid: u32,
    obj: ObjectId,
    access: u32,
    attributes: u32,
) -> Result<u32, u32> {
    let mapped = ObjectTypeId::IoCompletion.map_access(access);
    let flags = if (attributes & OBJ_INHERIT) != 0 {
        HANDLE_FLAG_INHERIT
    } else {
        0
    };
    let handle = procs
        .get_mut(pid)
        .ok_or(STATUS_INVALID_HANDLE)?
        .handles
        .alloc(obj, mapped, flags)?;
    store.grab_for_handle(obj);
    Ok(handle)
}

impl CompletionEngine {
    pub fn new() -> Self {
        Self {
            ports: Slab::default(),
        }
    }

    pub fn port_inproc_sync(&self, idx: usize) -> Option<&InprocSyncHandle> {
        self.ports.get(idx).and_then(|p| p.sync.as_ref())
    }

    /// Creates or opens (with `OBJ_OPENIF`) an `IoCompletion` port object.
    /// Returns `Ok((handle, status))` where `status` is `STATUS_SUCCESS` or
    /// `STATUS_OBJECT_NAME_EXISTS`. Note: `concurrent` is accepted for wire parity
    /// and ignored, matching Wine C `server/completion.c:22`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_completion(
        &mut self,
        store: &mut ObjectStore,
        ns: &Namespace,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        sync: &mut SyncEngine,
        cur_tid: u32,
        access: u32,
        _concurrent: u32,
        obj_attr_data: &[u8],
    ) -> Result<(u32, u32), u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let (attr, sd, name_bytes, _) =
            parse_object_attributes(obj_attr_data).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let name = decode_utf16_bytes(name_bytes);
        let slot = {
            let cur_proc = procs.get(cur_pid).ok_or(STATUS_INVALID_HANDLE)?;
            prepare_named_slot(
                store,
                ns,
                &cur_proc.handles,
                attr.rootdir,
                attr.attributes,
                &name,
                ObjectTypeId::IoCompletion,
            )?
        };
        if let NamedSlot::Existing(existing) = slot {
            let handle =
                alloc_completion_handle(procs, store, cur_pid, existing, access, attr.attributes)?;
            return Ok((handle, STATUS_OBJECT_NAME_EXISTS));
        }

        let port_sync = sync.create_internal_sync(true, false);
        let port_idx = self.ports.insert(CompletionPort {
            sync: port_sync,
            queue: VecDeque::new(),
            wait_queue: VecDeque::new(),
        });
        let permanent = (attr.attributes & OBJ_PERMANENT) != 0;
        let port_obj = store.insert(
            ObjectKind::IoCompletion(port_idx),
            ObjectTypeId::IoCompletion,
            permanent,
            sd.to_vec(),
        );
        if let NamedSlot::New {
            parent_dir,
            leaf,
            case_insensitive,
        } = slot
            && let Err(e) = ns.insert_named(store, parent_dir, leaf, port_obj, case_insensitive)
        {
            store.make_temporary(port_obj);
            if let Some(removed) = store.release(port_obj)
                && let ObjectKind::IoCompletion(idx) = removed.kind
            {
                self.destroy_completion_object(idx, sync);
            }
            return Err(e);
        }
        let handle = match alloc_completion_handle(
            procs,
            store,
            cur_pid,
            port_obj,
            access,
            attr.attributes,
        ) {
            Ok(h) => h,
            Err(e) => {
                if store.get(port_obj).is_some_and(|h| h.parent_dir.is_some()) {
                    ns.unlink_named(store, port_obj);
                }
                store.make_temporary(port_obj);
                if let Some(removed) = store.release(port_obj)
                    && let ObjectKind::IoCompletion(idx) = removed.kind
                {
                    self.destroy_completion_object(idx, sync);
                }
                return Err(e);
            }
        };
        if let Some(removed) = store.release(port_obj)
            && let ObjectKind::IoCompletion(idx) = removed.kind
        {
            self.destroy_completion_object(idx, sync);
        }
        Ok((handle, STATUS_SUCCESS))
    }

    /// Opens a named `IoCompletion` port handle without incrementing `ObjectStore::handle_count`
    /// because `store` is borrowed immutably. Prefer [`Self::open_completion_grab`] in real
    /// server dispatch paths so `handle_count` stays accurate.
    #[allow(clippy::too_many_arguments)]
    pub fn open_completion(
        &mut self,
        store: &ObjectStore,
        ns: &Namespace,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        cur_tid: u32,
        access: u32,
        attributes: u32,
        rootdir: u32,
        name_bytes: &[u8],
    ) -> Result<u32, u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let name = decode_utf16_bytes(name_bytes);
        let case_insensitive = (attributes & OBJ_CASE_INSENSITIVE) != 0;
        let obj = {
            let cur_proc = procs.get(cur_pid).ok_or(STATUS_INVALID_HANDLE)?;
            let root_obj = resolve_root_dir(&cur_proc.handles, rootdir)?;
            let resolved = ns.resolve_path(store, root_obj, &name, case_insensitive, false)?;
            if !resolved.remaining.is_empty() {
                return Err(STATUS_OBJECT_TYPE_MISMATCH);
            }
            let hdr = store
                .get(resolved.object)
                .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
            if hdr.type_id != ObjectTypeId::IoCompletion {
                return Err(STATUS_OBJECT_TYPE_MISMATCH);
            }
            resolved.object
        };
        let mapped = ObjectTypeId::IoCompletion.map_access(access);
        let flags = if (attributes & OBJ_INHERIT) != 0 {
            HANDLE_FLAG_INHERIT
        } else {
            0
        };
        procs
            .get_mut(cur_pid)
            .ok_or(STATUS_INVALID_HANDLE)?
            .handles
            .alloc(obj, mapped, flags)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_completion_grab(
        &mut self,
        store: &mut ObjectStore,
        ns: &Namespace,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        cur_tid: u32,
        access: u32,
        attributes: u32,
        rootdir: u32,
        name_bytes: &[u8],
    ) -> Result<u32, u32> {
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
        let handle = self.open_completion(
            store, ns, procs, threads, cur_tid, access, attributes, rootdir, name_bytes,
        )?;
        if let Some(obj) = procs
            .get(cur_pid)
            .and_then(|p| p.handles.get(handle).map(|e| e.obj))
        {
            store.grab_for_handle(obj);
        }
        Ok(handle)
    }

    /// Posts `pkt` to `port_obj`. Prefers handing off directly to a thread actively
    /// blocked in `SelectEngine` on its waiter handle, then to a thread that received
    /// `STATUS_PENDING` from `remove_completion` and has not yet entered `select`, and
    /// otherwise appends `pkt` to the FIFO queue and marks the port signaled.
    pub fn add_completion_to_obj(
        &mut self,
        port_obj: ObjectId,
        pkt: CompletionPacket,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let Ok(port_idx) = port_idx_from_obj(store, port_obj) else {
            return Vec::new();
        };
        let Some(port) = self.ports.get_mut(port_idx) else {
            return Vec::new();
        };

        // Pass 1: waiter actively blocked in SelectEngine (non-suspended) on its waiter_obj.
        let active_tid = port.wait_queue.iter().copied().find(|&tid| {
            let Some(thr) = threads.get(tid) else {
                return false;
            };
            if thr.pending_completion.is_some() || select.is_suspended(tid) {
                return false;
            }
            let Some(waiter) = thr.completion_waiter.as_ref() else {
                return false;
            };
            select
                .pending_wait(tid)
                .is_some_and(|w| w.targets.contains(&waiter.waiter_obj))
        });

        if let Some(tid) = active_tid {
            port.wait_queue.retain(|&t| t != tid);
            port.wait_queue.push_front(tid);
            if let Some(thr) = threads.get_mut(tid) {
                thr.pending_completion = Some(pkt);
                if let Some(waiter) = thr.completion_waiter.as_mut() {
                    waiter.awaiting_wait = false;
                    let waiter_obj = waiter.waiter_obj;
                    if let Some(out) = sync.signal_event_object(store, waiter_obj) {
                        return select.notify_object_signaled(
                            out.obj,
                            out.wake_count,
                            store,
                            sync,
                        );
                    }
                }
            }
            return Vec::new();
        }

        // Pass 2: waiter that received STATUS_PENDING from remove_completion before calling select.
        let pending_tid = port.wait_queue.iter().copied().find(|&tid| {
            let Some(thr) = threads.get(tid) else {
                return false;
            };
            !select.is_suspended(tid)
                && thr.pending_completion.is_none()
                && thr
                    .completion_waiter
                    .as_ref()
                    .is_some_and(|w| w.awaiting_wait)
        });

        if let Some(tid) = pending_tid {
            if let Some(thr) = threads.get_mut(tid) {
                thr.pending_completion = Some(pkt);
                if let Some(waiter) = thr.completion_waiter.as_mut() {
                    waiter.awaiting_wait = false;
                    let waiter_obj = waiter.waiter_obj;
                    let _ = sync.signal_event_object(store, waiter_obj);
                }
            }
            return Vec::new();
        }

        port.queue.push_back(pkt);
        if let Some(ref h) = port.sync {
            sync.signal_inproc(h);
        }
        select.mark_object_signaled(port_obj, store, sync)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_add_completion(
        &mut self,
        cur_tid: u32,
        req: &AddCompletionRequest,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        procs: &ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<Vec<WaitWakeup>, u32> {
        let (_port_idx, port_obj) = resolve_completion_handle(
            store,
            procs,
            threads,
            cur_tid,
            req.handle,
            IO_COMPLETION_MODIFY_STATE,
        )?;
        if req.reserve_handle != 0 {
            let (res_obj, _) = resolve_handle(procs, threads, cur_tid, req.reserve_handle)?;
            let hdr = store.get(res_obj).ok_or(STATUS_INVALID_HANDLE)?;
            if hdr.type_id != ObjectTypeId::IoCompletionReserve {
                return Err(STATUS_OBJECT_TYPE_MISMATCH);
            }
        }
        let pkt = CompletionPacket {
            ckey: req.ckey,
            cvalue: req.cvalue,
            status: req.status,
            information: req.information,
        };
        Ok(self.add_completion_to_obj(port_obj, pkt, store, sync, select, threads))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_remove_completion(
        &mut self,
        cur_tid: u32,
        req: &RemoveCompletionRequest,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<RemoveCompletionOutcome, u32> {
        let (port_idx, port_obj) = resolve_completion_handle(
            store,
            procs,
            threads,
            cur_tid,
            req.handle,
            IO_COMPLETION_MODIFY_STATE,
        )?;
        let cur_pid = threads.get(cur_tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;

        let has_entry = self
            .ports
            .get(port_idx)
            .ok_or(STATUS_INVALID_HANDLE)?
            .queue
            .front()
            .is_some();
        let same_port = threads
            .get(cur_tid)
            .and_then(|t| t.completion_waiter.as_ref())
            .and_then(|w| w.completion)
            == Some(port_obj);
        if req.alertable != 0 && select.has_user_apc(cur_tid) && !(has_entry && same_port) {
            return Err(STATUS_USER_APC);
        }

        // Lazily create per-thread waiter object (auto-reset Event) and SYNCHRONIZE handle.
        let prev_port = threads
            .get(cur_tid)
            .and_then(|t| t.completion_waiter.as_ref())
            .and_then(|w| w.completion);
        let (waiter_obj, wait_handle) = match threads
            .get(cur_tid)
            .and_then(|t| t.completion_waiter.as_ref())
            .map(|w| (w.waiter_obj, w.wait_handle))
        {
            Some(pair) => pair,
            None => {
                let ev_obj = sync.create_event_object(store, false, false)?;
                let wh = match procs
                    .get_mut(cur_pid)
                    .ok_or(STATUS_INVALID_HANDLE)
                    .and_then(|p| p.handles.alloc(ev_obj, SYNCHRONIZE, 0))
                {
                    Ok(h) => {
                        store.grab_for_handle(ev_obj);
                        h
                    }
                    Err(e) => {
                        if let Some(removed) = store.release(ev_obj) {
                            sync.destroy_object(&removed.kind);
                        }
                        return Err(e);
                    }
                };
                if let Some(thr) = threads.get_mut(cur_tid) {
                    thr.completion_waiter = Some(CompletionWaitState {
                        completion: None,
                        waiter_obj: ev_obj,
                        wait_handle: wh,
                        awaiting_wait: false,
                    });
                }
                (ev_obj, wh)
            }
        };

        if let Some(old_port) = prev_port
            && old_port != port_obj
            && let Ok(old_idx) = port_idx_from_obj(store, old_port)
            && let Some(old_p) = self.ports.get_mut(old_idx)
        {
            old_p.wait_queue.retain(|&t| t != cur_tid);
        }

        let port = self.ports.get_mut(port_idx).ok_or(STATUS_INVALID_HANDLE)?;
        port.wait_queue.retain(|&t| t != cur_tid);
        port.wait_queue.push_front(cur_tid);

        if let Some(pkt) = port.queue.pop_front() {
            if port.queue.is_empty() {
                if let Some(ref h) = port.sync {
                    sync.reset_inproc(h);
                }
                select.clear_object_signaled(port_obj);
            }
            if let Some(waiter) = threads
                .get_mut(cur_tid)
                .and_then(|t| t.completion_waiter.as_mut())
            {
                waiter.completion = Some(port_obj);
                waiter.awaiting_wait = false;
            }
            Ok(RemoveCompletionOutcome::Immediate(pkt))
        } else {
            let has_pending_pkt = threads
                .get(cur_tid)
                .is_some_and(|t| t.pending_completion.is_some());
            if !has_pending_pkt {
                sync.reset_event_object(store, waiter_obj);
            }
            if let Some(waiter) = threads
                .get_mut(cur_tid)
                .and_then(|t| t.completion_waiter.as_mut())
            {
                waiter.completion = Some(port_obj);
                waiter.awaiting_wait = true;
            }
            Ok(RemoveCompletionOutcome::Pending { wait_handle })
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_thread_completion(
        &mut self,
        cur_tid: u32,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        _select: &mut SelectEngine,
        _tokens: &mut crate::standalone::token::TokenStore,
    ) -> Result<CompletionPacket, u32> {
        let pkt = threads
            .get_mut(cur_tid)
            .and_then(|t| t.pending_completion.take())
            .ok_or(STATUS_INVALID_HANDLE)?;
        let (waiter_obj, detached) = match threads
            .get(cur_tid)
            .and_then(|t| t.completion_waiter.as_ref())
        {
            Some(w) => (Some(w.waiter_obj), w.completion.is_none()),
            None => (None, false),
        };
        if let Some(wobj) = waiter_obj {
            sync.reset_event_object(store, wobj);
        }
        if detached {
            self.cleanup_thread_with_handles(cur_tid, procs, threads, store, sync);
        }
        Ok(pkt)
    }

    pub fn handle_query_completion(
        &self,
        cur_tid: u32,
        handle: u32,
        store: &ObjectStore,
        procs: &ProcessTable,
        threads: &ThreadTable,
    ) -> Result<u32, u32> {
        let (port_idx, _) = resolve_completion_handle(
            store,
            procs,
            threads,
            cur_tid,
            handle,
            IO_COMPLETION_QUERY_STATE,
        )?;
        let port = self.ports.get(port_idx).ok_or(STATUS_INVALID_HANDLE)?;
        Ok(port.queue.len() as u32)
    }

    /// Mirrors `server/completion.c:completion_close_handle`. When the last handle
    /// to an `IoCompletion` port closes, detaches all waiters, wakes any thread
    /// waiting on its waiter handle with `STATUS_ABANDONED_WAIT_0`, and signals the
    /// port's sync object.
    #[allow(clippy::too_many_arguments)]
    pub fn on_completion_handle_close(
        &mut self,
        obj: ObjectId,
        store: &mut ObjectStore,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(hdr) = store.get(obj) else {
            return Vec::new();
        };
        if hdr.handle_count != 1 {
            return Vec::new();
        }
        let ObjectKind::IoCompletion(port_idx) = hdr.kind else {
            return Vec::new();
        };
        let (waiters, sync_signal) = {
            let Some(port) = self.ports.get_mut(port_idx) else {
                return Vec::new();
            };
            let waiters: Vec<u32> = port.wait_queue.drain(..).collect();
            if let Some(ref h) = port.sync {
                sync.signal_inproc(h);
            }
            (waiters, true)
        };
        let mut wakeups = Vec::new();
        for tid in waiters {
            let (has_msg, waiter_obj) = match threads.get_mut(tid) {
                Some(t) => {
                    let wobj = t.completion_waiter.as_mut().map(|w| {
                        w.completion = None;
                        w.waiter_obj
                    });
                    (t.pending_completion.is_some(), wobj)
                }
                None => continue,
            };
            if !has_msg {
                if let Some(wobj) = waiter_obj {
                    wakeups.extend(select.wake_waiter_abandoned(wobj));
                }
                self.cleanup_thread_with_handles(tid, procs, threads, store, sync);
            }
        }
        if sync_signal {
            wakeups.extend(select.mark_object_signaled(obj, store, sync));
        }
        wakeups
    }

    pub fn destroy_completion_object(&mut self, idx: usize, sync: &mut SyncEngine) {
        if let Some(mut port) = self.ports.remove(idx)
            && let Some(h) = port.sync.take()
        {
            sync.destroy_inproc_sync(h);
        }
    }

    /// Unlinks `tid`'s completion waiter state without closing `wait_handle` or releasing
    /// `waiter_obj`. Prefer [`Self::cleanup_thread_with_handles`] whenever `procs`, `store`,
    /// and `sync` are available so no handle or `Event` object leaks.
    pub fn cleanup_thread(&mut self, tid: u32, threads: &mut ThreadTable) {
        let Some(thr) = threads.get_mut(tid) else {
            return;
        };
        thr.pending_completion = None;
        if let Some(waiter) = thr.completion_waiter.take()
            && let Some(port_obj) = waiter.completion
        {
            let _ = port_obj;
            // Remove tid from every port queue when store is unavailable.
            for port in self.ports.slots.iter_mut().flatten() {
                port.wait_queue.retain(|&t| t != tid);
            }
        }
    }

    pub fn cleanup_thread_with_handles(
        &mut self,
        tid: u32,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
    ) {
        let Some((pid, waiter_opt)) = threads.get_mut(tid).map(|t| {
            t.pending_completion = None;
            (t.pid, t.completion_waiter.take())
        }) else {
            return;
        };
        let Some(waiter) = waiter_opt else {
            return;
        };
        if let Some(port_obj) = waiter.completion
            && let Ok(port_idx) = port_idx_from_obj(store, port_obj)
            && let Some(port) = self.ports.get_mut(port_idx)
        {
            port.wait_queue.retain(|&t| t != tid);
        }
        if waiter.wait_handle != 0
            && let Some(proc) = procs.get_mut(pid)
            && proc
                .handles
                .get(waiter.wait_handle)
                .is_some_and(|e| e.obj == waiter.waiter_obj)
            && let Ok(closed_obj) = proc.handles.close(waiter.wait_handle)
            && let Some(removed) = store.release_from_handle(closed_obj)
        {
            sync.destroy_object(&removed.kind);
        }
        if let Some(removed) = store.release(waiter.waiter_obj) {
            sync.destroy_object(&removed.kind);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        AddCompletionRequest, ApcCall, ApcType, IMAGE_FILE_MACHINE_AMD64, OBJ_OPENIF,
        RemoveCompletionRequest, STATUS_ABANDONED_WAIT_0, STATUS_ACCESS_DENIED,
        STATUS_INVALID_HANDLE, STATUS_OBJECT_NAME_EXISTS, STATUS_OBJECT_TYPE_MISMATCH,
        STATUS_PENDING, STATUS_SUCCESS, STATUS_USER_APC, STATUS_WAIT_0, SelectOp, SelectOpWait,
        SelectOpcode, TIMEOUT_INFINITE,
    };
    use crate::registry::Registry;
    use crate::standalone::namespace::Namespace;
    use crate::standalone::object::ObjectStore;
    use crate::standalone::process::ProcessTable;
    use crate::standalone::select::SelectEngine;
    use crate::standalone::sync::{SyncEngine, SyncTier};
    use crate::standalone::thread::ThreadTable;
    use crate::standalone::token::TokenStore;

    struct Harness {
        procs: ProcessTable,
        threads: ThreadTable,
        store: ObjectStore,
        ns: Namespace,
        sync: SyncEngine,
        select: SelectEngine,
        tokens: TokenStore,
        completions: CompletionEngine,
        pid: u32,
        tid1: u32,
        tid2: u32,
    }

    impl Harness {
        fn new() -> Self {
            let reg = Registry::new_empty();
            let mut store = ObjectStore::new();
            let ns = Namespace::init(&mut store, &reg);
            let mut sync = SyncEngine::detect(0, true, true);
            assert_eq!(sync.tier(), SyncTier::ServerOnly);
            let select = SelectEngine::new();
            let mut tokens = TokenStore::new();
            let mut procs = ProcessTable::new(IMAGE_FILE_MACHINE_AMD64);
            let mut threads = ThreadTable::new();
            let (pid, _) = procs.create_bootstrap_process(
                &mut store,
                &mut sync,
                &mut tokens,
                None,
                IMAGE_FILE_MACHINE_AMD64,
            );
            let (tid1, _) = threads
                .create_bootstrap_thread(
                    &mut procs,
                    &mut store,
                    &mut sync,
                    pid,
                    None,
                    false,
                    false,
                    false,
                )
                .unwrap();
            let (tid2, _) = threads
                .create_bootstrap_thread(
                    &mut procs,
                    &mut store,
                    &mut sync,
                    pid,
                    None,
                    false,
                    false,
                    false,
                )
                .unwrap();
            Self {
                procs,
                threads,
                store,
                ns,
                sync,
                select,
                tokens,
                completions: CompletionEngine::new(),
                pid,
                tid1,
                tid2,
            }
        }
    }

    fn encode_obj_attr(rootdir: u32, attributes: u32, name_utf16: &[u16]) -> Vec<u8> {
        let name_bytes: Vec<u8> = name_utf16.iter().flat_map(|c| c.to_ne_bytes()).collect();
        let mut buf = Vec::with_capacity(16 + name_bytes.len());
        buf.extend_from_slice(&rootdir.to_ne_bytes());
        buf.extend_from_slice(&attributes.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&(name_bytes.len() as u32).to_ne_bytes());
        buf.extend_from_slice(&name_bytes);
        buf
    }

    fn wait_single(handle: u32) -> (SelectOp, usize) {
        let mut wait = SelectOpWait {
            op: SelectOpcode::Wait as i32,
            handles: [0; crate::protocol::MAXIMUM_WAIT_OBJECTS],
            __pad: 0,
        };
        wait.handles[0] = handle;
        (SelectOp { wait }, 8)
    }

    #[test]
    fn completion_fifo_sync_and_async_waiter_handoff() {
        let mut h = Harness::new();
        let name = crate::registry::ascii_to_utf16("\\BaseNamedObjects\\TestIocp");
        let attr = encode_obj_attr(0, 0, &name);
        let (port_h, st) = h
            .completions
            .create_completion(
                &mut h.store,
                &h.ns,
                &mut h.procs,
                &h.threads,
                &mut h.sync,
                h.tid1,
                IO_COMPLETION_ALL_ACCESS,
                0,
                &attr,
            )
            .unwrap();
        assert_eq!(st, STATUS_SUCCESS);
        assert_ne!(port_h, 0);

        // OBJ_OPENIF returns STATUS_OBJECT_NAME_EXISTS and open_completion finds it.
        let open_if_attr = encode_obj_attr(0, OBJ_OPENIF, &name);
        let (dup_h, dup_st) = h
            .completions
            .create_completion(
                &mut h.store,
                &h.ns,
                &mut h.procs,
                &h.threads,
                &mut h.sync,
                h.tid1,
                IO_COMPLETION_QUERY_STATE,
                0,
                &open_if_attr,
            )
            .unwrap();
        assert_eq!(dup_st, STATUS_OBJECT_NAME_EXISTS);
        let name_bytes: Vec<u8> = name.iter().flat_map(|c| c.to_ne_bytes()).collect();
        let opened_h = h
            .completions
            .open_completion_grab(
                &mut h.store,
                &h.ns,
                &mut h.procs,
                &h.threads,
                h.tid1,
                IO_COMPLETION_MODIFY_STATE,
                0,
                0,
                &name_bytes,
            )
            .unwrap();
        assert_ne!(opened_h, 0);

        // Access checks: QUERY_STATE cannot add/remove, MODIFY_STATE cannot query.
        assert_eq!(
            h.completions
                .handle_query_completion(h.tid1, opened_h, &h.store, &h.procs, &h.threads),
            Err(STATUS_ACCESS_DENIED)
        );
        assert_eq!(
            h.completions.handle_add_completion(
                h.tid1,
                &AddCompletionRequest {
                    handle: dup_h,
                    ..Default::default()
                },
                &h.store,
                &mut h.sync,
                &mut h.select,
                &h.procs,
                &mut h.threads,
            ),
            Err(STATUS_ACCESS_DENIED)
        );

        // Initial depth is 0.
        assert_eq!(
            h.completions
                .handle_query_completion(h.tid1, port_h, &h.store, &h.procs, &h.threads),
            Ok(0)
        );

        // Invalid reserve_handle is rejected.
        assert_eq!(
            h.completions.handle_add_completion(
                h.tid1,
                &AddCompletionRequest {
                    handle: port_h,
                    reserve_handle: 0xDEAD,
                    ..Default::default()
                },
                &h.store,
                &mut h.sync,
                &mut h.select,
                &h.procs,
                &mut h.threads,
            ),
            Err(STATUS_INVALID_HANDLE)
        );
        assert_eq!(
            h.completions.handle_add_completion(
                h.tid1,
                &AddCompletionRequest {
                    handle: port_h,
                    reserve_handle: dup_h,
                    ..Default::default()
                },
                &h.store,
                &mut h.sync,
                &mut h.select,
                &h.procs,
                &mut h.threads,
            ),
            Err(STATUS_OBJECT_TYPE_MISMATCH)
        );

        // Enqueue 2 packets -> depth 2 -> immediate FIFO pop.
        let pkt1 = CompletionPacket {
            ckey: 10,
            cvalue: 100,
            status: STATUS_SUCCESS,
            information: 1,
        };
        let pkt2 = CompletionPacket {
            ckey: 20,
            cvalue: 200,
            status: 0x4000_0001,
            information: 2,
        };
        let w1 = h
            .completions
            .handle_add_completion(
                h.tid1,
                &AddCompletionRequest {
                    handle: port_h,
                    ckey: pkt1.ckey,
                    cvalue: pkt1.cvalue,
                    status: pkt1.status,
                    information: pkt1.information,
                    ..Default::default()
                },
                &h.store,
                &mut h.sync,
                &mut h.select,
                &h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert!(w1.is_empty());
        let w2 = h
            .completions
            .handle_add_completion(
                h.tid1,
                &AddCompletionRequest {
                    handle: port_h,
                    ckey: pkt2.ckey,
                    cvalue: pkt2.cvalue,
                    status: pkt2.status,
                    information: pkt2.information,
                    ..Default::default()
                },
                &h.store,
                &mut h.sync,
                &mut h.select,
                &h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert!(w2.is_empty());
        assert_eq!(
            h.completions
                .handle_query_completion(h.tid1, port_h, &h.store, &h.procs, &h.threads),
            Ok(2)
        );

        let r1 = h
            .completions
            .handle_remove_completion(
                h.tid1,
                &RemoveCompletionRequest {
                    handle: port_h,
                    alertable: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(r1, RemoveCompletionOutcome::Immediate(pkt1));

        // Alertable remove with queued user APC on a thread that is NOT currently registered
        // on this port returns STATUS_USER_APC (matching server/completion.c:377).
        let mut user_apc = ApcCall::default();
        user_apc.user.r#type = ApcType::User as i32;
        h.select
            .queue_user_apc(h.tid2, h.tid1, user_apc, 0, &mut h.store, &mut h.sync)
            .unwrap();
        assert_eq!(
            h.completions.handle_remove_completion(
                h.tid2,
                &RemoveCompletionRequest {
                    handle: port_h,
                    alertable: 1,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &mut h.threads,
            ),
            Err(STATUS_USER_APC)
        );

        let r2 = h
            .completions
            .handle_remove_completion(
                h.tid1,
                &RemoveCompletionRequest {
                    handle: port_h,
                    alertable: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(r2, RemoveCompletionOutcome::Immediate(pkt2));
        assert_eq!(
            h.completions
                .handle_query_completion(h.tid1, port_h, &h.store, &h.procs, &h.threads),
            Ok(0)
        );

        // Empty queue -> STATUS_PENDING with waiter handle; get_thread_completion fails before wake.
        let r3 = h
            .completions
            .handle_remove_completion(
                h.tid2,
                &RemoveCompletionRequest {
                    handle: port_h,
                    alertable: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let wait_h = match r3 {
            RemoveCompletionOutcome::Pending { wait_handle } => wait_handle,
            other => panic!("expected Pending, got {other:?}"),
        };
        assert_ne!(wait_h, 0);
        assert_eq!(
            h.completions.handle_get_thread_completion(
                h.tid2,
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
            ),
            Err(STATUS_INVALID_HANDLE)
        );

        // Block tid2 in SelectEngine on wait_h, then add pkt3 -> tid1 (which only did Immediate)
        // must NOT steal pkt3 from tid2!
        let (op, op_sz) = wait_single(wait_h);
        let sel = h.select.select_op(
            h.pid,
            h.tid2,
            777,
            0,
            TIMEOUT_INFINITE,
            &op,
            op_sz,
            0,
            Default::default(),
            &mut h.store,
            &mut h.procs.get_mut(h.pid).unwrap().handles,
            &mut h.sync,
            1_000,
            1_000,
        );
        assert_eq!(sel.status, STATUS_PENDING);

        let pkt3 = CompletionPacket {
            ckey: 30,
            cvalue: 300,
            status: STATUS_SUCCESS,
            information: 3,
        };
        let w3 = h
            .completions
            .handle_add_completion(
                h.tid1,
                &AddCompletionRequest {
                    handle: port_h,
                    ckey: pkt3.ckey,
                    cvalue: pkt3.cvalue,
                    status: pkt3.status,
                    information: pkt3.information,
                    ..Default::default()
                },
                &h.store,
                &mut h.sync,
                &mut h.select,
                &h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(w3.len(), 1);
        assert_eq!(w3[0].tid, h.tid2);
        assert_eq!(w3[0].reply.cookie, 777);
        assert_eq!(w3[0].reply.signaled, STATUS_WAIT_0 as i32);
        assert_eq!(
            h.completions.handle_get_thread_completion(
                h.tid2,
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
            ),
            Ok(pkt3)
        );
        assert_eq!(
            h.completions
                .handle_query_completion(h.tid1, port_h, &h.store, &h.procs, &h.threads),
            Ok(0)
        );

        // Pre-select handoff: add pkt4 after remove_completion(Pending) but before select_op.
        let r4 = h
            .completions
            .handle_remove_completion(
                h.tid2,
                &RemoveCompletionRequest {
                    handle: port_h,
                    alertable: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let wait_h4 = match r4 {
            RemoveCompletionOutcome::Pending { wait_handle } => wait_handle,
            other => panic!("expected Pending, got {other:?}"),
        };
        let pkt4 = CompletionPacket {
            ckey: 40,
            cvalue: 400,
            status: STATUS_SUCCESS,
            information: 4,
        };
        let w4 = h
            .completions
            .handle_add_completion(
                h.tid1,
                &AddCompletionRequest {
                    handle: port_h,
                    ckey: pkt4.ckey,
                    cvalue: pkt4.cvalue,
                    status: pkt4.status,
                    information: pkt4.information,
                    ..Default::default()
                },
                &h.store,
                &mut h.sync,
                &mut h.select,
                &h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert!(w4.is_empty());
        let (op4, op4_sz) = wait_single(wait_h4);
        let sel4 = h.select.select_op(
            h.pid,
            h.tid2,
            888,
            0,
            TIMEOUT_INFINITE,
            &op4,
            op4_sz,
            0,
            Default::default(),
            &mut h.store,
            &mut h.procs.get_mut(h.pid).unwrap().handles,
            &mut h.sync,
            1_000,
            1_000,
        );
        assert_eq!(sel4.status, STATUS_WAIT_0);
        assert_eq!(
            h.completions.handle_get_thread_completion(
                h.tid2,
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
            ),
            Ok(pkt4)
        );

        // Close last handle while tid2 is waiting -> wakes with STATUS_ABANDONED_WAIT_0.
        let r5 = h
            .completions
            .handle_remove_completion(
                h.tid2,
                &RemoveCompletionRequest {
                    handle: port_h,
                    alertable: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        let wait_h5 = match r5 {
            RemoveCompletionOutcome::Pending { wait_handle } => wait_handle,
            other => panic!("expected Pending, got {other:?}"),
        };
        let (op5, op5_sz) = wait_single(wait_h5);
        assert_eq!(
            h.select
                .select_op(
                    h.pid,
                    h.tid2,
                    999,
                    0,
                    TIMEOUT_INFINITE,
                    &op5,
                    op5_sz,
                    0,
                    Default::default(),
                    &mut h.store,
                    &mut h.procs.get_mut(h.pid).unwrap().handles,
                    &mut h.sync,
                    1_000,
                    1_000,
                )
                .status,
            STATUS_PENDING
        );

        let mut last_wakeups = Vec::new();
        for ch in [dup_h, opened_h, port_h] {
            let obj = h.procs.get_mut(h.pid).unwrap().handles.close(ch).unwrap();
            last_wakeups.extend(crate::standalone::thread::release_object_from_handle(
                obj,
                &mut h.store,
                &mut h.procs,
                &mut h.threads,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
            ));
        }
        assert_eq!(last_wakeups.len(), 1);
        assert_eq!(last_wakeups[0].tid, h.tid2);
        assert_eq!(last_wakeups[0].reply.cookie, 999);
        assert_eq!(
            last_wakeups[0].reply.signaled,
            STATUS_ABANDONED_WAIT_0 as i32
        );
        assert!(h.threads.get(h.tid2).unwrap().completion_waiter.is_none());
    }

    #[test]
    fn cleanup_thread_with_handles_does_not_close_reused_wait_handle() {
        let mut h = Harness::new();
        let (port_h, _) = h
            .completions
            .create_completion(
                &mut h.store,
                &h.ns,
                &mut h.procs,
                &h.threads,
                &mut h.sync,
                h.tid1,
                IO_COMPLETION_ALL_ACCESS,
                0,
                &encode_obj_attr(0, 0, &[]),
            )
            .unwrap();
        let wait_h = match h
            .completions
            .handle_remove_completion(
                h.tid2,
                &RemoveCompletionRequest {
                    handle: port_h,
                    alertable: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap()
        {
            RemoveCompletionOutcome::Pending { wait_handle } => wait_handle,
            other => panic!("expected Pending, got {other:?}"),
        };

        // Close wait_h and allocate an unrelated Event that reuses the same handle slot.
        let closed_wobj = h.procs.get_mut(h.pid).unwrap().handles.close(wait_h).unwrap();
        assert!(h.store.release_from_handle(closed_wobj).is_none());
        let ev = h
            .sync
            .create_event(
                &mut h.store,
                &h.ns,
                &mut h.procs.get_mut(h.pid).unwrap().handles,
                0x001F_0003,
                true,
                false,
                &[],
            )
            .unwrap();
        assert_eq!(ev.handle, wait_h, "freelist should reuse wait_handle slot");

        h.completions
            .cleanup_thread_with_handles(h.tid2, &mut h.procs, &mut h.threads, &mut h.store, &mut h.sync);

        // The unrelated Event handle must remain intact.
        assert_eq!(
            h.procs.get(h.pid).unwrap().handles.get(ev.handle).map(|e| e.obj),
            Some(ev.obj)
        );
        assert!(h.store.get(ev.obj).is_some());
        assert!(h.store.get(closed_wobj).is_none());
    }

    #[test]
    fn completion_close_on_suspended_waiter_leaves_no_stale_waiter() {
        let mut h = Harness::new();
        let (port_h, _) = h
            .completions
            .create_completion(
                &mut h.store,
                &h.ns,
                &mut h.procs,
                &h.threads,
                &mut h.sync,
                h.tid1,
                IO_COMPLETION_ALL_ACCESS,
                0,
                &encode_obj_attr(0, 0, &[]),
            )
            .unwrap();
        let wait_h = match h
            .completions
            .handle_remove_completion(
                h.tid2,
                &RemoveCompletionRequest {
                    handle: port_h,
                    alertable: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap()
        {
            RemoveCompletionOutcome::Pending { wait_handle } => wait_handle,
            other => panic!("expected Pending, got {other:?}"),
        };
        let waiter_obj = h
            .threads
            .get(h.tid2)
            .unwrap()
            .completion_waiter
            .unwrap()
            .waiter_obj;
        let (op, op_sz) = wait_single(wait_h);
        assert_eq!(
            h.select
                .select_op(
                    h.pid,
                    h.tid2,
                    1234,
                    0,
                    TIMEOUT_INFINITE,
                    &op,
                    op_sz,
                    0,
                    Default::default(),
                    &mut h.store,
                    &mut h.procs.get_mut(h.pid).unwrap().handles,
                    &mut h.sync,
                    1_000,
                    1_000,
                )
                .status,
            STATUS_PENDING
        );
        h.select.suspend_thread_state(h.tid2, false).unwrap();

        let port_obj = h.procs.get_mut(h.pid).unwrap().handles.close(port_h).unwrap();
        let wakeups = crate::standalone::thread::release_object_from_handle(
            port_obj,
            &mut h.store,
            &mut h.procs,
            &mut h.threads,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
        );
        assert!(h.select.pending_wait(h.tid2).is_none(), "no stale wait may remain");
        assert!(h.store.get(waiter_obj).is_none(), "waiter_obj must be freed");
        assert!(h.threads.get(h.tid2).unwrap().completion_waiter.is_none());
        assert_eq!(wakeups.len(), 1);
        assert_eq!(wakeups[0].tid, h.tid2);
        assert_eq!(wakeups[0].reply.cookie, 1234);
        assert_eq!(wakeups[0].reply.signaled, STATUS_ABANDONED_WAIT_0 as i32);
    }

    #[test]
    fn add_completion_pass2_skips_suspended_pending_waiter() {
        let mut h = Harness::new();
        let (port_h, _) = h
            .completions
            .create_completion(
                &mut h.store,
                &h.ns,
                &mut h.procs,
                &h.threads,
                &mut h.sync,
                h.tid1,
                IO_COMPLETION_ALL_ACCESS,
                0,
                &encode_obj_attr(0, 0, &[]),
            )
            .unwrap();
        let res = h
            .completions
            .handle_remove_completion(
                h.tid2,
                &RemoveCompletionRequest {
                    handle: port_h,
                    alertable: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert!(matches!(res, RemoveCompletionOutcome::Pending { .. }));
        h.select.suspend_thread_state(h.tid2, false).unwrap();

        let pkt = CompletionPacket {
            ckey: 0xAA,
            cvalue: 0xBB,
            status: STATUS_SUCCESS,
            information: 9,
        };
        let wakeups = h
            .completions
            .handle_add_completion(
                h.tid1,
                &AddCompletionRequest {
                    handle: port_h,
                    ckey: pkt.ckey,
                    cvalue: pkt.cvalue,
                    status: pkt.status,
                    information: pkt.information,
                    ..Default::default()
                },
                &h.store,
                &mut h.sync,
                &mut h.select,
                &h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert!(wakeups.is_empty());
        assert!(
            h.threads.get(h.tid2).unwrap().pending_completion.is_none(),
            "suspended thread must not steal completion packet in Pass 2"
        );
        assert_eq!(
            h.completions
                .handle_query_completion(h.tid1, port_h, &h.store, &h.procs, &h.threads),
            Ok(1)
        );
    }
}
