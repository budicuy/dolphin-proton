use crate::protocol::{
    ApcCall, ApcCallAsyncIo, ApcType, AsyncData,
    FILE_SKIP_COMPLETION_PORT_ON_SUCCESS, STATUS_ALERTED, STATUS_CANCELLED,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_IO_TIMEOUT, STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_PENDING, SetAsyncDirectResultRequest,
};
use crate::standalone::completion::{CompletionEngine, CompletionPacket};
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};
use crate::standalone::process::{ProcessTable, Slab, resolve_handle};
use crate::standalone::select::{SelectEngine, WaitWakeup};
use crate::standalone::sync::{InprocSyncHandle, SyncEngine};
use crate::standalone::thread::ThreadTable;

pub type IosbId = usize;
pub type AsyncId = usize;

#[inline]
const fn is_nt_error(status: u32) -> bool {
    (status >> 30) == 3
}

pub struct Iosb {
    pub obj: ObjectId,
    pub status: u32,
    pub result: u32,
    pub in_data: Vec<u8>,
    pub out_data: Vec<u8>,
}

#[repr(u8)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum AsyncQueueType {
    Read = 0,
    Write = 1,
    Wait = 2,
}

#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct AsyncCompletionInfo {
    pub port_obj: Option<ObjectId>,
    pub key: u64,
    pub flags: u32,
}

pub struct AsyncOp {
    pub id: AsyncId,
    pub obj: ObjectId,
    pub tid: u32,
    pub pid: u32,
    pub fd_id: usize,
    pub queue_type: AsyncQueueType,
    pub data: AsyncData,
    pub iosb_id: IosbId,
    pub iosb_obj: ObjectId,
    pub event_obj: Option<ObjectId>,
    pub wait_handle: u32,
    pub initial_status: u32,
    pub signaled: bool,
    pub pending: bool,
    pub direct_result: bool,
    pub alerted: bool,
    pub terminated: bool,
    pub canceled: bool,
    pub unknown_status: bool,
    pub blocking: bool,
    pub is_system: bool,
    pub completion: Option<AsyncCompletionInfo>,
    pub timeout_ns: Option<i64>,
    pub timeout_status: u32,
    pub result_ref_owned: bool,
    result_delivered: bool,
    sync: Option<InprocSyncHandle>,
}

pub struct AsyncEngine {
    asyncs: Slab<AsyncOp>,
    iosbs: Slab<Iosb>,
}

impl Default for AsyncEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncEngine {
    pub fn new() -> Self {
        Self {
            asyncs: Slab::default(),
            iosbs: Slab::default(),
        }
    }

    pub fn get(&self, id: AsyncId) -> Option<&AsyncOp> {
        self.asyncs.get(id)
    }

    pub fn get_mut(&mut self, id: AsyncId) -> Option<&mut AsyncOp> {
        self.asyncs.get_mut(id)
    }

    pub fn get_iosb(&self, id: IosbId) -> Option<&Iosb> {
        self.iosbs.get(id)
    }

    pub fn get_iosb_mut(&mut self, id: IosbId) -> Option<&mut Iosb> {
        self.iosbs.get_mut(id)
    }

    pub fn set_async_pid(&mut self, id: AsyncId, pid: u32) {
        if let Some(op) = self.asyncs.get_mut(id) {
            op.pid = pid;
        }
    }

    pub fn set_async_event(
        &mut self,
        id: AsyncId,
        event_obj: ObjectId,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
    ) {
        if let Some(op) = self.asyncs.get_mut(id) {
            // Grab before releasing `old` so self-replacement cannot drop refcount to zero.
            store.grab(event_obj);
            if let Some(old) = op.event_obj.replace(event_obj)
                && let Some(removed) = store.release(old)
            {
                sync.destroy_object(&removed.kind);
            }
            sync.reset_event_object(store, event_obj);
        }
    }

    pub fn set_async_wait_handle(&mut self, id: AsyncId, wait_handle: u32) {
        if let Some(op) = self.asyncs.get_mut(id) {
            op.wait_handle = wait_handle;
        }
    }

    pub fn set_async_state(
        &mut self,
        id: AsyncId,
        pending: bool,
        blocking: bool,
        alerted: bool,
        unknown_status: bool,
    ) {
        if let Some(op) = self.asyncs.get_mut(id) {
            op.pending = pending;
            op.blocking = blocking;
            op.alerted = alerted;
            op.unknown_status = unknown_status;
        }
    }

    pub fn set_async_timeout(&mut self, id: AsyncId, timeout_ns: Option<i64>, timeout_status: u32) {
        if let Some(op) = self.asyncs.get_mut(id) {
            op.timeout_ns = timeout_ns;
            op.timeout_status = timeout_status;
        }
    }

    /// Creates an `AsyncOp` paired with an `Iosb`. Callers must reject
    /// `completion.and_then(|c| c.port_obj).is_some() && data.apc != 0` with
    /// `STATUS_INVALID_PARAMETER` before calling (matching `server/async.c:340`).
    #[allow(clippy::too_many_arguments)]
    pub fn create_async(
        &mut self,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        tid: u32,
        fd_id: usize,
        queue_type: AsyncQueueType,
        data: AsyncData,
        in_data: Vec<u8>,
        direct_result: bool,
        completion: Option<AsyncCompletionInfo>,
        timeout_ns: Option<i64>,
    ) -> (AsyncId, ObjectId) {
        let iosb_id = self.iosbs.insert(Iosb {
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            status: STATUS_PENDING,
            result: 0,
            in_data,
            out_data: Vec::new(),
        });
        let iosb_obj = store.insert(
            ObjectKind::Iosb(iosb_id),
            ObjectTypeId::Type,
            false,
            Vec::new(),
        );
        if let Some(iosb) = self.iosbs.get_mut(iosb_id) {
            iosb.obj = iosb_obj;
        }

        if let Some(port_obj) = completion.and_then(|c| c.port_obj) {
            store.grab(port_obj);
        }

        let op_sync = sync.create_internal_sync(true, false);
        let async_id = self.asyncs.insert(AsyncOp {
            id: 0,
            obj: ObjectId {
                index: 0,
                generation: 0,
            },
            tid,
            pid: 0,
            fd_id,
            queue_type,
            data,
            iosb_id,
            iosb_obj,
            event_obj: None,
            wait_handle: 0,
            initial_status: STATUS_PENDING,
            signaled: false,
            pending: !direct_result,
            direct_result,
            alerted: false,
            terminated: false,
            canceled: false,
            unknown_status: false,
            blocking: false,
            is_system: false,
            completion,
            timeout_ns,
            timeout_status: STATUS_IO_TIMEOUT,
            result_ref_owned: false,
            result_delivered: false,
            sync: op_sync,
        });
        let async_obj = store.insert(
            ObjectKind::Async(async_id),
            ObjectTypeId::Type,
            false,
            Vec::new(),
        );
        if let Some(op) = self.asyncs.get_mut(async_id) {
            op.id = async_id;
            op.obj = async_obj;
        }
        (async_id, async_obj)
    }

    /// Transitions a direct-result async into the `STATUS_ALERTED` + `unknown_status`
    /// state (matching `server/async.c:async_handoff` when `get_error() == STATUS_ALERTED`),
    /// priming it for a subsequent `set_async_direct_result` request.
    #[allow(clippy::too_many_arguments)]
    pub fn alert_for_direct_result(
        &mut self,
        id: AsyncId,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        if let Some(op) = self.asyncs.get_mut(id) {
            op.unknown_status = true;
            op.direct_result = true;
        }
        self.terminate_async(
            id,
            STATUS_ALERTED,
            0,
            None,
            store,
            sync,
            select,
            completions,
            procs,
            threads,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_completion(
        &mut self,
        id: AsyncId,
        status: u32,
        information: u64,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let (async_obj, tid, pending, data, completion, event_obj, should_deliver) = {
            let Some(op) = self.asyncs.get_mut(id) else {
                return Vec::new();
            };
            op.timeout_ns = None;
            op.terminated = true;
            let first = !op.result_delivered;
            op.result_delivered = true;
            (
                op.obj,
                op.tid,
                op.pending,
                op.data,
                op.completion,
                op.event_obj,
                first,
            )
        };
        if !should_deliver {
            return Vec::new();
        }

        let mut wakeups = Vec::new();
        if pending || !is_nt_error(status) {
            if data.apc != 0 {
                let mut call = ApcCall::default();
                call.user.r#type = ApcType::User as i32;
                call.user.flags = 0;
                call.user.func = data.apc;
                call.user.args = [data.apc_context, data.iosb, 0];
                if let Ok(Some(w)) = select.queue_user_apc(tid, tid, call, 0, store, sync) {
                    wakeups.push(w);
                }
            } else if data.apc_context != 0
                && let Some(comp) = completion
                && (pending || (comp.flags & FILE_SKIP_COMPLETION_PORT_ON_SUCCESS) == 0)
                && let Some(port_obj) = comp.port_obj
            {
                let pkt = CompletionPacket {
                    ckey: comp.key,
                    cvalue: data.apc_context,
                    status,
                    information,
                };
                wakeups.extend(
                    completions.add_completion_to_obj(port_obj, pkt, store, sync, select, threads),
                );
            }
            if let Some(ev_obj) = event_obj
                && let Some(out) = sync.signal_event_object(store, ev_obj)
            {
                wakeups.extend(select.notify_object_signaled(
                    out.obj,
                    out.wake_count,
                    store,
                    sync,
                ));
            }
        }

        let mut need_signal = false;
        if let Some(op) = self.asyncs.get_mut(id)
            && !op.signaled
        {
            op.signaled = true;
            if let Some(ref h) = op.sync {
                sync.signal_inproc(h);
            }
            need_signal = true;
        }
        if need_signal {
            wakeups.extend(select.mark_object_signaled(async_obj, store, sync));
        }
        wakeups
    }

    #[cfg(test)]
    pub fn find_by_user(&self, user_arg: u64) -> Option<ObjectId> {
        self.asyncs
            .slots
            .iter()
            .flatten()
            .find(|op| op.data.user == user_arg)
            .map(|op| op.obj)
    }

    /// Marks a pending `AsyncOp` as asynchronous (`direct_result = false`, `pending = true`)
    /// once its initiating request returns `STATUS_PENDING` (matching Wine C `server/async.c:484-485`).
    pub fn mark_async_indirect_pending(&mut self, id: AsyncId) {
        if let Some(op) = self.asyncs.get_mut(id) {
            op.direct_result = false;
            op.pending = true;
        }
    }

    /// Marks a synchronously completed `AsyncOp` signaled and delivers its
    /// completion (APC / IOCP / `OVERLAPPED.hEvent`) unless skipped by
    /// `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`, so `ntdll`'s `wait_async(reply->wait)`
    /// completes immediately and IOCP-bound named pipes receive immediate completions
    /// (matching Wine C `server/async.c`).
    #[allow(clippy::too_many_arguments)]
    pub fn mark_immediate_signaled(
        &mut self,
        id: AsyncId,
        status: u32,
        result: u32,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let Some(op) = self.asyncs.get_mut(id) else {
            return Vec::new();
        };
        if let Some(iosb) = self.iosbs.get_mut(op.iosb_id) {
            iosb.status = status;
            iosb.result = result;
        }
        self.deliver_completion(
            id,
            status,
            result as u64,
            store,
            sync,
            select,
            completions,
            threads,
        )
    }

    /// Terminates an async request: updates its `Iosb`, queues `APC_ASYNC_IO` when
    /// `!direct_result`, and runs `deliver_completion` immediately for any status other
    /// than `STATUS_ALERTED` (brief-aligned; unlike Wine C `server/async.c`, which defers
    /// user-APC/event/IOCP delivery until the client replies with the APC result).
    #[allow(clippy::too_many_arguments)]
    pub fn terminate_async(
        &mut self,
        id: AsyncId,
        status: u32,
        result: u32,
        out_data: Option<Vec<u8>>,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let (tid, pid, direct_result, blocking, pending, data, iosb_id, has_out_data) = {
            let Some(op) = self.asyncs.get_mut(id) else {
                return Vec::new();
            };
            if op.terminated {
                return Vec::new();
            }
            op.terminated = true;
            if status == STATUS_ALERTED {
                op.alerted = true;
            }
            let mut has_out = false;
            if let Some(iosb) = self.iosbs.get_mut(op.iosb_id) {
                if iosb.status == STATUS_PENDING {
                    iosb.status = status;
                    iosb.result = result;
                }
                if let Some(bytes) = out_data {
                    has_out = !bytes.is_empty();
                    iosb.out_data = bytes;
                } else {
                    has_out = !iosb.out_data.is_empty();
                }
            }
            (
                op.tid,
                op.pid,
                op.direct_result,
                op.blocking,
                op.pending,
                op.data,
                op.iosb_id,
                has_out,
            )
        };
        let _ = iosb_id;

        let mut wakeups = Vec::new();
        if !direct_result {
            let sb = if is_nt_error(status) && (blocking || !pending) {
                0
            } else {
                data.iosb
            };
            let apc_status = if has_out_data { STATUS_ALERTED } else { status };
            let mut call = ApcCall::default();
            call.async_io = ApcCallAsyncIo {
                r#type: ApcType::AsyncIo as i32,
                status: apc_status,
                user: data.user,
                sb,
                result,
            };
            let owner_pid = if pid != 0 {
                Some(pid)
            } else {
                threads.get(tid).map(|t| t.pid)
            };
            // Never queue `APC_ASYNC_IO` onto a terminated thread or a reused `tid`
            // belonging to a different process.
            let target_alive_same_proc = threads.get(tid).is_some_and(|t| {
                (pid == 0 || t.pid == pid)
                    && t.state != crate::standalone::thread::ThreadState::Terminated
            });
            let target_unix = owner_pid.and_then(|opid| {
                procs
                    .get(opid)
                    .filter(|p| p.startup_state == crate::standalone::process::StartupState::Done)
                    .and_then(|p| threads.get(tid).map(|t| (p.unix_pid, t.unix_tid)))
            });
            if target_alive_same_proc
                && let Some(opid) = owner_pid
                && let Some(proc) = procs.get_mut(opid)
                && let Ok((tmp_h, maybe_w)) = select.queue_system_apc_with_signal(
                    tid,
                    target_unix,
                    tid,
                    call,
                    0,
                    store,
                    &mut proc.handles,
                    sync,
                )
            {
                // Drop the caller handle immediately; SelectEngine retains its queue ref.
                if let Ok(closed_obj) = proc.handles.close(tmp_h)
                    && let Some(removed) = store.release_from_handle(closed_obj)
                {
                    select.destroy_apc_object(&removed.kind, sync);
                }
                if let Some(w) = maybe_w {
                    wakeups.push(w);
                }
            }
        }

        // When `APC_ASYNC_IO` carries `STATUS_ALERTED` (`!direct_result && has_out_data`),
        // defer event/IOCP delivery until `get_async_result` drains `out_data` so a
        // non-alertable `WaitForSingleObject(event)` never wakes before the buffer is filled.
        if status != STATUS_ALERTED && (direct_result || !has_out_data) {
            wakeups.extend(self.deliver_completion(
                id,
                status,
                result as u64,
                store,
                sync,
                select,
                completions,
                threads,
            ));
        }

        wakeups
    }

    /// Transfers ownership of an external queue's `async_obj` ref into `AsyncEngine`
    /// so `handle_get_async_result*_with_cleanup` (or thread/process teardown) releases
    /// it once the client consumes the IOSB. Returns `false` if already owned, direct,
    /// canceled, or missing (in which case the caller must release its ref immediately).
    pub fn handoff_result_ref(&mut self, id: AsyncId) -> bool {
        let Some(op) = self.asyncs.get_mut(id) else {
            return false;
        };
        if op.result_ref_owned || op.direct_result || op.canceled {
            return false;
        }
        op.result_ref_owned = true;
        true
    }

    pub fn release_async_obj_ref(
        &mut self,
        async_obj: ObjectId,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) {
        if let Some(removed) = store.release(async_obj)
            && let ObjectKind::Async(idx) = removed.kind
        {
            select.clear_object_signaled(async_obj);
            for dep in self.destroy_async_object(idx, sync) {
                if let Some(dep_removed) = store.release(dep) {
                    match dep_removed.kind {
                        ObjectKind::Iosb(iosb_idx) => self.destroy_iosb_object(iosb_idx),
                        ObjectKind::IoCompletion(port_idx) => {
                            select.clear_object_signaled(dep);
                            completions.destroy_completion_object(port_idx, sync);
                        }
                        ObjectKind::Event(_)
                        | ObjectKind::KeyedEvent(_)
                        | ObjectKind::Mutex(_)
                        | ObjectKind::Semaphore(_)
                        | ObjectKind::Timer(_) => sync.destroy_object(&dep_removed.kind),
                        _ => {}
                    }
                }
            }
        }
    }

    pub fn handle_get_async_result(
        &mut self,
        cur_tid: u32,
        user_arg: u64,
        max_reply: usize,
        _store: &mut ObjectStore,
    ) -> Result<(u32, u32, Vec<u8>), u32> {
        let iosb_id = self
            .asyncs
            .slots
            .iter()
            .flatten()
            .find(|op| op.tid == cur_tid && op.data.user == user_arg)
            .map(|op| op.iosb_id)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let iosb = self.iosbs.get_mut(iosb_id).ok_or(STATUS_INVALID_PARAMETER)?;
        let out = if !iosb.out_data.is_empty() && max_reply > 0 {
            let mut bytes = std::mem::take(&mut iosb.out_data);
            bytes.truncate(max_reply);
            bytes
        } else {
            Vec::new()
        };
        Ok((iosb.status, iosb.result, out))
    }

    pub fn handle_get_async_result_in_proc(
        &mut self,
        cur_pid: u32,
        cur_tid: u32,
        user_arg: u64,
        max_reply: usize,
        _store: &mut ObjectStore,
    ) -> Result<(u32, u32, Vec<u8>), u32> {
        let iosb_id = self
            .asyncs
            .slots
            .iter()
            .flatten()
            .find(|op| {
                op.data.user == user_arg
                    && (op.tid == cur_tid || (cur_pid != 0 && op.pid == cur_pid))
            })
            .map(|op| op.iosb_id)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let iosb = self.iosbs.get_mut(iosb_id).ok_or(STATUS_INVALID_PARAMETER)?;
        let out = if !iosb.out_data.is_empty() && max_reply > 0 {
            let mut bytes = std::mem::take(&mut iosb.out_data);
            bytes.truncate(max_reply);
            bytes
        } else {
            Vec::new()
        };
        Ok((iosb.status, iosb.result, out))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_async_result_with_cleanup(
        &mut self,
        cur_tid: u32,
        user_arg: u64,
        max_reply: usize,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) -> Result<(u32, u32, Vec<u8>), u32> {
        let (aid, iosb_id, aobj, release_ref) = self
            .asyncs
            .slots
            .iter()
            .flatten()
            .find(|op| op.tid == cur_tid && op.data.user == user_arg)
            .map(|op| (op.id, op.iosb_id, op.obj, op.result_ref_owned))
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let iosb = self.iosbs.get_mut(iosb_id).ok_or(STATUS_INVALID_PARAMETER)?;
        let out = if !iosb.out_data.is_empty() && max_reply > 0 {
            let mut bytes = std::mem::take(&mut iosb.out_data);
            bytes.truncate(max_reply);
            bytes
        } else {
            Vec::new()
        };
        let status = iosb.status;
        let result = iosb.result;
        if release_ref {
            if let Some(op) = self.asyncs.get_mut(aid) {
                op.result_ref_owned = false;
            }
            self.release_async_obj_ref(aobj, store, sync, select, completions);
        }
        Ok((status, result, out))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_async_result_in_proc_with_cleanup(
        &mut self,
        cur_pid: u32,
        cur_tid: u32,
        user_arg: u64,
        max_reply: usize,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
    ) -> Result<(u32, u32, Vec<u8>), u32> {
        let mut threads = ThreadTable::new();
        self.handle_get_async_result_in_proc_with_delivery(
            cur_pid,
            cur_tid,
            user_arg,
            max_reply,
            store,
            sync,
            select,
            completions,
            &mut threads,
        )
        .map(|(st, res, out, _)| (st, res, out))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_async_result_in_proc_with_delivery(
        &mut self,
        cur_pid: u32,
        cur_tid: u32,
        user_arg: u64,
        max_reply: usize,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        threads: &mut ThreadTable,
    ) -> Result<(u32, u32, Vec<u8>, Vec<WaitWakeup>), u32> {
        let matches_caller = |op: &AsyncOp| {
            op.data.user == user_arg
                && (op.tid == cur_tid || (cur_pid != 0 && op.pid == cur_pid))
        };
        let (aid, iosb_id, aobj, release_ref) = self
            .asyncs
            .slots
            .iter()
            .flatten()
            .find(|op| {
                matches_caller(op)
                    && self
                        .iosbs
                        .get(op.iosb_id)
                        .is_some_and(|i| !i.out_data.is_empty())
            })
            .or_else(|| self.asyncs.slots.iter().flatten().find(|op| matches_caller(op)))
            .map(|op| (op.id, op.iosb_id, op.obj, op.result_ref_owned))
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let iosb = self.iosbs.get_mut(iosb_id).ok_or(STATUS_INVALID_PARAMETER)?;
        let out = if !iosb.out_data.is_empty() && max_reply > 0 {
            let mut bytes = std::mem::take(&mut iosb.out_data);
            bytes.truncate(max_reply);
            bytes
        } else {
            Vec::new()
        };
        let status = iosb.status;
        let result = iosb.result;
        let wakeups = if status != STATUS_PENDING && status != STATUS_ALERTED {
            self.deliver_completion(
                aid,
                status,
                result as u64,
                store,
                sync,
                select,
                completions,
                threads,
            )
        } else {
            Vec::new()
        };
        if release_ref {
            if let Some(op) = self.asyncs.get_mut(aid) {
                op.result_ref_owned = false;
            }
            self.release_async_obj_ref(aobj, store, sync, select, completions);
        }
        Ok((status, result, out, wakeups))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_async_direct_result(
        &mut self,
        cur_tid: u32,
        req: &SetAsyncDirectResultRequest,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<(u32, Vec<WaitWakeup>), u32> {
        let (wait_handle, _requeue_fd, wakeups) = self.handle_set_async_direct_result_with_fd(
            cur_tid,
            req,
            store,
            sync,
            select,
            completions,
            procs,
            threads,
        )?;
        Ok((wait_handle, wakeups))
    }

    /// Variant of [`Self::handle_set_async_direct_result`] that also returns `Some(fd_id)`
    /// when `req.status == STATUS_PENDING` so the caller (e.g. `dispatch.rs`) can invoke
    /// `SocketEngine::reselect_by_fd` to re-arm `POLLIN`/`POLLOUT` in epoll.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_async_direct_result_with_fd(
        &mut self,
        cur_tid: u32,
        req: &SetAsyncDirectResultRequest,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Result<(u32, Option<usize>, Vec<WaitWakeup>), u32> {
        let (obj, _) = resolve_handle(procs, threads, cur_tid, req.handle)?;
        let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::Async(async_id) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        let status = req.status;

        let (owner_pid, wait_handle, blocking, fd_id) = {
            let op = self.asyncs.get_mut(async_id).ok_or(STATUS_INVALID_HANDLE)?;
            if !op.unknown_status || !op.terminated || !op.alerted {
                return Err(STATUS_INVALID_PARAMETER);
            }
            op.initial_status = status;
            op.unknown_status = false;
            if status == STATUS_PENDING {
                op.direct_result = false;
                op.pending = true;
                op.terminated = false;
                op.alerted = false;
            } else if req.mark_pending != 0 {
                op.pending = true;
            }
            if let Some(iosb) = self.iosbs.get_mut(op.iosb_id) {
                iosb.status = status;
                if status != STATUS_PENDING {
                    iosb.result = req.information as u32;
                }
            }
            let opid = if op.pid != 0 {
                op.pid
            } else {
                threads.get(op.tid).map(|t| t.pid).unwrap_or(0)
            };
            (opid, op.wait_handle, op.blocking, op.fd_id)
        };

        let wakeups = if status != STATUS_PENDING {
            self.deliver_completion(
                async_id,
                status,
                req.information,
                store,
                sync,
                select,
                completions,
                threads,
            )
        } else {
            Vec::new()
        };

        let ret_handle = if status != STATUS_PENDING || !blocking {
            if let Some(op) = self.asyncs.get_mut(async_id) {
                op.wait_handle = 0;
            }
            if wait_handle != 0
                && let Some(proc) = procs.get_mut(owner_pid)
                && proc
                    .handles
                    .get(wait_handle)
                    .is_some_and(|e| e.obj == obj)
                && let Ok(closed_obj) = proc.handles.close(wait_handle)
                && let Some(removed) = store.release_from_handle(closed_obj)
                && let ObjectKind::Async(idx) = removed.kind
            {
                select.clear_object_signaled(closed_obj);
                for dep in self.destroy_async_object(idx, sync) {
                    if let Some(dep_removed) = store.release(dep) {
                        match dep_removed.kind {
                            ObjectKind::Iosb(iosb_idx) => self.destroy_iosb_object(iosb_idx),
                            ObjectKind::IoCompletion(port_idx) => {
                                select.clear_object_signaled(dep);
                                completions.destroy_completion_object(port_idx, sync);
                            }
                            ObjectKind::Event(_)
                            | ObjectKind::KeyedEvent(_)
                            | ObjectKind::Mutex(_)
                            | ObjectKind::Semaphore(_)
                            | ObjectKind::Timer(_) => sync.destroy_object(&dep_removed.kind),
                            _ => {}
                        }
                    }
                }
            }
            0
        } else {
            wait_handle
        };

        let requeue_fd = if status == STATUS_PENDING {
            Some(fd_id)
        } else {
            None
        };
        Ok((ret_handle, requeue_fd, wakeups))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cancel_async_for_fd(
        &mut self,
        fd_id: usize,
        only_tid: Option<u32>,
        iosb_filter: u64,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> (bool, Vec<WaitWakeup>) {
        let ids: Vec<AsyncId> = self
            .asyncs
            .slots
            .iter()
            .flatten()
            .filter(|op| {
                !op.terminated
                    && !op.is_system
                    && (fd_id == usize::MAX || op.fd_id == fd_id)
                    && only_tid.is_none_or(|t| op.tid == t)
                    && (iosb_filter == 0 || op.data.iosb == iosb_filter)
            })
            .map(|op| op.id)
            .collect();

        let matched = !ids.is_empty();
        let mut wakeups = Vec::new();
        for id in ids {
            if let Some(op) = self.asyncs.get_mut(id) {
                op.canceled = true;
            }
            wakeups.extend(self.terminate_async(
                id,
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
        }
        (matched, wakeups)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cancel_sync_for_thread(
        &mut self,
        tid: u32,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        self.cancel_sync_for_thread_iosb(
            tid,
            0,
            store,
            sync,
            select,
            completions,
            procs,
            threads,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cancel_sync_for_thread_iosb(
        &mut self,
        tid: u32,
        iosb_filter: u64,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let ids: Vec<AsyncId> = self
            .asyncs
            .slots
            .iter()
            .flatten()
            .filter(|op| {
                !op.terminated
                    && !op.canceled
                    && op.blocking
                    && op.tid == tid
                    && (iosb_filter == 0 || op.data.iosb == iosb_filter)
            })
            .map(|op| op.id)
            .collect();
        let mut wakeups = Vec::new();
        for id in ids {
            if let Some(op) = self.asyncs.get_mut(id) {
                op.canceled = true;
            }
            wakeups.extend(self.terminate_async(
                id,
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
        }
        wakeups
    }

    /// Cancels non-system, non-IOCP asyncs owned by a terminating thread, matching
    /// Wine C `server/async.c:cancel_terminating_thread_asyncs` (IOCP-bound asyncs
    /// with `apc_context != 0` and no event outlive the issuing thread).
    #[allow(clippy::too_many_arguments)]
    pub fn cancel_all_for_thread(
        &mut self,
        tid: u32,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let ids: Vec<AsyncId> = self
            .asyncs
            .slots
            .iter()
            .flatten()
            .filter(|op| {
                if op.tid != tid || op.terminated || op.canceled || op.is_system {
                    return false;
                }
                let bound_to_iocp = op.completion.is_some_and(|c| c.port_obj.is_some())
                    && op.data.apc_context != 0
                    && op.event_obj.is_none();
                !bound_to_iocp
            })
            .map(|op| op.id)
            .collect();
        let release_objs: Vec<(AsyncId, ObjectId)> = self
            .asyncs
            .slots
            .iter()
            .flatten()
            .filter(|op| {
                if op.tid != tid || !op.result_ref_owned || op.is_system {
                    return false;
                }
                let bound_to_iocp = op.completion.is_some_and(|c| c.port_obj.is_some())
                    && op.data.apc_context != 0
                    && op.event_obj.is_none();
                !bound_to_iocp
            })
            .map(|op| (op.id, op.obj))
            .collect();
        let mut wakeups = Vec::new();
        for id in ids {
            if let Some(op) = self.asyncs.get_mut(id) {
                op.canceled = true;
            }
            wakeups.extend(self.terminate_async(
                id,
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
        }
        for (id, aobj) in release_objs {
            if let Some(op) = self.asyncs.get_mut(id) {
                op.result_ref_owned = false;
            }
            self.release_async_obj_ref(aobj, store, sync, select, completions);
        }
        wakeups
    }

    /// Cancels all asyncs owned by a terminating process (including IOCP-bound ops),
    /// matching Wine C `server/async.c:cancel_terminating_process_asyncs`.
    #[allow(clippy::too_many_arguments)]
    pub fn cancel_all_for_process(
        &mut self,
        pid: u32,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let ids: Vec<AsyncId> = self
            .asyncs
            .slots
            .iter()
            .flatten()
            .filter(|op| {
                if op.terminated || op.canceled {
                    return false;
                }
                let owner_pid = if op.pid != 0 {
                    Some(op.pid)
                } else {
                    threads.get(op.tid).map(|t| t.pid)
                };
                owner_pid == Some(pid)
            })
            .map(|op| op.id)
            .collect();
        let release_objs: Vec<(AsyncId, ObjectId)> = self
            .asyncs
            .slots
            .iter()
            .flatten()
            .filter(|op| {
                if !op.result_ref_owned {
                    return false;
                }
                let owner_pid = if op.pid != 0 {
                    Some(op.pid)
                } else {
                    threads.get(op.tid).map(|t| t.pid)
                };
                owner_pid == Some(pid)
            })
            .map(|op| (op.id, op.obj))
            .collect();
        let mut wakeups = Vec::new();
        for id in ids {
            if let Some(op) = self.asyncs.get_mut(id) {
                op.canceled = true;
            }
            wakeups.extend(self.terminate_async(
                id,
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
        }
        for (id, aobj) in release_objs {
            if let Some(op) = self.asyncs.get_mut(id) {
                op.result_ref_owned = false;
            }
            self.release_async_obj_ref(aobj, store, sync, select, completions);
        }
        wakeups
    }

    pub fn next_timeout_ns(&self) -> Option<i64> {
        self.asyncs
            .slots
            .iter()
            .flatten()
            .filter(|op| !op.terminated)
            .filter_map(|op| op.timeout_ns)
            .min()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn expire_timeouts(
        &mut self,
        now_ns: i64,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        completions: &mut CompletionEngine,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
    ) -> Vec<WaitWakeup> {
        let expired: Vec<(AsyncId, u32)> = self
            .asyncs
            .slots
            .iter()
            .flatten()
            .filter(|op| !op.terminated && op.timeout_ns.is_some_and(|t| t <= now_ns))
            .map(|op| (op.id, op.timeout_status))
            .collect();
        let mut wakeups = Vec::new();
        for (id, status) in expired {
            if let Some(op) = self.asyncs.get_mut(id) {
                op.timeout_ns = None;
            }
            wakeups.extend(self.terminate_async(
                id,
                status,
                0,
                None,
                store,
                sync,
                select,
                completions,
                procs,
                threads,
            ));
        }
        wakeups
    }

    pub fn destroy_async_object(&mut self, idx: AsyncId, sync: &mut SyncEngine) -> Vec<ObjectId> {
        let Some(mut op) = self.asyncs.remove(idx) else {
            return Vec::new();
        };
        if let Some(h) = op.sync.take() {
            sync.destroy_inproc_sync(h);
        }
        let mut deps = Vec::new();
        if let Some(ev) = op.event_obj.take() {
            deps.push(ev);
        }
        if let Some(port) = op.completion.and_then(|c| c.port_obj) {
            deps.push(port);
        }
        deps.push(op.iosb_obj);
        deps
    }

    pub fn destroy_iosb_object(&mut self, idx: IosbId) {
        let _ = self.iosbs.remove(idx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        ApcType, AsyncData, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS, IMAGE_FILE_MACHINE_AMD64,
        SELECT_INTERRUPTIBLE, STATUS_ALERTED, STATUS_CANCELLED, STATUS_INVALID_PARAMETER,
        STATUS_IO_TIMEOUT, STATUS_PENDING, STATUS_SUCCESS, STATUS_WAIT_0, SYNCHRONIZE, SelectOp,
        SelectOpWait, SelectOpcode, SetAsyncDirectResultRequest, TIMEOUT_INFINITE,
    };
    use crate::registry::Registry;
    use crate::standalone::completion::{
        CompletionEngine, CompletionPacket, IO_COMPLETION_ALL_ACCESS, RemoveCompletionOutcome,
    };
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
        completions: CompletionEngine,
        async_io: AsyncEngine,
        pid: u32,
        tid: u32,
        port_h: u32,
        port_obj: ObjectId,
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
            let mut completions = CompletionEngine::new();
            let (pid, _) = procs.create_bootstrap_process(
                &mut store,
                &mut sync,
                &mut tokens,
                None,
                IMAGE_FILE_MACHINE_AMD64,
            );
            let (tid, _) = threads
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
            let (port_h, _) = completions
                .create_completion(
                    &mut store,
                    &ns,
                    &mut procs,
                    &threads,
                    &mut sync,
                    tid,
                    IO_COMPLETION_ALL_ACCESS,
                    0,
                    &[0u8; 16],
                )
                .unwrap();
            let port_obj = procs.get(pid).unwrap().handles.get(port_h).unwrap().obj;
            Self {
                procs,
                threads,
                store,
                ns,
                sync,
                select,
                completions,
                async_io: AsyncEngine::new(),
                pid,
                tid,
                port_h,
                port_obj,
            }
        }

        fn alloc_wait_handle(&mut self, obj: ObjectId) -> u32 {
            let h = self
                .procs
                .get_mut(self.pid)
                .unwrap()
                .handles
                .alloc(obj, SYNCHRONIZE, 0)
                .unwrap();
            self.store.grab_for_handle(obj);
            h
        }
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
    fn async_lifecycle_terminate_get_result_and_cancel() {
        let mut h = Harness::new();
        let ev = h
            .sync
            .create_event(
                &mut h.store,
                &h.ns,
                &mut h.procs.get_mut(h.pid).unwrap().handles,
                0x001F_0003,
                true,
                true,
                &[],
            )
            .unwrap();

        let data = AsyncData {
            handle: 10,
            event: ev.handle,
            iosb: 0x2000,
            user: 0x1001,
            apc: 0,
            apc_context: 0xCAFE,
        };
        let (aid, _aobj) = h.async_io.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            7,
            AsyncQueueType::Read,
            data,
            vec![1, 2, 3],
            false,
            Some(AsyncCompletionInfo {
                port_obj: Some(h.port_obj),
                key: 0xBEEF,
                flags: 0,
            }),
            Some(5000),
        );
        h.async_io.set_async_pid(aid, h.pid);
        h.async_io
            .set_async_event(aid, ev.obj, &mut h.store, &mut h.sync);
        // Event must have been reset when attached to the async op.
        assert_eq!(
            h.sync
                .query_event(&h.store, &h.procs.get(h.pid).unwrap().handles, ev.handle),
            Ok((true, false))
        );

        // Before termination: get_async_result returns STATUS_PENDING.
        assert_eq!(
            h.async_io
                .handle_get_async_result(h.tid, 0x1001, 64, &mut h.store),
            Ok((STATUS_PENDING, 0, Vec::new()))
        );

        // Park a wait on ev to confirm wakeup on terminate_async.
        let (op, op_sz) = wait_single(ev.handle);
        assert_eq!(
            h.select
                .select_op(
                    h.pid,
                    h.tid,
                    555,
                    0,
                    TIMEOUT_INFINITE,
                    &op,
                    op_sz,
                    0,
                    Default::default(),
                    &mut h.store,
                    &mut h.procs.get_mut(h.pid).unwrap().handles,
                    &mut h.sync,
                    100,
                    100,
                )
                .status,
            STATUS_PENDING
        );

        let wakeups = h.async_io.terminate_async(
            aid,
            STATUS_SUCCESS,
            5,
            Some(b"hello".to_vec()),
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        // When `!direct_result && has_out_data`, event/IOCP delivery is deferred until
        // `get_async_result` drains `out_data` so waiters never wake before the buffer is filled.
        assert!(
            !wakeups.iter().any(|w| {
                w.tid == h.tid && w.reply.cookie == 555 && w.reply.signaled == STATUS_WAIT_0 as i32
            }),
            "event wakeup must be deferred until get_async_result drains out_data"
        );

        // APC_ASYNC_IO queued with STATUS_ALERTED because out_data is non-empty.
        let none_op = SelectOp {
            op: SelectOpcode::None as i32,
        };
        let sel_apc = h.select.select_op(
            h.pid,
            h.tid,
            556,
            SELECT_INTERRUPTIBLE,
            0,
            &none_op,
            4,
            0,
            Default::default(),
            &mut h.store,
            &mut h.procs.get_mut(h.pid).unwrap().handles,
            &mut h.sync,
            100,
            100,
        );
        let apc = sel_apc.apc_call.expect("APC_ASYNC_IO must be queued");
        let async_io_apc = unsafe { apc.async_io };
        assert_eq!(async_io_apc.r#type, ApcType::AsyncIo as i32);
        assert_eq!(async_io_apc.status, STATUS_ALERTED);
        assert_eq!(async_io_apc.user, 0x1001);
        assert_eq!(async_io_apc.sb, 0x2000);
        assert_eq!(async_io_apc.result, 5);

        // Re-park wait on ev (`sel_apc` replaced the earlier 555 wait on `h.tid`).
        let (op2, op2_sz) = wait_single(ev.handle);
        assert_eq!(
            h.select
                .select_op(
                    h.pid,
                    h.tid,
                    557,
                    0,
                    TIMEOUT_INFINITE,
                    &op2,
                    op2_sz,
                    0,
                    Default::default(),
                    &mut h.store,
                    &mut h.procs.get_mut(h.pid).unwrap().handles,
                    &mut h.sync,
                    100,
                    100,
                )
                .status,
            STATUS_PENDING
        );

        // get_async_result returns output payload once, delivers deferred event/IOCP, and clears out_data.
        let (gar_status, gar_res, gar_out, gar_wakeups) = h
            .async_io
            .handle_get_async_result_in_proc_with_delivery(
                h.pid,
                h.tid,
                0x1001,
                64,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!((gar_status, gar_res, gar_out), (STATUS_SUCCESS, 5, b"hello".to_vec()));
        assert!(gar_wakeups.iter().any(|w| {
            w.tid == h.tid && w.reply.cookie == 557 && w.reply.signaled == STATUS_WAIT_0 as i32
        }));

        // Completion packet delivered to IOCP upon get_async_result.
        let removed = h
            .completions
            .handle_remove_completion(
                h.tid,
                &crate::protocol::RemoveCompletionRequest {
                    handle: h.port_h,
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
        assert_eq!(
            removed,
            RemoveCompletionOutcome::Immediate(CompletionPacket {
                ckey: 0xBEEF,
                cvalue: 0xCAFE,
                status: STATUS_SUCCESS,
                information: 5,
            })
        );
        assert_eq!(
            h.async_io
                .handle_get_async_result(h.tid, 0x1001, 64, &mut h.store),
            Ok((STATUS_SUCCESS, 5, Vec::new()))
        );

        // cancel_async_for_fd sets STATUS_CANCELLED.
        let (aid2, _) = h.async_io.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            42,
            AsyncQueueType::Wait,
            AsyncData {
                user: 0x1002,
                iosb: 0x2002,
                ..Default::default()
            },
            Vec::new(),
            false,
            None,
            None,
        );
        let (canceled, _) = h.async_io.cancel_async_for_fd(
            42,
            Some(h.tid),
            0,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        assert!(canceled);
        assert_eq!(
            h.async_io
                .handle_get_async_result(h.tid, 0x1002, 64, &mut h.store),
            Ok((STATUS_CANCELLED, 0, Vec::new()))
        );
        assert!(h.async_io.get(aid2).unwrap().canceled);

        // cancel_sync_for_thread cancels blocking ops only.
        let (aid_blk, _) = h.async_io.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            43,
            AsyncQueueType::Read,
            AsyncData {
                user: 0x1003,
                ..Default::default()
            },
            Vec::new(),
            false,
            None,
            None,
        );
        h.async_io.set_async_state(aid_blk, true, true, false, false);
        let (aid_iocp, _) = h.async_io.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            44,
            AsyncQueueType::Read,
            AsyncData {
                user: 0x1004,
                apc_context: 0x999,
                ..Default::default()
            },
            Vec::new(),
            false,
            Some(AsyncCompletionInfo {
                port_obj: Some(h.port_obj),
                key: 1,
                flags: 0,
            }),
            Some(9_000),
        );
        h.async_io.cancel_sync_for_thread(
            h.tid,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        assert_eq!(
            h.async_io
                .handle_get_async_result(h.tid, 0x1003, 64, &mut h.store),
            Ok((STATUS_CANCELLED, 0, Vec::new()))
        );
        assert_eq!(
            h.async_io
                .handle_get_async_result(h.tid, 0x1004, 64, &mut h.store),
            Ok((STATUS_PENDING, 0, Vec::new()))
        );

        // cancel_all_for_thread skips IOCP-bound async with apc_context and no event.
        h.async_io.cancel_all_for_thread(
            h.tid,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        assert_eq!(
            h.async_io
                .handle_get_async_result(h.tid, 0x1004, 64, &mut h.store),
            Ok((STATUS_PENDING, 0, Vec::new()))
        );

        // expire_timeouts completes the remaining IOCP async with STATUS_IO_TIMEOUT.
        assert_eq!(h.async_io.next_timeout_ns(), Some(9_000));
        h.async_io.expire_timeouts(
            9_000,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        assert_eq!(
            h.async_io
                .handle_get_async_result(h.tid, 0x1004, 64, &mut h.store),
            Ok((STATUS_IO_TIMEOUT, 0, Vec::new()))
        );
        assert!(h.async_io.get(aid_iocp).unwrap().terminated);
    }

    #[test]
    fn set_async_direct_result_requeue_and_complete() {
        let mut h = Harness::new();

        // Case A: mark_pending == 0 with FILE_SKIP_COMPLETION_PORT_ON_SUCCESS -> skips IOCP.
        let (a1, obj1) = h.async_io.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            10,
            AsyncQueueType::Read,
            AsyncData {
                user: 0x2001,
                apc_context: 0x111,
                ..Default::default()
            },
            Vec::new(),
            true,
            Some(AsyncCompletionInfo {
                port_obj: Some(h.port_obj),
                key: 0xAA,
                flags: FILE_SKIP_COMPLETION_PORT_ON_SUCCESS,
            }),
            None,
        );
        let wh1 = h.alloc_wait_handle(obj1);
        h.async_io.set_async_wait_handle(a1, wh1);
        // Not yet alerted -> STATUS_INVALID_PARAMETER.
        assert_eq!(
            h.async_io.handle_set_async_direct_result(
                h.tid,
                &SetAsyncDirectResultRequest {
                    handle: wh1,
                    status: STATUS_SUCCESS,
                    information: 12,
                    mark_pending: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            ),
            Err(STATUS_INVALID_PARAMETER)
        );
        h.async_io.alert_for_direct_result(
            a1,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        let (ret_h1, _) = h
            .async_io
            .handle_set_async_direct_result(
                h.tid,
                &SetAsyncDirectResultRequest {
                    handle: wh1,
                    status: STATUS_SUCCESS,
                    information: 12,
                    mark_pending: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(ret_h1, 0);
        assert!(h.procs.get(h.pid).unwrap().handles.get(wh1).is_none());
        assert_eq!(
            h.completions
                .handle_query_completion(h.tid, h.port_h, &h.store, &h.procs, &h.threads),
            Ok(0)
        );

        // Case B: mark_pending != 0 with FILE_SKIP_COMPLETION_PORT_ON_SUCCESS -> posts IOCP.
        let (a2, obj2) = h.async_io.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            11,
            AsyncQueueType::Write,
            AsyncData {
                user: 0x2002,
                apc_context: 0x222,
                ..Default::default()
            },
            Vec::new(),
            true,
            Some(AsyncCompletionInfo {
                port_obj: Some(h.port_obj),
                key: 0xBB,
                flags: FILE_SKIP_COMPLETION_PORT_ON_SUCCESS,
            }),
            None,
        );
        let wh2 = h.alloc_wait_handle(obj2);
        h.async_io.set_async_wait_handle(a2, wh2);
        h.async_io.alert_for_direct_result(
            a2,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        let (ret_h2, _) = h
            .async_io
            .handle_set_async_direct_result(
                h.tid,
                &SetAsyncDirectResultRequest {
                    handle: wh2,
                    status: STATUS_SUCCESS,
                    information: 24,
                    mark_pending: 1,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(ret_h2, 0);
        assert_eq!(
            h.completions.handle_remove_completion(
                h.tid,
                &crate::protocol::RemoveCompletionRequest {
                    handle: h.port_h,
                    alertable: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &mut h.threads,
            ),
            Ok(RemoveCompletionOutcome::Immediate(CompletionPacket {
                ckey: 0xBB,
                cvalue: 0x222,
                status: STATUS_SUCCESS,
                information: 24,
            }))
        );

        // Case C: STATUS_PENDING requeue (non-blocking closes wait handle; blocking retains it).
        let (a3, obj3) = h.async_io.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            12,
            AsyncQueueType::Read,
            AsyncData {
                user: 0x2003,
                apc_context: 0x333,
                ..Default::default()
            },
            Vec::new(),
            true,
            Some(AsyncCompletionInfo {
                port_obj: Some(h.port_obj),
                key: 0xCC,
                flags: FILE_SKIP_COMPLETION_PORT_ON_SUCCESS,
            }),
            None,
        );
        let wh3 = h.alloc_wait_handle(obj3);
        h.async_io.set_async_wait_handle(a3, wh3);
        h.async_io.alert_for_direct_result(
            a3,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        let (ret_h3, _) = h
            .async_io
            .handle_set_async_direct_result(
                h.tid,
                &SetAsyncDirectResultRequest {
                    handle: wh3,
                    status: STATUS_PENDING,
                    information: 0,
                    mark_pending: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(ret_h3, 0);
        let op3 = h.async_io.get(a3).unwrap();
        assert!(!op3.direct_result);
        assert!(op3.pending);
        assert!(!op3.terminated);
        assert!(!op3.alerted);
        h.async_io.terminate_async(
            a3,
            STATUS_SUCCESS,
            7,
            None,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        assert_eq!(
            h.completions.handle_remove_completion(
                h.tid,
                &crate::protocol::RemoveCompletionRequest {
                    handle: h.port_h,
                    alertable: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.procs,
                &mut h.threads,
            ),
            Ok(RemoveCompletionOutcome::Immediate(CompletionPacket {
                ckey: 0xCC,
                cvalue: 0x333,
                status: STATUS_SUCCESS,
                information: 7,
            }))
        );

        let (a4, obj4) = h.async_io.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            13,
            AsyncQueueType::Read,
            AsyncData {
                user: 0x2004,
                ..Default::default()
            },
            Vec::new(),
            true,
            None,
            None,
        );
        let wh4 = h.alloc_wait_handle(obj4);
        h.async_io.set_async_wait_handle(a4, wh4);
        h.async_io.set_async_state(a4, false, true, false, false);
        h.async_io.alert_for_direct_result(
            a4,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        let (ret_h4, _) = h
            .async_io
            .handle_set_async_direct_result(
                h.tid,
                &SetAsyncDirectResultRequest {
                    handle: wh4,
                    status: STATUS_PENDING,
                    information: 0,
                    mark_pending: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(ret_h4, wh4);
        assert!(h.procs.get(h.pid).unwrap().handles.get(wh4).is_some());
    }

    #[test]
    fn set_async_direct_result_skips_reused_wait_handle() {
        let mut h = Harness::new();
        let (aid, aobj) = h.async_io.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            20,
            AsyncQueueType::Read,
            AsyncData {
                user: 0x3001,
                ..Default::default()
            },
            Vec::new(),
            true,
            None,
            None,
        );
        let wh = h.alloc_wait_handle(aobj);
        let req_h = h.alloc_wait_handle(aobj);
        h.async_io.set_async_wait_handle(aid, wh);
        h.async_io.alert_for_direct_result(
            aid,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );

        // Close wh and reuse its handle slot for an unrelated Event.
        let closed_aobj = h.procs.get_mut(h.pid).unwrap().handles.close(wh).unwrap();
        assert!(h.store.release_from_handle(closed_aobj).is_none());
        let unrelated_ev = h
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
        assert_eq!(unrelated_ev.handle, wh, "freelist should reuse wait_handle slot");

        let (ret_h, _) = h
            .async_io
            .handle_set_async_direct_result(
                h.tid,
                &SetAsyncDirectResultRequest {
                    handle: req_h,
                    status: STATUS_SUCCESS,
                    information: 4,
                    mark_pending: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(ret_h, 0);
        assert_eq!(
            h.procs
                .get(h.pid)
                .unwrap()
                .handles
                .get(unrelated_ev.handle)
                .map(|e| e.obj),
            Some(unrelated_ev.obj),
            "reused handle slot pointing to unrelated Event must not be closed"
        );
        assert!(h.store.get(unrelated_ev.obj).is_some());
    }

    #[test]
    fn set_async_event_self_replace_and_old_event_destroy() {
        let mut h = Harness::new();
        let ev1_obj = h.sync.create_event_object(&mut h.store, true, true).unwrap();
        let ev2_obj = h.sync.create_event_object(&mut h.store, true, false).unwrap();

        let (aid, _) = h.async_io.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            21,
            AsyncQueueType::Read,
            AsyncData {
                user: 0x3002,
                ..Default::default()
            },
            Vec::new(),
            false,
            None,
            None,
        );
        h.async_io
            .set_async_event(aid, ev1_obj, &mut h.store, &mut h.sync);
        // Drop creator ref so AsyncOp holds the sole reference to ev1_obj.
        assert!(h.store.release(ev1_obj).is_none());
        assert_eq!(h.store.get(ev1_obj).unwrap().ref_count, 1);

        // Self-replacement must grab before release so ev1_obj survives.
        h.async_io
            .set_async_event(aid, ev1_obj, &mut h.store, &mut h.sync);
        assert!(h.store.get(ev1_obj).is_some());
        assert_eq!(h.store.get(ev1_obj).unwrap().ref_count, 1);

        // Replacing with ev2_obj must destroy ev1_obj and keep ev2_obj alive.
        h.async_io
            .set_async_event(aid, ev2_obj, &mut h.store, &mut h.sync);
        assert!(h.store.get(ev1_obj).is_none());
        assert!(h.store.get(ev2_obj).is_some());
    }

    #[test]
    fn cancel_all_for_process_falls_back_to_thread_pid_when_op_pid_zero() {
        let mut h = Harness::new();
        let (aid, _) = h.async_io.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            22,
            AsyncQueueType::Read,
            AsyncData {
                user: 0x3003,
                ..Default::default()
            },
            Vec::new(),
            false,
            None,
            None,
        );
        assert_eq!(h.async_io.get(aid).unwrap().pid, 0);
        h.async_io.cancel_all_for_process(
            h.pid,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        assert_eq!(
            h.async_io
                .handle_get_async_result(h.tid, 0x3003, 64, &mut h.store),
            Ok((STATUS_CANCELLED, 0, Vec::new()))
        );
    }

    #[test]
    fn set_async_direct_result_cascade_clears_signaled_completion_port() {
        let mut h = Harness::new();
        // Post a packet so port_obj is marked signaled in SelectEngine.
        let _ = h.completions.add_completion_to_obj(
            h.port_obj,
            CompletionPacket {
                ckey: 1,
                cvalue: 2,
                status: STATUS_SUCCESS,
                information: 3,
            },
            &h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.threads,
        );
        // Create direct-result async holding a ref to port_obj, then drop all other refs.
        let (aid, aobj) = h.async_io.create_async(
            &mut h.store,
            &mut h.sync,
            h.tid,
            23,
            AsyncQueueType::Read,
            AsyncData {
                user: 0x3004,
                ..Default::default()
            },
            Vec::new(),
            true,
            Some(AsyncCompletionInfo {
                port_obj: Some(h.port_obj),
                key: 0x55,
                flags: 0,
            }),
            None,
        );
        let wh = h.alloc_wait_handle(aobj);
        h.async_io.set_async_wait_handle(aid, wh);
        // Drop creator ref on aobj so wh holds its sole ref.
        assert!(h.store.release(aobj).is_none());
        // Close user handle to port_obj so async op holds its sole ref.
        let closed_port = h
            .procs
            .get_mut(h.pid)
            .unwrap()
            .handles
            .close(h.port_h)
            .unwrap();
        assert!(h.store.release_from_handle(closed_port).is_none());
        assert_eq!(h.store.get(h.port_obj).unwrap().ref_count, 1);

        h.async_io.alert_for_direct_result(
            aid,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.procs,
            &mut h.threads,
        );
        let (ret_h, _) = h
            .async_io
            .handle_set_async_direct_result(
                h.tid,
                &SetAsyncDirectResultRequest {
                    handle: wh,
                    status: STATUS_SUCCESS,
                    information: 0,
                    mark_pending: 0,
                    ..Default::default()
                },
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.completions,
                &mut h.procs,
                &mut h.threads,
            )
            .unwrap();
        assert_eq!(ret_h, 0);
        assert!(h.store.get(h.port_obj).is_none());
        assert!(!h.select.is_external_signaled(h.port_obj));
    }
}
