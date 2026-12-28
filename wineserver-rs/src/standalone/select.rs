use std::collections::{HashMap, HashSet, VecDeque};

use crate::protocol::{
    ApcCall, ApcResult, ApcResultUnmapView, ApcType, EVENT_OP_SET, MAXIMUM_WAIT_OBJECTS,
    SELECT_ALERTABLE, SELECT_COOPERATIVE_SUSPEND, SELECT_INTERRUPTIBLE, STATUS_ABANDONED_WAIT_0,
    STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_OBJECT_TYPE_MISMATCH, STATUS_PENDING, STATUS_SUCCESS, STATUS_SUSPEND_COUNT_EXCEEDED,
    STATUS_TIMEOUT, STATUS_USER_APC, SYNCHRONIZE, SelectOp, SelectOpKeyedEvent,
    SelectOpSignalAndWait, SelectOpcode, TIMEOUT_INFINITE, WakeUpReply,
};
use crate::standalone::handle::HandleTable;
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};
use crate::standalone::sync::{InprocSyncHandle, SyncEngine};

pub const STATUS_WAIT_0: u32 = 0x0000_0000;
pub const STATUS_KERNEL_APC: u32 = 0x0000_0100;
pub const STATUS_THREAD_WAS_SUSPENDED: u32 = 0x4000_0001;
pub const KEYEDEVENT_WAIT: u32 = 0x0001;
pub const KEYEDEVENT_WAKE: u32 = 0x0002;
pub const MAXIMUM_SUSPEND_COUNT: u32 = 127;

const TICKS_1601_TO_1970: i128 = 86_400 * (369 * 365 + 89) * 10_000_000;
const NS_PER_TICK: i128 = 100;
const SELF_SUSPEND_FLAG: u32 = 0x8000_0000;

/// Returns current `CLOCK_MONOTONIC_RAW` (matching Wine C `monotonic_counter()`),
/// falling back to `CLOCK_MONOTONIC`, in nanoseconds.
pub fn clock_monotonic_ns() -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut ts) } == 0 {
        return ts
            .tv_sec
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec);
    }
    clock_ns(libc::CLOCK_MONOTONIC)
}

/// Returns current `CLOCK_REALTIME` timestamp in nanoseconds.
pub fn clock_realtime_ns() -> i64 {
    clock_ns(libc::CLOCK_REALTIME)
}

fn clock_ns(clk: libc::clockid_t) -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(clk, &mut ts) };
    if rc != 0 {
        return 0;
    }
    ts.tv_sec
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec)
}

/// Converts Wine `abstime_t` (100ns ticks, `server/file.h:152-156`) to a
/// monotonic deadline in nanoseconds matching `clock_monotonic_ns()`.
///
/// - `TIMEOUT_INFINITE` (`i64::MAX`) returns `None`.
/// - `< 0` is `-monotonic_deadline_ticks` (`CLOCK_MONOTONIC_RAW` in 100ns ticks);
///   deadlines already in the past clamp to `now_mono_ns`.
/// - `== 0` returns `Some(now_mono_ns)` (immediate timeout).
/// - `> 0` is an absolute UTC timestamp in 100ns ticks since 1601-01-01,
///   converted to monotonic time via delta against `now_real_ns`.
pub fn timeout_to_deadline_ns(timeout: i64, now_mono_ns: i64, now_real_ns: i64) -> Option<i64> {
    if timeout == TIMEOUT_INFINITE {
        return None;
    }
    if timeout < 0 {
        let target_mono_ns = (-(timeout as i128)).saturating_mul(NS_PER_TICK);
        let deadline = target_mono_ns.max(now_mono_ns as i128);
        return Some(deadline.clamp(i64::MIN as i128, i64::MAX as i128) as i64);
    }
    if timeout == 0 {
        return Some(now_mono_ns);
    }
    let now_real_1601_ns = (now_real_ns as i128) + TICKS_1601_TO_1970 * NS_PER_TICK;
    let target_1601_ns = (timeout as i128).saturating_mul(NS_PER_TICK);
    let delta_ns = (target_1601_ns - now_real_1601_ns).max(0);
    let deadline = (now_mono_ns as i128).saturating_add(delta_ns);
    Some(deadline.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
}

#[derive(Debug, Clone)]
pub struct PendingWait {
    pub tid: u32,
    pub cookie: u64,
    pub wait_all: bool,
    pub alertable: bool,
    pub interruptible: bool,
    pub cooperative_suspend: bool,
    pub targets: Vec<ObjectId>,
    pub keyed_key: Option<u64>,
    pub keyed_release: bool,
    pub deadline_ns: Option<i64>,
}

pub struct ThreadApc {
    pub id: ObjectId,
    pub call: ApcCall,
    pub caller_tid: u32,
    pub target_tid: u32,
    pub executed: bool,
    pub result: ApcResult,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct WaitWakeup {
    pub tid: u32,
    pub reply: WakeUpReply,
}

impl WaitWakeup {
    fn new(tid: u32, cookie: u64, signaled: u32) -> Self {
        Self {
            tid,
            reply: WakeUpReply {
                cookie,
                signaled: signaled as i32,
                __pad: 0,
            },
        }
    }
}

pub struct SelectOutcome {
    pub status: u32,
    pub signaled: i32,
    pub apc_handle: u32,
    pub apc_call: Option<ApcCall>,
    pub context_data: Option<Vec<u8>>,
    pub wakeups: Vec<WaitWakeup>,
}

impl SelectOutcome {
    pub fn err(status: u32) -> Self {
        Self {
            status,
            signaled: 0,
            apc_handle: 0,
            apc_call: None,
            context_data: None,
            wakeups: Vec::new(),
        }
    }

    fn completed(status: u32, wakeups: Vec<WaitWakeup>) -> Self {
        Self {
            status,
            signaled: 1,
            apc_handle: 0,
            apc_call: None,
            context_data: None,
            wakeups,
        }
    }

    fn pending(wakeups: Vec<WaitWakeup>) -> Self {
        Self {
            status: STATUS_PENDING,
            signaled: 0,
            apc_handle: 0,
            apc_call: None,
            context_data: None,
            wakeups,
        }
    }
}

struct ApcEntry {
    apc: ThreadApc,
    inproc: Option<InprocSyncHandle>,
}

struct Slab<T> {
    slots: Vec<Option<T>>,
    freelist: Vec<usize>,
}

impl<T> Default for Slab<T> {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            freelist: Vec::new(),
        }
    }
}

impl<T> Slab<T> {
    fn insert(&mut self, value: T) -> usize {
        if let Some(idx) = self.freelist.pop() {
            self.slots[idx] = Some(value);
            idx
        } else {
            let idx = self.slots.len();
            self.slots.push(Some(value));
            idx
        }
    }

    fn get(&self, idx: usize) -> Option<&T> {
        self.slots.get(idx).and_then(Option::as_ref)
    }

    fn get_mut(&mut self, idx: usize) -> Option<&mut T> {
        self.slots.get_mut(idx).and_then(Option::as_mut)
    }

    fn remove(&mut self, idx: usize) -> Option<T> {
        let val = self.slots.get_mut(idx)?.take()?;
        self.freelist.push(idx);
        Some(val)
    }
}

fn is_normal_waitable(kind: &ObjectKind) -> bool {
    matches!(
        kind,
        ObjectKind::Event(_)
            | ObjectKind::Mutex(_)
            | ObjectKind::Semaphore(_)
            | ObjectKind::Timer(_)
            | ObjectKind::ThreadApc(_)
            | ObjectKind::Process(_)
            | ObjectKind::Thread(_)
            | ObjectKind::Job(_)
            | ObjectKind::StartupInfo(_)
            | ObjectKind::IoCompletion(_)
            | ObjectKind::Async(_)
            | ObjectKind::ThreadContext(_)
            | ObjectKind::MsgQueue(_)
            | ObjectKind::DeviceManager(_)
    )
}

fn make_apc_error_result(call_type: i32, status: u32) -> ApcResult {
    // Every Wine C `apc_result` variant shares the `{ int type; unsigned int status; }` prefix.
    const _: () = assert!(core::mem::offset_of!(ApcResultUnmapView, r#type) == 0);
    const _: () = assert!(core::mem::offset_of!(ApcResultUnmapView, status) == 4);
    const _: () = assert!(core::mem::offset_of!(crate::protocol::ApcResultVirtualAlloc, status) == 4);
    let mut result = ApcResult::default();
    result.unmap_view = ApcResultUnmapView {
        r#type: call_type,
        status,
    };
    result
}

fn has_duplicate_targets(targets: &[ObjectId]) -> bool {
    for i in 0..targets.len() {
        if targets[i + 1..].contains(&targets[i]) {
            return true;
        }
    }
    false
}

fn resolve_waitable_handles(
    handles: &HandleTable,
    store: &ObjectStore,
    raw_handles: &[u32],
) -> Result<Vec<ObjectId>, u32> {
    let mut targets = Vec::with_capacity(raw_handles.len());
    for &h in raw_handles {
        let entry = handles.get(h).ok_or(STATUS_INVALID_HANDLE)?;
        let hdr = store.get(entry.obj).ok_or(STATUS_INVALID_HANDLE)?;
        if (entry.access & SYNCHRONIZE) == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        if !is_normal_waitable(&hdr.kind) {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        targets.push(entry.obj);
    }
    Ok(targets)
}

fn signal_object_for_select(
    handle: u32,
    tid: u32,
    store: &ObjectStore,
    handles: &HandleTable,
    sync: &mut SyncEngine,
) -> Result<Option<(ObjectId, usize)>, u32> {
    let entry = handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?;
    let hdr = store.get(entry.obj).ok_or(STATUS_INVALID_HANDLE)?;
    match hdr.kind {
        ObjectKind::Event(_) => {
            let outcome = sync.event_op(store, handles, handle, EVENT_OP_SET)?;
            Ok((outcome.wake_count > 0).then_some((outcome.obj, outcome.wake_count)))
        }
        ObjectKind::Mutex(_) => {
            if (entry.access & SYNCHRONIZE) == 0 {
                return Err(STATUS_ACCESS_DENIED);
            }
            let outcome = sync.release_mutex(store, handles, handle, tid);
            if outcome.status != STATUS_SUCCESS {
                return Err(outcome.status);
            }
            Ok(outcome.wake_obj.map(|obj| (obj, outcome.wake_count)))
        }
        ObjectKind::Semaphore(_) => {
            let outcome = sync.release_semaphore(store, handles, handle, 1);
            if outcome.status != STATUS_SUCCESS {
                return Err(outcome.status);
            }
            Ok(outcome.wake_obj.map(|obj| (obj, outcome.wake_count)))
        }
        _ => Err(STATUS_OBJECT_TYPE_MISMATCH),
    }
}

pub struct SelectEngine {
    waits: HashMap<u32, PendingWait>,
    wait_pids: HashMap<u32, u32>,
    /// Saved outer waits pushed when a nested `select` (e.g. `SIGUSR1` `usr1_handler`
    /// during `wait_select_reply`) runs on a thread that already has an active wait.
    /// Matches Wine C `thread->wait` linked stack (`server/thread.c:wait_on` / `end_wait`).
    wait_stack: HashMap<u32, Vec<(u32, PendingWait)>>,
    obj_waiters: HashMap<ObjectId, Vec<u32>>,
    user_apcs: HashMap<u32, VecDeque<ThreadApc>>,
    system_apcs: HashMap<u32, VecDeque<ObjectId>>,
    apcs: Slab<ApcEntry>,
    suspend_counts: HashMap<u32, u32>,
    external_signaled: HashSet<ObjectId>,
    active_contexts: HashSet<u32>,
    cooperative_contexts: HashSet<u32>,
}

impl Default for SelectEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl SelectEngine {
    pub fn new() -> Self {
        Self {
            waits: HashMap::new(),
            wait_pids: HashMap::new(),
            wait_stack: HashMap::new(),
            obj_waiters: HashMap::new(),
            user_apcs: HashMap::new(),
            system_apcs: HashMap::new(),
            apcs: Slab::default(),
            suspend_counts: HashMap::new(),
            external_signaled: HashSet::new(),
            active_contexts: HashSet::new(),
            cooperative_contexts: HashSet::new(),
        }
    }

    pub fn is_suspended(&self, tid: u32) -> bool {
        if self.cooperative_contexts.contains(&tid) {
            return false;
        }
        self.suspend_counts.get(&tid).copied().unwrap_or(0) > 0
    }

    pub fn is_in_apc_wait(&self, tid: u32) -> bool {
        self.is_suspended(tid) || self.waits.get(&tid).is_some_and(|w| w.interruptible)
    }

    /// Returns true if queuing a system APC (e.g. `APC_ASYNC_IO`) to `tid` requires
    /// sending `SIGUSR1` (matches Wine C `server/thread.c` `queue_apc()`).
    pub fn should_signal_system_apc(&self, tid: u32) -> bool {
        !self.has_system_apc(tid) && !self.is_in_apc_wait(tid)
    }

    pub fn has_thread_context(&self, tid: u32) -> bool {
        self.active_contexts.contains(&tid)
    }

    pub fn is_thread_cooperative(&self, tid: u32) -> bool {
        self.cooperative_contexts.contains(&tid)
    }

    /// Updates cooperative context tracking for `tid`.
    /// When a pending context becomes active while `tid` is waiting with
    /// `SELECT_COOPERATIVE_SUSPEND`, wakes `tid` with `STATUS_THREAD_WAS_SUSPENDED`
    /// and marks it cooperative (matches Wine C `check_wait()` line 1222).
    pub fn set_thread_context_active(
        &mut self,
        tid: u32,
        active: bool,
        cooperative: bool,
    ) -> Vec<WaitWakeup> {
        if active {
            self.active_contexts.insert(tid);
        } else {
            self.active_contexts.remove(&tid);
        }
        if cooperative {
            self.cooperative_contexts.insert(tid);
        } else {
            self.cooperative_contexts.remove(&tid);
        }
        if active
            && let Some(wait) = self.waits.get(&tid)
            && wait.cooperative_suspend
            && !(wait.interruptible && self.has_system_apc(tid))
        {
            self.cooperative_contexts.insert(tid);
            let removed = self.cancel_thread_wait(tid).expect("wait present");
            return vec![WaitWakeup::new(
                tid,
                removed.cookie,
                STATUS_THREAD_WAS_SUSPENDED,
            )];
        }
        Vec::new()
    }

    pub fn clear_thread_context(&mut self, tid: u32) {
        self.active_contexts.remove(&tid);
        self.cooperative_contexts.remove(&tid);
    }

    pub fn pending_wait(&self, tid: u32) -> Option<&PendingWait> {
        self.waits.get(&tid)
    }

    pub fn is_waiting_on(&self, tid: u32, obj: ObjectId) -> bool {
        if self
            .waits
            .get(&tid)
            .is_some_and(|w| w.targets.contains(&obj))
        {
            return true;
        }
        self.wait_stack
            .get(&tid)
            .is_some_and(|stack| stack.iter().any(|(_, w)| w.targets.contains(&obj)))
    }

    #[cfg(test)]
    pub fn user_apc_count(&self, tid: u32) -> usize {
        self.user_apcs.get(&tid).map_or(0, VecDeque::len)
    }

    #[cfg(test)]
    pub fn is_external_signaled(&self, obj: ObjectId) -> bool {
        self.external_signaled.contains(&obj)
    }

    fn is_object_signaled(
        &self,
        obj: ObjectId,
        store: &ObjectStore,
        sync: &SyncEngine,
        tid: u32,
    ) -> bool {
        let Some(hdr) = store.get(obj) else {
            return false;
        };
        match hdr.kind {
            ObjectKind::ThreadApc(idx) => self.apcs.get(idx).is_some_and(|e| e.apc.executed),
            ObjectKind::KeyedEvent(_) => false,
            ObjectKind::Process(_)
            | ObjectKind::Thread(_)
            | ObjectKind::Job(_)
            | ObjectKind::StartupInfo(_)
            | ObjectKind::IoCompletion(_)
            | ObjectKind::Async(_)
            | ObjectKind::ThreadContext(_)
            | ObjectKind::MsgQueue(_)
            | ObjectKind::DeviceManager(_) => self.external_signaled.contains(&obj),
            _ => sync.is_signaled(obj, store, tid),
        }
    }

    /// Records a manual-reset lifecycle object (`Process`, `Thread`, `Job`, `StartupInfo`)
    /// as signaled for Tier 3 (`ServerOnly`) waits and wakes any waiting threads.
    pub fn mark_object_signaled(
        &mut self,
        obj: ObjectId,
        store: &ObjectStore,
        sync: &mut SyncEngine,
    ) -> Vec<WaitWakeup> {
        self.external_signaled.insert(obj);
        self.notify_object_signaled(obj, usize::MAX, store, sync)
    }

    /// Clears a destroyed lifecycle object from the external signaled set.
    pub fn clear_object_signaled(&mut self, obj: ObjectId) {
        self.external_signaled.remove(&obj);
    }

    pub fn apc_inproc_sync(&self, idx: usize) -> Option<&InprocSyncHandle> {
        self.apcs.get(idx).and_then(|e| e.inproc.as_ref())
    }

    pub fn destroy_apc_object(&mut self, kind: &ObjectKind, sync: &mut SyncEngine) {
        if let ObjectKind::ThreadApc(idx) = *kind
            && let Some(entry) = self.apcs.remove(idx)
            && let Some(inproc) = entry.inproc
        {
            sync.destroy_inproc_sync(inproc);
        }
    }

    fn release_apc_handle(&mut self, store: &mut ObjectStore, sync: &mut SyncEngine, obj: ObjectId) {
        if let Some(removed) = store.release_from_handle(obj) {
            self.destroy_apc_object(&removed.kind, sync);
        }
    }

    fn release_apc_ref(&mut self, store: &mut ObjectStore, sync: &mut SyncEngine, obj: ObjectId) {
        if let Some(removed) = store.release(obj) {
            self.destroy_apc_object(&removed.kind, sync);
        }
    }

    fn remove_wait_from_obj_waiters(&mut self, tid: u32, targets: &[ObjectId]) {
        for obj in targets {
            if let Some(queue) = self.obj_waiters.get_mut(obj) {
                queue.retain(|&t| t != tid);
                if queue.is_empty() {
                    self.obj_waiters.remove(obj);
                }
            }
        }
    }

    fn install_wait(&mut self, pid: u32, wait: PendingWait) {
        let tid = wait.tid;
        if let Some(prev) = self.waits.remove(&tid) {
            let prev_pid = self.wait_pids.remove(&tid).unwrap_or(pid);
            self.remove_wait_from_obj_waiters(tid, &prev.targets);
            if prev.cookie != wait.cookie {
                self.wait_stack.entry(tid).or_default().push((prev_pid, prev));
            }
        }
        for &obj in &wait.targets {
            let queue = self.obj_waiters.entry(obj).or_default();
            if !queue.contains(&tid) {
                queue.push(tid);
            }
        }
        self.wait_pids.insert(tid, pid);
        self.waits.insert(tid, wait);
    }

    pub fn cancel_thread_wait(&mut self, tid: u32) -> Option<PendingWait> {
        let wait = self.waits.remove(&tid)?;
        self.wait_pids.remove(&tid);
        self.remove_wait_from_obj_waiters(tid, &wait.targets);
        if let Some(stack) = self.wait_stack.get_mut(&tid) {
            if let Some((outer_pid, outer)) = stack.pop() {
                for &obj in &outer.targets {
                    let queue = self.obj_waiters.entry(obj).or_default();
                    if !queue.contains(&tid) {
                        queue.push(tid);
                    }
                }
                self.wait_pids.insert(tid, outer_pid);
                self.waits.insert(tid, outer);
            }
            if stack.is_empty() {
                self.wait_stack.remove(&tid);
            }
        }
        Some(wait)
    }

    pub fn has_user_apc(&self, tid: u32) -> bool {
        self.user_apcs.get(&tid).is_some_and(|q| !q.is_empty())
    }

    fn has_system_apc(&self, tid: u32) -> bool {
        self.system_apcs.get(&tid).is_some_and(|q| !q.is_empty())
    }

    fn dequeue_user_apc(&mut self, tid: u32) -> Option<ApcCall> {
        let queue = self.user_apcs.get_mut(&tid)?;
        let apc = queue.pop_front()?;
        if queue.is_empty() {
            self.user_apcs.remove(&tid);
        }
        Some(apc.call)
    }

    fn dequeue_system_apc(
        &mut self,
        tid: u32,
        store: &mut ObjectStore,
        handles: &mut HandleTable,
        sync: &mut SyncEngine,
    ) -> Result<(u32, ApcCall), (u32, Vec<WaitWakeup>)> {
        let queue = self
            .system_apcs
            .get_mut(&tid)
            .ok_or_else(|| (STATUS_INVALID_HANDLE, Vec::new()))?;
        let apc_obj = queue
            .pop_front()
            .ok_or_else(|| (STATUS_INVALID_HANDLE, Vec::new()))?;
        if queue.is_empty() {
            self.system_apcs.remove(&tid);
        }
        let idx = match store.get(apc_obj).map(|h| &h.kind) {
            Some(ObjectKind::ThreadApc(idx)) => *idx,
            _ => {
                self.release_apc_ref(store, sync, apc_obj);
                return Err((STATUS_INVALID_HANDLE, Vec::new()));
            }
        };
        let call = match self.apcs.get(idx) {
            Some(entry) => entry.apc.call,
            None => {
                self.release_apc_ref(store, sync, apc_obj);
                return Err((STATUS_INVALID_HANDLE, Vec::new()));
            }
        };
        match handles.alloc(apc_obj, SYNCHRONIZE, 0) {
            Ok(h) => {
                store.grab_for_handle(apc_obj);
                self.release_apc_ref(store, sync, apc_obj);
                Ok((h, call))
            }
            Err(err) => {
                let call_type = unsafe { call.r#type };
                if let Some(entry) = self.apcs.get_mut(idx) {
                    entry.apc.result = make_apc_error_result(call_type, err);
                    entry.apc.executed = true;
                    if let Some(ref inproc) = entry.inproc {
                        sync.signal_inproc(inproc);
                    }
                }
                let wakeups = self.notify_object_signaled(apc_obj, usize::MAX, store, sync);
                self.release_apc_ref(store, sync, apc_obj);
                Err((err, wakeups))
            }
        }
    }

    fn complete_prev_apc(
        &mut self,
        tid: u32,
        prev_apc: u32,
        prev_result: ApcResult,
        store: &mut ObjectStore,
        handles: &mut HandleTable,
        sync: &mut SyncEngine,
    ) -> Result<Vec<WaitWakeup>, u32> {
        let entry = handles.get(prev_apc).ok_or(STATUS_INVALID_HANDLE)?;
        let apc_obj = entry.obj;
        let hdr = store.get(apc_obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::ThreadApc(idx) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        let apc_entry = self.apcs.get_mut(idx).ok_or(STATUS_INVALID_HANDLE)?;
        if apc_entry.apc.target_tid != tid || apc_entry.apc.executed {
            return Err(STATUS_INVALID_HANDLE);
        }
        apc_entry.apc.result = prev_result;
        apc_entry.apc.executed = true;
        if let Some(ref inproc) = apc_entry.inproc {
            sync.signal_inproc(inproc);
        }
        let wakeups = self.notify_object_signaled(apc_obj, usize::MAX, store, sync);
        if let Ok(closed_obj) = handles.close(prev_apc) {
            self.release_apc_handle(store, sync, closed_obj);
        }
        Ok(wakeups)
    }

    fn find_keyed_peer(&self, tid: u32, pid: u32, keyed_obj: ObjectId, key: u64, release: bool) -> Option<u32> {
        let queue = self.obj_waiters.get(&keyed_obj)?;
        for &peer_tid in queue {
            if peer_tid == tid || self.is_suspended(peer_tid) {
                continue;
            }
            if self.wait_pids.get(&peer_tid).copied() != Some(pid) {
                continue;
            }
            let Some(peer) = self.waits.get(&peer_tid) else {
                continue;
            };
            if peer.keyed_key == Some(key)
                && peer.keyed_release != release
                && peer.targets.first() == Some(&keyed_obj)
            {
                return Some(peer_tid);
            }
        }
        None
    }

    fn try_satisfy_pending(
        &mut self,
        tid: u32,
        store: &ObjectStore,
        sync: &mut SyncEngine,
    ) -> Option<WaitWakeup> {
        if self.is_suspended(tid) {
            return None;
        }
        let wait = self.waits.get(&tid)?;
        if wait.keyed_key.is_some() {
            return None;
        }
        let status = if wait.wait_all {
            let all_ok = wait
                .targets
                .iter()
                .all(|&obj| self.is_object_signaled(obj, store, sync, tid));
            if !all_ok {
                return None;
            }
            let targets = wait.targets.clone();
            let mut abandoned = false;
            for obj in targets {
                if sync.satisfy_wait(obj, store, tid) == STATUS_ABANDONED_WAIT_0 {
                    abandoned = true;
                }
            }
            if abandoned {
                STATUS_ABANDONED_WAIT_0
            } else {
                STATUS_WAIT_0
            }
        } else {
            let mut matched = None;
            for (idx, &obj) in wait.targets.iter().enumerate() {
                if self.is_object_signaled(obj, store, sync, tid) {
                    matched = Some((idx, obj));
                    break;
                }
            }
            let (idx, obj) = matched?;
            let sat = sync.satisfy_wait(obj, store, tid);
            if sat == STATUS_ABANDONED_WAIT_0 {
                STATUS_ABANDONED_WAIT_0 + idx as u32
            } else {
                STATUS_WAIT_0 + idx as u32
            }
        };
        let removed = self.cancel_thread_wait(tid)?;
        Some(WaitWakeup::new(tid, removed.cookie, status))
    }

    fn try_wake_thread(
        &mut self,
        tid: u32,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        now_mono_ns: i64,
    ) -> Vec<WaitWakeup> {
        let (interruptible, cooperative_suspend, alertable, keyed_info, deadline_ns, cookie) =
            match self.waits.get(&tid) {
                Some(w) => (
                    w.interruptible,
                    w.cooperative_suspend,
                    w.alertable,
                    w.keyed_key
                        .and_then(|k| w.targets.first().map(|&o| (o, k, w.keyed_release))),
                    w.deadline_ns,
                    w.cookie,
                ),
                None => return Vec::new(),
            };

        if interruptible && self.has_system_apc(tid) {
            self.cancel_thread_wait(tid);
            return vec![WaitWakeup::new(tid, cookie, STATUS_KERNEL_APC)];
        }
        if cooperative_suspend && self.active_contexts.contains(&tid) {
            self.cooperative_contexts.insert(tid);
            self.cancel_thread_wait(tid);
            return vec![WaitWakeup::new(tid, cookie, STATUS_THREAD_WAS_SUSPENDED)];
        }
        if self.is_suspended(tid) {
            return Vec::new();
        }
        if let Some((keyed_obj, key, release)) = keyed_info {
            let pid = self.wait_pids.get(&tid).copied().unwrap_or(0);
            if let Some(peer_tid) = self.find_keyed_peer(tid, pid, keyed_obj, key, release) {
                let peer = self.cancel_thread_wait(peer_tid).expect("peer wait present");
                self.cancel_thread_wait(tid);
                return vec![
                    WaitWakeup::new(peer.tid, peer.cookie, STATUS_WAIT_0),
                    WaitWakeup::new(tid, cookie, STATUS_WAIT_0),
                ];
            }
        } else if let Some(wakeup) = self.try_satisfy_pending(tid, store, sync) {
            return vec![wakeup];
        }
        if alertable && self.has_user_apc(tid) {
            self.cancel_thread_wait(tid);
            return vec![WaitWakeup::new(tid, cookie, STATUS_USER_APC)];
        }
        if deadline_ns.is_some_and(|d| d <= now_mono_ns) {
            self.cancel_thread_wait(tid);
            return vec![WaitWakeup::new(tid, cookie, STATUS_TIMEOUT)];
        }
        Vec::new()
    }

    fn restore_and_wake_outer(
        &mut self,
        tid: u32,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        now_mono_ns: i64,
        mut wakeups: Vec<WaitWakeup>,
    ) -> Vec<WaitWakeup> {
        if self.waits.contains_key(&tid) {
            wakeups.extend(self.try_wake_thread(tid, store, sync, now_mono_ns));
        }
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_select_wait(
        &mut self,
        pid: u32,
        tid: u32,
        store: &mut ObjectStore,
        handles: &mut HandleTable,
        sync: &mut SyncEngine,
        now_mono_ns: i64,
        mut wakeups: Vec<WaitWakeup>,
    ) -> SelectOutcome {
        let (interruptible, cooperative_suspend, alertable, keyed_info, deadline_ns) =
            match self.waits.get(&tid) {
                Some(w) => (
                    w.interruptible,
                    w.cooperative_suspend,
                    w.alertable,
                    w.keyed_key
                        .and_then(|k| w.targets.first().map(|&o| (o, k, w.keyed_release))),
                    w.deadline_ns,
                ),
                None => return SelectOutcome::pending(wakeups),
            };

        // Match Wine C check_wait() ordering:
        // 1. Interruptible system APC (even if suspended)
        if interruptible && self.has_system_apc(tid) {
            self.cancel_thread_wait(tid);
            let wakeups = self.restore_and_wake_outer(tid, store, sync, now_mono_ns, wakeups);
            return match self.dequeue_system_apc(tid, store, handles, sync) {
                Ok((apc_handle, call)) => SelectOutcome {
                    status: STATUS_KERNEL_APC,
                    signaled: 1,
                    apc_handle,
                    apc_call: Some(call),
                    context_data: None,
                    wakeups,
                },
                Err((err, fail_wakeups)) => {
                    let mut wakeups = wakeups;
                    wakeups.extend(fail_wakeups);
                    SelectOutcome::completed(err, wakeups)
                }
            };
        }

        // 1b. Cooperative suspend check (matches Wine C server/thread.c:1222)
        if cooperative_suspend && self.active_contexts.contains(&tid) {
            self.cooperative_contexts.insert(tid);
            self.cancel_thread_wait(tid);
            let wakeups = self.restore_and_wake_outer(tid, store, sync, now_mono_ns, wakeups);
            return SelectOutcome::completed(STATUS_THREAD_WAS_SUSPENDED, wakeups);
        }

        // 2. Suspended threads may not acquire locks, complete waits, or run user APCs
        if self.is_suspended(tid) {
            return SelectOutcome::pending(wakeups);
        }

        // 3. Object wait condition (WAIT_ALL atomic satisfy, WAIT first signaled, or keyed event pair)
        if let Some((keyed_obj, key, release)) = keyed_info {
            if let Some(peer_tid) = self.find_keyed_peer(tid, pid, keyed_obj, key, release) {
                let peer = self.cancel_thread_wait(peer_tid).expect("peer wait present");
                self.cancel_thread_wait(tid);
                wakeups.push(WaitWakeup::new(peer.tid, peer.cookie, STATUS_WAIT_0));
                let wakeups = self.restore_and_wake_outer(tid, store, sync, now_mono_ns, wakeups);
                return SelectOutcome::completed(STATUS_WAIT_0, wakeups);
            }
        } else if let Some(self_wakeup) = self.try_satisfy_pending(tid, store, sync) {
            let wakeups = self.restore_and_wake_outer(tid, store, sync, now_mono_ns, wakeups);
            return SelectOutcome::completed(self_wakeup.reply.signaled as u32, wakeups);
        }

        // 4. Alertable user APC
        if alertable && self.has_user_apc(tid) {
            self.cancel_thread_wait(tid);
            let call = self.dequeue_user_apc(tid);
            let wakeups = self.restore_and_wake_outer(tid, store, sync, now_mono_ns, wakeups);
            return SelectOutcome {
                status: STATUS_USER_APC,
                signaled: 1,
                apc_handle: 0,
                apc_call: call,
                context_data: None,
                wakeups,
            };
        }

        // 5. Immediate timeout
        if deadline_ns.is_some_and(|d| d <= now_mono_ns) {
            self.cancel_thread_wait(tid);
            let wakeups = self.restore_and_wake_outer(tid, store, sync, now_mono_ns, wakeups);
            return SelectOutcome::completed(STATUS_TIMEOUT, wakeups);
        }

        // 6. Block in wait queue
        SelectOutcome::pending(wakeups)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn select_op(
        &mut self,
        pid: u32,
        tid: u32,
        cookie: u64,
        flags: u32,
        timeout: i64,
        op: &SelectOp,
        op_size: usize,
        prev_apc: u32,
        prev_result: ApcResult,
        store: &mut ObjectStore,
        handles: &mut HandleTable,
        sync: &mut SyncEngine,
        now_mono_ns: i64,
        now_real_ns: i64,
    ) -> SelectOutcome {
        if cookie == 0 || (op_size & 3) != 0 {
            return SelectOutcome::err(STATUS_INVALID_PARAMETER);
        }

        let mut wakeups = Vec::new();
        if prev_apc != 0 {
            match self.complete_prev_apc(tid, prev_apc, prev_result, store, handles, sync) {
                Ok(w) => wakeups = w,
                Err(err) => return SelectOutcome::err(err),
            }
        }

        let Some(opcode) = SelectOpcode::from_i32(unsafe { op.op }) else {
            return SelectOutcome::completed(STATUS_INVALID_PARAMETER, wakeups);
        };
        let alertable = (flags & SELECT_ALERTABLE) != 0;
        let interruptible = (flags & SELECT_INTERRUPTIBLE) != 0;
        let cooperative_suspend = (flags & SELECT_COOPERATIVE_SUSPEND) != 0;
        let deadline_ns = timeout_to_deadline_ns(timeout, now_mono_ns, now_real_ns);

        match opcode {
            SelectOpcode::None => {
                self.install_wait(
                    pid,
                    PendingWait {
                        tid,
                        cookie,
                        wait_all: false,
                        alertable,
                        interruptible,
                        cooperative_suspend,
                        targets: Vec::new(),
                        keyed_key: None,
                        keyed_release: false,
                        deadline_ns,
                    },
                );
            }
            SelectOpcode::Wait | SelectOpcode::WaitAll => {
                if op_size < 4 {
                    return SelectOutcome::completed(STATUS_INVALID_PARAMETER, wakeups);
                }
                let count = (op_size - 4) / 4;
                if count > MAXIMUM_WAIT_OBJECTS {
                    return SelectOutcome::completed(STATUS_INVALID_PARAMETER, wakeups);
                }
                let raw_handles = unsafe { &op.wait.handles[..count] };
                let targets = match resolve_waitable_handles(handles, store, raw_handles) {
                    Ok(t) => t,
                    Err(err) => return SelectOutcome::completed(err, wakeups),
                };
                if opcode == SelectOpcode::WaitAll && has_duplicate_targets(&targets) {
                    return SelectOutcome::completed(STATUS_INVALID_PARAMETER, wakeups);
                }
                self.install_wait(
                    pid,
                    PendingWait {
                        tid,
                        cookie,
                        wait_all: opcode == SelectOpcode::WaitAll,
                        alertable,
                        interruptible,
                        cooperative_suspend,
                        targets,
                        keyed_key: None,
                        keyed_release: false,
                        deadline_ns,
                    },
                );
            }
            SelectOpcode::SignalAndWait => {
                if op_size < core::mem::size_of::<SelectOpSignalAndWait>() {
                    return SelectOutcome::completed(STATUS_INVALID_PARAMETER, wakeups);
                }
                let sw = unsafe { op.signal_and_wait };
                let targets = match resolve_waitable_handles(handles, store, &[sw.wait]) {
                    Ok(t) => t,
                    Err(err) => return SelectOutcome::completed(err, wakeups),
                };
                self.install_wait(
                    pid,
                    PendingWait {
                        tid,
                        cookie,
                        wait_all: false,
                        alertable,
                        interruptible,
                        cooperative_suspend,
                        targets,
                        keyed_key: None,
                        keyed_release: false,
                        deadline_ns,
                    },
                );
                if sw.signal != 0 {
                    match signal_object_for_select(sw.signal, tid, store, handles, sync) {
                        Ok(Some((wake_obj, wake_count))) => {
                            let sig_wakeups =
                                self.notify_object_signaled(wake_obj, wake_count, store, sync);
                            let mut self_wakeup = None;
                            for w in sig_wakeups {
                                if w.tid == tid {
                                    self_wakeup = Some(w);
                                } else {
                                    wakeups.push(w);
                                }
                            }
                            if let Some(sw_done) = self_wakeup {
                                return SelectOutcome::completed(
                                    sw_done.reply.signaled as u32,
                                    wakeups,
                                );
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            self.cancel_thread_wait(tid);
                            return SelectOutcome::completed(err, wakeups);
                        }
                    }
                }
            }
            SelectOpcode::KeyedEventWait | SelectOpcode::KeyedEventRelease => {
                if op_size < core::mem::size_of::<SelectOpKeyedEvent>() {
                    return SelectOutcome::completed(STATUS_INVALID_PARAMETER, wakeups);
                }
                let ke = unsafe { op.keyed_event };
                let keyed_release = opcode == SelectOpcode::KeyedEventRelease;
                let required_access = if keyed_release {
                    KEYEDEVENT_WAKE
                } else {
                    KEYEDEVENT_WAIT
                };
                let Some(entry) = handles.get(ke.handle) else {
                    return SelectOutcome::completed(STATUS_INVALID_HANDLE, wakeups);
                };
                let Some(hdr) = store.get(entry.obj) else {
                    return SelectOutcome::completed(STATUS_INVALID_HANDLE, wakeups);
                };
                if !matches!(hdr.kind, ObjectKind::KeyedEvent(_)) {
                    return SelectOutcome::completed(STATUS_OBJECT_TYPE_MISMATCH, wakeups);
                }
                if (entry.access & required_access) == 0 {
                    return SelectOutcome::completed(STATUS_ACCESS_DENIED, wakeups);
                }
                self.install_wait(
                    pid,
                    PendingWait {
                        tid,
                        cookie,
                        wait_all: false,
                        alertable,
                        interruptible,
                        cooperative_suspend,
                        targets: vec![entry.obj],
                        keyed_key: Some(ke.key),
                        keyed_release,
                        deadline_ns,
                    },
                );
            }
        }

        self.finish_select_wait(pid, tid, store, handles, sync, now_mono_ns, wakeups)
    }

    pub fn queue_user_apc(
        &mut self,
        target_tid: u32,
        caller_tid: u32,
        call: ApcCall,
        reserve_handle: u32,
        _store: &mut ObjectStore,
        _sync: &mut SyncEngine,
    ) -> Result<Option<WaitWakeup>, u32> {
        if reserve_handle != 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        if unsafe { call.r#type } != ApcType::User as i32 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.user_apcs
            .entry(target_tid)
            .or_default()
            .push_back(ThreadApc {
                id: ObjectId {
                    index: 0,
                    generation: 0,
                },
                call,
                caller_tid,
                target_tid,
                executed: false,
                result: ApcResult::default(),
            });

        if !self.is_suspended(target_tid)
            && let Some(wait) = self.waits.get(&target_tid)
            && wait.alertable
        {
            let removed = self.cancel_thread_wait(target_tid).expect("wait present");
            return Ok(Some(WaitWakeup::new(
                target_tid,
                removed.cookie,
                STATUS_USER_APC,
            )));
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn queue_system_apc(
        &mut self,
        target_tid: u32,
        caller_tid: u32,
        call: ApcCall,
        reserve_handle: u32,
        store: &mut ObjectStore,
        caller_handles: &mut HandleTable,
        sync: &mut SyncEngine,
    ) -> Result<(u32, Option<WaitWakeup>), u32> {
        if reserve_handle != 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        match ApcType::from_i32(unsafe { call.r#type }) {
            None | Some(ApcType::None) | Some(ApcType::User) => {
                return Err(STATUS_INVALID_PARAMETER);
            }
            Some(_) => {}
        }

        let inproc = sync.create_internal_sync(true, false);
        let idx = self.apcs.insert(ApcEntry {
            apc: ThreadApc {
                id: ObjectId {
                    index: 0,
                    generation: 0,
                },
                call,
                caller_tid,
                target_tid,
                executed: false,
                result: ApcResult::default(),
            },
            inproc,
        });
        let apc_obj = store.insert(
            ObjectKind::ThreadApc(idx),
            ObjectTypeId::Type,
            false,
            Vec::new(),
        );
        if let Some(entry) = self.apcs.get_mut(idx) {
            entry.apc.id = apc_obj;
        }

        let caller_handle = match caller_handles.alloc(apc_obj, SYNCHRONIZE, 0) {
            Ok(h) => {
                store.grab_for_handle(apc_obj);
                h
            }
            Err(err) => {
                self.release_apc_ref(store, sync, apc_obj);
                return Err(err);
            }
        };

        // Queue retains its own reference until dequeued into the target process.
        store.grab(apc_obj);
        self.system_apcs
            .entry(target_tid)
            .or_default()
            .push_back(apc_obj);
        // Drop initial creator reference so caller handle + queue own the object.
        let _ = store.release(apc_obj);

        let wakeup = if self
            .waits
            .get(&target_tid)
            .is_some_and(|w| w.interruptible)
        {
            let removed = self.cancel_thread_wait(target_tid).expect("wait present");
            Some(WaitWakeup::new(
                target_tid,
                removed.cookie,
                STATUS_KERNEL_APC,
            ))
        } else {
            None
        };
        Ok((caller_handle, wakeup))
    }

    /// Queues a system APC (including `APC_ASYNC_IO`) and sends `SIGUSR1` via
    /// `SYS_tgkill(unix_pid, unix_tid, SIGUSR1)` if the target thread's system APC
    /// queue was empty and it is not already in an interruptible/suspended wait.
    #[allow(clippy::too_many_arguments)]
    pub fn queue_system_apc_with_signal(
        &mut self,
        target_tid: u32,
        target_unix: Option<(i32, i32)>,
        caller_tid: u32,
        call: ApcCall,
        reserve_handle: u32,
        store: &mut ObjectStore,
        caller_handles: &mut HandleTable,
        sync: &mut SyncEngine,
    ) -> Result<(u32, Option<WaitWakeup>), u32> {
        let need_sig = self.should_signal_system_apc(target_tid);
        let res = self.queue_system_apc(
            target_tid,
            caller_tid,
            call,
            reserve_handle,
            store,
            caller_handles,
            sync,
        )?;
        if need_sig
            && let Some((unix_pid, unix_tid)) = target_unix
            && unix_pid > 0
            && unix_tid > 0
        {
            let _ = crate::standalone::thread::send_thread_signal(unix_pid, unix_tid, libc::SIGUSR1);
        }
        Ok(res)
    }

    /// Reads the result of a completed system `ThreadApc` and closes `handle`.
    /// Matches Wine C `server/thread.c` (`DECL_HANDLER(get_apc_result)`):
    /// closes `handle` unconditionally even when returning `STATUS_PENDING`.
    pub fn get_apc_result(
        &mut self,
        handle: u32,
        store: &mut ObjectStore,
        handles: &mut HandleTable,
        sync: &mut SyncEngine,
    ) -> Result<ApcResult, u32> {
        let entry = handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?;
        let apc_obj = entry.obj;
        let hdr = store.get(apc_obj).ok_or(STATUS_INVALID_HANDLE)?;
        let ObjectKind::ThreadApc(idx) = hdr.kind else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        let apc_entry = self.apcs.get(idx).ok_or(STATUS_INVALID_HANDLE)?;
        let result = if apc_entry.apc.executed {
            Ok(apc_entry.apc.result)
        } else {
            Err(STATUS_PENDING)
        };
        if let Ok(closed_obj) = handles.close(handle) {
            self.release_apc_handle(store, sync, closed_obj);
        }
        result
    }

    pub fn notify_object_signaled(
        &mut self,
        obj: ObjectId,
        max_wake: usize,
        store: &ObjectStore,
        sync: &mut SyncEngine,
    ) -> Vec<WaitWakeup> {
        if max_wake == 0 {
            return Vec::new();
        }
        let Some(candidates) = self.obj_waiters.get(&obj).cloned() else {
            return Vec::new();
        };
        let mut wakeups = Vec::new();
        let mut remaining = max_wake;
        for tid in candidates {
            if let Some(wakeup) = self.try_satisfy_pending(tid, store, sync) {
                wakeups.push(wakeup);
                if remaining != usize::MAX {
                    remaining -= 1;
                    if remaining == 0 {
                        break;
                    }
                }
            }
        }
        wakeups
    }

    /// Cancels every wait targeting `obj` and wakes waiters (including suspended threads)
    /// with `STATUS_ABANDONED_WAIT_0` so the waiter object can be freed immediately
    /// without leaving a dangling `ObjectId` in `SelectEngine`.
    pub fn wake_waiter_abandoned(&mut self, obj: ObjectId) -> Vec<WaitWakeup> {
        let Some(candidates) = self.obj_waiters.get(&obj).cloned() else {
            return Vec::new();
        };
        let mut wakeups = Vec::new();
        for tid in candidates {
            if let Some(wait) = self.cancel_thread_wait(tid) {
                wakeups.push(WaitWakeup::new(tid, wait.cookie, STATUS_ABANDONED_WAIT_0));
            }
        }
        wakeups
    }

    pub fn expire_timeouts(&mut self, now_mono_ns: i64) -> Vec<WaitWakeup> {
        let mut expired: Vec<(i64, u32)> = self
            .waits
            .iter()
            .filter_map(|(&tid, wait)| {
                if self.is_suspended(tid) {
                    return None;
                }
                let deadline = wait.deadline_ns?;
                (deadline <= now_mono_ns).then_some((deadline, tid))
            })
            .collect();
        expired.sort_unstable();

        let mut wakeups = Vec::with_capacity(expired.len());
        for (_, tid) in expired {
            if let Some(wait) = self.cancel_thread_wait(tid) {
                wakeups.push(WaitWakeup::new(tid, wait.cookie, STATUS_TIMEOUT));
            }
        }
        wakeups
    }

    pub fn next_deadline_ns(&self) -> Option<i64> {
        self.waits
            .iter()
            .filter(|&(tid, _)| !self.is_suspended(*tid))
            .filter_map(|(_, wait)| wait.deadline_ns)
            .min()
    }

    pub fn suspend_thread_state(&mut self, tid: u32, is_self: bool) -> Result<u32, u32> {
        let count = self.suspend_counts.entry(tid).or_insert(0);
        if *count >= MAXIMUM_SUSPEND_COUNT {
            return Err(STATUS_SUSPEND_COUNT_EXCEEDED);
        }
        let old = *count;
        *count += 1;
        Ok(if is_self {
            old | SELF_SUSPEND_FLAG
        } else {
            old
        })
    }

    pub fn resume_thread_state(
        &mut self,
        tid: u32,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        now_mono_ns: i64,
    ) -> (u32, Vec<WaitWakeup>) {
        let old = self.suspend_counts.get(&tid).copied().unwrap_or(0);
        if old == 0 {
            return (0, Vec::new());
        }
        let new_count = old - 1;
        if new_count == 0 {
            self.suspend_counts.remove(&tid);
            let wakeups = self.try_wake_thread(tid, store, sync, now_mono_ns);
            (old, wakeups)
        } else {
            self.suspend_counts.insert(tid, new_count);
            (old, Vec::new())
        }
    }

    /// Tears down all select, wait, APC, and suspend state owned by an exiting thread.
    /// Marks queued system APCs as executed with `STATUS_THREAD_IS_TERMINATING`,
    /// signals their inproc sync handles, wakes any waiters, and releases their refs.
    pub fn cleanup_thread(
        &mut self,
        tid: u32,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
    ) -> Vec<WaitWakeup> {
        const STATUS_THREAD_IS_TERMINATING: u32 = 0xC000_004B;
        self.wait_stack.remove(&tid);
        self.cancel_thread_wait(tid);
        self.suspend_counts.remove(&tid);
        self.active_contexts.remove(&tid);
        self.cooperative_contexts.remove(&tid);
        self.user_apcs.remove(&tid);
        let mut wakeups = Vec::new();
        if let Some(sys_queue) = self.system_apcs.remove(&tid) {
            for apc_obj in sys_queue {
                if let Some(ObjectKind::ThreadApc(idx)) = store.get(apc_obj).map(|h| &h.kind)
                    && let Some(entry) = self.apcs.get_mut(*idx)
                {
                    let call_type = unsafe { entry.apc.call.r#type };
                    entry.apc.result = make_apc_error_result(call_type, STATUS_THREAD_IS_TERMINATING);
                    entry.apc.executed = true;
                    if let Some(ref inproc) = entry.inproc {
                        sync.signal_inproc(inproc);
                    }
                    wakeups.extend(self.notify_object_signaled(apc_obj, usize::MAX, store, sync));
                }
                self.release_apc_ref(store, sync, apc_obj);
            }
        }
        wakeups
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        ApcCallVirtualAlloc, ApcResultVirtualAlloc, ApcType, EVENT_OP_SET,
        MAXIMUM_WAIT_OBJECTS, SELECT_ALERTABLE, SELECT_INTERRUPTIBLE,
        STATUS_ABANDONED_WAIT_0, STATUS_INVALID_HANDLE, STATUS_OBJECT_TYPE_MISMATCH,
        STATUS_PENDING, STATUS_SUSPEND_COUNT_EXCEEDED, STATUS_TIMEOUT, STATUS_USER_APC,
        SYNCHRONIZE, SelectOpKeyedEvent, SelectOpSignalAndWait, SelectOpWait, SelectOpcode,
        TIMEOUT_INFINITE,
    };
    use crate::registry::Registry;
    use crate::standalone::handle::HandleTable;
    use crate::standalone::namespace::Namespace;
    use crate::standalone::object::ObjectStore;
    use crate::standalone::sync::{SyncEngine, SyncTier};

    struct TestEnv {
        store: ObjectStore,
        ns: Namespace,
        sync: SyncEngine,
        select: SelectEngine,
    }

    impl TestEnv {
        fn new() -> Self {
            let reg = Registry::new_empty();
            let mut store = ObjectStore::new();
            let ns = Namespace::init(&mut store, &reg);
            let sync = SyncEngine::detect(0, true, true);
            assert_eq!(sync.tier(), SyncTier::ServerOnly);
            let select = SelectEngine::new();
            Self {
                store,
                ns,
                sync,
                select,
            }
        }
    }

    fn make_wait_op(opcode: SelectOpcode, handles: &[u32]) -> (SelectOp, usize) {
        let mut wait = SelectOpWait {
            op: opcode as i32,
            handles: [0; MAXIMUM_WAIT_OBJECTS],
            __pad: 0,
        };
        for (i, &h) in handles.iter().enumerate() {
            wait.handles[i] = h;
        }
        let op = SelectOp { wait };
        (op, 4 + handles.len() * 4)
    }

    fn make_signal_and_wait_op(signal: u32, wait: u32) -> (SelectOp, usize) {
        let op = SelectOp {
            signal_and_wait: SelectOpSignalAndWait {
                op: SelectOpcode::SignalAndWait as i32,
                wait,
                signal,
            },
        };
        (op, core::mem::size_of::<SelectOpSignalAndWait>())
    }

    fn make_keyed_op(opcode: SelectOpcode, handle: u32, key: u64) -> (SelectOp, usize) {
        let op = SelectOp {
            keyed_event: SelectOpKeyedEvent {
                op: opcode as i32,
                handle,
                key,
            },
        };
        (op, core::mem::size_of::<SelectOpKeyedEvent>())
    }

    fn make_none_op() -> (SelectOp, usize) {
        let op = SelectOp {
            op: SelectOpcode::None as i32,
        };
        (op, 4)
    }

    #[test]
    fn select_wait_any_all_signal_and_wait_and_keyed_event() {
        let mut env = TestEnv::new();
        let mut handles = HandleTable::new();
        let access = 0x001F_0003;
        let now_mono = 1_000_000_000i64;
        let now_real = 1_700_000_000_000_000_000i64;

        let ev_auto_sig = env
            .sync
            .create_event(&mut env.store, &env.ns, &mut handles, access, false, true, &[])
            .unwrap();
        let ev_manual_unsig = env
            .sync
            .create_event(&mut env.store, &env.ns, &mut handles, access, true, false, &[])
            .unwrap();
        let sem = env
            .sync
            .create_semaphore(&mut env.store, &env.ns, &mut handles, access, 1, 2, &[])
            .unwrap();
        let keyed = env
            .sync
            .create_keyed_event(&mut env.store, &env.ns, &mut handles, access, &[])
            .unwrap();

        // KeyedEvent MUST be rejected from normal wait paths.
        let (k_wait_op, k_wait_sz) = make_wait_op(SelectOpcode::Wait, &[keyed.handle]);
        let res = env.select.select_op(
            1, 10, 1, 0, TIMEOUT_INFINITE, &k_wait_op, k_wait_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_OBJECT_TYPE_MISMATCH);
        assert_eq!(res.signaled, 1);

        let (k_all_op, k_all_sz) = make_wait_op(SelectOpcode::WaitAll, &[ev_auto_sig.handle, keyed.handle]);
        let res = env.select.select_op(
            1, 10, 2, 0, TIMEOUT_INFINITE, &k_all_op, k_all_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_OBJECT_TYPE_MISMATCH);

        let (k_sw_op, k_sw_sz) = make_signal_and_wait_op(ev_manual_unsig.handle, keyed.handle);
        let res = env.select.select_op(
            1, 10, 3, 0, TIMEOUT_INFINITE, &k_sw_op, k_sw_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_OBJECT_TYPE_MISMATCH);

        let (k_sw2_op, k_sw2_sz) = make_signal_and_wait_op(keyed.handle, ev_manual_unsig.handle);
        let res = env.select.select_op(
            1, 10, 4, 0, TIMEOUT_INFINITE, &k_sw2_op, k_sw2_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_OBJECT_TYPE_MISMATCH);

        // SELECT_WAIT_ALL must NOT consume auto-reset event or semaphore when one target is unsignaled.
        let (all_op, all_sz) = make_wait_op(
            SelectOpcode::WaitAll,
            &[ev_auto_sig.handle, sem.handle, ev_manual_unsig.handle],
        );
        let res = env.select.select_op(
            1, 10, 100, 0, TIMEOUT_INFINITE, &all_op, all_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_PENDING);
        assert_eq!(res.signaled, 0);
        assert_eq!(env.sync.query_event(&env.store, &handles, ev_auto_sig.handle), Ok((false, true)));
        assert_eq!(env.sync.query_semaphore(&env.store, &handles, sem.handle), Ok((1, 2)));

        // Signal the missing manual event -> wakes tid 10 and atomically consumes all targets.
        let sig = env.sync.event_op(&env.store, &handles, ev_manual_unsig.handle, EVENT_OP_SET).unwrap();
        let wakeups = env.select.notify_object_signaled(sig.obj, sig.wake_count, &env.store, &mut env.sync);
        assert_eq!(wakeups.len(), 1);
        assert_eq!(wakeups[0].tid, 10);
        assert_eq!(wakeups[0].reply.cookie, 100);
        assert_eq!(wakeups[0].reply.signaled, 0);
        assert_eq!(env.sync.query_event(&env.store, &handles, ev_auto_sig.handle), Ok((false, false)));
        assert_eq!(env.sync.query_semaphore(&env.store, &handles, sem.handle), Ok((0, 2)));
        assert_eq!(env.sync.query_event(&env.store, &handles, ev_manual_unsig.handle), Ok((true, true)));

        // SELECT_WAIT (any) picks first signaled index (index 1).
        let (any_op, any_sz) = make_wait_op(SelectOpcode::Wait, &[ev_auto_sig.handle, ev_manual_unsig.handle]);
        let res = env.select.select_op(
            1, 11, 101, 0, TIMEOUT_INFINITE, &any_op, any_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, 1);
        assert_eq!(res.signaled, 1);

        // SELECT_SIGNAL_AND_WAIT: waiter blocks on ev_auto_sig; tid 13 signals ev_auto_sig and waits on sem.
        let (w_op, w_sz) = make_wait_op(SelectOpcode::Wait, &[ev_auto_sig.handle]);
        let res = env.select.select_op(
            1, 12, 102, 0, TIMEOUT_INFINITE, &w_op, w_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_PENDING);

        let (sw_op, sw_sz) = make_signal_and_wait_op(ev_auto_sig.handle, sem.handle);
        let res = env.select.select_op(
            1, 13, 103, 0, TIMEOUT_INFINITE, &sw_op, sw_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_PENDING);
        assert_eq!(res.wakeups.len(), 1);
        assert_eq!(res.wakeups[0].tid, 12);
        assert_eq!(res.wakeups[0].reply.cookie, 102);
        assert_eq!(res.wakeups[0].reply.signaled, 0);

        // SELECT_SIGNAL_AND_WAIT with signal == wait on auto-reset event wakes self synchronously.
        let (sw_self, sw_self_sz) = make_signal_and_wait_op(ev_auto_sig.handle, ev_auto_sig.handle);
        let res = env.select.select_op(
            1, 14, 104, 0, TIMEOUT_INFINITE, &sw_self, sw_self_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, 0);
        assert_eq!(res.signaled, 1);
        assert!(res.wakeups.is_empty());

        // Keyed event: wait on key 0x1111 blocks; release on different key 0x2222 blocks;
        // release on 0x1111 from a different process blocks; release on 0x1111 from same process wakes both.
        let (ke_w1, ke_w1_sz) = make_keyed_op(SelectOpcode::KeyedEventWait, keyed.handle, 0x1111);
        let res = env.select.select_op(
            1, 20, 200, 0, TIMEOUT_INFINITE, &ke_w1, ke_w1_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_PENDING);

        let (ke_r_diff, ke_r_diff_sz) = make_keyed_op(SelectOpcode::KeyedEventRelease, keyed.handle, 0x2222);
        let res = env.select.select_op(
            1, 21, 201, 0, TIMEOUT_INFINITE, &ke_r_diff, ke_r_diff_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_PENDING);

        let (ke_r_other_proc, ke_r_other_proc_sz) =
            make_keyed_op(SelectOpcode::KeyedEventRelease, keyed.handle, 0x1111);
        let res = env.select.select_op(
            2, 22, 202, 0, TIMEOUT_INFINITE, &ke_r_other_proc, ke_r_other_proc_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_PENDING);

        let (ke_r_match, ke_r_match_sz) =
            make_keyed_op(SelectOpcode::KeyedEventRelease, keyed.handle, 0x1111);
        let res = env.select.select_op(
            1, 23, 203, 0, TIMEOUT_INFINITE, &ke_r_match, ke_r_match_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, 0);
        assert_eq!(res.signaled, 1);
        assert_eq!(res.wakeups.len(), 1);
        assert_eq!(res.wakeups[0].tid, 20);
        assert_eq!(res.wakeups[0].reply.cookie, 200);
        assert_eq!(res.wakeups[0].reply.signaled, 0);
    }

    #[test]
    fn dual_queue_user_and_system_apc_with_get_apc_result() {
        let mut env = TestEnv::new();
        let mut caller_handles = HandleTable::new();
        let mut target_handles = HandleTable::new();
        let now_mono = 2_000_000_000i64;
        let now_real = 1_700_000_000_000_000_000i64;

        let mut user_call = ApcCall::default();
        user_call.user.r#type = ApcType::User as i32;
        user_call.user.func = 0x1234_5678;
        user_call.user.args = [1, 2, 3];

        // reserve_handle != 0 MUST return STATUS_INVALID_HANDLE for both queues.
        assert_eq!(
            env.select.queue_user_apc(2, 1, user_call, 0x4, &mut env.store, &mut env.sync),
            Err(STATUS_INVALID_HANDLE)
        );

        let mut sys_call = ApcCall::default();
        sys_call.virtual_alloc = ApcCallVirtualAlloc {
            r#type: ApcType::VirtualAlloc as i32,
            op_type: 0x3000,
            addr: 0x4000_0000,
            size: 0x1000,
            zero_bits: 0,
            prot: 0x04,
        };
        assert_eq!(
            env.select.queue_system_apc(
                2, 1, sys_call, 0x8, &mut env.store, &mut caller_handles, &mut env.sync
            ),
            Err(STATUS_INVALID_HANDLE)
        );

        // User APC wakes alertable select without creating any apc_handle.
        let (none_op, none_sz) = make_none_op();
        let res = env.select.select_op(
            2, 2, 50, SELECT_ALERTABLE, TIMEOUT_INFINITE, &none_op, none_sz, 0, ApcResult::default(),
            &mut env.store, &mut target_handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_PENDING);

        let wakeup = env
            .select
            .queue_user_apc(2, 1, user_call, 0, &mut env.store, &mut env.sync)
            .unwrap()
            .expect("alertable waiter must wake on user APC");
        assert_eq!(wakeup.tid, 2);
        assert_eq!(wakeup.reply.cookie, 50);
        assert_eq!(wakeup.reply.signaled, STATUS_USER_APC as i32);

        // Non-alertable select must NOT deliver user APC.
        let res = env.select.select_op(
            2, 2, 51, 0, 0, &none_op, none_sz, 0, ApcResult::default(),
            &mut env.store, &mut target_handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_TIMEOUT);
        assert_eq!(res.apc_handle, 0);
        assert!(res.apc_call.is_none());

        // Alertable select delivers ApcCall with apc_handle == 0.
        let res = env.select.select_op(
            2, 2, 52, SELECT_ALERTABLE, 0, &none_op, none_sz, 0, ApcResult::default(),
            &mut env.store, &mut target_handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_USER_APC);
        assert_eq!(res.signaled, 1);
        assert_eq!(res.apc_handle, 0);
        let delivered = res.apc_call.expect("user ApcCall must be delivered");
        assert_eq!(unsafe { delivered.user }, unsafe { user_call.user });
        assert!(target_handles.entries().next().is_none());

        // System APC returns waitable ThreadApc handle to caller.
        let (caller_apc_h, sys_wakeup) = env
            .select
            .queue_system_apc(
                2, 1, sys_call, 0, &mut env.store, &mut caller_handles, &mut env.sync,
            )
            .unwrap();
        assert_ne!(caller_apc_h, 0);
        assert!(sys_wakeup.is_none());
        let apc_obj = caller_handles.get(caller_apc_h).unwrap().obj;

        // Caller waits on ThreadApc handle -> blocks until target commits result.
        let (wait_apc_op, wait_apc_sz) = make_wait_op(SelectOpcode::Wait, &[caller_apc_h]);
        let res = env.select.select_op(
            1, 1, 60, 0, TIMEOUT_INFINITE, &wait_apc_op, wait_apc_sz, 0, ApcResult::default(),
            &mut env.store, &mut caller_handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_PENDING);

        // Target interruptible select delivers ApcCall + target-side prev_apc handle.
        let res = env.select.select_op(
            2, 2, 61, SELECT_INTERRUPTIBLE, 0, &none_op, none_sz, 0, ApcResult::default(),
            &mut env.store, &mut target_handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_KERNEL_APC);
        assert_eq!(res.signaled, 1);
        assert_ne!(res.apc_handle, 0);
        let target_apc_h = res.apc_handle;
        let delivered_sys = res.apc_call.expect("system ApcCall must be delivered");
        assert_eq!(unsafe { delivered_sys.virtual_alloc }, unsafe { sys_call.virtual_alloc });

        // Duplicate target handle pointing to the same ThreadApc to verify !executed guard.
        let (dup_apc_h, _) = target_handles.dup_same(target_apc_h, SYNCHRONIZE, 0, 0).unwrap();
        assert!(env.store.grab_for_handle(apc_obj));

        // Wrong thread sharing the process HandleTable must NOT complete another thread's prev_apc.
        let mut bogus_result = ApcResult::default();
        bogus_result.virtual_alloc = ApcResultVirtualAlloc {
            r#type: ApcType::VirtualAlloc as i32,
            status: 0xC000_0001,
            addr: 0xDEAD_0000,
            size: 0x2000,
        };
        let res = env.select.select_op(
            2, 99, 610, 0, 0, &none_op, none_sz, target_apc_h, bogus_result,
            &mut env.store, &mut target_handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_INVALID_HANDLE);
        assert_eq!(res.signaled, 0);
        assert!(target_handles.get(target_apc_h).is_some(), "rejected prev_apc must remain open");

        // Target commits ApcResult on next select(prev_apc).
        let mut expected_result = ApcResult::default();
        expected_result.virtual_alloc = ApcResultVirtualAlloc {
            r#type: ApcType::VirtualAlloc as i32,
            status: 0,
            addr: 0x4000_0000,
            size: 0x1000,
        };
        let res = env.select.select_op(
            2, 2, 62, 0, 0, &none_op, none_sz, target_apc_h, expected_result,
            &mut env.store, &mut target_handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_TIMEOUT);
        assert!(target_handles.get(target_apc_h).is_none(), "prev_apc handle must be closed");
        assert_eq!(res.wakeups.len(), 1);
        assert_eq!(res.wakeups[0].tid, 1);
        assert_eq!(res.wakeups[0].reply.cookie, 60);
        assert_eq!(res.wakeups[0].reply.signaled, 0);

        // Duplicate prev_apc via alias handle must NOT overwrite result or succeed.
        let res = env.select.select_op(
            2, 2, 620, 0, 0, &none_op, none_sz, dup_apc_h, bogus_result,
            &mut env.store, &mut target_handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_INVALID_HANDLE);
        assert_eq!(res.signaled, 0);
        if let Ok(closed_dup) = target_handles.close(dup_apc_h) {
            assert!(env.store.release_from_handle(closed_dup).is_none());
        }

        // get_apc_result returns the exact ApcResult and closes caller's handle.
        let got = env
            .select
            .get_apc_result(caller_apc_h, &mut env.store, &mut caller_handles, &mut env.sync)
            .unwrap();
        assert_eq!(unsafe { got.virtual_alloc }, unsafe { expected_result.virtual_alloc });
        assert!(caller_handles.get(caller_apc_h).is_none());
        assert!(env.store.get(apc_obj).is_none(), "ThreadApc object must be freed after last handle closes");

        // get_apc_result before execution returns Err(STATUS_PENDING) and closes caller handle.
        let (pending_apc_h, _) = env
            .select
            .queue_system_apc(
                4, 1, sys_call, 0, &mut env.store, &mut caller_handles, &mut env.sync,
            )
            .unwrap();
        assert_eq!(
            env.select
                .get_apc_result(pending_apc_h, &mut env.store, &mut caller_handles, &mut env.sync)
                .err(),
            Some(STATUS_PENDING)
        );
        assert!(caller_handles.get(pending_apc_h).is_none());

        // Handle-table exhaustion during system APC dequeue stamps failure result, signals, and wakes caller.
        let mut full_target_handles = HandleTable::with_max_entries(0);
        let (caller_apc_h2, _) = env
            .select
            .queue_system_apc(
                3, 1, sys_call, 0, &mut env.store, &mut caller_handles, &mut env.sync,
            )
            .unwrap();
        let (wait_apc2, wait_apc2_sz) = make_wait_op(SelectOpcode::Wait, &[caller_apc_h2]);
        let res = env.select.select_op(
            1, 1, 63, 0, TIMEOUT_INFINITE, &wait_apc2, wait_apc2_sz, 0, ApcResult::default(),
            &mut env.store, &mut caller_handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_PENDING);
        let res = env.select.select_op(
            3, 3, 64, SELECT_INTERRUPTIBLE, 0, &none_op, none_sz, 0, ApcResult::default(),
            &mut env.store, &mut full_target_handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.signaled, 1);
        assert_eq!(res.status, crate::protocol::STATUS_NO_MEMORY);
        assert_eq!(res.wakeups.len(), 1);
        assert_eq!(res.wakeups[0].tid, 1);
        assert_eq!(res.wakeups[0].reply.cookie, 63);
        let err_res = env
            .select
            .get_apc_result(caller_apc_h2, &mut env.store, &mut caller_handles, &mut env.sync)
            .expect("failed dequeue must still stamp executed result");
        assert_eq!(unsafe { err_res.r#type }, ApcType::VirtualAlloc as i32);
        assert_eq!(unsafe { err_res.virtual_alloc.status }, crate::protocol::STATUS_NO_MEMORY);
    }

    #[test]
    fn thread_eof_abandons_mutex_and_wakes_waiter() {
        let mut env = TestEnv::new();
        let mut handles = HandleTable::new();
        let now_mono = 3_000_000_000i64;
        let now_real = 1_700_000_000_000_000_000i64;

        let mtx = env
            .sync
            .create_mutex(&mut env.store, &env.ns, &mut handles, SYNCHRONIZE, true, 100, &[])
            .unwrap();

        let (w_op, w_sz) = make_wait_op(SelectOpcode::Wait, &[mtx.handle]);
        let res_b = env.select.select_op(
            1, 200, 900, 0, TIMEOUT_INFINITE, &w_op, w_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res_b.status, STATUS_PENDING);

        let res_c = env.select.select_op(
            1, 300, 901, 0, TIMEOUT_INFINITE, &w_op, w_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res_c.status, STATUS_PENDING);

        // Thread 100 terminates/EOFs.
        let abandoned = env.sync.abandon_thread_mutexes(100);
        assert_eq!(abandoned, vec![mtx.obj]);
        let mut wakeups = Vec::new();
        for obj in abandoned {
            wakeups.extend(env.select.notify_object_signaled(obj, usize::MAX, &env.store, &mut env.sync));
        }

        assert_eq!(wakeups.len(), 1, "only one waiter may acquire the abandoned mutex");
        assert_eq!(wakeups[0].tid, 200);
        assert_eq!(wakeups[0].reply.cookie, 900);
        assert_eq!(wakeups[0].reply.signaled, STATUS_ABANDONED_WAIT_0 as i32);
        assert!(env.select.pending_wait(200).is_none());
        assert!(env.select.pending_wait(300).is_some());
    }

    #[test]
    fn timeouts_and_suspend_resume_semantics() {
        let mut env = TestEnv::new();
        let mut handles = HandleTable::new();
        let mut target_handles = HandleTable::new();
        let now_mono = 5_000_000_000i64;
        let unix_secs = 1_700_000_000i64;
        let now_real = unix_secs * 1_000_000_000;
        let ticks_1601_to_1970 = 116_444_736_000_000_000i64;

        let now_mono_ticks = now_mono / 100;
        assert_eq!(timeout_to_deadline_ns(TIMEOUT_INFINITE, now_mono, now_real), None);
        // Past monotonic deadline clamps to now_mono (Wine C abstime_to_timeout).
        assert_eq!(
            timeout_to_deadline_ns(-5_000_000, now_mono, now_real),
            Some(now_mono)
        );
        // Future monotonic deadline = -(now_mono_ticks + delta_ticks).
        assert_eq!(
            timeout_to_deadline_ns(-(now_mono_ticks + 5_000_000), now_mono, now_real),
            Some(now_mono + 500_000_000)
        );
        assert_eq!(
            timeout_to_deadline_ns(ticks_1601_to_1970 + unix_secs * 10_000_000 + 2_500_000, now_mono, now_real),
            Some(now_mono + 250_000_000)
        );
        assert_eq!(timeout_to_deadline_ns(0, now_mono, now_real), Some(now_mono));

        let ev = env
            .sync
            .create_event(&mut env.store, &env.ns, &mut handles, 0x001F_0003, true, false, &[])
            .unwrap();
        let (w_op, w_sz) = make_wait_op(SelectOpcode::Wait, &[ev.handle]);
        let res = env.select.select_op(
            1, 40, 400, SELECT_INTERRUPTIBLE, -(now_mono_ticks + 1_000_000), &w_op, w_sz, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_PENDING);
        assert_eq!(env.select.next_deadline_ns(), Some(now_mono + 100_000_000));

        // Suspend twice; verify self flag and max suspend count.
        assert_eq!(env.select.suspend_thread_state(40, true), Ok(0x8000_0000));
        assert_eq!(env.select.suspend_thread_state(40, false), Ok(1));
        assert!(env.select.is_suspended(40));
        assert_eq!(env.select.next_deadline_ns(), None, "suspended waits must not drive deadline");
        assert!(env.select.expire_timeouts(now_mono + 500_000_000).is_empty());

        let sig = env.sync.event_op(&env.store, &handles, ev.handle, EVENT_OP_SET).unwrap();
        assert!(
            env.select
                .notify_object_signaled(sig.obj, sig.wake_count, &env.store, &mut env.sync)
                .is_empty(),
            "suspended thread must not acquire signaled object"
        );

        // First resume drops count 2 -> 1 (still suspended).
        let (old, wakeups) = env.select.resume_thread_state(40, &env.store, &mut env.sync, now_mono + 1);
        assert_eq!(old, 2);
        assert!(wakeups.is_empty());

        // Second resume drops count 1 -> 0 and wakes the pending wait.
        let (old, wakeups) = env.select.resume_thread_state(40, &env.store, &mut env.sync, now_mono + 1);
        assert_eq!(old, 1);
        assert_eq!(wakeups.len(), 1);
        assert_eq!(wakeups[0].tid, 40);
        assert_eq!(wakeups[0].reply.signaled, 0);

        // Suspended thread CAN still receive interruptible system APC.
        let (none_op, none_sz) = make_none_op();
        let res = env.select.select_op(
            1, 41, 401, SELECT_INTERRUPTIBLE, TIMEOUT_INFINITE, &none_op, none_sz, 0, ApcResult::default(),
            &mut env.store, &mut target_handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_PENDING);
        assert_eq!(env.select.suspend_thread_state(41, false), Ok(0));
        let mut sys_call = ApcCall::default();
        sys_call.virtual_alloc.r#type = ApcType::VirtualAlloc as i32;
        let (_h, sw) = env
            .select
            .queue_system_apc(41, 1, sys_call, 0, &mut env.store, &mut handles, &mut env.sync)
            .unwrap();
        assert_eq!(sw.unwrap().reply.signaled, STATUS_KERNEL_APC as i32);

        // Timeout expiration wakes non-suspended waiter.
        let res = env.select.select_op(
            1, 42, 402, 0, -(now_mono_ticks + 2_000_000), &none_op, none_sz, 0, ApcResult::default(),
            &mut env.store, &mut target_handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, STATUS_PENDING);
        let expired = env.select.expire_timeouts(now_mono + 200_000_000);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].tid, 42);
        assert_eq!(expired[0].reply.signaled, STATUS_TIMEOUT as i32);

        // Verify MAXIMUM_SUSPEND_COUNT (127).
        for i in 0..127u32 {
            assert_eq!(env.select.suspend_thread_state(50, false), Ok(i));
        }
        assert_eq!(
            env.select.suspend_thread_state(50, false),
            Err(STATUS_SUSPEND_COUNT_EXCEEDED)
        );
    }

    #[test]
    fn select_wait_all_rejects_duplicate_object_ids() {
        let mut env = TestEnv::new();
        let mut handles = HandleTable::new();
        let now_mono = 6_000_000_000i64;
        let now_real = 1_700_000_000_000_000_000i64;

        let sem = env
            .sync
            .create_semaphore(&mut env.store, &env.ns, &mut handles, 0x001F_0003, 1, 2, &[])
            .unwrap();
        let (dup_sem_h, _) = handles.dup_same(sem.handle, SYNCHRONIZE, 0, 0).unwrap();
        assert!(env.store.grab_for_handle(sem.obj));

        // Same handle repeated twice in SELECT_WAIT_ALL.
        let (dup_op1, dup_sz1) = make_wait_op(SelectOpcode::WaitAll, &[sem.handle, sem.handle]);
        let res = env.select.select_op(
            1, 70, 700, 0, TIMEOUT_INFINITE, &dup_op1, dup_sz1, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, crate::protocol::STATUS_INVALID_PARAMETER);
        assert_eq!(res.signaled, 1);
        assert_eq!(env.sync.query_semaphore(&env.store, &handles, sem.handle), Ok((1, 2)));

        // Two distinct handles aliasing the same ObjectId in SELECT_WAIT_ALL.
        let (dup_op2, dup_sz2) = make_wait_op(SelectOpcode::WaitAll, &[sem.handle, dup_sem_h]);
        let res = env.select.select_op(
            1, 70, 701, 0, TIMEOUT_INFINITE, &dup_op2, dup_sz2, 0, ApcResult::default(),
            &mut env.store, &mut handles, &mut env.sync, now_mono, now_real,
        );
        assert_eq!(res.status, crate::protocol::STATUS_INVALID_PARAMETER);
        assert_eq!(res.signaled, 1);
        assert_eq!(env.sync.query_semaphore(&env.store, &handles, sem.handle), Ok((1, 2)));
        assert!(env.select.pending_wait(70).is_none());
    }

    #[test]
    fn cooperative_suspend_wakes_with_thread_was_suspended_and_apc_signal_flag() {
        let mut env = TestEnv::new();
        let mut handles = HandleTable::new();
        let now_mono = 7_000_000_000i64;
        let now_real = 1_700_000_000_000_000_000i64;
        let tid = 80u32;

        // Not waiting, not suspended, empty sys APC queue -> should signal SIGUSR1.
        assert!(env.select.should_signal_system_apc(tid));

        // Thread enters cooperative-suspend wait.
        let (op, op_sz) = make_wait_op(SelectOpcode::Wait, &[]);
        let res = env.select.select_op(
            1,
            tid,
            800,
            crate::protocol::SELECT_COOPERATIVE_SUSPEND | SELECT_INTERRUPTIBLE,
            TIMEOUT_INFINITE,
            &op,
            op_sz,
            0,
            ApcResult::default(),
            &mut env.store,
            &mut handles,
            &mut env.sync,
            now_mono,
            now_real,
        );
        assert_eq!(res.status, STATUS_PENDING);
        // Inside interruptible wait -> no SIGUSR1 needed.
        assert!(!env.select.should_signal_system_apc(tid));

        // Activating context wakes cooperative waiter with STATUS_THREAD_WAS_SUSPENDED.
        let wakeups = env.select.set_thread_context_active(tid, true, false);
        assert_eq!(wakeups.len(), 1);
        assert_eq!(wakeups[0].tid, tid);
        assert_eq!(wakeups[0].reply.signaled, STATUS_THREAD_WAS_SUSPENDED as i32);
        assert!(env.select.is_thread_cooperative(tid));
    }

    #[test]
    fn select_op_accepts_zero_size_as_select_none() {
        let mut env = TestEnv::new();
        let mut handles = HandleTable::new();
        let now_mono = 8_000_000_000i64;
        let now_real = 1_700_000_000_000_000_000i64;
        let tid = 81u32;

        // Wine C server/thread.c:2104 accepts req->size == 0 as SELECT_NONE.
        let res = env.select.select_op(
            1,
            tid,
            810,
            SELECT_ALERTABLE,
            0,
            &SelectOp::default(),
            0,
            0,
            ApcResult::default(),
            &mut env.store,
            &mut handles,
            &mut env.sync,
            now_mono,
            now_real,
        );
        assert_eq!(res.status, crate::protocol::STATUS_TIMEOUT);

        // Passing SelectOpcode::Wait with truncated op_size < 4 must return STATUS_INVALID_PARAMETER.
        let wait_op = SelectOp {
            op: SelectOpcode::Wait as i32,
        };
        let bad = env.select.select_op(
            1,
            tid,
            811,
            0,
            0,
            &wait_op,
            0,
            0,
            ApcResult::default(),
            &mut env.store,
            &mut handles,
            &mut env.sync,
            now_mono,
            now_real,
        );
        assert_eq!(bad.status, crate::protocol::STATUS_INVALID_PARAMETER);
    }

    #[test]
    fn nested_select_preserves_and_wakes_outer_wait() {
        let mut env = TestEnv::new();
        let mut handles = HandleTable::new();
        let ev_h = env
            .sync
            .create_event(&mut env.store, &env.ns, &mut handles, 0x001F_0003, true, false, &[])
            .unwrap()
            .handle;
        let ev_obj = handles.get(ev_h).unwrap().obj;
        let now_mono = 1_000_000_000i64;
        let now_real = 1_700_000_000_000_000_000i64;
        let tid = 91u32;

        // Outer blocking wait (e.g., NtRemoveIoCompletion waiter handle).
        let (wait_op, wait_sz) = make_wait_op(SelectOpcode::Wait, &[ev_h]);
        let outer = env.select.select_op(
            1,
            tid,
            0xAAA1,
            SELECT_INTERRUPTIBLE,
            TIMEOUT_INFINITE,
            &wait_op,
            wait_sz,
            0,
            ApcResult::default(),
            &mut env.store,
            &mut handles,
            &mut env.sync,
            now_mono,
            now_real,
        );
        assert_eq!(outer.status, STATUS_PENDING);
        assert!(env.select.is_waiting_on(tid, ev_obj));

        // Nested SELECT_NONE (e.g., SIGUSR1 usr1_handler) pushes outer wait onto stack.
        let inner = env.select.select_op(
            1,
            tid,
            0xBBB2,
            SELECT_INTERRUPTIBLE,
            TIMEOUT_INFINITE,
            &SelectOp::default(),
            0,
            0,
            ApcResult::default(),
            &mut env.store,
            &mut handles,
            &mut env.sync,
            now_mono,
            now_real,
        );
        assert_eq!(inner.status, STATUS_PENDING);
        assert!(env.select.is_waiting_on(tid, ev_obj));
        assert_eq!(env.select.pending_wait(tid).unwrap().cookie, 0xBBB2);

        // Event signals while inner wait is active; outer wait is restored when inner exits.
        env.sync.signal_event_object(&env.store, ev_obj);
        let _ = env.select.cancel_thread_wait(tid);
        assert_eq!(env.select.pending_wait(tid).unwrap().cookie, 0xAAA1);

        // A second nested SELECT_NONE that times out immediately must pop and wake outer wait.
        let inner2 = env.select.select_op(
            1,
            tid,
            0xCCC3,
            SELECT_INTERRUPTIBLE,
            0,
            &SelectOp::default(),
            0,
            0,
            ApcResult::default(),
            &mut env.store,
            &mut handles,
            &mut env.sync,
            now_mono,
            now_real,
        );
        assert_eq!(inner2.status, STATUS_TIMEOUT);
        assert_eq!(inner2.wakeups.len(), 1);
        assert_eq!(inner2.wakeups[0].reply.cookie, 0xAAA1);
        assert_eq!(inner2.wakeups[0].reply.signaled, STATUS_WAIT_0 as i32);
        assert!(env.select.pending_wait(tid).is_none());
    }
}
