use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, OwnedFd};

use crate::protocol::{
    CpuTopologyOverride, FSYNC_USED_BY_SERVER, GET_THREAD_INFO_FLAG_DBG_HIDDEN,
    GET_THREAD_INFO_FLAG_DISABLE_BOOST, GET_THREAD_INFO_FLAG_LAST, GET_THREAD_INFO_FLAG_TERMINATED,
    GetInprocAlertFdReply, GetInprocAlertFdRequest, GetNextThreadReply, GetNextThreadRequest,
    GetThreadContextReply, GetThreadContextRequest, GetThreadInfoReply, GetThreadInfoRequest,
    GetThreadTimesReply, GetThreadTimesRequest, HANDLE_FLAG_INHERIT, InitFirstThreadReply,
    InitFirstThreadRequest, InitThreadReply, InitThreadRequest, NewThreadReply, NewThreadRequest,
    OBJ_INHERIT, OpenThreadReply, OpenThreadRequest, PROCESS_QUERY_INFORMATION, RawReply,
    RawRequest, ResumeThreadReply,
    ResumeThreadRequest, SERVER_PROTOCOL_VERSION, SET_THREAD_INFO_AFFINITY,
    SET_THREAD_INFO_BASE_PRIORITY, SET_THREAD_INFO_DBG_HIDDEN, SET_THREAD_INFO_DESCRIPTION,
    SET_THREAD_INFO_DISABLE_BOOST, SET_THREAD_INFO_ENTRYPOINT, SET_THREAD_INFO_GROUP_AFFINITY,
    SET_THREAD_INFO_PRIORITY, SET_THREAD_INFO_TOKEN, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NO_MORE_ENTRIES,
    STATUS_OBJECT_TYPE_MISMATCH, STATUS_PROCESS_IS_TERMINATING, STATUS_PRIVILEGE_NOT_HELD,
    STATUS_SUCCESS, SetThreadContextReply, SetThreadContextRequest, SetThreadInfoReply,
    SetThreadInfoRequest, SuspendThreadReply, SuspendThreadRequest, TOKEN_IMPERSONATE,
    TerminateThreadReply, TerminateThreadRequest, decode_req, encode_reply,
    parse_object_attributes,
};
use crate::registry::PrefixType;
use crate::standalone::completion::{CompletionEngine, CompletionPacket, CompletionWaitState};
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};
use crate::standalone::process::{
    PROCESS_PRIOCLASS_REALTIME, ProcessTable, STATUS_INVALID_CID, STATUS_PENDING, StartupState,
    current_nt_time, detach_job_obj_for_pid, err_reply, get_process_from_handle,
    on_job_handle_close, release_job_process, resolve_handle, set_process_startup_state,
    supported_machines_for_prefix,
};
use crate::standalone::select::{SelectEngine, WaitWakeup, clock_monotonic_ns};
use crate::standalone::sync::{InprocSyncHandle, InprocSyncTarget, SyncEngine, SyncTier};
use crate::standalone::token::TokenStore;
use crate::wire::{create_pipe_cloexec, send_server_fd_to_client, set_nonblocking};

pub const STATUS_TOO_MANY_OPENED_FILES: u32 = 0xC000_011F;
pub const STATUS_THREAD_IS_TERMINATING: u32 = 0xC000_004B;
pub const STATUS_UNSUCCESSFUL: u32 = 0xC000_0001;

pub const THREAD_TERMINATE: u32 = 0x0001;
pub const THREAD_SUSPEND_RESUME: u32 = 0x0002;
pub const THREAD_GET_CONTEXT: u32 = 0x0008;
pub const THREAD_SET_CONTEXT: u32 = 0x0010;
pub const THREAD_SET_INFORMATION: u32 = 0x0020;
pub const THREAD_QUERY_INFORMATION: u32 = 0x0040;
pub const THREAD_SET_LIMITED_INFORMATION: u32 = 0x0400;
pub const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
pub const THREAD_ALL_ACCESS: u32 = 0x001F_FFFF;

pub const PROCESS_CREATE_THREAD: u32 = 0x0002;

pub const THREAD_CREATE_FLAGS_CREATE_SUSPENDED: u32 = 0x0000_0001;
pub const THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER: u32 = 0x0000_0004;
pub const THREAD_CREATE_FLAGS_BYPASS_PROCESS_FREEZE: u32 = 0x0000_0040;

pub const CONTEXT_DATA_SIZE: usize = 1712;

const LOW_PRIORITY: i32 = 0;
const LOW_REALTIME_PRIORITY: i32 = 16;
const HIGH_PRIORITY: i32 = 31;
const THREAD_PRIORITY_IDLE: i32 = -15;
const THREAD_PRIORITY_LOWEST: i32 = -2;
const THREAD_PRIORITY_HIGHEST: i32 = 2;
const THREAD_PRIORITY_TIME_CRITICAL: i32 = 15;
const THREAD_PRIORITY_REALTIME_LOWEST: i32 = -7;
const THREAD_PRIORITY_REALTIME_HIGHEST: i32 = 6;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ThreadState {
    Running,
    Terminated,
}

pub struct Thread {
    pub obj: ObjectId,
    pub process_obj: ObjectId,
    pub tid: u32,
    pub pid: u32,
    pub unix_pid: i32,
    pub unix_tid: i32,
    pub teb: u64,
    pub entry_point: u64,
    pub affinity: u64,
    pub state: ThreadState,
    pub exit_code: i32,
    pub priority: i32,
    pub base_priority: i32,
    pub disable_boost: bool,
    pub suspend_count: u32,
    pub is_system: bool,
    pub dbg_hidden: bool,
    pub bypass_proc_suspend: bool,
    pub signaled: bool,
    pub creation_time: i64,
    pub exit_time: i64,
    pub desc: Vec<u16>,
    pub token: Option<ObjectId>,
    pub sync: Option<InprocSyncHandle>,
    pub alert_sync: Option<InprocSyncHandle>,
    pub request_fd: Option<OwnedFd>,
    pub reply_fd: Option<OwnedFd>,
    pub wait_fd: Option<OwnedFd>,
    pub completion_waiter: Option<CompletionWaitState>,
    pub pending_completion: Option<CompletionPacket>,
}

pub struct ThreadTable {
    pub threads: BTreeMap<u32, Thread>,
    pub thread_order: Vec<u32>,
}

impl Default for ThreadTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreadTable {
    pub fn new() -> Self {
        Self {
            threads: BTreeMap::new(),
            thread_order: Vec::new(),
        }
    }

    pub fn get(&self, tid: u32) -> Option<&Thread> {
        self.threads.get(&tid)
    }

    pub fn get_mut(&mut self, tid: u32) -> Option<&mut Thread> {
        self.threads.get_mut(&tid)
    }

    /// Creates the initial thread for a bootstrap process.
    /// Keeps the running-thread reference alive until `cleanup_exiting_thread`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_bootstrap_thread(
        &mut self,
        procs: &mut ProcessTable,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        pid: u32,
        request_fd: Option<OwnedFd>,
        is_system: bool,
        dbg_hidden: bool,
        bypass_proc_suspend: bool,
    ) -> Result<(u32, ObjectId), u32> {
        let Some((proc_obj, affinity, disable_boost)) =
            procs.get(pid).map(|p| (p.obj, p.affinity, p.disable_boost != 0))
        else {
            return Err(STATUS_INVALID_HANDLE);
        };
        store.grab(proc_obj);
        let tid = procs.ptids.alloc();
        let thr_sync = sync.create_internal_sync(true, false);
        let alert_sync = if sync.tier() != SyncTier::ServerOnly {
            sync.create_internal_sync(true, false)
        } else {
            None
        };
        let thr_obj = store.insert(
            ObjectKind::Thread(tid),
            ObjectTypeId::Thread,
            false,
            Vec::new(),
        );
        let thr = Thread {
            obj: thr_obj,
            process_obj: proc_obj,
            tid,
            pid,
            unix_pid: -1,
            unix_tid: -1,
            teb: 0,
            entry_point: 0,
            affinity,
            state: ThreadState::Running,
            exit_code: 0,
            priority: 0,
            base_priority: 0,
            disable_boost,
            suspend_count: 0,
            is_system,
            dbg_hidden,
            bypass_proc_suspend,
            signaled: false,
            creation_time: current_nt_time(),
            exit_time: 0,
            desc: Vec::new(),
            token: None,
            sync: thr_sync,
            alert_sync,
            request_fd,
            reply_fd: None,
            wait_fd: None,
            completion_waiter: None,
            pending_completion: None,
        };
        self.thread_order.push(tid);
        self.threads.insert(tid, thr);
        add_process_thread(procs, pid, tid, is_system);
        Ok((tid, thr_obj))
    }

    pub fn destroy_thread_object(
        &mut self,
        tid: u32,
        procs: &mut ProcessTable,
        sync: &mut SyncEngine,
    ) -> Vec<ObjectId> {
        self.thread_order.retain(|&t| t != tid);
        let mut to_release = Vec::new();
        if let Some(mut thr) = self.threads.remove(&tid) {
            if let Some(h) = thr.sync.take() {
                sync.destroy_inproc_sync(h);
            }
            if let Some(h) = thr.alert_sync.take() {
                sync.destroy_inproc_sync(h);
            }
            if let Some(tok) = thr.token.take() {
                to_release.push(tok);
            }
            to_release.push(thr.process_obj);
        }
        procs.ptids.free(tid);
        to_release
    }
}

pub(crate) fn map_thread_access(access: u32) -> u32 {
    let mut mapped = ObjectTypeId::Thread.map_access(access);
    if (mapped & THREAD_QUERY_INFORMATION) != 0 {
        mapped |= THREAD_QUERY_LIMITED_INFORMATION;
    }
    if (mapped & THREAD_SET_INFORMATION) != 0 {
        mapped |= THREAD_SET_LIMITED_INFORMATION;
    }
    mapped
}

fn add_process_thread(procs: &mut ProcessTable, pid: u32, tid: u32, is_system: bool) {
    let Some(proc) = procs.get_mut(pid) else {
        return;
    };
    proc.threads.push(tid);
    if !is_system {
        proc.user_threads += 1;
    }
    let was_zero = proc.running_threads == 0;
    proc.running_threads += 1;
    let proc_is_system = proc.is_system;
    if was_zero {
        procs.process_order.push(pid);
        procs.running_process_count += 1;
        if !proc_is_system {
            procs.non_system_process_count += 1;
        }
    }
}

fn get_thread_from_handle(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    handle: u32,
    required_access: u32,
) -> Result<u32, u32> {
    let (obj, access) = resolve_handle(procs, threads, current_tid, handle)?;
    let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    let ObjectKind::Thread(tid) = hdr.kind else {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    };
    if required_access != 0 && (access & required_access) != required_access {
        return Err(STATUS_ACCESS_DENIED);
    }
    if !threads.threads.contains_key(&tid) {
        return Err(STATUS_INVALID_HANDLE);
    }
    Ok(tid)
}

pub(crate) fn effective_thread_priority(
    proc: &crate::standalone::process::Process,
    threads: &ThreadTable,
    thr: &Thread,
) -> i32 {
    let mut prio = thr.priority;
    if thr.disable_boost || prio >= LOW_REALTIME_PRIORITY {
        return prio;
    }
    let first_user = proc
        .threads
        .iter()
        .copied()
        .find(|&t| threads.get(t).is_some_and(|th| !th.is_system));
    if first_user == Some(thr.tid) {
        prio += 1;
    }
    prio.min(LOW_REALTIME_PRIORITY - 1)
}

pub(crate) fn apply_thread_priority(
    procs: &ProcessTable,
    threads: &mut ThreadTable,
    tid: u32,
    priority: i32,
) -> u32 {
    let Some(pid) = threads.get(tid).map(|t| t.pid) else {
        return STATUS_INVALID_HANDLE;
    };
    let Some(prio_class) = procs.get(pid).map(|p| p.priority) else {
        return STATUS_INVALID_HANDLE;
    };
    if !(LOW_PRIORITY + 1..=HIGH_PRIORITY).contains(&priority) {
        return STATUS_INVALID_PARAMETER;
    }
    if prio_class != PROCESS_PRIOCLASS_REALTIME && priority >= LOW_REALTIME_PRIORITY {
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    if let Some(t) = threads.get_mut(tid) {
        t.priority = priority;
    }
    STATUS_SUCCESS
}

pub(crate) fn apply_thread_base_priority(
    procs: &ProcessTable,
    threads: &mut ThreadTable,
    tid: u32,
    base_priority: i32,
) -> u32 {
    let Some(pid) = threads.get(tid).map(|t| t.pid) else {
        return STATUS_INVALID_HANDLE;
    };
    let Some((prio_class, proc_base)) = procs.get(pid).map(|p| (p.priority, p.base_priority as i32))
    else {
        return STATUS_INVALID_HANDLE;
    };
    let is_realtime = prio_class == PROCESS_PRIOCLASS_REALTIME;
    if base_priority != THREAD_PRIORITY_IDLE && base_priority != THREAD_PRIORITY_TIME_CRITICAL {
        let (min, max) = if is_realtime {
            (THREAD_PRIORITY_REALTIME_LOWEST, THREAD_PRIORITY_REALTIME_HIGHEST)
        } else {
            (THREAD_PRIORITY_LOWEST, THREAD_PRIORITY_HIGHEST)
        };
        if !(min..=max).contains(&base_priority) {
            return STATUS_INVALID_PARAMETER;
        }
    }
    if let Some(t) = threads.get_mut(tid) {
        t.base_priority = base_priority;
    }
    let eff = match base_priority {
        THREAD_PRIORITY_IDLE => {
            if is_realtime {
                LOW_REALTIME_PRIORITY
            } else {
                LOW_PRIORITY + 1
            }
        }
        THREAD_PRIORITY_TIME_CRITICAL => {
            if is_realtime {
                HIGH_PRIORITY
            } else {
                LOW_REALTIME_PRIORITY - 1
            }
        }
        _ => proc_base + base_priority,
    };
    apply_thread_priority(procs, threads, tid, eff)
}

fn host_affinity_mask() -> u64 {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) != 0 {
            return !0u64;
        }
        let mut mask = 0u64;
        for cpu in 0..64 {
            if libc::CPU_ISSET(cpu, &set) {
                mask |= 1u64 << cpu;
            }
        }
        if mask == 0 { !0u64 } else { mask }
    }
}

#[allow(clippy::too_many_arguments)]
fn destroy_removed_object(
    obj: ObjectId,
    removed_kind: ObjectKind,
    store: &mut ObjectStore,
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
) -> Vec<WaitWakeup> {
    let mut wakeups = Vec::new();
    match removed_kind {
        ObjectKind::Event(_)
        | ObjectKind::KeyedEvent(_)
        | ObjectKind::Mutex(_)
        | ObjectKind::Semaphore(_)
        | ObjectKind::Timer(_) => sync.destroy_object(&removed_kind),
        ObjectKind::ThreadApc(_) => select.destroy_apc_object(&removed_kind, sync),
        ObjectKind::IoCompletion(idx) => {
            select.clear_object_signaled(obj);
            completions.destroy_completion_object(idx, sync);
        }
        ObjectKind::Token(idx) => {
            tokens.remove(idx);
        }
        ObjectKind::Job(idx) => {
            select.clear_object_signaled(obj);
            for dep in procs.destroy_job_object(idx, sync) {
                wakeups.extend(release_object_ref(
                    dep, store, procs, threads, sync, select, tokens, completions,
                ));
            }
        }
        ObjectKind::StartupInfo(idx) => {
            select.clear_object_signaled(obj);
            if let Some(proc_obj) = procs.destroy_startup_info_object(idx, sync) {
                wakeups.extend(release_object_ref(
                    proc_obj, store, procs, threads, sync, select, tokens, completions,
                ));
            }
        }
        ObjectKind::Process(pid) => {
            select.clear_object_signaled(obj);
            let (handle_deps, other_deps, job_obj, never_started) =
                procs.destroy_process_object(pid, sync);
            if let Some(j_obj) = job_obj {
                wakeups.extend(detach_job_obj_for_pid(
                    procs,
                    store,
                    threads,
                    sync,
                    select,
                    tokens,
                    completions,
                    j_obj,
                    pid,
                    never_started,
                    false,
                ));
            }
            for dep in handle_deps {
                wakeups.extend(release_object_from_handle(
                    dep, store, procs, threads, sync, select, tokens, completions,
                ));
            }
            for dep in other_deps {
                wakeups.extend(release_object_ref(
                    dep, store, procs, threads, sync, select, tokens, completions,
                ));
            }
        }
        ObjectKind::Thread(tid) => {
            select.clear_object_signaled(obj);
            for dep in threads.destroy_thread_object(tid, procs, sync) {
                wakeups.extend(release_object_ref(
                    dep, store, procs, threads, sync, select, tokens, completions,
                ));
            }
        }
        ObjectKind::ObjectType(_)
        | ObjectKind::Directory(_)
        | ObjectKind::Symlink(_)
        | ObjectKind::Key(_)
        // Wave 3B object kinds (teardown wired in Tasks 3-10)
        | ObjectKind::File(_)
        | ObjectKind::Dir(_)
        | ObjectKind::Mapping(_)
        | ObjectKind::NamedPipeDevice
        | ObjectKind::PipeServer(_)
        | ObjectKind::PipeEnd(_)
        | ObjectKind::MailslotDevice
        | ObjectKind::SocketDevice
        | ObjectKind::Socket(_)
        | ObjectKind::ConsoleDevice
        | ObjectKind::Console(_)
        | ObjectKind::ConsoleServer(_)
        | ObjectKind::ScreenBuffer(_)
        | ObjectKind::ConsoleInput(_)
        | ObjectKind::ConsoleOutput(_)
        | ObjectKind::DeviceManager(_)
        | ObjectKind::Device(_)
        | ObjectKind::DeviceFile(_)
        | ObjectKind::IrpCall(_)
        | ObjectKind::D3dkmtObject(_)
        | ObjectKind::D3dkmtMutex(_)
        | ObjectKind::D3dkmtSharedSync(_)
        | ObjectKind::D3dkmtSharedResource(_)
        | ObjectKind::ThreadContext(_)
        | ObjectKind::Async(_)
        | ObjectKind::Iosb(_) => {}
    }
    wakeups
}

#[allow(clippy::too_many_arguments)]
pub fn release_object_ref(
    obj: ObjectId,
    store: &mut ObjectStore,
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
) -> Vec<WaitWakeup> {
    if let Some(removed) = store.release(obj) {
        destroy_removed_object(
            obj, removed.kind, store, procs, threads, sync, select, tokens, completions,
        )
    } else {
        Vec::new()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn release_object_from_handle(
    obj: ObjectId,
    store: &mut ObjectStore,
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
) -> Vec<WaitWakeup> {
    let mut wakeups = on_job_handle_close(
        obj, procs, threads, store, sync, select, tokens, completions,
    );
    wakeups.extend(
        completions.on_completion_handle_close(obj, store, procs, threads, sync, select),
    );
    if let Some(removed) = store.release_from_handle(obj) {
        wakeups.extend(destroy_removed_object(
            obj, removed.kind, store, procs, threads, sync, select, tokens, completions,
        ));
    } else if let Some(hdr) = store.get(obj)
        && hdr.handle_count == 0
        && let ObjectKind::StartupInfo(si_idx) = hdr.kind
        && let Some(si) = procs.startup_infos.get_mut(si_idx)
        && let Some(proc_obj) = si.process_obj.take()
    {
        // Break the StartupInfo <-> Process cycle once no handle can query StartupInfo anymore.
        si.process_pid = None;
        wakeups.extend(release_object_ref(
            proc_obj, store, procs, threads, sync, select, tokens, completions,
        ));
    }
    wakeups
}

/// Cleans up a process whose last running thread has exited:
/// drains its `HandleTable`, releases `idle_event`/`startup_info`/`msg_fd`/job membership,
/// cleans up per-process fsync SHM references, signals the process object, and updates
/// `running_process_count` / `non_system_process_count`.
#[allow(clippy::too_many_arguments)]
pub fn cleanup_exiting_process(
    pid: u32,
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
) -> Vec<WaitWakeup> {
    let Some(proc_obj) = procs.get(pid).map(|p| p.obj) else {
        return Vec::new();
    };
    // Keep Process alive across handle draining and signaling even if it held a self-handle.
    store.grab(proc_obj);

    let (drained_handles, idle_event, is_system) = {
        let Some(p) = procs.get_mut(pid) else {
            return release_object_ref(
                proc_obj, store, procs, threads, sync, select, tokens, completions,
            );
        };
        p.end_time = current_nt_time();
        p.is_terminating = true;
        p.msg_fd = None;
        p.pending_client_fds.clear();
        (p.handles.drain_all(), p.idle_event.take(), p.is_system)
    };
    if procs.process_order.contains(&pid) {
        procs.process_order.retain(|&id| id != pid);
        if procs.running_process_count > 0 {
            procs.running_process_count -= 1;
        }
        if !is_system && procs.non_system_process_count > 0 {
            procs.non_system_process_count -= 1;
        }
    }

    let mut wakeups = Vec::new();
    for obj in drained_handles {
        wakeups.extend(release_object_from_handle(
            obj, store, procs, threads, sync, select, tokens, completions,
        ));
    }
    if let Some(ev) = idle_event {
        wakeups.extend(release_object_ref(
            ev, store, procs, threads, sync, select, tokens, completions,
        ));
    }
    wakeups.extend(set_process_startup_state(
        procs,
        store,
        threads,
        sync,
        select,
        tokens,
        completions,
        pid,
        StartupState::Aborted,
    ));
    wakeups.extend(release_job_process(
        procs, store, threads, sync, select, tokens, completions, pid, false,
    ));
    if let Some(shm) = sync.fsync_shm_mut() {
        shm.cleanup_process(pid);
    }

    if let Some(p) = procs.get_mut(pid) {
        p.signaled = true;
        if let Some(ref h) = p.sync {
            sync.signal_inproc(h);
        }
    }
    wakeups.extend(select.mark_object_signaled(proc_obj, store, sync));
    wakeups.extend(release_object_ref(
        proc_obj, store, procs, threads, sync, select, tokens, completions,
    ));
    wakeups
}

/// Tears down an exiting thread: drops IPC FDs, clears waits/APCs/suspend counts in
/// `SelectEngine`, abandons owned mutexes, signals the thread object, removes it from
/// its process, triggers `cleanup_exiting_process` if it was the last running thread,
/// and releases the running-thread reference on the thread object.
#[allow(clippy::too_many_arguments)]
pub fn cleanup_exiting_thread(
    tid: u32,
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
) -> Vec<WaitWakeup> {
    let Some((pid, thr_obj, exit_code, is_system, already_terminated)) =
        threads.get(tid).map(|t| {
            (
                t.pid,
                t.obj,
                t.exit_code,
                t.is_system,
                t.state == ThreadState::Terminated,
            )
        })
    else {
        return Vec::new();
    };
    if already_terminated {
        return Vec::new();
    }

    if let Some(t) = threads.get_mut(tid) {
        t.state = ThreadState::Terminated;
        t.exit_time = current_nt_time();
        t.request_fd = None;
        t.reply_fd = None;
        t.wait_fd = None;
        t.suspend_count = 0;
    }

    completions.cleanup_thread_with_handles(tid, procs, threads, store, sync);
    let mut wakeups = select.cleanup_thread(tid, store, sync);
    for mtx_obj in sync.abandon_thread_mutexes(tid) {
        wakeups.extend(select.notify_object_signaled(mtx_obj, 1, store, sync));
    }

    if let Some(t) = threads.get_mut(tid) {
        t.signaled = true;
        if let Some(ref h) = t.sync {
            sync.signal_inproc(h);
        }
    }
    wakeups.extend(select.mark_object_signaled(thr_obj, store, sync));

    let became_empty = if let Some(p) = procs.get_mut(pid) {
        p.threads.retain(|&id| id != tid);
        if !is_system && p.user_threads > 0 {
            p.user_threads -= 1;
        }
        if p.running_threads > 0 {
            p.running_threads -= 1;
        }
        if p.running_threads == 0 {
            p.exit_code = exit_code;
            true
        } else {
            false
        }
    } else {
        false
    };

    if became_empty {
        wakeups.extend(cleanup_exiting_process(
            pid, procs, threads, store, sync, select, tokens, completions,
        ));
    }

    wakeups.extend(release_object_ref(
        thr_obj, store, procs, threads, sync, select, tokens, completions,
    ));
    wakeups
}

#[allow(clippy::too_many_arguments)]
pub fn handle_new_thread(
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
    current_tid: u32,
    raw: &RawRequest,
) -> (RawReply, Vec<WaitWakeup>) {
    let err = |status: u32| (err_reply(status), Vec::new());
    let req: NewThreadRequest = decode_req(raw);
    let Some(cur_pid) = threads.get(current_tid).map(|t| t.pid) else {
        return err(STATUS_INVALID_HANDLE);
    };
    let Ok((objattr, sd, _name, _)) = parse_object_attributes(&raw.data) else {
        return err(STATUS_INVALID_PARAMETER);
    };
    let inflight_req_fd = if req.request_fd != -1 {
        procs
            .get_mut(cur_pid)
            .and_then(|p| p.take_pending_fd(req.request_fd))
    } else {
        None
    };

    let target_pid = match get_process_from_handle(procs, threads, store, current_tid, req.process, 0)
    {
        Ok(p) => p,
        Err(e) => return err(e),
    };

    let request_fd = if target_pid != cur_pid {
        if inflight_req_fd.is_some() || req.request_fd != -1 {
            return err(STATUS_INVALID_PARAMETER);
        }
        if procs.get(target_pid).is_some_and(|p| p.running_threads > 0) {
            return err(STATUS_ACCESS_DENIED);
        }
        let Ok((r, w)) = create_pipe_cloexec() else {
            return err(STATUS_UNSUCCESSFUL);
        };
        if let Some(msg_fd) = procs.get(target_pid).and_then(|p| p.msg_fd.as_ref())
            && send_server_fd_to_client(msg_fd.as_raw_fd(), SERVER_PROTOCOL_VERSION, Some(w.as_raw_fd()))
                .is_err()
        {
            return err(STATUS_UNSUCCESSFUL);
        }
        if set_nonblocking(r.as_raw_fd(), true).is_err() {
            return err(STATUS_INVALID_HANDLE);
        }
        r
    } else {
        let Some(fd) = inflight_req_fd else {
            return err(STATUS_INVALID_HANDLE);
        };
        if set_nonblocking(fd.as_raw_fd(), true).is_err() {
            return err(STATUS_INVALID_HANDLE);
        }
        if let Err(e) = get_process_from_handle(
            procs,
            threads,
            store,
            current_tid,
            req.process,
            PROCESS_CREATE_THREAD,
        ) {
            return err(e);
        }
        fd
    };

    let Some((target_proc_obj, is_terminating, affinity, disable_boost)) = procs
        .get(target_pid)
        .map(|p| (p.obj, p.is_terminating, p.affinity, p.disable_boost != 0))
    else {
        return err(STATUS_INVALID_HANDLE);
    };
    if is_terminating {
        return err(STATUS_PROCESS_IS_TERMINATING);
    }
    store.grab(target_proc_obj);

    let tid = procs.ptids.alloc();
    let thr_sync = sync.create_internal_sync(true, false);
    let alert_sync = if sync.tier() != SyncTier::ServerOnly {
        sync.create_internal_sync(true, false)
    } else {
        None
    };
    let thr_obj = store.insert(
        ObjectKind::Thread(tid),
        ObjectTypeId::Thread,
        false,
        sd.to_vec(),
    );
    let is_system = req.is_system != 0;
    let create_suspended = (req.flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED) != 0;
    let suspend_count = if create_suspended {
        let _ = select.suspend_thread_state(tid, false);
        1
    } else {
        0
    };
    let thr = Thread {
        obj: thr_obj,
        process_obj: target_proc_obj,
        tid,
        pid: target_pid,
        unix_pid: -1,
        unix_tid: -1,
        teb: 0,
        entry_point: 0,
        affinity,
        state: ThreadState::Running,
        exit_code: 0,
        priority: 0,
        base_priority: 0,
        disable_boost,
        suspend_count,
        is_system,
        dbg_hidden: (req.flags & THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER) != 0,
        bypass_proc_suspend: (req.flags & THREAD_CREATE_FLAGS_BYPASS_PROCESS_FREEZE) != 0,
        signaled: false,
        creation_time: current_nt_time(),
        exit_time: 0,
        desc: Vec::new(),
        token: None,
        sync: thr_sync,
        alert_sync,
        request_fd: Some(request_fd),
        reply_fd: None,
        wait_fd: None,
        completion_waiter: None,
        pending_completion: None,
    };
    threads.thread_order.push(tid);
    threads.threads.insert(tid, thr);
    add_process_thread(procs, target_pid, tid, is_system);

    let mapped_access = map_thread_access(req.access);
    let flags = if (objattr.attributes & OBJ_INHERIT) != 0 {
        HANDLE_FLAG_INHERIT
    } else {
        0
    };
    let handle_res = procs
        .get_mut(cur_pid)
        .ok_or(STATUS_INVALID_HANDLE)
        .and_then(|p| p.handles.alloc(thr_obj, mapped_access, flags));
    let handle = match handle_res {
        Ok(h) => {
            store.grab_for_handle(thr_obj);
            h
        }
        Err(e) => {
            let wakeups = cleanup_exiting_thread(
                tid, procs, threads, store, sync, select, tokens, completions,
            );
            return (err_reply(e), wakeups);
        }
    };
    (
        encode_reply(
            &NewThreadReply {
                tid,
                handle,
                ..Default::default()
            },
            Vec::new(),
        ),
        Vec::new(),
    )
}

fn init_thread_fds(
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    tid: u32,
    req_reply_fd: i32,
    req_wait_fd: i32,
) -> Result<(), u32> {
    let pid = threads.get(tid).map(|t| t.pid).ok_or(STATUS_INVALID_HANDLE)?;
    let reply_fd = procs
        .get_mut(pid)
        .and_then(|p| p.take_pending_fd(req_reply_fd))
        .ok_or(STATUS_TOO_MANY_OPENED_FILES)?;
    let wait_fd = procs
        .get_mut(pid)
        .and_then(|p| p.take_pending_fd(req_wait_fd))
        .ok_or(STATUS_TOO_MANY_OPENED_FILES)?;
    if threads.get(tid).is_some_and(|t| t.reply_fd.is_some()) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    set_nonblocking(reply_fd.as_raw_fd(), true).map_err(|_| STATUS_INVALID_HANDLE)?;
    if let Some(t) = threads.get_mut(tid) {
        t.reply_fd = Some(reply_fd);
        t.wait_fd = Some(wait_fd);
    }
    Ok(())
}

pub fn handle_init_first_thread(
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    store: &ObjectStore,
    sync: &SyncEngine,
    current_tid: u32,
    prefix_type: PrefixType,
    raw: &RawRequest,
) -> RawReply {
    let req: InitFirstThreadRequest = decode_req(raw);
    let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };

    let ov_sz = core::mem::size_of::<CpuTopologyOverride>();
    if raw.data.len() >= ov_sz {
        let mut ov = CpuTopologyOverride::default();
        unsafe {
            core::ptr::copy_nonoverlapping(
                raw.data.as_ptr(),
                (&mut ov as *mut CpuTopologyOverride).cast::<u8>(),
                ov_sz,
            );
        }
        if ov.cpu_count as usize > ov.host_cpu_id.len() {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        for &cpu in &ov.host_cpu_id[..ov.cpu_count as usize] {
            if cpu as usize >= ov.host_cpu_id.len() {
                return err_reply(STATUS_INVALID_PARAMETER);
            }
        }
        if let Some(p) = procs.get_mut(pid) {
            p.cpu_override = ov;
        }
    }

    if let Err(e) = init_thread_fds(procs, threads, current_tid, req.reply_fd, req.wait_fd) {
        return err_reply(e);
    }

    let (session_id, info_size, affinity) = {
        let Some(p) = procs.get_mut(pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        p.unix_pid = req.unix_pid;
        if p.parent_id == 0 {
            p.affinity = host_affinity_mask();
        }
        let session_id = p.session_id;
        let affinity = p.affinity;
        let si_obj = p.startup_info;
        let info_size = si_obj
            .and_then(|si_obj| match store.get(si_obj).map(|h| &h.kind) {
                Some(ObjectKind::StartupInfo(idx)) => procs
                    .startup_infos
                    .get(*idx)
                    .map(|s| s.data.len() as u32),
                _ => None,
            })
            .unwrap_or(0);
        (session_id, info_size, affinity)
    };

    if let Some(t) = threads.get_mut(current_tid) {
        t.unix_pid = req.unix_pid;
        t.unix_tid = req.unix_tid;
        t.affinity = affinity;
    }
    let bp = threads.get(current_tid).map(|t| t.base_priority).unwrap_or(0);
    let _ = apply_thread_base_priority(procs, threads, current_tid, bp);

    let inproc_device = match sync.tier() {
        SyncTier::Ntsync => {
            let token = pid | 1;
            if let (Some(ntsync_fd), Some(msg_fd)) = (
                sync.ntsync_device_fd(),
                procs.get(pid).and_then(|p| p.msg_fd.as_ref()),
            ) && send_server_fd_to_client(msg_fd.as_raw_fd(), token, Some(ntsync_fd)).is_err()
            {
                return err_reply(STATUS_UNSUCCESSFUL);
            }
            token
        }
        SyncTier::Fsync => FSYNC_USED_BY_SERVER,
        SyncTier::ServerOnly => 0,
    };

    let machines = supported_machines_for_prefix(prefix_type);
    let mut machine_bytes = Vec::with_capacity(machines.len() * 2);
    for &m in machines {
        machine_bytes.extend_from_slice(&m.to_ne_bytes());
    }
    let max = raw.reply_max_size() as usize;
    if machine_bytes.len() > max {
        machine_bytes.truncate(max);
    }

    let reply = InitFirstThreadReply {
        pid,
        tid: current_tid,
        server_start: procs.server_start_time,
        session_id,
        inproc_device,
        info_size,
        ..Default::default()
    };
    encode_reply(&reply, machine_bytes)
}

pub fn handle_init_thread(
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    select: &SelectEngine,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: InitThreadRequest = decode_req(raw);
    if let Err(e) = init_thread_fds(procs, threads, current_tid, req.reply_fd, req.wait_fd) {
        return err_reply(e);
    }
    if req.teb == 0 || (req.teb & 3) != 0 {
        return err_reply(STATUS_INVALID_PARAMETER);
    }
    let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let Some((unix_pid, proc_suspend)) = procs.get(pid).map(|p| (p.unix_pid, p.suspend)) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let bp = if let Some(t) = threads.get_mut(current_tid) {
        t.unix_pid = unix_pid;
        t.unix_tid = req.unix_tid;
        t.teb = req.teb;
        t.entry_point = req.entry;
        t.base_priority
    } else {
        0
    };
    let _ = apply_thread_base_priority(procs, threads, current_tid, bp);
    let bypass = threads
        .get(current_tid)
        .is_some_and(|t| t.bypass_proc_suspend);
    let suspended = select.is_suspended(current_tid) || (!bypass && proc_suspend > 0);
    encode_reply(
        &InitThreadReply {
            suspend: i32::from(suspended),
            ..Default::default()
        },
        Vec::new(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn handle_terminate_thread(
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
    current_tid: u32,
    raw: &RawRequest,
) -> (RawReply, Vec<WaitWakeup>) {
    let req: TerminateThreadRequest = decode_req(raw);
    let target_tid = match get_thread_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        THREAD_TERMINATE,
    ) {
        Ok(t) => t,
        Err(e) => return (err_reply(e), Vec::new()),
    };
    if let Some(t) = threads.get_mut(target_tid) {
        t.exit_code = req.exit_code;
    }
    let is_self = target_tid == current_tid;
    let wakeups = if !is_self {
        cleanup_exiting_thread(
            target_tid, procs, threads, store, sync, select, tokens, completions,
        )
    } else {
        Vec::new()
    };
    (
        encode_reply(
            &TerminateThreadReply {
                self_: i32::from(is_self),
                ..Default::default()
            },
            Vec::new(),
        ),
        wakeups,
    )
}

pub fn handle_open_thread(
    procs: &mut ProcessTable,
    threads: &ThreadTable,
    store: &mut ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: OpenThreadRequest = decode_req(raw);
    let Some(cur_pid) = threads.get(current_tid).map(|t| t.pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let Some(target_obj) = threads.get(req.tid).map(|t| t.obj) else {
        return err_reply(STATUS_INVALID_CID);
    };
    let access = map_thread_access(req.access);
    let flags = if (req.attributes & OBJ_INHERIT) != 0 {
        HANDLE_FLAG_INHERIT
    } else {
        0
    };
    let handle = match procs
        .get_mut(cur_pid)
        .ok_or(STATUS_INVALID_HANDLE)
        .and_then(|p| p.handles.alloc(target_obj, access, flags))
    {
        Ok(h) => {
            store.grab_for_handle(target_obj);
            h
        }
        Err(e) => return err_reply(e),
    };
    encode_reply(
        &OpenThreadReply {
            handle,
            ..Default::default()
        },
        Vec::new(),
    )
}

pub fn handle_get_thread_info(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: GetThreadInfoRequest = decode_req(raw);
    let mut access = req.access & (THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION);
    if access == 0 {
        access = THREAD_QUERY_LIMITED_INFORMATION;
    }
    let tid = match get_thread_from_handle(procs, threads, store, current_tid, req.handle, access) {
        Ok(t) => t,
        Err(e) => return err_reply(e),
    };
    let Some(t) = threads.get(tid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let Some(p) = procs.get(t.pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let mut flags = 0u32;
    if t.dbg_hidden {
        flags |= GET_THREAD_INFO_FLAG_DBG_HIDDEN;
    }
    if t.state == ThreadState::Terminated {
        flags |= GET_THREAD_INFO_FLAG_TERMINATED;
    }
    if p.user_threads == 1 {
        flags |= GET_THREAD_INFO_FLAG_LAST;
    }
    if t.disable_boost {
        flags |= GET_THREAD_INFO_FLAG_DISABLE_BOOST;
    }
    let desc_len = (t.desc.len() * 2) as u32;
    let reply = GetThreadInfoReply {
        pid: t.pid,
        tid: t.tid,
        teb: t.teb,
        entry_point: t.entry_point,
        affinity: t.affinity,
        exit_code: if t.state == ThreadState::Terminated {
            t.exit_code
        } else {
            STATUS_PENDING as i32
        },
        priority: effective_thread_priority(p, threads, t),
        base_priority: t.base_priority,
        suspend_count: t.suspend_count as i32,
        flags,
        desc_len,
        ..Default::default()
    };
    let max = raw.reply_max_size() as usize;
    if !t.desc.is_empty() && max > 0 {
        if (desc_len as usize) <= max {
            let mut bytes = Vec::with_capacity(desc_len as usize);
            for &ch in &t.desc {
                bytes.extend_from_slice(&ch.to_ne_bytes());
            }
            return encode_reply(&reply, bytes);
        }
        let mut r = encode_reply(&reply, Vec::new());
        r.set_error(STATUS_BUFFER_TOO_SMALL);
        return r;
    }
    encode_reply(&reply, Vec::new())
}

pub fn handle_get_thread_times(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: GetThreadTimesRequest = decode_req(raw);
    let tid = match get_thread_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        THREAD_QUERY_LIMITED_INFORMATION,
    ) {
        Ok(t) => t,
        Err(e) => return err_reply(e),
    };
    let Some(t) = threads.get(tid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    encode_reply(
        &GetThreadTimesReply {
            creation_time: t.creation_time,
            exit_time: t.exit_time,
            unix_pid: t.unix_pid,
            unix_tid: t.unix_tid,
            ..Default::default()
        },
        Vec::new(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn handle_set_thread_info(
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: SetThreadInfoRequest = decode_req(raw);
    let access = if req.mask == SET_THREAD_INFO_DESCRIPTION {
        THREAD_SET_LIMITED_INFORMATION
    } else {
        THREAD_SET_INFORMATION
    };
    let tid = match get_thread_from_handle(procs, threads, store, current_tid, req.handle, access) {
        Ok(t) => t,
        Err(e) => return err_reply(e),
    };
    let mut last_err = STATUS_SUCCESS;

    if (req.mask & SET_THREAD_INFO_PRIORITY) != 0 {
        let st = apply_thread_priority(procs, threads, tid, req.priority);
        if st != STATUS_SUCCESS {
            last_err = st;
        }
    }
    if (req.mask & SET_THREAD_INFO_BASE_PRIORITY) != 0 {
        let st = apply_thread_base_priority(procs, threads, tid, req.base_priority);
        if st != STATUS_SUCCESS {
            last_err = st;
        }
    }
    if (req.mask & SET_THREAD_INFO_AFFINITY) != 0 {
        let pid = threads.get(tid).map(|t| t.pid);
        let proc_aff = pid.and_then(|p| procs.get(p)).map(|p| p.affinity).unwrap_or(0);
        let aff = req.affinity & req.system_affinity;
        if aff == 0 || (aff & proc_aff) != aff {
            last_err = STATUS_INVALID_PARAMETER;
        } else if threads.get(tid).is_some_and(|t| t.state == ThreadState::Terminated) {
            last_err = STATUS_THREAD_IS_TERMINATING;
        } else if let Some(t) = threads.get_mut(tid) {
            t.affinity = aff;
        }
    } else if (req.mask & SET_THREAD_INFO_GROUP_AFFINITY) != 0 {
        let pid = threads.get(tid).map(|t| t.pid);
        let proc_aff = pid.and_then(|p| procs.get(p)).map(|p| p.affinity).unwrap_or(0);
        let mut aff = req.affinity;
        if aff == 0 {
            aff = proc_aff & req.system_affinity;
        }
        if (aff & !req.system_affinity) != 0 {
            last_err = STATUS_INVALID_PARAMETER;
        } else if threads.get(tid).is_some_and(|t| t.state == ThreadState::Terminated) {
            last_err = STATUS_THREAD_IS_TERMINATING;
        } else {
            if (aff & !proc_aff) != 0
                && let Some(pid) = pid
                && let Some(p) = procs.get_mut(pid)
            {
                p.affinity = !0u64;
            }
            if let Some(t) = threads.get_mut(tid) {
                t.affinity = aff;
            }
        }
    }
    if (req.mask & SET_THREAD_INFO_TOKEN) != 0 {
        if req.token == 0 {
            let old = threads.get_mut(tid).and_then(|t| t.token.take());
            if let Some(old_obj) = old {
                let _ = release_object_ref(
                    old_obj, store, procs, threads, sync, select, tokens, completions,
                );
            }
        } else {
            match resolve_handle(procs, threads, current_tid, req.token) {
                Ok((obj, acc)) => {
                    let is_tok = matches!(store.get(obj).map(|h| &h.kind), Some(ObjectKind::Token(_)));
                    if !is_tok {
                        last_err = STATUS_OBJECT_TYPE_MISMATCH;
                    } else if (acc & TOKEN_IMPERSONATE) == 0 {
                        last_err = STATUS_ACCESS_DENIED;
                    } else {
                        store.grab(obj);
                        let old = threads.get_mut(tid).and_then(|t| t.token.replace(obj));
                        if let Some(old_obj) = old {
                            let _ = release_object_ref(
                                old_obj, store, procs, threads, sync, select, tokens, completions,
                            );
                        }
                    }
                }
                Err(e) => last_err = e,
            }
        }
    }
    if (req.mask & SET_THREAD_INFO_ENTRYPOINT) != 0
        && let Some(t) = threads.get_mut(tid)
    {
        t.entry_point = req.entry_point;
    }
    if (req.mask & SET_THREAD_INFO_DBG_HIDDEN) != 0
        && let Some(t) = threads.get_mut(tid)
    {
        t.dbg_hidden = true;
    }
    if (req.mask & SET_THREAD_INFO_DISABLE_BOOST) != 0
        && let Some(t) = threads.get_mut(tid)
    {
        t.disable_boost = req.disable_boost != 0;
    }
    if (req.mask & SET_THREAD_INFO_DESCRIPTION) != 0
        && let Some(t) = threads.get_mut(tid)
    {
        t.desc = raw
            .data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&b| u16::from_ne_bytes(b))
            .collect();
    }

    let mut r = encode_reply(&SetThreadInfoReply::default(), Vec::new());
    r.set_error(last_err);
    r
}

pub fn handle_suspend_thread(
    procs: &ProcessTable,
    threads: &mut ThreadTable,
    store: &ObjectStore,
    select: &mut SelectEngine,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: SuspendThreadRequest = decode_req(raw);
    if req.waited_handle != 0 {
        return err_reply(STATUS_INVALID_HANDLE);
    }
    let tid = match get_thread_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        THREAD_SUSPEND_RESUME,
    ) {
        Ok(t) => t,
        Err(e) => return err_reply(e),
    };
    if threads.get(tid).is_some_and(|t| t.state != ThreadState::Running) {
        return err_reply(STATUS_ACCESS_DENIED);
    }
    let is_self = tid == current_tid;
    match select.suspend_thread_state(tid, is_self) {
        Ok(old_ret) => {
            let old_count = old_ret & 0x7FFF_FFFF;
            if let Some(t) = threads.get_mut(tid) {
                t.suspend_count = old_count + 1;
            }
            encode_reply(
                &SuspendThreadReply {
                    count: old_ret as i32,
                    wait_handle: 0,
                    ..Default::default()
                },
                Vec::new(),
            )
        }
        Err(e) => err_reply(e),
    }
}

pub fn handle_resume_thread(
    procs: &ProcessTable,
    threads: &mut ThreadTable,
    store: &ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    current_tid: u32,
    raw: &RawRequest,
) -> (RawReply, Vec<WaitWakeup>) {
    let req: ResumeThreadRequest = decode_req(raw);
    let tid = match get_thread_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        THREAD_SUSPEND_RESUME,
    ) {
        Ok(t) => t,
        Err(e) => return (err_reply(e), Vec::new()),
    };
    let (old, wakeups) = select.resume_thread_state(tid, store, sync, clock_monotonic_ns());
    if let Some(t) = threads.get_mut(tid) {
        t.suspend_count = old.saturating_sub(1);
    }
    (
        encode_reply(
            &ResumeThreadReply {
                count: old as i32,
                ..Default::default()
            },
            Vec::new(),
        ),
        wakeups,
    )
}

pub fn handle_get_thread_context(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: GetThreadContextRequest = decode_req(raw);
    if (raw.reply_max_size() as usize) < 2 * CONTEXT_DATA_SIZE {
        return err_reply(STATUS_INVALID_PARAMETER);
    }
    if req.context != 0 {
        return err_reply(STATUS_INVALID_HANDLE);
    }
    let tid = match get_thread_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        THREAD_GET_CONTEXT,
    ) {
        Ok(t) => t,
        Err(e) => return err_reply(e),
    };
    let Some(t) = threads.get(tid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let Some(p) = procs.get(t.pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    if req.machine != procs.native_machine && req.machine != p.machine {
        return err_reply(STATUS_INVALID_PARAMETER);
    }
    if t.is_system {
        return err_reply(STATUS_ACCESS_DENIED);
    }
    if t.state != ThreadState::Running {
        return err_reply(STATUS_UNSUCCESSFUL);
    }
    let is_self = tid == current_tid;
    let reply = GetThreadContextReply {
        self_: i32::from(is_self),
        handle: 0,
        ..Default::default()
    };
    if !is_self {
        let mut r = encode_reply(&reply, Vec::new());
        r.set_error(crate::protocol::STATUS_NOT_IMPLEMENTED);
        return r;
    }
    let mut ctx = vec![0u8; CONTEXT_DATA_SIZE];
    ctx[0..4].copy_from_slice(&(procs.native_machine as u32).to_ne_bytes());
    encode_reply(&reply, ctx)
}

pub fn handle_set_thread_context(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: SetThreadContextRequest = decode_req(raw);
    let ctx_count = raw.data.len() / CONTEXT_DATA_SIZE;
    if ctx_count == 0 || ctx_count > 2 || ctx_count * CONTEXT_DATA_SIZE != raw.data.len() {
        return err_reply(STATUS_INVALID_PARAMETER);
    }
    let tid = match get_thread_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        THREAD_SET_CONTEXT,
    ) {
        Ok(t) => t,
        Err(e) => return err_reply(e),
    };
    let Some(t) = threads.get(tid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let Some(p) = procs.get(t.pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let native_m = u32::from_ne_bytes([raw.data[0], raw.data[1], raw.data[2], raw.data[3]]);
    if native_m != procs.native_machine as u32 {
        return err_reply(STATUS_INVALID_PARAMETER);
    }
    if ctx_count == 2 {
        let off = CONTEXT_DATA_SIZE;
        let wow_m = u32::from_ne_bytes([
            raw.data[off],
            raw.data[off + 1],
            raw.data[off + 2],
            raw.data[off + 3],
        ]);
        if wow_m != p.machine as u32 {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
    }
    if t.is_system {
        return err_reply(STATUS_ACCESS_DENIED);
    }
    if t.state == ThreadState::Terminated {
        return err_reply(STATUS_UNSUCCESSFUL);
    }
    encode_reply(
        &SetThreadContextReply {
            self_: i32::from(tid == current_tid),
            ..Default::default()
        },
        Vec::new(),
    )
}

pub fn handle_get_next_thread(
    procs: &mut ProcessTable,
    threads: &ThreadTable,
    store: &mut ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: GetNextThreadRequest = decode_req(raw);
    if req.flags > 1 {
        return err_reply(STATUS_INVALID_PARAMETER);
    }
    let Some(cur_pid) = threads.get(current_tid).map(|t| t.pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let target_pid = match get_process_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.process,
        PROCESS_QUERY_INFORMATION,
    ) {
        Ok(p) => p,
        Err(e) => return err_reply(e),
    };
    let start_idx = if req.last == 0 {
        if req.flags != 0 {
            threads.thread_order.len().checked_sub(1)
        } else {
            (!threads.thread_order.is_empty()).then_some(0)
        }
    } else {
        let last_tid = match get_thread_from_handle(procs, threads, store, current_tid, req.last, 0)
        {
            Ok(t) => t,
            Err(e) => return err_reply(e),
        };
        let pos = threads.thread_order.iter().position(|&t| t == last_tid);
        match (pos, req.flags) {
            (Some(i), 0) => (i + 1 < threads.thread_order.len()).then_some(i + 1),
            (Some(i), _) => i.checked_sub(1),
            (None, _) => None,
        }
    };

    let mut idx_opt = start_idx;
    let access = map_thread_access(req.access);
    let flags = if (req.attributes & OBJ_INHERIT) != 0 {
        HANDLE_FLAG_INHERIT
    } else {
        0
    };
    while let Some(idx) = idx_opt {
        if let Some(&tid) = threads.thread_order.get(idx)
            && let Some(t) = threads.get(tid)
            && t.pid == target_pid
            && !t.is_system
            && t.state != ThreadState::Terminated
            && let Ok(handle) = procs
                .get_mut(cur_pid)
                .ok_or(STATUS_INVALID_HANDLE)
                .and_then(|p| p.handles.alloc(t.obj, access, flags))
        {
            store.grab_for_handle(t.obj);
            return encode_reply(
                &GetNextThreadReply {
                    handle,
                    ..Default::default()
                },
                Vec::new(),
            );
        }
        idx_opt = if req.flags != 0 {
            idx.checked_sub(1)
        } else {
            (idx + 1 < threads.thread_order.len()).then_some(idx + 1)
        };
    }
    err_reply(STATUS_NO_MORE_ENTRIES)
}

pub fn handle_get_inproc_alert_fd(
    procs: &ProcessTable,
    threads: &ThreadTable,
    sync: &mut SyncEngine,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let _req: GetInprocAlertFdRequest = decode_req(raw);
    let Some(t) = threads.get(current_tid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let pid = t.pid;
    let Some(alert_sync) = t.alert_sync.as_ref() else {
        return err_reply(STATUS_INVALID_PARAMETER);
    };
    match sync.export_inproc_sync(alert_sync, true, true, pid) {
        Ok(InprocSyncTarget::Fsync { shm_idx, .. }) => encode_reply(
            &GetInprocAlertFdReply {
                handle: 0,
                fsync_shm_idx: shm_idx,
                ..Default::default()
            },
            Vec::new(),
        ),
        Ok(InprocSyncTarget::Ntsync { fd, .. }) => {
            let token = current_tid | 1;
            if let Some(msg_fd) = procs.get(pid).and_then(|p| p.msg_fd.as_ref())
                && send_server_fd_to_client(msg_fd.as_raw_fd(), token, Some(fd)).is_err()
            {
                return err_reply(STATUS_UNSUCCESSFUL);
            }
            encode_reply(
                &GetInprocAlertFdReply {
                    handle: token,
                    fsync_shm_idx: 0,
                    ..Default::default()
                },
                Vec::new(),
            )
        }
        Err(_) => err_reply(STATUS_INVALID_PARAMETER),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ApcCall, ApcCallVirtualAlloc, ApcType, IMAGE_FILE_MACHINE_AMD64, RequestCode};
    use crate::registry::Registry;
    use crate::standalone::handle::PSEUDO_CURRENT_PROCESS;
    use crate::standalone::namespace::Namespace;
    use crate::standalone::process::EVENT_ALL_ACCESS;
    use crate::wire::{create_unix_socketpair, recv_server_fd_from_server};

    fn encode_req<T: Copy>(code: RequestCode, val: &T, data: Vec<u8>) -> RawRequest {
        let mut req = RawRequest::zeroed();
        let sz = core::mem::size_of::<T>();
        unsafe {
            core::ptr::copy_nonoverlapping(
                (val as *const T).cast::<u8>(),
                req.fixed.as_mut_ptr(),
                sz,
            );
        }
        req.write_i32(0, code as i32);
        req.write_u32(4, data.len() as u32);
        req.write_u32(8, 4096);
        req.data = data;
        req
    }

    #[test]
    fn process_and_thread_teardown_signals_and_cleans_handles() {
        let reg = Registry::new_empty();
        let mut store = ObjectStore::new();
        let ns = Namespace::init(&mut store, &reg);
        let mut sync = SyncEngine::detect(0, true, true);
        let mut select = SelectEngine::new();
        let mut tokens = TokenStore::new();
        let mut procs = ProcessTable::new(IMAGE_FILE_MACHINE_AMD64);
        let mut threads = ThreadTable::new();
        let mut completions = CompletionEngine::new();

        let (pid, proc_obj) = procs.create_bootstrap_process(
            &mut store,
            &mut sync,
            &mut tokens,
            None,
            IMAGE_FILE_MACHINE_AMD64,
        );
        let (tid, thr_obj) = threads
            .create_bootstrap_thread(&mut procs, &mut store, &mut sync, pid, None, false, false, false)
            .unwrap();
        assert_eq!(procs.non_system_process_count, 1);

        // Hold external refs so we can inspect signaled flags post-teardown.
        assert!(store.grab(proc_obj));
        assert!(store.grab(thr_obj));

        // Allocate an Event, an owned Mutex, and a queued system APC inside the process.
        let ev = sync
            .create_event(
                &mut store,
                &ns,
                &mut procs.get_mut(pid).unwrap().handles,
                EVENT_ALL_ACCESS,
                true,
                false,
                &[],
            )
            .unwrap();
        let mtx = sync
            .create_mutex(
                &mut store,
                &ns,
                &mut procs.get_mut(pid).unwrap().handles,
                0x001F_0001,
                true,
                tid,
                &[],
            )
            .unwrap();
        let apc_call = ApcCall {
            virtual_alloc: ApcCallVirtualAlloc {
                r#type: ApcType::VirtualAlloc as i32,
                ..Default::default()
            },
        };
        let (apc_handle, _) = select
            .queue_system_apc(
                tid,
                tid,
                apc_call,
                0,
                &mut store,
                &mut procs.get_mut(pid).unwrap().handles,
                &mut sync,
            )
            .unwrap();
        assert!(procs.get(pid).unwrap().handles.get(ev.handle).is_some());
        assert!(procs.get(pid).unwrap().handles.get(mtx.handle).is_some());
        assert!(procs.get(pid).unwrap().handles.get(apc_handle).is_some());

        // Set exit code and exit the last thread.
        threads.get_mut(tid).unwrap().exit_code = 7;
        let _ = cleanup_exiting_thread(
            tid,
            &mut procs,
            &mut threads,
            &mut store,
            &mut sync,
            &mut select,
            &mut tokens,
            &mut completions,
        );

        assert!(threads.get(tid).unwrap().signaled);
        assert_eq!(threads.get(tid).unwrap().state, ThreadState::Terminated);
        assert!(procs.get(pid).unwrap().handles.entries().next().is_none());
        assert!(procs.get(pid).unwrap().signaled);
        assert_eq!(procs.get(pid).unwrap().exit_code, 7);
        assert_eq!(procs.non_system_process_count, 0);
        assert_eq!(procs.running_process_count, 0);

        // Drop initial creator ref on proc_obj; thr_obj retains a process ref until freed.
        let _ = release_object_ref(
            proc_obj,
            &mut store,
            &mut procs,
            &mut threads,
            &mut sync,
            &mut select,
            &mut tokens,
            &mut completions,
        );
        // Release external inspection refs and confirm full object cleanup.
        let _ = release_object_ref(
            thr_obj,
            &mut store,
            &mut procs,
            &mut threads,
            &mut sync,
            &mut select,
            &mut tokens,
            &mut completions,
        );
        let _ = release_object_ref(
            proc_obj,
            &mut store,
            &mut procs,
            &mut threads,
            &mut sync,
            &mut select,
            &mut tokens,
            &mut completions,
        );
        assert!(threads.get(tid).is_none());
        assert!(procs.get(pid).is_none());
        assert!(store.get(ev.obj).is_none());
        assert!(store.get(mtx.obj).is_none());
    }

    #[test]
    fn init_first_thread_consumes_pending_fds_and_reports_inproc_device() {
        let mut store = ObjectStore::new();
        let mut sync = SyncEngine::detect(0, true, true);
        let mut tokens = TokenStore::new();
        let mut procs = ProcessTable::new(IMAGE_FILE_MACHINE_AMD64);
        let mut threads = ThreadTable::new();
        let (client_msg, server_msg) = create_unix_socketpair().unwrap();
        let (pid, _) = procs.create_bootstrap_process(
            &mut store,
            &mut sync,
            &mut tokens,
            Some(server_msg),
            IMAGE_FILE_MACHINE_AMD64,
        );
        let (tid, _) = threads
            .create_bootstrap_thread(&mut procs, &mut store, &mut sync, pid, None, false, false, false)
            .unwrap();
        let (r1, _w1) = create_pipe_cloexec().unwrap();
        let (r2, _w2) = create_pipe_cloexec().unwrap();
        procs.get_mut(pid).unwrap().push_pending_fd(10, r1);
        procs.get_mut(pid).unwrap().push_pending_fd(11, r2);

        let req = InitFirstThreadRequest {
            unix_pid: 1234,
            unix_tid: 5678,
            debug_level: 0,
            reply_fd: 10,
            wait_fd: 11,
            ..Default::default()
        };
        let reply = handle_init_first_thread(
            &mut procs,
            &mut threads,
            &store,
            &sync,
            tid,
            PrefixType::Win64,
            &encode_req(RequestCode::InitFirstThread, &req, Vec::new()),
        );
        assert_eq!(reply.error(), STATUS_SUCCESS);
        assert_eq!(reply.read_u32(8), pid);
        assert_eq!(reply.read_u32(12), tid);
        assert_eq!(reply.read_u32(28), 0); // ServerOnly
        assert!(procs.get(pid).unwrap().pending_client_fds.is_empty());
        assert_eq!(reply.data, &[0x64, 0x86, 0x4c, 0x01]);
        drop(client_msg);

        // Also test Tier 1 if /dev/ntsync is available on this host.
        let mut ntsync_engine = SyncEngine::detect(0, false, true);
        if ntsync_engine.tier() == SyncTier::Ntsync {
            let (cmsg, smsg) = create_unix_socketpair().unwrap();
            let (p2, _) = procs.create_bootstrap_process(
                &mut store,
                &mut ntsync_engine,
                &mut tokens,
                Some(smsg),
                IMAGE_FILE_MACHINE_AMD64,
            );
            let (t2, _) = threads
                .create_bootstrap_thread(
                    &mut procs,
                    &mut store,
                    &mut ntsync_engine,
                    p2,
                    None,
                    false,
                    false,
                    false,
                )
                .unwrap();
            let (ra, _) = create_pipe_cloexec().unwrap();
            let (rb, _) = create_pipe_cloexec().unwrap();
            procs.get_mut(p2).unwrap().push_pending_fd(20, ra);
            procs.get_mut(p2).unwrap().push_pending_fd(21, rb);
            let r2_msg = InitFirstThreadRequest {
                unix_pid: 2222,
                unix_tid: 3333,
                reply_fd: 20,
                wait_fd: 21,
                ..Default::default()
            };
            let rep2 = handle_init_first_thread(
                &mut procs,
                &mut threads,
                &store,
                &ntsync_engine,
                t2,
                PrefixType::Win32,
                &encode_req(RequestCode::InitFirstThread, &r2_msg, Vec::new()),
            );
            assert_eq!(rep2.error(), STATUS_SUCCESS);
            assert_eq!(rep2.read_u32(28), p2 | 1);
            assert_eq!(rep2.data, &[0x4c, 0x01]);
            let (tok, fd_opt) = recv_server_fd_from_server(cmsg.as_raw_fd())
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(tok, p2 | 1);
            assert!(fd_opt.is_some());
        }
    }

    #[test]
    fn new_thread_suspend_resume_info_and_context() {
        let mut store = ObjectStore::new();
        let mut sync = SyncEngine::detect(0, true, true);
        let mut select = SelectEngine::new();
        let mut tokens = TokenStore::new();
        let mut completions = CompletionEngine::new();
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
            .create_bootstrap_thread(&mut procs, &mut store, &mut sync, pid, None, false, false, false)
            .unwrap();

        let (tr, _tw) = create_pipe_cloexec().unwrap();
        procs.get_mut(pid).unwrap().push_pending_fd(77, tr);
        let nt_req = NewThreadRequest {
            process: PSEUDO_CURRENT_PROCESS,
            access: THREAD_ALL_ACCESS,
            flags: THREAD_CREATE_FLAGS_CREATE_SUSPENDED,
            request_fd: 77,
            is_system: 0,
            ..Default::default()
        };
        let (nt_rep, _) = handle_new_thread(
            &mut procs,
            &mut threads,
            &mut store,
            &mut sync,
            &mut select,
            &mut tokens,
            &mut completions,
            tid1,
            &encode_req(RequestCode::NewThread, &nt_req, Vec::new()),
        );
        assert_eq!(nt_rep.error(), STATUS_SUCCESS);
        let tid2 = nt_rep.read_u32(8);
        let h2 = nt_rep.read_u32(12);
        assert_eq!(tid2 & 3, 0);
        assert!(select.is_suspended(tid2));

        let (res_rep, _) = handle_resume_thread(
            &procs,
            &mut threads,
            &store,
            &mut sync,
            &mut select,
            tid1,
            &encode_req(
                RequestCode::ResumeThread,
                &ResumeThreadRequest {
                    handle: h2,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(res_rep.error(), STATUS_SUCCESS);
        assert_eq!(res_rep.read_i32(8), 1);
        assert!(!select.is_suspended(tid2));

        let info_rep = handle_get_thread_info(
            &procs,
            &threads,
            &store,
            tid1,
            &encode_req(
                RequestCode::GetThreadInfo,
                &GetThreadInfoRequest {
                    handle: h2,
                    access: THREAD_QUERY_INFORMATION,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(info_rep.error(), STATUS_SUCCESS);
        assert_eq!(info_rep.read_u32(8), pid);
        assert_eq!(info_rep.read_u32(12), tid2);

        let (term_rep, _) = handle_terminate_thread(
            &mut procs,
            &mut threads,
            &mut store,
            &mut sync,
            &mut select,
            &mut tokens,
            &mut completions,
            tid1,
            &encode_req(
                RequestCode::TerminateThread,
                &TerminateThreadRequest {
                    handle: h2,
                    exit_code: 9,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(term_rep.error(), STATUS_SUCCESS);
        assert_eq!(term_rep.read_i32(8), 0);
        assert!(threads.get(tid2).unwrap().signaled);
        assert_eq!(threads.get(tid2).unwrap().exit_code, 9);
    }

    #[test]
    fn tier3_wait_on_process_thread_job_and_startup_info_wakes_and_satisfies() {
        use crate::protocol::{
            CreateJobRequest, InitProcessDoneRequest, MAXIMUM_WAIT_OBJECTS, NewProcessRequest,
            STATUS_PENDING, SelectOp, SelectOpWait, SelectOpcode, TIMEOUT_INFINITE,
            TerminateJobRequest,
        };
        use crate::standalone::process::{
            PROCESS_ALL_ACCESS, handle_create_job, handle_init_process_done, handle_new_process,
            handle_terminate_job,
        };
        use crate::standalone::select::STATUS_WAIT_0;

        let reg = Registry::new_empty();
        let mut store = ObjectStore::new();
        let ns = Namespace::init(&mut store, &reg);
        let mut sync = SyncEngine::detect(0, true, true);
        assert_eq!(sync.tier(), SyncTier::ServerOnly);
        let mut select = SelectEngine::new();
        let mut tokens = TokenStore::new();
        let mut completions = CompletionEngine::new();
        let mut procs = ProcessTable::new(IMAGE_FILE_MACHINE_AMD64);
        let mut threads = ThreadTable::new();

        let (parent_pid, _) = procs.create_bootstrap_process(
            &mut store,
            &mut sync,
            &mut tokens,
            None,
            IMAGE_FILE_MACHINE_AMD64,
        );
        let (parent_tid, _) = threads
            .create_bootstrap_thread(&mut procs, &mut store, &mut sync, parent_pid, None, false, false, false)
            .unwrap();

        let job_rep = handle_create_job(
            &mut procs,
            &mut threads,
            &mut store,
            &ns,
            &mut sync,
            &mut select,
            &mut tokens,
            &mut completions,
            parent_tid,
            &encode_req(
                RequestCode::CreateJob,
                &CreateJobRequest {
                    access: 0x001F_003F,
                    ..Default::default()
                },
                vec![0u8; 16],
            ),
        );
        let job_h = job_rep.read_u32(8);

        let (_cs, ss) = create_unix_socketpair().unwrap();
        procs.get_mut(parent_pid).unwrap().push_pending_fd(90, ss);
        let (np, _) = handle_new_process(
            &mut procs,
            &mut threads,
            &mut store,
            &mut sync,
            &mut select,
            &mut tokens,
            &mut completions,
            parent_tid,
            &encode_req(
                RequestCode::NewProcess,
                &NewProcessRequest {
                    socket_fd: 90,
                    access: PROCESS_ALL_ACCESS,
                    machine: IMAGE_FILE_MACHINE_AMD64,
                    jobs_size: 4,
                    ..Default::default()
                },
                {
                    let mut buf = vec![0u8; 16];
                    buf.extend_from_slice(&job_h.to_ne_bytes());
                    buf
                },
            ),
        );
        assert_eq!(np.error(), STATUS_SUCCESS);
        let info_h = np.read_u32(8);
        let child_h = np.read_u32(16);

        let (nt, _) = handle_new_thread(
            &mut procs,
            &mut threads,
            &mut store,
            &mut sync,
            &mut select,
            &mut tokens,
            &mut completions,
            parent_tid,
            &encode_req(
                RequestCode::NewThread,
                &NewThreadRequest {
                    process: child_h,
                    access: THREAD_ALL_ACCESS,
                    request_fd: -1,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(nt.error(), STATUS_SUCCESS);
        let child_tid = nt.read_u32(8);
        let child_thr_h = nt.read_u32(12);

        let wait_on = |select: &mut SelectEngine,
                       procs: &mut ProcessTable,
                       store: &mut ObjectStore,
                       sync: &mut SyncEngine,
                       waiter_tid: u32,
                       cookie: u64,
                       target_h: u32| {
            let mut wait = SelectOpWait {
                op: SelectOpcode::Wait as i32,
                handles: [0; MAXIMUM_WAIT_OBJECTS],
                __pad: 0,
            };
            wait.handles[0] = target_h;
            let op = SelectOp { wait };
            select.select_op(
                parent_pid,
                waiter_tid,
                cookie,
                0,
                TIMEOUT_INFINITE,
                &op,
                8,
                0,
                crate::protocol::ApcResult::default(),
                store,
                &mut procs.get_mut(parent_pid).unwrap().handles,
                sync,
                0,
                0,
            )
        };

        // All 4 lifecycle objects start unsignaled -> STATUS_PENDING.
        assert_eq!(wait_on(&mut select, &mut procs, &mut store, &mut sync, 0x100, 1, info_h).status, STATUS_PENDING);
        assert_eq!(wait_on(&mut select, &mut procs, &mut store, &mut sync, 0x104, 2, child_thr_h).status, STATUS_PENDING);
        assert_eq!(wait_on(&mut select, &mut procs, &mut store, &mut sync, 0x108, 3, child_h).status, STATUS_PENDING);
        assert_eq!(wait_on(&mut select, &mut procs, &mut store, &mut sync, 0x10c, 4, job_h).status, STATUS_PENDING);

        // init_process_done wakes StartupInfo waiter and satisfies subsequent waits immediately.
        let (ipd, ipd_wakeups) = handle_init_process_done(
            &mut procs,
            &mut threads,
            &mut store,
            &mut sync,
            &mut select,
            &mut tokens,
            &mut completions,
            child_tid,
            &encode_req(
                RequestCode::InitProcessDone,
                &InitProcessDoneRequest {
                    teb: 0x1000,
                    peb: 0x2000,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(ipd.error(), STATUS_SUCCESS);
        assert!(ipd_wakeups.iter().any(|w| w.tid == 0x100 && w.reply.cookie == 1 && w.reply.signaled == STATUS_WAIT_0 as i32));
        assert_eq!(wait_on(&mut select, &mut procs, &mut store, &mut sync, 0x110, 10, info_h).status, STATUS_WAIT_0);

        // terminate_job wakes Thread, Process, and Job waiters and satisfies subsequent waits.
        let (tj, tj_wakeups) = handle_terminate_job(
            &mut procs,
            &mut threads,
            &mut store,
            &mut sync,
            &mut select,
            &mut tokens,
            &mut completions,
            parent_tid,
            &encode_req(
                RequestCode::TerminateJob,
                &TerminateJobRequest {
                    handle: job_h,
                    status: 55,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(tj.error(), STATUS_SUCCESS);
        assert!(tj_wakeups.iter().any(|w| w.tid == 0x104 && w.reply.cookie == 2 && w.reply.signaled == STATUS_WAIT_0 as i32));
        assert!(tj_wakeups.iter().any(|w| w.tid == 0x108 && w.reply.cookie == 3 && w.reply.signaled == STATUS_WAIT_0 as i32));
        assert!(tj_wakeups.iter().any(|w| w.tid == 0x10c && w.reply.cookie == 4 && w.reply.signaled == STATUS_WAIT_0 as i32));

        assert_eq!(wait_on(&mut select, &mut procs, &mut store, &mut sync, 0x114, 11, child_thr_h).status, STATUS_WAIT_0);
        assert_eq!(wait_on(&mut select, &mut procs, &mut store, &mut sync, 0x118, 12, child_h).status, STATUS_WAIT_0);
        assert_eq!(wait_on(&mut select, &mut procs, &mut store, &mut sync, 0x11c, 13, job_h).status, STATUS_WAIT_0);
    }

    #[test]
    fn get_next_thread_skips_terminated_threads() {
        let mut store = ObjectStore::new();
        let mut sync = SyncEngine::detect(0, true, true);
        let mut select = SelectEngine::new();
        let mut tokens = TokenStore::new();
        let mut completions = CompletionEngine::new();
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
            .create_bootstrap_thread(&mut procs, &mut store, &mut sync, pid, None, false, false, false)
            .unwrap();

        let (r2, _) = create_pipe_cloexec().unwrap();
        procs.get_mut(pid).unwrap().push_pending_fd(31, r2);
        let (nt2, _) = handle_new_thread(
            &mut procs,
            &mut threads,
            &mut store,
            &mut sync,
            &mut select,
            &mut tokens,
            &mut completions,
            tid1,
            &encode_req(
                RequestCode::NewThread,
                &NewThreadRequest {
                    process: PSEUDO_CURRENT_PROCESS,
                    access: THREAD_ALL_ACCESS,
                    request_fd: 31,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        let tid2 = nt2.read_u32(8);
        let h2 = nt2.read_u32(12);

        let (r3, _) = create_pipe_cloexec().unwrap();
        procs.get_mut(pid).unwrap().push_pending_fd(32, r3);
        let (nt3, _) = handle_new_thread(
            &mut procs,
            &mut threads,
            &mut store,
            &mut sync,
            &mut select,
            &mut tokens,
            &mut completions,
            tid1,
            &encode_req(
                RequestCode::NewThread,
                &NewThreadRequest {
                    process: PSEUDO_CURRENT_PROCESS,
                    access: THREAD_ALL_ACCESS,
                    request_fd: 32,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        let tid3 = nt3.read_u32(8);

        // Terminate tid2 while keeping h2 open in the process handle table.
        let (term_rep, term_wakeups) = handle_terminate_thread(
            &mut procs,
            &mut threads,
            &mut store,
            &mut sync,
            &mut select,
            &mut tokens,
            &mut completions,
            tid1,
            &encode_req(
                RequestCode::TerminateThread,
                &TerminateThreadRequest {
                    handle: h2,
                    exit_code: 3,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(term_rep.error(), STATUS_SUCCESS);
        let _ = term_wakeups;
        assert_eq!(threads.get(tid2).unwrap().state, ThreadState::Terminated);

        let next_tid = |procs: &mut ProcessTable,
                        store: &mut ObjectStore,
                        last: u32|
         -> Result<u32, u32> {
            let rep = handle_get_next_thread(
                procs,
                &threads,
                store,
                tid1,
                &encode_req(
                    RequestCode::GetNextThread,
                    &GetNextThreadRequest {
                        process: PSEUDO_CURRENT_PROCESS,
                        last,
                        access: THREAD_QUERY_LIMITED_INFORMATION,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            );
            if rep.error() != STATUS_SUCCESS {
                return Err(rep.error());
            }
            let h = rep.read_u32(8);
            let obj = procs.get(pid).unwrap().handles.get(h).unwrap().obj;
            match store.get(obj).unwrap().kind {
                ObjectKind::Thread(t) => Ok(t),
                _ => panic!("expected Thread"),
            }
        };

        assert_eq!(next_tid(&mut procs, &mut store, 0), Ok(tid1));
        let h_tid1 = procs.get(pid).unwrap().handles.entries().last().unwrap().0;
        assert_eq!(next_tid(&mut procs, &mut store, h_tid1), Ok(tid3));
        let h_tid3 = procs.get(pid).unwrap().handles.entries().last().unwrap().0;
        assert_eq!(next_tid(&mut procs, &mut store, h_tid3), Err(STATUS_NO_MORE_ENTRIES));
        // Starting from the still-open terminated handle skips to tid3.
        assert_eq!(next_tid(&mut procs, &mut store, h2), Ok(tid3));
    }
}
