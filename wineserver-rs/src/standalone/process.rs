use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use crate::protocol::{
    AssignJobReply, AssignJobRequest, CpuTopologyOverride, CreateJobReply, CreateJobRequest,
    DUPLICATE_SAME_ACCESS, DUPLICATE_SAME_ATTRIBUTES, GetJobInfoReply, GetJobInfoRequest,
    GetNewProcessInfoReply, GetNewProcessInfoRequest, GetNextProcessReply, GetNextProcessRequest,
    GetProcessDebugInfoReply, GetProcessDebugInfoRequest, GetProcessIdleEventReply,
    GetProcessIdleEventRequest, GetProcessImageNameReply, GetProcessImageNameRequest,
    GetProcessInfoReply, GetProcessInfoRequest, GetProcessVmCountersReply,
    GetProcessVmCountersRequest, GetStartupInfoReply, GetStartupInfoRequest,
    GrantProcessAdminTokenReply, GrantProcessAdminTokenRequest, HANDLE_FLAG_INHERIT,
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386, InitProcessDoneReply,
    InitProcessDoneRequest, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO,
    JOB_OBJECT_MSG_EXIT_PROCESS, JOB_OBJECT_MSG_NEW_PROCESS, ListProcessesReply,
    ListProcessesRequest, MakeProcessSystemReply, MakeProcessSystemRequest, NewProcessReply,
    NewProcessRequest, OBJ_CASE_INSENSITIVE, OBJ_INHERIT, OBJ_PERMANENT, OpenJobReply,
    OpenJobRequest, OpenProcessReply, OpenProcessRequest, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, ProcessInJobReply,
    ProcessInJobRequest, RawReply, RawRequest, ResumeProcessReply, ResumeProcessRequest,
    SET_PROCESS_INFO_AFFINITY, SET_PROCESS_INFO_BASE_PRIORITY, SET_PROCESS_INFO_DISABLE_BOOST,
    SET_PROCESS_INFO_PRIORITY, SET_PROCESS_INFO_TOKEN, STATUS_ACCESS_DENIED,
    STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_NO_MORE_ENTRIES, STATUS_OBJECT_NAME_EXISTS, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_TYPE_MISMATCH, STATUS_PROCESS_IS_TERMINATING, STATUS_SUCCESS,
    STATUS_SUSPEND_COUNT_EXCEEDED, SYNCHRONIZE,
    SetJobCompletionPortReply, SetJobCompletionPortRequest, SetJobLimitsReply,
    SetJobLimitsRequest, SetProcessInfoReply, SetProcessInfoRequest, StartupInfoData,
    SuspendProcessReply, SuspendProcessRequest, TOKEN_ASSIGN_PRIMARY, TOKEN_QUERY,
    TerminateJobReply, TerminateJobRequest, TerminateProcessReply, TerminateProcessRequest,
    decode_req, encode_reply, parse_object_attributes,
};
use crate::registry::PrefixType;
use crate::standalone::completion::{
    CompletionEngine, CompletionPacket, IO_COMPLETION_MODIFY_STATE,
};
use crate::standalone::fd::FdId;
use crate::standalone::handle::{
    HandleTable, PseudoHandleContext, is_pseudo_handle, resolve_pseudo_handle,
};
use crate::standalone::mapping::MemoryView;
use crate::standalone::namespace::Namespace;
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};
use crate::standalone::select::{MAXIMUM_SUSPEND_COUNT, SelectEngine, WaitWakeup};
use crate::standalone::sync::{
    InprocSyncHandle, NamedSlot, SyncEngine, prepare_named_slot, resolve_root_dir,
};
use crate::standalone::thread::{
    ThreadTable, cleanup_exiting_thread, release_object_from_handle, release_object_ref,
};
use crate::standalone::token::{SECURITY_IDENTIFICATION, TOKEN_ELEVATION_TYPE_DEFAULT, TokenStore};
use crate::wire::{recv_client_fd_from_client, set_nonblocking};

pub const STATUS_INVALID_CID: u32 = 0xC000_000B;
pub const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
pub const STATUS_PORT_NOT_SET: u32 = 0xC000_0353;
pub const STATUS_SHUTDOWN_IN_PROGRESS: u32 = 0xC000_02FE;
pub const STATUS_PROCESS_NOT_IN_JOB: u32 = 0x0000_0123;
pub const STATUS_PROCESS_IN_JOB: u32 = 0x0000_0124;
pub const STATUS_PENDING: u32 = 0x0000_0103;
pub const STILL_ACTIVE: i32 = STATUS_PENDING as i32;

pub const PROCESS_CREATE_THREAD: u32 = 0x0002;
pub const PROCESS_VM_OPERATION: u32 = 0x0008;
pub const PROCESS_VM_WRITE: u32 = 0x0020;
pub const PROCESS_CREATE_PROCESS: u32 = 0x0080;
pub const PROCESS_SET_QUOTA: u32 = 0x0100;
pub const PROCESS_SET_INFORMATION: u32 = 0x0200;
pub const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
pub const PROCESS_SET_LIMITED_INFORMATION: u32 = 0x2000;
pub const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;

pub const JOB_OBJECT_ASSIGN_PROCESS: u32 = 0x0001;
pub const JOB_OBJECT_SET_ATTRIBUTES: u32 = 0x0002;
pub const JOB_OBJECT_QUERY: u32 = 0x0004;
pub const JOB_OBJECT_TERMINATE: u32 = 0x0008;
pub const JOB_OBJECT_LIMIT_BREAKAWAY_OK: u32 = 0x0000_0800;
pub const JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK: u32 = 0x0000_1000;

pub const PROCESS_CREATE_FLAGS_BREAKAWAY: u32 = 0x0000_0001;
pub const PROCESS_CREATE_FLAGS_NO_DEBUG_INHERIT: u32 = 0x0000_0002;
pub const PROCESS_CREATE_FLAGS_INHERIT_HANDLES: u32 = 0x0000_0004;

pub const PROCESS_PRIOCLASS_IDLE: u16 = 1;
pub const PROCESS_PRIOCLASS_NORMAL: u16 = 2;
pub const PROCESS_PRIOCLASS_HIGH: u16 = 3;
pub const PROCESS_PRIOCLASS_REALTIME: u16 = 4;
pub const PROCESS_PRIOCLASS_BELOW_NORMAL: u16 = 5;
pub const PROCESS_PRIOCLASS_ABOVE_NORMAL: u16 = 6;

pub const IMAGE_SUBSYSTEM_WINDOWS_CUI: u32 = 3;
pub const EVENT_ALL_ACCESS: u32 = 0x001F_0003;
pub const DEFAULT_SESSION_ID: u32 = 1;

const LOW_PRIORITY: i32 = 0;
const HIGH_PRIORITY: i32 = 31;
const PTID_FIRST: u32 = 0x0020;
const PTID_STEP: u32 = 4;
const BACKSLASH: u16 = b'\\' as u16;
const TICKS_1601_TO_1970: i128 = 86_400 * (369 * 365 + 89) * 10_000_000;

const SUPPORTED_MACHINES_WIN64: &[u16] = &[IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386];
const SUPPORTED_MACHINES_WIN32: &[u16] = &[IMAGE_FILE_MACHINE_I386];

pub fn supported_machines_for_prefix(prefix_type: PrefixType) -> &'static [u16] {
    match prefix_type {
        PrefixType::Win64 | PrefixType::Unknown => SUPPORTED_MACHINES_WIN64,
        PrefixType::Win32 => SUPPORTED_MACHINES_WIN32,
    }
}

pub fn native_machine_for_prefix(prefix_type: PrefixType) -> u16 {
    match prefix_type {
        PrefixType::Win32 => IMAGE_FILE_MACHINE_I386,
        PrefixType::Win64 | PrefixType::Unknown => IMAGE_FILE_MACHINE_AMD64,
    }
}

/// Reads the Linux parent PID for `unix_pid` from `/proc/{unix_pid}/stat`.
/// Returns `None` cleanly on `ENOENT`/`EACCES` (e.g., `hidepid` or sandboxed procfs).
pub fn read_parent_pid_from_proc(unix_pid: i32) -> Option<i32> {
    if unix_pid <= 0 {
        return None;
    }
    let content = fs::read_to_string(format!("/proc/{unix_pid}/stat")).ok()?;
    let rparen = content.rfind(')')?;
    let mut fields = content[rparen + 1..].split_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse::<i32>().ok()?;
    (ppid >= 0).then_some(ppid)
}

pub fn current_nt_time() -> i64 {
    let ns = crate::standalone::select::clock_realtime_ns() as i128;
    let ticks = ns.div_euclid(100) + TICKS_1601_TO_1970;
    ticks.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

pub(crate) fn err_reply(status: u32) -> RawReply {
    let mut r = RawReply::zeroed();
    r.set_error(status);
    r
}

pub(crate) fn map_process_access(access: u32) -> u32 {
    let mut mapped = ObjectTypeId::Process.map_access(access);
    if (mapped & PROCESS_QUERY_INFORMATION) != 0 {
        mapped |= PROCESS_QUERY_LIMITED_INFORMATION;
    }
    if (mapped & PROCESS_SET_INFORMATION) != 0 {
        mapped |= PROCESS_SET_LIMITED_INFORMATION;
    }
    if (mapped & (PROCESS_VM_OPERATION | PROCESS_VM_WRITE))
        == (PROCESS_VM_OPERATION | PROCESS_VM_WRITE)
    {
        mapped |= PROCESS_QUERY_LIMITED_INFORMATION;
    }
    mapped
}

pub(crate) fn map_job_access(access: u32) -> u32 {
    ObjectTypeId::Job.map_access(access)
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct PeImageInfo {
    pub base: u64,
    pub map_addr: u64,
    pub stack_size: u64,
    pub stack_commit: u64,
    pub entry_point: u32,
    pub map_size: u32,
    pub alignment: u32,
    pub zerobits: u32,
    pub subsystem: u32,
    pub subsystem_minor: u16,
    pub subsystem_major: u16,
    pub osversion_major: u16,
    pub osversion_minor: u16,
    pub image_charact: u16,
    pub dll_charact: u16,
    pub machine: u16,
    pub flags_bits: u8,
    pub image_flags: u8,
    pub loader_flags: u32,
    pub header_size: u32,
    pub header_map_size: u32,
    pub file_size: u32,
    pub checksum: u32,
    pub dbg_offset: u32,
    pub dbg_size: u32,
}
const _: () = assert!(core::mem::size_of::<PeImageInfo>() == 96);

impl Default for PeImageInfo {
    fn default() -> Self {
        // Safety: plain-old-data integer fields; zero is valid.
        unsafe { core::mem::zeroed() }
    }
}

impl std::fmt::Debug for PeImageInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeImageInfo")
            .field("base", &self.base)
            .field("subsystem", &self.subsystem)
            .field("machine", &self.machine)
            .finish()
    }
}

impl PeImageInfo {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; core::mem::size_of::<Self>()];
        // Safety: PeImageInfo is repr(C) POD with no uninitialized padding bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (self as *const Self).cast::<u8>(),
                out.as_mut_ptr(),
                out.len(),
            );
        }
        out
    }
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ProcessInfoWire {
    pub start_time: i64,
    pub name_len: u32,
    pub thread_count: i32,
    pub priority: i32,
    pub pid: u32,
    pub parent_pid: u32,
    pub session_id: u32,
    pub handle_count: i32,
    pub unix_pid: i32,
}
const _: () = assert!(core::mem::size_of::<ProcessInfoWire>() == 40);

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ThreadInfoWire {
    pub start_time: i64,
    pub tid: u32,
    pub base_priority: i32,
    pub current_priority: i32,
    pub unix_tid: i32,
    pub teb: u64,
    pub entry_point: u64,
}
const _: () = assert!(core::mem::size_of::<ThreadInfoWire>() == 40);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum StartupState {
    InProgress,
    Done,
    Aborted,
}

pub struct StartupInfo {
    pub obj: ObjectId,
    pub process_pid: Option<u32>,
    pub process_obj: Option<ObjectId>,
    pub info_size: u32,
    pub data: Vec<u8>,
    pub signaled: bool,
    pub sync: Option<InprocSyncHandle>,
}

pub struct Job {
    pub obj: ObjectId,
    pub process_list: Vec<u32>,
    pub child_job_list: Vec<usize>,
    pub parent: Option<(usize, ObjectId)>,
    pub num_processes: u32,
    pub total_processes: u32,
    pub limit_flags: u32,
    pub terminating: bool,
    pub signaled: bool,
    pub completion_port: Option<ObjectId>,
    pub completion_key: u64,
    pub sync: Option<InprocSyncHandle>,
}

pub struct Process {
    pub obj: ObjectId,
    pub pid: u32,
    pub group_id: u32,
    pub parent_id: u32,
    pub unix_pid: i32,
    pub machine: u16,
    pub exit_code: i32,
    pub running_threads: u32,
    pub user_threads: u32,
    pub priority: u16,
    pub base_priority: u16,
    pub disable_boost: u16,
    pub suspend: u32,
    pub affinity: u64,
    pub is_system: bool,
    pub debug_children: bool,
    pub is_terminating: bool,
    pub signaled: bool,
    pub start_time: i64,
    pub end_time: i64,
    pub session_id: u32,
    pub peb: u64,
    pub image: Vec<u16>,
    pub image_info: PeImageInfo,
    pub views: Vec<MemoryView>,
    pub exe_file: Option<FdId>,
    pub startup_state: StartupState,
    pub startup_info: Option<ObjectId>,
    pub job: Option<ObjectId>,
    pub idle_event: Option<ObjectId>,
    pub token: Option<ObjectId>,
    pub console: Option<ObjectId>,
    pub sync: Option<InprocSyncHandle>,
    pub handles: HandleTable,
    pub msg_fd: Option<OwnedFd>,
    pub pending_client_fds: Vec<(i32, OwnedFd)>,
    pub threads: Vec<u32>,
    pub cpu_override: CpuTopologyOverride,
    pub winstation: Option<ObjectId>,
    pub winstation_handle: u32,
    pub desktop: Option<ObjectId>,
    pub desktop_handle: u32,
    pub rawinput_devices: Vec<RawinputDevice>,
}

/// Wire layout matching Wine C `struct rawinput_device` (`include/wine/server_protocol.h:871`).
#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct RawinputDevice {
    pub usage: u32,
    pub flags: u32,
    pub target: u32,
}
const _: () = assert!(core::mem::size_of::<RawinputDevice>() == 12);

impl Process {
    pub fn push_pending_fd(&mut self, client_fd: i32, server_fd: OwnedFd) {
        self.pending_client_fds.push((client_fd, server_fd));
    }

    pub fn take_pending_fd(&mut self, client_fd: i32) -> Option<OwnedFd> {
        let pos = self
            .pending_client_fds
            .iter()
            .position(|(fd, _)| *fd == client_fd)?;
        Some(self.pending_client_fds.remove(pos).1)
    }

    pub fn handle_count(&self) -> usize {
        self.handles.entries().count()
    }

    pub fn free_mapped_views(&mut self) -> Vec<MemoryView> {
        self.exe_file = None;
        std::mem::take(&mut self.views)
    }

    /// Signals this process's GUI `idle_event` (used when its message queue goes idle
    /// so `WaitForInputIdle` wakes up), returning any awakened waiters.
    pub fn signal_idle_event(
        &self,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(ev_obj) = self.idle_event else {
            return Vec::new();
        };
        if let Some(outcome) = sync.signal_event_object(store, ev_obj) {
            select.notify_object_signaled(outcome.obj, outcome.wake_count, store, sync)
        } else {
            Vec::new()
        }
    }

    /// Replaces the process's GUI `idle_event` object.
    pub fn set_process_idle_event(&mut self, event: Option<ObjectId>) {
        self.idle_event = event;
    }
}

/// Drains queued `SCM_RIGHTS` client FDs from `process.msg_fd` into
/// `process.pending_client_fds`. Returns `Ok(false)` on clean EOF.
pub fn drain_process_msg_fds(process: &mut Process) -> io::Result<bool> {
    let Some(raw_fd) = process.msg_fd.as_ref().map(AsRawFd::as_raw_fd) else {
        return Ok(false);
    };
    loop {
        match recv_client_fd_from_client(raw_fd)? {
            None => return Ok(true),
            Some(None) => return Ok(false),
            Some(Some((meta, fd_opt))) => {
                if let Some(fd) = fd_opt {
                    process.push_pending_fd(meta.fd, fd);
                }
            }
        }
    }
}

/// Allocates Wine-compatible PIDs and TIDs: multiples of 4 starting at `0x0020`, never `0`
/// (matching Wine C `server/process.c:alloc_ptid`, which starts at `0x20`).
pub struct PtidAllocator {
    next: u32,
    freelist: VecDeque<u32>,
}

impl Default for PtidAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl PtidAllocator {
    pub fn new() -> Self {
        Self {
            next: PTID_FIRST,
            freelist: VecDeque::new(),
        }
    }

    pub fn alloc(&mut self) -> u32 {
        // Avoid immediate LIFO reuse of just-freed PIDs/TIDs (matches Wine C
        // `server/thread.c` monotonic allocation) so stale references to an
        // exiting thread/process never cross-contaminate a newly created one.
        if self.next >= 0x4000
            && let Some(id) = self.freelist.pop_front()
        {
            debug_assert!(id >= PTID_FIRST && (id & 3) == 0);
            return id;
        }
        let id = self.next;
        self.next = self.next.checked_add(PTID_STEP).unwrap_or(PTID_FIRST);
        if self.next == 0 {
            self.next = PTID_FIRST;
        }
        debug_assert!(id >= PTID_FIRST && (id & 3) == 0);
        id
    }

    pub fn free(&mut self, id: u32) {
        if id >= PTID_FIRST && (id & 3) == 0 {
            self.freelist.push_back(id);
        }
    }
}

pub struct Slab<T> {
    pub(crate) slots: Vec<Option<T>>,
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
    pub fn insert(&mut self, value: T) -> usize {
        if let Some(idx) = self.freelist.pop() {
            self.slots[idx] = Some(value);
            idx
        } else {
            let idx = self.slots.len();
            self.slots.push(Some(value));
            idx
        }
    }

    pub fn get(&self, idx: usize) -> Option<&T> {
        self.slots.get(idx).and_then(Option::as_ref)
    }

    pub fn get_mut(&mut self, idx: usize) -> Option<&mut T> {
        self.slots.get_mut(idx).and_then(Option::as_mut)
    }

    pub fn remove(&mut self, idx: usize) -> Option<T> {
        let val = self.slots.get_mut(idx)?.take()?;
        self.freelist.push(idx);
        Some(val)
    }
}

pub struct ProcessTable {
    pub ptids: PtidAllocator,
    pub processes: BTreeMap<u32, Process>,
    pub process_order: Vec<u32>,
    pub jobs: Slab<Job>,
    pub startup_infos: Slab<StartupInfo>,
    pub non_system_process_count: usize,
    pub running_process_count: usize,
    pub shutdown_event: Option<ObjectId>,
    pub shutdown_stage: u32,
    pub server_start_time: i64,
    pub native_machine: u16,
}

impl Default for ProcessTable {
    fn default() -> Self {
        Self::new(IMAGE_FILE_MACHINE_AMD64)
    }
}

impl ProcessTable {
    pub fn new(native_machine: u16) -> Self {
        Self {
            ptids: PtidAllocator::new(),
            processes: BTreeMap::new(),
            process_order: Vec::new(),
            jobs: Slab::default(),
            startup_infos: Slab::default(),
            non_system_process_count: 0,
            running_process_count: 0,
            shutdown_event: None,
            shutdown_stage: 0,
            server_start_time: current_nt_time(),
            native_machine,
        }
    }

    pub fn get(&self, pid: u32) -> Option<&Process> {
        self.processes.get(&pid)
    }

    pub fn get_mut(&mut self, pid: u32) -> Option<&mut Process> {
        self.processes.get_mut(&pid)
    }

    pub fn get_job(&self, idx: usize) -> Option<&Job> {
        self.jobs.get(idx)
    }

    pub fn get_job_mut(&mut self, idx: usize) -> Option<&mut Job> {
        self.jobs.get_mut(idx)
    }

    /// Returns the UTF-16 `desktop` path embedded in `pid`'s `StartupInfoData`,
    /// or an empty vector when absent.
    pub fn startup_desktop_path(&self, pid: u32, store: &ObjectStore) -> Vec<u16> {
        let Some(si_obj) = self.get(pid).and_then(|p| p.startup_info) else {
            return Vec::new();
        };
        let Some(ObjectKind::StartupInfo(idx)) = store.get(si_obj).map(|h| &h.kind) else {
            return Vec::new();
        };
        let Some(si) = self.get_startup_info(*idx) else {
            return Vec::new();
        };
        let struct_sz = core::mem::size_of::<StartupInfoData>();
        let info_len = (si.info_size as usize).min(si.data.len());
        if info_len < struct_sz {
            return Vec::new();
        }
        let mut hdr = StartupInfoData::default();
        unsafe {
            core::ptr::copy_nonoverlapping(
                si.data.as_ptr(),
                (&mut hdr as *mut StartupInfoData).cast::<u8>(),
                struct_sz,
            );
        }
        let offset = struct_sz
            .saturating_add(hdr.curdir_len as usize)
            .saturating_add(hdr.dllpath_len as usize)
            .saturating_add(hdr.imagepath_len as usize)
            .saturating_add(hdr.cmdline_len as usize)
            .saturating_add(hdr.title_len as usize);
        let len = (hdr.desktop_len as usize) & !1;
        if offset.checked_add(len).is_none_or(|end| end > info_len) || len == 0 {
            return Vec::new();
        }
        si.data[offset..offset + len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect()
    }

    pub fn get_startup_info(&self, idx: usize) -> Option<&StartupInfo> {
        self.startup_infos.get(idx)
    }

    pub fn get_startup_info_mut(&mut self, idx: usize) -> Option<&mut StartupInfo> {
        self.startup_infos.get_mut(idx)
    }

    /// Creates the initial (parentless) Wine process with a default admin primary token.
    /// Returns `(pid, proc_obj)` holding the caller's initial refcount of 1.
    pub fn create_bootstrap_process(
        &mut self,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        tokens: &mut TokenStore,
        msg_fd: Option<OwnedFd>,
        machine: u16,
    ) -> (u32, ObjectId) {
        let pid = self.ptids.alloc();
        let proc_sync = sync.create_internal_sync(true, false);
        let tok_idx = tokens.create_default_admin_token();
        let tok_obj = store.insert(
            ObjectKind::Token(tok_idx),
            ObjectTypeId::Token,
            false,
            Vec::new(),
        );
        let session_id = tokens
            .get(tok_idx)
            .map(|t| t.session_id)
            .unwrap_or(DEFAULT_SESSION_ID);
        let proc_obj = store.insert(
            ObjectKind::Process(pid),
            ObjectTypeId::Process,
            false,
            Vec::new(),
        );
        let proc = Process {
            obj: proc_obj,
            pid,
            group_id: pid,
            parent_id: 0,
            unix_pid: -1,
            machine,
            exit_code: STILL_ACTIVE,
            running_threads: 0,
            user_threads: 0,
            priority: PROCESS_PRIOCLASS_NORMAL,
            base_priority: 8,
            disable_boost: 0,
            suspend: 0,
            affinity: !0u64,
            is_system: false,
            debug_children: true,
            is_terminating: false,
            signaled: false,
            start_time: 0,
            end_time: 0,
            session_id,
            peb: 0,
            image: Vec::new(),
            image_info: PeImageInfo::default(),
            views: Vec::new(),
            exe_file: None,
            startup_state: StartupState::InProgress,
            startup_info: None,
            job: None,
            idle_event: None,
            token: Some(tok_obj),
            console: None,
            sync: proc_sync,
            handles: HandleTable::new(),
            msg_fd,
            pending_client_fds: Vec::new(),
            threads: Vec::new(),
            cpu_override: CpuTopologyOverride::default(),
            winstation: None,
            winstation_handle: 0,
            desktop: None,
            desktop_handle: 0,
            rawinput_devices: Vec::new(),
        };
        self.processes.insert(pid, proc);
        (pid, proc_obj)
    }

    pub fn destroy_process_object(
        &mut self,
        pid: u32,
        sync: &mut SyncEngine,
    ) -> (Vec<ObjectId>, Vec<ObjectId>, Option<ObjectId>, bool) {
        self.process_order.retain(|&p| p != pid);
        let mut handle_deps = Vec::new();
        let mut other_deps = Vec::new();
        let mut job_obj = None;
        let mut never_started = false;
        if let Some(mut proc) = self.processes.remove(&pid) {
            never_started = proc.start_time == 0 && proc.running_threads == 0;
            if let Some(h) = proc.sync.take() {
                sync.destroy_inproc_sync(h);
            }
            if let Some(tok) = proc.token.take() {
                other_deps.push(tok);
            }
            if let Some(ev) = proc.idle_event.take() {
                other_deps.push(ev);
            }
            if let Some(si) = proc.startup_info.take() {
                other_deps.push(si);
            }
            if let Some(con) = proc.console.take() {
                other_deps.push(con);
            }
            job_obj = proc.job.take();
            proc.exe_file = None;
            proc.views.clear();
            handle_deps.extend(proc.handles.drain_all());
        }
        self.ptids.free(pid);
        (handle_deps, other_deps, job_obj, never_started)
    }

    pub fn destroy_job_object(&mut self, idx: usize, sync: &mut SyncEngine) -> Vec<ObjectId> {
        let mut deps = Vec::new();
        let Some(mut job) = self.jobs.remove(idx) else {
            return deps;
        };
        if let Some(h) = job.sync.take() {
            sync.destroy_inproc_sync(h);
        }
        if let Some(port) = job.completion_port.take() {
            deps.push(port);
        }
        if let Some((parent_idx, parent_obj)) = job.parent.take() {
            if let Some(parent) = self.jobs.get_mut(parent_idx) {
                parent.child_job_list.retain(|&c| c != idx);
            }
            deps.push(parent_obj);
        }
        deps
    }

    pub fn destroy_startup_info_object(
        &mut self,
        idx: usize,
        sync: &mut SyncEngine,
    ) -> Option<ObjectId> {
        let mut si = self.startup_infos.remove(idx)?;
        if let Some(h) = si.sync.take() {
            sync.destroy_inproc_sync(h);
        }
        si.process_obj.take()
    }
}

pub(crate) fn pseudo_ctx(
    procs: &ProcessTable,
    threads: &ThreadTable,
    current_tid: u32,
) -> Option<(u32, PseudoHandleContext)> {
    let thr = threads.get(current_tid)?;
    let proc = procs.get(thr.pid)?;
    let eff = thr.token.or(proc.token);
    Some((
        thr.pid,
        PseudoHandleContext {
            process: Some(proc.obj),
            thread: Some(thr.obj),
            process_token: proc.token,
            thread_token: thr.token,
            effective_token: eff,
        },
    ))
}

pub(crate) fn resolve_handle(
    procs: &ProcessTable,
    threads: &ThreadTable,
    current_tid: u32,
    handle: u32,
) -> Result<(ObjectId, u32), u32> {
    let (pid, pctx) = pseudo_ctx(procs, threads, current_tid).ok_or(STATUS_INVALID_HANDLE)?;
    if is_pseudo_handle(handle) {
        let obj = resolve_pseudo_handle(handle, &pctx).ok_or(STATUS_INVALID_HANDLE)?;
        return Ok((obj, PROCESS_ALL_ACCESS));
    }
    let proc = procs.get(pid).ok_or(STATUS_INVALID_HANDLE)?;
    let entry = proc.handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?;
    Ok((entry.obj, entry.access))
}

pub(crate) fn get_process_from_handle(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    handle: u32,
    required_access: u32,
) -> Result<u32, u32> {
    let (obj, access) = resolve_handle(procs, threads, current_tid, handle)?;
    let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    let ObjectKind::Process(pid) = hdr.kind else {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    };
    if required_access != 0 && (access & required_access) != required_access {
        return Err(STATUS_ACCESS_DENIED);
    }
    if !procs.processes.contains_key(&pid) {
        return Err(STATUS_INVALID_HANDLE);
    }
    Ok(pid)
}

pub(crate) fn get_job_from_handle(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    handle: u32,
    required_access: u32,
) -> Result<(usize, ObjectId), u32> {
    let (obj, access) = resolve_handle(procs, threads, current_tid, handle)?;
    let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    let ObjectKind::Job(idx) = hdr.kind else {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    };
    if required_access != 0 && (access & required_access) != required_access {
        return Err(STATUS_ACCESS_DENIED);
    }
    if procs.get_job(idx).is_none() {
        return Err(STATUS_INVALID_HANDLE);
    }
    Ok((idx, obj))
}

fn get_token_from_handle(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    handle: u32,
    required_access: u32,
) -> Result<(usize, ObjectId), u32> {
    let (obj, access) = resolve_handle(procs, threads, current_tid, handle)?;
    let hdr = store.get(obj).ok_or(STATUS_INVALID_HANDLE)?;
    let ObjectKind::Token(idx) = hdr.kind else {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    };
    if required_access != 0 && (access & required_access) != required_access {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok((idx, obj))
}

fn alloc_handle_in_process(
    procs: &mut ProcessTable,
    store: &mut ObjectStore,
    pid: u32,
    obj: ObjectId,
    access: u32,
    attributes: u32,
) -> Result<u32, u32> {
    let flags = if (attributes & OBJ_INHERIT) != 0 {
        HANDLE_FLAG_INHERIT
    } else {
        0
    };
    let proc = procs.get_mut(pid).ok_or(STATUS_INVALID_HANDLE)?;
    let handle = proc.handles.alloc(obj, access, flags)?;
    store.grab_for_handle(obj);
    Ok(handle)
}

fn decode_utf16_bytes(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&b| u16::from_ne_bytes(b))
        .collect()
}

fn encode_utf16_bytes(s: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for &ch in s {
        out.extend_from_slice(&ch.to_ne_bytes());
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn set_process_startup_state(
    procs: &mut ProcessTable,
    store: &mut ObjectStore,
    threads: &mut ThreadTable,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
    pid: u32,
    state: StartupState,
) -> Vec<WaitWakeup> {
    let si_obj = {
        let Some(proc) = procs.get_mut(pid) else {
            return Vec::new();
        };
        if proc.startup_state == StartupState::InProgress {
            proc.startup_state = state;
        }
        proc.startup_info.take()
    };
    let mut wakeups = Vec::new();
    if let Some(obj) = si_obj {
        if let Some(ObjectKind::StartupInfo(si_idx)) = store.get(obj).map(|h| &h.kind)
            && let Some(si) = procs.startup_infos.get_mut(*si_idx)
        {
            si.signaled = true;
            if let Some(ref h) = si.sync {
                sync.signal_inproc(h);
            }
        }
        wakeups.extend(select.mark_object_signaled(obj, store, sync));
        wakeups.extend(release_object_ref(
            obj, store, procs, threads, sync, select, tokens, completions,
        ));
    }
    wakeups
}

/// Posts a job completion message (`JOB_OBJECT_MSG_*`) to `job_idx`'s attached
/// `IoCompletion` port, if any. Supports `JOB_OBJECT_MSG_NEW_PROCESS` (`6`),
/// `JOB_OBJECT_MSG_EXIT_PROCESS` (`7`), `JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS` (`8`),
/// and `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO` (`4`).
#[allow(clippy::too_many_arguments)]
pub fn notify_job_completion(
    procs: &ProcessTable,
    job_idx: usize,
    msg: u32,
    pid: u32,
    store: &ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    completions: &mut CompletionEngine,
    threads: &mut ThreadTable,
) -> Vec<WaitWakeup> {
    let Some((Some(port_obj), key)) = procs
        .get_job(job_idx)
        .map(|j| (j.completion_port, j.completion_key))
    else {
        return Vec::new();
    };
    let pkt = CompletionPacket {
        ckey: key,
        cvalue: pid as u64,
        status: STATUS_SUCCESS,
        information: msg as u64,
    };
    completions.add_completion_to_obj(port_obj, pkt, store, sync, select, threads)
}

#[allow(clippy::too_many_arguments)]
fn add_job_completion_existing_processes(
    procs: &ProcessTable,
    job_idx: usize,
    completion_job_idx: usize,
    store: &ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    completions: &mut CompletionEngine,
    threads: &mut ThreadTable,
) -> Vec<WaitWakeup> {
    let Some((children, pids)) = procs
        .get_job(job_idx)
        .map(|j| (j.child_job_list.clone(), j.process_list.clone()))
    else {
        return Vec::new();
    };
    let mut wakeups = Vec::new();
    for child_idx in children {
        wakeups.extend(add_job_completion_existing_processes(
            procs,
            child_idx,
            completion_job_idx,
            store,
            sync,
            select,
            completions,
            threads,
        ));
    }
    for pid in pids {
        if procs.get(pid).is_some_and(|p| p.running_threads > 0) {
            wakeups.extend(notify_job_completion(
                procs,
                completion_job_idx,
                JOB_OBJECT_MSG_NEW_PROCESS,
                pid,
                store,
                sync,
                select,
                completions,
                threads,
            ));
        }
    }
    wakeups
}

fn job_idx_from_obj(store: &ObjectStore, obj: ObjectId) -> Option<usize> {
    match store.get(obj).map(|h| &h.kind) {
        Some(ObjectKind::Job(idx)) => Some(*idx),
        _ => None,
    }
}

fn is_process_in_job_idx(procs: &ProcessTable, job_idx: usize, pid: u32) -> bool {
    let Some(job) = procs.get_job(job_idx) else {
        return false;
    };
    if job.process_list.contains(&pid) {
        return true;
    }
    let children = job.child_job_list.clone();
    for child_idx in children {
        if is_process_in_job_idx(procs, child_idx, pid) {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn add_job_process(
    procs: &mut ProcessTable,
    store: &mut ObjectStore,
    threads: &mut ThreadTable,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
    job_idx: usize,
    job_obj: ObjectId,
    pid: u32,
) -> Result<Vec<WaitWakeup>, u32> {
    let old_job_obj = procs.get(pid).ok_or(STATUS_INVALID_HANDLE)?.job;
    if old_job_obj == Some(job_obj) {
        return Ok(Vec::new());
    }

    let mut common_parent_idx = None;
    let mut old_job_release = None;
    if let Some(old_obj) = old_job_obj {
        let old_idx = job_idx_from_obj(store, old_obj).ok_or(STATUS_INVALID_HANDLE)?;
        common_parent_idx = Some(old_idx);
        let job_parent = procs.get_job(job_idx).ok_or(STATUS_INVALID_HANDLE)?.parent;
        if let Some((mut cur_idx, _)) = job_parent {
            let mut found = false;
            loop {
                if cur_idx == old_idx {
                    found = true;
                    break;
                }
                match procs.get_job(cur_idx).and_then(|j| j.parent) {
                    Some((next_idx, _)) => cur_idx = next_idx,
                    None => break,
                }
            }
            if !found {
                return Err(STATUS_ACCESS_DENIED);
            }
            old_job_release = Some(old_obj);
        } else {
            if procs.get_job(job_idx).is_some_and(|j| j.total_processes > 0) {
                return Err(STATUS_ACCESS_DENIED);
            }
            if let Some(j) = procs.get_job_mut(job_idx) {
                j.parent = Some((old_idx, old_obj));
            }
            if let Some(old_job) = procs.get_job_mut(old_idx) {
                old_job.child_job_list.push(job_idx);
            }
        }
        if let Some(old_job) = procs.get_job_mut(old_idx) {
            old_job.process_list.retain(|&p| p != pid);
        }
    }

    store.grab(job_obj);
    if let Some(proc) = procs.get_mut(pid) {
        proc.job = Some(job_obj);
    }
    if let Some(job) = procs.get_job_mut(job_idx) {
        job.process_list.push(pid);
    }

    let mut notify_jobs = Vec::new();
    let mut cur = Some(job_idx);
    while let Some(j_idx) = cur {
        if Some(j_idx) == common_parent_idx {
            break;
        }
        let next = if let Some(j) = procs.get_job_mut(j_idx) {
            j.num_processes = j.num_processes.saturating_add(1);
            j.total_processes = j.total_processes.saturating_add(1);
            notify_jobs.push(j_idx);
            j.parent.map(|(p, _)| p)
        } else {
            None
        };
        cur = next;
    }

    let mut wakeups = Vec::new();
    for j_idx in notify_jobs {
        wakeups.extend(notify_job_completion(
            procs,
            j_idx,
            JOB_OBJECT_MSG_NEW_PROCESS,
            pid,
            store,
            sync,
            select,
            completions,
            threads,
        ));
    }
    if let Some(old_obj) = old_job_release {
        wakeups.extend(release_object_ref(
            old_obj, store, procs, threads, sync, select, tokens, completions,
        ));
    }
    Ok(wakeups)
}

/// Detaches `pid` from `job_obj`'s job chain, decrements active (and optionally
/// total) counters up the chain, posts `EXIT_PROCESS` / `ACTIVE_PROCESS_ZERO`
/// unless `suppress_notifications` is set, and releases `job_obj`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn detach_job_obj_for_pid(
    procs: &mut ProcessTable,
    store: &mut ObjectStore,
    threads: &mut ThreadTable,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
    job_obj: ObjectId,
    pid: u32,
    decrement_total: bool,
    suppress_notifications: bool,
) -> Vec<WaitWakeup> {
    let direct_idx = job_idx_from_obj(store, job_obj);
    if let Some(j_idx) = direct_idx
        && let Some(j) = procs.get_job_mut(j_idx)
    {
        j.process_list.retain(|&p| p != pid);
    }
    let mut notify_chain = Vec::new();
    let mut cur = direct_idx;
    while let Some(j_idx) = cur {
        let step = if let Some(j) = procs.get_job_mut(j_idx) {
            let was_nonzero = j.num_processes > 0;
            if j.num_processes > 0 {
                j.num_processes -= 1;
            }
            if decrement_total && j.total_processes > 0 {
                j.total_processes -= 1;
            }
            Some((
                j_idx,
                j.terminating,
                was_nonzero,
                j.num_processes,
                j.parent.map(|(p, _)| p),
            ))
        } else {
            None
        };
        let Some((idx, terminating, was_nonzero, num_processes, next)) = step else {
            break;
        };
        if !suppress_notifications {
            notify_chain.push((idx, terminating, was_nonzero, num_processes));
        }
        cur = next;
    }
    let mut wakeups = Vec::new();
    for (j_idx, terminating, was_nonzero, num_processes) in notify_chain {
        if !terminating && !decrement_total {
            wakeups.extend(notify_job_completion(
                procs,
                j_idx,
                JOB_OBJECT_MSG_EXIT_PROCESS,
                pid,
                store,
                sync,
                select,
                completions,
                threads,
            ));
        }
        if was_nonzero && num_processes == 0 {
            wakeups.extend(notify_job_completion(
                procs,
                j_idx,
                JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO,
                0,
                store,
                sync,
                select,
                completions,
                threads,
            ));
        }
    }
    wakeups.extend(release_object_ref(
        job_obj, store, procs, threads, sync, select, tokens, completions,
    ));
    wakeups
}

/// Detaches `pid` from its job chain, clears `proc.job`, decrements active (and
/// optionally total, on aborted `new_process` rollback) counters up the chain,
/// posts job exit/zero notifications when not rolling back, and releases the job ref.
#[allow(clippy::too_many_arguments)]
pub(crate) fn release_job_process(
    procs: &mut ProcessTable,
    store: &mut ObjectStore,
    threads: &mut ThreadTable,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
    pid: u32,
    decrement_total: bool,
) -> Vec<WaitWakeup> {
    let job_obj = procs.get_mut(pid).and_then(|p| p.job.take());
    let Some(obj) = job_obj else {
        return Vec::new();
    };
    detach_job_obj_for_pid(
        procs,
        store,
        threads,
        sync,
        select,
        tokens,
        completions,
        obj,
        pid,
        decrement_total,
        decrement_total,
    )
}

fn collect_job_pids(procs: &ProcessTable, job_idx: usize, out: &mut Vec<u32>) {
    let Some(job) = procs.get_job(job_idx) else {
        return;
    };
    let children = job.child_job_list.clone();
    let pids = job.process_list.clone();
    for child_idx in children {
        collect_job_pids(procs, child_idx, out);
    }
    for pid in pids {
        if let Some(p) = procs.get(pid)
            && p.end_time == 0
        {
            out.push(pid);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn terminate_process_internal(
    pid: u32,
    skip_tid: Option<u32>,
    exit_code: i32,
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
    store.grab(proc_obj);
    if let Some(p) = procs.get_mut(pid) {
        p.is_terminating = true;
    }

    let mut wakeups = Vec::new();
    loop {
        let candidate = {
            let Some(p) = procs.get(pid) else {
                break;
            };
            let mut found = None;
            for &tid in &p.threads {
                if let Some(t) = threads.get_mut(tid) {
                    if exit_code != 0 {
                        t.exit_code = exit_code;
                    }
                    if Some(tid) == skip_tid
                        || t.state == crate::standalone::thread::ThreadState::Terminated
                    {
                        continue;
                    }
                    found = Some(tid);
                    break;
                }
            }
            found
        };
        let Some(tid) = candidate else {
            break;
        };
        wakeups.extend(cleanup_exiting_thread(
            tid, procs, threads, store, sync, select, tokens, completions,
        ));
    }

    wakeups.extend(release_object_ref(
        proc_obj, store, procs, threads, sync, select, tokens, completions,
    ));
    wakeups
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn terminate_job_internal(
    job_idx: usize,
    exit_code: i32,
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
) -> Vec<WaitWakeup> {
    let Some((job_obj, children, pids)) = procs.get_job(job_idx).map(|j| {
        (j.obj, j.child_job_list.clone(), j.process_list.clone())
    }) else {
        return Vec::new();
    };
    store.grab(job_obj);
    let mut wakeups = Vec::new();
    for child_idx in children {
        wakeups.extend(terminate_job_internal(
            child_idx, exit_code, procs, threads, store, sync, select, tokens, completions,
        ));
    }
    if let Some(j) = procs.get_job_mut(job_idx) {
        j.terminating = true;
    }
    for pid in pids {
        if procs.get(pid).is_some_and(|p| p.running_threads > 0) {
            wakeups.extend(terminate_process_internal(
                pid, None, exit_code, procs, threads, store, sync, select, tokens, completions,
            ));
        }
    }
    if let Some(j) = procs.get_job_mut(job_idx) {
        j.terminating = false;
        j.signaled = true;
        if let Some(ref h) = j.sync {
            sync.signal_inproc(h);
        }
    }
    wakeups.extend(select.mark_object_signaled(job_obj, store, sync));
    wakeups.extend(release_object_ref(
        job_obj, store, procs, threads, sync, select, tokens, completions,
    ));
    wakeups
}

/// Called before releasing a handle to a `Job`. If it is the last handle and
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` is set, terminates all processes in the job.
#[allow(clippy::too_many_arguments)]
pub fn on_job_handle_close(
    job_obj: ObjectId,
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
) -> Vec<WaitWakeup> {
    let Some(hdr) = store.get(job_obj) else {
        return Vec::new();
    };
    if hdr.handle_count != 1 {
        return Vec::new();
    }
    let ObjectKind::Job(job_idx) = hdr.kind else {
        return Vec::new();
    };
    if procs
        .get_job(job_idx)
        .is_some_and(|j| (j.limit_flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) != 0)
    {
        return terminate_job_internal(
            job_idx, 0, procs, threads, store, sync, select, tokens, completions,
        );
    }
    Vec::new()
}

fn read_u32_slice(bytes: &[u8]) -> Vec<u32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&b| u32::from_ne_bytes(b))
        .collect()
}

fn normalize_startup_info(info_size_req: u32, raw_info: &[u8]) -> (u32, StartupInfoData, Vec<u8>) {
    let struct_sz = core::mem::size_of::<StartupInfoData>();
    const _: () = assert!(core::mem::offset_of!(StartupInfoData, curdir_len) == 64);
    let info_size = (info_size_req as usize).min(raw_info.len());
    let mut data_struct = StartupInfoData::default();
    if info_size < struct_sz {
        let prefix_len = info_size.min(64);
        let mut buf = vec![0u8; struct_sz];
        buf[..prefix_len].copy_from_slice(&raw_info[..prefix_len]);
        unsafe {
            core::ptr::copy_nonoverlapping(
                buf.as_ptr(),
                (&mut data_struct as *mut StartupInfoData).cast::<u8>(),
                struct_sz,
            );
        }
        let env = &raw_info[info_size..];
        let mut out = Vec::with_capacity(struct_sz + env.len());
        out.extend_from_slice(&buf);
        out.extend_from_slice(env);
        (struct_sz as u32, data_struct, out)
    } else {
        let mut out = raw_info.to_vec();
        unsafe {
            core::ptr::copy_nonoverlapping(
                out.as_ptr(),
                (&mut data_struct as *mut StartupInfoData).cast::<u8>(),
                struct_sz,
            );
        }
        let mut pos = struct_sz;
        let fix = |len: &mut u32, pos: &mut usize| {
            let max = info_size.saturating_sub(*pos) as u32;
            *len = (*len).min(max);
            *pos += *len as usize;
        };
        fix(&mut data_struct.curdir_len, &mut pos);
        fix(&mut data_struct.dllpath_len, &mut pos);
        fix(&mut data_struct.imagepath_len, &mut pos);
        fix(&mut data_struct.cmdline_len, &mut pos);
        fix(&mut data_struct.title_len, &mut pos);
        fix(&mut data_struct.desktop_len, &mut pos);
        fix(&mut data_struct.shellinfo_len, &mut pos);
        fix(&mut data_struct.runtime_len, &mut pos);
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&data_struct as *const StartupInfoData).cast::<u8>(),
                out.as_mut_ptr(),
                struct_sz,
            );
        }
        (info_size as u32, data_struct, out)
    }
}

fn write_startup_info_header(out: &mut [u8], data: &StartupInfoData) {
    let sz = core::mem::size_of::<StartupInfoData>();
    if out.len() >= sz {
        unsafe {
            core::ptr::copy_nonoverlapping(
                (data as *const StartupInfoData).cast::<u8>(),
                out.as_mut_ptr(),
                sz,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn handle_new_process(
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
    let req: NewProcessRequest = decode_req(raw);
    let Some(cur_pid) = threads.get(current_tid).map(|t| t.pid) else {
        return err(STATUS_INVALID_HANDLE);
    };
    let Some(socket_fd) = procs
        .get_mut(cur_pid)
        .and_then(|p| p.take_pending_fd(req.socket_fd))
    else {
        return err(STATUS_INVALID_PARAMETER);
    };
    let Ok((objattr, sd, _name, after)) = parse_object_attributes(&raw.data) else {
        return err(STATUS_INVALID_PARAMETER);
    };
    if set_nonblocking(socket_fd.as_raw_fd(), true).is_err() {
        return err(STATUS_INVALID_HANDLE);
    }
    if procs.shutdown_stage != 0 {
        return err(STATUS_SHUTDOWN_IN_PROGRESS);
    }

    let parent_pid = if req.parent_process != 0 {
        match get_process_from_handle(
            procs,
            threads,
            store,
            current_tid,
            req.parent_process,
            PROCESS_CREATE_PROCESS,
        ) {
            Ok(p) => p,
            Err(e) => return err(e),
        }
    } else {
        cur_pid
    };

    let parent_job = procs.get(parent_pid).and_then(|p| p.job);
    if let Some(pjob_obj) = parent_job
        && (req.flags & PROCESS_CREATE_FLAGS_BREAKAWAY) != 0
        && let Some(pjob_idx) = job_idx_from_obj(store, pjob_obj)
        && procs.get_job(pjob_idx).is_some_and(|j| {
            (j.limit_flags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK))
                == 0
        })
    {
        return err(STATUS_ACCESS_DENIED);
    }

    if (req.handles_size & 3) != 0 || req.handles_size as usize > after.len() {
        return err(STATUS_INVALID_PARAMETER);
    }
    let handle_list = read_u32_slice(&after[..req.handles_size as usize]);
    let rest = &after[req.handles_size as usize..];
    if (req.jobs_size & 3) != 0 || req.jobs_size as usize > rest.len() {
        return err(STATUS_INVALID_PARAMETER);
    }
    let job_handles = read_u32_slice(&rest[..req.jobs_size as usize]);
    let raw_info = &rest[req.jobs_size as usize..];

    let mut validated_jobs = Vec::with_capacity(job_handles.len());
    for &jh in &job_handles {
        match get_job_from_handle(procs, threads, store, current_tid, jh, JOB_OBJECT_ASSIGN_PROCESS)
        {
            Ok(j) => validated_jobs.push(j),
            Err(e) => return err(e),
        }
    }

    let explicit_tok_idx = if req.token != 0 {
        match get_token_from_handle(
            procs,
            threads,
            store,
            current_tid,
            req.token,
            TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
        ) {
            Ok((idx, _)) => Some(idx),
            Err(e) => return err(e),
        }
    } else {
        None
    };

    if req.debug != 0 {
        return match resolve_handle(procs, threads, current_tid, req.debug) {
            Ok(_) => err(STATUS_OBJECT_TYPE_MISMATCH),
            Err(e) => err(e),
        };
    }

    let (info_size, mut si_header, mut si_data) = normalize_startup_info(req.info_size, raw_info);

    let parent_tok_obj = procs.get(parent_pid).and_then(|p| p.token);
    let src_tok_idx = if let Some(idx) = explicit_tok_idx {
        idx
    } else if let Some(ObjectKind::Token(idx)) = parent_tok_obj.and_then(|o| store.get(o).map(|h| &h.kind))
    {
        *idx
    } else {
        return err(STATUS_INVALID_HANDLE);
    };
    let new_tok_idx = match tokens.duplicate_primary(src_tok_idx) {
        Ok(i) => i,
        Err(e) => return err(e),
    };
    let session_id = tokens
        .get(new_tok_idx)
        .map(|t| t.session_id)
        .unwrap_or(DEFAULT_SESSION_ID);
    let tok_obj = store.insert(
        ObjectKind::Token(new_tok_idx),
        ObjectTypeId::Token,
        false,
        Vec::new(),
    );

    let (parent_group_id, parent_affinity, parent_debug_children) = {
        let Some(parent) = procs.get(parent_pid) else {
            let wakeups = release_object_ref(
                tok_obj, store, procs, threads, sync, select, tokens, completions,
            );
            return (err_reply(STATUS_INVALID_HANDLE), wakeups);
        };
        (parent.group_id, parent.affinity, parent.debug_children)
    };

    let pid = procs.ptids.alloc();
    let group_id = if si_header.process_group_id == parent_group_id {
        parent_group_id
    } else {
        si_header.process_group_id = pid;
        pid
    };

    let mut child_handles = HandleTable::new();
    let mut grabbed = Vec::new();
    if (req.flags & PROCESS_CREATE_FLAGS_INHERIT_HANDLES) != 0 {
        if let Some(parent) = procs.get(parent_pid) {
            if req.handles_size > 0 {
                let mut explicit = handle_list;
                explicit.extend_from_slice(&[si_header.hstdin, si_header.hstdout, si_header.hstderr]);
                grabbed = parent.handles.inherit_handles_into(&mut child_handles, &explicit);
            } else {
                grabbed = parent.handles.inherit_into(&mut child_handles);
            }
        }
    } else {
        if (si_header.console as i32) > 0 {
            let dup = procs.get_mut(parent_pid).and_then(|parent| {
                parent
                    .handles
                    .dup_into(si_header.console, &mut child_handles, 0, 0, DUPLICATE_SAME_ACCESS)
                    .ok()
            });
            if let Some((new_h, _)) = dup {
                if let Some(entry) = child_handles.get(new_h) {
                    grabbed.push(entry.obj);
                }
                si_header.console = new_h;
            } else {
                si_header.console = 0;
            }
        }
        if si_header.console != 1 {
            for h_slot in [&mut si_header.hstdin, &mut si_header.hstdout, &mut si_header.hstderr] {
                if *h_slot == 0 {
                    continue;
                }
                let dup = procs.get_mut(parent_pid).and_then(|parent| {
                    parent
                        .handles
                        .dup_into(
                            *h_slot,
                            &mut child_handles,
                            0,
                            0,
                            DUPLICATE_SAME_ACCESS | DUPLICATE_SAME_ATTRIBUTES,
                        )
                        .ok()
                });
                if let Some((new_h, _)) = dup {
                    if let Some(entry) = child_handles.get(new_h) {
                        grabbed.push(entry.obj);
                    }
                    *h_slot = new_h;
                } else {
                    *h_slot = 0;
                }
            }
        }
    }
    for obj in grabbed {
        store.grab_for_handle(obj);
    }
    write_startup_info_header(&mut si_data, &si_header);

    let si_sync = sync.create_internal_sync(true, false);
    let proc_sync = sync.create_internal_sync(true, false);
    let proc_obj = store.insert(
        ObjectKind::Process(pid),
        ObjectTypeId::Process,
        false,
        sd.to_vec(),
    );
    let si_idx = procs.startup_infos.insert(StartupInfo {
        obj: ObjectId {
            index: 0,
            generation: 0,
        },
        process_pid: Some(pid),
        process_obj: Some(proc_obj),
        info_size,
        data: si_data,
        signaled: false,
        sync: si_sync,
    });
    let si_obj = store.insert(
        ObjectKind::StartupInfo(si_idx),
        ObjectTypeId::Type,
        false,
        Vec::new(),
    );
    if let Some(si) = procs.startup_infos.get_mut(si_idx) {
        si.obj = si_obj;
    }
    // StartupInfo holds a ref to Process, and Process holds a ref to StartupInfo.
    store.grab(proc_obj);
    store.grab(si_obj);

    let proc = Process {
        obj: proc_obj,
        pid,
        group_id,
        parent_id: parent_pid,
        unix_pid: -1,
        machine: if req.machine != 0 {
            req.machine
        } else {
            procs.native_machine
        },
        exit_code: STILL_ACTIVE,
        running_threads: 0,
        user_threads: 0,
        priority: PROCESS_PRIOCLASS_NORMAL,
        base_priority: 8,
        disable_boost: 0,
        suspend: 0,
        affinity: parent_affinity,
        is_system: false,
        debug_children: if explicit_tok_idx.is_none() && req.debug == 0 {
            parent_debug_children
        } else {
            (req.flags & PROCESS_CREATE_FLAGS_NO_DEBUG_INHERIT) == 0
        },
        is_terminating: false,
        signaled: false,
        start_time: 0,
        end_time: 0,
        session_id,
        peb: 0,
        image: Vec::new(),
        image_info: PeImageInfo::default(),
        views: Vec::new(),
        exe_file: None,
        startup_state: StartupState::InProgress,
        startup_info: Some(si_obj),
        job: None,
        idle_event: None,
        token: Some(tok_obj),
        // Match Wine C v932 `server/process.c:695`: child starts with `console = None`
        // and attaches later via `\Device\ConDrv\...\Connection` or `IOCTL_CONDRV_BIND_PID`
        // (both fail if `process->console` is already set). The handle itself is duplicated
        // via `si_header.console` above (`server/process.c:1377`).
        console: None,
        sync: proc_sync,
        handles: child_handles,
        msg_fd: Some(socket_fd),
        pending_client_fds: Vec::new(),
        threads: Vec::new(),
        cpu_override: CpuTopologyOverride::default(),
        winstation: None,
        winstation_handle: 0,
        desktop: None,
        desktop_handle: 0,
        rawinput_devices: Vec::new(),
    };
    procs.processes.insert(pid, proc);

    // Inherit parent job chain unless breakaway applies.
    let mut wakeups = Vec::new();
    if let Some(mut cur_job_obj) = parent_job {
        while let Some(j_idx) = job_idx_from_obj(store, cur_job_obj) {
            let Some((limit_flags, parent_next)) = procs
                .get_job(j_idx)
                .map(|j| (j.limit_flags, j.parent.map(|(_, o)| o)))
            else {
                break;
            };
            let breakaway = (limit_flags & JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK) != 0
                || ((req.flags & PROCESS_CREATE_FLAGS_BREAKAWAY) != 0
                    && (limit_flags & JOB_OBJECT_LIMIT_BREAKAWAY_OK) != 0);
            if !breakaway {
                if let Ok(jw) = add_job_process(
                    procs,
                    store,
                    threads,
                    sync,
                    select,
                    tokens,
                    completions,
                    j_idx,
                    cur_job_obj,
                    pid,
                ) {
                    wakeups.extend(jw);
                }
                break;
            }
            match parent_next {
                Some(next) => cur_job_obj = next,
                None => break,
            }
        }
    }
    for (j_idx, j_obj) in validated_jobs {
        match add_job_process(
            procs,
            store,
            threads,
            sync,
            select,
            tokens,
            completions,
            j_idx,
            j_obj,
            pid,
        ) {
            Ok(jw) => wakeups.extend(jw),
            Err(e) => {
                wakeups.extend(release_job_process(
                    procs, store, threads, sync, select, tokens, completions, pid, true,
                ));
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
                wakeups.extend(release_object_ref(
                    si_obj, store, procs, threads, sync, select, tokens, completions,
                ));
                wakeups.extend(release_object_ref(
                    proc_obj, store, procs, threads, sync, select, tokens, completions,
                ));
                return (err_reply(e), wakeups);
            }
        }
    }

    let info_handle = match alloc_handle_in_process(procs, store, cur_pid, si_obj, SYNCHRONIZE, 0) {
        Ok(h) => h,
        Err(e) => {
            wakeups.extend(release_job_process(
                procs, store, threads, sync, select, tokens, completions, pid, true,
            ));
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
            wakeups.extend(release_object_ref(
                si_obj, store, procs, threads, sync, select, tokens, completions,
            ));
            wakeups.extend(release_object_ref(
                proc_obj, store, procs, threads, sync, select, tokens, completions,
            ));
            return (err_reply(e), wakeups);
        }
    };
    let mapped_access = map_process_access(req.access);
    let proc_handle = match alloc_handle_in_process(
        procs,
        store,
        cur_pid,
        proc_obj,
        mapped_access,
        objattr.attributes,
    ) {
        Ok(h) => h,
        Err(e) => {
            if let Some(cp) = procs.get_mut(cur_pid)
                && let Ok(closed) = cp.handles.close(info_handle)
            {
                wakeups.extend(release_object_from_handle(
                    closed, store, procs, threads, sync, select, tokens, completions,
                ));
            }
            wakeups.extend(release_job_process(
                procs, store, threads, sync, select, tokens, completions, pid, true,
            ));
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
            wakeups.extend(release_object_ref(
                si_obj, store, procs, threads, sync, select, tokens, completions,
            ));
            wakeups.extend(release_object_ref(
                proc_obj, store, procs, threads, sync, select, tokens, completions,
            ));
            return (err_reply(e), wakeups);
        }
    };

    // Release creator refs; caller handles and StartupInfo <-> Process hold ownership.
    wakeups.extend(release_object_ref(
        si_obj, store, procs, threads, sync, select, tokens, completions,
    ));
    wakeups.extend(release_object_ref(
        proc_obj, store, procs, threads, sync, select, tokens, completions,
    ));

    let reply = NewProcessReply {
        info: info_handle,
        pid,
        handle: proc_handle,
        ..Default::default()
    };
    (encode_reply(&reply, Vec::new()), wakeups)
}

pub fn handle_get_new_process_info(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: GetNewProcessInfoRequest = decode_req(raw);
    let Ok((obj, _)) = resolve_handle(procs, threads, current_tid, req.info) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let Some(ObjectKind::StartupInfo(si_idx)) = store.get(obj).map(|h| &h.kind) else {
        return err_reply(STATUS_OBJECT_TYPE_MISMATCH);
    };
    let Some(si) = procs.get_startup_info(*si_idx) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let Some(pid) = si.process_pid else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let Some(proc) = procs.get(pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let reply = GetNewProcessInfoReply {
        success: i32::from(proc.startup_state == StartupState::Done),
        exit_code: proc.exit_code,
        ..Default::default()
    };
    encode_reply(&reply, Vec::new())
}

pub fn handle_get_startup_info(
    procs: &mut ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let _req: GetStartupInfoRequest = decode_req(raw);
    let Some(cur_pid) = threads.get(current_tid).map(|t| t.pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let Some((machine, si_obj_opt)) = procs.get(cur_pid).map(|p| (p.machine, p.startup_info)) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let Some(si_obj) = si_obj_opt else {
        return encode_reply(&GetStartupInfoReply::default(), Vec::new());
    };
    let Some(ObjectKind::StartupInfo(si_idx)) = store.get(si_obj).map(|h| &h.kind) else {
        return encode_reply(&GetStartupInfoReply::default(), Vec::new());
    };
    let Some(si) = procs.get_startup_info_mut(*si_idx) else {
        return encode_reply(&GetStartupInfoReply::default(), Vec::new());
    };
    let info_size = si.info_size;
    let mut data = std::mem::take(&mut si.data);
    let max = raw.reply_max_size() as usize;
    if data.len() > max {
        data.truncate(max);
    }
    let reply = GetStartupInfoReply {
        info_size,
        machine,
        ..Default::default()
    };
    encode_reply(&reply, data)
}

#[allow(clippy::too_many_arguments)]
pub fn handle_init_process_done(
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
    let req: InitProcessDoneRequest = decode_req(raw);
    let Some(cur_pid) = threads.get(current_tid).map(|t| t.pid) else {
        return (err_reply(STATUS_INVALID_HANDLE), Vec::new());
    };
    let Some(proc) = procs.get_mut(cur_pid) else {
        return (err_reply(STATUS_INVALID_HANDLE), Vec::new());
    };
    if proc.startup_state != StartupState::InProgress {
        return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
    }
    proc.peb = req.peb;
    proc.start_time = current_nt_time();
    let subsystem = proc.image_info.subsystem;
    if let Some(thr) = threads.get_mut(current_tid) {
        thr.teb = req.teb;
    }
    let mut wakeups = set_process_startup_state(
        procs,
        store,
        threads,
        sync,
        select,
        tokens,
        completions,
        cur_pid,
        StartupState::Done,
    );

    if subsystem != IMAGE_SUBSYSTEM_WINDOWS_CUI {
        let ev_obj = sync.create_event_object(store, true, false).ok();
        if let Some(p) = procs.get_mut(cur_pid) {
            p.idle_event = ev_obj;
        } else if let Some(obj) = ev_obj {
            wakeups.extend(release_object_ref(
                obj, store, procs, threads, sync, select, tokens, completions,
            ));
        }
    }

    let proc_suspended = procs.get(cur_pid).is_some_and(|p| p.suspend > 0);
    let reply = InitProcessDoneReply {
        suspend: i32::from(select.is_suspended(current_tid) || proc_suspended),
        ..Default::default()
    };
    (encode_reply(&reply, Vec::new()), wakeups)
}

#[allow(clippy::too_many_arguments)]
pub fn handle_terminate_process(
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
    let req: TerminateProcessRequest = decode_req(raw);
    let Some(cur_pid) = threads.get(current_tid).map(|t| t.pid) else {
        return (err_reply(STATUS_INVALID_HANDLE), Vec::new());
    };
    let target_pid = if req.handle != 0 {
        match get_process_from_handle(
            procs,
            threads,
            store,
            current_tid,
            req.handle,
            PROCESS_TERMINATE,
        ) {
            Ok(p) => p,
            Err(e) => return (err_reply(e), Vec::new()),
        }
    } else {
        cur_pid
    };
    let is_self = target_pid == cur_pid;
    let wakeups = terminate_process_internal(
        target_pid,
        Some(current_tid),
        req.exit_code,
        procs,
        threads,
        store,
        sync,
        select,
        tokens,
        completions,
    );
    let reply = TerminateProcessReply {
        self_: i32::from(is_self),
        ..Default::default()
    };
    (encode_reply(&reply, Vec::new()), wakeups)
}

pub fn handle_get_process_info(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: GetProcessInfoRequest = decode_req(raw);
    let pid = match get_process_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        PROCESS_QUERY_LIMITED_INFORMATION,
    ) {
        Ok(p) => p,
        Err(e) => return err_reply(e),
    };
    let Some(proc) = procs.get(pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let reply = GetProcessInfoReply {
        pid: proc.pid,
        ppid: proc.parent_id,
        exit_code: proc.exit_code,
        priority: proc.priority,
        base_priority: proc.base_priority,
        disable_boost: proc.disable_boost,
        affinity: proc.affinity,
        peb: proc.peb,
        start_time: proc.start_time,
        end_time: proc.end_time,
        session_id: proc.session_id,
        machine: proc.machine,
        ..Default::default()
    };
    let max = raw.reply_max_size() as usize;
    if max > 0 {
        if proc.running_threads == 0 {
            let mut r = encode_reply(&reply, Vec::new());
            r.set_error(STATUS_PROCESS_IS_TERMINATING);
            return r;
        }
        let mut data = proc.image_info.to_bytes();
        if data.len() > max {
            data.truncate(max);
        }
        return encode_reply(&reply, data);
    }
    encode_reply(&reply, Vec::new())
}

pub fn handle_get_process_debug_info(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: GetProcessDebugInfoRequest = decode_req(raw);
    let pid = match get_process_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        PROCESS_QUERY_LIMITED_INFORMATION,
    ) {
        Ok(p) => p,
        Err(e) => return err_reply(e),
    };
    let Some(proc) = procs.get(pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let reply = GetProcessDebugInfoReply {
        debug: 0,
        debug_children: i32::from(proc.debug_children),
        ..Default::default()
    };
    let mut r = encode_reply(&reply, Vec::new());
    r.set_error(STATUS_PORT_NOT_SET);
    r
}

pub fn handle_get_process_image_name(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: GetProcessImageNameRequest = decode_req(raw);
    let pid = if req.pid != 0 {
        if procs.processes.contains_key(&req.pid) {
            req.pid
        } else {
            return err_reply(STATUS_INVALID_CID);
        }
    } else {
        match get_process_from_handle(
            procs,
            threads,
            store,
            current_tid,
            req.handle,
            PROCESS_QUERY_LIMITED_INFORMATION,
        ) {
            Ok(p) => p,
            Err(e) => return err_reply(e),
        }
    };
    let Some(proc) = procs.get(pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    if proc.image.is_empty() {
        return err_reply(STATUS_INVALID_HANDLE);
    }
    let mut name = proc.image.clone();
    if req.win32 != 0 {
        if name.len() > 6 && name[5] == b':' as u16 {
            name.drain(0..4);
        }
        if name.len() > 1 && name[1] == b'?' as u16 {
            name[1] = BACKSLASH;
        }
    }
    let bytes = encode_utf16_bytes(&name);
    let reply = GetProcessImageNameReply {
        len: bytes.len() as u32,
        ..Default::default()
    };
    if bytes.len() <= raw.reply_max_size() as usize {
        encode_reply(&reply, bytes)
    } else {
        let mut r = encode_reply(&reply, Vec::new());
        r.set_error(STATUS_BUFFER_TOO_SMALL);
        r
    }
}

pub fn handle_get_process_vm_counters(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: GetProcessVmCountersRequest = decode_req(raw);
    let pid = match get_process_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        PROCESS_QUERY_LIMITED_INFORMATION,
    ) {
        Ok(p) => p,
        Err(e) => return err_reply(e),
    };
    let Some(unix_pid) = procs.get(pid).map(|p| p.unix_pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    if unix_pid <= 0 {
        return err_reply(STATUS_ACCESS_DENIED);
    }
    let Ok(text) = fs::read_to_string(format!("/proc/{unix_pid}/status")) else {
        return err_reply(STATUS_ACCESS_DENIED);
    };
    let mut reply = GetProcessVmCountersReply::default();
    for line in text.lines() {
        let parse_kb = |prefix: &str| -> Option<u64> {
            line.strip_prefix(prefix)?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
                .map(|v| v.saturating_mul(1024))
        };
        if let Some(v) = parse_kb("VmPeak:") {
            reply.peak_virtual_size = v;
        } else if let Some(v) = parse_kb("VmSize:") {
            reply.virtual_size = v;
        } else if let Some(v) = parse_kb("VmHWM:") {
            reply.peak_working_set_size = v;
        } else if let Some(v) = parse_kb("VmRSS:") {
            reply.working_set_size = v;
        } else if let Some(v) = parse_kb("RssAnon:") {
            reply.pagefile_usage = reply.pagefile_usage.saturating_add(v);
        } else if let Some(v) = parse_kb("VmSwap:") {
            reply.pagefile_usage = reply.pagefile_usage.saturating_add(v);
        }
    }
    reply.peak_pagefile_usage = reply.pagefile_usage;
    encode_reply(&reply, Vec::new())
}

fn priority_class_to_base(priority: u16) -> u16 {
    match priority {
        PROCESS_PRIOCLASS_IDLE => 4,
        PROCESS_PRIOCLASS_BELOW_NORMAL => 6,
        PROCESS_PRIOCLASS_NORMAL => 8,
        PROCESS_PRIOCLASS_ABOVE_NORMAL => 10,
        PROCESS_PRIOCLASS_HIGH => 13,
        PROCESS_PRIOCLASS_REALTIME => 24,
        _ => 8,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn handle_set_process_info(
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
    let req: SetProcessInfoRequest = decode_req(raw);
    let pid = match get_process_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        PROCESS_SET_INFORMATION,
    ) {
        Ok(p) => p,
        Err(e) => return err_reply(e),
    };
    let mask = req.mask as u32;
    let mut last_err = STATUS_SUCCESS;

    if (mask & SET_PROCESS_INFO_PRIORITY) != 0 {
        let base = priority_class_to_base(req.priority as u16) as i32;
        if let Some(p) = procs.get_mut(pid) {
            p.priority = req.priority as u16;
            p.base_priority = base as u16;
        }
        let tids = procs.get(pid).map(|p| p.threads.clone()).unwrap_or_default();
        for tid in tids {
            if let Some(bp) = threads.get(tid).map(|t| t.base_priority) {
                let _ = crate::standalone::thread::apply_thread_base_priority(
                    procs, threads, tid, bp,
                );
            }
        }
    }
    if (mask & SET_PROCESS_INFO_BASE_PRIORITY) != 0 {
        if req.base_priority < LOW_PRIORITY + 1 || req.base_priority > HIGH_PRIORITY {
            last_err = STATUS_INVALID_PARAMETER;
        } else {
            if let Some(p) = procs.get_mut(pid) {
                p.base_priority = req.base_priority as u16;
            }
            let tids = procs.get(pid).map(|p| p.threads.clone()).unwrap_or_default();
            for tid in tids {
                if let Some(bp) = threads.get(tid).map(|t| t.base_priority) {
                    let _ = crate::standalone::thread::apply_thread_base_priority(
                        procs, threads, tid, bp,
                    );
                }
            }
        }
    }
    if (mask & SET_PROCESS_INFO_DISABLE_BOOST) != 0
        && let Some(p) = procs.get_mut(pid)
    {
        p.disable_boost = req.disable_boost as u16;
        let tids = p.threads.clone();
        for tid in tids {
            if let Some(t) = threads.get_mut(tid) {
                t.disable_boost = req.disable_boost != 0;
            }
        }
    }
    if (mask & SET_PROCESS_INFO_AFFINITY) != 0 {
        if procs.get(pid).is_some_and(|p| p.running_threads == 0) {
            last_err = STATUS_PROCESS_IS_TERMINATING;
        } else if let Some(p) = procs.get_mut(pid) {
            p.affinity = req.affinity;
            let tids = p.threads.clone();
            for tid in tids {
                if let Some(t) = threads.get_mut(tid) {
                    t.affinity = req.affinity;
                }
            }
        }
    }
    if (mask & SET_PROCESS_INFO_TOKEN) != 0 {
        match get_token_from_handle(
            procs,
            threads,
            store,
            current_tid,
            req.token,
            TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
        ) {
            Ok((_, new_tok_obj)) => {
                store.grab(new_tok_obj);
                let old_tok = procs.get_mut(pid).and_then(|p| p.token.replace(new_tok_obj));
                if let Some(old) = old_tok {
                    let _ = release_object_ref(
                        old, store, procs, threads, sync, select, tokens, completions,
                    );
                }
            }
            Err(e) => last_err = e,
        }
    }

    let mut r = encode_reply(&SetProcessInfoReply::default(), Vec::new());
    r.set_error(last_err);
    r
}

pub fn handle_open_process(
    procs: &mut ProcessTable,
    threads: &ThreadTable,
    store: &mut ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: OpenProcessRequest = decode_req(raw);
    let Some(cur_pid) = threads.get(current_tid).map(|t| t.pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let Some(target_obj) = procs.get(req.pid).map(|p| p.obj) else {
        return err_reply(STATUS_INVALID_CID);
    };
    let access = map_process_access(req.access);
    match alloc_handle_in_process(procs, store, cur_pid, target_obj, access, req.attributes) {
        Ok(handle) => encode_reply(
            &OpenProcessReply {
                handle,
                ..Default::default()
            },
            Vec::new(),
        ),
        Err(e) => err_reply(e),
    }
}

pub fn handle_list_processes(
    procs: &ProcessTable,
    threads: &ThreadTable,
    raw: &RawRequest,
) -> RawReply {
    let _req: ListProcessesRequest = decode_req(raw);
    let mut info_size = 0usize;
    let mut process_count = 0i32;
    let mut total_thread_count = 0i32;
    let mut total_name_len = 0u32;

    for &pid in &procs.process_order {
        let Some(p) = procs.get(pid) else {
            continue;
        };
        let name_len = p.image.len() * 2;
        info_size = (info_size + 7) & !7;
        info_size += core::mem::size_of::<ProcessInfoWire>() + name_len;
        info_size = (info_size + 7) & !7;
        info_size += (p.user_threads as usize) * core::mem::size_of::<ThreadInfoWire>();
        process_count += 1;
        total_thread_count += p.user_threads as i32;
        total_name_len = total_name_len.saturating_add(name_len as u32);
    }

    let reply = ListProcessesReply {
        info_size: info_size as u32,
        process_count,
        total_thread_count,
        total_name_len,
        ..Default::default()
    };
    if info_size > raw.reply_max_size() as usize {
        let mut r = encode_reply(&reply, Vec::new());
        r.set_error(STATUS_INFO_LENGTH_MISMATCH);
        return r;
    }

    let mut buf = vec![0u8; info_size];
    let mut pos = 0usize;
    for &pid in &procs.process_order {
        let Some(p) = procs.get(pid) else {
            continue;
        };
        let name_bytes = encode_utf16_bytes(&p.image);
        pos = (pos + 7) & !7;
        let pwire = ProcessInfoWire {
            start_time: p.start_time,
            name_len: name_bytes.len() as u32,
            thread_count: p.user_threads as i32,
            priority: p.priority as i32,
            pid: p.pid,
            parent_pid: p.parent_id,
            session_id: p.session_id,
            handle_count: p.handle_count() as i32,
            unix_pid: p.unix_pid,
        };
        let p_sz = core::mem::size_of::<ProcessInfoWire>();
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&pwire as *const ProcessInfoWire).cast::<u8>(),
                buf[pos..].as_mut_ptr(),
                p_sz,
            );
        }
        pos += p_sz;
        buf[pos..pos + name_bytes.len()].copy_from_slice(&name_bytes);
        pos += name_bytes.len();
        pos = (pos + 7) & !7;

        for &tid in &p.threads {
            let Some(t) = threads.get(tid) else {
                continue;
            };
            if t.is_system {
                continue;
            }
            let twire = ThreadInfoWire {
                start_time: t.creation_time,
                tid: t.tid,
                base_priority: t.base_priority,
                current_priority: crate::standalone::thread::effective_thread_priority(p, threads, t),
                unix_tid: t.unix_tid,
                teb: t.teb,
                entry_point: t.entry_point,
            };
            let t_sz = core::mem::size_of::<ThreadInfoWire>();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (&twire as *const ThreadInfoWire).cast::<u8>(),
                    buf[pos..].as_mut_ptr(),
                    t_sz,
                );
            }
            pos += t_sz;
        }
    }
    encode_reply(&reply, buf)
}

pub fn handle_get_process_idle_event(
    procs: &mut ProcessTable,
    threads: &ThreadTable,
    store: &mut ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: GetProcessIdleEventRequest = decode_req(raw);
    let Some(cur_pid) = threads.get(current_tid).map(|t| t.pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let pid = match get_process_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        PROCESS_QUERY_INFORMATION,
    ) {
        Ok(p) => p,
        Err(e) => return err_reply(e),
    };
    let event_handle = if let Some(ev_obj) = procs.get(pid).and_then(|p| p.idle_event) {
        match alloc_handle_in_process(procs, store, cur_pid, ev_obj, EVENT_ALL_ACCESS, 0) {
            Ok(h) => h,
            Err(e) => return err_reply(e),
        }
    } else {
        0
    };
    encode_reply(
        &GetProcessIdleEventReply {
            event: event_handle,
            ..Default::default()
        },
        Vec::new(),
    )
}

pub fn handle_make_process_system(
    procs: &mut ProcessTable,
    threads: &ThreadTable,
    store: &mut ObjectStore,
    sync: &mut SyncEngine,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: MakeProcessSystemRequest = decode_req(raw);
    let Some(cur_pid) = threads.get(current_tid).map(|t| t.pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let shutdown_ev = if let Some(ev) = procs.shutdown_event {
        ev
    } else {
        let ev = match sync.create_event_object(store, true, false) {
            Ok(o) => o,
            Err(e) => return err_reply(e),
        };
        store.make_permanent(ev);
        procs.shutdown_event = Some(ev);
        ev
    };
    let pid = match get_process_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        PROCESS_SET_INFORMATION,
    ) {
        Ok(p) => p,
        Err(e) => return err_reply(e),
    };
    let event_handle = match alloc_handle_in_process(procs, store, cur_pid, shutdown_ev, SYNCHRONIZE, 0)
    {
        Ok(h) => h,
        Err(e) => return err_reply(e),
    };
    if let Some(p) = procs.get_mut(pid)
        && !p.is_system
    {
        p.is_system = true;
        if p.running_threads > 0 && procs.non_system_process_count > 0 {
            procs.non_system_process_count -= 1;
        }
    }
    encode_reply(
        &MakeProcessSystemReply {
            event: event_handle,
            ..Default::default()
        },
        Vec::new(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn handle_grant_process_admin_token(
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
    let req: GrantProcessAdminTokenRequest = decode_req(raw);
    let pid = match get_process_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        PROCESS_SET_INFORMATION,
    ) {
        Ok(p) => p,
        Err(e) => return err_reply(e),
    };
    let tok_idx = tokens.create_admin_token(
        true,
        SECURITY_IDENTIFICATION,
        TOKEN_ELEVATION_TYPE_DEFAULT,
        DEFAULT_SESSION_ID,
    );
    let tok_obj = store.insert(
        ObjectKind::Token(tok_idx),
        ObjectTypeId::Token,
        false,
        Vec::new(),
    );
    let old_tok = procs.get_mut(pid).and_then(|p| p.token.replace(tok_obj));
    if let Some(old) = old_tok {
        let _ = release_object_ref(old, store, procs, threads, sync, select, tokens, completions);
    }
    encode_reply(&GrantProcessAdminTokenReply::default(), Vec::new())
}

#[allow(clippy::too_many_arguments)]
pub fn handle_create_job(
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    store: &mut ObjectStore,
    ns: &Namespace,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    tokens: &mut TokenStore,
    completions: &mut CompletionEngine,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: CreateJobRequest = decode_req(raw);
    let Some(cur_pid) = threads.get(current_tid).map(|t| t.pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let Ok((attr, sd, name_bytes, _)) = parse_object_attributes(&raw.data) else {
        return err_reply(STATUS_INVALID_PARAMETER);
    };
    let name = decode_utf16_bytes(name_bytes);
    let slot = {
        let Some(cur_proc) = procs.get(cur_pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        match prepare_named_slot(
            store,
            ns,
            &cur_proc.handles,
            attr.rootdir,
            attr.attributes,
            &name,
            ObjectTypeId::Job,
        ) {
            Ok(s) => s,
            Err(e) => return err_reply(e),
        }
    };
    let access = map_job_access(req.access);
    if let NamedSlot::Existing(existing) = slot {
        return match alloc_handle_in_process(procs, store, cur_pid, existing, access, attr.attributes)
        {
            Ok(handle) => {
                let mut r = encode_reply(
                    &CreateJobReply {
                        handle,
                        ..Default::default()
                    },
                    Vec::new(),
                );
                r.set_error(STATUS_OBJECT_NAME_EXISTS);
                r
            }
            Err(e) => err_reply(e),
        };
    }

    let job_sync = sync.create_internal_sync(true, false);
    let job_idx = procs.jobs.insert(Job {
        obj: ObjectId {
            index: 0,
            generation: 0,
        },
        process_list: Vec::new(),
        child_job_list: Vec::new(),
        parent: None,
        num_processes: 0,
        total_processes: 0,
        limit_flags: 0,
        terminating: false,
        signaled: false,
        completion_port: None,
        completion_key: 0,
        sync: job_sync,
    });
    let permanent = (attr.attributes & OBJ_PERMANENT) != 0;
    let job_obj = store.insert(
        ObjectKind::Job(job_idx),
        ObjectTypeId::Job,
        permanent,
        sd.to_vec(),
    );
    if let Some(j) = procs.jobs.get_mut(job_idx) {
        j.obj = job_obj;
    }
    if let NamedSlot::New {
        parent_dir,
        leaf,
        case_insensitive,
    } = slot
        && let Err(e) = ns.insert_named(store, parent_dir, leaf, job_obj, case_insensitive)
    {
        store.make_temporary(job_obj);
        let _ = release_object_ref(
            job_obj, store, procs, threads, sync, select, tokens, completions,
        );
        return err_reply(e);
    }
    let handle = match alloc_handle_in_process(procs, store, cur_pid, job_obj, access, attr.attributes)
    {
        Ok(h) => h,
        Err(e) => {
            if store.get(job_obj).is_some_and(|h| h.parent_dir.is_some()) {
                ns.unlink_named(store, job_obj);
            }
            store.make_temporary(job_obj);
            let _ = release_object_ref(
                job_obj, store, procs, threads, sync, select, tokens, completions,
            );
            return err_reply(e);
        }
    };
    let _ = release_object_ref(
        job_obj, store, procs, threads, sync, select, tokens, completions,
    );
    encode_reply(
        &CreateJobReply {
            handle,
            ..Default::default()
        },
        Vec::new(),
    )
}

pub fn handle_open_job(
    procs: &mut ProcessTable,
    threads: &ThreadTable,
    store: &mut ObjectStore,
    ns: &Namespace,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: OpenJobRequest = decode_req(raw);
    let Some(cur_pid) = threads.get(current_tid).map(|t| t.pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let name = decode_utf16_bytes(&raw.data);
    let case_insensitive = (req.attributes & OBJ_CASE_INSENSITIVE) != 0;
    let obj = {
        let Some(cur_proc) = procs.get(cur_pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let root_obj = match resolve_root_dir(&cur_proc.handles, req.rootdir) {
            Ok(r) => r,
            Err(e) => return err_reply(e),
        };
        let resolved = match ns.resolve_path(store, root_obj, &name, case_insensitive, false) {
            Ok(r) => r,
            Err(e) => return err_reply(e),
        };
        if !resolved.remaining.is_empty() {
            return err_reply(STATUS_OBJECT_TYPE_MISMATCH);
        }
        let Some(hdr) = store.get(resolved.object) else {
            return err_reply(STATUS_OBJECT_NAME_NOT_FOUND);
        };
        if hdr.type_id != ObjectTypeId::Job {
            return err_reply(STATUS_OBJECT_TYPE_MISMATCH);
        }
        resolved.object
    };
    let access = map_job_access(req.access);
    match alloc_handle_in_process(procs, store, cur_pid, obj, access, req.attributes) {
        Ok(handle) => encode_reply(
            &OpenJobReply {
                handle,
                ..Default::default()
            },
            Vec::new(),
        ),
        Err(e) => err_reply(e),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn handle_assign_job(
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
    let req: AssignJobRequest = decode_req(raw);
    let (job_idx, job_obj) = match get_job_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.job,
        JOB_OBJECT_ASSIGN_PROCESS,
    ) {
        Ok(j) => j,
        Err(e) => return (err_reply(e), Vec::new()),
    };
    let pid = match get_process_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.process,
        PROCESS_SET_QUOTA | PROCESS_TERMINATE,
    ) {
        Ok(p) => p,
        Err(e) => return (err_reply(e), Vec::new()),
    };
    if procs.get(pid).is_some_and(|p| p.running_threads == 0) {
        return (err_reply(STATUS_PROCESS_IS_TERMINATING), Vec::new());
    }
    match add_job_process(
        procs,
        store,
        threads,
        sync,
        select,
        tokens,
        completions,
        job_idx,
        job_obj,
        pid,
    ) {
        Ok(wakeups) => (encode_reply(&AssignJobReply::default(), Vec::new()), wakeups),
        Err(e) => (err_reply(e), Vec::new()),
    }
}

pub fn handle_process_in_job(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: ProcessInJobRequest = decode_req(raw);
    let pid = match get_process_from_handle(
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
    let status = if req.job == 0 {
        if procs.get(pid).is_some_and(|p| p.job.is_some()) {
            STATUS_PROCESS_IN_JOB
        } else {
            STATUS_PROCESS_NOT_IN_JOB
        }
    } else {
        let (job_idx, _) =
            match get_job_from_handle(procs, threads, store, current_tid, req.job, JOB_OBJECT_QUERY)
            {
                Ok(j) => j,
                Err(e) => return err_reply(e),
            };
        if is_process_in_job_idx(procs, job_idx, pid) {
            STATUS_PROCESS_IN_JOB
        } else {
            STATUS_PROCESS_NOT_IN_JOB
        }
    };
    let mut r = encode_reply(&ProcessInJobReply::default(), Vec::new());
    r.set_error(status);
    r
}

pub fn handle_set_job_limits(
    procs: &mut ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: SetJobLimitsRequest = decode_req(raw);
    let (job_idx, _) = match get_job_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        JOB_OBJECT_SET_ATTRIBUTES,
    ) {
        Ok(j) => j,
        Err(e) => return err_reply(e),
    };
    if let Some(j) = procs.get_job_mut(job_idx) {
        j.limit_flags = req.limit_flags;
    }
    encode_reply(&SetJobLimitsReply::default(), Vec::new())
}

#[allow(clippy::too_many_arguments)]
pub fn handle_set_job_completion_port(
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
    let req: SetJobCompletionPortRequest = decode_req(raw);
    let (job_idx, _) = match get_job_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.job,
        JOB_OBJECT_SET_ATTRIBUTES,
    ) {
        Ok(j) => j,
        Err(e) => return (err_reply(e), Vec::new()),
    };
    if req.port == 0 {
        let old_port = procs.get_job_mut(job_idx).and_then(|j| {
            j.completion_key = 0;
            j.completion_port.take()
        });
        let wakeups = if let Some(port_obj) = old_port {
            release_object_ref(
                port_obj, store, procs, threads, sync, select, tokens, completions,
            )
        } else {
            Vec::new()
        };
        return (
            encode_reply(&SetJobCompletionPortReply::default(), Vec::new()),
            wakeups,
        );
    }
    if procs
        .get_job(job_idx)
        .is_some_and(|j| j.completion_port.is_some())
    {
        return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
    }
    let (port_obj, port_access) = match resolve_handle(procs, threads, current_tid, req.port) {
        Ok(v) => v,
        Err(e) => return (err_reply(e), Vec::new()),
    };
    let Some(hdr) = store.get(port_obj) else {
        return (err_reply(STATUS_INVALID_HANDLE), Vec::new());
    };
    if !matches!(hdr.kind, ObjectKind::IoCompletion(_)) {
        return (err_reply(STATUS_OBJECT_TYPE_MISMATCH), Vec::new());
    }
    if (port_access & IO_COMPLETION_MODIFY_STATE) != IO_COMPLETION_MODIFY_STATE {
        return (err_reply(STATUS_ACCESS_DENIED), Vec::new());
    }
    store.grab(port_obj);
    if let Some(j) = procs.get_job_mut(job_idx) {
        j.completion_port = Some(port_obj);
        j.completion_key = req.key;
    }
    let wakeups = add_job_completion_existing_processes(
        procs,
        job_idx,
        job_idx,
        store,
        sync,
        select,
        completions,
        threads,
    );
    (
        encode_reply(&SetJobCompletionPortReply::default(), Vec::new()),
        wakeups,
    )
}

pub fn handle_get_job_info(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: GetJobInfoRequest = decode_req(raw);
    let job_idx = if req.handle == 0 {
        let Some(cur_pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let Some(j_obj) = procs.get(cur_pid).and_then(|p| p.job) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let Some(idx) = job_idx_from_obj(store, j_obj) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        idx
    } else {
        match get_job_from_handle(procs, threads, store, current_tid, req.handle, JOB_OBJECT_QUERY)
        {
            Ok((idx, _)) => idx,
            Err(e) => return err_reply(e),
        }
    };
    let Some(j) = procs.get_job(job_idx) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let reply = GetJobInfoReply {
        total_processes: j.total_processes as i32,
        active_processes: j.num_processes as i32,
        ..Default::default()
    };
    let mut pids = Vec::new();
    collect_job_pids(procs, job_idx, &mut pids);
    let max_pids = (raw.reply_max_size() as usize) / 4;
    let take = pids.len().min(max_pids).min(j.num_processes as usize);
    let mut data = Vec::with_capacity(take * 4);
    for pid in pids.into_iter().take(take) {
        data.extend_from_slice(&pid.to_ne_bytes());
    }
    encode_reply(&reply, data)
}

#[allow(clippy::too_many_arguments)]
pub fn handle_terminate_job(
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
    let req: TerminateJobRequest = decode_req(raw);
    let (job_idx, _) = match get_job_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        JOB_OBJECT_TERMINATE,
    ) {
        Ok(j) => j,
        Err(e) => return (err_reply(e), Vec::new()),
    };
    let wakeups = terminate_job_internal(
        job_idx,
        req.status,
        procs,
        threads,
        store,
        sync,
        select,
        tokens,
        completions,
    );
    (encode_reply(&TerminateJobReply::default(), Vec::new()), wakeups)
}

pub fn handle_suspend_process(
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    store: &ObjectStore,
    select: &mut SelectEngine,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: SuspendProcessRequest = decode_req(raw);
    let pid = match get_process_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        PROCESS_SUSPEND_RESUME,
    ) {
        Ok(p) => p,
        Err(e) => return err_reply(e),
    };
    let tids = match procs.get_mut(pid) {
        Some(p) => {
            if p.suspend >= MAXIMUM_SUSPEND_COUNT {
                return err_reply(STATUS_SUSPEND_COUNT_EXCEEDED);
            }
            p.suspend += 1;
            p.threads.clone()
        }
        None => return err_reply(STATUS_INVALID_HANDLE),
    };
    for tid in tids {
        let should_suspend = threads.get(tid).is_some_and(|t| !t.bypass_proc_suspend);
        if should_suspend
            && let Ok(old) = select.suspend_thread_state(tid, false)
            && let Some(t) = threads.get_mut(tid)
        {
            t.suspend_count = old + 1;
        }
    }
    encode_reply(&SuspendProcessReply::default(), Vec::new())
}

pub fn handle_resume_process(
    procs: &mut ProcessTable,
    threads: &mut ThreadTable,
    store: &ObjectStore,
    sync: &mut SyncEngine,
    select: &mut SelectEngine,
    current_tid: u32,
    raw: &RawRequest,
) -> (RawReply, Vec<WaitWakeup>) {
    let req: ResumeProcessRequest = decode_req(raw);
    let pid = match get_process_from_handle(
        procs,
        threads,
        store,
        current_tid,
        req.handle,
        PROCESS_SUSPEND_RESUME,
    ) {
        Ok(p) => p,
        Err(e) => return (err_reply(e), Vec::new()),
    };
    let now_mono = crate::standalone::select::clock_monotonic_ns();
    let tids = match procs.get_mut(pid) {
        Some(p) => {
            if p.suspend == 0 {
                return (
                    encode_reply(&ResumeProcessReply::default(), Vec::new()),
                    Vec::new(),
                );
            }
            p.suspend -= 1;
            p.threads.clone()
        }
        None => return (err_reply(STATUS_INVALID_HANDLE), Vec::new()),
    };
    let mut wakeups = Vec::new();
    for tid in tids {
        let should_resume = threads.get(tid).is_some_and(|t| !t.bypass_proc_suspend);
        if should_resume {
            let (old, tw) = select.resume_thread_state(tid, store, sync, now_mono);
            wakeups.extend(tw);
            if let Some(t) = threads.get_mut(tid) {
                t.suspend_count = old.saturating_sub(1);
            }
        }
    }
    (encode_reply(&ResumeProcessReply::default(), Vec::new()), wakeups)
}

pub fn handle_get_next_process(
    procs: &mut ProcessTable,
    threads: &ThreadTable,
    store: &mut ObjectStore,
    current_tid: u32,
    raw: &RawRequest,
) -> RawReply {
    let req: GetNextProcessRequest = decode_req(raw);
    if req.flags > 1 {
        return err_reply(STATUS_INVALID_PARAMETER);
    }
    let Some(cur_pid) = threads.get(current_tid).map(|t| t.pid) else {
        return err_reply(STATUS_INVALID_HANDLE);
    };
    let start_idx = if req.last == 0 {
        if req.flags != 0 {
            procs.process_order.len().checked_sub(1)
        } else {
            (!procs.process_order.is_empty()).then_some(0)
        }
    } else {
        let last_pid = match get_process_from_handle(procs, threads, store, current_tid, req.last, 0)
        {
            Ok(p) => p,
            Err(e) => return err_reply(e),
        };
        let pos = procs.process_order.iter().position(|&p| p == last_pid);
        match (pos, req.flags) {
            (Some(i), 0) => (i + 1 < procs.process_order.len()).then_some(i + 1),
            (Some(i), _) => i.checked_sub(1),
            (None, _) => None,
        }
    };

    let mut idx_opt = start_idx;
    let access = map_process_access(req.access);
    while let Some(idx) = idx_opt {
        if let Some(&pid) = procs.process_order.get(idx)
            && let Some(target_obj) = procs.get(pid).map(|p| p.obj)
            && let Ok(handle) =
                alloc_handle_in_process(procs, store, cur_pid, target_obj, access, req.attributes)
        {
            return encode_reply(
                &GetNextProcessReply {
                    handle,
                    ..Default::default()
                },
                Vec::new(),
            );
        }
        idx_opt = if req.flags != 0 {
            idx.checked_sub(1)
        } else {
            (idx + 1 < procs.process_order.len()).then_some(idx + 1)
        };
    }
    err_reply(STATUS_NO_MORE_ENTRIES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{RequestCode, RequestHeader};
    use crate::registry::Registry;
    use crate::standalone::namespace::Namespace;
    use crate::standalone::sync::SyncTier;
    use crate::standalone::thread::ThreadTable;
    use crate::wire::create_unix_socketpair;

    struct Harness {
        procs: ProcessTable,
        threads: ThreadTable,
        store: ObjectStore,
        ns: Namespace,
        sync: SyncEngine,
        select: SelectEngine,
        tokens: TokenStore,
        completions: CompletionEngine,
        parent_pid: u32,
        parent_tid: u32,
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
            let (pid, _pobj) =
                procs.create_bootstrap_process(&mut store, &mut sync, &mut tokens, None, IMAGE_FILE_MACHINE_AMD64);
            let (tid, _tobj) = threads
                .create_bootstrap_thread(&mut procs, &mut store, &mut sync, pid, None, false, false, false)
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
                parent_pid: pid,
                parent_tid: tid,
            }
        }
    }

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

    fn encode_obj_attr(rootdir: u32, attributes: u32, trailing: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(16 + trailing.len());
        buf.extend_from_slice(&rootdir.to_ne_bytes());
        buf.extend_from_slice(&attributes.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // sd_len
        buf.extend_from_slice(&0u32.to_ne_bytes()); // name_len
        buf.extend_from_slice(trailing);
        buf
    }

    #[test]
    fn supported_machines_win64_and_win32() {
        assert_eq!(
            supported_machines_for_prefix(PrefixType::Win64),
            &[0x8664, 0x014c]
        );
        assert_eq!(
            supported_machines_for_prefix(PrefixType::Unknown),
            &[0x8664, 0x014c]
        );
        assert_eq!(supported_machines_for_prefix(PrefixType::Win32), &[0x014c]);
    }

    #[test]
    fn process_handle_inheritance_and_job_completion_port_errors() {
        let mut h = Harness::new();
        assert_eq!(h.parent_pid, 0x0020);
        assert_eq!(h.parent_tid, 0x0024);

        // Create one inheritable event and one non-inheritable event in parent.
        let inheritable_attr = encode_obj_attr(0, OBJ_INHERIT, &[]);
        let non_inheritable_attr = encode_obj_attr(0, 0, &[]);
        let ev_inh = h
            .sync
            .create_event(
                &mut h.store,
                &h.ns,
                &mut h.procs.get_mut(h.parent_pid).unwrap().handles,
                EVENT_ALL_ACCESS,
                true,
                false,
                &inheritable_attr,
            )
            .unwrap();
        let ev_priv = h
            .sync
            .create_event(
                &mut h.store,
                &h.ns,
                &mut h.procs.get_mut(h.parent_pid).unwrap().handles,
                EVENT_ALL_ACCESS,
                true,
                false,
                &non_inheritable_attr,
            )
            .unwrap();

        // Spawn child process with PROCESS_CREATE_FLAGS_INHERIT_HANDLES.
        let (_client_sock, server_sock) = create_unix_socketpair().unwrap();
        h.procs
            .get_mut(h.parent_pid)
            .unwrap()
            .push_pending_fd(42, server_sock);
        let new_proc_req = NewProcessRequest {
            __header: RequestHeader::default(),
            token: 0,
            debug: 0,
            parent_process: 0,
            flags: PROCESS_CREATE_FLAGS_INHERIT_HANDLES,
            socket_fd: 42,
            access: PROCESS_ALL_ACCESS,
            machine: IMAGE_FILE_MACHINE_AMD64,
            __pad_38: [0; 2],
            info_size: 0,
            handles_size: 0,
            jobs_size: 0,
            __pad_52: [0; 4],
        };
        let raw_np = encode_req(
            RequestCode::NewProcess,
            &new_proc_req,
            encode_obj_attr(0, 0, &[]),
        );
        let (reply_np, _) = handle_new_process(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &raw_np,
        );
        assert_eq!(reply_np.error(), STATUS_SUCCESS);
        let child_pid = reply_np.read_u32(12);
        assert_eq!(child_pid, 0x0028);
        let child = h.procs.get(child_pid).unwrap();
        assert_eq!(
            child.handles.get(ev_inh.handle).map(|e| e.obj),
            Some(ev_inh.obj)
        );
        assert!(child.handles.get(ev_priv.handle).is_none());

        // Spawn another child using explicit handles_size list.
        let (_c2, s2) = create_unix_socketpair().unwrap();
        h.procs.get_mut(h.parent_pid).unwrap().push_pending_fd(43, s2);
        let mut trailing = Vec::new();
        trailing.extend_from_slice(&ev_inh.handle.to_ne_bytes());
        trailing.extend_from_slice(&ev_priv.handle.to_ne_bytes()); // lacks OBJ_INHERIT -> skipped
        let np2 = NewProcessRequest {
            flags: PROCESS_CREATE_FLAGS_INHERIT_HANDLES,
            socket_fd: 43,
            access: PROCESS_ALL_ACCESS,
            machine: IMAGE_FILE_MACHINE_AMD64,
            handles_size: 8,
            ..Default::default()
        };
        let (r_np2, _) = handle_new_process(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(RequestCode::NewProcess, &np2, encode_obj_attr(0, 0, &trailing)),
        );
        assert_eq!(r_np2.error(), STATUS_SUCCESS);
        let child2_pid = r_np2.read_u32(12);
        assert_eq!(child2_pid, 0x002c);
        assert_eq!(
            h.procs.get(child2_pid).unwrap().handles.get(ev_inh.handle).map(|e| e.obj),
            Some(ev_inh.obj)
        );
        assert!(h.procs.get(child2_pid).unwrap().handles.get(ev_priv.handle).is_none());

        // Create a Job and test set_job_completion_port errors.
        let cj_raw = encode_req(
            RequestCode::CreateJob,
            &CreateJobRequest {
                access: 0x001F_003F,
                ..Default::default()
            },
            encode_obj_attr(0, 0, &[]),
        );
        let cj_reply = handle_create_job(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &h.ns,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &cj_raw,
        );
        assert_eq!(cj_reply.error(), STATUS_SUCCESS);
        let job_handle = cj_reply.read_u32(8);

        let port_zero = encode_req(
            RequestCode::SetJobCompletionPort,
            &SetJobCompletionPortRequest {
                job: job_handle,
                port: 0,
                key: 123,
                ..Default::default()
            },
            Vec::new(),
        );
        assert_eq!(
            handle_set_job_completion_port(
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
                h.parent_tid,
                &port_zero,
            )
            .0
            .error(),
            STATUS_SUCCESS
        );

        let port_bad = encode_req(
            RequestCode::SetJobCompletionPort,
            &SetJobCompletionPortRequest {
                job: job_handle,
                port: 0xDEAD,
                key: 1,
                ..Default::default()
            },
            Vec::new(),
        );
        assert_eq!(
            handle_set_job_completion_port(
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
                h.parent_tid,
                &port_bad,
            )
            .0
            .error(),
            STATUS_INVALID_HANDLE
        );

        let port_ev = encode_req(
            RequestCode::SetJobCompletionPort,
            &SetJobCompletionPortRequest {
                job: job_handle,
                port: ev_inh.handle,
                key: 1,
                ..Default::default()
            },
            Vec::new(),
        );
        assert_eq!(
            handle_set_job_completion_port(
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
                h.parent_tid,
                &port_ev,
            )
            .0
            .error(),
            STATUS_OBJECT_TYPE_MISMATCH
        );
    }

    #[test]
    fn read_parent_pid_from_proc_handles_valid_and_missing() {
        let ppid = read_parent_pid_from_proc(std::process::id() as i32);
        assert!(ppid.is_some());
        assert!(ppid.unwrap() > 0);
        assert_eq!(read_parent_pid_from_proc(-1), None);
        assert_eq!(read_parent_pid_from_proc(i32::MAX), None);
    }

    #[test]
    fn process_lifecycle_info_list_jobs_and_system_transition() {
        let mut h = Harness::new();

        // Spawn child process with startup info payload and image name.
        let (_cs, ss) = create_unix_socketpair().unwrap();
        h.procs.get_mut(h.parent_pid).unwrap().push_pending_fd(55, ss);
        let si_hdr = StartupInfoData {
            flags: 1,
            ..Default::default()
        };
        let mut raw_info = vec![0u8; core::mem::size_of::<StartupInfoData>()];
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&si_hdr as *const StartupInfoData).cast::<u8>(),
                raw_info.as_mut_ptr(),
                raw_info.len(),
            );
        }
        raw_info.extend_from_slice(b"A\0B\0");
        let np_req = NewProcessRequest {
            socket_fd: 55,
            access: PROCESS_ALL_ACCESS,
            machine: IMAGE_FILE_MACHINE_AMD64,
            info_size: core::mem::size_of::<StartupInfoData>() as u32,
            ..Default::default()
        };
        let (np_rep, _) = handle_new_process(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(RequestCode::NewProcess, &np_req, encode_obj_attr(0, 0, &raw_info)),
        );
        assert_eq!(np_rep.error(), STATUS_SUCCESS);
        let info_h = np_rep.read_u32(8);
        let child_pid = np_rep.read_u32(12);
        let child_h = np_rep.read_u32(16);

        // Before init_process_done: success == 0.
        let gnp1 = handle_get_new_process_info(
            &h.procs,
            &h.threads,
            &h.store,
            h.parent_tid,
            &encode_req(
                RequestCode::GetNewProcessInfo,
                &GetNewProcessInfoRequest {
                    info: info_h,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(gnp1.error(), STATUS_SUCCESS);
        assert_eq!(gnp1.read_i32(8), 0);

        // Create initial thread in child via remote new_thread.
        let (nt_rep, _) = crate::standalone::thread::handle_new_thread(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::NewThread,
                &crate::protocol::NewThreadRequest {
                    process: child_h,
                    access: crate::standalone::thread::THREAD_ALL_ACCESS,
                    request_fd: -1,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(nt_rep.error(), STATUS_SUCCESS);
        let child_tid = nt_rep.read_u32(8);
        assert_eq!(h.procs.non_system_process_count, 2);

        // One-shot get_startup_info on child.
        let gsi1 = handle_get_startup_info(
            &mut h.procs,
            &h.threads,
            &h.store,
            child_tid,
            &encode_req(RequestCode::GetStartupInfo, &GetStartupInfoRequest::default(), Vec::new()),
        );
        assert_eq!(gsi1.error(), STATUS_SUCCESS);
        assert_eq!(gsi1.data.len(), raw_info.len());
        let gsi2 = handle_get_startup_info(
            &mut h.procs,
            &h.threads,
            &h.store,
            child_tid,
            &encode_req(RequestCode::GetStartupInfo, &GetStartupInfoRequest::default(), Vec::new()),
        );
        assert!(gsi2.data.is_empty());

        // init_process_done creates GUI idle_event and signals startup_info.
        let (ipd, _) = handle_init_process_done(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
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
        let gnp2 = handle_get_new_process_info(
            &h.procs,
            &h.threads,
            &h.store,
            h.parent_tid,
            &encode_req(
                RequestCode::GetNewProcessInfo,
                &GetNewProcessInfoRequest {
                    info: info_h,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(gnp2.read_i32(8), 1);

        let idle = handle_get_process_idle_event(
            &mut h.procs,
            &h.threads,
            &mut h.store,
            h.parent_tid,
            &encode_req(
                RequestCode::GetProcessIdleEvent,
                &GetProcessIdleEventRequest {
                    handle: child_h,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(idle.error(), STATUS_SUCCESS);
        assert_ne!(idle.read_u32(8), 0);

        // Set image name and test get_process_image_name (NT + win32).
        h.procs.get_mut(child_pid).unwrap().image =
            crate::registry::ascii_to_utf16("\\??\\C:\\app.exe");
        let img_win32 = handle_get_process_image_name(
            &h.procs,
            &h.threads,
            &h.store,
            h.parent_tid,
            &encode_req(
                RequestCode::GetProcessImageName,
                &GetProcessImageNameRequest {
                    handle: child_h,
                    win32: 1,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(img_win32.error(), STATUS_SUCCESS);
        assert_eq!(
            img_win32.data,
            encode_utf16_bytes(&crate::registry::ascii_to_utf16("C:\\app.exe"))
        );

        // list_processes too small -> STATUS_INFO_LENGTH_MISMATCH, adequate -> SUCCESS.
        let mut lp_small = encode_req(RequestCode::ListProcesses, &ListProcessesRequest::default(), Vec::new());
        lp_small.write_u32(8, 8);
        let lp_rep_small = handle_list_processes(&h.procs, &h.threads, &lp_small);
        assert_eq!(lp_rep_small.error(), STATUS_INFO_LENGTH_MISMATCH);
        assert_eq!(lp_rep_small.read_i32(12), 2);
        let lp_ok = handle_list_processes(
            &h.procs,
            &h.threads,
            &encode_req(RequestCode::ListProcesses, &ListProcessesRequest::default(), Vec::new()),
        );
        assert_eq!(lp_ok.error(), STATUS_SUCCESS);
        assert_eq!(lp_ok.data.len() as u32, lp_ok.read_u32(8));

        // get_process_debug_info returns STATUS_PORT_NOT_SET; vm_counters reads /proc/self/status.
        let dbg_rep = handle_get_process_debug_info(
            &h.procs,
            &h.threads,
            &h.store,
            h.parent_tid,
            &encode_req(
                RequestCode::GetProcessDebugInfo,
                &GetProcessDebugInfoRequest {
                    handle: child_h,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(dbg_rep.error(), STATUS_PORT_NOT_SET);
        h.procs.get_mut(child_pid).unwrap().unix_pid = std::process::id() as i32;
        let vm_rep = handle_get_process_vm_counters(
            &h.procs,
            &h.threads,
            &h.store,
            h.parent_tid,
            &encode_req(
                RequestCode::GetProcessVmCounters,
                &GetProcessVmCountersRequest {
                    handle: child_h,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(vm_rep.error(), STATUS_SUCCESS);

        // open_process, set_process_info, get_process_info, get_next_process.
        let op_rep = handle_open_process(
            &mut h.procs,
            &h.threads,
            &mut h.store,
            h.parent_tid,
            &encode_req(
                RequestCode::OpenProcess,
                &OpenProcessRequest {
                    pid: child_pid,
                    access: PROCESS_QUERY_INFORMATION,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(op_rep.error(), STATUS_SUCCESS);
        assert_eq!(
            handle_open_process(
                &mut h.procs,
                &h.threads,
                &mut h.store,
                h.parent_tid,
                &encode_req(
                    RequestCode::OpenProcess,
                    &OpenProcessRequest {
                        pid: 0x9998,
                        access: PROCESS_QUERY_INFORMATION,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .error(),
            STATUS_INVALID_CID
        );
        assert_eq!(
            handle_set_process_info(
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
                h.parent_tid,
                &encode_req(
                    RequestCode::SetProcessInfo,
                    &SetProcessInfoRequest {
                        handle: child_h,
                        priority: PROCESS_PRIOCLASS_HIGH as i32,
                        mask: SET_PROCESS_INFO_PRIORITY as i32,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .error(),
            STATUS_SUCCESS
        );
        let gpi = handle_get_process_info(
            &h.procs,
            &h.threads,
            &h.store,
            h.parent_tid,
            &encode_req(
                RequestCode::GetProcessInfo,
                &GetProcessInfoRequest {
                    handle: child_h,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(gpi.error(), STATUS_SUCCESS);
        assert_eq!(gpi.read_u32(8), child_pid);
        assert_eq!(gpi.read_u32(12), h.parent_pid);

        let gnp_iter = handle_get_next_process(
            &mut h.procs,
            &h.threads,
            &mut h.store,
            h.parent_tid,
            &encode_req(
                RequestCode::GetNextProcess,
                &GetNextProcessRequest {
                    access: PROCESS_QUERY_LIMITED_INFORMATION,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(gnp_iter.error(), STATUS_SUCCESS);

        // grant_process_admin_token & make_process_system.
        assert_eq!(
            handle_grant_process_admin_token(
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
                h.parent_tid,
                &encode_req(
                    RequestCode::GrantProcessAdminToken,
                    &GrantProcessAdminTokenRequest {
                        handle: child_h,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .error(),
            STATUS_SUCCESS
        );
        let mps = handle_make_process_system(
            &mut h.procs,
            &h.threads,
            &mut h.store,
            &mut h.sync,
            h.parent_tid,
            &encode_req(
                RequestCode::MakeProcessSystem,
                &MakeProcessSystemRequest {
                    handle: child_h,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(mps.error(), STATUS_SUCCESS);
        assert_ne!(mps.read_u32(8), 0);
        assert_eq!(h.procs.non_system_process_count, 1);

        // suspend_process / resume_process.
        assert_eq!(
            handle_suspend_process(
                &mut h.procs,
                &mut h.threads,
                &h.store,
                &mut h.select,
                h.parent_tid,
                &encode_req(
                    RequestCode::SuspendProcess,
                    &SuspendProcessRequest {
                        handle: child_h,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .error(),
            STATUS_SUCCESS
        );
        assert!(h.select.is_suspended(child_tid));
        assert_eq!(
            handle_resume_process(
                &mut h.procs,
                &mut h.threads,
                &h.store,
                &mut h.sync,
                &mut h.select,
                h.parent_tid,
                &encode_req(
                    RequestCode::ResumeProcess,
                    &ResumeProcessRequest {
                        handle: child_h,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .0
            .error(),
            STATUS_SUCCESS
        );
        assert!(!h.select.is_suspended(child_tid));

        // Job assign/query/limits/info/terminate.
        let cj = handle_create_job(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &h.ns,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::CreateJob,
                &CreateJobRequest {
                    access: 0x001F_003F,
                    ..Default::default()
                },
                encode_obj_attr(0, 0, &[]),
            ),
        );
        let jh = cj.read_u32(8);
        assert_eq!(
            handle_set_job_limits(
                &mut h.procs,
                &h.threads,
                &h.store,
                h.parent_tid,
                &encode_req(
                    RequestCode::SetJobLimits,
                    &SetJobLimitsRequest {
                        handle: jh,
                        limit_flags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .error(),
            STATUS_SUCCESS
        );
        assert_eq!(
            handle_assign_job(
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
                h.parent_tid,
                &encode_req(
                    RequestCode::AssignJob,
                    &AssignJobRequest {
                        job: jh,
                        process: child_h,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .0
            .error(),
            STATUS_SUCCESS
        );
        assert_eq!(
            handle_process_in_job(
                &h.procs,
                &h.threads,
                &h.store,
                h.parent_tid,
                &encode_req(
                    RequestCode::ProcessInJob,
                    &ProcessInJobRequest {
                        job: jh,
                        process: child_h,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .error(),
            STATUS_PROCESS_IN_JOB
        );
        let ji = handle_get_job_info(
            &h.procs,
            &h.threads,
            &h.store,
            h.parent_tid,
            &encode_req(
                RequestCode::GetJobInfo,
                &GetJobInfoRequest {
                    handle: jh,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(ji.error(), STATUS_SUCCESS);
        assert_eq!(ji.read_i32(8), 1);
        assert_eq!(ji.read_i32(12), 1);
        assert_eq!(ji.data, child_pid.to_ne_bytes());

        assert_eq!(
            handle_terminate_job(
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
                h.parent_tid,
                &encode_req(
                    RequestCode::TerminateJob,
                    &TerminateJobRequest {
                        handle: jh,
                        status: 42,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .0
            .error(),
            STATUS_SUCCESS
        );
        assert_eq!(h.procs.get(child_pid).unwrap().exit_code, 42);
        assert!(h.procs.get(child_pid).unwrap().signaled);
    }

    #[test]
    fn job_exit_unlinks_pid_and_reused_pid_not_in_job() {
        let mut h = Harness::new();

        let cj = handle_create_job(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &h.ns,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::CreateJob,
                &CreateJobRequest {
                    access: 0x001F_003F,
                    ..Default::default()
                },
                encode_obj_attr(0, 0, &[]),
            ),
        );
        assert_eq!(cj.error(), STATUS_SUCCESS);
        let jh = cj.read_u32(8);
        let job_obj = h.procs.get(h.parent_pid).unwrap().handles.get(jh).unwrap().obj;
        let job_idx = job_idx_from_obj(&h.store, job_obj).unwrap();

        // Spawn child assigned to job, then start its initial thread.
        let (_c1, s1) = create_unix_socketpair().unwrap();
        h.procs.get_mut(h.parent_pid).unwrap().push_pending_fd(61, s1);
        let (np1, _) = handle_new_process(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::NewProcess,
                &NewProcessRequest {
                    socket_fd: 61,
                    access: PROCESS_ALL_ACCESS,
                    machine: IMAGE_FILE_MACHINE_AMD64,
                    jobs_size: 4,
                    ..Default::default()
                },
                encode_obj_attr(0, 0, &jh.to_ne_bytes()),
            ),
        );
        assert_eq!(np1.error(), STATUS_SUCCESS);
        let info1 = np1.read_u32(8);
        let pid1 = np1.read_u32(12);
        let ph1 = np1.read_u32(16);
        assert!(h.procs.get(pid1).unwrap().job.is_some());
        assert_eq!(h.procs.get_job(job_idx).unwrap().process_list, vec![pid1]);
        assert_eq!(h.procs.get_job(job_idx).unwrap().num_processes, 1);
        assert_eq!(h.procs.get_job(job_idx).unwrap().total_processes, 1);

        let (nt1, _) = crate::standalone::thread::handle_new_thread(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::NewThread,
                &crate::protocol::NewThreadRequest {
                    process: ph1,
                    access: crate::standalone::thread::THREAD_ALL_ACCESS,
                    request_fd: -1,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(nt1.error(), STATUS_SUCCESS);
        let tid1 = nt1.read_u32(8);
        let th1 = nt1.read_u32(12);

        // Terminate child1 and close all handles so pid1 is freed back to ptids.freelist.
        let _ = cleanup_exiting_thread(
            tid1,
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
        );
        assert!(!h.procs.get_job(job_idx).unwrap().process_list.contains(&pid1));
        assert!(h.procs.get(pid1).unwrap().job.is_none());
        assert_eq!(h.procs.get_job(job_idx).unwrap().num_processes, 0);
        assert_eq!(h.procs.get_job(job_idx).unwrap().total_processes, 1);

        for old_h in [th1, info1, ph1] {
            let closed = h.procs.get_mut(h.parent_pid).unwrap().handles.close(old_h).unwrap();
            let _ = release_object_from_handle(
                closed,
                &mut h.store,
                &mut h.procs,
                &mut h.threads,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
            );
        }
        assert!(h.procs.get(pid1).is_none());

        // Create a second job + a failing handle-table new_process rollback check:
        // create child2 reusing pid1 (NOT assigned to job).
        let (_c2, s2) = create_unix_socketpair().unwrap();
        h.procs.get_mut(h.parent_pid).unwrap().push_pending_fd(62, s2);
        let (np2, _) = handle_new_process(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::NewProcess,
                &NewProcessRequest {
                    socket_fd: 62,
                    access: PROCESS_ALL_ACCESS,
                    machine: IMAGE_FILE_MACHINE_AMD64,
                    ..Default::default()
                },
                encode_obj_attr(0, 0, &[]),
            ),
        );
        assert_eq!(np2.error(), STATUS_SUCCESS);
        let pid2 = np2.read_u32(12);
        let ph2 = np2.read_u32(16);
        assert_ne!(pid2, pid1, "monotonic allocator must not immediately reuse just-exited pid");
        // Verify delayed FIFO freelist still recycles exited pid after crossing high-water mark.
        h.procs.ptids.next = 0x4000;
        let r1 = h.procs.ptids.alloc();
        let r2 = h.procs.ptids.alloc();
        assert!(r1 == pid1 || r2 == pid1, "delayed FIFO freelist should recycle exited pid {pid1}, got {r1}, {r2}");
        assert!(h.procs.get(pid2).unwrap().job.is_none());
        assert_eq!(
            handle_process_in_job(
                &h.procs,
                &h.threads,
                &h.store,
                h.parent_tid,
                &encode_req(
                    RequestCode::ProcessInJob,
                    &ProcessInJobRequest {
                        job: jh,
                        process: ph2,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .error(),
            STATUS_PROCESS_NOT_IN_JOB
        );
        let ji = handle_get_job_info(
            &h.procs,
            &h.threads,
            &h.store,
            h.parent_tid,
            &encode_req(
                RequestCode::GetJobInfo,
                &GetJobInfoRequest {
                    handle: jh,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(ji.read_i32(8), 1); // total_processes unchanged
        assert_eq!(ji.read_i32(12), 0); // active_processes == 0
        assert!(ji.data.is_empty());

        // Start a thread in child2 and verify terminate_job does NOT touch child2.
        let (nt2, _) = crate::standalone::thread::handle_new_thread(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::NewThread,
                &crate::protocol::NewThreadRequest {
                    process: ph2,
                    access: crate::standalone::thread::THREAD_ALL_ACCESS,
                    request_fd: -1,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(nt2.error(), STATUS_SUCCESS);
        let (tj_rep, _) = handle_terminate_job(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::TerminateJob,
                &TerminateJobRequest {
                    handle: jh,
                    status: 99,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(tj_rep.error(), STATUS_SUCCESS);
        assert_eq!(h.procs.get(pid2).unwrap().running_threads, 1);
        assert!(!h.procs.get(pid2).unwrap().signaled);

        // Verify rollback with decrement_total=true restores total_processes and unlinks pid.
        let cj2 = handle_create_job(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &h.ns,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::CreateJob,
                &CreateJobRequest {
                    access: 0x001F_003F,
                    ..Default::default()
                },
                encode_obj_attr(0, 0, &[]),
            ),
        );
        let jh2 = cj2.read_u32(8);
        let job2_obj = h.procs.get(h.parent_pid).unwrap().handles.get(jh2).unwrap().obj;
        let job2_idx = job_idx_from_obj(&h.store, job2_obj).unwrap();
        add_job_process(
            &mut h.procs,
            &mut h.store,
            &mut h.threads,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            job2_idx,
            job2_obj,
            pid2,
        )
        .unwrap();
        assert_eq!(h.procs.get_job(job2_idx).unwrap().total_processes, 1);
        let _ = release_job_process(
            &mut h.procs,
            &mut h.store,
            &mut h.threads,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            pid2,
            true,
        );
        assert_eq!(h.procs.get_job(job2_idx).unwrap().total_processes, 0);
        assert_eq!(h.procs.get_job(job2_idx).unwrap().num_processes, 0);
        assert!(h.procs.get_job(job2_idx).unwrap().process_list.is_empty());
        assert!(h.procs.get(pid2).unwrap().job.is_none());
    }

    #[test]
    fn suspend_resume_process_tracks_count_for_init_thread() {
        let mut h = Harness::new();
        let (_cs, ss) = create_unix_socketpair().unwrap();
        h.procs.get_mut(h.parent_pid).unwrap().push_pending_fd(70, ss);
        let (np, _) = handle_new_process(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::NewProcess,
                &NewProcessRequest {
                    socket_fd: 70,
                    access: PROCESS_ALL_ACCESS,
                    machine: IMAGE_FILE_MACHINE_AMD64,
                    ..Default::default()
                },
                encode_obj_attr(0, 0, &[]),
            ),
        );
        let child_pid = np.read_u32(12);
        let child_h = np.read_u32(16);
        assert_eq!(h.procs.get(child_pid).unwrap().suspend, 0);

        // Suspend process before spawning/initializing a thread.
        assert_eq!(
            handle_suspend_process(
                &mut h.procs,
                &mut h.threads,
                &h.store,
                &mut h.select,
                h.parent_tid,
                &encode_req(
                    RequestCode::SuspendProcess,
                    &SuspendProcessRequest {
                        handle: child_h,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .error(),
            STATUS_SUCCESS
        );
        assert_eq!(h.procs.get(child_pid).unwrap().suspend, 1);

        let (nt, _) = crate::standalone::thread::handle_new_thread(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::NewThread,
                &crate::protocol::NewThreadRequest {
                    process: child_h,
                    access: crate::standalone::thread::THREAD_ALL_ACCESS,
                    request_fd: -1,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        let child_tid = nt.read_u32(8);
        let (r1, _) = crate::wire::create_pipe_cloexec().unwrap();
        let (r2, _) = crate::wire::create_pipe_cloexec().unwrap();
        h.procs.get_mut(child_pid).unwrap().push_pending_fd(80, r1);
        h.procs.get_mut(child_pid).unwrap().push_pending_fd(81, r2);
        let init_rep = crate::standalone::thread::handle_init_thread(
            &mut h.procs,
            &mut h.threads,
            &h.select,
            child_tid,
            &encode_req(
                RequestCode::InitThread,
                &crate::protocol::InitThreadRequest {
                    unix_tid: 9001,
                    reply_fd: 80,
                    wait_fd: 81,
                    teb: 0x4000,
                    entry: 0x5000,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(init_rep.error(), STATUS_SUCCESS);
        assert_eq!(init_rep.read_i32(8), 1, "init_thread must observe proc.suspend > 0");

        let (res_rep, _) = handle_resume_process(
            &mut h.procs,
            &mut h.threads,
            &h.store,
            &mut h.sync,
            &mut h.select,
            h.parent_tid,
            &encode_req(
                RequestCode::ResumeProcess,
                &ResumeProcessRequest {
                    handle: child_h,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(res_rep.error(), STATUS_SUCCESS);
        assert_eq!(h.procs.get(child_pid).unwrap().suspend, 0);

        // Extra resume must not underflow proc.suspend.
        let (res_rep2, _) = handle_resume_process(
            &mut h.procs,
            &mut h.threads,
            &h.store,
            &mut h.sync,
            &mut h.select,
            h.parent_tid,
            &encode_req(
                RequestCode::ResumeProcess,
                &ResumeProcessRequest {
                    handle: child_h,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(res_rep2.error(), STATUS_SUCCESS);
        assert_eq!(h.procs.get(child_pid).unwrap().suspend, 0);
    }

    #[test]
    fn unmatched_resume_process_leaves_suspended_thread_paused() {
        let mut h = Harness::new();
        let (_cs, ss) = create_unix_socketpair().unwrap();
        h.procs.get_mut(h.parent_pid).unwrap().push_pending_fd(71, ss);
        let (np, _) = handle_new_process(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::NewProcess,
                &NewProcessRequest {
                    socket_fd: 71,
                    access: PROCESS_ALL_ACCESS,
                    machine: IMAGE_FILE_MACHINE_AMD64,
                    ..Default::default()
                },
                encode_obj_attr(0, 0, &[]),
            ),
        );
        let child_pid = np.read_u32(12);
        let child_h = np.read_u32(16);

        let (nt, _) = crate::standalone::thread::handle_new_thread(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::NewThread,
                &crate::protocol::NewThreadRequest {
                    process: child_h,
                    access: crate::standalone::thread::THREAD_ALL_ACCESS,
                    request_fd: -1,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        let child_tid = nt.read_u32(8);
        assert_eq!(h.procs.get(child_pid).unwrap().suspend, 0);

        let old = h.select.suspend_thread_state(child_tid, false).unwrap();
        h.threads.get_mut(child_tid).unwrap().suspend_count = old + 1;
        assert_eq!(h.threads.get(child_tid).unwrap().suspend_count, 1);

        let (res_rep, wakeups) = handle_resume_process(
            &mut h.procs,
            &mut h.threads,
            &h.store,
            &mut h.sync,
            &mut h.select,
            h.parent_tid,
            &encode_req(
                RequestCode::ResumeProcess,
                &ResumeProcessRequest {
                    handle: child_h,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(res_rep.error(), STATUS_SUCCESS);
        assert!(wakeups.is_empty());
        assert_eq!(h.procs.get(child_pid).unwrap().suspend, 0);
        assert_eq!(h.threads.get(child_tid).unwrap().suspend_count, 1);
        let (prev_count, _) = h
            .select
            .resume_thread_state(child_tid, &h.store, &mut h.sync, 0);
        assert_eq!(prev_count, 1);
    }

    #[test]
    fn job_completion_port_receives_new_exit_and_zero_messages() {
        use crate::protocol::{JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS, RemoveCompletionRequest};
        use crate::standalone::completion::{
            IO_COMPLETION_ALL_ACCESS, IO_COMPLETION_QUERY_STATE, RemoveCompletionOutcome,
        };

        let mut h = Harness::new();
        let (port_h, st) = h
            .completions
            .create_completion(
                &mut h.store,
                &h.ns,
                &mut h.procs,
                &h.threads,
                &mut h.sync,
                h.parent_tid,
                IO_COMPLETION_ALL_ACCESS,
                0,
                &encode_obj_attr(0, 0, &[]),
            )
            .unwrap();
        assert_eq!(st, STATUS_SUCCESS);
        let port_ro_h = h
            .procs
            .get_mut(h.parent_pid)
            .unwrap()
            .handles
            .dup_same(port_h, IO_COMPLETION_QUERY_STATE, 0, 0)
            .unwrap()
            .0;
        let port_obj = h.procs.get(h.parent_pid).unwrap().handles.get(port_h).unwrap().obj;
        h.store.grab_for_handle(port_obj);

        let cj = handle_create_job(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &h.ns,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::CreateJob,
                &CreateJobRequest {
                    access: 0x001F_003F,
                    ..Default::default()
                },
                encode_obj_attr(0, 0, &[]),
            ),
        );
        let jh = cj.read_u32(8);
        let job_obj = h.procs.get(h.parent_pid).unwrap().handles.get(jh).unwrap().obj;
        let job_idx = job_idx_from_obj(&h.store, job_obj).unwrap();

        // Missing IO_COMPLETION_MODIFY_STATE -> STATUS_ACCESS_DENIED.
        assert_eq!(
            handle_set_job_completion_port(
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
                h.parent_tid,
                &encode_req(
                    RequestCode::SetJobCompletionPort,
                    &SetJobCompletionPortRequest {
                        job: jh,
                        port: port_ro_h,
                        key: 0x5555,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .0
            .error(),
            STATUS_ACCESS_DENIED
        );

        // Attach real IOCP port.
        assert_eq!(
            handle_set_job_completion_port(
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
                h.parent_tid,
                &encode_req(
                    RequestCode::SetJobCompletionPort,
                    &SetJobCompletionPortRequest {
                        job: jh,
                        port: port_h,
                        key: 0x5555,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .0
            .error(),
            STATUS_SUCCESS
        );
        // Setting a second port while one is already attached fails.
        assert_eq!(
            handle_set_job_completion_port(
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
                h.parent_tid,
                &encode_req(
                    RequestCode::SetJobCompletionPort,
                    &SetJobCompletionPortRequest {
                        job: jh,
                        port: port_h,
                        key: 0x9999,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .0
            .error(),
            STATUS_INVALID_PARAMETER
        );

        // Spawn child, start its thread, then assign to job -> JOB_OBJECT_MSG_NEW_PROCESS.
        let (_cs, ss) = create_unix_socketpair().unwrap();
        h.procs.get_mut(h.parent_pid).unwrap().push_pending_fd(82, ss);
        let (np, _) = handle_new_process(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::NewProcess,
                &NewProcessRequest {
                    socket_fd: 82,
                    access: PROCESS_ALL_ACCESS,
                    machine: IMAGE_FILE_MACHINE_AMD64,
                    ..Default::default()
                },
                encode_obj_attr(0, 0, &[]),
            ),
        );
        let child_pid = np.read_u32(12);
        let child_h = np.read_u32(16);
        let (nt, _) = crate::standalone::thread::handle_new_thread(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::NewThread,
                &crate::protocol::NewThreadRequest {
                    process: child_h,
                    access: crate::standalone::thread::THREAD_ALL_ACCESS,
                    request_fd: -1,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        let child_tid = nt.read_u32(8);

        assert_eq!(
            handle_assign_job(
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
                h.parent_tid,
                &encode_req(
                    RequestCode::AssignJob,
                    &AssignJobRequest {
                        job: jh,
                        process: child_h,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .0
            .error(),
            STATUS_SUCCESS
        );

        let pop_msg = |h: &mut Harness| -> CompletionPacket {
            match h
                .completions
                .handle_remove_completion(
                    h.parent_tid,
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
                RemoveCompletionOutcome::Immediate(pkt) => pkt,
                other => panic!("expected Immediate packet, got {other:?}"),
            }
        };
        assert_eq!(
            pop_msg(&mut h),
            CompletionPacket {
                ckey: 0x5555,
                cvalue: child_pid as u64,
                status: STATUS_SUCCESS,
                information: JOB_OBJECT_MSG_NEW_PROCESS as u64,
            }
        );

        // Exit child -> EXIT_PROCESS followed by ACTIVE_PROCESS_ZERO.
        let _ = cleanup_exiting_thread(
            child_tid,
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
        );
        assert_eq!(
            pop_msg(&mut h),
            CompletionPacket {
                ckey: 0x5555,
                cvalue: child_pid as u64,
                status: STATUS_SUCCESS,
                information: JOB_OBJECT_MSG_EXIT_PROCESS as u64,
            }
        );
        assert_eq!(
            pop_msg(&mut h),
            CompletionPacket {
                ckey: 0x5555,
                cvalue: 0,
                status: STATUS_SUCCESS,
                information: JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO as u64,
            }
        );

        // notify_job_completion supports JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS (8).
        let _ = notify_job_completion(
            &h.procs,
            job_idx,
            JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS,
            child_pid,
            &h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.completions,
            &mut h.threads,
        );
        assert_eq!(
            pop_msg(&mut h),
            CompletionPacket {
                ckey: 0x5555,
                cvalue: child_pid as u64,
                status: STATUS_SUCCESS,
                information: JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS as u64,
            }
        );

        // Attaching a new port to a job that already has a running process emits NEW_PROCESS.
        let cj2 = handle_create_job(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &h.ns,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::CreateJob,
                &CreateJobRequest {
                    access: 0x001F_003F,
                    ..Default::default()
                },
                encode_obj_attr(0, 0, &[]),
            ),
        );
        let jh2 = cj2.read_u32(8);
        let _ = handle_assign_job(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::AssignJob,
                &AssignJobRequest {
                    job: jh2,
                    process: crate::standalone::handle::PSEUDO_CURRENT_PROCESS,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(
            handle_set_job_completion_port(
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
                h.parent_tid,
                &encode_req(
                    RequestCode::SetJobCompletionPort,
                    &SetJobCompletionPortRequest {
                        job: jh2,
                        port: port_h,
                        key: 0x7777,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .0
            .error(),
            STATUS_SUCCESS
        );
        assert_eq!(
            pop_msg(&mut h),
            CompletionPacket {
                ckey: 0x7777,
                cvalue: h.parent_pid as u64,
                status: STATUS_SUCCESS,
                information: JOB_OBJECT_MSG_NEW_PROCESS as u64,
            }
        );

        // Clearing completion port releases the job's reference cleanly.
        let refs_before = h.store.get(port_obj).unwrap().ref_count;
        assert_eq!(
            handle_set_job_completion_port(
                &mut h.procs,
                &mut h.threads,
                &mut h.store,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
                h.parent_tid,
                &encode_req(
                    RequestCode::SetJobCompletionPort,
                    &SetJobCompletionPortRequest {
                        job: jh2,
                        port: 0,
                        key: 0,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
            )
            .0
            .error(),
            STATUS_SUCCESS
        );
        assert_eq!(h.store.get(port_obj).unwrap().ref_count, refs_before - 1);
    }

    #[test]
    fn destroy_process_object_detaches_job_and_posts_zero() {
        use crate::protocol::RemoveCompletionRequest;
        use crate::standalone::completion::{IO_COMPLETION_ALL_ACCESS, RemoveCompletionOutcome};

        let mut h = Harness::new();
        let (port_h, _) = h
            .completions
            .create_completion(
                &mut h.store,
                &h.ns,
                &mut h.procs,
                &h.threads,
                &mut h.sync,
                h.parent_tid,
                IO_COMPLETION_ALL_ACCESS,
                0,
                &encode_obj_attr(0, 0, &[]),
            )
            .unwrap();
        let cj = handle_create_job(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &h.ns,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::CreateJob,
                &CreateJobRequest {
                    access: 0x001F_003F,
                    ..Default::default()
                },
                encode_obj_attr(0, 0, &[]),
            ),
        );
        let jh = cj.read_u32(8);
        let job_obj = h.procs.get(h.parent_pid).unwrap().handles.get(jh).unwrap().obj;
        let job_idx = job_idx_from_obj(&h.store, job_obj).unwrap();
        let _ = handle_set_job_completion_port(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::SetJobCompletionPort,
                &SetJobCompletionPortRequest {
                    job: jh,
                    port: port_h,
                    key: 0x1234,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );

        let (_cs, ss) = create_unix_socketpair().unwrap();
        h.procs.get_mut(h.parent_pid).unwrap().push_pending_fd(91, ss);
        let (np, _) = handle_new_process(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::NewProcess,
                &NewProcessRequest {
                    socket_fd: 91,
                    access: PROCESS_ALL_ACCESS,
                    machine: IMAGE_FILE_MACHINE_AMD64,
                    jobs_size: 4,
                    ..Default::default()
                },
                encode_obj_attr(0, 0, &jh.to_ne_bytes()),
            ),
        );
        let info_h = np.read_u32(8);
        let child_pid = np.read_u32(12);
        let child_h = np.read_u32(16);
        assert_eq!(h.procs.get_job(job_idx).unwrap().num_processes, 1);
        assert_eq!(h.procs.get_job(job_idx).unwrap().total_processes, 1);

        // Drain the NEW_PROCESS packet.
        let _ = h
            .completions
            .handle_remove_completion(
                h.parent_tid,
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

        // Close info_h and child_h directly without starting/exiting any thread so
        // destroy_process_object runs with proc.job == Some(job_obj).
        for ch in [info_h, child_h] {
            let obj = h.procs.get_mut(h.parent_pid).unwrap().handles.close(ch).unwrap();
            let _ = release_object_from_handle(
                obj,
                &mut h.store,
                &mut h.procs,
                &mut h.threads,
                &mut h.sync,
                &mut h.select,
                &mut h.tokens,
                &mut h.completions,
            );
        }
        assert!(h.procs.get(child_pid).is_none());
        let job = h.procs.get_job(job_idx).unwrap();
        assert_eq!(job.num_processes, 0);
        assert_eq!(job.total_processes, 0);
        assert!(job.process_list.is_empty());

        let pkt = h
            .completions
            .handle_remove_completion(
                h.parent_tid,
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
        assert_eq!(
            pkt,
            RemoveCompletionOutcome::Immediate(CompletionPacket {
                ckey: 0x1234,
                cvalue: 0,
                status: STATUS_SUCCESS,
                information: JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO as u64,
            })
        );
    }

    #[test]
    fn destroy_removed_object_propagates_handle_dep_wakeups() {
        use crate::protocol::{MAXIMUM_WAIT_OBJECTS, SelectOp, SelectOpWait, SelectOpcode};

        let mut h = Harness::new();
        // Create owner_proc with a job handle that has KILL_ON_JOB_CLOSE.
        let (owner_pid, owner_obj) = h.procs.create_bootstrap_process(
            &mut h.store,
            &mut h.sync,
            &mut h.tokens,
            None,
            IMAGE_FILE_MACHINE_AMD64,
        );
        let cj = handle_create_job(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &h.ns,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::CreateJob,
                &CreateJobRequest {
                    access: 0x001F_003F,
                    ..Default::default()
                },
                encode_obj_attr(0, 0, &[]),
            ),
        );
        let jh = cj.read_u32(8);
        let _ = handle_set_job_limits(
            &mut h.procs,
            &h.threads,
            &h.store,
            h.parent_tid,
            &encode_req(
                RequestCode::SetJobLimits,
                &SetJobLimitsRequest {
                    handle: jh,
                    limit_flags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );

        // Move the sole job handle into owner_proc.
        let job_obj = h.procs.get_mut(h.parent_pid).unwrap().handles.close(jh).unwrap();
        let owner_jh = h
            .procs
            .get_mut(owner_pid)
            .unwrap()
            .handles
            .alloc(job_obj, 0x001F_003F, 0)
            .unwrap();
        assert_ne!(owner_jh, 0);

        // Spawn a running child assigned to the job and wait on child_h from parent_tid.
        let (_cs, ss) = create_unix_socketpair().unwrap();
        h.procs.get_mut(h.parent_pid).unwrap().push_pending_fd(92, ss);
        let (np, _) = handle_new_process(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::NewProcess,
                &NewProcessRequest {
                    socket_fd: 92,
                    access: PROCESS_ALL_ACCESS,
                    machine: IMAGE_FILE_MACHINE_AMD64,
                    ..Default::default()
                },
                encode_obj_attr(0, 0, &[]),
            ),
        );
        let child_pid = np.read_u32(12);
        let child_h = np.read_u32(16);
        let (nt, _) = crate::standalone::thread::handle_new_thread(
            &mut h.procs,
            &mut h.threads,
            &mut h.store,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            h.parent_tid,
            &encode_req(
                RequestCode::NewThread,
                &crate::protocol::NewThreadRequest {
                    process: child_h,
                    access: crate::standalone::thread::THREAD_ALL_ACCESS,
                    request_fd: -1,
                    ..Default::default()
                },
                Vec::new(),
            ),
        );
        assert_eq!(nt.error(), STATUS_SUCCESS);
        let job_idx = job_idx_from_obj(&h.store, job_obj).unwrap();
        let _ = add_job_process(
            &mut h.procs,
            &mut h.store,
            &mut h.threads,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
            job_idx,
            job_obj,
            child_pid,
        )
        .unwrap();

        let mut wait = SelectOpWait {
            op: SelectOpcode::Wait as i32,
            handles: [0; MAXIMUM_WAIT_OBJECTS],
            __pad: 0,
        };
        wait.handles[0] = child_h;
        assert_eq!(
            h.select
                .select_op(
                    h.parent_pid,
                    h.parent_tid,
                    4242,
                    0,
                    crate::protocol::TIMEOUT_INFINITE,
                    &SelectOp { wait },
                    8,
                    0,
                    Default::default(),
                    &mut h.store,
                    &mut h.procs.get_mut(h.parent_pid).unwrap().handles,
                    &mut h.sync,
                    0,
                    0,
                )
                .status,
            STATUS_PENDING
        );

        // Destroying owner_obj directly invokes destroy_removed_object -> handle_deps ->
        // release_object_from_handle(job_obj) -> KILL_ON_JOB_CLOSE -> terminates child_pid ->
        // wakes parent_tid waiting on child_h!
        let wakeups = release_object_ref(
            owner_obj,
            &mut h.store,
            &mut h.procs,
            &mut h.threads,
            &mut h.sync,
            &mut h.select,
            &mut h.tokens,
            &mut h.completions,
        );
        assert!(
            wakeups.iter().any(|w| w.tid == h.parent_tid && w.reply.cookie == 4242),
            "expected wakeup for child waiter from destroy_removed_object handle_deps, got {wakeups:?}"
        );
    }
}
