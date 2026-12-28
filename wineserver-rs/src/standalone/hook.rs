use std::collections::HashMap;

use crate::protocol::{
    GetHookInfoReply, GetHookInfoRequest, RawReply, RawRequest, RemoveHookReply, RemoveHookRequest,
    STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    SetHookReply, SetHookRequest, StartHookChainReply, StartHookChainRequest,
    FinishHookChainReply, FinishHookChainRequest, decode_req, encode_reply,
};
use crate::standalone::mapping::SessionShm;
use crate::standalone::object::{ObjectKind, ObjectStore};
use crate::standalone::process::ProcessTable;
use crate::standalone::shm::{NB_HOOKS, USER_HOOK};
use crate::standalone::thread::ThreadTable;
use crate::standalone::user::{UserHandleTable, UserObjectRef};
use crate::standalone::winstation::{DesktopId, WinStaEngine};

pub const WH_MINHOOK: i32 = -1;
pub const WH_GETMESSAGE: i32 = 3;
pub const WH_KEYBOARD_LL: i32 = 13;
pub const WH_MOUSE_LL: i32 = 14;
pub const WH_MAXHOOK: i32 = 14;
pub const WH_WINEVENT: i32 = WH_MAXHOOK + 1;

pub const WINEVENT_OUTOFCONTEXT: i32 = 0x0;
pub const WINEVENT_SKIPOWNTHREAD: i32 = 0x1;
pub const WINEVENT_SKIPOWNPROCESS: i32 = 0x2;
pub const WINEVENT_INCONTEXT: i32 = 0x4;

pub const EVENT_MIN: i32 = 0x0000_0001;
pub const EVENT_MAX: i32 = 0x7FFF_FFFF;

pub const DESKTOP_HOOKCONTROL: u32 = 0x0008;
pub const STATUS_INVALID_CID: u32 = 0xC000_000B;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct HookCountUpdate {
    pub desktop_id: DesktopId,
    pub target_tid: Option<u32>,
    pub hook_index: usize,
    pub delta: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinEventPost {
    pub owner_tid: u32,
    pub event: i32,
    pub window: u32,
    pub object_id: i32,
    pub child_id: i32,
    pub proc_addr: u64,
    pub module: Vec<u8>,
    pub hook_handle: u32,
}

struct Hook {
    id: u32,
    handle: u32,
    desktop_id: DesktopId,
    process: Option<u32>,
    thread: Option<u32>,
    owner: u32,
    owner_pid: u32,
    target_pid: Option<u32>,
    is_global: bool,
    index: usize,
    event_min: i32,
    event_max: i32,
    flags: i32,
    proc_addr: u64,
    unicode: i32,
    module: Vec<u8>,
}

struct HookTable {
    hooks: [Vec<u32>; NB_HOOKS],
    counts: [u32; NB_HOOKS],
}

impl HookTable {
    fn new() -> Self {
        Self {
            hooks: std::array::from_fn(|_| Vec::new()),
            counts: [0; NB_HOOKS],
        }
    }

    fn is_empty(&self) -> bool {
        self.hooks.iter().all(Vec::is_empty) && self.counts.iter().all(|&c| c == 0)
    }
}

pub struct HookEngine {
    hooks: HashMap<u32, Hook>,
    next_hook_id: u32,
    global_tables: HashMap<DesktopId, HookTable>,
    local_tables: HashMap<u32, HookTable>,
}

impl Default for HookEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn err_reply(status: u32) -> RawReply {
    let mut reply = RawReply::zeroed();
    reply.set_error(status);
    reply
}

fn hook_index_of(id: i32) -> Option<usize> {
    if !(WH_MINHOOK..=WH_WINEVENT).contains(&id) {
        return None;
    }
    Some((id - WH_MINHOOK) as usize)
}

fn run_hook_in_thread(hook: &Hook, tid: u32, pid: u32) -> bool {
    if let Some(hp) = hook.process
        && hp != pid
    {
        return false;
    }
    if (hook.flags & WINEVENT_SKIPOWNPROCESS) != 0 && hook.process == Some(pid) {
        return false;
    }
    if let Some(ht) = hook.thread
        && ht != tid
    {
        return false;
    }
    !((hook.flags & WINEVENT_SKIPOWNTHREAD) != 0 && hook.thread == Some(tid))
}

fn run_hook_in_owner_thread(hook: &Hook, current_tid: u32) -> bool {
    let hook_id = hook.index as i32 + WH_MINHOOK;
    if hook_id == WH_MOUSE_LL || hook_id == WH_KEYBOARD_LL {
        return hook.owner != current_tid;
    }
    false
}

fn run_hook_in_current_thread(
    hook: &Hook,
    current_tid: u32,
    current_pid: u32,
    procs: &ProcessTable,
) -> bool {
    if !run_hook_in_thread(hook, current_tid, current_pid) {
        return false;
    }
    // Don't run low-level hooks in processes suspended for debugging.
    if run_hook_in_owner_thread(hook, current_tid)
        && procs.get(hook.owner_pid).is_some_and(|p| p.suspend != 0)
    {
        return false;
    }
    true
}

fn get_thread_desktop_with_access(
    procs: &ProcessTable,
    threads: &ThreadTable,
    store: &ObjectStore,
    current_tid: u32,
    required_access: u32,
) -> Result<DesktopId, u32> {
    let thr = threads.get(current_tid).ok_or(STATUS_INVALID_HANDLE)?;
    if thr.desktop_handle == 0 {
        return Err(STATUS_INVALID_HANDLE);
    }
    let proc = procs.get(thr.pid).ok_or(STATUS_INVALID_HANDLE)?;
    let entry = proc
        .handles
        .get(thr.desktop_handle)
        .ok_or(STATUS_INVALID_HANDLE)?;
    if required_access != 0 && (entry.access & required_access) != required_access {
        return Err(STATUS_ACCESS_DENIED);
    }
    match store.get(entry.obj).map(|h| &h.kind) {
        Some(ObjectKind::Desktop(id)) => Ok(DesktopId(*id)),
        _ => Err(STATUS_INVALID_HANDLE),
    }
}

fn collect_hook_count_updates(
    hook: &Hook,
    winsta: &WinStaEngine,
    threads: &ThreadTable,
    delta: i32,
    updates: &mut Vec<HookCountUpdate>,
) {
    if !hook.is_global {
        if let Some(target_tid) = hook.thread {
            updates.push(HookCountUpdate {
                desktop_id: hook.desktop_id,
                target_tid: Some(target_tid),
                hook_index: hook.index,
                delta,
            });
        }
        return;
    }

    let Some(desktop) = winsta.get_desktop(hook.desktop_id) else {
        return;
    };
    for &tid in &desktop.threads {
        let Some(thr) = threads.get(tid) else {
            continue;
        };
        if !run_hook_in_thread(hook, tid, thr.pid) {
            continue;
        }
        updates.push(HookCountUpdate {
            desktop_id: hook.desktop_id,
            target_tid: Some(tid),
            hook_index: hook.index,
            delta,
        });
    }
}

impl HookEngine {
    pub fn new() -> Self {
        Self {
            hooks: HashMap::new(),
            next_hook_id: 1,
            global_tables: HashMap::new(),
            local_tables: HashMap::new(),
        }
    }

    pub fn hooks_count_for_thread(
        &self,
        desktop_id: DesktopId,
        tid: u32,
        pid: u32,
    ) -> [i32; NB_HOOKS] {
        let mut counts = [0i32; NB_HOOKS];
        if let Some(local) = self.local_tables.get(&tid) {
            for (idx, chain) in local.hooks.iter().enumerate() {
                for &hid in chain {
                    if let Some(hook) = self.hooks.get(&hid)
                        && hook.proc_addr != 0
                        && hook.desktop_id == desktop_id
                    {
                        counts[idx] += 1;
                    }
                }
            }
        }
        if let Some(global) = self.global_tables.get(&desktop_id) {
            for (idx, chain) in global.hooks.iter().enumerate() {
                for &hid in chain {
                    if let Some(hook) = self.hooks.get(&hid)
                        && hook.proc_addr != 0
                        && run_hook_in_thread(hook, tid, pid)
                    {
                        counts[idx] += 1;
                    }
                }
            }
        }
        counts
    }

    /// Returns the owner tid of the first valid global hook matching `id`, if any.
    pub fn get_first_global_hook(
        &self,
        desktop_id: DesktopId,
        id: i32,
        current_tid: u32,
        current_pid: u32,
        procs: &ProcessTable,
    ) -> Option<u32> {
        let index = hook_index_of(id)?;
        let table = self.global_tables.get(&desktop_id)?;
        for &hid in &table.hooks[index] {
            let Some(hook) = self.hooks.get(&hid) else {
                continue;
            };
            if hook.proc_addr != 0
                && run_hook_in_current_thread(hook, current_tid, current_pid, procs)
                && EVENT_MIN >= hook.event_min
                && EVENT_MIN <= hook.event_max
                && (hook.flags & WINEVENT_INCONTEXT) != 0
            {
                return Some(hook.owner);
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_chain_from(
        &self,
        chain: &[u32],
        start_pos: usize,
        current_tid: u32,
        current_pid: u32,
        procs: &ProcessTable,
        event: i32,
        win: u32,
        object_id: i32,
        child_id: i32,
        posts: &mut Vec<WinEventPost>,
    ) -> Option<u32> {
        for &hid in chain.iter().skip(start_pos) {
            let Some(hook) = self.hooks.get(&hid) else {
                continue;
            };
            if hook.proc_addr == 0 {
                continue;
            }
            if !run_hook_in_current_thread(hook, current_tid, current_pid, procs) {
                continue;
            }
            if event < hook.event_min || event > hook.event_max {
                continue;
            }
            if (hook.flags & WINEVENT_INCONTEXT) != 0 {
                return Some(hid);
            }
            if hook.index as i32 + WH_MINHOOK == WH_WINEVENT {
                posts.push(WinEventPost {
                    owner_tid: hook.owner,
                    event,
                    window: win,
                    object_id,
                    child_id,
                    proc_addr: hook.proc_addr,
                    module: hook.module.clone(),
                    hook_handle: hook.handle,
                });
            }
        }
        None
    }

    fn table_count(&self, hook: &Hook) -> u32 {
        if hook.is_global {
            self.global_tables
                .get(&hook.desktop_id)
                .map_or(0, |t| t.counts[hook.index])
        } else if let Some(tid) = hook.thread {
            self.local_tables
                .get(&tid)
                .map_or(0, |t| t.counts[hook.index])
        } else {
            0
        }
    }

    fn free_hook(
        &mut self,
        hook_id: u32,
        winsta: &WinStaEngine,
        threads: &mut ThreadTable,
        user_handles: &mut UserHandleTable,
        sess: &SessionShm,
    ) {
        let Some(hook) = self.hooks.remove(&hook_id) else {
            return;
        };
        let _ = user_handles.free(sess, hook.handle);
        if let Some(target_tid) = hook.thread {
            winsta.remove_thread_desktop_user(threads, target_tid);
        }
        if hook.is_global {
            if let Some(table) = self.global_tables.get_mut(&hook.desktop_id) {
                table.hooks[hook.index].retain(|&id| id != hook_id);
                if table.is_empty() {
                    self.global_tables.remove(&hook.desktop_id);
                }
            }
        } else if let Some(tid) = hook.thread
            && let Some(table) = self.local_tables.get_mut(&tid)
        {
            table.hooks[hook.index].retain(|&id| id != hook_id);
            if table.is_empty() {
                self.local_tables.remove(&tid);
            }
        }
    }

    fn remove_hook_by_id(
        &mut self,
        hook_id: u32,
        winsta: &WinStaEngine,
        threads: &mut ThreadTable,
        user_handles: &mut UserHandleTable,
        sess: &SessionShm,
        updates: &mut Vec<HookCountUpdate>,
    ) {
        let Some(hook) = self.hooks.get(&hook_id) else {
            return;
        };
        if hook.proc_addr == 0 {
            return; // already marked removed mid-chain
        }
        collect_hook_count_updates(hook, winsta, threads, -1, updates);
        let in_use = self.table_count(hook) > 0;
        if in_use {
            if let Some(h) = self.hooks.get_mut(&hook_id) {
                h.proc_addr = 0;
            }
        } else {
            self.free_hook(hook_id, winsta, threads, user_handles, sess);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn release_chain_in_table(
        &mut self,
        is_global: bool,
        desktop_id: DesktopId,
        tid: u32,
        index: usize,
        winsta: &WinStaEngine,
        threads: &mut ThreadTable,
        user_handles: &mut UserHandleTable,
        sess: &SessionShm,
    ) -> Result<(), u32> {
        let (table_exists, dropped_to_zero, to_free) = {
            let table_opt = if is_global {
                self.global_tables.get_mut(&desktop_id)
            } else {
                self.local_tables.get_mut(&tid)
            };
            let Some(table) = table_opt else {
                return Ok(());
            };
            if table.counts[index] == 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            table.counts[index] -= 1;
            if table.counts[index] == 0 {
                let ids: Vec<u32> = table.hooks[index]
                    .iter()
                    .copied()
                    .filter(|hid| self.hooks.get(hid).is_some_and(|h| h.proc_addr == 0))
                    .collect();
                (true, true, ids)
            } else {
                (true, false, Vec::new())
            }
        };
        if table_exists && dropped_to_zero {
            for hid in to_free {
                self.free_hook(hid, winsta, threads, user_handles, sess);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn remove_thread_hooks(
        &mut self,
        tid: u32,
        winsta: &WinStaEngine,
        threads: &mut ThreadTable,
        store: &ObjectStore,
        user_handles: &mut UserHandleTable,
        sess: &SessionShm,
    ) -> Vec<HookCountUpdate> {
        let desktop_id = winsta.get_thread_desktop_id(threads, store, tid);
        let mut updates = Vec::new();

        // Force-destroy the exiting thread's own local hook table (mirroring
        // Wine C `hook_table_destroy` at server/hook.c:295-304) so active chains
        // on a terminating thread cannot leak hooks, user handles, or desktop_users.
        if let Some(local) = self.local_tables.remove(&tid) {
            for chain in local.hooks {
                for hid in chain {
                    if let Some(hook) = self.hooks.get(&hid)
                        && hook.proc_addr != 0
                    {
                        collect_hook_count_updates(hook, winsta, threads, -1, &mut updates);
                    }
                    self.free_hook(hid, winsta, threads, user_handles, sess);
                }
            }
        }

        let mut to_remove = Vec::new();
        if let Some(did) = desktop_id
            && let Some(global) = self.global_tables.get(&did)
        {
            for chain in &global.hooks {
                for &hid in chain {
                    if let Some(hook) = self.hooks.get(&hid)
                        && (hook.thread == Some(tid) || hook.owner == tid)
                    {
                        to_remove.push(hid);
                    }
                }
            }
        }
        for local in self.local_tables.values() {
            for chain in &local.hooks {
                for &hid in chain {
                    if let Some(hook) = self.hooks.get(&hid)
                        && (hook.thread == Some(tid) || hook.owner == tid)
                    {
                        to_remove.push(hid);
                    }
                }
            }
        }
        for hid in to_remove {
            self.remove_hook_by_id(hid, winsta, threads, user_handles, sess, &mut updates);
        }
        updates
    }

    pub fn remove_process_hooks(
        &mut self,
        pid: u32,
        winsta: &WinStaEngine,
        threads: &mut ThreadTable,
        user_handles: &mut UserHandleTable,
        sess: &SessionShm,
    ) -> Vec<HookCountUpdate> {
        let to_remove: Vec<u32> = self
            .hooks
            .values()
            .filter(|h| h.process == Some(pid) || h.owner_pid == pid || h.target_pid == Some(pid))
            .map(|h| h.id)
            .collect();
        let mut updates = Vec::new();
        for hid in to_remove {
            self.remove_hook_by_id(hid, winsta, threads, user_handles, sess, &mut updates);
        }
        updates
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_hook(
        &mut self,
        current_tid: u32,
        winsta: &WinStaEngine,
        procs: &ProcessTable,
        threads: &mut ThreadTable,
        store: &ObjectStore,
        user_handles: &mut UserHandleTable,
        sess: &SessionShm,
        req: &RawRequest,
    ) -> (RawReply, Vec<HookCountUpdate>) {
        let parsed: SetHookRequest = decode_req(req);
        let Some(index) = hook_index_of(parsed.id) else {
            return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
        };
        if parsed.proc == 0 {
            return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
        }
        let desktop_id = match get_thread_desktop_with_access(
            procs,
            threads,
            store,
            current_tid,
            DESKTOP_HOOKCONTROL,
        ) {
            Ok(id) => id,
            Err(st) => return (err_reply(st), Vec::new()),
        };
        let current_pid = match threads.get(current_tid) {
            Some(t) => t.pid,
            None => return (err_reply(STATUS_INVALID_HANDLE), Vec::new()),
        };

        let process = if parsed.pid != 0 {
            if procs.get(parsed.pid).is_none() {
                return (err_reply(STATUS_INVALID_CID), Vec::new());
            }
            Some(parsed.pid)
        } else {
            None
        };

        let (thread, target_pid) = if parsed.tid != 0 {
            let Some(thr) = threads.get(parsed.tid) else {
                return (err_reply(STATUS_INVALID_CID), Vec::new());
            };
            if let Some(p) = process
                && p != thr.pid
            {
                return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
            }
            (Some(parsed.tid), Some(thr.pid))
        } else {
            (None, None)
        };

        let (is_global, module) = if parsed.id == WH_KEYBOARD_LL || parsed.id == WH_MOUSE_LL {
            // Low-level hardware hooks are always global and have no module.
            if thread.is_some() {
                return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
            }
            (true, Vec::new())
        } else if thread.is_none() {
            // Out-of-context hooks do not need a module handle.
            if req.data.is_empty() && (parsed.flags & WINEVENT_INCONTEXT) != 0 {
                return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
            }
            (true, req.data.clone())
        } else {
            // Module is optional only if hook is in current process.
            if req.data.is_empty() && target_pid != Some(current_pid) {
                return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
            }
            (false, req.data.clone())
        };

        let hook_id = self.next_hook_id;
        let Some(handle) = user_handles.alloc(
            sess,
            UserObjectRef::Hook(hook_id),
            USER_HOOK,
            current_tid,
            current_pid,
            None,
        ) else {
            return (err_reply(STATUS_INVALID_HANDLE), Vec::new());
        };
        self.next_hook_id = self.next_hook_id.wrapping_add(1).max(1);

        let hook = Hook {
            id: hook_id,
            handle,
            desktop_id,
            process,
            thread,
            owner: current_tid,
            owner_pid: current_pid,
            target_pid,
            is_global,
            index,
            event_min: parsed.event_min,
            event_max: parsed.event_max,
            flags: parsed.flags,
            proc_addr: parsed.proc,
            unicode: parsed.unicode,
            module,
        };

        if let Some(target_tid) = thread {
            winsta.add_thread_desktop_user(threads, target_tid);
        }

        let mut updates = Vec::new();
        collect_hook_count_updates(&hook, winsta, threads, 1, &mut updates);

        if is_global {
            self.global_tables
                .entry(desktop_id)
                .or_insert_with(HookTable::new)
                .hooks[index]
                .insert(0, hook_id);
        } else if let Some(target_tid) = thread {
            self.local_tables
                .entry(target_tid)
                .or_insert_with(HookTable::new)
                .hooks[index]
                .insert(0, hook_id);
        }

        self.hooks.insert(hook_id, hook);
        let reply = encode_reply(
            &SetHookReply {
                handle,
                ..Default::default()
            },
            Vec::new(),
        );
        (reply, updates)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_remove_hook(
        &mut self,
        current_tid: u32,
        winsta: &WinStaEngine,
        threads: &mut ThreadTable,
        user_handles: &mut UserHandleTable,
        sess: &SessionShm,
        req: &RawRequest,
    ) -> (RawReply, Vec<HookCountUpdate>) {
        let parsed: RemoveHookRequest = decode_req(req);
        let hook_id = if parsed.handle != 0 {
            match user_handles.get(parsed.handle) {
                Some((_, UserObjectRef::Hook(id), USER_HOOK)) if self.hooks.contains_key(&id) => id,
                _ => return (err_reply(STATUS_INVALID_HANDLE), Vec::new()),
            }
        } else {
            let Some(index) = hook_index_of(parsed.id) else {
                return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
            };
            if parsed.proc == 0 {
                return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
            }
            let found = self.local_tables.get(&current_tid).and_then(|table| {
                table.hooks[index]
                    .iter()
                    .copied()
                    .find(|hid| self.hooks.get(hid).is_some_and(|h| h.proc_addr == parsed.proc))
            });
            match found {
                Some(id) => id,
                None => return (err_reply(STATUS_INVALID_PARAMETER), Vec::new()),
            }
        };

        let mut updates = Vec::new();
        self.remove_hook_by_id(hook_id, winsta, threads, user_handles, sess, &mut updates);
        (encode_reply(&RemoveHookReply::default(), Vec::new()), updates)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_start_hook_chain(
        &mut self,
        current_tid: u32,
        winsta: &WinStaEngine,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
        req: &RawRequest,
    ) -> (RawReply, Vec<WinEventPost>) {
        let parsed: StartHookChainRequest = decode_req(req);
        let Some(index) = hook_index_of(parsed.id) else {
            return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
        };
        let current_pid = match threads.get(current_tid) {
            Some(t) => t.pid,
            None => return (err_reply(STATUS_INVALID_HANDLE), Vec::new()),
        };
        let desktop_id = winsta.get_thread_desktop_id(threads, store, current_tid);
        let mut posts = Vec::new();

        let mut found = None;
        if let Some(local) = self.local_tables.get(&current_tid) {
            found = self.scan_chain_from(
                &local.hooks[index],
                0,
                current_tid,
                current_pid,
                procs,
                parsed.event,
                parsed.window,
                parsed.object_id,
                parsed.child_id,
                &mut posts,
            );
        }
        if found.is_none()
            && let Some(did) = desktop_id
            && let Some(global) = self.global_tables.get(&did)
        {
            found = self.scan_chain_from(
                &global.hooks[index],
                0,
                current_tid,
                current_pid,
                procs,
                parsed.event,
                parsed.window,
                parsed.object_id,
                parsed.child_id,
                &mut posts,
            );
        }

        let Some(hook_id) = found else {
            return (encode_reply(&StartHookChainReply::default(), Vec::new()), posts);
        };

        let hook = &self.hooks[&hook_id];
        let (pid, tid) = if run_hook_in_owner_thread(hook, current_tid) {
            (hook.owner_pid, hook.owner)
        } else {
            (0, 0)
        };
        let proc_addr = hook.proc_addr;
        let handle = hook.handle;
        let unicode = hook.unicode;
        let module = hook.module.clone();
        let hook_index = hook.index;

        if let Some(local) = self.local_tables.get_mut(&current_tid) {
            local.counts[hook_index] += 1;
        }
        if let Some(did) = desktop_id
            && let Some(global) = self.global_tables.get_mut(&did)
        {
            global.counts[hook_index] += 1;
        }

        let max_size = req.reply_max_size() as usize;
        if module.len() > max_size {
            let mut reply = encode_reply(
                &StartHookChainReply {
                    handle,
                    pid,
                    tid,
                    unicode,
                    proc: proc_addr,
                    ..Default::default()
                },
                Vec::new(),
            );
            reply.set_error(STATUS_BUFFER_OVERFLOW);
            return (reply, posts);
        }

        let reply = encode_reply(
            &StartHookChainReply {
                handle,
                pid,
                tid,
                unicode,
                proc: proc_addr,
                ..Default::default()
            },
            module,
        );
        (reply, posts)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_finish_hook_chain(
        &mut self,
        current_tid: u32,
        winsta: &WinStaEngine,
        threads: &mut ThreadTable,
        store: &ObjectStore,
        user_handles: &mut UserHandleTable,
        sess: &SessionShm,
        req: &RawRequest,
    ) -> RawReply {
        let parsed: FinishHookChainRequest = decode_req(req);
        let Some(index) = hook_index_of(parsed.id) else {
            return err_reply(STATUS_INVALID_PARAMETER);
        };
        let desktop_id = winsta.get_thread_desktop_id(threads, store, current_tid);

        let mut err = None;
        if let Err(st) = self.release_chain_in_table(
            false,
            DesktopId(0),
            current_tid,
            index,
            winsta,
            threads,
            user_handles,
            sess,
        ) {
            err = Some(st);
        }
        if let Some(did) = desktop_id
            && let Err(st) = self.release_chain_in_table(
                true,
                did,
                current_tid,
                index,
                winsta,
                threads,
                user_handles,
                sess,
            )
        {
            err = Some(st);
        }

        match err {
            Some(st) => err_reply(st),
            None => encode_reply(&FinishHookChainReply::default(), Vec::new()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_hook_info(
        &self,
        current_tid: u32,
        winsta: &WinStaEngine,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
        user_handles: &UserHandleTable,
        req: &RawRequest,
    ) -> (RawReply, Vec<WinEventPost>) {
        let parsed: GetHookInfoRequest = decode_req(req);
        let Some(start_hook) = (match user_handles.get(parsed.handle) {
            Some((_, UserObjectRef::Hook(id), USER_HOOK)) => self.hooks.get(&id),
            _ => None,
        }) else {
            return (err_reply(STATUS_INVALID_HANDLE), Vec::new());
        };
        if let Some(ht) = start_hook.thread
            && ht != current_tid
        {
            return (err_reply(STATUS_INVALID_HANDLE), Vec::new());
        }
        let current_pid = match threads.get(current_tid) {
            Some(t) => t.pid,
            None => return (err_reply(STATUS_INVALID_HANDLE), Vec::new()),
        };

        let mut posts = Vec::new();
        let hook = if parsed.get_next != 0 {
            let mut next_id = None;
            let table_opt = if start_hook.is_global {
                self.global_tables.get(&start_hook.desktop_id)
            } else {
                start_hook.thread.and_then(|t| self.local_tables.get(&t))
            };
            if let Some(table) = table_opt {
                let chain = &table.hooks[start_hook.index];
                if let Some(pos) = chain.iter().position(|&id| id == start_hook.id) {
                    next_id = self.scan_chain_from(
                        chain,
                        pos + 1,
                        current_tid,
                        current_pid,
                        procs,
                        parsed.event,
                        parsed.window,
                        parsed.object_id,
                        parsed.child_id,
                        &mut posts,
                    );
                }
            }
            if next_id.is_none()
                && !start_hook.is_global
                && let Some(did) = winsta.get_thread_desktop_id(threads, store, current_tid)
                && let Some(global) = self.global_tables.get(&did)
            {
                next_id = self.scan_chain_from(
                    &global.hooks[start_hook.index],
                    0,
                    current_tid,
                    current_pid,
                    procs,
                    parsed.event,
                    parsed.window,
                    parsed.object_id,
                    parsed.child_id,
                    &mut posts,
                );
            }
            let Some(nid) = next_id else {
                return (encode_reply(&GetHookInfoReply::default(), Vec::new()), posts);
            };
            &self.hooks[&nid]
        } else {
            start_hook
        };

        let (pid, tid) = if run_hook_in_owner_thread(hook, current_tid) {
            (hook.owner_pid, hook.owner)
        } else {
            (0, 0)
        };
        let max_len = (req.reply_max_size() as usize).min(hook.module.len());
        let data = hook.module[..max_len].to_vec();
        let reply = encode_reply(
            &GetHookInfoReply {
                handle: hook.handle,
                id: hook.index as i32 + WH_MINHOOK,
                pid,
                tid,
                proc: hook.proc_addr,
                unicode: hook.unicode,
                ..Default::default()
            },
            data,
        );
        (reply, posts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        CreateDesktopReply, CreateDesktopRequest, CreateWinstationReply, CreateWinstationRequest,
        FinishHookChainRequest, GetHookInfoReply, GetHookInfoRequest, IMAGE_FILE_MACHINE_AMD64,
        RemoveHookRequest, RequestCode, STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE,
        STATUS_INVALID_PARAMETER, STATUS_SUCCESS, SetHookReply, SetHookRequest,
        SetProcessWinstationRequest, SetThreadDesktopRequest, StartHookChainReply,
        StartHookChainRequest, decode_req, encode_reply,
    };
    use crate::standalone::atom::AtomTables;
    use crate::standalone::fd::FdCore;
    use crate::standalone::mapping::MappingEngine;
    use crate::standalone::namespace::Namespace;
    use crate::standalone::shm::USER_HOOK;
    use crate::standalone::sync::SyncEngine;
    use crate::standalone::token::TokenStore;

    fn utf16_vec(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn utf16_bytes(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
    }

    fn make_req<T: Copy>(code: RequestCode, body: &T, data: Vec<u8>, reply_max: u32) -> RawRequest {
        let encoded = encode_reply(body, Vec::new());
        let mut req = RawRequest::zeroed();
        req.fixed = encoded.fixed;
        req.write_i32(0, code as i32);
        req.write_u32(4, data.len() as u32);
        req.write_u32(8, reply_max);
        req.data = data;
        req
    }

    fn decode_reply_fixed<T: Copy>(reply: &RawReply) -> T {
        decode_req(&RawRequest {
            fixed: reply.fixed,
            data: Vec::new(),
        })
    }

    struct Env {
        _tmp: tempfile::TempDir,
        _mappings: MappingEngine,
        sess: SessionShm,
        store: ObjectStore,
        sync: SyncEngine,
        tokens: TokenStore,
        procs: ProcessTable,
        threads: ThreadTable,
        winsta: WinStaEngine,
        user_handles: UserHandleTable,
        hooks: HookEngine,
        pid: u32,
        tid: u32,
        desk_handle: u32,
        desktop_id: DesktopId,
    }

    impl Env {
        fn new() -> Self {
            let tmp = tempfile::tempdir().expect("tempdir");
            let mut mappings = MappingEngine::new(tmp.path().to_path_buf());
            let mut fd_core = FdCore::new();
            let mut store = ObjectStore::new();
            let registry = crate::registry::Registry::new_empty();
            let ns = Namespace::init(&mut store, &registry);
            let mut sync = SyncEngine::detect(0, true, true);
            let mut tokens = TokenStore::new();
            let (_obj, mut sess) = SessionShm::create_session_mapping(
                tmp.path(),
                &mut mappings,
                &mut fd_core,
                &mut store,
                &ns,
                &mut sync,
            )
            .expect("create session mapping");

            let mut procs = ProcessTable::new(IMAGE_FILE_MACHINE_AMD64);
            let mut threads = ThreadTable::new();
            let (pid, _proc_obj) = procs.create_bootstrap_process(
                &mut store,
                &mut sync,
                &mut tokens,
                None,
                IMAGE_FILE_MACHINE_AMD64,
            );
            let (tid, _thr_obj) = threads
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
                .expect("create bootstrap thread");

            let mut atoms = AtomTables::new();
            let mut winsta = WinStaEngine::new();
            let ws_dir_path = utf16_vec(r"\Sessions\1\Windows\WindowStations");
            let ws_dir = ns
                .resolve_path(&store, None, &ws_dir_path, true, false)
                .expect("WindowStations dir")
                .object;
            store.grab(ws_dir);
            let ws_dir_h = procs
                .get_mut(pid)
                .unwrap()
                .handles
                .alloc(ws_dir, 0x000F_000F, 0)
                .expect("dir handle");

            let ws_rep = winsta.handle_create_winstation(
                &mut procs,
                &threads,
                &mut store,
                &ns,
                &mut atoms,
                tid,
                &make_req(
                    RequestCode::CreateWinstation,
                    &CreateWinstationRequest {
                        access: 0x000F_037F,
                        rootdir: ws_dir_h,
                        ..Default::default()
                    },
                    utf16_bytes("WinSta0"),
                    0,
                ),
            );
            assert_eq!(ws_rep.error(), STATUS_SUCCESS);
            let ws_h = decode_reply_fixed::<CreateWinstationReply>(&ws_rep).handle;
            let set_ws = winsta.handle_set_process_winstation(
                &mut procs,
                &threads,
                &store,
                tid,
                &make_req(
                    RequestCode::SetProcessWinstation,
                    &SetProcessWinstationRequest {
                        handle: ws_h,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ),
            );
            assert_eq!(set_ws.error(), STATUS_SUCCESS);

            let desk_rep = winsta.handle_create_desktop(
                &mut procs,
                &threads,
                &mut store,
                &mut sess,
                &mut mappings,
                &ns,
                tid,
                &make_req(
                    RequestCode::CreateDesktop,
                    &CreateDesktopRequest {
                        access: 0x000F_01FF,
                        ..Default::default()
                    },
                    utf16_bytes("Default"),
                    0,
                ),
            );
            assert_eq!(desk_rep.error(), STATUS_SUCCESS);
            let desk_handle = decode_reply_fixed::<CreateDesktopReply>(&desk_rep).handle;
            let set_desk = winsta.handle_set_thread_desktop(
                &mut procs,
                &mut threads,
                &store,
                tid,
                &make_req(
                    RequestCode::SetThreadDesktop,
                    &SetThreadDesktopRequest {
                        handle: desk_handle,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ),
            );
            assert_eq!(set_desk.error(), STATUS_SUCCESS);
            let desktop_id = winsta
                .get_thread_desktop_id(&threads, &store, tid)
                .expect("desktop id");

            Self {
                _tmp: tmp,
                _mappings: mappings,
                sess,
                store,
                sync,
                tokens,
                procs,
                threads,
                winsta,
                user_handles: UserHandleTable::new(),
                hooks: HookEngine::new(),
                pid,
                tid,
                desk_handle,
                desktop_id,
            }
        }

        fn spawn_second_process_and_thread(&mut self, desk_access: u32) -> (u32, u32) {
            let (pid2, _pobj) = self.procs.create_bootstrap_process(
                &mut self.store,
                &mut self.sync,
                &mut self.tokens,
                None,
                IMAGE_FILE_MACHINE_AMD64,
            );
            let (tid2, _tobj) = self
                .threads
                .create_bootstrap_thread(
                    &mut self.procs,
                    &mut self.store,
                    &mut self.sync,
                    pid2,
                    None,
                    false,
                    false,
                    false,
                )
                .expect("create second thread");
            let ws_obj = self
                .procs
                .get(self.pid)
                .unwrap()
                .winstation
                .expect("winstation obj");
            self.store.grab(ws_obj);
            let ws_h2 = self
                .procs
                .get_mut(pid2)
                .unwrap()
                .handles
                .alloc(ws_obj, 0x000F_037F, 0)
                .expect("alloc winsta handle");
            let p2 = self.procs.get_mut(pid2).unwrap();
            p2.winstation = Some(ws_obj);
            p2.winstation_handle = ws_h2;
            let desk_obj = self
                .winsta
                .get_desktop(self.desktop_id)
                .expect("desktop")
                .obj;
            self.store.grab(desk_obj);
            let dh2 = self
                .procs
                .get_mut(pid2)
                .unwrap()
                .handles
                .alloc(desk_obj, desk_access, 0)
                .expect("alloc desk handle");
            let rep = self.winsta.handle_set_thread_desktop(
                &mut self.procs,
                &mut self.threads,
                &self.store,
                tid2,
                &make_req(
                    RequestCode::SetThreadDesktop,
                    &SetThreadDesktopRequest {
                        handle: dh2,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ),
            );
            assert_eq!(rep.error(), STATUS_SUCCESS);
            (pid2, tid2)
        }
    }

    #[test]
    fn global_and_local_hook_chain_counts_and_removal() {
        let mut env = Env::new();
        let (pid2, tid2) = env.spawn_second_process_and_thread(0x000F_01FF);
        let mod_bytes = utf16_bytes("hook.dll");

        // 1. Install global WH_KEYBOARD_LL (always global, no module allowed/needed).
        let (rep_ll, upd_ll) = env.hooks.handle_set_hook(
            env.tid,
            &env.winsta,
            &env.procs,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::SetHook,
                &SetHookRequest {
                    id: WH_KEYBOARD_LL,
                    pid: 0,
                    tid: 0,
                    event_min: EVENT_MIN,
                    event_max: EVENT_MAX,
                    proc: 0x1000,
                    flags: WINEVENT_INCONTEXT,
                    unicode: 1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rep_ll.error(), STATUS_SUCCESS);
        let h_ll = decode_reply_fixed::<SetHookReply>(&rep_ll).handle;
        assert_eq!(env.user_handles.get(h_ll).unwrap().2, USER_HOOK);
        let ll_idx = (WH_KEYBOARD_LL - WH_MINHOOK) as usize;
        assert!(upd_ll.contains(&HookCountUpdate {
            desktop_id: env.desktop_id,
            target_tid: Some(env.tid),
            hook_index: ll_idx,
            delta: 1,
        }));
        assert!(upd_ll.contains(&HookCountUpdate {
            desktop_id: env.desktop_id,
            target_tid: Some(tid2),
            hook_index: ll_idx,
            delta: 1,
        }));

        // 2. Install two local WH_GETMESSAGE hooks (H1 then H2 -> LIFO order [H2, H1]).
        let gm_idx = (WH_GETMESSAGE - WH_MINHOOK) as usize;
        let (rep_gm1, upd_gm1) = env.hooks.handle_set_hook(
            env.tid,
            &env.winsta,
            &env.procs,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::SetHook,
                &SetHookRequest {
                    id: WH_GETMESSAGE,
                    pid: 0,
                    tid: env.tid,
                    event_min: EVENT_MIN,
                    event_max: EVENT_MAX,
                    proc: 0x2001,
                    flags: WINEVENT_INCONTEXT,
                    unicode: 1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rep_gm1.error(), STATUS_SUCCESS);
        let h_gm1 = decode_reply_fixed::<SetHookReply>(&rep_gm1).handle;
        assert_eq!(
            upd_gm1,
            vec![HookCountUpdate {
                desktop_id: env.desktop_id,
                target_tid: Some(env.tid),
                hook_index: gm_idx,
                delta: 1,
            }]
        );
        assert_eq!(env.threads.get(env.tid).unwrap().desktop_users, 1);

        let (rep_gm2, _) = env.hooks.handle_set_hook(
            env.tid,
            &env.winsta,
            &env.procs,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::SetHook,
                &SetHookRequest {
                    id: WH_GETMESSAGE,
                    pid: 0,
                    tid: env.tid,
                    event_min: EVENT_MIN,
                    event_max: EVENT_MAX,
                    proc: 0x2002,
                    flags: WINEVENT_INCONTEXT,
                    unicode: 0,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rep_gm2.error(), STATUS_SUCCESS);
        let h_gm2 = decode_reply_fixed::<SetHookReply>(&rep_gm2).handle;
        assert_eq!(env.threads.get(env.tid).unwrap().desktop_users, 2);

        // 3. Install global out-of-context WH_WINEVENT hook.
        let we_idx = (WH_WINEVENT - WH_MINHOOK) as usize;
        let (rep_we, _) = env.hooks.handle_set_hook(
            env.tid,
            &env.winsta,
            &env.procs,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::SetHook,
                &SetHookRequest {
                    id: WH_WINEVENT,
                    pid: 0,
                    tid: 0,
                    event_min: 0x0010,
                    event_max: 0x0020,
                    proc: 0x3000,
                    flags: WINEVENT_OUTOFCONTEXT,
                    unicode: 1,
                    ..Default::default()
                },
                mod_bytes.clone(),
                0,
            ),
        );
        assert_eq!(rep_we.error(), STATUS_SUCCESS);
        let h_we = decode_reply_fixed::<SetHookReply>(&rep_we).handle;

        // Verify hooks_count_for_thread reflects both global and thread-local hooks.
        let counts1 = env.hooks.hooks_count_for_thread(env.desktop_id, env.tid, env.pid);
        assert_eq!(counts1[ll_idx], 1);
        assert_eq!(counts1[gm_idx], 2);
        assert_eq!(counts1[we_idx], 1);

        let counts2 = env.hooks.hooks_count_for_thread(env.desktop_id, tid2, pid2);
        assert_eq!(counts2[ll_idx], 1);
        assert_eq!(counts2[gm_idx], 0);
        assert_eq!(counts2[we_idx], 1);

        // WH_KEYBOARD_LL called on thread2 reports owner pid/tid.
        let (start_ll, posts_ll) = env.hooks.handle_start_hook_chain(
            tid2,
            &env.winsta,
            &env.procs,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::StartHookChain,
                &StartHookChainRequest {
                    id: WH_KEYBOARD_LL,
                    event: EVENT_MIN,
                    window: 0,
                    object_id: 0,
                    child_id: 0,
                    ..Default::default()
                },
                Vec::new(),
                64,
            ),
        );
        assert_eq!(start_ll.error(), STATUS_SUCCESS);
        assert!(posts_ll.is_empty());
        let sll = decode_reply_fixed::<StartHookChainReply>(&start_ll);
        assert_eq!(sll.handle, h_ll);
        assert_eq!(sll.pid, env.pid);
        assert_eq!(sll.tid, env.tid);
        assert_eq!(sll.proc, 0x1000);
        let fin_ll = env.hooks.handle_finish_hook_chain(
            tid2,
            &env.winsta,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::FinishHookChain,
                &FinishHookChainRequest {
                    id: WH_KEYBOARD_LL,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(fin_ll.error(), STATUS_SUCCESS);

        // Out-of-context WH_WINEVENT emits WinEventPost instead of returning an in-context handle.
        let (start_we, posts_we) = env.hooks.handle_start_hook_chain(
            tid2,
            &env.winsta,
            &env.procs,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::StartHookChain,
                &StartHookChainRequest {
                    id: WH_WINEVENT,
                    event: 0x0015,
                    window: 0x42,
                    object_id: -4,
                    child_id: 0,
                    ..Default::default()
                },
                Vec::new(),
                64,
            ),
        );
        assert_eq!(start_we.error(), STATUS_SUCCESS);
        assert_eq!(decode_reply_fixed::<StartHookChainReply>(&start_we).handle, 0);
        assert_eq!(
            posts_we,
            vec![WinEventPost {
                owner_tid: env.tid,
                event: 0x0015,
                window: 0x42,
                object_id: -4,
                child_id: 0,
                proc_addr: 0x3000,
                module: mod_bytes,
                hook_handle: h_we,
            }]
        );

        // 4. LIFO traversal and deferred unlink mid-chain for WH_GETMESSAGE.
        let (start_gm, _) = env.hooks.handle_start_hook_chain(
            env.tid,
            &env.winsta,
            &env.procs,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::StartHookChain,
                &StartHookChainRequest {
                    id: WH_GETMESSAGE,
                    event: EVENT_MIN,
                    window: 0,
                    object_id: 0,
                    child_id: 0,
                    ..Default::default()
                },
                Vec::new(),
                64,
            ),
        );
        assert_eq!(start_gm.error(), STATUS_SUCCESS);
        let sgm = decode_reply_fixed::<StartHookChainReply>(&start_gm);
        assert_eq!(sgm.handle, h_gm2);
        assert_eq!(sgm.proc, 0x2002);

        // Remove H2 while chain is active -> count drops immediately, but handle stays valid until finish.
        let (rem_gm2, rem_upd) = env.hooks.handle_remove_hook(
            env.tid,
            &env.winsta,
            &mut env.threads,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::RemoveHook,
                &RemoveHookRequest {
                    handle: h_gm2,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rem_gm2.error(), STATUS_SUCCESS);
        assert_eq!(
            rem_upd,
            vec![HookCountUpdate {
                desktop_id: env.desktop_id,
                target_tid: Some(env.tid),
                hook_index: gm_idx,
                delta: -1,
            }]
        );
        assert!(env.user_handles.get(h_gm2).is_some());
        assert_eq!(env.threads.get(env.tid).unwrap().desktop_users, 2);
        assert_eq!(
            env.hooks.hooks_count_for_thread(env.desktop_id, env.tid, env.pid)[gm_idx],
            1
        );

        // Advancing chain from deferred H2 still yields H1.
        let (next_gm, _) = env.hooks.handle_get_hook_info(
            env.tid,
            &env.winsta,
            &env.procs,
            &env.threads,
            &env.store,
            &env.user_handles,
            &make_req(
                RequestCode::GetHookInfo,
                &GetHookInfoRequest {
                    handle: h_gm2,
                    get_next: 1,
                    event: EVENT_MIN,
                    ..Default::default()
                },
                Vec::new(),
                64,
            ),
        );
        assert_eq!(next_gm.error(), STATUS_SUCCESS);
        let ngm = decode_reply_fixed::<GetHookInfoReply>(&next_gm);
        assert_eq!(ngm.handle, h_gm1);
        assert_eq!(ngm.proc, 0x2001);

        // Finish chain -> H2 is finally freed and desktop_users decrements.
        let fin_gm = env.hooks.handle_finish_hook_chain(
            env.tid,
            &env.winsta,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::FinishHookChain,
                &FinishHookChainRequest {
                    id: WH_GETMESSAGE,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(fin_gm.error(), STATUS_SUCCESS);
        assert_eq!(env.user_handles.get(h_gm2), None);
        assert_eq!(env.threads.get(env.tid).unwrap().desktop_users, 1);

        // Extra finish returns STATUS_INVALID_PARAMETER.
        let fin_extra = env.hooks.handle_finish_hook_chain(
            env.tid,
            &env.winsta,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::FinishHookChain,
                &FinishHookChainRequest {
                    id: WH_GETMESSAGE,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(fin_extra.error(), STATUS_INVALID_PARAMETER);

        // Remove thread hooks clears remaining hooks owned by env.tid.
        let rem_all = env.hooks.remove_thread_hooks(
            env.tid,
            &env.winsta,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
        );
        assert!(!rem_all.is_empty());
        assert_eq!(env.user_handles.get(h_gm1), None);
        assert_eq!(env.user_handles.get(h_ll), None);
        assert_eq!(env.user_handles.get(h_we), None);
        assert_eq!(env.threads.get(env.tid).unwrap().desktop_users, 0);
        assert_eq!(
            env.hooks.hooks_count_for_thread(env.desktop_id, env.tid, env.pid),
            [0; NB_HOOKS]
        );
        assert_eq!(
            env.hooks.hooks_count_for_thread(env.desktop_id, tid2, pid2),
            [0; NB_HOOKS]
        );
    }

    #[test]
    fn set_hook_access_and_validation_and_process_cleanup() {
        let mut env = Env::new();
        let (_pid2, tid2) = env.spawn_second_process_and_thread(0x0001); // lacks DESKTOP_HOOKCONTROL

        // Lacking DESKTOP_HOOKCONTROL fails with STATUS_ACCESS_DENIED.
        let (denied, _) = env.hooks.handle_set_hook(
            tid2,
            &env.winsta,
            &env.procs,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::SetHook,
                &SetHookRequest {
                    id: WH_KEYBOARD_LL,
                    proc: 0x1000,
                    flags: WINEVENT_INCONTEXT,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(denied.error(), STATUS_ACCESS_DENIED);

        // WH_KEYBOARD_LL with non-zero tid fails with STATUS_INVALID_PARAMETER.
        let (bad_ll, _) = env.hooks.handle_set_hook(
            env.tid,
            &env.winsta,
            &env.procs,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::SetHook,
                &SetHookRequest {
                    id: WH_KEYBOARD_LL,
                    tid: env.tid,
                    proc: 0x1000,
                    flags: WINEVENT_INCONTEXT,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(bad_ll.error(), STATUS_INVALID_PARAMETER);

        // Unknown target pid returns STATUS_INVALID_CID.
        let (bad_pid, _) = env.hooks.handle_set_hook(
            env.tid,
            &env.winsta,
            &env.procs,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::SetHook,
                &SetHookRequest {
                    id: WH_WINEVENT,
                    pid: 0xDEAD,
                    proc: 0x1000,
                    flags: WINEVENT_OUTOFCONTEXT,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(bad_pid.error(), STATUS_INVALID_CID);

        // Keep desktop_handle lint clean while verifying remove_process_hooks frees hooks.
        assert_ne!(env.desk_handle, 0);
        let (rep_ok, _) = env.hooks.handle_set_hook(
            env.tid,
            &env.winsta,
            &env.procs,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::SetHook,
                &SetHookRequest {
                    id: WH_GETMESSAGE,
                    tid: env.tid,
                    event_min: EVENT_MIN,
                    event_max: EVENT_MAX,
                    proc: 0x4000,
                    flags: WINEVENT_INCONTEXT,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rep_ok.error(), STATUS_SUCCESS);
        let h_ok = decode_reply_fixed::<SetHookReply>(&rep_ok).handle;

        // Invalid handle on get_hook_info fails with STATUS_INVALID_HANDLE.
        let (bad_info, _) = env.hooks.handle_get_hook_info(
            env.tid,
            &env.winsta,
            &env.procs,
            &env.threads,
            &env.store,
            &env.user_handles,
            &make_req(
                RequestCode::GetHookInfo,
                &GetHookInfoRequest {
                    handle: 0xDEAD_BEEF,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(bad_info.error(), STATUS_INVALID_HANDLE);

        let updates = env.hooks.remove_process_hooks(
            env.pid,
            &env.winsta,
            &mut env.threads,
            &mut env.user_handles,
            &env.sess,
        );
        assert!(!updates.is_empty());
        assert_eq!(env.user_handles.get(h_ok), None);
        assert_eq!(env.threads.get(env.tid).unwrap().desktop_users, 0);
    }

    #[test]
    fn hook_suspend_skip_local_to_global_and_remove_by_proc() {
        let mut env = Env::new();
        let (pid2, tid2) = env.spawn_second_process_and_thread(0x000F_01FF);
        let mod_bytes = utf16_bytes("mod.dll");

        // Install global WH_KEYBOARD_LL on env.pid/env.tid.
        let (rep_ll, _) = env.hooks.handle_set_hook(
            env.tid,
            &env.winsta,
            &env.procs,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::SetHook,
                &SetHookRequest {
                    id: WH_KEYBOARD_LL,
                    event_min: EVENT_MIN,
                    event_max: EVENT_MAX,
                    proc: 0x5001,
                    flags: WINEVENT_INCONTEXT,
                    unicode: 1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rep_ll.error(), STATUS_SUCCESS);

        // Suspend owner process -> WH_KEYBOARD_LL must be skipped for thread2.
        env.procs.get_mut(env.pid).unwrap().suspend = 1;
        let (start_susp, _) = env.hooks.handle_start_hook_chain(
            tid2,
            &env.winsta,
            &env.procs,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::StartHookChain,
                &StartHookChainRequest {
                    id: WH_KEYBOARD_LL,
                    event: EVENT_MIN,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(start_susp.error(), STATUS_SUCCESS);
        assert_eq!(decode_reply_fixed::<StartHookChainReply>(&start_susp).handle, 0);
        env.procs.get_mut(env.pid).unwrap().suspend = 0;

        // Global in-context WH_GETMESSAGE + local WH_GETMESSAGE on tid2 -> get_hook_info(get_next=1)
        // crosses from local table to global table, truncating module bytes to reply_max_size.
        let (rep_glob, _) = env.hooks.handle_set_hook(
            env.tid,
            &env.winsta,
            &env.procs,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::SetHook,
                &SetHookRequest {
                    id: WH_GETMESSAGE,
                    event_min: EVENT_MIN,
                    event_max: EVENT_MAX,
                    proc: 0x6001,
                    flags: WINEVENT_INCONTEXT,
                    unicode: 1,
                    ..Default::default()
                },
                mod_bytes.clone(),
                0,
            ),
        );
        assert_eq!(rep_glob.error(), STATUS_SUCCESS);
        let h_glob = decode_reply_fixed::<SetHookReply>(&rep_glob).handle;

        let (rep_loc, _) = env.hooks.handle_set_hook(
            tid2,
            &env.winsta,
            &env.procs,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::SetHook,
                &SetHookRequest {
                    id: WH_GETMESSAGE,
                    tid: tid2,
                    event_min: EVENT_MIN,
                    event_max: EVENT_MAX,
                    proc: 0x6002,
                    flags: WINEVENT_INCONTEXT,
                    unicode: 1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rep_loc.error(), STATUS_SUCCESS);
        let h_loc = decode_reply_fixed::<SetHookReply>(&rep_loc).handle;

        let (cross_rep, _) = env.hooks.handle_get_hook_info(
            tid2,
            &env.winsta,
            &env.procs,
            &env.threads,
            &env.store,
            &env.user_handles,
            &make_req(
                RequestCode::GetHookInfo,
                &GetHookInfoRequest {
                    handle: h_loc,
                    get_next: 1,
                    event: EVENT_MIN,
                    ..Default::default()
                },
                Vec::new(),
                6, // truncate mod_bytes (14 bytes) to 6 bytes
            ),
        );
        assert_eq!(cross_rep.error(), STATUS_SUCCESS);
        let cr = decode_reply_fixed::<GetHookInfoReply>(&cross_rep);
        assert_eq!(cr.handle, h_glob);
        assert_eq!(cr.proc, 0x6001);
        assert_eq!(cross_rep.data, mod_bytes[..6]);

        // Remove local hook by proc (handle == 0).
        let (rem_by_proc, rem_upd) = env.hooks.handle_remove_hook(
            tid2,
            &env.winsta,
            &mut env.threads,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::RemoveHook,
                &RemoveHookRequest {
                    handle: 0,
                    proc: 0x6002,
                    id: WH_GETMESSAGE,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rem_by_proc.error(), STATUS_SUCCESS);
        assert_eq!(rem_upd.len(), 1);
        assert_eq!(env.user_handles.get(h_loc), None);
        assert_eq!(env.threads.get(tid2).unwrap().desktop_users, 0);

        // WINEVENT_SKIPOWNTHREAD / WINEVENT_SKIPOWNPROCESS filtering.
        let (rep_skip, _) = env.hooks.handle_set_hook(
            tid2,
            &env.winsta,
            &env.procs,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::SetHook,
                &SetHookRequest {
                    id: WH_WINEVENT,
                    pid: pid2,
                    tid: 0,
                    event_min: EVENT_MIN,
                    event_max: EVENT_MAX,
                    proc: 0x7001,
                    flags: WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rep_skip.error(), STATUS_SUCCESS);
        let we_idx = (WH_WINEVENT - WH_MINHOOK) as usize;
        assert_eq!(
            env.hooks.hooks_count_for_thread(env.desktop_id, tid2, pid2)[we_idx],
            0
        );
    }

    #[test]
    fn remove_thread_hooks_force_destroys_active_local_chain() {
        let mut env = Env::new();
        let (_pid2, tid2) = env.spawn_second_process_and_thread(0x000F_01FF);
        let gm_idx = (WH_GETMESSAGE - WH_MINHOOK) as usize;

        // Install two local WH_GETMESSAGE hooks on tid2.
        let (rep1, _) = env.hooks.handle_set_hook(
            tid2,
            &env.winsta,
            &env.procs,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::SetHook,
                &SetHookRequest {
                    id: WH_GETMESSAGE,
                    tid: tid2,
                    event_min: EVENT_MIN,
                    event_max: EVENT_MAX,
                    proc: 0x8001,
                    flags: WINEVENT_INCONTEXT,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rep1.error(), STATUS_SUCCESS);
        let h1 = decode_reply_fixed::<SetHookReply>(&rep1).handle;

        let (rep2, _) = env.hooks.handle_set_hook(
            tid2,
            &env.winsta,
            &env.procs,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::SetHook,
                &SetHookRequest {
                    id: WH_GETMESSAGE,
                    tid: tid2,
                    event_min: EVENT_MIN,
                    event_max: EVENT_MAX,
                    proc: 0x8002,
                    flags: WINEVENT_INCONTEXT,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rep2.error(), STATUS_SUCCESS);
        let h2 = decode_reply_fixed::<SetHookReply>(&rep2).handle;
        assert_eq!(env.threads.get(tid2).unwrap().desktop_users, 2);

        // Start a hook chain so local_tables[tid2].counts[gm_idx] == 1.
        let (start_rep, _) = env.hooks.handle_start_hook_chain(
            tid2,
            &env.winsta,
            &env.procs,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::StartHookChain,
                &StartHookChainRequest {
                    id: WH_GETMESSAGE,
                    event: EVENT_MIN,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(start_rep.error(), STATUS_SUCCESS);
        assert_eq!(decode_reply_fixed::<StartHookChainReply>(&start_rep).handle, h2);

        // Remove h2 mid-chain (deferred: proc_addr = 0, still alive until finish/teardown).
        let (rem2, rem2_upd) = env.hooks.handle_remove_hook(
            tid2,
            &env.winsta,
            &mut env.threads,
            &mut env.user_handles,
            &env.sess,
            &make_req(
                RequestCode::RemoveHook,
                &RemoveHookRequest {
                    handle: h2,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rem2.error(), STATUS_SUCCESS);
        assert_eq!(rem2_upd.len(), 1);
        assert!(env.user_handles.get(h2).is_some());

        // Thread teardown without finish_hook_chain must force-destroy tid2's local table,
        // freeing both h1 and deferred h2, releasing desktop_users, and emitting delta=-1
        // only once (for live h1, not double-decrementing already-removed h2).
        let teardown_upd = env.hooks.remove_thread_hooks(
            tid2,
            &env.winsta,
            &mut env.threads,
            &env.store,
            &mut env.user_handles,
            &env.sess,
        );
        assert_eq!(
            teardown_upd,
            vec![HookCountUpdate {
                desktop_id: env.desktop_id,
                target_tid: Some(tid2),
                hook_index: gm_idx,
                delta: -1,
            }]
        );
        assert_eq!(env.user_handles.get(h1), None);
        assert_eq!(env.user_handles.get(h2), None);
        assert!(!env.hooks.local_tables.contains_key(&tid2));
        assert!(env.hooks.hooks.is_empty());
        assert_eq!(env.threads.get(tid2).unwrap().desktop_users, 0);
    }
}
