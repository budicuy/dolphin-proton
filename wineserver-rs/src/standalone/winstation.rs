use std::cmp::Ordering;
use std::mem::size_of;

use crate::protocol::{
    CloseDesktopReply, CloseDesktopRequest, CloseWinstationReply, CloseWinstationRequest,
    CreateDesktopReply, CreateDesktopRequest, CreateWinstationReply, CreateWinstationRequest,
    EnumWinstationReply, EnumWinstationRequest, GetProcessWinstationReply,
    GetThreadDesktopReply, GetThreadDesktopRequest, GetThreadLayoutReply, GetThreadLayoutRequest,
    HANDLE_FLAG_INHERIT, MonitorInfo, OBJ_CASE_INSENSITIVE, OBJ_INHERIT, OBJ_OPENIF, OBJ_PERMANENT,
    ObjLocator, OpenDesktopReply, OpenDesktopRequest, OpenInputDesktopReply,
    OpenInputDesktopRequest, OpenWinstationReply, OpenWinstationRequest, RawReply, RawRequest,
    Rectangle, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL, STATUS_ILLEGAL_FUNCTION,
    STATUS_INVALID_HANDLE, STATUS_NO_MEMORY, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_TYPE_MISMATCH, STATUS_SUCCESS, SetInputDesktopReply, SetInputDesktopRequest,
    SetProcessWinstationReply, SetProcessWinstationRequest, SetThreadDesktopReply,
    SetThreadDesktopRequest, SetThreadLayoutReply, SetThreadLayoutRequest, SetUserObjectInfoReply,
    SetUserObjectInfoRequest, SetWinstationMonitorsReply, SetWinstationMonitorsRequest, decode_req,
    encode_reply,
};
use crate::registry::{ascii_to_utf16, cmp_utf16_ci};
use crate::standalone::atom::AtomTables;
use crate::standalone::mapping::{MappingEngine, SessionShm, SharedObjRef};
use crate::standalone::namespace::Namespace;
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore, ObjectTypeId};
use crate::standalone::process::{
    ProcessTable, STATUS_INVALID_CID, current_nt_time, err_reply,
};
use crate::standalone::shm::{DesktopShm, SharedCursor, read_shm_struct, write_shm_struct};
use crate::standalone::thread::ThreadTable;

// Exact Wine v932 constants (`include/winuser.h`, `include/ntuser.h`, `include/ntstatus.h`, `include/wine/server_protocol.h`).
pub const WSF_VISIBLE: u32 = 1;
pub const DF_ALLOWOTHERACCOUNTHOOK: u32 = 1;
pub const DF_WINE_ROOT_DESKTOP: u32 = 0x4000_0000;
pub const DF_WINE_VIRTUAL_DESKTOP: u32 = 0x8000_0000;

pub const SET_USER_OBJECT_SET_FLAGS: u32 = 1;
pub const SET_USER_OBJECT_GET_FULL_NAME: u32 = 2;
pub const SET_USER_OBJECT_SET_CLOSE_TIMEOUT: u32 = 4;

pub const WINSTA_ENUMDESKTOPS: u32 = 0x0001;
pub const WINSTA_CREATEDESKTOP: u32 = 0x0008;
pub const WINSTA_ENUMERATE: u32 = 0x0100;
pub const WINSTA_ALL_ACCESS: u32 = 0x037f;

pub const DESKTOP_ENUMERATE: u32 = 0x0040;
pub const DESKTOP_ALL_ACCESS: u32 = 0x01ff;

pub const STANDARD_RIGHTS_REQUIRED: u32 = 0x000F_0000;

pub const STATUS_DEVICE_BUSY: u32 = 0x8000_0011;
pub const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
pub const STATUS_OBJECT_PATH_SYNTAX_BAD: u32 = 0xC000_003B;

const BACKSLASH: u16 = b'\\' as u16;
const DEFAULT_GLOBAL_ATOM_TABLE_ID: u32 = 0;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct WinStaId(pub u32);

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct DesktopId(pub u32);

pub struct WindowStation {
    pub id: WinStaId,
    pub obj: ObjectId,
    pub flags: u32,
    pub desktops: Vec<DesktopId>,
    pub desktop_names: Vec<(Vec<u16>, DesktopId)>,
    pub input_desktop: Option<DesktopId>,
    pub clipboard_id: Option<u32>,
    pub atom_table_id: Option<u32>,
    pub monitors: Vec<MonitorInfo>,
    pub monitor_serial: u64,
}

pub struct Desktop {
    pub id: DesktopId,
    pub obj: ObjectId,
    pub winstation: WinStaId,
    pub input_time: i64,
    pub threads: Vec<u32>,
    pub top_window: u32,
    pub msg_window: u32,
    pub shell_window: u32,
    pub shell_listview: u32,
    pub progman_window: u32,
    pub taskman_window: u32,
    pub global_hooks: Option<u32>,
    pub close_timeout_ns: Option<i64>,
    pub close_timeout_val: i64,
    pub foreground_input: Option<ObjectId>,
    pub foreground_pid: u32,
    pub top_window_owner_pid: Option<u32>,
    pub users: u32,
    pub alt_pressed: u8,
    pub clip_flags: u32,
    pub cursor_win: u32,
    pub shared: SharedObjRef,
    pub update_cursor_pos_x: i32,
    pub update_cursor_pos_y: i32,
    pub update_cursor_pos_timeout_ns: Option<i64>,
}

pub struct WinStaEngine {
    winstations: Vec<Option<WindowStation>>,
    winstation_free: Vec<u32>,
    winstation_order: Vec<WinStaId>,
    desktops: Vec<Option<Desktop>>,
    desktop_free: Vec<u32>,
}

impl Default for WinStaEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn decode_utf16_bytes(data: &[u8]) -> Vec<u16> {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect()
}

fn encode_utf16_truncated(name: &[u16], max_bytes: usize) -> Vec<u8> {
    let total_bytes = name.len() * 2;
    let copy_len = total_bytes.min(max_bytes);
    let mut out = Vec::with_capacity(copy_len);
    for &ch in name {
        if out.len() >= copy_len {
            break;
        }
        let bytes = ch.to_le_bytes();
        let take = (copy_len - out.len()).min(2);
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

fn names_match(a: &[u16], b: &[u16], case_insensitive: bool) -> bool {
    if case_insensitive {
        cmp_utf16_ci(a, b) == Ordering::Equal
    } else {
        a == b
    }
}

fn monitors_equal(a: &[MonitorInfo], b: &[MonitorInfo]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let byte_len = std::mem::size_of_val(a);
    if byte_len == 0 {
        return true;
    }
    // Safety: MonitorInfo is repr(C) POD with no padding bytes.
    unsafe {
        let pa = a.as_ptr().cast::<u8>();
        let pb = b.as_ptr().cast::<u8>();
        core::slice::from_raw_parts(pa, byte_len) == core::slice::from_raw_parts(pb, byte_len)
    }
}

fn parse_monitors(data: &[u8]) -> Vec<MonitorInfo> {
    let elem_size = size_of::<MonitorInfo>();
    let count = data.len() / elem_size;
    let mut out = Vec::with_capacity(count);
    for chunk in data.chunks_exact(elem_size) {
        // Safety: MonitorInfo is repr(C) POD; read_unaligned handles arbitrary slice alignment.
        let info = unsafe { core::ptr::read_unaligned(chunk.as_ptr().cast::<MonitorInfo>()) };
        out.push(info);
    }
    out
}

fn resolve_handle_with_access(
    procs: &ProcessTable,
    pid: u32,
    handle: u32,
    required_access: u32,
) -> Result<ObjectId, u32> {
    let proc = procs.get(pid).ok_or(STATUS_INVALID_HANDLE)?;
    let entry = proc.handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?;
    if required_access != 0 && (entry.access & required_access) != required_access {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(entry.obj)
}

fn alloc_gui_handle(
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

fn find_inherited_winstation_handle(
    procs: &ProcessTable,
    store: &ObjectStore,
    pid: u32,
) -> Option<(u32, ObjectId, WinStaId)> {
    let proc = procs.get(pid)?;
    for (handle, entry) in proc.handles.entries() {
        if (entry.flags & HANDLE_FLAG_INHERIT) == 0 {
            continue;
        }
        if let Some(hdr) = store.get(entry.obj)
            && let ObjectKind::WindowStation(id) = hdr.kind
        {
            return Some((handle, entry.obj, WinStaId(id)));
        }
    }
    None
}

fn find_inherited_desktop_handle(
    procs: &ProcessTable,
    store: &ObjectStore,
    pid: u32,
) -> Option<(u32, ObjectId, DesktopId)> {
    let proc = procs.get(pid)?;
    for (handle, entry) in proc.handles.entries() {
        if (entry.flags & HANDLE_FLAG_INHERIT) == 0 {
            continue;
        }
        if let Some(hdr) = store.get(entry.obj)
            && let ObjectKind::Desktop(id) = hdr.kind
        {
            return Some((handle, entry.obj, DesktopId(id)));
        }
    }
    None
}

fn session_winstations_dir(
    store: &ObjectStore,
    ns: &Namespace,
    session_id: u32,
) -> Option<ObjectId> {
    let path = if session_id == 0 {
        ascii_to_utf16(r"\Windows\WindowStations")
    } else {
        ascii_to_utf16(&format!(r"\Sessions\{session_id}\Windows\WindowStations"))
    };
    ns.resolve_path(store, None, &path, true, false)
        .ok()
        .filter(|r| r.remaining.is_empty())
        .map(|r| r.object)
}

impl WinStaEngine {
    pub fn new() -> Self {
        Self {
            winstations: Vec::new(),
            winstation_free: Vec::new(),
            winstation_order: Vec::new(),
            desktops: Vec::new(),
            desktop_free: Vec::new(),
        }
    }

    pub fn get_winstation(&self, id: WinStaId) -> Option<&WindowStation> {
        self.winstations.get(id.0 as usize).and_then(Option::as_ref)
    }

    pub fn get_winstation_mut(&mut self, id: WinStaId) -> Option<&mut WindowStation> {
        self.winstations
            .get_mut(id.0 as usize)
            .and_then(Option::as_mut)
    }

    pub fn get_desktop(&self, id: DesktopId) -> Option<&Desktop> {
        self.desktops.get(id.0 as usize).and_then(Option::as_ref)
    }

    pub fn get_desktop_mut(&mut self, id: DesktopId) -> Option<&mut Desktop> {
        self.desktops.get_mut(id.0 as usize).and_then(Option::as_mut)
    }

    pub fn get_thread_desktop_id(
        &self,
        threads: &ThreadTable,
        store: &ObjectStore,
        tid: u32,
    ) -> Option<DesktopId> {
        let obj = threads.get(tid)?.desktop?;
        match store.get(obj)?.kind {
            ObjectKind::Desktop(id) => Some(DesktopId(id)),
            _ => None,
        }
    }

    pub fn set_desktop_top_msg_windows(&mut self, id: DesktopId, top_window: u32, msg_window: u32) {
        if let Some(desk) = self.get_desktop_mut(id) {
            desk.top_window = top_window;
            desk.msg_window = msg_window;
        }
    }

    pub fn set_desktop_shell_windows(
        &mut self,
        id: DesktopId,
        shell_window: u32,
        shell_listview: u32,
        progman_window: u32,
        taskman_window: u32,
    ) {
        if let Some(desk) = self.get_desktop_mut(id) {
            desk.shell_window = shell_window;
            desk.shell_listview = shell_listview;
            desk.progman_window = progman_window;
            desk.taskman_window = taskman_window;
        }
    }

    pub fn set_desktop_foreground(
        &mut self,
        id: DesktopId,
        foreground_input: Option<ObjectId>,
        foreground_pid: u32,
    ) {
        if let Some(desk) = self.get_desktop_mut(id) {
            desk.foreground_input = foreground_input;
            desk.foreground_pid = foreground_pid;
        }
    }

    pub fn set_desktop_top_window_owner_pid(&mut self, id: DesktopId, owner_pid: Option<u32>) {
        if let Some(desk) = self.get_desktop_mut(id) {
            desk.top_window_owner_pid = owner_pid;
        }
    }

    pub fn add_thread_desktop_user(&self, threads: &mut ThreadTable, tid: u32) {
        if let Some(thr) = threads.get_mut(tid) {
            thr.desktop_users = thr.desktop_users.saturating_add(1);
        }
    }

    pub fn remove_thread_desktop_user(&self, threads: &mut ThreadTable, tid: u32) {
        if let Some(thr) = threads.get_mut(tid) {
            debug_assert!(thr.desktop_users > 0);
            thr.desktop_users = thr.desktop_users.saturating_sub(1);
        }
    }

    pub fn desktop_shm_ref(&self, id: DesktopId) -> Option<&SharedObjRef> {
        self.get_desktop(id).map(|d| &d.shared)
    }

    pub fn winstation_clipboard_id(&self, id: WinStaId) -> Option<u32> {
        self.get_winstation(id).and_then(|w| w.clipboard_id)
    }

    pub fn set_winstation_clipboard_id(&mut self, id: WinStaId, clipboard_id: Option<u32>) {
        if let Some(ws) = self.get_winstation_mut(id) {
            ws.clipboard_id = clipboard_id;
        }
    }

    pub fn winstation_atom_table_id(&self, id: WinStaId) -> Option<u32> {
        self.get_winstation(id).and_then(|w| w.atom_table_id)
    }

    pub fn set_winstation_atom_table_id(&mut self, id: WinStaId, atom_table_id: Option<u32>) {
        if let Some(ws) = self.get_winstation_mut(id) {
            ws.atom_table_id = atom_table_id;
        }
    }

    pub fn find_winstation_by_name(&self, name: &[u16], store: &ObjectStore) -> Option<WinStaId> {
        for &ws_id in &self.winstation_order {
            if let Some(ws) = self.get_winstation(ws_id)
                && let Some(hdr) = store.get(ws.obj)
                && names_match(&hdr.name, name, true)
            {
                return Some(ws_id);
            }
        }
        None
    }

    pub fn find_desktop_by_name(&self, ws_id: WinStaId, name: &[u16]) -> Option<DesktopId> {
        let ws = self.get_winstation(ws_id)?;
        ws.desktop_names
            .iter()
            .find(|(n, _)| names_match(n, name, true))
            .map(|(_, id)| *id)
    }

    fn alloc_winstation_slot(&mut self, obj: ObjectId, flags: u32) -> WinStaId {
        let idx = self.winstation_free.pop().unwrap_or_else(|| {
            let i = self.winstations.len() as u32;
            self.winstations.push(None);
            i
        });
        let id = WinStaId(idx);
        self.winstations[idx as usize] = Some(WindowStation {
            id,
            obj,
            flags,
            desktops: Vec::new(),
            desktop_names: Vec::new(),
            input_desktop: None,
            clipboard_id: None,
            atom_table_id: Some(DEFAULT_GLOBAL_ATOM_TABLE_ID),
            monitors: Vec::new(),
            monitor_serial: 1,
        });
        self.winstation_order.push(id);
        id
    }

    fn alloc_desktop_slot(
        &mut self,
        obj: ObjectId,
        winstation: WinStaId,
        shared: SharedObjRef,
    ) -> DesktopId {
        let idx = self.desktop_free.pop().unwrap_or_else(|| {
            let i = self.desktops.len() as u32;
            self.desktops.push(None);
            i
        });
        let id = DesktopId(idx);
        self.desktops[idx as usize] = Some(Desktop {
            id,
            obj,
            winstation,
            input_time: 0,
            threads: Vec::new(),
            top_window: 0,
            msg_window: 0,
            shell_window: 0,
            shell_listview: 0,
            progman_window: 0,
            taskman_window: 0,
            global_hooks: None,
            close_timeout_ns: None,
            close_timeout_val: 0,
            foreground_input: None,
            foreground_pid: 0,
            top_window_owner_pid: None,
            users: 0,
            alt_pressed: 0,
            clip_flags: 0,
            cursor_win: 0,
            shared,
            update_cursor_pos_x: 0,
            update_cursor_pos_y: 0,
            update_cursor_pos_timeout_ns: None,
        });
        id
    }

    pub fn destroy_winstation_object(
        &mut self,
        id: WinStaId,
        store: &mut ObjectStore,
        ns: &Namespace,
    ) {
        if let Some(slot) = self.winstations.get_mut(id.0 as usize)
            && let Some(ws) = slot.take()
        {
            self.winstation_order.retain(|&w| w != id);
            ns.unlink_named(store, ws.obj);
            self.winstation_free.push(id.0);
        }
    }

    pub fn destroy_desktop_object(
        &mut self,
        id: DesktopId,
        session_shm: &mut SessionShm,
        store: &mut ObjectStore,
        ns: &Namespace,
    ) {
        let Some(slot) = self.desktops.get_mut(id.0 as usize) else {
            return;
        };
        let Some(desk) = slot.take() else {
            return;
        };
        self.desktop_free.push(id.0);
        session_shm.free_shared_object(&desk.shared);

        let mut ws_obj = None;
        let mut fallback_input: Option<DesktopId> = None;
        let mut was_input = false;
        let remaining_desktops = if let Some(ws) = self.get_winstation_mut(desk.winstation) {
            ws_obj = Some(ws.obj);
            ws.desktops.retain(|&d| d != id);
            ws.desktop_names.retain(|(_, d)| *d != id);
            if ws.input_desktop == Some(id) {
                was_input = true;
                ws.desktops.clone()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        if was_input {
            let mut best_time = i64::MIN;
            for other_id in remaining_desktops {
                if let Some(other) = self.desktops.get(other_id.0 as usize).and_then(Option::as_ref)
                    && (fallback_input.is_none() || other.input_time > best_time)
                {
                    fallback_input = Some(other_id);
                    best_time = other.input_time;
                }
            }
            let _ = self.set_input_desktop_inner(desk.winstation, fallback_input);
        }
        if let Some(ws_obj) = ws_obj
            && let Some(removed) = store.release(ws_obj)
            && let ObjectKind::WindowStation(ws_idx) = removed.kind
        {
            self.destroy_winstation_object(WinStaId(ws_idx), store, ns);
        }
    }

    fn set_input_desktop_inner(
        &mut self,
        ws_id: WinStaId,
        new_desk: Option<DesktopId>,
    ) -> bool {
        let visible = match self.get_winstation(ws_id) {
            Some(ws) => (ws.flags & WSF_VISIBLE) != 0,
            None => return false,
        };
        if !visible {
            return false;
        }
        if let Some(desk_id) = new_desk
            && let Some(desk) = self.get_desktop_mut(desk_id)
        {
            desk.input_time = current_nt_time();
        }
        if let Some(ws) = self.get_winstation_mut(ws_id) {
            ws.input_desktop = new_desk;
        }
        true
    }

    fn add_desktop_thread(&mut self, desk_id: DesktopId, tid: u32, is_system: bool) {
        if let Some(desk) = self.get_desktop_mut(desk_id) {
            if !desk.threads.contains(&tid) {
                desk.threads.push(tid);
            }
            if !is_system {
                desk.users = desk.users.saturating_add(1);
                desk.close_timeout_ns = None;
            }
        }
    }

    fn close_timeout_deadline_ns(timeout_val: i64, now_ns: i64) -> i64 {
        if timeout_val == 0 {
            now_ns
        } else if timeout_val < 0 {
            // Wine C `timeout_t` negative value is a relative duration in 100-ns ticks.
            let rel_ns = (timeout_val as i128).saturating_neg().saturating_mul(100);
            (now_ns as i128)
                .saturating_add(rel_ns)
                .clamp(i64::MIN as i128, i64::MAX as i128) as i64
        } else {
            // Wine C `timeout_t` positive value is an absolute NT filetime (100-ns ticks).
            let delta_ticks = (timeout_val as i128) - (current_nt_time() as i128);
            if delta_ticks <= 0 {
                now_ns
            } else {
                (now_ns as i128)
                    .saturating_add(delta_ticks.saturating_mul(100))
                    .clamp(i64::MIN as i128, i64::MAX as i128) as i64
            }
        }
    }

    fn owner_running_threads_for_desktop(
        &self,
        desk_id: DesktopId,
        procs: &ProcessTable,
    ) -> Option<u32> {
        self.get_desktop(desk_id)
            .and_then(|d| {
                d.top_window_owner_pid
                    .or_else(|| (d.top_window != 0).then_some(d.foreground_pid))
            })
            .and_then(|owner_pid| procs.get(owner_pid))
            .map(|p| p.running_threads)
    }

    fn remove_desktop_user(
        &mut self,
        desk_id: DesktopId,
        owner_running_threads: Option<u32>,
        now_ns: i64,
    ) {
        if let Some(desk) = self.get_desktop_mut(desk_id) {
            if desk.users > 0 {
                desk.users -= 1;
            }
            if let Some(owner_threads) = owner_running_threads
                && desk.users == owner_threads
                && desk.close_timeout_ns.is_none()
            {
                desk.close_timeout_ns = Some(Self::close_timeout_deadline_ns(
                    desk.close_timeout_val,
                    now_ns,
                ));
            }
        }
    }

    /// Assigns the owning process's default desktop to a newly created thread
    /// (`server/thread.c:584`).
    pub fn inherit_process_desktop_for_thread(
        &mut self,
        procs: &ProcessTable,
        threads: &mut ThreadTable,
        store: &ObjectStore,
        pid: u32,
        tid: u32,
    ) {
        let Some(proc) = procs.get(pid) else {
            return;
        };
        let (Some(desk_obj), desk_handle) = (proc.desktop, proc.desktop_handle) else {
            return;
        };
        let Some(desk_id) = (match store.get(desk_obj).map(|h| &h.kind) {
            Some(ObjectKind::Desktop(id)) => Some(DesktopId(*id)),
            _ => None,
        }) else {
            return;
        };
        self.set_thread_default_desktop(
            threads,
            tid,
            desk_id,
            desk_obj,
            desk_handle,
            proc.is_system,
        );
    }

    fn set_thread_default_desktop(
        &mut self,
        threads: &mut ThreadTable,
        tid: u32,
        desk_id: DesktopId,
        desk_obj: ObjectId,
        desk_handle: u32,
        proc_is_system: bool,
    ) {
        let Some(thr) = threads.get_mut(tid) else {
            return;
        };
        if thr.desktop.is_some() {
            return;
        }
        thr.desktop = Some(desk_obj);
        thr.desktop_handle = desk_handle;
        self.add_desktop_thread(desk_id, tid, proc_is_system);
    }

    fn set_process_default_desktop(
        &mut self,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        pid: u32,
        desk_id: DesktopId,
        desk_obj: ObjectId,
        desk_handle: u32,
    ) {
        let (sibling_tids, proc_is_system) = match procs.get_mut(pid) {
            Some(proc) => {
                if proc.desktop_handle == desk_handle && proc.desktop == Some(desk_obj) {
                    return;
                }
                proc.desktop = Some(desk_obj);
                proc.desktop_handle = desk_handle;
                (proc.threads.clone(), proc.is_system)
            }
            None => return,
        };
        for tid in sibling_tids {
            self.set_thread_default_desktop(
                threads,
                tid,
                desk_id,
                desk_obj,
                desk_handle,
                proc_is_system,
            );
        }
    }

    /// Connects a newly spawned process to its window station and default desktop,
    /// matching Wine C `server/winstation.c:connect_process_winstation`.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_process_winstation(
        &mut self,
        pid: u32,
        desktop_path: &[u16],
        parent_tid: Option<u32>,
        parent_pid: u32,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        store: &mut ObjectStore,
        ns: &Namespace,
    ) {
        let (winsta_name, desktop_name) = match desktop_path.iter().position(|&c| c == BACKSLASH) {
            Some(pos) => (&desktop_path[..pos], &desktop_path[pos + 1..]),
            None => (&[][..], desktop_path),
        };
        let session_id = match procs.get(pid) {
            Some(p) => p.session_id,
            None => return,
        };

        // 1. Resolve window station (inherited -> named -> parent fallback).
        let mut ws_resolved = find_inherited_winstation_handle(procs, store, pid);
        if ws_resolved.is_none() && !winsta_name.is_empty() {
            let root = session_winstations_dir(store, ns, session_id);
            let found = root
                .and_then(|dir| ns.resolve_path(store, Some(dir), winsta_name, true, false).ok())
                .filter(|r| r.remaining.is_empty())
                .and_then(|r| match store.get(r.object)?.kind {
                    ObjectKind::WindowStation(id) => Some((r.object, WinStaId(id))),
                    _ => None,
                });
            if let Some((obj, ws_id)) = found {
                ws_resolved = alloc_gui_handle(
                    procs,
                    store,
                    pid,
                    obj,
                    STANDARD_RIGHTS_REQUIRED | WINSTA_ALL_ACCESS,
                    0,
                )
                .ok()
                .map(|h| (h, obj, ws_id));
            }
        }
        if ws_resolved.is_none() {
            let parent_ws_handle = procs.get(parent_pid).map_or(0, |p| p.winstation_handle);
            let parent_ws_obj = procs.get(parent_pid).and_then(|p| p.winstation);
            if parent_ws_handle != 0
                && let Some(obj) = parent_ws_obj
                && let Some(hdr) = store.get(obj)
                && let ObjectKind::WindowStation(ws_idx) = hdr.kind
                && let Some(access) = procs
                    .get(parent_pid)
                    .and_then(|p| p.handles.get(parent_ws_handle))
                    .map(|e| e.access)
            {
                ws_resolved = alloc_gui_handle(procs, store, pid, obj, access, 0)
                    .ok()
                    .map(|h| (h, obj, WinStaId(ws_idx)));
            }
        }

        let Some((ws_handle, ws_obj, ws_id)) = ws_resolved else {
            return;
        };
        if let Some(proc) = procs.get_mut(pid) {
            proc.winstation = Some(ws_obj);
            proc.winstation_handle = ws_handle;
        }

        // 2. Resolve desktop belonging to that window station (inherited -> named -> parent fallback).
        let mut desk_resolved = find_inherited_desktop_handle(procs, store, pid).and_then(
            |(h, obj, desk_id)| {
                (self.get_desktop(desk_id).map(|d| d.winstation) == Some(ws_id))
                    .then_some((h, obj, desk_id))
            },
        );
        if desk_resolved.is_none()
            && !desktop_name.is_empty()
            && let Some(desk_id) = self.find_desktop_by_name(ws_id, desktop_name)
            && let Some(desk_obj) = self.get_desktop(desk_id).map(|d| d.obj)
        {
            desk_resolved = alloc_gui_handle(
                procs,
                store,
                pid,
                desk_obj,
                STANDARD_RIGHTS_REQUIRED | DESKTOP_ALL_ACCESS,
                0,
            )
            .ok()
            .map(|h| (h, desk_obj, desk_id));
        }
        if desk_resolved.is_none() {
            let parent_desk_handle = parent_tid
                .and_then(|tid| threads.get(tid))
                .map(|t| t.desktop_handle)
                .filter(|&h| h != 0)
                .or_else(|| {
                    procs
                        .get(parent_pid)
                        .map(|p| p.desktop_handle)
                        .filter(|&h| h != 0)
                });
            if let Some(ph) = parent_desk_handle
                && let Some(entry) = procs.get(parent_pid).and_then(|p| p.handles.get(ph))
                && let Some(hdr) = store.get(entry.obj)
                && let ObjectKind::Desktop(d_idx) = hdr.kind
                && self.get_desktop(DesktopId(d_idx)).map(|d| d.winstation) == Some(ws_id)
            {
                let obj = entry.obj;
                let access = entry.access;
                desk_resolved = alloc_gui_handle(procs, store, pid, obj, access, 0)
                    .ok()
                    .map(|h| (h, obj, DesktopId(d_idx)));
            }
        }

        if let Some((desk_handle, desk_obj, desk_id)) = desk_resolved {
            self.set_process_default_desktop(procs, threads, pid, desk_id, desk_obj, desk_handle);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn detach_thread_desktop(
        &mut self,
        tid: u32,
        close: bool,
        now_ns: i64,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        store: &mut ObjectStore,
        session_shm: &mut SessionShm,
        ns: &Namespace,
    ) {
        let Some((pid, desk_obj, desk_handle)) =
            threads.get(tid).map(|t| (t.pid, t.desktop, t.desktop_handle))
        else {
            return;
        };
        let Some(desk_obj) = desk_obj else {
            return;
        };
        let proc_is_system = procs.get(pid).is_some_and(|p| p.is_system);
        let desk_id = store.get(desk_obj).and_then(|h| match h.kind {
            ObjectKind::Desktop(id) => Some(DesktopId(id)),
            _ => None,
        });
        if let Some(desk_id) = desk_id {
            if close && let Some(desk) = self.get_desktop_mut(desk_id) {
                desk.threads.retain(|&t| t != tid);
            }
            if !proc_is_system {
                let owner_threads = self.owner_running_threads_for_desktop(desk_id, procs);
                self.remove_desktop_user(desk_id, owner_threads, now_ns);
            }
        }
        if close {
            if let Some(thr) = threads.get_mut(tid) {
                thr.desktop = None;
                thr.desktop_handle = 0;
            }
            let handle_still_in_use = desk_handle != 0
                && procs.get(pid).is_some_and(|proc| {
                    proc.desktop_handle == desk_handle
                        || proc.threads.iter().any(|&other_tid| {
                            threads
                                .get(other_tid)
                                .is_some_and(|t| t.desktop_handle == desk_handle)
                        })
                });
            if desk_handle != 0
                && !handle_still_in_use
                && let Some(proc) = procs.get_mut(pid)
                && proc.handles.close(desk_handle).is_ok()
                && let Some(removed) = store.release_from_handle(desk_obj)
                && let ObjectKind::Desktop(id) = removed.kind
            {
                self.destroy_desktop_object(DesktopId(id), session_shm, store, ns);
            }
        }
    }

    pub fn detach_process_winstation(
        &mut self,
        pid: u32,
        procs: &mut ProcessTable,
        store: &mut ObjectStore,
        session_shm: &mut SessionShm,
        ns: &Namespace,
    ) {
        let Some((desk_handle, desk_obj, ws_handle, ws_obj)) = procs.get_mut(pid).map(|p| {
            let dh = std::mem::take(&mut p.desktop_handle);
            let dobj = p.desktop.take();
            let wh = std::mem::take(&mut p.winstation_handle);
            let wobj = p.winstation.take();
            (dh, dobj, wh, wobj)
        }) else {
            return;
        };
        if desk_handle != 0
            && let Some(proc) = procs.get_mut(pid)
            && proc.handles.close(desk_handle).is_ok()
            && let Some(obj) = desk_obj
            && let Some(removed) = store.release_from_handle(obj)
            && let ObjectKind::Desktop(id) = removed.kind
        {
            self.destroy_desktop_object(DesktopId(id), session_shm, store, ns);
        }
        if ws_handle != 0
            && let Some(proc) = procs.get_mut(pid)
            && proc.handles.close(ws_handle).is_ok()
            && let Some(obj) = ws_obj
            && let Some(removed) = store.release_from_handle(obj)
            && let ObjectKind::WindowStation(id) = removed.kind
        {
            self.destroy_winstation_object(WinStaId(id), store, ns);
        }
    }

    pub fn next_desktop_close_deadline_ns(&self) -> Option<i64> {
        self.desktops
            .iter()
            .filter_map(Option::as_ref)
            .filter_map(|d| d.close_timeout_ns)
            .min()
    }

    /// Expires desktop close timeouts whose deadline `<= now_ns`, unlinking each
    /// desktop from its winstation's `desktop_names` map and returning `(DesktopId, top_window)`
    /// pairs so the caller can post `WM_CLOSE`.
    pub fn expire_desktop_close_timeouts(&mut self, now_ns: i64) -> Vec<(DesktopId, u32)> {
        let mut expired = Vec::new();
        for slot in &mut self.desktops {
            if let Some(desk) = slot.as_mut()
                && let Some(deadline) = desk.close_timeout_ns
                && deadline <= now_ns
            {
                desk.close_timeout_ns = None;
                expired.push((desk.id, desk.winstation, desk.top_window));
            }
        }
        let mut out = Vec::with_capacity(expired.len());
        for (desk_id, ws_id, top_window) in expired {
            if let Some(ws) = self.get_winstation_mut(ws_id) {
                ws.desktop_names.retain(|(_, d)| *d != desk_id);
            }
            out.push((desk_id, top_window));
        }
        out
    }

    fn resolve_winstation_handle(
        &self,
        procs: &ProcessTable,
        store: &ObjectStore,
        pid: u32,
        handle: u32,
        access: u32,
    ) -> Result<(ObjectId, WinStaId), u32> {
        let obj = resolve_handle_with_access(procs, pid, handle, access)?;
        match store.get(obj).map(|h| &h.kind) {
            Some(ObjectKind::WindowStation(id)) => Ok((obj, WinStaId(*id))),
            Some(_) => Err(STATUS_OBJECT_TYPE_MISMATCH),
            None => Err(STATUS_INVALID_HANDLE),
        }
    }

    fn resolve_desktop_handle(
        &self,
        procs: &ProcessTable,
        store: &ObjectStore,
        pid: u32,
        handle: u32,
        access: u32,
    ) -> Result<(ObjectId, DesktopId), u32> {
        let obj = resolve_handle_with_access(procs, pid, handle, access)?;
        match store.get(obj).map(|h| &h.kind) {
            Some(ObjectKind::Desktop(id)) => Ok((obj, DesktopId(*id))),
            Some(_) => Err(STATUS_OBJECT_TYPE_MISMATCH),
            None => Err(STATUS_INVALID_HANDLE),
        }
    }

    // -----------------------------------------------------------------------
    // 17 Wine v932 winstation.c opcode handlers
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn handle_create_winstation(
        &mut self,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        store: &mut ObjectStore,
        ns: &Namespace,
        _atoms: &mut AtomTables,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: CreateWinstationRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let name = decode_utf16_bytes(&raw.data);
        let ci = (req.attributes & OBJ_CASE_INSENSITIVE) != 0;

        let root_dir = if req.rootdir != 0 {
            let obj = match resolve_handle_with_access(procs, pid, req.rootdir, 0) {
                Ok(o) => o,
                Err(st) => return err_reply(st),
            };
            match store.get(obj).map(|h| &h.kind) {
                Some(ObjectKind::Directory(_)) => Some(obj),
                Some(_) => return err_reply(STATUS_OBJECT_TYPE_MISMATCH),
                None => return err_reply(STATUS_INVALID_HANDLE),
            }
        } else {
            None
        };

        let (parent_dir, leaf_name) = if !name.is_empty() && name[0] == BACKSLASH && root_dir.is_none()
        {
            match name.iter().rposition(|&c| c == BACKSLASH) {
                Some(pos) => {
                    let parent_path = if pos == 0 {
                        &name[..1]
                    } else {
                        &name[..pos]
                    };
                    let leaf = &name[pos + 1..];
                    match ns.resolve_path(store, None, parent_path, ci, false) {
                        Ok(r) if r.remaining.is_empty() => (Some(r.object), leaf.to_vec()),
                        Ok(_) => return err_reply(STATUS_OBJECT_TYPE_MISMATCH),
                        Err(st) => return err_reply(st),
                    }
                }
                None => (None, name),
            }
        } else {
            if !name.is_empty() && name.contains(&BACKSLASH) {
                return err_reply(STATUS_OBJECT_PATH_SYNTAX_BAD);
            }
            (root_dir, name)
        };

        let (ws_obj, created_ws_id) = if let Some(dir) = parent_dir
            && !leaf_name.is_empty()
        {
            if let Ok(existing) = ns.resolve_path(store, Some(dir), &leaf_name, ci, false)
                && existing.remaining.is_empty()
            {
                match store.get(existing.object).map(|h| &h.kind) {
                    Some(ObjectKind::WindowStation(_)) => {
                        if (req.attributes & OBJ_OPENIF) == 0 {
                            return err_reply(STATUS_OBJECT_NAME_COLLISION);
                        }
                        (existing.object, None)
                    }
                    Some(_) => return err_reply(STATUS_OBJECT_TYPE_MISMATCH),
                    None => return err_reply(STATUS_INVALID_HANDLE),
                }
            } else {
                let obj = store.insert(
                    ObjectKind::WindowStation(0),
                    ObjectTypeId::WindowStation,
                    (req.attributes & OBJ_PERMANENT) != 0,
                    Vec::new(),
                );
                let ws_id = self.alloc_winstation_slot(obj, req.flags);
                if let Some(hdr) = store.get_mut(obj) {
                    hdr.kind = ObjectKind::WindowStation(ws_id.0);
                }
                if let Err(st) = ns.insert_named(store, dir, leaf_name, obj, ci) {
                    store.make_temporary(obj);
                    self.destroy_winstation_object(ws_id, store, ns);
                    let _ = store.release(obj);
                    return err_reply(st);
                }
                (obj, Some(ws_id))
            }
        } else {
            let obj = store.insert(
                ObjectKind::WindowStation(0),
                ObjectTypeId::WindowStation,
                (req.attributes & OBJ_PERMANENT) != 0,
                Vec::new(),
            );
            let ws_id = self.alloc_winstation_slot(obj, req.flags);
            if let Some(hdr) = store.get_mut(obj) {
                hdr.kind = ObjectKind::WindowStation(ws_id.0);
            }
            (obj, Some(ws_id))
        };

        let access = ObjectTypeId::WindowStation.map_access(req.access);
        let handle = match alloc_gui_handle(procs, store, pid, ws_obj, access, req.attributes) {
            Ok(h) => h,
            Err(st) => {
                if let Some(ws_id) = created_ws_id {
                    store.make_temporary(ws_obj);
                    self.destroy_winstation_object(ws_id, store, ns);
                    let _ = store.release(ws_obj);
                }
                return err_reply(st);
            }
        };
        if created_ws_id.is_some() {
            // Release creator's initial ref so ownership rests solely with the handle (or OBJ_PERMANENT).
            let _ = store.release(ws_obj);
        }
        let mut reply = encode_reply(
            &CreateWinstationReply {
                handle,
                ..Default::default()
            },
            Vec::new(),
        );
        // Wine C `create_winstation` explicitly calls `clear_error()` on `OBJ_OPENIF`.
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    pub fn handle_open_winstation(
        &self,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        store: &mut ObjectStore,
        ns: &Namespace,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: OpenWinstationRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let root_obj = if req.rootdir != 0 {
            match resolve_handle_with_access(procs, pid, req.rootdir, 0) {
                Ok(o) => Some(o),
                Err(st) => return err_reply(st),
            }
        } else {
            None
        };
        let name = decode_utf16_bytes(&raw.data);
        let ci = (req.attributes & OBJ_CASE_INSENSITIVE) != 0;
        let resolved = match ns.resolve_path(store, root_obj, &name, ci, false) {
            Ok(r) if r.remaining.is_empty() => r.object,
            Ok(_) => return err_reply(STATUS_OBJECT_TYPE_MISMATCH),
            Err(st) => return err_reply(st),
        };
        match store.get(resolved).map(|h| &h.kind) {
            Some(ObjectKind::WindowStation(_)) => {}
            Some(_) => return err_reply(STATUS_OBJECT_TYPE_MISMATCH),
            None => return err_reply(STATUS_INVALID_HANDLE),
        }
        let access = ObjectTypeId::WindowStation.map_access(req.access);
        let handle = match alloc_gui_handle(procs, store, pid, resolved, access, req.attributes) {
            Ok(h) => h,
            Err(st) => return err_reply(st),
        };
        encode_reply(
            &OpenWinstationReply {
                handle,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_close_winstation(
        &mut self,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        store: &mut ObjectStore,
        ns: &Namespace,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: CloseWinstationRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        if let Err(st) = self.resolve_winstation_handle(procs, store, pid, req.handle, 0) {
            return err_reply(st);
        }
        let is_active = procs
            .get(pid)
            .is_some_and(|p| p.winstation_handle == req.handle);
        if is_active {
            return err_reply(STATUS_ACCESS_DENIED);
        }
        let obj = match procs.get_mut(pid).and_then(|p| p.handles.close(req.handle).ok()) {
            Some(o) => o,
            None => return err_reply(STATUS_INVALID_HANDLE),
        };
        if let Some(removed) = store.release_from_handle(obj)
            && let ObjectKind::WindowStation(id) = removed.kind
        {
            self.destroy_winstation_object(WinStaId(id), store, ns);
        }
        encode_reply(&CloseWinstationReply::default(), Vec::new())
    }

    pub fn handle_get_process_winstation(
        &self,
        procs: &ProcessTable,
        threads: &ThreadTable,
        current_tid: u32,
    ) -> RawReply {
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let handle = procs.get(pid).map_or(0, |p| p.winstation_handle);
        encode_reply(
            &GetProcessWinstationReply {
                handle,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_set_process_winstation(
        &self,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: SetProcessWinstationRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let (ws_obj, _) = match self.resolve_winstation_handle(procs, store, pid, req.handle, 0) {
            Ok(v) => v,
            Err(st) => return err_reply(st),
        };
        if let Some(proc) = procs.get_mut(pid) {
            proc.winstation = Some(ws_obj);
            proc.winstation_handle = req.handle;
        }
        encode_reply(&SetProcessWinstationReply::default(), Vec::new())
    }

    pub fn handle_enum_winstation(
        &self,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: EnumWinstationRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let max_size = (raw.reply_max_size() as usize / 2) * 2;
        let mut buf = Vec::new();
        let mut count: u32 = 0;
        let mut total: u32 = 0;

        if req.handle != 0 {
            let (_, ws_id) = match self.resolve_winstation_handle(
                procs,
                store,
                pid,
                req.handle,
                WINSTA_ENUMDESKTOPS,
            ) {
                Ok(v) => v,
                Err(st) => return err_reply(st),
            };
            let Some(ws) = self.get_winstation(ws_id) else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            for &desk_id in &ws.desktops {
                let Some(desk) = self.get_desktop(desk_id) else {
                    continue;
                };
                let Some(hdr) = store.get(desk.obj) else {
                    continue;
                };
                if hdr.name.is_empty() {
                    continue;
                }
                count += 1;
                let entry_bytes = (hdr.name.len() + 1) * 2;
                total = total.saturating_add(entry_bytes as u32);
                if (total as usize) <= max_size {
                    for &ch in &hdr.name {
                        buf.extend_from_slice(&ch.to_le_bytes());
                    }
                    buf.extend_from_slice(&0u16.to_le_bytes());
                }
            }
        } else {
            for &ws_id in &self.winstation_order {
                let Some(ws) = self.get_winstation(ws_id) else {
                    continue;
                };
                let Some(hdr) = store.get(ws.obj) else {
                    continue;
                };
                if hdr.name.is_empty() {
                    continue;
                }
                count += 1;
                let entry_bytes = (hdr.name.len() + 1) * 2;
                total = total.saturating_add(entry_bytes as u32);
                if (total as usize) <= max_size {
                    for &ch in &hdr.name {
                        buf.extend_from_slice(&ch.to_le_bytes());
                    }
                    buf.extend_from_slice(&0u16.to_le_bytes());
                }
            }
        }

        let mut reply = encode_reply(
            &EnumWinstationReply {
                count,
                total,
                ..Default::default()
            },
            buf,
        );
        if (total as usize) <= max_size {
            reply.set_error(STATUS_SUCCESS);
        } else {
            reply.set_error(STATUS_BUFFER_TOO_SMALL);
        }
        reply
    }

    pub fn handle_set_winstation_monitors(
        &mut self,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: SetWinstationMonitorsRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let ws_handle = procs.get(pid).map_or(0, |p| p.winstation_handle);
        let (_, ws_id) = match self.resolve_winstation_handle(procs, store, pid, ws_handle, 0) {
            Ok(v) => v,
            Err(st) => return err_reply(st),
        };
        let new_monitors = parse_monitors(&raw.data);
        let (serial, desktop_ids) = {
            let Some(ws) = self.get_winstation_mut(ws_id) else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            if req.increment != 0 || !monitors_equal(&ws.monitors, &new_monitors) {
                ws.monitor_serial = ws.monitor_serial.wrapping_add(1);
            }
            ws.monitors = new_monitors;
            (ws.monitor_serial, ws.desktops.clone())
        };
        for desk_id in desktop_ids {
            if let Some(desk) = self.get_desktop(desk_id) {
                write_shm_struct::<DesktopShm>(&desk.shared, |shm| {
                    shm.monitor_serial = serial;
                });
            }
        }
        encode_reply(
            &SetWinstationMonitorsReply {
                serial,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_create_desktop(
        &mut self,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        store: &mut ObjectStore,
        session_shm: &mut SessionShm,
        mappings: &mut MappingEngine,
        ns: &Namespace,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: CreateDesktopRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let name = decode_utf16_bytes(&raw.data);
        if name.is_empty() {
            return err_reply(STATUS_INVALID_HANDLE);
        }
        if name.contains(&BACKSLASH) {
            return err_reply(STATUS_OBJECT_PATH_SYNTAX_BAD);
        }
        let ws_handle = procs.get(pid).map_or(0, |p| p.winstation_handle);
        let (ws_obj, ws_id) =
            match self.resolve_winstation_handle(procs, store, pid, ws_handle, WINSTA_CREATEDESKTOP)
            {
                Ok(v) => v,
                Err(st) => return err_reply(st),
            };
        let ci = (req.attributes & OBJ_CASE_INSENSITIVE) != 0;

        let existing = self
            .get_winstation(ws_id)
            .and_then(|ws| {
                ws.desktop_names
                    .iter()
                    .find(|(n, _)| names_match(n, &name, ci))
                    .map(|(_, d)| *d)
            });

        let (desk_id, desk_obj, created_desk_id) = if let Some(desk_id) = existing {
            if (req.attributes & OBJ_OPENIF) == 0 {
                return err_reply(STATUS_OBJECT_NAME_COLLISION);
            }
            let Some(desk) = self.get_desktop(desk_id) else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            let inherit_mask = DF_WINE_VIRTUAL_DESKTOP | DF_WINE_ROOT_DESKTOP;
            if (req.flags & inherit_mask) != 0 {
                write_shm_struct::<DesktopShm>(&desk.shared, |shm| {
                    shm.flags |= req.flags & inherit_mask;
                });
            }
            (desk_id, desk.obj, None)
        } else {
            let mut flags = req.flags;
            if (flags & (DF_WINE_ROOT_DESKTOP | DF_WINE_VIRTUAL_DESKTOP)) == 0
                && let Some(cur_desk_id) = self.get_thread_desktop_id(threads, store, current_tid)
                && let Some(cur_desk) = self.get_desktop(cur_desk_id)
            {
                let cur_flags = read_shm_struct::<DesktopShm>(&cur_desk.shared).flags;
                flags |= cur_flags & (DF_WINE_VIRTUAL_DESKTOP | DF_WINE_ROOT_DESKTOP);
            }

            let Some(shared) = session_shm.alloc_shared_object_synced(size_of::<DesktopShm>(), mappings)
            else {
                return err_reply(STATUS_NO_MEMORY);
            };
            let monitor_serial = self.get_winstation(ws_id).map_or(1, |w| w.monitor_serial);
            write_shm_struct::<DesktopShm>(&shared, |shm| {
                shm.flags = flags;
                shm.cursor = SharedCursor {
                    x: 0,
                    y: 0,
                    last_change: 0,
                    clip: Rectangle {
                        left: 0,
                        top: 0,
                        right: 0,
                        bottom: 0,
                    },
                };
                shm.keystate = [0; 256];
                shm.keystate_serial = 1;
                shm.monitor_serial = monitor_serial;
            });

            let desk_obj = store.insert(
                ObjectKind::Desktop(0),
                ObjectTypeId::Desktop,
                (req.attributes & OBJ_PERMANENT) != 0,
                Vec::new(),
            );
            let desk_id = self.alloc_desktop_slot(desk_obj, ws_id, shared);
            if let Some(hdr) = store.get_mut(desk_obj) {
                hdr.kind = ObjectKind::Desktop(desk_id.0);
                hdr.parent_dir = Some(ws_obj);
                hdr.name = name.clone();
            }
            store.grab(ws_obj);
            if let Some(ws) = self.get_winstation_mut(ws_id) {
                ws.desktops.push(desk_id);
                ws.desktop_names.push((name, desk_id));
            }
            (desk_id, desk_obj, Some(desk_id))
        };

        let access = ObjectTypeId::Desktop.map_access(req.access);
        let handle = match alloc_gui_handle(procs, store, pid, desk_obj, access, req.attributes) {
            Ok(h) => h,
            Err(st) => {
                if let Some(new_id) = created_desk_id {
                    store.make_temporary(desk_obj);
                    self.destroy_desktop_object(new_id, session_shm, store, ns);
                    let _ = store.release(desk_obj);
                }
                return err_reply(st);
            }
        };
        if created_desk_id.is_some() {
            // Release creator's initial ref so ownership rests solely with the handle (or OBJ_PERMANENT).
            let _ = store.release(desk_obj);
        }

        if self.get_winstation(ws_id).is_some_and(|w| w.input_desktop.is_none()) {
            let _ = self.set_input_desktop_inner(ws_id, Some(desk_id));
        }
        let mut reply = encode_reply(
            &CreateDesktopReply {
                handle,
                ..Default::default()
            },
            Vec::new(),
        );
        // Wine C `create_desktop` explicitly calls `clear_error()` on `OBJ_OPENIF`.
        reply.set_error(STATUS_SUCCESS);
        reply
    }

    pub fn handle_open_desktop(
        &self,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        store: &mut ObjectStore,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: OpenDesktopRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let ws_handle = if req.winsta != 0 {
            req.winsta
        } else {
            procs.get(pid).map_or(0, |p| p.winstation_handle)
        };
        let (_, ws_id) = match self.resolve_winstation_handle(procs, store, pid, ws_handle, 0) {
            Ok(v) => v,
            Err(st) => return err_reply(st),
        };
        let name = decode_utf16_bytes(&raw.data);
        if name.contains(&BACKSLASH) {
            return err_reply(STATUS_OBJECT_PATH_SYNTAX_BAD);
        }
        let ci = (req.attributes & OBJ_CASE_INSENSITIVE) != 0;
        let Some(desk_id) = self.get_winstation(ws_id).and_then(|ws| {
            ws.desktop_names
                .iter()
                .find(|(n, _)| names_match(n, &name, ci))
                .map(|(_, d)| *d)
        }) else {
            return err_reply(STATUS_OBJECT_NAME_NOT_FOUND);
        };
        let Some(desk_obj) = self.get_desktop(desk_id).map(|d| d.obj) else {
            return err_reply(STATUS_OBJECT_NAME_NOT_FOUND);
        };
        let access = ObjectTypeId::Desktop.map_access(req.access);
        let handle = match alloc_gui_handle(procs, store, pid, desk_obj, access, req.attributes) {
            Ok(h) => h,
            Err(st) => return err_reply(st),
        };
        encode_reply(
            &OpenDesktopReply {
                handle,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_open_input_desktop(
        &self,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        store: &mut ObjectStore,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: OpenInputDesktopRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let ws_handle = procs.get(pid).map_or(0, |p| p.winstation_handle);
        let (_, ws_id) = match self.resolve_winstation_handle(procs, store, pid, ws_handle, 0) {
            Ok(v) => v,
            Err(st) => return err_reply(st),
        };
        let Some(ws) = self.get_winstation(ws_id) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        if (ws.flags & WSF_VISIBLE) == 0 {
            return err_reply(STATUS_ILLEGAL_FUNCTION);
        }
        let handle = if let Some(desk_id) = ws.input_desktop
            && let Some(desk) = self.get_desktop(desk_id)
        {
            let access = ObjectTypeId::Desktop.map_access(req.access);
            match alloc_gui_handle(procs, store, pid, desk.obj, access, req.attributes) {
                Ok(h) => h,
                Err(st) => return err_reply(st),
            }
        } else {
            0
        };
        encode_reply(
            &OpenInputDesktopReply {
                handle,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_set_input_desktop(
        &mut self,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: SetInputDesktopRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let ws_handle = procs.get(pid).map_or(0, |p| p.winstation_handle);
        let (_, ws_id) = match self.resolve_winstation_handle(procs, store, pid, ws_handle, 0) {
            Ok(v) => v,
            Err(st) => return err_reply(st),
        };
        let (_, desk_id) = match self.resolve_desktop_handle(procs, store, pid, req.handle, 0) {
            Ok(v) => v,
            Err(st) => return err_reply(st),
        };
        if !self.set_input_desktop_inner(ws_id, Some(desk_id)) {
            return err_reply(STATUS_ILLEGAL_FUNCTION);
        }
        encode_reply(&SetInputDesktopReply::default(), Vec::new())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_close_desktop(
        &mut self,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        store: &mut ObjectStore,
        session_shm: &mut SessionShm,
        ns: &Namespace,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: CloseDesktopRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        if let Err(st) = self.resolve_desktop_handle(procs, store, pid, req.handle, 0) {
            return err_reply(st);
        }
        let in_use = match procs.get(pid) {
            Some(proc) => {
                proc.desktop_handle == req.handle
                    || proc.threads.iter().any(|&tid| {
                        threads
                            .get(tid)
                            .is_some_and(|t| t.desktop_handle == req.handle)
                    })
            }
            None => return err_reply(STATUS_INVALID_HANDLE),
        };
        if in_use {
            return err_reply(STATUS_DEVICE_BUSY);
        }
        let obj = match procs.get_mut(pid).and_then(|p| p.handles.close(req.handle).ok()) {
            Some(o) => o,
            None => return err_reply(STATUS_INVALID_HANDLE),
        };
        if let Some(removed) = store.release_from_handle(obj)
            && let ObjectKind::Desktop(id) = removed.kind
        {
            self.destroy_desktop_object(DesktopId(id), session_shm, store, ns);
        }
        encode_reply(&CloseDesktopReply::default(), Vec::new())
    }

    pub fn handle_get_thread_desktop(
        &self,
        threads: &ThreadTable,
        store: &ObjectStore,
        raw: &RawRequest,
    ) -> RawReply {
        let req: GetThreadDesktopRequest = decode_req(raw);
        let Some(thr) = threads.get(req.tid) else {
            return err_reply(STATUS_INVALID_CID);
        };
        let locator = thr
            .desktop
            .and_then(|obj| match store.get(obj)?.kind {
                ObjectKind::Desktop(id) => self.get_desktop(DesktopId(id)).map(|d| d.shared.locator()),
                _ => None,
            })
            .unwrap_or_default();
        encode_reply(
            &GetThreadDesktopReply {
                locator,
                handle: thr.desktop_handle,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_set_thread_desktop(
        &mut self,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        store: &ObjectStore,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: SetThreadDesktopRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let ws_handle = procs.get(pid).map_or(0, |p| p.winstation_handle);
        let (_, ws_id) = match self.resolve_winstation_handle(procs, store, pid, ws_handle, 0) {
            Ok(v) => v,
            Err(st) => return err_reply(st),
        };
        let (new_desk_obj, new_desk_id) =
            match self.resolve_desktop_handle(procs, store, pid, req.handle, 0) {
                Ok(v) => v,
                Err(st) => return err_reply(st),
            };
        let Some(new_desk_ws) = self.get_desktop(new_desk_id).map(|d| d.winstation) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        if new_desk_ws != ws_id {
            return err_reply(STATUS_ACCESS_DENIED);
        }
        let proc_is_system = procs.get(pid).is_some_and(|p| p.is_system);
        let (old_desk_id, desktop_users) = match threads.get(current_tid) {
            Some(thr) => {
                let old = thr.desktop.and_then(|o| match store.get(o)?.kind {
                    ObjectKind::Desktop(id) => Some(DesktopId(id)),
                    _ => None,
                });
                (old, thr.desktop_users)
            }
            None => return err_reply(STATUS_INVALID_HANDLE),
        };
        let now_ns = crate::standalone::select::clock_monotonic_ns();
        let mut status = STATUS_SUCCESS;
        let mut locator = ObjLocator::default();

        if old_desk_id != Some(new_desk_id) && desktop_users > 0 {
            status = STATUS_DEVICE_BUSY;
        } else {
            if let Some(thr) = threads.get_mut(current_tid) {
                thr.desktop = Some(new_desk_obj);
                thr.desktop_handle = req.handle;
            }
            if old_desk_id != Some(new_desk_id) {
                if let Some(old_id) = old_desk_id {
                    if let Some(old_desk) = self.get_desktop_mut(old_id) {
                        old_desk.threads.retain(|&t| t != current_tid);
                    }
                    if !proc_is_system {
                        let owner_threads = self.owner_running_threads_for_desktop(old_id, procs);
                        self.remove_desktop_user(old_id, owner_threads, now_ns);
                    }
                }
                self.add_desktop_thread(new_desk_id, current_tid, proc_is_system);
            }
            if let Some(desk) = self.get_desktop(new_desk_id) {
                locator = desk.shared.locator();
            }
        }

        if procs.get(pid).is_some_and(|p| p.desktop.is_none()) {
            self.set_process_default_desktop(
                procs,
                threads,
                pid,
                new_desk_id,
                new_desk_obj,
                req.handle,
            );
        }

        let mut reply = encode_reply(
            &SetThreadDesktopReply {
                locator,
                ..Default::default()
            },
            Vec::new(),
        );
        reply.set_error(status);
        reply
    }

    pub fn handle_get_thread_layout(
        &self,
        threads: &ThreadTable,
        raw: &RawRequest,
    ) -> RawReply {
        let req: GetThreadLayoutRequest = decode_req(raw);
        let Some(thr) = threads.get(req.tid) else {
            return err_reply(STATUS_INVALID_CID);
        };
        encode_reply(
            &GetThreadLayoutReply {
                layout: thr.kbd_layout,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_set_thread_layout(
        &self,
        threads: &mut ThreadTable,
        raw: &RawRequest,
    ) -> RawReply {
        let req: SetThreadLayoutRequest = decode_req(raw);
        let Some(thr) = threads.get_mut(req.tid) else {
            return err_reply(STATUS_INVALID_CID);
        };
        thr.kbd_layout = req.layout;
        encode_reply(&SetThreadLayoutReply::default(), Vec::new())
    }

    pub fn handle_set_user_object_info(
        &mut self,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
        current_tid: u32,
        raw: &RawRequest,
    ) -> RawReply {
        let req: SetUserObjectInfoRequest = decode_req(raw);
        let Some(pid) = threads.get(current_tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let obj = match resolve_handle_with_access(procs, pid, req.handle, 0) {
            Ok(o) => o,
            Err(st) => return err_reply(st),
        };
        let Some(hdr) = store.get(obj) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let max_bytes = raw.reply_max_size() as usize;

        match hdr.kind {
            ObjectKind::Desktop(id) => {
                let desk_id = DesktopId(id);
                let (old_flags, ws_id) = {
                    let Some(desk) = self.get_desktop_mut(desk_id) else {
                        return err_reply(STATUS_INVALID_HANDLE);
                    };
                    let old_flags = read_shm_struct::<DesktopShm>(&desk.shared).flags;
                    if (req.flags & SET_USER_OBJECT_SET_FLAGS) != 0 {
                        write_shm_struct::<DesktopShm>(&desk.shared, |shm| {
                            shm.flags = req.obj_flags;
                        });
                    }
                    if (req.flags & SET_USER_OBJECT_SET_CLOSE_TIMEOUT) != 0 {
                        desk.close_timeout_val = req.close_timeout;
                    }
                    (old_flags, desk.winstation)
                };
                let name_bytes = if max_bytes > 0 && (req.flags & SET_USER_OBJECT_GET_FULL_NAME) != 0
                {
                    let ws_name = self
                        .get_winstation(ws_id)
                        .and_then(|w| store.get(w.obj))
                        .map(|h| h.name.as_slice())
                        .unwrap_or(&[]);
                    let mut full = Vec::with_capacity(ws_name.len() + 1 + hdr.name.len());
                    full.extend_from_slice(ws_name);
                    full.push(BACKSLASH);
                    full.extend_from_slice(&hdr.name);
                    encode_utf16_truncated(&full, max_bytes)
                } else {
                    encode_utf16_truncated(&hdr.name, max_bytes)
                };
                encode_reply(
                    &SetUserObjectInfoReply {
                        is_desktop: 1,
                        old_obj_flags: old_flags,
                        ..Default::default()
                    },
                    name_bytes,
                )
            }
            ObjectKind::WindowStation(id) => {
                let Some(ws) = self.get_winstation_mut(WinStaId(id)) else {
                    return err_reply(STATUS_INVALID_HANDLE);
                };
                let old_flags = ws.flags;
                if (req.flags & SET_USER_OBJECT_SET_FLAGS) != 0 {
                    ws.flags = req.obj_flags;
                }
                let name_bytes = encode_utf16_truncated(&hdr.name, max_bytes);
                encode_reply(
                    &SetUserObjectInfoReply {
                        is_desktop: 0,
                        old_obj_flags: old_flags,
                        ..Default::default()
                    },
                    name_bytes,
                )
            }
            _ => err_reply(STATUS_OBJECT_TYPE_MISMATCH),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::RequestCode;
    use crate::registry::Registry;
    use crate::standalone::fd::FdCore;
    use crate::standalone::sync::SyncEngine;
    use crate::standalone::token::TokenStore;

    fn encode_req<T: Copy>(code: RequestCode, body: &T, data: Vec<u8>, reply_max: u32) -> RawRequest {
        let mut req = RawRequest::zeroed();
        let sz = size_of::<T>().min(req.fixed.len());
        unsafe {
            core::ptr::copy_nonoverlapping(
                (body as *const T).cast::<u8>(),
                req.fixed.as_mut_ptr(),
                sz,
            );
        }
        req.write_i32(0, code as i32);
        req.write_u32(4, data.len() as u32);
        req.write_u32(8, reply_max);
        req.data = data;
        req
    }

    fn utf16_bytes(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    fn parse_utf16_multi_sz(bytes: &[u8]) -> Vec<String> {
        let words: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        words
            .split(|&w| w == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect()
    }

    fn decode_reply<T: Copy + Default>(reply: &RawReply) -> T {
        let mut out = T::default();
        let sz = size_of::<T>();
        unsafe {
            core::ptr::copy_nonoverlapping(
                reply.fixed.as_ptr(),
                (&mut out as *mut T).cast::<u8>(),
                sz.min(reply.fixed.len()),
            );
        }
        out
    }

    fn struct_to_bytes<T: Copy>(items: &[T]) -> Vec<u8> {
        let n = std::mem::size_of_val(items);
        let mut out = vec![0u8; n];
        if n > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    items.as_ptr().cast::<u8>(),
                    out.as_mut_ptr(),
                    n,
                );
            }
        }
        out
    }

    struct TestEnv {
        _tmp: tempfile::TempDir,
        store: ObjectStore,
        ns: Namespace,
        procs: ProcessTable,
        threads: ThreadTable,
        sync: SyncEngine,
        tokens: TokenStore,
        atoms: AtomTables,
        mappings: MappingEngine,
        _fd_core: FdCore,
        session_shm: SessionShm,
        winsta: WinStaEngine,
        pid: u32,
        tid: u32,
        winstations_dir_handle: u32,
    }

    impl TestEnv {
        fn new() -> Self {
            let tmp = tempfile::tempdir().expect("tempdir");
            let mut store = ObjectStore::new();
            let reg = Registry::new_empty();
            let ns = Namespace::init(&mut store, &reg);
            let mut procs = ProcessTable::new(crate::protocol::IMAGE_FILE_MACHINE_AMD64);
            let mut threads = ThreadTable::new();
            let mut sync = SyncEngine::detect(0, true, true);
            let mut tokens = TokenStore::new();
            let atoms = AtomTables::new();
            let mut mappings = MappingEngine::new(tmp.path().to_path_buf());
            let mut fd_core = FdCore::new();
            let (_sess_obj, session_shm) = SessionShm::create_session_mapping(
                tmp.path(),
                &mut mappings,
                &mut fd_core,
                &mut store,
                &ns,
                &mut sync,
            )
            .expect("create session shm");
            let (pid, _proc_obj) = procs.create_bootstrap_process(
                &mut store,
                &mut sync,
                &mut tokens,
                None,
                crate::protocol::IMAGE_FILE_MACHINE_AMD64,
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
            let ws_dir = session_winstations_dir(&store, &ns, 1).expect("WindowStations dir");
            let winstations_dir_handle =
                alloc_gui_handle(&mut procs, &mut store, pid, ws_dir, 0x000F_000F, 0)
                    .expect("dir handle");
            Self {
                _tmp: tmp,
                store,
                ns,
                procs,
                threads,
                sync,
                tokens,
                atoms,
                mappings,
                _fd_core: fd_core,
                session_shm,
                winsta: WinStaEngine::new(),
                pid,
                tid,
                winstations_dir_handle,
            }
        }

        fn create_winstation(&mut self, name: &str, flags: u32, attrs: u32) -> (u32, u32) {
            let req = encode_req(
                RequestCode::CreateWinstation,
                &CreateWinstationRequest {
                    flags,
                    access: STANDARD_RIGHTS_REQUIRED | WINSTA_ALL_ACCESS,
                    attributes: attrs,
                    rootdir: self.winstations_dir_handle,
                    ..Default::default()
                },
                utf16_bytes(name),
                0,
            );
            let rep = self.winsta.handle_create_winstation(
                &mut self.procs,
                &self.threads,
                &mut self.store,
                &self.ns,
                &mut self.atoms,
                self.tid,
                &req,
            );
            let body: CreateWinstationReply = decode_reply(&rep);
            (rep.error(), body.handle)
        }

        fn create_desktop(&mut self, name: &str, flags: u32, attrs: u32) -> (u32, u32) {
            let req = encode_req(
                RequestCode::CreateDesktop,
                &CreateDesktopRequest {
                    flags,
                    access: STANDARD_RIGHTS_REQUIRED | DESKTOP_ALL_ACCESS,
                    attributes: attrs,
                    ..Default::default()
                },
                utf16_bytes(name),
                0,
            );
            let rep = self.winsta.handle_create_desktop(
                &mut self.procs,
                &self.threads,
                &mut self.store,
                &mut self.session_shm,
                &mut self.mappings,
                &self.ns,
                self.tid,
                &req,
            );
            let body: CreateDesktopReply = decode_reply(&rep);
            (rep.error(), body.handle)
        }

        fn set_process_winstation(&mut self, handle: u32) -> u32 {
            let req = encode_req(
                RequestCode::SetProcessWinstation,
                &SetProcessWinstationRequest {
                    handle,
                    ..Default::default()
                },
                Vec::new(),
                0,
            );
            self.winsta
                .handle_set_process_winstation(
                    &mut self.procs,
                    &self.threads,
                    &self.store,
                    self.tid,
                    &req,
                )
                .error()
        }

        fn set_thread_desktop(&mut self, handle: u32) -> (u32, ObjLocator) {
            let req = encode_req(
                RequestCode::SetThreadDesktop,
                &SetThreadDesktopRequest {
                    handle,
                    ..Default::default()
                },
                Vec::new(),
                0,
            );
            let rep = self.winsta.handle_set_thread_desktop(
                &mut self.procs,
                &mut self.threads,
                &self.store,
                self.tid,
                &req,
            );
            let body: SetThreadDesktopReply = decode_reply(&rep);
            (rep.error(), body.locator)
        }
    }

    #[test]
    fn create_open_enum_winstation_and_desktop_updates_shm_monitors() {
        let mut env = TestEnv::new();

        // Create WinSta0 under \Sessions\1\Windows\WindowStations
        let (st, ws_h) = env.create_winstation("WinSta0", WSF_VISIBLE, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        assert_ne!(ws_h, 0);

        // Open WinSta0 case-insensitively and confirm it resolves to the same ObjectId.
        let open_ws_req = encode_req(
            RequestCode::OpenWinstation,
            &OpenWinstationRequest {
                access: WINSTA_ENUMDESKTOPS | WINSTA_ENUMERATE,
                attributes: OBJ_CASE_INSENSITIVE,
                rootdir: env.winstations_dir_handle,
                ..Default::default()
            },
            utf16_bytes("winsta0"),
            0,
        );
        let open_ws_rep = env.winsta.handle_open_winstation(
            &mut env.procs,
            &env.threads,
            &mut env.store,
            &env.ns,
            env.tid,
            &open_ws_req,
        );
        assert_eq!(open_ws_rep.error(), STATUS_SUCCESS);
        let open_ws_body: OpenWinstationReply = decode_reply(&open_ws_rep);
        assert_ne!(open_ws_body.handle, 0);

        // Duplicate creation without OBJ_OPENIF collides; with OBJ_OPENIF succeeds cleanly.
        let (st_dup, _) = env.create_winstation("WINSTA0", WSF_VISIBLE, OBJ_CASE_INSENSITIVE);
        assert_eq!(st_dup, STATUS_OBJECT_NAME_COLLISION);
        let (st_reopen, _) =
            env.create_winstation("WINSTA0", WSF_VISIBLE, OBJ_CASE_INSENSITIVE | OBJ_OPENIF);
        assert_eq!(st_reopen, STATUS_SUCCESS);

        // Set process winstation & verify get_process_winstation.
        assert_eq!(env.set_process_winstation(ws_h), STATUS_SUCCESS);
        let get_ws = env
            .winsta
            .handle_get_process_winstation(&env.procs, &env.threads, env.tid);
        assert_eq!(decode_reply::<GetProcessWinstationReply>(&get_ws).handle, ws_h);

        // Active winstation handle cannot be closed.
        let close_active_ws = env.winsta.handle_close_winstation(
            &mut env.procs,
            &env.threads,
            &mut env.store,
            &env.ns,
            env.tid,
            &encode_req(
                RequestCode::CloseWinstation,
                &CloseWinstationRequest {
                    handle: ws_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(close_active_ws.error(), STATUS_ACCESS_DENIED);

        // Create Default desktop & bind thread desktop.
        let (st, desk_h) = env.create_desktop("Default", 0, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        assert_ne!(desk_h, 0);
        let (st, loc) = env.set_thread_desktop(desk_h);
        assert_eq!(st, STATUS_SUCCESS);
        assert_ne!(loc.id, 0);

        let desk_id = env
            .winsta
            .get_thread_desktop_id(&env.threads, &env.store, env.tid)
            .expect("thread desktop id");
        let initial_shm = read_shm_struct::<DesktopShm>(env.winsta.desktop_shm_ref(desk_id).unwrap());
        assert_eq!(initial_shm.monitor_serial, 1);
        assert_eq!(initial_shm.keystate_serial, 1);
        assert_eq!(initial_shm.keystate, [0; 256]);
        assert_eq!(initial_shm.cursor.x, 0);
        assert_eq!(initial_shm.cursor.y, 0);

        // Open desktop case-insensitively.
        let open_desk_rep = env.winsta.handle_open_desktop(
            &mut env.procs,
            &env.threads,
            &mut env.store,
            env.tid,
            &encode_req(
                RequestCode::OpenDesktop,
                &OpenDesktopRequest {
                    winsta: 0,
                    flags: 0,
                    access: DESKTOP_ENUMERATE,
                    attributes: OBJ_CASE_INSENSITIVE,
                    ..Default::default()
                },
                utf16_bytes("default"),
                0,
            ),
        );
        assert_eq!(open_desk_rep.error(), STATUS_SUCCESS);
        assert_ne!(decode_reply::<OpenDesktopReply>(&open_desk_rep).handle, 0);

        // Verify get_thread_desktop returns handle and matching SHM locator.
        let gtd_rep = env.winsta.handle_get_thread_desktop(
            &env.threads,
            &env.store,
            &encode_req(
                RequestCode::GetThreadDesktop,
                &GetThreadDesktopRequest {
                    tid: env.tid,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        let gtd: GetThreadDesktopReply = decode_reply(&gtd_rep);
        assert_eq!(gtd.handle, desk_h);
        assert_eq!(gtd.locator, loc);

        // Update monitors with 2 MonitorInfo entries and verify DesktopShm.monitor_serial increments.
        let monitors = [
            MonitorInfo {
                raw: Rectangle {
                    left: 0,
                    top: 0,
                    right: 1920,
                    bottom: 1080,
                },
                virt: Rectangle {
                    left: 0,
                    top: 0,
                    right: 1920,
                    bottom: 1080,
                },
                flags: 1,
                dpi: 96,
            },
            MonitorInfo {
                raw: Rectangle {
                    left: 1920,
                    top: 0,
                    right: 3840,
                    bottom: 1080,
                },
                virt: Rectangle {
                    left: 1920,
                    top: 0,
                    right: 3840,
                    bottom: 1080,
                },
                flags: 0,
                dpi: 96,
            },
        ];
        let mon_rep = env.winsta.handle_set_winstation_monitors(
            &env.procs,
            &env.threads,
            &env.store,
            env.tid,
            &encode_req(
                RequestCode::SetWinstationMonitors,
                &SetWinstationMonitorsRequest {
                    increment: 0,
                    ..Default::default()
                },
                struct_to_bytes(&monitors),
                0,
            ),
        );
        assert_eq!(mon_rep.error(), STATUS_SUCCESS);
        let mon_body: SetWinstationMonitorsReply = decode_reply(&mon_rep);
        assert_eq!(mon_body.serial, 2);
        let updated_shm = read_shm_struct::<DesktopShm>(env.winsta.desktop_shm_ref(desk_id).unwrap());
        assert_eq!(updated_shm.monitor_serial, 2);

        // Sending identical monitors with increment=0 keeps serial unchanged; increment=1 bumps it.
        let mon_same = env.winsta.handle_set_winstation_monitors(
            &env.procs,
            &env.threads,
            &env.store,
            env.tid,
            &encode_req(
                RequestCode::SetWinstationMonitors,
                &SetWinstationMonitorsRequest {
                    increment: 0,
                    ..Default::default()
                },
                struct_to_bytes(&monitors),
                0,
            ),
        );
        assert_eq!(decode_reply::<SetWinstationMonitorsReply>(&mon_same).serial, 2);
        let mon_inc = env.winsta.handle_set_winstation_monitors(
            &env.procs,
            &env.threads,
            &env.store,
            env.tid,
            &encode_req(
                RequestCode::SetWinstationMonitors,
                &SetWinstationMonitorsRequest {
                    increment: 1,
                    ..Default::default()
                },
                struct_to_bytes(&monitors),
                0,
            ),
        );
        assert_eq!(decode_reply::<SetWinstationMonitorsReply>(&mon_inc).serial, 3);
        assert_eq!(
            read_shm_struct::<DesktopShm>(env.winsta.desktop_shm_ref(desk_id).unwrap())
                .monitor_serial,
            3
        );

        // Enumerate winstations (handle = 0) -> ["WinSta0"].
        let enum_ws = env.winsta.handle_enum_winstation(
            &env.procs,
            &env.threads,
            &env.store,
            env.tid,
            &encode_req(
                RequestCode::EnumWinstation,
                &EnumWinstationRequest {
                    handle: 0,
                    ..Default::default()
                },
                Vec::new(),
                256,
            ),
        );
        assert_eq!(enum_ws.error(), STATUS_SUCCESS);
        let enum_ws_body: EnumWinstationReply = decode_reply(&enum_ws);
        assert_eq!(enum_ws_body.count, 1);
        assert_eq!(parse_utf16_multi_sz(&enum_ws.data), vec!["WinSta0"]);

        // Enumerate desktops (handle = ws_h) -> ["Default"].
        let enum_d = env.winsta.handle_enum_winstation(
            &env.procs,
            &env.threads,
            &env.store,
            env.tid,
            &encode_req(
                RequestCode::EnumWinstation,
                &EnumWinstationRequest {
                    handle: ws_h,
                    ..Default::default()
                },
                Vec::new(),
                256,
            ),
        );
        assert_eq!(enum_d.error(), STATUS_SUCCESS);
        let enum_d_body: EnumWinstationReply = decode_reply(&enum_d);
        assert_eq!(enum_d_body.count, 1);
        assert_eq!(parse_utf16_multi_sz(&enum_d.data), vec!["Default"]);

        // Buffer too small reports total and STATUS_BUFFER_TOO_SMALL.
        let enum_small = env.winsta.handle_enum_winstation(
            &env.procs,
            &env.threads,
            &env.store,
            env.tid,
            &encode_req(
                RequestCode::EnumWinstation,
                &EnumWinstationRequest {
                    handle: ws_h,
                    ..Default::default()
                },
                Vec::new(),
                4,
            ),
        );
        assert_eq!(enum_small.error(), STATUS_BUFFER_TOO_SMALL);
        let small_body: EnumWinstationReply = decode_reply(&enum_small);
        assert_eq!(small_body.count, 1);
        assert_eq!(small_body.total, (("Default".len() + 1) * 2) as u32);
    }

    #[test]
    fn input_desktop_open_and_set_updates_flags_and_layout() {
        let mut env = TestEnv::new();

        // Create invisible winstation first -> open_input_desktop fails with STATUS_ILLEGAL_FUNCTION.
        let (st, ws_h) = env.create_winstation("WinSta0", 0, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(env.set_process_winstation(ws_h), STATUS_SUCCESS);

        let (st, desk1_h) = env.create_desktop("Default", 0, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        let (st, desk2_h) = env.create_desktop("Winlogon", 0, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);

        let open_in_fail = env.winsta.handle_open_input_desktop(
            &mut env.procs,
            &env.threads,
            &mut env.store,
            env.tid,
            &encode_req(
                RequestCode::OpenInputDesktop,
                &OpenInputDesktopRequest {
                    access: DESKTOP_ALL_ACCESS,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(open_in_fail.error(), STATUS_ILLEGAL_FUNCTION);

        // Set WSF_VISIBLE via set_user_object_info.
        let set_ws_flags = env.winsta.handle_set_user_object_info(
            &env.procs,
            &env.threads,
            &env.store,
            env.tid,
            &encode_req(
                RequestCode::SetUserObjectInfo,
                &SetUserObjectInfoRequest {
                    handle: ws_h,
                    flags: SET_USER_OBJECT_SET_FLAGS,
                    obj_flags: WSF_VISIBLE,
                    close_timeout: 0,
                    ..Default::default()
                },
                Vec::new(),
                128,
            ),
        );
        assert_eq!(set_ws_flags.error(), STATUS_SUCCESS);
        let ws_info: SetUserObjectInfoReply = decode_reply(&set_ws_flags);
        assert_eq!(ws_info.is_desktop, 0);
        assert_eq!(ws_info.old_obj_flags, 0);
        assert_eq!(
            String::from_utf16_lossy(&decode_utf16_bytes(&set_ws_flags.data)),
            "WinSta0"
        );

        // set_input_desktop -> desk2, then open_input_desktop returns a handle to desk2.
        let set_in = env.winsta.handle_set_input_desktop(
            &env.procs,
            &env.threads,
            &env.store,
            env.tid,
            &encode_req(
                RequestCode::SetInputDesktop,
                &SetInputDesktopRequest {
                    handle: desk2_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(set_in.error(), STATUS_SUCCESS);
        let open_in = env.winsta.handle_open_input_desktop(
            &mut env.procs,
            &env.threads,
            &mut env.store,
            env.tid,
            &encode_req(
                RequestCode::OpenInputDesktop,
                &OpenInputDesktopRequest {
                    access: DESKTOP_ALL_ACCESS,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(open_in.error(), STATUS_SUCCESS);
        let in_h = decode_reply::<OpenInputDesktopReply>(&open_in).handle;
        assert_ne!(in_h, 0);
        let in_obj = env.procs.get(env.pid).unwrap().handles.get(in_h).unwrap().obj;
        let d2_obj = env.procs.get(env.pid).unwrap().handles.get(desk2_h).unwrap().obj;
        assert_eq!(in_obj, d2_obj);

        // Set thread layout and read it back.
        let set_layout = env.winsta.handle_set_thread_layout(
            &mut env.threads,
            &encode_req(
                RequestCode::SetThreadLayout,
                &SetThreadLayoutRequest {
                    tid: env.tid,
                    layout: 0x0409_0409,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(set_layout.error(), STATUS_SUCCESS);
        let get_layout = env.winsta.handle_get_thread_layout(
            &env.threads,
            &encode_req(
                RequestCode::GetThreadLayout,
                &GetThreadLayoutRequest {
                    tid: env.tid,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(get_layout.error(), STATUS_SUCCESS);
        assert_eq!(decode_reply::<GetThreadLayoutReply>(&get_layout).layout, 0x0409_0409);

        // Set desktop flags (DF_ALLOWOTHERACCOUNTHOOK) + close timeout + full name query.
        let set_d_info = env.winsta.handle_set_user_object_info(
            &env.procs,
            &env.threads,
            &env.store,
            env.tid,
            &encode_req(
                RequestCode::SetUserObjectInfo,
                &SetUserObjectInfoRequest {
                    handle: desk1_h,
                    flags: SET_USER_OBJECT_SET_FLAGS
                        | SET_USER_OBJECT_GET_FULL_NAME
                        | SET_USER_OBJECT_SET_CLOSE_TIMEOUT,
                    obj_flags: DF_ALLOWOTHERACCOUNTHOOK,
                    close_timeout: 500,
                    ..Default::default()
                },
                Vec::new(),
                128,
            ),
        );
        assert_eq!(set_d_info.error(), STATUS_SUCCESS);
        let d_info: SetUserObjectInfoReply = decode_reply(&set_d_info);
        assert_eq!(d_info.is_desktop, 1);
        assert_eq!(d_info.old_obj_flags, 0);
        assert_eq!(
            String::from_utf16_lossy(&decode_utf16_bytes(&set_d_info.data)),
            r"WinSta0\Default"
        );

        // Bind thread desktop to desk1, verify DF_ALLOWOTHERACCOUNTHOOK in DesktopShm.
        let (st, _) = env.set_thread_desktop(desk1_h);
        assert_eq!(st, STATUS_SUCCESS);
        let desk1_id = env
            .winsta
            .get_thread_desktop_id(&env.threads, &env.store, env.tid)
            .unwrap();
        assert_eq!(
            read_shm_struct::<DesktopShm>(env.winsta.desktop_shm_ref(desk1_id).unwrap()).flags,
            DF_ALLOWOTHERACCOUNTHOOK
        );
        assert_eq!(env.winsta.get_desktop(desk1_id).unwrap().close_timeout_val, 500);

        // close_desktop refuses to close a desktop assigned to the caller's thread (STATUS_DEVICE_BUSY).
        let close_busy = env.winsta.handle_close_desktop(
            &mut env.procs,
            &env.threads,
            &mut env.store,
            &mut env.session_shm,
            &env.ns,
            env.tid,
            &encode_req(
                RequestCode::CloseDesktop,
                &CloseDesktopRequest {
                    handle: desk1_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(close_busy.error(), STATUS_DEVICE_BUSY);

        // set_thread_desktop refuses switch when desktop_users > 0 (STATUS_DEVICE_BUSY).
        env.winsta.add_thread_desktop_user(&mut env.threads, env.tid);
        env.winsta.add_thread_desktop_user(&mut env.threads, env.tid);
        assert_eq!(env.threads.get(env.tid).unwrap().desktop_users, 2);
        let (st_busy_switch, _) = env.set_thread_desktop(desk2_h);
        assert_eq!(st_busy_switch, STATUS_DEVICE_BUSY);
        env.winsta.remove_thread_desktop_user(&mut env.threads, env.tid);
        assert_eq!(env.threads.get(env.tid).unwrap().desktop_users, 1);
        let (st_still_busy, _) = env.set_thread_desktop(desk2_h);
        assert_eq!(st_still_busy, STATUS_DEVICE_BUSY);
        env.winsta.remove_thread_desktop_user(&mut env.threads, env.tid);
        assert_eq!(env.threads.get(env.tid).unwrap().desktop_users, 0);

        // Unused desktop handle (in_h) closes cleanly.
        let close_ok = env.winsta.handle_close_desktop(
            &mut env.procs,
            &env.threads,
            &mut env.store,
            &mut env.session_shm,
            &env.ns,
            env.tid,
            &encode_req(
                RequestCode::CloseDesktop,
                &CloseDesktopRequest {
                    handle: in_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(close_ok.error(), STATUS_SUCCESS);
    }

    #[test]
    fn refcount_and_desktop_shm_freed_on_last_close_and_permanent_error_cleanup() {
        let mut env = TestEnv::new();

        // Create WinSta0 -> ref_count must be 1 (owned solely by the returned handle).
        let (st, ws_h) = env.create_winstation("WinSta0", WSF_VISIBLE, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        let ws_obj = env.procs.get(env.pid).unwrap().handles.get(ws_h).unwrap().obj;
        assert_eq!(env.store.get(ws_obj).unwrap().ref_count, 1);
        assert_eq!(env.set_process_winstation(ws_h), STATUS_SUCCESS);

        // Create Default desktop -> desktop ref_count == 1, ws ref_count == 2 (handle + desktop's ref).
        let (st, desk_h) = env.create_desktop("Default", 0, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        let desk_obj = env.procs.get(env.pid).unwrap().handles.get(desk_h).unwrap().obj;
        assert_eq!(env.store.get(desk_obj).unwrap().ref_count, 1);
        assert_eq!(env.store.get(ws_obj).unwrap().ref_count, 2);
        let desk_id = match env.store.get(desk_obj).unwrap().kind {
            ObjectKind::Desktop(id) => DesktopId(id),
            _ => panic!("expected desktop"),
        };
        let ws_id = match env.store.get(ws_obj).unwrap().kind {
            ObjectKind::WindowStation(id) => WinStaId(id),
            _ => panic!("expected winstation"),
        };
        let (prev_offset, prev_id) = {
            let s = env.winsta.desktop_shm_ref(desk_id).unwrap();
            assert_ne!(s.read_id(), 0);
            (s.offset(), s.id())
        };

        // Reopen with OBJ_OPENIF increments ref_count by 1 (to 2), then close drops it back to 1.
        let (st_reopen, desk_h2) =
            env.create_desktop("Default", 0, OBJ_CASE_INSENSITIVE | OBJ_OPENIF);
        assert_eq!(st_reopen, STATUS_SUCCESS);
        assert_eq!(env.store.get(desk_obj).unwrap().ref_count, 2);
        let close_dup = env.winsta.handle_close_desktop(
            &mut env.procs,
            &env.threads,
            &mut env.store,
            &mut env.session_shm,
            &env.ns,
            env.tid,
            &encode_req(
                RequestCode::CloseDesktop,
                &CloseDesktopRequest {
                    handle: desk_h2,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(close_dup.error(), STATUS_SUCCESS);
        assert_eq!(env.store.get(desk_obj).unwrap().ref_count, 1);
        assert!(env.winsta.get_desktop(desk_id).is_some());

        // Closing the last handle destroys the desktop, frees DesktopShm, and drops ws ref_count to 1.
        let close_last = env.winsta.handle_close_desktop(
            &mut env.procs,
            &env.threads,
            &mut env.store,
            &mut env.session_shm,
            &env.ns,
            env.tid,
            &encode_req(
                RequestCode::CloseDesktop,
                &CloseDesktopRequest {
                    handle: desk_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(close_last.error(), STATUS_SUCCESS);
        assert!(env.store.get(desk_obj).is_none());
        assert!(env.winsta.get_desktop(desk_id).is_none());
        assert_eq!(env.store.get(ws_obj).unwrap().ref_count, 1);

        // Reallocating a DesktopShm slot must recycle the freed offset with a new id.
        let (st_new, desk_new_h) = env.create_desktop("Reused", 0, OBJ_CASE_INSENSITIVE);
        assert_eq!(st_new, STATUS_SUCCESS);
        let desk_new_obj = env.procs.get(env.pid).unwrap().handles.get(desk_new_h).unwrap().obj;
        let desk_new_id = match env.store.get(desk_new_obj).unwrap().kind {
            ObjectKind::Desktop(id) => DesktopId(id),
            _ => panic!("expected desktop"),
        };
        let reused_shm = env.winsta.desktop_shm_ref(desk_new_id).unwrap();
        assert_eq!(reused_shm.offset(), prev_offset);
        assert_ne!(reused_shm.id(), prev_id);
        let close_new = env.winsta.handle_close_desktop(
            &mut env.procs,
            &env.threads,
            &mut env.store,
            &mut env.session_shm,
            &env.ns,
            env.tid,
            &encode_req(
                RequestCode::CloseDesktop,
                &CloseDesktopRequest {
                    handle: desk_new_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(close_new.error(), STATUS_SUCCESS);
        assert_eq!(env.store.get(ws_obj).unwrap().ref_count, 1);

        // Detaching process winstation destroys WinSta0 completely (ref_count -> 0).
        env.winsta.detach_process_winstation(
            env.pid,
            &mut env.procs,
            &mut env.store,
            &mut env.session_shm,
            &env.ns,
        );
        assert!(env.store.get(ws_obj).is_none());
        assert!(env.winsta.get_winstation(ws_id).is_none());

        // Error-path cleanup with OBJ_PERMANENT: fill HandleTable so alloc_gui_handle fails.
        let (st, live_ws_h) = env.create_winstation("TempWS", WSF_VISIBLE, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(env.set_process_winstation(live_ws_h), STATUS_SUCCESS);
        let live_ws_obj = env.procs.get(env.pid).unwrap().handles.get(live_ws_h).unwrap().obj;
        let live_ws_id = match env.store.get(live_ws_obj).unwrap().kind {
            ObjectKind::WindowStation(id) => WinStaId(id),
            _ => panic!("expected winstation"),
        };
        let ws_dir_obj = env
            .procs
            .get(env.pid)
            .unwrap()
            .handles
            .get(env.winstations_dir_handle)
            .unwrap()
            .obj;

        // Swap in a 2-slot table holding only ws_dir_handle and live_ws_handle (full).
        let mut tight = crate::standalone::handle::HandleTable::with_max_entries(2);
        let tight_dir_h = tight.alloc(ws_dir_obj, 0x000F_000F, 0).unwrap();
        let tight_ws_h = tight
            .alloc(live_ws_obj, STANDARD_RIGHTS_REQUIRED | WINSTA_ALL_ACCESS, 0)
            .unwrap();
        env.procs.get_mut(env.pid).unwrap().handles = tight;
        env.procs.get_mut(env.pid).unwrap().winstation_handle = tight_ws_h;
        env.winstations_dir_handle = tight_dir_h;

        let objs_before = env.store.iter_live().count();
        let (st_ws_err, _) = env.create_winstation(
            "ShouldRollbackWS",
            WSF_VISIBLE,
            OBJ_CASE_INSENSITIVE | OBJ_PERMANENT,
        );
        assert_eq!(st_ws_err, STATUS_NO_MEMORY);
        assert_eq!(env.store.iter_live().count(), objs_before);
        assert!(env.winsta.find_winstation_by_name(&ascii_to_utf16("ShouldRollbackWS"), &env.store).is_none());

        let (st_d_err, _) = env.create_desktop(
            "ShouldRollbackDesk",
            0,
            OBJ_CASE_INSENSITIVE | OBJ_PERMANENT,
        );
        assert_eq!(st_d_err, STATUS_NO_MEMORY);
        assert_eq!(env.store.iter_live().count(), objs_before);
        assert!(env.winsta.find_desktop_by_name(live_ws_id, &ascii_to_utf16("ShouldRollbackDesk")).is_none());
        assert!(env.winsta.get_winstation(live_ws_id).unwrap().desktops.is_empty());
        assert_eq!(env.store.get(live_ws_obj).unwrap().ref_count, 1);
    }

    #[test]
    fn detach_thread_desktop_preserves_shared_handle_for_process_and_sibling() {
        let mut env = TestEnv::new();
        let (st, ws_h) = env.create_winstation("WinSta0", WSF_VISIBLE, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(env.set_process_winstation(ws_h), STATUS_SUCCESS);

        let (st, desk_h) = env.create_desktop("Default", 0, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        let (st, _) = env.set_thread_desktop(desk_h);
        assert_eq!(st, STATUS_SUCCESS);

        // Create a sibling thread sharing the same desktop_handle.
        let (tid2, _) = env
            .threads
            .create_bootstrap_thread(
                &mut env.procs,
                &mut env.store,
                &mut env.sync,
                env.pid,
                None,
                false,
                false,
                false,
            )
            .expect("sibling thread");
        let desk_obj = env.procs.get(env.pid).unwrap().handles.get(desk_h).unwrap().obj;
        let desk_id = match env.store.get(desk_obj).unwrap().kind {
            ObjectKind::Desktop(id) => DesktopId(id),
            _ => panic!("expected desktop"),
        };
        env.threads.get_mut(tid2).unwrap().desktop = Some(desk_obj);
        env.threads.get_mut(tid2).unwrap().desktop_handle = desk_h;
        env.winsta.add_desktop_thread(desk_id, tid2, false);

        // Detach thread 1: handle is still referenced by process.desktop_handle AND tid2.
        env.winsta.detach_thread_desktop(
            env.tid,
            true,
            1_000,
            &mut env.procs,
            &mut env.threads,
            &mut env.store,
            &mut env.session_shm,
            &env.ns,
        );
        assert!(env.procs.get(env.pid).unwrap().handles.get(desk_h).is_some());
        assert_eq!(env.threads.get(env.tid).unwrap().desktop_handle, 0);
        assert_eq!(env.threads.get(tid2).unwrap().desktop_handle, desk_h);

        // Clear process.desktop_handle; detaching tid2 now closes the shared handle and frees desktop.
        env.procs.get_mut(env.pid).unwrap().desktop = None;
        env.procs.get_mut(env.pid).unwrap().desktop_handle = 0;
        env.winsta.detach_thread_desktop(
            tid2,
            true,
            2_000,
            &mut env.procs,
            &mut env.threads,
            &mut env.store,
            &mut env.session_shm,
            &env.ns,
        );
        assert!(env.procs.get(env.pid).unwrap().handles.get(desk_h).is_none());
        assert!(env.winsta.get_desktop(desk_id).is_none());
    }

    #[test]
    fn close_timeout_negative_relative_vs_immediate_zero() {
        let mut env = TestEnv::new();
        let (st, ws_h) = env.create_winstation("WinSta0", WSF_VISIBLE, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(env.set_process_winstation(ws_h), STATUS_SUCCESS);

        let (st, desk_h) = env.create_desktop("Timed", 0, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        let (st, _) = env.set_thread_desktop(desk_h);
        assert_eq!(st, STATUS_SUCCESS);
        let desk_id = env
            .winsta
            .get_thread_desktop_id(&env.threads, &env.store, env.tid)
            .unwrap();

        // Owner process has 1 running thread; set top_window_owner_pid explicitly.
        let (owner_pid, _) = env.procs.create_bootstrap_process(
            &mut env.store,
            &mut env.sync,
            &mut env.tokens,
            None,
            crate::protocol::IMAGE_FILE_MACHINE_AMD64,
        );
        env.procs.get_mut(owner_pid).unwrap().running_threads = 1;
        env.winsta.set_desktop_top_msg_windows(desk_id, 0x20, 0x21);
        env.winsta.set_desktop_top_window_owner_pid(desk_id, Some(owner_pid));
        // Add an extra non-system user so dropping env.tid hits users == owner_running_threads (1).
        env.winsta.add_desktop_thread(desk_id, 9999, false);

        // Negative relative timeout: -5_000_000 * 100 ns == 500 ms.
        env.winsta.get_desktop_mut(desk_id).unwrap().close_timeout_val = -5_000_000;
        let now_ns: i64 = 10_000_000_000;
        env.winsta.detach_thread_desktop(
            env.tid,
            false,
            now_ns,
            &mut env.procs,
            &mut env.threads,
            &mut env.store,
            &mut env.session_shm,
            &env.ns,
        );
        assert_eq!(
            env.winsta.next_desktop_close_deadline_ns(),
            Some(now_ns + 500_000_000)
        );
        assert!(env.winsta.expire_desktop_close_timeouts(now_ns + 499_999_999).is_empty());
        assert_eq!(
            env.winsta.expire_desktop_close_timeouts(now_ns + 500_000_000),
            vec![(desk_id, 0x20)]
        );
        assert_eq!(env.winsta.next_desktop_close_deadline_ns(), None);

        // Immediate timeout (close_timeout_val == 0) expires at now_ns.
        let (st, desk2_h) = env.create_desktop("Immediate", 0, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        let desk2_obj = env.procs.get(env.pid).unwrap().handles.get(desk2_h).unwrap().obj;
        let desk2_id = match env.store.get(desk2_obj).unwrap().kind {
            ObjectKind::Desktop(id) => DesktopId(id),
            _ => panic!("expected desktop"),
        };
        env.winsta.set_desktop_top_msg_windows(desk2_id, 0x30, 0x31);
        env.winsta.set_desktop_top_window_owner_pid(desk2_id, Some(owner_pid));
        env.winsta.get_desktop_mut(desk2_id).unwrap().close_timeout_val = 0;
        env.winsta.add_desktop_thread(desk2_id, 9998, false);
        env.winsta.add_desktop_thread(desk2_id, 9997, false);
        env.winsta.remove_desktop_user(desk2_id, Some(1), now_ns);
        assert_eq!(env.winsta.next_desktop_close_deadline_ns(), Some(now_ns));
        assert_eq!(
            env.winsta.expire_desktop_close_timeouts(now_ns),
            vec![(desk2_id, 0x30)]
        );
    }

    #[test]
    fn connect_process_winstation_falls_back_to_parent_on_missing_names() {
        let mut env = TestEnv::new();
        let (st, ws_h) = env.create_winstation("WinSta0", WSF_VISIBLE, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(env.set_process_winstation(ws_h), STATUS_SUCCESS);
        let (st, desk_h) = env.create_desktop("Default", 0, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        let (st, _) = env.set_thread_desktop(desk_h);
        assert_eq!(st, STATUS_SUCCESS);

        let ws_obj = env.procs.get(env.pid).unwrap().winstation.unwrap();
        let desk_obj = env.procs.get(env.pid).unwrap().desktop.unwrap();

        let (child_pid, _) = env.procs.create_bootstrap_process(
            &mut env.store,
            &mut env.sync,
            &mut env.tokens,
            None,
            crate::protocol::IMAGE_FILE_MACHINE_AMD64,
        );
        let path = ascii_to_utf16(r"NoSuchWinSta\NoSuchDesktop");
        env.winsta.connect_process_winstation(
            child_pid,
            &path,
            Some(env.tid),
            env.pid,
            &mut env.procs,
            &mut env.threads,
            &mut env.store,
            &env.ns,
        );
        let child = env.procs.get(child_pid).unwrap();
        assert_eq!(child.winstation, Some(ws_obj));
        assert_ne!(child.winstation_handle, 0);
        assert_eq!(child.desktop, Some(desk_obj));
        assert_ne!(child.desktop_handle, 0);
    }

    #[test]
    fn desktop_users_tracks_process_is_system_not_thread_is_system() {
        let mut env = TestEnv::new();
        let (st, ws_h) = env.create_winstation("WinSta0", WSF_VISIBLE, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);
        assert_eq!(env.set_process_winstation(ws_h), STATUS_SUCCESS);
        let (st, desk_h) = env.create_desktop("Default", 0, OBJ_CASE_INSENSITIVE);
        assert_eq!(st, STATUS_SUCCESS);

        // Non-system process with a system-marked thread MUST still count as a desktop user.
        env.procs.get_mut(env.pid).unwrap().is_system = false;
        env.threads.get_mut(env.tid).unwrap().is_system = true;
        let (st, _) = env.set_thread_desktop(desk_h);
        assert_eq!(st, STATUS_SUCCESS);
        let desk_id = env
            .winsta
            .get_thread_desktop_id(&env.threads, &env.store, env.tid)
            .unwrap();
        assert_eq!(env.winsta.get_desktop(desk_id).unwrap().users, 1);

        // System process with a non-system thread MUST NOT increment desktop users.
        let (sys_pid, _) = env.procs.create_bootstrap_process(
            &mut env.store,
            &mut env.sync,
            &mut env.tokens,
            None,
            crate::protocol::IMAGE_FILE_MACHINE_AMD64,
        );
        env.procs.get_mut(sys_pid).unwrap().is_system = true;
        let (sys_tid, _) = env
            .threads
            .create_bootstrap_thread(
                &mut env.procs,
                &mut env.store,
                &mut env.sync,
                sys_pid,
                None,
                false,
                false,
                false,
            )
            .expect("sys thread");
        let ws_obj = env.procs.get(env.pid).unwrap().winstation.unwrap();
        let desk_obj = env.procs.get(env.pid).unwrap().desktop.unwrap();
        let sys_ws_h = alloc_gui_handle(
            &mut env.procs,
            &mut env.store,
            sys_pid,
            ws_obj,
            STANDARD_RIGHTS_REQUIRED | WINSTA_ALL_ACCESS,
            0,
        )
        .unwrap();
        let sys_desk_h = alloc_gui_handle(
            &mut env.procs,
            &mut env.store,
            sys_pid,
            desk_obj,
            STANDARD_RIGHTS_REQUIRED | DESKTOP_ALL_ACCESS,
            0,
        )
        .unwrap();
        env.procs.get_mut(sys_pid).unwrap().winstation = Some(ws_obj);
        env.procs.get_mut(sys_pid).unwrap().winstation_handle = sys_ws_h;
        let req = encode_req(
            RequestCode::SetThreadDesktop,
            &SetThreadDesktopRequest {
                handle: sys_desk_h,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        let rep = env.winsta.handle_set_thread_desktop(
            &mut env.procs,
            &mut env.threads,
            &env.store,
            sys_tid,
            &req,
        );
        assert_eq!(rep.error(), STATUS_SUCCESS);
        assert_eq!(env.winsta.get_desktop(desk_id).unwrap().users, 1);
    }
}
