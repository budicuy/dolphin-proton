use std::collections::HashMap;

use crate::protocol::{
    AddClipboardListenerReply, AddClipboardListenerRequest, CloseClipboardReply,
    EmptyClipboardReply, EnumClipboardFormatsReply, EnumClipboardFormatsRequest,
    GetClipboardDataReply, GetClipboardDataRequest, GetClipboardFormatsReply,
    GetClipboardFormatsRequest, GetClipboardInfoReply, OpenClipboardReply, OpenClipboardRequest,
    RawReply, RawRequest, ReleaseClipboardReply, ReleaseClipboardRequest,
    RemoveClipboardListenerReply, RemoveClipboardListenerRequest, STATUS_ACCESS_DENIED,
    STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_PENDING, SetClipboardDataReply, SetClipboardDataRequest, SetClipboardViewerReply,
    SetClipboardViewerRequest, decode_req, encode_reply,
};
use crate::standalone::class::{ERROR_INVALID_WINDOW_HANDLE, win32_error_status};
use crate::standalone::object::{ObjectKind, ObjectStore};
use crate::standalone::process::ProcessTable;
use crate::standalone::shm::USER_WINDOW;
use crate::standalone::user::{UserHandleTable, UserObjectRef};
use crate::standalone::winstation::WinStaId;

pub const WINSTA_ACCESSCLIPBOARD: u32 = 0x0004;

pub const WM_DRAWCLIPBOARD: u32 = 0x0308;
pub const WM_CLIPBOARDUPDATE: u32 = 0x031D;

pub const CF_TEXT: u32 = 1;
pub const CF_BITMAP: u32 = 2;
pub const CF_METAFILEPICT: u32 = 3;
pub const CF_OEMTEXT: u32 = 7;
pub const CF_DIB: u32 = 8;
pub const CF_UNICODETEXT: u32 = 13;
pub const CF_ENHMETAFILE: u32 = 14;
pub const CF_LOCALE: u32 = 16;
pub const CF_DIBV5: u32 = 17;
pub const CF_MAX: u32 = 18;

pub const ERROR_CLIPBOARD_NOT_OPEN: u32 = 1418;
pub const STATUS_INVALID_LOCK_SEQUENCE: u32 = 0xC000_001E;
pub const STATUS_INVALID_OWNER: u32 = 0xC000_005A;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ClipboardPostMsg {
    pub window: u32,
    pub msg: u32,
    pub wparam: u64,
    pub lparam: u64,
    pub is_send_notify: bool,
}

struct ClipFormat {
    id: u32,
    from: u32,
    seqno: u32,
    data: Option<Vec<u8>>,
}

#[derive(Default)]
struct Clipboard {
    open_thread: Option<u32>,
    open_win: u32,
    owner: u32,
    viewer: u32,
    lcid: u32,
    seqno: u32,
    open_seqno: u32,
    rendering: u32,
    formats: Vec<ClipFormat>,
    format_map: u32,
    listeners: Vec<u32>,
}

impl Clipboard {
    #[inline]
    fn has_format(map: u32, id: u32) -> bool {
        id < CF_MAX && (map & (1u32 << id)) != 0
    }

    fn get_format(&self, id: u32) -> Option<&ClipFormat> {
        self.formats.iter().find(|f| f.id == id)
    }

    fn get_format_mut(&mut self, id: u32) -> Option<&mut ClipFormat> {
        self.formats.iter_mut().find(|f| f.id == id)
    }

    fn add_format(&mut self, id: u32) -> &mut ClipFormat {
        self.formats.push(ClipFormat {
            id,
            from: 0,
            seqno: 0,
            data: None,
        });
        if id < CF_MAX {
            self.format_map |= 1u32 << id;
        }
        self.formats.last_mut().expect("just pushed")
    }

    fn free_formats(&mut self) {
        self.formats.clear();
        self.format_map = 0;
    }

    fn synthesize_formats(&mut self) -> u32 {
        const SYNTH_TABLE: &[(u32, u32, Option<u32>)] = &[
            (CF_TEXT, CF_OEMTEXT, Some(CF_UNICODETEXT)),
            (CF_OEMTEXT, CF_UNICODETEXT, Some(CF_TEXT)),
            (CF_UNICODETEXT, CF_TEXT, Some(CF_OEMTEXT)),
            (CF_METAFILEPICT, CF_ENHMETAFILE, None),
            (CF_ENHMETAFILE, CF_METAFILEPICT, None),
            (CF_BITMAP, CF_DIB, Some(CF_DIBV5)),
            (CF_DIB, CF_BITMAP, Some(CF_DIBV5)),
            (CF_DIBV5, CF_BITMAP, Some(CF_DIB)),
        ];

        let map = self.format_map;
        if !Self::has_format(map, CF_LOCALE)
            && (Self::has_format(map, CF_TEXT)
                || Self::has_format(map, CF_OEMTEXT)
                || Self::has_format(map, CF_UNICODETEXT))
        {
            let lcid_bytes = self.lcid.to_le_bytes().to_vec();
            let seqno = self.seqno;
            self.seqno = self.seqno.wrapping_add(1);
            let fmt = self.add_format(CF_LOCALE);
            fmt.seqno = seqno;
            fmt.data = Some(lcid_bytes);
        }

        let mut total = 0u32;
        for &(dst, src1, src2) in SYNTH_TABLE {
            if Self::has_format(map, dst) {
                continue;
            }
            let from = if Self::has_format(map, src1) {
                src1
            } else if let Some(s2) = src2
                && Self::has_format(map, s2)
            {
                s2
            } else {
                continue;
            };
            let seqno = self.seqno;
            let fmt = self.add_format(dst);
            fmt.from = from;
            fmt.seqno = seqno;
            total += 1;
        }
        total
    }

    fn remove_listener(&mut self, window: u32) -> bool {
        if let Some(pos) = self.listeners.iter().position(|&w| w == window) {
            self.listeners.remove(pos);
            true
        } else {
            false
        }
    }

    fn notify_listeners(&self, posts: &mut Vec<ClipboardPostMsg>) -> u32 {
        for &win in &self.listeners {
            posts.push(ClipboardPostMsg {
                window: win,
                msg: WM_CLIPBOARDUPDATE,
                wparam: 0,
                lparam: 0,
                is_send_notify: false,
            });
        }
        self.viewer
    }

    fn close(&mut self, posts: &mut Vec<ClipboardPostMsg>) -> u32 {
        self.open_win = 0;
        self.open_thread = None;
        if self.seqno == self.open_seqno {
            return 0; // unchanged
        }
        if self.synthesize_formats() > 0 {
            self.seqno = self.seqno.wrapping_add(1);
        }
        self.notify_listeners(posts)
    }

    fn release(&mut self, posts: &mut Vec<ClipboardPostMsg>) -> u32 {
        self.owner = 0;
        let mut changed = false;
        let mut map = self.format_map;
        self.formats.retain(|fmt| {
            if fmt.data.is_some() {
                return true;
            }
            // format->from is earlier in the list and thus already retained/removed.
            if fmt.from != 0 && Self::has_format(map, fmt.from) {
                return true;
            }
            if fmt.id < CF_MAX {
                map &= !(1u32 << fmt.id);
            }
            changed = true;
            false
        });
        self.format_map = map;

        if !changed {
            return 0;
        }
        self.seqno = self.seqno.wrapping_add(1);
        self.notify_listeners(posts)
    }
}

pub struct ClipboardEngine {
    clipboards: HashMap<WinStaId, Clipboard>,
}

impl Default for ClipboardEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn err_reply(status: u32) -> RawReply {
    let mut reply = RawReply::zeroed();
    reply.set_error(status);
    reply
}

fn get_process_winstation_id(
    procs: &ProcessTable,
    store: &ObjectStore,
    pid: u32,
    required_access: u32,
) -> Result<WinStaId, u32> {
    let proc = procs.get(pid).ok_or(STATUS_INVALID_HANDLE)?;
    if proc.winstation_handle == 0 {
        return Err(STATUS_INVALID_HANDLE);
    }
    let entry = proc
        .handles
        .get(proc.winstation_handle)
        .ok_or(STATUS_INVALID_HANDLE)?;
    if required_access != 0 && (entry.access & required_access) != required_access {
        return Err(STATUS_ACCESS_DENIED);
    }
    match store.get(entry.obj).map(|h| &h.kind) {
        Some(ObjectKind::WindowStation(id)) => Ok(WinStaId(*id)),
        Some(_) => Err(STATUS_OBJECT_TYPE_MISMATCH),
        None => Err(STATUS_INVALID_HANDLE),
    }
}

fn get_valid_window_handle(user_handles: &UserHandleTable, win: u32) -> Result<u32, u32> {
    match user_handles.get(win) {
        Some((full, UserObjectRef::Window(_), USER_WINDOW)) => Ok(full),
        _ => Err(win32_error_status(ERROR_INVALID_WINDOW_HANDLE)),
    }
}

impl ClipboardEngine {
    pub fn new() -> Self {
        Self {
            clipboards: HashMap::new(),
        }
    }

    pub fn cleanup_clipboard_window(
        &mut self,
        winsta_id: WinStaId,
        hwnd: u32,
    ) -> Vec<ClipboardPostMsg> {
        let mut posts = Vec::new();
        let Some(cb) = self.clipboards.get_mut(&winsta_id) else {
            return posts;
        };
        let _ = cb.remove_listener(hwnd);
        if cb.viewer == hwnd {
            cb.viewer = 0;
        }
        if cb.owner == hwnd {
            let _ = cb.release(&mut posts);
        }
        if cb.open_win == hwnd {
            let viewer = cb.close(&mut posts);
            if viewer != 0 {
                posts.push(ClipboardPostMsg {
                    window: viewer,
                    msg: WM_DRAWCLIPBOARD,
                    wparam: cb.owner as u64,
                    lparam: 0,
                    is_send_notify: true,
                });
            }
        }
        posts
    }

    pub fn cleanup_clipboard_thread(
        &mut self,
        winsta_id: WinStaId,
        tid: u32,
    ) -> Vec<ClipboardPostMsg> {
        let mut posts = Vec::new();
        let Some(cb) = self.clipboards.get_mut(&winsta_id) else {
            return posts;
        };
        if cb.open_thread == Some(tid) {
            let viewer = cb.close(&mut posts);
            if viewer != 0 {
                posts.push(ClipboardPostMsg {
                    window: viewer,
                    msg: WM_DRAWCLIPBOARD,
                    wparam: cb.owner as u64,
                    lparam: 0,
                    is_send_notify: true,
                });
            }
        }
        posts
    }

    pub fn handle_open_clipboard(
        &mut self,
        current_tid: u32,
        current_pid: u32,
        procs: &ProcessTable,
        store: &ObjectStore,
        user_handles: &UserHandleTable,
        req: &RawRequest,
    ) -> RawReply {
        let parsed: OpenClipboardRequest = decode_req(req);
        let ws_id = match get_process_winstation_id(procs, store, current_pid, WINSTA_ACCESSCLIPBOARD)
        {
            Ok(id) => id,
            Err(st) => return err_reply(st),
        };
        let win = if parsed.window != 0 {
            match get_valid_window_handle(user_handles, parsed.window) {
                Ok(h) => h,
                Err(st) => return err_reply(st),
            }
        } else {
            0
        };

        let cb = self.clipboards.entry(ws_id).or_default();
        if cb.open_thread.is_some() && cb.open_win != win {
            return err_reply(STATUS_INVALID_LOCK_SEQUENCE);
        }
        if cb.open_thread.is_none() {
            cb.open_seqno = cb.seqno;
        }
        if cb.open_thread != Some(current_tid) {
            cb.rendering = 0;
        }
        cb.open_win = win;
        cb.open_thread = Some(current_tid);

        encode_reply(
            &OpenClipboardReply {
                owner: cb.owner,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_close_clipboard(
        &mut self,
        current_tid: u32,
        current_pid: u32,
        procs: &ProcessTable,
        store: &ObjectStore,
        _req: &RawRequest,
    ) -> (RawReply, Vec<ClipboardPostMsg>) {
        let ws_id = match get_process_winstation_id(procs, store, current_pid, WINSTA_ACCESSCLIPBOARD)
        {
            Ok(id) => id,
            Err(st) => return (err_reply(st), Vec::new()),
        };
        let cb = self.clipboards.entry(ws_id).or_default();
        if cb.open_thread != Some(current_tid) {
            return (
                err_reply(win32_error_status(ERROR_CLIPBOARD_NOT_OPEN)),
                Vec::new(),
            );
        }
        let mut posts = Vec::new();
        let viewer = cb.close(&mut posts);
        let reply = encode_reply(
            &CloseClipboardReply {
                viewer,
                owner: cb.owner,
                ..Default::default()
            },
            Vec::new(),
        );
        (reply, posts)
    }

    pub fn handle_empty_clipboard(
        &mut self,
        current_tid: u32,
        current_pid: u32,
        procs: &ProcessTable,
        store: &ObjectStore,
        _req: &RawRequest,
    ) -> RawReply {
        let ws_id = match get_process_winstation_id(procs, store, current_pid, WINSTA_ACCESSCLIPBOARD)
        {
            Ok(id) => id,
            Err(st) => return err_reply(st),
        };
        let cb = self.clipboards.entry(ws_id).or_default();
        if cb.open_thread != Some(current_tid) {
            return err_reply(win32_error_status(ERROR_CLIPBOARD_NOT_OPEN));
        }
        cb.free_formats();
        cb.owner = cb.open_win;
        cb.seqno = cb.seqno.wrapping_add(1);
        encode_reply(&EmptyClipboardReply::default(), Vec::new())
    }

    pub fn handle_set_clipboard_data(
        &mut self,
        current_pid: u32,
        procs: &ProcessTable,
        store: &ObjectStore,
        req: &RawRequest,
    ) -> RawReply {
        let parsed: SetClipboardDataRequest = decode_req(req);
        let ws_id = match get_process_winstation_id(procs, store, current_pid, WINSTA_ACCESSCLIPBOARD)
        {
            Ok(id) => id,
            Err(st) => return err_reply(st),
        };
        let cb = self.clipboards.entry(ws_id).or_default();
        if parsed.format == 0 || cb.open_thread.is_none() {
            return err_reply(win32_error_status(ERROR_CLIPBOARD_NOT_OPEN));
        }
        let data = if req.data.is_empty() {
            None
        } else {
            Some(req.data.clone())
        };
        let seqno = cb.seqno;
        let fmt = if cb.get_format(parsed.format).is_some() {
            cb.get_format_mut(parsed.format).expect("exists")
        } else {
            cb.add_format(parsed.format)
        };
        fmt.from = 0;
        fmt.seqno = seqno;
        fmt.data = data;

        if cb.rendering == 0 {
            cb.seqno = cb.seqno.wrapping_add(1);
        }
        if matches!(parsed.format, CF_TEXT | CF_OEMTEXT | CF_UNICODETEXT) {
            cb.lcid = parsed.lcid;
        }
        encode_reply(
            &SetClipboardDataReply {
                seqno,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_get_clipboard_data(
        &mut self,
        current_tid: u32,
        current_pid: u32,
        procs: &ProcessTable,
        store: &ObjectStore,
        req: &RawRequest,
    ) -> RawReply {
        let parsed: GetClipboardDataRequest = decode_req(req);
        let ws_id = match get_process_winstation_id(procs, store, current_pid, WINSTA_ACCESSCLIPBOARD)
        {
            Ok(id) => id,
            Err(st) => return err_reply(st),
        };
        let cb = self.clipboards.entry(ws_id).or_default();
        if cb.open_thread != Some(current_tid) {
            return err_reply(win32_error_status(ERROR_CLIPBOARD_NOT_OPEN));
        }
        let Some(fmt) = cb.get_format(parsed.format) else {
            if parsed.render == 0 {
                cb.rendering = cb.rendering.saturating_sub(1);
            }
            return err_reply(STATUS_OBJECT_NAME_NOT_FOUND);
        };

        let from = fmt.from;
        let seqno = fmt.seqno;
        let owner = cb.owner;
        let total = fmt.data.as_ref().map_or(0, |d| d.len() as u32);
        let body = GetClipboardDataReply {
            from,
            owner,
            seqno,
            total,
            ..Default::default()
        };

        if fmt.data.is_none() && parsed.render != 0 {
            if from != 0 || owner != 0 {
                cb.rendering = cb.rendering.saturating_add(1);
            }
            return encode_reply(&body, Vec::new());
        }

        if parsed.cached != 0 && parsed.seqno == seqno {
            if parsed.render == 0 {
                cb.rendering = cb.rendering.saturating_sub(1);
            }
            return encode_reply(&body, Vec::new());
        }

        if let Some(ref data) = fmt.data {
            if data.len() > req.reply_max_size() as usize {
                let mut reply = encode_reply(&body, Vec::new());
                reply.set_error(STATUS_BUFFER_OVERFLOW);
                return reply;
            }
            let out = data.clone();
            if parsed.render == 0 {
                cb.rendering = cb.rendering.saturating_sub(1);
            }
            return encode_reply(&body, out);
        }

        if parsed.render == 0 {
            cb.rendering = cb.rendering.saturating_sub(1);
        }
        encode_reply(&body, Vec::new())
    }

    pub fn handle_get_clipboard_formats(
        &self,
        current_pid: u32,
        procs: &ProcessTable,
        store: &ObjectStore,
        req: &RawRequest,
    ) -> RawReply {
        let parsed: GetClipboardFormatsRequest = decode_req(req);
        let ws_id = match get_process_winstation_id(procs, store, current_pid, WINSTA_ACCESSCLIPBOARD)
        {
            Ok(id) => id,
            Err(st) => return err_reply(st),
        };
        let Some(cb) = self.clipboards.get(&ws_id) else {
            return encode_reply(&GetClipboardFormatsReply::default(), Vec::new());
        };

        if parsed.format == 0 {
            let count = cb.formats.len() as u32;
            let size = cb.formats.len() * 4;
            if size <= req.reply_max_size() as usize {
                let mut data = Vec::with_capacity(size);
                for fmt in &cb.formats {
                    data.extend_from_slice(&fmt.id.to_le_bytes());
                }
                encode_reply(
                    &GetClipboardFormatsReply {
                        count,
                        ..Default::default()
                    },
                    data,
                )
            } else {
                let mut reply = encode_reply(
                    &GetClipboardFormatsReply {
                        count,
                        ..Default::default()
                    },
                    Vec::new(),
                );
                reply.set_error(STATUS_BUFFER_TOO_SMALL);
                reply
            }
        } else {
            let count = u32::from(cb.get_format(parsed.format).is_some());
            encode_reply(
                &GetClipboardFormatsReply {
                    count,
                    ..Default::default()
                },
                Vec::new(),
            )
        }
    }

    pub fn handle_enum_clipboard_formats(
        &self,
        current_tid: u32,
        current_pid: u32,
        procs: &ProcessTable,
        store: &ObjectStore,
        req: &RawRequest,
    ) -> RawReply {
        let parsed: EnumClipboardFormatsRequest = decode_req(req);
        let ws_id = match get_process_winstation_id(procs, store, current_pid, WINSTA_ACCESSCLIPBOARD)
        {
            Ok(id) => id,
            Err(st) => return err_reply(st),
        };
        let Some(cb) = self.clipboards.get(&ws_id) else {
            return err_reply(win32_error_status(ERROR_CLIPBOARD_NOT_OPEN));
        };
        if cb.open_thread != Some(current_tid) {
            return err_reply(win32_error_status(ERROR_CLIPBOARD_NOT_OPEN));
        }

        let next = if parsed.previous == 0 {
            cb.formats.first().map_or(0, |f| f.id)
        } else {
            cb.formats
                .iter()
                .position(|f| f.id == parsed.previous)
                .and_then(|pos| cb.formats.get(pos + 1))
                .map_or(0, |f| f.id)
        };
        encode_reply(
            &EnumClipboardFormatsReply {
                format: next,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_release_clipboard(
        &mut self,
        current_pid: u32,
        procs: &ProcessTable,
        store: &ObjectStore,
        user_handles: &UserHandleTable,
        req: &RawRequest,
    ) -> (RawReply, Vec<ClipboardPostMsg>) {
        let parsed: ReleaseClipboardRequest = decode_req(req);
        let ws_id = match get_process_winstation_id(procs, store, current_pid, WINSTA_ACCESSCLIPBOARD)
        {
            Ok(id) => id,
            Err(st) => return (err_reply(st), Vec::new()),
        };
        let owner = match get_valid_window_handle(user_handles, parsed.owner) {
            Ok(h) => h,
            Err(st) => return (err_reply(st), Vec::new()),
        };
        let cb = self.clipboards.entry(ws_id).or_default();
        if cb.owner != owner {
            return (err_reply(STATUS_INVALID_OWNER), Vec::new());
        }
        let mut posts = Vec::new();
        let viewer = cb.release(&mut posts);
        let reply = encode_reply(
            &ReleaseClipboardReply {
                viewer,
                owner: cb.owner,
                ..Default::default()
            },
            Vec::new(),
        );
        (reply, posts)
    }

    pub fn handle_get_clipboard_info(
        &self,
        current_pid: u32,
        procs: &ProcessTable,
        store: &ObjectStore,
        _req: &RawRequest,
    ) -> RawReply {
        let ws_id = match get_process_winstation_id(procs, store, current_pid, WINSTA_ACCESSCLIPBOARD)
        {
            Ok(id) => id,
            Err(st) => return err_reply(st),
        };
        let Some(cb) = self.clipboards.get(&ws_id) else {
            return encode_reply(&GetClipboardInfoReply::default(), Vec::new());
        };
        encode_reply(
            &GetClipboardInfoReply {
                window: cb.open_win,
                owner: cb.owner,
                viewer: cb.viewer,
                seqno: cb.seqno,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_set_clipboard_viewer(
        &mut self,
        current_pid: u32,
        procs: &ProcessTable,
        store: &ObjectStore,
        user_handles: &UserHandleTable,
        req: &RawRequest,
    ) -> RawReply {
        let parsed: SetClipboardViewerRequest = decode_req(req);
        let ws_id = match get_process_winstation_id(procs, store, current_pid, WINSTA_ACCESSCLIPBOARD)
        {
            Ok(id) => id,
            Err(st) => return err_reply(st),
        };
        let viewer = if parsed.viewer != 0 {
            match get_valid_window_handle(user_handles, parsed.viewer) {
                Ok(h) => h,
                Err(st) => return err_reply(st),
            }
        } else {
            0
        };
        let previous = if parsed.previous != 0 {
            match get_valid_window_handle(user_handles, parsed.previous) {
                Ok(h) => h,
                Err(st) => return err_reply(st),
            }
        } else {
            0
        };

        let cb = self.clipboards.entry(ws_id).or_default();
        let mut reply = encode_reply(
            &SetClipboardViewerReply {
                old_viewer: cb.viewer,
                owner: cb.owner,
                ..Default::default()
            },
            Vec::new(),
        );
        if previous == 0 || cb.viewer == previous {
            cb.viewer = viewer;
        } else {
            reply.set_error(STATUS_PENDING);
        }
        reply
    }

    pub fn handle_add_clipboard_listener(
        &mut self,
        current_pid: u32,
        procs: &ProcessTable,
        store: &ObjectStore,
        user_handles: &UserHandleTable,
        req: &RawRequest,
    ) -> RawReply {
        let parsed: AddClipboardListenerRequest = decode_req(req);
        let ws_id = match get_process_winstation_id(procs, store, current_pid, WINSTA_ACCESSCLIPBOARD)
        {
            Ok(id) => id,
            Err(st) => return err_reply(st),
        };
        let win = match get_valid_window_handle(user_handles, parsed.window) {
            Ok(h) => h,
            Err(st) => return err_reply(st),
        };
        let cb = self.clipboards.entry(ws_id).or_default();
        if cb.listeners.contains(&win) {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        cb.listeners.push(win);
        encode_reply(&AddClipboardListenerReply::default(), Vec::new())
    }

    pub fn handle_remove_clipboard_listener(
        &mut self,
        current_pid: u32,
        procs: &ProcessTable,
        store: &ObjectStore,
        user_handles: &UserHandleTable,
        req: &RawRequest,
    ) -> RawReply {
        let parsed: RemoveClipboardListenerRequest = decode_req(req);
        let ws_id = match get_process_winstation_id(procs, store, current_pid, WINSTA_ACCESSCLIPBOARD)
        {
            Ok(id) => id,
            Err(st) => return err_reply(st),
        };
        let win = match get_valid_window_handle(user_handles, parsed.window) {
            Ok(h) => h,
            Err(st) => return err_reply(st),
        };
        let cb = self.clipboards.entry(ws_id).or_default();
        if !cb.remove_listener(win) {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        encode_reply(&RemoveClipboardListenerReply::default(), Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        AddClipboardListenerRequest, CloseClipboardReply, CloseClipboardRequest,
        CreateWinstationReply, CreateWinstationRequest, EmptyClipboardRequest,
        EnumClipboardFormatsReply, EnumClipboardFormatsRequest, GetClipboardDataReply,
        GetClipboardDataRequest, GetClipboardFormatsReply, GetClipboardFormatsRequest,
        GetClipboardInfoReply, GetClipboardInfoRequest, IMAGE_FILE_MACHINE_AMD64,
        OpenClipboardReply, OpenClipboardRequest, ReleaseClipboardReply, ReleaseClipboardRequest,
        RemoveClipboardListenerRequest, RequestCode, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW,
        STATUS_INVALID_PARAMETER, STATUS_PENDING, STATUS_SUCCESS, SetClipboardDataReply, SetClipboardDataRequest,
        SetClipboardViewerReply, SetClipboardViewerRequest, SetProcessWinstationRequest,
        decode_req, encode_reply,
    };
    use crate::standalone::atom::AtomTables;
    use crate::standalone::class::win32_error_status;
    use crate::standalone::fd::FdCore;
    use crate::standalone::mapping::{MappingEngine, SessionShm};
    use crate::standalone::namespace::Namespace;
    use crate::standalone::shm::USER_WINDOW;
    use crate::standalone::sync::SyncEngine;
    use crate::standalone::thread::ThreadTable;
    use crate::standalone::token::TokenStore;
    use crate::standalone::user::UserObjectRef;
    use crate::standalone::winstation::WinStaEngine;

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

    fn bytes_to_u32s(bytes: &[u8]) -> Vec<u32> {
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| u32::from_le_bytes(c))
            .collect()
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
        _winsta: WinStaEngine,
        user_handles: UserHandleTable,
        clipboard: ClipboardEngine,
        pid: u32,
        tid: u32,
        winsta_id: WinStaId,
        win1: u32,
        win2: u32,
        viewer_win: u32,
        listener_win: u32,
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
            let (_obj, sess) = SessionShm::create_session_mapping(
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
            let ws_obj = procs.get(pid).unwrap().winstation.expect("winstation obj");
            let winsta_id = match store.get(ws_obj).unwrap().kind {
                crate::standalone::object::ObjectKind::WindowStation(id) => WinStaId(id),
                _ => panic!("expected winstation"),
            };

            let mut user_handles = UserHandleTable::new();
            let win1 = user_handles
                .alloc(&sess, UserObjectRef::Window(1), USER_WINDOW, tid, pid, None)
                .unwrap();
            let win2 = user_handles
                .alloc(&sess, UserObjectRef::Window(2), USER_WINDOW, tid, pid, None)
                .unwrap();
            let viewer_win = user_handles
                .alloc(&sess, UserObjectRef::Window(3), USER_WINDOW, tid, pid, None)
                .unwrap();
            let listener_win = user_handles
                .alloc(&sess, UserObjectRef::Window(4), USER_WINDOW, tid, pid, None)
                .unwrap();

            Self {
                _tmp: tmp,
                _mappings: mappings,
                sess,
                store,
                sync,
                tokens,
                procs,
                threads,
                _winsta: winsta,
                user_handles,
                clipboard: ClipboardEngine::new(),
                pid,
                tid,
                winsta_id,
                win1,
                win2,
                viewer_win,
                listener_win,
            }
        }

        fn spawn_second_process(&mut self, winsta_access: u32) -> (u32, u32) {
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
                .alloc(ws_obj, winsta_access, 0)
                .expect("alloc winsta handle");
            let p2 = self.procs.get_mut(pid2).unwrap();
            p2.winstation = Some(ws_obj);
            p2.winstation_handle = ws_h2;
            (pid2, tid2)
        }
    }

    #[test]
    fn clipboard_lifecycle_formats_viewer_chain_and_listeners() {
        let mut env = Env::new();
        let (pid2, tid2) = env.spawn_second_process(0x000F_037F);

        // Register viewer and listener.
        let v_rep = env.clipboard.handle_set_clipboard_viewer(
            env.pid,
            &env.procs,
            &env.store,
            &env.user_handles,
            &make_req(
                RequestCode::SetClipboardViewer,
                &SetClipboardViewerRequest {
                    viewer: env.viewer_win,
                    previous: 0,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(v_rep.error(), STATUS_SUCCESS);
        assert_eq!(
            decode_reply_fixed::<SetClipboardViewerReply>(&v_rep).old_viewer,
            0
        );

        // Mismatched previous returns STATUS_PENDING with current viewer populated.
        let v_pend = env.clipboard.handle_set_clipboard_viewer(
            env.pid,
            &env.procs,
            &env.store,
            &env.user_handles,
            &make_req(
                RequestCode::SetClipboardViewer,
                &SetClipboardViewerRequest {
                    viewer: env.win2,
                    previous: env.win1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(v_pend.error(), STATUS_PENDING);
        assert_eq!(
            decode_reply_fixed::<SetClipboardViewerReply>(&v_pend).old_viewer,
            env.viewer_win
        );

        let add_l = env.clipboard.handle_add_clipboard_listener(
            env.pid,
            &env.procs,
            &env.store,
            &env.user_handles,
            &make_req(
                RequestCode::AddClipboardListener,
                &AddClipboardListenerRequest {
                    window: env.listener_win,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(add_l.error(), STATUS_SUCCESS);

        // Open clipboard on win1.
        let open1 = env.clipboard.handle_open_clipboard(
            env.tid,
            env.pid,
            &env.procs,
            &env.store,
            &env.user_handles,
            &make_req(
                RequestCode::OpenClipboard,
                &OpenClipboardRequest {
                    window: env.win1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(open1.error(), STATUS_SUCCESS);
        assert_eq!(decode_reply_fixed::<OpenClipboardReply>(&open1).owner, 0);

        // Second concurrent thread with a different window is refused with STATUS_INVALID_LOCK_SEQUENCE
        // per Wine v932 server/clipboard.c:369-372.
        let open2 = env.clipboard.handle_open_clipboard(
            tid2,
            pid2,
            &env.procs,
            &env.store,
            &env.user_handles,
            &make_req(
                RequestCode::OpenClipboard,
                &OpenClipboardRequest {
                    window: env.win2,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(open2.error(), STATUS_INVALID_LOCK_SEQUENCE);

        // empty_clipboard grabs ownership and increments seqno.
        let emp = env.clipboard.handle_empty_clipboard(
            env.tid,
            env.pid,
            &env.procs,
            &env.store,
            &make_req(
                RequestCode::EmptyClipboard,
                &EmptyClipboardRequest::default(),
                Vec::new(),
                0,
            ),
        );
        assert_eq!(emp.error(), STATUS_SUCCESS);

        // set_clipboard_data(CF_UNICODETEXT) stores payload and lcid.
        let text_bytes = utf16_bytes("hello\0");
        let set_rep = env.clipboard.handle_set_clipboard_data(
            env.pid,
            &env.procs,
            &env.store,
            &make_req(
                RequestCode::SetClipboardData,
                &SetClipboardDataRequest {
                    format: CF_UNICODETEXT,
                    lcid: 0x0409,
                    ..Default::default()
                },
                text_bytes.clone(),
                0,
            ),
        );
        assert_eq!(set_rep.error(), STATUS_SUCCESS);
        let text_seqno = decode_reply_fixed::<SetClipboardDataReply>(&set_rep).seqno;
        assert_eq!(text_seqno, 1);

        // close_clipboard synthesizes CF_LOCALE, CF_TEXT, CF_OEMTEXT, increments seqno,
        // returns viewer in reply, and emits WM_CLIPBOARDUPDATE to listeners.
        let (close_rep, close_posts) = env.clipboard.handle_close_clipboard(
            env.tid,
            env.pid,
            &env.procs,
            &env.store,
            &make_req(
                RequestCode::CloseClipboard,
                &CloseClipboardRequest::default(),
                Vec::new(),
                0,
            ),
        );
        assert_eq!(close_rep.error(), STATUS_SUCCESS);
        let cr = decode_reply_fixed::<CloseClipboardReply>(&close_rep);
        assert_eq!(cr.viewer, env.viewer_win);
        assert_eq!(cr.owner, env.win1);
        assert_eq!(
            close_posts,
            vec![ClipboardPostMsg {
                window: env.listener_win,
                msg: WM_CLIPBOARDUPDATE,
                wparam: 0,
                lparam: 0,
                is_send_notify: false,
            }]
        );

        let info_rep = env.clipboard.handle_get_clipboard_info(
            env.pid,
            &env.procs,
            &env.store,
            &make_req(
                RequestCode::GetClipboardInfo,
                &GetClipboardInfoRequest::default(),
                Vec::new(),
                0,
            ),
        );
        let info = decode_reply_fixed::<GetClipboardInfoReply>(&info_rep);
        assert_eq!(info.window, 0);
        assert_eq!(info.owner, env.win1);
        assert_eq!(info.viewer, env.viewer_win);
        assert_eq!(info.seqno, 4); // empty(+1), set(+1), CF_LOCALE(+1), synth text/oem(+1)

        // get_clipboard_formats lists CF_UNICODETEXT, CF_LOCALE, CF_TEXT, CF_OEMTEXT.
        let fmts_rep = env.clipboard.handle_get_clipboard_formats(
            env.pid,
            &env.procs,
            &env.store,
            &make_req(
                RequestCode::GetClipboardFormats,
                &GetClipboardFormatsRequest {
                    format: 0,
                    ..Default::default()
                },
                Vec::new(),
                64,
            ),
        );
        assert_eq!(fmts_rep.error(), STATUS_SUCCESS);
        assert_eq!(
            decode_reply_fixed::<GetClipboardFormatsReply>(&fmts_rep).count,
            4
        );
        assert_eq!(
            bytes_to_u32s(&fmts_rep.data),
            vec![CF_UNICODETEXT, CF_LOCALE, CF_TEXT, CF_OEMTEXT]
        );

        // Re-open to call enum_clipboard_formats and get_clipboard_data.
        assert_eq!(
            env.clipboard
                .handle_open_clipboard(
                    env.tid,
                    env.pid,
                    &env.procs,
                    &env.store,
                    &env.user_handles,
                    &make_req(
                        RequestCode::OpenClipboard,
                        &OpenClipboardRequest {
                    window: env.win1,
                    ..Default::default()
                },
                        Vec::new(),
                        0,
                    ),
                )
                .error(),
            STATUS_SUCCESS
        );

        let e1 = env.clipboard.handle_enum_clipboard_formats(
            env.tid,
            env.pid,
            &env.procs,
            &env.store,
            &make_req(
                RequestCode::EnumClipboardFormats,
                &EnumClipboardFormatsRequest {
                    previous: 0,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(
            decode_reply_fixed::<EnumClipboardFormatsReply>(&e1).format,
            CF_UNICODETEXT
        );
        let e2 = env.clipboard.handle_enum_clipboard_formats(
            env.tid,
            env.pid,
            &env.procs,
            &env.store,
            &make_req(
                RequestCode::EnumClipboardFormats,
                &EnumClipboardFormatsRequest {
                    previous: CF_UNICODETEXT,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(
            decode_reply_fixed::<EnumClipboardFormatsReply>(&e2).format,
            CF_LOCALE
        );

        // get_clipboard_data returns full payload and detects overflow.
        let gd_ok = env.clipboard.handle_get_clipboard_data(
            env.tid,
            env.pid,
            &env.procs,
            &env.store,
            &make_req(
                RequestCode::GetClipboardData,
                &GetClipboardDataRequest {
                    format: CF_UNICODETEXT,
                    render: 0,
                    cached: 0,
                    seqno: 0,
                    ..Default::default()
                },
                Vec::new(),
                64,
            ),
        );
        assert_eq!(gd_ok.error(), STATUS_SUCCESS);
        assert_eq!(gd_ok.data, text_bytes);
        assert_eq!(
            decode_reply_fixed::<GetClipboardDataReply>(&gd_ok).seqno,
            text_seqno
        );

        let gd_ovf = env.clipboard.handle_get_clipboard_data(
            env.tid,
            env.pid,
            &env.procs,
            &env.store,
            &make_req(
                RequestCode::GetClipboardData,
                &GetClipboardDataRequest {
                    format: CF_UNICODETEXT,
                    render: 0,
                    cached: 0,
                    seqno: 0,
                    ..Default::default()
                },
                Vec::new(),
                4,
            ),
        );
        assert_eq!(gd_ovf.error(), STATUS_BUFFER_OVERFLOW);
        assert_eq!(
            decode_reply_fixed::<GetClipboardDataReply>(&gd_ovf).total,
            text_bytes.len() as u32
        );

        // Add delayed-render format (empty payload), then test release_clipboard removes it.
        assert_eq!(
            env.clipboard
                .handle_set_clipboard_data(
                    env.pid,
                    &env.procs,
                    &env.store,
                    &make_req(
                        RequestCode::SetClipboardData,
                        &SetClipboardDataRequest {
                            format: CF_DIB,
                            lcid: 0,
                            ..Default::default()
                        },
                        Vec::new(),
                        0,
                    ),
                )
                .error(),
            STATUS_SUCCESS
        );
        let (rel_rep, rel_posts) = env.clipboard.handle_release_clipboard(
            env.pid,
            &env.procs,
            &env.store,
            &env.user_handles,
            &make_req(
                RequestCode::ReleaseClipboard,
                &ReleaseClipboardRequest {
                    owner: env.win1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rel_rep.error(), STATUS_SUCCESS);
        let rr = decode_reply_fixed::<ReleaseClipboardReply>(&rel_rep);
        assert_eq!(rr.viewer, env.viewer_win);
        assert_eq!(rr.owner, 0);
        assert_eq!(rel_posts.len(), 1);
        assert_eq!(rel_posts[0].msg, WM_CLIPBOARDUPDATE);

        // cleanup_clipboard_window on open window emits WM_DRAWCLIPBOARD to viewer (send_notify).
        let open_msgs = env
            .clipboard
            .cleanup_clipboard_window(env.winsta_id, env.win1);
        assert!(open_msgs.contains(&ClipboardPostMsg {
            window: env.viewer_win,
            msg: WM_DRAWCLIPBOARD,
            wparam: 0,
            lparam: 0,
            is_send_notify: true,
        }));

        // cleanup_clipboard_window unlinks viewer and listener.
        let _ = env
            .clipboard
            .cleanup_clipboard_window(env.winsta_id, env.viewer_win);
        let _ = env
            .clipboard
            .cleanup_clipboard_window(env.winsta_id, env.listener_win);
        let info_after = decode_reply_fixed::<GetClipboardInfoReply>(
            &env.clipboard.handle_get_clipboard_info(
                env.pid,
                &env.procs,
                &env.store,
                &make_req(
                    RequestCode::GetClipboardInfo,
                    &GetClipboardInfoRequest::default(),
                    Vec::new(),
                    0,
                ),
            ),
        );
        assert_eq!(info_after.viewer, 0);
        assert_eq!(
            env.clipboard
                .handle_remove_clipboard_listener(
                    env.pid,
                    &env.procs,
                    &env.store,
                    &env.user_handles,
                    &make_req(
                        RequestCode::RemoveClipboardListener,
                        &RemoveClipboardListenerRequest {
                            window: env.listener_win,
                            ..Default::default()
                        },
                        Vec::new(),
                        0,
                    ),
                )
                .error(),
            STATUS_INVALID_PARAMETER
        );

        // Also test access denied without WINSTA_ACCESSCLIPBOARD and cleanup_clipboard_thread.
        let (pid3, _tid3) = env.spawn_second_process(0x0001);
        assert_eq!(
            env.clipboard
                .handle_get_clipboard_info(
                    pid3,
                    &env.procs,
                    &env.store,
                    &make_req(
                        RequestCode::GetClipboardInfo,
                        &GetClipboardInfoRequest::default(),
                        Vec::new(),
                        0,
                    ),
                )
                .error(),
            STATUS_ACCESS_DENIED
        );

        // close_clipboard when not open returns ERROR_CLIPBOARD_NOT_OPEN.
        let (bad_close, _) = env.clipboard.handle_close_clipboard(
            env.tid,
            env.pid,
            &env.procs,
            &env.store,
            &make_req(
                RequestCode::CloseClipboard,
                &CloseClipboardRequest::default(),
                Vec::new(),
                0,
            ),
        );
        assert_eq!(
            bad_close.error(),
            win32_error_status(ERROR_CLIPBOARD_NOT_OPEN)
        );
        assert_eq!(env.user_handles.get(env.win1).unwrap().2, USER_WINDOW);
        let _ = env.sess.size();
    }

    #[test]
    fn cleanup_thread_duplicate_listener_cached_get_and_invalid_owner() {
        let mut env = Env::new();
        let (_pid2, _tid2) = env.spawn_second_process(0x000F_037F);

        // Register viewer and listener; duplicate listener returns STATUS_INVALID_PARAMETER.
        assert_eq!(
            env.clipboard
                .handle_set_clipboard_viewer(
                    env.pid,
                    &env.procs,
                    &env.store,
                    &env.user_handles,
                    &make_req(
                        RequestCode::SetClipboardViewer,
                        &SetClipboardViewerRequest {
                            viewer: env.viewer_win,
                            previous: 0,
                            ..Default::default()
                        },
                        Vec::new(),
                        0,
                    ),
                )
                .error(),
            STATUS_SUCCESS
        );
        let add_req = make_req(
            RequestCode::AddClipboardListener,
            &AddClipboardListenerRequest {
                window: env.listener_win,
                ..Default::default()
            },
            Vec::new(),
            0,
        );
        assert_eq!(
            env.clipboard
                .handle_add_clipboard_listener(
                    env.pid,
                    &env.procs,
                    &env.store,
                    &env.user_handles,
                    &add_req,
                )
                .error(),
            STATUS_SUCCESS
        );
        assert_eq!(
            env.clipboard
                .handle_add_clipboard_listener(
                    env.pid,
                    &env.procs,
                    &env.store,
                    &env.user_handles,
                    &add_req,
                )
                .error(),
            STATUS_INVALID_PARAMETER
        );

        // Open, empty, set data, verify cached get returns empty payload and small formats buffer errors.
        assert_eq!(
            env.clipboard
                .handle_open_clipboard(
                    env.tid,
                    env.pid,
                    &env.procs,
                    &env.store,
                    &env.user_handles,
                    &make_req(
                        RequestCode::OpenClipboard,
                        &OpenClipboardRequest {
                            window: env.win1,
                            ..Default::default()
                        },
                        Vec::new(),
                        0,
                    ),
                )
                .error(),
            STATUS_SUCCESS
        );
        assert_eq!(
            env.clipboard
                .handle_empty_clipboard(
                    env.tid,
                    env.pid,
                    &env.procs,
                    &env.store,
                    &make_req(
                        RequestCode::EmptyClipboard,
                        &EmptyClipboardRequest::default(),
                        Vec::new(),
                        0,
                    ),
                )
                .error(),
            STATUS_SUCCESS
        );
        let set_rep = env.clipboard.handle_set_clipboard_data(
            env.pid,
            &env.procs,
            &env.store,
            &make_req(
                RequestCode::SetClipboardData,
                &SetClipboardDataRequest {
                    format: CF_TEXT,
                    lcid: 0x0409,
                    ..Default::default()
                },
                b"abc\0".to_vec(),
                0,
            ),
        );
        let seq = decode_reply_fixed::<SetClipboardDataReply>(&set_rep).seqno;
        let cached = env.clipboard.handle_get_clipboard_data(
            env.tid,
            env.pid,
            &env.procs,
            &env.store,
            &make_req(
                RequestCode::GetClipboardData,
                &GetClipboardDataRequest {
                    format: CF_TEXT,
                    render: 0,
                    cached: 1,
                    seqno: seq,
                    ..Default::default()
                },
                Vec::new(),
                64,
            ),
        );
        assert_eq!(cached.error(), STATUS_SUCCESS);
        assert!(cached.data.is_empty());

        let too_small = env.clipboard.handle_get_clipboard_formats(
            env.pid,
            &env.procs,
            &env.store,
            &make_req(
                RequestCode::GetClipboardFormats,
                &GetClipboardFormatsRequest {
                    format: 0,
                    ..Default::default()
                },
                Vec::new(),
                2,
            ),
        );
        assert_eq!(
            too_small.error(),
            crate::protocol::STATUS_BUFFER_TOO_SMALL
        );
        assert_eq!(
            decode_reply_fixed::<GetClipboardFormatsReply>(&too_small).count,
            1
        );

        // release_clipboard with non-owner fails with STATUS_INVALID_OWNER.
        let (bad_rel, _) = env.clipboard.handle_release_clipboard(
            env.pid,
            &env.procs,
            &env.store,
            &env.user_handles,
            &make_req(
                RequestCode::ReleaseClipboard,
                &ReleaseClipboardRequest {
                    owner: env.win2,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(bad_rel.error(), STATUS_INVALID_OWNER);

        // cleanup_clipboard_thread closes open clipboard and emits WM_CLIPBOARDUPDATE + WM_DRAWCLIPBOARD.
        let msgs = env.clipboard.cleanup_clipboard_thread(env.winsta_id, env.tid);
        assert!(msgs.contains(&ClipboardPostMsg {
            window: env.listener_win,
            msg: WM_CLIPBOARDUPDATE,
            wparam: 0,
            lparam: 0,
            is_send_notify: false,
        }));
        assert!(msgs.contains(&ClipboardPostMsg {
            window: env.viewer_win,
            msg: WM_DRAWCLIPBOARD,
            wparam: env.win1 as u64,
            lparam: 0,
            is_send_notify: true,
        }));
    }
}
