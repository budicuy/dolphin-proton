use std::collections::HashMap;
use std::mem::size_of;

use crate::protocol::{
    CreateWindowReply, CreateWindowRequest, DestroyWindowRequest, GetClassWindowsReply,
    GetClassWindowsRequest, GetDesktopWindowReply, GetDesktopWindowRequest, GetUpdateRegionReply,
    GetUpdateRegionRequest, GetVisibleRegionReply, GetVisibleRegionRequest,
    GetWindowChildrenFromPointReply, GetWindowChildrenFromPointRequest, GetWindowInfoReply,
    GetWindowInfoRequest, GetWindowLayeredInfoReply, GetWindowLayeredInfoRequest,
    GetWindowListReply, GetWindowListRequest, GetWindowParentsReply, GetWindowParentsRequest,
    GetWindowPropertiesReply, GetWindowPropertiesRequest, GetWindowPropertyReply,
    GetWindowPropertyRequest, GetWindowRectanglesReply, GetWindowRectanglesRequest,
    GetWindowRegionReply, GetWindowRegionRequest, GetWindowTextReply, GetWindowTextRequest,
    GetWindowTreeReply, GetWindowTreeRequest, GetWindowsOffsetReply, GetWindowsOffsetRequest,
    InitWindowInfoReply, InitWindowInfoRequest, RawReply, RawRequest, Rectangle,
    RedrawWindowReply, RedrawWindowRequest, RemoveWindowPropertyReply, RemoveWindowPropertyRequest,
    STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_NO_MEMORY, SetDesktopShellWindowsReply, SetDesktopShellWindowsRequest,
    SetParentReply, SetParentRequest, SetWindowInfoReply, SetWindowInfoRequest,
    SetWindowLayeredInfoReply, SetWindowLayeredInfoRequest, SetWindowOwnerReply,
    SetWindowOwnerRequest, SetWindowPosReply, SetWindowPosRequest,
    SetWindowPropertyReply, SetWindowPropertyRequest, SetWindowRegionReply, SetWindowRegionRequest,
    SetWindowTextReply, SetWindowTextRequest, UpdateWindowZorderReply, UpdateWindowZorderRequest,
    decode_req, encode_reply,
};
use crate::standalone::atom::AtomTables;
use crate::standalone::class::{
    ClassEngine, ClassId, DESKTOP_ATOM, ERROR_INVALID_INDEX, ERROR_INVALID_WINDOW_HANDLE,
    win32_error_status,
};
use crate::standalone::mapping::{MappingEngine, SessionShm, SharedObjRef};
use crate::standalone::object::{ObjectKind, ObjectStore};
use crate::standalone::process::ProcessTable;
use crate::standalone::region::Region;
use crate::standalone::shm::{MAX_USER_HANDLES, USER_WINDOW, WindowShm, write_shm_struct};
use crate::standalone::thread::ThreadTable;
use crate::standalone::user::{UserHandleTable, UserObjectRef};
use crate::standalone::winstation::{DesktopId, WinStaEngine};

// NTSTATUS values not re-exported in protocol.rs.
const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;

// Desktop access rights (`include/winuser.h`).
const DESKTOP_READOBJECTS: u32 = 0x0001;

// Win32 window style constants (`include/winuser.rh`).
const WS_POPUP: u32 = 0x8000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_MINIMIZE: u32 = 0x2000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_DISABLED: u32 = 0x0800_0000;
const WS_CLIPSIBLINGS: u32 = 0x0400_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const WS_DLGFRAME: u32 = 0x0040_0000;
const WS_THICKFRAME: u32 = 0x0004_0000;

const WS_EX_DLGMODALFRAME: u32 = 0x0000_0001;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
const WS_EX_WINDOWEDGE: u32 = 0x0000_0100;
const WS_EX_STATICEDGE: u32 = 0x0002_0000;
const WS_EX_LAYERED: u32 = 0x0008_0000;
const WS_EX_LAYOUTRTL: u32 = 0x0040_0000;
const WS_EX_COMPOSITED: u32 = 0x0200_0000;

const CS_PARENTDC: u32 = 0x0000_0080;

// GWL_* / GWLP_* constants (`include/winuser.h`).
const GWL_EXSTYLE: i32 = -20;
const GWL_STYLE: i32 = -16;
const GWLP_USERDATA: i32 = -21;
const GWLP_ID: i32 = -12;
const GWLP_HINSTANCE: i32 = -6;
const GWLP_WNDPROC: i32 = -4;

// SWP_* flags (`include/winuser.h`).
const SWP_NOZORDER: u16 = 0x0004;
const SWP_NOREDRAW: u16 = 0x0008;
const SWP_FRAMECHANGED: u16 = 0x0020;
const SWP_SHOWWINDOW: u16 = 0x0040;
const SWP_HIDEWINDOW: u16 = 0x0080;
const SWP_NOCOPYBITS: u16 = 0x0100;

// SET_WINPOS_* / PAINT_* flags (`include/wine/server_protocol.h`, `server/window.c`).
const PAINT_HAS_SURFACE: u32 = 0x01;
const PAINT_HAS_PIXEL_FORMAT: u32 = 0x02;
const PAINT_HAS_LAYERED_SURFACE: u32 = 0x04;
const PAINT_CLIENT_FLAGS: u32 =
    PAINT_HAS_SURFACE | PAINT_HAS_PIXEL_FORMAT | PAINT_HAS_LAYERED_SURFACE;
const PAINT_INTERNAL: u32 = 0x0010;
const PAINT_ERASE: u32 = 0x0020;
const PAINT_NONCLIENT: u32 = 0x0040;
const PAINT_DELAYED_ERASE: u32 = 0x0080;
const PAINT_PIXEL_FORMAT_CHILD: u32 = 0x0100;

// DCX_* flags (`include/winuser.h`).
const DCX_WINDOW: u32 = 0x0000_0001;
const DCX_CLIPCHILDREN: u32 = 0x0000_0008;
const DCX_PARENTCLIP: u32 = 0x0000_0020;

// RDW_* flags (`include/winuser.h`).
const RDW_INVALIDATE: u32 = 0x0001;
const RDW_INTERNALPAINT: u32 = 0x0002;
const RDW_ERASE: u32 = 0x0004;
const RDW_VALIDATE: u32 = 0x0008;
const RDW_NOINTERNALPAINT: u32 = 0x0010;
const RDW_NOERASE: u32 = 0x0020;
const RDW_NOCHILDREN: u32 = 0x0040;
const RDW_ALLCHILDREN: u32 = 0x0080;
const RDW_FRAME: u32 = 0x0400;
const RDW_NOFRAME: u32 = 0x0800;

// UPDATE_* flags (`include/wine/server_protocol.h`).
const UPDATE_NONCLIENT: u32 = 0x001;
const UPDATE_ERASE: u32 = 0x002;
const UPDATE_PAINT: u32 = 0x004;
const UPDATE_INTERNALPAINT: u32 = 0x008;
const UPDATE_ALLCHILDREN: u32 = 0x010;
const UPDATE_NOCHILDREN: u32 = 0x020;
const UPDATE_NOREGION: u32 = 0x040;
const UPDATE_DELAYED_ERASE: u32 = 0x080;
const UPDATE_CLIPCHILDREN: u32 = 0x100;

// COORDS_* enum (`include/wine/server_protocol.h`).
const COORDS_CLIENT: i32 = 0;
const COORDS_WINDOW: i32 = 1;
const COORDS_PARENT: i32 = 2;
const COORDS_SCREEN: i32 = 3;

// SET_DESKTOP_* flags (`include/wine/server_protocol.h`).
const SET_DESKTOP_SHELL_WINDOWS: u32 = 0x01;
const SET_DESKTOP_PROGMAN_WINDOW: u32 = 0x02;
const SET_DESKTOP_TASKMAN_WINDOW: u32 = 0x04;

// LWA_* flags (`include/winuser.h`).
const LWA_COLORKEY: u32 = 0x0000_0001;
const LWA_ALPHA: u32 = 0x0000_0002;

// Monitor flags (`include/wine/server_protocol.h`).
const MONITOR_FLAG_CLONE: u32 = 0x02;
const MONITOR_FLAG_INACTIVE: u32 = 0x04;

// DPI context constants (`include/ntuser.h`, `include/windef.h`, `include/winuser.h`).
const USER_DEFAULT_SCREEN_DPI: u32 = 96;
const DPI_AWARENESS_PER_MONITOR_AWARE: u32 = 2;
const NTUSER_DPI_PER_MONITOR_AWARE: u32 = DPI_AWARENESS_PER_MONITOR_AWARE | (1 << 4);

const RECT_BYTES: usize = 16;

#[inline]
const fn dpi_context_is_monitor_aware(ctx: u32) -> bool {
    (ctx & 0x0f) == DPI_AWARENESS_PER_MONITOR_AWARE
}

#[inline]
const fn dpi_context_get_dpi(ctx: u32) -> u32 {
    (ctx & 0x1ff00) >> 8
}

#[inline]
const fn get_dpi_num_den(dpi: u32) -> (u32, u32) {
    let den = match dpi >> 16 {
        0 => 1,
        d => d,
    };
    (dpi & 0xFFFF, den)
}

#[inline]
fn scale_dpi(val: i32, dpi_from: u32, dpi_to: u32) -> i32 {
    let (from_num, from_den) = get_dpi_num_den(dpi_from);
    let (to_num, to_den) = get_dpi_num_den(dpi_to);
    let num = (to_num as i64) * (from_den as i64);
    let den = (from_num as i64) * (to_den as i64);
    if den == 0 {
        return val;
    }
    if val >= 0 {
        (((val as i64) * num + (den / 2)) / den) as i32
    } else {
        (((val as i64) * num - (den / 2)) / den) as i32
    }
}

#[inline]
fn scale_dpi_rect(r: &mut Rectangle, dpi_from: u32, dpi_to: u32) {
    r.left = scale_dpi(r.left, dpi_from, dpi_to);
    r.top = scale_dpi(r.top, dpi_from, dpi_to);
    r.right = scale_dpi(r.right, dpi_from, dpi_to);
    r.bottom = scale_dpi(r.bottom, dpi_from, dpi_to);
}

#[inline]
const fn is_rect_empty(r: &Rectangle) -> bool {
    r.left >= r.right || r.top >= r.bottom
}

#[inline]
const fn point_in_rect(r: &Rectangle, x: i32, y: i32) -> bool {
    x >= r.left && x < r.right && y >= r.top && y < r.bottom
}

#[inline]
fn offset_rect(r: &mut Rectangle, dx: i32, dy: i32) {
    r.left = r.left.wrapping_add(dx);
    r.top = r.top.wrapping_add(dy);
    r.right = r.right.wrapping_add(dx);
    r.bottom = r.bottom.wrapping_add(dy);
}

#[inline]
fn mirror_rect(client_rect: &Rectangle, r: &mut Rectangle) {
    let width = client_rect.right.wrapping_sub(client_rect.left);
    let old_left = r.left;
    r.left = width.wrapping_sub(r.right);
    r.right = width.wrapping_sub(old_left);
}

#[inline]
fn intersect_rect(a: &Rectangle, b: &Rectangle) -> Rectangle {
    let left = a.left.max(b.left);
    let top = a.top.max(b.top);
    let right = a.right.min(b.right);
    let bottom = a.bottom.min(b.bottom);
    if left >= right || top >= bottom {
        Rectangle::default()
    } else {
        Rectangle {
            left,
            top,
            right,
            bottom,
        }
    }
}

fn read_rect_at(data: &[u8], offset: usize) -> Option<Rectangle> {
    let end = offset.checked_add(RECT_BYTES)?;
    let slice = data.get(offset..end)?;
    Some(Rectangle {
        left: i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]),
        top: i32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]),
        right: i32::from_le_bytes([slice[8], slice[9], slice[10], slice[11]]),
        bottom: i32::from_le_bytes([slice[12], slice[13], slice[14], slice[15]]),
    })
}

fn decode_utf16_even(data: &[u8]) -> Vec<u16> {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect()
}

fn encode_utf16(chars: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(chars.len() * 2);
    for &c in chars {
        out.extend_from_slice(&c.to_le_bytes());
    }
    out
}

fn encode_u32_list(handles: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(handles.len() * 4);
    for &h in handles {
        out.extend_from_slice(&h.to_le_bytes());
    }
    out
}

fn err_reply(status: u32) -> RawReply {
    let mut reply = RawReply::zeroed();
    reply.set_error(status);
    reply
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
struct PropertyData {
    atom: u32,
    string: i32,
    data: u64,
}
const _: () = assert!(size_of::<PropertyData>() == 16);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum PropType {
    Free,
    String,
    Atom,
}

#[derive(Debug, Copy, Clone)]
struct Property {
    prop_type: PropType,
    atom: u32,
    data: u64,
}

#[derive(Debug, Copy, Clone)]
enum InsertPos {
    Top,
    Bottom,
    TopMost,
    NoTopMost,
    After(WindowId),
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct WindowId(pub u32);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PaintCountDelta {
    pub tid: u32,
    pub delta: i32,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DestroyedWindow {
    pub handle: u32,
    pub tid: u32,
    pub desktop_id: DesktopId,
}

struct Window {
    parent: Option<WindowId>,
    owner: u32,
    children: Vec<WindowId>,
    unlinked: Vec<WindowId>,
    handle: u32,
    tid: Option<u32>,
    pid: u32,
    desktop: DesktopId,
    class: Option<ClassId>,
    class_atom: u32,
    class_style: u32,
    last_active: u32,
    window_rect: Rectangle,
    visible_rect: Rectangle,
    surface_rect: Rectangle,
    client_rect: Rectangle,
    win_region: Option<Region>,
    update_region: Option<Region>,
    style: u32,
    ex_style: u32,
    id: u64,
    instance: u64,
    is_unicode: bool,
    is_linked: bool,
    is_layered: bool,
    is_orphan: bool,
    set_foreground: bool,
    is_update_region_full_frame: bool,
    is_update_region_full_client: bool,
    color_key: u32,
    alpha: u32,
    layered_flags: u32,
    monitor_dpi: u32,
    dpi_context: u32,
    user_data: u64,
    text: Vec<u16>,
    paint_flags: u32,
    properties: Vec<Property>,
    extra_bytes: Vec<u8>,
    shared: SharedObjRef,
}

pub struct WindowEngine {
    windows: Vec<Option<Window>>,
    freelist: Vec<u32>,
    desktop_top_windows: HashMap<DesktopId, WindowId>,
    desktop_msg_windows: HashMap<DesktopId, WindowId>,
    /// Tracks handle -> WindowId for O(1) lookup independent of UserHandleTable borrow.
    by_handle: HashMap<u32, WindowId>,
}

impl Default for WindowEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowEngine {
    pub fn new() -> Self {
        Self {
            windows: Vec::new(),
            freelist: Vec::new(),
            desktop_top_windows: HashMap::new(),
            desktop_msg_windows: HashMap::new(),
            by_handle: HashMap::new(),
        }
    }

    fn get(&self, id: WindowId) -> Option<&Window> {
        self.windows.get(id.0 as usize)?.as_ref()
    }

    fn get_mut(&mut self, id: WindowId) -> Option<&mut Window> {
        self.windows.get_mut(id.0 as usize)?.as_mut()
    }

    pub fn window_from_handle(&self, handle: u32) -> Option<WindowId> {
        if handle == 0 {
            return None;
        }
        if let Some(&id) = self.by_handle.get(&handle) {
            return Some(id);
        }
        // Mirror UserHandleTable truncated 16-bit / 0xFFFF wildcard handle lookup.
        let low = handle & 0xFFFF;
        let generation = handle >> 16;
        if generation == 0 || generation == 0xFFFF {
            for (&h, &id) in &self.by_handle {
                if (h & 0xFFFF) == low {
                    return Some(id);
                }
            }
        }
        None
    }

    pub fn window_tid(&self, id: WindowId) -> Option<u32> {
        self.get(id)?.tid
    }

    pub fn window_pid(&self, id: WindowId) -> Option<u32> {
        Some(self.get(id)?.pid)
    }

    pub fn window_desktop(&self, id: WindowId) -> Option<DesktopId> {
        Some(self.get(id)?.desktop)
    }

    pub fn window_class(&self, handle: u32) -> Result<ClassId, u32> {
        let Some(id) = self.window_from_handle(handle) else {
            return Err(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let Some(win) = self.get(id) else {
            return Err(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        win.class.ok_or(STATUS_ACCESS_DENIED)
    }

    pub fn window_is_visible(&self, id: WindowId) -> bool {
        self.is_visible(id)
    }

    pub fn window_is_disabled(&self, id: WindowId) -> bool {
        self.get(id)
            .is_some_and(|w| (w.style & WS_DISABLED) != 0)
    }

    pub fn is_child_window(&self, parent_handle: u32, child_handle: u32) -> bool {
        let (Some(parent_id), Some(mut cur)) = (
            self.window_from_handle(parent_handle),
            self.window_from_handle(child_handle),
        ) else {
            return false;
        };
        let mut guard = 0usize;
        while let Some(p) = self.get(cur).and_then(|w| w.parent) {
            if p == parent_id {
                return true;
            }
            guard += 1;
            if guard > MAX_USER_HANDLES {
                return false;
            }
            cur = p;
        }
        false
    }

    pub fn is_window_transparent(&self, handle: u32) -> bool {
        let Some(id) = self.window_from_handle(handle) else {
            return false;
        };
        self.get(id).is_some_and(|w| {
            (w.ex_style & (WS_EX_LAYERED | WS_EX_TRANSPARENT))
                == (WS_EX_LAYERED | WS_EX_TRANSPARENT)
        })
    }

    pub fn make_window_active(&mut self, handle: u32) -> Result<(), u32> {
        let Some(win_id) = self.window_from_handle(handle) else {
            return Err(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let full = self.get(win_id).unwrap().handle;
        let mut cur = Some(win_id);
        let mut guard = 0usize;
        while let Some(id) = cur {
            if guard > MAX_USER_HANDLES {
                break;
            }
            guard += 1;
            let owner_h = {
                let Some(w) = self.get_mut(id) else {
                    break;
                };
                w.last_active = full;
                w.owner
            };
            cur = self.window_from_handle(owner_h);
        }
        Ok(())
    }

    pub fn make_window_foreground(
        &mut self,
        desktop_id: DesktopId,
        handle: u32,
    ) -> Option<(u32, bool, bool)> {
        let win_id = self.window_from_handle(handle)?;
        let is_top = self.desktop_top_windows.get(&desktop_id).copied() == Some(win_id);
        let win = self.get_mut(win_id)?;
        let tid = win.tid?;
        if win.desktop != desktop_id {
            return None;
        }
        if (win.style & (WS_POPUP | WS_CHILD)) == WS_CHILD {
            return None;
        }
        let was_foreground = win.set_foreground;
        win.set_foreground = true;
        Some((tid, is_top, was_foreground))
    }

    pub fn top_window(&self, desktop_id: DesktopId) -> u32 {
        self.desktop_top_windows
            .get(&desktop_id)
            .and_then(|&id| self.get(id))
            .map(|w| w.handle)
            .unwrap_or(0)
    }

    pub fn msg_window(&self, desktop_id: DesktopId) -> u32 {
        self.desktop_msg_windows
            .get(&desktop_id)
            .and_then(|&id| self.get(id))
            .map(|w| w.handle)
            .unwrap_or(0)
    }

    pub fn set_window_paint_flags(&mut self, handle: u32, flags: u32) {
        if let Some(id) = self.window_from_handle(handle)
            && let Some(win) = self.get_mut(id)
        {
            win.paint_flags = flags;
        }
    }

    pub fn window_from_point(&self, desktop_id: DesktopId, x: i32, y: i32) -> u32 {
        let Some(&top_id) = self.desktop_top_windows.get(&desktop_id) else {
            return 0;
        };
        let Some(top) = self.get(top_id) else {
            return 0;
        };
        for &child_id in &top.children {
            let mut xc = x;
            let mut yc = y;
            if self.is_point_in_window(child_id, &mut xc, &mut yc, 0) {
                return self.get(child_id).map(|w| w.handle).unwrap_or(0);
            }
        }
        top.handle
    }

    pub fn shallow_window_from_point(
        &self,
        winsta: &WinStaEngine,
        desktop_id: DesktopId,
        mut x: i32,
        mut y: i32,
    ) -> u32 {
        self.map_point_raw_to_virt(winsta, desktop_id, &mut x, &mut y);
        self.window_from_point(desktop_id, x, y)
    }

    pub fn window_thread_from_point(
        &self,
        winsta: &WinStaEngine,
        scope_handle: u32,
        mut x: i32,
        mut y: i32,
    ) -> Option<u32> {
        let scope_id = self.window_from_handle(scope_handle)?;
        let desktop_id = self.get(scope_id)?.desktop;
        self.map_point_raw_to_virt(winsta, desktop_id, &mut x, &mut y);
        self.screen_to_client(scope_id, &mut x, &mut y, 0);
        let hit_id = self.child_window_from_point(scope_id, x, y);
        self.get(hit_id)?.tid
    }

    pub fn find_window_to_repaint(&mut self, tid: u32, filter_hwnd: u32) -> u32 {
        // Locate the desktop containing a window owned by `tid` (matching thread's desktop).
        let mut desktop_id = None;
        for (id, slot) in self.windows.iter().enumerate() {
            if let Some(w) = slot
                && w.tid == Some(tid)
                && self.win_needs_repaint(WindowId(id as u32))
            {
                desktop_id = Some(w.desktop);
                break;
            }
        }
        let Some(desktop_id) = desktop_id else {
            return 0;
        };
        let Some(&top_id) = self.desktop_top_windows.get(&desktop_id) else {
            return 0;
        };

        let found = if self.get(top_id).is_some_and(|w| w.tid == Some(tid))
            && self.win_needs_repaint(top_id)
        {
            Some(top_id)
        } else {
            self.find_child_to_repaint(top_id, tid)
        };

        let Some(mut win_id) = found else {
            return 0;
        };
        if filter_hwnd != 0 {
            let mut matched = false;
            let mut cur = Some(win_id);
            while let Some(id) = cur {
                let Some(w) = self.get(id) else {
                    break;
                };
                if w.handle == filter_hwnd {
                    matched = true;
                    break;
                }
                cur = w.parent;
            }
            if !matched {
                win_id = WindowId(u32::MAX);
            }
        }
        let Some(win) = self.get_mut(win_id) else {
            return 0;
        };
        win.paint_flags &= !PAINT_INTERNAL;
        win.handle
    }

    #[cfg(test)]
    fn window_shm_ref(&self, id: WindowId) -> Option<&SharedObjRef> {
        self.get(id).map(|w| &w.shared)
    }

    fn is_desktop_window(&self, id: WindowId) -> bool {
        self.get(id)
            .is_some_and(|w| w.parent.is_none() && !w.is_orphan)
    }

    fn is_orphan_window(&self, mut id: WindowId) -> bool {
        let mut guard = 0usize;
        loop {
            let Some(w) = self.get(id) else {
                return false;
            };
            if w.is_orphan {
                return true;
            }
            guard += 1;
            if guard > MAX_USER_HANDLES {
                return false;
            }
            match w.parent {
                Some(p) => id = p,
                None => return false,
            }
        }
    }

    fn is_visible(&self, mut id: WindowId) -> bool {
        let mut guard = 0usize;
        loop {
            let Some(w) = self.get(id) else {
                return false;
            };
            if (w.style & WS_VISIBLE) == 0 {
                return false;
            }
            guard += 1;
            if guard > MAX_USER_HANDLES {
                return false;
            }
            match w.parent {
                Some(p) => {
                    if self.get(p).is_some_and(|pw| (pw.style & WS_MINIMIZE) != 0) {
                        return false;
                    }
                    id = p;
                }
                None => return !w.is_orphan,
            }
        }
    }

    fn is_window_using_parent_dc(&self, id: WindowId) -> bool {
        self.get(id).is_some_and(|w| {
            (w.style & (WS_POPUP | WS_CHILD)) == WS_CHILD && (w.class_style & CS_PARENTDC) != 0
        })
    }

    fn is_window_composited(&self, id: WindowId) -> bool {
        self.get(id)
            .is_some_and(|w| (w.ex_style & WS_EX_COMPOSITED) != 0)
            && !self.is_window_using_parent_dc(id)
    }

    fn is_parent_composited(&self, id: WindowId) -> bool {
        self.get(id)
            .and_then(|w| w.parent)
            .is_some_and(|p| self.is_window_composited(p))
    }

    fn win_needs_repaint(&self, id: WindowId) -> bool {
        self.get(id)
            .is_some_and(|w| w.update_region.is_some() || (w.paint_flags & PAINT_INTERNAL) != 0)
    }

    fn get_monitor_dpi(&self, mut id: WindowId) -> u32 {
        let mut guard = 0usize;
        loop {
            let Some(w) = self.get(id) else {
                return USER_DEFAULT_SCREEN_DPI;
            };
            guard += 1;
            if guard > MAX_USER_HANDLES {
                return w.monitor_dpi;
            }
            match w.parent {
                Some(p) if !self.is_desktop_window(p) => id = p,
                _ => return w.monitor_dpi,
            }
        }
    }

    fn get_window_dpi(&self, id: WindowId) -> u32 {
        let Some(w) = self.get(id) else {
            return USER_DEFAULT_SCREEN_DPI;
        };
        if dpi_context_is_monitor_aware(w.dpi_context) {
            self.get_monitor_dpi(id)
        } else {
            dpi_context_get_dpi(w.dpi_context)
        }
    }

    fn map_dpi_point(&self, id: WindowId, x: &mut i32, y: &mut i32, from: u32, to: u32) {
        let from = if from == 0 {
            self.get_monitor_dpi(id)
        } else {
            from
        };
        let to = if to == 0 {
            self.get_monitor_dpi(id)
        } else {
            to
        };
        if from == to {
            return;
        }
        *x = scale_dpi(*x, from, to);
        *y = scale_dpi(*y, from, to);
    }

    fn map_dpi_rect(&self, id: WindowId, rect: &mut Rectangle, from: u32, to: u32) {
        let from = if from == 0 {
            self.get_monitor_dpi(id)
        } else {
            from
        };
        let to = if to == 0 {
            self.get_monitor_dpi(id)
        } else {
            to
        };
        if from == to {
            return;
        }
        scale_dpi_rect(rect, from, to);
    }

    fn map_dpi_region(&self, id: WindowId, region: &mut Region, from: u32, to: u32) {
        let from = if from == 0 {
            self.get_monitor_dpi(id)
        } else {
            from
        };
        let to = if to == 0 {
            self.get_monitor_dpi(id)
        } else {
            to
        };
        if from == to {
            return;
        }
        region.scale(from, to);
    }

    fn map_point_raw_to_virt(
        &self,
        winsta: &WinStaEngine,
        desktop_id: DesktopId,
        x: &mut i32,
        y: &mut i32,
    ) {
        let Some(desk) = winsta.get_desktop(desktop_id) else {
            return;
        };
        let Some(ws) = winsta.get_winstation(desk.winstation) else {
            return;
        };
        let target_left = *x as i64;
        let target_top = *y as i64;
        let target_right = target_left + 1;
        let target_bottom = target_top + 1;
        let mut found = None;
        let mut nearest = None;
        let mut max_area = 0i128;
        let mut min_dist = u128::MAX;

        for mon in &ws.monitors {
            if (mon.flags & (MONITOR_FLAG_CLONE | MONITOR_FLAG_INACTIVE)) != 0 {
                continue;
            }
            let mon_left = mon.raw.left as i64;
            let mon_top = mon.raw.top as i64;
            let mon_right = mon.raw.right as i64;
            let mon_bottom = mon.raw.bottom as i64;
            let ileft = mon_left.max(target_left);
            let itop = mon_top.max(target_top);
            let iright = mon_right.min(target_right);
            let ibottom = mon_bottom.min(target_bottom);
            if iright > ileft && ibottom > itop {
                let area = ((iright - ileft) as i128) * ((ibottom - itop) as i128);
                if area > max_area {
                    max_area = area;
                    found = Some(mon);
                }
            }
            if found.is_none() {
                let dx = if target_right <= mon_left {
                    (mon_left - target_right) as u128
                } else if mon_right <= target_left {
                    (target_left - mon_right) as u128
                } else {
                    0
                };
                let dy = if target_bottom <= mon_top {
                    (mon_top - target_bottom) as u128
                } else if mon_bottom <= target_top {
                    (target_top - mon_bottom) as u128
                } else {
                    0
                };
                let dist = dx * dx + dy * dy;
                if dist < min_dist {
                    min_dist = dist;
                    nearest = Some(mon);
                }
            }
        }
        let Some(mon) = found.or(nearest) else {
            return;
        };
        let width_to = (mon.virt.right as i128) - (mon.virt.left as i128);
        let height_to = (mon.virt.bottom as i128) - (mon.virt.top as i128);
        let width_from = (mon.raw.right as i128) - (mon.raw.left as i128);
        let height_from = (mon.raw.bottom as i128) - (mon.raw.top as i128);
        if width_from == 0 || height_from == 0 {
            return;
        }
        let mut vx = (*x as i128) * 2 - ((mon.raw.left as i128) * 2 + width_from);
        vx = (vx * width_to * 2 + width_from) / (width_from * 2);
        vx = (vx + (mon.virt.left as i128) * 2 + width_to) / 2;

        let mut vy = (*y as i128) * 2 - ((mon.raw.top as i128) * 2 + height_from);
        vy = (vy * height_to * 2 + height_from) / (height_from * 2);
        vy = (vy + (mon.virt.top as i128) * 2 + height_to) / 2;

        *x = vx.clamp(i32::MIN as i128, i32::MAX as i128) as i32;
        *y = vy.clamp(i32::MIN as i128, i32::MAX as i128) as i32;
    }

    fn client_to_screen(&self, mut id: WindowId, x: &mut i32, y: &mut i32) {
        let mut guard = 0usize;
        while let Some(w) = self.get(id) {
            let Some(parent) = w.parent else {
                break;
            };
            guard += 1;
            if guard > MAX_USER_HANDLES {
                break;
            }
            *x = x.wrapping_add(w.client_rect.left);
            *y = y.wrapping_add(w.client_rect.top);
            id = parent;
        }
    }

    fn client_to_screen_rect(&self, id: Option<WindowId>, rect: &mut Rectangle) {
        let Some(mut cur) = id else {
            return;
        };
        let mut guard = 0usize;
        while let Some(w) = self.get(cur) {
            let Some(parent) = w.parent else {
                break;
            };
            guard += 1;
            if guard > MAX_USER_HANDLES {
                break;
            }
            offset_rect(rect, w.client_rect.left, w.client_rect.top);
            cur = parent;
        }
    }

    fn screen_to_client(&self, id: WindowId, x: &mut i32, y: &mut i32, dpi: u32) {
        if self.is_desktop_window(id) {
            return;
        }
        let mut ox = 0;
        let mut oy = 0;
        self.client_to_screen(id, &mut ox, &mut oy);
        self.map_dpi_point(id, x, y, dpi, self.get_window_dpi(id));
        *x = x.wrapping_sub(ox);
        *y = y.wrapping_sub(oy);
    }

    fn map_win_region_to_screen(&self, id: WindowId, region: &mut Region) {
        if let Some(w) = self.get(id)
            && let Some(parent) = w.parent
        {
            let mut x = w.window_rect.left;
            let mut y = w.window_rect.top;
            self.client_to_screen(parent, &mut x, &mut y);
            region.offset(x, y);
        }
    }

    fn get_next_sibling(&self, id: WindowId) -> Option<WindowId> {
        let parent_id = self.get(id)?.parent?;
        let children = &self.get(parent_id)?.children;
        let pos = children.iter().position(|&c| c == id)?;
        children.get(pos + 1).copied()
    }

    fn get_prev_sibling(&self, id: WindowId) -> Option<WindowId> {
        let parent_id = self.get(id)?.parent?;
        let children = &self.get(parent_id)?.children;
        let pos = children.iter().position(|&c| c == id)?;
        if pos == 0 {
            None
        } else {
            children.get(pos - 1).copied()
        }
    }

    fn remove_from_parent_lists(&mut self, parent_id: WindowId, child_id: WindowId) {
        if let Some(parent) = self.get_mut(parent_id) {
            if let Some(pos) = parent.children.iter().position(|&c| c == child_id) {
                parent.children.remove(pos);
            }
            if let Some(pos) = parent.unlinked.iter().position(|&c| c == child_id) {
                parent.unlinked.remove(pos);
            }
        }
    }

    fn link_window(&mut self, win_id: WindowId, mut pos: InsertPos) -> bool {
        let Some((parent_id, old_is_linked, old_ex_style, owner)) = self
            .get(win_id)
            .and_then(|w| Some((w.parent?, w.is_linked, w.ex_style, w.owner)))
        else {
            return false;
        };

        if let InsertPos::NoTopMost = pos {
            if (old_ex_style & WS_EX_TOPMOST) == 0 && old_is_linked {
                return false;
            }
            if let Some(w) = self.get_mut(win_id) {
                w.ex_style &= !WS_EX_TOPMOST;
            }
            pos = InsertPos::Top;
        }

        let old_prev: Option<Option<WindowId>> = if old_is_linked {
            self.get(parent_id).and_then(|p| {
                let idx = p.children.iter().position(|&c| c == win_id)?;
                Some(if idx == 0 {
                    None
                } else {
                    Some(p.children[idx - 1])
                })
            })
        } else {
            None
        };

        self.remove_from_parent_lists(parent_id, win_id);

        let mut new_ex_style = self.get(win_id).unwrap().ex_style;
        let new_prev: Option<WindowId>;

        match pos {
            InsertPos::Bottom => {
                let p = self.get_mut(parent_id).unwrap();
                new_prev = p.children.last().copied();
                p.children.push(win_id);
                new_ex_style &= !WS_EX_TOPMOST;
            }
            InsertPos::TopMost => {
                let p = self.get_mut(parent_id).unwrap();
                p.children.insert(0, win_id);
                new_prev = None;
                new_ex_style |= WS_EX_TOPMOST;
            }
            InsertPos::Top => {
                let mut insert_idx = 0usize;
                if (new_ex_style & WS_EX_TOPMOST) == 0 {
                    let children = self.get(parent_id).unwrap().children.clone();
                    for (i, &next_id) in children.iter().enumerate() {
                        let Some(next) = self.get(next_id) else {
                            break;
                        };
                        if (next.ex_style & WS_EX_TOPMOST) == 0 {
                            break;
                        }
                        if owner != 0 && next.handle == owner {
                            new_ex_style |= WS_EX_TOPMOST;
                            break;
                        }
                        insert_idx = i + 1;
                    }
                }
                let p = self.get_mut(parent_id).unwrap();
                new_prev = if insert_idx == 0 {
                    None
                } else {
                    Some(p.children[insert_idx - 1])
                };
                p.children.insert(insert_idx, win_id);
            }
            InsertPos::After(prev_id) => {
                let prev_ex_style = self.get(prev_id).map(|w| w.ex_style).unwrap_or(0);
                let p = self.get_mut(parent_id).unwrap();
                let insert_idx = p
                    .children
                    .iter()
                    .position(|&c| c == prev_id)
                    .map(|i| i + 1)
                    .unwrap_or(p.children.len());
                new_prev = if insert_idx == 0 {
                    None
                } else {
                    Some(p.children[insert_idx - 1])
                };
                let next_id = p.children.get(insert_idx).copied();
                p.children.insert(insert_idx, win_id);

                if (prev_ex_style & WS_EX_TOPMOST) == 0 {
                    new_ex_style &= !WS_EX_TOPMOST;
                } else if let Some(nid) = next_id
                    && self
                        .get(nid)
                        .is_some_and(|nw| (nw.ex_style & WS_EX_TOPMOST) != 0)
                {
                    new_ex_style |= WS_EX_TOPMOST;
                }
            }
            InsertPos::NoTopMost => unreachable!(),
        }

        if let Some(w) = self.get_mut(win_id) {
            w.ex_style = new_ex_style;
            w.is_linked = true;
        }
        old_prev != Some(new_prev)
    }

    fn update_pixel_format_flags(&mut self, mut win_id: WindowId) {
        while let Some(parent_id) = self.get(win_id).and_then(|w| w.parent) {
            if self.is_desktop_window(parent_id) {
                break;
            }
            if let Some(parent) = self.get_mut(parent_id) {
                parent.paint_flags |= PAINT_PIXEL_FORMAT_CHILD;
            }
            win_id = parent_id;
        }
    }

    fn write_window_dpi_context(&mut self, win_id: WindowId, dpi_context: u32) {
        if let Some(w) = self.get_mut(win_id) {
            w.dpi_context = dpi_context;
            write_shm_struct::<WindowShm>(&w.shared, |s| {
                s.dpi_context = dpi_context;
            });
        }
    }

    fn set_parent_window(&mut self, win_id: WindowId, parent: Option<WindowId>) -> bool {
        if let Some(parent_id) = parent {
            // Make sure parent is not win or a descendant of win.
            let mut cur = Some(parent_id);
            while let Some(id) = cur {
                if id == win_id {
                    return false;
                }
                cur = self.get(id).and_then(|w| w.parent);
            }

            if let Some(old_parent) = self.get(win_id).and_then(|w| w.parent) {
                self.remove_from_parent_lists(old_parent, win_id);
            }
            if let Some(w) = self.get_mut(win_id) {
                w.parent = Some(parent_id);
            }
            if let Some(p) = self.get_mut(parent_id) {
                p.unlinked.insert(0, win_id);
            }
            self.link_window(win_id, InsertPos::Top);

            if !self.is_desktop_window(parent_id)
                && let Some(parent_dpi) = self.get(parent_id).map(|p| p.dpi_context)
            {
                self.write_window_dpi_context(win_id, parent_dpi);
            }

            let pf = self.get(win_id).map(|w| w.paint_flags).unwrap_or(0);
            if (pf & (PAINT_HAS_PIXEL_FORMAT | PAINT_PIXEL_FORMAT_CHILD)) != 0 {
                self.update_pixel_format_flags(win_id);
            }
        } else if let Some(old_parent) = self.get(win_id).and_then(|w| w.parent) {
            self.remove_from_parent_lists(old_parent, win_id);
            if let Some(p) = self.get_mut(old_parent) {
                p.unlinked.insert(0, win_id);
            }
            if let Some(w) = self.get_mut(win_id) {
                w.is_linked = false;
                w.is_orphan = true;
            }
        }
        true
    }

    fn set_property(&mut self, win_id: WindowId, atom: u32, data: u64, prop_type: PropType, atoms: &mut AtomTables) {
        let Some(win) = self.get_mut(win_id) else {
            return;
        };
        let mut free_idx = None;
        for (i, prop) in win.properties.iter_mut().enumerate() {
            if prop.prop_type == PropType::Free {
                if free_idx.is_none() {
                    free_idx = Some(i);
                }
                continue;
            }
            if prop.atom == atom {
                prop.prop_type = prop_type;
                prop.data = data;
                return;
            }
        }
        if prop_type == PropType::String && atoms.global.grab_atom(atom as u16).is_err() {
            return;
        }
        let prop = Property {
            prop_type,
            atom,
            data,
        };
        if let Some(idx) = free_idx {
            win.properties[idx] = prop;
        } else {
            win.properties.push(prop);
        }
    }

    fn remove_property(&mut self, win_id: WindowId, atom: u32, atoms: &mut AtomTables) -> u64 {
        let Some(win) = self.get_mut(win_id) else {
            return 0;
        };
        for prop in &mut win.properties {
            if prop.prop_type == PropType::Free {
                continue;
            }
            if prop.atom == atom {
                if prop.prop_type == PropType::String {
                    let _ = atoms.global.release_atom(atom as u16);
                }
                prop.prop_type = PropType::Free;
                return prop.data;
            }
        }
        0
    }

    fn get_property(&self, win_id: WindowId, atom: u32) -> u64 {
        let Some(win) = self.get(win_id) else {
            return 0;
        };
        for prop in &win.properties {
            if prop.prop_type != PropType::Free && prop.atom == atom {
                return prop.data;
            }
        }
        0
    }

    fn destroy_properties(&mut self, win_id: WindowId, atoms: &mut AtomTables) {
        let Some(win) = self.get_mut(win_id) else {
            return;
        };
        for prop in win.properties.drain(..) {
            if prop.prop_type == PropType::String {
                let _ = atoms.global.release_atom(prop.atom as u16);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn create_window_inner(
        &mut self,
        current_tid: u32,
        current_pid: u32,
        parent_in: Option<WindowId>,
        owner_handle: u32,
        atom: u32,
        class_instance: u64,
        instance: u64,
        cls_name: &[u16],
        winsta: &mut WinStaEngine,
        classes: &mut ClassEngine,
        user_handles: &mut UserHandleTable,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        threads: &mut ThreadTable,
        store: &ObjectStore,
        atoms: &AtomTables,
    ) -> Result<WindowId, u32> {
        let Some(desktop_id) = winsta.get_thread_desktop_id(threads, store, current_tid) else {
            return Err(STATUS_ACCESS_DENIED);
        };

        let Some(class_id) = classes.grab_class(current_pid, atom, class_instance, cls_name) else {
            return Err(STATUS_INVALID_HANDLE);
        };

        let is_desk_cls = classes.is_desktop_class(class_id);
        let is_msg_cls = classes.is_message_class(class_id, atoms);

        let parent = match parent_in {
            Some(p) => Some(p),
            None => {
                if is_desk_cls {
                    self.desktop_top_windows.get(&desktop_id).copied()
                } else if is_msg_cls {
                    if self.desktop_msg_windows.contains_key(&desktop_id) {
                        self.desktop_top_windows.get(&desktop_id).copied()
                    } else {
                        None
                    }
                } else {
                    match self.desktop_top_windows.get(&desktop_id).copied() {
                        Some(top) => Some(top),
                        None => {
                            classes.release_class(class_id, sess);
                            return Err(STATUS_ACCESS_DENIED);
                        }
                    }
                }
            }
        };

        if let Some(p) = parent
            && self.get(p).is_none_or(|pw| pw.desktop != desktop_id)
        {
            classes.release_class(class_id, sess);
            return Err(STATUS_ACCESS_DENIED);
        }

        let class_locator = classes.class_locator(class_id);
        let class_atom = classes.class_atom(class_id);
        let class_style = classes.class_style(class_id);
        let win_extra = classes.class_win_extra(class_id).max(0) as usize;

        let Some(shared) = sess.alloc_shared_object_synced(size_of::<WindowShm>(), mappings) else {
            classes.release_class(class_id, sess);
            return Err(STATUS_NO_MEMORY);
        };
        write_shm_struct::<WindowShm>(&shared, |s| {
            s.class = class_locator;
            s.dpi_context = NTUSER_DPI_PER_MONITOR_AWARE;
        });

        let slot_idx = if let Some(idx) = self.freelist.pop() {
            idx
        } else {
            let idx = self.windows.len() as u32;
            self.windows.push(None);
            idx
        };
        let win_id = WindowId(slot_idx);

        let Some(handle) = user_handles.alloc(
            sess,
            UserObjectRef::Window(win_id.0),
            USER_WINDOW,
            current_tid,
            current_pid,
            Some(&shared),
        ) else {
            sess.free_shared_object(&shared);
            self.freelist.push(slot_idx);
            classes.release_class(class_id, sess);
            return Err(STATUS_NO_MEMORY);
        };

        let win = Window {
            parent,
            owner: owner_handle,
            children: Vec::new(),
            unlinked: Vec::new(),
            handle,
            tid: Some(current_tid),
            pid: current_pid,
            desktop: desktop_id,
            class: Some(class_id),
            class_atom,
            class_style,
            last_active: handle,
            window_rect: Rectangle::default(),
            visible_rect: Rectangle::default(),
            surface_rect: Rectangle::default(),
            client_rect: Rectangle::default(),
            win_region: None,
            update_region: None,
            style: 0,
            ex_style: 0,
            id: 0,
            instance,
            is_unicode: true,
            is_linked: false,
            is_layered: false,
            is_orphan: false,
            set_foreground: false,
            is_update_region_full_frame: false,
            is_update_region_full_client: false,
            color_key: 0,
            alpha: 0,
            layered_flags: 0,
            monitor_dpi: USER_DEFAULT_SCREEN_DPI,
            dpi_context: NTUSER_DPI_PER_MONITOR_AWARE,
            user_data: 0,
            text: Vec::new(),
            paint_flags: 0,
            properties: Vec::new(),
            extra_bytes: vec![0u8; win_extra],
            shared,
        };

        self.windows[slot_idx as usize] = Some(win);
        self.by_handle.insert(handle, win_id);

        if let Some(p) = parent {
            if let Some(pw) = self.get_mut(p) {
                pw.unlinked.insert(0, win_id);
            }
        } else if is_desk_cls {
            debug_assert!(!self.desktop_top_windows.contains_key(&desktop_id));
            self.desktop_top_windows.insert(desktop_id, win_id);
            let msg_h = self.msg_window(desktop_id);
            winsta.set_desktop_top_msg_windows(desktop_id, handle, msg_h);
            winsta.set_desktop_top_window_owner_pid(desktop_id, Some(current_pid));
        } else {
            debug_assert!(!self.desktop_msg_windows.contains_key(&desktop_id));
            self.desktop_msg_windows.insert(desktop_id, win_id);
            let top_h = self.top_window(desktop_id);
            winsta.set_desktop_top_msg_windows(desktop_id, top_h, handle);
        }

        winsta.add_thread_desktop_user(threads, current_tid);
        Ok(win_id)
    }

    #[allow(clippy::too_many_arguments)]
    fn detach_window_thread(
        &mut self,
        win_id: WindowId,
        winsta: &mut WinStaEngine,
        classes: &mut ClassEngine,
        sess: &mut SessionShm,
        threads: &mut ThreadTable,
        destroyed: &mut Vec<DestroyedWindow>,
        deltas: &mut Vec<PaintCountDelta>,
    ) {
        let (tid, handle, desktop_id, class_id, has_update, has_internal) = {
            let Some(w) = self.get_mut(win_id) else {
                return;
            };
            let Some(tid) = w.tid.take() else {
                return;
            };
            (
                tid,
                w.handle,
                w.desktop,
                w.class.take(),
                w.update_region.is_some(),
                (w.paint_flags & PAINT_INTERNAL) != 0,
            )
        };

        if has_update {
            deltas.push(PaintCountDelta { tid, delta: -1 });
        }
        if has_internal {
            deltas.push(PaintCountDelta { tid, delta: -1 });
        }
        destroyed.push(DestroyedWindow {
            handle,
            tid,
            desktop_id,
        });
        winsta.remove_thread_desktop_user(threads, tid);
        if let Some(cid) = class_id {
            classes.release_class(cid, sess);
        }
        if self.desktop_top_windows.get(&desktop_id).copied() == Some(win_id) {
            winsta.set_desktop_top_window_owner_pid(desktop_id, None);
        }
    }

    fn is_point_in_window(&self, id: WindowId, x: &mut i32, y: &mut i32, dpi: u32) -> bool {
        let Some(w) = self.get(id) else {
            return false;
        };
        if (w.style & WS_VISIBLE) == 0 {
            return false;
        }
        if (w.style & (WS_POPUP | WS_CHILD | WS_DISABLED)) == (WS_CHILD | WS_DISABLED) {
            return false;
        }
        if (w.ex_style & (WS_EX_LAYERED | WS_EX_TRANSPARENT))
            == (WS_EX_LAYERED | WS_EX_TRANSPARENT)
        {
            return false;
        }
        self.map_dpi_point(id, x, y, dpi, self.get_window_dpi(id));
        let Some(w) = self.get(id) else {
            return false;
        };
        if !point_in_rect(&w.visible_rect, *x, *y) {
            return false;
        }
        if let Some(ref rgn) = w.win_region
            && !rgn.point_in_region(*x - w.window_rect.left, *y - w.window_rect.top)
        {
            return false;
        }
        true
    }

    fn child_window_from_point(&self, parent_id: WindowId, x: i32, y: i32) -> WindowId {
        let Some(parent) = self.get(parent_id) else {
            return parent_id;
        };
        let parent_dpi = self.get_window_dpi(parent_id);
        for &child_id in &parent.children {
            let mut xc = x;
            let mut yc = y;
            if !self.is_point_in_window(child_id, &mut xc, &mut yc, parent_dpi) {
                continue;
            }
            let child = self.get(child_id).unwrap();
            if (child.style & (WS_MINIMIZE | WS_DISABLED)) != 0 {
                return child_id;
            }
            if !point_in_rect(&child.client_rect, xc, yc) {
                return child_id;
            }
            return self.child_window_from_point(
                child_id,
                xc - child.client_rect.left,
                yc - child.client_rect.top,
            );
        }
        parent_id
    }

    fn collect_children_from_point(
        &self,
        parent_id: WindowId,
        x: i32,
        y: i32,
        out: &mut Vec<u32>,
    ) {
        let Some(parent) = self.get(parent_id) else {
            return;
        };
        let parent_dpi = self.get_window_dpi(parent_id);
        for &child_id in &parent.children {
            let mut xc = x;
            let mut yc = y;
            if !self.is_point_in_window(child_id, &mut xc, &mut yc, parent_dpi) {
                continue;
            }
            let child = self.get(child_id).unwrap();
            if (child.style & (WS_MINIMIZE | WS_DISABLED)) == 0
                && point_in_rect(&child.client_rect, xc, yc)
            {
                self.collect_children_from_point(
                    child_id,
                    xc - child.client_rect.left,
                    yc - child.client_rect.top,
                    out,
                );
            }
            out.push(child.handle);
        }
    }

    fn all_windows_from_point(
        &self,
        top_id: WindowId,
        mut x: i32,
        mut y: i32,
        mut dpi: u32,
        out: &mut Vec<u32>,
    ) {
        if let Some(parent_id) = self.get(top_id).and_then(|w| w.parent)
            && !self.is_desktop_window(parent_id)
        {
            self.screen_to_client(parent_id, &mut x, &mut y, dpi);
            dpi = self.get_window_dpi(parent_id);
        }
        if !self.is_point_in_window(top_id, &mut x, &mut y, dpi) {
            return;
        }
        let top = self.get(top_id).unwrap();
        if (top.style & (WS_MINIMIZE | WS_DISABLED)) == 0 && point_in_rect(&top.client_rect, x, y) {
            if !self.is_desktop_window(top_id) {
                x -= top.client_rect.left;
                y -= top.client_rect.top;
            }
            self.collect_children_from_point(top_id, x, y, out);
        }
        out.push(top.handle);
    }

    fn find_child_to_repaint(&self, parent_id: WindowId, tid: u32) -> Option<WindowId> {
        let parent = self.get(parent_id)?;
        let mut ret = None;
        let mut ret_idx = None;
        for (i, &child_id) in parent.children.iter().enumerate() {
            let Some(child) = self.get(child_id) else {
                continue;
            };
            if (child.style & WS_VISIBLE) == 0 {
                continue;
            }
            if child.tid == Some(tid) && self.win_needs_repaint(child_id) {
                ret = Some(child_id);
                ret_idx = Some(i);
            } else if (child.style & WS_MINIMIZE) == 0 {
                ret = self.find_child_to_repaint(child_id, tid);
                ret_idx = Some(i);
            }
            if ret.is_some() {
                break;
            }
        }
        if let Some(found_id) = ret
            && self
                .get(found_id)
                .is_some_and(|w| (w.ex_style & WS_EX_TRANSPARENT) != 0)
            && let Some(idx) = ret_idx
        {
            for &sib_id in &parent.children[idx + 1..] {
                let Some(sib) = self.get(sib_id) else {
                    continue;
                };
                if (sib.style & WS_VISIBLE) == 0 {
                    continue;
                }
                if (sib.ex_style & WS_EX_TRANSPARENT) != 0 {
                    continue;
                }
                if sib.tid != Some(tid) {
                    continue;
                }
                if self.win_needs_repaint(sib_id) {
                    return Some(sib_id);
                }
            }
        }
        ret
    }

    fn intersect_window_region(&self, mut region: Region, win_id: WindowId) -> Region {
        let Some(w) = self.get(win_id) else {
            return region;
        };
        let Some(ref win_rgn) = w.win_region else {
            return region;
        };
        region.offset(-w.window_rect.left, -w.window_rect.top);
        let mut inter = region.intersect(win_rgn);
        inter.offset(w.window_rect.left, w.window_rect.top);
        inter
    }

    fn region_client_rect(&self, win_id: WindowId) -> Region {
        let Some(w) = self.get(win_id) else {
            return Region::empty();
        };
        let r = intersect_rect(&w.window_rect, &w.client_rect);
        Region::from_rect(intersect_rect(&r, &w.surface_rect))
    }

    fn region_visible_rect(&self, win_id: WindowId) -> Region {
        let Some(w) = self.get(win_id) else {
            return Region::empty();
        };
        Region::from_rect(intersect_rect(&w.visible_rect, &w.surface_rect))
    }

    fn clip_children(
        &self,
        parent_id: WindowId,
        last: Option<WindowId>,
        mut region: Region,
        offset_x: i32,
        offset_y: i32,
    ) -> Region {
        let Some(parent) = self.get(parent_id) else {
            return region;
        };
        for &child_id in &parent.children {
            if last == Some(child_id) {
                break;
            }
            let Some(child) = self.get(child_id) else {
                continue;
            };
            if (child.style & WS_VISIBLE) == 0 || (child.ex_style & WS_EX_TRANSPARENT) != 0 {
                continue;
            }
            let mut tmp = Region::from_rect(child.visible_rect);
            if child.win_region.is_some() {
                tmp = self.intersect_window_region(tmp, child_id);
            }
            tmp.offset(offset_x, offset_y);
            region = region.subtract(&tmp);
            if region.is_empty() {
                break;
            }
        }
        region
    }

    fn get_top_clipping_window(&self, mut win_id: WindowId) -> WindowId {
        while let Some(w) = self.get(win_id) {
            if (w.paint_flags & PAINT_HAS_SURFACE) != 0 {
                break;
            }
            let Some(parent_id) = w.parent else {
                break;
            };
            if self.is_desktop_window(parent_id) {
                break;
            }
            win_id = parent_id;
        }
        win_id
    }

    fn get_visible_region(&self, mut win_id: WindowId, flags: u32) -> Region {
        if !self.is_visible(win_id) {
            return Region::empty();
        }
        if self.is_desktop_window(win_id) {
            return Region::from_rect(self.get(win_id).unwrap().window_rect);
        }

        let w = self.get(win_id).unwrap();
        let parent_id = w.parent.unwrap();
        let mut region = if (flags & DCX_PARENTCLIP) != 0 && !self.is_desktop_window(parent_id) {
            let mut r = self.region_client_rect(parent_id);
            let pc = self.get(parent_id).unwrap().client_rect;
            r.offset(-pc.left, -pc.top);
            r
        } else if (flags & DCX_WINDOW) != 0 {
            let r = self.region_visible_rect(win_id);
            if w.win_region.is_some() {
                self.intersect_window_region(r, win_id)
            } else {
                r
            }
        } else {
            let r = self.region_client_rect(win_id);
            if w.win_region.is_some() {
                self.intersect_window_region(r, win_id)
            } else {
                r
            }
        };

        if (flags & DCX_CLIPCHILDREN) != 0 {
            region = self.clip_children(win_id, None, region, w.client_rect.left, w.client_rect.top);
        }

        let mut offset_x = w.window_rect.left;
        let mut offset_y = w.window_rect.top;

        while let Some(cur) = self.get(win_id) {
            let Some(pid) = cur.parent else {
                break;
            };
            if self.is_desktop_window(pid) {
                break;
            }
            if (cur.style & WS_CLIPSIBLINGS) != 0 {
                region = self.clip_children(pid, Some(win_id), region, 0, 0);
                if region.is_empty() {
                    break;
                }
            }
            win_id = pid;
            let pw = self.get(win_id).unwrap();
            offset_x = offset_x.wrapping_add(pw.client_rect.left);
            offset_y = offset_y.wrapping_add(pw.client_rect.top);
            region.offset(pw.client_rect.left, pw.client_rect.top);
            let mut tmp = self.region_client_rect(win_id);
            if pw.win_region.is_some() {
                tmp = self.intersect_window_region(tmp, win_id);
            }
            region = region.intersect(&tmp);
            if region.is_empty() {
                break;
            }
        }

        region.offset(-offset_x, -offset_y);
        region
    }

    fn clip_pixel_format_children(
        &self,
        parent_id: WindowId,
        parent_clip: &Region,
        mut region: Region,
        offset_x: i32,
        offset_y: i32,
    ) -> Region {
        let Some(parent) = self.get(parent_id) else {
            return region;
        };
        for &child_id in parent.children.iter().rev() {
            let Some(child) = self.get(child_id) else {
                continue;
            };
            if (child.style & WS_VISIBLE) == 0 || (child.ex_style & WS_EX_TRANSPARENT) != 0 {
                continue;
            }
            let mut clip = Region::from_rect(child.visible_rect);
            if child.win_region.is_some() {
                clip = self.intersect_window_region(clip, child_id);
            }
            clip.offset(offset_x, offset_y);
            clip = clip.intersect(parent_clip);
            region = region.union(&clip);
            if (child.paint_flags & (PAINT_HAS_PIXEL_FORMAT | PAINT_PIXEL_FORMAT_CHILD)) == 0 {
                continue;
            }
            let mut cclip = Region::from_rect(child.client_rect);
            if child.win_region.is_some() {
                cclip = self.intersect_window_region(cclip, child_id);
            }
            cclip.offset(offset_x, offset_y);
            cclip = cclip.intersect(parent_clip);
            if (child.paint_flags & PAINT_HAS_PIXEL_FORMAT) != 0 {
                region = region.subtract(&cclip);
            }
            region = self.clip_pixel_format_children(
                child_id,
                &cclip,
                region,
                offset_x + child.client_rect.left,
                offset_y + child.client_rect.top,
            );
        }
        region
    }

    fn get_surface_region(&self, win_id: WindowId) -> Region {
        let Some(w) = self.get(win_id) else {
            return Region::empty();
        };
        let mut region = Region::from_rect(w.visible_rect);
        if w.win_region.is_some() {
            region = self.intersect_window_region(region, win_id);
        }
        let mut clip = Region::from_rect(w.client_rect);
        if w.win_region.is_some() {
            clip = self.intersect_window_region(clip, win_id);
        }
        if (w.paint_flags & PAINT_HAS_PIXEL_FORMAT) != 0 {
            region = region.subtract(&clip);
        }
        let (ox, oy) = if !self.is_desktop_window(win_id) {
            (w.client_rect.left, w.client_rect.top)
        } else {
            (0, 0)
        };
        self.clip_pixel_format_children(win_id, &clip, region, ox, oy)
    }

    fn get_window_visible_rect(&self, mut win_id: WindowId, frame: bool) -> Option<Rectangle> {
        let w = self.get(win_id)?;
        let mut rect = if frame {
            w.window_rect
        } else {
            w.client_rect
        };
        if (w.style & WS_VISIBLE) == 0 {
            return None;
        }
        if self.is_desktop_window(win_id) {
            return Some(rect);
        }
        let mut offset_x = w.window_rect.left;
        let mut offset_y = w.window_rect.top;
        while let Some(pid) = self.get(win_id).and_then(|cur| cur.parent) {
            if self.is_desktop_window(pid) {
                break;
            }
            win_id = pid;
            let pw = self.get(win_id).unwrap();
            if (pw.style & WS_VISIBLE) == 0 || (pw.style & WS_MINIMIZE) != 0 {
                return None;
            }
            offset_x = offset_x.wrapping_add(pw.client_rect.left);
            offset_y = offset_y.wrapping_add(pw.client_rect.top);
            offset_rect(&mut rect, pw.client_rect.left, pw.client_rect.top);
            rect = intersect_rect(&rect, &pw.client_rect);
            if is_rect_empty(&rect) {
                return None;
            }
            rect = intersect_rect(&rect, &pw.window_rect);
            if is_rect_empty(&rect) {
                return None;
            }
        }
        offset_rect(&mut rect, -offset_x, -offset_y);
        Some(rect)
    }

    fn crop_region_to_win_rect(
        &self,
        win_id: WindowId,
        region: Option<&Region>,
        frame: bool,
    ) -> Option<Region> {
        let rect = self.get_window_visible_rect(win_id, frame)?;
        let mut tmp = Region::from_rect(rect);
        if let Some(src) = region {
            let w = self.get(win_id)?;
            tmp.offset(
                w.window_rect.left - w.client_rect.left,
                w.window_rect.top - w.client_rect.top,
            );
            tmp = src.intersect(&tmp);
            if tmp.is_empty() {
                return None;
            }
            tmp.offset(
                w.client_rect.left - w.window_rect.left,
                w.client_rect.top - w.window_rect.top,
            );
        }
        Some(tmp)
    }

    fn set_update_region(
        &mut self,
        win_id: WindowId,
        region: Option<Region>,
        clear_full_window: bool,
        deltas: &mut Vec<PaintCountDelta>,
    ) {
        let Some(w) = self.get_mut(win_id) else {
            return;
        };
        if clear_full_window {
            w.is_update_region_full_client = false;
            w.is_update_region_full_frame = false;
        }
        match region {
            Some(r) if !r.is_empty() => {
                if w.update_region.is_none()
                    && let Some(tid) = w.tid
                {
                    deltas.push(PaintCountDelta { tid, delta: 1 });
                }
                w.update_region = Some(r);
            }
            _ => {
                if w.update_region.is_some()
                    && let Some(tid) = w.tid
                {
                    deltas.push(PaintCountDelta { tid, delta: -1 });
                }
                w.paint_flags &= !(PAINT_ERASE | PAINT_DELAYED_ERASE | PAINT_NONCLIENT);
                w.update_region = None;
            }
        }
    }

    fn add_update_region(
        &mut self,
        win_id: WindowId,
        region: Region,
        deltas: &mut Vec<PaintCountDelta>,
    ) {
        let merged = match self.get(win_id).and_then(|w| w.update_region.as_ref()) {
            Some(existing) => existing.union(&region),
            None => region,
        };
        self.set_update_region(win_id, Some(merged), false, deltas);
    }

    fn crop_children_update_region(
        &mut self,
        win_id: WindowId,
        rect: Option<Rectangle>,
        deltas: &mut Vec<PaintCountDelta>,
    ) {
        let Some(children) = self.get(win_id).map(|w| w.children.clone()) else {
            return;
        };
        for child_id in children {
            let Some((style, wr, cr, has_upd)) = self
                .get(child_id)
                .map(|c| (c.style, c.window_rect, c.client_rect, c.update_region.is_some()))
            else {
                continue;
            };
            if (style & WS_VISIBLE) == 0 {
                continue;
            }
            let Some(r) = rect else {
                self.crop_children_update_region(child_id, None, deltas);
                self.set_update_region(child_id, None, true, deltas);
                continue;
            };
            if wr.left >= r.left && wr.top >= r.top && wr.right <= r.right && wr.bottom <= r.bottom {
                continue;
            }
            let mut child_rect = r;
            offset_rect(&mut child_rect, -cr.left, -cr.top);
            self.crop_children_update_region(child_id, Some(child_rect), deltas);
            if has_upd {
                let mut tmp = Region::from_rect(r);
                tmp.offset(-wr.left, -wr.top);
                let inter = self
                    .get(child_id)
                    .and_then(|c| c.update_region.as_ref())
                    .map(|u| u.intersect(&tmp));
                self.set_update_region(child_id, inter, false, deltas);
            }
        }
    }

    fn validate_non_client(&mut self, win_id: WindowId, deltas: &mut Vec<PaintCountDelta>) {
        let Some((wr, cr, has_upd)) = self
            .get(win_id)
            .map(|w| (w.window_rect, w.client_rect, w.update_region.is_some()))
        else {
            return;
        };
        if !has_upd {
            return;
        }
        let rect = Rectangle {
            left: cr.left - wr.left,
            top: cr.top - wr.top,
            right: cr.right - wr.left,
            bottom: cr.bottom - wr.top,
        };
        let clip = Region::from_rect(rect);
        let inter = self
            .get(win_id)
            .and_then(|w| w.update_region.as_ref())
            .map(|u| u.intersect(&clip));
        self.set_update_region(win_id, inter, true, deltas);
        if let Some(w) = self.get_mut(win_id) {
            w.paint_flags &= !PAINT_NONCLIENT;
        }
    }

    fn validate_whole_window(&mut self, win_id: WindowId, deltas: &mut Vec<PaintCountDelta>) {
        self.set_update_region(win_id, None, true, deltas);
        if let Some(w) = self.get_mut(win_id)
            && (w.paint_flags & PAINT_INTERNAL) != 0
        {
            w.paint_flags &= !PAINT_INTERNAL;
            if let Some(tid) = w.tid {
                deltas.push(PaintCountDelta { tid, delta: -1 });
            }
        }
    }

    fn validate_children(&mut self, win_id: WindowId, deltas: &mut Vec<PaintCountDelta>) {
        let Some(children) = self.get(win_id).map(|w| w.children.clone()) else {
            return;
        };
        for child_id in children {
            if self.get(child_id).is_some_and(|c| (c.style & WS_VISIBLE) != 0) {
                self.validate_children(child_id, deltas);
                self.validate_whole_window(child_id, deltas);
            }
        }
    }

    fn validate_parents(&mut self, child_id: WindowId, deltas: &mut Vec<PaintCountDelta>) {
        let Some(child_upd) = self.get(child_id).and_then(|w| w.update_region.clone()) else {
            return;
        };
        let mut ox = 0i32;
        let mut oy = 0i32;
        let mut cur = child_id;
        while let Some((wr, parent_id)) = self.get(cur).and_then(|w| Some((w.window_rect, w.parent?)))
        {
            ox = ox.wrapping_add(wr.left);
            oy = oy.wrapping_add(wr.top);
            cur = parent_id;
            let Some(pw) = self.get(cur) else {
                break;
            };
            ox = ox.wrapping_add(pw.client_rect.left - pw.window_rect.left);
            oy = oy.wrapping_add(pw.client_rect.top - pw.window_rect.top);
            if let Some(ref p_upd) = pw.update_region
                && (pw.style & WS_CLIPCHILDREN) == 0
            {
                let mut shifted = child_upd.clone();
                shifted.offset(ox, oy);
                let remaining = p_upd.subtract(&shifted);
                self.set_update_region(cur, Some(remaining), true, deltas);
            }
        }
    }

    fn redraw_window(
        &mut self,
        win_id: WindowId,
        region: Option<&Region>,
        mut flags: u32,
        nested: bool,
        invalidate_full_window: bool,
        deltas: &mut Vec<PaintCountDelta>,
    ) {
        if (flags & RDW_INVALIDATE) != 0 {
            let frame = (flags & RDW_FRAME) != 0;
            let Some(tmp) = self.crop_region_to_win_rect(win_id, region, frame) else {
                return;
            };
            self.add_update_region(win_id, tmp, deltas);
            if let Some(w) = self.get_mut(win_id) {
                if invalidate_full_window {
                    if frame {
                        w.is_update_region_full_frame = true;
                    } else {
                        w.is_update_region_full_client = true;
                    }
                }
                if (flags & RDW_FRAME) != 0 {
                    w.paint_flags |= PAINT_NONCLIENT;
                }
                if (flags & RDW_ERASE) != 0 {
                    w.paint_flags |= PAINT_ERASE;
                }
            }
        } else if (flags & RDW_VALIDATE) != 0 {
            if region.is_none() && (flags & RDW_NOFRAME) != 0 {
                self.set_update_region(win_id, None, true, deltas);
            } else if self.get(win_id).is_some_and(|w| w.update_region.is_some()) {
                if let Some(tmp) = self.crop_region_to_win_rect(win_id, region, nested) {
                    let rem = self
                        .get(win_id)
                        .and_then(|w| w.update_region.as_ref())
                        .map(|u| u.subtract(&tmp));
                    self.set_update_region(win_id, rem, true, deltas);
                } else if let Some(w) = self.get_mut(win_id) {
                    w.is_update_region_full_client = false;
                    w.is_update_region_full_frame = false;
                }
                if (flags & RDW_NOFRAME) != 0 {
                    self.validate_non_client(win_id, deltas);
                }
                if (flags & RDW_NOERASE) != 0
                    && let Some(w) = self.get_mut(win_id)
                {
                    w.paint_flags &= !(PAINT_ERASE | PAINT_DELAYED_ERASE);
                }
            }
        }

        if let Some(w) = self.get_mut(win_id) {
            if (flags & RDW_INTERNALPAINT) != 0 && (w.paint_flags & PAINT_INTERNAL) == 0 {
                w.paint_flags |= PAINT_INTERNAL;
                if let Some(tid) = w.tid {
                    deltas.push(PaintCountDelta { tid, delta: 1 });
                }
            } else if (flags & RDW_NOINTERNALPAINT) != 0 && (w.paint_flags & PAINT_INTERNAL) != 0 {
                w.paint_flags &= !PAINT_INTERNAL;
                if let Some(tid) = w.tid {
                    deltas.push(PaintCountDelta { tid, delta: -1 });
                }
            }
        }

        if (flags & RDW_NOCHILDREN) != 0 {
            return;
        }
        let Some((style, wr, cr, children)) = self
            .get(win_id)
            .map(|w| (w.style, w.window_rect, w.client_rect, w.children.clone()))
        else {
            return;
        };
        if (style & WS_MINIMIZE) != 0 {
            return;
        }
        if (style & WS_CLIPCHILDREN) != 0 && (flags & RDW_ALLCHILDREN) == 0 {
            return;
        }
        let Some(mut tmp) = self.crop_region_to_win_rect(win_id, region, false) else {
            return;
        };
        tmp.offset(wr.left - cr.left, wr.top - cr.top);
        if (flags & RDW_INVALIDATE) != 0 {
            flags |= RDW_FRAME | RDW_ERASE;
        }
        let parent_dpi = self.get_window_dpi(win_id);
        for child_id in children {
            let Some((c_style, c_wr, c_cr)) = self
                .get(child_id)
                .map(|c| (c.style, c.window_rect, c.client_rect))
            else {
                continue;
            };
            if (c_style & WS_VISIBLE) == 0 {
                continue;
            }
            let mut child_rgn = tmp.clone();
            let child_dpi = self.get_window_dpi(child_id);
            self.map_dpi_region(child_id, &mut child_rgn, parent_dpi, child_dpi);
            if child_rgn.rect_in_region(c_wr) {
                child_rgn.offset(-c_cr.left, -c_cr.top);
                self.redraw_window(
                    child_id,
                    Some(&child_rgn),
                    flags,
                    true,
                    invalidate_full_window,
                    deltas,
                );
            }
        }
    }

    fn get_update_flags(&self, win_id: WindowId, flags: u32) -> u32 {
        let Some(w) = self.get(win_id) else {
            return 0;
        };
        let mut ret = 0u32;
        if (flags & UPDATE_NONCLIENT) != 0
            && (w.paint_flags & PAINT_NONCLIENT) != 0
            && w.update_region.is_some()
        {
            ret |= UPDATE_NONCLIENT;
        }
        if (flags & UPDATE_ERASE) != 0
            && (w.paint_flags & PAINT_ERASE) != 0
            && w.update_region.is_some()
        {
            ret |= UPDATE_ERASE;
        }
        if (flags & UPDATE_PAINT) != 0 && w.update_region.is_some() {
            if (w.paint_flags & PAINT_DELAYED_ERASE) != 0 {
                ret |= UPDATE_DELAYED_ERASE;
            }
            ret |= UPDATE_PAINT;
        }
        if (flags & UPDATE_INTERNALPAINT) != 0 && (w.paint_flags & PAINT_INTERNAL) != 0 {
            ret |= UPDATE_INTERNALPAINT;
            if (w.paint_flags & PAINT_DELAYED_ERASE) != 0 {
                ret |= UPDATE_DELAYED_ERASE;
            }
        }
        ret
    }

    fn get_child_update_flags(
        &self,
        win_id: WindowId,
        mut from_child: Option<WindowId>,
        flags: u32,
    ) -> Option<(WindowId, u32)> {
        let w = self.get(win_id)?;
        if (w.style & WS_MINIMIZE) != 0 {
            return None;
        }
        if (flags & UPDATE_ALLCHILDREN) == 0 && (w.style & WS_CLIPCHILDREN) == 0 {
            return None;
        }
        for &child_id in &w.children {
            if let Some(fc) = from_child {
                if child_id == fc {
                    from_child = None;
                }
                continue;
            }
            if self.get(child_id).is_none_or(|c| (c.style & WS_VISIBLE) == 0) {
                continue;
            }
            let ret = self.get_update_flags(child_id, flags);
            if ret != 0 {
                return Some((child_id, ret));
            }
            if let Some(res) = self.get_child_update_flags(child_id, None, flags) {
                return Some(res);
            }
        }
        None
    }

    fn get_window_update_flags(
        &self,
        win_id: WindowId,
        from_child: Option<WindowId>,
        flags: u32,
    ) -> (WindowId, u32) {
        if !self.is_visible(win_id) {
            return (win_id, 0);
        }
        let mut from_sibling = None;
        if let Some(fc) = from_child {
            let mut cur = Some(fc);
            while let Some(id) = cur {
                let Some(w) = self.get(id) else {
                    break;
                };
                if (w.style & WS_VISIBLE) == 0 || (w.style & WS_MINIMIZE) != 0 {
                    from_sibling = Some(id);
                }
                if id == win_id {
                    break;
                }
                cur = w.parent;
            }
        }

        if (flags & UPDATE_NONCLIENT) != 0 && (flags & (UPDATE_PAINT | UPDATE_INTERNALPAINT)) == 0 {
            let mut cur = self.get(win_id).and_then(|w| w.parent);
            while let Some(id) = cur {
                let Some(w) = self.get(id) else {
                    break;
                };
                if (w.style & WS_CLIPCHILDREN) == 0 && self.win_needs_repaint(id) {
                    return (win_id, 0);
                }
                cur = w.parent;
            }
            if from_child.is_some() && (flags & UPDATE_ALLCHILDREN) == 0 {
                let mut cur = from_sibling.or(from_child);
                while let Some(id) = cur {
                    let Some(w) = self.get(id) else {
                        break;
                    };
                    if (w.style & WS_CLIPCHILDREN) == 0 && self.win_needs_repaint(id) {
                        from_sibling = Some(id);
                    }
                    if id == win_id {
                        break;
                    }
                    cur = w.parent;
                }
            }
        }

        let start_child = match from_child {
            None => {
                let ret = self.get_update_flags(win_id, flags);
                if ret != 0 {
                    return (win_id, ret);
                }
                win_id
            }
            Some(fc) => fc,
        };

        if (flags & UPDATE_NOCHILDREN) != 0 {
            return (win_id, 0);
        }
        let mut cur_sib = match from_sibling {
            None => {
                if let Some(res) = self.get_child_update_flags(start_child, None, flags) {
                    return res;
                }
                start_child
            }
            Some(fs) => fs,
        };

        while cur_sib != win_id {
            let Some(parent_id) = self.get(cur_sib).and_then(|w| w.parent) else {
                break;
            };
            if let Some(res) = self.get_child_update_flags(parent_id, Some(cur_sib), flags) {
                return res;
            }
            cur_sib = parent_id;
        }
        (win_id, 0)
    }

    fn expose_window(
        &mut self,
        win_id: WindowId,
        old_window_rect: &Rectangle,
        old_vis_rgn: &Region,
        zorder_changed: bool,
        deltas: &mut Vec<PaintCountDelta>,
    ) -> Option<Region> {
        let is_composited = self.is_parent_composited(win_id);
        let mut new_vis_rgn = self.get_visible_region(win_id, DCX_WINDOW);
        let (wr, cr, parent_id) = self
            .get(win_id)
            .map(|w| (w.window_rect, w.client_rect, w.parent))?;

        if is_composited
            && !zorder_changed
            && *old_window_rect == wr
            && old_vis_rgn.is_equal(&new_vis_rgn)
        {
            return None;
        }

        let mut exposed = if is_composited {
            new_vis_rgn.union(old_vis_rgn)
        } else {
            new_vis_rgn.subtract(old_vis_rgn)
        };
        let exposed_opt = if !exposed.is_empty() {
            exposed.offset(wr.left - cr.left, wr.top - cr.top);
            Some(exposed)
        } else {
            None
        };

        if let Some(pid) = parent_id
            && !self.is_desktop_window(pid)
        {
            new_vis_rgn.offset(wr.left - old_window_rect.left, wr.top - old_window_rect.top);
            let parent_exposed = if old_vis_rgn.is_empty() {
                new_vis_rgn
            } else if is_composited {
                old_vis_rgn.union(&new_vis_rgn)
            } else {
                old_vis_rgn.subtract(&new_vis_rgn)
            };
            if !parent_exposed.is_empty() {
                let mut pe = parent_exposed;
                pe.offset(old_window_rect.left, old_window_rect.top);
                self.redraw_window(
                    pid,
                    Some(&pe),
                    RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN,
                    false,
                    false,
                    deltas,
                );
            }
        }
        exposed_opt
    }

    #[allow(clippy::too_many_arguments)]
    fn free_window_handle(
        &mut self,
        win_id: WindowId,
        winsta: &mut WinStaEngine,
        classes: &mut ClassEngine,
        user_handles: &mut UserHandleTable,
        sess: &mut SessionShm,
        threads: &mut ThreadTable,
        atoms: &mut AtomTables,
        destroyed: &mut Vec<DestroyedWindow>,
        deltas: &mut Vec<PaintCountDelta>,
    ) {
        if self.is_visible(win_id) {
            let vis_rgn = self.get_visible_region(win_id, DCX_WINDOW);
            let wr = self.get(win_id).unwrap().window_rect;
            self.get_mut(win_id).unwrap().style &= !WS_VISIBLE;
            let _ = self.expose_window(win_id, &wr, &vis_rgn, false, deltas);
            self.validate_whole_window(win_id, deltas);
            self.validate_children(win_id, deltas);
        }

        // Destroy same-thread children recursively (twice to match Wine C teardown loop).
        for _ in 0..2 {
            let Some((parent_tid, children)) = self
                .get(win_id)
                .map(|w| (w.tid, w.children.clone()))
            else {
                break;
            };
            for child_id in children {
                let Some(child) = self.get(child_id) else {
                    continue;
                };
                if child.handle == 0 {
                    continue;
                }
                if parent_tid.is_none() || child.tid.is_none() || parent_tid == child.tid {
                    self.free_window_handle(
                        child_id,
                        winsta,
                        classes,
                        user_handles,
                        sess,
                        threads,
                        atoms,
                        destroyed,
                        deltas,
                    );
                }
            }
        }

        let Some((handle, desktop_id, parent_id)) = self
            .get(win_id)
            .map(|w| (w.handle, w.desktop, w.parent))
        else {
            return;
        };

        if let Some(desk) = winsta.get_desktop_mut(desktop_id) {
            if desk.shell_window == handle {
                desk.shell_window = 0;
            }
            if desk.shell_listview == handle {
                desk.shell_listview = 0;
            }
            if desk.progman_window == handle {
                desk.progman_window = 0;
            }
            if desk.taskman_window == handle {
                desk.taskman_window = 0;
            }
        }

        self.destroy_properties(win_id, atoms);

        if parent_id.is_none() {
            if self.desktop_top_windows.get(&desktop_id).copied() == Some(win_id) {
                self.desktop_top_windows.remove(&desktop_id);
                winsta.set_desktop_top_window_owner_pid(desktop_id, None);
            }
            if self.desktop_msg_windows.get(&desktop_id).copied() == Some(win_id) {
                self.desktop_msg_windows.remove(&desktop_id);
            }
            let top_h = self.top_window(desktop_id);
            let msg_h = self.msg_window(desktop_id);
            winsta.set_desktop_top_msg_windows(desktop_id, top_h, msg_h);
        }

        self.detach_window_thread(win_id, winsta, classes, sess, threads, destroyed, deltas);

        if let Some(pid) = parent_id {
            self.remove_from_parent_lists(pid, win_id);
        }

        // Orphan any surviving unlinked or cross-thread children before clearing this slot
        // and returning its WindowId to the freelist so reused slots never alias stale parents.
        let surviving_children = self.get_mut(win_id).map(|w| {
            let mut rem = std::mem::take(&mut w.children);
            rem.extend(std::mem::take(&mut w.unlinked));
            rem
        });
        if let Some(rem) = surviving_children {
            for child_id in rem {
                if let Some(child) = self.get_mut(child_id)
                    && child.parent == Some(win_id)
                {
                    child.parent = None;
                    child.is_linked = false;
                    child.is_orphan = true;
                }
            }
        }

        self.by_handle.remove(&handle);
        let _ = user_handles.free(sess, handle);

        if let Some(win) = self.windows[win_id.0 as usize].take() {
            if let Some(cid) = win.class {
                classes.release_class(cid, sess);
            }
            sess.free_shared_object(&win.shared);
            self.freelist.push(win_id.0);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn destroy_thread_windows(
        &mut self,
        tid: u32,
        winsta: &mut WinStaEngine,
        classes: &mut ClassEngine,
        user_handles: &mut UserHandleTable,
        sess: &mut SessionShm,
        threads: &mut ThreadTable,
        atoms: &mut AtomTables,
    ) -> (Vec<DestroyedWindow>, Vec<PaintCountDelta>) {
        let mut destroyed = Vec::new();
        let mut deltas = Vec::new();
        let ids: Vec<WindowId> = self
            .windows
            .iter()
            .enumerate()
            .filter_map(|(i, w)| w.as_ref().filter(|w| w.tid == Some(tid)).map(|_| WindowId(i as u32)))
            .collect();
        for win_id in ids {
            if self.get(win_id).is_none_or(|w| w.tid != Some(tid)) {
                continue;
            }
            if self.is_desktop_window(win_id) {
                self.detach_window_thread(
                    win_id,
                    winsta,
                    classes,
                    sess,
                    threads,
                    &mut destroyed,
                    &mut deltas,
                );
            } else {
                self.free_window_handle(
                    win_id,
                    winsta,
                    classes,
                    user_handles,
                    sess,
                    threads,
                    atoms,
                    &mut destroyed,
                    &mut deltas,
                );
            }
        }
        (destroyed, deltas)
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_window_list(
        &self,
        desktop_id: Option<DesktopId>,
        win_id: Option<WindowId>,
        tid_filter: Option<u32>,
        children: bool,
        current_tid: u32,
        winsta: &WinStaEngine,
        threads: &ThreadTable,
        store: &ObjectStore,
        out: &mut Vec<u32>,
        total: &mut usize,
        max_count: usize,
    ) {
        let push_if = |id: WindowId, out: &mut Vec<u32>, total: &mut usize| {
            let Some(w) = self.get(id) else {
                return;
            };
            if let Some(t) = tid_filter
                && w.tid != Some(t)
            {
                return;
            }
            if *total < max_count {
                out.push(w.handle);
            }
            *total += 1;
        };

        if let Some(did) = desktop_id {
            if children {
                return;
            }
            let Some(&top_id) = self.desktop_top_windows.get(&did) else {
                return;
            };
            for &cid in &self.get(top_id).unwrap().children {
                push_if(cid, out, total);
            }
        } else if let Some(wid) = win_id {
            if children {
                let kids = self.get(wid).map(|w| w.children.clone()).unwrap_or_default();
                for cid in kids {
                    push_if(cid, out, total);
                    self.collect_window_list(
                        None,
                        Some(cid),
                        tid_filter,
                        true,
                        current_tid,
                        winsta,
                        threads,
                        store,
                        out,
                        total,
                        max_count,
                    );
                }
            } else if !self.is_desktop_window(wid) {
                let mut cur = Some(wid);
                while let Some(id) = cur {
                    push_if(id, out, total);
                    cur = self.get_next_sibling(id);
                }
            } else {
                push_if(wid, out, total);
                let did = self.get(wid).unwrap().desktop;
                if self.desktop_top_windows.get(&did).copied() == Some(wid)
                    && let Some(&msg_id) = self.desktop_msg_windows.get(&did)
                {
                    push_if(msg_id, out, total);
                }
            }
        } else {
            let Some(did) = winsta.get_thread_desktop_id(threads, store, current_tid) else {
                return;
            };
            let Some(&top_id) = self.desktop_top_windows.get(&did) else {
                return;
            };
            for &cid in &self.get(top_id).unwrap().children {
                push_if(cid, out, total);
            }
        }
    }

    fn fix_window_ex_style(&mut self, win_id: WindowId) {
        let Some(w) = self.get_mut(win_id) else {
            return;
        };
        if (w.ex_style & WS_EX_DLGMODALFRAME) != 0 {
            w.ex_style |= WS_EX_WINDOWEDGE;
        } else if (w.ex_style & WS_EX_STATICEDGE) != 0 {
            w.ex_style &= !WS_EX_WINDOWEDGE;
        } else if (w.style & (WS_DLGFRAME | WS_THICKFRAME)) != 0 {
            w.ex_style |= WS_EX_WINDOWEDGE;
        } else {
            w.ex_style &= !WS_EX_WINDOWEDGE;
        }
    }

    fn set_window_ex_style(&mut self, win_id: WindowId, ex_style: u32) {
        let Some(w) = self.get_mut(win_id) else {
            return;
        };
        if !w.is_linked {
            w.ex_style = ex_style;
        } else {
            w.ex_style = (ex_style & !WS_EX_TOPMOST) | (w.ex_style & WS_EX_TOPMOST);
        }
        if (w.ex_style & WS_EX_LAYERED) == 0 {
            w.is_layered = false;
        }
    }

    fn serialize_region(region: &Region, max_size: usize) -> (u32, Result<Vec<u8>, u32>) {
        let bytes = region.to_bytes();
        let total = bytes.len() as u32;
        if max_size >= bytes.len() {
            (total, Ok(bytes))
        } else {
            (total, Err(STATUS_BUFFER_OVERFLOW))
        }
    }

    // ------------------------------------------------------------------
    // 31 server/window.c opcode handlers
    // ------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn handle_create_window(
        &mut self,
        current_tid: u32,
        current_pid: u32,
        winsta: &mut WinStaEngine,
        classes: &mut ClassEngine,
        user_handles: &mut UserHandleTable,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        threads: &mut ThreadTable,
        store: &ObjectStore,
        atoms: &AtomTables,
        req: &RawRequest,
    ) -> RawReply {
        let body: CreateWindowRequest = decode_req(req);
        let cls_name = decode_utf16_even(&req.data);

        let parent = if body.parent != 0 {
            let Some(pid) = self.window_from_handle(body.parent) else {
                return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
            };
            if self.is_orphan_window(pid) {
                return err_reply(STATUS_INVALID_PARAMETER);
            }
            Some(pid)
        } else {
            None
        };

        let owner_handle = if body.owner != 0 {
            let Some(mut oid) = self.window_from_handle(body.owner) else {
                return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
            };
            if self.is_desktop_window(oid) {
                0
            } else if let Some(pid) = parent
                && !self.is_desktop_window(pid)
            {
                return err_reply(STATUS_ACCESS_DENIED);
            } else {
                while let Some(ow) = self.get(oid) {
                    if (ow.style & (WS_POPUP | WS_CHILD)) != WS_CHILD {
                        break;
                    }
                    let Some(op) = ow.parent else {
                        break;
                    };
                    if self.is_desktop_window(op) {
                        break;
                    }
                    oid = op;
                }
                self.get(oid).map(|w| w.handle).unwrap_or(0)
            }
        } else {
            0
        };

        let atom = if body.atom != 0 {
            body.atom
        } else {
            atoms.user.find_atom(&cls_name).unwrap_or(0) as u32
        };

        let win_id = match self.create_window_inner(
            current_tid,
            current_pid,
            parent,
            owner_handle,
            atom,
            body.class_instance,
            body.instance,
            &cls_name,
            winsta,
            classes,
            user_handles,
            sess,
            mappings,
            threads,
            store,
            atoms,
        ) {
            Ok(id) => id,
            Err(status) => return err_reply(status),
        };

        let dpi_context = if let Some(pid) = parent
            && !self.is_desktop_window(pid)
        {
            self.get(pid).unwrap().dpi_context
        } else if parent.is_none() || !dpi_context_is_monitor_aware(body.dpi_context) {
            body.dpi_context
        } else {
            self.get(win_id).unwrap().dpi_context
        };
        self.write_window_dpi_context(win_id, dpi_context);

        let (handle, parent_opt, reply_owner, extra, class_id_opt) = {
            let win = self.get_mut(win_id).unwrap();
            win.style = body.style;
            win.ex_style = body.ex_style;
            (
                win.handle,
                win.parent,
                win.owner,
                win.extra_bytes.len() as i32,
                win.class,
            )
        };
        let reply_parent = parent_opt
            .and_then(|p| self.get(p))
            .map(|pw| pw.handle)
            .unwrap_or(0);
        let class_ptr = class_id_opt
            .map(|cid| classes.class_client_ptr(cid))
            .unwrap_or(0);

        encode_reply(
            &CreateWindowReply {
                handle,
                parent: reply_parent,
                owner: reply_owner,
                extra,
                class_ptr,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_destroy_window(
        &mut self,
        current_tid: u32,
        winsta: &mut WinStaEngine,
        classes: &mut ClassEngine,
        user_handles: &mut UserHandleTable,
        sess: &mut SessionShm,
        threads: &mut ThreadTable,
        atoms: &mut AtomTables,
        req: &RawRequest,
    ) -> (RawReply, Vec<DestroyedWindow>, Vec<PaintCountDelta>) {
        let body: DestroyWindowRequest = decode_req(req);
        if body.handle == 0 {
            let (destroyed, deltas) = self.destroy_thread_windows(
                current_tid,
                winsta,
                classes,
                user_handles,
                sess,
                threads,
                atoms,
            );
            return (RawReply::zeroed(), destroyed, deltas);
        }
        let Some(win_id) = self.window_from_handle(body.handle) else {
            return (
                err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE)),
                Vec::new(),
                Vec::new(),
            );
        };
        let mut destroyed = Vec::new();
        let mut deltas = Vec::new();
        if !self.is_desktop_window(win_id) {
            self.free_window_handle(
                win_id,
                winsta,
                classes,
                user_handles,
                sess,
                threads,
                atoms,
                &mut destroyed,
                &mut deltas,
            );
        } else if self.get(win_id).is_some_and(|w| w.tid == Some(current_tid)) {
            self.detach_window_thread(
                win_id,
                winsta,
                classes,
                sess,
                threads,
                &mut destroyed,
                &mut deltas,
            );
        } else {
            return (err_reply(STATUS_ACCESS_DENIED), Vec::new(), Vec::new());
        }
        (RawReply::zeroed(), destroyed, deltas)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_desktop_window(
        &mut self,
        current_tid: u32,
        current_pid: u32,
        winsta: &mut WinStaEngine,
        classes: &mut ClassEngine,
        user_handles: &mut UserHandleTable,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        threads: &mut ThreadTable,
        store: &ObjectStore,
        atoms: &mut AtomTables,
        req: &RawRequest,
    ) -> RawReply {
        let body: GetDesktopWindowRequest = decode_req(req);
        let Some(desktop_id) = winsta.get_thread_desktop_id(threads, store, current_tid) else {
            return err_reply(STATUS_ACCESS_DENIED);
        };

        let mut dummy_destroyed = Vec::new();
        let mut dummy_deltas = Vec::new();

        if !self.desktop_top_windows.contains_key(&desktop_id)
            && body.force != 0
            && let Ok(top_id) = self.create_window_inner(
                current_tid,
                current_pid,
                None,
                0,
                DESKTOP_ATOM,
                0,
                0,
                &[],
                winsta,
                classes,
                user_handles,
                sess,
                mappings,
                threads,
                store,
                atoms,
            )
        {
            self.detach_window_thread(
                top_id,
                winsta,
                classes,
                sess,
                threads,
                &mut dummy_destroyed,
                &mut dummy_deltas,
            );
            if let Some(w) = self.get_mut(top_id) {
                w.style = WS_POPUP | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN;
            }
        }

        if !self.desktop_msg_windows.contains_key(&desktop_id) && body.force != 0 {
            const MESSAGE_W: [u16; 7] = [
                b'M' as u16,
                b'e' as u16,
                b's' as u16,
                b's' as u16,
                b'a' as u16,
                b'g' as u16,
                b'e' as u16,
            ];
            if let Ok(atom) = atoms.user.add_atom(&MESSAGE_W)
                && let Ok(msg_id) = self.create_window_inner(
                    current_tid,
                    current_pid,
                    None,
                    0,
                    atom as u32,
                    0,
                    0,
                    &MESSAGE_W,
                    winsta,
                    classes,
                    user_handles,
                    sess,
                    mappings,
                    threads,
                    store,
                    atoms,
                )
            {
                self.detach_window_thread(
                    msg_id,
                    winsta,
                    classes,
                    sess,
                    threads,
                    &mut dummy_destroyed,
                    &mut dummy_deltas,
                );
                if let Some(w) = self.get_mut(msg_id) {
                    w.style = WS_POPUP | WS_CLIPSIBLINGS | WS_CLIPCHILDREN;
                }
            }
        }

        encode_reply(
            &GetDesktopWindowReply {
                top_window: self.top_window(desktop_id),
                msg_window: self.msg_window(desktop_id),
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_set_desktop_shell_windows(
        &self,
        current_tid: u32,
        winsta: &mut WinStaEngine,
        threads: &ThreadTable,
        store: &ObjectStore,
        req: &RawRequest,
    ) -> RawReply {
        let body: SetDesktopShellWindowsRequest = decode_req(req);
        let Some(desktop_id) = winsta.get_thread_desktop_id(threads, store, current_tid) else {
            return err_reply(STATUS_ACCESS_DENIED);
        };
        let Some(desk) = winsta.get_desktop(desktop_id) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };

        let mut new_shell = desk.shell_window;
        let mut new_list = desk.shell_listview;
        let mut new_prog = desk.progman_window;
        let mut new_task = desk.taskman_window;
        let reply_body = SetDesktopShellWindowsReply {
            old_shell_window: new_shell,
            old_shell_listview: new_list,
            old_progman_window: new_prog,
            old_taskman_window: new_task,
            ..Default::default()
        };

        let validate = |slot: &mut u32, handle: u32| -> Result<(), u32> {
            if handle == 0 {
                *slot = 0;
                return Ok(());
            }
            if *slot != 0 {
                return Err(STATUS_ACCESS_DENIED);
            }
            let Some(id) = self.window_from_handle(handle) else {
                return Err(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
            };
            *slot = self.get(id).unwrap().handle;
            Ok(())
        };

        if (body.flags & SET_DESKTOP_SHELL_WINDOWS) != 0 {
            if let Err(st) = validate(&mut new_shell, body.shell_window) {
                let mut r = encode_reply(&reply_body, Vec::new());
                r.set_error(st);
                return r;
            }
            if let Err(st) = validate(&mut new_list, body.shell_listview) {
                let mut r = encode_reply(&reply_body, Vec::new());
                r.set_error(st);
                return r;
            }
        }
        if (body.flags & SET_DESKTOP_PROGMAN_WINDOW) != 0
            && let Err(st) = validate(&mut new_prog, body.progman_window)
        {
            let mut r = encode_reply(&reply_body, Vec::new());
            r.set_error(st);
            return r;
        }
        if (body.flags & SET_DESKTOP_TASKMAN_WINDOW) != 0
            && let Err(st) = validate(&mut new_task, body.taskman_window)
        {
            let mut r = encode_reply(&reply_body, Vec::new());
            r.set_error(st);
            return r;
        }

        winsta.set_desktop_shell_windows(desktop_id, new_shell, new_list, new_prog, new_task);
        encode_reply(&reply_body, Vec::new())
    }

    pub fn handle_set_parent(&mut self, req: &RawRequest) -> RawReply {
        let body: SetParentRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.handle) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let parent_id = if body.parent != 0 {
            let Some(pid) = self.window_from_handle(body.parent) else {
                return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
            };
            Some(pid)
        } else {
            None
        };

        if self.is_desktop_window(win_id)
            || self.is_orphan_window(win_id)
            || parent_id.is_some_and(|p| self.is_orphan_window(p))
        {
            return err_reply(STATUS_INVALID_PARAMETER);
        }

        let old_parent = self
            .get(win_id)
            .and_then(|w| w.parent)
            .and_then(|p| self.get(p))
            .map(|pw| pw.handle)
            .unwrap_or(0);
        let full_parent = parent_id
            .and_then(|p| self.get(p))
            .map(|pw| pw.handle)
            .unwrap_or(0);

        if !self.set_parent_window(win_id, parent_id) {
            return err_reply(STATUS_INVALID_PARAMETER);
        }

        encode_reply(
            &SetParentReply {
                old_parent,
                full_parent,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_get_window_parents(&self, req: &RawRequest) -> RawReply {
        let body: GetWindowParentsRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.handle) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let mut parents = Vec::new();
        let mut cur = self.get(win_id).and_then(|w| w.parent);
        let mut guard = 0usize;
        while let Some(pid) = cur {
            guard += 1;
            if guard > MAX_USER_HANDLES {
                break;
            }
            let Some(pw) = self.get(pid) else {
                break;
            };
            parents.push(pw.handle);
            cur = pw.parent;
        }
        let total = parents.len() as i32;
        let max_count = (req.reply_max_size() as usize) / 4;
        if parents.len() > max_count {
            parents.truncate(max_count);
        }
        encode_reply(
            &GetWindowParentsReply {
                count: total,
                ..Default::default()
            },
            encode_u32_list(&parents),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_window_list(
        &self,
        current_tid: u32,
        current_pid: u32,
        procs: &ProcessTable,
        winsta: &WinStaEngine,
        threads: &ThreadTable,
        store: &ObjectStore,
        req: &RawRequest,
    ) -> RawReply {
        let body: GetWindowListRequest = decode_req(req);
        let win_id = if body.handle != 0 {
            let Some(id) = self.window_from_handle(body.handle) else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            Some(id)
        } else {
            None
        };
        let tid_filter = if body.tid != 0 {
            if threads.get(body.tid).is_none() {
                return err_reply(STATUS_INVALID_HANDLE);
            }
            Some(body.tid)
        } else {
            None
        };
        let desktop_id = if body.desktop != 0 {
            let Some(entry) = procs.get(current_pid).and_then(|p| p.handles.get(body.desktop))
            else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            if (entry.access & DESKTOP_READOBJECTS) != DESKTOP_READOBJECTS {
                return err_reply(STATUS_ACCESS_DENIED);
            }
            match store.get(entry.obj).map(|h| &h.kind) {
                Some(ObjectKind::Desktop(d)) => Some(DesktopId(*d)),
                _ => return err_reply(STATUS_INVALID_HANDLE),
            }
        } else {
            None
        };

        let max_count = ((req.reply_max_size() as usize) / 4).min(MAX_USER_HANDLES);
        let mut handles = Vec::new();
        let mut total = 0usize;
        self.collect_window_list(
            desktop_id,
            win_id,
            tid_filter,
            body.children != 0,
            current_tid,
            winsta,
            threads,
            store,
            &mut handles,
            &mut total,
            max_count,
        );

        if total > max_count {
            let mut rep = encode_reply(
                &GetWindowListReply {
                    count: total as i32,
                    ..Default::default()
                },
                Vec::new(),
            );
            rep.set_error(STATUS_BUFFER_TOO_SMALL);
            rep
        } else {
            encode_reply(
                &GetWindowListReply {
                    count: total as i32,
                    ..Default::default()
                },
                encode_u32_list(&handles),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_class_windows(
        &self,
        current_tid: u32,
        winsta: &WinStaEngine,
        _classes: &ClassEngine,
        threads: &ThreadTable,
        store: &ObjectStore,
        atoms: &AtomTables,
        req: &RawRequest,
    ) -> RawReply {
        let body: GetClassWindowsRequest = decode_req(req);
        let cls_name = decode_utf16_even(&req.data);
        let mut atom = body.atom;
        if atom == 0 && !cls_name.is_empty() {
            match atoms.user.find_atom(&cls_name) {
                Ok(a) => atom = a as u32,
                Err(_) => return encode_reply(&GetClassWindowsReply::default(), Vec::new()),
            }
        }

        let mut parent = if body.parent != 0 {
            let Some(pid) = self.window_from_handle(body.parent) else {
                return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
            };
            Some(pid)
        } else {
            None
        };

        let mut start_win = None;
        if body.child != 0 {
            if parent.is_none() {
                parent = winsta
                    .get_thread_desktop_id(threads, store, current_tid)
                    .and_then(|did| self.desktop_top_windows.get(&did).copied());
            }
            let Some(cid) = self.window_from_handle(body.child) else {
                return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
            };
            if self.get(cid).and_then(|w| w.parent) != parent {
                return encode_reply(&GetClassWindowsReply::default(), Vec::new());
            }
            let Some(next) = self.get_next_sibling(cid) else {
                return encode_reply(&GetClassWindowsReply::default(), Vec::new());
            };
            start_win = Some(next);
        } else if let Some(pid) = parent {
            let Some(first) = self.get(pid).and_then(|w| w.children.first().copied()) else {
                return encode_reply(&GetClassWindowsReply::default(), Vec::new());
            };
            start_win = Some(first);
        }

        let max_count = ((req.reply_max_size() as usize) / 4).min(MAX_USER_HANDLES);
        let mut handles = Vec::new();
        let mut total = 0usize;
        let mut push_if = |id: WindowId| {
            let Some(w) = self.get(id) else {
                return;
            };
            if atom != 0 && w.class_atom != atom {
                return;
            }
            if total < max_count {
                handles.push(w.handle);
            }
            total += 1;
        };

        if let Some(mut cur) = start_win {
            push_if(cur);
            while let Some(next) = self.get_next_sibling(cur) {
                push_if(next);
                cur = next;
            }
        } else {
            let Some(did) = winsta.get_thread_desktop_id(threads, store, current_tid) else {
                return err_reply(STATUS_ACCESS_DENIED);
            };
            if let Some(&top_id) = self.desktop_top_windows.get(&did) {
                for &cid in &self.get(top_id).unwrap().children {
                    push_if(cid);
                }
            }
            if let Some(&msg_id) = self.desktop_msg_windows.get(&did) {
                for &cid in &self.get(msg_id).unwrap().children {
                    push_if(cid);
                }
            }
        }

        if total > max_count {
            let mut rep = encode_reply(
                &GetClassWindowsReply {
                    count: total as i32,
                    ..Default::default()
                },
                Vec::new(),
            );
            rep.set_error(STATUS_BUFFER_TOO_SMALL);
            rep
        } else {
            encode_reply(
                &GetClassWindowsReply {
                    count: total as i32,
                    ..Default::default()
                },
                encode_u32_list(&handles),
            )
        }
    }

    pub fn handle_get_window_children_from_point(&self, req: &RawRequest) -> RawReply {
        let body: GetWindowChildrenFromPointRequest = decode_req(req);
        let Some(parent_id) = self.window_from_handle(body.parent) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let mut out = Vec::new();
        self.all_windows_from_point(parent_id, body.x, body.y, body.dpi as u32, &mut out);
        let total = out.len() as i32;
        let max_count = (req.reply_max_size() as usize) / 4;
        if out.len() > max_count {
            out.truncate(max_count);
        }
        encode_reply(
            &GetWindowChildrenFromPointReply {
                count: total,
                ..Default::default()
            },
            encode_u32_list(&out),
        )
    }

    pub fn handle_get_window_tree(&self, req: &RawRequest) -> RawReply {
        let body: GetWindowTreeRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.handle) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let w = self.get(win_id).unwrap();
        let mut reply = GetWindowTreeReply::default();
        if let Some(pid) = w.parent {
            let p = self.get(pid).unwrap();
            reply.parent = p.handle;
            reply.owner = w.owner;
            if w.is_linked {
                if let Some(n) = self.get_next_sibling(win_id) {
                    reply.next_sibling = self.get(n).unwrap().handle;
                }
                if let Some(pr) = self.get_prev_sibling(win_id) {
                    reply.prev_sibling = self.get(pr).unwrap().handle;
                }
            }
            if let Some(&f) = p.children.first() {
                reply.first_sibling = self.get(f).unwrap().handle;
            }
            if let Some(&l) = p.children.last() {
                reply.last_sibling = self.get(l).unwrap().handle;
            }
        }
        if let Some(&fc) = w.children.first() {
            reply.first_child = self.get(fc).unwrap().handle;
        }
        if let Some(&lc) = w.children.last() {
            reply.last_child = self.get(lc).unwrap().handle;
        }
        encode_reply(&reply, Vec::new())
    }

    pub fn handle_set_window_pos(&mut self, req: &RawRequest) -> (RawReply, Vec<PaintCountDelta>) {
        let body: SetWindowPosRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.handle) else {
            return (
                err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE)),
                Vec::new(),
            );
        };
        let mut flags = body.swp_flags;
        let is_desktop = self.is_desktop_window(win_id);
        if is_desktop {
            flags |= SWP_NOZORDER;
        }

        let insert_pos = if (flags & SWP_NOZORDER) == 0 {
            match body.previous as i32 {
                0 => Some(InsertPos::Top),
                1 => Some(InsertPos::Bottom),
                -1 => Some(InsertPos::TopMost),
                -2 => Some(InsertPos::NoTopMost),
                _ => {
                    let Some(prev_id) = self.window_from_handle(body.previous) else {
                        return (
                            err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE)),
                            Vec::new(),
                        );
                    };
                    if self.get(prev_id).and_then(|w| w.parent)
                        != self.get(win_id).and_then(|w| w.parent)
                    {
                        return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
                    }
                    if prev_id == win_id {
                        flags |= SWP_NOZORDER;
                        None
                    } else {
                        Some(InsertPos::After(prev_id))
                    }
                }
            }
        } else {
            None
        };

        {
            let w = self.get(win_id).unwrap();
            if (w.ex_style & WS_EX_LAYERED) != 0 && !w.is_layered {
                flags |= SWP_NOREDRAW;
            }
        }

        if body.window.right < body.window.left || body.window.bottom < body.window.top {
            return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
        }

        let mut window_rect = body.window;
        let mut client_rect = body.client;
        let mut visible_rect = read_rect_at(&req.data, 0).unwrap_or(window_rect);
        let mut surface_rect = read_rect_at(&req.data, RECT_BYTES).unwrap_or(visible_rect);
        let mut valid_rect = read_rect_at(&req.data, RECT_BYTES * 2).unwrap_or_default();

        if let Some(pid) = self.get(win_id).and_then(|w| w.parent)
            && let Some(pw) = self.get(pid)
            && (pw.ex_style & WS_EX_LAYOUTRTL) != 0
        {
            let pcr = pw.client_rect;
            mirror_rect(&pcr, &mut window_rect);
            mirror_rect(&pcr, &mut visible_rect);
            mirror_rect(&pcr, &mut client_rect);
            mirror_rect(&pcr, &mut surface_rect);
            mirror_rect(&pcr, &mut valid_rect);
        }

        let pf = {
            let w = self.get_mut(win_id).unwrap();
            w.paint_flags =
                (w.paint_flags & !PAINT_CLIENT_FLAGS) | ((body.paint_flags as u32) & PAINT_CLIENT_FLAGS);
            w.monitor_dpi = body.monitor_dpi;
            w.paint_flags
        };
        if (pf & PAINT_HAS_PIXEL_FORMAT) != 0 {
            self.update_pixel_format_flags(win_id);
        }

        let mut deltas = Vec::new();
        let (old_window_rect, old_visible_rect, old_client_rect, old_style, parent_id) = {
            let w = self.get(win_id).unwrap();
            (
                w.window_rect,
                w.visible_rect,
                w.client_rect,
                w.style,
                w.parent,
            )
        };

        let mut visible = (old_style & WS_VISIBLE) != 0 || (flags & SWP_SHOWWINDOW) != 0;
        if let Some(pid) = parent_id
            && !self.is_visible(pid)
        {
            visible = false;
        }
        let old_vis_rgn = visible.then(|| self.get_visible_region(win_id, DCX_WINDOW));

        {
            let w = self.get_mut(win_id).unwrap();
            w.window_rect = window_rect;
            w.visible_rect = visible_rect;
            w.surface_rect = surface_rect;
            w.client_rect = client_rect;
            if (flags & SWP_SHOWWINDOW) != 0 {
                w.style |= WS_VISIBLE;
            } else if (flags & SWP_HIDEWINDOW) != 0 {
                w.style &= !WS_VISIBLE;
            }
        }

        let mut zorder_changed = false;
        if let Some(pos) = insert_pos
            && !is_desktop
        {
            zorder_changed = self.link_window(win_id, pos);
        }

        // Keep children anchored relative to top-right when WS_EX_LAYOUTRTL container resizes.
        if (self.get(win_id).unwrap().ex_style & WS_EX_LAYOUTRTL) != 0 {
            let old_size = old_client_rect.right - old_client_rect.left;
            let new_size = client_rect.right - client_rect.left;
            let dx = new_size - old_size;
            if dx != 0 {
                let children = self.get(win_id).unwrap().children.clone();
                for cid in children {
                    if let Some(c) = self.get_mut(cid) {
                        offset_rect(&mut c.window_rect, dx, 0);
                        offset_rect(&mut c.visible_rect, dx, 0);
                        offset_rect(&mut c.surface_rect, dx, 0);
                        offset_rect(&mut c.client_rect, dx, 0);
                    }
                }
            }
        }

        if let Some(old_vis) = old_vis_rgn {
            let mut exposed_rgn = if (flags & SWP_NOREDRAW) == 0 {
                self.expose_window(win_id, &old_window_rect, &old_vis, zorder_changed, &mut deltas)
            } else {
                None
            };

            if (self.get(win_id).unwrap().style & WS_VISIBLE) == 0 {
                self.validate_whole_window(win_id, &mut deltas);
                self.validate_children(win_id, &mut deltas);
            } else {
                // Crop own update region.
                let (has_upd, full_client, full_frame) = {
                    let w = self.get(win_id).unwrap();
                    (
                        w.update_region.is_some(),
                        w.is_update_region_full_client,
                        w.is_update_region_full_frame,
                    )
                };
                if has_upd {
                    if (full_client || full_frame)
                        && let Some(r) = self.get_window_visible_rect(win_id, full_frame)
                        && let Some(w) = self.get_mut(win_id)
                    {
                        w.update_region = Some(Region::from_rect(r));
                    }
                    if let Some(r) = self.get_window_visible_rect(win_id, true) {
                        let clip = Region::from_rect(r);
                        let inter = self
                            .get(win_id)
                            .and_then(|w| w.update_region.as_ref())
                            .map(|u| u.intersect(&clip));
                        self.set_update_region(win_id, inter, false, &mut deltas);
                    } else {
                        self.set_update_region(win_id, None, true, &mut deltas);
                    }
                }

                // Crop children update regions.
                if let Some(mut r) = self.get_window_visible_rect(win_id, false) {
                    offset_rect(
                        &mut r,
                        window_rect.left - client_rect.left,
                        window_rect.top - client_rect.top,
                    );
                    self.crop_children_update_region(win_id, Some(r), &mut deltas);
                } else {
                    self.crop_children_update_region(win_id, None, &mut deltas);
                }

                if (flags & SWP_NOREDRAW) == 0 {
                    let (frame_changed, client_changed) = if (flags & SWP_NOCOPYBITS) != 0 {
                        (
                            (flags & SWP_FRAMECHANGED) != 0
                                || window_rect != old_window_rect
                                || visible_rect != old_visible_rect,
                            client_rect != old_client_rect,
                        )
                    } else {
                        let xo = window_rect.left - old_window_rect.left;
                        let yo = window_rect.top - old_window_rect.top;
                        (
                            (flags & SWP_FRAMECHANGED) != 0
                                || window_rect.right - old_window_rect.right != xo
                                || window_rect.bottom - old_window_rect.bottom != yo
                                || visible_rect.left - old_visible_rect.left != xo
                                || visible_rect.right - old_visible_rect.right != xo
                                || visible_rect.top - old_visible_rect.top != yo
                                || visible_rect.bottom - old_visible_rect.bottom != yo,
                            client_rect.left - old_client_rect.left != xo
                                || client_rect.right - old_client_rect.right != xo
                                || client_rect.top - old_client_rect.top != yo
                                || client_rect.bottom - old_client_rect.bottom != yo
                                || valid_rect != client_rect,
                        )
                    };

                    if frame_changed || client_changed {
                        let mut win_rgn = Region::from_rect(window_rect);
                        if !is_rect_empty(&valid_rect) {
                            let mut tmp = Region::from_rect(valid_rect);
                            if let Some(ref upd) = self.get(win_id).unwrap().update_region {
                                tmp.offset(-window_rect.left, -window_rect.top);
                                tmp = tmp.subtract(upd);
                                tmp.offset(window_rect.left, window_rect.top);
                            }
                            win_rgn = win_rgn.subtract(&tmp);
                        }
                        if !is_desktop {
                            win_rgn.offset(-client_rect.left, -client_rect.top);
                        }
                        exposed_rgn = Some(match exposed_rgn {
                            Some(exp) => exp.union(&win_rgn),
                            None => win_rgn,
                        });
                    }

                    if let Some(ref exp) = exposed_rgn {
                        self.redraw_window(
                            win_id,
                            Some(exp),
                            RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN,
                            false,
                            false,
                            &mut deltas,
                        );
                    }
                }
            }
        }

        if (self.get(win_id).unwrap().paint_flags & PAINT_HAS_LAYERED_SURFACE) != 0 {
            self.validate_whole_window(win_id, &mut deltas);
        }

        let top_id = self.get_top_clipping_window(win_id);
        let surface_win = if self.is_visible(top_id)
            && (self.get(top_id).unwrap().paint_flags & PAINT_HAS_SURFACE) != 0
        {
            self.get(top_id).unwrap().handle
        } else {
            0
        };
        let w = self.get(win_id).unwrap();
        (
            encode_reply(
                &SetWindowPosReply {
                    new_style: w.style,
                    new_ex_style: w.ex_style,
                    surface_win,
                    ..Default::default()
                },
                Vec::new(),
            ),
            deltas,
        )
    }

    pub fn handle_get_window_rectangles(&self, req: &RawRequest) -> RawReply {
        let body: GetWindowRectanglesRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.handle) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let w = self.get(win_id).unwrap();
        let mut window_rect = w.window_rect;
        let mut client_rect = w.client_rect;

        match body.relative {
            COORDS_CLIENT => {
                offset_rect(&mut window_rect, -w.client_rect.left, -w.client_rect.top);
                offset_rect(&mut client_rect, -w.client_rect.left, -w.client_rect.top);
                if (w.ex_style & WS_EX_LAYOUTRTL) != 0 {
                    mirror_rect(&w.client_rect, &mut window_rect);
                }
            }
            COORDS_WINDOW => {
                offset_rect(&mut window_rect, -w.window_rect.left, -w.window_rect.top);
                offset_rect(&mut client_rect, -w.window_rect.left, -w.window_rect.top);
                if (w.ex_style & WS_EX_LAYOUTRTL) != 0 {
                    mirror_rect(&w.window_rect, &mut client_rect);
                }
            }
            COORDS_PARENT => {
                if let Some(pid) = w.parent
                    && let Some(pw) = self.get(pid)
                    && (pw.ex_style & WS_EX_LAYOUTRTL) != 0
                {
                    mirror_rect(&pw.client_rect, &mut window_rect);
                    mirror_rect(&pw.client_rect, &mut client_rect);
                }
            }
            COORDS_SCREEN => {
                self.client_to_screen_rect(w.parent, &mut window_rect);
                self.client_to_screen_rect(w.parent, &mut client_rect);
            }
            _ => return err_reply(STATUS_INVALID_PARAMETER),
        }

        let from_dpi = self.get_window_dpi(win_id);
        self.map_dpi_rect(win_id, &mut window_rect, from_dpi, body.dpi as u32);
        self.map_dpi_rect(win_id, &mut client_rect, from_dpi, body.dpi as u32);

        encode_reply(
            &GetWindowRectanglesReply {
                window: window_rect,
                client: client_rect,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_get_window_info(&self, req: &RawRequest) -> RawReply {
        let body: GetWindowInfoRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.handle) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let w = self.get(win_id).unwrap();
        let last_active = if self.window_from_handle(w.last_active).is_some() {
            w.last_active
        } else {
            w.handle
        };
        let info = match body.offset {
            GWL_STYLE => w.style as u64,
            GWL_EXSTYLE => w.ex_style as u64,
            GWLP_ID => w.id,
            GWLP_HINSTANCE => w.instance,
            GWLP_WNDPROC => w.is_unicode as u64,
            GWLP_USERDATA => w.user_data,
            off => {
                let sz = body.size as usize;
                if sz > size_of::<u64>() || off < 0 || (off as usize) + sz > w.extra_bytes.len() {
                    return err_reply(win32_error_status(ERROR_INVALID_INDEX));
                }
                let mut buf = [0u8; 8];
                buf[..sz].copy_from_slice(&w.extra_bytes[off as usize..off as usize + sz]);
                u64::from_ne_bytes(buf)
            }
        };
        encode_reply(
            &GetWindowInfoReply {
                last_active,
                is_unicode: w.is_unicode as i32,
                info,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_init_window_info(&mut self, req: &RawRequest) -> RawReply {
        let body: InitWindowInfoRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.handle) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let w = self.get_mut(win_id).unwrap();
        w.style = body.style;
        w.ex_style = body.ex_style;
        w.is_unicode = body.is_unicode != 0;
        w.paint_flags |= PAINT_NONCLIENT;
        encode_reply(&InitWindowInfoReply::default(), Vec::new())
    }

    pub fn handle_set_window_info(&mut self, current_tid: u32, req: &RawRequest) -> RawReply {
        let body: SetWindowInfoRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.handle) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        if self.is_desktop_window(win_id)
            && self.get(win_id).is_some_and(|w| w.tid != Some(current_tid))
        {
            return err_reply(STATUS_ACCESS_DENIED);
        }
        let old_info;
        match body.offset {
            GWL_STYLE => {
                let w = self.get_mut(win_id).unwrap();
                old_info = w.style as u64;
                w.style = body.new_info as u32;
                w.paint_flags |= PAINT_NONCLIENT;
                self.fix_window_ex_style(win_id);
            }
            GWL_EXSTYLE => {
                old_info = self.get(win_id).unwrap().ex_style as u64;
                self.set_window_ex_style(win_id, body.new_info as u32);
            }
            GWLP_ID => {
                let w = self.get_mut(win_id).unwrap();
                old_info = w.id;
                w.id = body.new_info;
            }
            GWLP_HINSTANCE => {
                let w = self.get_mut(win_id).unwrap();
                old_info = w.instance;
                w.instance = body.new_info;
            }
            GWLP_WNDPROC => {
                let w = self.get_mut(win_id).unwrap();
                old_info = w.is_unicode as u64;
                w.is_unicode = body.new_info != 0;
            }
            GWLP_USERDATA => {
                let w = self.get_mut(win_id).unwrap();
                old_info = w.user_data;
                w.user_data = body.new_info;
            }
            off => {
                let sz = body.size as usize;
                let w = self.get_mut(win_id).unwrap();
                if sz > size_of::<u64>() || off < 0 || (off as usize) + sz > w.extra_bytes.len() {
                    return err_reply(win32_error_status(ERROR_INVALID_INDEX));
                }
                let start = off as usize;
                let mut old_buf = [0u8; 8];
                old_buf[..sz].copy_from_slice(&w.extra_bytes[start..start + sz]);
                old_info = u64::from_ne_bytes(old_buf);
                let new_buf = body.new_info.to_ne_bytes();
                w.extra_bytes[start..start + sz].copy_from_slice(&new_buf[..sz]);
            }
        }
        encode_reply(
            &SetWindowInfoReply {
                old_info,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_set_window_owner(&mut self, req: &RawRequest) -> RawReply {
        let body: SetWindowOwnerRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.handle) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let owner_id = if body.owner != 0 {
            let Some(oid) = self.window_from_handle(body.owner) else {
                return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
            };
            Some(oid)
        } else {
            None
        };
        if self.is_desktop_window(win_id) {
            return err_reply(STATUS_ACCESS_DENIED);
        }
        let mut cur = owner_id;
        let mut guard = 0usize;
        while let Some(id) = cur {
            if id == win_id {
                return err_reply(STATUS_INVALID_PARAMETER);
            }
            if guard > MAX_USER_HANDLES {
                break;
            }
            guard += 1;
            let next_owner = self.get(id).map(|w| w.owner).unwrap_or(0);
            cur = self.window_from_handle(next_owner);
        }
        let full_owner = owner_id
            .and_then(|id| self.get(id))
            .map(|w| w.handle)
            .unwrap_or(0);
        let w = self.get_mut(win_id).unwrap();
        let prev_owner = w.owner;
        w.owner = full_owner;
        encode_reply(
            &SetWindowOwnerReply {
                full_owner,
                prev_owner,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_get_window_text(&self, req: &RawRequest) -> RawReply {
        let body: GetWindowTextRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.handle) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let w = self.get(win_id).unwrap();
        if w.text.is_empty() {
            return encode_reply(&GetWindowTextReply::default(), Vec::new());
        }
        let length = w.text.len() as u32;
        let mut bytes = encode_utf16(&w.text);
        let max_bytes = req.reply_max_size() as usize;
        if bytes.len() > max_bytes {
            bytes.truncate(max_bytes);
        }
        encode_reply(
            &GetWindowTextReply {
                length,
                ..Default::default()
            },
            bytes,
        )
    }

    pub fn handle_set_window_text(&mut self, req: &RawRequest) -> RawReply {
        let body: SetWindowTextRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.handle) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let w = self.get_mut(win_id).unwrap();
        w.text = decode_utf16_even(&req.data);
        encode_reply(&SetWindowTextReply::default(), Vec::new())
    }

    pub fn handle_get_windows_offset(&self, req: &RawRequest) -> RawReply {
        let body: GetWindowsOffsetRequest = decode_req(req);
        let mut ox = 0i32;
        let mut oy = 0i32;
        let mut mirror_from = false;
        let mut mirror_to = false;

        if body.from != 0 {
            let Some(id) = self.window_from_handle(body.from) else {
                return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
            };
            let w = self.get(id).unwrap();
            mirror_from = (w.ex_style & WS_EX_LAYOUTRTL) != 0;
            let mut x = if mirror_from {
                w.client_rect.right - w.client_rect.left
            } else {
                0
            };
            let mut y = 0;
            self.client_to_screen(id, &mut x, &mut y);
            self.map_dpi_point(id, &mut x, &mut y, self.get_window_dpi(id), body.dpi as u32);
            ox = ox.wrapping_add(x);
            oy = oy.wrapping_add(y);
        }
        if body.to != 0 {
            let Some(id) = self.window_from_handle(body.to) else {
                return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
            };
            let w = self.get(id).unwrap();
            mirror_to = (w.ex_style & WS_EX_LAYOUTRTL) != 0;
            let mut x = if mirror_to {
                w.client_rect.right - w.client_rect.left
            } else {
                0
            };
            let mut y = 0;
            self.client_to_screen(id, &mut x, &mut y);
            self.map_dpi_point(id, &mut x, &mut y, self.get_window_dpi(id), body.dpi as u32);
            ox = ox.wrapping_sub(x);
            oy = oy.wrapping_sub(y);
        }
        if mirror_from {
            ox = -ox;
        }
        encode_reply(
            &GetWindowsOffsetReply {
                x: ox,
                y: oy,
                mirror: (mirror_from ^ mirror_to) as i32,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_get_visible_region(&self, req: &RawRequest) -> RawReply {
        let body: GetVisibleRegionRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.window) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let top_id = self.get_top_clipping_window(win_id);
        let top = self.get(top_id).unwrap();
        let w = self.get(win_id).unwrap();

        let mut region = self.get_visible_region(win_id, body.flags);
        self.map_win_region_to_screen(win_id, &mut region);
        let (total_size, reg_res) = Self::serialize_region(&region, req.reply_max_size() as usize);

        let mut top_rect = top.surface_rect;
        let win_rect = if !self.is_desktop_window(win_id) {
            let mut wr = if (body.flags & DCX_WINDOW) != 0 {
                w.window_rect
            } else {
                w.client_rect
            };
            self.client_to_screen_rect(top.parent, &mut top_rect);
            self.client_to_screen_rect(w.parent, &mut wr);
            wr
        } else {
            Rectangle {
                left: 0,
                top: 0,
                right: w.client_rect.right - w.client_rect.left,
                bottom: w.client_rect.bottom - w.client_rect.top,
            }
        };

        let reply_body = GetVisibleRegionReply {
            top_win: top.handle,
            top_rect,
            win_rect,
            paint_flags: w.paint_flags & PAINT_CLIENT_FLAGS,
            total_size,
            ..Default::default()
        };
        match reg_res {
            Ok(data) => encode_reply(&reply_body, data),
            Err(status) => {
                let mut r = encode_reply(&reply_body, Vec::new());
                r.set_error(status);
                r
            }
        }
    }

    pub fn handle_get_window_region(&self, req: &RawRequest) -> RawReply {
        let body: GetWindowRegionRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.window) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let w = self.get(win_id).unwrap();
        let visible_rect = w.visible_rect;

        let region = if body.surface != 0 {
            if !self.is_visible(win_id) {
                return encode_reply(
                    &GetWindowRegionReply {
                        visible_rect,
                        total_size: 0,
                        ..Default::default()
                    },
                    Vec::new(),
                );
            }
            self.get_surface_region(win_id)
        } else {
            let Some(ref r) = w.win_region else {
                return encode_reply(
                    &GetWindowRegionReply {
                        visible_rect,
                        total_size: 0,
                        ..Default::default()
                    },
                    Vec::new(),
                );
            };
            let mut copy = r.clone();
            if (w.ex_style & WS_EX_LAYOUTRTL) != 0 {
                copy.mirror(w.window_rect);
            }
            copy
        };

        let (total_size, reg_res) = Self::serialize_region(&region, req.reply_max_size() as usize);
        let reply_body = GetWindowRegionReply {
            visible_rect,
            total_size,
            ..Default::default()
        };
        match reg_res {
            Ok(data) => encode_reply(&reply_body, data),
            Err(status) => {
                let mut r = encode_reply(&reply_body, Vec::new());
                r.set_error(status);
                r
            }
        }
    }

    pub fn handle_set_window_region(
        &mut self,
        req: &RawRequest,
    ) -> (RawReply, Vec<PaintCountDelta>) {
        let body: SetWindowRegionRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.window) else {
            return (
                err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE)),
                Vec::new(),
            );
        };
        let region = if !req.data.is_empty() {
            let mut r = match Region::from_req_data(&req.data) {
                Ok(r) => r,
                Err(status) => return (err_reply(status), Vec::new()),
            };
            let w = self.get(win_id).unwrap();
            if (w.ex_style & WS_EX_LAYOUTRTL) != 0 {
                r.mirror(w.window_rect);
            }
            Some(r)
        } else {
            None
        };

        let mut deltas = Vec::new();
        let redraw = body.redraw != 0 && self.is_visible(win_id);
        let old_vis_rgn = redraw.then(|| self.get_visible_region(win_id, DCX_WINDOW));
        let wr = {
            let w = self.get_mut(win_id).unwrap();
            w.win_region = region;
            w.window_rect
        };
        if let Some(old_vis) = old_vis_rgn
            && let Some(exposed) = self.expose_window(win_id, &wr, &old_vis, false, &mut deltas)
        {
            self.redraw_window(
                win_id,
                Some(&exposed),
                RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN,
                false,
                false,
                &mut deltas,
            );
        }
        (encode_reply(&SetWindowRegionReply::default(), Vec::new()), deltas)
    }

    pub fn handle_get_update_region(
        &mut self,
        req: &RawRequest,
    ) -> (RawReply, Vec<PaintCountDelta>) {
        let body: GetUpdateRegionRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.window) else {
            return (
                err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE)),
                Vec::new(),
            );
        };
        let from_child = if body.from_child != 0 {
            let Some(fc) = self.window_from_handle(body.from_child) else {
                return (
                    err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE)),
                    Vec::new(),
                );
            };
            let mut cur = Some(fc);
            let mut found = false;
            while let Some(id) = cur {
                if id == win_id {
                    found = true;
                    break;
                }
                cur = self.get(id).and_then(|w| w.parent);
            }
            if !found {
                return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
            }
            Some(fc)
        } else {
            None
        };

        let flags = body.flags;
        if (flags & UPDATE_DELAYED_ERASE) != 0 {
            let target = from_child.unwrap_or(win_id);
            if let Some(w) = self.get_mut(target) {
                w.paint_flags |= PAINT_DELAYED_ERASE;
            }
        }

        let (upd_win_id, upd_flags) = self.get_window_update_flags(win_id, from_child, flags);
        let child_handle = self.get(upd_win_id).unwrap().handle;

        if (flags & UPDATE_NOREGION) != 0 {
            return (
                encode_reply(
                    &GetUpdateRegionReply {
                        child: child_handle,
                        flags: upd_flags,
                        total_size: 0,
                        ..Default::default()
                    },
                    Vec::new(),
                ),
                Vec::new(),
            );
        }

        let mut total_size = 0u32;
        let mut data = Vec::new();
        if let Some(mut region) = self.get(upd_win_id).and_then(|w| w.update_region.clone()) {
            let w = self.get(upd_win_id).unwrap();
            if (flags & UPDATE_CLIPCHILDREN) != 0 && (w.style & WS_CLIPCHILDREN) != 0 {
                region = self.clip_children(
                    upd_win_id,
                    None,
                    region,
                    w.client_rect.left - w.window_rect.left,
                    w.client_rect.top - w.window_rect.top,
                );
            }
            self.map_win_region_to_screen(upd_win_id, &mut region);
            let (ts, res) = Self::serialize_region(&region, req.reply_max_size() as usize);
            total_size = ts;
            match res {
                Ok(b) => data = b,
                Err(status) => {
                    let mut rep = encode_reply(
                        &GetUpdateRegionReply {
                            child: child_handle,
                            flags: upd_flags,
                            total_size,
                            ..Default::default()
                        },
                        Vec::new(),
                    );
                    rep.set_error(status);
                    return (rep, Vec::new());
                }
            }
        }

        let mut deltas = Vec::new();
        if (upd_flags & (UPDATE_PAINT | UPDATE_INTERNALPAINT)) != 0 {
            self.validate_parents(upd_win_id, &mut deltas);
            self.validate_whole_window(upd_win_id, &mut deltas);
        } else {
            if (upd_flags & UPDATE_NONCLIENT) != 0 {
                self.validate_non_client(upd_win_id, &mut deltas);
            }
            if (upd_flags & UPDATE_ERASE) != 0 {
                if let Some(w) = self.get_mut(upd_win_id) {
                    w.paint_flags &= !(PAINT_ERASE | PAINT_DELAYED_ERASE);
                }
                if self.is_desktop_window(upd_win_id) {
                    self.validate_whole_window(upd_win_id, &mut deltas);
                }
            }
        }

        (
            encode_reply(
                &GetUpdateRegionReply {
                    child: child_handle,
                    flags: upd_flags,
                    total_size,
                    ..Default::default()
                },
                data,
            ),
            deltas,
        )
    }

    pub fn handle_redraw_window(
        &mut self,
        current_tid: u32,
        winsta: &WinStaEngine,
        threads: &ThreadTable,
        store: &ObjectStore,
        req: &RawRequest,
    ) -> (RawReply, Vec<PaintCountDelta>) {
        let body: RedrawWindowRequest = decode_req(req);
        let mut flags = body.flags;
        let win_id = if body.window == 0 {
            let Some(did) = winsta.get_thread_desktop_id(threads, store, current_tid) else {
                return (err_reply(STATUS_ACCESS_DENIED), Vec::new());
            };
            let Some(&top_id) = self.desktop_top_windows.get(&did) else {
                return (encode_reply(&RedrawWindowReply::default(), Vec::new()), Vec::new());
            };
            top_id
        } else {
            let Some(id) = self.window_from_handle(body.window) else {
                return (
                    err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE)),
                    Vec::new(),
                );
            };
            if self.is_desktop_window(id) {
                flags &= !RDW_ALLCHILDREN;
            }
            id
        };

        if !self.is_visible(win_id) {
            return (encode_reply(&RedrawWindowReply::default(), Vec::new()), Vec::new());
        }

        let region = if (flags & (RDW_VALIDATE | RDW_INVALIDATE)) != 0 && !req.data.is_empty() {
            let mut r = match Region::from_req_data(&req.data) {
                Ok(r) => r,
                Err(status) => return (err_reply(status), Vec::new()),
            };
            let w = self.get(win_id).unwrap();
            if (w.ex_style & WS_EX_LAYOUTRTL) != 0 {
                r.mirror(w.client_rect);
            }
            Some(r)
        } else {
            None
        };

        let mut deltas = Vec::new();
        let inv_full = region.is_none();
        self.redraw_window(win_id, region.as_ref(), flags, false, inv_full, &mut deltas);
        (encode_reply(&RedrawWindowReply::default(), Vec::new()), deltas)
    }

    pub fn handle_set_window_property(
        &mut self,
        atoms: &mut AtomTables,
        req: &RawRequest,
    ) -> RawReply {
        let body: SetWindowPropertyRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.window) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let name = decode_utf16_even(&req.data);
        if !name.is_empty() {
            let atom = match atoms.global.add_atom(&name) {
                Ok(a) => a,
                Err(status) => return err_reply(status),
            };
            self.set_property(win_id, atom as u32, body.data, PropType::String, atoms);
            let _ = atoms.global.release_atom(atom);
        } else {
            self.set_property(win_id, body.atom, body.data, PropType::Atom, atoms);
        }
        encode_reply(&SetWindowPropertyReply::default(), Vec::new())
    }

    pub fn handle_remove_window_property(
        &mut self,
        atoms: &mut AtomTables,
        req: &RawRequest,
    ) -> RawReply {
        let body: RemoveWindowPropertyRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.window) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let name = decode_utf16_even(&req.data);
        let atom = if !name.is_empty() {
            atoms.global.find_atom(&name).unwrap_or(0) as u32
        } else {
            body.atom
        };
        let data = if atom != 0 {
            self.remove_property(win_id, atom, atoms)
        } else {
            0
        };
        encode_reply(
            &RemoveWindowPropertyReply {
                data,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_get_window_property(
        &self,
        atoms: &AtomTables,
        req: &RawRequest,
    ) -> RawReply {
        let body: GetWindowPropertyRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.window) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let name = decode_utf16_even(&req.data);
        let atom = if !name.is_empty() {
            atoms.global.find_atom(&name).unwrap_or(0) as u32
        } else {
            body.atom
        };
        let data = if atom != 0 {
            self.get_property(win_id, atom)
        } else {
            0
        };
        encode_reply(
            &GetWindowPropertyReply {
                data,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_get_window_properties(&self, req: &RawRequest) -> RawReply {
        let body: GetWindowPropertiesRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.window) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let w = self.get(win_id).unwrap();
        let active: Vec<Property> = w
            .properties
            .iter()
            .copied()
            .filter(|p| p.prop_type != PropType::Free)
            .collect();
        let total = active.len() as i32;
        let max_count = (req.reply_max_size() as usize) / size_of::<PropertyData>();
        let send_count = active.len().min(max_count);
        let mut out = Vec::with_capacity(send_count * size_of::<PropertyData>());
        for p in active.into_iter().take(send_count) {
            let pd = PropertyData {
                atom: p.atom,
                string: (p.prop_type == PropType::String) as i32,
                data: p.data,
            };
            out.extend_from_slice(&pd.atom.to_le_bytes());
            out.extend_from_slice(&pd.string.to_le_bytes());
            out.extend_from_slice(&pd.data.to_le_bytes());
        }
        encode_reply(
            &GetWindowPropertiesReply {
                total,
                ..Default::default()
            },
            out,
        )
    }

    pub fn handle_set_window_layered_info(
        &mut self,
        req: &RawRequest,
    ) -> (RawReply, Vec<PaintCountDelta>) {
        let body: SetWindowLayeredInfoRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.handle) else {
            return (
                err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE)),
                Vec::new(),
            );
        };
        let mut deltas = Vec::new();
        let w = self.get_mut(win_id).unwrap();
        if (w.ex_style & WS_EX_LAYERED) == 0 {
            return (
                err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE)),
                Vec::new(),
            );
        }
        let was_layered = w.is_layered;
        if (body.flags & LWA_ALPHA) != 0 {
            w.alpha = body.alpha;
        } else if !w.is_layered {
            w.alpha = 0;
        }
        w.color_key = body.color_key;
        w.layered_flags = body.flags;
        w.is_layered = true;
        if !was_layered {
            self.redraw_window(
                win_id,
                None,
                RDW_ALLCHILDREN | RDW_INVALIDATE | RDW_ERASE | RDW_FRAME,
                false,
                false,
                &mut deltas,
            );
        }
        (
            encode_reply(&SetWindowLayeredInfoReply::default(), Vec::new()),
            deltas,
        )
    }

    pub fn handle_get_window_layered_info(&self, req: &RawRequest) -> RawReply {
        let body: GetWindowLayeredInfoRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.handle) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let w = self.get(win_id).unwrap();
        if !w.is_layered {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        }
        encode_reply(
            &GetWindowLayeredInfoReply {
                color_key: w.color_key,
                alpha: w.alpha,
                flags: w.layered_flags,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_update_window_zorder(&mut self, req: &RawRequest) -> RawReply {
        let body: UpdateWindowZorderRequest = decode_req(req);
        let Some(win_id) = self.window_from_handle(body.window) else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        let Some(parent_id) = self.get(win_id).and_then(|w| w.parent) else {
            return encode_reply(&UpdateWindowZorderReply::default(), Vec::new());
        };
        if !self.is_visible(win_id) {
            return encode_reply(&UpdateWindowZorderReply::default(), Vec::new());
        }
        let parent_dpi = self.get_window_dpi(parent_id);
        let win_dpi = self.get_window_dpi(win_id);
        let win_ex_style = self.get(win_id).unwrap().ex_style;
        let siblings = self.get(parent_id).unwrap().children.clone();
        let mut target_idx = None;
        for (i, &sib_id) in siblings.iter().enumerate() {
            if sib_id == win_id {
                break;
            }
            let Some(sib) = self.get(sib_id) else {
                continue;
            };
            if (sib.style & WS_VISIBLE) == 0
                || (sib.ex_style & WS_EX_TRANSPARENT) != 0
                || (sib.is_layered && (sib.layered_flags & LWA_COLORKEY) != 0)
            {
                continue;
            }
            let mut tmp = body.rect;
            self.map_dpi_rect(win_id, &mut tmp, parent_dpi, win_dpi);
            tmp = intersect_rect(&tmp, &sib.visible_rect);
            if is_rect_empty(&tmp) {
                continue;
            }
            if let Some(ref rgn) = sib.win_region {
                offset_rect(&mut tmp, -sib.window_rect.left, -sib.window_rect.top);
                if !rgn.rect_in_region(tmp) {
                    continue;
                }
            }
            if (sib.ex_style & WS_EX_TOPMOST) == 0 || (win_ex_style & WS_EX_TOPMOST) != 0 {
                target_idx = Some(i);
            }
            break;
        }
        if let Some(idx) = target_idx
            && let Some(parent) = self.get_mut(parent_id)
            && let Some(cur_idx) = parent.children.iter().position(|&c| c == win_id)
        {
            parent.children.remove(cur_idx);
            let insert_at = if idx < cur_idx { idx } else { idx.saturating_sub(1) };
            parent.children.insert(insert_at, win_id);
        }
        encode_reply(&UpdateWindowZorderReply::default(), Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        CreateClassReply, CreateClassRequest, CreateDesktopReply, CreateDesktopRequest,
        CreateWinstationReply, CreateWinstationRequest, IMAGE_FILE_MACHINE_AMD64, RequestCode,
        STATUS_SUCCESS, SetProcessWinstationRequest, SetThreadDesktopRequest,
    };
    use crate::standalone::fd::FdCore;
    use crate::standalone::namespace::Namespace;
    use crate::standalone::sync::SyncEngine;
    use crate::standalone::token::TokenStore;

    const HWND_TOP: u32 = 0;
    const HWND_BOTTOM: u32 = 1;
    const HWND_TOPMOST: u32 = u32::MAX;
    const HWND_NOTOPMOST: u32 = u32::MAX - 1;

    fn utf16_bytes(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    fn utf16_vec(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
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

    fn bytes_to_rects(bytes: &[u8]) -> Vec<Rectangle> {
        bytes
            .as_chunks::<16>()
            .0
            .iter()
            .map(|c| Rectangle {
                left: i32::from_le_bytes([c[0], c[1], c[2], c[3]]),
                top: i32::from_le_bytes([c[4], c[5], c[6], c[7]]),
                right: i32::from_le_bytes([c[8], c[9], c[10], c[11]]),
                bottom: i32::from_le_bytes([c[12], c[13], c[14], c[15]]),
            })
            .collect()
    }

    struct Env {
        _tmp: tempfile::TempDir,
        mappings: MappingEngine,
        sess: SessionShm,
        store: ObjectStore,
        procs: ProcessTable,
        threads: ThreadTable,
        winsta: WinStaEngine,
        atoms: AtomTables,
        classes: ClassEngine,
        user_handles: UserHandleTable,
        windows: WindowEngine,
        pid: u32,
        tid: u32,
        desktop_id: DesktopId,
        normal_atom: u32,
        normal_cls: ClassId,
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
            let desk_h = decode_reply_fixed::<CreateDesktopReply>(&desk_rep).handle;

            let set_rep = winsta.handle_set_thread_desktop(
                &mut procs,
                &mut threads,
                &store,
                tid,
                &make_req(
                    RequestCode::SetThreadDesktop,
                    &SetThreadDesktopRequest {
                        handle: desk_h,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ),
            );
            assert_eq!(set_rep.error(), STATUS_SUCCESS);
            let desktop_id = winsta
                .get_thread_desktop_id(&threads, &store, tid)
                .expect("desktop_id");

            let mut classes = ClassEngine::new();
            let desk_cls_rep = classes.handle_create_class(
                pid,
                &mut sess,
                &mut mappings,
                &mut atoms,
                &make_req(
                    RequestCode::CreateClass,
                    &CreateClassRequest {
                        local: 0,
                        atom: DESKTOP_ATOM,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ),
            );
            assert_eq!(desk_cls_rep.error(), STATUS_SUCCESS);

            let msg_cls_rep = classes.handle_create_class(
                pid,
                &mut sess,
                &mut mappings,
                &mut atoms,
                &make_req(
                    RequestCode::CreateClass,
                    &CreateClassRequest {
                        local: 0,
                        atom: 0,
                        ..Default::default()
                    },
                    utf16_bytes("Message"),
                    0,
                ),
            );
            assert_eq!(msg_cls_rep.error(), STATUS_SUCCESS);

            let norm_cls_rep = classes.handle_create_class(
                pid,
                &mut sess,
                &mut mappings,
                &mut atoms,
                &make_req(
                    RequestCode::CreateClass,
                    &CreateClassRequest {
                        local: 1,
                        atom: 0,
                        style: 0x0003,
                        instance: 0x0040_0000,
                        client_ptr: 0x1122_3344,
                        win_extra: 16,
                        ..Default::default()
                    },
                    utf16_bytes("AppWnd"),
                    0,
                ),
            );
            assert_eq!(norm_cls_rep.error(), STATUS_SUCCESS);
            let normal_atom = decode_reply_fixed::<CreateClassReply>(&norm_cls_rep).atom;
            let normal_cls = classes
                .grab_class(pid, normal_atom, 0x0040_0000, &[])
                .expect("grab normal_cls");
            classes.release_class(normal_cls, &mut sess);

            Self {
                _tmp: tmp,
                mappings,
                sess,
                store,
                procs,
                threads,
                winsta,
                atoms,
                classes,
                user_handles: UserHandleTable::new(),
                windows: WindowEngine::new(),
                pid,
                tid,
                desktop_id,
                normal_atom,
                normal_cls,
            }
        }

        fn ensure_desktop_windows(&mut self) -> (u32, u32) {
            let rep = self.windows.handle_get_desktop_window(
                self.tid,
                self.pid,
                &mut self.winsta,
                &mut self.classes,
                &mut self.user_handles,
                &mut self.sess,
                &mut self.mappings,
                &mut self.threads,
                &self.store,
                &mut self.atoms,
                &make_req(
                    RequestCode::GetDesktopWindow,
                    &GetDesktopWindowRequest {
                        force: 1,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ),
            );
            assert_eq!(rep.error(), STATUS_SUCCESS);
            let d: GetDesktopWindowReply = decode_reply_fixed(&rep);
            (d.top_window, d.msg_window)
        }

        fn create_win(&mut self, parent: u32, owner: u32, style: u32, ex_style: u32) -> u32 {
            let rep = self.windows.handle_create_window(
                self.tid,
                self.pid,
                &mut self.winsta,
                &mut self.classes,
                &mut self.user_handles,
                &mut self.sess,
                &mut self.mappings,
                &mut self.threads,
                &self.store,
                &self.atoms,
                &make_req(
                    RequestCode::CreateWindow,
                    &CreateWindowRequest {
                        parent,
                        owner,
                        atom: self.normal_atom,
                        class_instance: 0x0040_0000,
                        instance: 0x0040_0000,
                        dpi_context: NTUSER_DPI_PER_MONITOR_AWARE,
                        style,
                        ex_style,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ),
            );
            assert_eq!(rep.error(), STATUS_SUCCESS);
            decode_reply_fixed::<CreateWindowReply>(&rep).handle
        }

        fn set_pos(
            &mut self,
            handle: u32,
            previous: u32,
            swp_flags: u16,
            rect: Rectangle,
        ) -> (SetWindowPosReply, Vec<PaintCountDelta>) {
            let (rep, deltas) = self.windows.handle_set_window_pos(&make_req(
                RequestCode::SetWindowPos,
                &SetWindowPosRequest {
                    swp_flags,
                    paint_flags: 0,
                    monitor_dpi: 96,
                    handle,
                    previous,
                    window: rect,
                    client: rect,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ));
            assert_eq!(rep.error(), STATUS_SUCCESS);
            (decode_reply_fixed(&rep), deltas)
        }
    }

    #[test]
    fn create_window_tree_zorder_topmost_and_shm() {
        let mut env = Env::new();
        let (top_win, msg_win) = env.ensure_desktop_windows();
        assert_ne!(top_win, 0);
        assert_ne!(msg_win, 0);
        assert_eq!(env.windows.top_window(env.desktop_id), top_win);
        assert_eq!(env.windows.msg_window(env.desktop_id), msg_win);
        assert_eq!(env.threads.get(env.tid).unwrap().desktop_users, 0);
        assert_eq!(
            env.windows.window_class(top_win),
            Err(STATUS_ACCESS_DENIED)
        );

        env.set_pos(
            top_win,
            HWND_TOP,
            SWP_NOZORDER | SWP_SHOWWINDOW,
            Rectangle {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 1080,
            },
        );

        let w_topmost = env.create_win(top_win, 0, WS_VISIBLE | WS_CLIPSIBLINGS, WS_EX_TOPMOST);
        let w_n1 = env.create_win(top_win, 0, WS_VISIBLE | WS_CLIPSIBLINGS, 0);
        let w_n2 = env.create_win(top_win, 0, WS_VISIBLE | WS_CLIPSIBLINGS, 0);
        let w_child = env.create_win(w_n1, 0, WS_CHILD | WS_VISIBLE, 0);
        assert_eq!(env.threads.get(env.tid).unwrap().desktop_users, 4);

        // Verify WindowShm and user_entries[idx] USER_WINDOW entry.
        let win_id = env.windows.window_from_handle(w_n1).expect("window id");
        let shm_ref = env.windows.window_shm_ref(win_id).expect("shm ref");
        let shm = crate::standalone::shm::read_shm_struct::<WindowShm>(shm_ref);
        assert_eq!(shm.class, env.classes.class_locator(env.normal_cls));
        assert_eq!(shm.dpi_context, NTUSER_DPI_PER_MONITOR_AWARE);
        let idx = (((w_n1 & 0xFFFF) - crate::standalone::shm::FIRST_USER_HANDLE) >> 1) as usize;
        let entry = unsafe { crate::standalone::shm::read_user_entry(env.sess.user_entries_base(), idx) };
        assert_eq!(entry.offset, shm_ref.offset());
        assert_eq!(entry.tid, env.tid);
        assert_eq!(entry.pid, env.pid);
        assert_eq!((entry.uniq as u64) & 0xFFFF, USER_WINDOW as u64);

        // Position & link windows in Z-order.
        let r = Rectangle {
            left: 10,
            top: 20,
            right: 210,
            bottom: 220,
        };
        env.set_pos(w_topmost, HWND_TOPMOST, 0, r);
        env.set_pos(w_n1, HWND_TOP, 0, r);
        env.set_pos(w_n2, HWND_TOP, 0, r);
        env.set_pos(
            w_child,
            HWND_TOP,
            0,
            Rectangle {
                left: 5,
                top: 7,
                right: 105,
                bottom: 57,
            },
        );

        // Order: w_topmost (topmost), w_n2, w_n1.
        let list_rep = env.windows.handle_get_window_list(
            env.tid,
            env.pid,
            &env.procs,
            &env.winsta,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::GetWindowList,
                &GetWindowListRequest {
                    handle: 0,
                    ..Default::default()
                },
                Vec::new(),
                256,
            ),
        );
        assert_eq!(list_rep.error(), STATUS_SUCCESS);
        assert_eq!(
            decode_reply_fixed::<GetWindowListReply>(&list_rep).count,
            3
        );
        assert_eq!(bytes_to_u32s(&list_rep.data), vec![w_topmost, w_n2, w_n1]);

        // HWND_BOTTOM drops w_topmost below normals and clears WS_EX_TOPMOST.
        let (pos_bot, _) = env.set_pos(w_topmost, HWND_BOTTOM, 0, r);
        assert_eq!(pos_bot.new_ex_style & WS_EX_TOPMOST, 0);

        // HWND_TOPMOST brings w_n1 back above w_n2; HWND_NOTOPMOST clears it.
        let (pos_tm, _) = env.set_pos(w_n1, HWND_TOPMOST, 0, r);
        assert_ne!(pos_tm.new_ex_style & WS_EX_TOPMOST, 0);
        let (pos_ntm, _) = env.set_pos(w_n1, HWND_NOTOPMOST, 0, r);
        assert_eq!(pos_ntm.new_ex_style & WS_EX_TOPMOST, 0);

        // get_window_tree on w_n1.
        let tree_rep = env.windows.handle_get_window_tree(&make_req(
            RequestCode::GetWindowTree,
            &GetWindowTreeRequest {
                handle: w_n1,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        let tree: GetWindowTreeReply = decode_reply_fixed(&tree_rep);
        assert_eq!(tree.parent, top_win);
        assert_eq!(tree.first_child, w_child);
        assert_eq!(tree.last_child, w_child);
        assert_eq!(tree.next_sibling, w_n2);
        assert_eq!(tree.prev_sibling, 0);
        assert_eq!(tree.first_sibling, w_n1);
        assert_eq!(tree.last_sibling, w_topmost);

        // get_window_parents and get_windows_offset.
        let parents_rep = env.windows.handle_get_window_parents(&make_req(
            RequestCode::GetWindowParents,
            &GetWindowParentsRequest {
                handle: w_child,
                ..Default::default()
            },
            Vec::new(),
            64,
        ));
        assert_eq!(
            decode_reply_fixed::<GetWindowParentsReply>(&parents_rep).count,
            2
        );
        assert_eq!(bytes_to_u32s(&parents_rep.data), vec![w_n1, top_win]);

        let off_rep = env.windows.handle_get_windows_offset(&make_req(
            RequestCode::GetWindowsOffset,
            &GetWindowsOffsetRequest {
                from: w_child,
                to: top_win,
                dpi: 96,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        let off: GetWindowsOffsetReply = decode_reply_fixed(&off_rep);
        assert_eq!((off.x, off.y, off.mirror), (15, 27, 0));

        // set_parent reparents w_child onto w_n2.
        let sp_rep = env.windows.handle_set_parent(&make_req(
            RequestCode::SetParent,
            &SetParentRequest {
                handle: w_child,
                parent: w_n2,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        let sp: SetParentReply = decode_reply_fixed(&sp_rep);
        assert_eq!(sp.old_parent, w_n1);
        assert_eq!(sp.full_parent, w_n2);
        let rects_rep = env.windows.handle_get_window_rectangles(&make_req(
            RequestCode::GetWindowRectangles,
            &GetWindowRectanglesRequest {
                handle: w_child,
                relative: COORDS_SCREEN,
                dpi: 96,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        let rects: GetWindowRectanglesReply = decode_reply_fixed(&rects_rep);
        assert_eq!(rects.window.left, 15);
        assert_eq!(rects.window.top, 27);

        // set/get extra bytes via set_window_info/get_window_info.
        let set_i = env.windows.handle_set_window_info(
            env.tid,
            &make_req(
                RequestCode::SetWindowInfo,
                &SetWindowInfoRequest {
                    handle: w_n1,
                    offset: 8,
                    size: 8,
                    new_info: 0x0102_0304_0506_0708,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(decode_reply_fixed::<SetWindowInfoReply>(&set_i).old_info, 0);
        let get_i = env.windows.handle_get_window_info(&make_req(
            RequestCode::GetWindowInfo,
            &GetWindowInfoRequest {
                handle: w_n1,
                offset: 8,
                size: 8,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(
            decode_reply_fixed::<GetWindowInfoReply>(&get_i).info,
            0x0102_0304_0506_0708
        );
    }

    #[test]
    fn regions_visible_update_redraw_layered_and_properties() {
        let mut env = Env::new();
        let (top_win, _) = env.ensure_desktop_windows();
        env.set_pos(
            top_win,
            HWND_TOP,
            SWP_NOZORDER | SWP_SHOWWINDOW,
            Rectangle {
                left: 0,
                top: 0,
                right: 800,
                bottom: 600,
            },
        );

        let container = env.create_win(top_win, 0, WS_VISIBLE | WS_CLIPCHILDREN, 0);
        env.set_pos(
            container,
            HWND_TOP,
            0,
            Rectangle {
                left: 0,
                top: 0,
                right: 300,
                bottom: 300,
            },
        );

        let sib_top = env.create_win(container, 0, WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 0);
        let sib_bot = env.create_win(container, 0, WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 0);
        env.set_pos(
            sib_bot,
            HWND_TOP,
            0,
            Rectangle {
                left: 0,
                top: 0,
                right: 100,
                bottom: 100,
            },
        );
        env.set_pos(
            sib_top,
            HWND_TOP,
            0,
            Rectangle {
                left: 0,
                top: 0,
                right: 100,
                bottom: 100,
            },
        );

        // Give sib_top an L-shaped win_region covering top half + left half.
        let l_shape = Region::from_rect(Rectangle {
            left: 0,
            top: 0,
            right: 100,
            bottom: 50,
        })
        .union(&Region::from_rect(Rectangle {
            left: 0,
            top: 50,
            right: 50,
            bottom: 100,
        }));
        let (sr_rep, _) = env.windows.handle_set_window_region(&make_req(
            RequestCode::SetWindowRegion,
            &SetWindowRegionRequest {
                window: sib_top,
                redraw: 1,
                ..Default::default()
            },
            l_shape.to_bytes(),
            0,
        ));
        assert_eq!(sr_rep.error(), STATUS_SUCCESS);

        let gr_rep = env.windows.handle_get_window_region(&make_req(
            RequestCode::GetWindowRegion,
            &GetWindowRegionRequest {
                window: sib_top,
                surface: 0,
                ..Default::default()
            },
            Vec::new(),
            256,
        ));
        assert_eq!(gr_rep.error(), STATUS_SUCCESS);
        let gr_body: GetWindowRegionReply = decode_reply_fixed(&gr_rep);
        assert_eq!(gr_body.total_size, 32);

        // Visible region of sib_bot must ONLY be the exposed bottom-right quadrant [50,50,100,100].
        let vis_rep = env.windows.handle_get_visible_region(&make_req(
            RequestCode::GetVisibleRegion,
            &GetVisibleRegionRequest {
                window: sib_bot,
                flags: DCX_WINDOW,
                ..Default::default()
            },
            Vec::new(),
            256,
        ));
        assert_eq!(vis_rep.error(), STATUS_SUCCESS);
        let _vis_body: GetVisibleRegionReply = decode_reply_fixed(&vis_rep);
        assert_eq!(
            bytes_to_rects(&vis_rep.data),
            vec![Rectangle {
                left: 50,
                top: 50,
                right: 100,
                bottom: 100,
            }]
        );

        // Validate container + children first so we can observe exact RedrawWindow deltas.
        let (_, _) = env.windows.handle_redraw_window(
            env.tid,
            &env.winsta,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::RedrawWindow,
                &RedrawWindowRequest {
                    window: container,
                    flags: RDW_VALIDATE | RDW_NOFRAME | RDW_ALLCHILDREN,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );

        // Invalidate container with RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN -> +1 each (3 windows).
        let (rdw_rep, rdw_deltas) = env.windows.handle_redraw_window(
            env.tid,
            &env.winsta,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::RedrawWindow,
                &RedrawWindowRequest {
                    window: container,
                    flags: RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rdw_rep.error(), STATUS_SUCCESS);
        assert_eq!(rdw_deltas.iter().map(|d| d.delta).sum::<i32>(), 3);

        // Validate only sib_top -> -1 delta.
        let (_, val_deltas) = env.windows.handle_redraw_window(
            env.tid,
            &env.winsta,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::RedrawWindow,
                &RedrawWindowRequest {
                    window: sib_top,
                    flags: RDW_VALIDATE | RDW_NOFRAME,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(val_deltas.iter().map(|d| d.delta).sum::<i32>(), -1);

        // get_update_region on sib_bot returns UPDATE_ERASE | UPDATE_PAINT and clears its paint count (-1).
        let (upd_rep, upd_deltas) = env.windows.handle_get_update_region(&make_req(
            RequestCode::GetUpdateRegion,
            &GetUpdateRegionRequest {
                window: sib_bot,
                from_child: 0,
                flags: UPDATE_NONCLIENT | UPDATE_ERASE | UPDATE_PAINT,
                ..Default::default()
            },
            Vec::new(),
            256,
        ));
        assert_eq!(upd_rep.error(), STATUS_SUCCESS);
        let upd_body: GetUpdateRegionReply = decode_reply_fixed(&upd_rep);
        assert_ne!(upd_body.flags & UPDATE_PAINT, 0);
        assert_ne!(upd_body.flags & UPDATE_ERASE, 0);
        assert_eq!(upd_deltas.iter().map(|d| d.delta).sum::<i32>(), -1);

        // Layered info round-trip.
        let layered = env.create_win(top_win, 0, WS_VISIBLE, WS_EX_LAYERED);
        let (sl_rep, _) = env.windows.handle_set_window_layered_info(&make_req(
            RequestCode::SetWindowLayeredInfo,
            &SetWindowLayeredInfoRequest {
                handle: layered,
                color_key: 0x00FF_00FF,
                alpha: 128,
                flags: LWA_COLORKEY | LWA_ALPHA,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(sl_rep.error(), STATUS_SUCCESS);
        let gl_rep = env.windows.handle_get_window_layered_info(&make_req(
            RequestCode::GetWindowLayeredInfo,
            &GetWindowLayeredInfoRequest {
                handle: layered,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        let gl: GetWindowLayeredInfoReply = decode_reply_fixed(&gl_rep);
        assert_eq!(gl.color_key, 0x00FF_00FF);
        assert_eq!(gl.alpha, 128);
        assert_eq!(gl.flags, LWA_COLORKEY | LWA_ALPHA);

        // Window text round-trip.
        let st_rep = env.windows.handle_set_window_text(&make_req(
            RequestCode::SetWindowText,
            &SetWindowTextRequest {
                handle: layered,
                ..Default::default()
            },
            utf16_bytes("Dolphin"),
            0,
        ));
        assert_eq!(st_rep.error(), STATUS_SUCCESS);
        let gt_rep = env.windows.handle_get_window_text(&make_req(
            RequestCode::GetWindowText,
            &GetWindowTextRequest {
                handle: layered,
                ..Default::default()
            },
            Vec::new(),
            64,
        ));
        assert_eq!(decode_reply_fixed::<GetWindowTextReply>(&gt_rep).length, 7);
        assert_eq!(gt_rep.data, utf16_bytes("Dolphin"));

        // Window properties: set string + atom, get, list, remove.
        let sp_str = env.windows.handle_set_window_property(
            &mut env.atoms,
            &make_req(
                RequestCode::SetWindowProperty,
                &SetWindowPropertyRequest {
                    window: layered,
                    data: 0xCAFE_BABE,
                    atom: 0,
                    ..Default::default()
                },
                utf16_bytes("MyProp"),
                0,
            ),
        );
        assert_eq!(sp_str.error(), STATUS_SUCCESS);
        let sp_atom = env.windows.handle_set_window_property(
            &mut env.atoms,
            &make_req(
                RequestCode::SetWindowProperty,
                &SetWindowPropertyRequest {
                    window: layered,
                    data: 42,
                    atom: 0xC123,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(sp_atom.error(), STATUS_SUCCESS);

        let gp_str = env.windows.handle_get_window_property(
            &env.atoms,
            &make_req(
                RequestCode::GetWindowProperty,
                &GetWindowPropertyRequest {
                    window: layered,
                    atom: 0,
                    ..Default::default()
                },
                utf16_bytes("MyProp"),
                0,
            ),
        );
        assert_eq!(
            decode_reply_fixed::<GetWindowPropertyReply>(&gp_str).data,
            0xCAFE_BABE
        );

        let list_props = env.windows.handle_get_window_properties(&make_req(
            RequestCode::GetWindowProperties,
            &GetWindowPropertiesRequest {
                window: layered,
                ..Default::default()
            },
            Vec::new(),
            256,
        ));
        assert_eq!(
            decode_reply_fixed::<GetWindowPropertiesReply>(&list_props).total,
            2
        );
        assert_eq!(list_props.data.len(), 32);

        let rem = env.windows.handle_remove_window_property(
            &mut env.atoms,
            &make_req(
                RequestCode::RemoveWindowProperty,
                &RemoveWindowPropertyRequest {
                    window: layered,
                    atom: 0,
                    ..Default::default()
                },
                utf16_bytes("MyProp"),
                0,
            ),
        );
        assert_eq!(
            decode_reply_fixed::<RemoveWindowPropertyReply>(&rem).data,
            0xCAFE_BABE
        );
        assert!(env.atoms.global.find_atom(&utf16_vec("MyProp")).is_err());
    }

    #[test]
    fn hit_test_and_recursive_destroy_cleanup() {
        let mut env = Env::new();
        let (top_win, _) = env.ensure_desktop_windows();
        env.set_pos(
            top_win,
            HWND_TOP,
            SWP_NOZORDER | SWP_SHOWWINDOW,
            Rectangle {
                left: 0,
                top: 0,
                right: 640,
                bottom: 480,
            },
        );

        let parent = env.create_win(top_win, 0, WS_VISIBLE | WS_CLIPCHILDREN, 0);
        env.set_pos(
            parent,
            HWND_TOP,
            0,
            Rectangle {
                left: 0,
                top: 0,
                right: 200,
                bottom: 200,
            },
        );

        let child_hole = env.create_win(parent, 0, WS_CHILD | WS_VISIBLE, 0);
        env.set_pos(
            child_hole,
            HWND_TOP,
            0,
            Rectangle {
                left: 0,
                top: 0,
                right: 100,
                bottom: 100,
            },
        );
        // Set L-shaped win_region leaving bottom-right [50,50,100,100] as a hole.
        let l_shape = Region::from_rect(Rectangle {
            left: 0,
            top: 0,
            right: 100,
            bottom: 50,
        })
        .union(&Region::from_rect(Rectangle {
            left: 0,
            top: 50,
            right: 50,
            bottom: 100,
        }));
        let _ = env.windows.handle_set_window_region(&make_req(
            RequestCode::SetWindowRegion,
            &SetWindowRegionRequest {
                window: child_hole,
                redraw: 0,
                ..Default::default()
            },
            l_shape.to_bytes(),
            0,
        ));

        let child_hidden = env.create_win(parent, 0, WS_CHILD, 0);
        env.set_pos(
            child_hidden,
            HWND_TOP,
            0,
            Rectangle {
                left: 0,
                top: 0,
                right: 100,
                bottom: 100,
            },
        );

        // Point (20, 20) hits child_hole then parent (not hidden child).
        let hit_solid = env.windows.handle_get_window_children_from_point(&make_req(
            RequestCode::GetWindowChildrenFromPoint,
            &GetWindowChildrenFromPointRequest {
                parent,
                x: 20,
                y: 20,
                dpi: 96,
                ..Default::default()
            },
            Vec::new(),
            128,
        ));
        assert_eq!(
            decode_reply_fixed::<GetWindowChildrenFromPointReply>(&hit_solid).count,
            2
        );
        assert_eq!(bytes_to_u32s(&hit_solid.data), vec![child_hole, parent]);

        // Point (75, 75) falls through child_hole's region hole -> only parent.
        let hit_hole = env.windows.handle_get_window_children_from_point(&make_req(
            RequestCode::GetWindowChildrenFromPoint,
            &GetWindowChildrenFromPointRequest {
                parent,
                x: 75,
                y: 75,
                dpi: 96,
                ..Default::default()
            },
            Vec::new(),
            128,
        ));
        assert_eq!(
            decode_reply_fixed::<GetWindowChildrenFromPointReply>(&hit_hole).count,
            1
        );
        assert_eq!(bytes_to_u32s(&hit_hole.data), vec![parent]);

        // Validate parent + children first so RDW_INVALIDATE emits exact +2 deltas.
        let _ = env.windows.handle_redraw_window(
            env.tid,
            &env.winsta,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::RedrawWindow,
                &RedrawWindowRequest {
                    window: parent,
                    flags: RDW_VALIDATE | RDW_NOFRAME | RDW_ALLCHILDREN,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );

        // Invalidate parent and visible child_hole, then recursively destroy parent.
        let (_, inv_deltas) = env.windows.handle_redraw_window(
            env.tid,
            &env.winsta,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::RedrawWindow,
                &RedrawWindowRequest {
                    window: parent,
                    flags: RDW_INVALIDATE | RDW_ALLCHILDREN,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(inv_deltas.iter().map(|d| d.delta).sum::<i32>(), 2);

        let (del_rep, destroyed, del_deltas) = env.windows.handle_destroy_window(
            env.tid,
            &mut env.winsta,
            &mut env.classes,
            &mut env.user_handles,
            &mut env.sess,
            &mut env.threads,
            &mut env.atoms,
            &make_req(
                RequestCode::DestroyWindow,
                &DestroyWindowRequest {
                    handle: parent,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(del_rep.error(), STATUS_SUCCESS);
        let destroyed_handles: Vec<u32> = destroyed.iter().map(|d| d.handle).collect();
        assert!(destroyed_handles.contains(&parent));
        assert!(destroyed_handles.contains(&child_hole));
        assert!(destroyed_handles.contains(&child_hidden));
        assert_eq!(destroyed.len(), 3);
        assert_eq!(del_deltas.iter().map(|d| d.delta).sum::<i32>(), -2);

        assert_eq!(env.user_handles.get(parent), None);
        assert_eq!(env.user_handles.get(child_hole), None);
        assert_eq!(env.user_handles.get(child_hidden), None);
        assert_eq!(env.threads.get(env.tid).unwrap().desktop_users, 0);
    }

    #[test]
    fn shell_class_windows_owner_init_zorder_and_repaint_helpers() {
        let mut env = Env::new();
        let (top_win, _) = env.ensure_desktop_windows();
        let full = Rectangle {
            left: 0,
            top: 0,
            right: 800,
            bottom: 600,
        };
        env.set_pos(top_win, HWND_TOP, SWP_NOZORDER | SWP_SHOWWINDOW, full);

        let w1 = env.create_win(top_win, 0, WS_VISIBLE, 0);
        let w2 = env.create_win(top_win, 0, WS_VISIBLE, 0);
        let r = Rectangle {
            left: 10,
            top: 10,
            right: 210,
            bottom: 210,
        };
        env.set_pos(w1, HWND_TOP, 0, r);
        env.set_pos(w2, HWND_TOP, 0, r);
        assert_eq!(env.windows.window_from_point(env.desktop_id, 50, 50), w2);

        // update_window_zorder promotes w1 above obscuring w2.
        let uz_rep = env.windows.handle_update_window_zorder(&make_req(
            RequestCode::UpdateWindowZorder,
            &UpdateWindowZorderRequest {
                window: w1,
                rect: Rectangle {
                    left: 20,
                    top: 20,
                    right: 60,
                    bottom: 60,
                },
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(uz_rep.error(), STATUS_SUCCESS);
        assert_eq!(env.windows.window_from_point(env.desktop_id, 50, 50), w1);

        // get_class_windows filters by class atom.
        let cw_rep = env.windows.handle_get_class_windows(
            env.tid,
            &env.winsta,
            &env.classes,
            &env.threads,
            &env.store,
            &env.atoms,
            &make_req(
                RequestCode::GetClassWindows,
                &GetClassWindowsRequest {
                    parent: top_win,
                    child: 0,
                    atom: env.normal_atom,
                    ..Default::default()
                },
                Vec::new(),
                64,
            ),
        );
        assert_eq!(cw_rep.error(), STATUS_SUCCESS);
        assert_eq!(bytes_to_u32s(&cw_rep.data), vec![w1, w2]);

        // set_window_owner rejects circular ownership.
        let owner_ok = env.windows.handle_set_window_owner(&make_req(
            RequestCode::SetWindowOwner,
            &SetWindowOwnerRequest {
                handle: w2,
                owner: w1,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(owner_ok.error(), STATUS_SUCCESS);
        assert_eq!(
            decode_reply_fixed::<SetWindowOwnerReply>(&owner_ok).full_owner,
            w1
        );
        let owner_cycle = env.windows.handle_set_window_owner(&make_req(
            RequestCode::SetWindowOwner,
            &SetWindowOwnerRequest {
                handle: w1,
                owner: w2,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(owner_cycle.error(), STATUS_INVALID_PARAMETER);

        // init_window_info sets style, ex_style, is_unicode.
        let init_rep = env.windows.handle_init_window_info(&make_req(
            RequestCode::InitWindowInfo,
            &InitWindowInfoRequest {
                handle: w1,
                style: WS_VISIBLE | WS_DISABLED,
                ex_style: WS_EX_LAYERED,
                is_unicode: 0,
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(init_rep.error(), STATUS_SUCCESS);
        let w1_id = env.windows.window_from_handle(w1).unwrap();
        assert!(env.windows.window_is_disabled(w1_id));
        assert!(env.windows.window_is_visible(w1_id));

        // set_desktop_shell_windows sets once and denies overwrite until cleared.
        let sh1 = env.windows.handle_set_desktop_shell_windows(
            env.tid,
            &mut env.winsta,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::SetDesktopShellWindows,
                &SetDesktopShellWindowsRequest {
                    flags: SET_DESKTOP_SHELL_WINDOWS,
                    shell_window: w1,
                    shell_listview: w2,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(sh1.error(), STATUS_SUCCESS);
        let sh_deny = env.windows.handle_set_desktop_shell_windows(
            env.tid,
            &mut env.winsta,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::SetDesktopShellWindows,
                &SetDesktopShellWindowsRequest {
                    flags: SET_DESKTOP_SHELL_WINDOWS,
                    shell_window: w2,
                    shell_listview: 0,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(sh_deny.error(), STATUS_ACCESS_DENIED);

        // find_window_to_repaint finds invalidated w1 and clears PAINT_INTERNAL.
        let _ = env.windows.handle_redraw_window(
            env.tid,
            &env.winsta,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::RedrawWindow,
                &RedrawWindowRequest {
                    window: w1,
                    flags: RDW_INTERNALPAINT,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(env.windows.find_window_to_repaint(env.tid, 0), w1);

        // destroy_thread_windows cleans up all remaining windows for tid and clears shell slots.
        let (destroyed, _deltas) = env.windows.destroy_thread_windows(
            env.tid,
            &mut env.winsta,
            &mut env.classes,
            &mut env.user_handles,
            &mut env.sess,
            &mut env.threads,
            &mut env.atoms,
        );
        assert_eq!(destroyed.len(), 2);
        let desk = env.winsta.get_desktop(env.desktop_id).unwrap();
        assert_eq!(desk.shell_window, 0);
        assert_eq!(desk.shell_listview, 0);
        assert_eq!(env.threads.get(env.tid).unwrap().desktop_users, 0);
    }

    #[test]
    fn destroy_parent_orphans_unlinked_and_cross_thread_children_without_aliasing() {
        let mut env = Env::new();
        let (top_win, _) = env.ensure_desktop_windows();
        let full = Rectangle {
            left: 0,
            top: 0,
            right: 800,
            bottom: 600,
        };
        env.set_pos(top_win, HWND_TOP, SWP_NOZORDER | SWP_SHOWWINDOW, full);

        // Create a second thread on the same desktop for a cross-thread child.
        let mut sync = SyncEngine::detect(0, true, true);
        let (tid2, _) = env
            .threads
            .create_bootstrap_thread(
                &mut env.procs,
                &mut env.store,
                &mut sync,
                env.pid,
                None,
                false,
                false,
                false,
            )
            .expect("create second thread");
        let desk_obj = env.winsta.get_desktop(env.desktop_id).unwrap().obj;
        let desk_h = env
            .procs
            .get_mut(env.pid)
            .unwrap()
            .handles
            .alloc(desk_obj, 0x000F_01FF, 0)
            .expect("desk handle");
        env.store.grab(desk_obj);
        let set_d2 = env.winsta.handle_set_thread_desktop(
            &mut env.procs,
            &mut env.threads,
            &env.store,
            tid2,
            &make_req(
                RequestCode::SetThreadDesktop,
                &SetThreadDesktopRequest {
                    handle: desk_h,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(set_d2.error(), STATUS_SUCCESS);

        let parent = env.create_win(top_win, 0, WS_VISIBLE | WS_CLIPCHILDREN, 0);
        let parent_id = env.windows.window_from_handle(parent).unwrap();
        // Unlinked child (never passed to set_window_pos).
        let unlinked_child = env.create_win(parent, 0, WS_CHILD | WS_VISIBLE, 0);
        // Cross-thread linked child owned by tid2.
        let xthread_rep = env.windows.handle_create_window(
            tid2,
            env.pid,
            &mut env.winsta,
            &mut env.classes,
            &mut env.user_handles,
            &mut env.sess,
            &mut env.mappings,
            &mut env.threads,
            &env.store,
            &env.atoms,
            &make_req(
                RequestCode::CreateWindow,
                &CreateWindowRequest {
                    parent,
                    atom: env.normal_atom,
                    class_instance: 0x0040_0000,
                    instance: 0x0040_0000,
                    dpi_context: NTUSER_DPI_PER_MONITOR_AWARE,
                    style: WS_CHILD | WS_VISIBLE,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(xthread_rep.error(), STATUS_SUCCESS);
        let xthread_child = decode_reply_fixed::<CreateWindowReply>(&xthread_rep).handle;
        env.set_pos(parent, HWND_TOP, 0, full);
        env.set_pos(
            xthread_child,
            HWND_TOP,
            0,
            Rectangle {
                left: 0,
                top: 0,
                right: 100,
                bottom: 100,
            },
        );

        // Destroy parent: unlinked_child (same-thread) and xthread_child (other thread) survive
        // and must be orphaned with parent = None before parent_id is recycled.
        let (del_rep, destroyed, _) = env.windows.handle_destroy_window(
            env.tid,
            &mut env.winsta,
            &mut env.classes,
            &mut env.user_handles,
            &mut env.sess,
            &mut env.threads,
            &mut env.atoms,
            &make_req(
                RequestCode::DestroyWindow,
                &DestroyWindowRequest {
                    handle: parent,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(del_rep.error(), STATUS_SUCCESS);
        assert_eq!(destroyed.len(), 1);
        assert_eq!(destroyed[0].handle, parent);

        // Create a new window that reuses parent's freed WindowId slot.
        let replacement = env.create_win(top_win, 0, WS_VISIBLE, 0);
        let replacement_id = env.windows.window_from_handle(replacement).unwrap();
        assert_eq!(replacement_id, parent_id);

        for survivor in [unlinked_child, xthread_child] {
            let sid = env.windows.window_from_handle(survivor).unwrap();
            assert!(!env.windows.is_desktop_window(sid));
            assert!(env.windows.is_orphan_window(sid));
            assert!(!env.windows.is_child_window(replacement, survivor));
            assert!(!env.windows.window_is_visible(sid));
            let parents_rep = env.windows.handle_get_window_parents(&make_req(
                RequestCode::GetWindowParents,
                &GetWindowParentsRequest {
                    handle: survivor,
                    ..Default::default()
                },
                Vec::new(),
                64,
            ));
            assert_eq!(parents_rep.error(), STATUS_SUCCESS);
            assert_eq!(
                decode_reply_fixed::<GetWindowParentsReply>(&parents_rep).count,
                0
            );
            assert!(parents_rep.data.is_empty());
        }
    }

    #[test]
    fn map_point_raw_to_virt_large_coords_and_desktop_readobjects_check() {
        let mut env = Env::new();
        let (top_win, _) = env.ensure_desktop_windows();
        let desk = env.winsta.get_desktop(env.desktop_id).unwrap();
        let ws = env.winsta.get_winstation_mut(desk.winstation).unwrap();
        ws.monitors.push(crate::protocol::MonitorInfo {
            raw: Rectangle {
                left: i32::MIN / 2,
                top: i32::MIN / 2,
                right: i32::MAX / 2,
                bottom: i32::MAX / 2,
            },
            virt: Rectangle {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 1080,
            },
            flags: 0,
            dpi: 96,
        });
        let mut x = i32::MAX;
        let mut y = i32::MIN;
        env.windows
            .map_point_raw_to_virt(&env.winsta, env.desktop_id, &mut x, &mut y);
        // Must not overflow or panic; result stays in valid i32 range.
        assert!(x >= 1920);
        assert!(y <= 0);

        // Also exercise shallow_window_from_point with extreme coordinates.
        let _ = env
            .windows
            .shallow_window_from_point(&env.winsta, env.desktop_id, i32::MAX, i32::MIN);
        assert_eq!(top_win, env.windows.top_window(env.desktop_id));

        // get_window_list must deny a desktop handle lacking DESKTOP_READOBJECTS.
        let desk_obj = env.winsta.get_desktop(env.desktop_id).unwrap().obj;
        env.store.grab(desk_obj);
        let limited_desk_h = env
            .procs
            .get_mut(env.pid)
            .unwrap()
            .handles
            .alloc(desk_obj, 0, 0)
            .expect("limited desk handle");
        let denied = env.windows.handle_get_window_list(
            env.tid,
            env.pid,
            &env.procs,
            &env.winsta,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::GetWindowList,
                &GetWindowListRequest {
                    desktop: limited_desk_h,
                    ..Default::default()
                },
                Vec::new(),
                64,
            ),
        );
        assert_eq!(denied.error(), STATUS_ACCESS_DENIED);

        // Handle with DESKTOP_READOBJECTS succeeds.
        env.store.grab(desk_obj);
        let read_desk_h = env
            .procs
            .get_mut(env.pid)
            .unwrap()
            .handles
            .alloc(desk_obj, DESKTOP_READOBJECTS, 0)
            .expect("read desk handle");
        let ok = env.windows.handle_get_window_list(
            env.tid,
            env.pid,
            &env.procs,
            &env.winsta,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::GetWindowList,
                &GetWindowListRequest {
                    desktop: read_desk_h,
                    ..Default::default()
                },
                Vec::new(),
                64,
            ),
        );
        assert_eq!(ok.error(), STATUS_SUCCESS);
    }
}
