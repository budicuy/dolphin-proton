use std::collections::{HashMap, HashSet, VecDeque};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::protocol::{
    AcceptHardwareMessageRequest, AttachThreadInputRequest, CallbackMsgData, GetKeyStateReply,
    GetKeyStateRequest, GetMessageReply, GetMessageReplyReply, GetMessageReplyRequest,
    GetMessageRequest, GetMsgQueueHandleReply, GetMsgQueueReply, GetQueueStatusReply,
    GetQueueStatusRequest, GetRawinputBufferReply, GetRawinputBufferRequest, GetThreadInputReply,
    GetThreadInputRequest, HardwareMsgData, HwMsgSource, IMAGE_FILE_MACHINE_AMD64,
    IsWindowHungReply, IsWindowHungRequest, KillWinTimerRequest, ObjLocator,
    PostQuitMessageRequest, RawReply, RawRequest, Rawinput, Rectangle, RegisterHotkeyReply,
    RegisterHotkeyRequest, ReplyMessageRequest, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW,
    STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_PENDING,
    STATUS_SUCCESS, STATUS_TIMEOUT, SYNCHRONIZE, SendHardwareMessageReply,
    SendHardwareMessageRequest, SendMessageRequest, SetActiveWindowReply, SetActiveWindowRequest,
    SetCaptureWindowReply, SetCaptureWindowRequest, SetCaretInfoReply, SetCaretInfoRequest,
    SetCaretWindowReply, SetCaretWindowRequest, SetCursorReply, SetCursorRequest,
    SetFocusWindowReply, SetFocusWindowRequest, SetForegroundWindowReply,
    SetForegroundWindowRequest, SetKeyStateRequest, SetKeyboardRepeatReply,
    SetKeyboardRepeatRequest, SetQueueFdRequest, SetQueueMaskReply, SetQueueMaskRequest,
    SetUserInputTimeReply, SetUserInputTimeRequest, SetWinTimerReply, SetWinTimerRequest,
    TrackMouseFromPointerReply, TrackMouseFromPointerRequest, UnregisterHotkeyReply,
    UnregisterHotkeyRequest, WineventMsgData, decode_req, encode_reply,
};
use crate::standalone::class::win32_error_status;
use crate::standalone::fd::{FdCore, fd_id_from_obj};
use crate::standalone::hook::{HookCountUpdate, WinEventPost};
use crate::standalone::mapping::{MappingEngine, SessionShm, SharedObjRef};
use crate::standalone::object::{ObjectId, ObjectKind, ObjectStore};
use crate::standalone::process::{ProcessTable, RawinputDevice};
use crate::standalone::select::{
    SelectEngine, WaitWakeup, clock_monotonic_ns, clock_realtime_ns, timeout_to_deadline_ns,
};
use crate::standalone::shm::{DesktopShm, InputShm, QueueShm, read_shm_struct, write_shm_struct};
use crate::standalone::sync::{InprocSyncHandle, SyncEngine};
use crate::standalone::thread::ThreadTable;
use crate::standalone::user::UserHandleTable;
use crate::standalone::window::{DestroyedWindow, PaintCountDelta, WindowEngine};
use crate::standalone::winstation::{DesktopId, WinStaEngine};

/// Converts Wine `timeout_t` used by `send_message` (`server/queue.c:alloc_message_result` ->
/// `add_timeout_user`, `server/request.c`):
/// - `TIMEOUT_INFINITE` (`i64::MAX`) returns `None`.
/// - `0` returns `Some(now_mono_ns)` (immediate timeout).
/// - `< 0` is a **relative** timeout in 100ns ticks (`now_mono_ns + (-timeout) * 100`).
/// - `> 0` is an absolute UTC FILETIME timestamp in 100ns ticks since 1601-01-01.
fn send_message_timeout_to_deadline_ns(
    timeout: i64,
    now_mono_ns: i64,
    now_real_ns: i64,
) -> Option<i64> {
    if timeout == crate::protocol::TIMEOUT_INFINITE {
        return None;
    }
    if timeout < 0 {
        let delta_ns = (-(timeout as i128)).saturating_mul(100);
        let deadline = (now_mono_ns as i128).saturating_add(delta_ns);
        return Some(deadline.clamp(i64::MIN as i128, i64::MAX as i128) as i64);
    }
    timeout_to_deadline_ns(timeout, now_mono_ns, now_real_ns)
}

// Exact Wine v932 constants (`server/queue.c`, `include/wine/server_protocol.h`, `include/winuser.h`, `include/winuser.rh`, `include/ntuser.h`).
pub const QS_KEY: u32 = 0x0001;
pub const QS_MOUSEMOVE: u32 = 0x0002;
pub const QS_MOUSEBUTTON: u32 = 0x0004;
pub const QS_MOUSE: u32 = QS_MOUSEMOVE | QS_MOUSEBUTTON;
pub const QS_POSTMESSAGE: u32 = 0x0008;
pub const QS_TIMER: u32 = 0x0010;
pub const QS_PAINT: u32 = 0x0020;
pub const QS_SENDMESSAGE: u32 = 0x0040;
pub const QS_HOTKEY: u32 = 0x0080;
pub const QS_ALLPOSTMESSAGE: u32 = 0x0100;
pub const QS_RAWINPUT: u32 = 0x0400;
pub const QS_TOUCH: u32 = 0x0800;
pub const QS_POINTER: u32 = 0x1000;
pub const QS_INPUT: u32 = QS_MOUSE | QS_KEY | QS_RAWINPUT | QS_TOUCH | QS_POINTER;
pub const QS_ALLEVENTS: u32 = QS_INPUT | QS_POSTMESSAGE | QS_TIMER | QS_PAINT | QS_HOTKEY;
pub const QS_ALLINPUT: u32 = QS_ALLEVENTS | QS_SENDMESSAGE;
pub const QS_SMRESULT: u32 = 0x8000;
pub const QS_HARDWARE: u32 = 0x4000_0000;
pub const QS_DRIVER: u32 = 0x8000_0000;
pub const QS_INTERNAL: u32 = QS_DRIVER | QS_HARDWARE;

pub const PM_NOREMOVE: u32 = 0x0000;
pub const PM_REMOVE: u32 = 0x0001;

// `enum message_type` (`include/wine/server_protocol.h:3146`).
pub const MSG_ASCII: i32 = 0;
pub const MSG_UNICODE: i32 = 1;
pub const MSG_NOTIFY: i32 = 2;
pub const MSG_CALLBACK: i32 = 3;
pub const MSG_CALLBACK_RESULT: i32 = 4;
pub const MSG_OTHER_PROCESS: i32 = 5;
pub const MSG_POSTED: i32 = 6;
pub const MSG_HARDWARE: i32 = 7;
pub const MSG_WINEVENT: i32 = 8;
pub const MSG_HOOK_LL: i32 = 9;

pub const SEND_MSG_ABORT_IF_HUNG: i32 = 0x01;
pub const SEND_HWMSG_INJECTED: u32 = 0x01;
pub const SEND_HWMSG_NO_RAW: u32 = 0x02;
pub const SEND_HWMSG_NO_MSG: u32 = 0x04;

pub const INPUT_MOUSE: i32 = 0;
pub const INPUT_KEYBOARD: i32 = 1;
pub const INPUT_HARDWARE: i32 = 2;

pub const RIM_INPUT: u32 = 0;
pub const RIM_INPUTSINK: u32 = 1;
pub const RIM_TYPEMOUSE: i32 = 0;
pub const RIM_TYPEKEYBOARD: i32 = 1;
pub const RIM_TYPEHID: i32 = 2;

pub const RIDEV_REMOVE: u32 = 0x0000_0001;
pub const RIDEV_NOLEGACY: u32 = 0x0000_0030;
pub const RIDEV_INPUTSINK: u32 = 0x0000_0100;
pub const RIDEV_DEVNOTIFY: u32 = 0x0000_2000;

pub const HID_USAGE_PAGE_GENERIC: u16 = 0x01;
pub const HID_USAGE_GENERIC_MOUSE: u16 = 0x02;
pub const HID_USAGE_GENERIC_GAMEPAD: u16 = 0x05;
pub const HID_USAGE_GENERIC_KEYBOARD: u16 = 0x06;

pub const IMDT_UNAVAILABLE: u32 = 0x00;
pub const IMDT_KEYBOARD: u32 = 0x01;
pub const IMDT_MOUSE: u32 = 0x02;
pub const IMO_HARDWARE: u32 = 0x01;
pub const IMO_INJECTED: u32 = 0x02;

pub const WM_PAINT: u32 = 0x000F;
pub const WM_QUIT: u32 = 0x0012;
pub const WM_NCMOUSEMOVE: u32 = 0x00A0;
pub const WM_NCMOUSEFIRST: u32 = WM_NCMOUSEMOVE;
pub const WM_NCMOUSELAST: u32 = WM_NCMOUSEFIRST + (WM_MOUSELAST - WM_MOUSEFIRST);
pub const WM_INPUT_DEVICE_CHANGE: u32 = 0x00FE;
pub const WM_INPUT: u32 = 0x00FF;
pub const WM_KEYFIRST: u32 = 0x0100;
pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_KEYUP: u32 = 0x0101;
pub const WM_SYSKEYDOWN: u32 = 0x0104;
pub const WM_SYSKEYUP: u32 = 0x0105;
pub const WM_UNICHAR: u32 = 0x0109;
pub const WM_KEYLAST: u32 = WM_UNICHAR;
pub const WM_TIMER: u32 = 0x0113;
pub const WM_MOUSEFIRST: u32 = 0x0200;
pub const WM_MOUSEMOVE: u32 = 0x0200;
pub const WM_LBUTTONDOWN: u32 = 0x0201;
pub const WM_LBUTTONUP: u32 = 0x0202;
pub const WM_LBUTTONDBLCLK: u32 = 0x0203;
pub const WM_RBUTTONDOWN: u32 = 0x0204;
pub const WM_RBUTTONUP: u32 = 0x0205;
pub const WM_RBUTTONDBLCLK: u32 = 0x0206;
pub const WM_MBUTTONDOWN: u32 = 0x0207;
pub const WM_MBUTTONUP: u32 = 0x0208;
pub const WM_MBUTTONDBLCLK: u32 = 0x0209;
pub const WM_MOUSEWHEEL: u32 = 0x020A;
pub const WM_XBUTTONDOWN: u32 = 0x020B;
pub const WM_XBUTTONUP: u32 = 0x020C;
pub const WM_XBUTTONDBLCLK: u32 = 0x020D;
pub const WM_MOUSEHWHEEL: u32 = 0x020E;
pub const WM_MOUSELAST: u32 = WM_MOUSEHWHEEL;
pub const WM_POINTERUPDATE: u32 = 0x0245;
pub const WM_POINTERDOWN: u32 = 0x0246;
pub const WM_POINTERUP: u32 = 0x0247;
pub const WM_POINTERLEAVE: u32 = 0x024A;
pub const WM_HOTKEY: u32 = 0x0312;
pub const WM_WINE_FIRST_DRIVER_MSG: u32 = 0x8000_1000;
pub const WM_WINE_LAST_DRIVER_MSG: u32 = 0x8000_1FFF;

pub const CAPTURE_MENU: u32 = 0x01;
pub const CAPTURE_MOVESIZE: u32 = 0x02;

pub const SET_CARET_POS: u32 = 0x01;
pub const SET_CARET_HIDE: u32 = 0x02;
pub const SET_CARET_STATE: u32 = 0x04;
pub const CARET_STATE_OFF: i32 = 0;
pub const CARET_STATE_ON: i32 = 1;
pub const CARET_STATE_TOGGLE: i32 = 2;
pub const CARET_STATE_ON_IF_MOVED: i32 = 3;

pub const SET_CURSOR_HANDLE: u32 = 0x01;
pub const SET_CURSOR_COUNT: u32 = 0x02;
pub const SET_CURSOR_POS: u32 = 0x04;
pub const SET_CURSOR_CLIP: u32 = 0x08;
pub const SET_CURSOR_NOCLIP: u32 = 0x10;
pub const SET_CURSOR_FSCLIP: u32 = 0x20;

pub const MOD_ALT: u32 = 0x0001;
pub const MOD_CONTROL: u32 = 0x0002;
pub const MOD_SHIFT: u32 = 0x0004;
pub const MOD_WIN: u32 = 0x0008;

pub const KEYEVENTF_EXTENDEDKEY: u32 = 0x0001;
pub const KEYEVENTF_KEYUP: u32 = 0x0002;
pub const KEYEVENTF_UNICODE: u32 = 0x0004;

pub const MOUSEEVENTF_MOVE: u32 = 0x0001;
pub const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
pub const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
pub const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;
pub const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;
pub const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;
pub const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;
pub const MOUSEEVENTF_XDOWN: u32 = 0x0080;
pub const MOUSEEVENTF_XUP: u32 = 0x0100;
pub const MOUSEEVENTF_WHEEL: u32 = 0x0800;
pub const MOUSEEVENTF_HWHEEL: u32 = 0x1000;
pub const MOUSEEVENTF_MOVE_NOCOALESCE: u32 = 0x2000;
pub const MOUSEEVENTF_VIRTUALDESK: u32 = 0x4000;
pub const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;

pub const LLMHF_INJECTED: u32 = 0x0000_0001;
pub const LLKHF_INJECTED: u32 = 0x0000_0010;

pub const VK_LBUTTON: usize = 0x01;
pub const VK_RBUTTON: usize = 0x02;
pub const VK_MBUTTON: usize = 0x04;
pub const VK_XBUTTON1: usize = 0x05;
pub const VK_XBUTTON2: usize = 0x06;
pub const VK_SHIFT: usize = 0x10;
pub const VK_CONTROL: usize = 0x11;
pub const VK_MENU: usize = 0x12;
pub const VK_CAPITAL: usize = 0x14;
pub const VK_LWIN: usize = 0x5B;
pub const VK_RWIN: usize = 0x5C;
pub const VK_NUMLOCK: usize = 0x90;
pub const VK_SCROLL: usize = 0x91;
pub const VK_LSHIFT: usize = 0xA0;
pub const VK_RSHIFT: usize = 0xA1;
pub const VK_LCONTROL: usize = 0xA2;
pub const VK_RCONTROL: usize = 0xA3;
pub const VK_LMENU: usize = 0xA4;
pub const VK_RMENU: usize = 0xA5;
pub const VK_PACKET: u16 = 0xE7;

pub const MK_LBUTTON: u64 = 0x0001;
pub const MK_RBUTTON: u64 = 0x0002;
pub const MK_SHIFT: u64 = 0x0004;
pub const MK_CONTROL: u64 = 0x0008;
pub const MK_MBUTTON: u64 = 0x0010;
pub const MK_XBUTTON1: u64 = 0x0020;
pub const MK_XBUTTON2: u64 = 0x0040;

pub const KF_EXTENDED: u64 = 0x0100;
pub const KF_ALTDOWN: u64 = 0x2000;
pub const KF_REPEAT: u64 = 0x4000;
pub const KF_UP: u64 = 0x8000;

pub const ERROR_NO_MORE_USER_HANDLES: u32 = 1158;
pub const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
pub const ERROR_INVALID_CURSOR_HANDLE: u32 = 1402;
pub const ERROR_WINDOW_OF_OTHER_THREAD: u32 = 1408;
pub const ERROR_HOTKEY_ALREADY_REGISTERED: u32 = 1409;
pub const ERROR_HOTKEY_NOT_REGISTERED: u32 = 1419;

const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;
const GENERIC_ALL: u32 = 0x1000_0000;

pub const RAWINPUTHEADER_SIZE_64: u32 = 24;
pub const RAWINPUTHEADER_SIZE_32: u32 = 16;
pub const RAWHID_HEADER_SIZE: usize = 8;
pub const RAWMOUSE_SIZE: usize = 24;
pub const RAWKEYBOARD_SIZE: usize = 16;

pub const WINE_MOUSE_HANDLE: u32 = 1;
pub const WINE_KEYBOARD_HANDLE: u32 = 2;

pub const CURSOR_HISTORY_LEN: usize = 64;
const SEND_MESSAGE: usize = 0;
const POST_MESSAGE: usize = 1;
const NB_MSG_KINDS: usize = 2;

const HUNG_TIMEOUT_NS: i64 = 5_000_000_000;

/// Wire layout matching Wine C `struct cursor_pos` (`include/wine/server_protocol.h:878`).
#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct CursorPos {
    pub x: i32,
    pub y: i32,
    pub time: u32,
    pub __pad: i32,
    pub info: u64,
}
const _: () = assert!(size_of::<CursorPos>() == 24);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum QueueEpollOp {
    Add { tid: u32, fd: RawFd },
    Mod { tid: u32, fd: RawFd },
    Del { fd: RawFd },
}

struct Message {
    msg_type: i32,
    win: u32,
    msg: u32,
    wparam: u64,
    lparam: u64,
    x: i32,
    y: i32,
    time: u32,
    data: Vec<u8>,
    unique_id: u32,
    result_id: Option<u64>,
    not_mergeable: bool,
}

struct MessageResult {
    msg_type: i32,
    sender_tid: Option<u32>,
    receiver_tid: Option<u32>,
    replied: bool,
    error: u32,
    result: u64,
    data: Vec<u8>,
    timeout_ns: Option<i64>,
    callback: u64,
    callback_data: u64,
    callback_win: u32,
}

struct Timer {
    when_ns: i64,
    rate_ms: u32,
    win: u32,
    msg: u32,
    id: u64,
    lparam: u64,
}

#[derive(Debug, Copy, Clone)]
struct PointerState {
    pointer_id: u32,
    pointer_win: u32,
    button_msg_sent: bool,
    cursor_pos_updated: bool,
}

impl Default for PointerState {
    fn default() -> Self {
        Self {
            pointer_id: u32::MAX,
            pointer_win: 0,
            button_msg_sent: false,
            cursor_pos_updated: false,
        }
    }
}

struct ThreadInput {
    id: u32,
    obj: ObjectId,
    desktop_id: DesktopId,
    caret_hide: i32,
    caret_state: i32,
    msg_list: VecDeque<Message>,
    attachments: Vec<(u32, u32)>,
    user_time: i64,
    desktop_keystate: [u8; 256],
    pointer_state: PointerState,
    shared: SharedObjRef,
    queues: Vec<u32>,
}

struct MsgQueue {
    obj: ObjectId,
    fd: Option<OwnedFd>,
    inproc_sync: Option<InprocSyncHandle>,
    signaled: bool,
    paint_count: i32,
    hotkey_count: i32,
    quit_message: bool,
    exit_code: i32,
    cursor_count: i32,
    msg_list: [VecDeque<Message>; NB_MSG_KINDS],
    send_result: VecDeque<u64>,
    callback_result: VecDeque<u64>,
    recv_result: Vec<u64>,
    pending_timers: Vec<Timer>,
    expired_timers: VecDeque<Timer>,
    next_timer_id: u64,
    input_id: u32,
    keystate_lock: bool,
    shared: SharedObjRef,
}

struct Hotkey {
    queue_tid: u32,
    desktop_id: DesktopId,
    win: u32,
    id: i32,
    vkey: u32,
    flags: u32,
}

#[derive(Debug, Copy, Clone)]
struct KeyRepeat {
    enable: bool,
    delay_ns: i64,
    period_ns: i64,
}

pub struct QueueEngine {
    queues: HashMap<u32, MsgQueue>,
    queue_by_obj: HashMap<ObjectId, u32>,
    inputs: HashMap<u32, ThreadInput>,
    results: HashMap<u64, MessageResult>,
    hotkeys: Vec<Hotkey>,
    rawinput_processes: HashSet<u32>,
    key_repeat: HashMap<DesktopId, KeyRepeat>,
    cursor_history: [CursorPos; CURSOR_HISTORY_LEN],
    cursor_history_latest: usize,
    last_input_time: u32,
    next_input_id: u32,
    next_queue_id: u32,
    next_result_id: u64,
    next_hw_id: u32,
    epoll_ops: Vec<QueueEpollOp>,
    pending_close_fds: Vec<OwnedFd>,
}

impl Default for QueueEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn err_reply(status: u32) -> RawReply {
    let mut r = RawReply::zeroed();
    r.set_error(status);
    r
}

fn overflow_reply(total: usize) -> RawReply {
    let mut r = encode_reply(
        &GetMessageReply {
            total: total as u32,
            ..Default::default()
        },
        Vec::new(),
    );
    r.set_error(STATUS_BUFFER_OVERFLOW);
    r
}

fn is_machine_64bit(machine: u16) -> bool {
    matches!(machine, IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64)
}

fn tick_count_ms() -> u32 {
    (clock_monotonic_ns() / 1_000_000) as u32
}

fn check_msg_filter(msg: u32, first: u32, last: u32) -> bool {
    msg >= first && msg <= last
}

fn filter_contains_hw_range(first: u32, last: u32) -> bool {
    if last < WM_NCMOUSEFIRST {
        return false;
    }
    if first > WM_NCMOUSELAST && last < WM_INPUT_DEVICE_CHANGE {
        return false;
    }
    if first > WM_KEYLAST && last < WM_MOUSEFIRST {
        return false;
    }
    if first > WM_MOUSELAST {
        return false;
    }
    true
}

fn get_hardware_msg_bit(message: u32) -> u32 {
    if (WM_POINTERUPDATE..=WM_POINTERLEAVE).contains(&message) {
        QS_POINTER
    } else if message == WM_INPUT_DEVICE_CHANGE || message == WM_INPUT {
        QS_RAWINPUT
    } else if message == WM_MOUSEMOVE || message == WM_NCMOUSEMOVE {
        QS_MOUSEMOVE
    } else if (WM_KEYFIRST..=WM_KEYLAST).contains(&message) {
        QS_KEY
    } else if (WM_WINE_FIRST_DRIVER_MSG..=WM_WINE_LAST_DRIVER_MSG).contains(&message) {
        QS_HARDWARE
    } else {
        QS_MOUSEBUTTON
    }
}

fn check_hw_message_filter(
    windows: &WindowEngine,
    win: u32,
    msg_code: u32,
    filter_win: u32,
    first: u32,
    last: u32,
) -> bool {
    match get_hardware_msg_bit(msg_code) {
        QS_KEY => {
            if filter_win != 0 && win != filter_win && !windows.is_child_window(filter_win, win) {
                return false;
            }
            check_msg_filter(msg_code, first, last)
        }
        QS_MOUSEMOVE | QS_MOUSEBUTTON => {
            if check_msg_filter(msg_code, first, last) {
                return true;
            }
            if msg_code == WM_MOUSEWHEEL {
                return false;
            }
            if (WM_MOUSEFIRST..=WM_MOUSELAST).contains(&msg_code)
                && check_msg_filter(msg_code - (WM_MOUSEFIRST - WM_NCMOUSEFIRST), first, last)
            {
                return true;
            }
            if matches!(
                msg_code,
                WM_LBUTTONDOWN | WM_MBUTTONDOWN | WM_RBUTTONDOWN | WM_XBUTTONDOWN
            ) {
                if check_msg_filter(msg_code + (WM_LBUTTONDBLCLK - WM_LBUTTONDOWN), first, last) {
                    return true;
                }
                if check_msg_filter(msg_code - (WM_MOUSEFIRST - WM_NCMOUSEFIRST) + 2, first, last) {
                    return true;
                }
            }
            false
        }
        _ => check_msg_filter(msg_code, first, last),
    }
}

fn match_window(windows: &WindowEngine, filter_win: u32, msg_win: u32) -> bool {
    if filter_win == 0 {
        return true;
    }
    if filter_win == u32::MAX || filter_win == 1 {
        return msg_win == 0;
    }
    if msg_win == filter_win {
        return true;
    }
    windows.is_child_window(filter_win, msg_win)
}

fn get_obj_locator(shared: &SharedObjRef) -> ObjLocator {
    ObjLocator {
        id: shared.id(),
        offset: shared.offset(),
    }
}

fn set_input_key_state(keystate: &mut [u8; 256], key: usize, down: bool) {
    if down {
        if (keystate[key] & 0x80) == 0 {
            keystate[key] ^= 0x01;
        }
        keystate[key] |= 0xC0;
    } else {
        keystate[key] &= !0x80;
    }
}

fn update_key_state(keystate: &mut [u8; 256], msg: u32, wparam: u64) {
    let key = (wparam & 0xFF) as usize;
    let down = match msg {
        WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => {
            set_input_key_state(keystate, VK_LBUTTON, true);
            return;
        }
        WM_LBUTTONUP => {
            set_input_key_state(keystate, VK_LBUTTON, false);
            return;
        }
        WM_RBUTTONDOWN | WM_RBUTTONDBLCLK => {
            set_input_key_state(keystate, VK_RBUTTON, true);
            return;
        }
        WM_RBUTTONUP => {
            set_input_key_state(keystate, VK_RBUTTON, false);
            return;
        }
        WM_MBUTTONDOWN | WM_MBUTTONDBLCLK => {
            set_input_key_state(keystate, VK_MBUTTON, true);
            return;
        }
        WM_MBUTTONUP => {
            set_input_key_state(keystate, VK_MBUTTON, false);
            return;
        }
        WM_XBUTTONDOWN | WM_XBUTTONDBLCLK => {
            let xbtn = ((wparam >> 16) & 0xFFFF) as u32;
            if xbtn == 1 {
                set_input_key_state(keystate, VK_XBUTTON1, true);
            } else if xbtn == 2 {
                set_input_key_state(keystate, VK_XBUTTON2, true);
            }
            return;
        }
        WM_XBUTTONUP => {
            let xbtn = ((wparam >> 16) & 0xFFFF) as u32;
            if xbtn == 1 {
                set_input_key_state(keystate, VK_XBUTTON1, false);
            } else if xbtn == 2 {
                set_input_key_state(keystate, VK_XBUTTON2, false);
            }
            return;
        }
        WM_KEYDOWN | WM_SYSKEYDOWN => true,
        WM_KEYUP | WM_SYSKEYUP => false,
        _ => return,
    };

    set_input_key_state(keystate, key, down);
    match key {
        VK_LSHIFT | VK_RSHIFT => {
            let any = ((keystate[VK_LSHIFT] | keystate[VK_RSHIFT]) & 0x80) != 0;
            set_input_key_state(keystate, VK_SHIFT, any);
        }
        VK_LCONTROL | VK_RCONTROL => {
            let any = ((keystate[VK_LCONTROL] | keystate[VK_RCONTROL]) & 0x80) != 0;
            set_input_key_state(keystate, VK_CONTROL, any);
        }
        VK_LMENU | VK_RMENU => {
            let any = ((keystate[VK_LMENU] | keystate[VK_RMENU]) & 0x80) != 0;
            set_input_key_state(keystate, VK_MENU, any);
        }
        _ => {}
    }
}

fn find_rawinput_device(process_devs: &[RawinputDevice], usage: u32) -> Option<RawinputDevice> {
    process_devs.iter().copied().find(|d| d.usage == usage)
}

fn rawmouse_bytes(x: i32, y: i32, flags: u32, data: u32, info: u64) -> Vec<u8> {
    let mut b = vec![0u8; RAWMOUSE_SIZE];
    let us_flags: u16 = if (flags & MOUSEEVENTF_ABSOLUTE) != 0 {
        1 // MOUSE_MOVE_ABSOLUTE
    } else {
        0 // MOUSE_MOVE_RELATIVE
    } | if (flags & MOUSEEVENTF_VIRTUALDESK) != 0 {
        2 // MOUSE_VIRTUAL_DESKTOP
    } else {
        0
    };
    let mut btn_flags: u16 = 0;
    let mut btn_data: u16 = 0;
    if (flags & MOUSEEVENTF_LEFTDOWN) != 0 {
        btn_flags |= 0x0001;
    }
    if (flags & MOUSEEVENTF_LEFTUP) != 0 {
        btn_flags |= 0x0002;
    }
    if (flags & MOUSEEVENTF_RIGHTDOWN) != 0 {
        btn_flags |= 0x0004;
    }
    if (flags & MOUSEEVENTF_RIGHTUP) != 0 {
        btn_flags |= 0x0008;
    }
    if (flags & MOUSEEVENTF_MIDDLEDOWN) != 0 {
        btn_flags |= 0x0010;
    }
    if (flags & MOUSEEVENTF_MIDDLEUP) != 0 {
        btn_flags |= 0x0020;
    }
    if (flags & MOUSEEVENTF_XDOWN) != 0 {
        if data == 1 {
            btn_flags |= 0x0040;
        } else if data == 2 {
            btn_flags |= 0x0100;
        }
    }
    if (flags & MOUSEEVENTF_XUP) != 0 {
        if data == 1 {
            btn_flags |= 0x0080;
        } else if data == 2 {
            btn_flags |= 0x0200;
        }
    }
    if (flags & MOUSEEVENTF_WHEEL) != 0 {
        btn_flags |= 0x0400;
        btn_data = data as u16;
    }
    if (flags & MOUSEEVENTF_HWHEEL) != 0 {
        btn_flags |= 0x0800;
        btn_data = data as u16;
    }
    b[0..2].copy_from_slice(&us_flags.to_le_bytes());
    b[4..6].copy_from_slice(&btn_flags.to_le_bytes());
    b[6..8].copy_from_slice(&btn_data.to_le_bytes());
    // ulRawButtons = 0 at [8..12]
    b[12..16].copy_from_slice(&x.to_le_bytes());
    b[16..20].copy_from_slice(&y.to_le_bytes());
    b[20..24].copy_from_slice(&(info as u32).to_le_bytes());
    b
}

fn rawkeyboard_bytes(scan: u16, vkey: u16, flags: u32, msg: u32, info: u64) -> Vec<u8> {
    let mut b = vec![0u8; RAWKEYBOARD_SIZE];
    let mut rflags: u16 = 0;
    if (flags & KEYEVENTF_KEYUP) != 0 {
        rflags |= 1; // RI_KEY_BREAK
    }
    if (flags & KEYEVENTF_EXTENDEDKEY) != 0 {
        rflags |= 2; // RI_KEY_E0
    }
    b[0..2].copy_from_slice(&scan.to_le_bytes());
    b[2..4].copy_from_slice(&rflags.to_le_bytes());
    b[6..8].copy_from_slice(&vkey.to_le_bytes());
    b[8..12].copy_from_slice(&msg.to_le_bytes());
    b[12..16].copy_from_slice(&(info as u32).to_le_bytes());
    b
}

fn encode_hardware_msg_data(header: &HardwareMsgData, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(size_of::<HardwareMsgData>() + payload.len());
    let h_bytes = unsafe {
        std::slice::from_raw_parts(
            (header as *const HardwareMsgData).cast::<u8>(),
            size_of::<HardwareMsgData>(),
        )
    };
    out.extend_from_slice(h_bytes);
    out.extend_from_slice(payload);
    out
}

fn encode_callback_msg_data(cb: &CallbackMsgData) -> Vec<u8> {
    unsafe {
        std::slice::from_raw_parts(
            (cb as *const CallbackMsgData).cast::<u8>(),
            size_of::<CallbackMsgData>(),
        )
        .to_vec()
    }
}

fn dup_fd_cloexec(raw_fd: RawFd) -> Result<OwnedFd, u32> {
    let duped = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

fn queue_shm_is_signaled(shm: &QueueShm) -> bool {
    (shm.wake_bits & shm.wake_mask) != 0
        || (shm.changed_bits & shm.changed_mask) != 0
        || shm.internal_bits != 0
}

fn make_raw_input_header(
    is_64: bool,
    dw_type: u32,
    dw_size: u32,
    h_device: u32,
    w_param: u32,
) -> Vec<u8> {
    if is_64 {
        let mut h = vec![0u8; RAWINPUTHEADER_SIZE_64 as usize];
        h[0..4].copy_from_slice(&dw_type.to_ne_bytes());
        h[4..8].copy_from_slice(&dw_size.to_ne_bytes());
        h[8..16].copy_from_slice(&(h_device as u64).to_ne_bytes());
        h[16..24].copy_from_slice(&(w_param as u64).to_ne_bytes());
        h
    } else {
        let mut h = vec![0u8; RAWINPUTHEADER_SIZE_32 as usize];
        h[0..4].copy_from_slice(&dw_type.to_ne_bytes());
        h[4..8].copy_from_slice(&dw_size.to_ne_bytes());
        h[8..12].copy_from_slice(&h_device.to_ne_bytes());
        h[12..16].copy_from_slice(&w_param.to_ne_bytes());
        h
    }
}

fn usage_u32(page: u16, usage: u16) -> u32 {
    ((page as u32) << 16) | (usage as u32)
}

impl QueueEngine {
    pub fn new() -> Self {
        Self {
            queues: HashMap::new(),
            queue_by_obj: HashMap::new(),
            inputs: HashMap::new(),
            results: HashMap::new(),
            hotkeys: Vec::new(),
            rawinput_processes: HashSet::new(),
            key_repeat: HashMap::new(),
            cursor_history: [CursorPos::default(); CURSOR_HISTORY_LEN],
            cursor_history_latest: 0,
            last_input_time: 0,
            next_input_id: 1,
            next_queue_id: 1,
            next_result_id: 1,
            next_hw_id: 1,
            epoll_ops: Vec::new(),
            pending_close_fds: Vec::new(),
        }
    }

    pub fn is_queue_signaled(&self, obj: ObjectId) -> bool {
        let Some(&tid) = self.queue_by_obj.get(&obj) else {
            return false;
        };
        self.queues.get(&tid).is_some_and(|q| q.signaled)
    }

    pub fn queue_inproc_sync(&self, obj: ObjectId) -> Option<&InprocSyncHandle> {
        let &tid = self.queue_by_obj.get(&obj)?;
        self.queues.get(&tid)?.inproc_sync.as_ref()
    }

    pub fn drain_epoll_ops(&mut self) -> Vec<QueueEpollOp> {
        std::mem::take(&mut self.epoll_ops)
    }

    pub fn drain_pending_close_fds(&mut self) -> Vec<OwnedFd> {
        std::mem::take(&mut self.pending_close_fds)
    }

    pub fn pending_close_fd_count(&self) -> usize {
        self.pending_close_fds.len()
    }

    pub fn has_pending_close_fd(&self, fd: RawFd) -> bool {
        self.pending_close_fds.iter().any(|f| f.as_raw_fd() == fd)
    }

    pub fn queue_shm_ref(&self, tid: u32) -> Option<&SharedObjRef> {
        self.queues.get(&tid).map(|q| &q.shared)
    }

    pub fn input_shm_ref(&self, tid: u32) -> Option<&SharedObjRef> {
        let q = self.queues.get(&tid)?;
        self.inputs.get(&q.input_id).map(|i| &i.shared)
    }

    pub fn thread_input_id(&self, tid: u32) -> Option<u32> {
        self.queues.get(&tid).map(|q| q.input_id)
    }

    fn alloc_hw_id(&mut self) -> u32 {
        let id = self.next_hw_id;
        self.next_hw_id = self.next_hw_id.wrapping_add(1);
        if self.next_hw_id == 0 {
            self.next_hw_id = 1;
        }
        id
    }

    fn sync_queue_signal_state(
        &mut self,
        tid: u32,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(q) = self.queues.get_mut(&tid) else {
            return Vec::new();
        };
        let shm = read_shm_struct::<QueueShm>(&q.shared);
        let now_sig = queue_shm_is_signaled(&shm);
        let was_sig = q.signaled;
        q.signaled = now_sig;
        let obj = q.obj;
        let inproc = q.inproc_sync.as_ref();
        if now_sig {
            if let Some(h) = inproc {
                sync.signal_inproc(h);
            }
            if !was_sig {
                return select.mark_object_signaled(obj, store, sync);
            }
        } else {
            if let Some(h) = inproc {
                sync.reset_inproc(h);
            }
            if was_sig {
                select.clear_object_signaled(obj);
            }
        }
        Vec::new()
    }

    fn set_queue_bits(
        &mut self,
        tid: u32,
        bits: u32,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let internal = bits & QS_INTERNAL;
        let user_bits = bits & !QS_INTERNAL;
        let Some(q) = self.queues.get_mut(&tid) else {
            return Vec::new();
        };
        if (user_bits & (QS_KEY | QS_MOUSEBUTTON)) != 0 && !q.keystate_lock {
            q.keystate_lock = true;
            if let Some(input) = self.inputs.get(&q.input_id) {
                write_shm_struct::<InputShm>(&input.shared, |shm| {
                    shm.keystate_lock += 1;
                });
            }
        }
        write_shm_struct::<QueueShm>(&q.shared, |shm| {
            shm.wake_bits |= user_bits;
            shm.changed_bits |= user_bits;
            shm.internal_bits |= internal;
        });
        self.sync_queue_signal_state(tid, store, sync, select)
    }

    fn clear_queue_bits(
        &mut self,
        tid: u32,
        bits: u32,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) {
        let internal = bits & QS_INTERNAL;
        let user_bits = bits & !QS_INTERNAL;
        let (input_id, unlock) = {
            let Some(q) = self.queues.get_mut(&tid) else {
                return;
            };
            let mut rem_wake = 0u32;
            write_shm_struct::<QueueShm>(&q.shared, |shm| {
                shm.wake_bits &= !user_bits;
                shm.changed_bits &= !user_bits;
                shm.internal_bits &= !internal;
                rem_wake = shm.wake_bits;
            });
            let unlock = internal == 0 && (rem_wake & (QS_KEY | QS_MOUSEBUTTON)) == 0 && q.keystate_lock;
            if unlock {
                q.keystate_lock = false;
            }
            (q.input_id, unlock)
        };
        if unlock && let Some(input) = self.inputs.get(&input_id) {
            write_shm_struct::<InputShm>(&input.shared, |shm| {
                shm.keystate_lock -= 1;
            });
        }
        let _ = self.sync_queue_signal_state(tid, store, sync, select);
    }

    fn is_queue_hung(&self, tid: u32) -> bool {
        let Some(q) = self.queues.get(&tid) else {
            return false;
        };
        let shm = read_shm_struct::<QueueShm>(&q.shared);
        queue_shm_is_signaled(&shm) && (clock_monotonic_ns() - shm.access_time > HUNG_TIMEOUT_NS)
    }

    fn create_thread_input(
        &mut self,
        desktop_id: DesktopId,
        winsta: &WinStaEngine,
        store: &mut ObjectStore,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
    ) -> Result<u32, u32> {
        let shared = sess
            .alloc_shared_object_synced(size_of::<InputShm>(), mappings)
            .ok_or(STATUS_ACCESS_DENIED)?;
        let id = self.next_input_id;
        self.next_input_id = self.next_input_id.wrapping_add(1);
        let obj = store.insert(
            ObjectKind::ThreadInput(id),
            crate::standalone::object::ObjectTypeId::Event,
            false,
            Vec::new(),
        );
        let mut desktop_keystate = [0u8; 256];
        let mut keystate_serial = 0u64;
        if let Some(dshm) = winsta.desktop_shm_ref(desktop_id) {
            let ds = read_shm_struct::<DesktopShm>(dshm);
            desktop_keystate = ds.keystate;
            keystate_serial = ds.keystate_serial;
        }
        write_shm_struct::<InputShm>(&shared, |shm| {
            *shm = InputShm::default();
            shm.keystate = desktop_keystate;
            shm.keystate_serial = keystate_serial;
        });
        self.inputs.insert(
            id,
            ThreadInput {
                id,
                obj,
                desktop_id,
                caret_hide: 0,
                caret_state: 0,
                msg_list: VecDeque::new(),
                attachments: Vec::new(),
                user_time: clock_monotonic_ns(),
                desktop_keystate,
                pointer_state: PointerState::default(),
                shared,
                queues: Vec::new(),
            },
        );
        Ok(id)
    }

    fn release_thread_input_if_empty(
        &mut self,
        input_id: u32,
        winsta: &mut WinStaEngine,
        store: &mut ObjectStore,
        sess: &mut SessionShm,
    ) {
        let should_free = self
            .inputs
            .get(&input_id)
            .is_some_and(|i| i.queues.is_empty());
        if !should_free {
            return;
        }
        let Some(input) = self.inputs.remove(&input_id) else {
            return;
        };
        if let Some(desk) = winsta.get_desktop_mut(input.desktop_id)
            && desk.foreground_input == Some(input.obj)
        {
            desk.foreground_input = None;
        }
        sess.free_shared_object(&input.shared);
        let _ = store.release(input.obj);
    }

    fn assign_thread_input(
        &mut self,
        tid: u32,
        new_input_id: u32,
        winsta: &mut WinStaEngine,
        store: &mut ObjectStore,
        sess: &mut SessionShm,
    ) {
        let Some(old_input_id) = self.queues.get(&tid).map(|q| q.input_id) else {
            return;
        };
        if old_input_id == new_input_id {
            return;
        }
        let cursor_delta = self.queues.get(&tid).map_or(0, |q| q.cursor_count);
        let keystate_lock = self.queues.get(&tid).is_some_and(|q| q.keystate_lock);

        if let Some(old) = self.inputs.get_mut(&old_input_id) {
            old.queues.retain(|&t| t != tid);
            write_shm_struct::<InputShm>(&old.shared, |shm| {
                shm.cursor_count -= cursor_delta;
                if keystate_lock {
                    shm.keystate_lock -= 1;
                }
            });
        }
        if let Some(q) = self.queues.get_mut(&tid) {
            q.input_id = new_input_id;
        }
        if let Some(new_in) = self.inputs.get_mut(&new_input_id) {
            if !new_in.queues.contains(&tid) {
                new_in.queues.push(tid);
            }
            write_shm_struct::<InputShm>(&new_in.shared, |shm| {
                shm.cursor_count += cursor_delta;
                if keystate_lock {
                    shm.keystate_lock += 1;
                }
            });
        }
        self.release_thread_input_if_empty(old_input_id, winsta, store, sess);
    }

    fn sync_input_keystate(&mut self, input_id: u32, winsta: &WinStaEngine) {
        let Some(input) = self.inputs.get_mut(&input_id) else {
            return;
        };
        let Some(dshm_ref) = winsta.desktop_shm_ref(input.desktop_id) else {
            return;
        };
        let cur = read_shm_struct::<InputShm>(&input.shared);
        if cur.keystate_lock != 0 {
            return;
        }
        let dshm = read_shm_struct::<DesktopShm>(dshm_ref);
        write_shm_struct::<InputShm>(&input.shared, |shm| {
            for i in 0..256 {
                if input.desktop_keystate[i] != dshm.keystate[i] {
                    input.desktop_keystate[i] = dshm.keystate[i];
                    shm.keystate[i] = dshm.keystate[i];
                }
            }
            shm.keystate_serial = dshm.keystate_serial;
        });
    }

    fn update_desktop_key_state(
        &self,
        desktop_id: DesktopId,
        winsta: &WinStaEngine,
        msg: u32,
        wparam: u64,
    ) {
        if let Some(dshm_ref) = winsta.desktop_shm_ref(desktop_id) {
            write_shm_struct::<DesktopShm>(dshm_ref, |shm| {
                update_key_state(&mut shm.keystate, msg, wparam);
                shm.keystate_serial = shm.keystate_serial.wrapping_add(1);
            });
        }
    }

    fn update_input_key_state(&self, input_id: u32, msg: u32, wparam: u64) {
        if let Some(input) = self.inputs.get(&input_id) {
            write_shm_struct::<InputShm>(&input.shared, |shm| {
                update_key_state(&mut shm.keystate, msg, wparam);
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn store_message_result(
        &mut self,
        result_id: u64,
        result: u64,
        error: u32,
        data: Vec<u8>,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(res) = self.results.get_mut(&result_id) else {
            return Vec::new();
        };
        res.result = result;
        res.error = error;
        res.replied = true;
        res.timeout_ns = None;
        if !data.is_empty() {
            res.data = data;
        }
        let sender_tid = res.sender_tid;
        let receiver_tid = res.receiver_tid;
        let msg_type = res.msg_type;
        let cb = res.callback;
        let cb_data = res.callback_data;
        let cb_win = res.callback_win;

        if let Some(s_tid) = sender_tid {
            if msg_type == MSG_CALLBACK {
                let payload = encode_callback_msg_data(&CallbackMsgData {
                    callback: cb,
                    data: cb_data,
                    result,
                });
                let (x, y, time) = (0, 0, tick_count_ms());
                if let Some(sq) = self.queues.get_mut(&s_tid) {
                    sq.callback_result.retain(|&r| r != result_id);
                    sq.msg_list[SEND_MESSAGE].push_back(Message {
                        msg_type: MSG_CALLBACK_RESULT,
                        win: cb_win,
                        msg: 0,
                        wparam: 0,
                        lparam: 0,
                        x,
                        y,
                        time,
                        data: payload,
                        unique_id: 0,
                        result_id: None,
                        not_mergeable: false,
                    });
                }
                if receiver_tid.is_none() {
                    self.results.remove(&result_id);
                }
                return self.set_queue_bits(s_tid, QS_SENDMESSAGE, store, sync, select);
            } else {
                let is_head = self
                    .queues
                    .get(&s_tid)
                    .and_then(|sq| sq.send_result.front().copied())
                    == Some(result_id);
                if is_head {
                    return self.set_queue_bits(s_tid, QS_SMRESULT, store, sync, select);
                }
            }
        } else if receiver_tid.is_none() {
            self.results.remove(&result_id);
        }
        Vec::new()
    }

    #[allow(clippy::too_many_arguments)]
    fn reply_top_message(
        &mut self,
        tid: u32,
        result: u64,
        error: u32,
        remove: bool,
        data: Vec<u8>,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(rid) = (if remove {
            self.queues.get_mut(&tid).and_then(|q| q.recv_result.pop())
        } else {
            self.queues
                .get(&tid)
                .and_then(|q| q.recv_result.last().copied())
        }) else {
            return Vec::new();
        };

        if remove && let Some(res) = self.results.get_mut(&rid) {
            res.receiver_tid = None;
            if res.sender_tid.is_none() {
                self.results.remove(&rid);
                return Vec::new();
            }
        }

        let already_replied = self.results.get(&rid).is_some_and(|r| r.replied);
        if !already_replied {
            return self.store_message_result(rid, result, error, data, store, sync, select);
        }
        Vec::new()
    }

    fn prepend_cursor_history(&mut self, x: i32, y: i32, time: u32, info: u64) {
        self.cursor_history_latest = self.cursor_history_latest.wrapping_sub(1);
        let idx = self.cursor_history_latest % CURSOR_HISTORY_LEN;
        self.cursor_history[idx] = CursorPos {
            x,
            y,
            time,
            __pad: 0,
            info,
        };
    }

    fn message_defaults(&self, winsta: &WinStaEngine, desktop_id: DesktopId) -> (i32, i32, u32) {
        let (x, y) = winsta
            .desktop_shm_ref(desktop_id)
            .map(|r| {
                let ds = read_shm_struct::<DesktopShm>(r);
                (ds.cursor.x, ds.cursor.y)
            })
            .unwrap_or((0, 0));
        (x, y, tick_count_ms())
    }

    fn desktop_id_for_queue(&self, tid: u32) -> Option<DesktopId> {
        let q = self.queues.get(&tid)?;
        self.inputs.get(&q.input_id).map(|i| i.desktop_id)
    }

    fn clip_cursor_point(
        &self,
        desktop_id: DesktopId,
        winsta: &WinStaEngine,
        x: i32,
        y: i32,
    ) -> (i32, i32) {
        let Some(dshm_ref) = winsta.desktop_shm_ref(desktop_id) else {
            return (x, y);
        };
        let ds = read_shm_struct::<DesktopShm>(dshm_ref);
        let clip = ds.cursor.clip;
        if clip.right > clip.left && clip.bottom > clip.top {
            let cx = x.clamp(clip.left, clip.right - 1);
            let cy = y.clamp(clip.top, clip.bottom - 1);
            (cx, cy)
        } else {
            (x, y)
        }
    }

    fn set_cursor_pos(&self, desktop_id: DesktopId, winsta: &WinStaEngine, x: i32, y: i32) {
        let (cx, cy) = self.clip_cursor_point(desktop_id, winsta, x, y);
        if let Some(dshm_ref) = winsta.desktop_shm_ref(desktop_id) {
            write_shm_struct::<DesktopShm>(dshm_ref, |shm| {
                if shm.cursor.x != cx || shm.cursor.y != cy {
                    shm.cursor.x = cx;
                    shm.cursor.y = cy;
                    shm.cursor.last_change = tick_count_ms();
                }
            });
        }
    }

    fn find_hardware_message_window(
        &self,
        desktop_id: DesktopId,
        input_id: u32,
        msg: &Message,
        winsta: &WinStaEngine,
        windows: &WindowEngine,
    ) -> (u32, u32, Option<u32>) {
        let mut msg_code = msg.msg;
        let input_shm = self
            .inputs
            .get(&input_id)
            .map(|i| read_shm_struct::<InputShm>(&i.shared));
        let mut win = 0u32;
        let mut owner_tid = None;

        match get_hardware_msg_bit(msg.msg) {
            QS_POINTER | QS_RAWINPUT | QS_HARDWARE => {
                win = msg.win;
                if win == 0
                    && let Some(is) = input_shm
                {
                    win = is.focus;
                }
            }
            QS_KEY => {
                if let Some(is) = input_shm {
                    win = is.focus;
                    if win == 0 {
                        win = is.active;
                        if msg_code < WM_SYSKEYDOWN {
                            msg_code += WM_SYSKEYDOWN - WM_KEYDOWN;
                        }
                    }
                }
                if win == 0 {
                    win = msg.win;
                }
            }
            QS_MOUSEMOVE | QS_MOUSEBUTTON => {
                if let Some(is) = input_shm
                    && is.capture != 0
                {
                    win = is.capture;
                } else {
                    if let Some(wid) = windows.window_from_handle(msg.win)
                        && windows.window_is_visible(wid)
                        && !windows.is_window_transparent(msg.win)
                    {
                        win = msg.win;
                    } else {
                        win = windows.shallow_window_from_point(winsta, desktop_id, msg.x, msg.y);
                    }
                    owner_tid = windows.window_thread_from_point(winsta, win, msg.x, msg.y);
                }
            }
            _ => {}
        }

        if owner_tid.is_none() && win != 0 {
            owner_tid = windows.window_from_handle(win).and_then(|id| windows.window_tid(id));
        }
        (win, msg_code, owner_tid)
    }

    fn queue_hotkey_message(
        &mut self,
        desktop_id: DesktopId,
        winsta: &WinStaEngine,
        msg: &Message,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Option<Vec<WaitWakeup>> {
        if msg.msg != WM_KEYDOWN && msg.msg != WM_SYSKEYDOWN {
            return None;
        }
        let dshm = winsta
            .desktop_shm_ref(desktop_id)
            .map(read_shm_struct::<DesktopShm>)?;
        let mut modifiers = 0u32;
        if (dshm.keystate[VK_MENU] & 0x80) != 0 {
            modifiers |= MOD_ALT;
        }
        if (dshm.keystate[VK_CONTROL] & 0x80) != 0 {
            modifiers |= MOD_CONTROL;
        }
        if (dshm.keystate[VK_SHIFT] & 0x80) != 0 {
            modifiers |= MOD_SHIFT;
        }
        if ((dshm.keystate[VK_LWIN] | dshm.keystate[VK_RWIN]) & 0x80) != 0 {
            modifiers |= MOD_WIN;
        }
        let mod_mask = MOD_ALT | MOD_CONTROL | MOD_SHIFT | MOD_WIN;
        let hk = self.hotkeys.iter().find(|h| {
            h.desktop_id == desktop_id
                && h.vkey == msg.wparam as u32
                && (h.flags & mod_mask) == modifiers
        })?;
        let target_tid = hk.queue_tid;
        let hk_win = hk.win;
        let hk_id = hk.id;
        let hk_vkey = hk.vkey;
        let q = self.queues.get_mut(&target_tid)?;
        q.msg_list[POST_MESSAGE].push_back(Message {
            msg_type: MSG_POSTED,
            win: hk_win,
            msg: WM_HOTKEY,
            wparam: hk_id as u64,
            lparam: (((hk_vkey & 0xFFFF) << 16) | modifiers) as u64,
            x: msg.x,
            y: msg.y,
            time: msg.time,
            data: Vec::new(),
            unique_id: 0,
            result_id: None,
            not_mergeable: false,
        });
        q.hotkey_count += 1;
        Some(self.set_queue_bits(
            target_tid,
            QS_POSTMESSAGE | QS_ALLPOSTMESSAGE | QS_HOTKEY,
            store,
            sync,
            select,
        ))
    }

    fn merge_mousemove(&mut self, input_id: u32, msg: &Message) -> bool {
        let Some(input) = self.inputs.get_mut(&input_id) else {
            return false;
        };
        let mut found_idx = None;
        for (i, prev) in input.msg_list.iter().enumerate().rev() {
            if (prev.msg >> 31) != 0 {
                continue; // ignore internal messages
            }
            if prev.msg != WM_INPUT {
                found_idx = Some(i);
                break;
            }
        }
        let Some(idx) = found_idx else {
            return false;
        };
        let prev = &input.msg_list[idx];
        if prev.result_id.is_some()
            || (prev.win != 0 && msg.win != 0 && prev.win != msg.win)
            || prev.msg != msg.msg
            || prev.msg_type != msg.msg_type
            || prev.not_mergeable
        {
            return false;
        }
        let mut prev = input.msg_list.remove(idx).unwrap();
        prev.wparam = msg.wparam;
        prev.lparam = msg.lparam;
        prev.x = msg.x;
        prev.y = msg.y;
        prev.time = msg.time;
        prev.not_mergeable = msg.not_mergeable;
        if msg.msg_type == MSG_HARDWARE
            && prev.data.len() >= size_of::<HardwareMsgData>()
            && msg.data.len() >= size_of::<HardwareMsgData>()
        {
            // Preserve latest `info` field at offset 0 of HardwareMsgData.
            prev.data[0..8].copy_from_slice(&msg.data[0..8]);
        }
        input.msg_list.push_back(prev);
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn queue_hardware_message(
        &mut self,
        desktop_id: DesktopId,
        mut msg: Message,
        mut always_queue: bool,
        skip_history: bool,
        winsta: &mut WinStaEngine,
        windows: &WindowEngine,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        self.update_desktop_key_state(desktop_id, winsta, msg.msg, msg.wparam);
        self.last_input_time = tick_count_ms();
        if msg.msg != WM_MOUSEMOVE {
            always_queue = true;
        }
        let msg_bit = get_hardware_msg_bit(msg.msg);
        let dshm = winsta
            .desktop_shm_ref(desktop_id)
            .map(read_shm_struct::<DesktopShm>)
            .unwrap_or_default();

        match msg_bit {
            QS_KEY => {
                if let Some(wakeups) =
                    self.queue_hotkey_message(desktop_id, winsta, &msg, store, sync, select)
                {
                    return wakeups;
                }
                if (dshm.keystate[VK_MENU] & 0x80) != 0 {
                    msg.lparam |= KF_ALTDOWN << 16;
                }
                if matches!(msg.wparam as usize, VK_SHIFT | VK_LSHIFT | VK_RSHIFT) {
                    msg.lparam &= !(KF_EXTENDED << 16);
                }
            }
            QS_MOUSEMOVE | QS_MOUSEBUTTON => {
                if msg_bit == QS_MOUSEMOVE && !skip_history {
                    let info = if msg.data.len() >= 8 {
                        u64::from_ne_bytes(msg.data[0..8].try_into().unwrap())
                    } else {
                        0
                    };
                    self.prepend_cursor_history(msg.x, msg.y, msg.time, info);
                }
                if dshm.cursor.x != msg.x || dshm.cursor.y != msg.y {
                    self.set_cursor_pos(desktop_id, winsta, msg.x, msg.y);
                    always_queue = true;
                }
                if (dshm.keystate[VK_LBUTTON] & 0x80) != 0 {
                    msg.wparam |= MK_LBUTTON;
                }
                if (dshm.keystate[VK_MBUTTON] & 0x80) != 0 {
                    msg.wparam |= MK_MBUTTON;
                }
                if (dshm.keystate[VK_RBUTTON] & 0x80) != 0 {
                    msg.wparam |= MK_RBUTTON;
                }
                if (dshm.keystate[VK_SHIFT] & 0x80) != 0 {
                    msg.wparam |= MK_SHIFT;
                }
                if (dshm.keystate[VK_CONTROL] & 0x80) != 0 {
                    msg.wparam |= MK_CONTROL;
                }
                if (dshm.keystate[VK_XBUTTON1] & 0x80) != 0 {
                    msg.wparam |= MK_XBUTTON1;
                }
                if (dshm.keystate[VK_XBUTTON2] & 0x80) != 0 {
                    msg.wparam |= MK_XBUTTON2;
                }
            }
            _ => {}
        }

        if let Some(dshm_ref) = winsta.desktop_shm_ref(desktop_id) {
            let cur = read_shm_struct::<DesktopShm>(dshm_ref);
            msg.x = cur.cursor.x;
            msg.y = cur.cursor.y;
        }

        let mut input_id = if msg.win != 0 {
            windows
                .window_from_handle(msg.win)
                .and_then(|wid| windows.window_tid(wid))
                .and_then(|tid| self.queues.get(&tid))
                .map(|q| q.input_id)
        } else {
            None
        };
        if input_id.is_none() {
            input_id = winsta.get_desktop(desktop_id).and_then(|d| {
                let fg_obj = d.foreground_input?;
                self.inputs.values().find(|i| i.obj == fg_obj).map(|i| i.id)
            });
        }
        let Some(mut input_id) = input_id else {
            return Vec::new();
        };

        let (win, _msg_code, target_tid) =
            self.find_hardware_message_window(desktop_id, input_id, &msg, winsta, windows);
        let target_flags = target_tid
            .and_then(|t| threads.get(t))
            .and_then(|thr| procs.get(thr.pid))
            .map(|p| match msg_bit {
                QS_KEY => find_rawinput_device(
                    &p.rawinput_devices,
                    usage_u32(HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_KEYBOARD),
                )
                .map_or(0, |d| d.flags),
                QS_MOUSEMOVE | QS_MOUSEBUTTON => find_rawinput_device(
                    &p.rawinput_devices,
                    usage_u32(HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_MOUSE),
                )
                .map_or(0, |d| d.flags),
                _ => 0,
            })
            .unwrap_or(0);

        if let Some(t) = target_tid
            && let Some(q) = self.queues.get(&t)
        {
            input_id = q.input_id;
        }
        if (msg_bit & (QS_KEY | QS_MOUSEBUTTON)) != 0
            && let Some(input) = self.inputs.get_mut(&input_id)
        {
            input.user_time = clock_monotonic_ns();
        }

        let Some(target_tid) = target_tid else {
            if (target_flags & RIDEV_NOLEGACY) == 0 {
                self.update_input_key_state(input_id, msg.msg, msg.wparam);
            }
            return Vec::new();
        };
        if win == 0 || (target_flags & RIDEV_NOLEGACY) != 0 {
            if (target_flags & RIDEV_NOLEGACY) == 0 {
                self.update_input_key_state(input_id, msg.msg, msg.wparam);
            }
            return Vec::new();
        }
        if win != msg.win {
            always_queue = true;
        }
        if !always_queue {
            return Vec::new();
        }
        if msg.msg == WM_MOUSEMOVE && self.merge_mousemove(input_id, &msg) {
            return Vec::new();
        }
        msg.unique_id = 0;
        if let Some(input) = self.inputs.get_mut(&input_id) {
            input.msg_list.push_back(msg);
            return self.set_queue_bits(target_tid, msg_bit, store, sync, select);
        }
        Vec::new()
    }

    fn foreground_pid_for_desktop(
        &self,
        desktop_id: DesktopId,
        win: u32,
        winsta: &WinStaEngine,
        windows: &WindowEngine,
        threads: &ThreadTable,
    ) -> Option<u32> {
        if let Some(desk) = winsta.get_desktop(desktop_id) {
            if desk.foreground_pid != 0 {
                return Some(desk.foreground_pid);
            }
            if let Some(fg_obj) = desk.foreground_input
                && let Some(in_ref) = self.inputs.values().find(|i| i.obj == fg_obj)
                && let Some(&tid) = in_ref.queues.first()
                && let Some(thr) = threads.get(tid)
            {
                return Some(thr.pid);
            }
        }
        if win != 0
            && let Some(wid) = windows.window_from_handle(win)
            && let Some(pid) = windows.window_pid(wid)
        {
            return Some(pid);
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_rawinput_message(
        &mut self,
        desktop_id: DesktopId,
        foreground_pid: u32,
        source: HwMsgSource,
        time: u32,
        message: u32,
        flags: u32,
        rawinput: Rawinput,
        raw_payload: &[u8],
        info: u64,
        procs: &ProcessTable,
        threads: &ThreadTable,
        winsta: &mut WinStaEngine,
        windows: &WindowEngine,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        let pids: Vec<u32> = self.rawinput_processes.iter().copied().collect();
        for pid in pids {
            let Some(proc_entry) = procs.get(pid) else {
                continue;
            };
            let Some(dev) = find_rawinput_device(&proc_entry.rawinput_devices, rawinput.usage)
            else {
                continue;
            };
            if message == WM_INPUT_DEVICE_CHANGE && (dev.flags & RIDEV_DEVNOTIFY) == 0 {
                continue;
            }
            let wparam = if pid != foreground_pid {
                if message == WM_INPUT && (dev.flags & RIDEV_INPUTSINK) == 0 {
                    continue;
                }
                RIM_INPUTSINK as u64
            } else {
                RIM_INPUT as u64
            };
            let hdr = HardwareMsgData {
                info,
                size: (size_of::<HardwareMsgData>() + raw_payload.len()) as u32,
                __pad: 0,
                hw_id: 0,
                flags,
                source,
                rawinput,
            };
            let (msg_wparam, msg_lparam) =
                if message == WM_INPUT_DEVICE_CHANGE && rawinput.r#type == RIM_TYPEHID {
                    (rawinput.wparam as u64, rawinput.device as u64)
                } else {
                    (wparam, 0)
                };
            let msg = Message {
                msg_type: MSG_HARDWARE,
                win: dev.target,
                msg: message,
                wparam: msg_wparam,
                lparam: msg_lparam,
                x: 0,
                y: 0,
                time,
                data: encode_hardware_msg_data(&hdr, raw_payload),
                unique_id: 0,
                result_id: None,
                not_mergeable: true,
            };
            wakeups.extend(self.queue_hardware_message(
                desktop_id,
                msg,
                true,
                false,
                winsta,
                windows,
                procs,
                threads,
                store,
                sync,
                select,
            ));
        }
        wakeups
    }

    fn release_hardware_message(
        &mut self,
        tid: u32,
        hw_id: u32,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) {
        let Some(input_id) = self.queues.get(&tid).map(|q| q.input_id) else {
            return;
        };
        let mut removed = None;
        let mut clr_bit = 0u32;
        if let Some(input) = self.inputs.get_mut(&input_id)
            && let Some(pos) = input.msg_list.iter().position(|m| m.unique_id == hw_id)
        {
            let msg_bit = get_hardware_msg_bit(input.msg_list[pos].msg);
            let has_other = input
                .msg_list
                .iter()
                .enumerate()
                .any(|(i, other)| i != pos && get_hardware_msg_bit(other.msg) == msg_bit);
            if !has_other {
                clr_bit = msg_bit;
            }
            removed = input.msg_list.remove(pos);
        }
        if let Some(msg) = removed {
            if clr_bit != 0 {
                self.clear_queue_bits(tid, clr_bit, store, sync, select);
            }
            self.update_input_key_state(input_id, msg.msg, msg.wparam);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn get_posted_message(
        &mut self,
        tid: u32,
        filter_win: u32,
        first: u32,
        last: u32,
        flags: u32,
        reply_max: usize,
        windows: &WindowEngine,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Option<RawReply> {
        let pos = self.queues.get(&tid)?.msg_list[POST_MESSAGE]
            .iter()
            .position(|m| {
                match_window(windows, filter_win, m.win) && check_msg_filter(m.msg, first, last)
            })?;

        let msg_data_len = self.queues.get(&tid).unwrap().msg_list[POST_MESSAGE][pos]
            .data
            .len();
        if msg_data_len > reply_max {
            return Some(overflow_reply(msg_data_len));
        }

        let (msg_type, win, msg_code, wparam, lparam, x, y, time, data) =
            if (flags & PM_REMOVE) != 0 {
                let q = self.queues.get_mut(&tid)?;
                let m = q.msg_list[POST_MESSAGE].remove(pos)?;
                let was_hotkey = m.msg == WM_HOTKEY;
                if was_hotkey && q.hotkey_count > 0 {
                    q.hotkey_count -= 1;
                }
                let post_empty = q.msg_list[POST_MESSAGE].is_empty() && !q.quit_message;
                let hotkey_empty = q.hotkey_count == 0;
                if post_empty {
                    self.clear_queue_bits(
                        tid,
                        QS_POSTMESSAGE | QS_ALLPOSTMESSAGE,
                        store,
                        sync,
                        select,
                    );
                }
                if was_hotkey && hotkey_empty {
                    self.clear_queue_bits(tid, QS_HOTKEY, store, sync, select);
                }
                (
                    m.msg_type, m.win, m.msg, m.wparam, m.lparam, m.x, m.y, m.time, m.data,
                )
            } else {
                let m = &self.queues.get(&tid)?.msg_list[POST_MESSAGE][pos];
                (
                    m.msg_type,
                    m.win,
                    m.msg,
                    m.wparam,
                    m.lparam,
                    m.x,
                    m.y,
                    m.time,
                    m.data.clone(),
                )
            };

        let reply = GetMessageReply {
            win,
            msg: msg_code,
            wparam,
            lparam,
            r#type: msg_type,
            x,
            y,
            time,
            total: data.len() as u32,
            ..Default::default()
        };
        Some(encode_reply(&reply, data))
    }

    #[allow(clippy::too_many_arguments)]
    fn get_hardware_message(
        &mut self,
        tid: u32,
        hw_id: u32,
        filter_win: u32,
        first: u32,
        last: u32,
        flags: u32,
        reply_max: usize,
        procs: &ProcessTable,
        threads: &ThreadTable,
        winsta: &WinStaEngine,
        windows: &WindowEngine,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> (Option<RawReply>, Vec<WaitWakeup>) {
        let Some(input_id) = self.queues.get(&tid).map(|q| q.input_id) else {
            return (None, Vec::new());
        };
        let Some(desktop_id) = self.inputs.get(&input_id).map(|i| i.desktop_id) else {
            return (None, Vec::new());
        };
        let no_legacy = threads
            .get(tid)
            .and_then(|t| procs.get(t.pid))
            .and_then(|p| {
                find_rawinput_device(
                    &p.rawinput_devices,
                    usage_u32(HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_MOUSE),
                )
            })
            .is_some_and(|d| (d.flags & RIDEV_NOLEGACY) != 0);

        let mut start_idx = 0usize;
        if hw_id != 0
            && let Some(input) = self.inputs.get(&input_id)
            && let Some(pos) = input.msg_list.iter().position(|m| m.unique_id == hw_id)
        {
            start_idx = pos + 1;
        }
        let mut clear_bits = if start_idx == 0 {
            QS_INPUT | QS_HARDWARE
        } else {
            0
        };
        let mut wakeups = Vec::new();
        let mut got_one_other_thread = false;
        let mut idx = start_idx;

        loop {
            let len = self.inputs.get(&input_id).map_or(0, |i| i.msg_list.len());
            if idx >= len {
                break;
            }
            let (msg_win, msg_code_raw, msg_type, msg_wparam, msg_bit, data_len) = {
                let m = &self.inputs.get(&input_id).unwrap().msg_list[idx];
                (
                    m.win,
                    m.msg,
                    m.msg_type,
                    m.wparam,
                    get_hardware_msg_bit(m.msg),
                    m.data.len(),
                )
            };
            if no_legacy && msg_code_raw == WM_MOUSEMOVE && msg_type == MSG_HARDWARE {
                self.inputs.get_mut(&input_id).unwrap().msg_list.remove(idx);
                continue;
            }
            let (win, msg_code, owner_tid) = {
                let m = &self.inputs.get(&input_id).unwrap().msg_list[idx];
                self.find_hardware_message_window(desktop_id, input_id, m, winsta, windows)
            };
            let Some(win_tid) = owner_tid else {
                self.update_input_key_state(input_id, msg_code_raw, msg_wparam);
                self.inputs.get_mut(&input_id).unwrap().msg_list.remove(idx);
                continue;
            };
            if win == 0 {
                self.update_input_key_state(input_id, msg_code_raw, msg_wparam);
                self.inputs.get_mut(&input_id).unwrap().msg_list.remove(idx);
                continue;
            }
            if win_tid != tid {
                let same_input = self
                    .queues
                    .get(&win_tid)
                    .is_some_and(|q| q.input_id == input_id);
                if same_input {
                    wakeups.extend(self.set_queue_bits(win_tid, msg_bit, store, sync, select));
                    got_one_other_thread = true;
                    idx += 1;
                } else {
                    self.update_input_key_state(input_id, msg_code_raw, msg_wparam);
                    self.inputs.get_mut(&input_id).unwrap().msg_list.remove(idx);
                }
                continue;
            }
            let _ = msg_win;
            if got_one_other_thread
                || !check_hw_message_filter(windows, win, msg_code, filter_win, first, last)
            {
                clear_bits &= !msg_bit;
                idx += 1;
                continue;
            }
            if data_len > reply_max {
                return (Some(overflow_reply(data_len)), wakeups);
            }
            let new_uid = if self.inputs.get(&input_id).unwrap().msg_list[idx].unique_id == 0 {
                self.alloc_hw_id()
            } else {
                self.inputs.get(&input_id).unwrap().msg_list[idx].unique_id
            };
            let (wparam, lparam, x, y, time, mut data) = {
                let m = &mut self.inputs.get_mut(&input_id).unwrap().msg_list[idx];
                m.unique_id = new_uid;
                (m.wparam, m.lparam, m.x, m.y, m.time, m.data.clone())
            };
            if data.len() >= size_of::<HardwareMsgData>() {
                // Stamp `hw_id` field (offset 16 of HardwareMsgData).
                let off = core::mem::offset_of!(HardwareMsgData, hw_id);
                data[off..off + 4].copy_from_slice(&new_uid.to_ne_bytes());
            }
            let remove = if msg_bit == QS_HARDWARE {
                true
            } else if (msg_bit & (QS_RAWINPUT | QS_POINTER)) != 0 {
                (flags & PM_REMOVE) != 0
            } else {
                false
            };
            if remove {
                self.release_hardware_message(tid, new_uid, store, sync, select);
            }
            let reply = GetMessageReply {
                win,
                msg: msg_code,
                wparam,
                lparam,
                r#type: MSG_HARDWARE,
                x,
                y,
                time,
                total: data.len() as u32,
                ..Default::default()
            };
            return (Some(encode_reply(&reply, data)), wakeups);
        }

        if clear_bits != 0 {
            self.clear_queue_bits(tid, clear_bits, store, sync, select);
        }
        (None, wakeups)
    }

    fn alloc_timer_id(q: &MsgQueue, msg: u32) -> Result<u64, u32> {
        let end_id = q.next_timer_id;
        let mut cur = q.next_timer_id;
        loop {
            let id = cur;
            cur = if cur <= 0x101 { 0x7FFF } else { cur - 1 };
            let exists = q
                .pending_timers
                .iter()
                .chain(q.expired_timers.iter())
                .any(|t| t.win == 0 && t.msg == msg && t.id == id);
            if !exists {
                return Ok(id);
            }
            if cur == end_id {
                return Err(win32_error_status(ERROR_NO_MORE_USER_HANDLES));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn get_or_create_queue(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
    ) -> Result<ObjectId, u32> {
        if let Some(q) = self.queues.get(&tid) {
            return Ok(q.obj);
        }
        let _pid = threads.get(tid).ok_or(STATUS_INVALID_HANDLE)?.pid;
        let desktop_id = winsta
            .get_thread_desktop_id(threads, store, tid)
            .ok_or(STATUS_ACCESS_DENIED)?;
        let shared = sess
            .alloc_shared_object_synced(size_of::<QueueShm>(), mappings)
            .ok_or(STATUS_ACCESS_DENIED)?;
        write_shm_struct::<QueueShm>(&shared, |shm| {
            *shm = QueueShm::default();
            shm.access_time = clock_monotonic_ns();
        });
        let input_id = self.create_thread_input(desktop_id, winsta, store, sess, mappings)?;
        let q_id = self.next_queue_id;
        self.next_queue_id = self.next_queue_id.wrapping_add(1);
        let obj = store.insert(
            ObjectKind::MsgQueue(q_id),
            crate::standalone::object::ObjectTypeId::Event,
            false,
            Vec::new(),
        );
        let inproc_sync = sync.create_internal_sync(true, false);
        let queue = MsgQueue {
            obj,
            fd: None,
            inproc_sync,
            signaled: false,
            paint_count: 0,
            hotkey_count: 0,
            quit_message: false,
            exit_code: 0,
            cursor_count: 0,
            msg_list: [VecDeque::new(), VecDeque::new()],
            send_result: VecDeque::new(),
            callback_result: VecDeque::new(),
            recv_result: Vec::new(),
            pending_timers: Vec::new(),
            expired_timers: VecDeque::new(),
            next_timer_id: 0x7FFF,
            input_id,
            keystate_lock: false,
            shared,
        };
        self.queues.insert(tid, queue);
        self.queue_by_obj.insert(obj, tid);
        if let Some(input) = self.inputs.get_mut(&input_id) {
            input.queues.push(tid);
        }
        if let Some(thr) = threads.get_mut(tid) {
            thr.queue_obj = Some(obj);
        }
        let _ = select;
        Ok(obj)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn free_msg_queue(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &mut WinStaEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
    ) -> Vec<WaitWakeup> {
        let Some(mut queue) = self.queues.remove(&tid) else {
            return Vec::new();
        };
        self.queue_by_obj.remove(&queue.obj);
        select.clear_object_signaled(queue.obj);
        if let Some(thr) = threads.get_mut(tid) {
            thr.queue_obj = None;
        }

        let mut wakeups = Vec::new();

        // 1. Fail all received-but-unreplied synchronous messages with STATUS_ACCESS_DENIED.
        for rid in queue.recv_result.drain(..) {
            if let Some(res) = self.results.get_mut(&rid) {
                res.receiver_tid = None;
            }
            let already_replied = self.results.get(&rid).is_some_and(|r| r.replied);
            if !already_replied {
                wakeups.extend(self.store_message_result(
                    rid,
                    0,
                    STATUS_ACCESS_DENIED,
                    Vec::new(),
                    store,
                    sync,
                    select,
                ));
            } else if self
                .results
                .get(&rid)
                .is_some_and(|r| r.sender_tid.is_none())
            {
                self.results.remove(&rid);
            }
        }

        // 2. Fail all unreceived messages still sitting in send/post queues.
        for list in &mut queue.msg_list {
            for msg in list.drain(..) {
                if let Some(rid) = msg.result_id {
                    if let Some(res) = self.results.get_mut(&rid) {
                        res.receiver_tid = None;
                    }
                    wakeups.extend(self.store_message_result(
                        rid,
                        0,
                        STATUS_ACCESS_DENIED,
                        Vec::new(),
                        store,
                        sync,
                        select,
                    ));
                }
            }
        }

        // 3. Detach sender side of results this queue was waiting on.
        for rid in queue
            .send_result
            .drain(..)
            .chain(queue.callback_result.drain(..))
        {
            if let Some(res) = self.results.get_mut(&rid) {
                res.sender_tid = None;
                if res.receiver_tid.is_none() {
                    self.results.remove(&rid);
                }
            }
        }

        // 4. Clean up hotkeys and attachments owned by this queue.
        self.hotkeys.retain(|h| h.queue_tid != tid);
        if let Some(input) = self.inputs.get_mut(&queue.input_id) {
            input.queues.retain(|&t| t != tid);
            input
                .attachments
                .retain(|&(from, to)| from != tid && to != tid);
            write_shm_struct::<InputShm>(&input.shared, |shm| {
                shm.cursor_count -= queue.cursor_count;
                if queue.keystate_lock {
                    shm.keystate_lock -= 1;
                }
            });
        }
        self.release_thread_input_if_empty(queue.input_id, winsta, store, sess);

        // 5. Defer closing queue FD until after caller runs EPOLL_CTL_DEL.
        if let Some(old_fd) = queue.fd.take() {
            self.epoll_ops.push(QueueEpollOp::Del {
                fd: old_fd.as_raw_fd(),
            });
            self.pending_close_fds.push(old_fd);
        }

        if let Some(h) = queue.inproc_sync.take() {
            sync.destroy_inproc_sync(h);
        }
        sess.free_shared_object(&queue.shared);
        let _ = store.release(queue.obj);
        wakeups
    }

    pub fn on_queue_fd_event(
        &mut self,
        tid: u32,
        revents: u32,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(fd) = self.queues.get(&tid).and_then(|q| q.fd.as_ref()) else {
            return Vec::new();
        };
        let raw_fd = fd.as_raw_fd();
        if (revents & (libc::POLLERR as u32 | libc::POLLHUP as u32)) != 0 {
            self.epoll_ops.push(QueueEpollOp::Del { fd: raw_fd });
        }
        // Normal readiness leaves the FD disarmed via EPOLLONESHOT (matching Wine C
        // `set_fd_events(queue->fd, 0)`) until `set_queue_mask(poll_events != 0)` re-arms it.
        self.set_queue_bits(tid, QS_DRIVER, store, sync, select)
    }

    pub fn apply_paint_count_deltas(
        &mut self,
        deltas: &[PaintCountDelta],
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let mut wakeups = Vec::new();
        for d in deltas {
            let Some(q) = self.queues.get_mut(&d.tid) else {
                continue;
            };
            q.paint_count = (q.paint_count + d.delta).max(0);
            if q.paint_count > 0 {
                wakeups.extend(self.set_queue_bits(d.tid, QS_PAINT, store, sync, select));
            } else {
                self.clear_queue_bits(d.tid, QS_PAINT, store, sync, select);
            }
        }
        wakeups
    }

    pub fn apply_hook_count_updates(&mut self, updates: &[HookCountUpdate], winsta: &WinStaEngine) {
        let _ = winsta;
        for u in updates {
            if u.hook_index >= crate::standalone::shm::NB_HOOKS {
                continue;
            }
            if let Some(tid) = u.target_tid {
                if let Some(q) = self.queues.get(&tid) {
                    write_shm_struct::<QueueShm>(&q.shared, |shm| {
                        shm.hooks_count[u.hook_index] += u.delta;
                    });
                }
            } else {
                let target_tids: Vec<u32> = self
                    .queues
                    .iter()
                    .filter(|(_, q)| {
                        self.inputs
                            .get(&q.input_id)
                            .is_some_and(|i| i.desktop_id == u.desktop_id)
                    })
                    .map(|(&t, _)| t)
                    .collect();
                for tid in target_tids {
                    if let Some(q) = self.queues.get(&tid) {
                        write_shm_struct::<QueueShm>(&q.shared, |shm| {
                            shm.hooks_count[u.hook_index] += u.delta;
                        });
                    }
                }
            }
        }
    }

    pub fn cleanup_window(
        &mut self,
        destroyed: &DestroyedWindow,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let hwnd = destroyed.handle;
        let tid = destroyed.tid;
        let mut wakeups = Vec::new();
        self.hotkeys.retain(|h| h.win != hwnd);

        if let Some(q) = self.queues.get_mut(&tid) {
            q.pending_timers.retain(|t| t.win != hwnd);
            q.expired_timers.retain(|t| t.win != hwnd);
            let mut failed_rids = Vec::new();
            for list in &mut q.msg_list {
                let mut i = 0;
                while i < list.len() {
                    if list[i].win == hwnd {
                        let m = list.remove(i).unwrap();
                        if let Some(rid) = m.result_id {
                            failed_rids.push(rid);
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            let input_id = q.input_id;
            let timers_empty = q.expired_timers.is_empty();
            let send_empty = q.msg_list[SEND_MESSAGE].is_empty();
            let post_empty = q.msg_list[POST_MESSAGE].is_empty() && !q.quit_message;
            for rid in failed_rids {
                if let Some(res) = self.results.get_mut(&rid) {
                    res.receiver_tid = None;
                }
                wakeups.extend(self.store_message_result(
                    rid,
                    0,
                    STATUS_ACCESS_DENIED,
                    Vec::new(),
                    store,
                    sync,
                    select,
                ));
            }
            if timers_empty {
                self.clear_queue_bits(tid, QS_TIMER, store, sync, select);
            }
            if send_empty {
                self.clear_queue_bits(tid, QS_SENDMESSAGE, store, sync, select);
            }
            if post_empty {
                self.clear_queue_bits(tid, QS_POSTMESSAGE | QS_ALLPOSTMESSAGE, store, sync, select);
            }
            if let Some(input) = self.inputs.get_mut(&input_id) {
                input.msg_list.retain(|m| m.win != hwnd);
                write_shm_struct::<InputShm>(&input.shared, |shm| {
                    if shm.focus == hwnd {
                        shm.focus = 0;
                    }
                    if shm.active == hwnd {
                        shm.active = 0;
                    }
                    if shm.capture == hwnd {
                        shm.capture = 0;
                    }
                    if shm.menu_owner == hwnd {
                        shm.menu_owner = 0;
                    }
                    if shm.move_size == hwnd {
                        shm.move_size = 0;
                    }
                    if shm.caret == hwnd {
                        shm.caret = 0;
                    }
                });
            }
        }
        wakeups
    }

    #[allow(clippy::too_many_arguments)]
    pub fn post_message(
        &mut self,
        target_hwnd: u32,
        msg: u32,
        wparam: u64,
        lparam: u64,
        windows: &WindowEngine,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(wid) = windows.window_from_handle(target_hwnd) else {
            return Vec::new();
        };
        let Some(tid) = windows.window_tid(wid) else {
            return Vec::new();
        };
        let Some(q) = self.queues.get_mut(&tid) else {
            return Vec::new();
        };
        q.msg_list[POST_MESSAGE].push_back(Message {
            msg_type: MSG_POSTED,
            win: target_hwnd,
            msg,
            wparam,
            lparam,
            x: 0,
            y: 0,
            time: tick_count_ms(),
            data: Vec::new(),
            unique_id: 0,
            result_id: None,
            not_mergeable: false,
        });
        let mut bits = QS_POSTMESSAGE | QS_ALLPOSTMESSAGE;
        if msg == WM_HOTKEY {
            q.hotkey_count += 1;
            bits |= QS_HOTKEY;
        }
        self.set_queue_bits(tid, bits, store, sync, select)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send_notify_message(
        &mut self,
        target_hwnd: u32,
        msg: u32,
        wparam: u64,
        lparam: u64,
        windows: &WindowEngine,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(wid) = windows.window_from_handle(target_hwnd) else {
            return Vec::new();
        };
        let Some(tid) = windows.window_tid(wid) else {
            return Vec::new();
        };
        let Some(q) = self.queues.get_mut(&tid) else {
            return Vec::new();
        };
        q.msg_list[SEND_MESSAGE].push_back(Message {
            msg_type: MSG_NOTIFY,
            win: target_hwnd,
            msg,
            wparam,
            lparam,
            x: 0,
            y: 0,
            time: tick_count_ms(),
            data: Vec::new(),
            unique_id: 0,
            result_id: None,
            not_mergeable: false,
        });
        self.set_queue_bits(tid, QS_SENDMESSAGE, store, sync, select)
    }

    /// Posts an out-of-context `MSG_WINEVENT` message to `post.owner_tid`'s queue,
    /// mirroring Wine C `post_win_event` (`server/queue.c:3086-3124`).
    #[allow(clippy::too_many_arguments)]
    pub fn post_win_event(
        &mut self,
        current_tid: u32,
        post: &WinEventPost,
        user_handles: &UserHandleTable,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(q) = self.queues.get_mut(&post.owner_tid) else {
            return Vec::new();
        };
        let hdr = WineventMsgData {
            hook: post.hook_handle,
            tid: current_tid,
            hook_proc: post.proc_addr,
        };
        let mut data = Vec::with_capacity(size_of::<WineventMsgData>() + post.module.len());
        // Safety: WineventMsgData is #[repr(C)] POD with no uninitialized padding.
        let hdr_bytes = unsafe {
            std::slice::from_raw_parts(
                (&hdr as *const WineventMsgData).cast::<u8>(),
                size_of::<WineventMsgData>(),
            )
        };
        data.extend_from_slice(hdr_bytes);
        data.extend_from_slice(&post.module);
        let full_win = if post.window != 0 {
            user_handles.get_full_handle(post.window)
        } else {
            0
        };
        q.msg_list[SEND_MESSAGE].push_back(Message {
            msg_type: MSG_WINEVENT,
            win: full_win,
            msg: post.event as u32,
            wparam: post.object_id as u32 as u64,
            lparam: post.child_id as u32 as u64,
            x: 0,
            y: 0,
            time: tick_count_ms(),
            data,
            unique_id: 0,
            result_id: None,
            not_mergeable: false,
        });
        self.set_queue_bits(post.owner_tid, QS_SENDMESSAGE, store, sync, select)
    }

    pub fn next_timer_deadline_ns(&self) -> Option<i64> {
        self.queues
            .values()
            .flat_map(|q| q.pending_timers.iter().map(|t| t.when_ns))
            .min()
    }

    pub fn expire_timers(
        &mut self,
        now_ns: i64,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let mut signaled_tids = Vec::new();
        for (&tid, q) in &mut self.queues {
            let mut moved = false;
            let mut i = 0;
            while i < q.pending_timers.len() {
                if q.pending_timers[i].when_ns <= now_ns {
                    let t = q.pending_timers.remove(i);
                    q.expired_timers.push_back(t);
                    moved = true;
                } else {
                    i += 1;
                }
            }
            if moved {
                signaled_tids.push(tid);
            }
        }
        let mut wakeups = Vec::new();
        for tid in signaled_tids {
            wakeups.extend(self.set_queue_bits(tid, QS_TIMER, store, sync, select));
        }
        wakeups
    }

    pub fn expire_result_timeouts(
        &mut self,
        now_ns: i64,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let expired: Vec<u64> = self
            .results
            .iter()
            .filter(|(_, r)| !r.replied && r.timeout_ns.is_some_and(|dl| dl <= now_ns))
            .map(|(&id, _)| id)
            .collect();
        let mut wakeups = Vec::new();
        for rid in expired {
            wakeups.extend(self.store_message_result(
                rid,
                0,
                STATUS_TIMEOUT,
                Vec::new(),
                store,
                sync,
                select,
            ));
        }
        wakeups
    }

    pub fn handle_get_process_idle_event_signal(
        &self,
        tid: u32,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
    ) -> Vec<WaitWakeup> {
        let Some(pid) = threads.get(tid).map(|t| t.pid) else {
            return Vec::new();
        };
        let Some(proc_entry) = procs.get(pid) else {
            return Vec::new();
        };
        proc_entry.signal_idle_event(store, sync, select)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_msg_queue(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
    ) -> RawReply {
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return err_reply(st);
        }
        let locator = get_obj_locator(&self.queues[&tid].shared);
        encode_reply(&GetMsgQueueReply { locator, ..Default::default() }, Vec::new())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_msg_queue_handle(
        &mut self,
        tid: u32,
        procs: &mut ProcessTable,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
    ) -> RawReply {
        let q_obj = match self.get_or_create_queue(
            tid, threads, winsta, store, sync, select, sess, mappings,
        ) {
            Ok(o) => o,
            Err(st) => return err_reply(st),
        };
        let Some(pid) = threads.get(tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let Some(proc_entry) = procs.get_mut(pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        store.grab(q_obj);
        let handle = match proc_entry.handles.alloc(q_obj, SYNCHRONIZE, 0) {
            Ok(h) => h,
            Err(st) => {
                let _ = store.release(q_obj);
                return err_reply(st);
            }
        };
        let idle_event = if let Some(ev_obj) = proc_entry.idle_event {
            store.grab(ev_obj);
            match proc_entry.handles.alloc(ev_obj, GENERIC_ALL, 0) {
                Ok(h) => h,
                Err(_) => {
                    let _ = store.release(ev_obj);
                    0
                }
            }
        } else {
            0
        };
        encode_reply(
            &GetMsgQueueHandleReply {
                handle,
                idle_event,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_queue_fd(
        &mut self,
        tid: u32,
        procs: &ProcessTable,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        store: &mut ObjectStore,
        fd_core: &FdCore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: SetQueueFdRequest = decode_req(req);
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return err_reply(st);
        }
        let Some(pid) = threads.get(tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let Some(entry) = procs.get(pid).and_then(|p| p.handles.get(body.handle)) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        if (entry.access & SYNCHRONIZE) != SYNCHRONIZE {
            return err_reply(STATUS_ACCESS_DENIED);
        }
        let fd_id = match fd_id_from_obj(store, entry.obj) {
            Ok(id) => id,
            Err(st) => return err_reply(st),
        };
        let Some(raw_fd) = fd_core.get_unix_fd(fd_id) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let new_fd = match dup_fd_cloexec(raw_fd) {
            Ok(f) => f,
            Err(st) => return err_reply(st),
        };
        let new_raw = new_fd.as_raw_fd();
        if let Some(q) = self.queues.get_mut(&tid) {
            // Review Focus #3: NEVER drop an OwnedFd before EPOLL_CTL_DEL.
            if let Some(old_fd) = q.fd.take() {
                self.epoll_ops.push(QueueEpollOp::Del {
                    fd: old_fd.as_raw_fd(),
                });
                self.pending_close_fds.push(old_fd);
            }
            self.epoll_ops.push(QueueEpollOp::Add { tid, fd: new_raw });
            q.fd = Some(new_fd);
        }
        RawReply::zeroed()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_queue_mask(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> (RawReply, Vec<WaitWakeup>) {
        let body: SetQueueMaskRequest = decode_req(req);
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return (err_reply(st), Vec::new());
        }
        if body.poll_events != 0 {
            let Some(raw_fd) = self.queues[&tid].fd.as_ref().map(|f| f.as_raw_fd()) else {
                return (RawReply::zeroed(), Vec::new());
            };
            self.clear_queue_bits(tid, QS_DRIVER, store, sync, select);
            self.epoll_ops.push(QueueEpollOp::Mod { tid, fd: raw_fd });
        }
        let mut wake_bits = 0u32;
        let mut changed_bits = 0u32;
        write_shm_struct::<QueueShm>(&self.queues[&tid].shared, |shm| {
            shm.access_time = clock_monotonic_ns();
            shm.wake_mask = body.wake_mask;
            shm.changed_mask = body.changed_mask;
            wake_bits = shm.wake_bits;
            changed_bits = shm.changed_bits;
        });
        let wakeups = self.sync_queue_signal_state(tid, store, sync, select);
        (
            encode_reply(
                &SetQueueMaskReply {
                    wake_bits,
                    changed_bits,
                    ..Default::default()
                },
                Vec::new(),
            ),
            wakeups,
        )
    }

    pub fn handle_get_queue_status(
        &mut self,
        tid: u32,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: GetQueueStatusRequest = decode_req(req);
        let Some(q) = self.queues.get(&tid) else {
            return RawReply::zeroed();
        };
        let mut wake_bits = 0u32;
        let mut changed_bits = 0u32;
        write_shm_struct::<QueueShm>(&q.shared, |shm| {
            wake_bits = shm.wake_bits;
            changed_bits = shm.changed_bits;
            shm.changed_bits &= !body.clear_bits;
        });
        let _ = self.sync_queue_signal_state(tid, store, sync, select);
        encode_reply(
            &GetQueueStatusReply {
                wake_bits,
                changed_bits,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_send_message(
        &mut self,
        sender_tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> (RawReply, Vec<WaitWakeup>) {
        let body: SendMessageRequest = decode_req(req);
        if let Err(st) = self.get_or_create_queue(
            sender_tid, threads, winsta, store, sync, select, sess, mappings,
        ) {
            return (err_reply(st), Vec::new());
        }
        let target_tid = body.id;
        if threads.get(target_tid).is_none() {
            return (err_reply(STATUS_INVALID_HANDLE), Vec::new());
        }
        if !self.queues.contains_key(&target_tid) {
            return (err_reply(STATUS_INVALID_PARAMETER), Vec::new());
        }
        if (body.flags & SEND_MSG_ABORT_IF_HUNG) != 0 && self.is_queue_hung(target_tid) {
            return (err_reply(STATUS_TIMEOUT), Vec::new());
        }
        let (x, y, time) = self
            .desktop_id_for_queue(target_tid)
            .map(|did| self.message_defaults(winsta, did))
            .unwrap_or((0, 0, tick_count_ms()));

        match body.r#type {
            MSG_OTHER_PROCESS | MSG_ASCII | MSG_UNICODE | MSG_CALLBACK => {
                let rid = self.next_result_id;
                self.next_result_id = self.next_result_id.wrapping_add(1);
                // Match Wine C `server/queue.c:alloc_message_result` -> `add_timeout_user`:
                // negative `timeout_t` is relative (100ns ticks from now), not monotonic-absolute.
                let timeout_ns = send_message_timeout_to_deadline_ns(
                    body.timeout,
                    clock_monotonic_ns(),
                    clock_realtime_ns(),
                );
                self.results.insert(
                    rid,
                    MessageResult {
                        msg_type: body.r#type,
                        sender_tid: Some(sender_tid),
                        receiver_tid: Some(target_tid),
                        replied: false,
                        error: STATUS_SUCCESS,
                        result: 0,
                        data: Vec::new(),
                        timeout_ns,
                        callback: body.wparam,
                        callback_data: body.lparam,
                        callback_win: body.win,
                    },
                );
                if let Some(sq) = self.queues.get_mut(&sender_tid) {
                    if body.r#type == MSG_CALLBACK {
                        sq.callback_result.push_front(rid);
                    } else {
                        sq.send_result.push_front(rid);
                    }
                }
                if body.r#type != MSG_CALLBACK {
                    self.clear_queue_bits(sender_tid, QS_SMRESULT, store, sync, select);
                }
                self.queues.get_mut(&target_tid).unwrap().msg_list[SEND_MESSAGE].push_back(
                    Message {
                        msg_type: body.r#type,
                        win: body.win,
                        msg: body.msg,
                        wparam: body.wparam,
                        lparam: body.lparam,
                        x,
                        y,
                        time,
                        data: req.data.clone(),
                        unique_id: 0,
                        result_id: Some(rid),
                        not_mergeable: false,
                    },
                );
                let wakeups =
                    self.set_queue_bits(target_tid, QS_SENDMESSAGE, store, sync, select);
                (RawReply::zeroed(), wakeups)
            }
            MSG_NOTIFY => {
                self.queues.get_mut(&target_tid).unwrap().msg_list[SEND_MESSAGE].push_back(
                    Message {
                        msg_type: MSG_NOTIFY,
                        win: body.win,
                        msg: body.msg,
                        wparam: body.wparam,
                        lparam: body.lparam,
                        x,
                        y,
                        time,
                        data: req.data.clone(),
                        unique_id: 0,
                        result_id: None,
                        not_mergeable: false,
                    },
                );
                let wakeups =
                    self.set_queue_bits(target_tid, QS_SENDMESSAGE, store, sync, select);
                (RawReply::zeroed(), wakeups)
            }
            MSG_POSTED => {
                let rq = self.queues.get_mut(&target_tid).unwrap();
                rq.msg_list[POST_MESSAGE].push_back(Message {
                    msg_type: MSG_POSTED,
                    win: body.win,
                    msg: body.msg,
                    wparam: body.wparam,
                    lparam: body.lparam,
                    x,
                    y,
                    time,
                    data: req.data.clone(),
                    unique_id: 0,
                    result_id: None,
                    not_mergeable: false,
                });
                let mut bits = QS_POSTMESSAGE | QS_ALLPOSTMESSAGE;
                if body.msg == WM_HOTKEY {
                    rq.hotkey_count += 1;
                    bits |= QS_HOTKEY;
                }
                let wakeups = self.set_queue_bits(target_tid, bits, store, sync, select);
                (RawReply::zeroed(), wakeups)
            }
            _ => (err_reply(STATUS_INVALID_PARAMETER), Vec::new()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_post_quit_message(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> (RawReply, Vec<WaitWakeup>) {
        let body: PostQuitMessageRequest = decode_req(req);
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return (err_reply(st), Vec::new());
        }
        if let Some(q) = self.queues.get_mut(&tid) {
            q.quit_message = true;
            q.exit_code = body.exit_code;
        }
        let wakeups = self.set_queue_bits(
            tid,
            QS_POSTMESSAGE | QS_ALLPOSTMESSAGE,
            store,
            sync,
            select,
        );
        (RawReply::zeroed(), wakeups)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_send_hardware_message(
        &mut self,
        tid: u32,
        procs: &ProcessTable,
        threads: &mut ThreadTable,
        winsta: &mut WinStaEngine,
        windows: &WindowEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> (RawReply, Vec<WaitWakeup>) {
        let body: SendHardwareMessageRequest = decode_req(req);
        let origin = if (body.flags & SEND_HWMSG_INJECTED) != 0 {
            IMO_INJECTED
        } else {
            IMO_HARDWARE
        };
        if origin == IMO_INJECTED
            && let Err(st) =
                self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return (err_reply(st), Vec::new());
        }
        let desktop_id = if body.win != 0 {
            windows
                .window_from_handle(body.win)
                .and_then(|wid| windows.window_desktop(wid))
        } else {
            self.desktop_id_for_queue(tid)
                .or_else(|| winsta.get_thread_desktop_id(threads, store, tid))
        };
        let Some(desktop_id) = desktop_id else {
            return (err_reply(STATUS_ACCESS_DENIED), Vec::new());
        };
        if origin == IMO_INJECTED
            && self.desktop_id_for_queue(tid) != Some(desktop_id)
        {
            return (err_reply(STATUS_ACCESS_DENIED), Vec::new());
        }
        let (prev_x, prev_y) = winsta
            .desktop_shm_ref(desktop_id)
            .map(|r| {
                let ds = read_shm_struct::<DesktopShm>(r);
                (ds.cursor.x, ds.cursor.y)
            })
            .unwrap_or((0, 0));

        let mut wakeups = Vec::new();
        let hw_type = unsafe { body.input.r#type };
        match hw_type {
            INPUT_MOUSE => {
                let m = unsafe { body.input.mouse };
                let time = if m.time != 0 { m.time } else { tick_count_ms() };
                let (x, y) = if (m.flags & MOUSEEVENTF_MOVE) != 0 {
                    if (m.flags & MOUSEEVENTF_ABSOLUTE) != 0 {
                        (m.x, m.y)
                    } else {
                        (prev_x.wrapping_add(m.x), prev_y.wrapping_add(m.y))
                    }
                } else {
                    (prev_x, prev_y)
                };
                if (body.flags & SEND_HWMSG_NO_RAW) == 0
                    && let Some(fg_pid) =
                        self.foreground_pid_for_desktop(desktop_id, body.win, winsta, windows, threads)
                {
                    let raw_payload = rawmouse_bytes(m.x, m.y, m.flags, m.data, m.info);
                    wakeups.extend(self.dispatch_rawinput_message(
                        desktop_id,
                        fg_pid,
                        HwMsgSource {
                            device: IMDT_MOUSE,
                            origin,
                        },
                        time,
                        WM_INPUT,
                        m.flags,
                        Rawinput {
                            r#type: RIM_TYPEMOUSE,
                            device: WINE_MOUSE_HANDLE,
                            wparam: 0,
                            usage: usage_u32(HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_MOUSE),
                        },
                        &raw_payload,
                        m.info,
                        procs,
                        threads,
                        winsta,
                        windows,
                        store,
                        sync,
                        select,
                    ));
                }
                if (body.flags & SEND_HWMSG_NO_MSG) == 0 {
                    let events: &[(u32, u32, u64)] = &[
                        (MOUSEEVENTF_MOVE, WM_MOUSEMOVE, 0),
                        (MOUSEEVENTF_LEFTDOWN, WM_LBUTTONDOWN, 0),
                        (MOUSEEVENTF_LEFTUP, WM_LBUTTONUP, 0),
                        (MOUSEEVENTF_RIGHTDOWN, WM_RBUTTONDOWN, 0),
                        (MOUSEEVENTF_RIGHTUP, WM_RBUTTONUP, 0),
                        (MOUSEEVENTF_MIDDLEDOWN, WM_MBUTTONDOWN, 0),
                        (MOUSEEVENTF_MIDDLEUP, WM_MBUTTONUP, 0),
                        (
                            MOUSEEVENTF_XDOWN,
                            WM_XBUTTONDOWN,
                            ((m.data & 0xFFFF) as u64) << 16,
                        ),
                        (
                            MOUSEEVENTF_XUP,
                            WM_XBUTTONUP,
                            ((m.data & 0xFFFF) as u64) << 16,
                        ),
                        (
                            MOUSEEVENTF_WHEEL,
                            WM_MOUSEWHEEL,
                            ((m.data & 0xFFFF) as u64) << 16,
                        ),
                        (
                            MOUSEEVENTF_HWHEEL,
                            WM_MOUSEHWHEEL,
                            ((m.data & 0xFFFF) as u64) << 16,
                        ),
                    ];
                    let source = HwMsgSource {
                        device: IMDT_MOUSE,
                        origin,
                    };
                    for &(bit, msg_code, wparam) in events {
                        if (m.flags & bit) == 0 {
                            continue;
                        }
                        let hdr = HardwareMsgData {
                            info: m.info,
                            size: size_of::<HardwareMsgData>() as u32,
                            flags: if origin == IMO_INJECTED {
                                LLMHF_INJECTED
                            } else {
                                0
                            },
                            source,
                            ..Default::default()
                        };
                        let msg = Message {
                            msg_type: MSG_HARDWARE,
                            win: body.win,
                            msg: msg_code,
                            wparam,
                            lparam: 0,
                            x,
                            y,
                            time,
                            data: encode_hardware_msg_data(&hdr, &[]),
                            unique_id: 0,
                            result_id: None,
                            not_mergeable: (m.flags & MOUSEEVENTF_MOVE_NOCOALESCE) != 0,
                        };
                        wakeups.extend(self.queue_hardware_message(
                            desktop_id,
                            msg,
                            false,
                            false,
                            winsta,
                            windows,
                            procs,
                            threads,
                            store,
                            sync,
                            select,
                        ));
                    }
                }
            }
            INPUT_KEYBOARD => {
                let k = unsafe { body.input.kbd };
                let time = if k.time != 0 { k.time } else { tick_count_ms() };
                let unicode = (k.flags & KEYEVENTF_UNICODE) != 0;
                let mut vkey = k.vkey;
                if vkey == 0 && unicode {
                    vkey = VK_PACKET;
                }
                let msg_code = if (k.flags & KEYEVENTF_KEYUP) != 0 {
                    WM_KEYUP
                } else {
                    WM_KEYDOWN
                };
                if (body.flags & SEND_HWMSG_NO_RAW) == 0
                    && let Some(fg_pid) =
                        self.foreground_pid_for_desktop(desktop_id, body.win, winsta, windows, threads)
                {
                    let raw_payload = rawkeyboard_bytes(k.scan, vkey, k.flags, msg_code, k.info);
                    wakeups.extend(self.dispatch_rawinput_message(
                        desktop_id,
                        fg_pid,
                        HwMsgSource {
                            device: IMDT_KEYBOARD,
                            origin,
                        },
                        time,
                        WM_INPUT,
                        k.flags,
                        Rawinput {
                            r#type: RIM_TYPEKEYBOARD,
                            device: WINE_KEYBOARD_HANDLE,
                            wparam: 0,
                            usage: usage_u32(HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_KEYBOARD),
                        },
                        &raw_payload,
                        k.info,
                        procs,
                        threads,
                        winsta,
                        windows,
                        store,
                        sync,
                        select,
                    ));
                }
                if (body.flags & SEND_HWMSG_NO_MSG) == 0 {
                    let mut lparam = (k.scan as u64) << 16;
                    if (k.flags & KEYEVENTF_EXTENDEDKEY) != 0 {
                        lparam |= KF_EXTENDED << 16;
                    }
                    if (k.flags & KEYEVENTF_KEYUP) != 0 {
                        lparam |= (KF_UP | KF_REPEAT) << 16;
                    }
                    let hdr = HardwareMsgData {
                        info: k.info,
                        size: size_of::<HardwareMsgData>() as u32,
                        flags: if origin == IMO_INJECTED {
                            LLKHF_INJECTED
                        } else {
                            0
                        },
                        source: HwMsgSource {
                            device: IMDT_KEYBOARD,
                            origin,
                        },
                        ..Default::default()
                    };
                    let msg = Message {
                        msg_type: MSG_HARDWARE,
                        win: body.win,
                        msg: msg_code,
                        wparam: vkey as u64,
                        lparam,
                        x: prev_x,
                        y: prev_y,
                        time,
                        data: encode_hardware_msg_data(&hdr, &[]),
                        unique_id: 0,
                        result_id: None,
                        not_mergeable: true,
                    };
                    wakeups.extend(self.queue_hardware_message(
                        desktop_id,
                        msg,
                        true,
                        false,
                        winsta,
                        windows,
                        procs,
                        threads,
                        store,
                        sync,
                        select,
                    ));
                }
            }
            INPUT_HARDWARE => {
                let h = unsafe { body.input.hw };
                let source = HwMsgSource {
                    device: IMDT_UNAVAILABLE,
                    origin,
                };
                if h.msg == WM_INPUT || h.msg == WM_INPUT_DEVICE_CHANGE {
                    let expected = h.hid.length.checked_mul(h.hid.count);
                    if expected != Some(req.data.len() as u32) {
                        return (err_reply(STATUS_INVALID_PARAMETER), wakeups);
                    }
                    if let Some(fg_pid) =
                        self.foreground_pid_for_desktop(desktop_id, body.win, winsta, windows, threads)
                    {
                        let mut payload = Vec::with_capacity(RAWHID_HEADER_SIZE + req.data.len());
                        payload.extend_from_slice(&h.hid.length.to_le_bytes());
                        payload.extend_from_slice(&h.hid.count.to_le_bytes());
                        payload.extend_from_slice(&req.data);
                        wakeups.extend(self.dispatch_rawinput_message(
                            desktop_id,
                            fg_pid,
                            source,
                            tick_count_ms(),
                            h.msg,
                            0,
                            Rawinput {
                                r#type: RIM_TYPEHID,
                                device: h.hid.device,
                                wparam: h.wparam as u32,
                                usage: h.hid.usage,
                            },
                            &payload,
                            0,
                            procs,
                            threads,
                            winsta,
                            windows,
                            store,
                            sync,
                            select,
                        ));
                    }
                } else {
                    let hdr = HardwareMsgData {
                        info: 0,
                        size: size_of::<HardwareMsgData>() as u32,
                        source,
                        ..Default::default()
                    };
                    let msg = Message {
                        msg_type: MSG_HARDWARE,
                        win: body.win,
                        msg: h.msg,
                        wparam: h.wparam,
                        lparam: h.lparam,
                        x: prev_x,
                        y: prev_y,
                        time: tick_count_ms(),
                        data: encode_hardware_msg_data(&hdr, &[]),
                        unique_id: 0,
                        result_id: None,
                        not_mergeable: true,
                    };
                    wakeups.extend(self.queue_hardware_message(
                        desktop_id,
                        msg,
                        true,
                        false,
                        winsta,
                        windows,
                        procs,
                        threads,
                        store,
                        sync,
                        select,
                    ));
                }
            }
            _ => return (err_reply(STATUS_INVALID_PARAMETER), wakeups),
        }

        let (new_x, new_y) = winsta
            .desktop_shm_ref(desktop_id)
            .map(|r| {
                let ds = read_shm_struct::<DesktopShm>(r);
                (ds.cursor.x, ds.cursor.y)
            })
            .unwrap_or((prev_x, prev_y));
        (
            encode_reply(
                &SendHardwareMessageReply {
                    wait: 0,
                    prev_x,
                    prev_y,
                    new_x,
                    new_y,
                    ..Default::default()
                },
                Vec::new(),
            ),
            wakeups,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_message(
        &mut self,
        tid: u32,
        procs: &ProcessTable,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        windows: &mut WindowEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> (RawReply, Vec<WaitWakeup>) {
        let body: GetMessageRequest = decode_req(req);
        let get_win = body.get_win;
        if get_win != 0 && get_win != 1 && get_win != u32::MAX && windows.window_from_handle(get_win).is_none() {
            return (err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE)), Vec::new());
        }
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return (err_reply(st), Vec::new());
        }
        let reply_max = req.reply_max_size() as usize;
        let mut wakeups = Vec::new();

        // 1. Internal driver hardware messages first (always removed immediately).
        let (drv_rep, drv_wakes) = self.get_hardware_message(
            tid,
            body.hw_id,
            get_win,
            WM_WINE_FIRST_DRIVER_MSG,
            WM_WINE_LAST_DRIVER_MSG,
            body.flags,
            reply_max,
            procs,
            threads,
            winsta,
            windows,
            store,
            sync,
            select,
        );
        wakeups.extend(drv_wakes);
        if let Some(rep) = drv_rep {
            return (rep, wakeups);
        }
        if body.internal != 0 {
            return (err_reply(STATUS_PENDING), wakeups);
        }

        write_shm_struct::<QueueShm>(&self.queues[&tid].shared, |shm| {
            shm.access_time = clock_monotonic_ns();
        });

        // 2. Sent messages (SEND_MESSAGE).
        if let Some(front_len) = self.queues[&tid].msg_list[SEND_MESSAGE]
            .front()
            .map(|m| m.data.len())
        {
            if front_len > reply_max {
                return (overflow_reply(front_len), wakeups);
            }
            let msg = self.queues.get_mut(&tid).unwrap().msg_list[SEND_MESSAGE]
                .pop_front()
                .unwrap();
            if let Some(rid) = msg.result_id {
                self.queues.get_mut(&tid).unwrap().recv_result.push(rid);
            }
            if self.queues[&tid].msg_list[SEND_MESSAGE].is_empty() {
                self.clear_queue_bits(tid, QS_SENDMESSAGE, store, sync, select);
            }
            let reply = GetMessageReply {
                win: msg.win,
                msg: msg.msg,
                wparam: msg.wparam,
                lparam: msg.lparam,
                r#type: msg.msg_type,
                x: msg.x,
                y: msg.y,
                time: msg.time,
                total: msg.data.len() as u32,
                ..Default::default()
            };
            return (encode_reply(&reply, msg.data), wakeups);
        }

        let mut filter = body.flags >> 16;
        if filter == 0 {
            filter = QS_ALLINPUT;
        }
        write_shm_struct::<QueueShm>(&self.queues[&tid].shared, |shm| {
            if (filter & QS_POSTMESSAGE) != 0 {
                shm.changed_bits &= !(QS_POSTMESSAGE | QS_HOTKEY | QS_TIMER);
                if body.get_first == 0 && body.get_last == u32::MAX {
                    shm.changed_bits &= !QS_ALLPOSTMESSAGE;
                }
            }
            if (filter & QS_INPUT) != 0 {
                shm.changed_bits &= !QS_INPUT;
            }
            if (filter & QS_PAINT) != 0 {
                shm.changed_bits &= !QS_PAINT;
            }
        });
        wakeups.extend(self.sync_queue_signal_state(tid, store, sync, select));

        // 3. Posted messages (POST_MESSAGE).
        if (filter & QS_POSTMESSAGE) != 0
            && let Some(rep) = self.get_posted_message(
                tid,
                get_win,
                body.get_first,
                body.get_last,
                body.flags,
                reply_max,
                windows,
                store,
                sync,
                select,
            )
        {
            return (rep, wakeups);
        }

        // 4. Hotkey messages.
        if (filter & QS_HOTKEY) != 0
            && self.queues[&tid].hotkey_count > 0
            && body.get_first <= WM_HOTKEY
            && body.get_last >= WM_HOTKEY
            && let Some(rep) = self.get_posted_message(
                tid,
                get_win,
                WM_HOTKEY,
                WM_HOTKEY,
                body.flags,
                reply_max,
                windows,
                store,
                sync,
                select,
            )
        {
            return (rep, wakeups);
        }

        // 5. Quit message (only when no posted messages pending).
        if (filter & QS_POSTMESSAGE) != 0 && self.queues[&tid].quit_message {
            let exit_code = self.queues[&tid].exit_code;
            if (body.flags & PM_REMOVE) != 0 {
                let q = self.queues.get_mut(&tid).unwrap();
                q.quit_message = false;
                if q.msg_list[POST_MESSAGE].is_empty() {
                    self.clear_queue_bits(
                        tid,
                        QS_POSTMESSAGE | QS_ALLPOSTMESSAGE,
                        store,
                        sync,
                        select,
                    );
                }
            }
            let (x, y, time) = self
                .desktop_id_for_queue(tid)
                .map(|did| self.message_defaults(winsta, did))
                .unwrap_or((0, 0, tick_count_ms()));
            let reply = GetMessageReply {
                win: 0,
                msg: WM_QUIT,
                wparam: exit_code as u64,
                lparam: 0,
                r#type: MSG_POSTED,
                x,
                y,
                time,
                total: 0,
                ..Default::default()
            };
            return (encode_reply(&reply, Vec::new()), wakeups);
        }

        // 6. Hardware messages.
        if (filter & QS_INPUT) != 0 && filter_contains_hw_range(body.get_first, body.get_last) {
            let (hw_rep, hw_wakes) = self.get_hardware_message(
                tid,
                body.hw_id,
                get_win,
                body.get_first,
                body.get_last,
                body.flags,
                reply_max,
                procs,
                threads,
                winsta,
                windows,
                store,
                sync,
                select,
            );
            wakeups.extend(hw_wakes);
            if let Some(rep) = hw_rep {
                return (rep, wakeups);
            }
        }

        // 7. WM_PAINT (keep paint_count & QS_PAINT synchronized with find_window_to_repaint).
        if (filter & QS_PAINT) != 0
            && self.queues[&tid].paint_count > 0
            && check_msg_filter(WM_PAINT, body.get_first, body.get_last)
        {
            let win = windows.find_window_to_repaint(tid, get_win);
            if win != 0 {
                let q = self.queues.get_mut(&tid).unwrap();
                q.paint_count = (q.paint_count - 1).max(0);
                if q.paint_count == 0 {
                    self.clear_queue_bits(tid, QS_PAINT, store, sync, select);
                }
                let (x, y, time) = self
                    .desktop_id_for_queue(tid)
                    .map(|did| self.message_defaults(winsta, did))
                    .unwrap_or((0, 0, tick_count_ms()));
                let reply = GetMessageReply {
                    win,
                    msg: WM_PAINT,
                    wparam: 0,
                    lparam: 0,
                    r#type: MSG_POSTED,
                    x,
                    y,
                    time,
                    total: 0,
                    ..Default::default()
                };
                return (encode_reply(&reply, Vec::new()), wakeups);
            } else if get_win == 0 {
                let q = self.queues.get_mut(&tid).unwrap();
                q.paint_count = 0;
                self.clear_queue_bits(tid, QS_PAINT, store, sync, select);
            }
        }

        // 8. Expired WM_TIMER.
        if (filter & QS_TIMER) != 0 {
            let pos = self.queues[&tid].expired_timers.iter().position(|t| {
                match_window(windows, get_win, t.win)
                    && check_msg_filter(t.msg, body.get_first, body.get_last)
            });
            if let Some(idx) = pos {
                let (win, msg, id, lparam) = if (body.flags & PM_REMOVE) != 0 {
                    let q = self.queues.get_mut(&tid).unwrap();
                    let mut t = q.expired_timers.remove(idx).unwrap();
                    let res = (t.win, t.msg, t.id, t.lparam);
                    if t.rate_ms > 0 {
                        t.when_ns = clock_monotonic_ns() + (t.rate_ms as i64) * 1_000_000;
                        q.pending_timers.push(t);
                    }
                    if q.expired_timers.is_empty() {
                        self.clear_queue_bits(tid, QS_TIMER, store, sync, select);
                    }
                    res
                } else {
                    let t = &self.queues[&tid].expired_timers[idx];
                    (t.win, t.msg, t.id, t.lparam)
                };
                let (x, y, time) = self
                    .desktop_id_for_queue(tid)
                    .map(|did| self.message_defaults(winsta, did))
                    .unwrap_or((0, 0, tick_count_ms()));
                let reply = GetMessageReply {
                    win,
                    msg,
                    wparam: id,
                    lparam,
                    r#type: MSG_POSTED,
                    x,
                    y,
                    time,
                    total: 0,
                    ..Default::default()
                };
                return (encode_reply(&reply, Vec::new()), wakeups);
            }
        }

        // Queue empty: update wake/changed masks and signal process.idle_event (WaitForInputIdle).
        write_shm_struct::<QueueShm>(&self.queues[&tid].shared, |shm| {
            shm.wake_mask = body.wake_mask;
            shm.changed_mask = body.changed_mask;
        });
        wakeups.extend(self.sync_queue_signal_state(tid, store, sync, select));
        let shm = read_shm_struct::<QueueShm>(&self.queues[&tid].shared);
        if (shm.wake_bits & (QS_INPUT | QS_POSTMESSAGE | QS_SENDMESSAGE | QS_HOTKEY | QS_PAINT | QS_TIMER)) == 0 {
            wakeups.extend(self.handle_get_process_idle_event_signal(
                tid, procs, threads, store, sync, select,
            ));
        }
        (err_reply(STATUS_PENDING), wakeups)
    }

    pub fn handle_reply_message(
        &mut self,
        tid: u32,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        req: &RawRequest,
    ) -> (RawReply, Vec<WaitWakeup>) {
        let body: ReplyMessageRequest = decode_req(req);
        if !self.queues.contains_key(&tid) {
            return (err_reply(STATUS_ACCESS_DENIED), Vec::new());
        }
        let wakeups = self.reply_top_message(
            tid,
            body.result,
            STATUS_SUCCESS,
            body.remove != 0,
            req.data.clone(),
            store,
            sync,
            select,
        );
        (RawReply::zeroed(), wakeups)
    }

    pub fn handle_accept_hardware_message(
        &mut self,
        tid: u32,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: AcceptHardwareMessageRequest = decode_req(req);
        if !self.queues.contains_key(&tid) {
            return err_reply(STATUS_ACCESS_DENIED);
        }
        self.release_hardware_message(tid, body.hw_id, store, sync, select);
        RawReply::zeroed()
    }

    pub fn handle_get_message_reply(
        &mut self,
        tid: u32,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: GetMessageReplyRequest = decode_req(req);
        if !self.queues.contains_key(&tid) {
            return err_reply(STATUS_ACCESS_DENIED);
        }
        let Some(front_rid) = self.queues[&tid].send_result.front().copied() else {
            return err_reply(STATUS_PENDING);
        };
        let Some((replied, result_val, error_val)) = self
            .results
            .get(&front_rid)
            .map(|r| (r.replied, r.result, r.error))
        else {
            self.queues.get_mut(&tid).unwrap().send_result.pop_front();
            self.clear_queue_bits(tid, QS_SMRESULT, store, sync, select);
            return err_reply(STATUS_PENDING);
        };
        if !replied && body.cancel == 0 {
            return err_reply(STATUS_PENDING);
        }

        let mut data = Vec::new();
        let mut status = STATUS_PENDING;
        let mut reply_val = 0u64;
        if replied {
            reply_val = result_val;
            status = error_val;
            if let Some(res) = self.results.get_mut(&front_rid) {
                let max_len = (req.reply_max_size() as usize).min(res.data.len());
                data = res.data[..max_len].to_vec();
            }
        }
        self.queues.get_mut(&tid).unwrap().send_result.pop_front();
        if let Some(res) = self.results.get_mut(&front_rid) {
            res.sender_tid = None;
            if res.receiver_tid.is_none() {
                self.results.remove(&front_rid);
            }
        }
        let next_replied = self.queues[&tid]
            .send_result
            .front()
            .and_then(|rid| self.results.get(rid))
            .is_some_and(|r| r.replied);
        if next_replied {
            let _ = self.set_queue_bits(tid, QS_SMRESULT, store, sync, select);
        } else {
            self.clear_queue_bits(tid, QS_SMRESULT, store, sync, select);
        }

        let mut reply = encode_reply(
            &GetMessageReplyReply {
                result: reply_val,
                ..Default::default()
            },
            data,
        );
        reply.set_error(status);
        reply
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_win_timer(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        windows: &WindowEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: SetWinTimerRequest = decode_req(req);
        let Some(caller_pid) = threads.get(tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let (target_tid, win, id) = if body.win != 0 {
            let Some(wid) = windows.window_from_handle(body.win) else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            let Some(wtid) = windows.window_tid(wid) else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            if windows.window_pid(wid) != Some(caller_pid) {
                return err_reply(STATUS_ACCESS_DENIED);
            }
            if let Err(st) =
                self.get_or_create_queue(wtid, threads, winsta, store, sync, select, sess, mappings)
            {
                return err_reply(st);
            }
            let q = self.queues.get_mut(&wtid).unwrap();
            q.pending_timers
                .retain(|t| !(t.win == body.win && t.msg == body.msg && t.id == body.id));
            q.expired_timers
                .retain(|t| !(t.win == body.win && t.msg == body.msg && t.id == body.id));
            (wtid, body.win, body.id)
        } else {
            if let Err(st) =
                self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
            {
                return err_reply(st);
            }
            let id = if body.id != 0 {
                let q = self.queues.get_mut(&tid).unwrap();
                let had = q
                    .pending_timers
                    .iter()
                    .chain(q.expired_timers.iter())
                    .any(|t| t.win == 0 && t.msg == body.msg && t.id == body.id);
                if had {
                    q.pending_timers
                        .retain(|t| !(t.win == 0 && t.msg == body.msg && t.id == body.id));
                    q.expired_timers
                        .retain(|t| !(t.win == 0 && t.msg == body.msg && t.id == body.id));
                    body.id
                } else {
                    match Self::alloc_timer_id(q, body.msg) {
                        Ok(nid) => nid,
                        Err(st) => return err_reply(st),
                    }
                }
            } else {
                let q = &self.queues[&tid];
                match Self::alloc_timer_id(q, body.msg) {
                    Ok(nid) => nid,
                    Err(st) => return err_reply(st),
                }
            };
            let q = self.queues.get_mut(&tid).unwrap();
            q.next_timer_id = if id <= 0x101 { 0x7FFF } else { id - 1 };
            (tid, 0, id)
        };
        let when_ns = clock_monotonic_ns() + (body.rate as i64) * 1_000_000;
        self.queues
            .get_mut(&target_tid)
            .unwrap()
            .pending_timers
            .push(Timer {
                when_ns,
                rate_ms: body.rate,
                win,
                msg: body.msg,
                id,
                lparam: body.lparam,
            });
        encode_reply(&SetWinTimerReply { id, ..Default::default() }, Vec::new())
    }

    pub fn handle_kill_win_timer(
        &mut self,
        tid: u32,
        threads: &ThreadTable,
        windows: &WindowEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: KillWinTimerRequest = decode_req(req);
        let Some(caller_pid) = threads.get(tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let (target_tid, win) = if body.win != 0 {
            let Some(wid) = windows.window_from_handle(body.win) else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            let Some(wtid) = windows.window_tid(wid) else {
                return err_reply(STATUS_INVALID_HANDLE);
            };
            if windows.window_pid(wid) != Some(caller_pid) {
                return err_reply(STATUS_ACCESS_DENIED);
            }
            (wtid, body.win)
        } else {
            (tid, 0)
        };
        let Some(q) = self.queues.get_mut(&target_tid) else {
            return err_reply(STATUS_INVALID_PARAMETER);
        };
        let p_before = q.pending_timers.len();
        q.pending_timers
            .retain(|t| !(t.win == win && t.msg == body.msg && t.id == body.id));
        let e_before = q.expired_timers.len();
        q.expired_timers
            .retain(|t| !(t.win == win && t.msg == body.msg && t.id == body.id));
        if q.pending_timers.len() == p_before && q.expired_timers.len() == e_before {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        RawReply::zeroed()
    }

    pub fn handle_is_window_hung(&self, windows: &WindowEngine, req: &RawRequest) -> RawReply {
        let body: IsWindowHungRequest = decode_req(req);
        let is_hung = windows
            .window_from_handle(body.win)
            .and_then(|wid| windows.window_tid(wid))
            .is_some_and(|tid| self.is_queue_hung(tid));
        encode_reply(
            &IsWindowHungReply {
                is_hung: i32::from(is_hung),
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_get_thread_input(
        &self,
        tid: u32,
        threads: &ThreadTable,
        winsta: &WinStaEngine,
        store: &ObjectStore,
        req: &RawRequest,
    ) -> RawReply {
        let body: GetThreadInputRequest = decode_req(req);
        let input_ref = if body.tid != 0 {
            if threads.get(body.tid).is_none() {
                return err_reply(STATUS_INVALID_HANDLE);
            }
            self.queues
                .get(&body.tid)
                .and_then(|q| self.inputs.get(&q.input_id))
        } else {
            let Some(did) = winsta.get_thread_desktop_id(threads, store, tid) else {
                return err_reply(STATUS_ACCESS_DENIED);
            };
            winsta.get_desktop(did).and_then(|d| {
                let fg_obj = d.foreground_input?;
                self.inputs.values().find(|i| i.obj == fg_obj)
            })
        };
        let locator = input_ref
            .map(|i| get_obj_locator(&i.shared))
            .unwrap_or_default();
        encode_reply(
            &GetThreadInputReply {
                locator,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_attach_thread_input(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &mut WinStaEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: AttachThreadInputRequest = decode_req(req);
        if threads.get(body.tid_from).is_none() || threads.get(body.tid_to).is_none() {
            return err_reply(STATUS_INVALID_HANDLE);
        }
        if body.tid_from == body.tid_to {
            return err_reply(STATUS_ACCESS_DENIED);
        }
        let Some(desk_from) = winsta.get_thread_desktop_id(threads, store, body.tid_from) else {
            return err_reply(STATUS_ACCESS_DENIED);
        };
        let Some(desk_to) = winsta.get_thread_desktop_id(threads, store, body.tid_to) else {
            return err_reply(STATUS_ACCESS_DENIED);
        };
        if (body.tid_from == tid || body.tid_to == tid) && !self.queues.contains_key(&tid) {
            let _ =
                self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings);
        }
        if desk_from != desk_to
            || !self.queues.contains_key(&body.tid_from)
            || !self.queues.contains_key(&body.tid_to)
        {
            return err_reply(STATUS_INVALID_PARAMETER);
        }

        if body.attach != 0 {
            let old_in = self.queues[&body.tid_from].input_id;
            let new_in = self.queues[&body.tid_to].input_id;
            let mut to_move = vec![body.tid_from, body.tid_to];
            let mut old_atts = Vec::new();
            if let Some(oi) = self.inputs.get_mut(&old_in) {
                oi.attachments.push((body.tid_from, body.tid_to));
                for &(a, b) in &oi.attachments {
                    if !to_move.contains(&a) {
                        to_move.push(a);
                    }
                    if !to_move.contains(&b) {
                        to_move.push(b);
                    }
                }
                if old_in != new_in {
                    old_atts = std::mem::take(&mut oi.attachments);
                }
            }
            for mtid in to_move {
                self.assign_thread_input(mtid, new_in, winsta, store, sess);
            }
            if old_in != new_in
                && let Some(ni) = self.inputs.get_mut(&new_in)
            {
                ni.attachments.extend(old_atts);
            }
        } else {
            let old_in = self.queues[&body.tid_from].input_id;
            let mut found = 0usize;
            if let Some(oi) = self.inputs.get_mut(&old_in) {
                let mut i = 0;
                while i < oi.attachments.len() {
                    let (a, b) = oi.attachments[i];
                    let matches = (a == body.tid_from || a == body.tid_to)
                        && (b == body.tid_from || b == body.tid_to);
                    if matches {
                        found += 1;
                        if found == 1 {
                            oi.attachments.remove(i);
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
            }
            if found == 0 {
                return err_reply(STATUS_INVALID_PARAMETER);
            }
            if found > 1 {
                return RawReply::zeroed();
            }
            let new_in = match self.create_thread_input(desk_from, winsta, store, sess, mappings) {
                Ok(id) => id,
                Err(st) => return err_reply(st),
            };
            self.assign_thread_input(body.tid_from, new_in, winsta, store, sess);
        }
        RawReply::zeroed()
    }

    fn check_queue_input_window(&self, tid: u32, handle: u32, windows: &WindowEngine) -> bool {
        if handle == 0 {
            return true;
        }
        let Some(wid) = windows.window_from_handle(handle) else {
            return false;
        };
        let Some(wtid) = windows.window_tid(wid) else {
            return false;
        };
        let Some(my_in) = self.queues.get(&tid).map(|q| q.input_id) else {
            return false;
        };
        self.queues
            .get(&wtid)
            .is_some_and(|q| q.input_id == my_in)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_focus_window(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        windows: &WindowEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: SetFocusWindowRequest = decode_req(req);
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return err_reply(st);
        }
        let mut previous = 0u32;
        if self.check_queue_input_window(tid, body.handle, windows) {
            let input_id = self.queues[&tid].input_id;
            write_shm_struct::<InputShm>(&self.inputs[&input_id].shared, |shm| {
                previous = shm.focus;
                shm.focus = body.handle;
            });
        }
        encode_reply(
            &SetFocusWindowReply {
                previous,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_active_window(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        windows: &mut WindowEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: SetActiveWindowRequest = decode_req(req);
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return err_reply(st);
        }
        let mut previous = 0u32;
        if self.check_queue_input_window(tid, body.handle, windows) {
            if body.handle != 0
                && let Err(st) = windows.make_window_active(body.handle)
            {
                return err_reply(st);
            }
            let input_id = self.queues[&tid].input_id;
            write_shm_struct::<InputShm>(&self.inputs[&input_id].shared, |shm| {
                previous = shm.active;
                shm.active = body.handle;
            });
        }
        encode_reply(
            &SetActiveWindowReply {
                previous,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_capture_window(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        windows: &WindowEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: SetCaptureWindowRequest = decode_req(req);
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return err_reply(st);
        }
        let mut previous = 0u32;
        let mut full_handle = 0u32;
        if self.check_queue_input_window(tid, body.handle, windows) {
            let input_id = self.queues[&tid].input_id;
            let cur = read_shm_struct::<InputShm>(&self.inputs[&input_id].shared);
            if cur.menu_owner != 0 && (body.flags & CAPTURE_MENU) == 0 {
                return err_reply(STATUS_ACCESS_DENIED);
            }
            write_shm_struct::<InputShm>(&self.inputs[&input_id].shared, |shm| {
                previous = shm.capture;
                shm.capture = body.handle;
                shm.menu_owner = if (body.flags & CAPTURE_MENU) != 0 {
                    body.handle
                } else {
                    0
                };
                shm.move_size = if (body.flags & CAPTURE_MOVESIZE) != 0 {
                    body.handle
                } else {
                    0
                };
                full_handle = shm.capture;
            });
        }
        encode_reply(
            &SetCaptureWindowReply {
                previous,
                full_handle,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_caret_window(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        windows: &WindowEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: SetCaretWindowRequest = decode_req(req);
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return err_reply(st);
        }
        let mut reply = SetCaretWindowReply::default();
        if self.check_queue_input_window(tid, body.handle, windows) {
            let input_id = self.queues[&tid].input_id;
            let cur = read_shm_struct::<InputShm>(&self.inputs[&input_id].shared);
            let input = self.inputs.get_mut(&input_id).unwrap();
            reply.previous = cur.caret;
            reply.old_rect = cur.caret_rect;
            reply.old_hide = input.caret_hide;
            reply.old_state = input.caret_state;
            input.caret_hide = 1;
            input.caret_state = 0;
            write_shm_struct::<InputShm>(&input.shared, |shm| {
                shm.caret = body.handle;
                shm.caret_rect = Rectangle {
                    left: 0,
                    top: 0,
                    right: body.width,
                    bottom: body.height,
                };
            });
        }
        encode_reply(&reply, Vec::new())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_caret_info(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: SetCaretInfoRequest = decode_req(req);
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return err_reply(st);
        }
        let input_id = self.queues[&tid].input_id;
        let cur = read_shm_struct::<InputShm>(&self.inputs[&input_id].shared);
        let input = self.inputs.get_mut(&input_id).unwrap();
        let reply = SetCaretInfoReply {
            full_handle: cur.caret,
            old_rect: cur.caret_rect,
            old_hide: input.caret_hide,
            old_state: input.caret_state,
            ..Default::default()
        };
        if body.handle != 0 && body.handle != cur.caret {
            return err_reply(STATUS_ACCESS_DENIED);
        }
        if (body.flags & SET_CARET_POS) != 0 {
            write_shm_struct::<InputShm>(&input.shared, |shm| {
                let w = shm.caret_rect.right - shm.caret_rect.left;
                let h = shm.caret_rect.bottom - shm.caret_rect.top;
                shm.caret_rect = Rectangle {
                    left: body.x,
                    top: body.y,
                    right: body.x + w,
                    bottom: body.y + h,
                };
            });
        }
        if (body.flags & SET_CARET_HIDE) != 0 {
            input.caret_hide = (input.caret_hide + body.hide).max(0);
        }
        if (body.flags & SET_CARET_STATE) != 0 {
            match body.state {
                CARET_STATE_OFF => input.caret_state = 0,
                CARET_STATE_ON => input.caret_state = 1,
                CARET_STATE_TOGGLE => input.caret_state = i32::from(input.caret_state == 0),
                CARET_STATE_ON_IF_MOVED
                    if body.x != reply.old_rect.left || body.y != reply.old_rect.top =>
                {
                    input.caret_state = 1;
                }
                _ => {}
            }
        }
        encode_reply(&reply, Vec::new())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_cursor(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: SetCursorRequest = decode_req(req);
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return err_reply(st);
        }
        let input_id = self.queues[&tid].input_id;
        let desktop_id = self.inputs[&input_id].desktop_id;
        let cur_in = read_shm_struct::<InputShm>(&self.inputs[&input_id].shared);
        let cur_ds = winsta
            .desktop_shm_ref(desktop_id)
            .map(read_shm_struct::<DesktopShm>)
            .unwrap_or_default();

        if (body.flags & SET_CURSOR_HANDLE) != 0 && body.handle != 0 {
            // Accept cursor handle if non-zero (NTUSER_OBJ_ICON validation deferred to icon table).
        }
        write_shm_struct::<InputShm>(&self.inputs[&input_id].shared, |shm| {
            if (body.flags & SET_CURSOR_HANDLE) != 0 {
                shm.cursor = body.handle;
            }
            if (body.flags & SET_CURSOR_COUNT) != 0 {
                self.queues.get_mut(&tid).unwrap().cursor_count += body.show_count;
                shm.cursor_count += body.show_count;
            }
        });
        if (body.flags & SET_CURSOR_POS) != 0 {
            self.set_cursor_pos(desktop_id, winsta, body.x, body.y);
        }
        if (body.flags & SET_CURSOR_CLIP) != 0
            && let Some(dshm_ref) = winsta.desktop_shm_ref(desktop_id)
        {
            write_shm_struct::<DesktopShm>(dshm_ref, |shm| {
                shm.cursor.clip = body.clip;
            });
            let after = read_shm_struct::<DesktopShm>(dshm_ref);
            self.set_cursor_pos(desktop_id, winsta, after.cursor.x, after.cursor.y);
        }
        if (body.flags & SET_CURSOR_NOCLIP) != 0
            && let Some(dshm_ref) = winsta.desktop_shm_ref(desktop_id)
        {
            write_shm_struct::<DesktopShm>(dshm_ref, |shm| {
                shm.cursor.clip = Rectangle::default();
            });
        }
        let new_ds = winsta
            .desktop_shm_ref(desktop_id)
            .map(read_shm_struct::<DesktopShm>)
            .unwrap_or_default();
        encode_reply(
            &SetCursorReply {
                prev_handle: cur_in.cursor,
                prev_count: cur_in.cursor_count,
                prev_x: cur_ds.cursor.x,
                prev_y: cur_ds.cursor.y,
                new_x: new_ds.cursor.x,
                new_y: new_ds.cursor.y,
                new_clip: new_ds.cursor.clip,
                last_change: new_ds.cursor.last_change,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_get_cursor_history(&self, req: &RawRequest) -> RawReply {
        let count = CURSOR_HISTORY_LEN.min(req.reply_max_size() as usize / size_of::<CursorPos>());
        let mut data = Vec::with_capacity(count * size_of::<CursorPos>());
        for i in 0..count {
            let pos = &self.cursor_history[self.cursor_history_latest.wrapping_add(i) % CURSOR_HISTORY_LEN];
            let bytes = unsafe {
                std::slice::from_raw_parts((pos as *const CursorPos).cast::<u8>(), size_of::<CursorPos>())
            };
            data.extend_from_slice(bytes);
        }
        encode_reply(&0u32, data)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_foreground_window(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &mut WinStaEngine,
        windows: &mut WindowEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: SetForegroundWindowRequest = decode_req(req);
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return err_reply(st);
        }
        let my_in_id = self.queues[&tid].input_id;
        let desktop_id = self.inputs[&my_in_id].desktop_id;
        let Some((target_tid, is_top, was_fg)) =
            windows.make_window_foreground(desktop_id, body.handle)
        else {
            return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
        };
        if let Err(st) = self.get_or_create_queue(
            target_tid, threads, winsta, store, sync, select, sess, mappings,
        ) {
            return err_reply(st);
        }
        let prev_fg_obj = winsta
            .get_desktop(desktop_id)
            .and_then(|d| d.foreground_input);
        let prev_fg_in = prev_fg_obj.and_then(|obj| {
            self.inputs.values().find(|i| i.obj == obj).map(|i| i.id)
        });
        if was_fg
            && body.internal == 0
            && let Some(prev_in_id) = prev_fg_in
            && self.inputs[&my_in_id].user_time < self.inputs[&prev_in_id].user_time
        {
            return err_reply(STATUS_ACCESS_DENIED);
        }
        let previous = prev_fg_in
            .map(|id| read_shm_struct::<InputShm>(&self.inputs[&id].shared).active)
            .unwrap_or(0);
        let send_msg_old = i32::from(previous != 0 && prev_fg_in != Some(my_in_id));
        let target_in_id = self.queues[&target_tid].input_id;
        let target_pid = threads.get(target_tid).map_or(0, |t| t.pid);
        let new_fg_obj = if body.internal != 0 || !is_top {
            Some(self.inputs[&target_in_id].obj)
        } else {
            None
        };
        if let Some(prev_in_id) = prev_fg_in
            && new_fg_obj != prev_fg_obj
            && let Some(prev_in) = self.inputs.get(&prev_in_id)
        {
            write_shm_struct::<InputShm>(&prev_in.shared, |shm| shm.foreground = 0);
        }
        if new_fg_obj.is_some()
            && let Some(new_in) = self.inputs.get(&target_in_id)
        {
            write_shm_struct::<InputShm>(&new_in.shared, |shm| shm.foreground = 1);
        }
        winsta.set_desktop_foreground(desktop_id, new_fg_obj, target_pid);
        let send_msg_new = i32::from(new_fg_obj != Some(self.inputs[&my_in_id].obj));
        encode_reply(
            &SetForegroundWindowReply {
                previous,
                send_msg_old,
                send_msg_new,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_key_state(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: GetKeyStateRequest = decode_req(req);
        let key = (body.key & 0xFF) as usize;
        if body.r#async != 0 {
            let Some(did) = winsta.get_thread_desktop_id(threads, store, tid) else {
                return err_reply(STATUS_ACCESS_DENIED);
            };
            let mut state = 0u8;
            if let Some(dshm_ref) = winsta.desktop_shm_ref(did) {
                write_shm_struct::<DesktopShm>(dshm_ref, |shm| {
                    state = shm.keystate[key];
                    shm.keystate[key] &= !0x40;
                    shm.keystate_serial = shm.keystate_serial.wrapping_add(1);
                });
            }
            return encode_reply(
                &GetKeyStateReply {
                    state,
                    ..Default::default()
                },
                Vec::new(),
            );
        }
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return err_reply(st);
        }
        let input_id = self.queues[&tid].input_id;
        self.sync_input_keystate(input_id, winsta);
        let state = read_shm_struct::<InputShm>(&self.inputs[&input_id].shared).keystate[key];
        encode_reply(
            &GetKeyStateReply {
                state,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_set_key_state(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: SetKeyStateRequest = decode_req(req);
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return err_reply(st);
        }
        let size = req.data.len().min(256);
        let input_id = self.queues[&tid].input_id;
        let desktop_id = self.inputs[&input_id].desktop_id;
        write_shm_struct::<InputShm>(&self.inputs[&input_id].shared, |shm| {
            shm.keystate[..size].copy_from_slice(&req.data[..size]);
        });
        if let Some(dshm_ref) = winsta.desktop_shm_ref(desktop_id) {
            let ds = read_shm_struct::<DesktopShm>(dshm_ref);
            if let Some(input) = self.inputs.get_mut(&input_id) {
                input.desktop_keystate = ds.keystate;
            }
            if body.r#async != 0 {
                write_shm_struct::<DesktopShm>(dshm_ref, |shm| {
                    shm.keystate[..size].copy_from_slice(&req.data[..size]);
                    shm.keystate_serial = shm.keystate_serial.wrapping_add(1);
                });
            }
        }
        RawReply::zeroed()
    }

    pub fn handle_set_keyboard_repeat(
        &mut self,
        tid: u32,
        threads: &ThreadTable,
        winsta: &WinStaEngine,
        store: &ObjectStore,
        req: &RawRequest,
    ) -> RawReply {
        let body: SetKeyboardRepeatRequest = decode_req(req);
        let Some(did) = winsta.get_thread_desktop_id(threads, store, tid) else {
            return err_reply(STATUS_ACCESS_DENIED);
        };
        let entry = self.key_repeat.entry(did).or_insert(KeyRepeat {
            enable: false,
            delay_ns: 0,
            period_ns: 0,
        });
        let prev_enable = i32::from(entry.enable);
        if body.enable >= 0 {
            entry.enable = body.enable != 0;
        }
        if body.delay >= 0 {
            entry.delay_ns = (body.delay as i64) * 1_000_000;
        }
        if body.period >= 0 {
            entry.period_ns = (body.period as i64) * 1_000_000;
        }
        encode_reply(
            &SetKeyboardRepeatReply {
                enable: prev_enable,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_register_hotkey(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        windows: &WindowEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: RegisterHotkeyRequest = decode_req(req);
        let Some(did) = winsta.get_thread_desktop_id(threads, store, tid) else {
            return err_reply(STATUS_ACCESS_DENIED);
        };
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return err_reply(st);
        }
        if body.window != 0 {
            let Some(wid) = windows.window_from_handle(body.window) else {
                return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
            };
            if windows.window_tid(wid) != Some(tid) {
                return err_reply(win32_error_status(ERROR_WINDOW_OF_OTHER_THREAD));
            }
        }
        let mod_mask = MOD_ALT | MOD_CONTROL | MOD_SHIFT | MOD_WIN;
        let mut replace_idx = None;
        for (i, hk) in self.hotkeys.iter().enumerate() {
            if hk.desktop_id != did {
                continue;
            }
            if hk.vkey == body.vkey && (hk.flags & mod_mask) == (body.flags & mod_mask) {
                return err_reply(win32_error_status(ERROR_HOTKEY_ALREADY_REGISTERED));
            }
            if hk.queue_tid == tid && hk.win == body.window && hk.id == body.id {
                replace_idx = Some(i);
            }
        }
        let mut reply = RegisterHotkeyReply::default();
        if let Some(i) = replace_idx {
            let hk = &mut self.hotkeys[i];
            reply.replaced = 1;
            reply.flags = hk.flags;
            reply.vkey = hk.vkey;
            hk.flags = body.flags;
            hk.vkey = body.vkey;
        } else {
            self.hotkeys.push(Hotkey {
                queue_tid: tid,
                desktop_id: did,
                win: body.window,
                id: body.id,
                vkey: body.vkey,
                flags: body.flags,
            });
        }
        encode_reply(&reply, Vec::new())
    }

    pub fn handle_unregister_hotkey(
        &mut self,
        tid: u32,
        threads: &ThreadTable,
        winsta: &WinStaEngine,
        windows: &WindowEngine,
        store: &ObjectStore,
        req: &RawRequest,
    ) -> RawReply {
        let body: UnregisterHotkeyRequest = decode_req(req);
        let Some(did) = winsta.get_thread_desktop_id(threads, store, tid) else {
            return err_reply(STATUS_ACCESS_DENIED);
        };
        if body.window != 0 {
            let Some(wid) = windows.window_from_handle(body.window) else {
                return err_reply(win32_error_status(ERROR_INVALID_WINDOW_HANDLE));
            };
            if windows.window_tid(wid) != Some(tid) {
                return err_reply(win32_error_status(ERROR_WINDOW_OF_OTHER_THREAD));
            }
        }
        let Some(pos) = self.hotkeys.iter().position(|hk| {
            hk.desktop_id == did
                && hk.queue_tid == tid
                && hk.win == body.window
                && hk.id == body.id
        }) else {
            return err_reply(win32_error_status(ERROR_HOTKEY_NOT_REGISTERED));
        };
        let hk = self.hotkeys.remove(pos);
        encode_reply(
            &UnregisterHotkeyReply {
                flags: hk.flags,
                vkey: hk.vkey,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    pub fn handle_update_rawinput_devices(
        &mut self,
        tid: u32,
        procs: &mut ProcessTable,
        threads: &ThreadTable,
        req: &RawRequest,
    ) -> RawReply {
        let Some(pid) = threads.get(tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let Some(proc_entry) = procs.get_mut(pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let dev_sz = size_of::<RawinputDevice>();
        let count = req.data.len() / dev_sz;
        if count == 0 {
            proc_entry.rawinput_devices.clear();
            self.rawinput_processes.remove(&pid);
            return RawReply::zeroed();
        }
        let mut devs = Vec::with_capacity(count);
        for chunk in req.data.chunks_exact(dev_sz) {
            let d = unsafe { std::ptr::read_unaligned(chunk.as_ptr().cast::<RawinputDevice>()) };
            devs.push(d);
        }
        proc_entry.rawinput_devices = devs;
        self.rawinput_processes.insert(pid);
        RawReply::zeroed()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_get_rawinput_buffer(
        &mut self,
        tid: u32,
        procs: &ProcessTable,
        threads: &ThreadTable,
        store: &ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: GetRawinputBufferRequest = decode_req(req);
        let Some(pid) = threads.get(tid).map(|t| t.pid) else {
            return err_reply(STATUS_INVALID_HANDLE);
        };
        let is_64 = procs
            .get(pid)
            .is_some_and(|p| is_machine_64bit(p.machine));
        let expected_hdr = if is_64 {
            RAWINPUTHEADER_SIZE_64
        } else {
            RAWINPUTHEADER_SIZE_32
        };
        if body.header_size != expected_hdr {
            return err_reply(STATUS_INVALID_PARAMETER);
        }
        let Some(input_id) = self.queues.get(&tid).map(|q| q.input_id) else {
            return err_reply(STATUS_ACCESS_DENIED);
        };
        let hdr_sz = size_of::<HardwareMsgData>();
        if body.read_data == 0 {
            let mut next_size = 0u32;
            if let Some(input) = self.inputs.get(&input_id) {
                for m in &input.msg_list {
                    if m.msg == WM_INPUT && m.data.len() >= hdr_sz {
                        next_size = expected_hdr + (m.data.len() - hdr_sz) as u32;
                        break;
                    }
                }
            }
            return encode_reply(
                &GetRawinputBufferReply {
                    next_size,
                    ..Default::default()
                },
                Vec::new(),
            );
        }

        let align = if is_64 { 7usize } else { 3usize };
        let rawinput_min_size = if is_64 { 48u32 } else { 40u32 };
        let max_buf = (req.reply_max_size() as usize) & !align;
        let mut out = Vec::new();
        let mut count = 0u32;
        let mut time = 0u32;
        let mut next_size = 0u32;
        let mut reply_next_size = req.reply_max_size();

        if let Some(input) = self.inputs.get_mut(&input_id) {
            let mut i = 0;
            while i < input.msg_list.len() {
                if input.msg_list[i].msg != WM_INPUT || input.msg_list[i].data.len() < hdr_sz {
                    i += 1;
                    continue;
                }
                let payload_len = input.msg_list[i].data.len() - hdr_sz;
                let dw_size = expected_hdr as usize + payload_len;
                if out.len() + dw_size > max_buf {
                    next_size = dw_size as u32;
                    break;
                }
                let m = input.msg_list.remove(i).unwrap();
                let msg_data = unsafe {
                    std::ptr::read_unaligned(m.data.as_ptr().cast::<HardwareMsgData>())
                };
                let hdr_bytes = make_raw_input_header(
                    is_64,
                    msg_data.rawinput.r#type as u32,
                    dw_size as u32,
                    msg_data.rawinput.device,
                    msg_data.rawinput.wparam,
                );
                out.extend_from_slice(&hdr_bytes);
                out.extend_from_slice(&m.data[hdr_sz..]);
                let aligned_len = (out.len() + align) & !align;
                out.resize(aligned_len, 0);
                time = m.time;
                count += 1;
            }
        }
        // Match Wine C `server/queue.c:4258,4288-4299`.
        if next_size == 0 {
            self.clear_queue_bits(tid, QS_RAWINPUT, store, sync, select);
            if count != 0 {
                next_size = rawinput_min_size;
            } else {
                reply_next_size = 0;
            }
        }
        let mut reply = encode_reply(
            &GetRawinputBufferReply {
                next_size: if next_size != 0 && req.reply_max_size() <= next_size {
                    next_size
                } else {
                    reply_next_size
                },
                time,
                count,
                ..Default::default()
            },
            out,
        );
        if next_size != 0 && req.reply_max_size() <= next_size {
            reply.set_error(STATUS_BUFFER_TOO_SMALL);
        }
        reply
    }

    pub fn handle_set_user_input_time(&mut self, tid: u32, req: &RawRequest) -> RawReply {
        let body: SetUserInputTimeRequest = decode_req(req);
        if body.set != 0
            && let Some(input_id) = self.queues.get(&tid).map(|q| q.input_id)
            && let Some(input) = self.inputs.get_mut(&input_id)
        {
            input.user_time = clock_monotonic_ns();
            self.last_input_time = tick_count_ms();
        }
        encode_reply(
            &SetUserInputTimeReply {
                time: self.last_input_time,
                ..Default::default()
            },
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn handle_track_mouse_from_pointer(
        &mut self,
        tid: u32,
        threads: &mut ThreadTable,
        winsta: &WinStaEngine,
        windows: &WindowEngine,
        store: &mut ObjectStore,
        sync: &mut SyncEngine,
        select: &mut SelectEngine,
        sess: &mut SessionShm,
        mappings: &mut MappingEngine,
        req: &RawRequest,
    ) -> RawReply {
        let body: TrackMouseFromPointerRequest = decode_req(req);
        if let Err(st) =
            self.get_or_create_queue(tid, threads, winsta, store, sync, select, sess, mappings)
        {
            return err_reply(st);
        }
        let mut updated = 0i32;
        if self.check_queue_input_window(tid, body.win, windows) {
            let input_id = self.queues[&tid].input_id;
            if let Some(input) = self.inputs.get_mut(&input_id) {
                let ps = &mut input.pointer_state;
                match body.msg {
                    WM_POINTERDOWN => {
                        if ps.pointer_id == u32::MAX {
                            ps.pointer_id = body.pointer_id;
                            ps.pointer_win = body.win;
                            ps.button_msg_sent = false;
                        }
                    }
                    WM_POINTERUPDATE => {
                        if ps.pointer_id == body.pointer_id {
                            ps.cursor_pos_updated = true;
                        }
                    }
                    WM_POINTERUP | WM_POINTERLEAVE if ps.pointer_id == body.pointer_id => {
                        ps.pointer_id = u32::MAX;
                        ps.pointer_win = 0;
                        ps.button_msg_sent = false;
                    }
                    _ => {}
                }
                updated = i32::from(ps.cursor_pos_updated);
                ps.cursor_pos_updated = false;
            }
        }
        encode_reply(
            &TrackMouseFromPointerReply {
                cursor_pos_updated: updated,
                ..Default::default()
            },
            Vec::new(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        ApcResult, CreateClassReply, CreateClassRequest, CreateDesktopReply, CreateDesktopRequest,
        CreateWindowReply, CreateWindowRequest, CreateWinstationReply, CreateWinstationRequest,
        GetDesktopWindowReply, GetDesktopWindowRequest, HidInput, HwInput, HwInputHw, HwInputKbd,
        HwInputMouse, OpenDesktopReply, OpenDesktopRequest, OpenWinstationReply,
        OpenWinstationRequest, RequestCode, SelectOp, SelectOpWait, SelectOpcode,
        SetProcessWinstationRequest, SetThreadDesktopRequest, TIMEOUT_INFINITE,
    };
    use crate::standalone::atom::AtomTables;
    use crate::standalone::class::ClassEngine;
    use crate::standalone::fd::{FdId, FdOwner};
    use crate::standalone::namespace::Namespace;
    use crate::standalone::object::ObjectTypeId;
    use crate::standalone::token::TokenStore;
    use crate::standalone::user::UserHandleTable;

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

    fn make_pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [0i32; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
        assert_eq!(rc, 0, "pipe2 failed");
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    struct Env {
        _tmp: tempfile::TempDir,
        mappings: MappingEngine,
        fd_core: FdCore,
        ns: Namespace,
        sess: SessionShm,
        store: ObjectStore,
        sync: SyncEngine,
        select: SelectEngine,
        tokens: TokenStore,
        procs: ProcessTable,
        threads: ThreadTable,
        winsta: WinStaEngine,
        user_handles: UserHandleTable,
        classes: ClassEngine,
        windows: WindowEngine,
        queues: QueueEngine,
        atoms: AtomTables,
        pid1: u32,
        tid1: u32,
        desk_handle1: u32,
        desktop_id: DesktopId,
        top_hwnd: u32,
        msg_hwnd: u32,
        class_atom: u32,
        ws_dir_obj: ObjectId,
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
            let select = SelectEngine::new();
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
            let (pid1, _pobj) = procs.create_bootstrap_process(
                &mut store,
                &mut sync,
                &mut tokens,
                None,
                IMAGE_FILE_MACHINE_AMD64,
            );
            let (tid1, _tobj) = threads
                .create_bootstrap_thread(
                    &mut procs,
                    &mut store,
                    &mut sync,
                    pid1,
                    None,
                    false,
                    false,
                    false,
                )
                .expect("tid1");

            let idle_ev = sync
                .create_event_object(&mut store, true, false)
                .expect("idle_ev");
            procs
                .get_mut(pid1)
                .unwrap()
                .set_process_idle_event(Some(idle_ev));

            let mut atoms = AtomTables::new();
            let mut winsta = WinStaEngine::new();
            let ws_dir_path = utf16_vec(r"\Sessions\1\Windows\WindowStations");
            let ws_dir_obj = ns
                .resolve_path(&store, None, &ws_dir_path, true, false)
                .expect("WindowStations dir")
                .object;
            store.grab(ws_dir_obj);
            let ws_dir_h = procs
                .get_mut(pid1)
                .unwrap()
                .handles
                .alloc(ws_dir_obj, 0x000F_000F, 0)
                .expect("dir handle");

            let ws_rep = winsta.handle_create_winstation(
                &mut procs,
                &threads,
                &mut store,
                &ns,
                &mut atoms,
                tid1,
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
            let ws_handle1 = decode_reply_fixed::<CreateWinstationReply>(&ws_rep).handle;
            let spw_rep = winsta.handle_set_process_winstation(
                &mut procs,
                &threads,
                &store,
                tid1,
                &make_req(
                    RequestCode::SetProcessWinstation,
                    &SetProcessWinstationRequest {
                        handle: ws_handle1,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ),
            );
            assert_eq!(spw_rep.error(), STATUS_SUCCESS);

            let desk_rep = winsta.handle_create_desktop(
                &mut procs,
                &threads,
                &mut store,
                &mut sess,
                &mut mappings,
                &ns,
                tid1,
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
            let desk_handle1 = decode_reply_fixed::<CreateDesktopReply>(&desk_rep).handle;
            let std_rep = winsta.handle_set_thread_desktop(
                &mut procs,
                &mut threads,
                &store,
                tid1,
                &make_req(
                    RequestCode::SetThreadDesktop,
                    &SetThreadDesktopRequest {
                        handle: desk_handle1,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ),
            );
            assert_eq!(std_rep.error(), STATUS_SUCCESS);
            let desktop_id = winsta
                .get_thread_desktop_id(&threads, &store, tid1)
                .expect("desktop_id");

            let mut classes = ClassEngine::new();
            let mut windows = WindowEngine::new();
            let mut user_handles = UserHandleTable::new();

            // Register desktop class (#32769 / 0x8001) so GetDesktopWindow(force=1) creates top_window.
            let dcls_rep = classes.handle_create_class(
                pid1,
                &mut sess,
                &mut mappings,
                &mut atoms,
                &make_req(
                    RequestCode::CreateClass,
                    &CreateClassRequest {
                        local: 0,
                        atom: 0x8001,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ),
            );
            assert_eq!(dcls_rep.error(), STATUS_SUCCESS);

            let desk_win_rep = windows.handle_get_desktop_window(
                tid1,
                pid1,
                &mut winsta,
                &mut classes,
                &mut user_handles,
                &mut sess,
                &mut mappings,
                &mut threads,
                &store,
                &mut atoms,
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
            assert_eq!(desk_win_rep.error(), STATUS_SUCCESS);
            let dw = decode_reply_fixed::<GetDesktopWindowReply>(&desk_win_rep);

            let cls_rep = classes.handle_create_class(
                pid1,
                &mut sess,
                &mut mappings,
                &mut atoms,
                &make_req(
                    RequestCode::CreateClass,
                    &CreateClassRequest {
                        local: 0,
                        style: 0,
                        win_extra: 0,
                        client_ptr: 0x1000,
                        instance: 0x0040_0000,
                        name_offset: 0,
                        ..Default::default()
                    },
                    utf16_bytes("TestClass"),
                    0,
                ),
            );
            assert_eq!(cls_rep.error(), STATUS_SUCCESS);
            let class_atom = decode_reply_fixed::<CreateClassReply>(&cls_rep).atom as u32;

            Self {
                _tmp: tmp,
                mappings,
                fd_core,
                ns,
                sess,
                store,
                sync,
                select,
                tokens,
                procs,
                threads,
                winsta,
                user_handles,
                classes,
                windows,
                queues: QueueEngine::new(),
                atoms,
                pid1,
                tid1,
                desk_handle1,
                desktop_id,
                top_hwnd: dw.top_window,
                msg_hwnd: dw.msg_window,
                class_atom,
                ws_dir_obj,
            }
        }

        fn spawn_second_process_and_thread(&mut self) -> (u32, u32) {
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
                .expect("tid2");

            self.store.grab(self.ws_dir_obj);
            let ws_dir_h = self
                .procs
                .get_mut(pid2)
                .unwrap()
                .handles
                .alloc(self.ws_dir_obj, 0x000F_000F, 0)
                .expect("dir handle 2");

            let ws_rep = self.winsta.handle_open_winstation(
                &mut self.procs,
                &self.threads,
                &mut self.store,
                &self.ns,
                tid2,
                &make_req(
                    RequestCode::OpenWinstation,
                    &OpenWinstationRequest {
                        access: 0x000F_037F,
                        rootdir: ws_dir_h,
                        ..Default::default()
                    },
                    utf16_bytes("WinSta0"),
                    0,
                ),
            );
            assert_eq!(ws_rep.error(), STATUS_SUCCESS);
            let ws_h = decode_reply_fixed::<OpenWinstationReply>(&ws_rep).handle;
            let spw_rep = self.winsta.handle_set_process_winstation(
                &mut self.procs,
                &self.threads,
                &self.store,
                tid2,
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
            assert_eq!(spw_rep.error(), STATUS_SUCCESS);

            let d_rep = self.winsta.handle_open_desktop(
                &mut self.procs,
                &self.threads,
                &mut self.store,
                tid2,
                &make_req(
                    RequestCode::OpenDesktop,
                    &OpenDesktopRequest {
                        winsta: ws_h,
                        access: 0x000F_01FF,
                        ..Default::default()
                    },
                    utf16_bytes("Default"),
                    0,
                ),
            );
            assert_eq!(d_rep.error(), STATUS_SUCCESS);
            let dh = decode_reply_fixed::<OpenDesktopReply>(&d_rep).handle;
            let std_rep = self.winsta.handle_set_thread_desktop(
                &mut self.procs,
                &mut self.threads,
                &self.store,
                tid2,
                &make_req(
                    RequestCode::SetThreadDesktop,
                    &SetThreadDesktopRequest {
                        handle: dh,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ),
            );
            assert_eq!(std_rep.error(), STATUS_SUCCESS);

            // Register TestClass for pid2 as well (ClassEngine scopes non-builtin classes per pid).
            let cls2_rep = self.classes.handle_create_class(
                pid2,
                &mut self.sess,
                &mut self.mappings,
                &mut self.atoms,
                &make_req(
                    RequestCode::CreateClass,
                    &CreateClassRequest {
                        local: 0,
                        style: 0,
                        win_extra: 0,
                        client_ptr: 0x1000,
                        instance: 0x0040_0000,
                        name_offset: 0,
                        ..Default::default()
                    },
                    utf16_bytes("TestClass"),
                    0,
                ),
            );
            assert_eq!(cls2_rep.error(), STATUS_SUCCESS);
            (pid2, tid2)
        }

        fn create_window(&mut self, tid: u32, pid: u32, parent: u32, style: u32) -> u32 {
            let rep = self.windows.handle_create_window(
                tid,
                pid,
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
                        owner: 0,
                        atom: self.class_atom,
                        class_instance: 0x0040_0000,
                        instance: 0x0040_0000,
                        style,
                        ex_style: 0,
                        dpi_context: 0,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ),
            );
            assert_eq!(rep.error(), STATUS_SUCCESS);
            decode_reply_fixed::<CreateWindowReply>(&rep).handle
        }

        fn alloc_fd_handle(&mut self, pid: u32, fd: OwnedFd) -> (u32, FdId) {
            let fd_id =
                self.fd_core
                    .create_anonymous_fd(fd, FdOwner::RegularFile, 0, false, &mut self.sync);
            let obj = self
                .store
                .insert(ObjectKind::File(fd_id), ObjectTypeId::File, false, Vec::new());
            let h = self
                .procs
                .get_mut(pid)
                .unwrap()
                .handles
                .alloc(obj, SYNCHRONIZE, 0)
                .expect("fd handle");
            (h, fd_id)
        }

        fn ensure_queue(&mut self, tid: u32) -> ObjectId {
            self.queues
                .get_or_create_queue(
                    tid,
                    &mut self.threads,
                    &self.winsta,
                    &mut self.store,
                    &mut self.sync,
                    &mut self.select,
                    &mut self.sess,
                    &mut self.mappings,
                )
                .expect("ensure_queue")
        }

        fn get_msg(&mut self, tid: u32, flags: u32) -> (RawReply, Vec<WaitWakeup>) {
            self.queues.handle_get_message(
                tid,
                &self.procs,
                &mut self.threads,
                &self.winsta,
                &mut self.windows,
                &mut self.store,
                &mut self.sync,
                &mut self.select,
                &mut self.sess,
                &mut self.mappings,
                &make_req(
                    RequestCode::GetMessage,
                    &GetMessageRequest {
                        flags,
                        get_win: 0,
                        get_first: 0,
                        get_last: u32::MAX,
                        hw_id: 0,
                        wake_mask: QS_ALLINPUT,
                        changed_mask: QS_ALLINPUT,
                        internal: 0,
                        ..Default::default()
                    },
                    Vec::new(),
                    4096,
                ),
            )
        }
    }

    #[test]
    fn sent_posted_timer_paint_quit_priority_and_reply() {
        let mut env = Env::new();
        let (pid2, tid2) = env.spawn_second_process_and_thread();
        let _ = (env.desk_handle1, env.msg_hwnd, pid2);
        let hwnd1 = env.create_window(env.tid1, env.pid1, env.top_hwnd, 0x1000_0000);
        let _q1 = env.ensure_queue(env.tid1);
        let _q2 = env.ensure_queue(tid2);

        let fg_rep = env.queues.handle_set_foreground_window(
            env.tid1,
            &mut env.threads,
            &mut env.winsta,
            &mut env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SetForegroundWindow,
                &SetForegroundWindowRequest {
                    handle: hwnd1,
                    internal: 1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(fg_rep.error(), STATUS_SUCCESS);

        let t_rep = env.queues.handle_set_win_timer(
            env.tid1,
            &mut env.threads,
            &env.winsta,
            &env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SetWinTimer,
                &SetWinTimerRequest {
                    win: hwnd1,
                    msg: WM_TIMER,
                    rate: 10,
                    id: 42,
                    lparam: 0,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(t_rep.error(), STATUS_SUCCESS);
        let future_ns = clock_monotonic_ns() + 100_000_000;
        let _ = env
            .queues
            .expire_timers(future_ns, &env.store, &mut env.sync, &mut env.select);

        // Link & show hwnd1 so find_window_to_repaint sees it in top_hwnd.children.
        let (swp_rep, _) = env.windows.handle_set_window_pos(&make_req(
            RequestCode::SetWindowPos,
            &crate::protocol::SetWindowPosRequest {
                handle: hwnd1,
                swp_flags: 0x0040 /* SWP_SHOWWINDOW */ | 0x0003 /* SWP_NOSIZE | SWP_NOMOVE */,
                window: Rectangle {
                    left: 0,
                    top: 0,
                    right: 100,
                    bottom: 100,
                },
                client: Rectangle {
                    left: 0,
                    top: 0,
                    right: 100,
                    bottom: 100,
                },
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(swp_rep.error(), STATUS_SUCCESS);

        env.windows
            .set_window_paint_flags(hwnd1, 0x0010 /* PAINT_INTERNAL */);
        let _ = env.queues.apply_paint_count_deltas(
            &[PaintCountDelta {
                tid: env.tid1,
                delta: 1,
            }],
            &env.store,
            &mut env.sync,
            &mut env.select,
        );

        let mut hw = HwInput::default();
        hw.kbd = HwInputKbd {
            r#type: INPUT_KEYBOARD,
            vkey: b'A' as u16,
            scan: 0x1E,
            flags: 0,
            time: 100,
            info: 0,
        };
        let (hw_rep, _) = env.queues.handle_send_hardware_message(
            env.tid1,
            &env.procs,
            &mut env.threads,
            &mut env.winsta,
            &env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SendHardwareMessage,
                &SendHardwareMessageRequest {
                    win: hwnd1,
                    input: hw,
                    flags: SEND_HWMSG_INJECTED,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(hw_rep.error(), STATUS_SUCCESS);

        let (quit_rep, _) = env.queues.handle_post_quit_message(
            env.tid1,
            &mut env.threads,
            &env.winsta,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::PostQuitMessage,
                &PostQuitMessageRequest {
                    exit_code: 7,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(quit_rep.error(), STATUS_SUCCESS);

        let (post_rep, _) = env.queues.handle_send_message(
            tid2,
            &mut env.threads,
            &env.winsta,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SendMessage,
                &SendMessageRequest {
                    id: env.tid1,
                    r#type: MSG_POSTED,
                    flags: 0,
                    win: hwnd1,
                    msg: 0x0401,
                    wparam: 11,
                    lparam: 22,
                    timeout: 0,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(post_rep.error(), STATUS_SUCCESS);

        let (send_rep, _) = env.queues.handle_send_message(
            tid2,
            &mut env.threads,
            &env.winsta,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SendMessage,
                &SendMessageRequest {
                    id: env.tid1,
                    r#type: MSG_UNICODE,
                    flags: 0,
                    win: hwnd1,
                    msg: 0x0402,
                    wparam: 33,
                    lparam: 44,
                    timeout: i64::MAX,
                    ..Default::default()
                },
                vec![0xAA, 0xBB],
                0,
            ),
        );
        assert_eq!(send_rep.error(), STATUS_SUCCESS);

        let shm = read_shm_struct::<QueueShm>(env.queues.queue_shm_ref(env.tid1).unwrap());
        assert_ne!(shm.wake_bits & QS_SENDMESSAGE, 0);
        assert_ne!(shm.wake_bits & QS_POSTMESSAGE, 0);
        assert_ne!(shm.wake_bits & QS_PAINT, 0);
        assert_ne!(shm.wake_bits & QS_TIMER, 0);

        // Exact Wine queue.c priority: sent > posted > quit > hardware > WM_PAINT > WM_TIMER.
        let (r1, _) = env.get_msg(env.tid1, PM_REMOVE);
        let m1: GetMessageReply = decode_reply_fixed(&r1);
        assert_eq!(m1.msg, 0x0402);
        assert_eq!(m1.r#type, MSG_UNICODE);
        assert_eq!(r1.data, vec![0xAA, 0xBB]);

        let (rm_rep, _) = env.queues.handle_reply_message(
            env.tid1,
            &env.store,
            &mut env.sync,
            &mut env.select,
            &make_req(
                RequestCode::ReplyMessage,
                &ReplyMessageRequest {
                    remove: 1,
                    result: 0xDEAD_BEEF,
                    ..Default::default()
                },
                vec![0xCC, 0xDD],
                0,
            ),
        );
        assert_eq!(rm_rep.error(), STATUS_SUCCESS);
        let gmr_rep = env.queues.handle_get_message_reply(
            tid2,
            &env.store,
            &mut env.sync,
            &mut env.select,
            &make_req(
                RequestCode::GetMessageReply,
                &GetMessageReplyRequest {
                    cancel: 0,
                    ..Default::default()
                },
                Vec::new(),
                64,
            ),
        );
        assert_eq!(gmr_rep.error(), STATUS_SUCCESS);
        assert_eq!(
            decode_reply_fixed::<GetMessageReplyReply>(&gmr_rep).result,
            0xDEAD_BEEF
        );
        assert_eq!(gmr_rep.data, vec![0xCC, 0xDD]);

        let (r2, _) = env.get_msg(env.tid1, PM_REMOVE);
        assert_eq!(decode_reply_fixed::<GetMessageReply>(&r2).msg, 0x0401);

        let (r3, _) = env.get_msg(env.tid1, PM_REMOVE);
        let m3: GetMessageReply = decode_reply_fixed(&r3);
        assert_eq!(m3.msg, WM_QUIT);
        assert_eq!(m3.wparam, 7);

        let (r4, _) = env.get_msg(env.tid1, PM_REMOVE);
        let m4: GetMessageReply = decode_reply_fixed(&r4);
        assert_eq!(m4.r#type, MSG_HARDWARE);
        let hw_data: HardwareMsgData =
            unsafe { std::ptr::read_unaligned(r4.data.as_ptr().cast::<HardwareMsgData>()) };
        let acc = env.queues.handle_accept_hardware_message(
            env.tid1,
            &env.store,
            &mut env.sync,
            &mut env.select,
            &make_req(
                RequestCode::AcceptHardwareMessage,
                &AcceptHardwareMessageRequest {
                    hw_id: hw_data.hw_id,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(acc.error(), STATUS_SUCCESS);

        let (r5, _) = env.get_msg(env.tid1, PM_REMOVE);
        let m5: GetMessageReply = decode_reply_fixed(&r5);
        assert_eq!(m5.msg, WM_PAINT);
        assert_eq!(m5.win, hwnd1);
        let shm_after_paint =
            read_shm_struct::<QueueShm>(env.queues.queue_shm_ref(env.tid1).unwrap());
        assert_eq!(shm_after_paint.wake_bits & QS_PAINT, 0);

        let (r6, _) = env.get_msg(env.tid1, PM_REMOVE);
        let m6: GetMessageReply = decode_reply_fixed(&r6);
        assert_eq!(m6.msg, WM_TIMER);
        assert_eq!(m6.wparam, 42);

        let idle_ev = env.procs.get(env.pid1).unwrap().idle_event.unwrap();
        assert!(!env.sync.is_signaled(idle_ev, &env.store, env.tid1));
        let (r7, _) = env.get_msg(env.tid1, PM_REMOVE);
        assert_eq!(r7.error(), STATUS_PENDING);
        assert!(env.sync.is_signaled(idle_ev, &env.store, env.tid1));
    }

    #[test]
    fn target_thread_exit_wakes_blocked_send_message_sender() {
        let mut env = Env::new();
        let (pid2, tid2) = env.spawn_second_process_and_thread();
        let q1 = env.ensure_queue(env.tid1);
        let _q2 = env.ensure_queue(tid2);
        let hwnd2 = env.create_window(tid2, pid2, env.top_hwnd, 0);

        let (send_rep, _) = env.queues.handle_send_message(
            env.tid1,
            &mut env.threads,
            &env.winsta,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SendMessage,
                &SendMessageRequest {
                    id: tid2,
                    r#type: MSG_UNICODE,
                    flags: 0,
                    win: hwnd2,
                    msg: 0x0500,
                    wparam: 1,
                    lparam: 2,
                    timeout: i64::MAX,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(send_rep.error(), STATUS_SUCCESS);

        // Client sets queue mask for QS_SMRESULT before waiting on its queue object.
        let (mask_rep, _) = env.queues.handle_set_queue_mask(
            env.tid1,
            &mut env.threads,
            &env.winsta,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SetQueueMask,
                &SetQueueMaskRequest {
                    wake_mask: QS_SENDMESSAGE | QS_SMRESULT,
                    changed_mask: QS_SENDMESSAGE | QS_SMRESULT,
                    poll_events: 0,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(mask_rep.error(), STATUS_SUCCESS);

        let q1_h = env
            .procs
            .get_mut(env.pid1)
            .unwrap()
            .handles
            .alloc(q1, SYNCHRONIZE, 0)
            .expect("q1_h");
        env.store.grab(q1);
        let mut op = SelectOp::default();
        op.wait = SelectOpWait {
            op: SelectOpcode::Wait as i32,
            handles: {
                let mut arr = [0u32; crate::protocol::MAXIMUM_WAIT_OBJECTS];
                arr[0] = q1_h;
                arr
            },
            __pad: 0,
        };
        let op_size = 8;
        let now_mono = clock_monotonic_ns();
        let now_real = clock_realtime_ns();
        let sel_outcome = env.select.select_op(
            env.pid1,
            env.tid1,
            100,
            0,
            TIMEOUT_INFINITE,
            &op,
            op_size,
            0,
            ApcResult::default(),
            &mut env.store,
            &mut env.procs.get_mut(env.pid1).unwrap().handles,
            &mut env.sync,
            now_mono,
            now_real,
        );
        assert_eq!(sel_outcome.status, STATUS_PENDING);

        let wakeups = env.queues.free_msg_queue(
            tid2,
            &mut env.threads,
            &mut env.winsta,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
        );
        assert!(
            wakeups.iter().any(|w| w.tid == env.tid1),
            "expected sender tid1 wakeup, got {wakeups:?}"
        );

        let gmr = env.queues.handle_get_message_reply(
            env.tid1,
            &env.store,
            &mut env.sync,
            &mut env.select,
            &make_req(
                RequestCode::GetMessageReply,
                &GetMessageReplyRequest {
                    cancel: 0,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(gmr.error(), STATUS_ACCESS_DENIED);
        assert_eq!(decode_reply_fixed::<GetMessageReplyReply>(&gmr).result, 0);
        assert!(env.queues.results.is_empty(), "leaked message results");
    }

    #[test]
    fn set_queue_fd_defers_close_until_after_epoll_del() {
        let mut env = Env::new();
        let _q1 = env.ensure_queue(env.tid1);
        let (r1, _w1) = make_pipe();
        let (r2, _w2) = make_pipe();
        let (h1, _) = env.alloc_fd_handle(env.pid1, r1);
        let (h2, _) = env.alloc_fd_handle(env.pid1, r2);

        let rep1 = env.queues.handle_set_queue_fd(
            env.tid1,
            &env.procs,
            &mut env.threads,
            &env.winsta,
            &mut env.store,
            &env.fd_core,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SetQueueFd,
                &SetQueueFdRequest {
                    handle: h1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rep1.error(), STATUS_SUCCESS);
        let ops1 = env.queues.drain_epoll_ops();
        assert_eq!(ops1.len(), 1);
        let old_fd = match ops1[0] {
            QueueEpollOp::Add { tid, fd } => {
                assert_eq!(tid, env.tid1);
                fd
            }
            other => panic!("expected Add, got {other:?}"),
        };

        let rep2 = env.queues.handle_set_queue_fd(
            env.tid1,
            &env.procs,
            &mut env.threads,
            &env.winsta,
            &mut env.store,
            &env.fd_core,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SetQueueFd,
                &SetQueueFdRequest {
                    handle: h2,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rep2.error(), STATUS_SUCCESS);
        let ops2 = env.queues.drain_epoll_ops();
        assert_eq!(ops2.len(), 2);
        assert_eq!(ops2[0], QueueEpollOp::Del { fd: old_fd });
        let second_fd = match ops2[1] {
            QueueEpollOp::Add { tid, fd } => {
                assert_eq!(tid, env.tid1);
                fd
            }
            other => panic!("expected Add, got {other:?}"),
        };
        assert!(env.queues.has_pending_close_fd(old_fd));
        assert_ne!(unsafe { libc::fcntl(old_fd, libc::F_GETFD) }, -1);

        let closed1 = env.queues.drain_pending_close_fds();
        assert_eq!(closed1.len(), 1);
        drop(closed1);
        assert_eq!(unsafe { libc::fcntl(old_fd, libc::F_GETFD) }, -1);

        let _ = env.queues.free_msg_queue(
            env.tid1,
            &mut env.threads,
            &mut env.winsta,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
        );
        let ops3 = env.queues.drain_epoll_ops();
        assert_eq!(ops3, vec![QueueEpollOp::Del { fd: second_fd }]);
        assert!(env.queues.has_pending_close_fd(second_fd));
        assert_ne!(unsafe { libc::fcntl(second_fd, libc::F_GETFD) }, -1);
        let closed2 = env.queues.drain_pending_close_fds();
        assert_eq!(closed2.len(), 1);
        drop(closed2);
    }

    #[test]
    fn hid_rawinput_hardware_message_and_inputsink_delivery() {
        let mut env = Env::new();
        let (pid2, tid2) = env.spawn_second_process_and_thread();
        let hwnd1 = env.create_window(env.tid1, env.pid1, env.top_hwnd, 0x1000_0000);
        let hwnd2 = env.create_window(tid2, pid2, env.top_hwnd, 0x1000_0000);
        let _q1 = env.ensure_queue(env.tid1);
        let _q2 = env.ensure_queue(tid2);

        let dev = RawinputDevice {
            usage: usage_u32(HID_USAGE_PAGE_GENERIC, HID_USAGE_GENERIC_GAMEPAD),
            flags: RIDEV_INPUTSINK,
            target: hwnd1,
        };
        let dev_bytes: Vec<u8> = unsafe {
            std::slice::from_raw_parts(
                (&dev as *const RawinputDevice).cast::<u8>(),
                size_of::<RawinputDevice>(),
            )
            .to_vec()
        };
        let ur_rep = env.queues.handle_update_rawinput_devices(
            env.tid1,
            &mut env.procs,
            &env.threads,
            &make_req(RequestCode::UpdateRawinputDevices, &0u32, dev_bytes, 0),
        );
        assert_eq!(ur_rep.error(), STATUS_SUCCESS);

        let fg_rep = env.queues.handle_set_foreground_window(
            tid2,
            &mut env.threads,
            &mut env.winsta,
            &mut env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SetForegroundWindow,
                &SetForegroundWindowRequest {
                    handle: hwnd2,
                    internal: 1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(fg_rep.error(), STATUS_SUCCESS);

        let payload: Vec<u8> = (0u8..12).map(|i| 0xA0 + i).collect();
        let mut hw = HwInput::default();
        hw.hw = HwInputHw {
            r#type: INPUT_HARDWARE,
            msg: WM_INPUT,
            wparam: 0,
            lparam: 0,
            hid: HidInput {
                device: 7,
                usage: 0x0001_0005,
                count: 1,
                length: 12,
            },
        };
        let (sh_rep, _) = env.queues.handle_send_hardware_message(
            tid2,
            &env.procs,
            &mut env.threads,
            &mut env.winsta,
            &env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SendHardwareMessage,
                &SendHardwareMessageRequest {
                    win: hwnd2,
                    input: hw,
                    flags: SEND_HWMSG_INJECTED,
                    ..Default::default()
                },
                payload.clone(),
                0,
            ),
        );
        assert_eq!(sh_rep.error(), STATUS_SUCCESS);

        let (gm_rep, _) = env.get_msg(env.tid1, PM_NOREMOVE);
        assert_eq!(gm_rep.error(), STATUS_SUCCESS);
        let gm: GetMessageReply = decode_reply_fixed(&gm_rep);
        assert_eq!(gm.msg, WM_INPUT);
        assert_eq!(gm.win, hwnd1);
        assert_eq!(gm.wparam, RIM_INPUTSINK as u64);
        assert_eq!(
            gm_rep.data.len(),
            size_of::<HardwareMsgData>() + RAWHID_HEADER_SIZE + 12
        );
        let hw_msg_data =
            unsafe { std::ptr::read_unaligned(gm_rep.data.as_ptr().cast::<HardwareMsgData>()) };
        assert_eq!(hw_msg_data.rawinput.r#type, RIM_TYPEHID);
        assert_eq!(hw_msg_data.rawinput.device, 7);
        assert_eq!(hw_msg_data.rawinput.usage, 0x0001_0005);

        let buf_rep = env.queues.handle_get_rawinput_buffer(
            env.tid1,
            &env.procs,
            &env.threads,
            &env.store,
            &mut env.sync,
            &mut env.select,
            &make_req(
                RequestCode::GetRawinputBuffer,
                &GetRawinputBufferRequest {
                    header_size: RAWINPUTHEADER_SIZE_64,
                    read_data: 1,
                    ..Default::default()
                },
                Vec::new(),
                256,
            ),
        );
        assert_eq!(buf_rep.error(), STATUS_SUCCESS);
        let br: GetRawinputBufferReply = decode_reply_fixed(&buf_rep);
        assert_eq!(br.count, 1);
        assert_eq!(buf_rep.data.len(), 48);
        let dw_type = u32::from_ne_bytes(buf_rep.data[0..4].try_into().unwrap());
        let dw_size = u32::from_ne_bytes(buf_rep.data[4..8].try_into().unwrap());
        let h_dev = u64::from_ne_bytes(buf_rep.data[8..16].try_into().unwrap());
        let dw_size_hid = u32::from_ne_bytes(buf_rep.data[24..28].try_into().unwrap());
        let dw_count = u32::from_ne_bytes(buf_rep.data[28..32].try_into().unwrap());
        assert_eq!(dw_type, RIM_TYPEHID as u32);
        assert_eq!(
            dw_size,
            RAWINPUTHEADER_SIZE_64 + RAWHID_HEADER_SIZE as u32 + 12
        );
        assert_eq!(h_dev, 7);
        assert_eq!(dw_size_hid, 12);
        assert_eq!(dw_count, 1);
        assert_eq!(&buf_rep.data[32..44], payload.as_slice());
    }

    #[test]
    fn attach_thread_input_keystate_serial_hotkeys_and_cursor_history() {
        let mut env = Env::new();
        let (pid2, tid2) = env.spawn_second_process_and_thread();
        let hwnd1 = env.create_window(env.tid1, env.pid1, env.top_hwnd, 0x1000_0000);
        let _hwnd2 = env.create_window(tid2, pid2, env.top_hwnd, 0x1000_0000);
        let _q1 = env.ensure_queue(env.tid1);
        let _q2 = env.ensure_queue(tid2);
        assert_ne!(
            env.queues.thread_input_id(env.tid1),
            env.queues.thread_input_id(tid2)
        );

        let att = env.queues.handle_attach_thread_input(
            env.tid1,
            &mut env.threads,
            &mut env.winsta,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::AttachThreadInput,
                &AttachThreadInputRequest {
                    tid_from: env.tid1,
                    tid_to: tid2,
                    attach: 1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(att.error(), STATUS_SUCCESS);
        assert_eq!(
            env.queues.thread_input_id(env.tid1),
            env.queues.thread_input_id(tid2)
        );
        assert_eq!(
            env.queues.input_shm_ref(env.tid1).unwrap().offset(),
            env.queues.input_shm_ref(tid2).unwrap().offset()
        );

        let desk_shm_ref = env.winsta.desktop_shm_ref(env.desktop_id).unwrap();
        let before_serial = read_shm_struct::<DesktopShm>(desk_shm_ref).keystate_serial;
        let mut ks = [0u8; 256];
        ks[VK_CONTROL] = 0x80;
        ks[b'K' as usize] = 0x80;
        let sks = env.queues.handle_set_key_state(
            env.tid1,
            &mut env.threads,
            &env.winsta,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SetKeyState,
                &SetKeyStateRequest {
                    r#async: 1,
                    ..Default::default()
                },
                ks.to_vec(),
                0,
            ),
        );
        assert_eq!(sks.error(), STATUS_SUCCESS);
        let after_serial = read_shm_struct::<DesktopShm>(desk_shm_ref).keystate_serial;
        assert!(after_serial > before_serial);

        let gks = env.queues.handle_get_key_state(
            tid2,
            &mut env.threads,
            &env.winsta,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::GetKeyState,
                &GetKeyStateRequest {
                    r#async: 0,
                    key: b'K' as i32,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(gks.error(), STATUS_SUCCESS);
        assert_eq!(decode_reply_fixed::<GetKeyStateReply>(&gks).state, 0x80);
        let in_shm = read_shm_struct::<InputShm>(env.queues.input_shm_ref(tid2).unwrap());
        assert_eq!(in_shm.keystate_serial, after_serial);

        let hk_rep = env.queues.handle_register_hotkey(
            env.tid1,
            &mut env.threads,
            &env.winsta,
            &env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::RegisterHotkey,
                &RegisterHotkeyRequest {
                    window: hwnd1,
                    id: 99,
                    flags: MOD_CONTROL,
                    vkey: b'J' as u32,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(hk_rep.error(), STATUS_SUCCESS);

        let mut kbd = HwInput::default();
        kbd.kbd = HwInputKbd {
            r#type: INPUT_KEYBOARD,
            vkey: b'J' as u16,
            scan: 0x24,
            flags: 0,
            time: 200,
            info: 0,
        };
        let (kh_rep, _) = env.queues.handle_send_hardware_message(
            env.tid1,
            &env.procs,
            &mut env.threads,
            &mut env.winsta,
            &env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SendHardwareMessage,
                &SendHardwareMessageRequest {
                    win: hwnd1,
                    input: kbd,
                    flags: SEND_HWMSG_INJECTED,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(kh_rep.error(), STATUS_SUCCESS);
        let (gm_hk, _) = env.get_msg(env.tid1, PM_REMOVE);
        let m_hk: GetMessageReply = decode_reply_fixed(&gm_hk);
        assert_eq!(m_hk.msg, WM_HOTKEY);
        assert_eq!(m_hk.wparam, 99);
        assert_eq!(m_hk.lparam, ((b'J' as u64) << 16) | (MOD_CONTROL as u64));

        let _ = env.queues.handle_set_foreground_window(
            env.tid1,
            &mut env.threads,
            &mut env.winsta,
            &mut env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SetForegroundWindow,
                &SetForegroundWindowRequest {
                    handle: hwnd1,
                    internal: 1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        for (i, (dx, dy)) in [(10, 20), (30, 40), (50, 60)].into_iter().enumerate() {
            let mut m = HwInput::default();
            m.mouse = HwInputMouse {
                r#type: INPUT_MOUSE,
                x: dx,
                y: dy,
                data: 0,
                flags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                time: 300 + i as u32,
                info: 0x100 + i as u64,
            };
            let (mr, _) = env.queues.handle_send_hardware_message(
                env.tid1,
                &env.procs,
                &mut env.threads,
                &mut env.winsta,
                &env.windows,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.sess,
                &mut env.mappings,
                &make_req(
                    RequestCode::SendHardwareMessage,
                    &SendHardwareMessageRequest {
                        win: hwnd1,
                        input: m,
                        flags: SEND_HWMSG_INJECTED,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ),
            );
            assert_eq!(mr.error(), STATUS_SUCCESS);
        }
        let ch_rep = env.queues.handle_get_cursor_history(&make_req(
            RequestCode::GetCursorHistory,
            &0u32,
            Vec::new(),
            (CURSOR_HISTORY_LEN * size_of::<CursorPos>()) as u32,
        ));
        assert_eq!(ch_rep.error(), STATUS_SUCCESS);
        assert_eq!(ch_rep.data.len(), CURSOR_HISTORY_LEN * size_of::<CursorPos>());
        let latest = unsafe { std::ptr::read_unaligned(ch_rep.data.as_ptr().cast::<CursorPos>()) };
        let prev = unsafe {
            std::ptr::read_unaligned(
                ch_rep
                    .data
                    .as_ptr()
                    .add(size_of::<CursorPos>())
                    .cast::<CursorPos>(),
            )
        };
        assert_eq!(latest.time, 302);
        assert_eq!(latest.info, 0x102);
        assert_eq!(prev.time, 301);
        assert_eq!(prev.info, 0x101);
    }

    #[test]
    fn attach_and_detach_preserves_attachments_when_old_input_freed() {
        let mut env = Env::new();
        let (_pid2, tid2) = env.spawn_second_process_and_thread();
        let _q1 = env.ensure_queue(env.tid1);
        let _q2 = env.ensure_queue(tid2);
        let old_in1 = env.queues.thread_input_id(env.tid1).unwrap();
        let in2 = env.queues.thread_input_id(tid2).unwrap();
        assert_ne!(old_in1, in2);

        // Attach single-thread old_in1 -> in2 (old_in1 is freed during assign_thread_input).
        let att = env.queues.handle_attach_thread_input(
            env.tid1,
            &mut env.threads,
            &mut env.winsta,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::AttachThreadInput,
                &AttachThreadInputRequest {
                    tid_from: env.tid1,
                    tid_to: tid2,
                    attach: 1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(att.error(), STATUS_SUCCESS);
        assert_eq!(env.queues.thread_input_id(env.tid1), Some(in2));
        assert!(!env.queues.inputs.contains_key(&old_in1));

        // Detach must succeed (attachment record must not have been discarded with old_in1).
        let det = env.queues.handle_attach_thread_input(
            env.tid1,
            &mut env.threads,
            &mut env.winsta,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::AttachThreadInput,
                &AttachThreadInputRequest {
                    tid_from: env.tid1,
                    tid_to: tid2,
                    attach: 0,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(det.error(), STATUS_SUCCESS);
        assert_ne!(
            env.queues.thread_input_id(env.tid1),
            env.queues.thread_input_id(tid2)
        );
    }

    #[test]
    fn get_message_buffer_overflow_reports_total_for_sent_posted_and_hardware() {
        let mut env = Env::new();
        let (pid2, tid2) = env.spawn_second_process_and_thread();
        let hwnd1 = env.create_window(env.tid1, env.pid1, env.top_hwnd, 0x1000_0000);
        let _hwnd2 = env.create_window(tid2, pid2, env.top_hwnd, 0x1000_0000);
        let _q1 = env.ensure_queue(env.tid1);
        let _q2 = env.ensure_queue(tid2);

        let fg_rep = env.queues.handle_set_foreground_window(
            env.tid1,
            &mut env.threads,
            &mut env.winsta,
            &mut env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SetForegroundWindow,
                &SetForegroundWindowRequest {
                    handle: hwnd1,
                    internal: 1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(fg_rep.error(), STATUS_SUCCESS);

        let get_with_max = |env: &mut Env, max: u32| -> RawReply {
            env.queues
                .handle_get_message(
                    env.tid1,
                    &env.procs,
                    &mut env.threads,
                    &env.winsta,
                    &mut env.windows,
                    &mut env.store,
                    &mut env.sync,
                    &mut env.select,
                    &mut env.sess,
                    &mut env.mappings,
                    &make_req(
                        RequestCode::GetMessage,
                        &GetMessageRequest {
                            flags: PM_REMOVE,
                            get_win: 0,
                            get_first: 0,
                            get_last: u32::MAX,
                            hw_id: 0,
                            wake_mask: QS_ALLINPUT,
                            changed_mask: QS_ALLINPUT,
                            internal: 0,
                            ..Default::default()
                        },
                        Vec::new(),
                        max,
                    ),
                )
                .0
        };

        // 1. Sent message overflow reports total == 10.
        let (sr, _) = env.queues.handle_send_message(
            tid2,
            &mut env.threads,
            &env.winsta,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SendMessage,
                &SendMessageRequest {
                    id: env.tid1,
                    r#type: MSG_UNICODE,
                    win: hwnd1,
                    msg: 0x0450,
                    timeout: i64::MAX,
                    ..Default::default()
                },
                vec![0x11; 10],
                0,
            ),
        );
        assert_eq!(sr.error(), STATUS_SUCCESS);
        let ovf_send = get_with_max(&mut env, 4);
        assert_eq!(ovf_send.error(), STATUS_BUFFER_OVERFLOW);
        assert_eq!(decode_reply_fixed::<GetMessageReply>(&ovf_send).total, 10);
        // Drain sent message.
        assert_eq!(get_with_max(&mut env, 64).error(), STATUS_SUCCESS);

        // 2. Posted message overflow reports total == 12.
        let (pr, _) = env.queues.handle_send_message(
            tid2,
            &mut env.threads,
            &env.winsta,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SendMessage,
                &SendMessageRequest {
                    id: env.tid1,
                    r#type: MSG_POSTED,
                    win: hwnd1,
                    msg: 0x0451,
                    ..Default::default()
                },
                vec![0x22; 12],
                0,
            ),
        );
        assert_eq!(pr.error(), STATUS_SUCCESS);
        let ovf_post = get_with_max(&mut env, 4);
        assert_eq!(ovf_post.error(), STATUS_BUFFER_OVERFLOW);
        assert_eq!(decode_reply_fixed::<GetMessageReply>(&ovf_post).total, 12);
        // Drain posted message.
        assert_eq!(get_with_max(&mut env, 64).error(), STATUS_SUCCESS);

        // 3. Hardware message overflow reports total == size_of::<HardwareMsgData>().
        let mut kbd = HwInput::default();
        kbd.kbd = HwInputKbd {
            r#type: INPUT_KEYBOARD,
            vkey: b'Z' as u16,
            scan: 0x2C,
            flags: 0,
            time: 100,
            info: 0,
        };
        let (hr, _) = env.queues.handle_send_hardware_message(
            env.tid1,
            &env.procs,
            &mut env.threads,
            &mut env.winsta,
            &env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SendHardwareMessage,
                &SendHardwareMessageRequest {
                    win: hwnd1,
                    input: kbd,
                    flags: SEND_HWMSG_INJECTED,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(hr.error(), STATUS_SUCCESS);
        let ovf_hw = get_with_max(&mut env, 4);
        assert_eq!(ovf_hw.error(), STATUS_BUFFER_OVERFLOW);
        assert_eq!(
            decode_reply_fixed::<GetMessageReply>(&ovf_hw).total,
            size_of::<HardwareMsgData>() as u32
        );
    }

    #[test]
    fn release_hardware_message_clears_qs_key_and_unlocks_keystate_while_mousemove_queued() {
        let mut env = Env::new();
        let hwnd1 = env.create_window(env.tid1, env.pid1, env.top_hwnd, 0x1000_0000);
        let _q1 = env.ensure_queue(env.tid1);
        let _ = env.queues.handle_set_foreground_window(
            env.tid1,
            &mut env.threads,
            &mut env.winsta,
            &mut env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SetForegroundWindow,
                &SetForegroundWindowRequest {
                    handle: hwnd1,
                    internal: 1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        let (swp_rep, _) = env.windows.handle_set_window_pos(&make_req(
            RequestCode::SetWindowPos,
            &crate::protocol::SetWindowPosRequest {
                handle: hwnd1,
                swp_flags: 0x0043,
                window: Rectangle {
                    left: 0,
                    top: 0,
                    right: 100,
                    bottom: 100,
                },
                client: Rectangle {
                    left: 0,
                    top: 0,
                    right: 100,
                    bottom: 100,
                },
                ..Default::default()
            },
            Vec::new(),
            0,
        ));
        assert_eq!(swp_rep.error(), STATUS_SUCCESS);

        let _ = env.queues.handle_set_focus_window(
            env.tid1,
            &mut env.threads,
            &env.winsta,
            &env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SetFocusWindow,
                &SetFocusWindowRequest {
                    handle: hwnd1,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        // Queue one key message and one unrelated mousemove message.
        let mut kbd = HwInput::default();
        kbd.kbd = HwInputKbd {
            r#type: INPUT_KEYBOARD,
            vkey: b'Q' as u16,
            scan: 0x10,
            flags: 0,
            time: 10,
            info: 0,
        };
        let (kr, _) = env.queues.handle_send_hardware_message(
            env.tid1,
            &env.procs,
            &mut env.threads,
            &mut env.winsta,
            &env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SendHardwareMessage,
                &SendHardwareMessageRequest {
                    win: hwnd1,
                    input: kbd,
                    flags: SEND_HWMSG_INJECTED,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(kr.error(), STATUS_SUCCESS);

        let mut mouse = HwInput::default();
        mouse.mouse = HwInputMouse {
            r#type: INPUT_MOUSE,
            x: 25,
            y: 25,
            data: 0,
            flags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
            time: 11,
            info: 0,
        };
        let (mr, _) = env.queues.handle_send_hardware_message(
            env.tid1,
            &env.procs,
            &mut env.threads,
            &mut env.winsta,
            &env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::SendHardwareMessage,
                &SendHardwareMessageRequest {
                    win: hwnd1,
                    input: mouse,
                    flags: SEND_HWMSG_INJECTED,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(mr.error(), STATUS_SUCCESS);

        // Keystate lock is held while QS_KEY is pending.
        let in_before = read_shm_struct::<InputShm>(env.queues.input_shm_ref(env.tid1).unwrap());
        assert_eq!(in_before.keystate_lock, 1);
        let q_before = read_shm_struct::<QueueShm>(env.queues.queue_shm_ref(env.tid1).unwrap());
        assert_ne!(q_before.wake_bits & QS_KEY, 0);
        assert_ne!(q_before.wake_bits & QS_MOUSEMOVE, 0);

        // Fetch and accept the key message while WM_MOUSEMOVE stays queued.
        let (r_key, _) = env.get_msg(env.tid1, PM_REMOVE);
        assert_eq!(decode_reply_fixed::<GetMessageReply>(&r_key).msg, WM_KEYDOWN);
        let hw_data =
            unsafe { std::ptr::read_unaligned(r_key.data.as_ptr().cast::<HardwareMsgData>()) };
        let acc = env.queues.handle_accept_hardware_message(
            env.tid1,
            &env.store,
            &mut env.sync,
            &mut env.select,
            &make_req(
                RequestCode::AcceptHardwareMessage,
                &AcceptHardwareMessageRequest {
                    hw_id: hw_data.hw_id,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(acc.error(), STATUS_SUCCESS);

        // QS_KEY must be cleared, keystate_lock released to 0, while QS_MOUSEMOVE remains set.
        let q_after = read_shm_struct::<QueueShm>(env.queues.queue_shm_ref(env.tid1).unwrap());
        assert_eq!(q_after.wake_bits & QS_KEY, 0);
        assert_ne!(q_after.wake_bits & QS_MOUSEMOVE, 0);
        let in_after = read_shm_struct::<InputShm>(env.queues.input_shm_ref(env.tid1).unwrap());
        assert_eq!(in_after.keystate_lock, 0);
    }

    #[test]
    fn get_message_filtered_by_clean_window_preserves_paint_count() {
        let mut env = Env::new();
        let hwnd_dirty = env.create_window(env.tid1, env.pid1, env.top_hwnd, 0x1000_0000);
        let hwnd_clean = env.create_window(env.tid1, env.pid1, env.top_hwnd, 0x1000_0000);
        let _q1 = env.ensure_queue(env.tid1);

        for hwnd in [hwnd_dirty, hwnd_clean] {
            let (swp, _) = env.windows.handle_set_window_pos(&make_req(
                RequestCode::SetWindowPos,
                &crate::protocol::SetWindowPosRequest {
                    handle: hwnd,
                    swp_flags: 0x0043,
                    window: Rectangle {
                        left: 0,
                        top: 0,
                        right: 100,
                        bottom: 100,
                    },
                    client: Rectangle {
                        left: 0,
                        top: 0,
                        right: 100,
                        bottom: 100,
                    },
                    ..Default::default()
                },
                Vec::new(),
                0,
            ));
            assert_eq!(swp.error(), STATUS_SUCCESS);
        }

        // Validate hwnd_clean so it truly has no update region or PAINT_INTERNAL.
        let (rdw_rep, _) = env.windows.handle_redraw_window(
            env.tid1,
            &env.winsta,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::RedrawWindow,
                &crate::protocol::RedrawWindowRequest {
                    window: hwnd_clean,
                    flags: 0x0008 /* RDW_VALIDATE */ | 0x0010 /* RDW_NOINTERNALPAINT */,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rdw_rep.error(), STATUS_SUCCESS);

        // Validate hwnd_dirty update region then set only PAINT_INTERNAL so count == 1.
        let (rdw_d, _) = env.windows.handle_redraw_window(
            env.tid1,
            &env.winsta,
            &env.threads,
            &env.store,
            &make_req(
                RequestCode::RedrawWindow,
                &crate::protocol::RedrawWindowRequest {
                    window: hwnd_dirty,
                    flags: 0x0008 | 0x0010,
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        );
        assert_eq!(rdw_d.error(), STATUS_SUCCESS);
        env.windows.set_window_paint_flags(hwnd_dirty, 0x0010);
        let _ = env.queues.apply_paint_count_deltas(
            &[PaintCountDelta {
                tid: env.tid1,
                delta: 1,
            }],
            &env.store,
            &mut env.sync,
            &mut env.select,
        );

        // Poll with get_win = hwnd_clean -> no message, must NOT drop paint_count or QS_PAINT.
        let (r_clean, _) = env.queues.handle_get_message(
            env.tid1,
            &env.procs,
            &mut env.threads,
            &env.winsta,
            &mut env.windows,
            &mut env.store,
            &mut env.sync,
            &mut env.select,
            &mut env.sess,
            &mut env.mappings,
            &make_req(
                RequestCode::GetMessage,
                &GetMessageRequest {
                    flags: PM_REMOVE,
                    get_win: hwnd_clean,
                    get_first: 0,
                    get_last: u32::MAX,
                    hw_id: 0,
                    wake_mask: QS_ALLINPUT,
                    changed_mask: QS_ALLINPUT,
                    internal: 0,
                    ..Default::default()
                },
                Vec::new(),
                4096,
            ),
        );
        assert_eq!(
            r_clean.error(),
            STATUS_PENDING,
            "unexpected reply: {:?}",
            decode_reply_fixed::<GetMessageReply>(&r_clean)
        );
        let q_shm = read_shm_struct::<QueueShm>(env.queues.queue_shm_ref(env.tid1).unwrap());
        assert_ne!(q_shm.wake_bits & QS_PAINT, 0);
        assert_eq!(env.queues.queues[&env.tid1].paint_count, 1);

        // Subsequent unfiltered get_message still receives WM_PAINT for hwnd_dirty.
        let (r_paint, _) = env.get_msg(env.tid1, PM_REMOVE);
        let mp: GetMessageReply = decode_reply_fixed(&r_paint);
        assert_eq!(mp.msg, WM_PAINT);
        assert_eq!(mp.win, hwnd_dirty);
    }

    #[test]
    fn merge_mousemove_stops_at_click_and_checks_window() {
        let mut env = Env::new();
        let hwnd1 = env.create_window(env.tid1, env.pid1, env.top_hwnd, 0x1000_0000);
        let hwnd2 = env.create_window(env.tid1, env.pid1, env.top_hwnd, 0x1000_0000);
        let _q1 = env.ensure_queue(env.tid1);
        for hwnd in [hwnd1, hwnd2] {
            let (swp, _) = env.windows.handle_set_window_pos(&make_req(
                RequestCode::SetWindowPos,
                &crate::protocol::SetWindowPosRequest {
                    handle: hwnd,
                    swp_flags: 0x0043,
                    window: Rectangle {
                        left: 0,
                        top: 0,
                        right: 100,
                        bottom: 100,
                    },
                    client: Rectangle {
                        left: 0,
                        top: 0,
                        right: 100,
                        bottom: 100,
                    },
                    ..Default::default()
                },
                Vec::new(),
                0,
            ));
            assert_eq!(swp.error(), STATUS_SUCCESS);
        }

        let send_mouse = |env: &mut Env, win: u32, x: i32, y: i32, flags: u32, time: u32| {
            let mut m = HwInput::default();
            m.mouse = HwInputMouse {
                r#type: INPUT_MOUSE,
                x,
                y,
                data: 0,
                flags,
                time,
                info: 0,
            };
            let (rep, _) = env.queues.handle_send_hardware_message(
                env.tid1,
                &env.procs,
                &mut env.threads,
                &mut env.winsta,
                &env.windows,
                &mut env.store,
                &mut env.sync,
                &mut env.select,
                &mut env.sess,
                &mut env.mappings,
                &make_req(
                    RequestCode::SendHardwareMessage,
                    &SendHardwareMessageRequest {
                        win,
                        input: m,
                        flags: SEND_HWMSG_INJECTED | SEND_HWMSG_NO_RAW,
                        ..Default::default()
                    },
                    Vec::new(),
                    0,
                ),
            );
            assert_eq!(rep.error(), STATUS_SUCCESS);
        };

        // Case 1: MOUSEMOVE -> LBUTTONDOWN -> MOUSEMOVE must NOT coalesce across the click.
        send_mouse(&mut env, hwnd1, 10, 10, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE, 1);
        send_mouse(&mut env, hwnd1, 10, 10, MOUSEEVENTF_LEFTDOWN, 2);
        send_mouse(&mut env, hwnd1, 20, 20, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE, 3);
        let in_id = env.queues.queues[&env.tid1].input_id;
        assert_eq!(env.queues.inputs[&in_id].msg_list.len(), 3);
        assert_eq!(env.queues.inputs[&in_id].msg_list[0].msg, WM_MOUSEMOVE);
        assert_eq!(env.queues.inputs[&in_id].msg_list[1].msg, WM_LBUTTONDOWN);
        assert_eq!(env.queues.inputs[&in_id].msg_list[2].msg, WM_MOUSEMOVE);

        // Case 2: MOUSEMOVE on hwnd2 must NOT coalesce into preceding MOUSEMOVE on hwnd1.
        send_mouse(&mut env, hwnd2, 30, 30, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE, 4);
        assert_eq!(env.queues.inputs[&in_id].msg_list.len(), 4);
        assert_eq!(env.queues.inputs[&in_id].msg_list[2].win, hwnd1);
        assert_eq!(env.queues.inputs[&in_id].msg_list[3].win, hwnd2);
    }

    #[test]
    fn send_message_relative_timeout_does_not_expire_immediately() {
        let now_mono = 21_742_949_574_700i64;
        let now_real = 1_798_473_891_371_095_822i64;
        assert_eq!(
            send_message_timeout_to_deadline_ns(crate::protocol::TIMEOUT_INFINITE, now_mono, now_real),
            None
        );
        assert_eq!(
            send_message_timeout_to_deadline_ns(0, now_mono, now_real),
            Some(now_mono)
        );
        // -50_000_000 ticks = -5.0s relative (SendMessageTimeoutW(..., 5000, ...)).
        assert_eq!(
            send_message_timeout_to_deadline_ns(-50_000_000, now_mono, now_real),
            Some(now_mono + 5_000_000_000)
        );
    }
}
