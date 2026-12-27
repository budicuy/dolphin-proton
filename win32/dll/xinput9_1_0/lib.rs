//! Functional `#![no_std]` Wine-builtin `xinput9_1_0.dll` for Dolphin Proton.
//!
//! Direct freestanding Rust port of Wine's `dlls/xinput9_1_0/main.c` delegating
//! lazily to `xinput1_4.dll` via `InitOnceExecuteOnce` with zero `ucrtbase`/`ntdll`
//! imports and full Windows 8+ capability/GUID normalization semantics.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::mem::transmute;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicPtr, Ordering};

#[path = "../../common/runtime.rs"]
mod runtime;

type HANDLE = *mut c_void;
type HMODULE = *mut c_void;
type BOOL = i32;
type DWORD = u32;
type WORD = u16;
type BYTE = u8;
type SHORT = i16;

const DLL_PROCESS_DETACH: DWORD = 0;
const DLL_PROCESS_ATTACH: DWORD = 1;
const LOAD_LIBRARY_SEARCH_SYSTEM32: DWORD = 0x0000_0800;

const ERROR_SUCCESS: DWORD = 0;
const ERROR_BAD_ARGUMENTS: DWORD = 160;
const ERROR_DEVICE_NOT_CONNECTED: DWORD = 1167;

const XUSER_MAX_COUNT: DWORD = 4;
const XINPUT_CAPS_VOICE_SUPPORTED: WORD = 0x0004;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GUID {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

const GUID_NULL: GUID = GUID {
    data1: 0,
    data2: 0,
    data3: 0,
    data4: [0; 8],
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct XINPUT_GAMEPAD {
    pub buttons: WORD,
    pub left_trigger: BYTE,
    pub right_trigger: BYTE,
    pub thumb_lx: SHORT,
    pub thumb_ly: SHORT,
    pub thumb_rx: SHORT,
    pub thumb_ry: SHORT,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct XINPUT_STATE {
    pub packet_number: DWORD,
    pub gamepad: XINPUT_GAMEPAD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct XINPUT_VIBRATION {
    pub left_motor_speed: WORD,
    pub right_motor_speed: WORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct XINPUT_CAPABILITIES {
    pub dev_type: BYTE,
    pub sub_type: BYTE,
    pub flags: WORD,
    pub gamepad: XINPUT_GAMEPAD,
    pub vibration: XINPUT_VIBRATION,
}

#[repr(C)]
struct INIT_ONCE {
    ptr: *mut c_void,
}

unsafe impl Sync for INIT_ONCE {}

type InitOnceFn = unsafe extern "system" fn(*mut INIT_ONCE, *mut c_void, *mut *mut c_void) -> BOOL;
type GetCapabilitiesFn = unsafe extern "system" fn(DWORD, DWORD, *mut XINPUT_CAPABILITIES) -> DWORD;
type GetStateFn = unsafe extern "system" fn(DWORD, *mut XINPUT_STATE) -> DWORD;
type SetStateFn = unsafe extern "system" fn(DWORD, *mut XINPUT_VIBRATION) -> DWORD;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn DisableThreadLibraryCalls(h_lib_module: HMODULE) -> BOOL;
    fn FreeLibrary(h_lib_module: HMODULE) -> BOOL;
    fn GetProcAddress(h_module: HMODULE, lp_proc_name: *const u8) -> *mut c_void;
    fn InitOnceExecuteOnce(
        init_once: *mut INIT_ONCE,
        init_fn: InitOnceFn,
        parameter: *mut c_void,
        context: *mut *mut c_void,
    ) -> BOOL;
    fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: HANDLE, dw_flags: DWORD) -> HMODULE;
}

static mut INIT_XINPUT1_4_ONCE: INIT_ONCE = INIT_ONCE { ptr: null_mut() };
static XINPUT1_4_MOD: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static P_GET_CAPABILITIES: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static P_GET_STATE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static P_SET_STATE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

const XINPUT1_4_W: &[u16] = &[
    b'x' as u16,
    b'i' as u16,
    b'n' as u16,
    b'p' as u16,
    b'u' as u16,
    b't' as u16,
    b'1' as u16,
    b'_' as u16,
    b'4' as u16,
    b'.' as u16,
    b'd' as u16,
    b'l' as u16,
    b'l' as u16,
    0,
];

unsafe extern "system" fn init_xinput1_4_funcs(
    _once: *mut INIT_ONCE,
    _param: *mut c_void,
    _context: *mut *mut c_void,
) -> BOOL {
    let module = unsafe { LoadLibraryExW(XINPUT1_4_W.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if !module.is_null() {
        XINPUT1_4_MOD.store(module, Ordering::Release);
        let p_caps = unsafe { GetProcAddress(module, b"XInputGetCapabilities\0".as_ptr()) };
        let p_state = unsafe { GetProcAddress(module, b"XInputGetState\0".as_ptr()) };
        let p_set = unsafe { GetProcAddress(module, b"XInputSetState\0".as_ptr()) };
        P_GET_CAPABILITIES.store(p_caps, Ordering::Release);
        P_GET_STATE.store(p_state, Ordering::Release);
        P_SET_STATE.store(p_set, Ordering::Release);
    }
    1
}

fn ensure_loaded() {
    unsafe {
        InitOnceExecuteOnce(
            core::ptr::addr_of_mut!(INIT_XINPUT1_4_ONCE),
            init_xinput1_4_funcs,
            null_mut(),
            null_mut(),
        );
    }
}

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    hinst: HMODULE,
    reason: DWORD,
    reserved: *mut c_void,
) -> BOOL {
    match reason {
        DLL_PROCESS_ATTACH => {
            unsafe {
                DisableThreadLibraryCalls(hinst);
            }
        }
        DLL_PROCESS_DETACH => {
            if reserved.is_null() {
                let module = XINPUT1_4_MOD.swap(null_mut(), Ordering::AcqRel);
                if !module.is_null() {
                    unsafe {
                        FreeLibrary(module);
                    }
                }
            }
        }
        _ => {}
    }
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn XInputGetCapabilities(
    index: DWORD,
    flags: DWORD,
    caps: *mut XINPUT_CAPABILITIES,
) -> DWORD {
    ensure_loaded();
    let ptr = P_GET_CAPABILITIES.load(Ordering::Acquire);
    if ptr.is_null() {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let func: GetCapabilitiesFn = unsafe { transmute(ptr) };
    let ret = unsafe { func(index, flags, caps) };
    if ret == ERROR_SUCCESS && !caps.is_null() {
        let c = unsafe { &mut *caps };
        c.flags = XINPUT_CAPS_VOICE_SUPPORTED;
        c.gamepad.left_trigger = u8::from(c.gamepad.left_trigger != 0);
        c.gamepad.right_trigger = u8::from(c.gamepad.right_trigger != 0);
        c.gamepad.thumb_lx = i16::from(c.gamepad.thumb_lx != 0);
        c.gamepad.thumb_ly = i16::from(c.gamepad.thumb_ly != 0);
        c.gamepad.thumb_rx = i16::from(c.gamepad.thumb_rx != 0);
        c.gamepad.thumb_ry = i16::from(c.gamepad.thumb_ry != 0);
        c.vibration.left_motor_speed = u16::from(c.vibration.left_motor_speed != 0);
        c.vibration.right_motor_speed = u16::from(c.vibration.right_motor_speed != 0);
    }
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn XInputGetDSoundAudioDeviceGuids(
    index: DWORD,
    render_guid: *mut GUID,
    capture_guid: *mut GUID,
) -> DWORD {
    ensure_loaded();
    if index >= XUSER_MAX_COUNT || render_guid.is_null() || capture_guid.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }
    let ptr = P_GET_STATE.load(Ordering::Acquire);
    if ptr.is_null() {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let mut state = XINPUT_STATE {
        packet_number: 0,
        gamepad: XINPUT_GAMEPAD {
            buttons: 0,
            left_trigger: 0,
            right_trigger: 0,
            thumb_lx: 0,
            thumb_ly: 0,
            thumb_rx: 0,
            thumb_ry: 0,
        },
    };
    let func: GetStateFn = unsafe { transmute(ptr) };
    let ret = unsafe { func(index, &mut state) };
    if ret != ERROR_SUCCESS {
        return ret;
    }
    unsafe {
        *render_guid = GUID_NULL;
        *capture_guid = GUID_NULL;
    }
    let _ = null::<c_void>();
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn XInputGetState(index: DWORD, state: *mut XINPUT_STATE) -> DWORD {
    ensure_loaded();
    let ptr = P_GET_STATE.load(Ordering::Acquire);
    if ptr.is_null() {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let func: GetStateFn = unsafe { transmute(ptr) };
    unsafe { func(index, state) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn XInputSetState(
    index: DWORD,
    vibration: *mut XINPUT_VIBRATION,
) -> DWORD {
    ensure_loaded();
    let ptr = P_SET_STATE.load(Ordering::Acquire);
    if ptr.is_null() {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let func: SetStateFn = unsafe { transmute(ptr) };
    unsafe { func(index, vibration) }
}
