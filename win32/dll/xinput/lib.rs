//! Functional `#![no_std]` Wine-builtin `xinput1_3.dll`, `xinput1_4.dll`, and `xinputuap.dll`.
//!
//! Full freestanding Rust port of Wine's `dlls/xinput1_3/main.c` with HID/winexinput
//! enumeration, background hotplug + overlapped input thread, haptics rumble/buzz,
//! Steam Input slot pinning (`VID_28DE&PID_11FF&XI_XX`), Steam overlay suppression,
//! DirectInput registry override handling, and complete `XInputGetKeystroke` state machine.
//! Version-specific capability flags are selected via `--cfg xinput_ver="3"|"4"|"uap"`.

#![no_std]
#![no_main]
#![allow(non_snake_case, non_camel_case_types, static_mut_refs, dead_code)]

#[path = "../../common/runtime.rs"]
mod runtime;

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{null, null_mut};

type BOOL = i32;
type BOOLEAN = u8;
type BYTE = u8;
type WORD = u16;
type USHORT = u16;
type SHORT = i16;
type DWORD = u32;
type ULONG = u32;
type LONG = i32;
type UINT = u32;
type NTSTATUS = i32;
type LRESULT = isize;
type WPARAM = usize;
type LPARAM = isize;
type HANDLE = *mut c_void;
type HMODULE = *mut c_void;
type HINSTANCE = *mut c_void;
type HKEY = *mut c_void;
type HWND = *mut c_void;
type HDEVINFO = *mut c_void;
type HDEVNOTIFY = *mut c_void;
type PHIDP_PREPARSED_DATA = *mut c_void;

const FALSE: BOOL = 0;
const TRUE: BOOL = 1;
const DLL_PROCESS_ATTACH: DWORD = 1;

const MAX_PATH: usize = 260;
const XUSER_MAX_COUNT: usize = 4;
const XUSER_INDEX_ANY: DWORD = 0x0000_00FF;

const ERROR_SUCCESS: DWORD = 0;
const ERROR_ACCESS_DENIED: DWORD = 5;
const ERROR_INVALID_HANDLE: DWORD = 6;
const ERROR_NOT_SUPPORTED: DWORD = 50;
const ERROR_BAD_ARGUMENTS: DWORD = 160;
const ERROR_OPERATION_ABORTED: DWORD = 995;
const ERROR_IO_PENDING: DWORD = 997;
const ERROR_DEVICE_NOT_CONNECTED: DWORD = 1167;
const ERROR_EMPTY: DWORD = 4306;

const WAIT_OBJECT_0: DWORD = 0;
const WAIT_TIMEOUT: DWORD = 0x0000_0102;
const INFINITE: DWORD = 0xFFFF_FFFF;

const GENERIC_READ: DWORD = 0x8000_0000;
const GENERIC_WRITE: DWORD = 0x4000_0000;
const FILE_SHARE_READ: DWORD = 0x0000_0001;
const FILE_SHARE_WRITE: DWORD = 0x0000_0002;
const OPEN_EXISTING: DWORD = 3;
const FILE_FLAG_OVERLAPPED: DWORD = 0x4000_0000;
const FILE_FLAG_NO_BUFFERING: DWORD = 0x2000_0000;
const HEAP_ZERO_MEMORY: DWORD = 0x0000_0008;
const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: DWORD = 0x0000_0004;

const DIGCF_PRESENT: DWORD = 0x0000_0002;
const DIGCF_DEVICEINTERFACE: DWORD = 0x0000_0010;
const DBT_DEVTYP_DEVICEINTERFACE: DWORD = 0x0000_0005;
const DBT_DEVICEARRIVAL: WPARAM = 0x8000;
const DBT_DEVICEREMOVECOMPLETE: WPARAM = 0x8004;
const WM_DEVICECHANGE: UINT = 0x0219;
const QS_ALLINPUT: DWORD = 0x04FF;
const MWMO_ALERTABLE: DWORD = 0x0002;
const PM_REMOVE: UINT = 0x0001;
const DEVICE_NOTIFY_WINDOW_HANDLE: DWORD = 0x0000_0000;
const REG_NOTIFY_CHANGE_NAME: DWORD = 0x0000_0001;
const REG_NOTIFY_CHANGE_LAST_SET: DWORD = 0x0000_0004;

const INVALID_HANDLE_VALUE: HANDLE = (-1isize) as HANDLE;
const HWND_MESSAGE: HWND = (-3isize) as HWND;
const HKEY_CURRENT_USER: HKEY = 0x8000_0001usize as HKEY;
const HKEY_LOCAL_MACHINE: HKEY = 0x8000_0002usize as HKEY;

// HID constants
const HIDP_STATUS_SUCCESS: NTSTATUS = 0x0011_0000;
const HIDP_INPUT: i32 = 0;
const HIDP_OUTPUT: i32 = 1;
const HIDP_FEATURE: i32 = 2;

const HID_USAGE_PAGE_GENERIC: USHORT = 0x01;
const HID_USAGE_PAGE_BUTTON: USHORT = 0x09;
const HID_USAGE_PAGE_ORDINAL: USHORT = 0x0A;
const HID_USAGE_PAGE_HAPTICS: USHORT = 0x0E;
const HID_USAGE_PAGE_VENDOR_DEFINED_BEGIN: USHORT = 0xFF00;

const HID_USAGE_GENERIC_JOYSTICK: USHORT = 0x04;
const HID_USAGE_GENERIC_GAMEPAD: USHORT = 0x05;
const HID_USAGE_GENERIC_MULTI_AXIS_CONTROLLER: USHORT = 0x08;
const HID_USAGE_GENERIC_X: USHORT = 0x30;
const HID_USAGE_GENERIC_Y: USHORT = 0x31;
const HID_USAGE_GENERIC_Z: USHORT = 0x32;
const HID_USAGE_GENERIC_RX: USHORT = 0x33;
const HID_USAGE_GENERIC_RY: USHORT = 0x34;
const HID_USAGE_GENERIC_RZ: USHORT = 0x35;
const HID_USAGE_GENERIC_HATSWITCH: USHORT = 0x39;

const HID_USAGE_HAPTICS_SIMPLE_CONTROLLER: USHORT = 0x01;
const HID_USAGE_HAPTICS_WAVEFORM_LIST: USHORT = 0x10;
const HID_USAGE_HAPTICS_INTENSITY: USHORT = 0x23;
const HID_USAGE_HAPTICS_WAVEFORM_BUZZ: ULONG = 0x1004;
const HID_USAGE_HAPTICS_WAVEFORM_RUMBLE: ULONG = 0x1005;

// XInput constants
const XINPUT_GAMEPAD_DPAD_UP: WORD = 0x0001;
const XINPUT_GAMEPAD_DPAD_DOWN: WORD = 0x0002;
const XINPUT_GAMEPAD_DPAD_LEFT: WORD = 0x0004;
const XINPUT_GAMEPAD_DPAD_RIGHT: WORD = 0x0008;
const XINPUT_GAMEPAD_START: WORD = 0x0010;
const XINPUT_GAMEPAD_BACK: WORD = 0x0020;
const XINPUT_GAMEPAD_LEFT_THUMB: WORD = 0x0040;
const XINPUT_GAMEPAD_RIGHT_THUMB: WORD = 0x0080;
const XINPUT_GAMEPAD_LEFT_SHOULDER: WORD = 0x0100;
const XINPUT_GAMEPAD_RIGHT_SHOULDER: WORD = 0x0200;
const XINPUT_GAMEPAD_GUIDE: WORD = 0x0400;
const XINPUT_GAMEPAD_A: WORD = 0x1000;
const XINPUT_GAMEPAD_B: WORD = 0x2000;
const XINPUT_GAMEPAD_X: WORD = 0x4000;
const XINPUT_GAMEPAD_Y: WORD = 0x8000;

const XINPUT_DEVTYPE_GAMEPAD: BYTE = 0x01;
const XINPUT_DEVSUBTYPE_GAMEPAD: BYTE = 0x01;
const XINPUT_CAPS_WIRELESS: WORD = 0x0002;
const XINPUT_CAPS_VOICE_SUPPORTED: WORD = 0x0004;
const XINPUT_CAPS_PMD_SUPPORTED: WORD = 0x0008;

const XINPUT_KEYSTROKE_KEYDOWN: WORD = 0x0001;
const XINPUT_KEYSTROKE_KEYUP: WORD = 0x0002;

const VK_PAD_A: WORD = 0x5800;
const VK_PAD_B: WORD = 0x5801;
const VK_PAD_X: WORD = 0x5802;
const VK_PAD_Y: WORD = 0x5803;
const VK_PAD_RSHOULDER: WORD = 0x5804;
const VK_PAD_LSHOULDER: WORD = 0x5805;
const VK_PAD_LTRIGGER: WORD = 0x5806;
const VK_PAD_RTRIGGER: WORD = 0x5807;
const VK_PAD_DPAD_UP: WORD = 0x5810;
const VK_PAD_DPAD_DOWN: WORD = 0x5811;
const VK_PAD_DPAD_LEFT: WORD = 0x5812;
const VK_PAD_DPAD_RIGHT: WORD = 0x5813;
const VK_PAD_START: WORD = 0x5814;
const VK_PAD_BACK: WORD = 0x5815;
const VK_PAD_LTHUMB_PRESS: WORD = 0x5816;
const VK_PAD_RTHUMB_PRESS: WORD = 0x5817;
const VK_PAD_LTHUMB_UP: WORD = 0x5820;
const VK_PAD_RTHUMB_UP: WORD = 0x5830;

const XINPUT_BUTTONS_ALL: WORD = XINPUT_GAMEPAD_DPAD_UP
    | XINPUT_GAMEPAD_DPAD_DOWN
    | XINPUT_GAMEPAD_DPAD_LEFT
    | XINPUT_GAMEPAD_DPAD_RIGHT
    | XINPUT_GAMEPAD_START
    | XINPUT_GAMEPAD_BACK
    | XINPUT_GAMEPAD_LEFT_THUMB
    | XINPUT_GAMEPAD_RIGHT_THUMB
    | XINPUT_GAMEPAD_LEFT_SHOULDER
    | XINPUT_GAMEPAD_RIGHT_SHOULDER
    | XINPUT_GAMEPAD_A
    | XINPUT_GAMEPAD_B
    | XINPUT_GAMEPAD_X
    | XINPUT_GAMEPAD_Y;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GUID {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

const GUID_DEVINTERFACE_WINEXINPUT: GUID = GUID {
    data1: 0x6c53d5fd,
    data2: 0x6480,
    data3: 0x440f,
    data4: [0xb6, 0x18, 0x47, 0x67, 0x50, 0xc5, 0xe1, 0xa6],
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct XINPUT_GAMEPAD {
    pub wButtons: WORD,
    pub bLeftTrigger: BYTE,
    pub bRightTrigger: BYTE,
    pub sThumbLX: SHORT,
    pub sThumbLY: SHORT,
    pub sThumbRX: SHORT,
    pub sThumbRY: SHORT,
}

impl XINPUT_GAMEPAD {
    const fn zero() -> Self {
        Self {
            wButtons: 0,
            bLeftTrigger: 0,
            bRightTrigger: 0,
            sThumbLX: 0,
            sThumbLY: 0,
            sThumbRX: 0,
            sThumbRY: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct XINPUT_STATE {
    pub dwPacketNumber: DWORD,
    pub Gamepad: XINPUT_GAMEPAD,
}

impl XINPUT_STATE {
    const fn zero() -> Self {
        Self {
            dwPacketNumber: 0,
            Gamepad: XINPUT_GAMEPAD::zero(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct XINPUT_VIBRATION {
    pub wLeftMotorSpeed: WORD,
    pub wRightMotorSpeed: WORD,
}

impl XINPUT_VIBRATION {
    const fn zero() -> Self {
        Self {
            wLeftMotorSpeed: 0,
            wRightMotorSpeed: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct XINPUT_CAPABILITIES {
    pub Type: BYTE,
    pub SubType: BYTE,
    pub Flags: WORD,
    pub Gamepad: XINPUT_GAMEPAD,
    pub Vibration: XINPUT_VIBRATION,
}

impl XINPUT_CAPABILITIES {
    const fn zero() -> Self {
        Self {
            Type: 0,
            SubType: 0,
            Flags: 0,
            Gamepad: XINPUT_GAMEPAD::zero(),
            Vibration: XINPUT_VIBRATION::zero(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct XINPUT_CAPABILITIES_EX {
    pub Capabilities: XINPUT_CAPABILITIES,
    pub VendorId: WORD,
    pub ProductId: WORD,
    pub VersionNumber: WORD,
    pub unk1: WORD,
    pub unk2: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct XINPUT_KEYSTROKE {
    pub VirtualKey: WORD,
    pub Unicode: u16,
    pub Flags: WORD,
    pub UserIndex: BYTE,
    pub HidCode: BYTE,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct XINPUT_BATTERY_INFORMATION {
    pub BatteryType: BYTE,
    pub BatteryLevel: BYTE,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CRITICAL_SECTION {
    raw: [u8; 0x28],
}

impl CRITICAL_SECTION {
    const fn zero() -> Self {
        Self { raw: [0; 0x28] }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SRWLOCK {
    ptr: *mut c_void,
}

impl SRWLOCK {
    const fn new() -> Self {
        Self { ptr: null_mut() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct INIT_ONCE {
    ptr: *mut c_void,
}

impl INIT_ONCE {
    const fn new() -> Self {
        Self { ptr: null_mut() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct OVERLAPPED {
    internal: usize,
    internal_high: usize,
    offset: DWORD,
    offset_high: DWORD,
    h_event: HANDLE,
}

impl OVERLAPPED {
    const fn zero() -> Self {
        Self {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: null_mut(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HIDP_CAPS {
    Usage: USHORT,
    UsagePage: USHORT,
    InputReportByteLength: USHORT,
    OutputReportByteLength: USHORT,
    FeatureReportByteLength: USHORT,
    Reserved: [USHORT; 17],
    NumberLinkCollectionNodes: USHORT,
    NumberInputButtonCaps: USHORT,
    NumberInputValueCaps: USHORT,
    NumberInputDataIndices: USHORT,
    NumberOutputButtonCaps: USHORT,
    NumberOutputValueCaps: USHORT,
    NumberOutputDataIndices: USHORT,
    NumberFeatureButtonCaps: USHORT,
    NumberFeatureValueCaps: USHORT,
    NumberFeatureDataIndices: USHORT,
}

impl HIDP_CAPS {
    const fn zero() -> Self {
        Self {
            Usage: 0,
            UsagePage: 0,
            InputReportByteLength: 0,
            OutputReportByteLength: 0,
            FeatureReportByteLength: 0,
            Reserved: [0; 17],
            NumberLinkCollectionNodes: 0,
            NumberInputButtonCaps: 0,
            NumberInputValueCaps: 0,
            NumberInputDataIndices: 0,
            NumberOutputButtonCaps: 0,
            NumberOutputValueCaps: 0,
            NumberOutputDataIndices: 0,
            NumberFeatureButtonCaps: 0,
            NumberFeatureValueCaps: 0,
            NumberFeatureDataIndices: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HIDP_BUTTON_CAPS {
    UsagePage: USHORT,
    ReportID: BYTE,
    IsAlias: BOOLEAN,
    BitField: USHORT,
    LinkCollection: USHORT,
    LinkUsage: USHORT,
    LinkUsagePage: USHORT,
    IsRange: BOOLEAN,
    IsStringRange: BOOLEAN,
    IsDesignatorRange: BOOLEAN,
    IsAbsolute: BOOLEAN,
    Reserved: [ULONG; 10],
    range: [USHORT; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HIDP_VALUE_CAPS {
    UsagePage: USHORT,
    ReportID: BYTE,
    IsAlias: BOOLEAN,
    BitField: USHORT,
    LinkCollection: USHORT,
    LinkUsage: USHORT,
    LinkUsagePage: USHORT,
    IsRange: BOOLEAN,
    IsStringRange: BOOLEAN,
    IsDesignatorRange: BOOLEAN,
    IsAbsolute: BOOLEAN,
    HasNull: BOOLEAN,
    Reserved: BYTE,
    BitSize: USHORT,
    ReportCount: USHORT,
    Reserved2: [USHORT; 5],
    UnitsExp: ULONG,
    Units: ULONG,
    LogicalMin: LONG,
    LogicalMax: LONG,
    PhysicalMin: LONG,
    PhysicalMax: LONG,
    range: [USHORT; 8],
}

impl HIDP_VALUE_CAPS {
    const fn zero() -> Self {
        Self {
            UsagePage: 0,
            ReportID: 0,
            IsAlias: 0,
            BitField: 0,
            LinkCollection: 0,
            LinkUsage: 0,
            LinkUsagePage: 0,
            IsRange: 0,
            IsStringRange: 0,
            IsDesignatorRange: 0,
            IsAbsolute: 0,
            HasNull: 0,
            Reserved: 0,
            BitSize: 0,
            ReportCount: 0,
            Reserved2: [0; 5],
            UnitsExp: 0,
            Units: 0,
            LogicalMin: 0,
            LogicalMax: 0,
            PhysicalMin: 0,
            PhysicalMax: 0,
            range: [0; 8],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HIDP_LINK_COLLECTION_NODE {
    LinkUsage: USHORT,
    LinkUsagePage: USHORT,
    Parent: USHORT,
    NumberOfChildren: USHORT,
    NextSibling: USHORT,
    FirstChild: USHORT,
    flags: ULONG,
    UserContext: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HIDD_ATTRIBUTES {
    Size: ULONG,
    VendorID: USHORT,
    ProductID: USHORT,
    VersionNumber: USHORT,
    _pad: USHORT,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SP_DEVICE_INTERFACE_DATA {
    cbSize: DWORD,
    InterfaceClassGuid: GUID,
    Flags: DWORD,
    Reserved: usize,
}

#[repr(C)]
struct SP_DEVICE_INTERFACE_DETAIL_DATA_W {
    cbSize: DWORD,
    DevicePath: [u16; MAX_PATH],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DEV_BROADCAST_DEVICEINTERFACE_W {
    dbcc_size: DWORD,
    dbcc_devicetype: DWORD,
    dbcc_reserved: DWORD,
    dbcc_classguid: GUID,
    dbcc_name: [u16; 1],
    _pad: u16,
}

type WNDPROC = unsafe extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT;

#[repr(C)]
struct WNDCLASSEXW {
    cbSize: UINT,
    style: UINT,
    lpfnWndProc: Option<WNDPROC>,
    cbClsExtra: i32,
    cbWndExtra: i32,
    hInstance: HINSTANCE,
    hIcon: HANDLE,
    hCursor: HANDLE,
    hbrBackground: HANDLE,
    lpszMenuName: *const u16,
    lpszClassName: *const u16,
    hIconSm: HANDLE,
}

#[repr(C)]
struct MSG {
    raw: [u8; 0x30],
}

// Compile-time struct ABI checks matching llvm-mingw x86_64 Windows headers.
const _: () = {
    assert!(size_of::<HIDP_CAPS>() == 0x40);
    assert!(size_of::<HIDP_BUTTON_CAPS>() == 0x48);
    assert!(size_of::<HIDP_VALUE_CAPS>() == 0x48);
    assert!(size_of::<HIDP_LINK_COLLECTION_NODE>() == 0x18);
    assert!(size_of::<HIDD_ATTRIBUTES>() == 0x0C);
    assert!(size_of::<SP_DEVICE_INTERFACE_DATA>() == 0x20);
    assert!(core::mem::offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath) == 0x04);
    assert!(size_of::<DEV_BROADCAST_DEVICEINTERFACE_W>() == 0x20);
    assert!(core::mem::offset_of!(DEV_BROADCAST_DEVICEINTERFACE_W, dbcc_name) == 0x1C);
    assert!(size_of::<WNDCLASSEXW>() == 0x50);
    assert!(size_of::<MSG>() == 0x30);
    assert!(size_of::<OVERLAPPED>() == 0x20);
    assert!(size_of::<CRITICAL_SECTION>() == 0x28);
    assert!(size_of::<XINPUT_CAPABILITIES_EX>() == 0x20);
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn DisableThreadLibraryCalls(hLibModule: HMODULE) -> BOOL;
    fn InitializeCriticalSection(cs: *mut CRITICAL_SECTION);
    fn EnterCriticalSection(cs: *mut CRITICAL_SECTION);
    fn LeaveCriticalSection(cs: *mut CRITICAL_SECTION);
    fn AcquireSRWLockExclusive(lock: *mut SRWLOCK);
    fn ReleaseSRWLockExclusive(lock: *mut SRWLOCK);
    fn AcquireSRWLockShared(lock: *mut SRWLOCK);
    fn ReleaseSRWLockShared(lock: *mut SRWLOCK);
    fn InitOnceExecuteOnce(
        init_once: *mut INIT_ONCE,
        init_fn: unsafe extern "system" fn(*mut INIT_ONCE, *mut c_void, *mut *mut c_void) -> BOOL,
        param: *mut c_void,
        ctx: *mut *mut c_void,
    ) -> BOOL;
    fn GetProcessHeap() -> HANDLE;
    fn HeapAlloc(heap: HANDLE, flags: DWORD, bytes: usize) -> *mut c_void;
    fn HeapFree(heap: HANDLE, flags: DWORD, mem: *mut c_void) -> BOOL;
    fn CreateFileW(
        filename: *const u16,
        access: DWORD,
        share: DWORD,
        sa: *mut c_void,
        disp: DWORD,
        flags: DWORD,
        template: HANDLE,
    ) -> HANDLE;
    fn ReadFile(
        file: HANDLE,
        buf: *mut u8,
        len: DWORD,
        read: *mut DWORD,
        ovl: *mut OVERLAPPED,
    ) -> BOOL;
    fn CancelIoEx(file: HANDLE, ovl: *mut OVERLAPPED) -> BOOL;
    fn GetOverlappedResult(
        file: HANDLE,
        ovl: *mut OVERLAPPED,
        transferred: *mut DWORD,
        wait: BOOL,
    ) -> BOOL;
    fn CloseHandle(h: HANDLE) -> BOOL;
    fn CreateEventA(sa: *mut c_void, manual: BOOL, init: BOOL, name: *const u8) -> HANDLE;
    fn CreateEventW(sa: *mut c_void, manual: BOOL, init: BOOL, name: *const u16) -> HANDLE;
    fn SetEvent(h: HANDLE) -> BOOL;
    fn WaitForSingleObject(h: HANDLE, ms: DWORD) -> DWORD;
    fn CreateThread(
        sa: *mut c_void,
        stack: usize,
        start: unsafe extern "system" fn(*mut c_void) -> DWORD,
        param: *mut c_void,
        flags: DWORD,
        tid: *mut DWORD,
    ) -> HANDLE;
    fn GetLastError() -> DWORD;
    fn GetModuleFileNameW(h: HMODULE, buf: *mut u16, size: DWORD) -> DWORD;
    fn GetModuleHandleExW(flags: DWORD, name: *const c_void, ph: *mut HMODULE) -> BOOL;
    fn FreeLibraryAndExitThread(h: HMODULE, code: DWORD) -> !;
}

#[link(name = "hid")]
unsafe extern "system" {
    fn HidD_GetPreparsedData(dev: HANDLE, out: *mut PHIDP_PREPARSED_DATA) -> BOOLEAN;
    fn HidD_FreePreparsedData(preparsed: PHIDP_PREPARSED_DATA) -> BOOLEAN;
    fn HidD_GetAttributes(dev: HANDLE, attr: *mut HIDD_ATTRIBUTES) -> BOOLEAN;
    fn HidD_GetFeature(dev: HANDLE, buf: *mut u8, len: ULONG) -> BOOLEAN;
    fn HidD_SetOutputReport(dev: HANDLE, buf: *mut u8, len: ULONG) -> BOOLEAN;
    fn HidD_GetProductString(dev: HANDLE, buf: *mut u16, len: ULONG) -> BOOLEAN;
    fn HidP_GetCaps(preparsed: PHIDP_PREPARSED_DATA, caps: *mut HIDP_CAPS) -> NTSTATUS;
    fn HidP_GetButtonCaps(
        report_type: i32,
        caps: *mut HIDP_BUTTON_CAPS,
        len: *mut USHORT,
        preparsed: PHIDP_PREPARSED_DATA,
    ) -> NTSTATUS;
    fn HidP_GetValueCaps(
        report_type: i32,
        caps: *mut HIDP_VALUE_CAPS,
        len: *mut USHORT,
        preparsed: PHIDP_PREPARSED_DATA,
    ) -> NTSTATUS;
    fn HidP_GetSpecificValueCaps(
        report_type: i32,
        usage_page: USHORT,
        link_collection: USHORT,
        usage: USHORT,
        caps: *mut HIDP_VALUE_CAPS,
        len: *mut USHORT,
        preparsed: PHIDP_PREPARSED_DATA,
    ) -> NTSTATUS;
    fn HidP_GetLinkCollectionNodes(
        nodes: *mut HIDP_LINK_COLLECTION_NODE,
        len: *mut ULONG,
        preparsed: PHIDP_PREPARSED_DATA,
    ) -> NTSTATUS;
    fn HidP_InitializeReportForID(
        report_type: i32,
        report_id: BYTE,
        preparsed: PHIDP_PREPARSED_DATA,
        report: *mut u8,
        report_len: ULONG,
    ) -> NTSTATUS;
    fn HidP_GetUsages(
        report_type: i32,
        usage_page: USHORT,
        link_collection: USHORT,
        usage_list: *mut USHORT,
        usage_len: *mut ULONG,
        preparsed: PHIDP_PREPARSED_DATA,
        report: *mut u8,
        report_len: ULONG,
    ) -> NTSTATUS;
    fn HidP_GetUsageValue(
        report_type: i32,
        usage_page: USHORT,
        link_collection: USHORT,
        usage: USHORT,
        value: *mut ULONG,
        preparsed: PHIDP_PREPARSED_DATA,
        report: *mut u8,
        report_len: ULONG,
    ) -> NTSTATUS;
    fn HidP_SetUsageValue(
        report_type: i32,
        usage_page: USHORT,
        link_collection: USHORT,
        usage: USHORT,
        value: ULONG,
        preparsed: PHIDP_PREPARSED_DATA,
        report: *mut u8,
        report_len: ULONG,
    ) -> NTSTATUS;
}

#[link(name = "setupapi")]
unsafe extern "system" {
    fn SetupDiGetClassDevsW(
        guid: *const GUID,
        enumerator: *const u16,
        hwnd_parent: HWND,
        flags: DWORD,
    ) -> HDEVINFO;
    fn SetupDiEnumDeviceInterfaces(
        set: HDEVINFO,
        dev_info: *mut c_void,
        guid: *const GUID,
        index: DWORD,
        iface: *mut SP_DEVICE_INTERFACE_DATA,
    ) -> BOOL;
    fn SetupDiGetDeviceInterfaceDetailW(
        set: HDEVINFO,
        iface: *mut SP_DEVICE_INTERFACE_DATA,
        detail: *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W,
        detail_size: DWORD,
        req_size: *mut DWORD,
        dev_info: *mut c_void,
    ) -> BOOL;
    fn SetupDiDestroyDeviceInfoList(set: HDEVINFO) -> BOOL;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyW(key: HKEY, subkey: *const u16, out: *mut HKEY) -> LONG;
    fn RegQueryValueExW(
        key: HKEY,
        name: *const u16,
        reserved: *mut DWORD,
        kind: *mut DWORD,
        data: *mut BYTE,
        size: *mut DWORD,
    ) -> LONG;
    fn RegCloseKey(key: HKEY) -> LONG;
    fn RegNotifyChangeKeyValue(
        key: HKEY,
        watch_subtree: BOOL,
        filter: DWORD,
        event: HANDLE,
        asynchronous: BOOL,
    ) -> LONG;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassExW(cls: *const WNDCLASSEXW) -> WORD;
    fn UnregisterClassW(name: *const u16, inst: HINSTANCE) -> BOOL;
    fn CreateWindowExW(
        ex_style: DWORD,
        class_name: *const u16,
        window_name: *const u16,
        style: DWORD,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: HWND,
        menu: HANDLE,
        inst: HINSTANCE,
        param: *mut c_void,
    ) -> HWND;
    fn DestroyWindow(hwnd: HWND) -> BOOL;
    fn DefWindowProcW(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> LRESULT;
    fn RegisterDeviceNotificationW(
        recipient: HANDLE,
        filter: *mut c_void,
        flags: DWORD,
    ) -> HDEVNOTIFY;
    fn UnregisterDeviceNotification(handle: HDEVNOTIFY) -> BOOL;
    fn PeekMessageW(
        msg: *mut MSG,
        hwnd: HWND,
        min: UINT,
        max: UINT,
        remove: UINT,
    ) -> BOOL;
    fn DispatchMessageW(msg: *const MSG) -> LRESULT;
    fn MsgWaitForMultipleObjectsEx(
        count: DWORD,
        handles: *const HANDLE,
        timeout: DWORD,
        wake_mask: DWORD,
        flags: DWORD,
    ) -> DWORD;
}

struct HidState {
    preparsed: PHIDP_PREPARSED_DATA,
    caps: HIDP_CAPS,
    lx_caps: HIDP_VALUE_CAPS,
    ly_caps: HIDP_VALUE_CAPS,
    lt_caps: HIDP_VALUE_CAPS,
    rx_caps: HIDP_VALUE_CAPS,
    ry_caps: HIDP_VALUE_CAPS,
    rt_caps: HIDP_VALUE_CAPS,
    read_ovl: OVERLAPPED,
    input_report_buf: *mut u8,
    output_report_buf: *mut u8,
    feature_report_buf: *mut u8,
    haptics_report: BYTE,
    haptics_rumble_caps: HIDP_VALUE_CAPS,
    haptics_buzz_caps: HIDP_VALUE_CAPS,
}

impl HidState {
    const fn zero() -> Self {
        Self {
            preparsed: null_mut(),
            caps: HIDP_CAPS::zero(),
            lx_caps: HIDP_VALUE_CAPS::zero(),
            ly_caps: HIDP_VALUE_CAPS::zero(),
            lt_caps: HIDP_VALUE_CAPS::zero(),
            rx_caps: HIDP_VALUE_CAPS::zero(),
            ry_caps: HIDP_VALUE_CAPS::zero(),
            rt_caps: HIDP_VALUE_CAPS::zero(),
            read_ovl: OVERLAPPED::zero(),
            input_report_buf: null_mut(),
            output_report_buf: null_mut(),
            feature_report_buf: null_mut(),
            haptics_report: 0,
            haptics_rumble_caps: HIDP_VALUE_CAPS::zero(),
            haptics_buzz_caps: HIDP_VALUE_CAPS::zero(),
        }
    }
}

struct Controller {
    vibration: XINPUT_VIBRATION,
    device: HANDLE,
    device_path: [u16; MAX_PATH],
    read_event: HANDLE,
    enabled: bool,
    hid: HidState,
}

impl Controller {
    const fn zero() -> Self {
        Self {
            vibration: XINPUT_VIBRATION::zero(),
            device: null_mut(),
            device_path: [0; MAX_PATH],
            read_event: null_mut(),
            enabled: false,
            hid: HidState::zero(),
        }
    }
}

static mut XINPUT_CS: CRITICAL_SECTION = CRITICAL_SECTION::zero();
static mut CONTROLLERS: [Controller; XUSER_MAX_COUNT] = [
    Controller::zero(),
    Controller::zero(),
    Controller::zero(),
    Controller::zero(),
];
static mut XINPUT_INSTANCE: HMODULE = null_mut();
static mut START_EVENT: HANDLE = null_mut();
static mut UPDATE_EVENT: HANDLE = null_mut();
static mut STEAM_OVERLAY_EVENT: HANDLE = null_mut();
static mut DEVIFACE_KEY: HKEY = null_mut();
static mut KEY_CHANGED_EVENT: HANDLE = null_mut();

static mut STATE_LOCK: SRWLOCK = SRWLOCK::new();
static mut CURRENT_STATE: [XINPUT_STATE; XUSER_MAX_COUNT] = [XINPUT_STATE::zero(); XUSER_MAX_COUNT];

static mut KEYSTROKE_LOCK: SRWLOCK = SRWLOCK::new();
static mut LAST_KEYSTROKE_STATE: [XINPUT_GAMEPAD; XUSER_MAX_COUNT] =
    [XINPUT_GAMEPAD::zero(); XUSER_MAX_COUNT];

static mut INIT_ONCE: INIT_ONCE = INIT_ONCE::new();

macro_rules! utf16_lit {
    ($s:expr) => {{
        const BYTES: &[u8] = $s.as_bytes();
        const LEN: usize = BYTES.len() + 1;
        const ARR: [u16; LEN] = {
            let mut out = [0u16; LEN];
            let mut i = 0;
            while i < BYTES.len() {
                out[i] = BYTES[i] as u16;
                i += 1;
            }
            out
        };
        &ARR as *const [u16; LEN] as *const u16
    }};
}

unsafe fn heap_alloc_zero(bytes: usize) -> *mut u8 {
    let alloc_len = if bytes == 0 { 1 } else { bytes };
    unsafe { HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, alloc_len) as *mut u8 }
}

unsafe fn heap_free(ptr: *mut u8) {
    if !ptr.is_null() {
        unsafe {
            HeapFree(GetProcessHeap(), 0, ptr as *mut c_void);
        }
    }
}

#[inline]
fn to_lower_ascii_u16(c: u16) -> u16 {
    if (b'A' as u16..=b'Z' as u16).contains(&c) {
        c + 32
    } else {
        c
    }
}

unsafe fn wcs_eq(a: *const u16, b: *const u16) -> bool {
    let mut i = 0usize;
    loop {
        let ca = unsafe { *a.add(i) };
        let cb = unsafe { *b.add(i) };
        if ca != cb {
            return false;
        }
        if ca == 0 {
            return true;
        }
        i += 1;
    }
}

unsafe fn wcs_ieq(a: *const u16, b: *const u16) -> bool {
    let mut i = 0usize;
    loop {
        let ca = to_lower_ascii_u16(unsafe { *a.add(i) });
        let cb = to_lower_ascii_u16(unsafe { *b.add(i) });
        if ca != cb {
            return false;
        }
        if ca == 0 {
            return true;
        }
        i += 1;
    }
}

unsafe fn wcs_len(s: *const u16) -> usize {
    let mut n = 0usize;
    while unsafe { *s.add(n) } != 0 {
        n += 1;
    }
    n
}

unsafe fn wcs_copy_trunc(dst: &mut [u16], src: *const u16) {
    if dst.is_empty() {
        return;
    }
    let max_copy = dst.len() - 1;
    let mut i = 0usize;
    while i < max_copy {
        let c = unsafe { *src.add(i) };
        dst[i] = c;
        if c == 0 {
            return;
        }
        i += 1;
    }
    dst[max_copy] = 0;
}

/// Match `\\?\hid#vid_28de&pid_11ff&xi_XX#` case-insensitively (Steam Input slot pinning).
unsafe fn parse_steam_input_slot(path: *const u16) -> Option<usize> {
    const PREFIX: &[u8] = br"\\?\hid#vid_28de&pid_11ff&xi_";
    for (i, &b) in PREFIX.iter().enumerate() {
        let c = to_lower_ascii_u16(unsafe { *path.add(i) });
        if c != b as u16 {
            return None;
        }
    }
    let d0 = unsafe { *path.add(PREFIX.len()) };
    if !(b'0' as u16..=b'9' as u16).contains(&d0) {
        return None;
    }
    let mut val = (d0 - b'0' as u16) as usize;
    let d1 = unsafe { *path.add(PREFIX.len() + 1) };
    let next_idx = if (b'0' as u16..=b'9' as u16).contains(&d1) {
        val = val * 10 + (d1 - b'0' as u16) as usize;
        PREFIX.len() + 2
    } else {
        PREFIX.len() + 1
    };
    if unsafe { *path.add(next_idx) } == b'#' as u16 {
        Some(val)
    } else {
        None
    }
}

unsafe fn set_current_state(index: usize, state: Option<&XINPUT_STATE>) {
    unsafe {
        AcquireSRWLockExclusive(&mut STATE_LOCK);
        if let Some(slot) = CURRENT_STATE.get_mut(index) {
            match state {
                None => *slot = XINPUT_STATE::zero(),
                Some(s) => {
                    let prev_pkt = slot.dwPacketNumber;
                    *slot = *s;
                    let mut pkt = prev_pkt.wrapping_add(1);
                    if pkt == 0 {
                        pkt = 1;
                    }
                    slot.dwPacketNumber = pkt;
                }
            }
        }
        ReleaseSRWLockExclusive(&mut STATE_LOCK);
    }
}

unsafe fn get_current_state(index: usize, state: &mut XINPUT_STATE) -> bool {
    unsafe {
        AcquireSRWLockShared(&mut STATE_LOCK);
        if let Some(slot) = CURRENT_STATE.get(index) {
            *state = *slot;
        }
        ReleaseSRWLockShared(&mut STATE_LOCK);
    }
    state.dwPacketNumber != 0
}

fn check_value_caps(controller: &mut Controller, usage: USHORT, caps: &HIDP_VALUE_CAPS) {
    match usage {
        HID_USAGE_GENERIC_X => controller.hid.lx_caps = *caps,
        HID_USAGE_GENERIC_Y => controller.hid.ly_caps = *caps,
        HID_USAGE_GENERIC_Z => controller.hid.lt_caps = *caps,
        HID_USAGE_GENERIC_RX => controller.hid.rx_caps = *caps,
        HID_USAGE_GENERIC_RY => controller.hid.ry_caps = *caps,
        HID_USAGE_GENERIC_RZ => controller.hid.rt_caps = *caps,
        _ => {}
    }
}

unsafe fn check_waveform_caps(
    controller: &mut Controller,
    device: HANDLE,
    preparsed: PHIDP_PREPARSED_DATA,
    collections: &[HIDP_LINK_COLLECTION_NODE],
    caps: &HIDP_VALUE_CAPS,
) {
    let report_len = controller.hid.caps.FeatureReportByteLength as ULONG;
    let report_buf = controller.hid.feature_report_buf;
    let mut parent = caps.LinkCollection as usize;
    let mut waveform: ULONG = 0;

    let mut i = 0usize;
    while i < collections.len() {
        let Some(node) = collections.get(parent) else {
            return;
        };
        if node.LinkUsagePage == HID_USAGE_PAGE_HAPTICS
            && node.LinkUsage == HID_USAGE_HAPTICS_SIMPLE_CONTROLLER
        {
            break;
        }
        let next = node.Parent as usize;
        if next == 0 {
            parent = next;
            break;
        }
        parent = next;
        i += 1;
    }

    let Some(parent_node) = collections.get(parent) else {
        return;
    };
    if parent_node.LinkUsagePage != HID_USAGE_PAGE_HAPTICS
        || parent_node.LinkUsage != HID_USAGE_HAPTICS_SIMPLE_CONTROLLER
    {
        return;
    }

    let (phy_page, phy_usage) = match collections.get(parent_node.Parent as usize) {
        Some(grand) => (grand.LinkUsagePage, grand.LinkUsage),
        None => (0, 0),
    };

    unsafe {
        let _ = HidP_InitializeReportForID(
            HIDP_FEATURE,
            caps.ReportID,
            preparsed,
            report_buf,
            report_len,
        );
        if HidD_GetFeature(device, report_buf, report_len) == 0 {
            return;
        }
        let _ = HidP_GetUsageValue(
            HIDP_FEATURE,
            caps.UsagePage,
            caps.LinkCollection,
            caps.range[0],
            &mut waveform,
            preparsed,
            report_buf,
            report_len,
        );
    }

    let mut value_caps = HIDP_VALUE_CAPS::zero();
    let mut count: USHORT = 1;
    let status = unsafe {
        HidP_GetSpecificValueCaps(
            HIDP_OUTPUT,
            HID_USAGE_PAGE_HAPTICS,
            parent as USHORT,
            HID_USAGE_HAPTICS_INTENSITY,
            &mut value_caps,
            &mut count,
            preparsed,
        )
    };
    if status != HIDP_STATUS_SUCCESS || count == 0 {
        return;
    }
    if phy_page == HID_USAGE_PAGE_GENERIC
        && (phy_usage == HID_USAGE_GENERIC_Z || phy_usage == HID_USAGE_GENERIC_RZ)
    {
        return;
    }
    if waveform == HID_USAGE_HAPTICS_WAVEFORM_RUMBLE {
        controller.hid.haptics_report = value_caps.ReportID;
        controller.hid.haptics_rumble_caps = value_caps;
    } else if waveform == HID_USAGE_HAPTICS_WAVEFORM_BUZZ {
        controller.hid.haptics_report = value_caps.ReportID;
        controller.hid.haptics_buzz_caps = value_caps;
    }
}

unsafe fn controller_check_caps(
    controller: &mut Controller,
    device: HANDLE,
    preparsed: PHIDP_PREPARSED_DATA,
) -> bool {
    let mut btn_count = controller.hid.caps.NumberInputButtonCaps;
    let btn_buf = unsafe { heap_alloc_zero(size_of::<HIDP_BUTTON_CAPS>() * btn_count as usize) }
        as *mut HIDP_BUTTON_CAPS;
    if btn_buf.is_null() {
        return false;
    }
    let _ = unsafe { HidP_GetButtonCaps(HIDP_INPUT, btn_buf, &mut btn_count, preparsed) };
    unsafe { heap_free(btn_buf as *mut u8) };

    let mut val_count = controller.hid.caps.NumberInputValueCaps;
    let val_buf = unsafe { heap_alloc_zero(size_of::<HIDP_VALUE_CAPS>() * val_count as usize) }
        as *mut HIDP_VALUE_CAPS;
    if val_buf.is_null() {
        return false;
    }
    let status = unsafe { HidP_GetValueCaps(HIDP_INPUT, val_buf, &mut val_count, preparsed) };
    if status == HIDP_STATUS_SUCCESS {
        for i in 0..val_count as usize {
            let caps = unsafe { *val_buf.add(i) };
            if caps.UsagePage != HID_USAGE_PAGE_GENERIC {
                continue;
            }
            if caps.IsRange == 0 {
                check_value_caps(controller, caps.range[0], &caps);
            } else {
                let mut u = caps.range[0];
                while u <= caps.range[1] {
                    check_value_caps(controller, u, &caps);
                    if u == USHORT::MAX {
                        break;
                    }
                    u += 1;
                }
            }
        }
    }
    unsafe { heap_free(val_buf as *mut u8) };

    let mut col_count = controller.hid.caps.NumberLinkCollectionNodes as ULONG;
    let col_buf = unsafe {
        heap_alloc_zero(size_of::<HIDP_LINK_COLLECTION_NODE>() * col_count as usize)
            as *mut HIDP_LINK_COLLECTION_NODE
    };
    if col_buf.is_null() {
        return false;
    }
    let mut waveform_caps = [HIDP_VALUE_CAPS::zero(); 8];
    let mut waveform_caps_count: usize = 0;

    let status = unsafe { HidP_GetLinkCollectionNodes(col_buf, &mut col_count, preparsed) };
    if status == HIDP_STATUS_SUCCESS {
        let collections = unsafe { core::slice::from_raw_parts(col_buf, col_count as usize) };
        for (i, node) in collections.iter().enumerate() {
            if node.LinkUsagePage == HID_USAGE_PAGE_HAPTICS
                && node.LinkUsage == HID_USAGE_HAPTICS_WAVEFORM_LIST
                && waveform_caps_count < waveform_caps.len()
            {
                let mut cap_len = (waveform_caps.len() - waveform_caps_count) as USHORT;
                let st = unsafe {
                    HidP_GetSpecificValueCaps(
                        HIDP_FEATURE,
                        HID_USAGE_PAGE_ORDINAL,
                        i as USHORT,
                        0,
                        waveform_caps.as_mut_ptr().add(waveform_caps_count),
                        &mut cap_len,
                        preparsed,
                    )
                };
                if st == HIDP_STATUS_SUCCESS {
                    waveform_caps_count += cap_len as usize;
                }
            }
        }
        if let Some(wslice) = waveform_caps.get(..waveform_caps_count) {
            for wc in wslice {
                unsafe { check_waveform_caps(controller, device, preparsed, collections, wc) };
            }
        }
    }
    unsafe { heap_free(col_buf as *mut u8) };
    true
}

unsafe fn hid_set_state(controller: &mut Controller, state: &XINPUT_VIBRATION) -> DWORD {
    if controller.hid.haptics_rumble_caps.UsagePage == 0
        && controller.hid.haptics_buzz_caps.UsagePage == 0
    {
        return ERROR_SUCCESS;
    }

    let update_rumble = controller.vibration.wLeftMotorSpeed != state.wLeftMotorSpeed;
    controller.vibration.wLeftMotorSpeed = state.wLeftMotorSpeed;
    let update_buzz = controller.vibration.wRightMotorSpeed != state.wRightMotorSpeed;
    controller.vibration.wRightMotorSpeed = state.wRightMotorSpeed;

    if !controller.enabled || (!update_rumble && !update_buzz) {
        return ERROR_SUCCESS;
    }

    let report_len = controller.hid.caps.OutputReportByteLength as ULONG;
    let preparsed = controller.hid.preparsed;
    let report_buf = controller.hid.output_report_buf;
    let report_id = controller.hid.haptics_report;

    unsafe {
        let _ = HidP_InitializeReportForID(HIDP_OUTPUT, report_id, preparsed, report_buf, report_len);
        let _ = HidP_SetUsageValue(
            HIDP_OUTPUT,
            HID_USAGE_PAGE_HAPTICS,
            controller.hid.haptics_rumble_caps.LinkCollection,
            HID_USAGE_HAPTICS_INTENSITY,
            state.wLeftMotorSpeed as ULONG,
            preparsed,
            report_buf,
            report_len,
        );
        let _ = HidP_SetUsageValue(
            HIDP_OUTPUT,
            HID_USAGE_PAGE_HAPTICS,
            controller.hid.haptics_buzz_caps.LinkCollection,
            HID_USAGE_HAPTICS_INTENSITY,
            state.wRightMotorSpeed as ULONG,
            preparsed,
            report_buf,
            report_len,
        );
        let _ = HidD_SetOutputReport(controller.device, report_buf, report_len);
    }
    ERROR_SUCCESS
}

unsafe fn controller_disable(controller: &mut Controller) {
    if !controller.enabled {
        return;
    }
    let zero_vib = XINPUT_VIBRATION::zero();
    unsafe { hid_set_state(controller, &zero_vib) };
    controller.enabled = false;
    unsafe {
        if CancelIoEx(controller.device, &mut controller.hid.read_ovl) != 0 {
            WaitForSingleObject(controller.hid.read_ovl.h_event, INFINITE);
        }
        SetEvent(UPDATE_EVENT);
    }
}

unsafe fn controller_destroy(index: usize, already_removed: bool) {
    unsafe { set_current_state(index, None) };
    let Some(controller) = (unsafe { CONTROLLERS.get_mut(index) }) else {
        return;
    };
    if !controller.device.is_null() {
        if already_removed {
            controller.enabled = false;
        } else {
            unsafe { controller_disable(controller) };
        }
        unsafe {
            CloseHandle(controller.device);
            controller.device = null_mut();
            heap_free(controller.hid.input_report_buf);
            heap_free(controller.hid.output_report_buf);
            heap_free(controller.hid.feature_report_buf);
            HidD_FreePreparsedData(controller.hid.preparsed);
        }
        controller.hid = HidState::zero();
    }
}

unsafe fn controller_enable(controller: &mut Controller) -> bool {
    if controller.enabled {
        return true;
    }
    let vib = controller.vibration;
    unsafe { hid_set_state(controller, &vib) };
    controller.hid.read_ovl = OVERLAPPED::zero();
    controller.hid.read_ovl.h_event = controller.read_event;
    let ret = unsafe {
        ReadFile(
            controller.device,
            controller.hid.input_report_buf,
            controller.hid.caps.InputReportByteLength as DWORD,
            null_mut(),
            &mut controller.hid.read_ovl,
        )
    };
    if ret == 0 && unsafe { GetLastError() } != ERROR_IO_PENDING {
        return false;
    }
    controller.enabled = true;
    unsafe { SetEvent(UPDATE_EVENT) };
    true
}

unsafe fn controller_init(
    index: usize,
    preparsed: PHIDP_PREPARSED_DATA,
    caps: &HIDP_CAPS,
    device: HANDLE,
    device_path: *const u16,
) -> bool {
    let Some(controller) = (unsafe { CONTROLLERS.get_mut(index) }) else {
        return false;
    };
    controller.hid.caps = *caps;
    controller.hid.feature_report_buf =
        unsafe { heap_alloc_zero(caps.FeatureReportByteLength as usize) };
    if controller.hid.feature_report_buf.is_null()
        || !unsafe { controller_check_caps(controller, device, preparsed) }
    {
        unsafe {
            heap_free(controller.hid.feature_report_buf);
        }
        controller.hid = HidState::zero();
        return false;
    }

    controller.hid.preparsed = preparsed;
    controller.hid.input_report_buf =
        unsafe { heap_alloc_zero(caps.InputReportByteLength as usize) };
    controller.hid.output_report_buf =
        unsafe { heap_alloc_zero(caps.OutputReportByteLength as usize) };
    if controller.hid.input_report_buf.is_null() || controller.hid.output_report_buf.is_null() {
        unsafe {
            heap_free(controller.hid.input_report_buf);
            heap_free(controller.hid.output_report_buf);
            heap_free(controller.hid.feature_report_buf);
        }
        controller.hid = HidState::zero();
        return false;
    }

    controller.vibration = XINPUT_VIBRATION::zero();
    unsafe { wcs_copy_trunc(&mut controller.device_path, device_path) };
    controller.enabled = false;
    controller.device = device;

    if !unsafe { controller_enable(controller) } {
        unsafe {
            heap_free(controller.hid.input_report_buf);
            heap_free(controller.hid.output_report_buf);
            heap_free(controller.hid.feature_report_buf);
        }
        controller.hid = HidState::zero();
        controller.device = null_mut();
        return false;
    }

    let zero_state = XINPUT_STATE::zero();
    unsafe { set_current_state(index, Some(&zero_state)) };
    true
}

unsafe fn device_is_overridden(device: HANDLE) -> bool {
    let mut name = [0u16; MAX_PATH];
    let mut buffer = [0u16; MAX_PATH];
    if unsafe { HidD_GetProductString(device, name.as_mut_ptr(), MAX_PATH as ULONG) } == 0 {
        return false;
    }

    let mut defkey: HKEY = null_mut();
    let mut appkey: HKEY = null_mut();
    if unsafe {
        RegOpenKeyW(
            HKEY_CURRENT_USER,
            utf16_lit!("Software\\Wine\\DirectInput\\Joysticks"),
            &mut defkey,
        )
    } != 0
    {
        defkey = null_mut();
    }

    let mut exe_buf = [0u16; MAX_PATH + 32];
    let exe_len = unsafe { GetModuleFileNameW(null_mut(), exe_buf.as_mut_ptr(), MAX_PATH as DWORD) }
        as usize;
    if exe_len > 0 && exe_len < MAX_PATH {
        let mut hkey: HKEY = null_mut();
        if unsafe {
            RegOpenKeyW(
                HKEY_CURRENT_USER,
                utf16_lit!("Software\\Wine\\AppDefaults"),
                &mut hkey,
            )
        } == 0
        {
            let mut start = 0usize;
            for (i, &ch) in exe_buf.iter().enumerate() {
                if i >= exe_len {
                    break;
                }
                if ch == b'/' as u16 || ch == b'\\' as u16 {
                    start = i + 1;
                }
            }
            const SUFFIX: &[u8] = b"\\DirectInput\\Joysticks";
            if exe_len + SUFFIX.len() + 1 < exe_buf.len() {
                for (j, &b) in SUFFIX.iter().enumerate() {
                    if let Some(slot) = exe_buf.get_mut(exe_len + j) {
                        *slot = b as u16;
                    }
                }
                if let Some(term) = exe_buf.get_mut(exe_len + SUFFIX.len()) {
                    *term = 0;
                }
                if start < exe_buf.len()
                    && unsafe { RegOpenKeyW(hkey, exe_buf.as_ptr().add(start), &mut appkey) } != 0
                {
                    appkey = null_mut();
                }
            }
            unsafe { RegCloseKey(hkey) };
        }
    }

    if defkey.is_null() && appkey.is_null() {
        return false;
    }

    let mut size = (buffer.len() * 2) as DWORD;
    let found = (!appkey.is_null()
        && unsafe {
            RegQueryValueExW(
                appkey,
                name.as_ptr(),
                null_mut(),
                null_mut(),
                buffer.as_mut_ptr() as *mut BYTE,
                &mut size,
            )
        } == 0)
        || (!defkey.is_null()
            && unsafe {
                RegQueryValueExW(
                    defkey,
                    name.as_ptr(),
                    null_mut(),
                    null_mut(),
                    buffer.as_mut_ptr() as *mut BYTE,
                    &mut size,
                )
            } == 0);

    let disable = found
        && unsafe {
            wcs_eq(buffer.as_ptr(), utf16_lit!("override"))
                || wcs_eq(buffer.as_ptr(), utf16_lit!("disabled"))
        };

    if !appkey.is_null() {
        unsafe { RegCloseKey(appkey) };
    }
    if !defkey.is_null() {
        unsafe { RegCloseKey(defkey) };
    }
    disable
}

unsafe fn open_device_at_index(device_path: *const u16, index: usize) -> bool {
    let device = unsafe {
        CreateFileW(
            device_path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING,
            null_mut(),
        )
    };
    if device == INVALID_HANDLE_VALUE {
        return true;
    }

    let mut preparsed: PHIDP_PREPARSED_DATA = null_mut();
    let mut caps = HIDP_CAPS::zero();
    let ok = unsafe { HidD_GetPreparsedData(device, &mut preparsed) != 0 }
        && unsafe { HidP_GetCaps(preparsed, &mut caps) } == HIDP_STATUS_SUCCESS
        && caps.UsagePage == HID_USAGE_PAGE_GENERIC
        && (caps.Usage == HID_USAGE_GENERIC_GAMEPAD
            || caps.Usage == HID_USAGE_GENERIC_JOYSTICK
            || caps.Usage == HID_USAGE_GENERIC_MULTI_AXIS_CONTROLLER)
        && !unsafe { device_is_overridden(device) }
        && unsafe { controller_init(index, preparsed, &caps, device, device_path) };

    if !ok {
        unsafe {
            CloseHandle(device);
            if !preparsed.is_null() {
                HidD_FreePreparsedData(preparsed);
            }
        }
    }
    true
}

unsafe fn find_opened_device(device_path: *const u16, slot: &mut usize) -> bool {
    *slot = XUSER_MAX_COUNT;
    for (i, c) in unsafe { CONTROLLERS.iter().enumerate().rev() } {
        if c.device.is_null() {
            *slot = i;
        } else if unsafe { wcs_ieq(device_path, c.device_path.as_ptr()) } {
            *slot = i;
            return true;
        }
    }

    if let Some(i) = unsafe { parse_steam_input_slot(device_path) }
        && i < XUSER_MAX_COUNT
        && *slot != i
        && let Some(c) = unsafe { CONTROLLERS.get(i) }
    {
        let mut old_path = [0u16; MAX_PATH];
        let had_old = !c.device.is_null();
        if had_old {
            old_path = c.device_path;
        }
        unsafe { controller_destroy(i, false) };
        if had_old && *slot != XUSER_MAX_COUNT {
            unsafe { open_device_at_index(old_path.as_ptr(), *slot) };
        }
        *slot = i;
    }

    false
}

unsafe fn try_add_device(device_path: *const u16) -> bool {
    let mut slot = XUSER_MAX_COUNT;
    if unsafe { find_opened_device(device_path, &mut slot) } {
        return true;
    }
    if slot == XUSER_MAX_COUNT {
        return false;
    }
    unsafe { open_device_at_index(device_path, slot) }
}

unsafe fn try_remove_device(device_path: *const u16) {
    let mut slot = XUSER_MAX_COUNT;
    if unsafe { find_opened_device(device_path, &mut slot) } {
        unsafe { controller_destroy(slot, false) };
    }
}

unsafe fn update_controller_list() {
    unsafe { EnterCriticalSection(&mut XINPUT_CS) };

    if !unsafe { DEVIFACE_KEY.is_null() } {
        if unsafe { WaitForSingleObject(KEY_CHANGED_EVENT, 0) } == WAIT_TIMEOUT {
            unsafe { LeaveCriticalSection(&mut XINPUT_CS) };
            return;
        }
    } else {
        let keystr = utf16_lit!(
            "System\\CurrentControlSet\\Control\\DeviceClasses\\{6C53D5FD-6480-440F-B618-476750C5E1A6}"
        );
        if unsafe { RegOpenKeyW(HKEY_LOCAL_MACHINE, keystr, &mut DEVIFACE_KEY) } != 0 {
            unsafe { LeaveCriticalSection(&mut XINPUT_CS) };
            return;
        }
        unsafe { KEY_CHANGED_EVENT = CreateEventW(null_mut(), FALSE, FALSE, null()) };
    }

    unsafe {
        let _ = RegNotifyChangeKeyValue(
            DEVIFACE_KEY,
            TRUE,
            REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
            KEY_CHANGED_EVENT,
            TRUE,
        );
    }

    let guid = GUID_DEVINTERFACE_WINEXINPUT;
    let set = unsafe {
        SetupDiGetClassDevsW(
            &guid,
            null(),
            null_mut(),
            DIGCF_DEVICEINTERFACE | DIGCF_PRESENT,
        )
    };
    if set != INVALID_HANDLE_VALUE && !set.is_null() {
        let mut iface = SP_DEVICE_INTERFACE_DATA {
            cbSize: size_of::<SP_DEVICE_INTERFACE_DATA>() as DWORD,
            InterfaceClassGuid: GUID {
                data1: 0,
                data2: 0,
                data3: 0,
                data4: [0; 8],
            },
            Flags: 0,
            Reserved: 0,
        };
        let mut detail = SP_DEVICE_INTERFACE_DETAIL_DATA_W {
            cbSize: 8,
            DevicePath: [0; MAX_PATH],
        };
        let mut idx = 0u32;
        while unsafe { SetupDiEnumDeviceInterfaces(set, null_mut(), &guid, idx, &mut iface) } != 0 {
            idx += 1;
            if unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    set,
                    &mut iface,
                    &mut detail,
                    size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as DWORD,
                    null_mut(),
                    null_mut(),
                )
            } == 0
            {
                continue;
            }
            if !unsafe { try_add_device(detail.DevicePath.as_ptr()) } {
                break;
            }
        }
        unsafe { SetupDiDestroyDeviceInfoList(set) };
    }

    unsafe { LeaveCriticalSection(&mut XINPUT_CS) };
}

fn sign_extend(value: ULONG, caps: &HIDP_VALUE_CAPS) -> LONG {
    if caps.BitSize == 0 || caps.BitSize > 31 || caps.LogicalMin >= 0 {
        return value as LONG;
    }
    let sign = 1u32 << (caps.BitSize - 1);
    if sign <= 1 {
        value as LONG
    } else {
        (value.wrapping_sub((value & sign) << 1)) as LONG
    }
}

fn mul_div(n: i32, num: i32, den: i32) -> i32 {
    if den == 0 {
        return -1;
    }
    let prod = n as i64 * num as i64;
    let den64 = den as i64;
    let res = if (prod >= 0) == (den64 >= 0) {
        (prod + den64 / 2) / den64
    } else {
        (prod - den64 / 2) / den64
    };
    res as i32
}

fn scale_value(value: ULONG, caps: &HIDP_VALUE_CAPS, min: LONG, max: LONG) -> LONG {
    let tmp = sign_extend(value, caps);
    if caps.LogicalMin > caps.LogicalMax {
        return 0;
    }
    if caps.LogicalMin > tmp || caps.LogicalMax < tmp {
        return 0;
    }
    min + mul_div(tmp - caps.LogicalMin, max - min, caps.LogicalMax - caps.LogicalMin)
}

unsafe fn read_controller_state(index: usize) {
    let (device, report_len, preparsed, report_buf) = unsafe {
        let Some(c) = CONTROLLERS.get_mut(index) else {
            return;
        };
        let mut read_len: DWORD = 0;
        if GetOverlappedResult(c.device, &mut c.hid.read_ovl, &mut read_len, TRUE) == 0 {
            let err = GetLastError();
            if err == ERROR_OPERATION_ABORTED {
                return;
            }
            if err == ERROR_ACCESS_DENIED
                || err == ERROR_INVALID_HANDLE
                || err == ERROR_DEVICE_NOT_CONNECTED
            {
                controller_destroy(index, true);
            }
            return;
        }
        (
            c.device,
            c.hid.caps.InputReportByteLength as ULONG,
            c.hid.preparsed,
            c.hid.input_report_buf,
        )
    };

    let mut state = XINPUT_STATE::zero();
    unsafe { get_current_state(index, &mut state) };
    state.Gamepad.wButtons = 0;

    let mut buttons = [0u16; 11];
    let mut button_len = buttons.len() as ULONG;
    if unsafe {
        HidP_GetUsages(
            HIDP_INPUT,
            HID_USAGE_PAGE_BUTTON,
            0,
            buttons.as_mut_ptr(),
            &mut button_len,
            preparsed,
            report_buf,
            report_len,
        )
    } == HIDP_STATUS_SUCCESS
    {
        for (i, &b) in buttons.iter().enumerate() {
            if i >= button_len as usize {
                break;
            }
            match b {
                1 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_A,
                2 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_B,
                3 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_X,
                4 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_Y,
                5 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_LEFT_SHOULDER,
                6 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_RIGHT_SHOULDER,
                7 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_BACK,
                8 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_START,
                9 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_LEFT_THUMB,
                10 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_RIGHT_THUMB,
                _ => {}
            }
        }
    }

    let mut guide_len = buttons.len() as ULONG;
    if unsafe {
        HidP_GetUsages(
            HIDP_INPUT,
            HID_USAGE_PAGE_VENDOR_DEFINED_BEGIN,
            0,
            buttons.as_mut_ptr(),
            &mut guide_len,
            preparsed,
            report_buf,
            report_len,
        )
    } == HIDP_STATUS_SUCCESS
        && guide_len > 0
    {
        state.Gamepad.wButtons |= XINPUT_GAMEPAD_GUIDE;
    }

    let mut value: ULONG = 0;
    if unsafe {
        HidP_GetUsageValue(
            HIDP_INPUT,
            HID_USAGE_PAGE_GENERIC,
            0,
            HID_USAGE_GENERIC_HATSWITCH,
            &mut value,
            preparsed,
            report_buf,
            report_len,
        )
    } == HIDP_STATUS_SUCCESS
    {
        match value {
            1 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_DPAD_UP,
            2 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_DPAD_UP | XINPUT_GAMEPAD_DPAD_RIGHT,
            3 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_DPAD_RIGHT,
            4 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_DPAD_RIGHT | XINPUT_GAMEPAD_DPAD_DOWN,
            5 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_DPAD_DOWN,
            6 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_DPAD_DOWN | XINPUT_GAMEPAD_DPAD_LEFT,
            7 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_DPAD_LEFT,
            8 => state.Gamepad.wButtons |= XINPUT_GAMEPAD_DPAD_LEFT | XINPUT_GAMEPAD_DPAD_UP,
            _ => {}
        }
    }

    let Some(c) = (unsafe { CONTROLLERS.get_mut(index) }) else {
        return;
    };
    macro_rules! read_axis {
        ($usage:expr, $caps:expr, $min:expr, $max:expr, $dst:expr, $ty:ty) => {
            if unsafe {
                HidP_GetUsageValue(
                    HIDP_INPUT,
                    HID_USAGE_PAGE_GENERIC,
                    0,
                    $usage,
                    &mut value,
                    preparsed,
                    report_buf,
                    report_len,
                )
            } == HIDP_STATUS_SUCCESS
            {
                $dst = scale_value(value, &$caps, $min, $max) as $ty;
            }
        };
    }

    read_axis!(HID_USAGE_GENERIC_X, c.hid.lx_caps, -32768, 32767, state.Gamepad.sThumbLX, SHORT);
    read_axis!(HID_USAGE_GENERIC_Y, c.hid.ly_caps, -32768, 32767, state.Gamepad.sThumbLY, SHORT);
    read_axis!(HID_USAGE_GENERIC_RX, c.hid.rx_caps, -32768, 32767, state.Gamepad.sThumbRX, SHORT);
    read_axis!(HID_USAGE_GENERIC_RY, c.hid.ry_caps, -32768, 32767, state.Gamepad.sThumbRY, SHORT);
    read_axis!(HID_USAGE_GENERIC_RZ, c.hid.rt_caps, 0, 255, state.Gamepad.bRightTrigger, BYTE);
    read_axis!(HID_USAGE_GENERIC_Z, c.hid.lt_caps, 0, 255, state.Gamepad.bLeftTrigger, BYTE);

    if c.enabled {
        unsafe { set_current_state(index, Some(&state)) };
        c.hid.read_ovl = OVERLAPPED::zero();
        c.hid.read_ovl.h_event = c.read_event;
        let ret = unsafe {
            ReadFile(
                device,
                report_buf,
                report_len,
                null_mut(),
                &mut c.hid.read_ovl,
            )
        };
        if ret == 0 && unsafe { GetLastError() } != ERROR_IO_PENDING {
            unsafe { controller_destroy(index, true) };
        }
    }
}

unsafe extern "system" fn xinput_devnotify_wndproc(
    hwnd: HWND,
    msg: UINT,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_DEVICECHANGE && lparam != 0 {
        let iface = lparam as *const DEV_BROADCAST_DEVICEINTERFACE_W;
        let name_ptr = unsafe { (*iface).dbcc_name.as_ptr() };
        unsafe { EnterCriticalSection(&mut XINPUT_CS) };
        if wparam == DBT_DEVICEARRIVAL {
            unsafe { try_add_device(name_ptr) };
        } else if wparam == DBT_DEVICEREMOVECOMPLETE {
            unsafe { try_remove_device(name_ptr) };
        }
        unsafe { LeaveCriticalSection(&mut XINPUT_CS) };
    }
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

unsafe extern "system" fn hid_update_thread_proc(_param: *mut c_void) -> DWORD {
    let mut device_indices = [0usize; XUSER_MAX_COUNT];
    let mut events = [null_mut(); XUSER_MAX_COUNT + 1];
    let mut count: DWORD = 1;
    let mut ret: DWORD = WAIT_TIMEOUT;

    let mut filter = DEV_BROADCAST_DEVICEINTERFACE_W {
        dbcc_size: size_of::<DEV_BROADCAST_DEVICEINTERFACE_W>() as DWORD,
        dbcc_devicetype: DBT_DEVTYP_DEVICEINTERFACE,
        dbcc_reserved: 0,
        dbcc_classguid: GUID_DEVINTERFACE_WINEXINPUT,
        dbcc_name: [0],
        _pad: 0,
    };
    let class_name = utf16_lit!("__wine_xinput_devnotify");
    let cls = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as UINT,
        style: 0,
        lpfnWndProc: Some(xinput_devnotify_wndproc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: unsafe { XINPUT_INSTANCE },
        hIcon: null_mut(),
        hCursor: null_mut(),
        hbrBackground: null_mut(),
        lpszMenuName: null(),
        lpszClassName: class_name,
        hIconSm: null_mut(),
    };

    unsafe { RegisterClassExW(&cls) };
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name,
            null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            null_mut(),
            null_mut(),
            null_mut(),
        )
    };
    let notif = unsafe {
        RegisterDeviceNotificationW(
            hwnd,
            &mut filter as *mut DEV_BROADCAST_DEVICEINTERFACE_W as *mut c_void,
            DEVICE_NOTIFY_WINDOW_HANDLE,
        )
    };

    unsafe {
        update_controller_list();
        SetEvent(START_EVENT);
    }

    let mut msg = MSG { raw: [0; 0x30] };
    loop {
        if ret == count {
            while unsafe { PeekMessageW(&mut msg, hwnd, 0, 0, PM_REMOVE) } != 0 {
                unsafe { DispatchMessageW(&msg) };
            }
        }
        if ret == WAIT_TIMEOUT {
            unsafe { update_controller_list() };
        }

        unsafe { EnterCriticalSection(&mut XINPUT_CS) };
        if ret < count.saturating_sub(1)
            && let Some(&idx) = device_indices.get(ret as usize)
            && let Some(c) = unsafe { CONTROLLERS.get(idx) }
            && !c.device.is_null()
        {
            unsafe { read_controller_state(idx) };
        }
        count = 0;
        for (i, c) in unsafe { CONTROLLERS.iter().enumerate() } {
            if !c.device.is_null() && c.enabled {
                if let (Some(di), Some(ev)) = (
                    device_indices.get_mut(count as usize),
                    events.get_mut(count as usize),
                ) {
                    *di = i;
                    *ev = c.read_event;
                    count += 1;
                }
            }
        }
        if let Some(ev) = events.get_mut(count as usize) {
            *ev = unsafe { UPDATE_EVENT };
            count += 1;
        }
        unsafe { LeaveCriticalSection(&mut XINPUT_CS) };

        ret = unsafe {
            MsgWaitForMultipleObjectsEx(count, events.as_ptr(), 2000, QS_ALLINPUT, MWMO_ALERTABLE)
        };
        if ret > count && ret != WAIT_TIMEOUT {
            break;
        }
    }

    unsafe {
        UnregisterDeviceNotification(notif);
        DestroyWindow(hwnd);
        UnregisterClassW(class_name, XINPUT_INSTANCE);
        FreeLibraryAndExitThread(XINPUT_INSTANCE, ret);
    }
}

unsafe extern "system" fn start_update_thread_once(
    _once: *mut INIT_ONCE,
    _param: *mut c_void,
    _ctx: *mut *mut c_void,
) -> BOOL {
    let mut module: HMODULE = null_mut();
    unsafe {
        let _ = GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            hid_update_thread_proc as *const () as *const c_void,
            &mut module,
        );
        STEAM_OVERLAY_EVENT = CreateEventA(
            null_mut(),
            TRUE,
            FALSE,
            b"__wine_steamclient_GameOverlayActivated\0".as_ptr(),
        );
        START_EVENT = CreateEventA(null_mut(), FALSE, FALSE, null());
        UPDATE_EVENT = CreateEventA(null_mut(), FALSE, FALSE, null());
        for c in &mut CONTROLLERS {
            c.read_event = CreateEventA(null_mut(), TRUE, FALSE, null());
        }
        let thread = CreateThread(null_mut(), 0, hid_update_thread_proc, null_mut(), 0, null_mut());
        if !thread.is_null() {
            CloseHandle(thread);
        }
        if !START_EVENT.is_null() {
            WaitForSingleObject(START_EVENT, INFINITE);
        }
    }
    TRUE
}

unsafe fn start_update_thread() {
    unsafe {
        InitOnceExecuteOnce(&mut INIT_ONCE, start_update_thread_once, null_mut(), null_mut());
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn _DllMainCRTStartup(
    inst: HINSTANCE,
    reason: DWORD,
    _reserved: *mut c_void,
) -> BOOL {
    if reason == DLL_PROCESS_ATTACH {
        unsafe {
            XINPUT_INSTANCE = inst;
            InitializeCriticalSection(&mut XINPUT_CS);
            DisableThreadLibraryCalls(inst);
        }
    }
    TRUE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn XInputEnable(enable: BOOL) {
    unsafe {
        start_update_thread();
        EnterCriticalSection(&mut XINPUT_CS);
        for (i, c) in CONTROLLERS.iter_mut().enumerate() {
            if c.device.is_null() {
                continue;
            }
            if enable == 0 {
                controller_disable(c);
            } else if !controller_enable(c) {
                controller_destroy(i, true);
            }
        }
        LeaveCriticalSection(&mut XINPUT_CS);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn XInputSetState(
    index: DWORD,
    vibration: *mut XINPUT_VIBRATION,
) -> DWORD {
    unsafe { start_update_thread() };
    if index as usize >= XUSER_MAX_COUNT || vibration.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }

    let idx = index as usize;
    unsafe { EnterCriticalSection(&mut XINPUT_CS) };
    let ret = match unsafe { CONTROLLERS.get_mut(idx) } {
        None => ERROR_BAD_ARGUMENTS,
        Some(c) => {
            if c.device.is_null() {
                unsafe { update_controller_list() };
            }
            if c.device.is_null() {
                ERROR_DEVICE_NOT_CONNECTED
            } else if !unsafe { STEAM_OVERLAY_EVENT.is_null() }
                && unsafe { WaitForSingleObject(STEAM_OVERLAY_EVENT, 0) } == WAIT_OBJECT_0
            {
                ERROR_SUCCESS
            } else {
                unsafe { hid_set_state(c, &*vibration) }
            }
        }
    };
    unsafe { LeaveCriticalSection(&mut XINPUT_CS) };
    ret
}

unsafe fn xinput_get_state_inner(index: DWORD, state: *mut XINPUT_STATE) -> DWORD {
    if state.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }
    unsafe { start_update_thread() };
    if index as usize >= XUSER_MAX_COUNT {
        return ERROR_BAD_ARGUMENTS;
    }

    let idx = index as usize;
    let out = unsafe { &mut *state };
    let mut ret = if unsafe { get_current_state(idx, out) } {
        ERROR_SUCCESS
    } else {
        ERROR_DEVICE_NOT_CONNECTED
    };
    if ret != ERROR_SUCCESS {
        unsafe {
            EnterCriticalSection(&mut XINPUT_CS);
            update_controller_list();
            ret = if get_current_state(idx, out) {
                ERROR_SUCCESS
            } else {
                ERROR_DEVICE_NOT_CONNECTED
            };
            LeaveCriticalSection(&mut XINPUT_CS);
        }
    }

    if ret == ERROR_SUCCESS
        && !unsafe { STEAM_OVERLAY_EVENT.is_null() }
        && unsafe { WaitForSingleObject(STEAM_OVERLAY_EVENT, 0) } == WAIT_OBJECT_0
    {
        *out = XINPUT_STATE::zero();
    }
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn XInputGetState(index: DWORD, state: *mut XINPUT_STATE) -> DWORD {
    let ret = unsafe { xinput_get_state_inner(index, state) };
    if ret != ERROR_SUCCESS {
        return ret;
    }
    unsafe { (*state).Gamepad.wButtons &= !XINPUT_GAMEPAD_GUIDE };
    ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn XInputGetStateEx(index: DWORD, state: *mut XINPUT_STATE) -> DWORD {
    unsafe { xinput_get_state_inner(index, state) }
}

const JS_STATE_OFF: i32 = 0;
const JS_STATE_LOW: i32 = 1;
const JS_STATE_HIGH: i32 = 2;

fn joystick_state(value: SHORT) -> i32 {
    if value > 20000 {
        JS_STATE_HIGH
    } else if value < -20000 {
        JS_STATE_LOW
    } else {
        JS_STATE_OFF
    }
}

fn js_vk_offs(x: i32, y: i32) -> WORD {
    if y == JS_STATE_OFF {
        return if x == JS_STATE_LOW { 3 } else { 2 };
    }
    if y == JS_STATE_HIGH {
        return if x == JS_STATE_OFF {
            0
        } else if x == JS_STATE_LOW {
            4
        } else {
            5
        };
    }
    if x == JS_STATE_OFF {
        1
    } else if x == JS_STATE_LOW {
        7
    } else {
        6
    }
}

fn check_joystick_keystroke(
    index: DWORD,
    keystroke: &mut XINPUT_KEYSTROKE,
    cur_x: SHORT,
    cur_y: SHORT,
    last_x: &mut SHORT,
    last_y: &mut SHORT,
    base_vk: WORD,
) -> DWORD {
    let cx = joystick_state(cur_x);
    let cy = joystick_state(cur_y);
    let cur_vk = if cx != 0 || cy != 0 {
        base_vk + js_vk_offs(cx, cy)
    } else {
        0
    };

    let lx = joystick_state(*last_x);
    let ly = joystick_state(*last_y);
    let last_vk = if lx != 0 || ly != 0 {
        base_vk + js_vk_offs(lx, ly)
    } else {
        0
    };

    if cur_vk != last_vk {
        if last_vk != 0 {
            keystroke.VirtualKey = last_vk;
            keystroke.Unicode = 0;
            keystroke.Flags = XINPUT_KEYSTROKE_KEYUP;
            keystroke.UserIndex = index as BYTE;
            keystroke.HidCode = 0;
            *last_x = 0;
            *last_y = 0;
            return ERROR_SUCCESS;
        }
        keystroke.VirtualKey = cur_vk;
        keystroke.Unicode = 0;
        keystroke.Flags = XINPUT_KEYSTROKE_KEYDOWN;
        keystroke.UserIndex = index as BYTE;
        keystroke.HidCode = 0;
        *last_x = cur_x;
        *last_y = cur_y;
        return ERROR_SUCCESS;
    }

    *last_x = cur_x;
    *last_y = cur_y;
    ERROR_EMPTY
}

unsafe fn check_for_keystroke(index: DWORD, keystroke: &mut XINPUT_KEYSTROKE) -> DWORD {
    const BUTTONS: &[(WORD, WORD)] = &[
        (XINPUT_GAMEPAD_DPAD_UP, VK_PAD_DPAD_UP),
        (XINPUT_GAMEPAD_DPAD_DOWN, VK_PAD_DPAD_DOWN),
        (XINPUT_GAMEPAD_DPAD_LEFT, VK_PAD_DPAD_LEFT),
        (XINPUT_GAMEPAD_DPAD_RIGHT, VK_PAD_DPAD_RIGHT),
        (XINPUT_GAMEPAD_START, VK_PAD_START),
        (XINPUT_GAMEPAD_BACK, VK_PAD_BACK),
        (XINPUT_GAMEPAD_LEFT_THUMB, VK_PAD_LTHUMB_PRESS),
        (XINPUT_GAMEPAD_RIGHT_THUMB, VK_PAD_RTHUMB_PRESS),
        (XINPUT_GAMEPAD_LEFT_SHOULDER, VK_PAD_LSHOULDER),
        (XINPUT_GAMEPAD_RIGHT_SHOULDER, VK_PAD_RSHOULDER),
        (XINPUT_GAMEPAD_A, VK_PAD_A),
        (XINPUT_GAMEPAD_B, VK_PAD_B),
        (XINPUT_GAMEPAD_X, VK_PAD_X),
        (XINPUT_GAMEPAD_Y, VK_PAD_Y),
    ];

    let mut state = XINPUT_STATE::zero();
    let ret = unsafe { xinput_get_state_inner(index, &mut state) };
    if ret != ERROR_SUCCESS {
        return ret;
    }

    unsafe { AcquireSRWLockExclusive(&mut KEYSTROKE_LOCK) };
    let Some(last) = (unsafe { LAST_KEYSTROKE_STATE.get_mut(index as usize) }) else {
        unsafe { ReleaseSRWLockExclusive(&mut KEYSTROKE_LOCK) };
        return ERROR_BAD_ARGUMENTS;
    };
    let cur = &state.Gamepad;
    let mut out_ret = ERROR_EMPTY;

    for &(mask, vk) in BUTTONS {
        if ((cur.wButtons & mask) ^ (last.wButtons & mask)) != 0 {
            keystroke.VirtualKey = vk;
            keystroke.Unicode = 0;
            if (cur.wButtons & mask) != 0 {
                keystroke.Flags = XINPUT_KEYSTROKE_KEYDOWN;
                last.wButtons |= mask;
            } else {
                keystroke.Flags = XINPUT_KEYSTROKE_KEYUP;
                last.wButtons &= !mask;
            }
            keystroke.UserIndex = index as BYTE;
            keystroke.HidCode = 0;
            out_ret = ERROR_SUCCESS;
            break;
        }
    }

    if out_ret == ERROR_EMPTY && (cur.bLeftTrigger > 30) != (last.bLeftTrigger > 30) {
        keystroke.VirtualKey = VK_PAD_LTRIGGER;
        keystroke.Unicode = 0;
        keystroke.Flags = if cur.bLeftTrigger > 30 {
            XINPUT_KEYSTROKE_KEYDOWN
        } else {
            XINPUT_KEYSTROKE_KEYUP
        };
        keystroke.UserIndex = index as BYTE;
        keystroke.HidCode = 0;
        last.bLeftTrigger = cur.bLeftTrigger;
        out_ret = ERROR_SUCCESS;
    }

    if out_ret == ERROR_EMPTY && (cur.bRightTrigger > 30) != (last.bRightTrigger > 30) {
        keystroke.VirtualKey = VK_PAD_RTRIGGER;
        keystroke.Unicode = 0;
        keystroke.Flags = if cur.bRightTrigger > 30 {
            XINPUT_KEYSTROKE_KEYDOWN
        } else {
            XINPUT_KEYSTROKE_KEYUP
        };
        keystroke.UserIndex = index as BYTE;
        keystroke.HidCode = 0;
        last.bRightTrigger = cur.bRightTrigger;
        out_ret = ERROR_SUCCESS;
    }

    if out_ret == ERROR_EMPTY {
        out_ret = check_joystick_keystroke(
            index,
            keystroke,
            cur.sThumbLX,
            cur.sThumbLY,
            &mut last.sThumbLX,
            &mut last.sThumbLY,
            VK_PAD_LTHUMB_UP,
        );
    }

    if out_ret == ERROR_EMPTY {
        out_ret = check_joystick_keystroke(
            index,
            keystroke,
            cur.sThumbRX,
            cur.sThumbRY,
            &mut last.sThumbRX,
            &mut last.sThumbRY,
            VK_PAD_RTHUMB_UP,
        );
    }

    unsafe { ReleaseSRWLockExclusive(&mut KEYSTROKE_LOCK) };
    out_ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn XInputGetKeystroke(
    index: DWORD,
    _reserved: DWORD,
    keystroke: *mut XINPUT_KEYSTROKE,
) -> DWORD {
    if keystroke.is_null() || (index as usize >= XUSER_MAX_COUNT && index != XUSER_INDEX_ANY) {
        return ERROR_BAD_ARGUMENTS;
    }
    let ks = unsafe { &mut *keystroke };
    if index == XUSER_INDEX_ANY {
        for i in 0..XUSER_MAX_COUNT as DWORD {
            if unsafe { check_for_keystroke(i, ks) } == ERROR_SUCCESS {
                return ERROR_SUCCESS;
            }
        }
        return ERROR_EMPTY;
    }
    unsafe { check_for_keystroke(index, ks) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn XInputGetCapabilitiesEx(
    _unk: DWORD,
    index: DWORD,
    _flags: DWORD,
    caps: *mut XINPUT_CAPABILITIES_EX,
) -> DWORD {
    unsafe { start_update_thread() };
    if index as usize >= XUSER_MAX_COUNT || caps.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }

    let idx = index as usize;
    unsafe { EnterCriticalSection(&mut XINPUT_CS) };
    let dev = match unsafe { CONTROLLERS.get(idx) } {
        None => null_mut(),
        Some(c) => {
            if c.device.is_null() {
                unsafe { update_controller_list() };
            }
            c.device
        }
    };
    let mut attr = HIDD_ATTRIBUTES {
        Size: size_of::<HIDD_ATTRIBUTES>() as ULONG,
        VendorID: 0,
        ProductID: 0,
        VersionNumber: 0,
        _pad: 0,
    };
    let ret = if dev.is_null() || unsafe { HidD_GetAttributes(dev, &mut attr) } == 0 {
        ERROR_DEVICE_NOT_CONNECTED
    } else {
        let out = unsafe { &mut *caps };
        *out = XINPUT_CAPABILITIES_EX {
            Capabilities: XINPUT_CAPABILITIES::zero(),
            VendorId: attr.VendorID,
            ProductId: attr.ProductID,
            VersionNumber: attr.VersionNumber,
            unk1: 0,
            unk2: 0,
        };
        #[cfg(xinput_ver = "4")]
        {
            out.Capabilities.Type = XINPUT_DEVTYPE_GAMEPAD;
            out.Capabilities.Flags |= XINPUT_CAPS_PMD_SUPPORTED | XINPUT_CAPS_VOICE_SUPPORTED;
        }
        #[cfg(xinput_ver = "3")]
        {
            out.Capabilities.Flags |= XINPUT_CAPS_VOICE_SUPPORTED;
        }
        out.Capabilities.SubType = XINPUT_DEVSUBTYPE_GAMEPAD;
        out.Capabilities.Gamepad.wButtons = XINPUT_BUTTONS_ALL;
        out.Capabilities.Gamepad.bLeftTrigger = 0xFF;
        out.Capabilities.Gamepad.bRightTrigger = 0xFF;
        out.Capabilities.Gamepad.sThumbLX = !0x3F;
        out.Capabilities.Gamepad.sThumbLY = !0x3F;
        out.Capabilities.Gamepad.sThumbRX = !0x3F;
        out.Capabilities.Gamepad.sThumbRY = !0x3F;
        out.Capabilities.Vibration.wLeftMotorSpeed = 0xFF;
        out.Capabilities.Vibration.wRightMotorSpeed = 0xFF;

        if attr.VendorID == 0x28DE && attr.ProductID == 0x11FF {
            out.Capabilities.Type = XINPUT_DEVTYPE_GAMEPAD;
            out.Capabilities.Flags = XINPUT_CAPS_WIRELESS;
            out.unk2 = index;
        }
        ERROR_SUCCESS
    };
    unsafe { LeaveCriticalSection(&mut XINPUT_CS) };
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn XInputGetCapabilities(
    index: DWORD,
    flags: DWORD,
    capabilities: *mut XINPUT_CAPABILITIES,
) -> DWORD {
    if capabilities.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }
    let mut caps_ex = XINPUT_CAPABILITIES_EX {
        Capabilities: XINPUT_CAPABILITIES::zero(),
        VendorId: 0,
        ProductId: 0,
        VersionNumber: 0,
        unk1: 0,
        unk2: 0,
    };
    let ret = unsafe { XInputGetCapabilitiesEx(1, index, flags, &mut caps_ex) };
    if ret == ERROR_SUCCESS {
        unsafe { *capabilities = caps_ex.Capabilities };
    }
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn XInputGetDSoundAudioDeviceGuids(
    index: DWORD,
    render_guid: *mut GUID,
    capture_guid: *mut GUID,
) -> DWORD {
    if index as usize >= XUSER_MAX_COUNT || render_guid.is_null() || capture_guid.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }
    unsafe { EnterCriticalSection(&mut XINPUT_CS) };
    let ret = match unsafe { CONTROLLERS.get(index as usize) } {
        Some(c) if !c.device.is_null() => ERROR_NOT_SUPPORTED,
        Some(_) => ERROR_DEVICE_NOT_CONNECTED,
        None => ERROR_BAD_ARGUMENTS,
    };
    unsafe { LeaveCriticalSection(&mut XINPUT_CS) };
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn XInputGetBatteryInformation(
    index: DWORD,
    _dev_type: BYTE,
    _battery: *mut XINPUT_BATTERY_INFORMATION,
) -> DWORD {
    if index as usize >= XUSER_MAX_COUNT {
        return ERROR_BAD_ARGUMENTS;
    }
    unsafe { EnterCriticalSection(&mut XINPUT_CS) };
    let ret = match unsafe { CONTROLLERS.get(index as usize) } {
        Some(c) if !c.device.is_null() => ERROR_NOT_SUPPORTED,
        Some(_) => ERROR_DEVICE_NOT_CONNECTED,
        None => ERROR_BAD_ARGUMENTS,
    };
    unsafe { LeaveCriticalSection(&mut XINPUT_CS) };
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn XInputGetAudioDeviceIds(
    index: DWORD,
    _render_id: *mut u16,
    _render_count: *mut UINT,
    _capture_id: *mut u16,
    _capture_count: *mut UINT,
) -> DWORD {
    if index as usize >= XUSER_MAX_COUNT {
        return ERROR_BAD_ARGUMENTS;
    }
    unsafe { EnterCriticalSection(&mut XINPUT_CS) };
    let ret = match unsafe { CONTROLLERS.get(index as usize) } {
        Some(c) if !c.device.is_null() => ERROR_NOT_SUPPORTED,
        Some(_) => ERROR_DEVICE_NOT_CONNECTED,
        None => ERROR_BAD_ARGUMENTS,
    };
    unsafe { LeaveCriticalSection(&mut XINPUT_CS) };
    ret
}
