//! `#![no_std]` Wine-builtin `winmm.dll` for Dolphin Proton.
//!
//! Exports all 189 Win64 symbols matching baseline `winmm.dll` (`@2..@190`, incl. 3 active
//! `NONAME` ordinals `@2`, `@3`, `@4` and zero empty `RVA=0x0` gaps) with zero `ucrtbase`
//! dependency:
//! - `time.rs`: lock-free monotonic `timeGetTime`, atomic min-period refcounted
//!   `timeBeginPeriod`/`timeEndPeriod`, 16-slot `THREAD_PRIORITY_TIME_CRITICAL` timer thread.
//! - `driver.rs`: installable Win32 multimedia driver registry/INI loader & callback dispatcher.
//! - `mmio.rs`: RIFF/MMIO buffered and unbuffered I/O (`mmio*`).
//! - `waveform.rs`: `waveOut*`, `waveIn*`, `mixer*` over MMDevice/WASAPI COM + `PlaySound*`.
//! - `legacy.rs`: `midi*` (0 devs), `aux*` (0 devs), `joy*`, `mci*`.

#![no_std]
#![cfg_attr(not(test), no_main)]
#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
#[cfg(not(test))]
use core::sync::atomic::{AtomicUsize, Ordering};

#[cfg(not(test))]
#[path = "../../common/runtime.rs"]
mod runtime;

pub mod driver;
pub mod legacy;
pub mod mmio;
pub mod time;
pub mod waveform;

#[cfg(not(test))]
pub use driver::{
    CloseDriver, DefDriverProc, DriverCallback, GetDriverFlags, GetDriverModuleHandle, OpenDriver,
    OpenDriverA, SendDriverMessage,
};
#[cfg(not(test))]
pub use legacy::{
    auxGetDevCapsA, auxGetDevCapsW, auxGetNumDevs, auxGetVolume, auxOutMessage, auxSetVolume,
    joyConfigChanged, joyGetDevCapsA, joyGetDevCapsW, joyGetNumDevs, joyGetPos, joyGetPosEx,
    joyGetThreshold, joyReleaseCapture, joySetCapture, joySetThreshold, mciDriverNotify,
    mciDriverYield, mciExecute, mciFreeCommandResource, mciGetCreatorTask, mciGetDeviceIDA,
    mciGetDeviceIDFromElementIDA, mciGetDeviceIDFromElementIDW, mciGetDeviceIDW, mciGetDriverData,
    mciGetErrorStringA, mciGetErrorStringW, mciGetYieldProc, mciLoadCommandResource,
    mciSendCommandA, mciSendCommandW, mciSendStringA, mciSendStringW, mciSetDriverData,
    mciSetYieldProc, midiConnect, midiDisconnect, midiInAddBuffer, midiInClose,
    midiInGetDevCapsA, midiInGetDevCapsW, midiInGetID, midiInGetNumDevs, midiInMessage, midiInOpen,
    midiInPrepareHeader, midiInReset, midiInStart, midiInStop, midiInUnprepareHeader,
    midiOutCacheDrumPatches, midiOutCachePatches, midiOutClose, midiOutGetDevCapsA,
    midiOutGetDevCapsW, midiOutGetErrorTextA, midiOutGetErrorTextW, midiOutGetID,
    midiOutGetNumDevs, midiOutGetVolume, midiOutLongMsg, midiOutMessage, midiOutOpen,
    midiOutPrepareHeader, midiOutReset, midiOutSetVolume, midiOutShortMsg, midiOutUnprepareHeader,
    midiStreamClose, midiStreamOpen, midiStreamOut, midiStreamPause, midiStreamPosition,
    midiStreamProperty, midiStreamRestart, midiStreamStop,
};
#[cfg(not(test))]
pub use mmio::{
    mmioAdvance, mmioAscend, mmioClose, mmioCreateChunk, mmioDescend, mmioFlush, mmioGetInfo,
    mmioInstallIOProc16, mmioInstallIOProcA, mmioInstallIOProcW, mmioOpenA, mmioOpenW, mmioRead,
    mmioRenameA, mmioRenameW, mmioSeek, mmioSendMessage, mmioSetBuffer, mmioSetInfo,
    mmioStringToFOURCCA, mmioStringToFOURCCW, mmioWrite,
};
#[cfg(not(test))]
pub use time::{
    timeBeginPeriod, timeEndPeriod, timeGetDevCaps, timeGetSystemTime, timeGetTime, timeKillEvent,
    timeSetEvent,
};
#[cfg(not(test))]
pub use waveform::{
    PlaySoundA, PlaySoundW, mixerClose, mixerGetControlDetailsA, mixerGetControlDetailsW,
    mixerGetDevCapsA, mixerGetDevCapsW, mixerGetID, mixerGetLineControlsA, mixerGetLineControlsW,
    mixerGetLineInfoA, mixerGetLineInfoW, mixerGetNumDevs, mixerMessage, mixerOpen,
    mixerSetControlDetails, sndPlaySoundA, sndPlaySoundW, waveInAddBuffer, waveInClose,
    waveInGetDevCapsA, waveInGetDevCapsW, waveInGetID, waveInGetNumDevs, waveInGetPosition,
    waveInMessage, waveInOpen, waveInPrepareHeader, waveInReset, waveInStart, waveInStop,
    waveInUnprepareHeader, waveOutBreakLoop, waveOutClose, waveOutGetDevCapsA, waveOutGetDevCapsW,
    waveOutGetErrorTextA, waveOutGetErrorTextW, waveOutGetID, waveOutGetNumDevs, waveOutGetPitch,
    waveOutGetPlaybackRate, waveOutGetPosition, waveOutGetVolume, waveOutMessage, waveOutOpen,
    waveOutPause, waveOutPrepareHeader, waveOutReset, waveOutRestart, waveOutSetPitch,
    waveOutSetPlaybackRate, waveOutSetVolume, waveOutUnprepareHeader, waveOutWrite,
};

// ---------------------------------------------------------------------------
// Win32 / MMSYSTEM constants
// ---------------------------------------------------------------------------

pub const DLL_PROCESS_ATTACH: u32 = 1;
pub const DLL_PROCESS_DETACH: u32 = 0;

pub const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
pub const CP_ACP: u32 = 0;
pub const MAX_PATH: usize = 260;
pub const MAXPNAMELEN: usize = 32;
pub const MAX_JOYSTICKOEMVXDNAME: usize = 260;
pub const INFINITE: u32 = 0xFFFF_FFFF;
pub const INVALID_HANDLE_VALUE: isize = -1;
pub const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;

pub const ERROR_SUCCESS: u32 = 0;
pub const HKEY_CURRENT_USER: *mut c_void = (-2147483647i32) as isize as *mut c_void;
pub const HKEY_LOCAL_MACHINE: *mut c_void = (-2147483646i32) as isize as *mut c_void;
pub const KEY_QUERY_VALUE: u32 = 0x0001;

pub const MMSYSERR_NOERROR: u32 = 0;
pub const MMSYSERR_ERROR: u32 = 1;
pub const MMSYSERR_BADDEVICEID: u32 = 2;
pub const MMSYSERR_NOTENABLED: u32 = 3;
pub const MMSYSERR_ALLOCATED: u32 = 4;
pub const MMSYSERR_INVALHANDLE: u32 = 5;
pub const MMSYSERR_NODRIVER: u32 = 6;
pub const MMSYSERR_NOMEM: u32 = 7;
pub const MMSYSERR_NOTSUPPORTED: u32 = 8;
pub const MMSYSERR_BADERRNUM: u32 = 9;
pub const MMSYSERR_INVALFLAG: u32 = 10;
pub const MMSYSERR_INVALPARAM: u32 = 11;
pub const MMSYSERR_HANDLEBUSY: u32 = 12;

pub const WAVERR_BADFORMAT: u32 = 32;
pub const WAVERR_STILLPLAYING: u32 = 33;
pub const WAVERR_UNPREPARED: u32 = 34;
pub const WAVERR_SYNC: u32 = 35;

pub const MIDIERR_UNPREPARED: u32 = 64;
pub const MIDIERR_STILLPLAYING: u32 = 65;
pub const MIDIERR_NODEVICE: u32 = 68;

pub const TIMERR_NOERROR: u32 = 0;
pub const TIMERR_NOCANDO: u32 = 97;
pub const TIMERR_STRUCT: u32 = 129;

pub const JOYERR_NOERROR: u32 = 0;
pub const JOYERR_PARMS: u32 = 165;
pub const JOYERR_NOCANDO: u32 = 166;
pub const JOYERR_UNPLUGGED: u32 = 167;

pub const MIXERR_INVALLINE: u32 = 1024;
pub const MIXERR_INVALCONTROL: u32 = 1025;
pub const MIXERR_INVALVALUE: u32 = 1026;

pub const MCIERR_INVALID_DEVICE_ID: u32 = 257;
pub const MCIERR_INVALID_DEVICE_NAME: u32 = 263;
pub const MCIERR_UNSUPPORTED_FUNCTION: u32 = 274;

pub const TASKERR_OUTOFMEMORY: u32 = 2;
pub const WM_USER: u32 = 0x0400;

pub const THREAD_PRIORITY_TIME_CRITICAL: i32 = 15;
pub const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;

pub const CALLBACK_TYPEMASK: u32 = 0x0007_0000;
pub const CALLBACK_NULL: u32 = 0x0000_0000;
pub const CALLBACK_WINDOW: u32 = 0x0001_0000;
pub const CALLBACK_TASK: u32 = 0x0002_0000;
pub const CALLBACK_FUNCTION: u32 = 0x0003_0000;
pub const CALLBACK_EVENT: u32 = 0x0005_0000;

pub const DCB_TYPEMASK: u32 = 0x0007;
pub const DCB_NULL: u32 = 0x0000;
pub const DCB_WINDOW: u32 = 0x0001;
pub const DCB_TASK: u32 = 0x0002;
pub const DCB_FUNCTION: u32 = 0x0003;
pub const DCB_EVENT: u32 = 0x0005;

pub const TIME_MS: u32 = 0x0001;
pub const TIME_SAMPLES: u32 = 0x0002;
pub const TIME_BYTES: u32 = 0x0004;

pub const FILE_SHARE_READ: u32 = 0x1;
pub const FILE_SHARE_WRITE: u32 = 0x2;
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const CREATE_ALWAYS: u32 = 2;
pub const OPEN_EXISTING: u32 = 3;

pub const MMSYSTEM_VERSION: u32 = 0x030A;

// ---------------------------------------------------------------------------
// Packed Win32 / MMSYSTEM structures (matching `#pragma pack(push, 1)`)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GUID {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PROPERTYKEY {
    pub fmtid: GUID,
    pub pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PROPVARIANT {
    pub vt: u16,
    pub wReserved1: u16,
    pub wReserved2: u16,
    pub wReserved3: u16,
    pub ptr_val: *mut c_void,
    pub pad: u64,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct TIMECAPS {
    pub wPeriodMin: u32,
    pub wPeriodMax: u32,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct MMTIME {
    pub wType: u32,
    pub u: [u8; 8],
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct MMIOINFO {
    pub dwFlags: u32,
    pub fccIOProc: u32,
    pub pIOProc: usize,
    pub wErrorRet: u32,
    pub hTask: usize,
    pub cchBuffer: i32,
    pub pchBuffer: *mut u8,
    pub pchNext: *mut u8,
    pub pchEndRead: *mut u8,
    pub pchEndWrite: *mut u8,
    pub lBufOffset: i32,
    pub lDiskOffset: i32,
    pub adwInfo: [u32; 3],
    pub dwReserved1: u32,
    pub dwReserved2: u32,
    pub hmmio: *mut c_void,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct MMCKINFO {
    pub ckid: u32,
    pub cksize: u32,
    pub fccType: u32,
    pub dwDataOffset: u32,
    pub dwFlags: u32,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct WAVEFORMATEX {
    pub wFormatTag: u16,
    pub nChannels: u16,
    pub nSamplesPerSec: u32,
    pub nAvgBytesPerSec: u32,
    pub nBlockAlign: u16,
    pub wBitsPerSample: u16,
    pub cbSize: u16,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct WAVEHDR {
    pub lpData: *mut u8,
    pub dwBufferLength: u32,
    pub dwBytesRecorded: u32,
    pub dwUser: usize,
    pub dwFlags: u32,
    pub dwLoops: u32,
    pub lpNext: *mut WAVEHDR,
    pub reserved: usize,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct WAVEOUTCAPSA {
    pub wMid: u16,
    pub wPid: u16,
    pub vDriverVersion: u32,
    pub szPname: [u8; MAXPNAMELEN],
    pub dwFormats: u32,
    pub wChannels: u16,
    pub wReserved1: u16,
    pub dwSupport: u32,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct WAVEOUTCAPSW {
    pub wMid: u16,
    pub wPid: u16,
    pub vDriverVersion: u32,
    pub szPname: [u16; MAXPNAMELEN],
    pub dwFormats: u32,
    pub wChannels: u16,
    pub wReserved1: u16,
    pub dwSupport: u32,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct WAVEINCAPSA {
    pub wMid: u16,
    pub wPid: u16,
    pub vDriverVersion: u32,
    pub szPname: [u8; MAXPNAMELEN],
    pub dwFormats: u32,
    pub wChannels: u16,
    pub wReserved1: u16,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct WAVEINCAPSW {
    pub wMid: u16,
    pub wPid: u16,
    pub vDriverVersion: u32,
    pub szPname: [u16; MAXPNAMELEN],
    pub dwFormats: u32,
    pub wChannels: u16,
    pub wReserved1: u16,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct MIXERCAPSA {
    pub wMid: u16,
    pub wPid: u16,
    pub vDriverVersion: u32,
    pub szPname: [u8; MAXPNAMELEN],
    pub fdwSupport: u32,
    pub cDestinations: u32,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct MIXERCAPSW {
    pub wMid: u16,
    pub wPid: u16,
    pub vDriverVersion: u32,
    pub szPname: [u16; MAXPNAMELEN],
    pub fdwSupport: u32,
    pub cDestinations: u32,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct MIXERLINE_TARGETA {
    pub dwType: u32,
    pub dwDeviceID: u32,
    pub wMid: u16,
    pub wPid: u16,
    pub vDriverVersion: u32,
    pub szPname: [u8; MAXPNAMELEN],
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct MIXERLINE_TARGETW {
    pub dwType: u32,
    pub dwDeviceID: u32,
    pub wMid: u16,
    pub wPid: u16,
    pub vDriverVersion: u32,
    pub szPname: [u16; MAXPNAMELEN],
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct MIXERLINEA {
    pub cbStruct: u32,
    pub dwDestination: u32,
    pub dwSource: u32,
    pub dwLineID: u32,
    pub fdwLine: u32,
    pub dwUser: usize,
    pub dwComponentType: u32,
    pub cChannels: u32,
    pub cConnections: u32,
    pub cControls: u32,
    pub szShortName: [u8; 16],
    pub szName: [u8; 64],
    pub target: MIXERLINE_TARGETA,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct MIXERLINEW {
    pub cbStruct: u32,
    pub dwDestination: u32,
    pub dwSource: u32,
    pub dwLineID: u32,
    pub fdwLine: u32,
    pub dwUser: usize,
    pub dwComponentType: u32,
    pub cChannels: u32,
    pub cConnections: u32,
    pub cControls: u32,
    pub szShortName: [u16; 16],
    pub szName: [u16; 64],
    pub target: MIXERLINE_TARGETW,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct MIXERCONTROLA {
    pub cbStruct: u32,
    pub dwControlID: u32,
    pub dwControlType: u32,
    pub fdwControl: u32,
    pub cMultipleItems: u32,
    pub szShortName: [u8; 16],
    pub szName: [u8; 64],
    pub bounds: [u32; 6],
    pub metrics: [u32; 6],
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct MIXERCONTROLW {
    pub cbStruct: u32,
    pub dwControlID: u32,
    pub dwControlType: u32,
    pub fdwControl: u32,
    pub cMultipleItems: u32,
    pub szShortName: [u16; 16],
    pub szName: [u16; 64],
    pub bounds: [u32; 6],
    pub metrics: [u32; 6],
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct MIXERLINECONTROLSA {
    pub cbStruct: u32,
    pub dwLineID: u32,
    pub id_or_type: u32,
    pub cControls: u32,
    pub cbmxctrl: u32,
    pub pamxctrl: *mut MIXERCONTROLA,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct MIXERLINECONTROLSW {
    pub cbStruct: u32,
    pub dwLineID: u32,
    pub id_or_type: u32,
    pub cControls: u32,
    pub cbmxctrl: u32,
    pub pamxctrl: *mut MIXERCONTROLW,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct MIXERCONTROLDETAILS {
    pub cbStruct: u32,
    pub dwControlID: u32,
    pub cChannels: u32,
    pub owner_or_items: usize,
    pub cbDetails: u32,
    pub paDetails: *mut c_void,
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct JOYCAPSA {
    pub wMid: u16,
    pub wPid: u16,
    pub szPname: [u8; MAXPNAMELEN],
    pub wXmin: u32,
    pub wXmax: u32,
    pub wYmin: u32,
    pub wYmax: u32,
    pub wZmin: u32,
    pub wZmax: u32,
    pub wNumButtons: u32,
    pub wPeriodMin: u32,
    pub wPeriodMax: u32,
    pub wRmin: u32,
    pub wRmax: u32,
    pub wUmin: u32,
    pub wUmax: u32,
    pub wVmin: u32,
    pub wVmax: u32,
    pub wCaps: u32,
    pub wMaxAxes: u32,
    pub wNumAxes: u32,
    pub wMaxButtons: u32,
    pub szRegKey: [u8; MAXPNAMELEN],
    pub szOEMVxD: [u8; MAX_JOYSTICKOEMVXDNAME],
}

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct JOYCAPSW {
    pub wMid: u16,
    pub wPid: u16,
    pub szPname: [u16; MAXPNAMELEN],
    pub wXmin: u32,
    pub wXmax: u32,
    pub wYmin: u32,
    pub wYmax: u32,
    pub wZmin: u32,
    pub wZmax: u32,
    pub wNumButtons: u32,
    pub wPeriodMin: u32,
    pub wPeriodMax: u32,
    pub wRmin: u32,
    pub wRmax: u32,
    pub wUmin: u32,
    pub wUmax: u32,
    pub wVmin: u32,
    pub wVmax: u32,
    pub wCaps: u32,
    pub wMaxAxes: u32,
    pub wNumAxes: u32,
    pub wMaxButtons: u32,
    pub szRegKey: [u16; MAXPNAMELEN],
    pub szOEMVxD: [u16; MAX_JOYSTICKOEMVXDNAME],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MSG {
    pub hwnd: *mut c_void,
    pub message: u32,
    pub wParam: usize,
    pub lParam: isize,
    pub time: u32,
    pub pt_x: i32,
    pub pt_y: i32,
}

#[repr(transparent)]
pub struct SyncCell<T>(pub UnsafeCell<T>);

// SAFETY: Callers protect interior access via SRWLOCK or one-time initialization.
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    pub const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }

    #[inline]
    pub fn get(&self) -> *mut T {
        self.0.get()
    }
}

#[repr(C)]
pub struct SrwLock {
    pub ptr: UnsafeCell<*mut c_void>,
}

// SAFETY: Synchronized by Windows SRWLOCK primitives.
unsafe impl Sync for SrwLock {}

impl SrwLock {
    pub const fn new() -> Self {
        Self {
            ptr: UnsafeCell::new(ptr::null_mut()),
        }
    }

    #[cfg(not(test))]
    #[inline]
    pub fn lock(&self) {
        unsafe { AcquireSRWLockExclusive(self.ptr.get()) };
    }

    #[cfg(not(test))]
    #[inline]
    pub fn unlock(&self) {
        unsafe { ReleaseSRWLockExclusive(self.ptr.get()) };
    }
}

#[repr(C)]
pub struct CondVar {
    pub ptr: UnsafeCell<*mut c_void>,
}

// SAFETY: Synchronized by Windows CONDITION_VARIABLE primitives.
unsafe impl Sync for CondVar {}

impl CondVar {
    pub const fn new() -> Self {
        Self {
            ptr: UnsafeCell::new(ptr::null_mut()),
        }
    }
}

// ---------------------------------------------------------------------------
// Imported Win32 APIs (Windows target only)
// ---------------------------------------------------------------------------

#[cfg(not(test))]
#[link(name = "kernel32")]
unsafe extern "system" {
    pub fn AcquireSRWLockExclusive(lock: *mut *mut c_void);
    pub fn ReleaseSRWLockExclusive(lock: *mut *mut c_void);
    pub fn SleepConditionVariableSRW(
        cv: *mut *mut c_void,
        lock: *mut *mut c_void,
        dwMilliseconds: u32,
        flags: u32,
    ) -> i32;
    pub fn WakeConditionVariable(cv: *mut *mut c_void);
    pub fn WakeAllConditionVariable(cv: *mut *mut c_void);

    pub fn CloseHandle(h: *mut c_void) -> i32;
    pub fn CreateEventW(
        sa: *mut c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut c_void;
    pub fn CreateFileA(
        name: *const u8,
        access: u32,
        share: u32,
        sa: *mut c_void,
        creation: u32,
        flags: u32,
        template: *mut c_void,
    ) -> *mut c_void;
    pub fn CreateThread(
        sa: *mut c_void,
        stack_size: usize,
        start: unsafe extern "system" fn(*mut c_void) -> u32,
        param: *mut c_void,
        flags: u32,
        tid: *mut u32,
    ) -> *mut c_void;
    pub fn DisableThreadLibraryCalls(hmod: *mut c_void) -> i32;
    pub fn FindResourceW(hmod: *mut c_void, name: *const u16, rtype: *const u16) -> *mut c_void;
    pub fn FreeLibrary(hmod: *mut c_void) -> i32;
    pub fn FreeLibraryAndExitThread(hmod: *mut c_void, code: u32) -> !;
    pub fn GetCurrentThreadId() -> u32;
    pub fn GetFileAttributesA(path: *const u8) -> u32;
    pub fn GetFullPathNameA(
        file: *const u8,
        buf_len: u32,
        buf: *mut u8,
        file_part: *mut *mut u8,
    ) -> u32;
    pub fn GetModuleFileNameW(hmod: *mut c_void, buf: *mut u16, size: u32) -> u32;
    pub fn GetModuleHandleExW(flags: u32, name: *const u16, out: *mut *mut c_void) -> i32;
    pub fn GetPrivateProfileStringW(
        app: *const u16,
        key: *const u16,
        default: *const u16,
        ret: *mut u16,
        size: u32,
        file: *const u16,
    ) -> u32;
    pub fn GetProcAddress(hmod: *mut c_void, name: *const u8) -> *mut c_void;
    pub fn GetProcessHeap() -> *mut c_void;
    pub fn GetProfileStringW(
        app: *const u16,
        key: *const u16,
        default: *const u16,
        ret: *mut u16,
        size: u32,
    ) -> u32;
    pub fn HeapAlloc(heap: *mut c_void, flags: u32, bytes: usize) -> *mut c_void;
    pub fn HeapFree(heap: *mut c_void, flags: u32, mem: *mut c_void) -> i32;
    pub fn LoadLibraryW(name: *const u16) -> *mut c_void;
    pub fn LoadResource(hmod: *mut c_void, hres: *mut c_void) -> *mut c_void;
    pub fn LockResource(hglob: *mut c_void) -> *mut c_void;
    pub fn MoveFileA(existing: *const u8, new_name: *const u8) -> i32;
    pub fn MultiByteToWideChar(
        cp: u32,
        flags: u32,
        src: *const u8,
        src_len: i32,
        dst: *mut u16,
        dst_len: i32,
    ) -> i32;
    pub fn PulseEvent(h: *mut c_void) -> i32;
    pub fn QueryPerformanceCounter(out: *mut i64) -> i32;
    pub fn QueryPerformanceFrequency(out: *mut i64) -> i32;
    pub fn SearchPathA(
        path: *const u8,
        name: *const u8,
        ext: *const u8,
        buf_len: u32,
        buf: *mut u8,
        file_part: *mut *mut u8,
    ) -> u32;
    pub fn SearchPathW(
        path: *const u16,
        name: *const u16,
        ext: *const u16,
        buf_len: u32,
        buf: *mut u16,
        file_part: *mut *mut u16,
    ) -> u32;
    pub fn SetEvent(h: *mut c_void) -> i32;
    pub fn SetThreadPriority(h: *mut c_void, prio: i32) -> i32;
    pub fn SizeofResource(hmod: *mut c_void, hres: *mut c_void) -> u32;
    pub fn Sleep(ms: u32);
    pub fn WaitForSingleObject(h: *mut c_void, ms: u32) -> u32;
    pub fn WideCharToMultiByte(
        cp: u32,
        flags: u32,
        src: *const u16,
        src_len: i32,
        dst: *mut u8,
        dst_len: i32,
        def_char: *const u8,
        used_def: *mut i32,
    ) -> i32;
    pub fn _hwrite(hfile: i32, buf: *const u8, count: i32) -> i32;
    pub fn _lclose(hfile: i32) -> i32;
    pub fn _llseek(hfile: i32, offset: i32, origin: i32) -> i32;
    pub fn _lread(hfile: i32, buf: *mut u8, count: u32) -> u32;
}

#[cfg(not(test))]
#[link(name = "ntdll")]
unsafe extern "system" {
    pub fn NtSetTimerResolution(desired_100ns: u32, set: u8, current_100ns: *mut u32) -> i32;
}

#[cfg(not(test))]
#[link(name = "advapi32")]
unsafe extern "system" {
    pub fn RegCloseKey(hkey: *mut c_void) -> i32;
    pub fn RegOpenKeyExW(
        hkey: *mut c_void,
        subkey: *const u16,
        options: u32,
        sam: u32,
        out: *mut *mut c_void,
    ) -> i32;
    pub fn RegQueryValueExW(
        hkey: *mut c_void,
        value_name: *const u16,
        reserved: *mut u32,
        vtype: *mut u32,
        data: *mut u8,
        len: *mut u32,
    ) -> i32;
}

#[cfg(not(test))]
#[link(name = "ole32")]
unsafe extern "system" {
    pub fn CoCreateInstance(
        rclsid: *const GUID,
        outer: *mut c_void,
        cls_ctx: u32,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> i32;
    pub fn CoInitializeEx(reserved: *mut c_void, coinit: u32) -> i32;
    pub fn CoTaskMemFree(pv: *mut c_void);
    pub fn CoUninitialize();
    pub fn PropVariantClear(pvar: *mut PROPVARIANT) -> i32;
}

#[cfg(not(test))]
#[link(name = "user32")]
unsafe extern "system" {
    pub fn DispatchMessageA(msg: *const MSG) -> isize;
    pub fn GetMessageA(msg: *mut MSG, hwnd: *mut c_void, min: u32, max: u32) -> i32;
    pub fn IsWindow(hwnd: *mut c_void) -> i32;
    pub fn PostMessageA(hwnd: *mut c_void, msg: u32, wp: usize, lp: isize) -> i32;
    pub fn PostThreadMessageA(tid: u32, msg: u32, wp: usize, lp: isize) -> i32;
    pub fn PostThreadMessageW(tid: u32, msg: u32, wp: usize, lp: isize) -> i32;
}

// ---------------------------------------------------------------------------
// Shared memory / string helpers
// ---------------------------------------------------------------------------

#[cfg(not(test))]
#[inline]
pub unsafe fn heap_alloc_zero(bytes: usize) -> *mut u8 {
    unsafe { HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bytes) as *mut u8 }
}

#[cfg(not(test))]
#[inline]
pub unsafe fn heap_free(ptr: *mut u8) {
    if !ptr.is_null() {
        unsafe {
            HeapFree(GetProcessHeap(), 0, ptr as *mut c_void);
        }
    }
}

#[inline]
pub unsafe fn copy_bytes(dst: *mut u8, src: *const u8, len: usize) {
    let mut i = 0;
    while i < len {
        unsafe {
            *dst.add(i) = *src.add(i);
        }
        i += 1;
    }
}

#[inline]
pub unsafe fn zero_bytes(dst: *mut u8, len: usize) {
    let mut i = 0;
    while i < len {
        unsafe {
            *dst.add(i) = 0;
        }
        i += 1;
    }
}

#[inline]
pub unsafe fn cstr_len(s: *const u8) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while unsafe { ptr::read_volatile(s.add(len)) } != 0 {
        len += 1;
    }
    len
}

#[inline]
pub unsafe fn wcstr_len(s: *const u16) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while unsafe { ptr::read_volatile(s.add(len)) } != 0 {
        len += 1;
    }
    len
}

#[inline]
pub unsafe fn wcstr_len_max(s: *const u16, max: usize) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while len < max && unsafe { ptr::read_volatile(s.add(len)) } != 0 {
        len += 1;
    }
    len
}

#[inline]
pub fn ascii_upper(b: u8) -> u8 {
    if (b'a'..=b'z').contains(&b) {
        b - 32
    } else {
        b
    }
}

pub unsafe fn copy_ascii_to_cstr(dst: *mut u8, cap: usize, src: &[u8]) {
    if dst.is_null() || cap == 0 {
        return;
    }
    let limit = if src.len() < cap - 1 {
        src.len()
    } else {
        cap - 1
    };
    let mut i = 0;
    while i < limit {
        unsafe {
            *dst.add(i) = *src.as_ptr().add(i);
        }
        i += 1;
    }
    unsafe {
        *dst.add(limit) = 0;
    }
}

pub unsafe fn copy_ascii_to_wstr(dst: *mut u16, cap: usize, src: &[u8]) {
    if dst.is_null() || cap == 0 {
        return;
    }
    let limit = if src.len() < cap - 1 {
        src.len()
    } else {
        cap - 1
    };
    let mut i = 0;
    while i < limit {
        unsafe {
            *dst.add(i) = *src.as_ptr().add(i) as u16;
        }
        i += 1;
    }
    unsafe {
        *dst.add(limit) = 0;
    }
}

pub unsafe fn copy_wstr_trunc(dst: *mut u16, cap: usize, src: *const u16) {
    if dst.is_null() || cap == 0 {
        return;
    }
    if src.is_null() {
        unsafe {
            *dst = 0;
        }
        return;
    }
    let mut i = 0;
    while i + 1 < cap {
        let ch = unsafe { ptr::read_volatile(src.add(i)) };
        if ch == 0 {
            break;
        }
        unsafe {
            *dst.add(i) = ch;
        }
        i += 1;
    }
    unsafe {
        *dst.add(i) = 0;
    }
}

pub unsafe fn copy_cstr_trunc(dst: *mut u8, cap: usize, src: *const u8) {
    if dst.is_null() || cap == 0 {
        return;
    }
    if src.is_null() {
        unsafe {
            *dst = 0;
        }
        return;
    }
    let mut i = 0;
    while i + 1 < cap {
        let ch = unsafe { ptr::read_volatile(src.add(i)) };
        if ch == 0 {
            break;
        }
        unsafe {
            *dst.add(i) = ch;
        }
        i += 1;
    }
    unsafe {
        *dst.add(i) = 0;
    }
}

#[cfg(not(test))]
pub unsafe fn acp_to_wide_alloc(src: *const u8) -> *mut u16 {
    if src.is_null() {
        return ptr::null_mut();
    }
    let len = unsafe { MultiByteToWideChar(CP_ACP, 0, src, -1, ptr::null_mut(), 0) };
    if len <= 0 {
        return ptr::null_mut();
    }
    let buf = unsafe { heap_alloc_zero((len as usize) * 2) as *mut u16 };
    if buf.is_null() {
        return ptr::null_mut();
    }
    let wrote = unsafe { MultiByteToWideChar(CP_ACP, 0, src, -1, buf, len) };
    if wrote <= 0 {
        unsafe { heap_free(buf as *mut u8) };
        return ptr::null_mut();
    }
    buf
}

#[cfg(not(test))]
pub unsafe fn wide_to_acp_alloc(src: *const u16, min_cap: usize) -> *mut u8 {
    if src.is_null() {
        return ptr::null_mut();
    }
    let len = unsafe {
        WideCharToMultiByte(CP_ACP, 0, src, -1, ptr::null_mut(), 0, ptr::null(), ptr::null_mut())
    };
    if len <= 0 {
        return ptr::null_mut();
    }
    let alloc_len = if (len as usize) < min_cap {
        min_cap
    } else {
        len as usize
    };
    let buf = unsafe { heap_alloc_zero(alloc_len) };
    if buf.is_null() {
        return ptr::null_mut();
    }
    let wrote = unsafe {
        WideCharToMultiByte(CP_ACP, 0, src, -1, buf, alloc_len as i32, ptr::null(), ptr::null_mut())
    };
    if wrote <= 0 {
        unsafe { heap_free(buf) };
        return ptr::null_mut();
    }
    buf
}

// ---------------------------------------------------------------------------
// Module state, DllMain, NONAME stub, mmsystemGetVersion, mmTask*
// ---------------------------------------------------------------------------

#[cfg(not(test))]
pub static DLL_HINST: AtomicUsize = AtomicUsize::new(0);

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn _DllMainCRTStartup(
    hinst: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        DLL_HINST.store(hinst as usize, Ordering::Release);
        unsafe {
            DisableThreadLibraryCalls(hinst);
        }
    }
    1
}

/// Stub target for legacy undocumented `NONAME` ordinals `@3` and `@4`.
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn winmm_stub_zero() -> u32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mmsystemGetVersion() -> u32 {
    MMSYSTEM_VERSION
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmGetCurrentTask() -> u32 {
    unsafe { GetCurrentThreadId() }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mmTaskYield() {}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmTaskSignal(tid: u32) -> i32 {
    unsafe { PostThreadMessageW(tid, WM_USER, 0, 0) }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmTaskBlock(_tid: u32) {
    let mut msg = MSG {
        hwnd: ptr::null_mut(),
        message: 0,
        wParam: 0,
        lParam: 0,
        time: 0,
        pt_x: 0,
        pt_y: 0,
    };
    while unsafe { GetMessageA(&mut msg, ptr::null_mut(), 0, 0) } > 0 {
        if !msg.hwnd.is_null() {
            unsafe {
                DispatchMessageA(&msg);
            }
        }
        if msg.message == WM_USER {
            break;
        }
    }
}

#[cfg(not(test))]
#[repr(C)]
struct MmTaskStarter {
    cb: extern "system" fn(usize),
    client: usize,
    event: *mut c_void,
}

#[cfg(not(test))]
unsafe extern "system" fn mm_task_thread(param: *mut c_void) -> u32 {
    let starter = param as *mut MmTaskStarter;
    if starter.is_null() {
        return 0;
    }
    let cb = unsafe { (*starter).cb };
    let client = unsafe { (*starter).client };
    let event = unsafe { (*starter).event };
    unsafe { heap_free(starter as *mut u8) };
    cb(client);
    if !event.is_null() {
        unsafe {
            SetEvent(event);
        }
    }
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mmTaskCreate(
    cb: Option<extern "system" fn(usize)>,
    ph: *mut *mut c_void,
    client: usize,
) -> u32 {
    let Some(cb_fn) = cb else {
        return TASKERR_OUTOFMEMORY;
    };
    let starter = unsafe { heap_alloc_zero(core::mem::size_of::<MmTaskStarter>()) as *mut MmTaskStarter };
    if starter.is_null() {
        return TASKERR_OUTOFMEMORY;
    }
    let event = if !ph.is_null() {
        unsafe { CreateEventW(ptr::null_mut(), 0, 0, ptr::null()) }
    } else {
        ptr::null_mut()
    };
    unsafe {
        (*starter).cb = cb_fn;
        (*starter).client = client;
        (*starter).event = event;
    }
    let hthread = unsafe {
        CreateThread(
            ptr::null_mut(),
            0,
            mm_task_thread,
            starter as *mut c_void,
            0,
            ptr::null_mut(),
        )
    };
    if hthread.is_null() {
        unsafe {
            heap_free(starter as *mut u8);
            if !event.is_null() {
                CloseHandle(event);
            }
        }
        return TASKERR_OUTOFMEMORY;
    }
    unsafe {
        SetThreadPriority(hthread, THREAD_PRIORITY_TIME_CRITICAL);
        if !ph.is_null() {
            *ph = event;
        }
        CloseHandle(hthread);
    }
    0
}

// ---------------------------------------------------------------------------
// Host unit tests covering Win64 struct sizes/offsets and pure module logic
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn mmsystem_struct_layouts_match_win64_pack1() {
        assert_eq!(size_of::<TIMECAPS>(), 8);
        assert_eq!(size_of::<MMTIME>(), 12);
        assert_eq!(size_of::<MMIOINFO>(), 100);
        assert_eq!(align_of::<MMIOINFO>(), 1);
        assert_eq!(offset_of!(MMIOINFO, pIOProc), 8);
        assert_eq!(offset_of!(MMIOINFO, hTask), 20);
        assert_eq!(offset_of!(MMIOINFO, cchBuffer), 28);
        assert_eq!(offset_of!(MMIOINFO, pchBuffer), 32);
        assert_eq!(offset_of!(MMIOINFO, lBufOffset), 64);
        assert_eq!(offset_of!(MMIOINFO, lDiskOffset), 68);
        assert_eq!(offset_of!(MMIOINFO, hmmio), 92);
        assert_eq!(size_of::<MMCKINFO>(), 20);
        assert_eq!(size_of::<WAVEFORMATEX>(), 18);
        assert_eq!(size_of::<WAVEHDR>(), 48);
        assert_eq!(size_of::<WAVEOUTCAPSA>(), 52);
        assert_eq!(size_of::<WAVEOUTCAPSW>(), 84);
        assert_eq!(size_of::<WAVEINCAPSA>(), 48);
        assert_eq!(size_of::<WAVEINCAPSW>(), 80);
        assert_eq!(size_of::<MIXERCAPSA>(), 48);
        assert_eq!(size_of::<MIXERCAPSW>(), 80);
        assert_eq!(size_of::<MIXERLINEA>(), 172);
        assert_eq!(size_of::<MIXERLINEW>(), 284);
        assert_eq!(size_of::<MIXERCONTROLA>(), 148);
        assert_eq!(size_of::<MIXERCONTROLW>(), 228);
        assert_eq!(size_of::<MIXERLINECONTROLSA>(), 28);
        assert_eq!(size_of::<MIXERLINECONTROLSW>(), 28);
        assert_eq!(size_of::<MIXERCONTROLDETAILS>(), 32);
        assert_eq!(size_of::<JOYCAPSA>(), 404);
        assert_eq!(size_of::<JOYCAPSW>(), 728);
    }

    #[test]
    fn time_period_refcount_transitions() {
        let state = time::PeriodState::new();
        assert_eq!(state.active_min(), 0);
        assert_eq!(state.begin(0), Err(TIMERR_NOCANDO));
        assert_eq!(state.begin(65536), Err(TIMERR_NOCANDO));
        assert_eq!(state.end(1), Err(TIMERR_NOCANDO));

        // Required sequence: begin(1) -> begin(5) -> end(1) -> end(5)
        assert_eq!(state.begin(1), Ok((0, 1)));
        assert_eq!(state.active_min(), 1);
        assert_eq!(state.begin(5), Ok((1, 1)));
        assert_eq!(state.active_min(), 1);
        assert_eq!(state.end(1), Ok((1, 5)));
        assert_eq!(state.active_min(), 5);
        assert_eq!(state.end(5), Ok((5, 0)));
        assert_eq!(state.active_min(), 0);
        assert_eq!(state.end(5), Err(TIMERR_NOCANDO));

        // Duplicate period refcount + overflow (> 64 ms)
        assert_eq!(state.begin(100), Ok((0, 100)));
        assert_eq!(state.begin(50), Ok((100, 50)));
        assert_eq!(state.begin(50), Ok((50, 50)));
        assert_eq!(state.end(50), Ok((50, 50)));
        assert_eq!(state.end(50), Ok((50, 100)));
        assert_eq!(state.end(100), Ok((100, 0)));
        assert_eq!(state.active_min(), 0);
    }

    #[test]
    fn qpc_conversion_avoids_overflow() {
        assert_eq!(time::qpc_to_ms(0, 10_000_000), 0);
        assert_eq!(time::qpc_to_ms(10_000_000, 10_000_000), 1000);
        assert_eq!(time::qpc_to_ms(5_000, 10_000_000), 0);
        assert_eq!(time::qpc_to_ms(15_000, 10_000_000), 1);
        assert_eq!(time::qpc_to_ms(10_000_000, 0), 0);
        // Large counter that would overflow `now * 1000` in u64 (u64::MAX / 1000 < 2e16)
        let big = 10_000_000u64 * 100_000_000_000u64; // 1e18 ticks at 10 MHz
        let expected_secs = 100_000_000_000u64;
        assert_eq!(
            time::qpc_to_ms(big, 10_000_000),
            expected_secs.wrapping_mul(1000) as u32
        );
    }

    #[test]
    fn periodic_drift_compensation_math() {
        // Scheduled at t=100 with delay=50; woken late at t=112 -> next stays 150, not 162.
        let next = time::next_periodic_trigger(100, 50);
        assert_eq!(next, 150);
        // Wraparound across u32::MAX
        let wrapped = time::next_periodic_trigger(u32::MAX - 10, 50);
        assert_eq!(wrapped, 39);
        assert!(time::trigger_due(wrapped, 40));
        assert!(!time::trigger_due(wrapped, 38));
    }

    #[test]
    fn mmio_string_to_fourcc_ansi_and_wide() {
        let riff = u32::from_le_bytes(*b"RIFF");
        assert_eq!(mmio::string_to_fourcc_bytes(b"RIFF", false), riff);
        assert_eq!(mmio::string_to_fourcc_bytes(b"riff", true), riff);
        assert_eq!(mmio::string_to_fourcc_bytes(b"ab", false), u32::from_le_bytes(*b"ab  "));
        assert_eq!(mmio::string_to_fourcc_bytes(b"ab\0z", true), u32::from_le_bytes(*b"AB  "));
        assert_eq!(mmio::string_to_fourcc_bytes(b"waveextra", true), u32::from_le_bytes(*b"WAVE"));

        let w_fmt = [b'f' as u16, b'm' as u16, b't' as u16, 0, b'x' as u16];
        assert_eq!(mmio::string_to_fourcc_w(&w_fmt, false), u32::from_le_bytes(*b"fmt "));
        assert_eq!(mmio::string_to_fourcc_w(&w_fmt, true), u32::from_le_bytes(*b"FMT "));
    }

    #[test]
    fn riff_chunk_padding_and_parent_bounds() {
        assert_eq!(mmio::chunk_padded_size(0), Some(0));
        assert_eq!(mmio::chunk_padded_size(1), Some(2));
        assert_eq!(mmio::chunk_padded_size(2), Some(2));
        assert_eq!(mmio::chunk_padded_size(5), Some(6));
        assert_eq!(mmio::chunk_padded_size(u32::MAX), None);

        assert_eq!(mmio::next_chunk_offset(20, 5), Some(26));
        assert_eq!(mmio::next_chunk_offset(20, 6), Some(26));
        assert_eq!(mmio::next_chunk_offset(u32::MAX - 1, 2), None);

        assert!(mmio::chunk_in_parent(12, 12, 10));
        assert!(mmio::chunk_in_parent(21, 12, 10));
        assert!(!mmio::chunk_in_parent(22, 12, 10));
        assert!(!mmio::chunk_in_parent(11, 12, 10));
    }

    #[test]
    fn waveform_volume_and_handle_encoding() {
        assert_eq!(waveform::volume_word_to_f32(0), 0.0);
        assert_eq!(waveform::volume_word_to_f32(0xFFFF), 1.0);
        assert_eq!(waveform::f32_to_volume_word(0.0), 0);
        assert_eq!(waveform::f32_to_volume_word(1.0), 0xFFFF);
        assert_eq!(waveform::f32_to_volume_word(1.5), 0xFFFF);
        assert_eq!(waveform::f32_to_volume_word(-0.5), 0);

        let h = waveform::make_hwave(3, true, 7);
        assert_eq!(waveform::decompose_hwave(h), Some((3, true, 7)));
        let hm = waveform::make_hwave(0x3F, false, 2);
        assert_eq!(waveform::decompose_hwave(hm), Some((0x3F, false, 2)));
        assert_eq!(waveform::decompose_hwave(0), None);
    }

    #[test]
    fn play_sound_flag_classification() {
        use waveform::{
            SND_ALIAS_ID, SND_FILENAME, SND_MEMORY, SND_RESOURCE, play_sound_is_memory,
            play_sound_is_string,
        };
        // SND_RESOURCE includes the SND_MEMORY bit (0x0004).
        assert!(!play_sound_is_memory(SND_RESOURCE));
        assert!(play_sound_is_string(SND_RESOURCE, 0x0020_0000));
        assert!(!play_sound_is_string(SND_RESOURCE, 101));

        assert!(play_sound_is_memory(SND_MEMORY));
        assert!(!play_sound_is_string(SND_MEMORY, 0x0020_0000));

        assert!(!play_sound_is_memory(SND_ALIAS_ID));
        assert!(!play_sound_is_string(SND_ALIAS_ID, 0x0020_0000));

        assert!(!play_sound_is_memory(SND_FILENAME));
        assert!(play_sound_is_string(SND_FILENAME, 0x0020_0000));
        assert!(play_sound_is_string(0, 0x0020_0000));
        assert!(!play_sound_is_string(0, 0x0000_0001));
    }

    #[test]
    fn wave_format_size_validation_and_pcm() {
        // WAVE_FORMAT_PCM reads only 16-byte PCMWAVEFORMAT regardless of cbSize bytes.
        assert_eq!(waveform::copy_wave_format_len(waveform::WAVE_FORMAT_PCM, 0), Some(16));
        assert_eq!(waveform::copy_wave_format_len(waveform::WAVE_FORMAT_PCM, 0xBEEF), Some(16));
        // Non-PCM formats read 18 + cbSize up to MAX_WAVE_FORMAT_BYTES.
        assert_eq!(waveform::copy_wave_format_len(3, 0), Some(18)); // IEEE_FLOAT
        assert_eq!(waveform::copy_wave_format_len(0xFFFE, 22), Some(40)); // WAVEFORMATEXTENSIBLE
        assert_eq!(waveform::copy_wave_format_len(3, (waveform::MAX_WAVE_FORMAT_BYTES - 18) as u16), Some(waveform::MAX_WAVE_FORMAT_BYTES));
        assert_eq!(waveform::copy_wave_format_len(3, (waveform::MAX_WAVE_FORMAT_BYTES - 17) as u16), None);
        assert_eq!(waveform::copy_wave_format_len(3, u16::MAX), None);
    }

    #[test]
    fn mmio_descend_parent_boundary_check() {
        // Parent payload covers [12, 32).
        assert_eq!(mmio::descend_step_allowed(12, Some((12, 20))), Some(20));
        assert_eq!(mmio::descend_step_allowed(24, Some((12, 20))), Some(32));
        // 8-byte header starting at 25 would end at 33 > 32 -> rejected.
        assert_eq!(mmio::descend_step_allowed(25, Some((12, 20))), None);
        assert_eq!(mmio::descend_step_allowed(32, Some((12, 20))), None);
        assert_eq!(mmio::descend_step_allowed(11, Some((12, 20))), None);
        // No parent: only u32 overflow is rejected.
        assert_eq!(mmio::descend_step_allowed(100, None), Some(108));
        assert_eq!(mmio::descend_step_allowed(u32::MAX - 7, None), None);
    }

    #[test]
    fn mmio_set_info_mutable_field_filter() {
        let mut buf = [0u8; 64];
        let base = buf.as_mut_ptr();
        let mut cur = MMIOINFO {
            dwFlags: mmio::MMIO_ALLOCBUF | mmio::MMIO_READWRITE,
            fccIOProc: mmio::FOURCC_DOS,
            pIOProc: 0x1111,
            wErrorRet: 0,
            hTask: 0x2222,
            cchBuffer: 64,
            pchBuffer: base,
            pchNext: base,
            pchEndRead: base,
            pchEndWrite: base.wrapping_add(64),
            lBufOffset: 10,
            lDiskOffset: 20,
            adwInfo: [1, 2, 3],
            dwReserved1: 0xAA,
            dwReserved2: 0xBB,
            hmmio: 0x3333 as *mut c_void,
        };
        let mut incoming = cur;
        incoming.dwFlags = mmio::MMIO_DIRTY; // drops MMIO_ALLOCBUF and MMIO_READWRITE
        incoming.fccIOProc = mmio::FOURCC_MEM;
        incoming.pIOProc = 0x9999;
        incoming.hTask = 0x8888;
        incoming.cchBuffer = 128;
        incoming.pchBuffer = base.wrapping_add(8);
        incoming.pchNext = base.wrapping_add(16);
        incoming.pchEndRead = base.wrapping_add(32);
        incoming.pchEndWrite = base.wrapping_add(48);
        incoming.lBufOffset = 999;
        incoming.lDiskOffset = 888;
        incoming.adwInfo = [7, 8, 9];
        incoming.wErrorRet = 42;
        incoming.dwReserved1 = 0xCC;
        incoming.dwReserved2 = 0xDD;
        incoming.hmmio = 0x7777 as *mut c_void;

        assert_eq!(mmio::apply_mmio_set_info(&mut cur, &incoming), Ok(()));
        // Immutable fields preserved
        let dw_flags = cur.dwFlags;
        let fcc = cur.fccIOProc;
        let proc_fn = cur.pIOProc;
        let htask = cur.hTask;
        let cch = cur.cchBuffer;
        let pch_buf = cur.pchBuffer;
        let bo = cur.lBufOffset;
        let doff = cur.lDiskOffset;
        let r1 = cur.dwReserved1;
        let r2 = cur.dwReserved2;
        let hmmio = cur.hmmio;
        assert_eq!(dw_flags, mmio::MMIO_ALLOCBUF | mmio::MMIO_READWRITE | mmio::MMIO_DIRTY);
        assert_eq!(fcc, mmio::FOURCC_DOS);
        assert_eq!(proc_fn, 0x1111);
        assert_eq!(htask, 0x2222);
        assert_eq!(cch, 64);
        assert_eq!(pch_buf, base);
        assert_eq!(bo, 10);
        assert_eq!(doff, 20);
        assert_eq!(r1, 0xAA);
        assert_eq!(r2, 0xBB);
        assert_eq!(hmmio, 0x3333 as *mut c_void);
        // Mutable fields updated
        let next = cur.pchNext;
        let er = cur.pchEndRead;
        let ew = cur.pchEndWrite;
        let adw = cur.adwInfo;
        let werr = cur.wErrorRet;
        assert_eq!(next, base.wrapping_add(16));
        assert_eq!(er, base.wrapping_add(32));
        assert_eq!(ew, base.wrapping_add(48));
        assert_eq!(adw, [7, 8, 9]);
        assert_eq!(werr, 42);

        // Out-of-bounds pointer rejected without modifying cur
        let mut bad = cur;
        bad.pchNext = base.wrapping_add(65);
        assert_eq!(mmio::apply_mmio_set_info(&mut cur, &bad), Err(MMSYSERR_INVALPARAM));
    }

    #[test]
    fn wave_out_aligned_byte_completion() {
        // Exact multiple: 16 bytes with block_align = 4 -> complete at 16.
        assert!(!waveform::wave_out_header_complete(12, 16, 4));
        assert!(waveform::wave_out_header_complete(16, 16, 4));
        // Unaligned trailing bytes: 18 bytes with block_align = 4 -> 4 frames = 16 aligned bytes.
        assert!(!waveform::wave_out_header_complete(12, 18, 4));
        assert!(waveform::wave_out_header_complete(16, 18, 4));
        // Smaller than one frame or zero block_align -> completes immediately (no 5 ms spin).
        assert!(waveform::wave_out_header_complete(0, 3, 4));
        assert!(waveform::wave_out_header_complete(0, 0, 4));
        assert!(waveform::wave_out_header_complete(0, 16, 0));
    }

    #[test]
    fn wave_queue_pop_preserves_concurrent_lpnext() {
        let mut hdr1 = WAVEHDR {
            lpData: ptr::null_mut(),
            dwBufferLength: 16,
            dwBytesRecorded: 0,
            dwUser: 1,
            dwFlags: waveform::WHDR_PREPARED | waveform::WHDR_INQUEUE,
            dwLoops: 0,
            lpNext: ptr::null_mut(),
            reserved: 0,
        };
        let mut hdr2 = WAVEHDR {
            lpData: ptr::null_mut(),
            dwBufferLength: 32,
            dwBytesRecorded: 0,
            dwUser: 2,
            dwFlags: waveform::WHDR_PREPARED | waveform::WHDR_INQUEUE,
            dwLoops: 0,
            lpNext: ptr::null_mut(),
            reserved: 0,
        };
        let p1: *mut WAVEHDR = &mut hdr1;
        let p2: *mut WAVEHDR = &mut hdr2;
        let mut head = p1;
        // Simulate concurrent enqueue_hdr_common linking hdr2 onto hdr1.lpNext while unlocked.
        let mut h1_tmp = unsafe { ptr::read_unaligned(p1) };
        h1_tmp.lpNext = p2;
        unsafe { ptr::write_unaligned(p1, h1_tmp) };
        let mut tail = p2;

        // Popping hdr1 must read fresh lpNext inside the lock and preserve hdr2.
        let popped = unsafe { waveform::pop_wavehdr_locked(&mut head, &mut tail, Some(16)) };
        assert_eq!(popped, p1);
        assert_eq!(head, p2);
        assert_eq!(tail, p2);
        let h1_after = unsafe { ptr::read_unaligned(p1) };
        let lp_next = h1_after.lpNext;
        let recorded = h1_after.dwBytesRecorded;
        let flags = h1_after.dwFlags;
        assert_eq!(lp_next, ptr::null_mut());
        assert_eq!(recorded, 16);
        assert_eq!(flags & waveform::WHDR_INQUEUE, 0);
        assert_ne!(flags & waveform::WHDR_DONE, 0);

        // Popping final node hdr2 clears both head and tail.
        let popped2 = unsafe { waveform::pop_wavehdr_locked(&mut head, &mut tail, None) };
        assert_eq!(popped2, p2);
        assert_eq!(head, ptr::null_mut());
        assert_eq!(tail, ptr::null_mut());
    }

    #[test]
    fn play_sound_tracker_mint_before_spawn() {
        let mut tr = waveform::PlaySoundTracker::new();
        assert_eq!(tr.active_gen, 0);

        let t1 = tr.begin(false).unwrap();
        assert_eq!(tr.active_gen, t1);
        assert!(tr.is_current(t1));
        assert_eq!(tr.begin(true), None); // SND_NOSTOP rejects while active

        // Superseding playback atomically advances both gen_id and active_gen.
        let t2 = tr.begin(false).unwrap();
        assert_ne!(t1, t2);
        assert!(!tr.is_current(t1));
        assert!(tr.is_current(t2));
        assert_eq!(tr.active_gen, t2);

        // Old thread finishing must NOT clear t2.
        tr.finish(t1);
        assert_eq!(tr.active_gen, t2);
        assert!(tr.is_current(t2));

        // Stop invalidates t2 immediately.
        tr.stop();
        assert_eq!(tr.active_gen, 0);
        assert!(!tr.is_current(t2));

        // New playback after stop works and clears cleanly on finish.
        let t3 = tr.begin(true).unwrap();
        assert_eq!(tr.active_gen, t3);
        tr.finish(t3);
        assert_eq!(tr.active_gen, 0);
    }
}
