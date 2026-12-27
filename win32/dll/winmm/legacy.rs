//! Legacy multimedia exports for `winmm.dll`:
//! - `midiOut*`, `midiIn*`, `midiStream*`, `midiConnect`, `midiDisconnect` (0 devs, safe errors)
//! - `aux*` (0 devs, safe errors)
//! - `joy*` (16 slots, `JOYERR_UNPLUGGED`)
//! - `mci*` (safe `MCIERR_*` codes & error strings)

#[cfg(not(test))]
use core::ffi::c_void;
#[cfg(not(test))]
use core::mem::size_of;
#[cfg(not(test))]
use core::ptr;

#[cfg(not(test))]
use crate::{
    JOYCAPSA, JOYCAPSW, JOYERR_NOERROR, JOYERR_PARMS, JOYERR_UNPLUGGED, MCIERR_INVALID_DEVICE_ID,
    MCIERR_INVALID_DEVICE_NAME, MCIERR_UNSUPPORTED_FUNCTION, MIDIERR_NODEVICE,
    MMSYSERR_BADDEVICEID, MMSYSERR_BADERRNUM, MMSYSERR_INVALHANDLE, MMSYSERR_INVALPARAM,
    MMSYSERR_NOERROR, MMSYSERR_NODRIVER, MMSYSERR_NOTSUPPORTED, copy_ascii_to_cstr,
    copy_ascii_to_wstr, zero_bytes,
};

#[cfg(not(test))]
const MAX_JOYSTICKS: usize = 16;

// ---------------------------------------------------------------------------
// aux* (0 devices)
// ---------------------------------------------------------------------------

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn auxGetNumDevs() -> u32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn auxGetDevCapsA(_dev_id: usize, caps: *mut u8, _size: u32) -> u32 {
    if caps.is_null() {
        MMSYSERR_INVALPARAM
    } else {
        MMSYSERR_BADDEVICEID
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn auxGetDevCapsW(_dev_id: usize, caps: *mut u8, _size: u32) -> u32 {
    if caps.is_null() {
        MMSYSERR_INVALPARAM
    } else {
        MMSYSERR_BADDEVICEID
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn auxGetVolume(_dev_id: u32, out: *mut u32) -> u32 {
    if out.is_null() {
        MMSYSERR_INVALPARAM
    } else {
        MMSYSERR_BADDEVICEID
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn auxSetVolume(_dev_id: u32, _vol: u32) -> u32 {
    MMSYSERR_BADDEVICEID
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn auxOutMessage(_dev_id: u32, _msg: u32, _p1: usize, _p2: usize) -> u32 {
    MMSYSERR_BADDEVICEID
}

// ---------------------------------------------------------------------------
// joy* (16 slots, unplugged)
// ---------------------------------------------------------------------------

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn joyGetNumDevs() -> u32 {
    MAX_JOYSTICKS as u32
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn joyConfigChanged(flags: u32) -> u32 {
    if flags != 0 {
        JOYERR_PARMS
    } else {
        JOYERR_NOERROR
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn joyGetDevCapsW(
    id: usize,
    caps: *mut JOYCAPSW,
    size: u32,
) -> u32 {
    if caps.is_null() || (size as usize) < size_of::<JOYCAPSW>() {
        return JOYERR_PARMS;
    }
    unsafe {
        zero_bytes(caps as *mut u8, size as usize);
        let mut reg = [0u16; 32];
        copy_ascii_to_wstr(reg.as_mut_ptr(), 32, b"DINPUT.DLL");
        let mut c = ptr::read_unaligned(caps);
        c.szRegKey = reg;
        ptr::write_unaligned(caps, c);
    }
    if id == usize::MAX {
        JOYERR_NOERROR
    } else if id >= MAX_JOYSTICKS {
        JOYERR_PARMS
    } else {
        JOYERR_UNPLUGGED
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn joyGetDevCapsA(
    id: usize,
    caps: *mut JOYCAPSA,
    size: u32,
) -> u32 {
    if caps.is_null() || (size as usize) < size_of::<JOYCAPSA>() {
        return JOYERR_PARMS;
    }
    unsafe {
        zero_bytes(caps as *mut u8, size as usize);
        let mut reg = [0u8; 32];
        copy_ascii_to_cstr(reg.as_mut_ptr(), 32, b"DINPUT.DLL");
        let mut c = ptr::read_unaligned(caps);
        c.szRegKey = reg;
        ptr::write_unaligned(caps, c);
    }
    if id == usize::MAX {
        JOYERR_NOERROR
    } else if id >= MAX_JOYSTICKS {
        JOYERR_PARMS
    } else {
        JOYERR_UNPLUGGED
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn joyGetPos(id: u32, info: *mut u8) -> u32 {
    if info.is_null() || (id as usize) >= MAX_JOYSTICKS {
        JOYERR_PARMS
    } else {
        JOYERR_UNPLUGGED
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn joyGetPosEx(id: u32, info: *mut u8) -> u32 {
    if info.is_null() || (id as usize) >= MAX_JOYSTICKS {
        JOYERR_PARMS
    } else {
        JOYERR_UNPLUGGED
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn joyGetThreshold(id: u32, out: *mut u32) -> u32 {
    if out.is_null() || (id as usize) >= MAX_JOYSTICKS {
        JOYERR_PARMS
    } else {
        JOYERR_UNPLUGGED
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn joySetThreshold(id: u32, _threshold: u32) -> u32 {
    if (id as usize) >= MAX_JOYSTICKS {
        JOYERR_PARMS
    } else {
        JOYERR_UNPLUGGED
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn joySetCapture(
    hwnd: *mut c_void,
    id: u32,
    _period: u32,
    _changed: i32,
) -> u32 {
    if hwnd.is_null() || (id as usize) >= MAX_JOYSTICKS {
        JOYERR_PARMS
    } else {
        JOYERR_UNPLUGGED
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn joyReleaseCapture(id: u32) -> u32 {
    if (id as usize) >= MAX_JOYSTICKS {
        JOYERR_PARMS
    } else {
        JOYERR_NOERROR
    }
}

// ---------------------------------------------------------------------------
// mci*
// ---------------------------------------------------------------------------

#[cfg(not(test))]
fn mci_error_text(err: u32) -> Option<&'static [u8]> {
    match err {
        0 => Some(b"The specified command was carried out."),
        MCIERR_INVALID_DEVICE_ID => Some(b"Invalid MCI device ID."),
        MCIERR_INVALID_DEVICE_NAME => Some(b"MCI device not open."),
        MCIERR_UNSUPPORTED_FUNCTION => Some(b"MCI function not supported."),
        _ => None,
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mciGetErrorStringA(err: u32, text: *mut u8, len: u32) -> i32 {
    if text.is_null() || len == 0 {
        return 0;
    }
    match mci_error_text(err) {
        Some(msg) => {
            unsafe { copy_ascii_to_cstr(text, len as usize, msg) };
            1
        }
        None => {
            unsafe { *text = 0 };
            0
        }
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mciGetErrorStringW(err: u32, text: *mut u16, len: u32) -> i32 {
    if text.is_null() || len == 0 {
        return 0;
    }
    match mci_error_text(err) {
        Some(msg) => {
            unsafe { copy_ascii_to_wstr(text, len as usize, msg) };
            1
        }
        None => {
            unsafe { *text = 0 };
            0
        }
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciDriverNotify(_hwnd: *mut c_void, _dev_id: u32, _status: u32) -> i32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciDriverYield(_dev_id: u32) -> u32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciExecute(_cmd: *const u8) -> i32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciFreeCommandResource(_table: u32) -> i32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciGetCreatorTask(_dev_id: u32) -> *mut c_void {
    ptr::null_mut()
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciGetDeviceIDA(_name: *const u8) -> u32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciGetDeviceIDW(_name: *const u16) -> u32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciGetDeviceIDFromElementIDA(_err: u32, _name: *const u8) -> u32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciGetDeviceIDFromElementIDW(_err: u32, _name: *const u16) -> u32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciGetDriverData(_dev_id: u32) -> usize {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciGetYieldProc(_dev_id: u32, _data: *mut u32) -> *mut c_void {
    ptr::null_mut()
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciLoadCommandResource(
    _hinst: *mut c_void,
    _name: *const u16,
    _dtype: u32,
) -> u32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciSendCommandA(
    _dev_id: u32,
    _msg: u32,
    _p1: usize,
    _p2: usize,
) -> u32 {
    MCIERR_INVALID_DEVICE_ID
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciSendCommandW(
    _dev_id: u32,
    _msg: u32,
    _p1: usize,
    _p2: usize,
) -> u32 {
    MCIERR_INVALID_DEVICE_ID
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mciSendStringA(
    _cmd: *const u8,
    ret: *mut u8,
    ret_len: u32,
    _hwnd: *mut c_void,
) -> u32 {
    if !ret.is_null() && ret_len > 0 {
        unsafe { *ret = 0 };
    }
    MCIERR_INVALID_DEVICE_NAME
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mciSendStringW(
    _cmd: *const u16,
    ret: *mut u16,
    ret_len: u32,
    _hwnd: *mut c_void,
) -> u32 {
    if !ret.is_null() && ret_len > 0 {
        unsafe { *ret = 0 };
    }
    MCIERR_INVALID_DEVICE_NAME
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciSetDriverData(_dev_id: u32, _data: usize) -> i32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mciSetYieldProc(_dev_id: u32, _proc_fn: *mut c_void, _data: u32) -> i32 {
    0
}

// ---------------------------------------------------------------------------
// midi* (0 devices, safe error codes)
// ---------------------------------------------------------------------------

#[cfg(not(test))]
fn midi_error_text(err: u32) -> Option<&'static [u8]> {
    match err {
        MMSYSERR_NOERROR => Some(b"No error."),
        MMSYSERR_BADDEVICEID => Some(b"Invalid MIDI device ID."),
        MMSYSERR_INVALHANDLE => Some(b"Invalid MIDI handle."),
        MMSYSERR_NODRIVER => Some(b"No MIDI driver installed."),
        MMSYSERR_NOTSUPPORTED => Some(b"Function not supported."),
        MMSYSERR_INVALPARAM => Some(b"Invalid parameter."),
        MIDIERR_NODEVICE => Some(b"No MIDI device present."),
        _ => None,
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn midiOutGetErrorTextA(err: u32, text: *mut u8, size: u32) -> u32 {
    if text.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if size == 0 {
        return MMSYSERR_NOERROR;
    }
    match midi_error_text(err) {
        Some(msg) => {
            unsafe { copy_ascii_to_cstr(text, size as usize, msg) };
            MMSYSERR_NOERROR
        }
        None => MMSYSERR_BADERRNUM,
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn midiOutGetErrorTextW(err: u32, text: *mut u16, size: u32) -> u32 {
    if text.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if size == 0 {
        return MMSYSERR_NOERROR;
    }
    match midi_error_text(err) {
        Some(msg) => {
            unsafe { copy_ascii_to_wstr(text, size as usize, msg) };
            MMSYSERR_NOERROR
        }
        None => MMSYSERR_BADERRNUM,
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn midiInGetNumDevs() -> u32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn midiOutGetNumDevs() -> u32 {
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn midiInGetDevCapsA(_id: usize, caps: *mut u8, _sz: u32) -> u32 {
    if caps.is_null() { MMSYSERR_INVALPARAM } else { MMSYSERR_BADDEVICEID }
}
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn midiInGetDevCapsW(_id: usize, caps: *mut u8, _sz: u32) -> u32 {
    if caps.is_null() { MMSYSERR_INVALPARAM } else { MMSYSERR_BADDEVICEID }
}
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn midiOutGetDevCapsA(_id: usize, caps: *mut u8, _sz: u32) -> u32 {
    if caps.is_null() { MMSYSERR_INVALPARAM } else { MMSYSERR_BADDEVICEID }
}
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn midiOutGetDevCapsW(_id: usize, caps: *mut u8, _sz: u32) -> u32 {
    if caps.is_null() { MMSYSERR_INVALPARAM } else { MMSYSERR_BADDEVICEID }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn midiInOpen(
    out_h: *mut usize,
    _id: u32,
    _cb: usize,
    _inst: usize,
    _flags: u32,
) -> u32 {
    if out_h.is_null() { MMSYSERR_INVALPARAM } else { MMSYSERR_BADDEVICEID }
}
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn midiOutOpen(
    out_h: *mut usize,
    _id: u32,
    _cb: usize,
    _inst: usize,
    _flags: u32,
) -> u32 {
    if out_h.is_null() { MMSYSERR_INVALPARAM } else { MMSYSERR_BADDEVICEID }
}
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn midiStreamOpen(
    out_h: *mut usize,
    _id: *mut u32,
    _c_midi: u32,
    _cb: usize,
    _inst: usize,
    _flags: u32,
) -> u32 {
    if out_h.is_null() { MMSYSERR_INVALPARAM } else { MMSYSERR_NODRIVER }
}

macro_rules! midi_inval_handle {
    ($($name:ident ( $($arg:ident : $ty:ty),* ) ),* $(,)?) => {
        $(
            #[cfg(not(test))]
            #[unsafe(no_mangle)]
            pub extern "system" fn $name($($arg: $ty),*) -> u32 {
                MMSYSERR_INVALHANDLE
            }
        )*
    };
}

midi_inval_handle! {
    midiConnect(_h_in: usize, _h_out: usize, _res: *mut c_void),
    midiDisconnect(_h_in: usize, _h_out: usize, _res: *mut c_void),
    midiInAddBuffer(_h: usize, _hdr: *mut c_void, _sz: u32),
    midiInClose(_h: usize),
    midiInGetID(_h: usize, _out: *mut u32),
    midiInMessage(_h: usize, _msg: u32, _p1: usize, _p2: usize),
    midiInPrepareHeader(_h: usize, _hdr: *mut c_void, _sz: u32),
    midiInReset(_h: usize),
    midiInStart(_h: usize),
    midiInStop(_h: usize),
    midiInUnprepareHeader(_h: usize, _hdr: *mut c_void, _sz: u32),
    midiOutCacheDrumPatches(_h: usize, _bank: u32, _p: *mut u16, _flags: u32),
    midiOutCachePatches(_h: usize, _bank: u32, _p: *mut u16, _flags: u32),
    midiOutClose(_h: usize),
    midiOutGetID(_h: usize, _out: *mut u32),
    midiOutGetVolume(_h: usize, _out: *mut u32),
    midiOutLongMsg(_h: usize, _hdr: *mut c_void, _sz: u32),
    midiOutMessage(_h: usize, _msg: u32, _p1: usize, _p2: usize),
    midiOutPrepareHeader(_h: usize, _hdr: *mut c_void, _sz: u32),
    midiOutReset(_h: usize),
    midiOutSetVolume(_h: usize, _vol: u32),
    midiOutShortMsg(_h: usize, _msg: u32),
    midiOutUnprepareHeader(_h: usize, _hdr: *mut c_void, _sz: u32),
    midiStreamClose(_h: usize),
    midiStreamOut(_h: usize, _hdr: *mut c_void, _sz: u32),
    midiStreamPause(_h: usize),
    midiStreamPosition(_h: usize, _mmt: *mut c_void, _sz: u32),
    midiStreamProperty(_h: usize, _data: *mut u8, _flags: u32),
    midiStreamRestart(_h: usize),
    midiStreamStop(_h: usize),
}
