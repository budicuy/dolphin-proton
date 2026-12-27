//! Waveform (`waveOut*`, `waveIn*`), mixer (`mixer*`), and `PlaySound*` / `sndPlaySound*`
//! subsystem for `winmm.dll`, backed by MMDevice/WASAPI COM (`CoCreateInstance` on
//! `CLSID_MMDeviceEnumerator`).

#[cfg(not(test))]
use core::ffi::c_void;
#[cfg(not(test))]
use core::mem::size_of;
#[cfg(not(test))]
use core::ptr;
#[cfg(not(test))]
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(test))]
use crate::{
    CALLBACK_TYPEMASK, CP_ACP, CloseHandle, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
    CoUninitialize, CreateEventW, CreateThread, FindResourceW, FreeLibrary,
    FreeLibraryAndExitThread, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GetModuleHandleExW,
    GetProfileStringW, GUID, INFINITE, LoadResource, LockResource, MAXPNAMELEN, MIXERCAPSA,
    MIXERCAPSW, MIXERCONTROLA, MIXERCONTROLDETAILS, MIXERCONTROLW, MIXERLINEA, MIXERLINECONTROLSA,
    MIXERLINECONTROLSW, MIXERLINEW, MIXERR_INVALCONTROL, MIXERR_INVALLINE, MMCKINFO, MMIOINFO,
    MMTIME, MMSYSERR_ALLOCATED, MMSYSERR_BADDEVICEID, MMSYSERR_BADERRNUM, MMSYSERR_ERROR,
    MMSYSERR_INVALFLAG, MMSYSERR_INVALHANDLE, MMSYSERR_INVALPARAM, MMSYSERR_NOERROR,
    MMSYSERR_NODRIVER, MMSYSERR_NOMEM, MMSYSERR_NOTSUPPORTED, PROPERTYKEY, PROPVARIANT,
    PropVariantClear, SearchPathW, SizeofResource, Sleep, SrwLock, SyncCell, TIME_BYTES, TIME_MS,
    TIME_SAMPLES, WAVEFORMATEX, WAVEHDR, WAVEINCAPSA, WAVEINCAPSW, WAVEOUTCAPSA, WAVEOUTCAPSW,
    WAVERR_BADFORMAT, WAVERR_STILLPLAYING, WAVERR_UNPREPARED, WaitForSingleObject,
    WideCharToMultiByte, acp_to_wide_alloc, copy_ascii_to_cstr, copy_ascii_to_wstr, copy_bytes,
    copy_wstr_trunc, driver::DriverCallback, heap_alloc_zero, heap_free, mmio,
};

pub const WAVE_MAPPER: u32 = u32::MAX;
pub const WAVE_FORMAT_QUERY: u32 = 0x0001;
pub const WHDR_DONE: u32 = 0x0001;
pub const WHDR_PREPARED: u32 = 0x0002;
pub const WHDR_INQUEUE: u32 = 0x0010;

pub const WOM_OPEN: u32 = 0x3BB;
pub const WOM_CLOSE: u32 = 0x3BC;
pub const WOM_DONE: u32 = 0x3BD;
pub const WIM_OPEN: u32 = 0x3BE;
pub const WIM_CLOSE: u32 = 0x3BF;
pub const WIM_DATA: u32 = 0x3C0;

#[inline]
pub fn volume_word_to_f32(word: u16) -> f32 {
    (word as f32) / 65535.0
}

#[inline]
pub fn f32_to_volume_word(v: f32) -> u16 {
    let clamped = if v <= 0.0 {
        0.0
    } else if v >= 1.0 {
        1.0
    } else {
        v
    };
    (clamped * 65535.0 + 0.5) as u16
}

#[inline]
pub fn make_hwave(dev_idx: u8, is_out: bool, slot: u8) -> usize {
    (1usize << 15) | ((is_out as usize) << 14) | (((dev_idx as usize) & 0x3F) << 8) | (slot as usize)
}

#[inline]
pub fn decompose_hwave(h: usize) -> Option<(u8, bool, u8)> {
    if (h >> 15) != 1 {
        return None;
    }
    let dev = ((h >> 8) & 0x3F) as u8;
    let is_out = ((h >> 14) & 1) != 0;
    let slot = (h & 0xFF) as u8;
    Some((dev, is_out, slot))
}

#[cfg(not(test))]
const CLSCTX_INPROC_SERVER: u32 = 1;
#[cfg(not(test))]
const COINIT_MULTITHREADED: u32 = 0;
#[cfg(not(test))]
const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
#[cfg(not(test))]
const STGM_READ: u32 = 0;
#[cfg(not(test))]
const VT_LPWSTR: u16 = 31;
#[cfg(not(test))]
const E_RENDER: u32 = 0;
#[cfg(not(test))]
const E_CAPTURE: u32 = 1;
#[cfg(not(test))]
const E_CONSOLE: u32 = 0;
#[cfg(not(test))]
const DEVICE_STATE_ACTIVE: u32 = 1;
#[cfg(not(test))]
const AUDCLNT_SHAREMODE_SHARED: u32 = 0;
#[cfg(not(test))]
const AUDCLNT_STREAMFLAGS_NOPERSIST: u32 = 0x0008_0000;
#[cfg(not(test))]
const AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM: u32 = 0x8000_0000;
#[cfg(not(test))]
const AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY: u32 = 0x0800_0000;
#[cfg(not(test))]
const AUDCLNT_BUFFERFLAGS_SILENT: u32 = 0x2;
#[cfg(not(test))]
const AC_BUFLEN_100NS: i64 = 1_000_000; // 100 ms

#[cfg(not(test))]
const WAVECAPS_VOLUME: u32 = 0x0004;
#[cfg(not(test))]
const WAVECAPS_LRVOLUME: u32 = 0x0008;
#[cfg(not(test))]
const WAVECAPS_SAMPLEACCURATE: u32 = 0x0020;

#[cfg(not(test))]
const STANDARD_FORMATS: u32 = 0x000F_FFFF;

#[cfg(not(test))]
const CLSID_MMDEVICE_ENUMERATOR: GUID = GUID {
    data1: 0xbcde_0395,
    data2: 0xe52f,
    data3: 0x467c,
    data4: [0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e],
};
#[cfg(not(test))]
const IID_IMMDEVICE_ENUMERATOR: GUID = GUID {
    data1: 0xa956_64d2,
    data2: 0x9614,
    data3: 0x4f35,
    data4: [0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6],
};
#[cfg(not(test))]
const IID_IAUDIO_CLIENT: GUID = GUID {
    data1: 0x1cb9_ad4c,
    data2: 0xdbfa,
    data3: 0x4c32,
    data4: [0xb1, 0x78, 0xc2, 0xf5, 0x68, 0xa7, 0x03, 0xb2],
};
#[cfg(not(test))]
const IID_IAUDIO_RENDER_CLIENT: GUID = GUID {
    data1: 0xf294_acfc,
    data2: 0x3146,
    data3: 0x4483,
    data4: [0xa7, 0xbf, 0xad, 0xdc, 0xa7, 0xc2, 0x60, 0xe2],
};
#[cfg(not(test))]
const IID_IAUDIO_CAPTURE_CLIENT: GUID = GUID {
    data1: 0xc8ad_bd64,
    data2: 0xe71e,
    data3: 0x48a0,
    data4: [0xa4, 0xde, 0x18, 0x5c, 0x39, 0x5c, 0xd3, 0x17],
};
#[cfg(not(test))]
const IID_IAUDIO_CLOCK: GUID = GUID {
    data1: 0xcd63_314f,
    data2: 0x3fba,
    data3: 0x4a1b,
    data4: [0x81, 0x2c, 0xef, 0x96, 0x35, 0x87, 0x28, 0xe7],
};
#[cfg(not(test))]
const IID_ISIMPLE_AUDIO_VOLUME: GUID = GUID {
    data1: 0x87ce_5498,
    data2: 0x68d6,
    data3: 0x44e5,
    data4: [0x92, 0x15, 0x6d, 0xa4, 0x7e, 0xf8, 0x83, 0xd8],
};
#[cfg(not(test))]
const DEVPKEY_DEVICE_FRIENDLY_NAME: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID {
        data1: 0xa45c_254e,
        data2: 0xdf1c,
        data3: 0x4efd,
        data4: [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0],
    },
    pid: 14,
};

// ---------------------------------------------------------------------------
// Minimal RAII COM wrappers
// ---------------------------------------------------------------------------

#[cfg(not(test))]
struct ComGuard {
    should_uninit: bool,
}

#[cfg(not(test))]
impl ComGuard {
    fn init() -> Option<Self> {
        let hr = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED) };
        if hr >= 0 {
            Some(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Some(Self {
                should_uninit: false,
            })
        } else {
            None
        }
    }
}

#[cfg(not(test))]
impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

#[cfg(not(test))]
struct ComPtr(*mut c_void);

#[cfg(not(test))]
impl ComPtr {
    #[inline]
    fn as_raw(&self) -> *mut c_void {
        self.0
    }
    #[inline]
    fn into_raw(self) -> *mut c_void {
        let p = self.0;
        core::mem::forget(self);
        p
    }
}

#[cfg(not(test))]
impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { com_release(self.0) };
        }
    }
}

#[cfg(not(test))]
#[inline]
unsafe fn com_vtable_entry(obj: *mut c_void, slot: usize) -> *const c_void {
    unsafe {
        let vtbl = *(obj as *const *const *const c_void);
        *vtbl.add(slot)
    }
}

#[cfg(not(test))]
#[inline]
unsafe fn com_addref_opt(obj: *mut c_void) -> ComPtr {
    if !obj.is_null() {
        let f: unsafe extern "system" fn(*mut c_void) -> u32 =
            unsafe { core::mem::transmute(com_vtable_entry(obj, 1)) };
        unsafe { f(obj) };
    }
    ComPtr(obj)
}

#[cfg(not(test))]
#[inline]
unsafe fn com_release(obj: *mut c_void) {
    if !obj.is_null() {
        let f: unsafe extern "system" fn(*mut c_void) -> u32 =
            unsafe { core::mem::transmute(com_vtable_entry(obj, 2)) };
        unsafe { f(obj) };
    }
}

#[cfg(not(test))]
unsafe fn imm_enum_audio_endpoints(
    obj: *mut c_void,
    flow: u32,
    state_mask: u32,
    out: *mut *mut c_void,
) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 3)) };
    unsafe { f(obj, flow, state_mask, out) }
}

#[cfg(not(test))]
unsafe fn imm_get_default_endpoint(
    obj: *mut c_void,
    flow: u32,
    role: u32,
    out: *mut *mut c_void,
) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 4)) };
    unsafe { f(obj, flow, role, out) }
}

#[cfg(not(test))]
unsafe fn imm_get_device(obj: *mut c_void, id: *const u16, out: *mut *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *const u16, *mut *mut c_void) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 5)) };
    unsafe { f(obj, id, out) }
}

#[cfg(not(test))]
unsafe fn col_get_count(obj: *mut c_void, out: *mut u32) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 3)) };
    unsafe { f(obj, out) }
}

#[cfg(not(test))]
unsafe fn col_item(obj: *mut c_void, idx: u32, out: *mut *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 4)) };
    unsafe { f(obj, idx, out) }
}

#[cfg(not(test))]
unsafe fn dev_activate(
    obj: *mut c_void,
    iid: *const GUID,
    cls_ctx: u32,
    params: *mut c_void,
    ppv: *mut *mut c_void,
) -> i32 {
    let f: unsafe extern "system" fn(
        *mut c_void,
        *const GUID,
        u32,
        *mut c_void,
        *mut *mut c_void,
    ) -> i32 = unsafe { core::mem::transmute(com_vtable_entry(obj, 3)) };
    unsafe { f(obj, iid, cls_ctx, params, ppv) }
}

#[cfg(not(test))]
unsafe fn dev_open_property_store(obj: *mut c_void, stgm: u32, ppv: *mut *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 4)) };
    unsafe { f(obj, stgm, ppv) }
}

#[cfg(not(test))]
unsafe fn dev_get_id(obj: *mut c_void, out: *mut *mut u16) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 5)) };
    unsafe { f(obj, out) }
}

#[cfg(not(test))]
unsafe fn prop_get_value(obj: *mut c_void, key: *const PROPERTYKEY, pv: *mut PROPVARIANT) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *const PROPERTYKEY, *mut PROPVARIANT) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 5)) };
    unsafe { f(obj, key, pv) }
}

#[cfg(not(test))]
unsafe fn ac_initialize(
    obj: *mut c_void,
    share_mode: u32,
    stream_flags: u32,
    buf_dur: i64,
    period: i64,
    fmt: *const WAVEFORMATEX,
    session: *const GUID,
) -> i32 {
    let f: unsafe extern "system" fn(
        *mut c_void,
        u32,
        u32,
        i64,
        i64,
        *const WAVEFORMATEX,
        *const GUID,
    ) -> i32 = unsafe { core::mem::transmute(com_vtable_entry(obj, 3)) };
    unsafe { f(obj, share_mode, stream_flags, buf_dur, period, fmt, session) }
}

#[cfg(not(test))]
unsafe fn ac_get_buffer_size(obj: *mut c_void, out: *mut u32) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 4)) };
    unsafe { f(obj, out) }
}

#[cfg(not(test))]
unsafe fn ac_get_current_padding(obj: *mut c_void, out: *mut u32) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 6)) };
    unsafe { f(obj, out) }
}

#[cfg(not(test))]
unsafe fn ac_is_format_supported(
    obj: *mut c_void,
    share_mode: u32,
    fmt: *const WAVEFORMATEX,
    closest: *mut *mut WAVEFORMATEX,
) -> i32 {
    let f: unsafe extern "system" fn(
        *mut c_void,
        u32,
        *const WAVEFORMATEX,
        *mut *mut WAVEFORMATEX,
    ) -> i32 = unsafe { core::mem::transmute(com_vtable_entry(obj, 7)) };
    unsafe { f(obj, share_mode, fmt, closest) }
}

#[cfg(not(test))]
unsafe fn ac_start(obj: *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 10)) };
    unsafe { f(obj) }
}

#[cfg(not(test))]
unsafe fn ac_stop(obj: *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 11)) };
    unsafe { f(obj) }
}

#[cfg(not(test))]
unsafe fn ac_reset(obj: *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 12)) };
    unsafe { f(obj) }
}

#[cfg(not(test))]
unsafe fn ac_get_service(obj: *mut c_void, iid: *const GUID, ppv: *mut *mut c_void) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 14)) };
    unsafe { f(obj, iid, ppv) }
}

#[cfg(not(test))]
unsafe fn arc_get_buffer(obj: *mut c_void, frames: u32, data: *mut *mut u8) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, u32, *mut *mut u8) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 3)) };
    unsafe { f(obj, frames, data) }
}

#[cfg(not(test))]
unsafe fn arc_release_buffer(obj: *mut c_void, frames: u32, flags: u32) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, u32, u32) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 4)) };
    unsafe { f(obj, frames, flags) }
}

#[cfg(not(test))]
unsafe fn acc_get_buffer(
    obj: *mut c_void,
    data: *mut *mut u8,
    frames: *mut u32,
    flags: *mut u32,
    dev_pos: *mut u64,
    qpc_pos: *mut u64,
) -> i32 {
    let f: unsafe extern "system" fn(
        *mut c_void,
        *mut *mut u8,
        *mut u32,
        *mut u32,
        *mut u64,
        *mut u64,
    ) -> i32 = unsafe { core::mem::transmute(com_vtable_entry(obj, 3)) };
    unsafe { f(obj, data, frames, flags, dev_pos, qpc_pos) }
}

#[cfg(not(test))]
unsafe fn acc_release_buffer(obj: *mut c_void, frames: u32) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 4)) };
    unsafe { f(obj, frames) }
}

#[cfg(not(test))]
unsafe fn clk_get_frequency(obj: *mut c_void, out: *mut u64) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut u64) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 3)) };
    unsafe { f(obj, out) }
}

#[cfg(not(test))]
unsafe fn clk_get_position(obj: *mut c_void, pos: *mut u64, qpc: *mut u64) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut u64, *mut u64) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 4)) };
    unsafe { f(obj, pos, qpc) }
}

#[cfg(not(test))]
unsafe fn sav_set_master_volume(obj: *mut c_void, level: f32, ctx: *const GUID) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, f32, *const GUID) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 3)) };
    unsafe { f(obj, level, ctx) }
}

#[cfg(not(test))]
unsafe fn sav_get_master_volume(obj: *mut c_void, out: *mut f32) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, *mut f32) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 4)) };
    unsafe { f(obj, out) }
}

#[cfg(not(test))]
unsafe fn sav_set_mute(obj: *mut c_void, mute: i32, ctx: *const GUID) -> i32 {
    let f: unsafe extern "system" fn(*mut c_void, i32, *const GUID) -> i32 =
        unsafe { core::mem::transmute(com_vtable_entry(obj, 5)) };
    unsafe { f(obj, mute, ctx) }
}

// ---------------------------------------------------------------------------
// Cached endpoint list & active stream table (heap-allocated on demand)
// ---------------------------------------------------------------------------

#[cfg(not(test))]
const MAX_ENDPOINTS: usize = 16;
#[cfg(not(test))]
const MAX_STREAMS: usize = 32;
#[cfg(not(test))]
const MAX_MIXERS: usize = 16;

#[cfg(not(test))]
#[repr(C)]
struct EndpointInfo {
    name_w: [u16; MAXPNAMELEN],
    dev_id: [u16; 128],
    volume: u32,
    mute: i32,
}

#[cfg(not(test))]
#[repr(C)]
struct WaveStream {
    in_use: bool,
    is_out: bool,
    dev_idx: u8,
    paused: bool,
    handle: usize,
    fmt: WAVEFORMATEX,
    callback: usize,
    cb_inst: usize,
    cb_flags: u32,
    volume: u32,
    frames_done: u64,
    bytes_done: u64,
    buf_frames: u32,
    client: *mut c_void,
    sub: *mut c_void,
    vol_iface: *mut c_void,
    clock_iface: *mut c_void,
}

#[cfg(not(test))]
#[repr(C)]
struct MixerHandle {
    in_use: bool,
    dev_id: u32,
    handle: usize,
}

#[cfg(not(test))]
struct WaveState {
    inited: bool,
    out_count: usize,
    in_count: usize,
    out_devs: *mut EndpointInfo,
    in_devs: *mut EndpointInfo,
    streams: *mut WaveStream,
    mixers: *mut MixerHandle,
}

#[cfg(not(test))]
unsafe impl Sync for WaveState {}

#[cfg(not(test))]
static WAVE_LOCK: SrwLock = SrwLock::new();
#[cfg(not(test))]
static WAVE_STATE: SyncCell<WaveState> = SyncCell::new(WaveState {
    inited: false,
    out_count: 0,
    in_count: 0,
    out_devs: ptr::null_mut(),
    in_devs: ptr::null_mut(),
    streams: ptr::null_mut(),
    mixers: ptr::null_mut(),
});

#[cfg(not(test))]
fn enum_flow(devenum: *mut c_void, flow: u32, default_name: &[u8]) -> (*mut EndpointInfo, usize) {
    let mut col_raw: *mut c_void = ptr::null_mut();
    if unsafe { imm_enum_audio_endpoints(devenum, flow, DEVICE_STATE_ACTIVE, &mut col_raw) } < 0
        || col_raw.is_null()
    {
        return (ptr::null_mut(), 0);
    }
    let col = ComPtr(col_raw);
    let mut count = 0u32;
    if unsafe { col_get_count(col.as_raw(), &mut count) } < 0 || count == 0 {
        return (ptr::null_mut(), 0);
    }
    let take = (count as usize).min(MAX_ENDPOINTS);
    let arr = unsafe { heap_alloc_zero(take * size_of::<EndpointInfo>()) as *mut EndpointInfo };
    if arr.is_null() {
        return (ptr::null_mut(), 0);
    }
    let mut filled = 0usize;
    let mut i = 0u32;
    while (i as usize) < take {
        let mut dev_raw: *mut c_void = ptr::null_mut();
        if unsafe { col_item(col.as_raw(), i, &mut dev_raw) } >= 0 && !dev_raw.is_null() {
            let dev = ComPtr(dev_raw);
            let slot = unsafe { &mut *arr.add(filled) };
            slot.volume = 0xFFFF_FFFF;
            slot.mute = 0;
            unsafe { copy_ascii_to_wstr(slot.name_w.as_mut_ptr(), MAXPNAMELEN, default_name) };

            let mut id_ptr: *mut u16 = ptr::null_mut();
            if unsafe { dev_get_id(dev.as_raw(), &mut id_ptr) } >= 0 && !id_ptr.is_null() {
                unsafe {
                    copy_wstr_trunc(slot.dev_id.as_mut_ptr(), 128, id_ptr);
                    CoTaskMemFree(id_ptr as *mut c_void);
                }
            }

            let mut store_raw: *mut c_void = ptr::null_mut();
            if unsafe { dev_open_property_store(dev.as_raw(), STGM_READ, &mut store_raw) } >= 0
                && !store_raw.is_null()
            {
                let store = ComPtr(store_raw);
                let mut pv = PROPVARIANT {
                    vt: 0,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    ptr_val: ptr::null_mut(),
                    pad: 0,
                };
                if unsafe { prop_get_value(store.as_raw(), &DEVPKEY_DEVICE_FRIENDLY_NAME, &mut pv) }
                    >= 0
                {
                    if pv.vt == VT_LPWSTR && !pv.ptr_val.is_null() {
                        unsafe {
                            copy_wstr_trunc(
                                slot.name_w.as_mut_ptr(),
                                MAXPNAMELEN,
                                pv.ptr_val as *const u16,
                            );
                        }
                    }
                    unsafe {
                        PropVariantClear(&mut pv);
                    }
                }
            }
            filled += 1;
        }
        i += 1;
    }
    if filled == 0 {
        unsafe { heap_free(arr as *mut u8) };
        return (ptr::null_mut(), 0);
    }
    (arr, filled)
}

#[cfg(not(test))]
fn ensure_devices() -> bool {
    WAVE_LOCK.lock();
    let st = unsafe { &mut *WAVE_STATE.get() };
    if st.inited {
        WAVE_LOCK.unlock();
        return true;
    }
    WAVE_LOCK.unlock();

    let Some(_com) = ComGuard::init() else {
        return false;
    };
    let mut enum_raw: *mut c_void = ptr::null_mut();
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_MMDEVICE_ENUMERATOR,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_IMMDEVICE_ENUMERATOR,
            &mut enum_raw,
        )
    };
    if hr < 0 || enum_raw.is_null() {
        return false;
    }
    let devenum = ComPtr(enum_raw);
    let (out_devs, out_count) = enum_flow(devenum.as_raw(), E_RENDER, b"Audio Output");
    let (in_devs, in_count) = enum_flow(devenum.as_raw(), E_CAPTURE, b"Audio Input");

    WAVE_LOCK.lock();
    let st = unsafe { &mut *WAVE_STATE.get() };
    if !st.inited {
        st.out_devs = out_devs;
        st.out_count = out_count;
        st.in_devs = in_devs;
        st.in_count = in_count;
        st.inited = true;
        WAVE_LOCK.unlock();
    } else {
        WAVE_LOCK.unlock();
        unsafe {
            heap_free(out_devs as *mut u8);
            heap_free(in_devs as *mut u8);
        }
    }
    true
}

#[cfg(not(test))]
fn open_mmdevice(is_out: bool, dev_idx: u32) -> Option<ComPtr> {
    let mut enum_raw: *mut c_void = ptr::null_mut();
    if unsafe {
        CoCreateInstance(
            &CLSID_MMDEVICE_ENUMERATOR,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_IMMDEVICE_ENUMERATOR,
            &mut enum_raw,
        )
    } < 0
        || enum_raw.is_null()
    {
        return None;
    }
    let devenum = ComPtr(enum_raw);
    let flow = if is_out { E_RENDER } else { E_CAPTURE };

    let mut id_buf = [0u16; 128];
    let use_id = if dev_idx == WAVE_MAPPER || dev_idx == 0xFFFF {
        false
    } else {
        WAVE_LOCK.lock();
        let st = unsafe { &*WAVE_STATE.get() };
        let (arr, cnt) = if is_out {
            (st.out_devs, st.out_count)
        } else {
            (st.in_devs, st.in_count)
        };
        let ok = (dev_idx as usize) < cnt && !arr.is_null();
        if ok {
            unsafe {
                copy_wstr_trunc(id_buf.as_mut_ptr(), 128, (*arr.add(dev_idx as usize)).dev_id.as_ptr());
            }
        }
        WAVE_LOCK.unlock();
        if !ok {
            return None;
        }
        id_buf[0] != 0
    };

    let mut dev_raw: *mut c_void = ptr::null_mut();
    let hr = if use_id {
        unsafe { imm_get_device(devenum.as_raw(), id_buf.as_ptr(), &mut dev_raw) }
    } else {
        unsafe { imm_get_default_endpoint(devenum.as_raw(), flow, E_CONSOLE, &mut dev_raw) }
    };
    if hr >= 0 && !dev_raw.is_null() {
        Some(ComPtr(dev_raw))
    } else {
        None
    }
}

#[cfg(not(test))]
fn ensure_streams_locked(st: &mut WaveState) -> bool {
    if st.streams.is_null() {
        st.streams =
            unsafe { heap_alloc_zero(MAX_STREAMS * size_of::<WaveStream>()) as *mut WaveStream };
    }
    !st.streams.is_null()
}

#[cfg(not(test))]
fn get_stream_slot(handle: usize, want_out: bool) -> Option<usize> {
    let (_dev, is_out, slot) = decompose_hwave(handle)?;
    if is_out != want_out || (slot as usize) >= MAX_STREAMS {
        return None;
    }
    WAVE_LOCK.lock();
    let st = unsafe { &*WAVE_STATE.get() };
    let ok = !st.streams.is_null()
        && unsafe { (*st.streams.add(slot as usize)).in_use && (*st.streams.add(slot as usize)).handle == handle };
    WAVE_LOCK.unlock();
    if ok { Some(slot as usize) } else { None }
}

// ---------------------------------------------------------------------------
// Error text table (shared by waveOut/waveIn)
// ---------------------------------------------------------------------------

#[cfg(not(test))]
fn error_text(err: u32) -> Option<&'static [u8]> {
    match err {
        MMSYSERR_NOERROR => Some(b"No error."),
        MMSYSERR_ERROR => Some(b"Unspecified error."),
        MMSYSERR_BADDEVICEID => Some(b"Invalid device ID."),
        MMSYSERR_ALLOCATED => Some(b"Device already allocated."),
        MMSYSERR_INVALHANDLE => Some(b"Invalid device handle."),
        MMSYSERR_NODRIVER => Some(b"No device driver present."),
        MMSYSERR_NOMEM => Some(b"Out of memory."),
        MMSYSERR_NOTSUPPORTED => Some(b"Function not supported."),
        MMSYSERR_BADERRNUM => Some(b"Invalid error number."),
        MMSYSERR_INVALFLAG => Some(b"Invalid flag."),
        MMSYSERR_INVALPARAM => Some(b"Invalid parameter."),
        WAVERR_BADFORMAT => Some(b"Unsupported wave format."),
        WAVERR_STILLPLAYING => Some(b"Still playing."),
        WAVERR_UNPREPARED => Some(b"Header not prepared."),
        _ => None,
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveOutGetErrorTextA(err: u32, text: *mut u8, size: u32) -> u32 {
    if text.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if size == 0 {
        return MMSYSERR_NOERROR;
    }
    match error_text(err) {
        Some(msg) => {
            unsafe { copy_ascii_to_cstr(text, size as usize, msg) };
            MMSYSERR_NOERROR
        }
        None => MMSYSERR_BADERRNUM,
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveOutGetErrorTextW(err: u32, text: *mut u16, size: u32) -> u32 {
    if text.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if size == 0 {
        return MMSYSERR_NOERROR;
    }
    match error_text(err) {
        Some(msg) => {
            unsafe { copy_ascii_to_wstr(text, size as usize, msg) };
            MMSYSERR_NOERROR
        }
        None => MMSYSERR_BADERRNUM,
    }
}

// ---------------------------------------------------------------------------
// waveOut*
// ---------------------------------------------------------------------------

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveOutGetNumDevs() -> u32 {
    if !ensure_devices() {
        return 0;
    }
    WAVE_LOCK.lock();
    let n = unsafe { (*WAVE_STATE.get()).out_count as u32 };
    WAVE_LOCK.unlock();
    n
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveOutGetDevCapsW(
    dev_id: usize,
    caps: *mut WAVEOUTCAPSW,
    size: u32,
) -> u32 {
    if !ensure_devices() {
        return MMSYSERR_NODRIVER;
    }
    if caps.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if size == 0 {
        return MMSYSERR_NOERROR;
    }
    let mut local = unsafe { core::mem::zeroed::<WAVEOUTCAPSW>() };
    local.wMid = 0xFF;
    local.wPid = 0xFF;
    local.vDriverVersion = 0x0001_0001;
    local.dwFormats = STANDARD_FORMATS;
    local.wChannels = 2;
    local.dwSupport = WAVECAPS_VOLUME | WAVECAPS_LRVOLUME | WAVECAPS_SAMPLEACCURATE;

    let mut pname = [0u16; MAXPNAMELEN];
    if dev_id == WAVE_MAPPER as usize || dev_id == 0xFFFF {
        unsafe { copy_ascii_to_wstr(pname.as_mut_ptr(), MAXPNAMELEN, b"Sound Mapper") };
    } else {
        WAVE_LOCK.lock();
        let st = unsafe { &*WAVE_STATE.get() };
        let idx = if dev_id < st.out_count {
            Some(dev_id)
        } else {
            decompose_hwave(dev_id).and_then(|(d, is_out, _)| {
                if is_out && (d as usize) < st.out_count {
                    Some(d as usize)
                } else {
                    None
                }
            })
        };
        let Some(i) = idx else {
            WAVE_LOCK.unlock();
            return MMSYSERR_BADDEVICEID;
        };
        unsafe { copy_wstr_trunc(pname.as_mut_ptr(), MAXPNAMELEN, (*st.out_devs.add(i)).name_w.as_ptr()) };
        WAVE_LOCK.unlock();
    }
    local.szPname = pname;
    let copy_len = (size as usize).min(size_of::<WAVEOUTCAPSW>());
    unsafe { copy_bytes(caps as *mut u8, &local as *const WAVEOUTCAPSW as *const u8, copy_len) };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveOutGetDevCapsA(
    dev_id: usize,
    caps: *mut WAVEOUTCAPSA,
    size: u32,
) -> u32 {
    if caps.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    let mut w = unsafe { core::mem::zeroed::<WAVEOUTCAPSW>() };
    let ret = unsafe { waveOutGetDevCapsW(dev_id, &mut w, size_of::<WAVEOUTCAPSW>() as u32) };
    if ret != MMSYSERR_NOERROR {
        return ret;
    }
    let mut a = unsafe { core::mem::zeroed::<WAVEOUTCAPSA>() };
    a.wMid = w.wMid;
    a.wPid = w.wPid;
    a.vDriverVersion = w.vDriverVersion;
    a.dwFormats = w.dwFormats;
    a.wChannels = w.wChannels;
    a.wReserved1 = w.wReserved1;
    a.dwSupport = w.dwSupport;
    let w_name = w.szPname;
    unsafe {
        WideCharToMultiByte(
            CP_ACP,
            0,
            w_name.as_ptr(),
            -1,
            a.szPname.as_mut_ptr(),
            MAXPNAMELEN as i32,
            ptr::null(),
            ptr::null_mut(),
        );
    }
    let copy_len = (size as usize).min(size_of::<WAVEOUTCAPSA>());
    unsafe { copy_bytes(caps as *mut u8, &a as *const WAVEOUTCAPSA as *const u8, copy_len) };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
fn open_wave_common(
    is_out: bool,
    out_handle: *mut usize,
    dev_id: u32,
    fmt_ptr: *const WAVEFORMATEX,
    cb: usize,
    cb_inst: usize,
    flags: u32,
) -> u32 {
    if fmt_ptr.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if !ensure_devices() {
        return MMSYSERR_NODRIVER;
    }
    let is_query = (flags & WAVE_FORMAT_QUERY) != 0;
    if !is_query && out_handle.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    let fmt = unsafe { ptr::read_unaligned(fmt_ptr) };
    if fmt.nChannels == 0 || fmt.nSamplesPerSec == 0 || fmt.nBlockAlign == 0 {
        return WAVERR_BADFORMAT;
    }

    let Some(_com) = ComGuard::init() else {
        return MMSYSERR_NODRIVER;
    };
    let Some(dev) = open_mmdevice(is_out, dev_id) else {
        return MMSYSERR_BADDEVICEID;
    };

    let mut client_raw: *mut c_void = ptr::null_mut();
    if unsafe {
        dev_activate(
            dev.as_raw(),
            &IID_IAUDIO_CLIENT,
            CLSCTX_INPROC_SERVER,
            ptr::null_mut(),
            &mut client_raw,
        )
    } < 0
        || client_raw.is_null()
    {
        return MMSYSERR_NODRIVER;
    }
    let client = ComPtr(client_raw);

    if is_query {
        let mut closest: *mut WAVEFORMATEX = ptr::null_mut();
        let hr = unsafe { ac_is_format_supported(client.as_raw(), AUDCLNT_SHAREMODE_SHARED, &fmt, &mut closest) };
        if !closest.is_null() {
            unsafe { CoTaskMemFree(closest as *mut c_void) };
        }
        return if hr == 0 {
            MMSYSERR_NOERROR
        } else {
            WAVERR_BADFORMAT
        };
    }

    let sflags = AUDCLNT_STREAMFLAGS_NOPERSIST
        | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
        | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
    let mut hr = unsafe {
        ac_initialize(
            client.as_raw(),
            AUDCLNT_SHAREMODE_SHARED,
            sflags,
            AC_BUFLEN_100NS,
            0,
            &fmt,
            ptr::null(),
        )
    };
    if hr < 0 {
        hr = unsafe {
            ac_initialize(
                client.as_raw(),
                AUDCLNT_SHAREMODE_SHARED,
                AUDCLNT_STREAMFLAGS_NOPERSIST,
                AC_BUFLEN_100NS,
                0,
                &fmt,
                ptr::null(),
            )
        };
    }
    if hr < 0 {
        return WAVERR_BADFORMAT;
    }

    let mut buf_frames = 0u32;
    let _ = unsafe { ac_get_buffer_size(client.as_raw(), &mut buf_frames) };

    let sub_iid = if is_out {
        &IID_IAUDIO_RENDER_CLIENT
    } else {
        &IID_IAUDIO_CAPTURE_CLIENT
    };
    let mut sub_raw: *mut c_void = ptr::null_mut();
    if unsafe { ac_get_service(client.as_raw(), sub_iid, &mut sub_raw) } < 0 || sub_raw.is_null() {
        return MMSYSERR_ERROR;
    }
    let sub = ComPtr(sub_raw);

    let mut vol_raw: *mut c_void = ptr::null_mut();
    let _ = unsafe { ac_get_service(client.as_raw(), &IID_ISIMPLE_AUDIO_VOLUME, &mut vol_raw) };
    let mut clk_raw: *mut c_void = ptr::null_mut();
    let _ = unsafe { ac_get_service(client.as_raw(), &IID_IAUDIO_CLOCK, &mut clk_raw) };

    if is_out {
        let _ = unsafe { ac_start(client.as_raw()) };
    }

    WAVE_LOCK.lock();
    let st = unsafe { &mut *WAVE_STATE.get() };
    if !ensure_streams_locked(st) {
        WAVE_LOCK.unlock();
        unsafe {
            com_release(vol_raw);
            com_release(clk_raw);
        }
        return MMSYSERR_NOMEM;
    }
    let mut slot = MAX_STREAMS;
    let mut i = 0usize;
    while i < MAX_STREAMS {
        if !unsafe { (*st.streams.add(i)).in_use } {
            slot = i;
            break;
        }
        i += 1;
    }
    if slot == MAX_STREAMS {
        WAVE_LOCK.unlock();
        unsafe {
            com_release(vol_raw);
            com_release(clk_raw);
        }
        return MMSYSERR_ALLOCATED;
    }
    let dev_byte = if dev_id == WAVE_MAPPER || dev_id == 0xFFFF {
        0x3Fu8
    } else {
        (dev_id as u8) & 0x3F
    };
    let h = make_hwave(dev_byte, is_out, slot as u8);
    unsafe {
        *st.streams.add(slot) = WaveStream {
            in_use: true,
            is_out,
            dev_idx: dev_byte,
            paused: !is_out,
            handle: h,
            fmt,
            callback: cb,
            cb_inst,
            cb_flags: flags,
            volume: 0xFFFF_FFFF,
            frames_done: 0,
            bytes_done: 0,
            buf_frames,
            client: client.into_raw(),
            sub: sub.into_raw(),
            vol_iface: vol_raw,
            clock_iface: clk_raw,
        };
    }
    WAVE_LOCK.unlock();

    unsafe { *out_handle = h };
    let msg = if is_out { WOM_OPEN } else { WIM_OPEN };
    unsafe {
        DriverCallback(cb, (flags & CALLBACK_TYPEMASK) >> 16, h as *mut c_void, msg, cb_inst, 0, 0);
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
fn close_wave_common(handle: usize, is_out: bool) -> u32 {
    let Some(slot) = get_stream_slot(handle, is_out) else {
        return MMSYSERR_INVALHANDLE;
    };
    WAVE_LOCK.lock();
    let st = unsafe { &mut *WAVE_STATE.get() };
    let s = unsafe { &mut *st.streams.add(slot) };
    let client = s.client;
    let sub = s.sub;
    let vol = s.vol_iface;
    let clk = s.clock_iface;
    let cb = s.callback;
    let inst = s.cb_inst;
    let flags = s.cb_flags;
    s.in_use = false;
    s.client = ptr::null_mut();
    s.sub = ptr::null_mut();
    s.vol_iface = ptr::null_mut();
    s.clock_iface = ptr::null_mut();
    WAVE_LOCK.unlock();

    if !client.is_null() {
        let _ = unsafe { ac_stop(client) };
    }
    unsafe {
        com_release(clk);
        com_release(vol);
        com_release(sub);
        com_release(client);
    }
    let msg = if is_out { WOM_CLOSE } else { WIM_CLOSE };
    unsafe {
        DriverCallback(
            cb,
            (flags & CALLBACK_TYPEMASK) >> 16,
            handle as *mut c_void,
            msg,
            inst,
            0,
            0,
        );
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
fn prepare_hdr_common(handle: usize, is_out: bool, hdr_ptr: *mut WAVEHDR, size: u32) -> u32 {
    if get_stream_slot(handle, is_out).is_none() {
        return MMSYSERR_INVALHANDLE;
    }
    if hdr_ptr.is_null() || (size as usize) < size_of::<WAVEHDR>() {
        return MMSYSERR_INVALPARAM;
    }
    let mut hdr = unsafe { ptr::read_unaligned(hdr_ptr) };
    if hdr.lpData.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if (hdr.dwFlags & WHDR_PREPARED) != 0 {
        return MMSYSERR_NOERROR;
    }
    hdr.dwFlags |= WHDR_PREPARED;
    hdr.dwFlags &= !WHDR_DONE;
    unsafe { ptr::write_unaligned(hdr_ptr, hdr) };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
fn unprepare_hdr_common(handle: usize, is_out: bool, hdr_ptr: *mut WAVEHDR, size: u32) -> u32 {
    if get_stream_slot(handle, is_out).is_none() {
        return MMSYSERR_INVALHANDLE;
    }
    if hdr_ptr.is_null() || (size as usize) < size_of::<WAVEHDR>() {
        return MMSYSERR_INVALPARAM;
    }
    let mut hdr = unsafe { ptr::read_unaligned(hdr_ptr) };
    if (hdr.dwFlags & WHDR_INQUEUE) != 0 {
        return WAVERR_STILLPLAYING;
    }
    hdr.dwFlags &= !WHDR_PREPARED;
    unsafe { ptr::write_unaligned(hdr_ptr, hdr) };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
fn get_position_common(handle: usize, is_out: bool, mmt: *mut MMTIME, size: u32) -> u32 {
    let Some(slot) = get_stream_slot(handle, is_out) else {
        return MMSYSERR_INVALHANDLE;
    };
    if mmt.is_null() || (size as usize) < size_of::<MMTIME>() {
        return MMSYSERR_INVALPARAM;
    }
    WAVE_LOCK.lock();
    let st = unsafe { &*WAVE_STATE.get() };
    let s = unsafe { &*st.streams.add(slot) };
    let srate = s.fmt.nSamplesPerSec as u64;
    let align = s.fmt.nBlockAlign as u64;
    let mut frames = s.frames_done;
    let clk = unsafe { com_addref_opt(s.clock_iface) };
    WAVE_LOCK.unlock();

    if !clk.as_raw().is_null() && srate > 0 {
        let mut freq = 0u64;
        let mut pos = 0u64;
        if unsafe { clk_get_frequency(clk.as_raw(), &mut freq) } >= 0
            && freq > 0
            && unsafe { clk_get_position(clk.as_raw(), &mut pos, ptr::null_mut()) } >= 0
        {
            let q = pos.checked_div(freq).unwrap_or(0);
            let r = pos.checked_rem(freq).unwrap_or(0);
            frames = q
                .saturating_mul(srate)
                .saturating_add(r.saturating_mul(srate).checked_div(freq).unwrap_or(0));
        }
    }

    let mut out = unsafe { ptr::read_unaligned(mmt) };
    let val = match out.wType {
        TIME_SAMPLES => frames as u32,
        TIME_MS => {
            if srate > 0 {
                let q = frames.checked_div(srate).unwrap_or(0);
                let r = frames.checked_rem(srate).unwrap_or(0);
                q.saturating_mul(1000)
                    .saturating_add(r.saturating_mul(1000).checked_div(srate).unwrap_or(0))
                    as u32
            } else {
                0
            }
        }
        _ => {
            out.wType = TIME_BYTES;
            frames.saturating_mul(align) as u32
        }
    };
    let b = val.to_le_bytes();
    out.u[0] = b[0];
    out.u[1] = b[1];
    out.u[2] = b[2];
    out.u[3] = b[3];
    unsafe { ptr::write_unaligned(mmt, out) };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveOutOpen(
    out_h: *mut usize,
    dev_id: u32,
    fmt: *const WAVEFORMATEX,
    cb: usize,
    inst: usize,
    flags: u32,
) -> u32 {
    open_wave_common(true, out_h, dev_id, fmt, cb, inst, flags)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveOutClose(hwo: usize) -> u32 {
    close_wave_common(hwo, true)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveOutPrepareHeader(hwo: usize, hdr: *mut WAVEHDR, size: u32) -> u32 {
    prepare_hdr_common(hwo, true, hdr, size)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveOutUnprepareHeader(
    hwo: usize,
    hdr: *mut WAVEHDR,
    size: u32,
) -> u32 {
    unprepare_hdr_common(hwo, true, hdr, size)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveOutWrite(hwo: usize, hdr_ptr: *mut WAVEHDR, size: u32) -> u32 {
    let Some(slot) = get_stream_slot(hwo, true) else {
        return MMSYSERR_INVALHANDLE;
    };
    if hdr_ptr.is_null() || (size as usize) < size_of::<WAVEHDR>() {
        return MMSYSERR_INVALPARAM;
    }
    let mut hdr = unsafe { ptr::read_unaligned(hdr_ptr) };
    if (hdr.dwFlags & WHDR_PREPARED) == 0 {
        return WAVERR_UNPREPARED;
    }
    if hdr.lpData.is_null() {
        return MMSYSERR_INVALPARAM;
    }

    WAVE_LOCK.lock();
    let st = unsafe { &*WAVE_STATE.get() };
    let s = unsafe { &*st.streams.add(slot) };
    let client = unsafe { com_addref_opt(s.client) };
    let render = unsafe { com_addref_opt(s.sub) };
    let buf_frames = s.buf_frames;
    let block_align = s.fmt.nBlockAlign as u32;
    let cb = s.callback;
    let inst = s.cb_inst;
    let flags = s.cb_flags;
    WAVE_LOCK.unlock();

    if block_align == 0 || client.as_raw().is_null() || render.as_raw().is_null() {
        return MMSYSERR_ERROR;
    }
    let total_frames = hdr.dwBufferLength / block_align;
    let mut written = 0u32;
    let mut retries = 0u32;
    while written < total_frames && retries < 200 {
        let mut padding = 0u32;
        if unsafe { ac_get_current_padding(client.as_raw(), &mut padding) } < 0 {
            break;
        }
        let avail = buf_frames.saturating_sub(padding);
        if avail == 0 {
            unsafe { Sleep(5) };
            retries += 1;
            continue;
        }
        let chunk = (total_frames - written).min(avail);
        let mut dst: *mut u8 = ptr::null_mut();
        if unsafe { arc_get_buffer(render.as_raw(), chunk, &mut dst) } < 0 || dst.is_null() {
            break;
        }
        let byte_off = (written as usize) * (block_align as usize);
        let byte_len = (chunk as usize) * (block_align as usize);
        unsafe {
            copy_bytes(dst, hdr.lpData.add(byte_off), byte_len);
            let _ = arc_release_buffer(render.as_raw(), chunk, 0);
        }
        written += chunk;
        retries = 0;
    }

    WAVE_LOCK.lock();
    let st = unsafe { &mut *WAVE_STATE.get() };
    if !st.streams.is_null() && unsafe { (*st.streams.add(slot)).in_use && (*st.streams.add(slot)).handle == hwo } {
        let s = unsafe { &mut *st.streams.add(slot) };
        s.frames_done = s.frames_done.wrapping_add(written as u64);
        s.bytes_done = s.bytes_done.wrapping_add((written as u64) * (block_align as u64));
    }
    WAVE_LOCK.unlock();

    hdr.dwFlags &= !WHDR_INQUEUE;
    hdr.dwFlags |= WHDR_DONE;
    unsafe { ptr::write_unaligned(hdr_ptr, hdr) };
    unsafe {
        DriverCallback(
            cb,
            (flags & CALLBACK_TYPEMASK) >> 16,
            hwo as *mut c_void,
            WOM_DONE,
            inst,
            hdr_ptr as usize,
            0,
        );
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveOutBreakLoop(hwo: usize) -> u32 {
    if get_stream_slot(hwo, true).is_none() {
        MMSYSERR_INVALHANDLE
    } else {
        MMSYSERR_NOERROR
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveOutPause(hwo: usize) -> u32 {
    let Some(slot) = get_stream_slot(hwo, true) else {
        return MMSYSERR_INVALHANDLE;
    };
    WAVE_LOCK.lock();
    let s = unsafe { &mut *(*WAVE_STATE.get()).streams.add(slot) };
    s.paused = true;
    let client = unsafe { com_addref_opt(s.client) };
    WAVE_LOCK.unlock();
    if !client.as_raw().is_null() {
        let _ = unsafe { ac_stop(client.as_raw()) };
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveOutRestart(hwo: usize) -> u32 {
    let Some(slot) = get_stream_slot(hwo, true) else {
        return MMSYSERR_INVALHANDLE;
    };
    WAVE_LOCK.lock();
    let s = unsafe { &mut *(*WAVE_STATE.get()).streams.add(slot) };
    s.paused = false;
    let client = unsafe { com_addref_opt(s.client) };
    WAVE_LOCK.unlock();
    if !client.as_raw().is_null() {
        let _ = unsafe { ac_start(client.as_raw()) };
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveOutReset(hwo: usize) -> u32 {
    let Some(slot) = get_stream_slot(hwo, true) else {
        return MMSYSERR_INVALHANDLE;
    };
    WAVE_LOCK.lock();
    let s = unsafe { &mut *(*WAVE_STATE.get()).streams.add(slot) };
    s.frames_done = 0;
    s.bytes_done = 0;
    let client = unsafe { com_addref_opt(s.client) };
    WAVE_LOCK.unlock();
    if !client.as_raw().is_null() {
        let _ = unsafe { ac_stop(client.as_raw()) };
        let _ = unsafe { ac_reset(client.as_raw()) };
        let _ = unsafe { ac_start(client.as_raw()) };
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveOutGetPosition(hwo: usize, mmt: *mut MMTIME, size: u32) -> u32 {
    get_position_common(hwo, true, mmt, size)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveOutGetPitch(hwo: usize, _out: *mut u32) -> u32 {
    if get_stream_slot(hwo, true).is_none() {
        MMSYSERR_INVALHANDLE
    } else {
        MMSYSERR_NOTSUPPORTED
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveOutSetPitch(hwo: usize, _val: u32) -> u32 {
    if get_stream_slot(hwo, true).is_none() {
        MMSYSERR_INVALHANDLE
    } else {
        MMSYSERR_NOTSUPPORTED
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveOutGetPlaybackRate(hwo: usize, _out: *mut u32) -> u32 {
    if get_stream_slot(hwo, true).is_none() {
        MMSYSERR_INVALHANDLE
    } else {
        MMSYSERR_NOTSUPPORTED
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveOutSetPlaybackRate(hwo: usize, _val: u32) -> u32 {
    if get_stream_slot(hwo, true).is_none() {
        MMSYSERR_INVALHANDLE
    } else {
        MMSYSERR_NOTSUPPORTED
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveOutGetVolume(hwo: usize, out: *mut u32) -> u32 {
    if out.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if let Some(slot) = get_stream_slot(hwo, true) {
        WAVE_LOCK.lock();
        let s = unsafe { &*(*WAVE_STATE.get()).streams.add(slot) };
        let vol_if = unsafe { com_addref_opt(s.vol_iface) };
        let cached = s.volume;
        WAVE_LOCK.unlock();
        if !vol_if.as_raw().is_null() {
            let mut lvl = 1.0f32;
            if unsafe { sav_get_master_volume(vol_if.as_raw(), &mut lvl) } >= 0 {
                let w = f32_to_volume_word(lvl) as u32;
                unsafe { *out = w | (w << 16) };
                return MMSYSERR_NOERROR;
            }
        }
        unsafe { *out = cached };
        return MMSYSERR_NOERROR;
    }
    if !ensure_devices() {
        return MMSYSERR_NODRIVER;
    }
    WAVE_LOCK.lock();
    let st = unsafe { &*WAVE_STATE.get() };
    let idx = if hwo == WAVE_MAPPER as usize || hwo == 0xFFFF {
        if st.out_count > 0 { Some(0) } else { None }
    } else if hwo < st.out_count {
        Some(hwo)
    } else {
        None
    };
    let Some(i) = idx else {
        WAVE_LOCK.unlock();
        return MMSYSERR_BADDEVICEID;
    };
    unsafe { *out = (*st.out_devs.add(i)).volume };
    WAVE_LOCK.unlock();
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveOutSetVolume(hwo: usize, vol: u32) -> u32 {
    let avg = (((vol & 0xFFFF) + ((vol >> 16) & 0xFFFF)) / 2) as u16;
    if let Some(slot) = get_stream_slot(hwo, true) {
        WAVE_LOCK.lock();
        let s = unsafe { &mut *(*WAVE_STATE.get()).streams.add(slot) };
        s.volume = vol;
        let vol_if = unsafe { com_addref_opt(s.vol_iface) };
        WAVE_LOCK.unlock();
        if !vol_if.as_raw().is_null() {
            let _ = unsafe { sav_set_master_volume(vol_if.as_raw(), volume_word_to_f32(avg), ptr::null()) };
        }
        return MMSYSERR_NOERROR;
    }
    if !ensure_devices() {
        return MMSYSERR_NODRIVER;
    }
    WAVE_LOCK.lock();
    let st = unsafe { &mut *WAVE_STATE.get() };
    let idx = if hwo == WAVE_MAPPER as usize || hwo == 0xFFFF {
        if st.out_count > 0 { Some(0) } else { None }
    } else if hwo < st.out_count {
        Some(hwo)
    } else {
        None
    };
    let Some(i) = idx else {
        WAVE_LOCK.unlock();
        return MMSYSERR_BADDEVICEID;
    };
    unsafe { (*st.out_devs.add(i)).volume = vol };
    WAVE_LOCK.unlock();
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveOutGetID(hwo: usize, out_id: *mut u32) -> u32 {
    if out_id.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    let Some((dev, is_out, _)) = decompose_hwave(hwo) else {
        return MMSYSERR_INVALHANDLE;
    };
    if !is_out || get_stream_slot(hwo, true).is_none() {
        return MMSYSERR_INVALHANDLE;
    }
    unsafe { *out_id = if dev == 0x3F { WAVE_MAPPER } else { dev as u32 } };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveOutMessage(
    _hwo: usize,
    _msg: u32,
    _p1: usize,
    _p2: usize,
) -> u32 {
    MMSYSERR_NOTSUPPORTED
}

// ---------------------------------------------------------------------------
// waveIn*
// ---------------------------------------------------------------------------

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveInGetNumDevs() -> u32 {
    if !ensure_devices() {
        return 0;
    }
    WAVE_LOCK.lock();
    let n = unsafe { (*WAVE_STATE.get()).in_count as u32 };
    WAVE_LOCK.unlock();
    n
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveInGetDevCapsW(
    dev_id: usize,
    caps: *mut WAVEINCAPSW,
    size: u32,
) -> u32 {
    if !ensure_devices() {
        return MMSYSERR_NODRIVER;
    }
    if caps.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if size == 0 {
        return MMSYSERR_NOERROR;
    }
    let mut local = unsafe { core::mem::zeroed::<WAVEINCAPSW>() };
    local.wMid = 0xFF;
    local.wPid = 0xFF;
    local.vDriverVersion = 0x0001_0001;
    local.dwFormats = STANDARD_FORMATS;
    local.wChannels = 2;

    let mut pname = [0u16; MAXPNAMELEN];
    if dev_id == WAVE_MAPPER as usize || dev_id == 0xFFFF {
        unsafe { copy_ascii_to_wstr(pname.as_mut_ptr(), MAXPNAMELEN, b"Sound Mapper") };
    } else {
        WAVE_LOCK.lock();
        let st = unsafe { &*WAVE_STATE.get() };
        let idx = if dev_id < st.in_count {
            Some(dev_id)
        } else {
            decompose_hwave(dev_id).and_then(|(d, is_out, _)| {
                if !is_out && (d as usize) < st.in_count {
                    Some(d as usize)
                } else {
                    None
                }
            })
        };
        let Some(i) = idx else {
            WAVE_LOCK.unlock();
            return MMSYSERR_BADDEVICEID;
        };
        unsafe { copy_wstr_trunc(pname.as_mut_ptr(), MAXPNAMELEN, (*st.in_devs.add(i)).name_w.as_ptr()) };
        WAVE_LOCK.unlock();
    }
    local.szPname = pname;
    let copy_len = (size as usize).min(size_of::<WAVEINCAPSW>());
    unsafe { copy_bytes(caps as *mut u8, &local as *const WAVEINCAPSW as *const u8, copy_len) };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveInGetDevCapsA(
    dev_id: usize,
    caps: *mut WAVEINCAPSA,
    size: u32,
) -> u32 {
    if caps.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    let mut w = unsafe { core::mem::zeroed::<WAVEINCAPSW>() };
    let ret = unsafe { waveInGetDevCapsW(dev_id, &mut w, size_of::<WAVEINCAPSW>() as u32) };
    if ret != MMSYSERR_NOERROR {
        return ret;
    }
    let mut a = unsafe { core::mem::zeroed::<WAVEINCAPSA>() };
    a.wMid = w.wMid;
    a.wPid = w.wPid;
    a.vDriverVersion = w.vDriverVersion;
    a.dwFormats = w.dwFormats;
    a.wChannels = w.wChannels;
    a.wReserved1 = w.wReserved1;
    let w_name = w.szPname;
    unsafe {
        WideCharToMultiByte(
            CP_ACP,
            0,
            w_name.as_ptr(),
            -1,
            a.szPname.as_mut_ptr(),
            MAXPNAMELEN as i32,
            ptr::null(),
            ptr::null_mut(),
        );
    }
    let copy_len = (size as usize).min(size_of::<WAVEINCAPSA>());
    unsafe { copy_bytes(caps as *mut u8, &a as *const WAVEINCAPSA as *const u8, copy_len) };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveInOpen(
    out_h: *mut usize,
    dev_id: u32,
    fmt: *const WAVEFORMATEX,
    cb: usize,
    inst: usize,
    flags: u32,
) -> u32 {
    open_wave_common(false, out_h, dev_id, fmt, cb, inst, flags)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveInClose(hwi: usize) -> u32 {
    close_wave_common(hwi, false)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveInPrepareHeader(hwi: usize, hdr: *mut WAVEHDR, size: u32) -> u32 {
    prepare_hdr_common(hwi, false, hdr, size)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveInUnprepareHeader(
    hwi: usize,
    hdr: *mut WAVEHDR,
    size: u32,
) -> u32 {
    unprepare_hdr_common(hwi, false, hdr, size)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveInAddBuffer(hwi: usize, hdr_ptr: *mut WAVEHDR, size: u32) -> u32 {
    let Some(slot) = get_stream_slot(hwi, false) else {
        return MMSYSERR_INVALHANDLE;
    };
    if hdr_ptr.is_null() || (size as usize) < size_of::<WAVEHDR>() {
        return MMSYSERR_INVALPARAM;
    }
    let mut hdr = unsafe { ptr::read_unaligned(hdr_ptr) };
    if (hdr.dwFlags & WHDR_PREPARED) == 0 {
        return WAVERR_UNPREPARED;
    }
    if hdr.lpData.is_null() {
        return MMSYSERR_INVALPARAM;
    }

    WAVE_LOCK.lock();
    let s = unsafe { &*(*WAVE_STATE.get()).streams.add(slot) };
    let cap = unsafe { com_addref_opt(s.sub) };
    let align = s.fmt.nBlockAlign as u32;
    let cb = s.callback;
    let inst = s.cb_inst;
    let flags = s.cb_flags;
    WAVE_LOCK.unlock();

    let mut recorded = 0u32;
    if align > 0 && !cap.as_raw().is_null() {
        let mut data: *mut u8 = ptr::null_mut();
        let mut frames = 0u32;
        let mut cflags = 0u32;
        if unsafe { acc_get_buffer(cap.as_raw(), &mut data, &mut frames, &mut cflags, ptr::null_mut(), ptr::null_mut()) }
            >= 0
            && frames > 0
        {
            let max_frames = hdr.dwBufferLength / align;
            let take = frames.min(max_frames);
            let bytes = (take as usize) * (align as usize);
            if (cflags & AUDCLNT_BUFFERFLAGS_SILENT) != 0 || data.is_null() {
                unsafe { crate::zero_bytes(hdr.lpData, bytes) };
            } else {
                unsafe { copy_bytes(hdr.lpData, data, bytes) };
            }
            let _ = unsafe { acc_release_buffer(cap.as_raw(), frames) };
            recorded = bytes as u32;
        }
    }
    hdr.dwBytesRecorded = recorded;
    hdr.dwFlags &= !WHDR_INQUEUE;
    hdr.dwFlags |= WHDR_DONE;
    unsafe { ptr::write_unaligned(hdr_ptr, hdr) };

    WAVE_LOCK.lock();
    let st = unsafe { &mut *WAVE_STATE.get() };
    if !st.streams.is_null() && unsafe { (*st.streams.add(slot)).in_use && (*st.streams.add(slot)).handle == hwi } {
        let s = unsafe { &mut *st.streams.add(slot) };
        if align > 0 {
            s.frames_done = s.frames_done.wrapping_add((recorded / align) as u64);
        }
        s.bytes_done = s.bytes_done.wrapping_add(recorded as u64);
    }
    WAVE_LOCK.unlock();

    unsafe {
        DriverCallback(
            cb,
            (flags & CALLBACK_TYPEMASK) >> 16,
            hwi as *mut c_void,
            WIM_DATA,
            inst,
            hdr_ptr as usize,
            0,
        );
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveInStart(hwi: usize) -> u32 {
    let Some(slot) = get_stream_slot(hwi, false) else {
        return MMSYSERR_INVALHANDLE;
    };
    WAVE_LOCK.lock();
    let s = unsafe { &mut *(*WAVE_STATE.get()).streams.add(slot) };
    s.paused = false;
    let client = unsafe { com_addref_opt(s.client) };
    WAVE_LOCK.unlock();
    if !client.as_raw().is_null() {
        let _ = unsafe { ac_start(client.as_raw()) };
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveInStop(hwi: usize) -> u32 {
    let Some(slot) = get_stream_slot(hwi, false) else {
        return MMSYSERR_INVALHANDLE;
    };
    WAVE_LOCK.lock();
    let s = unsafe { &mut *(*WAVE_STATE.get()).streams.add(slot) };
    s.paused = true;
    let client = unsafe { com_addref_opt(s.client) };
    WAVE_LOCK.unlock();
    if !client.as_raw().is_null() {
        let _ = unsafe { ac_stop(client.as_raw()) };
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveInReset(hwi: usize) -> u32 {
    let Some(slot) = get_stream_slot(hwi, false) else {
        return MMSYSERR_INVALHANDLE;
    };
    WAVE_LOCK.lock();
    let s = unsafe { &mut *(*WAVE_STATE.get()).streams.add(slot) };
    s.paused = true;
    let client = unsafe { com_addref_opt(s.client) };
    WAVE_LOCK.unlock();
    if !client.as_raw().is_null() {
        let _ = unsafe { ac_stop(client.as_raw()) };
        let _ = unsafe { ac_reset(client.as_raw()) };
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveInGetPosition(hwi: usize, mmt: *mut MMTIME, size: u32) -> u32 {
    get_position_common(hwi, false, mmt, size)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn waveInGetID(hwi: usize, out_id: *mut u32) -> u32 {
    if out_id.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    let Some((dev, is_out, _)) = decompose_hwave(hwi) else {
        return MMSYSERR_INVALHANDLE;
    };
    if is_out || get_stream_slot(hwi, false).is_none() {
        return MMSYSERR_INVALHANDLE;
    }
    unsafe { *out_id = if dev == 0x3F { WAVE_MAPPER } else { dev as u32 } };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn waveInMessage(
    _hwi: usize,
    _msg: u32,
    _p1: usize,
    _p2: usize,
) -> u32 {
    MMSYSERR_NOTSUPPORTED
}

// ---------------------------------------------------------------------------
// mixer*
// ---------------------------------------------------------------------------

#[cfg(not(test))]
const MIXERLINE_LINEF_ACTIVE: u32 = 0x0000_0001;
#[cfg(not(test))]
const MIXERLINE_COMPONENTTYPE_DST_SPEAKERS: u32 = 4;
#[cfg(not(test))]
const MIXERLINE_COMPONENTTYPE_DST_WAVEIN: u32 = 7;
#[cfg(not(test))]
const MIXERCONTROL_CONTROLTYPE_VOLUME: u32 = 0x5003_0001;
#[cfg(not(test))]
const MIXERCONTROL_CONTROLTYPE_MUTE: u32 = 0x2001_0002;
#[cfg(not(test))]
const MIXERCONTROL_CONTROLF_UNIFORM: u32 = 0x0000_0001;
#[cfg(not(test))]
const CTRL_ID_VOLUME: u32 = 0;
#[cfg(not(test))]
const CTRL_ID_MUTE: u32 = 1;

#[cfg(not(test))]
fn resolve_mixer_dev(hmix: usize) -> Option<(bool, usize)> {
    WAVE_LOCK.lock();
    let st = unsafe { &*WAVE_STATE.get() };
    let total = st.out_count + st.in_count;
    let res = if !st.mixers.is_null() {
        let mut found = None;
        let mut i = 0usize;
        while i < MAX_MIXERS {
            let m = unsafe { &*st.mixers.add(i) };
            if m.in_use && m.handle == hmix {
                let id = m.dev_id as usize;
                if id < st.out_count {
                    found = Some((true, id));
                } else if id < total {
                    found = Some((false, id - st.out_count));
                }
                break;
            }
            i += 1;
        }
        found
    } else {
        None
    };
    let final_res = res.or_else(|| {
        if hmix < st.out_count {
            Some((true, hmix))
        } else if hmix < total {
            Some((false, hmix - st.out_count))
        } else {
            None
        }
    });
    WAVE_LOCK.unlock();
    final_res
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mixerGetNumDevs() -> u32 {
    if !ensure_devices() {
        return 0;
    }
    WAVE_LOCK.lock();
    let st = unsafe { &*WAVE_STATE.get() };
    let total = (st.out_count + st.in_count) as u32;
    WAVE_LOCK.unlock();
    total
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mixerGetDevCapsW(
    dev_id: usize,
    caps: *mut MIXERCAPSW,
    size: u32,
) -> u32 {
    if !ensure_devices() {
        return MMSYSERR_NODRIVER;
    }
    if caps.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if size == 0 {
        return MMSYSERR_NOERROR;
    }
    let Some((is_out, idx)) = resolve_mixer_dev(dev_id) else {
        return MMSYSERR_BADDEVICEID;
    };
    let mut local = unsafe { core::mem::zeroed::<MIXERCAPSW>() };
    local.wMid = 0xFF;
    local.wPid = 0xFF;
    local.vDriverVersion = 0x0001_0001;
    local.cDestinations = 1;
    WAVE_LOCK.lock();
    let st = unsafe { &*WAVE_STATE.get() };
    let ep = if is_out {
        unsafe { &*st.out_devs.add(idx) }
    } else {
        unsafe { &*st.in_devs.add(idx) }
    };
    let mut pname = [0u16; MAXPNAMELEN];
    unsafe { copy_wstr_trunc(pname.as_mut_ptr(), MAXPNAMELEN, ep.name_w.as_ptr()) };
    WAVE_LOCK.unlock();
    local.szPname = pname;
    let copy_len = (size as usize).min(size_of::<MIXERCAPSW>());
    unsafe { copy_bytes(caps as *mut u8, &local as *const MIXERCAPSW as *const u8, copy_len) };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mixerGetDevCapsA(
    dev_id: usize,
    caps: *mut MIXERCAPSA,
    size: u32,
) -> u32 {
    if caps.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    let mut w = unsafe { core::mem::zeroed::<MIXERCAPSW>() };
    let ret = unsafe { mixerGetDevCapsW(dev_id, &mut w, size_of::<MIXERCAPSW>() as u32) };
    if ret != MMSYSERR_NOERROR {
        return ret;
    }
    let mut a = unsafe { core::mem::zeroed::<MIXERCAPSA>() };
    a.wMid = w.wMid;
    a.wPid = w.wPid;
    a.vDriverVersion = w.vDriverVersion;
    a.fdwSupport = w.fdwSupport;
    a.cDestinations = w.cDestinations;
    let w_name = w.szPname;
    unsafe {
        WideCharToMultiByte(
            CP_ACP,
            0,
            w_name.as_ptr(),
            -1,
            a.szPname.as_mut_ptr(),
            MAXPNAMELEN as i32,
            ptr::null(),
            ptr::null_mut(),
        );
    }
    let copy_len = (size as usize).min(size_of::<MIXERCAPSA>());
    unsafe { copy_bytes(caps as *mut u8, &a as *const MIXERCAPSA as *const u8, copy_len) };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mixerOpen(
    out_h: *mut usize,
    dev_id: u32,
    _cb: usize,
    _inst: usize,
    flags: u32,
) -> u32 {
    if out_h.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if (flags & CALLBACK_TYPEMASK) == 0x0003_0000 {
        return MMSYSERR_INVALFLAG;
    }
    if !ensure_devices() {
        return MMSYSERR_NODRIVER;
    }
    WAVE_LOCK.lock();
    let st = unsafe { &mut *WAVE_STATE.get() };
    let total = st.out_count + st.in_count;
    if (dev_id as usize) >= total {
        WAVE_LOCK.unlock();
        return MMSYSERR_BADDEVICEID;
    }
    if st.mixers.is_null() {
        st.mixers =
            unsafe { heap_alloc_zero(MAX_MIXERS * size_of::<MixerHandle>()) as *mut MixerHandle };
        if st.mixers.is_null() {
            WAVE_LOCK.unlock();
            return MMSYSERR_NOMEM;
        }
    }
    let mut i = 0usize;
    while i < MAX_MIXERS {
        let m = unsafe { &mut *st.mixers.add(i) };
        if !m.in_use {
            let h = 0xC000usize | i;
            m.in_use = true;
            m.dev_id = dev_id;
            m.handle = h;
            WAVE_LOCK.unlock();
            unsafe { *out_h = h };
            return MMSYSERR_NOERROR;
        }
        i += 1;
    }
    WAVE_LOCK.unlock();
    MMSYSERR_ALLOCATED
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mixerClose(hmix: usize) -> u32 {
    WAVE_LOCK.lock();
    let st = unsafe { &mut *WAVE_STATE.get() };
    if !st.mixers.is_null() {
        let mut i = 0usize;
        while i < MAX_MIXERS {
            let m = unsafe { &mut *st.mixers.add(i) };
            if m.in_use && m.handle == hmix {
                m.in_use = false;
                WAVE_LOCK.unlock();
                return MMSYSERR_NOERROR;
            }
            i += 1;
        }
    }
    WAVE_LOCK.unlock();
    MMSYSERR_INVALHANDLE
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mixerGetID(hmix: usize, out_id: *mut u32, _flags: u32) -> u32 {
    if out_id.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if !ensure_devices() {
        return MMSYSERR_NODRIVER;
    }
    let Some((is_out, idx)) = resolve_mixer_dev(hmix) else {
        return MMSYSERR_BADDEVICEID;
    };
    WAVE_LOCK.lock();
    let base = if is_out {
        0
    } else {
        unsafe { (*WAVE_STATE.get()).out_count }
    };
    WAVE_LOCK.unlock();
    unsafe { *out_id = (base + idx) as u32 };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mixerGetLineInfoW(
    hmix: usize,
    mli: *mut MIXERLINEW,
    _flags: u32,
) -> u32 {
    if mli.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if !ensure_devices() {
        return MMSYSERR_NODRIVER;
    }
    let Some((is_out, idx)) = resolve_mixer_dev(hmix) else {
        return MMSYSERR_BADDEVICEID;
    };
    let mut line = unsafe { ptr::read_unaligned(mli) };
    if (line.cbStruct as usize) < size_of::<MIXERLINEW>() {
        return MMSYSERR_INVALPARAM;
    }
    line.dwDestination = 0;
    line.dwSource = 0;
    line.dwLineID = 0xFFFF_0000;
    line.fdwLine = MIXERLINE_LINEF_ACTIVE;
    line.dwComponentType = if is_out {
        MIXERLINE_COMPONENTTYPE_DST_SPEAKERS
    } else {
        MIXERLINE_COMPONENTTYPE_DST_WAVEIN
    };
    line.cChannels = 2;
    line.cConnections = 0;
    line.cControls = 2;
    let mut short_w = [0u16; 16];
    let mut long_w = [0u16; 64];
    let mut tpname = [0u16; MAXPNAMELEN];
    unsafe {
        copy_ascii_to_wstr(short_w.as_mut_ptr(), 16, b"Master");
        copy_ascii_to_wstr(long_w.as_mut_ptr(), 64, b"Master Volume");
    }
    line.szShortName = short_w;
    line.szName = long_w;
    WAVE_LOCK.lock();
    let st = unsafe { &*WAVE_STATE.get() };
    let ep = if is_out {
        unsafe { &*st.out_devs.add(idx) }
    } else {
        unsafe { &*st.in_devs.add(idx) }
    };
    line.target.dwType = if is_out { 1 } else { 2 };
    line.target.dwDeviceID = idx as u32;
    line.target.wMid = 0xFF;
    line.target.wPid = 0xFF;
    line.target.vDriverVersion = 0x0001_0001;
    unsafe { copy_wstr_trunc(tpname.as_mut_ptr(), MAXPNAMELEN, ep.name_w.as_ptr()) };
    WAVE_LOCK.unlock();
    line.target.szPname = tpname;
    unsafe { ptr::write_unaligned(mli, line) };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mixerGetLineInfoA(
    hmix: usize,
    mli: *mut MIXERLINEA,
    flags: u32,
) -> u32 {
    if mli.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    let mut a = unsafe { ptr::read_unaligned(mli) };
    if (a.cbStruct as usize) < size_of::<MIXERLINEA>() {
        return MMSYSERR_INVALPARAM;
    }
    let mut w = unsafe { core::mem::zeroed::<MIXERLINEW>() };
    w.cbStruct = size_of::<MIXERLINEW>() as u32;
    let ret = unsafe { mixerGetLineInfoW(hmix, &mut w, flags) };
    if ret != MMSYSERR_NOERROR {
        return ret;
    }
    a.dwDestination = w.dwDestination;
    a.dwSource = w.dwSource;
    a.dwLineID = w.dwLineID;
    a.fdwLine = w.fdwLine;
    a.dwUser = w.dwUser;
    a.dwComponentType = w.dwComponentType;
    a.cChannels = w.cChannels;
    a.cConnections = w.cConnections;
    a.cControls = w.cControls;
    a.target.dwType = w.target.dwType;
    a.target.dwDeviceID = w.target.dwDeviceID;
    a.target.wMid = w.target.wMid;
    a.target.wPid = w.target.wPid;
    a.target.vDriverVersion = w.target.vDriverVersion;
    let ws = w.szShortName;
    let wl = w.szName;
    let wt = w.target.szPname;
    unsafe {
        WideCharToMultiByte(CP_ACP, 0, ws.as_ptr(), -1, a.szShortName.as_mut_ptr(), 16, ptr::null(), ptr::null_mut());
        WideCharToMultiByte(CP_ACP, 0, wl.as_ptr(), -1, a.szName.as_mut_ptr(), 64, ptr::null(), ptr::null_mut());
        WideCharToMultiByte(CP_ACP, 0, wt.as_ptr(), -1, a.target.szPname.as_mut_ptr(), MAXPNAMELEN as i32, ptr::null(), ptr::null_mut());
        ptr::write_unaligned(mli, a);
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
fn fill_control_w(id: u32) -> Option<MIXERCONTROLW> {
    let mut c = unsafe { core::mem::zeroed::<MIXERCONTROLW>() };
    c.cbStruct = size_of::<MIXERCONTROLW>() as u32;
    c.dwControlID = id;
    c.fdwControl = MIXERCONTROL_CONTROLF_UNIFORM;
    let mut short_w = [0u16; 16];
    let mut long_w = [0u16; 64];
    if id == CTRL_ID_VOLUME {
        c.dwControlType = MIXERCONTROL_CONTROLTYPE_VOLUME;
        unsafe {
            copy_ascii_to_wstr(short_w.as_mut_ptr(), 16, b"Vol");
            copy_ascii_to_wstr(long_w.as_mut_ptr(), 64, b"Volume");
        }
        c.szShortName = short_w;
        c.szName = long_w;
        c.bounds[0] = 0;
        c.bounds[1] = 0xFFFF;
        c.metrics[0] = 192;
        Some(c)
    } else if id == CTRL_ID_MUTE {
        c.dwControlType = MIXERCONTROL_CONTROLTYPE_MUTE;
        unsafe {
            copy_ascii_to_wstr(short_w.as_mut_ptr(), 16, b"Mute");
            copy_ascii_to_wstr(long_w.as_mut_ptr(), 64, b"Mute");
        }
        c.szShortName = short_w;
        c.szName = long_w;
        c.bounds[0] = 0;
        c.bounds[1] = 1;
        Some(c)
    } else {
        None
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mixerGetLineControlsW(
    hmix: usize,
    mlc: *mut MIXERLINECONTROLSW,
    flags: u32,
) -> u32 {
    if mlc.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if resolve_mixer_dev(hmix).is_none() {
        return MMSYSERR_BADDEVICEID;
    }
    let req = unsafe { ptr::read_unaligned(mlc) };
    if req.pamxctrl.is_null() || (req.cbmxctrl as usize) < size_of::<MIXERCONTROLW>() {
        return MMSYSERR_INVALPARAM;
    }
    match flags & 0x0F {
        0 => {
            if req.cControls >= 1 {
                if let Some(c0) = fill_control_w(CTRL_ID_VOLUME) {
                    unsafe { ptr::write_unaligned(req.pamxctrl, c0) };
                }
            }
            if req.cControls >= 2 {
                if let Some(c1) = fill_control_w(CTRL_ID_MUTE) {
                    unsafe { ptr::write_unaligned(req.pamxctrl.add(1), c1) };
                }
            }
            MMSYSERR_NOERROR
        }
        1 => match fill_control_w(req.id_or_type) {
            Some(c) => {
                unsafe { ptr::write_unaligned(req.pamxctrl, c) };
                MMSYSERR_NOERROR
            }
            None => MIXERR_INVALCONTROL,
        },
        2 => {
            let id = match req.id_or_type {
                MIXERCONTROL_CONTROLTYPE_VOLUME => CTRL_ID_VOLUME,
                MIXERCONTROL_CONTROLTYPE_MUTE => CTRL_ID_MUTE,
                _ => return MIXERR_INVALCONTROL,
            };
            if let Some(c) = fill_control_w(id) {
                unsafe { ptr::write_unaligned(req.pamxctrl, c) };
            }
            MMSYSERR_NOERROR
        }
        _ => MIXERR_INVALLINE,
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mixerGetLineControlsA(
    hmix: usize,
    mlc: *mut MIXERLINECONTROLSA,
    flags: u32,
) -> u32 {
    if mlc.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    let req = unsafe { ptr::read_unaligned(mlc) };
    if req.pamxctrl.is_null() || (req.cbmxctrl as usize) < size_of::<MIXERCONTROLA>() || req.cControls == 0 {
        return MMSYSERR_INVALPARAM;
    }
    let cnt = req.cControls.min(2) as usize;
    let mut w_ctrls = [unsafe { core::mem::zeroed::<MIXERCONTROLW>() }; 2];
    let mut w_req = MIXERLINECONTROLSW {
        cbStruct: size_of::<MIXERLINECONTROLSW>() as u32,
        dwLineID: req.dwLineID,
        id_or_type: req.id_or_type,
        cControls: cnt as u32,
        cbmxctrl: size_of::<MIXERCONTROLW>() as u32,
        pamxctrl: w_ctrls.as_mut_ptr(),
    };
    let ret = unsafe { mixerGetLineControlsW(hmix, &mut w_req, flags) };
    if ret != MMSYSERR_NOERROR {
        return ret;
    }
    let mut i = 0usize;
    while i < cnt {
        let w = w_ctrls[i];
        let mut a = unsafe { core::mem::zeroed::<MIXERCONTROLA>() };
        a.cbStruct = size_of::<MIXERCONTROLA>() as u32;
        a.dwControlID = w.dwControlID;
        a.dwControlType = w.dwControlType;
        a.fdwControl = w.fdwControl;
        a.cMultipleItems = w.cMultipleItems;
        a.bounds = w.bounds;
        a.metrics = w.metrics;
        let ws = w.szShortName;
        let wl = w.szName;
        unsafe {
            WideCharToMultiByte(CP_ACP, 0, ws.as_ptr(), -1, a.szShortName.as_mut_ptr(), 16, ptr::null(), ptr::null_mut());
            WideCharToMultiByte(CP_ACP, 0, wl.as_ptr(), -1, a.szName.as_mut_ptr(), 64, ptr::null(), ptr::null_mut());
            ptr::write_unaligned(req.pamxctrl.add(i), a);
        }
        i += 1;
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mixerGetControlDetailsW(
    hmix: usize,
    mcd: *mut MIXERCONTROLDETAILS,
    _flags: u32,
) -> u32 {
    if mcd.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    let Some((is_out, idx)) = resolve_mixer_dev(hmix) else {
        return MMSYSERR_BADDEVICEID;
    };
    let d = unsafe { ptr::read_unaligned(mcd) };
    if d.paDetails.is_null() || d.cbDetails < 4 {
        return MMSYSERR_INVALPARAM;
    }
    WAVE_LOCK.lock();
    let st = unsafe { &*WAVE_STATE.get() };
    let ep = if is_out {
        unsafe { &*st.out_devs.add(idx) }
    } else {
        unsafe { &*st.in_devs.add(idx) }
    };
    let val = if d.dwControlID == CTRL_ID_VOLUME {
        ep.volume & 0xFFFF
    } else if d.dwControlID == CTRL_ID_MUTE {
        ep.mute as u32
    } else {
        WAVE_LOCK.unlock();
        return MIXERR_INVALCONTROL;
    };
    WAVE_LOCK.unlock();
    unsafe { ptr::write_unaligned(d.paDetails as *mut u32, val) };
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mixerGetControlDetailsA(
    hmix: usize,
    mcd: *mut MIXERCONTROLDETAILS,
    flags: u32,
) -> u32 {
    unsafe { mixerGetControlDetailsW(hmix, mcd, flags) }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn mixerSetControlDetails(
    hmix: usize,
    mcd: *mut MIXERCONTROLDETAILS,
    _flags: u32,
) -> u32 {
    if mcd.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    let Some((is_out, idx)) = resolve_mixer_dev(hmix) else {
        return MMSYSERR_BADDEVICEID;
    };
    let d = unsafe { ptr::read_unaligned(mcd) };
    if d.paDetails.is_null() || d.cbDetails < 4 {
        return MMSYSERR_INVALPARAM;
    }
    let val = unsafe { ptr::read_unaligned(d.paDetails as *const u32) };
    WAVE_LOCK.lock();
    let st = unsafe { &mut *WAVE_STATE.get() };
    let ep = if is_out {
        unsafe { &mut *st.out_devs.add(idx) }
    } else {
        unsafe { &mut *st.in_devs.add(idx) }
    };
    let mut vol_opt = None;
    let mut mute_opt = None;
    if d.dwControlID == CTRL_ID_VOLUME {
        let clamped = val.min(0xFFFF);
        ep.volume = clamped | (clamped << 16);
        vol_opt = Some(clamped as u16);
    } else if d.dwControlID == CTRL_ID_MUTE {
        ep.mute = if val != 0 { 1 } else { 0 };
        mute_opt = Some(ep.mute);
    } else {
        WAVE_LOCK.unlock();
        return MIXERR_INVALCONTROL;
    }
    // Apply to any open stream on the same device.
    let mut live_vol = ComPtr(ptr::null_mut());
    if !st.streams.is_null() {
        let mut i = 0usize;
        while i < MAX_STREAMS {
            let s = unsafe { &mut *st.streams.add(i) };
            if s.in_use && s.is_out == is_out && (s.dev_idx as usize == idx || s.dev_idx == 0x3F) {
                if !s.vol_iface.is_null() {
                    live_vol = unsafe { com_addref_opt(s.vol_iface) };
                    break;
                }
            }
            i += 1;
        }
    }
    WAVE_LOCK.unlock();
    if !live_vol.as_raw().is_null() {
        if let Some(v) = vol_opt {
            let _ = unsafe { sav_set_master_volume(live_vol.as_raw(), volume_word_to_f32(v), ptr::null()) };
        }
        if let Some(m) = mute_opt {
            let _ = unsafe { sav_set_mute(live_vol.as_raw(), m, ptr::null()) };
        }
    }
    MMSYSERR_NOERROR
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "system" fn mixerMessage(_hmix: usize, _msg: u32, _p1: usize, _p2: usize) -> u32 {
    MMSYSERR_NOTSUPPORTED
}

// ---------------------------------------------------------------------------
// PlaySound{A,W} and sndPlaySound{A,W}
// ---------------------------------------------------------------------------

#[cfg(not(test))]
const SND_ASYNC: u32 = 0x0001;
#[cfg(not(test))]
const SND_NODEFAULT: u32 = 0x0002;
#[cfg(not(test))]
const SND_MEMORY: u32 = 0x0004;
#[cfg(not(test))]
const SND_LOOP: u32 = 0x0008;
#[cfg(not(test))]
const SND_NOSTOP: u32 = 0x0010;
#[cfg(not(test))]
const SND_ALIAS: u32 = 0x0001_0000;
#[cfg(not(test))]
const SND_ALIAS_ID: u32 = 0x0011_0000;
#[cfg(not(test))]
const SND_FILENAME: u32 = 0x0002_0000;
#[cfg(not(test))]
const SND_RESOURCE: u32 = 0x0004_0004;

#[cfg(not(test))]
static PS_STOP: AtomicBool = AtomicBool::new(false);
#[cfg(not(test))]
static PS_PLAYING: AtomicBool = AtomicBool::new(false);

#[cfg(not(test))]
struct PlaySoundReq {
    sound: *const u16,
    owned_buf: *mut u8,
    owned_len: usize,
    hmod: *mut c_void,
    flags: u32,
}

#[cfg(not(test))]
static WAVE_TYPE_W: [u16; 5] = [b'W' as u16, b'A' as u16, b'V' as u16, b'E' as u16, 0];
#[cfg(not(test))]
static WAV_EXT_W: [u16; 5] = [b'.' as u16, b'w' as u16, b'a' as u16, b'v' as u16, 0];
#[cfg(not(test))]
static SOUNDS_W: [u16; 7] = [
    b'S' as u16, b'o' as u16, b'u' as u16, b'n' as u16, b'd' as u16, b's' as u16, 0,
];
#[cfg(not(test))]
static DEFAULT_W: [u16; 8] = [
    b'D' as u16, b'e' as u16, b'f' as u16, b'a' as u16, b'u' as u16, b'l' as u16, b't' as u16, 0,
];
#[cfg(not(test))]
static EMPTY_W: [u16; 1] = [0];

#[cfg(not(test))]
unsafe fn open_sound_mmio(req: &PlaySoundReq) -> (*mut c_void, *mut u8, usize) {
    let mut mem_ptr: *mut u8 = ptr::null_mut();
    let mut mem_len = req.owned_len;
    if (req.flags & SND_RESOURCE) == SND_RESOURCE {
        let hres = unsafe { FindResourceW(req.hmod, req.sound, WAVE_TYPE_W.as_ptr()) };
        if !hres.is_null() {
            let hglob = unsafe { LoadResource(req.hmod, hres) };
            if !hglob.is_null() {
                mem_ptr = unsafe { LockResource(hglob) as *mut u8 };
                mem_len = unsafe { SizeofResource(req.hmod, hres) as usize };
            }
        }
    } else if (req.flags & SND_MEMORY) != 0 {
        mem_ptr = if !req.owned_buf.is_null() {
            req.owned_buf
        } else {
            req.sound as *mut u8
        };
    }

    if !mem_ptr.is_null() {
        let mut info = unsafe { core::mem::zeroed::<MMIOINFO>() };
        info.fccIOProc = mmio::FOURCC_MEM;
        info.pchBuffer = mem_ptr;
        info.cchBuffer = if mem_len > 0 && mem_len <= i32::MAX as usize {
            mem_len as i32
        } else {
            -1
        };
        let h = unsafe { mmio::mmioOpenW(ptr::null_mut(), &mut info, mmio::MMIO_READ) };
        if !h.is_null() {
            return (h, mem_ptr, mem_len);
        }
    }

    if req.sound.is_null() || (req.sound as usize) < 0x10000 {
        return (ptr::null_mut(), ptr::null_mut(), 0);
    }

    let mut path_buf = [0u16; 260];
    if (req.flags & SND_FILENAME) != 0 || (req.flags & SND_ALIAS) == 0 {
        let h = unsafe {
            mmio::mmioOpenW(
                req.sound as *mut u16,
                ptr::null_mut(),
                mmio::MMIO_ALLOCBUF | mmio::MMIO_READ,
            )
        };
        if !h.is_null() {
            return (h, ptr::null_mut(), 0);
        }
        let n = unsafe {
            SearchPathW(
                ptr::null(),
                req.sound,
                WAV_EXT_W.as_ptr(),
                260,
                path_buf.as_mut_ptr(),
                ptr::null_mut(),
            )
        };
        if n > 0 && n < 260 {
            let h2 = unsafe {
                mmio::mmioOpenW(
                    path_buf.as_mut_ptr(),
                    ptr::null_mut(),
                    mmio::MMIO_ALLOCBUF | mmio::MMIO_READ,
                )
            };
            if !h2.is_null() {
                return (h2, ptr::null_mut(), 0);
            }
        }
    }

    if (req.flags & SND_NODEFAULT) == 0 {
        let mut pstr = [0u16; 128];
        let mut n = unsafe {
            GetProfileStringW(
                SOUNDS_W.as_ptr(),
                req.sound,
                EMPTY_W.as_ptr(),
                pstr.as_mut_ptr(),
                128,
            )
        };
        if n == 0 {
            n = unsafe {
                GetProfileStringW(
                    SOUNDS_W.as_ptr(),
                    DEFAULT_W.as_ptr(),
                    EMPTY_W.as_ptr(),
                    pstr.as_mut_ptr(),
                    128,
                )
            };
        }
        if n > 0 {
            let mut i = 0usize;
            while i < 128 && pstr[i] != 0 {
                if pstr[i] == b',' as u16 {
                    pstr[i] = 0;
                    break;
                }
                i += 1;
            }
            let h = unsafe {
                mmio::mmioOpenW(
                    pstr.as_mut_ptr(),
                    ptr::null_mut(),
                    mmio::MMIO_ALLOCBUF | mmio::MMIO_READ,
                )
            };
            if !h.is_null() {
                return (h, ptr::null_mut(), 0);
            }
        }
    }
    (ptr::null_mut(), ptr::null_mut(), 0)
}

#[cfg(not(test))]
unsafe fn play_sound_sync(req: &PlaySoundReq) -> bool {
    let (hmmio, _, _) = unsafe { open_sound_mmio(req) };
    if hmmio.is_null() {
        return false;
    }

    let mut riff = unsafe { core::mem::zeroed::<MMCKINFO>() };
    let mut ok = false;
    let mut fmt_buf: *mut u8 = ptr::null_mut();
    let mut pcm_buf: *mut u8 = ptr::null_mut();

    if unsafe { mmio::mmioDescend(hmmio, &mut riff, ptr::null(), 0) } == MMSYSERR_NOERROR
        && riff.ckid == mmio::FOURCC_RIFF
        && riff.fccType == u32::from_le_bytes(*b"WAVE")
    {
        let mut ck = unsafe { core::mem::zeroed::<MMCKINFO>() };
        ck.ckid = u32::from_le_bytes(*b"fmt ");
        if unsafe { mmio::mmioDescend(hmmio, &mut ck, &riff, mmio::MMIO_FINDCHUNK) }
            == MMSYSERR_NOERROR
            && ck.cksize >= 16
            && ck.cksize <= 4096
        {
            fmt_buf = unsafe { heap_alloc_zero(ck.cksize.max(size_of::<WAVEFORMATEX>() as u32) as usize) };
            if !fmt_buf.is_null()
                && unsafe { mmio::mmioRead(hmmio, fmt_buf, ck.cksize as i32) } >= 16
            {
                let _ = unsafe { mmio::mmioAscend(hmmio, &mut ck, 0) };
                let mut data_ck = unsafe { core::mem::zeroed::<MMCKINFO>() };
                data_ck.ckid = u32::from_le_bytes(*b"data");
                if unsafe { mmio::mmioDescend(hmmio, &mut data_ck, &riff, mmio::MMIO_FINDCHUNK) }
                    == MMSYSERR_NOERROR
                    && data_ck.cksize > 0
                    && data_ck.cksize <= 16 * 1024 * 1024
                {
                    let mut hwave = 0usize;
                    let ev = unsafe { CreateEventW(ptr::null_mut(), 0, 0, ptr::null()) };
                    if unsafe {
                        waveOutOpen(
                            &mut hwave,
                            WAVE_MAPPER,
                            fmt_buf as *const WAVEFORMATEX,
                            ev as usize,
                            0,
                            0x0005_0000, // CALLBACK_EVENT
                        )
                    } == MMSYSERR_NOERROR
                    {
                        pcm_buf = unsafe { heap_alloc_zero(data_ck.cksize as usize) };
                        if !pcm_buf.is_null() {
                            let read_n = unsafe { mmio::mmioRead(hmmio, pcm_buf, data_ck.cksize as i32) };
                            if read_n > 0 {
                                ok = true;
                                loop {
                                    if PS_STOP.load(Ordering::Acquire) {
                                        break;
                                    }
                                    let mut hdr = WAVEHDR {
                                        lpData: pcm_buf,
                                        dwBufferLength: read_n as u32,
                                        dwBytesRecorded: 0,
                                        dwUser: 0,
                                        dwFlags: 0,
                                        dwLoops: 0,
                                        lpNext: ptr::null_mut(),
                                        reserved: 0,
                                    };
                                    if unsafe {
                                        waveOutPrepareHeader(hwave, &mut hdr, size_of::<WAVEHDR>() as u32)
                                    } == MMSYSERR_NOERROR
                                    {
                                        let _ = unsafe {
                                            waveOutWrite(hwave, &mut hdr, size_of::<WAVEHDR>() as u32)
                                        };
                                        if !ev.is_null() {
                                            unsafe { WaitForSingleObject(ev, INFINITE) };
                                        }
                                        let _ = unsafe {
                                            waveOutUnprepareHeader(
                                                hwave,
                                                &mut hdr,
                                                size_of::<WAVEHDR>() as u32,
                                            )
                                        };
                                    }
                                    if (req.flags & SND_LOOP) == 0 {
                                        break;
                                    }
                                }
                            }
                        }
                        waveOutClose(hwave);
                    }
                    if !ev.is_null() {
                        unsafe { CloseHandle(ev) };
                    }
                }
            }
        }
    }

    unsafe {
        heap_free(pcm_buf);
        heap_free(fmt_buf);
    }
    mmio::mmioClose(hmmio, 0);
    ok
}

#[cfg(not(test))]
#[repr(C)]
struct AsyncCtx {
    req: PlaySoundReq,
    hmod_self: *mut c_void,
}

#[cfg(not(test))]
unsafe extern "system" fn play_sound_thread(param: *mut c_void) -> u32 {
    let ctx = param as *mut AsyncCtx;
    if ctx.is_null() {
        return 0;
    }
    let self_mod = unsafe { (*ctx).hmod_self };
    let owned_sound = unsafe { (*ctx).req.sound };
    let owned_buf = unsafe { (*ctx).req.owned_buf };
    let req = PlaySoundReq {
        sound: owned_sound,
        owned_buf,
        owned_len: unsafe { (*ctx).req.owned_len },
        hmod: unsafe { (*ctx).req.hmod },
        flags: unsafe { (*ctx).req.flags },
    };
    unsafe { heap_free(ctx as *mut u8) };
    let _ = unsafe { play_sound_sync(&req) };
    if !owned_buf.is_null() {
        unsafe { heap_free(owned_buf) };
    }
    PS_PLAYING.store(false, Ordering::Release);
    if !self_mod.is_null() {
        unsafe { FreeLibraryAndExitThread(self_mod, 0) };
    }
    0
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PlaySoundW(
    psz_sound: *const u16,
    hmod: *mut c_void,
    flags: u32,
) -> i32 {
    if psz_sound.is_null() {
        PS_STOP.store(true, Ordering::Release);
        return 1;
    }
    if (flags & SND_NOSTOP) != 0 && PS_PLAYING.load(Ordering::Acquire) {
        return 0;
    }
    PS_STOP.store(false, Ordering::Release);
    if (flags & SND_ASYNC) != 0 {
        let mut self_mod: *mut c_void = ptr::null_mut();
        if unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                play_sound_thread as *const () as *const u16,
                &mut self_mod,
            )
        } == 0
        {
            return 0;
        }
        let is_str = (flags & (SND_MEMORY | SND_RESOURCE | SND_ALIAS_ID)) == 0
            && (psz_sound as usize) >= 0x10000;
        let mut owned_buf: *mut u8 = ptr::null_mut();
        let mut sound_ptr = psz_sound;
        if is_str {
            let n = unsafe { crate::wcstr_len(psz_sound) + 1 };
            owned_buf = unsafe { heap_alloc_zero(n * 2) };
            if owned_buf.is_null() {
                unsafe { FreeLibrary(self_mod) };
                return 0;
            }
            unsafe { copy_bytes(owned_buf, psz_sound as *const u8, n * 2) };
            sound_ptr = owned_buf as *const u16;
        }
        let ctx = unsafe { heap_alloc_zero(size_of::<AsyncCtx>()) as *mut AsyncCtx };
        if ctx.is_null() {
            unsafe {
                heap_free(owned_buf);
                FreeLibrary(self_mod);
            }
            return 0;
        }
        unsafe {
            (*ctx).hmod_self = self_mod;
            (*ctx).req = PlaySoundReq {
                sound: sound_ptr,
                owned_buf: if is_str { owned_buf } else { ptr::null_mut() },
                owned_len: 0,
                hmod,
                flags,
            };
        }
        PS_PLAYING.store(true, Ordering::Release);
        let h = unsafe {
            CreateThread(
                ptr::null_mut(),
                0,
                play_sound_thread,
                ctx as *mut c_void,
                0,
                ptr::null_mut(),
            )
        };
        if h.is_null() {
            PS_PLAYING.store(false, Ordering::Release);
            unsafe {
                heap_free(owned_buf);
                heap_free(ctx as *mut u8);
                FreeLibrary(self_mod);
            }
            return 0;
        }
        unsafe { CloseHandle(h) };
        return 1;
    }
    let req = PlaySoundReq {
        sound: psz_sound,
        owned_buf: ptr::null_mut(),
        owned_len: 0,
        hmod,
        flags,
    };
    PS_PLAYING.store(true, Ordering::Release);
    let ok = unsafe { play_sound_sync(&req) };
    PS_PLAYING.store(false, Ordering::Release);
    if ok { 1 } else { 0 }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PlaySoundA(
    psz_sound: *const u8,
    hmod: *mut c_void,
    flags: u32,
) -> i32 {
    if psz_sound.is_null() {
        return unsafe { PlaySoundW(ptr::null(), hmod, flags) };
    }
    let is_str = (flags & (SND_MEMORY | SND_ALIAS_ID)) == 0 && (psz_sound as usize) >= 0x10000;
    if is_str {
        let w = unsafe { acp_to_wide_alloc(psz_sound) };
        if w.is_null() {
            return 0;
        }
        let ret = unsafe { PlaySoundW(w, hmod, flags) };
        unsafe { heap_free(w as *mut u8) };
        return ret;
    }
    unsafe { PlaySoundW(psz_sound as *const u16, hmod, flags) }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn sndPlaySoundA(psz_sound: *const u8, flags: u32) -> i32 {
    unsafe { PlaySoundA(psz_sound, ptr::null_mut(), flags) }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn sndPlaySoundW(psz_sound: *const u16, flags: u32) -> i32 {
    unsafe { PlaySoundW(psz_sound, ptr::null_mut(), flags) }
}
