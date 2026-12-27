//! Exact Wine `mmdevapi/unixlib.h`, PipeWire/SPA, PulseAudio, and ALSA ABI definitions.
//! Struct sizes and field offsets are cross-checked with `clang _Static_assert` against
//! Wine headers (`build/src/wine-cachyos/dlls/mmdevapi/unixlib.h`) and host PipeWire/SPA headers.

#![allow(dead_code, non_camel_case_types, non_snake_case, non_upper_case_globals)]

use core::ffi::{c_char, c_int, c_void};
use core::mem::{align_of, offset_of, size_of};
use core::ptr;

pub type StreamHandle = u64;
pub type HResult = u32;
pub type Ptr32 = u32;

// NTSTATUS & Win32 / COM / WASAPI HRESULT constants.
pub const STATUS_SUCCESS: u32 = 0x0000_0000;
pub const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
pub const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;

pub const S_OK: HResult = 0x0000_0000;
pub const S_FALSE: HResult = 0x0000_0001;
pub const E_NOTIMPL: HResult = 0x8000_4001;
pub const E_POINTER: HResult = 0x8000_4003;
pub const E_FAIL: HResult = 0x8000_4005;
pub const E_OUTOFMEMORY: HResult = 0x8007_000E;
pub const E_INVALIDARG: HResult = 0x8007_0057;
pub const HRESULT_ERROR_INSUFFICIENT_BUFFER: HResult = 0x8007_007A; // E_NOT_SUFFICIENT_BUFFER
pub const HRESULT_ERROR_INVALID_NAME: HResult = 0x8007_007B;

pub const AUDCLNT_E_DEVICE_INVALIDATED: HResult = 0x8889_0004;
pub const AUDCLNT_E_NOT_STOPPED: HResult = 0x8889_0005;
pub const AUDCLNT_E_BUFFER_TOO_LARGE: HResult = 0x8889_0006;
pub const AUDCLNT_E_OUT_OF_ORDER: HResult = 0x8889_0007;
pub const AUDCLNT_E_UNSUPPORTED_FORMAT: HResult = 0x8889_0008;
pub const AUDCLNT_E_INVALID_SIZE: HResult = 0x8889_0009;
pub const AUDCLNT_E_BUFFER_OPERATION_PENDING: HResult = 0x8889_000B;
pub const AUDCLNT_E_EXCLUSIVE_MODE_NOT_ALLOWED: HResult = 0x8889_000E;
pub const AUDCLNT_E_ENDPOINT_CREATE_FAILED: HResult = 0x8889_000F;
pub const AUDCLNT_E_SERVICE_NOT_RUNNING: HResult = 0x8889_0010;
pub const AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED: HResult = 0x8889_0011;
pub const AUDCLNT_E_EVENTHANDLE_NOT_SET: HResult = 0x8889_0014;
pub const AUDCLNT_S_BUFFER_EMPTY: HResult = 0x0889_0001;

pub const AUDCLNT_SHAREMODE_SHARED: u32 = 0;
pub const AUDCLNT_SHAREMODE_EXCLUSIVE: u32 = 1;
pub const AUDCLNT_STREAMFLAGS_LOOPBACK: u32 = 0x0002_0000;
pub const AUDCLNT_STREAMFLAGS_EVENTCALLBACK: u32 = 0x0004_0000;
pub const AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY: u32 = 0x1;
pub const AUDCLNT_BUFFERFLAGS_SILENT: u32 = 0x2;

pub const E_RENDER: u32 = 0;
pub const E_CAPTURE: u32 = 1;

pub const PRIORITY_UNAVAILABLE: i32 = 0;
pub const PRIORITY_PREFERRED: i32 = 3;

pub const SYSTEM_EMULATION_BASIC_INFORMATION: u32 = 62;
pub const THREAD_BASE_PRIORITY: u32 = 3;
pub const THREAD_NAME_INFORMATION: u32 = 38;
pub const THREAD_PRIORITY_TIME_CRITICAL: u32 = 15;
pub const THREAD_ALL_ACCESS: u32 = 0x001F_FFFF;
pub const MEM_COMMIT: u32 = 0x0000_1000;
pub const MEM_RELEASE: u32 = 0x0000_8000;
pub const PAGE_READWRITE: u32 = 0x04;
pub const CURRENT_PROCESS: *mut c_void = (!0usize) as *mut c_void;

pub const FORM_SPEAKERS: u32 = 1;
pub const FORM_HEADPHONES: u32 = 3;
pub const FORM_MICROPHONE: u32 = 4;
pub const FORM_LINE_LEVEL: u32 = 2;

pub const VT_UI4: u16 = 19;
pub const VT_LPWSTR: u16 = 31;
pub const VT_CLSID: u16 = 72;

pub const WAVE_FORMAT_PCM: u16 = 0x0001;
pub const WAVE_FORMAT_IEEE_FLOAT: u16 = 0x0003;
pub const WAVE_FORMAT_ALAW: u16 = 0x0006;
pub const WAVE_FORMAT_MULAW: u16 = 0x0007;
pub const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;

pub const SPEAKER_FRONT_LEFT: u32 = 0x1;
pub const SPEAKER_FRONT_RIGHT: u32 = 0x2;
pub const SPEAKER_FRONT_CENTER: u32 = 0x4;
pub const SPEAKER_LOW_FREQUENCY: u32 = 0x8;
pub const SPEAKER_BACK_LEFT: u32 = 0x10;
pub const SPEAKER_BACK_RIGHT: u32 = 0x20;
pub const SPEAKER_BACK_CENTER: u32 = 0x100;
pub const SPEAKER_SIDE_LEFT: u32 = 0x200;
pub const SPEAKER_SIDE_RIGHT: u32 = 0x400;
pub const SPEAKER_ALL: u32 = 0x8000_0000;
pub const SPEAKER_RESERVED: u32 = 0x7FFC_0000;

pub const KSAUDIO_SPEAKER_MONO: u32 = SPEAKER_FRONT_CENTER;
pub const KSAUDIO_SPEAKER_STEREO: u32 = SPEAKER_FRONT_LEFT | SPEAKER_FRONT_RIGHT;
pub const KSAUDIO_SPEAKER_QUAD: u32 =
    SPEAKER_FRONT_LEFT | SPEAKER_FRONT_RIGHT | SPEAKER_BACK_LEFT | SPEAKER_BACK_RIGHT;
pub const KSAUDIO_SPEAKER_5POINT1: u32 = KSAUDIO_SPEAKER_QUAD | SPEAKER_FRONT_CENTER | SPEAKER_LOW_FREQUENCY;
pub const KSAUDIO_SPEAKER_7POINT1_SURROUND: u32 =
    KSAUDIO_SPEAKER_5POINT1 | SPEAKER_SIDE_LEFT | SPEAKER_SIDE_RIGHT;

pub const PW_MIN_CLOCK_RATE: u32 = 8_000;
pub const PW_MAX_RATE: u32 = 384_000;
pub const PW_CHANNELS_MAX: usize = 64;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

pub const KSDATAFORMAT_SUBTYPE_PCM: Guid = Guid {
    data1: 0x0000_0001,
    data2: 0x0000,
    data3: 0x0010,
    data4: [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
};
pub const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: Guid = Guid {
    data1: 0x0000_0003,
    data2: 0x0000,
    data3: 0x0010,
    data4: [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
};
pub const PKEY_AUDIO_ENDPOINT_GUID: Guid = Guid {
    data1: 0x1DA5_D803,
    data2: 0xD492,
    data3: 0x4EDD,
    data4: [0x8C, 0x23, 0xE0, 0xC0, 0xFF, 0xEE, 0x7F, 0x0E],
};
pub const DEVICEPATH_GUID: Guid = Guid {
    data1: 0xB3F8_FA53,
    data2: 0x0004,
    data3: 0x438E,
    data4: [0x90, 0x03, 0x51, 0xA4, 0x6E, 0x13, 0x9B, 0xFC],
};
pub const DEVPKEY_CONTAINER_ID_GUID: Guid = Guid {
    data1: 0x8C7E_D206,
    data2: 0x3F8A,
    data3: 0x4827,
    data4: [0xB3, 0xAB, 0xAE, 0x9E, 0x1F, 0xAE, 0xFC, 0x6C],
};
pub const DEVPKEY_INSTANCE_ID_GUID: Guid = Guid {
    data1: 0x78C3_4FC8,
    data2: 0x104A,
    data3: 0x4ACA,
    data4: [0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57],
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PropertyKey {
    pub fmtid: Guid,
    pub pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PropVariant {
    pub vt: u16,
    pub r1: u16,
    pub r2: u16,
    pub r3: u16,
    pub val: u64,
    pub extra: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PropVariant32 {
    pub vt: u16,
    pub r1: u16,
    pub r2: u16,
    pub r3: u16,
    pub val: u64,
}

#[repr(C, packed(2))]
#[derive(Clone, Copy)]
pub struct WaveFormatEx {
    pub wFormatTag: u16,
    pub nChannels: u16,
    pub nSamplesPerSec: u32,
    pub nAvgBytesPerSec: u32,
    pub nBlockAlign: u16,
    pub wBitsPerSample: u16,
    pub cbSize: u16,
}

#[repr(C, packed(2))]
#[derive(Clone, Copy)]
pub struct WaveFormatExtensible {
    pub Format: WaveFormatEx,
    pub wValidBitsPerSample: u16,
    pub dwChannelMask: u32,
    pub SubFormat: Guid,
}

#[repr(C)]
pub struct SystemBasicInformation {
    pub _pad0: [u8; 40],
    pub highest_user_address: *mut c_void,
    pub _pad1: [u8; 16],
}

#[repr(C)]
pub struct UnicodeString {
    pub length: u16,
    pub max_length: u16,
    pub buffer: *mut u16,
}

#[repr(C)]
pub struct ThreadNameInformation {
    pub thread_name: UnicodeString,
}

// Native 64-bit `mmdevapi/unixlib.h` parameter structs.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Endpoint {
    pub name: u32,
    pub device: u32,
}

#[repr(C)]
pub struct GetEndpointIdsParams {
    pub flow: u32,
    pub endpoints: *mut Endpoint,
    pub size: u32,
    pub result: HResult,
    pub num: u32,
    pub default_idx: u32,
}

#[repr(C)]
pub struct CreateStreamParams {
    pub name: *const u16,
    pub device: *const c_char,
    pub flow: u32,
    pub share: u32,
    pub flags: u32,
    pub duration: i64,
    pub period: i64,
    pub fmt: *const WaveFormatEx,
    pub result: HResult,
    pub channel_count: *mut u32,
    pub stream: *mut StreamHandle,
    pub category: u32,
}

#[repr(C)]
pub struct ReleaseStreamParams {
    pub stream: StreamHandle,
    pub result: HResult,
}

#[repr(C)]
pub struct StartParams {
    pub stream: StreamHandle,
    pub result: HResult,
}

#[repr(C)]
pub struct StopParams {
    pub stream: StreamHandle,
    pub result: HResult,
}

#[repr(C)]
pub struct ResetParams {
    pub stream: StreamHandle,
    pub result: HResult,
}

#[repr(C)]
pub struct GetRenderBufferParams {
    pub stream: StreamHandle,
    pub frames: u32,
    pub result: HResult,
    pub data: *mut *mut u8,
}

#[repr(C)]
pub struct ReleaseRenderBufferParams {
    pub stream: StreamHandle,
    pub written_frames: u32,
    pub flags: u32,
    pub result: HResult,
}

#[repr(C)]
pub struct GetCaptureBufferParams {
    pub stream: StreamHandle,
    pub result: HResult,
    pub data: *mut *mut u8,
    pub frames: *mut u32,
    pub flags: *mut u32,
    pub devpos: *mut u64,
    pub qpcpos: *mut u64,
}

#[repr(C)]
pub struct ReleaseCaptureBufferParams {
    pub stream: StreamHandle,
    pub done: u32,
    pub result: HResult,
}

#[repr(C)]
pub struct IsFormatSupportedParams {
    pub device: *const c_char,
    pub flow: u32,
    pub share: u32,
    pub fmt_in: *const WaveFormatEx,
    pub result: HResult,
}

#[repr(C)]
pub struct GetLoopbackCaptureDeviceParams {
    pub name: *const u16,
    pub device: *const c_char,
    pub ret_device: *mut c_char,
    pub ret_device_len: u32,
    pub result: HResult,
}

#[repr(C)]
pub struct GetMixFormatParams {
    pub device: *const c_char,
    pub flow: u32,
    pub fmt: *mut WaveFormatExtensible,
    pub result: HResult,
}

#[repr(C)]
pub struct GetDevicePeriodParams {
    pub device: *const c_char,
    pub flow: u32,
    pub result: HResult,
    pub def_period: *mut i64,
    pub min_period: *mut i64,
}

#[repr(C)]
pub struct GetBufferSizeParams {
    pub stream: StreamHandle,
    pub result: HResult,
    pub frames: *mut u32,
}

#[repr(C)]
pub struct GetLatencyParams {
    pub stream: StreamHandle,
    pub result: HResult,
    pub latency: *mut i64,
}

#[repr(C)]
pub struct GetCurrentPaddingParams {
    pub stream: StreamHandle,
    pub result: HResult,
    pub padding: *mut u32,
}

#[repr(C)]
pub struct GetNextPacketSizeParams {
    pub stream: StreamHandle,
    pub result: HResult,
    pub frames: *mut u32,
}

#[repr(C)]
pub struct GetFrequencyParams {
    pub stream: StreamHandle,
    pub result: HResult,
    pub freq: *mut u64,
}

#[repr(C)]
pub struct GetPositionParams {
    pub stream: StreamHandle,
    pub device: i32,
    pub result: HResult,
    pub pos: *mut u64,
    pub qpctime: *mut u64,
}

#[repr(C)]
pub struct SetVolumesParams {
    pub stream: StreamHandle,
    pub master_volume: f32,
    pub volumes: *const f32,
    pub session_volumes: *const f32,
}

#[repr(C)]
pub struct SetEventHandleParams {
    pub stream: StreamHandle,
    pub event: *mut c_void,
    pub result: HResult,
}

#[repr(C)]
pub struct SetSampleRateParams {
    pub stream: StreamHandle,
    pub rate: f32,
    pub result: HResult,
}

#[repr(C)]
pub struct TestConnectParams {
    pub name: *const u16,
    pub priority: i32,
}

#[repr(C)]
pub struct IsStartedParams {
    pub stream: StreamHandle,
    pub result: HResult,
}

#[repr(C)]
pub struct GetPropValueParams {
    pub device: *const c_char,
    pub flow: u32,
    pub guid: *const Guid,
    pub prop: *const PropertyKey,
    pub result: HResult,
    pub value: *mut PropVariant,
    pub buffer: *mut c_void,
    pub buffer_size: *mut u32,
}

#[repr(C)]
pub struct WaitEndpointChangeParams {
    pub generation: u64,
    pub disconnect_generation: u64,
    pub timeout_ms: u32,
    pub quit: i32,
    pub result: HResult,
    pub default_changed: u32,
}

#[repr(C)]
pub struct GetDisconnectReasonParams {
    pub stream: StreamHandle,
    pub result: HResult,
    pub reason: u32,
}

// WoW64 32-bit thunk parameter structs (x86_64 host layout matching pipewire.c).
#[repr(C)]
pub struct GetEndpointIdsParams32 {
    pub flow: u32,
    pub endpoints: Ptr32,
    pub size: u32,
    pub result: HResult,
    pub num: u32,
    pub default_idx: u32,
}

#[repr(C)]
pub struct CreateStreamParams32 {
    pub name: Ptr32,
    pub device: Ptr32,
    pub flow: u32,
    pub share: u32,
    pub flags: u32,
    pub duration: i64,
    pub period: i64,
    pub fmt: Ptr32,
    pub result: HResult,
    pub channel_count: Ptr32,
    pub stream: Ptr32,
    pub category: u32,
}

#[repr(C)]
pub struct GetRenderBufferParams32 {
    pub stream: StreamHandle,
    pub frames: u32,
    pub result: HResult,
    pub data: Ptr32,
}

#[repr(C)]
pub struct GetCaptureBufferParams32 {
    pub stream: StreamHandle,
    pub result: HResult,
    pub data: Ptr32,
    pub frames: Ptr32,
    pub flags: Ptr32,
    pub devpos: Ptr32,
    pub qpcpos: Ptr32,
}

#[repr(C)]
pub struct IsFormatSupportedParams32 {
    pub device: Ptr32,
    pub flow: u32,
    pub share: u32,
    pub fmt_in: Ptr32,
    pub result: HResult,
}

#[repr(C)]
pub struct GetLoopbackCaptureDeviceParams32 {
    pub name: Ptr32,
    pub device: Ptr32,
    pub ret_device: Ptr32,
    pub ret_device_len: u32,
    pub result: HResult,
}

#[repr(C)]
pub struct GetMixFormatParams32 {
    pub device: Ptr32,
    pub flow: u32,
    pub fmt: Ptr32,
    pub result: HResult,
}

#[repr(C)]
pub struct GetDevicePeriodParams32 {
    pub device: Ptr32,
    pub flow: u32,
    pub result: HResult,
    pub def_period: Ptr32,
    pub min_period: Ptr32,
}

#[repr(C)]
pub struct StreamU32Out32 {
    pub stream: StreamHandle,
    pub result: HResult,
    pub ptr: Ptr32,
}

#[repr(C)]
pub struct GetPositionParams32 {
    pub stream: StreamHandle,
    pub device: i32,
    pub result: HResult,
    pub pos: Ptr32,
    pub qpctime: Ptr32,
}

#[repr(C)]
pub struct SetVolumesParams32 {
    pub stream: StreamHandle,
    pub master_volume: f32,
    pub volumes: Ptr32,
    pub session_volumes: Ptr32,
}

#[repr(C)]
pub struct SetEventHandleParams32 {
    pub stream: StreamHandle,
    pub event: Ptr32,
    pub result: HResult,
}

#[repr(C)]
pub struct TestConnectParams32 {
    pub name: Ptr32,
    pub priority: i32,
}

#[repr(C)]
pub struct GetPropValueParams32 {
    pub device: Ptr32,
    pub flow: u32,
    pub guid: Ptr32,
    pub prop: Ptr32,
    pub result: HResult,
    pub value: Ptr32,
    pub buffer: Ptr32,
    pub buffer_size: Ptr32,
}

// Compile-time layout assertions verified against clang output.
const _: () = {
    assert!(size_of::<WaveFormatEx>() == 18);
    assert!(size_of::<WaveFormatExtensible>() == 40);
    assert!(size_of::<PropVariant>() == 24);
    assert!(size_of::<PropVariant32>() == 16);
    assert!(offset_of!(PropVariant32, val) == 8);
    assert!(size_of::<PropertyKey>() == 20);
    assert!(size_of::<SystemBasicInformation>() == 64);
    assert!(offset_of!(SystemBasicInformation, highest_user_address) == 40);
    assert!(size_of::<ThreadNameInformation>() == 16);
    assert!(size_of::<GetEndpointIdsParams>() == 32);
    assert!(size_of::<CreateStreamParams>() == 88);
    assert!(offset_of!(CreateStreamParams, category) == 80);
    assert!(size_of::<ReleaseStreamParams>() == 16);
    assert!(size_of::<GetRenderBufferParams>() == 24);
    assert!(size_of::<ReleaseRenderBufferParams>() == 24);
    assert!(size_of::<GetCaptureBufferParams>() == 56);
    assert!(size_of::<ReleaseCaptureBufferParams>() == 16);
    assert!(size_of::<IsFormatSupportedParams>() == 32);
    assert!(size_of::<GetLoopbackCaptureDeviceParams>() == 32);
    assert!(size_of::<GetMixFormatParams>() == 32);
    assert!(size_of::<GetDevicePeriodParams>() == 32);
    assert!(size_of::<GetBufferSizeParams>() == 24);
    assert!(size_of::<GetLatencyParams>() == 24);
    assert!(size_of::<GetCurrentPaddingParams>() == 24);
    assert!(size_of::<GetNextPacketSizeParams>() == 24);
    assert!(size_of::<GetFrequencyParams>() == 24);
    assert!(size_of::<GetPositionParams>() == 32);
    assert!(size_of::<SetVolumesParams>() == 32);
    assert!(size_of::<SetEventHandleParams>() == 24);
    assert!(size_of::<SetSampleRateParams>() == 16);
    assert!(size_of::<TestConnectParams>() == 16);
    assert!(size_of::<IsStartedParams>() == 16);
    assert!(size_of::<GetPropValueParams>() == 64);
    assert!(size_of::<WaitEndpointChangeParams>() == 32);
    assert!(size_of::<GetDisconnectReasonParams>() == 16);
    assert!(size_of::<GetEndpointIdsParams32>() == 24);
    assert!(size_of::<CreateStreamParams32>() == 64);
    assert!(offset_of!(CreateStreamParams32, category) == 56);
    assert!(size_of::<GetRenderBufferParams32>() == 24);
    assert!(size_of::<GetCaptureBufferParams32>() == 32);
    assert!(size_of::<GetPropValueParams32>() == 32);
    assert!(align_of::<GetEndpointIdsParams>() == 8);
};

// PipeWire / SPA C-ABI constants and structs.
pub const PW_ID_CORE: u32 = 0;
pub const PW_ID_ANY: u32 = u32::MAX;
pub const PW_VERSION_REGISTRY: u32 = 3;
pub const PW_VERSION_METADATA: u32 = 3;
pub const PW_VERSION_CORE_EVENTS: u32 = 1;
pub const PW_VERSION_REGISTRY_EVENTS: u32 = 0;
pub const PW_VERSION_METADATA_EVENTS: u32 = 0;
pub const PW_VERSION_STREAM_EVENTS: u32 = 2;

pub const PW_DIRECTION_INPUT: c_int = 0;
pub const PW_DIRECTION_OUTPUT: c_int = 1;
pub const PW_STREAM_FLAG_AUTOCONNECT: u32 = 1;
pub const PW_STREAM_FLAG_INACTIVE: u32 = 2;
pub const PW_STREAM_FLAG_MAP_BUFFERS: u32 = 4;
pub const PW_STREAM_FLAG_RT_PROCESS: u32 = 16;

pub const PW_STREAM_STATE_ERROR: c_int = -1;
pub const PW_STREAM_STATE_UNCONNECTED: c_int = 0;
pub const PW_STREAM_STATE_CONNECTING: c_int = 1;
pub const PW_STREAM_STATE_PAUSED: c_int = 2;
pub const PW_STREAM_STATE_STREAMING: c_int = 3;

pub const SPA_PARAM_ENUM_FORMAT: u32 = 3;
pub const SPA_TYPE_ID: u32 = 3;
pub const SPA_TYPE_INT: u32 = 4;
pub const SPA_TYPE_ARRAY: u32 = 13;
pub const SPA_TYPE_OBJECT: u32 = 15;
pub const SPA_TYPE_OBJECT_FORMAT: u32 = 0x0004_0003;
pub const SPA_FORMAT_MEDIA_TYPE: u32 = 1;
pub const SPA_FORMAT_MEDIA_SUBTYPE: u32 = 2;
pub const SPA_FORMAT_AUDIO_FORMAT: u32 = 0x0001_0001;
pub const SPA_FORMAT_AUDIO_RATE: u32 = 0x0001_0003;
pub const SPA_FORMAT_AUDIO_CHANNELS: u32 = 0x0001_0004;
pub const SPA_FORMAT_AUDIO_POSITION: u32 = 0x0001_0005;
pub const SPA_MEDIA_TYPE_AUDIO: u32 = 1;
pub const SPA_MEDIA_SUBTYPE_RAW: u32 = 1;
pub const SPA_PROP_RATE: u32 = 268;

pub const SPA_AUDIO_FORMAT_UNKNOWN: u32 = 0;
pub const SPA_AUDIO_FORMAT_U8: u32 = 258;
pub const SPA_AUDIO_FORMAT_S16_LE: u32 = 259;
pub const SPA_AUDIO_FORMAT_S24_LE: u32 = 271;
pub const SPA_AUDIO_FORMAT_S32_LE: u32 = 267;
pub const SPA_AUDIO_FORMAT_F32_LE: u32 = 283;
pub const SPA_AUDIO_FORMAT_ALAW: u32 = 288;
pub const SPA_AUDIO_FORMAT_ULAW: u32 = 287;

pub const SPA_AUDIO_CHANNEL_MONO: u32 = 2;
pub const SPA_AUDIO_CHANNEL_FL: u32 = 3;
pub const SPA_AUDIO_CHANNEL_FR: u32 = 4;
pub const SPA_AUDIO_CHANNEL_FC: u32 = 5;
pub const SPA_AUDIO_CHANNEL_LFE: u32 = 6;
pub const SPA_AUDIO_CHANNEL_SL: u32 = 7;
pub const SPA_AUDIO_CHANNEL_SR: u32 = 8;
pub const SPA_AUDIO_CHANNEL_FLC: u32 = 9;
pub const SPA_AUDIO_CHANNEL_FRC: u32 = 10;
pub const SPA_AUDIO_CHANNEL_RC: u32 = 11;
pub const SPA_AUDIO_CHANNEL_RL: u32 = 12;
pub const SPA_AUDIO_CHANNEL_RR: u32 = 13;

pub const SPA_POS_FROM_WFX: [u32; 18] = [
    SPA_AUDIO_CHANNEL_FL,
    SPA_AUDIO_CHANNEL_FR,
    SPA_AUDIO_CHANNEL_FC,
    SPA_AUDIO_CHANNEL_LFE,
    SPA_AUDIO_CHANNEL_RL,
    SPA_AUDIO_CHANNEL_RR,
    SPA_AUDIO_CHANNEL_FLC,
    SPA_AUDIO_CHANNEL_FRC,
    SPA_AUDIO_CHANNEL_RC,
    SPA_AUDIO_CHANNEL_SL,
    SPA_AUDIO_CHANNEL_SR,
    14, // TC
    15, // TFL
    16, // TFC
    17, // TFR
    18, // TRL
    19, // TRC
    20, // TRR
];

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SpaList {
    pub next: *mut SpaList,
    pub prev: *mut SpaList,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SpaCallbacks {
    pub funcs: *const c_void,
    pub data: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SpaInterface {
    pub iface_type: *const c_char,
    pub version: u32,
    pub cb: SpaCallbacks,
}

#[repr(C)]
pub struct SpaHook {
    pub link: SpaList,
    pub cb: SpaCallbacks,
    pub removed: Option<unsafe extern "C" fn(*mut SpaHook)>,
    pub priv_ptr: *mut c_void,
}

impl SpaHook {
    pub const fn zeroed() -> Self {
        Self {
            link: SpaList {
                next: ptr::null_mut(),
                prev: ptr::null_mut(),
            },
            cb: SpaCallbacks {
                funcs: ptr::null(),
                data: ptr::null_mut(),
            },
            removed: None,
            priv_ptr: ptr::null_mut(),
        }
    }

    /// Equivalent to C `spa_hook_remove()`.
    ///
    /// # Safety
    /// Hook must either be unlinked (`link.prev == null`) or live in a valid `spa_hook_list`.
    pub unsafe fn remove(&mut self) {
        if self.link.prev.is_null() || self.link.next.is_null() {
            return;
        }
        unsafe {
            (*self.link.prev).next = self.link.next;
            (*self.link.next).prev = self.link.prev;
            if let Some(f) = self.removed {
                f(self);
            }
        }
        self.link.next = ptr::null_mut();
        self.link.prev = ptr::null_mut();
    }
}

#[repr(C)]
pub struct SpaDictItem {
    pub key: *const c_char,
    pub value: *const c_char,
}

#[repr(C)]
pub struct SpaDict {
    pub flags: u32,
    pub n_items: u32,
    pub items: *const SpaDictItem,
}

#[repr(C)]
pub struct SpaChunk {
    pub offset: u32,
    pub size: u32,
    pub stride: i32,
    pub flags: i32,
}

#[repr(C)]
pub struct SpaData {
    pub data_type: u32,
    pub flags: u32,
    pub fd: i64,
    pub mapoffset: u32,
    pub maxsize: u32,
    pub data: *mut u8,
    pub chunk: *mut SpaChunk,
}

#[repr(C)]
pub struct SpaBuffer {
    pub n_metas: u32,
    pub n_datas: u32,
    pub metas: *mut c_void,
    pub datas: *mut SpaData,
}

#[repr(C)]
pub struct PwBuffer {
    pub buffer: *mut SpaBuffer,
    pub user_data: *mut c_void,
    pub size: u64,
    pub requested: u64,
    pub time: u64,
}

#[repr(C)]
pub struct PwCoreMethods {
    pub version: u32,
    pub add_listener: Option<
        unsafe extern "C" fn(*mut c_void, *mut SpaHook, *const PwCoreEvents, *mut c_void) -> c_int,
    >,
    pub hello: *const c_void,
    pub sync: Option<unsafe extern "C" fn(*mut c_void, u32, c_int) -> c_int>,
    pub pong: *const c_void,
    pub error: *const c_void,
    pub get_registry: Option<unsafe extern "C" fn(*mut c_void, u32, usize) -> *mut c_void>,
    pub create_object: *const c_void,
    pub destroy: *const c_void,
}

#[repr(C)]
pub struct PwCoreEvents {
    pub version: u32,
    pub info: Option<unsafe extern "C" fn(*mut c_void, *const c_void)>,
    pub done: Option<unsafe extern "C" fn(*mut c_void, u32, c_int)>,
    pub ping: Option<unsafe extern "C" fn(*mut c_void, u32, c_int)>,
    pub error: Option<unsafe extern "C" fn(*mut c_void, u32, c_int, c_int, *const c_char)>,
    pub remove_id: Option<unsafe extern "C" fn(*mut c_void, u32)>,
    pub bound_id: Option<unsafe extern "C" fn(*mut c_void, u32, u32)>,
    pub add_mem: Option<unsafe extern "C" fn(*mut c_void, u32, u32, c_int, u32)>,
    pub remove_mem: Option<unsafe extern "C" fn(*mut c_void, u32)>,
    pub bound_props: Option<unsafe extern "C" fn(*mut c_void, u32, u32, *const SpaDict)>,
}

#[repr(C)]
pub struct PwRegistryMethods {
    pub version: u32,
    pub add_listener: Option<
        unsafe extern "C" fn(*mut c_void, *mut SpaHook, *const PwRegistryEvents, *mut c_void) -> c_int,
    >,
    pub bind: Option<
        unsafe extern "C" fn(*mut c_void, u32, *const c_char, u32, usize) -> *mut c_void,
    >,
    pub destroy: *const c_void,
}

#[repr(C)]
pub struct PwRegistryEvents {
    pub version: u32,
    pub global: Option<
        unsafe extern "C" fn(*mut c_void, u32, u32, *const c_char, u32, *const SpaDict),
    >,
    pub global_remove: Option<unsafe extern "C" fn(*mut c_void, u32)>,
}

#[repr(C)]
pub struct PwMetadataMethods {
    pub version: u32,
    pub add_listener: Option<
        unsafe extern "C" fn(*mut c_void, *mut SpaHook, *const PwMetadataEvents, *mut c_void) -> c_int,
    >,
    pub set_property: *const c_void,
    pub clear: *const c_void,
}

#[repr(C)]
pub struct PwMetadataEvents {
    pub version: u32,
    pub property: Option<
        unsafe extern "C" fn(*mut c_void, u32, *const c_char, *const c_char, *const c_char) -> c_int,
    >,
}

#[repr(C)]
pub struct PwStreamEvents {
    pub version: u32,
    pub destroy: Option<unsafe extern "C" fn(*mut c_void)>,
    pub state_changed:
        Option<unsafe extern "C" fn(*mut c_void, c_int, c_int, *const c_char)>,
    pub control_info: Option<unsafe extern "C" fn(*mut c_void, u32, *const c_void)>,
    pub io_changed: Option<unsafe extern "C" fn(*mut c_void, u32, *mut c_void, u32)>,
    pub param_changed: Option<unsafe extern "C" fn(*mut c_void, u32, *const c_void)>,
    pub add_buffer: Option<unsafe extern "C" fn(*mut c_void, *mut PwBuffer)>,
    pub remove_buffer: Option<unsafe extern "C" fn(*mut c_void, *mut PwBuffer)>,
    pub process: Option<unsafe extern "C" fn(*mut c_void)>,
    pub drained: Option<unsafe extern "C" fn(*mut c_void)>,
    pub command: Option<unsafe extern "C" fn(*mut c_void, *const c_void)>,
    pub trigger_done: Option<unsafe extern "C" fn(*mut c_void)>,
}

#[repr(C)]
pub struct PwTime {
    pub now: i64,
    pub rate_num: u32,
    pub rate_denom: u32,
    pub ticks: u64,
    pub delay: i64,
    pub queued: u64,
    pub buffered: u64,
    pub queued_buffers: u32,
    pub avail_buffers: u32,
    pub size: u64,
}

#[repr(C)]
pub struct PwLoop {
    pub system: *mut c_void,
    pub spa_loop: *mut c_void,
    pub control: *mut c_void,
    pub utils: *mut c_void,
    pub name: *const c_char,
}

const _: () = {
    assert!(size_of::<SpaHook>() == 48);
    assert!(size_of::<SpaInterface>() == 32);
    assert!(size_of::<SpaChunk>() == 16);
    assert!(size_of::<SpaData>() == 40);
    assert!(size_of::<SpaBuffer>() == 24);
    assert!(size_of::<PwBuffer>() == 40);
    assert!(size_of::<PwTime>() == 64);
    assert!(offset_of!(PwTime, rate_num) == 8);
    assert!(offset_of!(PwTime, rate_denom) == 12);
    assert!(offset_of!(PwTime, ticks) == 16);
    assert!(size_of::<PwCoreMethods>() == 72);
    assert!(size_of::<PwCoreEvents>() == 80);
    assert!(size_of::<PwRegistryMethods>() == 32);
    assert!(size_of::<PwMetadataMethods>() == 32);
    assert!(size_of::<PwStreamEvents>() == 96);
};

#[derive(Clone, Copy)]
pub struct SpaAudioInfoRaw {
    pub format: u32,
    pub rate: u32,
    pub channels: u32,
    pub position: [u32; PW_CHANNELS_MAX],
}

impl SpaAudioInfoRaw {
    pub const fn zeroed() -> Self {
        Self {
            format: 0,
            rate: 0,
            channels: 0,
            position: [0; PW_CHANNELS_MAX],
        }
    }
}

pub fn get_channel_mask(channels: u32) -> u32 {
    match channels {
        1 => KSAUDIO_SPEAKER_MONO,
        2 => KSAUDIO_SPEAKER_STEREO,
        3 => KSAUDIO_SPEAKER_STEREO | SPEAKER_LOW_FREQUENCY,
        4 => KSAUDIO_SPEAKER_QUAD,
        5 => KSAUDIO_SPEAKER_QUAD | SPEAKER_LOW_FREQUENCY,
        6 => KSAUDIO_SPEAKER_5POINT1,
        7 => KSAUDIO_SPEAKER_5POINT1 | SPEAKER_BACK_CENTER,
        8 => KSAUDIO_SPEAKER_7POINT1_SURROUND,
        _ => 0,
    }
}

pub fn spa_format_bytes(fmt: u32) -> usize {
    match fmt {
        SPA_AUDIO_FORMAT_U8 | SPA_AUDIO_FORMAT_ALAW | SPA_AUDIO_FORMAT_ULAW => 1,
        SPA_AUDIO_FORMAT_S16_LE => 2,
        SPA_AUDIO_FORMAT_S24_LE => 3,
        SPA_AUDIO_FORMAT_S32_LE | SPA_AUDIO_FORMAT_F32_LE => 4,
        _ => 0,
    }
}

/// Convert a Wine `WAVEFORMATEX` / `WAVEFORMATEXTENSIBLE` into `SpaAudioInfoRaw`.
///
/// # Safety
/// `fmt_ptr` must point to a readable `WaveFormatEx` (and `WaveFormatExtensible` when `wFormatTag == 0xFFFE`).
pub unsafe fn spa_info_from_waveformat(fmt_ptr: *const WaveFormatEx) -> Result<SpaAudioInfoRaw, HResult> {
    if fmt_ptr.is_null() {
        return Err(AUDCLNT_E_UNSUPPORTED_FORMAT);
    }
    let fmt = unsafe { ptr::read_unaligned(fmt_ptr) };
    let rate = fmt.nSamplesPerSec;
    let channels = fmt.nChannels as u32;
    let bits = fmt.wBitsPerSample;
    let tag = fmt.wFormatTag;

    if rate == 0 || rate > PW_MAX_RATE || channels == 0 || channels > PW_CHANNELS_MAX as u32 {
        return Err(AUDCLNT_E_UNSUPPORTED_FORMAT);
    }

    let mut info = SpaAudioInfoRaw::zeroed();
    info.rate = rate;
    info.channels = channels;
    let mask: u32;

    match tag {
        WAVE_FORMAT_IEEE_FLOAT => {
            if channels > 2 || bits != 32 {
                return Err(AUDCLNT_E_UNSUPPORTED_FORMAT);
            }
            info.format = SPA_AUDIO_FORMAT_F32_LE;
            mask = get_channel_mask(channels);
        }
        WAVE_FORMAT_PCM => {
            if channels > 2 {
                return Err(AUDCLNT_E_UNSUPPORTED_FORMAT);
            }
            info.format = match bits {
                8 => SPA_AUDIO_FORMAT_U8,
                16 => SPA_AUDIO_FORMAT_S16_LE,
                24 => SPA_AUDIO_FORMAT_S24_LE,
                32 => SPA_AUDIO_FORMAT_S32_LE,
                _ => return Err(AUDCLNT_E_UNSUPPORTED_FORMAT),
            };
            mask = get_channel_mask(channels);
        }
        WAVE_FORMAT_ALAW | WAVE_FORMAT_MULAW => {
            if bits != 8 || (channels != 1 && channels != 2) {
                return Err(AUDCLNT_E_UNSUPPORTED_FORMAT);
            }
            info.format = if tag == WAVE_FORMAT_MULAW {
                SPA_AUDIO_FORMAT_ULAW
            } else {
                SPA_AUDIO_FORMAT_ALAW
            };
            mask = get_channel_mask(channels);
        }
        WAVE_FORMAT_EXTENSIBLE => {
            if (fmt.cbSize as usize) < size_of::<WaveFormatExtensible>() - size_of::<WaveFormatEx>() {
                return Err(AUDCLNT_E_UNSUPPORTED_FORMAT);
            }
            let wfe = unsafe { ptr::read_unaligned(fmt_ptr.cast::<WaveFormatExtensible>()) };
            let sub = wfe.SubFormat;
            let raw_mask = wfe.dwChannelMask;
            let valid = if wfe.wValidBitsPerSample == 0 {
                bits
            } else {
                wfe.wValidBitsPerSample
            };
            if sub == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT && bits == 32 && valid == 32 {
                info.format = SPA_AUDIO_FORMAT_F32_LE;
            } else if sub == KSDATAFORMAT_SUBTYPE_PCM && valid > 0 && valid <= bits {
                info.format = match (bits, valid) {
                    (8, 8) => SPA_AUDIO_FORMAT_U8,
                    (16, 16) => SPA_AUDIO_FORMAT_S16_LE,
                    (24, 24) => SPA_AUDIO_FORMAT_S24_LE,
                    (32, 32) | (32, 24) => SPA_AUDIO_FORMAT_S32_LE,
                    _ => return Err(AUDCLNT_E_UNSUPPORTED_FORMAT),
                };
            } else {
                return Err(AUDCLNT_E_UNSUPPORTED_FORMAT);
            }
            if raw_mask & SPEAKER_RESERVED != 0 {
                return Err(AUDCLNT_E_UNSUPPORTED_FORMAT);
            }
            mask = if raw_mask == 0 || raw_mask & SPEAKER_ALL != 0 {
                get_channel_mask(channels)
            } else {
                raw_mask
            };
        }
        _ => return Err(AUDCLNT_E_UNSUPPORTED_FORMAT),
    }

    let mut idx = 0usize;
    let mut bit = 0usize;
    while bit < SPA_POS_FROM_WFX.len() && idx < channels as usize {
        if mask & (1u32 << bit) != 0 {
            info.position[idx] = SPA_POS_FROM_WFX[bit];
            idx += 1;
        }
        bit += 1;
    }
    if mask == SPEAKER_FRONT_CENTER && channels >= 1 {
        info.position[0] = SPA_AUDIO_CHANNEL_MONO;
    }
    if idx < channels as usize && channels <= 2 {
        info.position[0] = if channels == 1 {
            SPA_AUDIO_CHANNEL_MONO
        } else {
            SPA_AUDIO_CHANNEL_FL
        };
        if channels == 2 {
            info.position[1] = SPA_AUDIO_CHANNEL_FR;
        }
    }
    Ok(info)
}

/// Serialize `SPA_PARAM_EnumFormat` raw audio POD matching `spa_format_audio_raw_build`.
/// Returns total byte length written into `out` (8-byte aligned), or 0 if `out` is too small.
pub fn build_audio_enum_format_pod(info: &SpaAudioInfoRaw, out: &mut [u8]) -> usize {
    let ch = info.channels as usize;
    let arr_data_bytes = ch * 4;
    let arr_pod_size = 8 + arr_data_bytes;
    let arr_total_padded = (8 + arr_pod_size + 7) & !7;
    // 5 scalar properties * 24 bytes + position prop header (8) + arr_total_padded
    let body_size = 8 + 5 * 24 + 8 + arr_total_padded;
    let total_size = 8 + body_size;
    if total_size > out.len() {
        return 0;
    }

    let mut w = 0usize;
    let push_u32 = |buf: &mut [u8], pos: &mut usize, v: u32| {
        buf[*pos..*pos + 4].copy_from_slice(&v.to_le_bytes());
        *pos += 4;
    };
    let push_scalar_prop = |buf: &mut [u8], pos: &mut usize, key: u32, ptype: u32, val: u32| {
        push_u32(buf, pos, key);
        push_u32(buf, pos, 0); // flags
        push_u32(buf, pos, 4); // pod size
        push_u32(buf, pos, ptype);
        push_u32(buf, pos, val);
        push_u32(buf, pos, 0); // 8-byte alignment pad
    };

    push_u32(out, &mut w, body_size as u32);
    push_u32(out, &mut w, SPA_TYPE_OBJECT);
    push_u32(out, &mut w, SPA_TYPE_OBJECT_FORMAT);
    push_u32(out, &mut w, SPA_PARAM_ENUM_FORMAT);
    push_scalar_prop(out, &mut w, SPA_FORMAT_MEDIA_TYPE, SPA_TYPE_ID, SPA_MEDIA_TYPE_AUDIO);
    push_scalar_prop(out, &mut w, SPA_FORMAT_MEDIA_SUBTYPE, SPA_TYPE_ID, SPA_MEDIA_SUBTYPE_RAW);
    push_scalar_prop(out, &mut w, SPA_FORMAT_AUDIO_FORMAT, SPA_TYPE_ID, info.format);
    push_scalar_prop(out, &mut w, SPA_FORMAT_AUDIO_RATE, SPA_TYPE_INT, info.rate);
    push_scalar_prop(out, &mut w, SPA_FORMAT_AUDIO_CHANNELS, SPA_TYPE_INT, info.channels);

    push_u32(out, &mut w, SPA_FORMAT_AUDIO_POSITION);
    push_u32(out, &mut w, 0);
    push_u32(out, &mut w, arr_pod_size as u32);
    push_u32(out, &mut w, SPA_TYPE_ARRAY);
    push_u32(out, &mut w, 4); // child size
    push_u32(out, &mut w, SPA_TYPE_ID);
    let mut i = 0;
    while i < ch {
        push_u32(out, &mut w, info.position[i]);
        i += 1;
    }
    if ch & 1 != 0 {
        push_u32(out, &mut w, 0);
    }
    w
}

/// Fill `buf` with format-appropriate silence.
pub fn silence_pcm(fmt: u32, buf: &mut [u8]) {
    let fill = match fmt {
        SPA_AUDIO_FORMAT_U8 => 0x80,
        SPA_AUDIO_FORMAT_ALAW => 0xD5,
        SPA_AUDIO_FORMAT_ULAW => 0xFF,
        _ => 0x00,
    };
    buf.fill(fill);
}

/// Apply per-channel volume multipliers in-place on PCM buffer (skips work when unity/all-zero).
pub fn apply_volume_pcm(fmt: u32, channels: u32, vol: &[f32], buf: &mut [u8]) {
    let ch = channels as usize;
    if ch == 0 || buf.is_empty() || vol.len() < ch {
        return;
    }
    let mut adjust = false;
    let mut mute = 0usize;
    let mut c = 0usize;
    while c < ch {
        let v = vol[c];
        if v != 1.0 {
            adjust = true;
        }
        if v == 0.0 {
            mute += 1;
        }
        c += 1;
    }
    if mute == ch {
        silence_pcm(fmt, buf);
        return;
    }
    if !adjust {
        return;
    }

    match fmt {
        SPA_AUDIO_FORMAT_F32_LE => {
            let samples = buf.len() / 4;
            let mut i = 0usize;
            while i < samples {
                let off = i * 4;
                let s = f32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
                let out = s * vol[i % ch];
                buf[off..off + 4].copy_from_slice(&out.to_le_bytes());
                i += 1;
            }
        }
        SPA_AUDIO_FORMAT_S16_LE => {
            let samples = buf.len() / 2;
            let mut i = 0usize;
            while i < samples {
                let off = i * 2;
                let s = i16::from_le_bytes([buf[off], buf[off + 1]]) as f32;
                let out = (s * vol[i % ch]) as i16;
                buf[off..off + 2].copy_from_slice(&out.to_le_bytes());
                i += 1;
            }
        }
        SPA_AUDIO_FORMAT_S32_LE => {
            let samples = buf.len() / 4;
            let mut i = 0usize;
            while i < samples {
                let off = i * 4;
                let s = i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as f64;
                let out = (s * vol[i % ch] as f64) as i32;
                buf[off..off + 4].copy_from_slice(&out.to_le_bytes());
                i += 1;
            }
        }
        SPA_AUDIO_FORMAT_U8 => {
            for (i, b) in buf.iter_mut().enumerate() {
                let s = (*b as i32 - 128) as f32;
                *b = ((s * vol[i % ch]) as i32 + 128).clamp(0, 255) as u8;
            }
        }
        SPA_AUDIO_FORMAT_S24_LE => {
            let samples = buf.len() / 3;
            let mut i = 0usize;
            while i < samples {
                let off = i * 3;
                let raw = ((buf[off] as i32) << 8)
                    | ((buf[off + 1] as i32) << 16)
                    | ((buf[off + 2] as i32) << 24);
                let out = ((raw as f64) * vol[i % ch] as f64) as i32;
                buf[off] = (out >> 8) as u8;
                buf[off + 1] = (out >> 16) as u8;
                buf[off + 2] = (out >> 24) as u8;
                i += 1;
            }
        }
        _ => {}
    }
}

/// Build a `WaveFormatExtensible` mix format (32-bit float IEEE PCM).
pub fn make_mix_format(rate: u32, channels: u16, mask: u32) -> WaveFormatExtensible {
    let block_align = channels * 4;
    WaveFormatExtensible {
        Format: WaveFormatEx {
            wFormatTag: WAVE_FORMAT_EXTENSIBLE,
            nChannels: channels,
            nSamplesPerSec: rate,
            nAvgBytesPerSec: rate * block_align as u32,
            nBlockAlign: block_align,
            wBitsPerSample: 32,
            cbSize: 22,
        },
        wValidBitsPerSample: 32,
        dwChannelMask: if mask != 0 {
            mask
        } else {
            get_channel_mask(channels as u32)
        },
        SubFormat: KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
    }
}

/// Parse an unsigned decimal integer from ASCII bytes.
pub fn parse_u32_ascii(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u32;
    let mut saw_digit = false;
    for &b in bytes {
        if b.is_ascii_digit() {
            saw_digit = true;
            val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
        } else if !saw_digit && (b == b' ' || b == b'\t') {
            continue;
        } else {
            break;
        }
    }
    saw_digit.then_some(val)
}

/// Extract the value of `"name":"..."` from a PipeWire JSON metadata value into `dst` (NUL-terminated).
pub fn parse_json_name_field(json: &[u8], dst: &mut [u8]) -> bool {
    let key = b"\"name\"";
    if json.len() < key.len() || dst.is_empty() {
        return false;
    }
    let mut i = 0usize;
    let mut found = None;
    while i + key.len() <= json.len() {
        if &json[i..i + key.len()] == key {
            found = Some(i + key.len());
            break;
        }
        i += 1;
    }
    let Some(mut p) = found else {
        return false;
    };
    while p < json.len() && matches!(json[p], b' ' | b'\t' | b'\r' | b'\n') {
        p += 1;
    }
    if p >= json.len() || json[p] != b':' {
        return false;
    }
    p += 1;
    while p < json.len() && matches!(json[p], b' ' | b'\t' | b'\r' | b'\n') {
        p += 1;
    }
    if p >= json.len() || json[p] != b'"' {
        return false;
    }
    p += 1;
    let mut out = 0usize;
    while p < json.len() && out + 1 < dst.len() {
        let ch = json[p];
        if ch == b'"' {
            dst[out] = 0;
            return true;
        }
        if ch == b'\\' && p + 1 < json.len() {
            p += 1;
            dst[out] = json[p];
        } else {
            dst[out] = ch;
        }
        out += 1;
        p += 1;
    }
    dst[out] = 0;
    false
}

/// Copy a UTF-8 byte slice into a fixed-size NUL-terminated buffer.
pub fn copy_cbytes(dst: &mut [u8], src: &[u8]) {
    if dst.is_empty() {
        return;
    }
    let n = src.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&src[..n]);
    dst[n] = 0;
}

/// Convert UTF-8 bytes into UTF-16LE NUL-terminated code units (BMP + replacement).
pub fn utf8_to_utf16_buf(src: &[u8], dst: &mut [u16]) -> usize {
    if dst.is_empty() {
        return 0;
    }
    let mut i = 0usize;
    let mut o = 0usize;
    while i < src.len() && o + 1 < dst.len() {
        let b0 = src[i];
        if b0 == 0 {
            break;
        }
        if b0 < 0x80 {
            dst[o] = b0 as u16;
            i += 1;
            o += 1;
        } else if b0 & 0xE0 == 0xC0 && i + 1 < src.len() {
            let cp = (((b0 & 0x1F) as u16) << 6) | ((src[i + 1] & 0x3F) as u16);
            dst[o] = cp;
            i += 2;
            o += 1;
        } else if b0 & 0xF0 == 0xE0 && i + 2 < src.len() {
            let cp = (((b0 & 0x0F) as u16) << 12)
                | (((src[i + 1] & 0x3F) as u16) << 6)
                | ((src[i + 2] & 0x3F) as u16);
            dst[o] = cp;
            i += 3;
            o += 1;
        } else {
            dst[o] = b'?' as u16;
            i += 1;
            o += 1;
        }
    }
    dst[o] = 0;
    o
}

/// Convert a NUL-terminated UTF-16 string to ASCII/UTF-8 into `dst` (NUL-terminated).
///
/// # Safety
/// If non-null, `src` must point to a NUL-terminated UTF-16 string.
pub unsafe fn utf16_to_utf8_buf(src: *const u16, dst: &mut [u8]) -> usize {
    if src.is_null() || dst.is_empty() {
        if !dst.is_empty() {
            dst[0] = 0;
        }
        return 0;
    }
    let mut i = 0usize;
    let mut o = 0usize;
    while o + 1 < dst.len() {
        let cu = unsafe { *src.add(i) };
        if cu == 0 {
            break;
        }
        dst[o] = if cu < 0x80 { cu as u8 } else { b'?' };
        i += 1;
        o += 1;
    }
    dst[o] = 0;
    o
}

/// Compute `period_bytes` safely avoiding overflow.
pub fn calc_period_bytes(period_hns: u64, rate: u32, frame_size: usize) -> Option<usize> {
    if period_hns == 0 || rate == 0 || frame_size == 0 {
        return None;
    }
    let frames = (period_hns as u128)
        .checked_mul(rate as u128)?
        .checked_add(5_000_000)?
        / 10_000_000;
    let frames = frames.max(1) as usize;
    frames.checked_mul(frame_size)
}

/// Write a decimal unsigned integer into `dst` returning bytes written.
pub fn fmt_u32(mut val: u32, dst: &mut [u8]) -> usize {
    let mut tmp = [0u8; 10];
    let mut len = 0usize;
    if val == 0 {
        tmp[0] = b'0';
        len = 1;
    } else {
        while val > 0 && len < tmp.len() {
            tmp[len] = b'0' + (val % 10) as u8;
            val /= 10;
            len += 1;
        }
    }
    let n = len.min(dst.len());
    let mut i = 0;
    while i < n {
        dst[i] = tmp[len - 1 - i];
        i += 1;
    }
    n
}

/// Shared cached audio endpoint metadata.
#[derive(Clone, Copy)]
pub struct DeviceEntry {
    pub pw_name: [u8; 160],
    pub display: [u16; 128],
    pub display_len: usize, // code units excluding NUL
    pub form: u32,
    pub rate: u32,
    pub channels: u16,
    pub channel_mask: u32,
    pub def_period: i64,
    pub min_period: i64,
    pub index: u32,
}

impl DeviceEntry {
    pub const fn empty() -> Self {
        Self {
            pw_name: [0; 160],
            display: [0; 128],
            display_len: 0,
            form: FORM_SPEAKERS,
            rate: 48_000,
            channels: 2,
            channel_mask: KSAUDIO_SPEAKER_STEREO,
            def_period: 100_000,
            min_period: 53_333,
            index: 0,
        }
    }

    pub fn pw_name_bytes(&self) -> &[u8] {
        let mut n = 0;
        while n < self.pw_name.len() && self.pw_name[n] != 0 {
            n += 1;
        }
        &self.pw_name[..n]
    }
}

/// Minimal `c_strlen` returning slice without trailing NUL.
///
/// # Safety
/// If non-null, `p` must point to a NUL-terminated byte string.
pub unsafe fn cstr_bytes<'a>(p: *const c_char) -> &'a [u8] {
    if p.is_null() {
        return b"";
    }
    let ptr = p.cast::<u8>();
    let mut n = 0usize;
    while unsafe { *ptr.add(n) } != 0 {
        n += 1;
    }
    unsafe { core::slice::from_raw_parts(ptr, n) }
}
