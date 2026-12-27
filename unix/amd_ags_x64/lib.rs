//! `#![no_std]` Rust ELF replacement for Wine's `x86_64-unix/amd_ags_x64.so`.
//!
//! Lazily `dlopen`s `libdrm.so.2` and `libdrm_amdgpu.so.1` only when `init` is
//! invoked so `DT_NEEDED` stays strictly `{"libc.so.6"}`. Matches the 2-entry
//! `__wine_unix_call_funcs` ABI of `dlls/amd_ags_x64/unixlib.c` (no WoW64 table).

#![no_std]

#[path = "../common/dlopen.rs"]
mod dlopen;
#[path = "../common/runtime.rs"]
mod runtime;

use core::ffi::{CStr, c_char, c_int, c_void};
use core::mem::{offset_of, size_of};
use core::ptr;
use runtime::{NtStatus, SpinLock, STATUS_INVALID_PARAMETER, STATUS_SUCCESS, UnixlibEntry};

const STATUS_UNSUCCESSFUL: NtStatus = 0xC000_0001;
const STATUS_NOT_FOUND: NtStatus = 0xC000_0225;

const O_RDONLY: c_int = 0;
const O_CLOEXEC: c_int = 0x80_000;

const MAX_DEVICE_COUNT: usize = 64;
const DRM_NODE_RENDER: usize = 2;
const AMDGPU_INFO_DEV_INFO: u32 = 0x16;

// Verified against /usr/include/libdrm/amdgpu_drm.h via clang.
const AMDGPU_VRAM_TYPE_UNKNOWN: u32 = 0;
const AMDGPU_VRAM_TYPE_GDDR1: u32 = 1;
const AMDGPU_VRAM_TYPE_DDR2: u32 = 2;
const AMDGPU_VRAM_TYPE_GDDR3: u32 = 3;
const AMDGPU_VRAM_TYPE_GDDR4: u32 = 4;
const AMDGPU_VRAM_TYPE_GDDR5: u32 = 5;
const AMDGPU_VRAM_TYPE_HBM: u32 = 6;
const AMDGPU_VRAM_TYPE_DDR3: u32 = 7;
const AMDGPU_VRAM_TYPE_DDR4: u32 = 8;
const AMDGPU_VRAM_TYPE_GDDR6: u32 = 9;
const AMDGPU_VRAM_TYPE_DDR5: u32 = 10;
const AMDGPU_VRAM_TYPE_LPDDR4: u32 = 11;
const AMDGPU_VRAM_TYPE_LPDDR5: u32 = 12;

const ASIC_FAMILY_UNKNOWN: u32 = 0;
const ASIC_FAMILY_GCN4: u32 = 5;
const ASIC_FAMILY_VEGA: u32 = 6;
const ASIC_FAMILY_RDNA: u32 = 7;
const ASIC_FAMILY_RDNA2: u32 = 8;
const ASIC_FAMILY_RDNA3: u32 = 9;
const ASIC_FAMILY_RDNA4: u32 = 10;

const FAMILY_UNKNOWN: u32 = 0x00;
const FAMILY_SI: u32 = 0x6E;
const FAMILY_CI: u32 = 0x78;
const FAMILY_KV: u32 = 0x7D;
const FAMILY_POLARIS: u32 = 0x82;
const FAMILY_CZ: u32 = 0x87;
const FAMILY_AI: u32 = 0x8D;
const FAMILY_RV: u32 = 0x8E;
const FAMILY_NV: u32 = 0x8F;
const FAMILY_VGH: u32 = 0x90;
const FAMILY_NV3: u32 = 0x91;
const FAMILY_RMB: u32 = 0x92;
const FAMILY_GFX1103: u32 = 0x94;
const FAMILY_RPL: u32 = 0x95;
const FAMILY_GFX1150: u32 = 0x96;
const FAMILY_MDN: u32 = 0x97;
const FAMILY_GFX12: u32 = 0x98;

const LIBDRM_SONAME: &CStr = c"libdrm.so.2";
const LIBDRM_AMDGPU_SONAME: &CStr = c"libdrm_amdgpu.so.1";

unsafe extern "C" {
    fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
}

/// Verified against `/usr/include/xf86drm.h` via `clang`.
#[repr(C)]
struct DrmDevice {
    nodes: *mut *mut c_char,
    available_nodes: c_int,
    bustype: c_int,
    businfo: *mut c_void,
    deviceinfo: *mut c_void,
}

/// Exact ABI match for `struct get_device_info_params` in `dlls/amd_ags_x64/unixlib.h`.
#[repr(C)]
struct GetDeviceInfoParams {
    device_id: u32,
    _pad: u32,
    asic_family: u32,
    num_cu: u32,
    num_wgp: u32,
    num_rops: u32,
    core_clock: u32,
    memory_clock: u32,
    memory_bandwidth: u32,
    teraflops: f32,
}

#[derive(Clone, Copy)]
struct AmdgpuSummary {
    device_id: u32,
    external_rev: u32,
    family: u32,
    max_engine_clock: u64,
    max_memory_clock: u64,
    cu_active_number: u32,
    num_rb_pipes: u32,
    vram_type: u32,
    vram_bit_width: u32,
}

const EMPTY_SUMMARY: AmdgpuSummary = AmdgpuSummary {
    device_id: 0,
    external_rev: 0,
    family: 0,
    max_engine_clock: 0,
    max_memory_clock: 0,
    cu_active_number: 0,
    num_rb_pipes: 0,
    vram_type: 0,
    vram_bit_width: 0,
};

const AMD_INFO_DEV_SIZE: usize = 448;
const OFF_DEVICE_ID: usize = 0;
const OFF_EXTERNAL_REV: usize = 8;
const OFF_FAMILY: usize = 16;
const OFF_MAX_ENGINE_CLOCK: usize = 32;
const OFF_MAX_MEMORY_CLOCK: usize = 40;
const OFF_CU_ACTIVE_NUMBER: usize = 48;
const OFF_NUM_RB_PIPES: usize = 124;
const OFF_VRAM_TYPE: usize = 176;
const OFF_VRAM_BIT_WIDTH: usize = 180;

const _: () = {
    assert!(size_of::<DrmDevice>() == 32);
    assert!(offset_of!(DrmDevice, nodes) == 0);
    assert!(offset_of!(DrmDevice, available_nodes) == 8);
    assert!(offset_of!(DrmDevice, bustype) == 12);
    assert!(offset_of!(DrmDevice, deviceinfo) == 24);
    assert!(size_of::<GetDeviceInfoParams>() == 40);
    assert!(offset_of!(GetDeviceInfoParams, asic_family) == 8);
    assert!(offset_of!(GetDeviceInfoParams, teraflops) == 36);
};

type DrmGetDevicesFn = unsafe extern "C" fn(*mut *mut DrmDevice, c_int) -> c_int;
type DrmFreeDevicesFn = unsafe extern "C" fn(*mut *mut DrmDevice, c_int);
type AmdgpuInitFn = unsafe extern "C" fn(c_int, *mut u32, *mut u32, *mut *mut c_void) -> c_int;
type AmdgpuQueryInfoFn = unsafe extern "C" fn(*mut c_void, u32, u32, *mut c_void) -> c_int;
type AmdgpuDeinitFn = unsafe extern "C" fn(*mut c_void) -> c_int;

static STATE_LOCK: SpinLock = SpinLock::new();
static mut DEVICE_COUNT: usize = 0;
static mut AMD_INFO: [AmdgpuSummary; MAX_DEVICE_COUNT] = [EMPTY_SUMMARY; MAX_DEVICE_COUNT];

#[inline]
fn read_u32_le(buf: &[u8; AMD_INFO_DEV_SIZE], off: usize) -> u32 {
    u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_u64_le(buf: &[u8; AMD_INFO_DEV_SIZE], off: usize) -> u64 {
    u64::from_ne_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
fn memory_ops_per_clock(vram_type: u32) -> u64 {
    match vram_type {
        AMDGPU_VRAM_TYPE_DDR2
        | AMDGPU_VRAM_TYPE_DDR3
        | AMDGPU_VRAM_TYPE_DDR4
        | AMDGPU_VRAM_TYPE_LPDDR4
        | AMDGPU_VRAM_TYPE_HBM => 2,
        AMDGPU_VRAM_TYPE_DDR5 | AMDGPU_VRAM_TYPE_LPDDR5 | AMDGPU_VRAM_TYPE_GDDR5 => 4,
        AMDGPU_VRAM_TYPE_GDDR6 => 16,
        AMDGPU_VRAM_TYPE_UNKNOWN
        | AMDGPU_VRAM_TYPE_GDDR1
        | AMDGPU_VRAM_TYPE_GDDR3
        | AMDGPU_VRAM_TYPE_GDDR4
        | _ => 0,
    }
}

#[inline]
fn round_div(value: u64, div: u64) -> u64 {
    (value + div / 2) / div
}

fn fill_device_info(info: &AmdgpuSummary, out: &mut GetDeviceInfoParams) {
    let erev = info.external_rev;
    let mut asic_family = match info.family {
        FAMILY_AI | FAMILY_RV => ASIC_FAMILY_VEGA,
        FAMILY_CZ | FAMILY_SI | FAMILY_CI | FAMILY_KV | FAMILY_POLARIS => ASIC_FAMILY_GCN4,
        FAMILY_NV => {
            if (0x01..0x28).contains(&erev) {
                ASIC_FAMILY_RDNA
            } else if (0x28..0x50).contains(&erev) {
                ASIC_FAMILY_RDNA2
            } else {
                ASIC_FAMILY_UNKNOWN
            }
        }
        FAMILY_RMB | FAMILY_RPL | FAMILY_MDN | FAMILY_VGH => ASIC_FAMILY_RDNA2,
        FAMILY_NV3 | FAMILY_GFX1103 | FAMILY_GFX1150 => ASIC_FAMILY_RDNA3,
        FAMILY_GFX12 => ASIC_FAMILY_RDNA4,
        _ => ASIC_FAMILY_UNKNOWN,
    };

    if asic_family == ASIC_FAMILY_UNKNOWN && info.family != FAMILY_UNKNOWN {
        asic_family = if info.family > FAMILY_GFX1150 {
            ASIC_FAMILY_RDNA3
        } else {
            ASIC_FAMILY_GCN4
        };
    }

    out.asic_family = asic_family;
    out.num_cu = info.cu_active_number;
    out.num_wgp = if asic_family >= ASIC_FAMILY_RDNA {
        info.cu_active_number / 2
    } else {
        0
    };
    out.num_rops = info.num_rb_pipes.wrapping_mul(4);

    let max_engine_clock_khz = if info.max_engine_clock != 0 {
        info.max_engine_clock
    } else {
        1_300_000
    };
    let max_memory_clock_khz = if info.max_memory_clock != 0 {
        info.max_memory_clock
    } else {
        687_000
    };

    out.core_clock = round_div(max_engine_clock_khz, 1000) as u32;
    out.memory_clock = round_div(max_memory_clock_khz, 1000) as u32;
    let bw = max_memory_clock_khz
        .wrapping_mul(memory_ops_per_clock(info.vram_type))
        .wrapping_mul(info.vram_bit_width as u64)
        / 8;
    out.memory_bandwidth = round_div(bw, 1000) as u32;
    out.teraflops = 1e-9_f32 * (max_engine_clock_khz as f32) * (info.cu_active_number as f32) * 128.0;
}

unsafe extern "C" fn init(_args: *mut c_void) -> NtStatus {
    STATE_LOCK.lock();
    unsafe { DEVICE_COUNT = 0 };

    let Some(libdrm) = dlopen::load_local(LIBDRM_SONAME) else {
        STATE_LOCK.unlock();
        return STATUS_UNSUCCESSFUL;
    };
    let Some(libamdgpu) = dlopen::load_local(LIBDRM_AMDGPU_SONAME) else {
        dlopen::close(libdrm);
        STATE_LOCK.unlock();
        return STATUS_UNSUCCESSFUL;
    };

    let (
        Some(drm_get_devices),
        Some(drm_free_devices),
        Some(amdgpu_init),
        Some(amdgpu_query_info),
        Some(amdgpu_deinit),
    ) = (
        dlopen::sym::<DrmGetDevicesFn>(libdrm, c"drmGetDevices"),
        dlopen::sym::<DrmFreeDevicesFn>(libdrm, c"drmFreeDevices"),
        dlopen::sym::<AmdgpuInitFn>(libamdgpu, c"amdgpu_device_initialize"),
        dlopen::sym::<AmdgpuQueryInfoFn>(libamdgpu, c"amdgpu_query_info"),
        dlopen::sym::<AmdgpuDeinitFn>(libamdgpu, c"amdgpu_device_deinitialize"),
    )
    else {
        dlopen::close(libamdgpu);
        dlopen::close(libdrm);
        STATE_LOCK.unlock();
        return STATUS_UNSUCCESSFUL;
    };

    let mut devices: [*mut DrmDevice; MAX_DEVICE_COUNT] = [ptr::null_mut(); MAX_DEVICE_COUNT];
    let count = unsafe { drm_get_devices(devices.as_mut_ptr(), MAX_DEVICE_COUNT as c_int) };
    if count <= 0 {
        dlopen::close(libamdgpu);
        dlopen::close(libdrm);
        STATE_LOCK.unlock();
        return STATUS_UNSUCCESSFUL;
    }

    let n = (count as usize).min(MAX_DEVICE_COUNT);
    for dev in devices.iter().take(n) {
        if dev.is_null() {
            continue;
        }
        let dev_ref = unsafe { &**dev };
        if (dev_ref.available_nodes & (1 << DRM_NODE_RENDER)) == 0 || dev_ref.nodes.is_null() {
            continue;
        }
        let render_node = unsafe { *dev_ref.nodes.add(DRM_NODE_RENDER) };
        if render_node.is_null() {
            continue;
        }
        let fd = unsafe { open(render_node, O_RDONLY | O_CLOEXEC) };
        if fd < 0 {
            continue;
        }
        let mut major: u32 = 0;
        let mut minor: u32 = 0;
        let mut handle: *mut c_void = ptr::null_mut();
        if unsafe { amdgpu_init(fd, &raw mut major, &raw mut minor, &raw mut handle) } == 0 {
            let mut raw = [0u8; AMD_INFO_DEV_SIZE];
            let ret = unsafe {
                amdgpu_query_info(
                    handle,
                    AMDGPU_INFO_DEV_INFO,
                    AMD_INFO_DEV_SIZE as u32,
                    raw.as_mut_ptr() as *mut c_void,
                )
            };
            if ret == 0 {
                let idx = unsafe { DEVICE_COUNT };
                if idx < MAX_DEVICE_COUNT {
                    unsafe {
                        let dst = (&raw mut AMD_INFO as *mut AmdgpuSummary).add(idx);
                        *dst = AmdgpuSummary {
                            device_id: read_u32_le(&raw, OFF_DEVICE_ID),
                            external_rev: read_u32_le(&raw, OFF_EXTERNAL_REV),
                            family: read_u32_le(&raw, OFF_FAMILY),
                            max_engine_clock: read_u64_le(&raw, OFF_MAX_ENGINE_CLOCK),
                            max_memory_clock: read_u64_le(&raw, OFF_MAX_MEMORY_CLOCK),
                            cu_active_number: read_u32_le(&raw, OFF_CU_ACTIVE_NUMBER),
                            num_rb_pipes: read_u32_le(&raw, OFF_NUM_RB_PIPES),
                            vram_type: read_u32_le(&raw, OFF_VRAM_TYPE),
                            vram_bit_width: read_u32_le(&raw, OFF_VRAM_BIT_WIDTH),
                        };
                        DEVICE_COUNT = idx + 1;
                    }
                }
            }
            unsafe {
                let _ = amdgpu_deinit(handle);
            }
        }
        unsafe {
            let _ = close(fd);
        }
    }

    unsafe { drm_free_devices(devices.as_mut_ptr(), count) };
    dlopen::close(libamdgpu);
    dlopen::close(libdrm);
    STATE_LOCK.unlock();
    STATUS_SUCCESS
}

unsafe extern "C" fn get_device_info(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &mut *(args as *mut GetDeviceInfoParams) };

    STATE_LOCK.lock();
    let count = unsafe { DEVICE_COUNT };
    let base = &raw const AMD_INFO as *const AmdgpuSummary;
    for i in 0..count {
        let info = unsafe { &*base.add(i) };
        if info.device_id == params.device_id {
            fill_device_info(info, params);
            STATE_LOCK.unlock();
            return STATUS_SUCCESS;
        }
    }
    STATE_LOCK.unlock();
    STATUS_NOT_FOUND
}

#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; 2] = [init, get_device_info];
