//! Minimal `#![no_std]` PE64 stub for `wined3d.dll` in Dolphin Proton.
//!
//! All 14 supported games render via DXVK (DX11/DXGI) or VKD3D-Proton (DX12) and
//! 13/14 ship native `d3dcompiler_47.dll`. This stub preserves all 371 exported
//! ordinals (`@1..@371`) so Wine DLLs with hard imports (`d3d9.dll`, `dxcore.dll`,
//! `d3d11.dll`, `d3d12.dll`, `dxgi.dll`, `d3dcompiler_43/47.dll`) load cleanly and
//! fail over gracefully instead of triggering `STATUS_DLL_NOT_FOUND` / `c0000139`.

#![no_std]
#![no_main]

use core::ffi::c_void;

#[path = "../../common/runtime.rs"]
mod runtime;

const WINED3DERR_NOTAVAILABLE: u32 = 0x8876_086A;
const E_NOTIMPL: u32 = 0x8000_4001;
const VKD3D_ERROR: i32 = -1;

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

/// Stub returning `0` / `NULL` / `void` for lifecycle, factory, and count exports.
#[unsafe(no_mangle)]
extern "C" fn wined3d_stub_zero() -> usize {
    0
}

/// Stub returning `WINED3DERR_NOTAVAILABLE` (`0x8876086A`) for WineD3D `HRESULT` exports.
#[unsafe(no_mangle)]
extern "C" fn wined3d_stub_notavail() -> u32 {
    WINED3DERR_NOTAVAILABLE
}

/// Stub returning `E_NOTIMPL` (`0x80004001`) for vkd3d `HRESULT` exports.
#[unsafe(no_mangle)]
extern "C" fn wined3d_stub_enotimpl() -> u32 {
    E_NOTIMPL
}

/// Stub returning `VKD3D_ERROR` (`-1`) for `vkd3d_shader_*` integer-status exports.
#[unsafe(no_mangle)]
extern "C" fn wined3d_stub_neg1() -> i32 {
    VKD3D_ERROR
}
