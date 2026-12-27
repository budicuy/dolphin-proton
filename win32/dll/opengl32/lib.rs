//! Minimal `#![no_std]` Wine-builtin stub for `opengl32.dll` in Dolphin Proton.
//!
//! All 14 supported games render via DXVK (DX11/DXGI) or VKD3D-Proton (DX12).
//! Some Unity/CRIWare DLLs statically import `opengl32.dll`, so all 361 ordinals
//! (`@1..@361`) are exported returning `0` (`NULL` / `FALSE` / `GL_NO_ERROR` —
//! returning `0` for `glGetError` prevents infinite `while (glGetError() != 0)` loops),
//! allowing removal of the 2.38 MiB `x86_64-unix/opengl32.so` backend.

#![no_std]
#![no_main]

use core::ffi::c_void;

#[path = "../../common/runtime.rs"]
mod runtime;

#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    _hinst: *mut c_void,
    _reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    1
}

/// Stub returning `0` (`void` / `NULL` / `FALSE` / `GL_NO_ERROR`) for all 361 exports.
#[unsafe(no_mangle)]
extern "C" fn opengl32_stub_zero() -> usize {
    0
}
