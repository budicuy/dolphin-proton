//! `#![no_std]` Rust ELF replacement for Wine's `x86_64-unix/msv1_0.so`.
//!
//! Pure-Rust non-Samba stub matching the 3-entry `__wine_unix_call_funcs` and
//! `__wine_unix_call_wow64_funcs` ABI of `dlls/msv1_0/unixlib.c` without spawning
//! external `ntlm_auth` helpers.

#![no_std]

#[path = "../common/runtime.rs"]
mod runtime;

use core::ffi::{c_int, c_void};
use core::mem::{offset_of, size_of};
use runtime::{
    NtStatus, Ptr32, STATUS_INVALID_PARAMETER, STATUS_SUCCESS, UnixlibEntry, ptr32_to_ptr,
};

const STATUS_UNSUCCESSFUL: NtStatus = 0xC000_0001;
const STATUS_INVALID_HANDLE: NtStatus = 0xC000_0008;
const SEC_E_INTERNAL_ERROR: NtStatus = 0x8009_0304;

const MODE_INVALID: u32 = 0;
const MODE_CLIENT: u32 = 1;
const MODE_SERVER: u32 = 2;

unsafe extern "C" {
    fn close(fd: c_int) -> c_int;
}

#[repr(C)]
struct Arc4Info {
    x: u8,
    y: u8,
    state: [u8; 256],
}

#[repr(C)]
struct NtlmCrypt {
    seq_no: u32,
    arc4info: Arc4Info,
}

#[repr(C)]
struct Ntlm2Crypt {
    send_sign_key: [u8; 16],
    send_seal_key: [u8; 16],
    recv_sign_key: [u8; 16],
    recv_seal_key: [u8; 16],
    send_seq_no: u32,
    recv_seq_no: u32,
    send_arc4info: Arc4Info,
    recv_arc4info: Arc4Info,
}

#[repr(C)]
struct NtlmCryptPair {
    ntlm: NtlmCrypt,
    ntlm2: Ntlm2Crypt,
}

/// Exact ABI match for `struct ntlm_ctx` in `dlls/msv1_0/unixlib.h`.
#[repr(C)]
struct NtlmCtx {
    mode: u32,
    pid: c_int,
    attrs: u32,
    pipe_in: c_int,
    pipe_out: c_int,
    session_key: [u8; 16],
    flags: u32,
    com_buf: u64,
    crypt: NtlmCryptPair,
}

#[repr(C)]
struct ChatParams {
    ctx: *mut NtlmCtx,
    buf: *mut u8,
    buflen: u32,
    retlen: *mut u32,
}

#[repr(C)]
struct ChatParams32 {
    ctx: Ptr32,
    buf: Ptr32,
    buflen: u32,
    retlen: Ptr32,
}

#[repr(C)]
struct ForkParams {
    ctx: *mut NtlmCtx,
    argv: *mut *mut u8,
}

#[repr(C)]
struct ForkParams32 {
    ctx: Ptr32,
    argv: Ptr32,
}

const _: () = {
    assert!(size_of::<NtlmCtx>() == 904);
    assert!(offset_of!(NtlmCtx, mode) == 0);
    assert!(offset_of!(NtlmCtx, pid) == 4);
    assert!(offset_of!(NtlmCtx, pipe_in) == 12);
    assert!(offset_of!(NtlmCtx, pipe_out) == 16);
    assert!(offset_of!(NtlmCtx, com_buf) == 40);
    assert!(size_of::<ChatParams>() == 32);
    assert!(size_of::<ChatParams32>() == 16);
    assert!(size_of::<ForkParams>() == 16);
    assert!(size_of::<ForkParams32>() == 8);
};

unsafe extern "C" fn ntlm_chat(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return SEC_E_INTERNAL_ERROR;
    }
    let params = unsafe { &*(args as *const ChatParams) };
    if params.ctx.is_null() || params.buf.is_null() || params.retlen.is_null() {
        return SEC_E_INTERNAL_ERROR;
    }
    SEC_E_INTERNAL_ERROR
}

unsafe extern "C" fn ntlm_cleanup(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    let ctx = unsafe { &mut *(args as *mut NtlmCtx) };
    if ctx.mode != MODE_CLIENT && ctx.mode != MODE_SERVER {
        return STATUS_INVALID_HANDLE;
    }
    ctx.mode = MODE_INVALID;
    if ctx.pipe_out >= 0 {
        unsafe {
            let _ = close(ctx.pipe_out);
        }
        ctx.pipe_out = -1;
    }
    if ctx.pipe_in >= 0 {
        unsafe {
            let _ = close(ctx.pipe_in);
        }
        ctx.pipe_in = -1;
    }
    ctx.com_buf = 0;
    STATUS_SUCCESS
}

unsafe extern "C" fn ntlm_fork(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const ForkParams) };
    if params.ctx.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let ctx = unsafe { &mut *params.ctx };
    ctx.pid = -1;
    ctx.pipe_in = -1;
    ctx.pipe_out = -1;
    ctx.com_buf = 0;
    STATUS_UNSUCCESSFUL
}

unsafe extern "C" fn wow64_ntlm_chat(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return SEC_E_INTERNAL_ERROR;
    }
    let params32 = unsafe { &*(args as *const ChatParams32) };
    let mut params = ChatParams {
        ctx: ptr32_to_ptr(params32.ctx),
        buf: ptr32_to_ptr(params32.buf),
        buflen: params32.buflen,
        retlen: ptr32_to_ptr(params32.retlen),
    };
    unsafe { ntlm_chat(&raw mut params as *mut c_void) }
}

unsafe extern "C" fn wow64_ntlm_fork(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params32 = unsafe { &*(args as *const ForkParams32) };
    let mut params = ForkParams {
        ctx: ptr32_to_ptr(params32.ctx),
        argv: core::ptr::null_mut(),
    };
    unsafe { ntlm_fork(&raw mut params as *mut c_void) }
}

#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; 3] = [ntlm_chat, ntlm_cleanup, ntlm_fork];

#[unsafe(no_mangle)]
pub static __wine_unix_call_wow64_funcs: [UnixlibEntry; 3] =
    [wow64_ntlm_chat, ntlm_cleanup, wow64_ntlm_fork];
