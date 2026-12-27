//! `#![no_std]` Rust ELF replacement for Wine's `x86_64-unix/secur32.so`.
//!
//! Thin GnuTLS Schannel bridge matching the 22-entry `__wine_unix_call_funcs` /
//! `__wine_unix_call_wow64_funcs` ABI of `dlls/secur32/secur32_priv.h` and
//! `dlls/secur32/schannel_gnutls.c`. Loads `libgnutls.so.30` lazily via
//! `dlopen` so `DT_NEEDED` stays strictly `{"libc.so.6"}`.

#![no_std]

#[path = "../common/dlopen.rs"]
mod dlopen;
#[path = "../common/runtime.rs"]
mod runtime;

mod abi;
mod gnutls;

use abi::{
    AllocateCertificateCredentialsParams, AllocateCertificateCredentialsParams32,
    CreateSessionParams, CreateSessionParams32, FreeCertificateCredentialsParams,
    FreeCertificateCredentialsParams32, GetApplicationProtocolParams,
    GetApplicationProtocolParams32, GetCipherInfoParams, GetCipherInfoParams32,
    GetConnectionInfoParams, GetConnectionInfoParams32, GetSessionPeerCertificateParams,
    GetSessionPeerCertificateParams32, GetUniqueChannelBindingParams,
    GetUniqueChannelBindingParams32, HandshakeParams, HandshakeParams32, RecvParams, RecvParams32,
    SecBuffer, SecBuffer32, SecBufferDesc, SecBufferDesc32, SendParams, SendParams32,
    SetApplicationProtocolsParams, SetApplicationProtocolsParams32, SetSessionTargetParams,
    SetSessionTargetParams32,
};
use core::ffi::c_void;
use core::ptr;
use runtime::{NtStatus, STATUS_INVALID_PARAMETER, UnixlibEntry, ptr32_to_const_ptr, ptr32_to_ptr};

const MAX_WOW64_BUFFERS: usize = 8;

unsafe fn secbufferdesc_32to64(
    desc32_ptr: *const SecBufferDesc32,
    out_desc: &mut SecBufferDesc,
    out_bufs: &mut [SecBuffer; MAX_WOW64_BUFFERS],
) -> bool {
    let desc32 = unsafe { &*desc32_ptr };
    let count = desc32.c_buffers as usize;
    if count > MAX_WOW64_BUFFERS {
        return false;
    }
    let bufs32: *const SecBuffer32 = ptr32_to_const_ptr(desc32.p_buffers);
    if count > 0 && bufs32.is_null() {
        return false;
    }
    out_desc.ul_version = desc32.ul_version;
    out_desc.c_buffers = desc32.c_buffers;
    out_desc.p_buffers = out_bufs.as_mut_ptr();
    for i in 0..count {
        let b32 = unsafe { &*bufs32.add(i) };
        out_bufs[i] = SecBuffer {
            cb_buffer: b32.cb_buffer,
            buffer_type: b32.buffer_type,
            pv_buffer: ptr32_to_ptr(b32.pv_buffer),
        };
    }
    true
}

const fn empty_sec_buffer() -> SecBuffer {
    SecBuffer {
        cb_buffer: 0,
        buffer_type: 0,
        pv_buffer: ptr::null_mut(),
    }
}

unsafe extern "C" fn wow64_allocate_certificate_credentials(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const AllocateCertificateCredentialsParams32) };
    let mut params = AllocateCertificateCredentialsParams {
        c: ptr32_to_ptr(p32.c),
        cert_encoding: p32.cert_encoding,
        cert_size: p32.cert_size,
        cert_blob: ptr32_to_ptr(p32.cert_blob),
        key_size: p32.key_size,
        key_blob: ptr32_to_ptr(p32.key_blob),
    };
    unsafe { gnutls::allocate_certificate_credentials((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_create_session(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const CreateSessionParams32) };
    let mut params = CreateSessionParams {
        cred: ptr32_to_ptr(p32.cred),
        session: ptr32_to_ptr(p32.session),
    };
    unsafe { gnutls::create_session((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_free_certificate_credentials(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const FreeCertificateCredentialsParams32) };
    let mut params = FreeCertificateCredentialsParams {
        c: ptr32_to_ptr(p32.c),
    };
    unsafe { gnutls::free_certificate_credentials((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_get_application_protocol(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const GetApplicationProtocolParams32) };
    let mut params = GetApplicationProtocolParams {
        session: p32.session,
        protocol: ptr32_to_ptr(p32.protocol),
    };
    unsafe { gnutls::get_application_protocol((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_get_connection_info(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const GetConnectionInfoParams32) };
    let mut params = GetConnectionInfoParams {
        session: p32.session,
        info: ptr32_to_ptr(p32.info),
    };
    unsafe { gnutls::get_connection_info((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_get_cipher_info(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const GetCipherInfoParams32) };
    let mut params = GetCipherInfoParams {
        session: p32.session,
        info: ptr32_to_ptr(p32.info),
    };
    unsafe { gnutls::get_cipher_info((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_get_session_peer_certificate(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const GetSessionPeerCertificateParams32) };
    let mut params = GetSessionPeerCertificateParams {
        session: p32.session,
        buffer: ptr32_to_ptr(p32.buffer),
        bufsize: ptr32_to_ptr(p32.bufsize),
        retcount: ptr32_to_ptr(p32.retcount),
    };
    unsafe { gnutls::get_session_peer_certificate((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_get_unique_channel_binding(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const GetUniqueChannelBindingParams32) };
    let mut params = GetUniqueChannelBindingParams {
        session: p32.session,
        buffer: ptr32_to_ptr(p32.buffer),
        bufsize: ptr32_to_ptr(p32.bufsize),
    };
    unsafe { gnutls::get_unique_channel_binding((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_handshake(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const HandshakeParams32) };
    let mut in_bufs = [empty_sec_buffer(); MAX_WOW64_BUFFERS];
    let mut in_desc = SecBufferDesc {
        ul_version: 0,
        c_buffers: 0,
        p_buffers: in_bufs.as_mut_ptr(),
    };
    let mut out_bufs = [empty_sec_buffer(); MAX_WOW64_BUFFERS];
    let mut out_desc = SecBufferDesc {
        ul_version: 0,
        c_buffers: 0,
        p_buffers: out_bufs.as_mut_ptr(),
    };

    let input_ptr = if p32.input != 0 {
        if !unsafe { secbufferdesc_32to64(ptr32_to_const_ptr(p32.input), &mut in_desc, &mut in_bufs) }
        {
            return STATUS_INVALID_PARAMETER;
        }
        &raw mut in_desc
    } else {
        ptr::null_mut()
    };
    let output_ptr = if p32.output != 0 {
        if !unsafe {
            secbufferdesc_32to64(ptr32_to_const_ptr(p32.output), &mut out_desc, &mut out_bufs)
        } {
            return STATUS_INVALID_PARAMETER;
        }
        &raw mut out_desc
    } else {
        ptr::null_mut()
    };

    let mut params = HandshakeParams {
        session: p32.session,
        input: input_ptr,
        input_size: p32.input_size,
        output: output_ptr,
        input_offset: ptr32_to_ptr(p32.input_offset),
        output_buffer_idx: ptr32_to_ptr(p32.output_buffer_idx),
        output_offset: ptr32_to_ptr(p32.output_offset),
        control_token: p32.control_token,
        alert_type: p32.alert_type,
        alert_number: p32.alert_number,
    };
    unsafe { gnutls::handshake((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_recv(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const RecvParams32) };
    let mut bufs = [empty_sec_buffer(); MAX_WOW64_BUFFERS];
    let mut desc = SecBufferDesc {
        ul_version: 0,
        c_buffers: 0,
        p_buffers: bufs.as_mut_ptr(),
    };
    let input_ptr = if p32.input != 0 {
        if !unsafe { secbufferdesc_32to64(ptr32_to_const_ptr(p32.input), &mut desc, &mut bufs) } {
            return STATUS_INVALID_PARAMETER;
        }
        &raw mut desc
    } else {
        ptr::null_mut()
    };
    let mut params = RecvParams {
        session: p32.session,
        input: input_ptr,
        input_size: p32.input_size,
        buffer: ptr32_to_ptr(p32.buffer),
        length: ptr32_to_ptr(p32.length),
    };
    unsafe { gnutls::recv((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_send(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const SendParams32) };
    let mut bufs = [empty_sec_buffer(); MAX_WOW64_BUFFERS];
    let mut desc = SecBufferDesc {
        ul_version: 0,
        c_buffers: 0,
        p_buffers: bufs.as_mut_ptr(),
    };
    let output_ptr = if p32.output != 0 {
        if !unsafe { secbufferdesc_32to64(ptr32_to_const_ptr(p32.output), &mut desc, &mut bufs) } {
            return STATUS_INVALID_PARAMETER;
        }
        &raw mut desc
    } else {
        ptr::null_mut()
    };
    let mut params = SendParams {
        session: p32.session,
        output: output_ptr,
        buffer: ptr32_to_const_ptr(p32.buffer),
        length: p32.length,
        output_buffer_idx: ptr32_to_ptr(p32.output_buffer_idx),
        output_offset: ptr32_to_ptr(p32.output_offset),
    };
    unsafe { gnutls::send((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_set_application_protocols(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const SetApplicationProtocolsParams32) };
    let mut params = SetApplicationProtocolsParams {
        session: p32.session,
        buffer: ptr32_to_ptr(p32.buffer),
        buflen: p32.buflen,
    };
    unsafe { gnutls::set_application_protocols((&raw mut params) as *mut c_void) }
}

unsafe extern "C" fn wow64_set_session_target(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const SetSessionTargetParams32) };
    let mut params = SetSessionTargetParams {
        session: p32.session,
        target: ptr32_to_const_ptr(p32.target),
    };
    unsafe { gnutls::set_session_target((&raw mut params) as *mut c_void) }
}

#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; 22] = [
    gnutls::process_attach,
    gnutls::process_detach,
    gnutls::allocate_certificate_credentials,
    gnutls::create_session,
    gnutls::dispose_session,
    gnutls::free_certificate_credentials,
    gnutls::get_application_protocol,
    gnutls::get_cipher_info,
    gnutls::get_connection_info,
    gnutls::get_enabled_protocols,
    gnutls::get_key_signature_algorithm,
    gnutls::get_max_message_size,
    gnutls::get_session_cipher_block_size,
    gnutls::get_session_peer_certificate,
    gnutls::get_unique_channel_binding,
    gnutls::handshake,
    gnutls::recv,
    gnutls::send,
    gnutls::set_application_protocols,
    gnutls::set_dtls_mtu,
    gnutls::set_session_target,
    gnutls::set_dtls_timeouts,
];

#[unsafe(no_mangle)]
pub static __wine_unix_call_wow64_funcs: [UnixlibEntry; 22] = [
    gnutls::process_attach,
    gnutls::process_detach,
    wow64_allocate_certificate_credentials,
    wow64_create_session,
    gnutls::dispose_session,
    wow64_free_certificate_credentials,
    wow64_get_application_protocol,
    wow64_get_cipher_info,
    wow64_get_connection_info,
    gnutls::get_enabled_protocols,
    gnutls::get_key_signature_algorithm,
    gnutls::get_max_message_size,
    gnutls::get_session_cipher_block_size,
    wow64_get_session_peer_certificate,
    wow64_get_unique_channel_binding,
    wow64_handshake,
    wow64_recv,
    wow64_send,
    wow64_set_application_protocols,
    gnutls::set_dtls_mtu,
    wow64_set_session_target,
    gnutls::set_dtls_timeouts,
];
