//! C ABI structs, constants, and compile-time layout assertions for Wine `dlls/secur32`.
//!
//! Verified via `clang` against Wine `dlls/secur32/secur32_priv.h`, `schannel_gnutls.c`,
//! `include/schannel.h`, `include/sspi.h`, `include/wincrypt.h`, and `include/ntstatus.h`.

use crate::runtime::{NtStatus, Ptr32};
use core::mem::{offset_of, size_of};

pub const STATUS_INTERNAL_ERROR: NtStatus = 0xC000_00E5;
pub const STATUS_NOT_SUPPORTED: NtStatus = 0xC000_00BB;

pub const SEC_E_OK: NtStatus = 0x0000_0000;
pub const SEC_E_INTERNAL_ERROR: NtStatus = 0x8009_0304;
pub const SEC_E_BUFFER_TOO_SMALL: NtStatus = 0x8009_0321;
pub const SEC_I_CONTINUE_NEEDED: NtStatus = 0x0009_0312;
pub const SEC_I_RENEGOTIATE: NtStatus = 0x0009_0321;

pub const SECPKG_CRED_INBOUND: u32 = 0x0000_0001;
pub const X509_ASN_ENCODING: u32 = 0x0000_0001;

pub const SEC_APP_PROTO_NEGO_STATUS_SUCCESS: u32 = 1;
pub const SEC_APP_PROTO_NEGO_EXT_ALPN: u32 = 2;

pub const SP_PROT_SSL3_SERVER: u32 = 0x0000_0010;
pub const SP_PROT_SSL3_CLIENT: u32 = 0x0000_0020;
pub const SP_PROT_TLS1_0_SERVER: u32 = 0x0000_0040;
pub const SP_PROT_TLS1_0_CLIENT: u32 = 0x0000_0080;
pub const SP_PROT_TLS1_1_SERVER: u32 = 0x0000_0100;
pub const SP_PROT_TLS1_1_CLIENT: u32 = 0x0000_0200;
pub const SP_PROT_TLS1_2_SERVER: u32 = 0x0000_0400;
pub const SP_PROT_TLS1_2_CLIENT: u32 = 0x0000_0800;
pub const SP_PROT_TLS1_3_SERVER: u32 = 0x0000_1000;
pub const SP_PROT_TLS1_3_CLIENT: u32 = 0x0000_2000;
pub const SP_PROT_DTLS1_0_SERVER: u32 = 0x0001_0000;
pub const SP_PROT_DTLS1_0_CLIENT: u32 = 0x0002_0000;
pub const SP_PROT_DTLS1_2_SERVER: u32 = 0x0004_0000;
pub const SP_PROT_DTLS1_2_CLIENT: u32 = 0x0008_0000;
pub const SP_PROT_DTLS1_X: u32 = 0x000F_0000;

pub const TLS1_ALERT_WARNING: u32 = 1;
pub const TLS1_ALERT_FATAL: u32 = 2;

pub const TLS1_ALERT_CLOSE_NOTIFY: u32 = 0;
pub const TLS1_ALERT_UNEXPECTED_MESSAGE: u32 = 10;
pub const TLS1_ALERT_BAD_RECORD_MAC: u32 = 20;
pub const TLS1_ALERT_DECRYPTION_FAILED: u32 = 21;
pub const TLS1_ALERT_RECORD_OVERFLOW: u32 = 22;
pub const TLS1_ALERT_DECOMPRESSION_FAIL: u32 = 30;
pub const TLS1_ALERT_HANDSHAKE_FAILURE: u32 = 40;
pub const TLS1_ALERT_BAD_CERTIFICATE: u32 = 42;
pub const TLS1_ALERT_UNSUPPORTED_CERT: u32 = 43;
pub const TLS1_ALERT_CERTIFICATE_REVOKED: u32 = 44;
pub const TLS1_ALERT_CERTIFICATE_EXPIRED: u32 = 45;
pub const TLS1_ALERT_CERTIFICATE_UNKNOWN: u32 = 46;
pub const TLS1_ALERT_ILLEGAL_PARAMETER: u32 = 47;
pub const TLS1_ALERT_UNKNOWN_CA: u32 = 48;
pub const TLS1_ALERT_ACCESS_DENIED: u32 = 49;
pub const TLS1_ALERT_DECODE_ERROR: u32 = 50;
pub const TLS1_ALERT_DECRYPT_ERROR: u32 = 51;
pub const TLS1_ALERT_EXPORT_RESTRICTION: u32 = 60;
pub const TLS1_ALERT_PROTOCOL_VERSION: u32 = 70;
pub const TLS1_ALERT_INSUFFIENT_SECURITY: u32 = 71;
pub const TLS1_ALERT_INTERNAL_ERROR: u32 = 80;
pub const TLS1_ALERT_USER_CANCELED: u32 = 90;
pub const TLS1_ALERT_NO_RENEGOTIATION: u32 = 100;
pub const TLS1_ALERT_UNSUPPORTED_EXT: u32 = 110;
pub const TLS1_ALERT_UNKNOWN_PSK_IDENTITY: u32 = 115;
pub const TLS1_ALERT_NO_APP_PROTOCOL: u32 = 120;

pub const CALG_MD2: u32 = 0x0000_8001;
pub const CALG_MD5: u32 = 0x0000_8003;
pub const CALG_SHA1: u32 = 0x0000_8004;
pub const CALG_SHA_256: u32 = 0x0000_800C;
pub const CALG_SHA_384: u32 = 0x0000_800D;
pub const CALG_SHA_512: u32 = 0x0000_800E;
pub const CALG_DES: u32 = 0x0000_6601;
pub const CALG_RC2: u32 = 0x0000_6602;
pub const CALG_3DES: u32 = 0x0000_6603;
pub const CALG_AES_128: u32 = 0x0000_660E;
pub const CALG_AES_192: u32 = 0x0000_660F;
pub const CALG_AES_256: u32 = 0x0000_6610;
pub const CALG_RC4: u32 = 0x0000_6801;
pub const CALG_RSA_SIGN: u32 = 0x0000_2400;
pub const CALG_RSA_KEYX: u32 = 0x0000_A400;
pub const CALG_DH_EPHEM: u32 = 0x0000_AA02;
pub const CALG_ECDH: u32 = 0x0000_AA05;
pub const CALG_ECDH_EPHEM: u32 = 0x0000_AE06;
pub const CALG_ECDSA: u32 = 0x0000_2203;

pub type SchanSession = u64;

#[repr(C)]
pub struct SchanCredentials {
    pub credential_use: u32,
    pub enabled_protocols: u32,
    pub credentials: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SecBuffer {
    pub cb_buffer: u32,
    pub buffer_type: u32,
    pub pv_buffer: *mut core::ffi::c_void,
}

#[repr(C)]
pub struct SecBufferDesc {
    pub ul_version: u32,
    pub c_buffers: u32,
    pub p_buffers: *mut SecBuffer,
}

#[repr(C)]
pub struct SecBuffer32 {
    pub cb_buffer: u32,
    pub buffer_type: u32,
    pub pv_buffer: Ptr32,
}

#[repr(C)]
pub struct SecBufferDesc32 {
    pub ul_version: u32,
    pub c_buffers: u32,
    pub p_buffers: Ptr32,
}

#[repr(C)]
pub struct SecPkgContextApplicationProtocol {
    pub proto_nego_status: u32,
    pub proto_nego_ext: u32,
    pub protocol_id_size: u8,
    pub protocol_id: [u8; 255],
}

#[repr(C)]
pub struct SecPkgContextConnectionInfo {
    pub dw_protocol: u32,
    pub ai_cipher: u32,
    pub dw_cipher_strength: u32,
    pub ai_hash: u32,
    pub dw_hash_strength: u32,
    pub ai_exch: u32,
    pub dw_exch_strength: u32,
}

#[repr(C)]
pub struct SecPkgContextCipherInfo {
    pub dw_version: u32,
    pub dw_protocol: u32,
    pub dw_cipher_suite: u32,
    pub dw_base_cipher_suite: u32,
    pub sz_cipher_suite: [u16; 64],
    pub sz_cipher: [u16; 64],
    pub dw_cipher_len: u32,
    pub dw_cipher_block_len: u32,
    pub sz_hash: [u16; 64],
    pub dw_hash_len: u32,
    pub sz_exchange: [u16; 64],
    pub dw_min_exchange_len: u32,
    pub dw_max_exchange_len: u32,
    pub sz_certificate: [u16; 64],
    pub dw_key_type: u32,
}

#[repr(C)]
pub struct SessionParams {
    pub session: SchanSession,
}

#[repr(C)]
pub struct AllocateCertificateCredentialsParams {
    pub c: *mut SchanCredentials,
    pub cert_encoding: u32,
    pub cert_size: u32,
    pub cert_blob: *mut u8,
    pub key_size: u32,
    pub key_blob: *mut u8,
}

#[repr(C)]
pub struct AllocateCertificateCredentialsParams32 {
    pub c: Ptr32,
    pub cert_encoding: u32,
    pub cert_size: u32,
    pub cert_blob: Ptr32,
    pub key_size: u32,
    pub key_blob: Ptr32,
}

#[repr(C)]
pub struct CreateSessionParams {
    pub cred: *mut SchanCredentials,
    pub session: *mut SchanSession,
}

#[repr(C)]
pub struct CreateSessionParams32 {
    pub cred: Ptr32,
    pub session: Ptr32,
}

#[repr(C)]
pub struct FreeCertificateCredentialsParams {
    pub c: *mut SchanCredentials,
}

#[repr(C)]
pub struct FreeCertificateCredentialsParams32 {
    pub c: Ptr32,
}

#[repr(C)]
pub struct GetApplicationProtocolParams {
    pub session: SchanSession,
    pub protocol: *mut SecPkgContextApplicationProtocol,
}

#[repr(C)]
pub struct GetApplicationProtocolParams32 {
    pub session: SchanSession,
    pub protocol: Ptr32,
}

#[repr(C)]
pub struct GetConnectionInfoParams {
    pub session: SchanSession,
    pub info: *mut SecPkgContextConnectionInfo,
}

#[repr(C)]
pub struct GetConnectionInfoParams32 {
    pub session: SchanSession,
    pub info: Ptr32,
}

#[repr(C)]
pub struct GetCipherInfoParams {
    pub session: SchanSession,
    pub info: *mut SecPkgContextCipherInfo,
}

#[repr(C)]
pub struct GetCipherInfoParams32 {
    pub session: SchanSession,
    pub info: Ptr32,
}

#[repr(C)]
pub struct GetSessionPeerCertificateParams {
    pub session: SchanSession,
    pub buffer: *mut u8,
    pub bufsize: *mut u32,
    pub retcount: *mut u32,
}

#[repr(C)]
pub struct GetSessionPeerCertificateParams32 {
    pub session: SchanSession,
    pub buffer: Ptr32,
    pub bufsize: Ptr32,
    pub retcount: Ptr32,
}

#[repr(C)]
pub struct GetUniqueChannelBindingParams {
    pub session: SchanSession,
    pub buffer: *mut core::ffi::c_void,
    pub bufsize: *mut u32,
}

#[repr(C)]
pub struct GetUniqueChannelBindingParams32 {
    pub session: SchanSession,
    pub buffer: Ptr32,
    pub bufsize: Ptr32,
}

#[repr(C)]
pub struct HandshakeParams {
    pub session: SchanSession,
    pub input: *mut SecBufferDesc,
    pub input_size: u32,
    pub output: *mut SecBufferDesc,
    pub input_offset: *mut u32,
    pub output_buffer_idx: *mut i32,
    pub output_offset: *mut u32,
    pub control_token: u32,
    pub alert_type: u32,
    pub alert_number: u32,
}

#[repr(C)]
pub struct HandshakeParams32 {
    pub session: SchanSession,
    pub input: Ptr32,
    pub input_size: u32,
    pub output: Ptr32,
    pub input_offset: Ptr32,
    pub output_buffer_idx: Ptr32,
    pub output_offset: Ptr32,
    pub control_token: u32,
    pub alert_type: u32,
    pub alert_number: u32,
}

#[repr(C)]
pub struct RecvParams {
    pub session: SchanSession,
    pub input: *mut SecBufferDesc,
    pub input_size: u32,
    pub buffer: *mut core::ffi::c_void,
    pub length: *mut u32,
}

#[repr(C)]
pub struct RecvParams32 {
    pub session: SchanSession,
    pub input: Ptr32,
    pub input_size: u32,
    pub buffer: Ptr32,
    pub length: Ptr32,
}

#[repr(C)]
pub struct SendParams {
    pub session: SchanSession,
    pub output: *mut SecBufferDesc,
    pub buffer: *const core::ffi::c_void,
    pub length: u32,
    pub output_buffer_idx: *mut i32,
    pub output_offset: *mut u32,
}

#[repr(C)]
pub struct SendParams32 {
    pub session: SchanSession,
    pub output: Ptr32,
    pub buffer: Ptr32,
    pub length: u32,
    pub output_buffer_idx: Ptr32,
    pub output_offset: Ptr32,
}

#[repr(C)]
pub struct SetApplicationProtocolsParams {
    pub session: SchanSession,
    pub buffer: *mut u8,
    pub buflen: u32,
}

#[repr(C)]
pub struct SetApplicationProtocolsParams32 {
    pub session: SchanSession,
    pub buffer: Ptr32,
    pub buflen: u32,
}

#[repr(C)]
pub struct SetDtlsMtuParams {
    pub session: SchanSession,
    pub mtu: u32,
}

#[repr(C)]
pub struct SetSessionTargetParams {
    pub session: SchanSession,
    pub target: *const u8,
}

#[repr(C)]
pub struct SetSessionTargetParams32 {
    pub session: SchanSession,
    pub target: Ptr32,
}

#[repr(C)]
pub struct SetDtlsTimeoutsParams {
    pub session: SchanSession,
    pub retrans_timeout: u32,
    pub total_timeout: u32,
}

const _: () = {
    assert!(size_of::<SchanCredentials>() == 16);
    assert!(offset_of!(SchanCredentials, enabled_protocols) == 4);
    assert!(offset_of!(SchanCredentials, credentials) == 8);

    assert!(size_of::<SecBuffer>() == 16);
    assert!(offset_of!(SecBuffer, buffer_type) == 4);
    assert!(offset_of!(SecBuffer, pv_buffer) == 8);
    assert!(size_of::<SecBufferDesc>() == 16);
    assert!(offset_of!(SecBufferDesc, c_buffers) == 4);
    assert!(offset_of!(SecBufferDesc, p_buffers) == 8);
    assert!(size_of::<SecBuffer32>() == 12);
    assert!(size_of::<SecBufferDesc32>() == 12);

    assert!(size_of::<SecPkgContextApplicationProtocol>() == 264);
    assert!(offset_of!(SecPkgContextApplicationProtocol, proto_nego_ext) == 4);
    assert!(offset_of!(SecPkgContextApplicationProtocol, protocol_id_size) == 8);
    assert!(offset_of!(SecPkgContextApplicationProtocol, protocol_id) == 9);

    assert!(size_of::<SecPkgContextConnectionInfo>() == 28);
    assert!(offset_of!(SecPkgContextConnectionInfo, dw_exch_strength) == 24);

    assert!(size_of::<SecPkgContextCipherInfo>() == 680);
    assert!(offset_of!(SecPkgContextCipherInfo, sz_cipher_suite) == 16);
    assert!(offset_of!(SecPkgContextCipherInfo, sz_cipher) == 144);
    assert!(offset_of!(SecPkgContextCipherInfo, dw_cipher_len) == 272);
    assert!(offset_of!(SecPkgContextCipherInfo, dw_cipher_block_len) == 276);
    assert!(offset_of!(SecPkgContextCipherInfo, sz_hash) == 280);
    assert!(offset_of!(SecPkgContextCipherInfo, dw_hash_len) == 408);
    assert!(offset_of!(SecPkgContextCipherInfo, sz_exchange) == 412);
    assert!(offset_of!(SecPkgContextCipherInfo, dw_min_exchange_len) == 540);
    assert!(offset_of!(SecPkgContextCipherInfo, dw_max_exchange_len) == 544);
    assert!(offset_of!(SecPkgContextCipherInfo, sz_certificate) == 548);
    assert!(offset_of!(SecPkgContextCipherInfo, dw_key_type) == 676);

    assert!(size_of::<SessionParams>() == 8);
    assert!(size_of::<AllocateCertificateCredentialsParams>() == 40);
    assert!(offset_of!(AllocateCertificateCredentialsParams, cert_encoding) == 8);
    assert!(offset_of!(AllocateCertificateCredentialsParams, cert_size) == 12);
    assert!(offset_of!(AllocateCertificateCredentialsParams, cert_blob) == 16);
    assert!(offset_of!(AllocateCertificateCredentialsParams, key_size) == 24);
    assert!(offset_of!(AllocateCertificateCredentialsParams, key_blob) == 32);
    assert!(size_of::<AllocateCertificateCredentialsParams32>() == 24);

    assert!(size_of::<CreateSessionParams>() == 16);
    assert!(size_of::<CreateSessionParams32>() == 8);
    assert!(size_of::<FreeCertificateCredentialsParams>() == 8);
    assert!(size_of::<FreeCertificateCredentialsParams32>() == 4);

    assert!(size_of::<GetApplicationProtocolParams>() == 16);
    assert!(size_of::<GetApplicationProtocolParams32>() == 16);
    assert!(size_of::<GetConnectionInfoParams>() == 16);
    assert!(size_of::<GetConnectionInfoParams32>() == 16);
    assert!(size_of::<GetCipherInfoParams>() == 16);
    assert!(size_of::<GetCipherInfoParams32>() == 16);

    assert!(size_of::<GetSessionPeerCertificateParams>() == 32);
    assert!(offset_of!(GetSessionPeerCertificateParams, bufsize) == 16);
    assert!(offset_of!(GetSessionPeerCertificateParams, retcount) == 24);
    assert!(size_of::<GetSessionPeerCertificateParams32>() == 24);

    assert!(size_of::<GetUniqueChannelBindingParams>() == 24);
    assert!(offset_of!(GetUniqueChannelBindingParams, bufsize) == 16);
    assert!(size_of::<GetUniqueChannelBindingParams32>() == 16);

    assert!(size_of::<HandshakeParams>() == 72);
    assert!(offset_of!(HandshakeParams, input_size) == 16);
    assert!(offset_of!(HandshakeParams, output) == 24);
    assert!(offset_of!(HandshakeParams, input_offset) == 32);
    assert!(offset_of!(HandshakeParams, output_buffer_idx) == 40);
    assert!(offset_of!(HandshakeParams, output_offset) == 48);
    assert!(offset_of!(HandshakeParams, control_token) == 56);
    assert!(offset_of!(HandshakeParams, alert_type) == 60);
    assert!(offset_of!(HandshakeParams, alert_number) == 64);
    assert!(size_of::<HandshakeParams32>() == 48);
    assert!(offset_of!(HandshakeParams32, control_token) == 32);
    assert!(offset_of!(HandshakeParams32, alert_type) == 36);
    assert!(offset_of!(HandshakeParams32, alert_number) == 40);

    assert!(size_of::<RecvParams>() == 40);
    assert!(offset_of!(RecvParams, buffer) == 24);
    assert!(offset_of!(RecvParams, length) == 32);
    assert!(size_of::<RecvParams32>() == 24);
    assert!(offset_of!(RecvParams32, input_size) == 12);
    assert!(offset_of!(RecvParams32, buffer) == 16);
    assert!(offset_of!(RecvParams32, length) == 20);

    assert!(size_of::<SendParams>() == 48);
    assert!(offset_of!(SendParams, buffer) == 16);
    assert!(offset_of!(SendParams, length) == 24);
    assert!(offset_of!(SendParams, output_buffer_idx) == 32);
    assert!(offset_of!(SendParams, output_offset) == 40);
    assert!(size_of::<SendParams32>() == 32);
    assert!(offset_of!(SendParams32, length) == 16);
    assert!(offset_of!(SendParams32, output_buffer_idx) == 20);
    assert!(offset_of!(SendParams32, output_offset) == 24);

    assert!(size_of::<SetApplicationProtocolsParams>() == 24);
    assert!(offset_of!(SetApplicationProtocolsParams, buflen) == 16);
    assert!(size_of::<SetApplicationProtocolsParams32>() == 16);
    assert!(offset_of!(SetApplicationProtocolsParams32, buffer) == 8);
    assert!(offset_of!(SetApplicationProtocolsParams32, buflen) == 12);

    assert!(size_of::<SetDtlsMtuParams>() == 16);
    assert!(size_of::<SetSessionTargetParams>() == 16);
    assert!(size_of::<SetSessionTargetParams32>() == 16);
    assert!(size_of::<SetDtlsTimeoutsParams>() == 16);
    assert!(offset_of!(SetDtlsTimeoutsParams, retrans_timeout) == 8);
    assert!(offset_of!(SetDtlsTimeoutsParams, total_timeout) == 12);
};
