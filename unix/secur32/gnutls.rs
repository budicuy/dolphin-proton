//! Thin lazy-`dlopen` bridge to `libgnutls.so.30` matching Wine `dlls/secur32/schannel_gnutls.c`.

use crate::abi::{
    AllocateCertificateCredentialsParams, CALG_3DES, CALG_AES_128, CALG_AES_192, CALG_AES_256,
    CALG_DES, CALG_DH_EPHEM, CALG_ECDH, CALG_ECDH_EPHEM, CALG_ECDSA, CALG_MD2, CALG_MD5, CALG_RC2,
    CALG_RC4, CALG_RSA_KEYX, CALG_RSA_SIGN, CALG_SHA_256, CALG_SHA_384, CALG_SHA_512, CALG_SHA1,
    CreateSessionParams, FreeCertificateCredentialsParams, GetApplicationProtocolParams,
    GetCipherInfoParams, GetConnectionInfoParams, GetSessionPeerCertificateParams,
    GetUniqueChannelBindingParams, HandshakeParams, RecvParams, SEC_APP_PROTO_NEGO_EXT_ALPN,
    SEC_APP_PROTO_NEGO_STATUS_SUCCESS, SEC_E_BUFFER_TOO_SMALL, SEC_E_INTERNAL_ERROR, SEC_E_OK,
    SEC_I_CONTINUE_NEEDED, SEC_I_RENEGOTIATE, SECPKG_CRED_INBOUND, SP_PROT_DTLS1_0_CLIENT,
    SP_PROT_DTLS1_0_SERVER, SP_PROT_DTLS1_2_CLIENT, SP_PROT_DTLS1_2_SERVER, SP_PROT_DTLS1_X,
    SP_PROT_SSL3_CLIENT, SP_PROT_SSL3_SERVER, SP_PROT_TLS1_0_CLIENT, SP_PROT_TLS1_0_SERVER,
    SP_PROT_TLS1_1_CLIENT, SP_PROT_TLS1_1_SERVER, SP_PROT_TLS1_2_CLIENT, SP_PROT_TLS1_2_SERVER,
    SP_PROT_TLS1_3_CLIENT, SP_PROT_TLS1_3_SERVER, STATUS_INTERNAL_ERROR, STATUS_NOT_SUPPORTED,
    SecBufferDesc, SendParams, SessionParams, SetApplicationProtocolsParams, SetDtlsMtuParams,
    SetDtlsTimeoutsParams, SetSessionTargetParams, TLS1_ALERT_ACCESS_DENIED,
    TLS1_ALERT_BAD_CERTIFICATE, TLS1_ALERT_BAD_RECORD_MAC, TLS1_ALERT_CERTIFICATE_EXPIRED,
    TLS1_ALERT_CERTIFICATE_REVOKED, TLS1_ALERT_CERTIFICATE_UNKNOWN, TLS1_ALERT_CLOSE_NOTIFY,
    TLS1_ALERT_DECODE_ERROR, TLS1_ALERT_DECOMPRESSION_FAIL, TLS1_ALERT_DECRYPT_ERROR,
    TLS1_ALERT_DECRYPTION_FAILED, TLS1_ALERT_EXPORT_RESTRICTION, TLS1_ALERT_FATAL,
    TLS1_ALERT_HANDSHAKE_FAILURE, TLS1_ALERT_ILLEGAL_PARAMETER, TLS1_ALERT_INSUFFIENT_SECURITY,
    TLS1_ALERT_INTERNAL_ERROR, TLS1_ALERT_NO_APP_PROTOCOL, TLS1_ALERT_NO_RENEGOTIATION,
    TLS1_ALERT_PROTOCOL_VERSION, TLS1_ALERT_RECORD_OVERFLOW, TLS1_ALERT_UNEXPECTED_MESSAGE,
    TLS1_ALERT_UNKNOWN_CA, TLS1_ALERT_UNKNOWN_PSK_IDENTITY, TLS1_ALERT_UNSUPPORTED_CERT,
    TLS1_ALERT_UNSUPPORTED_EXT, TLS1_ALERT_USER_CANCELED, TLS1_ALERT_WARNING, X509_ASN_ENCODING,
};
use crate::dlopen::{self, LibHandle};
use crate::runtime::{
    NtStatus, STATUS_DLL_NOT_FOUND, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_SUCCESS,
    SpinLock, c_streq, c_strlen, zeroize_bytes,
};
use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int, c_uint, c_void};
use core::ptr;
use core::slice;

const EAGAIN: c_int = 11;

const GNUTLS_E_SUCCESS: c_int = 0;
const GNUTLS_E_AGAIN: c_int = -28;
const GNUTLS_E_INTERRUPTED: c_int = -52;
const GNUTLS_E_WARNING_ALERT_RECEIVED: c_int = -16;
const GNUTLS_E_REHANDSHAKE: c_int = -37;
const GNUTLS_E_INVALID_REQUEST: c_int = -50;
const GNUTLS_E_UNKNOWN_PK_ALGORITHM: c_int = -80;

const GNUTLS_SERVER: c_uint = 1;
const GNUTLS_CLIENT: c_uint = 2;
const GNUTLS_DATAGRAM: c_uint = 4;
const GNUTLS_NONBLOCK: c_uint = 8;

const GNUTLS_CRD_CERTIFICATE: c_uint = 1;
const GNUTLS_NAME_DNS: c_uint = 1;
const GNUTLS_CB_TLS_UNIQUE: c_uint = 0;
const GNUTLS_ALPN_SERVER_PRECEDENCE: c_uint = 2;
const GNUTLS_X509_FMT_DER: c_uint = 0;

const GNUTLS_AL_WARNING: c_uint = 1;
const GNUTLS_AL_FATAL: c_uint = 2;

const GNUTLS_A_CLOSE_NOTIFY: c_uint = 0;
const GNUTLS_A_UNEXPECTED_MESSAGE: c_uint = 10;
const GNUTLS_A_BAD_RECORD_MAC: c_uint = 20;
const GNUTLS_A_DECRYPTION_FAILED: c_uint = 21;
const GNUTLS_A_RECORD_OVERFLOW: c_uint = 22;
const GNUTLS_A_DECOMPRESSION_FAILURE: c_uint = 30;
const GNUTLS_A_HANDSHAKE_FAILURE: c_uint = 40;
const GNUTLS_A_BAD_CERTIFICATE: c_uint = 42;
const GNUTLS_A_UNSUPPORTED_CERTIFICATE: c_uint = 43;
const GNUTLS_A_CERTIFICATE_REVOKED: c_uint = 44;
const GNUTLS_A_CERTIFICATE_EXPIRED: c_uint = 45;
const GNUTLS_A_CERTIFICATE_UNKNOWN: c_uint = 46;
const GNUTLS_A_ILLEGAL_PARAMETER: c_uint = 47;
const GNUTLS_A_UNKNOWN_CA: c_uint = 48;
const GNUTLS_A_ACCESS_DENIED: c_uint = 49;
const GNUTLS_A_DECODE_ERROR: c_uint = 50;
const GNUTLS_A_DECRYPT_ERROR: c_uint = 51;
const GNUTLS_A_EXPORT_RESTRICTION: c_uint = 60;
const GNUTLS_A_PROTOCOL_VERSION: c_uint = 70;
const GNUTLS_A_INSUFFICIENT_SECURITY: c_uint = 71;
const GNUTLS_A_INTERNAL_ERROR: c_uint = 80;
const GNUTLS_A_USER_CANCELED: c_uint = 90;
const GNUTLS_A_NO_RENEGOTIATION: c_uint = 100;
const GNUTLS_A_UNSUPPORTED_EXTENSION: c_uint = 110;
const GNUTLS_A_UNRECOGNIZED_NAME: c_uint = 112;
const GNUTLS_A_UNKNOWN_PSK_IDENTITY: c_uint = 115;
const GNUTLS_A_NO_APPLICATION_PROTOCOL: c_uint = 120;

const GNUTLS_SSL3: c_uint = 1;
const GNUTLS_TLS1_0: c_uint = 2;
const GNUTLS_TLS1_1: c_uint = 3;
const GNUTLS_TLS1_2: c_uint = 4;
const GNUTLS_DTLS1_0: c_uint = 201;
const GNUTLS_DTLS1_2: c_uint = 202;

const GNUTLS_CIPHER_UNKNOWN: c_uint = 0;
const GNUTLS_CIPHER_NULL: c_uint = 1;
const GNUTLS_CIPHER_ARCFOUR_128: c_uint = 2;
const GNUTLS_CIPHER_3DES_CBC: c_uint = 3;
const GNUTLS_CIPHER_AES_128_CBC: c_uint = 4;
const GNUTLS_CIPHER_AES_256_CBC: c_uint = 5;
const GNUTLS_CIPHER_ARCFOUR_40: c_uint = 6;
const GNUTLS_CIPHER_AES_192_CBC: c_uint = 9;
const GNUTLS_CIPHER_AES_128_GCM: c_uint = 10;
const GNUTLS_CIPHER_AES_256_GCM: c_uint = 11;
const GNUTLS_CIPHER_RC2_40_CBC: c_uint = 17;
const GNUTLS_CIPHER_DES_CBC: c_uint = 18;
const GNUTLS_CIPHER_AES_128_CCM: c_uint = 19;
const GNUTLS_CIPHER_AES_256_CCM: c_uint = 20;

const GNUTLS_MAC_UNKNOWN: c_uint = 0;
const GNUTLS_MAC_NULL: c_uint = 1;
const GNUTLS_MAC_MD5: c_uint = 2;
const GNUTLS_MAC_SHA1: c_uint = 3;
const GNUTLS_MAC_MD2: c_uint = 5;
const GNUTLS_MAC_SHA256: c_uint = 6;
const GNUTLS_MAC_SHA384: c_uint = 7;
const GNUTLS_MAC_SHA512: c_uint = 8;
const GNUTLS_MAC_SHA224: c_uint = 9;
const GNUTLS_MAC_AEAD: c_uint = 200;

const GNUTLS_KX_UNKNOWN: c_uint = 0;
const GNUTLS_KX_RSA: c_uint = 1;
const GNUTLS_KX_DHE_DSS: c_uint = 2;
const GNUTLS_KX_DHE_RSA: c_uint = 3;
const GNUTLS_KX_RSA_EXPORT: c_uint = 6;
const GNUTLS_KX_DHE_PSK: c_uint = 10;
const GNUTLS_KX_ANON_ECDH: c_uint = 11;
const GNUTLS_KX_ECDHE_RSA: c_uint = 12;
const GNUTLS_KX_ECDHE_ECDSA: c_uint = 13;
const GNUTLS_KX_ECDHE_PSK: c_uint = 14;

const BLOBHEADER_SIZE: usize = 8;
const RSAPUBKEY_SIZE: usize = 12;

#[repr(C)]
#[derive(Clone, Copy)]
struct GnutlsDatum {
    data: *mut u8,
    size: c_uint,
}

type GnutlsSession = *mut c_void;
type GnutlsCertCreds = *mut c_void;
type GnutlsPrivkey = *mut c_void;
type GnutlsX509Privkey = *mut c_void;
type GnutlsX509Crt = *mut c_void;

type PullFn = unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> isize;
type PushFn = unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> isize;
type PullTimeoutFn = unsafe extern "C" fn(*mut c_void, c_uint) -> c_int;
type SetErrnoFn = unsafe extern "C" fn(GnutlsSession, c_int);

#[derive(Clone, Copy)]
struct GnuTlsFns {
    alert_get: unsafe extern "C" fn(GnutlsSession) -> c_uint,
    alert_send: unsafe extern "C" fn(GnutlsSession, c_uint, c_uint) -> c_int,
    cert_alloc_creds: unsafe extern "C" fn(*mut GnutlsCertCreds) -> c_int,
    cert_free_creds: unsafe extern "C" fn(GnutlsCertCreds),
    cert_get_peers: unsafe extern "C" fn(GnutlsSession, *mut c_uint) -> *const GnutlsDatum,
    cert_set_x509_key:
        unsafe extern "C" fn(GnutlsCertCreds, *mut GnutlsX509Crt, c_int, GnutlsX509Privkey) -> c_int,
    cipher_get: unsafe extern "C" fn(GnutlsSession) -> c_uint,
    cipher_get_block_size: unsafe extern "C" fn(c_uint) -> c_uint,
    cipher_get_key_size: unsafe extern "C" fn(c_uint) -> usize,
    credentials_set: unsafe extern "C" fn(GnutlsSession, c_uint, *mut c_void) -> c_int,
    deinit: unsafe extern "C" fn(GnutlsSession),
    global_deinit: unsafe extern "C" fn(),
    global_init: unsafe extern "C" fn() -> c_int,
    handshake: unsafe extern "C" fn(GnutlsSession) -> c_int,
    init: unsafe extern "C" fn(*mut GnutlsSession, c_uint) -> c_int,
    kx_get: unsafe extern "C" fn(GnutlsSession) -> c_uint,
    mac_get: unsafe extern "C" fn(GnutlsSession) -> c_uint,
    mac_get_key_size: unsafe extern "C" fn(c_uint) -> usize,
    protocol_get_version: unsafe extern "C" fn(GnutlsSession) -> c_uint,
    priority_set_direct: unsafe extern "C" fn(GnutlsSession, *const c_char, *mut *const c_char) -> c_int,
    privkey_deinit: unsafe extern "C" fn(GnutlsPrivkey),
    privkey_init: unsafe extern "C" fn(*mut GnutlsPrivkey) -> c_int,
    privkey_import_rsa_raw: unsafe extern "C" fn(
        GnutlsPrivkey,
        *const GnutlsDatum,
        *const GnutlsDatum,
        *const GnutlsDatum,
        *const GnutlsDatum,
        *const GnutlsDatum,
        *const GnutlsDatum,
        *const GnutlsDatum,
        *const GnutlsDatum,
    ) -> c_int,
    privkey_export_x509: unsafe extern "C" fn(GnutlsPrivkey, *mut GnutlsX509Privkey) -> c_int,
    record_get_max_size: unsafe extern "C" fn(GnutlsSession) -> usize,
    record_recv: unsafe extern "C" fn(GnutlsSession, *mut c_void, usize) -> isize,
    record_send: unsafe extern "C" fn(GnutlsSession, *const c_void, usize) -> isize,
    server_name_set: unsafe extern "C" fn(GnutlsSession, c_uint, *const c_void, usize) -> c_int,
    session_channel_binding: unsafe extern "C" fn(GnutlsSession, c_uint, *mut GnutlsDatum) -> c_int,
    set_default_priority: unsafe extern "C" fn(GnutlsSession) -> c_int,
    transport_get_ptr: unsafe extern "C" fn(GnutlsSession) -> *mut c_void,
    transport_set_errno: SetErrnoFn,
    transport_set_ptr: unsafe extern "C" fn(GnutlsSession, *mut c_void),
    transport_set_pull_function: unsafe extern "C" fn(GnutlsSession, PullFn),
    transport_set_pull_timeout_function: unsafe extern "C" fn(GnutlsSession, PullTimeoutFn),
    transport_set_push_function: unsafe extern "C" fn(GnutlsSession, PushFn),
    x509_crt_deinit: unsafe extern "C" fn(GnutlsX509Crt),
    x509_crt_import: unsafe extern "C" fn(GnutlsX509Crt, *const GnutlsDatum, c_uint) -> c_int,
    x509_crt_init: unsafe extern "C" fn(*mut GnutlsX509Crt) -> c_int,
    x509_privkey_deinit: unsafe extern "C" fn(GnutlsX509Privkey),
    alpn_get_selected_protocol: unsafe extern "C" fn(GnutlsSession, *mut GnutlsDatum) -> c_int,
    alpn_set_protocols:
        unsafe extern "C" fn(GnutlsSession, *const GnutlsDatum, c_uint, c_uint) -> c_int,
    dtls_set_mtu: unsafe extern "C" fn(GnutlsSession, c_uint),
    dtls_set_timeouts: unsafe extern "C" fn(GnutlsSession, c_uint, c_uint),
}

struct State {
    handle: Option<LibHandle>,
    fns: Option<GnuTlsFns>,
    supported_protocols: u32,
    use_system_priority: bool,
}

struct SyncState(UnsafeCell<State>);
unsafe impl Sync for SyncState {}

static LOCK: SpinLock = SpinLock::new();
static STATE: SyncState = SyncState(UnsafeCell::new(State {
    handle: None,
    fns: None,
    supported_protocols: 0,
    use_system_priority: false,
}));

unsafe extern "C" {
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn malloc(size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
    fn getenv(name: *const c_char) -> *const c_char;
    fn setenv(name: *const c_char, value: *const c_char, overwrite: c_int) -> c_int;
}

unsafe extern "C" fn compat_cipher_get_block_size(cipher: c_uint) -> c_uint {
    match cipher {
        GNUTLS_CIPHER_3DES_CBC | GNUTLS_CIPHER_DES_CBC | GNUTLS_CIPHER_RC2_40_CBC => 8,
        GNUTLS_CIPHER_AES_128_CBC | GNUTLS_CIPHER_AES_256_CBC => 16,
        GNUTLS_CIPHER_ARCFOUR_128 | GNUTLS_CIPHER_ARCFOUR_40 | GNUTLS_CIPHER_NULL => 1,
        _ => 1,
    }
}

unsafe extern "C" fn compat_set_pull_timeout(_s: GnutlsSession, _f: PullTimeoutFn) {}

unsafe extern "C" fn compat_privkey_export_x509(
    _pk: GnutlsPrivkey,
    _out: *mut GnutlsX509Privkey,
) -> c_int {
    GNUTLS_E_UNKNOWN_PK_ALGORITHM
}

unsafe extern "C" fn compat_privkey_import_rsa_raw(
    _pk: GnutlsPrivkey,
    _m: *const GnutlsDatum,
    _e: *const GnutlsDatum,
    _d: *const GnutlsDatum,
    _p: *const GnutlsDatum,
    _q: *const GnutlsDatum,
    _u: *const GnutlsDatum,
    _e1: *const GnutlsDatum,
    _e2: *const GnutlsDatum,
) -> c_int {
    GNUTLS_E_UNKNOWN_PK_ALGORITHM
}

unsafe extern "C" fn compat_alpn_get_selected(
    _s: GnutlsSession,
    _proto: *mut GnutlsDatum,
) -> c_int {
    GNUTLS_E_INVALID_REQUEST
}

unsafe extern "C" fn compat_alpn_set_protocols(
    _s: GnutlsSession,
    _protos: *const GnutlsDatum,
    _size: c_uint,
    _flags: c_uint,
) -> c_int {
    GNUTLS_E_INVALID_REQUEST
}

unsafe extern "C" fn compat_dtls_set_mtu(_s: GnutlsSession, _mtu: c_uint) {}

unsafe extern "C" fn compat_dtls_set_timeouts(_s: GnutlsSession, _r: c_uint, _t: c_uint) {}

struct SchanBuffers {
    offset: usize,
    limit: usize,
    desc: *const SecBufferDesc,
    current_buffer_idx: i32,
}

impl SchanBuffers {
    fn init(&mut self, desc: *const SecBufferDesc) {
        self.offset = 0;
        self.limit = usize::MAX;
        self.desc = desc;
        self.current_buffer_idx = -1;
    }

    unsafe fn next_buffer_idx(&self) -> i32 {
        let desc = unsafe { &*self.desc };
        if self.current_buffer_idx == -1 {
            if desc.c_buffers != 0 { 0 } else { -1 }
        } else if (self.current_buffer_idx as u32) >= desc.c_buffers.saturating_sub(1) {
            -1
        } else {
            self.current_buffer_idx + 1
        }
    }

    unsafe fn get_buffer(&mut self, count: &mut usize) -> *mut u8 {
        if self.desc.is_null() {
            return ptr::null_mut();
        }
        let desc = unsafe { &*self.desc };
        if desc.p_buffers.is_null() || desc.c_buffers == 0 {
            return ptr::null_mut();
        }
        if self.current_buffer_idx == -1 {
            let idx = unsafe { self.next_buffer_idx() };
            if idx == -1 {
                return ptr::null_mut();
            }
            self.current_buffer_idx = idx;
        }
        let mut buf = unsafe { &*desc.p_buffers.add(self.current_buffer_idx as usize) };
        let mut max_count = (buf.cb_buffer as usize).saturating_sub(self.offset);
        if self.limit != usize::MAX && self.limit < max_count {
            max_count = self.limit;
        }
        while max_count == 0 {
            let idx = unsafe { self.next_buffer_idx() };
            if idx == -1 {
                return ptr::null_mut();
            }
            self.current_buffer_idx = idx;
            self.offset = 0;
            buf = unsafe { &*desc.p_buffers.add(idx as usize) };
            max_count = buf.cb_buffer as usize;
            if self.limit != usize::MAX && self.limit < max_count {
                max_count = self.limit;
            }
        }
        if buf.pv_buffer.is_null() {
            return ptr::null_mut();
        }
        if *count > max_count {
            *count = max_count;
        }
        if self.limit != usize::MAX {
            self.limit -= *count;
        }
        unsafe { (buf.pv_buffer as *mut u8).add(self.offset) }
    }
}

struct SchanTransport {
    session: GnutlsSession,
    set_errno: SetErrnoFn,
    input: SchanBuffers,
    output: SchanBuffers,
}

unsafe extern "C" fn pull_adapter(
    transport: *mut c_void,
    buff: *mut c_void,
    buff_len: usize,
) -> isize {
    let t = unsafe { &mut *(transport as *mut SchanTransport) };
    let mut len = buff_len;
    let b = unsafe { t.input.get_buffer(&mut len) };
    if b.is_null() {
        unsafe { (t.set_errno)(t.session, EAGAIN) };
        return -1;
    }
    unsafe { ptr::copy_nonoverlapping(b, buff as *mut u8, len) };
    t.input.offset += len;
    len as isize
}

unsafe extern "C" fn push_adapter(
    transport: *mut c_void,
    buff: *const c_void,
    buff_len: usize,
) -> isize {
    let t = unsafe { &mut *(transport as *mut SchanTransport) };
    let mut len = buff_len;
    let b = unsafe { t.output.get_buffer(&mut len) };
    if b.is_null() {
        unsafe { (t.set_errno)(t.session, EAGAIN) };
        return -1;
    }
    unsafe { ptr::copy_nonoverlapping(buff as *const u8, b, len) };
    t.output.offset += len;
    len as isize
}

unsafe extern "C" fn pull_timeout(transport: *mut c_void, _timeout: c_uint) -> c_int {
    let t = unsafe { &mut *(transport as *mut SchanTransport) };
    let mut count = 0usize;
    if !unsafe { t.input.get_buffer(&mut count) }.is_null() {
        1
    } else {
        0
    }
}

const CLIENT_PROTOCOLS: &[(u32, &[u8])] = &[
    (SP_PROT_DTLS1_2_CLIENT, b"VERS-DTLS1.2"),
    (SP_PROT_DTLS1_0_CLIENT, b"VERS-DTLS1.0"),
    (SP_PROT_TLS1_3_CLIENT, b"VERS-TLS1.3"),
    (SP_PROT_TLS1_2_CLIENT, b"VERS-TLS1.2"),
    (SP_PROT_TLS1_1_CLIENT, b"VERS-TLS1.1"),
    (SP_PROT_TLS1_0_CLIENT, b"VERS-TLS1.0"),
    (SP_PROT_SSL3_CLIENT, b"VERS-SSL3.0"),
];

const SERVER_PROTOCOLS: &[(u32, &[u8])] = &[
    (SP_PROT_DTLS1_2_SERVER, b"VERS-DTLS1.2"),
    (SP_PROT_DTLS1_0_SERVER, b"VERS-DTLS1.0"),
    (SP_PROT_TLS1_3_SERVER, b"VERS-TLS1.3"),
    (SP_PROT_TLS1_2_SERVER, b"VERS-TLS1.2"),
    (SP_PROT_TLS1_1_SERVER, b"VERS-TLS1.1"),
    (SP_PROT_TLS1_0_SERVER, b"VERS-TLS1.0"),
    (SP_PROT_SSL3_SERVER, b"VERS-SSL3.0"),
];

fn load_fns(lib: LibHandle) -> Option<GnuTlsFns> {
    macro_rules! req {
        ($name:literal) => {
            dlopen::sym(lib, $name)?
        };
    }
    macro_rules! req_check {
        ($name:literal) => {
            let _: *mut c_void = dlopen::sym(lib, $name)?;
        };
    }
    // Verify Wine's remaining required symbols exist on libgnutls.so.30.
    req_check!(c"gnutls_alert_get_name");
    req_check!(c"gnutls_global_set_log_function");
    req_check!(c"gnutls_global_set_log_level");
    req_check!(c"gnutls_perror");

    Some(GnuTlsFns {
        alert_get: req!(c"gnutls_alert_get"),
        alert_send: req!(c"gnutls_alert_send"),
        cert_alloc_creds: req!(c"gnutls_certificate_allocate_credentials"),
        cert_free_creds: req!(c"gnutls_certificate_free_credentials"),
        cert_get_peers: req!(c"gnutls_certificate_get_peers"),
        cert_set_x509_key: req!(c"gnutls_certificate_set_x509_key"),
        cipher_get: req!(c"gnutls_cipher_get"),
        cipher_get_block_size: dlopen::sym(lib, c"gnutls_cipher_get_block_size")
            .unwrap_or(compat_cipher_get_block_size),
        cipher_get_key_size: req!(c"gnutls_cipher_get_key_size"),
        credentials_set: req!(c"gnutls_credentials_set"),
        deinit: req!(c"gnutls_deinit"),
        global_deinit: req!(c"gnutls_global_deinit"),
        global_init: req!(c"gnutls_global_init"),
        handshake: req!(c"gnutls_handshake"),
        init: req!(c"gnutls_init"),
        kx_get: req!(c"gnutls_kx_get"),
        mac_get: req!(c"gnutls_mac_get"),
        mac_get_key_size: req!(c"gnutls_mac_get_key_size"),
        protocol_get_version: req!(c"gnutls_protocol_get_version"),
        priority_set_direct: req!(c"gnutls_priority_set_direct"),
        privkey_deinit: req!(c"gnutls_privkey_deinit"),
        privkey_init: req!(c"gnutls_privkey_init"),
        privkey_import_rsa_raw: dlopen::sym(lib, c"gnutls_privkey_import_rsa_raw")
            .unwrap_or(compat_privkey_import_rsa_raw),
        privkey_export_x509: dlopen::sym(lib, c"gnutls_privkey_export_x509")
            .unwrap_or(compat_privkey_export_x509),
        record_get_max_size: req!(c"gnutls_record_get_max_size"),
        record_recv: req!(c"gnutls_record_recv"),
        record_send: req!(c"gnutls_record_send"),
        server_name_set: req!(c"gnutls_server_name_set"),
        session_channel_binding: req!(c"gnutls_session_channel_binding"),
        set_default_priority: req!(c"gnutls_set_default_priority"),
        transport_get_ptr: req!(c"gnutls_transport_get_ptr"),
        transport_set_errno: req!(c"gnutls_transport_set_errno"),
        transport_set_ptr: req!(c"gnutls_transport_set_ptr"),
        transport_set_pull_function: req!(c"gnutls_transport_set_pull_function"),
        transport_set_pull_timeout_function: dlopen::sym(
            lib,
            c"gnutls_transport_set_pull_timeout_function",
        )
        .unwrap_or(compat_set_pull_timeout),
        transport_set_push_function: req!(c"gnutls_transport_set_push_function"),
        x509_crt_deinit: req!(c"gnutls_x509_crt_deinit"),
        x509_crt_import: req!(c"gnutls_x509_crt_import"),
        x509_crt_init: req!(c"gnutls_x509_crt_init"),
        x509_privkey_deinit: req!(c"gnutls_x509_privkey_deinit"),
        alpn_get_selected_protocol: dlopen::sym(lib, c"gnutls_alpn_get_selected_protocol")
            .unwrap_or(compat_alpn_get_selected),
        alpn_set_protocols: dlopen::sym(lib, c"gnutls_alpn_set_protocols")
            .unwrap_or(compat_alpn_set_protocols),
        dtls_set_mtu: dlopen::sym(lib, c"gnutls_dtls_set_mtu").unwrap_or(compat_dtls_set_mtu),
        dtls_set_timeouts: dlopen::sym(lib, c"gnutls_dtls_set_timeouts")
            .unwrap_or(compat_dtls_set_timeouts),
    })
}

fn push_bytes(dst: &mut [u8], pos: &mut usize, src: &[u8]) -> bool {
    if *pos + src.len() >= dst.len() {
        return false;
    }
    dst[*pos..*pos + src.len()].copy_from_slice(src);
    *pos += src.len();
    true
}

unsafe fn check_supported_protocols(fns: &GnuTlsFns, flags: &[(u32, &[u8])], server: bool) -> u32 {
    let mut session: GnutlsSession = ptr::null_mut();
    let mode = if server { GNUTLS_SERVER } else { GNUTLS_CLIENT };
    if unsafe { (fns.init)(&raw mut session, mode) } != GNUTLS_E_SUCCESS {
        return 0;
    }
    let mut mask = 0u32;
    let mut buf = [0u8; 64];
    for &(enable_flag, name) in flags {
        let mut pos = 0usize;
        if push_bytes(&mut buf, &mut pos, b"NORMAL:-") && push_bytes(&mut buf, &mut pos, name) {
            buf[pos] = 0;
            if unsafe {
                (fns.priority_set_direct)(session, buf.as_ptr() as *const c_char, ptr::null_mut())
            } == GNUTLS_E_SUCCESS
            {
                mask |= enable_flag;
            }
        }
    }
    unsafe { (fns.deinit)(session) };
    mask
}

#[inline]
fn snapshot() -> Option<(GnuTlsFns, u32, bool)> {
    LOCK.lock();
    let state = unsafe { &*STATE.0.get() };
    let out = state
        .fns
        .map(|f| (f, state.supported_protocols, state.use_system_priority));
    LOCK.unlock();
    out
}

#[inline]
fn snapshot_fns() -> Option<GnuTlsFns> {
    snapshot().map(|(f, _, _)| f)
}

pub unsafe extern "C" fn process_attach(_args: *mut c_void) -> NtStatus {
    LOCK.lock();
    let already_loaded = unsafe { (*STATE.0.get()).handle.is_some() };
    LOCK.unlock();
    if already_loaded {
        return STATUS_SUCCESS;
    }

    let env_ptr = unsafe { getenv(c"GNUTLS_SYSTEM_PRIORITY_FILE".as_ptr()) };
    let use_system_priority = if env_ptr.is_null() {
        unsafe { setenv(c"GNUTLS_SYSTEM_PRIORITY_FILE".as_ptr(), c"/dev/null".as_ptr(), 0) };
        false
    } else {
        !unsafe { c_streq(env_ptr as *const u8, b"/dev/null\0".as_ptr()) }
    };

    let Some(lib) = dlopen::load_local(c"libgnutls.so.30") else {
        return STATUS_DLL_NOT_FOUND;
    };
    let Some(fns) = load_fns(lib) else {
        dlopen::close(lib);
        return STATUS_DLL_NOT_FOUND;
    };
    if unsafe { (fns.global_init)() } != GNUTLS_E_SUCCESS {
        dlopen::close(lib);
        return STATUS_DLL_NOT_FOUND;
    }

    let mut supported = unsafe { check_supported_protocols(&fns, CLIENT_PROTOCOLS, false) };
    supported |= unsafe { check_supported_protocols(&fns, SERVER_PROTOCOLS, true) };

    LOCK.lock();
    let state = unsafe { &mut *STATE.0.get() };
    if state.handle.is_some() {
        LOCK.unlock();
        unsafe { (fns.global_deinit)() };
        dlopen::close(lib);
        return STATUS_SUCCESS;
    }
    state.handle = Some(lib);
    state.fns = Some(fns);
    state.supported_protocols = supported;
    state.use_system_priority = use_system_priority;
    LOCK.unlock();
    STATUS_SUCCESS
}

pub unsafe extern "C" fn process_detach(_args: *mut c_void) -> NtStatus {
    LOCK.lock();
    let state = unsafe { &mut *STATE.0.get() };
    let handle = state.handle.take();
    let fns = state.fns.take();
    state.supported_protocols = 0;
    state.use_system_priority = false;
    LOCK.unlock();

    if let Some(lib) = handle {
        if let Some(f) = fns {
            unsafe { (f.global_deinit)() };
        }
        dlopen::close(lib);
    }
    STATUS_SUCCESS
}

pub unsafe extern "C" fn get_enabled_protocols(_args: *mut c_void) -> NtStatus {
    snapshot().map_or(0, |(_, mask, _)| mask)
}

unsafe fn set_priority(
    fns: &GnuTlsFns,
    supported: u32,
    use_system_priority: bool,
    cred: &crate::abi::SchanCredentials,
    session: GnutlsSession,
) -> NtStatus {
    if use_system_priority {
        return if unsafe { (fns.set_default_priority)(session) } == GNUTLS_E_SUCCESS {
            STATUS_SUCCESS
        } else {
            STATUS_INTERNAL_ERROR
        };
    }

    let server = (cred.credential_use & SECPKG_CRED_INBOUND) != 0;
    let protocols = if server {
        SERVER_PROTOCOLS
    } else {
        CLIENT_PROTOCOLS
    };
    let mut priority = [0u8; 192];
    let mut pos = 0usize;
    if !push_bytes(
        &mut priority,
        &mut pos,
        b"NORMAL:%LATEST_RECORD_VERSION:%NO_SHUFFLE_EXTENSIONS",
    ) {
        return STATUS_INTERNAL_ERROR;
    }

    let using_vers_all = (supported & SP_PROT_TLS1_3_CLIENT) != 0;
    if using_vers_all && !push_bytes(&mut priority, &mut pos, b":-VERS-ALL") {
        return STATUS_INTERNAL_ERROR;
    }

    for &(enable_flag, gnutls_flag) in protocols {
        if (supported & enable_flag) == 0 {
            continue;
        }
        let disabled = (cred.enabled_protocols & enable_flag) == 0;
        if using_vers_all && disabled {
            continue;
        }
        let prefix = if disabled { b":-" } else { b":+" };
        if !push_bytes(&mut priority, &mut pos, prefix)
            || !push_bytes(&mut priority, &mut pos, gnutls_flag)
        {
            return STATUS_INTERNAL_ERROR;
        }
    }
    priority[pos] = 0;

    if unsafe {
        (fns.priority_set_direct)(session, priority.as_ptr() as *const c_char, ptr::null_mut())
    } == GNUTLS_E_SUCCESS
    {
        STATUS_SUCCESS
    } else {
        STATUS_INTERNAL_ERROR
    }
}

pub unsafe extern "C" fn create_session(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const CreateSessionParams) };
    if params.cred.is_null() || params.session.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { *params.session = 0 };
    let Some((fns, supported, use_system_priority)) = snapshot() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let cred = unsafe { &*params.cred };
    let mut flags = if cred.credential_use == SECPKG_CRED_INBOUND {
        GNUTLS_SERVER
    } else {
        GNUTLS_CLIENT
    };
    if (cred.enabled_protocols & SP_PROT_DTLS1_X) != 0 {
        flags |= GNUTLS_DATAGRAM | GNUTLS_NONBLOCK;
    }

    let mut session: GnutlsSession = ptr::null_mut();
    if unsafe { (fns.init)(&raw mut session, flags) } != GNUTLS_E_SUCCESS {
        return STATUS_INTERNAL_ERROR;
    }

    let transport = unsafe { calloc(1, core::mem::size_of::<SchanTransport>()) } as *mut SchanTransport;
    if transport.is_null() {
        unsafe { (fns.deinit)(session) };
        return STATUS_INTERNAL_ERROR;
    }
    unsafe {
        (*transport).session = session;
        (*transport).set_errno = fns.transport_set_errno;
    }

    let status = unsafe { set_priority(&fns, supported, use_system_priority, cred, session) };
    if status != STATUS_SUCCESS {
        unsafe {
            (fns.deinit)(session);
            free(transport as *mut c_void);
        }
        return status;
    }

    if unsafe {
        (fns.credentials_set)(
            session,
            GNUTLS_CRD_CERTIFICATE,
            cred.credentials as usize as *mut c_void,
        )
    } != GNUTLS_E_SUCCESS
    {
        unsafe {
            (fns.deinit)(session);
            free(transport as *mut c_void);
        }
        return STATUS_INTERNAL_ERROR;
    }

    unsafe {
        (fns.transport_set_pull_function)(session, pull_adapter);
        if (flags & GNUTLS_DATAGRAM) != 0 {
            (fns.transport_set_pull_timeout_function)(session, pull_timeout);
        }
        (fns.transport_set_push_function)(session, push_adapter);
        (fns.transport_set_ptr)(session, transport as *mut c_void);
        *params.session = session as usize as u64;
    }
    STATUS_SUCCESS
}

pub unsafe extern "C" fn dispose_session(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SessionParams) };
    if params.session == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let s = params.session as usize as GnutlsSession;
    unsafe {
        let t = (fns.transport_get_ptr)(s);
        (fns.transport_set_ptr)(s, ptr::null_mut());
        (fns.deinit)(s);
        free(t);
    }
    STATUS_SUCCESS
}

pub unsafe extern "C" fn set_session_target(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SetSessionTargetParams) };
    if params.session == 0 || params.target.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let len = unsafe { c_strlen(params.target) };
    unsafe {
        (fns.server_name_set)(
            params.session as usize as GnutlsSession,
            GNUTLS_NAME_DNS,
            params.target as *const c_void,
            len,
        );
    }
    STATUS_SUCCESS
}

fn map_alert_type(kind: u32) -> c_uint {
    match kind {
        TLS1_ALERT_WARNING => GNUTLS_AL_WARNING,
        TLS1_ALERT_FATAL => GNUTLS_AL_FATAL,
        _ => u32::MAX,
    }
}

fn map_alert_number(number: u32) -> c_uint {
    match number {
        TLS1_ALERT_CLOSE_NOTIFY => GNUTLS_A_CLOSE_NOTIFY,
        TLS1_ALERT_UNEXPECTED_MESSAGE => GNUTLS_A_UNEXPECTED_MESSAGE,
        TLS1_ALERT_BAD_RECORD_MAC => GNUTLS_A_BAD_RECORD_MAC,
        TLS1_ALERT_DECRYPTION_FAILED => GNUTLS_A_DECRYPTION_FAILED,
        TLS1_ALERT_RECORD_OVERFLOW => GNUTLS_A_RECORD_OVERFLOW,
        TLS1_ALERT_DECOMPRESSION_FAIL => GNUTLS_A_DECOMPRESSION_FAILURE,
        TLS1_ALERT_HANDSHAKE_FAILURE => GNUTLS_A_HANDSHAKE_FAILURE,
        TLS1_ALERT_BAD_CERTIFICATE => GNUTLS_A_BAD_CERTIFICATE,
        TLS1_ALERT_UNSUPPORTED_CERT => GNUTLS_A_UNSUPPORTED_CERTIFICATE,
        TLS1_ALERT_CERTIFICATE_REVOKED => GNUTLS_A_CERTIFICATE_REVOKED,
        TLS1_ALERT_CERTIFICATE_EXPIRED => GNUTLS_A_CERTIFICATE_EXPIRED,
        TLS1_ALERT_CERTIFICATE_UNKNOWN => GNUTLS_A_CERTIFICATE_UNKNOWN,
        TLS1_ALERT_ILLEGAL_PARAMETER => GNUTLS_A_ILLEGAL_PARAMETER,
        TLS1_ALERT_UNKNOWN_CA => GNUTLS_A_UNKNOWN_CA,
        TLS1_ALERT_ACCESS_DENIED => GNUTLS_A_ACCESS_DENIED,
        TLS1_ALERT_DECODE_ERROR => GNUTLS_A_DECODE_ERROR,
        TLS1_ALERT_DECRYPT_ERROR => GNUTLS_A_DECRYPT_ERROR,
        TLS1_ALERT_EXPORT_RESTRICTION => GNUTLS_A_EXPORT_RESTRICTION,
        TLS1_ALERT_PROTOCOL_VERSION => GNUTLS_A_PROTOCOL_VERSION,
        TLS1_ALERT_INSUFFIENT_SECURITY => GNUTLS_A_INSUFFICIENT_SECURITY,
        TLS1_ALERT_INTERNAL_ERROR => GNUTLS_A_INTERNAL_ERROR,
        TLS1_ALERT_USER_CANCELED => GNUTLS_A_USER_CANCELED,
        TLS1_ALERT_NO_RENEGOTIATION => GNUTLS_A_NO_RENEGOTIATION,
        TLS1_ALERT_UNSUPPORTED_EXT => GNUTLS_A_UNSUPPORTED_EXTENSION,
        TLS1_ALERT_UNKNOWN_PSK_IDENTITY => GNUTLS_A_UNKNOWN_PSK_IDENTITY,
        TLS1_ALERT_NO_APP_PROTOCOL => GNUTLS_A_NO_APPLICATION_PROTOCOL,
        _ => u32::MAX,
    }
}

unsafe fn send_alert(fns: &GnuTlsFns, session: GnutlsSession, kind: u32, number: u32) -> NtStatus {
    let level = map_alert_type(kind);
    let desc = map_alert_number(number);
    let mut ret;
    loop {
        ret = unsafe { (fns.alert_send)(session, level, desc) };
        if ret != GNUTLS_E_INTERRUPTED && ret != GNUTLS_E_AGAIN {
            break;
        }
    }
    if ret < 0 {
        SEC_E_INTERNAL_ERROR
    } else {
        SEC_E_OK
    }
}

pub unsafe extern "C" fn handshake(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const HandshakeParams) };
    if params.session == 0
        || params.input_offset.is_null()
        || params.output_buffer_idx.is_null()
        || params.output_offset.is_null()
    {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let s = params.session as usize as GnutlsSession;
    let t = unsafe { &mut *((fns.transport_get_ptr)(s) as *mut SchanTransport) };
    t.input.init(params.input);
    t.input.limit = params.input_size as usize;
    t.output.init(params.output);

    let status = if params.control_token != 0 {
        unsafe { send_alert(&fns, s, params.alert_type, params.alert_number) }
    } else {
        loop {
            let err = unsafe { (fns.handshake)(s) };
            if err == GNUTLS_E_SUCCESS {
                break SEC_E_OK;
            } else if err == GNUTLS_E_AGAIN {
                break SEC_I_CONTINUE_NEEDED;
            } else if err == GNUTLS_E_WARNING_ALERT_RECEIVED {
                let alert = unsafe { (fns.alert_get)(s) };
                if alert == GNUTLS_A_UNRECOGNIZED_NAME {
                    continue;
                }
                break SEC_E_INTERNAL_ERROR;
            } else {
                break SEC_E_INTERNAL_ERROR;
            }
        }
    };

    unsafe {
        *params.input_offset = t.input.offset as u32;
        *params.output_buffer_idx = t.output.current_buffer_idx;
        *params.output_offset = t.output.offset as u32;
    }
    status
}

fn get_protocol(proto: c_uint) -> u32 {
    match proto {
        GNUTLS_SSL3 => SP_PROT_SSL3_CLIENT,
        GNUTLS_TLS1_0 => SP_PROT_TLS1_0_CLIENT,
        GNUTLS_TLS1_1 => SP_PROT_TLS1_1_CLIENT,
        GNUTLS_TLS1_2 => SP_PROT_TLS1_2_CLIENT,
        GNUTLS_DTLS1_0 => SP_PROT_DTLS1_0_CLIENT,
        GNUTLS_DTLS1_2 => SP_PROT_DTLS1_2_CLIENT,
        _ => 0,
    }
}

fn get_cipher_algid(cipher: c_uint) -> u32 {
    match cipher {
        GNUTLS_CIPHER_UNKNOWN | GNUTLS_CIPHER_NULL => 0,
        GNUTLS_CIPHER_ARCFOUR_40 | GNUTLS_CIPHER_ARCFOUR_128 => CALG_RC4,
        GNUTLS_CIPHER_DES_CBC => CALG_DES,
        GNUTLS_CIPHER_3DES_CBC => CALG_3DES,
        GNUTLS_CIPHER_AES_128_CBC | GNUTLS_CIPHER_AES_128_GCM => CALG_AES_128,
        GNUTLS_CIPHER_AES_192_CBC => CALG_AES_192,
        GNUTLS_CIPHER_AES_256_GCM | GNUTLS_CIPHER_AES_256_CBC => CALG_AES_256,
        GNUTLS_CIPHER_RC2_40_CBC => CALG_RC2,
        _ => 0,
    }
}

fn get_mac_algid(mac: c_uint, cipher: c_uint) -> u32 {
    match mac {
        GNUTLS_MAC_UNKNOWN | GNUTLS_MAC_NULL => 0,
        GNUTLS_MAC_MD2 => CALG_MD2,
        GNUTLS_MAC_MD5 => CALG_MD5,
        GNUTLS_MAC_SHA1 => CALG_SHA1,
        GNUTLS_MAC_SHA256 => CALG_SHA_256,
        GNUTLS_MAC_SHA384 => CALG_SHA_384,
        GNUTLS_MAC_SHA512 => CALG_SHA_512,
        GNUTLS_MAC_AEAD => match cipher {
            GNUTLS_CIPHER_AES_128_GCM => CALG_SHA_256,
            GNUTLS_CIPHER_AES_256_GCM => CALG_SHA_384,
            _ => 0,
        },
        _ => 0,
    }
}

fn get_kx_algid(kx: c_uint) -> u32 {
    match kx {
        GNUTLS_KX_UNKNOWN => 0,
        GNUTLS_KX_RSA | GNUTLS_KX_RSA_EXPORT => CALG_RSA_KEYX,
        GNUTLS_KX_DHE_PSK | GNUTLS_KX_DHE_DSS | GNUTLS_KX_DHE_RSA => CALG_DH_EPHEM,
        GNUTLS_KX_ANON_ECDH => CALG_ECDH,
        GNUTLS_KX_ECDHE_RSA | GNUTLS_KX_ECDHE_PSK | GNUTLS_KX_ECDHE_ECDSA => CALG_ECDH_EPHEM,
        _ => 0,
    }
}

pub unsafe extern "C" fn get_session_cipher_block_size(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SessionParams) };
    if params.session == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return 0;
    };
    let s = params.session as usize as GnutlsSession;
    unsafe { (fns.cipher_get_block_size)((fns.cipher_get)(s)) }
}

pub unsafe extern "C" fn get_max_message_size(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SessionParams) };
    if params.session == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return 0;
    };
    unsafe { (fns.record_get_max_size)(params.session as usize as GnutlsSession) as NtStatus }
}

pub unsafe extern "C" fn get_connection_info(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetConnectionInfoParams) };
    if params.session == 0 || params.info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let s = params.session as usize as GnutlsSession;
    unsafe {
        let proto = (fns.protocol_get_version)(s);
        let alg = (fns.cipher_get)(s);
        let mac = (fns.mac_get)(s);
        let kx = (fns.kx_get)(s);
        let info = &mut *params.info;
        info.dw_protocol = get_protocol(proto);
        info.ai_cipher = get_cipher_algid(alg);
        info.dw_cipher_strength = ((fns.cipher_get_key_size)(alg) * 8) as u32;
        info.ai_hash = get_mac_algid(mac, alg);
        info.dw_hash_strength = ((fns.mac_get_key_size)(mac) * 8) as u32;
        info.ai_exch = get_kx_algid(kx);
        info.dw_exch_strength = 0;
    }
    SEC_E_OK
}

fn copy_ascii_wstr(dst: &mut [u16; 64], s: &[u8]) {
    let mut i = 0usize;
    while i < s.len() && i < 63 {
        dst[i] = s[i] as u16;
        i += 1;
    }
    dst[i] = 0;
}

fn append_ascii_wstr(dst: &mut [u16; 64], pos: &mut usize, s: &[u8]) {
    for &b in s {
        if *pos >= 63 {
            break;
        }
        dst[*pos] = b as u16;
        *pos += 1;
    }
    dst[*pos] = 0;
}

fn append_u32_wstr(dst: &mut [u16; 64], pos: &mut usize, mut val: u32) {
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    if val == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while val > 0 {
            tmp[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
    }
    while n > 0 {
        n -= 1;
        if *pos >= 63 {
            break;
        }
        dst[*pos] = tmp[n] as u16;
        *pos += 1;
    }
    dst[*pos] = 0;
}

pub unsafe extern "C" fn get_cipher_info(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetCipherInfoParams) };
    if params.session == 0 || params.info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let s = params.session as usize as GnutlsSession;
    unsafe {
        let proto = (fns.protocol_get_version)(s);
        let cipher = (fns.cipher_get)(s);
        let mac = (fns.mac_get)(s);
        let kx = (fns.kx_get)(s);

        let cipher_str: &[u8] = match cipher {
            GNUTLS_CIPHER_AES_128_CBC
            | GNUTLS_CIPHER_AES_192_CBC
            | GNUTLS_CIPHER_AES_256_CBC
            | GNUTLS_CIPHER_AES_128_GCM
            | GNUTLS_CIPHER_AES_256_GCM
            | GNUTLS_CIPHER_AES_128_CCM
            | GNUTLS_CIPHER_AES_256_CCM => b"AES",
            _ => b"<unknown>",
        };
        let cipher_len = match cipher {
            GNUTLS_CIPHER_AES_128_CBC | GNUTLS_CIPHER_AES_128_GCM | GNUTLS_CIPHER_AES_128_CCM => {
                128
            }
            GNUTLS_CIPHER_AES_192_CBC => 192,
            GNUTLS_CIPHER_AES_256_CBC | GNUTLS_CIPHER_AES_256_GCM | GNUTLS_CIPHER_AES_256_CCM => {
                256
            }
            _ => 0,
        };
        let hash_full: &[u8] = match mac {
            GNUTLS_MAC_SHA1 => b"SHA1",
            GNUTLS_MAC_SHA224 => b"SHA224",
            GNUTLS_MAC_SHA256 => b"SHA256",
            GNUTLS_MAC_SHA384 => b"SHA384",
            GNUTLS_MAC_SHA512 => b"SHA512",
            GNUTLS_MAC_AEAD => b"",
            _ => b"<unknown>",
        };
        let hash_short: &[u8] = match mac {
            GNUTLS_MAC_SHA1 => b"SHA",
            _ => hash_full,
        };
        let (exch_short, exch_full): (&[u8], &[u8]) = match kx {
            GNUTLS_KX_ECDHE_RSA | GNUTLS_KX_ECDHE_ECDSA => (b"ECDH", b"ECDHE"),
            _ => (b"<unknown>", b"<unknown>"),
        };
        let cert_str: &[u8] = match kx {
            GNUTLS_KX_RSA | GNUTLS_KX_RSA_EXPORT | GNUTLS_KX_DHE_RSA | GNUTLS_KX_ECDHE_RSA => {
                b"RSA"
            }
            GNUTLS_KX_ECDHE_ECDSA => b"ECDSA",
            _ => b"<unknown>",
        };
        let mode_str: &[u8] = match cipher {
            GNUTLS_CIPHER_AES_128_CBC | GNUTLS_CIPHER_AES_192_CBC | GNUTLS_CIPHER_AES_256_CBC => {
                b"CBC"
            }
            GNUTLS_CIPHER_AES_128_GCM | GNUTLS_CIPHER_AES_256_GCM => b"GCM",
            GNUTLS_CIPHER_AES_128_CCM | GNUTLS_CIPHER_AES_256_CCM => b"CCM",
            _ => b"<unknown>",
        };

        let info = &mut *params.info;
        info.dw_protocol = match proto {
            GNUTLS_SSL3 => 0x300,
            GNUTLS_TLS1_0 => 0x301,
            GNUTLS_TLS1_1 => 0x302,
            GNUTLS_TLS1_2 => 0x303,
            GNUTLS_DTLS1_0 => 0x201,
            GNUTLS_DTLS1_2 => 0x202,
            _ => 0,
        };
        info.dw_cipher_suite = 0;
        info.dw_base_cipher_suite = 0;
        copy_ascii_wstr(&mut info.sz_cipher, cipher_str);
        info.dw_cipher_len = cipher_len;
        info.dw_cipher_block_len = (fns.cipher_get_block_size)(cipher);
        copy_ascii_wstr(&mut info.sz_hash, hash_full);
        info.dw_hash_len = ((fns.mac_get_key_size)(mac) * 8) as u32;
        copy_ascii_wstr(&mut info.sz_exchange, exch_short);
        info.dw_min_exchange_len = 0;
        info.dw_max_exchange_len = 65536;
        copy_ascii_wstr(&mut info.sz_certificate, cert_str);
        info.dw_key_type = 0;

        let mut pos = 0usize;
        append_ascii_wstr(&mut info.sz_cipher_suite, &mut pos, b"TLS_");
        append_ascii_wstr(&mut info.sz_cipher_suite, &mut pos, exch_full);
        append_ascii_wstr(&mut info.sz_cipher_suite, &mut pos, b"_");
        append_ascii_wstr(&mut info.sz_cipher_suite, &mut pos, cert_str);
        append_ascii_wstr(&mut info.sz_cipher_suite, &mut pos, b"_WITH_");
        append_ascii_wstr(&mut info.sz_cipher_suite, &mut pos, cipher_str);
        append_ascii_wstr(&mut info.sz_cipher_suite, &mut pos, b"_");
        append_u32_wstr(&mut info.sz_cipher_suite, &mut pos, cipher_len);
        append_ascii_wstr(&mut info.sz_cipher_suite, &mut pos, b"_");
        append_ascii_wstr(&mut info.sz_cipher_suite, &mut pos, mode_str);
        append_ascii_wstr(&mut info.sz_cipher_suite, &mut pos, b"_");
        let tail = if hash_short.is_empty() {
            b"SHA384"
        } else {
            hash_short
        };
        append_ascii_wstr(&mut info.sz_cipher_suite, &mut pos, tail);
    }
    SEC_E_OK
}

pub unsafe extern "C" fn get_unique_channel_binding(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetUniqueChannelBindingParams) };
    if params.session == 0 || params.bufsize.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let mut datum = GnutlsDatum {
        data: ptr::null_mut(),
        size: 0,
    };
    if unsafe {
        (fns.session_channel_binding)(
            params.session as usize as GnutlsSession,
            GNUTLS_CB_TLS_UNIQUE,
            &raw mut datum,
        )
    } != 0
    {
        return SEC_E_INTERNAL_ERROR;
    }
    let ret = unsafe {
        if !params.buffer.is_null() && *params.bufsize >= datum.size {
            if datum.size > 0 && !datum.data.is_null() {
                ptr::copy_nonoverlapping(datum.data, params.buffer as *mut u8, datum.size as usize);
            }
            SEC_E_OK
        } else {
            SEC_E_BUFFER_TOO_SMALL
        }
    };
    unsafe {
        *params.bufsize = datum.size;
        free(datum.data as *mut c_void);
    }
    ret
}

pub unsafe extern "C" fn get_key_signature_algorithm(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SessionParams) };
    if params.session == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return 0;
    };
    let kx = unsafe { (fns.kx_get)(params.session as usize as GnutlsSession) };
    match kx {
        GNUTLS_KX_UNKNOWN => 0,
        GNUTLS_KX_RSA | GNUTLS_KX_RSA_EXPORT | GNUTLS_KX_DHE_RSA | GNUTLS_KX_ECDHE_RSA => {
            CALG_RSA_SIGN
        }
        GNUTLS_KX_ECDHE_ECDSA => CALG_ECDSA,
        _ => 0,
    }
}

pub unsafe extern "C" fn get_session_peer_certificate(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetSessionPeerCertificateParams) };
    if params.session == 0 || params.bufsize.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let mut count = 0u32;
    let datum =
        unsafe { (fns.cert_get_peers)(params.session as usize as GnutlsSession, &raw mut count) };
    if datum.is_null() {
        return SEC_E_INTERNAL_ERROR;
    }
    let Some(mut size) = count.checked_mul(4) else {
        return SEC_E_INTERNAL_ERROR;
    };
    for i in 0..count as usize {
        let Some(next) = size.checked_add(unsafe { (*datum.add(i)).size }) else {
            return SEC_E_INTERNAL_ERROR;
        };
        size = next;
    }
    if params.buffer.is_null() || unsafe { *params.bufsize } < size {
        unsafe { *params.bufsize = size };
        return SEC_E_BUFFER_TOO_SMALL;
    }
    if params.retcount.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut out = unsafe { params.buffer.add(count as usize * 4) };
    for i in 0..count as usize {
        let d = unsafe { &*datum.add(i) };
        unsafe {
            ptr::write_unaligned(params.buffer.add(i * 4) as *mut u32, d.size);
            if d.size > 0 && !d.data.is_null() {
                ptr::copy_nonoverlapping(d.data, out, d.size as usize);
                out = out.add(d.size as usize);
            }
        }
    }
    unsafe {
        *params.bufsize = size;
        *params.retcount = count;
    }
    SEC_E_OK
}

pub unsafe extern "C" fn send(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SendParams) };
    if params.session == 0
        || params.output_buffer_idx.is_null()
        || params.output_offset.is_null()
        || (params.length > 0 && params.buffer.is_null())
    {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let s = params.session as usize as GnutlsSession;
    let t = unsafe { &mut *((fns.transport_get_ptr)(s) as *mut SchanTransport) };
    t.output.init(params.output);

    let mut total = 0usize;
    let length = params.length as usize;
    loop {
        let src = if length == 0 {
            ptr::null()
        } else {
            unsafe { (params.buffer as *const u8).add(total) as *const c_void }
        };
        let ret = unsafe { (fns.record_send)(s, src, length - total) };
        if ret >= 0 {
            total += ret as usize;
            if total == length {
                break;
            }
        } else if ret == GNUTLS_E_AGAIN as isize {
            let mut count = 0usize;
            if !unsafe { t.output.get_buffer(&mut count) }.is_null() {
                continue;
            }
            return SEC_I_CONTINUE_NEEDED;
        } else {
            return SEC_E_INTERNAL_ERROR;
        }
    }
    unsafe {
        *params.output_buffer_idx = t.output.current_buffer_idx;
        *params.output_offset = t.output.offset as u32;
    }
    SEC_E_OK
}

pub unsafe extern "C" fn recv(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const RecvParams) };
    if params.session == 0 || params.length.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let data_size = unsafe { *params.length } as usize;
    if data_size > 0 && params.buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let s = params.session as usize as GnutlsSession;
    let t = unsafe { &mut *((fns.transport_get_ptr)(s) as *mut SchanTransport) };
    t.input.init(params.input);
    t.input.limit = params.input_size as usize;

    let mut received = 0usize;
    let mut status = SEC_E_OK;
    while received < data_size {
        let dst = unsafe { (params.buffer as *mut u8).add(received) as *mut c_void };
        let ret = unsafe { (fns.record_recv)(s, dst, data_size - received) };
        if ret > 0 {
            received += ret as usize;
        } else if ret == 0 {
            break;
        } else if ret == GNUTLS_E_AGAIN as isize {
            let mut count = 0usize;
            if unsafe { t.input.get_buffer(&mut count) }.is_null() {
                break;
            }
        } else if ret == GNUTLS_E_REHANDSHAKE as isize {
            status = SEC_I_RENEGOTIATE;
            break;
        } else {
            return SEC_E_INTERNAL_ERROR;
        }
    }
    unsafe { *params.length = received as u32 };
    status
}

unsafe fn parse_alpn_protocol_list(
    buffer: *mut u8,
    mut buflen: u32,
    list: *mut GnutlsDatum,
) -> u32 {
    let mut offset = 0usize;
    let mut count = 0u32;
    while buflen != 0 {
        let len = unsafe { *buffer.add(offset) } as u32;
        offset += 1;
        buflen -= 1;
        if len == 0 || len > buflen {
            return 0;
        }
        if !list.is_null() {
            unsafe {
                let d = &mut *list.add(count as usize);
                d.data = buffer.add(offset);
                d.size = len;
            }
        }
        buflen -= len;
        offset += len as usize;
        count += 1;
    }
    count
}

pub unsafe extern "C" fn set_application_protocols(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SetApplicationProtocolsParams) };
    if params.session == 0 || params.buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let mut offset = 0usize;
    if 4 > params.buflen as usize {
        return STATUS_INVALID_PARAMETER;
    }
    offset += 4; // extension_len
    if offset + 4 > params.buflen as usize {
        return STATUS_INVALID_PARAMETER;
    }
    let extension = u32::from_le_bytes(unsafe {
        let p = params.buffer.add(offset);
        [*p, *p.add(1), *p.add(2), *p.add(3)]
    });
    if extension != SEC_APP_PROTO_NEGO_EXT_ALPN {
        return STATUS_NOT_SUPPORTED;
    }
    offset += 4;
    if offset + 2 > params.buflen as usize {
        return STATUS_INVALID_PARAMETER;
    }
    let list_len = u16::from_le_bytes(unsafe {
        let p = params.buffer.add(offset);
        [*p, *p.add(1)]
    }) as u32;
    offset += 2;
    if offset + list_len as usize > params.buflen as usize {
        return STATUS_INVALID_PARAMETER;
    }

    let list_ptr = unsafe { params.buffer.add(offset) };
    let count = unsafe { parse_alpn_protocol_list(list_ptr, list_len, ptr::null_mut()) };
    if count == 0 {
        return STATUS_NO_MEMORY;
    }
    let Some(alloc_sz) = (count as usize).checked_mul(core::mem::size_of::<GnutlsDatum>()) else {
        return STATUS_NO_MEMORY;
    };
    let protocols = unsafe { malloc(alloc_sz) } as *mut GnutlsDatum;
    if protocols.is_null() {
        return STATUS_NO_MEMORY;
    }
    unsafe {
        parse_alpn_protocol_list(list_ptr, list_len, protocols);
        let _ = (fns.alpn_set_protocols)(
            params.session as usize as GnutlsSession,
            protocols,
            count,
            GNUTLS_ALPN_SERVER_PRECEDENCE,
        );
        free(protocols as *mut c_void);
    }
    STATUS_SUCCESS
}

pub unsafe extern "C" fn get_application_protocol(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const GetApplicationProtocolParams) };
    if params.session == 0 || params.protocol.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let protocol = unsafe { &mut *params.protocol };
    unsafe { ptr::write_bytes(protocol, 0, 1) };
    let mut selected = GnutlsDatum {
        data: ptr::null_mut(),
        size: 0,
    };
    if unsafe {
        (fns.alpn_get_selected_protocol)(
            params.session as usize as GnutlsSession,
            &raw mut selected,
        )
    } < 0
    {
        return SEC_E_OK;
    }
    if (selected.size as usize) <= protocol.protocol_id.len() && !selected.data.is_null() {
        protocol.proto_nego_status = SEC_APP_PROTO_NEGO_STATUS_SUCCESS;
        protocol.proto_nego_ext = SEC_APP_PROTO_NEGO_EXT_ALPN;
        protocol.protocol_id_size = selected.size as u8;
        unsafe {
            ptr::copy_nonoverlapping(
                selected.data,
                protocol.protocol_id.as_mut_ptr(),
                selected.size as usize,
            );
        }
    }
    SEC_E_OK
}

pub unsafe extern "C" fn set_dtls_mtu(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SetDtlsMtuParams) };
    if params.session == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    unsafe { (fns.dtls_set_mtu)(params.session as usize as GnutlsSession, params.mtu) };
    SEC_E_OK
}

pub unsafe extern "C" fn set_dtls_timeouts(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const SetDtlsTimeoutsParams) };
    if params.session == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    unsafe {
        (fns.dtls_set_timeouts)(
            params.session as usize as GnutlsSession,
            params.retrans_timeout,
            params.total_timeout,
        );
    }
    SEC_E_OK
}

/// Copy one little-endian RSA component into `dst` as big-endian unsigned bytes,
/// prepending a `0x00` byte when the MSB is set (matching Wine `set_component`).
unsafe fn copy_rsa_be_component(
    src: *const u8,
    len: usize,
    dst: *mut u8,
    pos: &mut usize,
) -> GnutlsDatum {
    let start = unsafe { dst.add(*pos) };
    let msb_set = len > 0 && unsafe { *src.add(len - 1) } & 0x80 != 0;
    let mut out_len = 0usize;
    if msb_set {
        unsafe { *start = 0 };
        out_len += 1;
    }
    for i in 0..len {
        unsafe { *start.add(out_len + i) = *src.add(len - 1 - i) };
    }
    out_len += len;
    *pos += out_len;
    GnutlsDatum {
        data: start,
        size: out_len as c_uint,
    }
}

unsafe fn get_x509_key(fns: &GnuTlsFns, key_size: u32, key_blob: *const u8) -> GnutlsX509Privkey {
    let size = key_size as usize;
    if key_blob.is_null() || size < BLOBHEADER_SIZE + RSAPUBKEY_SIZE {
        return ptr::null_mut();
    }
    let bitlen = u32::from_le_bytes(unsafe {
        let p = key_blob.add(BLOBHEADER_SIZE + 4);
        [*p, *p.add(1), *p.add(2), *p.add(3)]
    }) as usize;
    if bitlen == 0 || (bitlen % 16) != 0 {
        return ptr::null_mut();
    }
    let full = bitlen / 8;
    let half = bitlen / 16;
    let Some(body_len) = full.checked_mul(2).and_then(|v| v.checked_add(half * 5)) else {
        return ptr::null_mut();
    };
    let Some(required) = (BLOBHEADER_SIZE + RSAPUBKEY_SIZE).checked_add(body_len) else {
        return ptr::null_mut();
    };
    if size < required {
        return ptr::null_mut();
    }
    // 4 bytes pubexp + body + up to 8 leading 0x00 sign bytes.
    // Zero-initialize so `zeroize_bytes(&mut [u8])` never reads uninitialized bytes.
    let tmp_cap = 4 + body_len + 8;
    let tmp = unsafe { calloc(1, tmp_cap) } as *mut u8;
    if tmp.is_null() {
        return ptr::null_mut();
    }

    let mut pos = 0usize;
    let e = unsafe { copy_rsa_be_component(key_blob.add(BLOBHEADER_SIZE + 8), 4, tmp, &mut pos) };
    let mut off = BLOBHEADER_SIZE + RSAPUBKEY_SIZE;
    let m = unsafe { copy_rsa_be_component(key_blob.add(off), full, tmp, &mut pos) };
    off += full;
    let p = unsafe { copy_rsa_be_component(key_blob.add(off), half, tmp, &mut pos) };
    off += half;
    let q = unsafe { copy_rsa_be_component(key_blob.add(off), half, tmp, &mut pos) };
    off += half;
    let e1 = unsafe { copy_rsa_be_component(key_blob.add(off), half, tmp, &mut pos) };
    off += half;
    let e2 = unsafe { copy_rsa_be_component(key_blob.add(off), half, tmp, &mut pos) };
    off += half;
    let u = unsafe { copy_rsa_be_component(key_blob.add(off), half, tmp, &mut pos) };
    off += half;
    let d = unsafe { copy_rsa_be_component(key_blob.add(off), full, tmp, &mut pos) };

    let mut key: GnutlsPrivkey = ptr::null_mut();
    let mut x509key: GnutlsX509Privkey = ptr::null_mut();
    if unsafe { (fns.privkey_init)(&raw mut key) } >= 0 {
        if unsafe {
            (fns.privkey_import_rsa_raw)(key, &m, &e, &d, &p, &q, &u, &e1, &e2)
        } >= 0
        {
            if unsafe { (fns.privkey_export_x509)(key, &raw mut x509key) } < 0 {
                x509key = ptr::null_mut();
            }
        }
        unsafe { (fns.privkey_deinit)(key) };
    }

    zeroize_bytes(unsafe { slice::from_raw_parts_mut(tmp, tmp_cap) });
    unsafe { free(tmp as *mut c_void) };
    x509key
}

unsafe fn get_x509_crt(
    fns: &GnuTlsFns,
    params: &AllocateCertificateCredentialsParams,
) -> GnutlsX509Crt {
    if params.cert_encoding != X509_ASN_ENCODING {
        return ptr::null_mut();
    }
    let mut crt: GnutlsX509Crt = ptr::null_mut();
    if unsafe { (fns.x509_crt_init)(&raw mut crt) } < 0 {
        return ptr::null_mut();
    }
    let data = GnutlsDatum {
        data: params.cert_blob,
        size: params.cert_size,
    };
    if unsafe { (fns.x509_crt_import)(crt, &data, GNUTLS_X509_FMT_DER) } < 0 {
        unsafe { (fns.x509_crt_deinit)(crt) };
        return ptr::null_mut();
    }
    crt
}

pub unsafe extern "C" fn allocate_certificate_credentials(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const AllocateCertificateCredentialsParams) };
    if params.c.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let mut creds: GnutlsCertCreds = ptr::null_mut();
    if unsafe { (fns.cert_alloc_creds)(&raw mut creds) } != GNUTLS_E_SUCCESS {
        return STATUS_INTERNAL_ERROR;
    }
    if params.cert_blob.is_null() {
        unsafe { (*params.c).credentials = creds as usize as u64 };
        return STATUS_SUCCESS;
    }

    let mut crt = unsafe { get_x509_crt(&fns, params) };
    if crt.is_null() {
        unsafe { (fns.cert_free_creds)(creds) };
        return STATUS_INTERNAL_ERROR;
    }
    let key = unsafe { get_x509_key(&fns, params.key_size, params.key_blob) };
    if key.is_null() {
        unsafe {
            (fns.x509_crt_deinit)(crt);
            (fns.cert_free_creds)(creds);
        }
        return STATUS_INTERNAL_ERROR;
    }
    let ret = unsafe { (fns.cert_set_x509_key)(creds, &raw mut crt, 1, key) };
    unsafe {
        (fns.x509_privkey_deinit)(key);
        (fns.x509_crt_deinit)(crt);
    }
    if ret != GNUTLS_E_SUCCESS {
        unsafe { (fns.cert_free_creds)(creds) };
        return STATUS_INTERNAL_ERROR;
    }
    unsafe { (*params.c).credentials = creds as usize as u64 };
    STATUS_SUCCESS
}

pub unsafe extern "C" fn free_certificate_credentials(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let params = unsafe { &*(args as *const FreeCertificateCredentialsParams) };
    if params.c.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = snapshot_fns() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let creds = unsafe { (*params.c).credentials } as usize as GnutlsCertCreds;
    if !creds.is_null() {
        unsafe { (fns.cert_free_creds)(creds) };
    }
    STATUS_SUCCESS
}
