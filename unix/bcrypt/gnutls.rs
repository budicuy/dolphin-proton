//! Lazy `dlopen` asymmetric backend (`libgnutls.so.30` + optional `libgmp.so.10`
//! and `libgcrypt.so.20`) matching Wine `dlls/bcrypt/gnutls.c`.
//!
//! Symmetric AES/3DES operations do not call into this module, so they work with
//! zero dependency on GnuTLS/GMP/gcrypt. Missing optional `libgmp`/`libgcrypt`
//! cleanly returns `STATUS_NOT_SUPPORTED`.

use crate::abi::{
    ALG_ID_DH, ALG_ID_DSA, ALG_ID_ECDH, ALG_ID_ECDH_P256, ALG_ID_ECDH_P384, ALG_ID_ECDH_P521,
    ALG_ID_ECDSA, ALG_ID_ECDSA_P256, ALG_ID_ECDSA_P384, ALG_ID_ECDSA_P521, ALG_ID_RSA,
    ALG_ID_RSA_SIGN, BCRYPT_DH_PARAMETERS_MAGIC, BCRYPT_DH_PRIVATE_MAGIC, BCRYPT_DH_PUBLIC_MAGIC,
    BCRYPT_DSA_PUBLIC_MAGIC, BCRYPT_ECDH_PRIVATE_P256_MAGIC, BCRYPT_ECDH_PRIVATE_P384_MAGIC,
    BCRYPT_ECDH_PRIVATE_P521_MAGIC, BCRYPT_ECDH_PUBLIC_P256_MAGIC, BCRYPT_ECDH_PUBLIC_P384_MAGIC,
    BCRYPT_ECDH_PUBLIC_P521_MAGIC, BCRYPT_ECDSA_PRIVATE_P256_MAGIC,
    BCRYPT_ECDSA_PRIVATE_P384_MAGIC, BCRYPT_ECDSA_PRIVATE_P521_MAGIC,
    BCRYPT_ECDSA_PUBLIC_P256_MAGIC, BCRYPT_ECDSA_PUBLIC_P384_MAGIC, BCRYPT_ECDSA_PUBLIC_P521_MAGIC,
    BCRYPT_PAD_NONE, BCRYPT_PAD_OAEP, BCRYPT_PAD_PKCS1, BCRYPT_PAD_PSS, BCRYPT_RSAFULLPRIVATE_MAGIC,
    BCRYPT_RSAPRIVATE_MAGIC, BCRYPT_RSAPUBLIC_MAGIC, BcryptDhKeyBlob, BcryptDhParameterHeader,
    BcryptDsaKeyBlob, BcryptEccKeyBlob, BcryptOaepPaddingInfo, BcryptPkcs1PaddingInfo,
    BcryptPssPaddingInfo, BcryptRsaKeyBlob, BlobHeader, CALG_DSS_SIGN, DssPubKey,
    ECC_CURVE_P256R1, ECC_CURVE_P384R1, ECC_CURVE_P521R1, KEY_EXPORT_FLAG_DH_PARAMETERS,
    KEY_EXPORT_FLAG_PUBLIC, KEY_EXPORT_FLAG_RSA_FULL, KEY_FLAG_DH_PARAMS_SET, KEY_FLAG_FINALIZED,
    KEY_FLAG_LEGACY_DSA_V2, KEY_IMPORT_FLAG_DH_PARAMETERS, KEY_IMPORT_FLAG_PUBLIC, Key,
    KeyAsymmetricDecryptParams, KeyAsymmetricDeriveKeyParams, KeyAsymmetricDuplicateParams,
    KeyAsymmetricEncryptParams, KeyAsymmetricExportParams, KeyAsymmetricImportParams,
    KeyAsymmetricSignParams, KeyAsymmetricVerifyParams, MAGIC_DSS1, MAGIC_DSS2, PRIVATEKEYBLOB,
    PUBLICKEYBLOB, STATUS_BUFFER_TOO_SMALL, STATUS_DLL_NOT_FOUND, STATUS_INTERNAL_ERROR,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_INVALID_SIGNATURE, STATUS_NO_MEMORY,
    STATUS_NOT_IMPLEMENTED, STATUS_NOT_SUPPORTED, STATUS_SUCCESS, len_from_bitlen,
};
use crate::dlopen::{self, LibHandle};
use crate::runtime::{NtStatus, SpinLock, zeroize_bytes};
use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use core::mem::size_of;
use core::ptr;
use core::slice;

const O_RDONLY: c_int = 0;

const GNUTLS_E_SUCCESS: c_int = 0;
const GNUTLS_PK_RSA: c_uint = 1;
const GNUTLS_PK_DSA: c_uint = 2;
const GNUTLS_PK_ECC: c_uint = 4;
const GNUTLS_PK_RSA_PSS: c_uint = 6;

const GNUTLS_ECC_CURVE_SECP256R1: c_uint = 2;
const GNUTLS_ECC_CURVE_SECP384R1: c_uint = 3;
const GNUTLS_ECC_CURVE_SECP521R1: c_uint = 4;

const GNUTLS_DIG_UNKNOWN: c_uint = 0;
const GNUTLS_DIG_MD5: c_uint = 2;
const GNUTLS_DIG_SHA1: c_uint = 3;
const GNUTLS_DIG_MD2: c_uint = 5;
const GNUTLS_DIG_SHA256: c_uint = 6;
const GNUTLS_DIG_SHA384: c_uint = 7;
const GNUTLS_DIG_SHA512: c_uint = 8;

const GNUTLS_SIGN_UNKNOWN: c_uint = 0;
const GNUTLS_PRIVKEY_SIGN_FLAG_RSA_PSS: c_uint = 1 << 7;
const GNUTLS_VERIFY_ALLOW_BROKEN: c_uint = 48;
const GNUTLS_VERIFY_USE_TLS1_RSA: c_uint = 8192;

const GCRYMPI_FMT_USG: c_int = 5;

#[inline]
const fn curve_to_bits(curve: c_uint) -> c_uint {
    (1u32 << 31) | curve
}

type GnutlsPrivkey = *mut c_void;
type GnutlsPubkey = *mut c_void;
type GnutlsDhParams = *mut c_void;
type GnutlsSpki = *mut c_void;
type GcrySexp = *mut c_void;
type GcryMpi = *mut c_void;
type GcryError = c_uint;

#[repr(C)]
#[derive(Clone, Copy)]
struct GnutlsDatum {
    data: *mut u8,
    size: c_uint,
}

impl GnutlsDatum {
    const fn empty() -> Self {
        Self {
            data: ptr::null_mut(),
            size: 0,
        }
    }

    const fn from_ptr(data: *mut u8, size: c_uint) -> Self {
        Self { data, size }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Mpz {
    mp_alloc: c_int,
    mp_size: c_int,
    mp_d: *mut u64,
}

impl Mpz {
    const fn zero() -> Self {
        Self {
            mp_alloc: 0,
            mp_size: 0,
            mp_d: ptr::null_mut(),
        }
    }
}

#[derive(Clone, Copy)]
struct GnuTlsFns {
    global_init: unsafe extern "C" fn() -> c_int,
    global_deinit: unsafe extern "C" fn(),
    dh_params_init: unsafe extern "C" fn(*mut GnutlsDhParams) -> c_int,
    dh_params_deinit: unsafe extern "C" fn(GnutlsDhParams),
    dh_params_generate2: Option<unsafe extern "C" fn(GnutlsDhParams, c_uint) -> c_int>,
    dh_params_export_raw: Option<
        unsafe extern "C" fn(GnutlsDhParams, *mut GnutlsDatum, *mut GnutlsDatum, *mut c_uint) -> c_int,
    >,
    privkey_init: unsafe extern "C" fn(*mut GnutlsPrivkey) -> c_int,
    privkey_deinit: unsafe extern "C" fn(GnutlsPrivkey),
    privkey_generate2: Option<
        unsafe extern "C" fn(GnutlsPrivkey, c_uint, c_uint, c_uint, *const c_void, c_uint) -> c_int,
    >,
    privkey_sign_hash: unsafe extern "C" fn(
        GnutlsPrivkey,
        c_uint,
        c_uint,
        *const GnutlsDatum,
        *mut GnutlsDatum,
    ) -> c_int,
    privkey_decrypt_data: Option<
        unsafe extern "C" fn(GnutlsPrivkey, c_uint, *const GnutlsDatum, *mut GnutlsDatum) -> c_int,
    >,
    privkey_import_rsa_raw: Option<
        unsafe extern "C" fn(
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
    >,
    privkey_export_rsa_raw: Option<
        unsafe extern "C" fn(
            GnutlsPrivkey,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
        ) -> c_int,
    >,
    privkey_import_dsa_raw: unsafe extern "C" fn(
        GnutlsPrivkey,
        *const GnutlsDatum,
        *const GnutlsDatum,
        *const GnutlsDatum,
        *const GnutlsDatum,
        *const GnutlsDatum,
    ) -> c_int,
    privkey_export_dsa_raw: Option<
        unsafe extern "C" fn(
            GnutlsPrivkey,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
        ) -> c_int,
    >,
    privkey_import_ecc_raw: Option<
        unsafe extern "C" fn(
            GnutlsPrivkey,
            c_uint,
            *const GnutlsDatum,
            *const GnutlsDatum,
            *const GnutlsDatum,
        ) -> c_int,
    >,
    privkey_export_ecc_raw: Option<
        unsafe extern "C" fn(
            GnutlsPrivkey,
            *mut c_uint,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
        ) -> c_int,
    >,
    privkey_set_spki: Option<unsafe extern "C" fn(GnutlsPrivkey, GnutlsSpki, c_uint) -> c_int>,
    pubkey_init: unsafe extern "C" fn(*mut GnutlsPubkey) -> c_int,
    pubkey_deinit: unsafe extern "C" fn(GnutlsPubkey),
    pubkey_import_privkey:
        unsafe extern "C" fn(GnutlsPubkey, GnutlsPrivkey, c_uint, c_uint) -> c_int,
    pubkey_encrypt_data: Option<
        unsafe extern "C" fn(GnutlsPubkey, c_uint, *const GnutlsDatum, *mut GnutlsDatum) -> c_int,
    >,
    pubkey_import_rsa_raw:
        Option<unsafe extern "C" fn(GnutlsPubkey, *const GnutlsDatum, *const GnutlsDatum) -> c_int>,
    pubkey_export_rsa_raw:
        Option<unsafe extern "C" fn(GnutlsPubkey, *mut GnutlsDatum, *mut GnutlsDatum) -> c_int>,
    pubkey_import_dsa_raw: Option<
        unsafe extern "C" fn(
            GnutlsPubkey,
            *const GnutlsDatum,
            *const GnutlsDatum,
            *const GnutlsDatum,
            *const GnutlsDatum,
        ) -> c_int,
    >,
    pubkey_export_dsa_raw: Option<
        unsafe extern "C" fn(
            GnutlsPubkey,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
        ) -> c_int,
    >,
    pubkey_import_ecc_raw: Option<
        unsafe extern "C" fn(GnutlsPubkey, c_uint, *const GnutlsDatum, *const GnutlsDatum) -> c_int,
    >,
    pubkey_export_ecc_raw: Option<
        unsafe extern "C" fn(
            GnutlsPubkey,
            *mut c_uint,
            *mut GnutlsDatum,
            *mut GnutlsDatum,
        ) -> c_int,
    >,
    pubkey_verify_hash2: Option<
        unsafe extern "C" fn(
            GnutlsPubkey,
            c_uint,
            c_uint,
            *const GnutlsDatum,
            *const GnutlsDatum,
        ) -> c_int,
    >,
    pubkey_set_spki: Option<unsafe extern "C" fn(GnutlsPubkey, GnutlsSpki, c_uint) -> c_int>,
    pk_to_sign: Option<unsafe extern "C" fn(c_uint, c_uint) -> c_uint>,
    decode_rs_value:
        Option<unsafe extern "C" fn(*const GnutlsDatum, *mut GnutlsDatum, *mut GnutlsDatum) -> c_int>,
    spki_init: Option<unsafe extern "C" fn(*mut GnutlsSpki) -> c_int>,
    spki_deinit: Option<unsafe extern "C" fn(GnutlsSpki)>,
    spki_set_rsa_pss_params: Option<unsafe extern "C" fn(GnutlsSpki, c_uint, c_uint)>,
    spki_set_rsa_oaep_params:
        Option<unsafe extern "C" fn(GnutlsSpki, c_uint, *mut GnutlsDatum) -> c_int>,
}

#[derive(Clone, Copy)]
struct GmpFns {
    init: unsafe extern "C" fn(*mut Mpz),
    clear: unsafe extern "C" fn(*mut Mpz),
    cmp: unsafe extern "C" fn(*const Mpz, *const Mpz) -> c_int,
    cmp_ui: unsafe extern "C" fn(*const Mpz, c_ulong) -> c_int,
    sizeinbase: unsafe extern "C" fn(*const Mpz, c_int) -> usize,
    import: unsafe extern "C" fn(*mut Mpz, usize, c_int, usize, c_int, usize, *const c_void),
    export: unsafe extern "C" fn(*mut c_void, *mut usize, c_int, usize, c_int, usize, *const Mpz) -> *mut c_void,
    r#mod: unsafe extern "C" fn(*mut Mpz, *const Mpz, *const Mpz),
    powm: unsafe extern "C" fn(*mut Mpz, *const Mpz, *const Mpz, *const Mpz),
    sub_ui: unsafe extern "C" fn(*mut Mpz, *const Mpz, c_ulong),
}

#[derive(Clone, Copy)]
struct GcryptFns {
    check_version: unsafe extern "C" fn(*const c_char) -> *const c_char,
    sexp_build: unsafe extern "C" fn(*mut GcrySexp, *mut usize, *const c_char, ...) -> GcryError,
    pk_encrypt: unsafe extern "C" fn(*mut GcrySexp, GcrySexp, GcrySexp) -> GcryError,
    pk_decrypt: unsafe extern "C" fn(*mut GcrySexp, GcrySexp, GcrySexp) -> GcryError,
    mpi_print: unsafe extern "C" fn(c_int, *mut u8, usize, *mut usize, GcryMpi) -> GcryError,
    sexp_release: unsafe extern "C" fn(GcrySexp),
    mpi_release: unsafe extern "C" fn(GcryMpi),
    sexp_find_token: unsafe extern "C" fn(GcrySexp, *const c_char, usize) -> GcrySexp,
    sexp_nth_mpi: unsafe extern "C" fn(GcrySexp, c_int, c_int) -> GcryMpi,
    sexp_nth_data: unsafe extern "C" fn(GcrySexp, c_int, *mut usize) -> *const c_char,
}

struct State {
    gnutls_handle: Option<LibHandle>,
    gnutls: Option<GnuTlsFns>,
    gmp_handle: Option<LibHandle>,
    gmp: Option<GmpFns>,
    gmp_probed: bool,
    gcrypt_handle: Option<LibHandle>,
    gcrypt: Option<GcryptFns>,
    gcrypt_probed: bool,
}

struct SyncState(UnsafeCell<State>);
unsafe impl Sync for SyncState {}

static LOCK: SpinLock = SpinLock::new();
static STATE: SyncState = SyncState(UnsafeCell::new(State {
    gnutls_handle: None,
    gnutls: None,
    gmp_handle: None,
    gmp: None,
    gmp_probed: false,
    gcrypt_handle: None,
    gcrypt: None,
    gcrypt_probed: false,
}));

unsafe extern "C" {
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
    fn getenv(name: *const c_char) -> *mut c_char;
    fn setenv(name: *const c_char, value: *const c_char, overwrite: c_int) -> c_int;
    fn open(path: *const c_char, flags: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn close(fd: c_int) -> c_int;
}

fn load_gnutls_fns(lib: LibHandle) -> Option<GnuTlsFns> {
    macro_rules! req {
        ($s:literal) => {
            dlopen::sym(lib, $s)?
        };
    }
    macro_rules! opt {
        ($s:literal) => {
            dlopen::sym(lib, $s)
        };
    }
    Some(GnuTlsFns {
        global_init: req!(c"gnutls_global_init"),
        global_deinit: req!(c"gnutls_global_deinit"),
        dh_params_init: req!(c"gnutls_dh_params_init"),
        dh_params_deinit: req!(c"gnutls_dh_params_deinit"),
        dh_params_generate2: opt!(c"gnutls_dh_params_generate2"),
        dh_params_export_raw: opt!(c"gnutls_dh_params_export_raw"),
        privkey_init: req!(c"gnutls_privkey_init"),
        privkey_deinit: req!(c"gnutls_privkey_deinit"),
        privkey_generate2: opt!(c"gnutls_privkey_generate2"),
        privkey_sign_hash: req!(c"gnutls_privkey_sign_hash"),
        privkey_decrypt_data: opt!(c"gnutls_privkey_decrypt_data"),
        privkey_import_rsa_raw: opt!(c"gnutls_privkey_import_rsa_raw"),
        privkey_export_rsa_raw: opt!(c"gnutls_privkey_export_rsa_raw"),
        privkey_import_dsa_raw: req!(c"gnutls_privkey_import_dsa_raw"),
        privkey_export_dsa_raw: opt!(c"gnutls_privkey_export_dsa_raw"),
        privkey_import_ecc_raw: opt!(c"gnutls_privkey_import_ecc_raw"),
        privkey_export_ecc_raw: opt!(c"gnutls_privkey_export_ecc_raw"),
        privkey_set_spki: opt!(c"gnutls_privkey_set_spki"),
        pubkey_init: req!(c"gnutls_pubkey_init"),
        pubkey_deinit: req!(c"gnutls_pubkey_deinit"),
        pubkey_import_privkey: req!(c"gnutls_pubkey_import_privkey"),
        pubkey_encrypt_data: opt!(c"gnutls_pubkey_encrypt_data"),
        pubkey_import_rsa_raw: opt!(c"gnutls_pubkey_import_rsa_raw"),
        pubkey_export_rsa_raw: opt!(c"gnutls_pubkey_export_rsa_raw"),
        pubkey_import_dsa_raw: opt!(c"gnutls_pubkey_import_dsa_raw"),
        pubkey_export_dsa_raw: opt!(c"gnutls_pubkey_export_dsa_raw"),
        pubkey_import_ecc_raw: opt!(c"gnutls_pubkey_import_ecc_raw"),
        pubkey_export_ecc_raw: opt!(c"gnutls_pubkey_export_ecc_raw"),
        pubkey_verify_hash2: opt!(c"gnutls_pubkey_verify_hash2"),
        pubkey_set_spki: opt!(c"gnutls_pubkey_set_spki"),
        pk_to_sign: opt!(c"gnutls_pk_to_sign"),
        decode_rs_value: opt!(c"gnutls_decode_rs_value"),
        spki_init: opt!(c"gnutls_x509_spki_init"),
        spki_deinit: opt!(c"gnutls_x509_spki_deinit"),
        spki_set_rsa_pss_params: opt!(c"gnutls_x509_spki_set_rsa_pss_params"),
        spki_set_rsa_oaep_params: opt!(c"gnutls_x509_spki_set_rsa_oaep_params"),
    })
}

fn ensure_gnutls() -> Option<GnuTlsFns> {
    LOCK.lock();
    let state = unsafe { &mut *STATE.0.get() };
    if let Some(fns) = state.gnutls {
        LOCK.unlock();
        return Some(fns);
    }
    if unsafe { getenv(c"GNUTLS_SYSTEM_PRIORITY_FILE".as_ptr()) }.is_null() {
        unsafe {
            setenv(
                c"GNUTLS_SYSTEM_PRIORITY_FILE".as_ptr(),
                c"/dev/null".as_ptr(),
                0,
            );
        }
    }
    let Some(lib) = dlopen::load_local(c"libgnutls.so.30") else {
        LOCK.unlock();
        return None;
    };
    let Some(fns) = load_gnutls_fns(lib) else {
        dlopen::close(lib);
        LOCK.unlock();
        return None;
    };
    if unsafe { (fns.global_init)() } != GNUTLS_E_SUCCESS {
        dlopen::close(lib);
        LOCK.unlock();
        return None;
    }
    state.gnutls_handle = Some(lib);
    state.gnutls = Some(fns);
    LOCK.unlock();
    Some(fns)
}

fn ensure_gmp() -> Option<GmpFns> {
    LOCK.lock();
    let state = unsafe { &mut *STATE.0.get() };
    if state.gmp_probed {
        let out = state.gmp;
        LOCK.unlock();
        return out;
    }
    state.gmp_probed = true;
    let Some(lib) = dlopen::load_local(c"libgmp.so.10") else {
        LOCK.unlock();
        return None;
    };
    macro_rules! req {
        ($s:literal) => {
            match dlopen::sym(lib, $s) {
                Some(f) => f,
                None => {
                    dlopen::close(lib);
                    LOCK.unlock();
                    return None;
                }
            }
        };
    }
    let fns = GmpFns {
        init: req!(c"__gmpz_init"),
        clear: req!(c"__gmpz_clear"),
        cmp: req!(c"__gmpz_cmp"),
        cmp_ui: req!(c"__gmpz_cmp_ui"),
        sizeinbase: req!(c"__gmpz_sizeinbase"),
        import: req!(c"__gmpz_import"),
        export: req!(c"__gmpz_export"),
        r#mod: req!(c"__gmpz_mod"),
        powm: req!(c"__gmpz_powm"),
        sub_ui: req!(c"__gmpz_sub_ui"),
    };
    state.gmp_handle = Some(lib);
    state.gmp = Some(fns);
    LOCK.unlock();
    Some(fns)
}

fn ensure_gcrypt() -> Option<GcryptFns> {
    LOCK.lock();
    let state = unsafe { &mut *STATE.0.get() };
    if state.gcrypt_probed {
        let out = state.gcrypt;
        LOCK.unlock();
        return out;
    }
    state.gcrypt_probed = true;
    let Some(lib) = dlopen::load_local(c"libgcrypt.so.20") else {
        LOCK.unlock();
        return None;
    };
    macro_rules! req {
        ($s:literal) => {
            match dlopen::sym(lib, $s) {
                Some(f) => f,
                None => {
                    dlopen::close(lib);
                    LOCK.unlock();
                    return None;
                }
            }
        };
    }
    let fns = GcryptFns {
        check_version: req!(c"gcry_check_version"),
        sexp_build: req!(c"gcry_sexp_build"),
        pk_encrypt: req!(c"gcry_pk_encrypt"),
        pk_decrypt: req!(c"gcry_pk_decrypt"),
        mpi_print: req!(c"gcry_mpi_print"),
        sexp_release: req!(c"gcry_sexp_release"),
        mpi_release: req!(c"gcry_mpi_release"),
        sexp_find_token: req!(c"gcry_sexp_find_token"),
        sexp_nth_mpi: req!(c"gcry_sexp_nth_mpi"),
        sexp_nth_data: req!(c"gcry_sexp_nth_data"),
    };
    unsafe {
        let _ = (fns.check_version)(ptr::null());
    }
    state.gcrypt_handle = Some(lib);
    state.gcrypt = Some(fns);
    LOCK.unlock();
    Some(fns)
}

pub unsafe extern "C" fn process_attach(_args: *mut c_void) -> NtStatus {
    if unsafe { getenv(c"GNUTLS_SYSTEM_PRIORITY_FILE".as_ptr()) }.is_null() {
        unsafe {
            setenv(
                c"GNUTLS_SYSTEM_PRIORITY_FILE".as_ptr(),
                c"/dev/null".as_ptr(),
                0,
            );
        }
    }
    STATUS_SUCCESS
}

pub unsafe extern "C" fn process_detach(_args: *mut c_void) -> NtStatus {
    LOCK.lock();
    let state = unsafe { &mut *STATE.0.get() };
    let gn_fns = state.gnutls.take();
    let gn_h = state.gnutls_handle.take();
    state.gmp = None;
    state.gmp_probed = false;
    let gmp_h = state.gmp_handle.take();
    state.gcrypt = None;
    state.gcrypt_probed = false;
    let gc_h = state.gcrypt_handle.take();
    LOCK.unlock();

    if let Some(fns) = gn_fns {
        unsafe { (fns.global_deinit)() };
    }
    if let Some(h) = gn_h {
        dlopen::close(h);
    }
    if let Some(h) = gmp_h {
        dlopen::close(h);
    }
    if let Some(h) = gc_h {
        dlopen::close(h);
    }
    STATUS_SUCCESS
}

#[inline]
unsafe fn free_datum(d: &mut GnutlsDatum, wipe: bool) {
    if !d.data.is_null() {
        if wipe && d.size > 0 {
            zeroize_bytes(unsafe { slice::from_raw_parts_mut(d.data, d.size as usize) });
        }
        unsafe { free(d.data.cast::<c_void>()) };
        d.data = ptr::null_mut();
        d.size = 0;
    }
}

#[inline]
unsafe fn wstr_eq_ascii(ptr: *const u16, expected: &[u8]) -> bool {
    if ptr.is_null() {
        return false;
    }
    for (i, &b) in expected.iter().enumerate() {
        if unsafe { *ptr.add(i) } != b as u16 {
            return false;
        }
    }
    unsafe { *ptr.add(expected.len()) == 0 }
}

unsafe fn digest_from_wstr(alg: *const u16) -> (c_uint, *const c_char) {
    unsafe {
        if wstr_eq_ascii(alg, b"SHA1") {
            (GNUTLS_DIG_SHA1, c"sha1".as_ptr())
        } else if wstr_eq_ascii(alg, b"SHA256") {
            (GNUTLS_DIG_SHA256, c"sha256".as_ptr())
        } else if wstr_eq_ascii(alg, b"SHA384") {
            (GNUTLS_DIG_SHA384, c"sha384".as_ptr())
        } else if wstr_eq_ascii(alg, b"SHA512") {
            (GNUTLS_DIG_SHA512, c"sha512".as_ptr())
        } else if wstr_eq_ascii(alg, b"MD2") {
            (GNUTLS_DIG_MD2, c"md2".as_ptr())
        } else if wstr_eq_ascii(alg, b"MD5") {
            (GNUTLS_DIG_MD5, c"md5".as_ptr())
        } else {
            (GNUTLS_DIG_UNKNOWN, ptr::null())
        }
    }
}

fn ecc_meta(key: &Key, is_private: bool) -> Option<(c_uint, u32, u32, &'static [u8])> {
    let curve = unsafe { key.u.a.curve_id };
    let (gn_curve, size, pub_m, priv_m, gc_name): (c_uint, u32, u32, u32, &[u8]) =
        match key.alg_id {
            ALG_ID_ECDH => match curve {
                ECC_CURVE_P256R1 => (GNUTLS_ECC_CURVE_SECP256R1, 32, BCRYPT_ECDH_PUBLIC_P256_MAGIC, BCRYPT_ECDH_PRIVATE_P256_MAGIC, b"NIST P-256\0"),
                ECC_CURVE_P384R1 => (GNUTLS_ECC_CURVE_SECP384R1, 48, BCRYPT_ECDH_PUBLIC_P384_MAGIC, BCRYPT_ECDH_PRIVATE_P384_MAGIC, b"NIST P-384\0"),
                ECC_CURVE_P521R1 => (GNUTLS_ECC_CURVE_SECP521R1, 66, BCRYPT_ECDH_PUBLIC_P521_MAGIC, BCRYPT_ECDH_PRIVATE_P521_MAGIC, b"NIST P-521\0"),
                _ => return None,
            },
            ALG_ID_ECDH_P256 => (GNUTLS_ECC_CURVE_SECP256R1, 32, BCRYPT_ECDH_PUBLIC_P256_MAGIC, BCRYPT_ECDH_PRIVATE_P256_MAGIC, b"NIST P-256\0"),
            ALG_ID_ECDH_P384 => (GNUTLS_ECC_CURVE_SECP384R1, 48, BCRYPT_ECDH_PUBLIC_P384_MAGIC, BCRYPT_ECDH_PRIVATE_P384_MAGIC, b"NIST P-384\0"),
            ALG_ID_ECDH_P521 => (GNUTLS_ECC_CURVE_SECP521R1, 66, BCRYPT_ECDH_PUBLIC_P521_MAGIC, BCRYPT_ECDH_PRIVATE_P521_MAGIC, b"NIST P-521\0"),
            ALG_ID_ECDSA => match curve {
                ECC_CURVE_P256R1 => (GNUTLS_ECC_CURVE_SECP256R1, 32, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, BCRYPT_ECDSA_PRIVATE_P256_MAGIC, b"NIST P-256\0"),
                ECC_CURVE_P384R1 => (GNUTLS_ECC_CURVE_SECP384R1, 48, BCRYPT_ECDSA_PUBLIC_P384_MAGIC, BCRYPT_ECDSA_PRIVATE_P384_MAGIC, b"NIST P-384\0"),
                ECC_CURVE_P521R1 => (GNUTLS_ECC_CURVE_SECP521R1, 66, BCRYPT_ECDSA_PUBLIC_P521_MAGIC, BCRYPT_ECDSA_PRIVATE_P521_MAGIC, b"NIST P-521\0"),
                _ => return None,
            },
            ALG_ID_ECDSA_P256 => (GNUTLS_ECC_CURVE_SECP256R1, 32, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, BCRYPT_ECDSA_PRIVATE_P256_MAGIC, b"NIST P-256\0"),
            ALG_ID_ECDSA_P384 => (GNUTLS_ECC_CURVE_SECP384R1, 48, BCRYPT_ECDSA_PUBLIC_P384_MAGIC, BCRYPT_ECDSA_PRIVATE_P384_MAGIC, b"NIST P-384\0"),
            ALG_ID_ECDSA_P521 => (GNUTLS_ECC_CURVE_SECP521R1, 66, BCRYPT_ECDSA_PUBLIC_P521_MAGIC, BCRYPT_ECDSA_PRIVATE_P521_MAGIC, b"NIST P-521\0"),
            _ => return None,
        };
    Some((gn_curve, size, if is_private { priv_m } else { pub_m }, gc_name))
}

#[inline]
unsafe fn export_datum(dst: *mut u8, buflen: u32, d: &GnutlsDatum, zero_pad: bool) -> Option<u32> {
    let mut size = d.size;
    let mut src = d.data;
    if size > buflen.checked_add(1)? {
        return None;
    }
    if size == buflen + 1 {
        if src.is_null() || unsafe { *src } != 0 {
            return None;
        }
        src = unsafe { src.add(1) };
        size -= 1;
    }
    let mut offset = 0u32;
    if zero_pad {
        offset = buflen - size;
        if !dst.is_null() && offset > 0 {
            unsafe { ptr::write_bytes(dst, 0, offset as usize) };
        }
        size = buflen;
    }
    let copy_len = (size - offset) as usize;
    if !dst.is_null() && copy_len > 0 && !src.is_null() {
        unsafe { ptr::copy_nonoverlapping(src, dst.add(offset as usize), copy_len) };
    }
    Some(size)
}

#[inline]
fn reverse_bytes(buf: &mut [u8]) {
    buf.reverse();
}

#[inline]
fn dh_pubkey_len(key: &Key) -> usize {
    let klen = (unsafe { key.u.a.bitlen } / 8) as usize;
    size_of::<BcryptDhKeyBlob>() + klen * 3
}

unsafe fn gen_random_urandom(buf: &mut [u8]) -> bool {
    let fd = unsafe { open(c"/dev/urandom".as_ptr(), O_RDONLY) };
    if fd < 0 {
        return false;
    }
    let mut done = 0usize;
    while done < buf.len() {
        let n = unsafe { read(fd, buf[done..].as_mut_ptr().cast::<c_void>(), buf.len() - done) };
        if n <= 0 {
            unsafe { close(fd) };
            return false;
        }
        done += n as usize;
    }
    unsafe { close(fd) };
    true
}

unsafe fn mpz_import_be(gmp: &GmpFns, v: &mut Mpz, bytes: &[u8]) {
    unsafe {
        (gmp.import)(v, bytes.len(), 1, 1, 0, 0, bytes.as_ptr().cast::<c_void>());
    }
}

unsafe fn mpz_export_be(gmp: &GmpFns, out: &mut [u8], v: &Mpz) -> bool {
    let bits = unsafe { (gmp.sizeinbase)(v, 2) };
    let export_len = bits.div_ceil(8);
    if export_len > out.len() {
        return false;
    }
    let off = out.len() - export_len;
    out[..off].fill(0);
    if export_len == 0 {
        out[off..].fill(0);
        return true;
    }
    let mut written = 0usize;
    unsafe {
        (gmp.export)(
            out[off..].as_mut_ptr().cast::<c_void>(),
            &mut written,
            1,
            1,
            0,
            0,
            v,
        );
    }
    written == export_len
}

unsafe fn key_dh_generate(fns: &GnuTlsFns, key: &mut Key) -> NtStatus {
    let Some(gmp) = ensure_gmp() else {
        return STATUS_NOT_SUPPORTED;
    };
    let Some(dh_gen) = fns.dh_params_generate2 else {
        return STATUS_NOT_SUPPORTED;
    };
    let Some(dh_export) = fns.dh_params_export_raw else {
        return STATUS_NOT_SUPPORTED;
    };
    if unsafe { key.u.a.flags } & KEY_FLAG_FINALIZED != 0 {
        return STATUS_INVALID_HANDLE;
    }
    let bitlen = unsafe { key.u.a.bitlen };
    let klen = (bitlen / 8) as usize;
    if klen == 0 {
        return STATUS_INVALID_PARAMETER;
    }

    let pub_len = dh_pubkey_len(key);
    if (unsafe { key.u.a.flags } & KEY_FLAG_DH_PARAMS_SET) == 0 {
        let mut params: GnutlsDhParams = ptr::null_mut();
        if unsafe { (fns.dh_params_init)(&mut params) } != 0 {
            return STATUS_INTERNAL_ERROR;
        }
        if key.private[1] == 0 {
            let mem = unsafe { calloc(1, pub_len) }.cast::<u8>();
            if mem.is_null() {
                unsafe { (fns.dh_params_deinit)(params) };
                return STATUS_NO_MEMORY;
            }
            key.private[1] = mem as u64;
        }
        let mut prime = GnutlsDatum::empty();
        let mut generator = GnutlsDatum::empty();
        let ok = unsafe { dh_gen(params, bitlen) } == 0
            && unsafe { dh_export(params, &mut prime, &mut generator, ptr::null_mut()) } == 0;
        unsafe { (fns.dh_params_deinit)(params) };
        if !ok {
            unsafe {
                free_datum(&mut prime, false);
                free_datum(&mut generator, false);
            }
            return STATUS_INTERNAL_ERROR;
        }
        let dst = (key.private[1] as *mut u8).wrapping_add(size_of::<BcryptDhKeyBlob>());
        let exported = unsafe {
            export_datum(dst, klen as u32, &prime, true).is_some()
                && export_datum(dst.add(klen), klen as u32, &generator, true).is_some()
        };
        unsafe {
            free_datum(&mut prime, false);
            free_datum(&mut generator, false);
        }
        if !exported {
            return STATUS_INTERNAL_ERROR;
        }
        unsafe { key.u.a.flags |= KEY_FLAG_DH_PARAMS_SET };
    }

    if key.private[0] == 0 {
        let mem = unsafe { calloc(1, klen) }.cast::<u8>();
        if mem.is_null() {
            return STATUS_NO_MEMORY;
        }
        key.private[0] = mem as u64;
    }

    let pub_base = (key.private[1] as *const u8).wrapping_add(size_of::<BcryptDhKeyBlob>());
    let priv_slice = unsafe { slice::from_raw_parts_mut(key.private[0] as *mut u8, klen) };
    let p_slice = unsafe { slice::from_raw_parts(pub_base, klen) };
    let g_slice = unsafe { slice::from_raw_parts(pub_base.add(klen), klen) };

    let (mut p, mut psub1, mut g, mut pubk, mut privk) = (
        Mpz::zero(),
        Mpz::zero(),
        Mpz::zero(),
        Mpz::zero(),
        Mpz::zero(),
    );
    unsafe {
        (gmp.init)(&mut p);
        (gmp.init)(&mut psub1);
        (gmp.init)(&mut g);
        (gmp.init)(&mut pubk);
        (gmp.init)(&mut privk);
        mpz_import_be(&gmp, &mut p, p_slice);
        mpz_import_be(&gmp, &mut g, g_slice);
    }
    let mut status = STATUS_INTERNAL_ERROR;
    if p.mp_size > 0 && g.mp_size > 0 {
        unsafe { (gmp.sub_ui)(&mut psub1, &p, 1) };
        let mut found = false;
        for _ in 0..3 {
            if !unsafe { gen_random_urandom(priv_slice) } {
                break;
            }
            unsafe {
                mpz_import_be(&gmp, &mut privk, priv_slice);
                (gmp.r#mod)(&mut privk, &privk, &p);
                (gmp.powm)(&mut pubk, &g, &privk, &p);
                if (gmp.cmp_ui)(&pubk, 1) != 0 {
                    found = true;
                    break;
                }
            }
        }
        if found && unsafe { (gmp.cmp)(&pubk, &psub1) } < 0 {
            let y_slice =
                unsafe { slice::from_raw_parts_mut((pub_base as *mut u8).add(klen * 2), klen) };
            if unsafe { mpz_export_be(&gmp, priv_slice, &privk) && mpz_export_be(&gmp, y_slice, &pubk) }
            {
                unsafe { key.u.a.flags |= KEY_FLAG_FINALIZED };
                status = STATUS_SUCCESS;
            }
        }
        if status != STATUS_SUCCESS {
            zeroize_bytes(priv_slice);
        }
    }
    unsafe {
        (gmp.clear)(&mut psub1);
        (gmp.clear)(&mut p);
        (gmp.clear)(&mut g);
        (gmp.clear)(&mut pubk);
        (gmp.clear)(&mut privk);
    }
    status
}

pub unsafe extern "C" fn key_asymmetric_generate(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let key = unsafe { &mut *(args as *mut Key) };
    let Some(fns) = ensure_gnutls() else {
        return STATUS_DLL_NOT_FOUND;
    };
    if key.alg_id == ALG_ID_DH {
        return unsafe { key_dh_generate(&fns, key) };
    }
    if key.private[0] != 0 {
        return STATUS_INVALID_HANDLE;
    }
    let (pk_alg, bitlen) = match key.alg_id {
        ALG_ID_RSA | ALG_ID_RSA_SIGN => (GNUTLS_PK_RSA, unsafe { key.u.a.bitlen }),
        ALG_ID_DSA => (GNUTLS_PK_DSA, unsafe { key.u.a.bitlen }),
        ALG_ID_ECDH | ALG_ID_ECDSA | ALG_ID_ECDH_P256 | ALG_ID_ECDSA_P256
        | ALG_ID_ECDH_P384 | ALG_ID_ECDSA_P384 | ALG_ID_ECDH_P521 | ALG_ID_ECDSA_P521 => {
            let Some((curve, _, _, _)) = ecc_meta(key, false) else {
                return STATUS_INVALID_PARAMETER;
            };
            (GNUTLS_PK_ECC, curve_to_bits(curve))
        }
        _ => return STATUS_NOT_SUPPORTED,
    };
    let Some(gen2) = fns.privkey_generate2 else {
        return STATUS_NOT_SUPPORTED;
    };
    let mut privkey: GnutlsPrivkey = ptr::null_mut();
    if unsafe { (fns.privkey_init)(&mut privkey) } != 0 {
        return STATUS_INTERNAL_ERROR;
    }
    if unsafe { gen2(privkey, pk_alg, bitlen, 0, ptr::null(), 0) } != 0 {
        unsafe { (fns.privkey_deinit)(privkey) };
        return STATUS_INTERNAL_ERROR;
    }
    let mut pubkey: GnutlsPubkey = ptr::null_mut();
    if unsafe { (fns.pubkey_init)(&mut pubkey) } != 0 {
        unsafe { (fns.privkey_deinit)(privkey) };
        return STATUS_INTERNAL_ERROR;
    }
    if unsafe { (fns.pubkey_import_privkey)(pubkey, privkey, 0, 0) } != 0 {
        unsafe {
            (fns.pubkey_deinit)(pubkey);
            (fns.privkey_deinit)(privkey);
        }
        return STATUS_INTERNAL_ERROR;
    }
    key.private[0] = privkey as u64;
    key.private[1] = pubkey as u64;
    STATUS_SUCCESS
}

unsafe fn export_rsa_blob(
    fns: &GnuTlsFns,
    key: &Key,
    flags: u32,
    buf: *mut u8,
    len: u32,
    ret_len: *mut u32,
) -> NtStatus {
    if ret_len.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let is_pub = (flags & KEY_EXPORT_FLAG_PUBLIC) != 0;
    let is_full = (flags & KEY_EXPORT_FLAG_RSA_FULL) != 0;
    let size = len_from_bitlen(unsafe { key.u.a.bitlen });
    let (mut m, mut e, mut d, mut p, mut q, mut u, mut e1, mut e2) = (
        GnutlsDatum::empty(),
        GnutlsDatum::empty(),
        GnutlsDatum::empty(),
        GnutlsDatum::empty(),
        GnutlsDatum::empty(),
        GnutlsDatum::empty(),
        GnutlsDatum::empty(),
        GnutlsDatum::empty(),
    );
    let ret = if is_pub {
        let Some(f) = fns.pubkey_export_rsa_raw else {
            return STATUS_NOT_SUPPORTED;
        };
        let pubk = key.private[1] as GnutlsPubkey;
        if pubk.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        unsafe { f(pubk, &mut m, &mut e) }
    } else {
        let Some(f) = fns.privkey_export_rsa_raw else {
            return STATUS_NOT_SUPPORTED;
        };
        let privk = key.private[0] as GnutlsPrivkey;
        if privk.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        unsafe { f(privk, &mut m, &mut e, &mut d, &mut p, &mut q, &mut u, &mut e1, &mut e2) }
    };
    if ret != 0 {
        return STATUS_INTERNAL_ERROR;
    }

    let e_len = unsafe { export_datum(ptr::null_mut(), size, &e, false) };
    let mut total = e_len
        .and_then(|el| (size_of::<BcryptRsaKeyBlob>() as u32).checked_add(el))
        .and_then(|v| v.checked_add(size));
    if !is_pub {
        total = total.and_then(|v| v.checked_add(size));
        if is_full {
            total = total.and_then(|v| v.checked_add((size / 2) * 3 + size));
        }
    }
    let mut status = STATUS_INTERNAL_ERROR;
    if let Some(need) = total {
        unsafe { *ret_len = need };
        status = STATUS_SUCCESS;
        if len >= need && !buf.is_null() {
            let hdr = buf.cast::<BcryptRsaKeyBlob>();
            let mut dst = buf.wrapping_add(size_of::<BcryptRsaKeyBlob>());
            let (mut cb_p, mut cb_q) = (0u32, 0u32);
            let mut ok = false;
            if let Some(cb_e) = unsafe { export_datum(dst, size, &e, false) } {
                dst = dst.wrapping_add(cb_e as usize);
                if let Some(cb_m) = unsafe { export_datum(dst, size, &m, true) } {
                    dst = dst.wrapping_add(cb_m as usize);
                    ok = true;
                    if !is_pub {
                        if let Some(p1) = unsafe { export_datum(dst, size / 2, &p, true) } {
                            cb_p = p1;
                            dst = dst.wrapping_add(cb_p as usize);
                            if let Some(q2) = unsafe { export_datum(dst, size / 2, &q, true) } {
                                cb_q = q2;
                                dst = dst.wrapping_add(cb_q as usize);
                                if is_full {
                                    ok = unsafe {
                                        export_datum(dst, size / 2, &e1, true).is_some()
                                            && export_datum(dst.add((size / 2) as usize), size / 2, &e2, true).is_some()
                                            && export_datum(dst.add(size as usize), size / 2, &u, true).is_some()
                                            && export_datum(dst.add((size / 2) as usize * 3), size, &d, true).is_some()
                                    };
                                }
                            } else {
                                ok = false;
                            }
                        } else {
                            ok = false;
                        }
                    }
                    if ok {
                        unsafe {
                            ptr::write_unaligned(
                                hdr,
                                BcryptRsaKeyBlob {
                                    magic: if is_pub {
                                        BCRYPT_RSAPUBLIC_MAGIC
                                    } else if is_full {
                                        BCRYPT_RSAFULLPRIVATE_MAGIC
                                    } else {
                                        BCRYPT_RSAPRIVATE_MAGIC
                                    },
                                    bit_length: key.u.a.bitlen,
                                    cb_public_exp: cb_e,
                                    cb_modulus: cb_m,
                                    cb_prime1: cb_p,
                                    cb_prime2: cb_q,
                                },
                            );
                        }
                    }
                }
            }
            if !ok {
                status = STATUS_INTERNAL_ERROR;
            }
        }
    }
    unsafe {
        free_datum(&mut m, false);
        free_datum(&mut e, false);
        free_datum(&mut d, true);
        free_datum(&mut p, true);
        free_datum(&mut q, true);
        free_datum(&mut u, true);
        free_datum(&mut e1, true);
        free_datum(&mut e2, true);
    }
    status
}

unsafe fn export_ecc_blob(
    fns: &GnuTlsFns,
    key: &Key,
    is_pub: bool,
    buf: *mut u8,
    len: u32,
    ret_len: *mut u32,
) -> NtStatus {
    if ret_len.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((_, size, magic, _)) = ecc_meta(key, !is_pub) else {
        return STATUS_NOT_IMPLEMENTED;
    };
    let (mut x, mut y, mut k) = (
        GnutlsDatum::empty(),
        GnutlsDatum::empty(),
        GnutlsDatum::empty(),
    );
    let mut curve: c_uint = 0;
    let ret = if is_pub {
        let Some(f) = fns.pubkey_export_ecc_raw else {
            return STATUS_NOT_SUPPORTED;
        };
        let pubk = key.private[1] as GnutlsPubkey;
        if pubk.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        unsafe { f(pubk, &mut curve, &mut x, &mut y) }
    } else {
        let Some(f) = fns.privkey_export_ecc_raw else {
            return STATUS_NOT_SUPPORTED;
        };
        let privk = key.private[0] as GnutlsPrivkey;
        if privk.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        unsafe { f(privk, &mut curve, &mut x, &mut y, &mut k) }
    };
    if ret != 0 {
        return STATUS_INTERNAL_ERROR;
    }
    let need = size_of::<BcryptEccKeyBlob>() as u32 + size * if is_pub { 2 } else { 3 };
    let mut status = STATUS_INTERNAL_ERROR;
    if matches!(
        curve,
        GNUTLS_ECC_CURVE_SECP256R1 | GNUTLS_ECC_CURVE_SECP384R1 | GNUTLS_ECC_CURVE_SECP521R1
    ) {
        unsafe { *ret_len = need };
        status = STATUS_SUCCESS;
        if len >= need && !buf.is_null() {
            unsafe {
                ptr::write_unaligned(
                    buf.cast::<BcryptEccKeyBlob>(),
                    BcryptEccKeyBlob {
                        dw_magic: magic,
                        cb_key: size,
                    },
                );
                let mut dst = buf.add(size_of::<BcryptEccKeyBlob>());
                let _ = export_datum(dst, size, &x, true);
                dst = dst.add(size as usize);
                let _ = export_datum(dst, size, &y, true);
                if !is_pub {
                    dst = dst.add(size as usize);
                    let _ = export_datum(dst, size, &k, true);
                }
            }
        }
    }
    unsafe {
        free_datum(&mut x, false);
        free_datum(&mut y, false);
        free_datum(&mut k, true);
    }
    status
}

unsafe fn export_dsa_blob(
    fns: &GnuTlsFns,
    key: &Key,
    is_pub: bool,
    buf: *mut u8,
    len: u32,
    ret_len: *mut u32,
) -> NtStatus {
    if ret_len.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let bitlen = unsafe { key.u.a.bitlen };
    if bitlen > 1024 {
        return STATUS_NOT_IMPLEMENTED;
    }
    let legacy = (unsafe { key.u.a.flags } & KEY_FLAG_LEGACY_DSA_V2) != 0;
    if !is_pub && !legacy {
        return STATUS_NOT_IMPLEMENTED;
    }
    let size = len_from_bitlen(bitlen);
    let (mut p, mut q, mut g, mut y, mut x) = (
        GnutlsDatum::empty(),
        GnutlsDatum::empty(),
        GnutlsDatum::empty(),
        GnutlsDatum::empty(),
        GnutlsDatum::empty(),
    );
    let ret = if is_pub && key.private[1] != 0 {
        let Some(f) = fns.pubkey_export_dsa_raw else {
            return STATUS_NOT_SUPPORTED;
        };
        unsafe { f(key.private[1] as GnutlsPubkey, &mut p, &mut q, &mut g, &mut y) }
    } else if key.private[0] != 0 {
        let Some(f) = fns.privkey_export_dsa_raw else {
            return STATUS_NOT_SUPPORTED;
        };
        unsafe { f(key.private[0] as GnutlsPrivkey, &mut p, &mut q, &mut g, &mut y, &mut x) }
    } else {
        return STATUS_INVALID_PARAMETER;
    };
    if ret != 0 {
        return STATUS_INTERNAL_ERROR;
    }
    let mut status = STATUS_INVALID_PARAMETER;
    if q.size <= 21 && (is_pub || x.size <= 21) {
        if legacy {
            let need = (size_of::<BlobHeader>() + size_of::<DssPubKey>() + 24) as u32
                + size * 3
                + 20;
            unsafe { *ret_len = need };
            status = STATUS_SUCCESS;
            if len >= need && !buf.is_null() {
                unsafe {
                    ptr::write_unaligned(
                        buf.cast::<BlobHeader>(),
                        BlobHeader {
                            b_type: if is_pub { PUBLICKEYBLOB } else { PRIVATEKEYBLOB },
                            b_version: 2,
                            reserved: 0,
                            ai_key_alg: CALG_DSS_SIGN,
                        },
                    );
                    ptr::write_unaligned(
                        buf.add(size_of::<BlobHeader>()).cast::<DssPubKey>(),
                        DssPubKey {
                            magic: if is_pub { MAGIC_DSS1 } else { MAGIC_DSS2 },
                            bitlen,
                        },
                    );
                    let mut dst = buf.add(size_of::<BlobHeader>() + size_of::<DssPubKey>());
                    for (dat, sz) in [
                        (&p, size),
                        (&q, 20),
                        (&g, size),
                        (if is_pub { &y } else { &x }, if is_pub { size } else { 20 }),
                    ] {
                        let _ = export_datum(dst, sz, dat, true);
                        reverse_bytes(slice::from_raw_parts_mut(dst, sz as usize));
                        dst = dst.add(sz as usize);
                    }
                    ptr::copy_nonoverlapping(
                        (&raw const key.u.a.dss_seed).cast::<u8>(),
                        dst,
                        24,
                    );
                }
            }
        } else {
            let need = size_of::<BcryptDsaKeyBlob>() as u32 + size * 3;
            unsafe { *ret_len = need };
            status = STATUS_SUCCESS;
            if len >= need && !buf.is_null() {
                unsafe {
                    let hdr = buf.cast::<BcryptDsaKeyBlob>();
                    let mut blob = BcryptDsaKeyBlob {
                        dw_magic: BCRYPT_DSA_PUBLIC_MAGIC,
                        cb_key: size,
                        count: [0; 4],
                        seed: [0; 20],
                        q: [0; 20],
                    };
                    let _ = export_datum(blob.q.as_mut_ptr(), 20, &q, true);
                    ptr::write_unaligned(hdr, blob);
                    let mut dst = buf.add(size_of::<BcryptDsaKeyBlob>());
                    let _ = export_datum(dst, size, &p, true);
                    dst = dst.add(size as usize);
                    let _ = export_datum(dst, size, &g, true);
                    dst = dst.add(size as usize);
                    let _ = export_datum(dst, size, &y, true);
                }
            }
        }
    }
    unsafe {
        free_datum(&mut p, false);
        free_datum(&mut q, false);
        free_datum(&mut g, false);
        free_datum(&mut y, false);
        free_datum(&mut x, true);
    }
    status
}

pub unsafe extern "C" fn key_asymmetric_export(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &*(args as *const KeyAsymmetricExportParams) };
    if p.key.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let key = unsafe { &*p.key };
    if (unsafe { key.u.a.flags } & KEY_FLAG_FINALIZED) == 0 {
        return STATUS_INVALID_HANDLE;
    }
    if key.alg_id == ALG_ID_DH {
        let klen = (unsafe { key.u.a.bitlen } / 8) as usize;
        if (p.flags & KEY_EXPORT_FLAG_DH_PARAMETERS) != 0 {
            let need = size_of::<BcryptDhParameterHeader>() + klen * 2;
            if !p.ret_len.is_null() {
                unsafe { *p.ret_len = need as u32 };
            }
            if p.buf.is_null() {
                return STATUS_SUCCESS;
            }
            if (p.len as usize) < need {
                return STATUS_BUFFER_TOO_SMALL;
            }
            if key.private[1] == 0 {
                return STATUS_INVALID_HANDLE;
            }
            unsafe {
                ptr::write_unaligned(
                    p.buf.cast::<BcryptDhParameterHeader>(),
                    BcryptDhParameterHeader {
                        cb_length: need as u32,
                        dw_magic: BCRYPT_DH_PARAMETERS_MAGIC,
                        cb_key_length: klen as u32,
                    },
                );
                ptr::copy_nonoverlapping(
                    (key.private[1] as *const u8).add(size_of::<BcryptDhKeyBlob>()),
                    p.buf.add(size_of::<BcryptDhParameterHeader>()),
                    klen * 2,
                );
            }
            return STATUS_SUCCESS;
        }
        let is_priv = (p.flags & KEY_EXPORT_FLAG_PUBLIC) == 0;
        if key.private[1] == 0 || (is_priv && key.private[0] == 0) || p.ret_len.is_null() {
            return STATUS_INVALID_HANDLE;
        }
        let pub_len = dh_pubkey_len(key);
        let need = pub_len + if is_priv { klen } else { 0 };
        unsafe { *p.ret_len = need as u32 };
        if (p.len as usize) < need || p.buf.is_null() {
            return STATUS_SUCCESS;
        }
        unsafe {
            ptr::copy_nonoverlapping(key.private[1] as *const u8, p.buf, pub_len);
            if is_priv {
                ptr::copy_nonoverlapping(key.private[0] as *const u8, p.buf.add(pub_len), klen);
            }
            ptr::write_unaligned(
                p.buf.cast::<BcryptDhKeyBlob>(),
                BcryptDhKeyBlob {
                    dw_magic: if is_priv {
                        BCRYPT_DH_PRIVATE_MAGIC
                    } else {
                        BCRYPT_DH_PUBLIC_MAGIC
                    },
                    cb_key: klen as u32,
                },
            );
        }
        return STATUS_SUCCESS;
    }

    let Some(fns) = ensure_gnutls() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let is_pub = (p.flags & KEY_EXPORT_FLAG_PUBLIC) != 0;
    match key.alg_id {
        ALG_ID_RSA | ALG_ID_RSA_SIGN => {
            unsafe { export_rsa_blob(&fns, key, p.flags, p.buf, p.len, p.ret_len) }
        }
        ALG_ID_ECDH | ALG_ID_ECDH_P256 | ALG_ID_ECDH_P384 | ALG_ID_ECDH_P521
        | ALG_ID_ECDSA | ALG_ID_ECDSA_P256 | ALG_ID_ECDSA_P384 | ALG_ID_ECDSA_P521 => {
            unsafe { export_ecc_blob(&fns, key, is_pub, p.buf, p.len, p.ret_len) }
        }
        ALG_ID_DSA => unsafe { export_dsa_blob(&fns, key, is_pub, p.buf, p.len, p.ret_len) },
        _ => STATUS_NOT_IMPLEMENTED,
    }
}

pub unsafe extern "C" fn key_asymmetric_import(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &*(args as *const KeyAsymmetricImportParams) };
    if p.key.is_null() || p.buf.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let key = unsafe { &mut *p.key };
    let buf = unsafe { slice::from_raw_parts(p.buf, p.len as usize) };

    if key.alg_id == ALG_ID_DH {
        if (unsafe { key.u.a.flags } & KEY_FLAG_FINALIZED) != 0 {
            return STATUS_INVALID_HANDLE;
        }
        let klen = (unsafe { key.u.a.bitlen } / 8) as usize;
        if (p.flags & KEY_IMPORT_FLAG_DH_PARAMETERS) != 0 {
            let need = size_of::<BcryptDhParameterHeader>() + klen * 2;
            if buf.len() < need {
                return STATUS_BUFFER_TOO_SMALL;
            }
            let h = unsafe { ptr::read_unaligned(p.buf.cast::<BcryptDhParameterHeader>()) };
            if h.cb_length as usize != need
                || h.dw_magic != BCRYPT_DH_PARAMETERS_MAGIC
                || h.cb_key_length as usize != klen
            {
                return STATUS_INVALID_PARAMETER;
            }
            if key.private[1] == 0 {
                let mem = unsafe { calloc(1, dh_pubkey_len(key)) }.cast::<u8>();
                if mem.is_null() {
                    return STATUS_NO_MEMORY;
                }
                key.private[1] = mem as u64;
            }
            unsafe {
                ptr::copy_nonoverlapping(
                    p.buf.add(size_of::<BcryptDhParameterHeader>()),
                    (key.private[1] as *mut u8).add(size_of::<BcryptDhKeyBlob>()),
                    klen * 2,
                );
                key.u.a.flags |= KEY_FLAG_DH_PARAMS_SET;
            }
            return STATUS_SUCCESS;
        }
        if buf.len() < size_of::<BcryptDhKeyBlob>() {
            return STATUS_INVALID_PARAMETER;
        }
        let h = unsafe { ptr::read_unaligned(p.buf.cast::<BcryptDhKeyBlob>()) };
        let is_priv = (p.flags & KEY_IMPORT_FLAG_PUBLIC) == 0;
        let expected_magic = if is_priv {
            BCRYPT_DH_PRIVATE_MAGIC
        } else {
            BCRYPT_DH_PUBLIC_MAGIC
        };
        let cb_key = h.cb_key as usize;
        let need = cb_key
            .checked_mul(if is_priv { 4 } else { 3 })
            .and_then(|v| v.checked_add(size_of::<BcryptDhKeyBlob>()));
        if h.dw_magic != expected_magic
            || need != Some(buf.len())
            || cb_key < 64
            || cb_key != klen
        {
            return STATUS_INVALID_PARAMETER;
        }
        if key.private[1] == 0 {
            let mem = unsafe { calloc(1, dh_pubkey_len(key)) }.cast::<u8>();
            if mem.is_null() {
                return STATUS_NO_MEMORY;
            }
            key.private[1] = mem as u64;
        }
        unsafe {
            ptr::copy_nonoverlapping(p.buf, key.private[1] as *mut u8, dh_pubkey_len(key));
            key.u.a.flags |= KEY_FLAG_DH_PARAMS_SET;
        }
        if is_priv {
            if key.private[0] == 0 {
                let mem = unsafe { calloc(1, cb_key) }.cast::<u8>();
                if mem.is_null() {
                    return STATUS_NO_MEMORY;
                }
                key.private[0] = mem as u64;
            }
            unsafe {
                ptr::copy_nonoverlapping(
                    p.buf.add(size_of::<BcryptDhKeyBlob>() + cb_key * 3),
                    key.private[0] as *mut u8,
                    cb_key,
                );
            }
        }
        unsafe { key.u.a.flags |= KEY_FLAG_FINALIZED };
        return STATUS_SUCCESS;
    }

    let Some(fns) = ensure_gnutls() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let is_pub = (p.flags & KEY_IMPORT_FLAG_PUBLIC) != 0;
    let imported_priv;
    match key.alg_id {
        ALG_ID_RSA | ALG_ID_RSA_SIGN => {
            if buf.len() < size_of::<BcryptRsaKeyBlob>() {
                return STATUS_INVALID_PARAMETER;
            }
            let h = unsafe { ptr::read_unaligned(p.buf.cast::<BcryptRsaKeyBlob>()) };
            let off_e = size_of::<BcryptRsaKeyBlob>();
            let Some(off_m) = off_e.checked_add(h.cb_public_exp as usize) else {
                return STATUS_INVALID_PARAMETER;
            };
            let Some(end_m) = off_m.checked_add(h.cb_modulus as usize) else {
                return STATUS_INVALID_PARAMETER;
            };
            if end_m > buf.len() {
                return STATUS_INVALID_PARAMETER;
            }
            let e = GnutlsDatum::from_ptr(unsafe { p.buf.add(off_e) }, h.cb_public_exp);
            let m = GnutlsDatum::from_ptr(unsafe { p.buf.add(off_m) }, h.cb_modulus);
            if is_pub {
                let Some(f) = fns.pubkey_import_rsa_raw else {
                    return STATUS_NOT_SUPPORTED;
                };
                let mut pubk: GnutlsPubkey = ptr::null_mut();
                if unsafe { (fns.pubkey_init)(&mut pubk) } != 0 {
                    return STATUS_INTERNAL_ERROR;
                }
                if unsafe { f(pubk, &m, &e) } != 0 {
                    unsafe { (fns.pubkey_deinit)(pubk) };
                    return STATUS_INTERNAL_ERROR;
                }
                if key.private[1] != 0 {
                    unsafe { (fns.pubkey_deinit)(key.private[1] as GnutlsPubkey) };
                }
                key.private[1] = pubk as u64;
                return STATUS_SUCCESS;
            }
            let Some(end_p) = end_m.checked_add(h.cb_prime1 as usize) else {
                return STATUS_INVALID_PARAMETER;
            };
            let Some(end_q) = end_p.checked_add(h.cb_prime2 as usize) else {
                return STATUS_INVALID_PARAMETER;
            };
            if end_q > buf.len() {
                return STATUS_INVALID_PARAMETER;
            }
            let Some(f) = fns.privkey_import_rsa_raw else {
                return STATUS_NOT_SUPPORTED;
            };
            let pd = GnutlsDatum::from_ptr(unsafe { p.buf.add(end_m) }, h.cb_prime1);
            let qd = GnutlsDatum::from_ptr(unsafe { p.buf.add(end_p) }, h.cb_prime2);
            let mut privk: GnutlsPrivkey = ptr::null_mut();
            if unsafe { (fns.privkey_init)(&mut privk) } != 0 {
                return STATUS_INTERNAL_ERROR;
            }
            if unsafe {
                f(
                    privk,
                    &m,
                    &e,
                    ptr::null(),
                    &pd,
                    &qd,
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                )
            } != 0
            {
                unsafe { (fns.privkey_deinit)(privk) };
                return STATUS_INTERNAL_ERROR;
            }
            if key.private[0] != 0 {
                unsafe { (fns.privkey_deinit)(key.private[0] as GnutlsPrivkey) };
            }
            key.private[0] = privk as u64;
            imported_priv = true;
        }
        ALG_ID_ECDH_P256 | ALG_ID_ECDH_P384 | ALG_ID_ECDH_P521
        | ALG_ID_ECDSA_P256 | ALG_ID_ECDSA_P384 | ALG_ID_ECDSA_P521 => {
            let Some((curve, _, _, _)) = ecc_meta(key, !is_pub) else {
                return STATUS_NOT_IMPLEMENTED;
            };
            if buf.len() < size_of::<BcryptEccKeyBlob>() {
                return STATUS_INVALID_PARAMETER;
            }
            let h = unsafe { ptr::read_unaligned(p.buf.cast::<BcryptEccKeyBlob>()) };
            let cb = h.cb_key as usize;
            let need = size_of::<BcryptEccKeyBlob>() + cb * if is_pub { 2 } else { 3 };
            if buf.len() < need {
                return STATUS_INVALID_PARAMETER;
            }
            let base = unsafe { p.buf.add(size_of::<BcryptEccKeyBlob>()) };
            let xd = GnutlsDatum::from_ptr(base, h.cb_key);
            let yd = GnutlsDatum::from_ptr(unsafe { base.add(cb) }, h.cb_key);
            if is_pub {
                let Some(f) = fns.pubkey_import_ecc_raw else {
                    return STATUS_NOT_SUPPORTED;
                };
                let mut pubk: GnutlsPubkey = ptr::null_mut();
                if unsafe { (fns.pubkey_init)(&mut pubk) } != 0 {
                    return STATUS_INTERNAL_ERROR;
                }
                if unsafe { f(pubk, curve, &xd, &yd) } != 0 {
                    unsafe { (fns.pubkey_deinit)(pubk) };
                    return STATUS_INTERNAL_ERROR;
                }
                if key.private[1] != 0 {
                    unsafe { (fns.pubkey_deinit)(key.private[1] as GnutlsPubkey) };
                }
                key.private[1] = pubk as u64;
                return STATUS_SUCCESS;
            }
            let Some(f) = fns.privkey_import_ecc_raw else {
                return STATUS_NOT_SUPPORTED;
            };
            let kd = GnutlsDatum::from_ptr(unsafe { base.add(cb * 2) }, h.cb_key);
            let mut privk: GnutlsPrivkey = ptr::null_mut();
            if unsafe { (fns.privkey_init)(&mut privk) } != 0 {
                return STATUS_INTERNAL_ERROR;
            }
            if unsafe { f(privk, curve, &xd, &yd, &kd) } != 0 {
                unsafe { (fns.privkey_deinit)(privk) };
                return STATUS_INTERNAL_ERROR;
            }
            if key.private[0] != 0 {
                unsafe { (fns.privkey_deinit)(key.private[0] as GnutlsPrivkey) };
            }
            key.private[0] = privk as u64;
            imported_priv = true;
        }
        ALG_ID_DSA => {
            let legacy = (unsafe { key.u.a.flags } & KEY_FLAG_LEGACY_DSA_V2) != 0;
            if !legacy {
                if !is_pub {
                    return STATUS_NOT_IMPLEMENTED;
                }
                if buf.len() < size_of::<BcryptDsaKeyBlob>() {
                    return STATUS_INVALID_PARAMETER;
                }
                let h = unsafe { ptr::read_unaligned(p.buf.cast::<BcryptDsaKeyBlob>()) };
                let cb = h.cb_key as usize;
                let need = size_of::<BcryptDsaKeyBlob>() + cb * 3;
                if buf.len() < need {
                    return STATUS_INVALID_PARAMETER;
                }
                let Some(f) = fns.pubkey_import_dsa_raw else {
                    return STATUS_NOT_SUPPORTED;
                };
                let mut q_copy = h.q;
                let base = unsafe { p.buf.add(size_of::<BcryptDsaKeyBlob>()) };
                let pd = GnutlsDatum::from_ptr(base, h.cb_key);
                let qd = GnutlsDatum::from_ptr(q_copy.as_mut_ptr(), 20);
                let gd = GnutlsDatum::from_ptr(unsafe { base.add(cb) }, h.cb_key);
                let yd = GnutlsDatum::from_ptr(unsafe { base.add(cb * 2) }, h.cb_key);
                let mut pubk: GnutlsPubkey = ptr::null_mut();
                if unsafe { (fns.pubkey_init)(&mut pubk) } != 0 {
                    return STATUS_INTERNAL_ERROR;
                }
                if unsafe { f(pubk, &pd, &qd, &gd, &yd) } != 0 {
                    unsafe { (fns.pubkey_deinit)(pubk) };
                    return STATUS_INTERNAL_ERROR;
                }
                if key.private[1] != 0 {
                    unsafe { (fns.pubkey_deinit)(key.private[1] as GnutlsPubkey) };
                }
                key.private[1] = pubk as u64;
                return STATUS_SUCCESS;
            }
            if buf.len() < size_of::<BlobHeader>() + size_of::<DssPubKey>() {
                return STATUS_INVALID_PARAMETER;
            }
            let dss = unsafe {
                ptr::read_unaligned(p.buf.add(size_of::<BlobHeader>()).cast::<DssPubKey>())
            };
            let size = len_from_bitlen(dss.bitlen) as usize;
            if size == 0 || size > 128 {
                return STATUS_NOT_SUPPORTED;
            }
            let last_sz = if is_pub { size } else { 20 };
            let off_data = size_of::<BlobHeader>() + size_of::<DssPubKey>();
            let need = off_data + size + 20 + size + last_sz + if is_pub { 0 } else { 24 };
            if buf.len() < need {
                return STATUS_INVALID_PARAMETER;
            }
            let mut p_buf = [0u8; 128];
            let mut q_buf = [0u8; 20];
            let mut g_buf = [0u8; 128];
            let mut last_buf = [0u8; 128];
            let mut cur = off_data;
            p_buf[..size].copy_from_slice(&buf[cur..cur + size]);
            reverse_bytes(&mut p_buf[..size]);
            cur += size;
            q_buf.copy_from_slice(&buf[cur..cur + 20]);
            reverse_bytes(&mut q_buf);
            cur += 20;
            g_buf[..size].copy_from_slice(&buf[cur..cur + size]);
            reverse_bytes(&mut g_buf[..size]);
            cur += size;
            last_buf[..last_sz].copy_from_slice(&buf[cur..cur + last_sz]);
            reverse_bytes(&mut last_buf[..last_sz]);
            cur += last_sz;

            let pd = GnutlsDatum::from_ptr(p_buf.as_mut_ptr(), size as u32);
            let qd = GnutlsDatum::from_ptr(q_buf.as_mut_ptr(), 20);
            let gd = GnutlsDatum::from_ptr(g_buf.as_mut_ptr(), size as u32);
            let ld = GnutlsDatum::from_ptr(last_buf.as_mut_ptr(), last_sz as u32);
            if is_pub {
                let Some(f) = fns.pubkey_import_dsa_raw else {
                    return STATUS_NOT_SUPPORTED;
                };
                let mut pubk: GnutlsPubkey = ptr::null_mut();
                if unsafe { (fns.pubkey_init)(&mut pubk) } != 0 {
                    return STATUS_INTERNAL_ERROR;
                }
                if unsafe { f(pubk, &pd, &qd, &gd, &ld) } != 0 {
                    unsafe { (fns.pubkey_deinit)(pubk) };
                    return STATUS_INTERNAL_ERROR;
                }
                if key.private[1] != 0 {
                    unsafe { (fns.pubkey_deinit)(key.private[1] as GnutlsPubkey) };
                }
                key.private[1] = pubk as u64;
                return STATUS_SUCCESS;
            }
            let mut privk: GnutlsPrivkey = ptr::null_mut();
            if unsafe { (fns.privkey_init)(&mut privk) } != 0 {
                zeroize_bytes(&mut last_buf);
                return STATUS_INTERNAL_ERROR;
            }
            let rc = unsafe { (fns.privkey_import_dsa_raw)(privk, &pd, &qd, &gd, ptr::null(), &ld) };
            zeroize_bytes(&mut last_buf);
            if rc != 0 {
                unsafe { (fns.privkey_deinit)(privk) };
                return STATUS_INTERNAL_ERROR;
            }
            unsafe {
                ptr::copy_nonoverlapping(
                    buf[cur..cur + 24].as_ptr(),
                    (&raw mut key.u.a.dss_seed).cast::<u8>(),
                    24,
                );
            }
            if key.private[0] != 0 {
                unsafe { (fns.privkey_deinit)(key.private[0] as GnutlsPrivkey) };
            }
            key.private[0] = privk as u64;
            imported_priv = true;
        }
        _ => return STATUS_NOT_IMPLEMENTED,
    }

    if imported_priv {
        let mut pubk: GnutlsPubkey = ptr::null_mut();
        if unsafe { (fns.pubkey_init)(&mut pubk) } == 0 {
            if unsafe { (fns.pubkey_import_privkey)(pubk, key.private[0] as GnutlsPrivkey, 0, 0) }
                == 0
            {
                if key.private[1] != 0 {
                    unsafe { (fns.pubkey_deinit)(key.private[1] as GnutlsPubkey) };
                }
                key.private[1] = pubk as u64;
            } else {
                unsafe { (fns.pubkey_deinit)(pubk) };
            }
        }
    }
    STATUS_SUCCESS
}

fn encode_asn1_int(out: &mut [u8], pos: &mut usize, data: &[u8]) -> bool {
    let lead = usize::from(!data.is_empty() && (data[0] & 0x80) != 0);
    let len = data.len() + lead;
    if len >= 128 || *pos + 2 + len > out.len() {
        return false;
    }
    out[*pos] = 0x02;
    out[*pos + 1] = len as u8;
    *pos += 2;
    if lead != 0 {
        out[*pos] = 0;
        *pos += 1;
    }
    out[*pos..*pos + data.len()].copy_from_slice(data);
    *pos += data.len();
    true
}

fn encode_asn1_rs(sig: &[u8], out: &mut [u8; 160]) -> Option<usize> {
    if sig.is_empty() || sig.len() % 2 != 0 {
        return None;
    }
    let half = sig.len() / 2;
    let mut inner = [0u8; 152];
    let mut ipos = 0usize;
    if !encode_asn1_int(&mut inner, &mut ipos, &sig[..half])
        || !encode_asn1_int(&mut inner, &mut ipos, &sig[half..])
    {
        return None;
    }
    let mut pos = 0usize;
    out[pos] = 0x30;
    pos += 1;
    if ipos < 128 {
        out[pos] = ipos as u8;
        pos += 1;
    } else if ipos <= 0xFF {
        out[pos] = 0x81;
        out[pos + 1] = ipos as u8;
        pos += 2;
    } else {
        return None;
    }
    out[pos..pos + ipos].copy_from_slice(&inner[..ipos]);
    Some(pos + ipos)
}

unsafe fn set_spki_pss(fns: &GnuTlsFns, key_handle: *mut c_void, dig: c_uint, salt: u32, is_priv: bool) -> NtStatus {
    let (Some(spki_init), Some(spki_deinit), Some(spki_pss)) =
        (fns.spki_init, fns.spki_deinit, fns.spki_set_rsa_pss_params)
    else {
        return STATUS_NOT_SUPPORTED;
    };
    let mut spki: GnutlsSpki = ptr::null_mut();
    if unsafe { spki_init(&mut spki) } < 0 {
        return STATUS_INTERNAL_ERROR;
    }
    unsafe { spki_pss(spki, dig, salt) };
    let ret = if is_priv {
        match fns.privkey_set_spki {
            Some(f) => unsafe { f(key_handle, spki, 0) },
            None => -1,
        }
    } else {
        match fns.pubkey_set_spki {
            Some(f) => unsafe { f(key_handle, spki, 0) },
            None => -1,
        }
    };
    unsafe { spki_deinit(spki) };
    if ret < 0 { STATUS_INTERNAL_ERROR } else { STATUS_SUCCESS }
}

unsafe fn set_spki_oaep(
    fns: &GnuTlsFns,
    key_handle: *mut c_void,
    dig: c_uint,
    label: &mut GnutlsDatum,
    is_priv: bool,
) -> NtStatus {
    let (Some(spki_init), Some(spki_deinit), Some(spki_oaep)) =
        (fns.spki_init, fns.spki_deinit, fns.spki_set_rsa_oaep_params)
    else {
        return STATUS_NOT_SUPPORTED;
    };
    let mut spki: GnutlsSpki = ptr::null_mut();
    if unsafe { spki_init(&mut spki) } < 0 {
        return STATUS_INTERNAL_ERROR;
    }
    let mut ret = unsafe { spki_oaep(spki, dig, label) };
    if ret >= 0 {
        ret = if is_priv {
            match fns.privkey_set_spki {
                Some(f) => unsafe { f(key_handle, spki, 0) },
                None => -1,
            }
        } else {
            match fns.pubkey_set_spki {
                Some(f) => unsafe { f(key_handle, spki, 0) },
                None => -1,
            }
        };
    }
    unsafe { spki_deinit(spki) };
    if ret < 0 { STATUS_INTERNAL_ERROR } else { STATUS_SUCCESS }
}

pub unsafe extern "C" fn key_asymmetric_sign(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &*(args as *const KeyAsymmetricSignParams) };
    if p.key.is_null() || p.ret_len.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = ensure_gnutls() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let key = unsafe { &*p.key };
    let mut gn_flags = 0u32;
    let hash_alg = match key.alg_id {
        ALG_ID_ECDSA_P256 | ALG_ID_ECDSA_P384 | ALG_ID_ECDSA_P521 => {
            let dig = match p.input_len {
                20 => GNUTLS_DIG_SHA1,
                32 => GNUTLS_DIG_SHA256,
                48 => GNUTLS_DIG_SHA384,
                64 => GNUTLS_DIG_SHA512,
                _ => return STATUS_INVALID_PARAMETER,
            };
            if p.flags == BCRYPT_PAD_PKCS1 && !p.padding.is_null() {
                let pad = unsafe { ptr::read_unaligned(p.padding.cast::<BcryptPkcs1PaddingInfo>()) };
                if !pad.psz_alg_id.is_null() && unsafe { digest_from_wstr(pad.psz_alg_id).0 } != dig {
                    return STATUS_INVALID_PARAMETER;
                }
            }
            dig
        }
        ALG_ID_DSA => {
            if p.input_len != 20 {
                return STATUS_INVALID_PARAMETER;
            }
            GNUTLS_DIG_SHA1
        }
        _ if p.flags == BCRYPT_PAD_PKCS1 => {
            if p.padding.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let pad = unsafe { ptr::read_unaligned(p.padding.cast::<BcryptPkcs1PaddingInfo>()) };
            if pad.psz_alg_id.is_null() {
                GNUTLS_DIG_UNKNOWN
            } else {
                let d = unsafe { digest_from_wstr(pad.psz_alg_id).0 };
                if d == GNUTLS_DIG_UNKNOWN {
                    return STATUS_NOT_SUPPORTED;
                }
                d
            }
        }
        _ if p.flags == BCRYPT_PAD_PSS => {
            if p.padding.is_null() || !matches!(key.alg_id, ALG_ID_RSA | ALG_ID_RSA_SIGN) {
                return STATUS_INVALID_PARAMETER;
            }
            let pad = unsafe { ptr::read_unaligned(p.padding.cast::<BcryptPssPaddingInfo>()) };
            if pad.psz_alg_id.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let d = unsafe { digest_from_wstr(pad.psz_alg_id).0 };
            if d == GNUTLS_DIG_UNKNOWN {
                return STATUS_NOT_SUPPORTED;
            }
            let privk = key.private[0] as GnutlsPrivkey;
            if privk.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let st = unsafe { set_spki_pss(&fns, privk, d, pad.cb_salt, true) };
            if st != STATUS_SUCCESS {
                return st;
            }
            gn_flags = GNUTLS_PRIVKEY_SIGN_FLAG_RSA_PSS;
            d
        }
        _ if p.flags == 0 => return STATUS_INVALID_PARAMETER,
        _ => return STATUS_NOT_IMPLEMENTED,
    };

    if p.output.is_null() {
        unsafe { *p.ret_len = len_from_bitlen(key.u.a.bitlen) };
        return STATUS_SUCCESS;
    }
    let privk = key.private[0] as GnutlsPrivkey;
    if privk.is_null() || (p.input_len > 0 && p.input.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    let hash = GnutlsDatum::from_ptr(p.input, p.input_len);
    let mut sig = GnutlsDatum::empty();
    if unsafe { (fns.privkey_sign_hash)(privk, hash_alg, gn_flags, &hash, &mut sig) } != 0 {
        return STATUS_INTERNAL_ERROR;
    }
    let status = match key.alg_id {
        ALG_ID_RSA | ALG_ID_RSA_SIGN => {
            unsafe { *p.ret_len = sig.size };
            if p.output_len < sig.size {
                STATUS_BUFFER_TOO_SMALL
            } else {
                unsafe { ptr::copy_nonoverlapping(sig.data, p.output, sig.size as usize) };
                STATUS_SUCCESS
            }
        }
        ALG_ID_ECDSA_P256 | ALG_ID_ECDSA_P384 | ALG_ID_ECDSA_P521 | ALG_ID_DSA => {
            let sig_len = match key.alg_id {
                ALG_ID_ECDSA_P256 => 64u32,
                ALG_ID_ECDSA_P384 => 96,
                ALG_ID_ECDSA_P521 => 132,
                _ => 40,
            };
            let Some(decode) = fns.decode_rs_value else {
                unsafe { free_datum(&mut sig, false) };
                return STATUS_NOT_SUPPORTED;
            };
            let (mut r, mut s) = (GnutlsDatum::empty(), GnutlsDatum::empty());
            if unsafe { decode(&sig, &mut r, &mut s) } != 0 {
                unsafe { free_datum(&mut sig, false) };
                return STATUS_INTERNAL_ERROR;
            }
            unsafe { *p.ret_len = sig_len };
            let st = if p.output_len < sig_len {
                STATUS_BUFFER_TOO_SMALL
            } else if unsafe {
                export_datum(p.output, sig_len / 2, &r, true).is_some()
                    && export_datum(p.output.add((sig_len / 2) as usize), sig_len / 2, &s, true)
                        .is_some()
            } {
                STATUS_SUCCESS
            } else {
                STATUS_INTERNAL_ERROR
            };
            unsafe {
                free_datum(&mut r, false);
                free_datum(&mut s, false);
            }
            st
        }
        _ => STATUS_INTERNAL_ERROR,
    };
    unsafe { free_datum(&mut sig, false) };
    status
}

pub unsafe extern "C" fn key_asymmetric_verify(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &*(args as *const KeyAsymmetricVerifyParams) };
    if p.key.is_null()
        || (p.hash_len > 0 && p.hash.is_null())
        || (p.signature_len > 0 && p.signature.is_null())
    {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(fns) = ensure_gnutls() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let (Some(pk_to_sign), Some(verify_hash2)) = (fns.pk_to_sign, fns.pubkey_verify_hash2) else {
        return STATUS_NOT_SUPPORTED;
    };
    let key = unsafe { &*p.key };
    let pubk = key.private[1] as GnutlsPubkey;
    if pubk.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    let mut verify_flags = GNUTLS_VERIFY_ALLOW_BROKEN;
    let (pk_alg, hash_alg) = match key.alg_id {
        ALG_ID_ECDSA_P256 | ALG_ID_ECDSA_P384 | ALG_ID_ECDSA_P521 => {
            let dig = match p.hash_len {
                20 => GNUTLS_DIG_SHA1,
                32 => GNUTLS_DIG_SHA256,
                48 => GNUTLS_DIG_SHA384,
                _ => return STATUS_INVALID_SIGNATURE,
            };
            (GNUTLS_PK_ECC, dig)
        }
        ALG_ID_RSA | ALG_ID_RSA_SIGN => {
            if (p.flags & BCRYPT_PAD_PKCS1) != 0 {
                if p.padding.is_null() {
                    return STATUS_INVALID_PARAMETER;
                }
                let pad = unsafe { ptr::read_unaligned(p.padding.cast::<BcryptPkcs1PaddingInfo>()) };
                if pad.psz_alg_id.is_null() {
                    verify_flags |= GNUTLS_VERIFY_USE_TLS1_RSA;
                    (GNUTLS_PK_RSA, GNUTLS_DIG_UNKNOWN)
                } else {
                    let d = unsafe { digest_from_wstr(pad.psz_alg_id).0 };
                    if d == GNUTLS_DIG_UNKNOWN {
                        return STATUS_NOT_SUPPORTED;
                    }
                    (GNUTLS_PK_RSA, d)
                }
            } else if (p.flags & BCRYPT_PAD_PSS) != 0 {
                if p.padding.is_null() {
                    return STATUS_INVALID_PARAMETER;
                }
                let pad = unsafe { ptr::read_unaligned(p.padding.cast::<BcryptPssPaddingInfo>()) };
                if pad.psz_alg_id.is_null() {
                    return STATUS_INVALID_SIGNATURE;
                }
                let d = unsafe { digest_from_wstr(pad.psz_alg_id).0 };
                if d == GNUTLS_DIG_UNKNOWN {
                    return STATUS_NOT_SUPPORTED;
                }
                let st = unsafe { set_spki_pss(&fns, pubk, d, pad.cb_salt, false) };
                if st != STATUS_SUCCESS {
                    return st;
                }
                (GNUTLS_PK_RSA_PSS, d)
            } else {
                return STATUS_INVALID_PARAMETER;
            }
        }
        ALG_ID_DSA => {
            if p.hash_len != 20 {
                return STATUS_INVALID_PARAMETER;
            }
            (GNUTLS_PK_DSA, GNUTLS_DIG_SHA1)
        }
        _ => return STATUS_NOT_IMPLEMENTED,
    };

    let sign_alg = unsafe { pk_to_sign(pk_alg, hash_alg) };
    if sign_alg == GNUTLS_SIGN_UNKNOWN {
        return STATUS_NOT_IMPLEMENTED;
    }
    let hash = GnutlsDatum::from_ptr(p.hash, p.hash_len);
    let mut der = [0u8; 160];
    let sig = match key.alg_id {
        ALG_ID_RSA | ALG_ID_RSA_SIGN => GnutlsDatum::from_ptr(p.signature, p.signature_len),
        _ => {
            if p.signature.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let raw_sig = unsafe { slice::from_raw_parts(p.signature, p.signature_len as usize) };
            let Some(n) = encode_asn1_rs(raw_sig, &mut der) else {
                return STATUS_INVALID_SIGNATURE;
            };
            GnutlsDatum::from_ptr(der.as_mut_ptr(), n as u32)
        }
    };
    let ret = unsafe { verify_hash2(pubk, sign_alg, verify_flags, &hash, &sig) };
    if ret < 0 { STATUS_INVALID_SIGNATURE } else { STATUS_SUCCESS }
}

unsafe fn gcrypt_rsa_crypt(
    gn: &GnuTlsFns,
    gc: &GcryptFns,
    key: &Key,
    input: *mut u8,
    input_len: u32,
    padding: *mut c_void,
    output: *mut u8,
    output_len: u32,
    ret_len: *mut u32,
    flags: u32,
    encrypt: bool,
) -> NtStatus {
    if key.alg_id != ALG_ID_RSA
        || ret_len.is_null()
        || (input_len > 0 && input.is_null())
        || input_len > i32::MAX as u32
    {
        return STATUS_INVALID_PARAMETER;
    }
    let kbytes = unsafe { key.u.a.bitlen } / 8;
    if encrypt && flags == BCRYPT_PAD_NONE && input_len != kbytes {
        return STATUS_INVALID_PARAMETER;
    }
    let mut s_key: GcrySexp = ptr::null_mut();
    let mut s_in: GcrySexp = ptr::null_mut();
    let mut s_res: GcrySexp = ptr::null_mut();
    let mut mpi_a: GcrySexp = ptr::null_mut();

    let mut status = STATUS_INTERNAL_ERROR;
    let err = if encrypt {
        let Some(exp_f) = gn.pubkey_export_rsa_raw else {
            return STATUS_NOT_SUPPORTED;
        };
        let (mut m, mut e) = (GnutlsDatum::empty(), GnutlsDatum::empty());
        if unsafe { exp_f(key.private[1] as GnutlsPubkey, &mut m, &mut e) } != 0 {
            return STATUS_INTERNAL_ERROR;
        }
        let r = unsafe {
            (gc.sexp_build)(
                &mut s_key,
                ptr::null_mut(),
                c"(public-key(rsa (e %b)(n %b)))".as_ptr(),
                e.size as c_int,
                e.data,
                m.size as c_int,
                m.data,
            )
        };
        unsafe {
            free_datum(&mut m, false);
            free_datum(&mut e, false);
        }
        r
    } else {
        let Some(exp_f) = gn.privkey_export_rsa_raw else {
            return STATUS_NOT_SUPPORTED;
        };
        let (mut m, mut e, mut d, mut p, mut q, mut u, mut e1, mut e2) = (
            GnutlsDatum::empty(),
            GnutlsDatum::empty(),
            GnutlsDatum::empty(),
            GnutlsDatum::empty(),
            GnutlsDatum::empty(),
            GnutlsDatum::empty(),
            GnutlsDatum::empty(),
            GnutlsDatum::empty(),
        );
        if unsafe {
            exp_f(
                key.private[0] as GnutlsPrivkey,
                &mut m,
                &mut e,
                &mut d,
                &mut p,
                &mut q,
                &mut u,
                &mut e1,
                &mut e2,
            )
        } != 0
        {
            return STATUS_INTERNAL_ERROR;
        }
        let r = unsafe {
            (gc.sexp_build)(
                &mut s_key,
                ptr::null_mut(),
                c"(private-key(rsa (e %b)(n %b)(d %b)))".as_ptr(),
                e.size as c_int,
                e.data,
                m.size as c_int,
                m.data,
                d.size as c_int,
                d.data,
            )
        };
        unsafe {
            free_datum(&mut m, false);
            free_datum(&mut e, false);
            free_datum(&mut d, true);
            free_datum(&mut p, true);
            free_datum(&mut q, true);
            free_datum(&mut u, true);
            free_datum(&mut e1, true);
            free_datum(&mut e2, true);
        }
        r
    };

    if err == 0 {
        let in_err = if flags == BCRYPT_PAD_NONE {
            let fmt = if encrypt {
                c"(data(flags raw)(value %b))".as_ptr()
            } else {
                c"(enc-val (flags raw)(rsa (a %b)))".as_ptr()
            };
            unsafe { (gc.sexp_build)(&mut s_in, ptr::null_mut(), fmt, input_len as c_int, input) }
        } else if flags == BCRYPT_PAD_OAEP {
            if padding.is_null() {
                status = STATUS_INVALID_PARAMETER;
                1
            } else {
                let oaep = unsafe { ptr::read_unaligned(padding.cast::<BcryptOaepPaddingInfo>()) };
                let (_, hash_name) = unsafe { digest_from_wstr(oaep.psz_alg_id) };
                if hash_name.is_null() {
                    status = STATUS_INVALID_PARAMETER;
                    1
                } else if !oaep.pb_label.is_null() {
                    if oaep.cb_label > i32::MAX as u32 {
                        status = STATUS_INVALID_PARAMETER;
                        1
                    } else {
                        let fmt = if encrypt {
                            c"(data(flags oaep)(hash-algo %s)(label %b)(value %b))".as_ptr()
                        } else {
                            c"(enc-val (flags oaep)(hash-algo %s)(label %b)(rsa (a %b)))".as_ptr()
                        };
                        unsafe {
                            (gc.sexp_build)(
                                &mut s_in,
                                ptr::null_mut(),
                                fmt,
                                hash_name,
                                oaep.cb_label as c_int,
                                oaep.pb_label,
                                input_len as c_int,
                                input,
                            )
                        }
                    }
                } else {
                    let fmt = if encrypt {
                        c"(data(flags oaep)(hash-algo %s)(value %b))".as_ptr()
                    } else {
                        c"(enc-val (flags oaep)(hash-algo %s)(rsa (a %b)))".as_ptr()
                    };
                    unsafe {
                        (gc.sexp_build)(
                            &mut s_in,
                            ptr::null_mut(),
                            fmt,
                            hash_name,
                            input_len as c_int,
                            input,
                        )
                    }
                }
            }
        } else {
            status = STATUS_INVALID_PARAMETER;
            1
        };

        if in_err == 0 {
            let op_err = if encrypt {
                unsafe { (gc.pk_encrypt)(&mut s_res, s_in, s_key) }
            } else {
                unsafe { (gc.pk_decrypt)(&mut s_res, s_in, s_key) }
            };
            if op_err == 0 {
                let mut rlen = 0usize;
                let rptr = if encrypt {
                    mpi_a = unsafe { (gc.sexp_find_token)(s_res, c"a".as_ptr(), 0) };
                    unsafe { (gc.sexp_nth_data)(mpi_a, 1, &mut rlen) }
                } else {
                    unsafe { (gc.sexp_nth_data)(s_res, 1, &mut rlen) }
                };
                if !rptr.is_null() {
                    let dat = GnutlsDatum::from_ptr(rptr as *mut u8, rlen as u32);
                    let pad_out = encrypt || flags == BCRYPT_PAD_NONE;
                    let final_len = if pad_out { kbytes } else { rlen as u32 };
                    unsafe { *ret_len = final_len };
                    if output_len >= final_len && !output.is_null() {
                        if pad_out {
                            status = if unsafe { export_datum(output, final_len, &dat, true) }.is_some() {
                                STATUS_SUCCESS
                            } else {
                                STATUS_INTERNAL_ERROR
                            };
                        } else {
                            unsafe { ptr::copy_nonoverlapping(rptr as *const u8, output, rlen) };
                            status = STATUS_SUCCESS;
                        }
                    } else if output_len == 0 {
                        status = STATUS_SUCCESS;
                    } else {
                        status = STATUS_BUFFER_TOO_SMALL;
                    }
                }
            }
        }
    }

    unsafe {
        if !mpi_a.is_null() {
            (gc.sexp_release)(mpi_a);
        }
        if !s_res.is_null() {
            (gc.sexp_release)(s_res);
        }
        if !s_in.is_null() {
            (gc.sexp_release)(s_in);
        }
        if !s_key.is_null() {
            (gc.sexp_release)(s_key);
        }
    }
    status
}

pub unsafe extern "C" fn key_asymmetric_encrypt(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &*(args as *const KeyAsymmetricEncryptParams) };
    if p.key.is_null() || p.ret_len.is_null() || (p.input_len > 0 && p.input.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    let key = unsafe { &*p.key };
    let Some(fns) = ensure_gnutls() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let pubk = key.private[1] as GnutlsPubkey;
    if pubk.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if key.alg_id == ALG_ID_RSA {
        let need = len_from_bitlen(unsafe { key.u.a.bitlen });
        if p.output.is_null() || need > p.output_len {
            unsafe { *p.ret_len = need };
            return if p.output.is_null() {
                STATUS_SUCCESS
            } else {
                STATUS_BUFFER_TOO_SMALL
            };
        }
    }
    if p.flags == BCRYPT_PAD_NONE || p.flags == BCRYPT_PAD_OAEP {
        if let Some(gc) = ensure_gcrypt() {
            return unsafe {
                gcrypt_rsa_crypt(
                    &fns, &gc, key, p.input, p.input_len, p.padding, p.output, p.output_len,
                    p.ret_len, p.flags, true,
                )
            };
        }
        if p.flags == BCRYPT_PAD_NONE {
            return STATUS_NOT_SUPPORTED;
        }
    }
    if key.alg_id == ALG_ID_RSA && (p.flags & BCRYPT_PAD_OAEP) != 0 {
        if p.padding.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        let pad = unsafe { ptr::read_unaligned(p.padding.cast::<BcryptOaepPaddingInfo>()) };
        let dig = unsafe { digest_from_wstr(pad.psz_alg_id).0 };
        if dig == GNUTLS_DIG_UNKNOWN {
            return STATUS_NOT_SUPPORTED;
        }
        let mut label = GnutlsDatum::from_ptr(pad.pb_label, pad.cb_label);
        let st = unsafe { set_spki_oaep(&fns, pubk, dig, &mut label, false) };
        if st != STATUS_SUCCESS {
            return st;
        }
    }
    let Some(enc_f) = fns.pubkey_encrypt_data else {
        return STATUS_NOT_SUPPORTED;
    };
    let d = GnutlsDatum::from_ptr(p.input, p.input_len);
    let mut e = GnutlsDatum::empty();
    if unsafe { enc_f(pubk, 0, &d, &mut e) } != 0 {
        return STATUS_INTERNAL_ERROR;
    }
    unsafe { *p.ret_len = e.size };
    let st = if p.output_len >= e.size && !p.output.is_null() {
        unsafe { ptr::copy_nonoverlapping(e.data, p.output, e.size as usize) };
        STATUS_SUCCESS
    } else if p.output_len == 0 {
        STATUS_SUCCESS
    } else {
        STATUS_BUFFER_TOO_SMALL
    };
    unsafe { free_datum(&mut e, false) };
    st
}

pub unsafe extern "C" fn key_asymmetric_decrypt(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &*(args as *const KeyAsymmetricDecryptParams) };
    if p.key.is_null() || p.ret_len.is_null() || (p.input_len > 0 && p.input.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    let key = unsafe { &*p.key };
    let Some(fns) = ensure_gnutls() else {
        return STATUS_DLL_NOT_FOUND;
    };
    let privk = key.private[0] as GnutlsPrivkey;
    if privk.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if p.flags == BCRYPT_PAD_NONE || p.flags == BCRYPT_PAD_OAEP {
        if let Some(gc) = ensure_gcrypt() {
            return unsafe {
                gcrypt_rsa_crypt(
                    &fns, &gc, key, p.input, p.input_len, p.padding, p.output, p.output_len,
                    p.ret_len, p.flags, false,
                )
            };
        }
        if p.flags == BCRYPT_PAD_NONE {
            return STATUS_NOT_SUPPORTED;
        }
    }
    if key.alg_id == ALG_ID_RSA && (p.flags & BCRYPT_PAD_OAEP) != 0 {
        if p.padding.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        let pad = unsafe { ptr::read_unaligned(p.padding.cast::<BcryptOaepPaddingInfo>()) };
        let dig = unsafe { digest_from_wstr(pad.psz_alg_id).0 };
        if dig == GNUTLS_DIG_UNKNOWN {
            return STATUS_NOT_SUPPORTED;
        }
        let mut label = GnutlsDatum::from_ptr(pad.pb_label, pad.cb_label);
        let st = unsafe { set_spki_oaep(&fns, privk, dig, &mut label, true) };
        if st != STATUS_SUCCESS {
            return st;
        }
    }
    let Some(dec_f) = fns.privkey_decrypt_data else {
        return STATUS_NOT_SUPPORTED;
    };
    let e = GnutlsDatum::from_ptr(p.input, p.input_len);
    let mut d = GnutlsDatum::empty();
    if unsafe { dec_f(privk, 0, &e, &mut d) } != 0 {
        return STATUS_INTERNAL_ERROR;
    }
    unsafe { *p.ret_len = d.size };
    let st = if p.output_len >= d.size && !p.output.is_null() {
        unsafe { ptr::copy_nonoverlapping(d.data, p.output, d.size as usize) };
        STATUS_SUCCESS
    } else if !p.output.is_null() {
        STATUS_BUFFER_TOO_SMALL
    } else {
        STATUS_SUCCESS
    };
    unsafe { free_datum(&mut d, true) };
    st
}

pub unsafe extern "C" fn key_asymmetric_duplicate(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &*(args as *const KeyAsymmetricDuplicateParams) };
    if p.key_orig.is_null() || p.key_copy.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let orig = unsafe { &*p.key_orig };
    let copy = unsafe { &mut *p.key_copy };
    if orig.alg_id == ALG_ID_DH {
        let klen = (unsafe { orig.u.a.bitlen } / 8) as usize;
        if orig.private[0] != 0 {
            let mem = unsafe { calloc(1, klen) }.cast::<u8>();
            if mem.is_null() {
                return STATUS_NO_MEMORY;
            }
            unsafe { ptr::copy_nonoverlapping(orig.private[0] as *const u8, mem, klen) };
            copy.private[0] = mem as u64;
        }
        if orig.private[1] != 0 {
            let plen = dh_pubkey_len(orig);
            let mem = unsafe { calloc(1, plen) }.cast::<u8>();
            if mem.is_null() {
                return STATUS_NO_MEMORY;
            }
            unsafe { ptr::copy_nonoverlapping(orig.private[1] as *const u8, mem, plen) };
            copy.private[1] = mem as u64;
        }
        return STATUS_SUCCESS;
    }
    let Some(fns) = ensure_gnutls() else {
        return STATUS_DLL_NOT_FOUND;
    };
    if orig.private[0] != 0 {
        let mut privk: GnutlsPrivkey = ptr::null_mut();
        if unsafe { (fns.privkey_init)(&mut privk) } != 0 {
            return STATUS_INTERNAL_ERROR;
        }
        let ok = match orig.alg_id {
            ALG_ID_RSA | ALG_ID_RSA_SIGN => {
                if let (Some(ef), Some(imf)) = (fns.privkey_export_rsa_raw, fns.privkey_import_rsa_raw) {
                    let (mut m, mut e, mut d, mut p1, mut q, mut u, mut e1, mut e2) = (
                        GnutlsDatum::empty(), GnutlsDatum::empty(), GnutlsDatum::empty(), GnutlsDatum::empty(),
                        GnutlsDatum::empty(), GnutlsDatum::empty(), GnutlsDatum::empty(), GnutlsDatum::empty(),
                    );
                    let r = unsafe { ef(orig.private[0] as GnutlsPrivkey, &mut m, &mut e, &mut d, &mut p1, &mut q, &mut u, &mut e1, &mut e2) == 0 }
                        && unsafe { imf(privk, &m, &e, &d, &p1, &q, &u, &e1, &e2) == 0 };
                    unsafe {
                        free_datum(&mut m, false); free_datum(&mut e, false); free_datum(&mut d, true);
                        free_datum(&mut p1, true); free_datum(&mut q, true); free_datum(&mut u, true);
                        free_datum(&mut e1, true); free_datum(&mut e2, true);
                    }
                    r
                } else { false }
            }
            ALG_ID_DSA => {
                if let Some(ef) = fns.privkey_export_dsa_raw {
                    let (mut p1, mut q, mut g, mut y, mut x) = (
                        GnutlsDatum::empty(), GnutlsDatum::empty(), GnutlsDatum::empty(),
                        GnutlsDatum::empty(), GnutlsDatum::empty(),
                    );
                    let r = unsafe { ef(orig.private[0] as GnutlsPrivkey, &mut p1, &mut q, &mut g, &mut y, &mut x) == 0 }
                        && unsafe { (fns.privkey_import_dsa_raw)(privk, &p1, &q, &g, &y, &x) == 0 };
                    unsafe {
                        free_datum(&mut p1, false); free_datum(&mut q, false);
                        free_datum(&mut g, false); free_datum(&mut y, false); free_datum(&mut x, true);
                        if r { copy.u.a.dss_seed = orig.u.a.dss_seed; }
                    }
                    r
                } else { false }
            }
            ALG_ID_ECDH | ALG_ID_ECDH_P256 | ALG_ID_ECDH_P384 | ALG_ID_ECDH_P521
            | ALG_ID_ECDSA | ALG_ID_ECDSA_P256 | ALG_ID_ECDSA_P384 | ALG_ID_ECDSA_P521 => {
                if let (Some(ef), Some(imf)) = (fns.privkey_export_ecc_raw, fns.privkey_import_ecc_raw) {
                    let mut curve: c_uint = 0;
                    let (mut x, mut y, mut k) = (GnutlsDatum::empty(), GnutlsDatum::empty(), GnutlsDatum::empty());
                    let r = unsafe { ef(orig.private[0] as GnutlsPrivkey, &mut curve, &mut x, &mut y, &mut k) == 0 }
                        && unsafe { imf(privk, curve, &x, &y, &k) == 0 };
                    unsafe { free_datum(&mut x, false); free_datum(&mut y, false); free_datum(&mut k, true); }
                    r
                } else { false }
            }
            _ => false,
        };
        if !ok {
            unsafe { (fns.privkey_deinit)(privk) };
            return STATUS_INTERNAL_ERROR;
        }
        copy.private[0] = privk as u64;
    }
    if orig.private[1] != 0 {
        let mut pubk: GnutlsPubkey = ptr::null_mut();
        if unsafe { (fns.pubkey_init)(&mut pubk) } != 0 {
            return STATUS_INTERNAL_ERROR;
        }
        let ok = match orig.alg_id {
            ALG_ID_RSA | ALG_ID_RSA_SIGN => {
                if let (Some(ef), Some(imf)) = (fns.pubkey_export_rsa_raw, fns.pubkey_import_rsa_raw) {
                    let (mut m, mut e) = (GnutlsDatum::empty(), GnutlsDatum::empty());
                    let r = unsafe { ef(orig.private[1] as GnutlsPubkey, &mut m, &mut e) == 0 }
                        && unsafe { imf(pubk, &m, &e) == 0 };
                    unsafe { free_datum(&mut m, false); free_datum(&mut e, false); }
                    r
                } else { false }
            }
            ALG_ID_DSA => {
                if let (Some(ef), Some(imf)) = (fns.pubkey_export_dsa_raw, fns.pubkey_import_dsa_raw) {
                    let (mut p1, mut q, mut g, mut y) = (
                        GnutlsDatum::empty(), GnutlsDatum::empty(), GnutlsDatum::empty(), GnutlsDatum::empty(),
                    );
                    let r = unsafe { ef(orig.private[1] as GnutlsPubkey, &mut p1, &mut q, &mut g, &mut y) == 0 }
                        && unsafe { imf(pubk, &p1, &q, &g, &y) == 0 };
                    unsafe {
                        free_datum(&mut p1, false); free_datum(&mut q, false);
                        free_datum(&mut g, false); free_datum(&mut y, false);
                        if r { copy.u.a.dss_seed = orig.u.a.dss_seed; }
                    }
                    r
                } else { false }
            }
            ALG_ID_ECDH | ALG_ID_ECDH_P256 | ALG_ID_ECDH_P384 | ALG_ID_ECDH_P521
            | ALG_ID_ECDSA | ALG_ID_ECDSA_P256 | ALG_ID_ECDSA_P384 | ALG_ID_ECDSA_P521 => {
                if let (Some(ef), Some(imf)) = (fns.pubkey_export_ecc_raw, fns.pubkey_import_ecc_raw) {
                    let mut curve: c_uint = 0;
                    let (mut x, mut y) = (GnutlsDatum::empty(), GnutlsDatum::empty());
                    let r = unsafe { ef(orig.private[1] as GnutlsPubkey, &mut curve, &mut x, &mut y) == 0 }
                        && unsafe { imf(pubk, curve, &x, &y) == 0 };
                    unsafe { free_datum(&mut x, false); free_datum(&mut y, false); }
                    r
                } else { false }
            }
            _ => false,
        };
        if !ok {
            unsafe { (fns.pubkey_deinit)(pubk) };
            return STATUS_INTERNAL_ERROR;
        }
        copy.private[1] = pubk as u64;
    }
    STATUS_SUCCESS
}

pub unsafe extern "C" fn key_asymmetric_destroy(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let key = unsafe { &mut *(args as *mut Key) };
    if key.alg_id == ALG_ID_DH {
        let klen = (unsafe { key.u.a.bitlen } / 8) as usize;
        if key.private[0] != 0 {
            let ptr = key.private[0] as *mut u8;
            if klen > 0 {
                zeroize_bytes(unsafe { slice::from_raw_parts_mut(ptr, klen) });
            }
            unsafe { free(ptr.cast::<c_void>()) };
            key.private[0] = 0;
        }
        if key.private[1] != 0 {
            unsafe { free((key.private[1] as *mut u8).cast::<c_void>()) };
            key.private[1] = 0;
        }
        return STATUS_SUCCESS;
    }
    LOCK.lock();
    let gn_opt = unsafe { (*STATE.0.get()).gnutls };
    LOCK.unlock();
    if let Some(fns) = gn_opt {
        if key.private[0] != 0 {
            unsafe { (fns.privkey_deinit)(key.private[0] as GnutlsPrivkey) };
        }
        if key.private[1] != 0 {
            unsafe { (fns.pubkey_deinit)(key.private[1] as GnutlsPubkey) };
        }
        if key.private[2] != 0 {
            unsafe { (fns.dh_params_deinit)(key.private[2] as GnutlsDhParams) };
        }
    }
    key.private = [0; 3];
    STATUS_SUCCESS
}

pub unsafe extern "C" fn key_asymmetric_derive_key(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &*(args as *const KeyAsymmetricDeriveKeyParams) };
    if p.privkey.is_null() || p.pubkey.is_null() || p.ret_len.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let priv_k = unsafe { &*p.privkey };
    let peer_k = unsafe { &*p.pubkey };
    let need = len_from_bitlen(unsafe { priv_k.u.a.bitlen });

    match priv_k.alg_id {
        ALG_ID_DH => {
            let bitlen = unsafe { priv_k.u.a.bitlen };
            let klen = (bitlen / 8) as usize;
            if peer_k.alg_id != ALG_ID_DH
                || unsafe { peer_k.u.a.bitlen } != bitlen
                || klen == 0
                || peer_k.private[1] == 0
            {
                return STATUS_INVALID_PARAMETER;
            }
            let Some(gmp) = ensure_gmp() else {
                return STATUS_NOT_SUPPORTED;
            };
            if (unsafe { priv_k.u.a.flags } & KEY_FLAG_FINALIZED) == 0
                || (unsafe { peer_k.u.a.flags } & KEY_FLAG_FINALIZED) == 0
                || priv_k.private[0] == 0
                || priv_k.private[1] == 0
            {
                return STATUS_INVALID_HANDLE;
            }
            let p_base = (priv_k.private[1] as *const u8).wrapping_add(size_of::<BcryptDhKeyBlob>());
            let peer_base = (peer_k.private[1] as *const u8).wrapping_add(size_of::<BcryptDhKeyBlob>());
            if unsafe { slice::from_raw_parts(p_base, klen * 2) }
                != unsafe { slice::from_raw_parts(peer_base, klen * 2) }
            {
                return STATUS_INTERNAL_ERROR;
            }
            let (mut mp, mut mpriv, mut mpeer, mut mk) =
                (Mpz::zero(), Mpz::zero(), Mpz::zero(), Mpz::zero());
            unsafe {
                (gmp.init)(&mut mp);
                (gmp.init)(&mut mpriv);
                (gmp.init)(&mut mpeer);
                (gmp.init)(&mut mk);
                mpz_import_be(&gmp, &mut mp, slice::from_raw_parts(p_base, klen));
            }
            let mut st = STATUS_INTERNAL_ERROR;
            let secret_ptr = unsafe { calloc(1, klen) }.cast::<u8>();
            if !secret_ptr.is_null() && unsafe { (gmp.sizeinbase)(&mp, 2) } >= 2 {
                let sec = unsafe { slice::from_raw_parts_mut(secret_ptr, klen) };
                unsafe {
                    mpz_import_be(&gmp, &mut mpriv, slice::from_raw_parts(priv_k.private[0] as *const u8, klen));
                    mpz_import_be(&gmp, &mut mpeer, slice::from_raw_parts(peer_base.add(klen * 2), klen));
                    (gmp.powm)(&mut mk, &mpeer, &mpriv, &mp);
                }
                if unsafe { mpz_export_be(&gmp, sec, &mk) } {
                    unsafe { *p.ret_len = need };
                    if p.output.is_null() {
                        st = STATUS_SUCCESS;
                    } else if p.output_len < need {
                        st = STATUS_BUFFER_TOO_SMALL;
                    } else {
                        let dat = GnutlsDatum::from_ptr(secret_ptr, klen as u32);
                        st = if unsafe { export_datum(p.output, need, &dat, true) }.is_some() {
                            STATUS_SUCCESS
                        } else {
                            STATUS_INTERNAL_ERROR
                        };
                    }
                }
            }
            if !secret_ptr.is_null() {
                zeroize_bytes(unsafe { slice::from_raw_parts_mut(secret_ptr, klen) });
                unsafe { free(secret_ptr.cast::<c_void>()) };
            }
            unsafe {
                (gmp.clear)(&mut mp);
                (gmp.clear)(&mut mpriv);
                (gmp.clear)(&mut mpeer);
                (gmp.clear)(&mut mk);
            }
            st
        }
        ALG_ID_ECDH_P256 | ALG_ID_ECDH_P384 | ALG_ID_ECDH_P521 => {
            let Some((expected_curve, klen_u, _, curve_name)) = ecc_meta(priv_k, true) else {
                return STATUS_NOT_IMPLEMENTED;
            };
            if peer_k.alg_id != priv_k.alg_id || klen_u != need {
                return STATUS_INVALID_PARAMETER;
            }
            let Some(gc) = ensure_gcrypt() else {
                return STATUS_NOT_SUPPORTED;
            };
            let Some(fns) = ensure_gnutls() else {
                return STATUS_DLL_NOT_FOUND;
            };
            let klen = klen_u as usize;
            if priv_k.private[0] == 0 || peer_k.private[1] == 0 {
                return STATUS_INVALID_HANDLE;
            }
            let (Some(exp_priv), Some(exp_pub)) =
                (fns.privkey_export_ecc_raw, fns.pubkey_export_ecc_raw)
            else {
                return STATUS_NOT_SUPPORTED;
            };
            let mut c1: c_uint = 0;
            let mut c2: c_uint = 0;
            let (mut x1, mut y1, mut d1) = (GnutlsDatum::empty(), GnutlsDatum::empty(), GnutlsDatum::empty());
            let (mut x2, mut y2) = (GnutlsDatum::empty(), GnutlsDatum::empty());
            if unsafe { exp_priv(priv_k.private[0] as GnutlsPrivkey, &mut c1, &mut x1, &mut y1, &mut d1) } != 0
                || unsafe { exp_pub(peer_k.private[1] as GnutlsPubkey, &mut c2, &mut x2, &mut y2) } != 0
            {
                unsafe {
                    free_datum(&mut x1, false); free_datum(&mut y1, false); free_datum(&mut d1, true);
                    free_datum(&mut x2, false); free_datum(&mut y2, false);
                }
                return STATUS_INTERNAL_ERROR;
            }
            if c1 != expected_curve || c2 != expected_curve {
                unsafe {
                    free_datum(&mut x1, false); free_datum(&mut y1, false); free_datum(&mut d1, true);
                    free_datum(&mut x2, false); free_datum(&mut y2, false);
                }
                return STATUS_INVALID_PARAMETER;
            }
            let mut pub_raw = [0u8; 133];
            let mut priv_raw = [0u8; 66];
            pub_raw[0] = 0x04;
            let ok_fmt = unsafe {
                export_datum(pub_raw[1..].as_mut_ptr(), klen_u, &x2, true).is_some()
                    && export_datum(pub_raw[1 + klen..].as_mut_ptr(), klen_u, &y2, true).is_some()
                    && export_datum(priv_raw.as_mut_ptr(), klen_u, &d1, true).is_some()
            };
            unsafe {
                free_datum(&mut x1, false); free_datum(&mut y1, false); free_datum(&mut d1, true);
                free_datum(&mut x2, false); free_datum(&mut y2, false);
            }
            if !ok_fmt {
                zeroize_bytes(&mut priv_raw);
                return STATUS_INTERNAL_ERROR;
            }
            let mut s_pub: GcrySexp = ptr::null_mut();
            let mut s_priv: GcrySexp = ptr::null_mut();
            let mut s_res: GcrySexp = ptr::null_mut();
            let mut st = STATUS_INTERNAL_ERROR;
            if unsafe {
                (gc.sexp_build)(
                    &mut s_pub,
                    ptr::null_mut(),
                    c"(key-data(public-key(ecdh(curve %s)(q %b))))".as_ptr(),
                    curve_name.as_ptr(),
                    (1 + klen * 2) as c_int,
                    pub_raw.as_ptr(),
                )
            } == 0
                && unsafe {
                    (gc.sexp_build)(
                        &mut s_priv,
                        ptr::null_mut(),
                        c"(data(flags raw)(value %b))".as_ptr(),
                        klen as c_int,
                        priv_raw.as_ptr(),
                    )
                } == 0
                && unsafe { (gc.pk_encrypt)(&mut s_res, s_priv, s_pub) } == 0
            {
                let frag = unsafe { (gc.sexp_find_token)(s_res, c"s".as_ptr(), 0) };
                if !frag.is_null() {
                    let mpi = unsafe { (gc.sexp_nth_mpi)(frag, 1, GCRYMPI_FMT_USG) };
                    if !mpi.is_null() {
                        let mut sz = 0usize;
                        if unsafe { (gc.mpi_print)(GCRYMPI_FMT_USG, ptr::null_mut(), 0, &mut sz, mpi) } == 0
                            && sz <= 140
                        {
                            let mut tmp = [0u8; 140];
                            if unsafe { (gc.mpi_print)(GCRYMPI_FMT_USG, tmp.as_mut_ptr(), sz, ptr::null_mut(), mpi) } == 0 {
                                let half = sz / 2;
                                let off = sz % 2;
                                let dat = GnutlsDatum::from_ptr(unsafe { tmp.as_mut_ptr().add(off) }, half as u32);
                                unsafe { *p.ret_len = need };
                                if p.output.is_null() {
                                    st = STATUS_SUCCESS;
                                } else if p.output_len < need {
                                    st = STATUS_BUFFER_TOO_SMALL;
                                } else if unsafe { export_datum(p.output, need, &dat, true) }.is_some() {
                                    st = STATUS_SUCCESS;
                                }
                            }
                            zeroize_bytes(&mut tmp);
                        }
                        unsafe { (gc.mpi_release)(mpi) };
                    }
                    unsafe { (gc.sexp_release)(frag) };
                }
            }
            zeroize_bytes(&mut priv_raw);
            unsafe {
                if !s_res.is_null() { (gc.sexp_release)(s_res); }
                if !s_priv.is_null() { (gc.sexp_release)(s_priv); }
                if !s_pub.is_null() { (gc.sexp_release)(s_pub); }
            }
            st
        }
        _ => STATUS_INVALID_HANDLE,
    }
}
