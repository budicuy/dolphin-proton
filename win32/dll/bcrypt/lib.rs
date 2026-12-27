//! `#![no_std]` Wine-builtin `bcrypt.dll` for Dolphin Proton.
//!
//! Exports all 62 Win64 symbols matching baseline `bcrypt.dll` (`@1..@62`):
//! - Pure-Rust `#![no_std]` MD2/MD4/MD5/SHA-1/SHA-256/SHA-384/SHA-512, HMAC,
//!   `BCryptHash`, `BCryptDeriveKeyCapi`, and `BCryptDeriveKeyPBKDF2` in `hash.rs`.
//! - `BCryptGenRandom` via `advapi32!SystemFunction036`.
//! - Binary-exact `bcrypt.so` `WINE_UNIX_CALL` bridge in `unix_abi.rs` for
//!   symmetric and asymmetric cipher/key operations.

#![no_std]
#![cfg_attr(not(test), no_main)]

use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr;

#[cfg(not(test))]
#[path = "../../common/runtime.rs"]
mod runtime;

pub mod hash;
pub mod unix_abi;

use hash::{HashAlg, HashContext, MAX_HASH_OUTPUT_BYTES};
use unix_abi::{
    AlgId, Algorithm, ChainMode, CriticalSection64, DssSeed, EccCurveId, Key,
    KeyAsymmetricDecryptParams, KeyAsymmetricDeriveKeyParams, KeyAsymmetricDuplicateParams,
    KeyAsymmetricEncryptParams, KeyAsymmetricExportParams, KeyAsymmetricImportParams,
    KeyAsymmetricSignParams, KeyAsymmetricVerifyParams, KeyFuncs, KeySymmetricDecryptParams,
    KeySymmetricEncryptParams, KeySymmetricGetTagParams, KeySymmetricSetAuthDataParams,
    Object, Secret, KEY_EXPORT_FLAG_DH_PARAMETERS, KEY_EXPORT_FLAG_PUBLIC,
    KEY_EXPORT_FLAG_RSA_FULL, KEY_FLAG_FINALIZED, KEY_FLAG_LEGACY_DSA_V2,
    KEY_IMPORT_FLAG_DH_PARAMETERS, KEY_IMPORT_FLAG_PUBLIC, MAGIC_ALG, MAGIC_DSS1, MAGIC_DSS2,
    MAGIC_HASH, MAGIC_KEY, MAGIC_SECRET, len_from_bitlen,
};

// --- NTSTATUS / Win32 constants ---

#[cfg(all(target_os = "windows", not(test)))]
const DLL_PROCESS_ATTACH: u32 = 1;
#[cfg(all(target_os = "windows", not(test)))]
const DLL_PROCESS_DETACH: u32 = 0;

#[cfg(all(target_os = "windows", not(test)))]
const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;

const STATUS_SUCCESS: i32 = 0x0000_0000;
const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001u32 as i32;
const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;
const STATUS_INVALID_HANDLE: i32 = 0xC000_0008u32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
const STATUS_NO_MEMORY: i32 = 0xC000_0017u32 as i32;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BBu32 as i32;
const STATUS_INVALID_BUFFER_SIZE: i32 = 0xC000_0206u32 as i32;
const STATUS_AUTH_TAG_MISMATCH: i32 = 0xC000_A002u32 as i32;
const NTE_BAD_DATA: i32 = 0x8009_0005u32 as i32;

// --- BCrypt constants ---

const BCRYPT_CIPHER_OPERATION: u32 = 0x0000_0001;
const BCRYPT_HASH_OPERATION: u32 = 0x0000_0002;
const BCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION: u32 = 0x0000_0004;
const BCRYPT_SECRET_AGREEMENT_OPERATION: u32 = 0x0000_0008;
const BCRYPT_SIGNATURE_OPERATION: u32 = 0x0000_0010;
const BCRYPT_RNG_OPERATION: u32 = 0x0000_0020;
const BCRYPT_KEY_DERIVATION_OPERATION: u32 = 0x0000_0040;

const BCRYPT_CIPHER_INTERFACE: u32 = 0x0000_0001;
const BCRYPT_HASH_INTERFACE: u32 = 0x0000_0002;
const BCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE: u32 = 0x0000_0003;
const BCRYPT_SECRET_AGREEMENT_INTERFACE: u32 = 0x0000_0004;
const BCRYPT_SIGNATURE_INTERFACE: u32 = 0x0000_0005;
const BCRYPT_RNG_INTERFACE: u32 = 0x0000_0006;
const BCRYPT_KEY_DERIVATION_INTERFACE: u32 = 0x0000_0007;

const BCRYPT_SUPPORTED_PAD_PKCS1_SIG: u32 = 0x0000_0004;
const BCRYPT_SUPPORTED_PAD_OAEP: u32 = 0x0000_0008;

const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
const BCRYPT_ALG_HANDLE_HMAC_FLAG: u32 = 0x0000_0008;
const BCRYPT_BLOCK_PADDING: u32 = 0x0000_0001;
const BCRYPT_HASH_REUSABLE_FLAG: u32 = 0x0000_0020;

const BCRYPT_RNG_ALG_HANDLE: *mut c_void = 0x0000_0081usize as *mut c_void;
const BCRYPT_SHA1_ALG_HANDLE: *mut c_void = 0x0000_0031usize as *mut c_void;
const BCRYPT_SHA256_ALG_HANDLE: *mut c_void = 0x0000_0041usize as *mut c_void;
const BCRYPT_SHA384_ALG_HANDLE: *mut c_void = 0x0000_0051usize as *mut c_void;
const BCRYPT_SHA512_ALG_HANDLE: *mut c_void = 0x0000_0061usize as *mut c_void;
const BCRYPT_HMAC_SHA1_ALG_HANDLE: *mut c_void = 0x0000_00a1usize as *mut c_void;
const BCRYPT_HMAC_SHA256_ALG_HANDLE: *mut c_void = 0x0000_00b1usize as *mut c_void;
const BCRYPT_HMAC_SHA384_ALG_HANDLE: *mut c_void = 0x0000_00c1usize as *mut c_void;
const BCRYPT_HMAC_SHA512_ALG_HANDLE: *mut c_void = 0x0000_00d1usize as *mut c_void;

const BCRYPT_ECDSA_PUBLIC_P256_MAGIC: u32 = 0x3153_4345;
const BCRYPT_ECDSA_PRIVATE_P256_MAGIC: u32 = 0x3253_4345;
const BCRYPT_ECDSA_PUBLIC_P384_MAGIC: u32 = 0x3353_4345;
const BCRYPT_ECDSA_PRIVATE_P384_MAGIC: u32 = 0x3453_4345;
const BCRYPT_ECDSA_PUBLIC_P521_MAGIC: u32 = 0x3553_4345;
const BCRYPT_ECDSA_PRIVATE_P521_MAGIC: u32 = 0x3653_4345;

const BCRYPT_ECDH_PUBLIC_P256_MAGIC: u32 = 0x314b_4345;
const BCRYPT_ECDH_PRIVATE_P256_MAGIC: u32 = 0x324b_4345;
const BCRYPT_ECDH_PUBLIC_P384_MAGIC: u32 = 0x334b_4345;
const BCRYPT_ECDH_PRIVATE_P384_MAGIC: u32 = 0x344b_4345;
const BCRYPT_ECDH_PUBLIC_P521_MAGIC: u32 = 0x354b_4345;
const BCRYPT_ECDH_PRIVATE_P521_MAGIC: u32 = 0x364b_4345;

const BCRYPT_RSAPUBLIC_MAGIC: u32 = 0x3141_5352;
const BCRYPT_RSAPRIVATE_MAGIC: u32 = 0x3241_5352;
const BCRYPT_RSAFULLPRIVATE_MAGIC: u32 = 0x3341_5352;
const BCRYPT_DSA_PUBLIC_MAGIC: u32 = 0x4250_5344;
const BCRYPT_DH_PUBLIC_MAGIC: u32 = 0x4250_4844;
const BCRYPT_DH_PRIVATE_MAGIC: u32 = 0x5650_4844;
const BCRYPT_DH_PARAMETERS_MAGIC: u32 = 0x4d50_4844;
const BCRYPT_KEY_DATA_BLOB_MAGIC: u32 = 0x4d42_444b;
const BCRYPT_KEY_DATA_BLOB_VERSION1: u32 = 1;

const PUBLICKEYBLOB: u8 = 0x6;
const PRIVATEKEYBLOB: u8 = 0x7;
const CUR_BLOB_VERSION: u8 = 2;
const CALG_RSA_KEYX: u32 = 0x0000_a400;
const CALG_DSS_SIGN: u32 = 0x0000_2200;

const KDF_HASH_ALGORITHM: u32 = 0x00;
const KDF_SECRET_PREPEND: u32 = 0x01;
const KDF_SALT: u32 = 0x0f;
const KDF_ITERATION_COUNT: u32 = 0x10;

const BLOCK_LENGTH_RC4: u32 = 1;
const BLOCK_LENGTH_3DES: u32 = 8;
const BLOCK_LENGTH_AES: u32 = 16;
const HMAC_PAD_LEN: usize = 64;

// --- Public BCrypt ABI structs ---

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptAlgorithmIdentifier {
    pub psz_name: *mut u16,
    pub dw_class: u32,
    pub dw_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptKeyLengthsStruct {
    pub dw_min_length: u32,
    pub dw_max_length: u32,
    pub dw_increment: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptAuthenticatedCipherModeInfo {
    pub cb_size: u32,
    pub dw_info_version: u32,
    pub pb_nonce: *mut u8,
    pub cb_nonce: u32,
    pub pb_auth_data: *mut u8,
    pub cb_auth_data: u32,
    pub pb_tag: *mut u8,
    pub cb_tag: u32,
    pub pb_mac_context: *mut u8,
    pub cb_mac_context: u32,
    pub cb_aad: u32,
    pub cb_data: u64,
    pub dw_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptKeyBlob {
    pub magic: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptEccKeyBlob {
    pub dw_magic: u32,
    pub cb_key: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptRsaKeyBlob {
    pub magic: u32,
    pub bit_length: u32,
    pub cb_public_exp: u32,
    pub cb_modulus: u32,
    pub cb_prime1: u32,
    pub cb_prime2: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptDsaKeyBlob {
    pub dw_magic: u32,
    pub cb_key: u32,
    pub count: [u8; 4],
    pub seed: [u8; 20],
    pub q: [u8; 20],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptDhKeyBlob {
    pub dw_magic: u32,
    pub cb_key: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptDhParameterHeader {
    pub cb_length: u32,
    pub dw_magic: u32,
    pub cb_key_length: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptKeyDataBlobHeader {
    pub dw_magic: u32,
    pub dw_version: u32,
    pub cb_key_data: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptBuffer {
    pub cb_buffer: u32,
    pub buffer_type: u32,
    pub pv_buffer: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptBufferDesc {
    pub ul_version: u32,
    pub c_buffers: u32,
    pub p_buffers: *mut BcryptBuffer,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PublicKeyStruc {
    b_type: u8,
    b_version: u8,
    reserved: u16,
    ai_key_alg: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RsaPubKey {
    magic: u32,
    bitlen: u32,
    pubexp: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LegacyRsaPrivHeader {
    header: PublicKeyStruc,
    rsapubkey: RsaPubKey,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DssPubKey {
    magic: u32,
    bitlen: u32,
}

#[repr(C)]
struct HashObj {
    hdr: Object,
    alg_id: AlgId,
    ctx: HashContext,
}

const _: () = {
    assert!(size_of::<BcryptAlgorithmIdentifier>() == 16);
    assert!(size_of::<BcryptAuthenticatedCipherModeInfo>() == 88);
    assert!(offset_of!(BcryptAuthenticatedCipherModeInfo, pb_nonce) == 8);
    assert!(offset_of!(BcryptAuthenticatedCipherModeInfo, cb_nonce) == 16);
    assert!(offset_of!(BcryptAuthenticatedCipherModeInfo, pb_auth_data) == 24);
    assert!(offset_of!(BcryptAuthenticatedCipherModeInfo, cb_auth_data) == 32);
    assert!(offset_of!(BcryptAuthenticatedCipherModeInfo, pb_tag) == 40);
    assert!(offset_of!(BcryptAuthenticatedCipherModeInfo, cb_tag) == 48);
    assert!(offset_of!(BcryptAuthenticatedCipherModeInfo, dw_flags) == 80);
    assert!(size_of::<BcryptBuffer>() == 16);
    assert!(size_of::<BcryptBufferDesc>() == 16);
    assert!(size_of::<BcryptKeyDataBlobHeader>() == 12);
    assert!(size_of::<BcryptRsaKeyBlob>() == 24);
    assert!(size_of::<BcryptEccKeyBlob>() == 8);
    assert!(size_of::<BcryptDsaKeyBlob>() == 52);
    assert!(size_of::<BcryptDhKeyBlob>() == 8);
    assert!(size_of::<BcryptDhParameterHeader>() == 12);
    assert!(size_of::<LegacyRsaPrivHeader>() == 20);
    assert!(size_of::<DssPubKey>() == 8);
};

// --- Platform primitives (Win32 PE vs host unit tests) ---

#[cfg(all(target_os = "windows", not(test)))]
mod sys {
    use super::*;

    unsafe extern "system" {
        fn SystemFunction036(buffer: *mut u8, length: u32) -> u8;
        fn GetProcessHeap() -> *mut c_void;
        fn HeapAlloc(heap: *mut c_void, flags: u32, size: usize) -> *mut u8;
        fn HeapFree(heap: *mut c_void, flags: u32, mem: *mut c_void) -> i32;
        fn InitializeCriticalSection(cs: *mut CriticalSection64);
        fn EnterCriticalSection(cs: *mut CriticalSection64);
        fn LeaveCriticalSection(cs: *mut CriticalSection64);
        fn DeleteCriticalSection(cs: *mut CriticalSection64);
        pub(super) fn DisableThreadLibraryCalls(hinst: *mut c_void) -> i32;
    }

    #[inline]
    pub unsafe fn heap_alloc_zero(size: usize) -> *mut u8 {
        if size == 0 {
            return ptr::null_mut();
        }
        unsafe { HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size) }
    }

    #[inline]
    pub unsafe fn heap_free(mem: *mut c_void) {
        if !mem.is_null() {
            let _ = unsafe { HeapFree(GetProcessHeap(), 0, mem) };
        }
    }

    #[inline]
    pub unsafe fn cs_init(cs: *mut CriticalSection64) {
        unsafe { InitializeCriticalSection(cs) };
    }

    #[inline]
    pub unsafe fn cs_enter(cs: *mut CriticalSection64) {
        unsafe { EnterCriticalSection(cs) };
    }

    #[inline]
    pub unsafe fn cs_leave(cs: *mut CriticalSection64) {
        unsafe { LeaveCriticalSection(cs) };
    }

    #[inline]
    pub unsafe fn cs_delete(cs: *mut CriticalSection64) {
        unsafe { DeleteCriticalSection(cs) };
    }

    #[inline]
    pub unsafe fn rng_fill(buf: *mut u8, len: u32) -> bool {
        unsafe { SystemFunction036(buf, len) != 0 }
    }
}

#[cfg(not(all(target_os = "windows", not(test))))]
mod sys {
    use super::*;

    unsafe extern "C" {
        fn calloc(nmemb: usize, size: usize) -> *mut c_void;
        fn free(ptr: *mut c_void);
    }

    #[inline]
    pub unsafe fn heap_alloc_zero(size: usize) -> *mut u8 {
        if size == 0 {
            return ptr::null_mut();
        }
        unsafe { calloc(1, size) as *mut u8 }
    }

    #[inline]
    pub unsafe fn heap_free(mem: *mut c_void) {
        if !mem.is_null() {
            unsafe { free(mem) };
        }
    }

    #[inline]
    pub unsafe fn cs_init(_cs: *mut CriticalSection64) {}

    #[inline]
    pub unsafe fn cs_enter(_cs: *mut CriticalSection64) {}

    #[inline]
    pub unsafe fn cs_leave(_cs: *mut CriticalSection64) {}

    #[inline]
    pub unsafe fn cs_delete(_cs: *mut CriticalSection64) {}

    #[inline]
    pub unsafe fn rng_fill(_buf: *mut u8, _len: u32) -> bool {
        false
    }
}

// --- UTF-16 & memory helpers ---

macro_rules! w {
    ($s:literal) => {{
        const BYTES: &[u8] = $s.as_bytes();
        const LEN: usize = BYTES.len() + 1;
        const ARR: [u16; LEN] = {
            let mut a = [0u16; LEN];
            let mut i = 0;
            while i < BYTES.len() {
                a[i] = BYTES[i] as u16;
                i += 1;
            }
            a
        };
        ARR.as_ptr()
    }};
}

#[inline]
unsafe fn wcslen_volatile(s: *const u16) -> usize {
    let mut n = 0usize;
    unsafe {
        while ptr::read_volatile(s.add(n)) != 0 {
            n += 1;
        }
    }
    n
}

#[inline]
unsafe fn wcscmp(a: *const u16, b: *const u16) -> i32 {
    let mut i = 0usize;
    loop {
        let ca = unsafe { ptr::read_volatile(a.add(i)) };
        let cb = unsafe { ptr::read_volatile(b.add(i)) };
        if ca != cb {
            return (ca as i32) - (cb as i32);
        }
        if ca == 0 {
            return 0;
        }
        i += 1;
    }
}

#[inline]
unsafe fn wcs_eq(a: *const u16, b: *const u16) -> bool {
    !a.is_null() && !b.is_null() && unsafe { wcscmp(a, b) == 0 }
}

/// Compares a possibly length-delimited UTF-16 buffer against a NUL-terminated literal.
#[inline]
unsafe fn wcs_bytes_eq(value: *const u8, size: u32, expected: *const u16) -> bool {
    if value.is_null() || size < 2 {
        return false;
    }
    let max_u16 = (size as usize) / 2;
    let mut i = 0usize;
    while i < max_u16 {
        let lo = unsafe { *value.add(i * 2) };
        let hi = unsafe { *value.add(i * 2 + 1) };
        let ca = u16::from_le_bytes([lo, hi]);
        let cb = unsafe { ptr::read_volatile(expected.add(i)) };
        if ca != cb {
            return false;
        }
        if ca == 0 {
            return true;
        }
        i += 1;
    }
    unsafe { ptr::read_volatile(expected.add(i)) == 0 }
}

#[inline]
unsafe fn secure_zero(ptr: *mut u8, len: usize) {
    let mut i = 0usize;
    while i < len {
        unsafe { ptr::write_volatile(ptr.add(i), 0) };
        i += 1;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline]
unsafe fn mem_eq(a: *const u8, b: *const u8, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    if a.is_null() || b.is_null() {
        return false;
    }
    let mut i = 0usize;
    while i < len {
        if unsafe { *a.add(i) != *b.add(i) } {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
unsafe fn ct_mem_eq(a: *const u8, b: *const u8, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    if a.is_null() || b.is_null() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < len {
        let ba = unsafe { ptr::read_volatile(a.add(i)) };
        let bb = unsafe { ptr::read_volatile(b.add(i)) };
        diff |= ba ^ bb;
        i += 1;
    }
    diff == 0
}

#[inline]
unsafe fn opt_slice<'a>(ptr: *const u8, len: u32) -> Option<&'a [u8]> {
    if len == 0 {
        Some(&[])
    } else if ptr.is_null() {
        None
    } else {
        Some(unsafe { core::slice::from_raw_parts(ptr, len as usize) })
    }
}

#[inline]
unsafe fn alloc_copy(src: *const u8, len: u32) -> *mut u8 {
    if len == 0 {
        return ptr::null_mut();
    }
    if src.is_null() {
        return ptr::null_mut();
    }
    let dst = unsafe { sys::heap_alloc_zero(len as usize) };
    if !dst.is_null() {
        unsafe { ptr::copy_nonoverlapping(src, dst, len as usize) };
    }
    dst
}

// --- Algorithm metadata and pseudo-handle tables ---

#[derive(Clone, Copy)]
struct AlgInfo {
    name: *const u16,
    class: u32,
    object_length: u32,
    hash_length: u32,
}

// SAFETY: `name` points only to immutable static UTF-16 literals.
unsafe impl Sync for AlgInfo {}

const BUILTIN_ALGORITHMS: [AlgInfo; AlgId::COUNT] = [
    AlgInfo { name: w!("3DES"),       class: BCRYPT_CIPHER_INTERFACE,                object_length: 522, hash_length: 0  },
    AlgInfo { name: w!("AES"),        class: BCRYPT_CIPHER_INTERFACE,                object_length: 654, hash_length: 0  },
    AlgInfo { name: w!("RC4"),        class: BCRYPT_CIPHER_INTERFACE,                object_length: 654, hash_length: 0  },
    AlgInfo { name: w!("SHA256"),     class: BCRYPT_HASH_INTERFACE,                  object_length: 286, hash_length: 32 },
    AlgInfo { name: w!("SHA384"),     class: BCRYPT_HASH_INTERFACE,                  object_length: 382, hash_length: 48 },
    AlgInfo { name: w!("SHA512"),     class: BCRYPT_HASH_INTERFACE,                  object_length: 382, hash_length: 64 },
    AlgInfo { name: w!("SHA1"),       class: BCRYPT_HASH_INTERFACE,                  object_length: 278, hash_length: 20 },
    AlgInfo { name: w!("MD5"),        class: BCRYPT_HASH_INTERFACE,                  object_length: 274, hash_length: 16 },
    AlgInfo { name: w!("MD4"),        class: BCRYPT_HASH_INTERFACE,                  object_length: 270, hash_length: 16 },
    AlgInfo { name: w!("MD2"),        class: BCRYPT_HASH_INTERFACE,                  object_length: 270, hash_length: 16 },
    AlgInfo { name: w!("RSA"),        class: BCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE, object_length: 0,   hash_length: 0  },
    AlgInfo { name: w!("DH"),         class: BCRYPT_SECRET_AGREEMENT_INTERFACE,      object_length: 0,   hash_length: 0  },
    AlgInfo { name: w!("ECDH"),       class: BCRYPT_SECRET_AGREEMENT_INTERFACE,      object_length: 0,   hash_length: 0  },
    AlgInfo { name: w!("ECDH_P256"),  class: BCRYPT_SECRET_AGREEMENT_INTERFACE,      object_length: 0,   hash_length: 0  },
    AlgInfo { name: w!("ECDH_P384"),  class: BCRYPT_SECRET_AGREEMENT_INTERFACE,      object_length: 0,   hash_length: 0  },
    AlgInfo { name: w!("ECDH_P521"),  class: BCRYPT_SECRET_AGREEMENT_INTERFACE,      object_length: 0,   hash_length: 0  },
    AlgInfo { name: w!("RSA_SIGN"),   class: BCRYPT_SIGNATURE_INTERFACE,             object_length: 0,   hash_length: 0  },
    AlgInfo { name: w!("ECDSA"),      class: BCRYPT_SIGNATURE_INTERFACE,             object_length: 0,   hash_length: 0  },
    AlgInfo { name: w!("ECDSA_P256"), class: BCRYPT_SIGNATURE_INTERFACE,             object_length: 0,   hash_length: 0  },
    AlgInfo { name: w!("ECDSA_P384"), class: BCRYPT_SIGNATURE_INTERFACE,             object_length: 0,   hash_length: 0  },
    AlgInfo { name: w!("ECDSA_P521"), class: BCRYPT_SIGNATURE_INTERFACE,             object_length: 0,   hash_length: 0  },
    AlgInfo { name: w!("DSA"),        class: BCRYPT_SIGNATURE_INTERFACE,             object_length: 0,   hash_length: 0  },
    AlgInfo { name: w!("RNG"),        class: BCRYPT_RNG_INTERFACE,                   object_length: 0,   hash_length: 0  },
    AlgInfo { name: w!("PBKDF2"),     class: BCRYPT_KEY_DERIVATION_INTERFACE,        object_length: 618, hash_length: 0  },
];

const fn pseudo_alg(id: AlgId, mode: ChainMode, flags: u32, curve_id: EccCurveId) -> Algorithm {
    Algorithm {
        hdr: Object { magic: MAGIC_ALG },
        id,
        mode,
        flags,
        curve_id,
    }
}

const PSEUDO_EMPTY: Algorithm = Algorithm {
    hdr: Object { magic: 0 },
    id: AlgId::Des3,
    mode: ChainMode::Cbc,
    flags: 0,
    curve_id: EccCurveId::None,
};

static PSEUDO_ALGORITHMS: [Algorithm; 50] = [
    pseudo_alg(AlgId::Md2, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::Md4, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::Md5, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::Sha1, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::Sha256, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::Sha384, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::Sha512, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::Rc4, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::Rng, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::Md5, ChainMode::Cbc, BCRYPT_ALG_HANDLE_HMAC_FLAG, EccCurveId::None),
    pseudo_alg(AlgId::Sha1, ChainMode::Cbc, BCRYPT_ALG_HANDLE_HMAC_FLAG, EccCurveId::None),
    pseudo_alg(AlgId::Sha256, ChainMode::Cbc, BCRYPT_ALG_HANDLE_HMAC_FLAG, EccCurveId::None),
    pseudo_alg(AlgId::Sha384, ChainMode::Cbc, BCRYPT_ALG_HANDLE_HMAC_FLAG, EccCurveId::None),
    pseudo_alg(AlgId::Sha512, ChainMode::Cbc, BCRYPT_ALG_HANDLE_HMAC_FLAG, EccCurveId::None),
    pseudo_alg(AlgId::Rsa, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::Ecdsa, ChainMode::Cbc, 0, EccCurveId::None),
    PSEUDO_EMPTY, /* AES_CMAC */
    PSEUDO_EMPTY, /* AES_GMAC */
    pseudo_alg(AlgId::Md2, ChainMode::Cbc, BCRYPT_ALG_HANDLE_HMAC_FLAG, EccCurveId::None),
    pseudo_alg(AlgId::Md4, ChainMode::Cbc, BCRYPT_ALG_HANDLE_HMAC_FLAG, EccCurveId::None),
    pseudo_alg(AlgId::Des3, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::Des3, ChainMode::Ecb, 0, EccCurveId::None),
    pseudo_alg(AlgId::Des3, ChainMode::Cfb, 0, EccCurveId::None),
    PSEUDO_EMPTY, /* 3DES_112_CBC */
    PSEUDO_EMPTY, /* 3DES_112_ECB */
    PSEUDO_EMPTY, /* 3DES_112_CFB */
    pseudo_alg(AlgId::Aes, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::Aes, ChainMode::Ecb, 0, EccCurveId::None),
    pseudo_alg(AlgId::Aes, ChainMode::Cfb, 0, EccCurveId::None),
    pseudo_alg(AlgId::Aes, ChainMode::Ccm, 0, EccCurveId::None),
    pseudo_alg(AlgId::Aes, ChainMode::Gcm, 0, EccCurveId::None),
    PSEUDO_EMPTY, /* DES_CBC */
    PSEUDO_EMPTY, /* DES_ECB */
    PSEUDO_EMPTY, /* DES_CFB */
    PSEUDO_EMPTY, /* DESX_CBC */
    PSEUDO_EMPTY, /* DESX_ECB */
    PSEUDO_EMPTY, /* DESX_CFB */
    PSEUDO_EMPTY, /* RC2_CBC */
    PSEUDO_EMPTY, /* RC2_ECB */
    PSEUDO_EMPTY, /* RC2_CFB */
    pseudo_alg(AlgId::Dh, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::Ecdh, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::EcdhP256, ChainMode::Cbc, 0, EccCurveId::P256R1),
    pseudo_alg(AlgId::EcdhP384, ChainMode::Cbc, 0, EccCurveId::P384R1),
    pseudo_alg(AlgId::EcdhP521, ChainMode::Cbc, 0, EccCurveId::P521R1),
    pseudo_alg(AlgId::Dsa, ChainMode::Cbc, 0, EccCurveId::None),
    pseudo_alg(AlgId::EcdsaP256, ChainMode::Cbc, 0, EccCurveId::P256R1),
    pseudo_alg(AlgId::EcdsaP384, ChainMode::Cbc, 0, EccCurveId::P384R1),
    pseudo_alg(AlgId::EcdsaP521, ChainMode::Cbc, 0, EccCurveId::P521R1),
    pseudo_alg(AlgId::RsaSign, ChainMode::Cbc, 0, EccCurveId::None),
];

#[inline]
fn alg_info(id: AlgId) -> &'static AlgInfo {
    &BUILTIN_ALGORITHMS[id as usize]
}

#[inline]
fn is_alg_pseudo_handle(handle: *mut c_void) -> bool {
    ((handle as usize) & 1) == 1
}

#[inline]
fn pseudo_handle_index(handle: *mut c_void) -> Option<usize> {
    let raw = handle as usize;
    if (raw & 0xF) != 0x1 {
        return None;
    }
    let idx = raw >> 4;
    let alg = PSEUDO_ALGORITHMS.get(idx)?;
    if alg.hdr.magic == MAGIC_ALG {
        Some(idx)
    } else {
        None
    }
}

#[inline]
fn is_symmetric_key(key: &Key) -> bool {
    let class = alg_info(key.alg_id).class;
    class == BCRYPT_CIPHER_INTERFACE || class == BCRYPT_KEY_DERIVATION_INTERFACE
}

#[inline]
fn is_asymmetric_encryption_key(key: &Key) -> bool {
    alg_info(key.alg_id).class == BCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE
}

#[inline]
fn is_agreement_key(key: &Key) -> bool {
    alg_info(key.alg_id).class == BCRYPT_SECRET_AGREEMENT_INTERFACE
}

#[inline]
fn is_signature_key(key: &Key) -> bool {
    alg_info(key.alg_id).class == BCRYPT_SIGNATURE_INTERFACE || key.alg_id == AlgId::Rsa
}

unsafe fn get_object(handle: *mut c_void, expected_magic: u32) -> *mut Object {
    if handle.is_null() {
        return ptr::null_mut();
    }
    if !is_alg_pseudo_handle(handle) {
        let obj = handle.cast::<Object>();
        if expected_magic != 0 && unsafe { (*obj).magic } != expected_magic {
            return ptr::null_mut();
        }
        return obj;
    }
    let Some(idx) = pseudo_handle_index(handle) else {
        return ptr::null_mut();
    };
    let Some(alg) = PSEUDO_ALGORITHMS.get(idx) else {
        return ptr::null_mut();
    };
    if alg.hdr.magic == 0 {
        return ptr::null_mut();
    }
    if expected_magic != 0 && alg.hdr.magic != expected_magic {
        return ptr::null_mut();
    }
    (alg as *const Algorithm as *mut Algorithm).cast::<Object>()
}

#[inline]
unsafe fn get_alg_object(handle: *mut c_void) -> *mut Algorithm {
    unsafe { get_object(handle, MAGIC_ALG) }.cast::<Algorithm>()
}

#[inline]
unsafe fn get_hash_object(handle: *mut c_void) -> *mut HashObj {
    unsafe { get_object(handle, MAGIC_HASH) }.cast::<HashObj>()
}

#[inline]
unsafe fn get_key_object(handle: *mut c_void) -> *mut Key {
    unsafe { get_object(handle, MAGIC_KEY) }.cast::<Key>()
}

#[inline]
unsafe fn get_secret_object(handle: *mut c_void) -> *mut Secret {
    unsafe { get_object(handle, MAGIC_SECRET) }.cast::<Secret>()
}

unsafe fn destroy_object(obj: *mut Object) {
    if obj.is_null() {
        return;
    }
    unsafe {
        ptr::write_volatile(&mut (*obj).magic, 0);
        sys::heap_free(obj.cast::<c_void>());
    }
}

#[inline]
fn match_operation_type(op_type: u32, class: u32) -> bool {
    if op_type == 0 {
        return true;
    }
    match class {
        BCRYPT_CIPHER_INTERFACE => (op_type & BCRYPT_CIPHER_OPERATION) != 0,
        BCRYPT_HASH_INTERFACE => (op_type & BCRYPT_HASH_OPERATION) != 0,
        BCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE => {
            (op_type & BCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION) != 0
        }
        BCRYPT_SECRET_AGREEMENT_INTERFACE => (op_type & BCRYPT_SECRET_AGREEMENT_OPERATION) != 0,
        BCRYPT_SIGNATURE_INTERFACE => (op_type & BCRYPT_SIGNATURE_OPERATION) != 0,
        BCRYPT_RNG_INTERFACE => (op_type & BCRYPT_RNG_OPERATION) != 0,
        BCRYPT_KEY_DERIVATION_INTERFACE => (op_type & BCRYPT_KEY_DERIVATION_OPERATION) != 0,
        _ => false,
    }
}

#[inline]
fn curve_strength(curve_id: EccCurveId) -> u32 {
    match curve_id {
        EccCurveId::P256R1 => 256,
        EccCurveId::P384R1 => 384,
        EccCurveId::P521R1 => 521,
        EccCurveId::None => 0,
    }
}

#[inline]
unsafe fn write_u32_prop(buf: *mut u8, size: u32, ret_size: *mut u32, val: u32) -> i32 {
    unsafe { *ret_size = size_of::<u32>() as u32 };
    if buf.is_null() {
        return STATUS_SUCCESS;
    }
    if (size as usize) < size_of::<u32>() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    unsafe { ptr::write_unaligned(buf.cast::<u32>(), val) };
    STATUS_SUCCESS
}

unsafe fn write_chain_mode(mode: ChainMode, buf: *mut u8, size: u32, ret_size: *mut u32) -> i32 {
    let s = match mode {
        ChainMode::Cbc => w!("ChainingModeCBC"),
        ChainMode::Ecb => w!("ChainingModeECB"),
        ChainMode::Cfb => w!("ChainingModeCFB"),
        ChainMode::Gcm => w!("ChainingModeGCM"),
        ChainMode::Ccm => return STATUS_NOT_IMPLEMENTED,
    };
    unsafe { *ret_size = 64 };
    if buf.is_null() {
        return STATUS_SUCCESS;
    }
    if size < 64 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let bytes = (unsafe { wcslen_volatile(s) } + 1) * 2;
    unsafe { ptr::copy_nonoverlapping(s.cast::<u8>(), buf, bytes.min(size as usize)) };
    STATUS_SUCCESS
}

unsafe fn generic_alg_property(
    id: AlgId,
    prop: *const u16,
    buf: *mut u8,
    size: u32,
    ret_size: *mut u32,
) -> i32 {
    let info = alg_info(id);
    if unsafe { wcs_eq(prop, w!("ObjectLength")) } {
        if info.object_length == 0 {
            return STATUS_NOT_SUPPORTED;
        }
        return unsafe { write_u32_prop(buf, size, ret_size, info.object_length) };
    }
    if unsafe { wcs_eq(prop, w!("HashDigestLength")) } {
        if info.hash_length == 0 {
            return STATUS_NOT_SUPPORTED;
        }
        return unsafe { write_u32_prop(buf, size, ret_size, info.hash_length) };
    }
    if unsafe { wcs_eq(prop, w!("AlgorithmName")) } {
        let req = ((unsafe { wcslen_volatile(info.name) } + 1) * 2) as u32;
        unsafe { *ret_size = req };
        if buf.is_null() {
            return STATUS_SUCCESS;
        }
        if size < req {
            return STATUS_BUFFER_TOO_SMALL;
        }
        unsafe { ptr::copy_nonoverlapping(info.name.cast::<u8>(), buf, req as usize) };
        return STATUS_SUCCESS;
    }
    STATUS_NOT_IMPLEMENTED
}

unsafe fn get_3des_property(
    mode: ChainMode,
    prop: *const u16,
    buf: *mut u8,
    size: u32,
    ret_size: *mut u32,
) -> i32 {
    if unsafe { wcs_eq(prop, w!("BlockLength")) } {
        return unsafe { write_u32_prop(buf, size, ret_size, BLOCK_LENGTH_3DES) };
    }
    if unsafe { wcs_eq(prop, w!("ChainingMode")) } {
        if mode != ChainMode::Cbc {
            return STATUS_NOT_IMPLEMENTED;
        }
        return unsafe { write_chain_mode(mode, buf, size, ret_size) };
    }
    if unsafe { wcs_eq(prop, w!("KeyLengths")) } {
        unsafe { *ret_size = size_of::<BcryptKeyLengthsStruct>() as u32 };
        if !buf.is_null() && (size as usize) < size_of::<BcryptKeyLengthsStruct>() {
            return STATUS_BUFFER_TOO_SMALL;
        }
        if !buf.is_null() {
            let kl = BcryptKeyLengthsStruct {
                dw_min_length: 192,
                dw_max_length: 192,
                dw_increment: 0,
            };
            unsafe { ptr::write_unaligned(buf.cast::<BcryptKeyLengthsStruct>(), kl) };
        }
        return STATUS_SUCCESS;
    }
    STATUS_NOT_IMPLEMENTED
}

unsafe fn get_aes_property(
    mode: ChainMode,
    prop: *const u16,
    buf: *mut u8,
    size: u32,
    ret_size: *mut u32,
) -> i32 {
    if unsafe { wcs_eq(prop, w!("BlockLength")) } {
        return unsafe { write_u32_prop(buf, size, ret_size, BLOCK_LENGTH_AES) };
    }
    if unsafe { wcs_eq(prop, w!("ChainingMode")) } {
        return unsafe { write_chain_mode(mode, buf, size, ret_size) };
    }
    if unsafe { wcs_eq(prop, w!("KeyLengths")) } {
        unsafe { *ret_size = size_of::<BcryptKeyLengthsStruct>() as u32 };
        if !buf.is_null() && (size as usize) < size_of::<BcryptKeyLengthsStruct>() {
            return STATUS_BUFFER_TOO_SMALL;
        }
        if !buf.is_null() {
            let kl = BcryptKeyLengthsStruct {
                dw_min_length: 128,
                dw_max_length: 256,
                dw_increment: 64,
            };
            unsafe { ptr::write_unaligned(buf.cast::<BcryptKeyLengthsStruct>(), kl) };
        }
        return STATUS_SUCCESS;
    }
    if unsafe { wcs_eq(prop, w!("AuthTagLength")) } {
        if mode != ChainMode::Gcm {
            return STATUS_NOT_SUPPORTED;
        }
        unsafe { *ret_size = size_of::<BcryptKeyLengthsStruct>() as u32 };
        if !buf.is_null() && (size as usize) < size_of::<BcryptKeyLengthsStruct>() {
            return STATUS_BUFFER_TOO_SMALL;
        }
        if !buf.is_null() {
            let tl = BcryptKeyLengthsStruct {
                dw_min_length: 12,
                dw_max_length: 16,
                dw_increment: 1,
            };
            unsafe { ptr::write_unaligned(buf.cast::<BcryptKeyLengthsStruct>(), tl) };
        }
        return STATUS_SUCCESS;
    }
    STATUS_NOT_IMPLEMENTED
}

unsafe fn get_alg_property(
    alg: &Algorithm,
    prop: *const u16,
    buf: *mut u8,
    size: u32,
    ret_size: *mut u32,
) -> i32 {
    let status = unsafe { generic_alg_property(alg.id, prop, buf, size, ret_size) };
    if status != STATUS_NOT_IMPLEMENTED {
        return status;
    }
    match alg.id {
        AlgId::Des3 => unsafe { get_3des_property(alg.mode, prop, buf, size, ret_size) },
        AlgId::Aes => unsafe { get_aes_property(alg.mode, prop, buf, size, ret_size) },
        AlgId::Rc4 => {
            if unsafe { wcs_eq(prop, w!("BlockLength")) } {
                unsafe { write_u32_prop(buf, size, ret_size, BLOCK_LENGTH_RC4) }
            } else {
                STATUS_NOT_IMPLEMENTED
            }
        }
        AlgId::Rsa => {
            if unsafe { wcs_eq(prop, w!("PaddingSchemes")) } {
                unsafe {
                    write_u32_prop(
                        buf,
                        size,
                        ret_size,
                        BCRYPT_SUPPORTED_PAD_PKCS1_SIG | BCRYPT_SUPPORTED_PAD_OAEP,
                    )
                }
            } else {
                STATUS_NOT_IMPLEMENTED
            }
        }
        AlgId::Dsa => {
            if unsafe { wcs_eq(prop, w!("PaddingSchemes")) } {
                STATUS_NOT_SUPPORTED
            } else {
                STATUS_NOT_IMPLEMENTED
            }
        }
        AlgId::Pbkdf2 => {
            if unsafe { wcs_eq(prop, w!("BlockLength")) } {
                return STATUS_NOT_SUPPORTED;
            }
            if unsafe { wcs_eq(prop, w!("KeyLengths")) } {
                unsafe { *ret_size = size_of::<BcryptKeyLengthsStruct>() as u32 };
                if !buf.is_null() && (size as usize) < size_of::<BcryptKeyLengthsStruct>() {
                    return STATUS_BUFFER_TOO_SMALL;
                }
                if !buf.is_null() {
                    let kl = BcryptKeyLengthsStruct {
                        dw_min_length: 0,
                        dw_max_length: 16384,
                        dw_increment: 8,
                    };
                    unsafe { ptr::write_unaligned(buf.cast::<BcryptKeyLengthsStruct>(), kl) };
                }
                return STATUS_SUCCESS;
            }
            STATUS_NOT_IMPLEMENTED
        }
        _ => STATUS_NOT_IMPLEMENTED,
    }
}

unsafe fn set_alg_property(
    alg: &mut Algorithm,
    prop: *const u16,
    value: *const u8,
    size: u32,
) -> i32 {
    match alg.id {
        AlgId::Des3 => {
            if unsafe { wcs_eq(prop, w!("ChainingMode")) } {
                if unsafe { wcs_bytes_eq(value, size, w!("ChainingModeCBC")) } {
                    alg.mode = ChainMode::Cbc;
                    STATUS_SUCCESS
                } else {
                    STATUS_NOT_SUPPORTED
                }
            } else {
                STATUS_NOT_IMPLEMENTED
            }
        }
        AlgId::Aes => {
            if unsafe { wcs_eq(prop, w!("ChainingMode")) } {
                if unsafe { wcs_bytes_eq(value, size, w!("ChainingModeECB")) } {
                    alg.mode = ChainMode::Ecb;
                    STATUS_SUCCESS
                } else if unsafe { wcs_bytes_eq(value, size, w!("ChainingModeCBC")) } {
                    alg.mode = ChainMode::Cbc;
                    STATUS_SUCCESS
                } else if unsafe { wcs_bytes_eq(value, size, w!("ChainingModeGCM")) } {
                    alg.mode = ChainMode::Gcm;
                    STATUS_SUCCESS
                } else if unsafe { wcs_bytes_eq(value, size, w!("ChainingModeCFB")) } {
                    alg.mode = ChainMode::Cfb;
                    STATUS_SUCCESS
                } else {
                    STATUS_NOT_IMPLEMENTED
                }
            } else {
                STATUS_NOT_IMPLEMENTED
            }
        }
        AlgId::Rc4 => {
            if unsafe { wcs_eq(prop, w!("ChainingMode")) }
                && unsafe { wcs_bytes_eq(value, size, w!("ChainingModeN/A")) }
            {
                STATUS_SUCCESS
            } else {
                STATUS_NOT_IMPLEMENTED
            }
        }
        AlgId::Ecdh | AlgId::Ecdsa => {
            if unsafe { wcs_eq(prop, w!("ECCCurveName")) } {
                if unsafe { wcs_bytes_eq(value, size, w!("secP256r1")) } {
                    alg.curve_id = EccCurveId::P256R1;
                    STATUS_SUCCESS
                } else if unsafe { wcs_bytes_eq(value, size, w!("secP384r1")) } {
                    alg.curve_id = EccCurveId::P384R1;
                    STATUS_SUCCESS
                } else if unsafe { wcs_bytes_eq(value, size, w!("secP521r1")) } {
                    alg.curve_id = EccCurveId::P521R1;
                    STATUS_SUCCESS
                } else {
                    STATUS_NOT_IMPLEMENTED
                }
            } else {
                STATUS_NOT_IMPLEMENTED
            }
        }
        _ => STATUS_NOT_IMPLEMENTED,
    }
}

unsafe fn set_key_property(key: *mut Key, prop: *const u16, value: *mut u8, size: u32) -> i32 {
    if value.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if unsafe { wcs_eq(prop, w!("ChainingMode")) } {
        if unsafe { !is_symmetric_key(&*key) } {
            return STATUS_NOT_SUPPORTED;
        }
        let mode = if unsafe { wcs_bytes_eq(value, size, w!("ChainingModeECB")) } {
            ChainMode::Ecb
        } else if unsafe { wcs_bytes_eq(value, size, w!("ChainingModeCBC")) } {
            ChainMode::Cbc
        } else if unsafe { wcs_bytes_eq(value, size, w!("ChainingModeGCM")) } {
            ChainMode::Gcm
        } else if unsafe { wcs_bytes_eq(value, size, w!("ChainingModeCFB")) } {
            ChainMode::Cfb
        } else {
            return STATUS_NOT_IMPLEMENTED;
        };
        unsafe { (*key).u.s.mode = mode };
        return STATUS_SUCCESS;
    }
    if unsafe { wcs_eq(prop, w!("KeyLength")) } {
        if unsafe { is_symmetric_key(&*key) } {
            return STATUS_NOT_SUPPORTED;
        }
        if (size as usize) < size_of::<u32>() {
            return STATUS_INVALID_PARAMETER;
        }
        unsafe { (*key).u.a.bitlen = ptr::read_unaligned(value.cast::<u32>()) };
        return STATUS_SUCCESS;
    }
    if unsafe { wcs_eq(prop, w!("DHParameters")) } {
        if unsafe { (*key).alg_id } != AlgId::Dh {
            return STATUS_INVALID_PARAMETER;
        }
        let flags = unsafe { (*key).u.a.flags };
        if (flags & KEY_FLAG_FINALIZED) != 0 {
            return STATUS_INVALID_HANDLE;
        }
        if (size as usize) < size_of::<BcryptDhParameterHeader>() {
            return STATUS_INVALID_PARAMETER;
        }
        let hdr = unsafe { ptr::read_unaligned(value.cast::<BcryptDhParameterHeader>()) };
        let bitlen = unsafe { (*key).u.a.bitlen };
        if hdr.cb_length != size
            || hdr.dw_magic != BCRYPT_DH_PARAMETERS_MAGIC
            || hdr.cb_key_length != len_from_bitlen(bitlen)
        {
            return STATUS_INVALID_PARAMETER;
        }
        let mut params = KeyAsymmetricImportParams {
            key,
            flags: KEY_IMPORT_FLAG_DH_PARAMETERS,
            buf: value,
            len: size,
        };
        return unsafe {
            unix_abi::call(
                KeyFuncs::KeyAsymmetricImport,
                (&mut params as *mut KeyAsymmetricImportParams).cast::<c_void>(),
            )
        };
    }
    STATUS_NOT_IMPLEMENTED
}

unsafe fn get_key_property(
    key: *const Key,
    prop: *const u16,
    buf: *mut u8,
    size: u32,
    ret_size: *mut u32,
) -> i32 {
    if unsafe { wcs_eq(prop, w!("KeyStrength")) } {
        let val = unsafe {
            if is_symmetric_key(&*key) {
                (*key).u.s.secret_len.wrapping_mul(8)
            } else {
                (*key).u.a.bitlen
            }
        };
        return unsafe { write_u32_prop(buf, size, ret_size, val) };
    }
    match unsafe { (*key).alg_id } {
        AlgId::Des3 => unsafe { get_3des_property((*key).u.s.mode, prop, buf, size, ret_size) },
        AlgId::Aes => {
            if unsafe { wcs_eq(prop, w!("AuthTagLength")) } {
                return STATUS_NOT_SUPPORTED;
            }
            unsafe { get_aes_property((*key).u.s.mode, prop, buf, size, ret_size) }
        }
        AlgId::Dh => {
            if unsafe { !wcs_eq(prop, w!("DHParameters")) } {
                return STATUS_NOT_SUPPORTED;
            }
            if unsafe { ((*key).u.a.flags & KEY_FLAG_FINALIZED) == 0 } {
                return STATUS_INVALID_HANDLE;
            }
            let mut params = KeyAsymmetricExportParams {
                key: key as *mut Key,
                flags: KEY_EXPORT_FLAG_DH_PARAMETERS,
                buf,
                len: size,
                ret_len: ret_size,
            };
            unsafe {
                unix_abi::call(
                    KeyFuncs::KeyAsymmetricExport,
                    (&mut params as *mut KeyAsymmetricExportParams).cast::<c_void>(),
                )
            }
        }
        _ => STATUS_NOT_IMPLEMENTED,
    }
}

// --- Symmetric & asymmetric key helpers ---

unsafe fn key_asymmetric_create(
    alg_id: AlgId,
    curve_id: EccCurveId,
    bitlen: u32,
    ret_key: *mut *mut Key,
) -> i32 {
    if !unix_abi::is_available() {
        return STATUS_NOT_IMPLEMENTED;
    }
    if alg_id == AlgId::Dh && bitlen < 512 {
        return STATUS_INVALID_PARAMETER;
    }
    let key = unsafe { sys::heap_alloc_zero(size_of::<Key>()) }.cast::<Key>();
    if key.is_null() {
        return STATUS_NO_MEMORY;
    }
    unsafe {
        (*key).hdr.magic = MAGIC_KEY;
        (*key).alg_id = alg_id;
        (*key).u.a.bitlen = if curve_id != EccCurveId::None {
            curve_strength(curve_id)
        } else {
            bitlen
        };
        (*key).u.a.curve_id = curve_id;
        *ret_key = key;
    }
    STATUS_SUCCESS
}

unsafe fn key_symmetric_create(
    alg: AlgId,
    mode: ChainMode,
    block_size: u32,
    secret: *const u8,
    secret_len: u32,
) -> *mut Key {
    if secret_len != 0 && secret.is_null() {
        return ptr::null_mut();
    }
    let key = unsafe { sys::heap_alloc_zero(size_of::<Key>()) }.cast::<Key>();
    if key.is_null() {
        return ptr::null_mut();
    }
    let secret_copy = if secret_len != 0 {
        let p = unsafe { alloc_copy(secret, secret_len) };
        if p.is_null() {
            unsafe { sys::heap_free(key.cast::<c_void>()) };
            return ptr::null_mut();
        }
        p
    } else {
        ptr::null_mut()
    };
    unsafe {
        sys::cs_init(&mut (*key).u.s.cs);
        (*key).hdr.magic = MAGIC_KEY;
        (*key).alg_id = alg;
        (*key).u.s.mode = mode;
        (*key).u.s.block_size = block_size;
        (*key).u.s.secret = secret_copy;
        (*key).u.s.secret_len = secret_len;
    }
    key
}

unsafe fn key_destroy(key: *mut Key) {
    if key.is_null() {
        return;
    }
    if unsafe { is_symmetric_key(&*key) } {
        let _ = unsafe { unix_abi::call(KeyFuncs::KeySymmetricDestroy, key.cast::<c_void>()) };
        unsafe {
            let v = (*key).u.s.vector;
            let vlen = (*key).u.s.vector_len as usize;
            if !v.is_null() {
                secure_zero(v, vlen);
                sys::heap_free(v.cast::<c_void>());
            }
            let s = (*key).u.s.secret;
            let slen = (*key).u.s.secret_len as usize;
            if !s.is_null() {
                secure_zero(s, slen);
                sys::heap_free(s.cast::<c_void>());
            }
            sys::cs_delete(&mut (*key).u.s.cs);
        }
    } else {
        let _ = unsafe { unix_abi::call(KeyFuncs::KeyAsymmetricDestroy, key.cast::<c_void>()) };
    }
    unsafe { destroy_object(&mut (*key).hdr) };
}

unsafe fn key_symmetric_set_vector(
    key: *mut Key,
    vector: *const u8,
    vector_len: u32,
    force_reset: bool,
) -> i32 {
    let cur_vec = unsafe { (*key).u.s.vector };
    let cur_len = unsafe { (*key).u.s.vector_len };
    let equal = if vector.is_null() && cur_vec.is_null() {
        true
    } else if vector_len != cur_len {
        false
    } else {
        unsafe { mem_eq(cur_vec, vector, vector_len as usize) }
    };
    let needs_reset = force_reset || !equal;
    if !vector.is_null() {
        if !cur_vec.is_null() {
            unsafe {
                sys::heap_free(cur_vec.cast::<c_void>());
                (*key).u.s.vector = ptr::null_mut();
                (*key).u.s.vector_len = 0;
            }
        }
        if vector_len != 0 {
            let p = unsafe { alloc_copy(vector, vector_len) };
            if p.is_null() {
                return STATUS_NO_MEMORY;
            }
            unsafe {
                (*key).u.s.vector = p;
                (*key).u.s.vector_len = vector_len;
            }
        }
    }
    if needs_reset {
        let _ = unsafe { unix_abi::call(KeyFuncs::KeySymmetricVectorReset, key.cast::<c_void>()) };
    }
    STATUS_SUCCESS
}

unsafe fn get_block_size(alg: &Algorithm) -> u32 {
    let mut ret: u32 = 0;
    let mut size: u32 = size_of::<u32>() as u32;
    let _ = unsafe {
        get_alg_property(
            alg,
            w!("BlockLength"),
            (&mut ret as *mut u32).cast::<u8>(),
            size,
            &mut size,
        )
    };
    ret
}

unsafe fn key_symmetric_generate(
    alg: &Algorithm,
    ret_handle: *mut *mut c_void,
    secret: *const u8,
    mut secret_len: u32,
) -> i32 {
    if ret_handle.is_null() || (secret_len != 0 && secret.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    let mut kl = BcryptKeyLengthsStruct {
        dw_min_length: 0,
        dw_max_length: 0,
        dw_increment: 0,
    };
    let mut kl_size = size_of::<BcryptKeyLengthsStruct>() as u32;
    let block_size: u32;

    if alg.id == AlgId::Pbkdf2
        && unsafe {
            get_alg_property(
                alg,
                w!("KeyLengths"),
                (&mut kl as *mut BcryptKeyLengthsStruct).cast::<u8>(),
                kl_size,
                &mut kl_size,
            ) == STATUS_SUCCESS
        }
    {
        if secret_len > kl.dw_max_length / 8 || secret_len < kl.dw_min_length / 8 {
            return STATUS_INVALID_PARAMETER;
        }
        block_size = secret_len;
    } else {
        block_size = unsafe { get_block_size(alg) };
        if block_size == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        if unsafe {
            get_alg_property(
                alg,
                w!("KeyLengths"),
                (&mut kl as *mut BcryptKeyLengthsStruct).cast::<u8>(),
                kl_size,
                &mut kl_size,
            ) == STATUS_SUCCESS
        } {
            let max_bytes = kl.dw_max_length / 8;
            let min_bytes = kl.dw_min_length / 8;
            if secret_len > max_bytes {
                secret_len = max_bytes;
            } else if secret_len < min_bytes {
                return STATUS_INVALID_PARAMETER;
            } else if kl.dw_increment != 0
                && (secret_len.wrapping_mul(8).wrapping_sub(kl.dw_min_length)) % kl.dw_increment != 0
            {
                return STATUS_INVALID_PARAMETER;
            }
        }
    }

    let key = unsafe { key_symmetric_create(alg.id, alg.mode, block_size, secret, secret_len) };
    if key.is_null() {
        return STATUS_NO_MEMORY;
    }
    unsafe { *ret_handle = key.cast::<c_void>() };
    STATUS_SUCCESS
}

unsafe fn key_symmetric_encrypt_locked(
    key: *mut Key,
    input: *mut u8,
    input_len: u32,
    padding: *mut c_void,
    iv: *mut u8,
    iv_len: u32,
    output: *mut u8,
    output_len: u32,
    ret_len: *mut u32,
    flags: u32,
) -> i32 {
    if ret_len.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mode = unsafe { (*key).u.s.mode };
    if mode == ChainMode::Gcm {
        let auth_info = padding.cast::<BcryptAuthenticatedCipherModeInfo>();
        if auth_info.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        let info = unsafe { ptr::read_unaligned(auth_info) };
        if info.pb_nonce.is_null() || info.pb_tag.is_null() || info.cb_tag < 12 || info.cb_tag > 16
        {
            return STATUS_INVALID_PARAMETER;
        }
        let status = unsafe { key_symmetric_set_vector(key, info.pb_nonce, info.cb_nonce, true) };
        if status != STATUS_SUCCESS {
            return status;
        }
        unsafe { *ret_len = input_len };
        if (flags & BCRYPT_BLOCK_PADDING) != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        if !input.is_null() && output.is_null() {
            return STATUS_SUCCESS;
        }
        if output_len < input_len {
            return STATUS_BUFFER_TOO_SMALL;
        }
        let mut auth_params = KeySymmetricSetAuthDataParams {
            key,
            auth_data: info.pb_auth_data,
            len: info.cb_auth_data,
        };
        let status = unsafe {
            unix_abi::call(
                KeyFuncs::KeySymmetricSetAuthData,
                (&mut auth_params as *mut KeySymmetricSetAuthDataParams).cast::<c_void>(),
            )
        };
        if status != STATUS_SUCCESS {
            return status;
        }
        let mut enc_params = KeySymmetricEncryptParams {
            key,
            input,
            input_len,
            output,
            output_len,
        };
        let status = unsafe {
            unix_abi::call(
                KeyFuncs::KeySymmetricEncrypt,
                (&mut enc_params as *mut KeySymmetricEncryptParams).cast::<c_void>(),
            )
        };
        if status != STATUS_SUCCESS {
            return status;
        }
        let mut tag_params = KeySymmetricGetTagParams {
            key,
            tag: info.pb_tag,
            len: info.cb_tag,
        };
        return unsafe {
            unix_abi::call(
                KeyFuncs::KeySymmetricGetTag,
                (&mut tag_params as *mut KeySymmetricGetTagParams).cast::<c_void>(),
            )
        };
    }

    let block_size = unsafe { (*key).u.s.block_size };
    if block_size == 0 || !block_size.is_power_of_two() {
        return STATUS_INVALID_PARAMETER;
    }
    let out_needed = if (flags & BCRYPT_BLOCK_PADDING) != 0 {
        let Some(sum) = input_len.checked_add(block_size) else {
            return STATUS_INVALID_BUFFER_SIZE;
        };
        sum & !(block_size - 1)
    } else {
        if (input_len & (block_size - 1)) != 0 {
            return STATUS_INVALID_BUFFER_SIZE;
        }
        input_len
    };
    unsafe { *ret_len = out_needed };
    if output.is_null() {
        return STATUS_SUCCESS;
    }
    if output_len < out_needed {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if mode == ChainMode::Ecb && !iv.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut status = unsafe {
        key_symmetric_set_vector(key, iv, iv_len, (flags & BCRYPT_BLOCK_PADDING) != 0)
    };
    if status != STATUS_SUCCESS {
        return status;
    }

    let mut bytes_left = input_len;
    let mut enc_params = KeySymmetricEncryptParams {
        key,
        input,
        input_len: block_size,
        output,
        output_len: block_size,
    };
    while bytes_left >= block_size {
        status = unsafe {
            unix_abi::call(
                KeyFuncs::KeySymmetricEncrypt,
                (&mut enc_params as *mut KeySymmetricEncryptParams).cast::<c_void>(),
            )
        };
        if status != STATUS_SUCCESS {
            return status;
        }
        if mode == ChainMode::Ecb {
            status = unsafe { key_symmetric_set_vector(key, ptr::null(), 0, true) };
            if status != STATUS_SUCCESS {
                return status;
            }
        }
        bytes_left -= block_size;
        unsafe {
            enc_params.input = enc_params.input.add(block_size as usize);
            enc_params.output = enc_params.output.add(block_size as usize);
        }
    }

    if (flags & BCRYPT_BLOCK_PADDING) != 0 {
        let bs = block_size as usize;
        let rem = bytes_left as usize;
        let pad_val = (bs - rem) as u8;
        let mut stack_buf = [0u8; 64];
        let mut heap_buf: *mut u8 = ptr::null_mut();
        let buf = if bs <= stack_buf.len() {
            stack_buf.as_mut_ptr()
        } else {
            heap_buf = unsafe { sys::heap_alloc_zero(bs) };
            if heap_buf.is_null() {
                return STATUS_NO_MEMORY;
            }
            heap_buf
        };
        unsafe {
            if rem != 0 && !enc_params.input.is_null() {
                ptr::copy_nonoverlapping(enc_params.input, buf, rem);
            }
            let mut i = rem;
            while i < bs {
                *buf.add(i) = pad_val;
                i += 1;
            }
            enc_params.input = buf;
            status = unix_abi::call(
                KeyFuncs::KeySymmetricEncrypt,
                (&mut enc_params as *mut KeySymmetricEncryptParams).cast::<c_void>(),
            );
            secure_zero(buf, bs);
            if !heap_buf.is_null() {
                sys::heap_free(heap_buf.cast::<c_void>());
            }
        }
    }

    if status == STATUS_SUCCESS {
        let vec = unsafe { (*key).u.s.vector };
        let vlen = unsafe { (*key).u.s.vector_len };
        if !vec.is_null() && out_needed >= vlen {
            unsafe {
                ptr::copy_nonoverlapping(
                    output.add((out_needed - vlen) as usize),
                    vec,
                    vlen as usize,
                );
                if !iv.is_null() {
                    let copy_len = iv_len.min(vlen) as usize;
                    ptr::copy_nonoverlapping(vec, iv, copy_len);
                }
            }
        }
    }
    status
}

unsafe fn key_symmetric_decrypt_locked(
    key: *mut Key,
    input: *mut u8,
    input_len: u32,
    padding: *mut c_void,
    iv: *mut u8,
    iv_len: u32,
    output: *mut u8,
    output_len: u32,
    ret_len: *mut u32,
    flags: u32,
) -> i32 {
    if ret_len.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mode = unsafe { (*key).u.s.mode };
    if mode == ChainMode::Gcm {
        let auth_info = padding.cast::<BcryptAuthenticatedCipherModeInfo>();
        if auth_info.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        let info = unsafe { ptr::read_unaligned(auth_info) };
        if info.pb_nonce.is_null() || info.pb_tag.is_null() || info.cb_tag < 12 || info.cb_tag > 16
        {
            return STATUS_INVALID_PARAMETER;
        }
        let status = unsafe { key_symmetric_set_vector(key, info.pb_nonce, info.cb_nonce, true) };
        if status != STATUS_SUCCESS {
            return status;
        }
        unsafe { *ret_len = input_len };
        if (flags & BCRYPT_BLOCK_PADDING) != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        if output.is_null() {
            return STATUS_SUCCESS;
        }
        if output_len < input_len {
            return STATUS_BUFFER_TOO_SMALL;
        }
        let mut auth_params = KeySymmetricSetAuthDataParams {
            key,
            auth_data: info.pb_auth_data,
            len: info.cb_auth_data,
        };
        let status = unsafe {
            unix_abi::call(
                KeyFuncs::KeySymmetricSetAuthData,
                (&mut auth_params as *mut KeySymmetricSetAuthDataParams).cast::<c_void>(),
            )
        };
        if status != STATUS_SUCCESS {
            return status;
        }
        let mut dec_params = KeySymmetricDecryptParams {
            key,
            input,
            input_len,
            output,
            output_len,
        };
        let status = unsafe {
            unix_abi::call(
                KeyFuncs::KeySymmetricDecrypt,
                (&mut dec_params as *mut KeySymmetricDecryptParams).cast::<c_void>(),
            )
        };
        if status != STATUS_SUCCESS {
            return status;
        }
        let mut tag = [0u8; 16];
        let mut tag_params = KeySymmetricGetTagParams {
            key,
            tag: tag.as_mut_ptr(),
            len: tag.len() as u32,
        };
        let status = unsafe {
            unix_abi::call(
                KeyFuncs::KeySymmetricGetTag,
                (&mut tag_params as *mut KeySymmetricGetTagParams).cast::<c_void>(),
            )
        };
        if status != STATUS_SUCCESS {
            unsafe {
                secure_zero(output, input_len as usize);
                secure_zero(tag.as_mut_ptr(), tag.len());
            }
            return status;
        }
        let tag_ok = unsafe { ct_mem_eq(tag.as_ptr(), info.pb_tag, info.cb_tag as usize) };
        unsafe { secure_zero(tag.as_mut_ptr(), tag.len()) };
        if !tag_ok {
            unsafe { secure_zero(output, input_len as usize) };
            return STATUS_AUTH_TAG_MISMATCH;
        }
        return STATUS_SUCCESS;
    }

    let block_size = unsafe { (*key).u.s.block_size };
    if block_size == 0 || !block_size.is_power_of_two() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { *ret_len = input_len };
    if (input_len & (block_size - 1)) != 0 {
        return STATUS_INVALID_BUFFER_SIZE;
    }
    if output.is_null() {
        return STATUS_SUCCESS;
    }
    let mut bytes_left = input_len;
    if (flags & BCRYPT_BLOCK_PADDING) != 0 {
        if output_len.saturating_add(block_size) < input_len || input_len < block_size {
            return STATUS_BUFFER_TOO_SMALL;
        }
        bytes_left -= block_size;
    } else if output_len < input_len {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if mode == ChainMode::Ecb && !iv.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut status = unsafe {
        key_symmetric_set_vector(key, iv, iv_len, (flags & BCRYPT_BLOCK_PADDING) != 0)
    };
    if status != STATUS_SUCCESS {
        return status;
    }

    // Snapshot the trailing ciphertext block before decrypting so in-place CBC
    // (`input == output`) preserves the real next IV.
    let vlen = unsafe { (*key).u.s.vector_len };
    let has_vec = unsafe { !(*key).u.s.vector.is_null() };
    let mut last_ct_stack = [0u8; 64];
    let mut last_ct_heap: *mut u8 = ptr::null_mut();
    let last_ct_ptr = if has_vec && vlen != 0 && input_len >= vlen && !input.is_null() {
        let p = if (vlen as usize) <= last_ct_stack.len() {
            last_ct_stack.as_mut_ptr()
        } else {
            last_ct_heap = unsafe { sys::heap_alloc_zero(vlen as usize) };
            if last_ct_heap.is_null() {
                return STATUS_NO_MEMORY;
            }
            last_ct_heap
        };
        unsafe {
            ptr::copy_nonoverlapping(input.add((input_len - vlen) as usize), p, vlen as usize);
        }
        p
    } else {
        ptr::null_mut()
    };

    let mut written = 0usize;
    let mut dec_params = KeySymmetricDecryptParams {
        key,
        input,
        input_len: block_size,
        output,
        output_len: block_size,
    };
    while bytes_left >= block_size {
        status = unsafe {
            unix_abi::call(
                KeyFuncs::KeySymmetricDecrypt,
                (&mut dec_params as *mut KeySymmetricDecryptParams).cast::<c_void>(),
            )
        };
        if status != STATUS_SUCCESS {
            break;
        }
        written += block_size as usize;
        if mode == ChainMode::Ecb {
            status = unsafe { key_symmetric_set_vector(key, ptr::null(), 0, true) };
            if status != STATUS_SUCCESS {
                break;
            }
        }
        bytes_left -= block_size;
        unsafe {
            dec_params.input = dec_params.input.add(block_size as usize);
            dec_params.output = dec_params.output.add(block_size as usize);
        }
    }

    if status == STATUS_SUCCESS && (flags & BCRYPT_BLOCK_PADDING) != 0 {
        let bs = block_size as usize;
        let dst = dec_params.output;
        let mut stack_buf = [0u8; 64];
        let mut heap_buf: *mut u8 = ptr::null_mut();
        let buf = if bs <= stack_buf.len() {
            stack_buf.as_mut_ptr()
        } else {
            heap_buf = unsafe { sys::heap_alloc_zero(bs) };
            if heap_buf.is_null() {
                status = STATUS_NO_MEMORY;
                ptr::null_mut()
            } else {
                heap_buf
            }
        };
        if !buf.is_null() {
            dec_params.output = buf;
            status = unsafe {
                unix_abi::call(
                    KeyFuncs::KeySymmetricDecrypt,
                    (&mut dec_params as *mut KeySymmetricDecryptParams).cast::<c_void>(),
                )
            };
            if status == STATUS_SUCCESS {
                let pad = unsafe { *buf.add(bs - 1) as u32 };
                let mut valid_pad = pad >= 1 && pad <= block_size;
                if valid_pad {
                    let mut pad_diff = 0u8;
                    let mut pi = bs - (pad as usize);
                    while pi < bs {
                        pad_diff |= unsafe { ptr::read_volatile(buf.add(pi)) } ^ (pad as u8);
                        pi += 1;
                    }
                    valid_pad = pad_diff == 0;
                }
                if valid_pad {
                    let trimmed = input_len - pad;
                    if output_len < trimmed {
                        status = STATUS_BUFFER_TOO_SMALL;
                    } else {
                        unsafe {
                            *ret_len = trimmed;
                            ptr::copy_nonoverlapping(buf, dst, (block_size - pad) as usize);
                        }
                    }
                } else {
                    status = STATUS_UNSUCCESSFUL;
                }
            }
            unsafe {
                secure_zero(buf, bs);
                if !heap_buf.is_null() {
                    sys::heap_free(heap_buf.cast::<c_void>());
                }
            }
        }
    }

    if status != STATUS_SUCCESS {
        unsafe { secure_zero(output, written) };
    } else if !last_ct_ptr.is_null() {
        let vec = unsafe { (*key).u.s.vector };
        if !vec.is_null() {
            unsafe {
                ptr::copy_nonoverlapping(last_ct_ptr, vec, vlen as usize);
                if !iv.is_null() {
                    let copy_len = iv_len.min(vlen) as usize;
                    ptr::copy_nonoverlapping(vec, iv, copy_len);
                }
            }
        }
    }
    if !last_ct_ptr.is_null() {
        unsafe {
            secure_zero(last_ct_ptr, vlen as usize);
            if !last_ct_heap.is_null() {
                sys::heap_free(last_ct_heap.cast::<c_void>());
            }
        }
    }
    status
}

unsafe fn aes_wrap(
    secret: *const u8,
    secret_len: u32,
    plain: *const u8,
    plain_len: u32,
    cipher: *mut u8,
) -> i32 {
    if plain_len == 0 || (plain_len & 7) != 0 || plain_len.checked_add(8).is_none() {
        return STATUS_INVALID_PARAMETER;
    }
    let key = unsafe { key_symmetric_create(AlgId::Aes, ChainMode::Ecb, 16, secret, secret_len) };
    if key.is_null() {
        return STATUS_NO_MEMORY;
    }
    let n = plain_len / 8;
    let cipher_len = (plain_len + 8) as usize;
    let a = cipher;
    unsafe {
        ptr::write_bytes(a, 0xa6, 8);
        ptr::copy_nonoverlapping(plain, cipher.add(8), (n * 8) as usize);
    }
    let mut b = [0u8; 16];
    let mut out_len = 0u32;
    let mut j = 0u32;
    while j <= 5 {
        let mut r = unsafe { cipher.add(8) };
        let mut i = 1u32;
        while i <= n {
            let st = unsafe {
                ptr::copy_nonoverlapping(a, b.as_mut_ptr(), 8);
                ptr::copy_nonoverlapping(r, b.as_mut_ptr().add(8), 8);
                key_symmetric_encrypt_locked(
                    key,
                    b.as_mut_ptr(),
                    16,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    0,
                    b.as_mut_ptr(),
                    16,
                    &mut out_len,
                    0,
                )
            };
            if st != STATUS_SUCCESS {
                unsafe {
                    secure_zero(b.as_mut_ptr(), b.len());
                    secure_zero(cipher, cipher_len);
                    key_destroy(key);
                }
                return st;
            }
            unsafe {
                ptr::copy_nonoverlapping(b.as_ptr(), a, 8);
                let t = n * j + i;
                *a.add(7) ^= (t & 0xff) as u8;
                *a.add(6) ^= ((t >> 8) & 0xff) as u8;
                *a.add(5) ^= ((t >> 16) & 0xff) as u8;
                *a.add(4) ^= ((t >> 24) & 0xff) as u8;
                ptr::copy_nonoverlapping(b.as_ptr().add(8), r, 8);
                r = r.add(8);
            }
            i += 1;
        }
        j += 1;
    }
    unsafe {
        secure_zero(b.as_mut_ptr(), b.len());
        key_destroy(key);
    }
    STATUS_SUCCESS
}

unsafe fn aes_unwrap(
    secret: *const u8,
    secret_len: u32,
    cipher: *const u8,
    plain_len: u32,
    plain: *mut u8,
) -> i32 {
    if plain_len == 0 || (plain_len & 7) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let key = unsafe { key_symmetric_create(AlgId::Aes, ChainMode::Ecb, 16, secret, secret_len) };
    if key.is_null() {
        return STATUS_NO_MEMORY;
    }
    let n = plain_len / 8;
    let mut a = [0u8; 8];
    let mut b = [0u8; 16];
    let mut out_len = 0u32;
    unsafe {
        ptr::copy_nonoverlapping(cipher, a.as_mut_ptr(), 8);
        ptr::copy_nonoverlapping(cipher.add(8), plain, (n * 8) as usize);
    }
    let mut j = 6i32;
    while j > 0 {
        j -= 1;
        let mut i = n;
        while i >= 1 {
            let st = unsafe {
                let r = plain.add(((i - 1) * 8) as usize);
                ptr::copy_nonoverlapping(a.as_ptr(), b.as_mut_ptr(), 8);
                let t = n * (j as u32) + i;
                b[7] ^= (t & 0xff) as u8;
                b[6] ^= ((t >> 8) & 0xff) as u8;
                b[5] ^= ((t >> 16) & 0xff) as u8;
                b[4] ^= ((t >> 24) & 0xff) as u8;
                ptr::copy_nonoverlapping(r, b.as_mut_ptr().add(8), 8);
                key_symmetric_decrypt_locked(
                    key,
                    b.as_mut_ptr(),
                    16,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    0,
                    b.as_mut_ptr(),
                    16,
                    &mut out_len,
                    0,
                )
            };
            if st != STATUS_SUCCESS {
                unsafe {
                    secure_zero(a.as_mut_ptr(), a.len());
                    secure_zero(b.as_mut_ptr(), b.len());
                    secure_zero(plain, plain_len as usize);
                    key_destroy(key);
                }
                return st;
            }
            unsafe {
                let r = plain.add(((i - 1) * 8) as usize);
                ptr::copy_nonoverlapping(b.as_ptr(), a.as_mut_ptr(), 8);
                ptr::copy_nonoverlapping(b.as_ptr().add(8), r, 8);
            }
            i -= 1;
        }
    }
    unsafe {
        secure_zero(b.as_mut_ptr(), b.len());
        key_destroy(key);
    }
    let mut diff = 0u8;
    let mut k = 0usize;
    while k < 8 {
        diff |= a[k] ^ 0xa6;
        k += 1;
    }
    unsafe { secure_zero(a.as_mut_ptr(), a.len()) };
    if diff == 0 {
        STATUS_SUCCESS
    } else {
        unsafe { secure_zero(plain, plain_len as usize) };
        STATUS_UNSUCCESSFUL
    }
}

unsafe fn convert_legacy_rsaprivate_blob(
    alg: &Algorithm,
    input: *const u8,
    input_len: u32,
) -> Result<(*mut u8, u32), i32> {
    if alg.id != AlgId::Rsa {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let hdr_sz = size_of::<LegacyRsaPrivHeader>();
    if (input_len as usize) < hdr_sz {
        return Err(NTE_BAD_DATA);
    }
    let blob = unsafe { ptr::read_unaligned(input.cast::<LegacyRsaPrivHeader>()) };
    let bitlen = blob.rsapubkey.bitlen;
    let expected_body = (bitlen / 16).checked_mul(9).ok_or(NTE_BAD_DATA)?;
    let expected_total = (hdr_sz as u32).checked_add(expected_body).ok_or(NTE_BAD_DATA)?;
    if blob.header.b_type != PRIVATEKEYBLOB
        || blob.header.b_version != CUR_BLOB_VERSION
        || blob.header.ai_key_alg != CALG_RSA_KEYX
        || blob.rsapubkey.magic != BCRYPT_RSAPRIVATE_MAGIC
        || input_len != expected_total
    {
        return Err(NTE_BAD_DATA);
    }
    if (bitlen & 0xf) != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let rsa_hdr_sz = size_of::<BcryptRsaKeyBlob>();
    let cb_exp = size_of::<u32>() as u32;
    let cb_mod = bitlen / 8;
    let cb_p = bitlen / 16;
    let total = (rsa_hdr_sz as u32)
        .checked_add(cb_exp)
        .and_then(|v| v.checked_add(bitlen / 4))
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let conv = unsafe { sys::heap_alloc_zero(total as usize) };
    if conv.is_null() {
        return Err(STATUS_NO_MEMORY);
    }
    let rsa_hdr = BcryptRsaKeyBlob {
        magic: blob.rsapubkey.magic,
        bit_length: bitlen,
        cb_public_exp: cb_exp,
        cb_modulus: cb_mod,
        cb_prime1: cb_p,
        cb_prime2: cb_p,
    };
    unsafe {
        ptr::write_unaligned(conv.cast::<BcryptRsaKeyBlob>(), rsa_hdr);
        let exp_bytes = blob.rsapubkey.pubexp.to_le_bytes();
        let mut out_pos = rsa_hdr_sz;
        let mut i = 0usize;
        while i < cb_exp as usize {
            *conv.add(out_pos) = exp_bytes[cb_exp as usize - i - 1];
            out_pos += 1;
            i += 1;
        }
        let mut src_pos = hdr_sz;
        i = 0;
        while i < cb_mod as usize {
            *conv.add(out_pos) = *input.add(src_pos + cb_mod as usize - i - 1);
            out_pos += 1;
            i += 1;
        }
        src_pos += cb_mod as usize;
        i = 0;
        while i < cb_p as usize {
            *conv.add(out_pos) = *input.add(src_pos + cb_p as usize - i - 1);
            out_pos += 1;
            i += 1;
        }
        src_pos += cb_p as usize;
        i = 0;
        while i < cb_p as usize {
            *conv.add(out_pos) = *input.add(src_pos + cb_p as usize - i - 1);
            out_pos += 1;
            i += 1;
        }
    }
    Ok((conv, total))
}

unsafe fn ecc_params_for_alg(alg_id: AlgId, is_private: bool) -> Option<(u32, EccCurveId, u32)> {
    match (alg_id, is_private) {
        (AlgId::EcdhP256, false) => Some((256, EccCurveId::P256R1, BCRYPT_ECDH_PUBLIC_P256_MAGIC)),
        (AlgId::EcdhP384, false) => Some((384, EccCurveId::P384R1, BCRYPT_ECDH_PUBLIC_P384_MAGIC)),
        (AlgId::EcdhP521, false) => Some((521, EccCurveId::P521R1, BCRYPT_ECDH_PUBLIC_P521_MAGIC)),
        (AlgId::EcdsaP256, false) => Some((256, EccCurveId::P256R1, BCRYPT_ECDSA_PUBLIC_P256_MAGIC)),
        (AlgId::EcdsaP384, false) => Some((384, EccCurveId::P384R1, BCRYPT_ECDSA_PUBLIC_P384_MAGIC)),
        (AlgId::EcdsaP521, false) => Some((521, EccCurveId::P521R1, BCRYPT_ECDSA_PUBLIC_P521_MAGIC)),
        (AlgId::EcdhP256, true) => Some((256, EccCurveId::P256R1, BCRYPT_ECDH_PRIVATE_P256_MAGIC)),
        (AlgId::EcdhP384, true) => Some((384, EccCurveId::P384R1, BCRYPT_ECDH_PRIVATE_P384_MAGIC)),
        (AlgId::EcdhP521, true) => Some((521, EccCurveId::P521R1, BCRYPT_ECDH_PRIVATE_P521_MAGIC)),
        (AlgId::EcdsaP256, true) => Some((256, EccCurveId::P256R1, BCRYPT_ECDSA_PRIVATE_P256_MAGIC)),
        (AlgId::EcdsaP384, true) => Some((384, EccCurveId::P384R1, BCRYPT_ECDSA_PRIVATE_P384_MAGIC)),
        (AlgId::EcdsaP521, true) => Some((521, EccCurveId::P521R1, BCRYPT_ECDSA_PRIVATE_P521_MAGIC)),
        _ => None,
    }
}

unsafe fn import_asymmetric_unix(key: *mut Key, flags: u32, buf: *mut u8, len: u32) -> i32 {
    let mut params = KeyAsymmetricImportParams {
        key,
        flags,
        buf,
        len,
    };
    let status = unsafe {
        unix_abi::call(
            KeyFuncs::KeyAsymmetricImport,
            (&mut params as *mut KeyAsymmetricImportParams).cast::<c_void>(),
        )
    };
    if status != STATUS_SUCCESS {
        unsafe { key_destroy(key) };
    }
    status
}

unsafe fn key_import_pair(
    alg: &Algorithm,
    blob_type: *const u16,
    ret_key: *mut *mut c_void,
    input: *mut u8,
    input_len: u32,
) -> i32 {
    let mut key: *mut Key = ptr::null_mut();
    let status: i32;

    if unsafe { wcs_eq(blob_type, w!("ECCPUBLICBLOB")) || wcs_eq(blob_type, w!("ECCPRIVATEBLOB")) }
    {
        let is_priv = unsafe { wcs_eq(blob_type, w!("ECCPRIVATEBLOB")) };
        if (input_len as usize) < size_of::<BcryptEccKeyBlob>() {
            return STATUS_INVALID_PARAMETER;
        }
        let ecc = unsafe { ptr::read_unaligned(input.cast::<BcryptEccKeyBlob>()) };
        let Some((bitlen, curve, magic)) = (unsafe { ecc_params_for_alg(alg.id, is_priv) }) else {
            return STATUS_NOT_SUPPORTED;
        };
        let mult = if is_priv { 3u32 } else { 2u32 };
        let need = (size_of::<BcryptEccKeyBlob>() as u32).saturating_add(ecc.cb_key.saturating_mul(mult));
        if ecc.dw_magic != magic || ecc.cb_key != len_from_bitlen(bitlen) || input_len < need {
            return STATUS_INVALID_PARAMETER;
        }
        let st = unsafe { key_asymmetric_create(alg.id, curve, bitlen, &mut key) };
        if st != STATUS_SUCCESS {
            return st;
        }
        let flags = if is_priv { 0 } else { KEY_IMPORT_FLAG_PUBLIC };
        status = unsafe { import_asymmetric_unix(key, flags, input, input_len) };
    } else if unsafe { wcs_eq(blob_type, w!("RSAPUBLICBLOB")) } {
        if (input_len as usize) < size_of::<BcryptRsaKeyBlob>() {
            return STATUS_INVALID_PARAMETER;
        }
        let rsa = unsafe { ptr::read_unaligned(input.cast::<BcryptRsaKeyBlob>()) };
        if (alg.id != AlgId::Rsa && alg.id != AlgId::RsaSign) || rsa.magic != BCRYPT_RSAPUBLIC_MAGIC
        {
            return STATUS_NOT_SUPPORTED;
        }
        let Some(size) = (size_of::<BcryptRsaKeyBlob>() as u32)
            .checked_add(rsa.cb_public_exp)
            .and_then(|v| v.checked_add(rsa.cb_modulus))
        else {
            return NTE_BAD_DATA;
        };
        if size != input_len {
            return NTE_BAD_DATA;
        }
        let st = unsafe { key_asymmetric_create(alg.id, EccCurveId::None, rsa.bit_length, &mut key) };
        if st != STATUS_SUCCESS {
            return st;
        }
        status = unsafe { import_asymmetric_unix(key, KEY_IMPORT_FLAG_PUBLIC, input, input_len) };
    } else if unsafe {
        wcs_eq(blob_type, w!("RSAPRIVATEBLOB")) || wcs_eq(blob_type, w!("RSAFULLPRIVATEBLOB"))
    } {
        if (input_len as usize) < size_of::<BcryptRsaKeyBlob>() {
            return STATUS_INVALID_PARAMETER;
        }
        let rsa = unsafe { ptr::read_unaligned(input.cast::<BcryptRsaKeyBlob>()) };
        if alg.id != AlgId::Rsa
            || (rsa.magic != BCRYPT_RSAPRIVATE_MAGIC && rsa.magic != BCRYPT_RSAFULLPRIVATE_MAGIC)
        {
            return STATUS_NOT_SUPPORTED;
        }
        let st = unsafe { key_asymmetric_create(alg.id, EccCurveId::None, rsa.bit_length, &mut key) };
        if st != STATUS_SUCCESS {
            return st;
        }
        status = unsafe { import_asymmetric_unix(key, 0, input, input_len) };
    } else if unsafe { wcs_eq(blob_type, w!("CAPIPRIVATEBLOB")) } {
        let (conv, conv_len) = match unsafe { convert_legacy_rsaprivate_blob(alg, input, input_len) }
        {
            Ok(v) => v,
            Err(e) => return e,
        };
        let st = unsafe { key_import_pair(alg, w!("RSAPRIVATEBLOB"), ret_key, conv, conv_len) };
        unsafe {
            secure_zero(conv, conv_len as usize);
            sys::heap_free(conv.cast::<c_void>());
        }
        return st;
    } else if unsafe { wcs_eq(blob_type, w!("DSAPUBLICBLOB")) } {
        if (input_len as usize) < size_of::<BcryptDsaKeyBlob>() {
            return STATUS_INVALID_PARAMETER;
        }
        let dsa = unsafe { ptr::read_unaligned(input.cast::<BcryptDsaKeyBlob>()) };
        if alg.id != AlgId::Dsa || dsa.dw_magic != BCRYPT_DSA_PUBLIC_MAGIC {
            return STATUS_NOT_SUPPORTED;
        }
        let st = unsafe {
            key_asymmetric_create(alg.id, EccCurveId::None, dsa.cb_key.saturating_mul(8), &mut key)
        };
        if st != STATUS_SUCCESS {
            return st;
        }
        status = unsafe { import_asymmetric_unix(key, KEY_IMPORT_FLAG_PUBLIC, input, input_len) };
    } else if unsafe {
        wcs_eq(blob_type, w!("V2CAPIDSAPRIVATEBLOB"))
            || wcs_eq(blob_type, w!("V2CAPIDSAPUBLICBLOB"))
    } {
        let is_priv = unsafe { wcs_eq(blob_type, w!("V2CAPIDSAPRIVATEBLOB")) };
        if !is_priv && alg.id != AlgId::Dsa {
            return STATUS_NOT_SUPPORTED;
        }
        let hdr_sz = size_of::<PublicKeyStruc>();
        if (input_len as usize) < hdr_sz {
            return STATUS_INVALID_PARAMETER;
        }
        let hdr = unsafe { ptr::read_unaligned(input.cast::<PublicKeyStruc>()) };
        let expected_type = if is_priv { PRIVATEKEYBLOB } else { PUBLICKEYBLOB };
        if hdr.b_type != expected_type
            || hdr.b_version != 2
            || hdr.ai_key_alg != CALG_DSS_SIGN
        {
            return STATUS_NOT_SUPPORTED;
        }
        if alg.id != AlgId::Dsa {
            return STATUS_NOT_SUPPORTED;
        }
        let pub_sz = size_of::<DssPubKey>();
        if (input_len as usize) < hdr_sz + pub_sz {
            return STATUS_INVALID_PARAMETER;
        }
        let pubkey = unsafe { ptr::read_unaligned(input.add(hdr_sz).cast::<DssPubKey>()) };
        let expected_magic = if is_priv { MAGIC_DSS2 } else { MAGIC_DSS1 };
        if pubkey.magic != expected_magic {
            return STATUS_NOT_SUPPORTED;
        }
        let mult = if is_priv { 2u32 } else { 3u32 };
        let q_len = if is_priv { 40u32 } else { 20u32 };
        let Some(need) = ((hdr_sz + pub_sz + size_of::<DssSeed>()) as u32)
            .checked_add(q_len)
            .and_then(|v| v.checked_add(len_from_bitlen(pubkey.bitlen).saturating_mul(mult)))
        else {
            return STATUS_INVALID_PARAMETER;
        };
        if input_len < need {
            return STATUS_INVALID_PARAMETER;
        }
        let st =
            unsafe { key_asymmetric_create(alg.id, EccCurveId::None, pubkey.bitlen, &mut key) };
        if st != STATUS_SUCCESS {
            return st;
        }
        unsafe { (*key).u.a.flags |= KEY_FLAG_LEGACY_DSA_V2 };
        let flags = if is_priv { 0 } else { KEY_IMPORT_FLAG_PUBLIC };
        status = unsafe { import_asymmetric_unix(key, flags, input, input_len) };
    } else if unsafe {
        wcs_eq(blob_type, w!("DHPRIVATEBLOB")) || wcs_eq(blob_type, w!("DHPUBLICBLOB"))
    } {
        let is_priv = unsafe { wcs_eq(blob_type, w!("DHPRIVATEBLOB")) };
        if (input_len as usize) < size_of::<BcryptDhKeyBlob>() {
            return STATUS_INVALID_PARAMETER;
        }
        let dh = unsafe { ptr::read_unaligned(input.cast::<BcryptDhKeyBlob>()) };
        let mult = if is_priv { 4u32 } else { 3u32 };
        let Some(need) = (size_of::<BcryptDhKeyBlob>() as u32)
            .checked_add(dh.cb_key.saturating_mul(mult))
        else {
            return STATUS_INVALID_PARAMETER;
        };
        if input_len != need {
            return STATUS_INVALID_PARAMETER;
        }
        let expected_magic = if is_priv {
            BCRYPT_DH_PRIVATE_MAGIC
        } else {
            BCRYPT_DH_PUBLIC_MAGIC
        };
        if alg.id != AlgId::Dh || dh.dw_magic != expected_magic {
            return STATUS_NOT_SUPPORTED;
        }
        let st = unsafe {
            key_asymmetric_create(alg.id, EccCurveId::None, dh.cb_key.saturating_mul(8), &mut key)
        };
        if st != STATUS_SUCCESS {
            return st;
        }
        let flags = if is_priv { 0 } else { KEY_IMPORT_FLAG_PUBLIC };
        status = unsafe { import_asymmetric_unix(key, flags, input, input_len) };
    } else {
        return STATUS_NOT_SUPPORTED;
    }

    if status == STATUS_SUCCESS {
        unsafe {
            (*key).u.a.flags |= KEY_FLAG_FINALIZED;
            *ret_key = key.cast::<c_void>();
        }
    }
    status
}

unsafe fn key_duplicate(key_orig: *mut Key, ret_key: *mut *mut Key) -> i32 {
    let key_copy = unsafe { sys::heap_alloc_zero(size_of::<Key>()) }.cast::<Key>();
    if key_copy.is_null() {
        return STATUS_NO_MEMORY;
    }
    unsafe {
        (*key_copy).hdr = (*key_orig).hdr;
        (*key_copy).alg_id = (*key_orig).alg_id;
    }
    if unsafe { is_symmetric_key(&*key_orig) } {
        let slen = unsafe { (*key_orig).u.s.secret_len };
        let buf = if slen != 0 {
            let p = unsafe { alloc_copy((*key_orig).u.s.secret, slen) };
            if p.is_null() {
                unsafe { sys::heap_free(key_copy.cast::<c_void>()) };
                return STATUS_NO_MEMORY;
            }
            p
        } else {
            ptr::null_mut()
        };
        unsafe {
            (*key_copy).u.s.mode = (*key_orig).u.s.mode;
            (*key_copy).u.s.block_size = (*key_orig).u.s.block_size;
            (*key_copy).u.s.secret = buf;
            (*key_copy).u.s.secret_len = slen;
            sys::cs_init(&mut (*key_copy).u.s.cs);
            *ret_key = key_copy;
        }
        return STATUS_SUCCESS;
    }
    unsafe {
        (*key_copy).u.a.bitlen = (*key_orig).u.a.bitlen;
        (*key_copy).u.a.curve_id = (*key_orig).u.a.curve_id;
        (*key_copy).u.a.flags = (*key_orig).u.a.flags;
        (*key_copy).u.a.dss_seed = (*key_orig).u.a.dss_seed;
    }
    let mut params = KeyAsymmetricDuplicateParams {
        key_orig,
        key_copy,
    };
    let status = unsafe {
        unix_abi::call(
            KeyFuncs::KeyAsymmetricDuplicate,
            (&mut params as *mut KeyAsymmetricDuplicateParams).cast::<c_void>(),
        )
    };
    if status == STATUS_SUCCESS {
        unsafe { *ret_key = key_copy };
    } else {
        unsafe { sys::heap_free(key_copy.cast::<c_void>()) };
    }
    status
}

unsafe fn get_hash_alg_from_buffer(buf: &BcryptBuffer, hmac: bool) -> *mut Algorithm {
    if buf.pv_buffer.is_null() || buf.cb_buffer < 2 {
        return ptr::null_mut();
    }
    let s = buf.pv_buffer.cast::<u16>();
    let handle = if unsafe { wcs_eq(s, w!("SHA1")) } {
        if hmac {
            BCRYPT_HMAC_SHA1_ALG_HANDLE
        } else {
            BCRYPT_SHA1_ALG_HANDLE
        }
    } else if unsafe { wcs_eq(s, w!("SHA256")) } {
        if hmac {
            BCRYPT_HMAC_SHA256_ALG_HANDLE
        } else {
            BCRYPT_SHA256_ALG_HANDLE
        }
    } else if unsafe { wcs_eq(s, w!("SHA384")) } {
        if hmac {
            BCRYPT_HMAC_SHA384_ALG_HANDLE
        } else {
            BCRYPT_SHA384_ALG_HANDLE
        }
    } else if unsafe { wcs_eq(s, w!("SHA512")) } {
        if hmac {
            BCRYPT_HMAC_SHA512_ALG_HANDLE
        } else {
            BCRYPT_SHA512_ALG_HANDLE
        }
    } else {
        return ptr::null_mut();
    };
    unsafe { get_alg_object(handle) }
}

// --- Entrypoint & Wine unimplemented stub target ---

#[cfg(all(target_os = "windows", not(test)))]
#[unsafe(no_mangle)]
extern "system" fn _DllMainCRTStartup(
    hinst: *mut c_void,
    reason: u32,
    reserved: *mut c_void,
) -> i32 {
    match reason {
        DLL_PROCESS_ATTACH => unsafe {
            let _ = sys::DisableThreadLibraryCalls(hinst);
            unix_abi::init(hinst);
        },
        DLL_PROCESS_DETACH => {
            if reserved.is_null() {
                unsafe { unix_abi::detach() };
            }
        }
        _ => {}
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn bcrypt_stub_not_impl() -> i32 {
    STATUS_NOT_IMPLEMENTED
}

// --- Context & provider stubs ---

#[unsafe(no_mangle)]
pub extern "system" fn BCryptAddContextFunction(
    _table: u32,
    _ctx: *const u16,
    _iface: u32,
    _func: *const u16,
    _pos: u32,
) -> i32 {
    STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn BCryptAddContextFunctionProvider(
    _table: u32,
    _ctx: *const u16,
    _iface: u32,
    _func: *const u16,
    _provider: *const u16,
    _pos: u32,
) -> i32 {
    STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn BCryptRemoveContextFunction(
    _table: u32,
    _ctx: *const u16,
    _iface: u32,
    _func: *const u16,
) -> i32 {
    STATUS_NOT_IMPLEMENTED
}

#[unsafe(no_mangle)]
pub extern "system" fn BCryptRemoveContextFunctionProvider(
    _table: u32,
    _ctx: *const u16,
    _iface: u32,
    _func: *const u16,
    _provider: *const u16,
) -> i32 {
    STATUS_NOT_IMPLEMENTED
}

#[unsafe(no_mangle)]
pub extern "system" fn BCryptEnumContextFunctions(
    _table: u32,
    _ctx: *const u16,
    _iface: u32,
    _buflen: *mut u32,
    _buffer: *mut *mut c_void,
) -> i32 {
    STATUS_NOT_IMPLEMENTED
}

#[unsafe(no_mangle)]
pub extern "system" fn BCryptRegisterProvider(
    _provider: *const u16,
    _flags: u32,
    _reg: *mut c_void,
) -> i32 {
    STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn BCryptUnregisterProvider(_provider: *const u16) -> i32 {
    STATUS_NOT_IMPLEMENTED
}

/// # Safety
/// `buffer` must have been returned by this DLL (e.g. `BCryptEnumAlgorithms`) or be null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptFreeBuffer(buffer: *mut c_void) {
    unsafe { sys::heap_free(buffer) };
}

/// # Safety
/// `enabled` must be a valid writable pointer when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptGetFipsAlgorithmMode(enabled: *mut u8) -> i32 {
    if enabled.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe { *enabled = 0 };
    STATUS_SUCCESS
}

// --- Provider / property / enum / RNG exports ---

/// # Safety
/// `ret_count` and `ret_list` must be valid writable pointers when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptEnumAlgorithms(
    op_type: u32,
    ret_count: *mut u32,
    ret_list: *mut *mut BcryptAlgorithmIdentifier,
    _flags: u32,
) -> i32 {
    const SUPPORTED: u32 = BCRYPT_CIPHER_OPERATION
        | BCRYPT_HASH_OPERATION
        | BCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION
        | BCRYPT_SECRET_AGREEMENT_OPERATION
        | BCRYPT_SIGNATURE_OPERATION
        | BCRYPT_RNG_OPERATION
        | BCRYPT_KEY_DERIVATION_OPERATION;
    if ret_count.is_null() || ret_list.is_null() || (op_type & !SUPPORTED) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut count = 0usize;
    let mut i = 0usize;
    while i < BUILTIN_ALGORITHMS.len() {
        if match_operation_type(op_type, BUILTIN_ALGORITHMS[i].class) {
            count += 1;
        }
        i += 1;
    }
    let bytes = count * size_of::<BcryptAlgorithmIdentifier>();
    let list = unsafe { sys::heap_alloc_zero(bytes) }.cast::<BcryptAlgorithmIdentifier>();
    if count != 0 && list.is_null() {
        return STATUS_NO_MEMORY;
    }
    let mut j = 0usize;
    i = 0;
    while i < BUILTIN_ALGORITHMS.len() {
        let info = &BUILTIN_ALGORITHMS[i];
        if match_operation_type(op_type, info.class) {
            unsafe {
                ptr::write(
                    list.add(j),
                    BcryptAlgorithmIdentifier {
                        psz_name: info.name as *mut u16,
                        dw_class: info.class,
                        dw_flags: 0,
                    },
                );
            }
            j += 1;
        }
        i += 1;
    }
    unsafe {
        *ret_count = count as u32;
        *ret_list = list;
    }
    STATUS_SUCCESS
}

/// # Safety
/// Pointer parameters must be valid NUL-terminated UTF-16 strings / writable handle when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptOpenAlgorithmProvider(
    handle: *mut *mut c_void,
    id: *const u16,
    implementation: *const u16,
    flags: u32,
) -> i32 {
    const SUPPORTED: u32 = BCRYPT_ALG_HANDLE_HMAC_FLAG | BCRYPT_HASH_REUSABLE_FLAG;
    if handle.is_null() || id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if (flags & !SUPPORTED) != 0 {
        return STATUS_NOT_IMPLEMENTED;
    }
    let mut found = None;
    let mut i = 0usize;
    while i < BUILTIN_ALGORITHMS.len() {
        if unsafe { wcs_eq(id, BUILTIN_ALGORITHMS[i].name) } {
            found = AlgId::from_index(i);
            break;
        }
        i += 1;
    }
    let Some(alg_id) = found else {
        return STATUS_NOT_IMPLEMENTED;
    };
    if !implementation.is_null()
        && unsafe { !wcs_eq(implementation, w!("Microsoft Primitive Provider")) }
    {
        return STATUS_NOT_IMPLEMENTED;
    }
    let alg = unsafe { sys::heap_alloc_zero(size_of::<Algorithm>()) }.cast::<Algorithm>();
    if alg.is_null() {
        return STATUS_NO_MEMORY;
    }
    unsafe {
        (*alg).hdr.magic = MAGIC_ALG;
        (*alg).id = alg_id;
        (*alg).mode = ChainMode::Cbc;
        (*alg).flags = flags;
        (*alg).curve_id = EccCurveId::None;
        *handle = alg.cast::<c_void>();
    }
    STATUS_SUCCESS
}

/// # Safety
/// `handle` must be a handle returned by `BCryptOpenAlgorithmProvider` (pseudo-handles rejected).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptCloseAlgorithmProvider(
    handle: *mut c_void,
    _flags: u32,
) -> i32 {
    if handle.is_null() || is_alg_pseudo_handle(handle) {
        return STATUS_INVALID_HANDLE;
    }
    let alg = handle.cast::<Algorithm>();
    if unsafe { (*alg).hdr.magic } != MAGIC_ALG {
        return STATUS_INVALID_HANDLE;
    }
    unsafe { destroy_object(&mut (*alg).hdr) };
    STATUS_SUCCESS
}

/// # Safety
/// `buffer` must be valid for writing `count` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptGenRandom(
    handle: *mut c_void,
    buffer: *mut u8,
    count: u32,
    flags: u32,
) -> i32 {
    let alg = unsafe { get_alg_object(handle) };
    if handle.is_null() {
        if (flags & BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 {
            return STATUS_INVALID_HANDLE;
        }
    } else if is_alg_pseudo_handle(handle) && handle != BCRYPT_RNG_ALG_HANDLE {
        if pseudo_handle_index(handle).is_none() {
            return STATUS_INVALID_HANDLE;
        }
        return STATUS_NOT_IMPLEMENTED;
    } else if alg.is_null() || unsafe { (*alg).id } != AlgId::Rng {
        return STATUS_INVALID_HANDLE;
    }
    if buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if count == 0 {
        return STATUS_SUCCESS;
    }
    if (!alg.is_null() || (flags & BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        && unsafe { sys::rng_fill(buffer, count) }
    {
        return STATUS_SUCCESS;
    }
    STATUS_NOT_IMPLEMENTED
}

/// # Safety
/// `handle`, `prop`, `buffer`, and `res` must obey Win32 `BCryptGetProperty` pointer rules.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptGetProperty(
    handle: *mut c_void,
    prop: *const u16,
    buffer: *mut u8,
    count: u32,
    res: *mut u32,
    _flags: u32,
) -> i32 {
    let obj = unsafe { get_object(handle, 0) };
    if obj.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if prop.is_null() || res.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    match unsafe { (*obj).magic } {
        MAGIC_ALG => unsafe { get_alg_property(&*obj.cast::<Algorithm>(), prop, buffer, count, res) },
        MAGIC_KEY => unsafe { get_key_property(obj.cast::<Key>(), prop, buffer, count, res) },
        MAGIC_HASH => unsafe {
            generic_alg_property((*obj.cast::<HashObj>()).alg_id, prop, buffer, count, res)
        },
        _ => STATUS_INVALID_HANDLE,
    }
}

/// # Safety
/// `handle`, `prop`, and `value` must obey Win32 `BCryptSetProperty` pointer rules.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptSetProperty(
    handle: *mut c_void,
    prop: *const u16,
    value: *mut u8,
    size: u32,
    _flags: u32,
) -> i32 {
    if handle.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if is_alg_pseudo_handle(handle) {
        return if pseudo_handle_index(handle).is_some() {
            STATUS_ACCESS_DENIED
        } else {
            STATUS_INVALID_HANDLE
        };
    }
    if prop.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let obj = unsafe { get_object(handle, 0) };
    if obj.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    match unsafe { (*obj).magic } {
        MAGIC_ALG => unsafe { set_alg_property(&mut *obj.cast::<Algorithm>(), prop, value, size) },
        MAGIC_KEY => unsafe { set_key_property(obj.cast::<Key>(), prop, value, size) },
        _ => STATUS_INVALID_HANDLE,
    }
}

// --- Pure-Rust hash / HMAC / KDF exports ---

/// # Safety
/// Pointer parameters must obey Win32 `BCryptCreateHash` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptCreateHash(
    handle: *mut c_void,
    ret_handle: *mut *mut c_void,
    _object: *mut u8,
    _object_len: u32,
    secret: *mut u8,
    secret_len: u32,
    flags: u32,
) -> i32 {
    if (flags & !BCRYPT_HASH_REUSABLE_FLAG) != 0 {
        return STATUS_NOT_IMPLEMENTED;
    }
    let alg = unsafe { get_alg_object(handle) };
    if alg.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if ret_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let alg_id = unsafe { (*alg).id };
    let Some(hash_alg) = HashAlg::from_alg_id(alg_id) else {
        return STATUS_NOT_IMPLEMENTED;
    };
    let Some(secret_slice) = (unsafe { opt_slice(secret, secret_len) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let obj = unsafe { sys::heap_alloc_zero(size_of::<HashObj>()) }.cast::<HashObj>();
    if obj.is_null() {
        return STATUS_NO_MEMORY;
    }
    let alg_flags = unsafe { (*alg).flags };
    let is_hmac = (alg_flags & BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0;
    let is_reusable =
        (alg_flags & BCRYPT_HASH_REUSABLE_FLAG) != 0 || (flags & BCRYPT_HASH_REUSABLE_FLAG) != 0;
    unsafe {
        ptr::write(
            obj,
            HashObj {
                hdr: Object { magic: MAGIC_HASH },
                alg_id,
                ctx: HashContext::new(hash_alg, is_hmac, is_reusable, secret_slice),
            },
        );
        *ret_handle = obj.cast::<c_void>();
    }
    STATUS_SUCCESS
}

/// # Safety
/// `handle` must be a valid hash object; `handle_copy` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptDuplicateHash(
    handle: *mut c_void,
    handle_copy: *mut *mut c_void,
    _object: *mut u8,
    _object_len: u32,
    _flags: u32,
) -> i32 {
    let orig = unsafe { get_hash_object(handle) };
    if orig.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if handle_copy.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let copy = unsafe { sys::heap_alloc_zero(size_of::<HashObj>()) }.cast::<HashObj>();
    if copy.is_null() {
        return STATUS_NO_MEMORY;
    }
    unsafe {
        ptr::copy_nonoverlapping(orig, copy, 1);
        *handle_copy = copy.cast::<c_void>();
    }
    STATUS_SUCCESS
}

/// # Safety
/// `handle` must be a valid hash object allocated by `BCryptCreateHash`/`BCryptDuplicateHash`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptDestroyHash(handle: *mut c_void) -> i32 {
    let hash_obj = unsafe { get_hash_object(handle) };
    if hash_obj.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        secure_zero(hash_obj.cast::<u8>(), size_of::<HashObj>());
        sys::heap_free(hash_obj.cast::<c_void>());
    }
    STATUS_SUCCESS
}

/// # Safety
/// `input` must be readable for `size` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptHashData(
    handle: *mut c_void,
    input: *mut u8,
    size: u32,
    _flags: u32,
) -> i32 {
    let hash_obj = unsafe { get_hash_object(handle) };
    if hash_obj.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if input.is_null() || size == 0 {
        return STATUS_SUCCESS;
    }
    let data = unsafe { core::slice::from_raw_parts(input, size as usize) };
    unsafe { (*hash_obj).ctx.update(data) };
    STATUS_SUCCESS
}

/// # Safety
/// `output` must be writable for `size` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptFinishHash(
    handle: *mut c_void,
    output: *mut u8,
    size: u32,
    _flags: u32,
) -> i32 {
    let hash_obj = unsafe { get_hash_object(handle) };
    if hash_obj.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    let dlen = unsafe { (*hash_obj).ctx.digest_len() };
    if output.is_null() || (size as usize) != dlen {
        return STATUS_INVALID_PARAMETER;
    }
    let out = unsafe { core::slice::from_raw_parts_mut(output, dlen) };
    unsafe { (*hash_obj).ctx.finalize(out) };
    STATUS_SUCCESS
}

/// # Safety
/// Pointer parameters must obey Win32 `BCryptHash` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptHash(
    handle: *mut c_void,
    secret: *mut u8,
    secret_len: u32,
    input: *mut u8,
    input_len: u32,
    output: *mut u8,
    output_len: u32,
) -> i32 {
    let alg = unsafe { get_alg_object(handle) };
    if alg.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    let alg_id = unsafe { (*alg).id };
    let expected = alg_info(alg_id).hash_length;
    if output.is_null() || expected == 0 || output_len != expected {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(hash_alg) = HashAlg::from_alg_id(alg_id) else {
        return STATUS_NOT_IMPLEMENTED;
    };
    let Some(secret_slice) = (unsafe { opt_slice(secret, secret_len) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(input_slice) = (unsafe { opt_slice(input, input_len) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let out = unsafe { core::slice::from_raw_parts_mut(output, output_len as usize) };
    let is_hmac = (unsafe { (*alg).flags } & BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0;
    hash::hash_single(hash_alg, is_hmac, secret_slice, input_slice, out);
    STATUS_SUCCESS
}

/// # Safety
/// `key` must be writable for `keylen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptDeriveKeyCapi(
    handle: *mut c_void,
    halg: *mut c_void,
    key: *mut u8,
    keylen: u32,
    _flags: u32,
) -> i32 {
    let hash_obj = unsafe { get_hash_object(handle) };
    if hash_obj.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    let hlen = unsafe { (*hash_obj).ctx.digest_len() };
    if key.is_null() || keylen == 0 || (keylen as usize) > hlen * 2 {
        return STATUS_INVALID_PARAMETER;
    }
    if !halg.is_null() {
        return STATUS_NOT_IMPLEMENTED;
    }
    let mut buf = [0u8; MAX_HASH_OUTPUT_BYTES * 2];
    if let Some(s) = buf.get_mut(..hlen) {
        unsafe { (*hash_obj).ctx.finalize(s) };
    }
    if hlen < keylen as usize {
        let mut pad1 = [0u8; HMAC_PAD_LEN];
        let mut pad2 = [0u8; HMAC_PAD_LEN];
        let mut i = 0usize;
        while i < HMAC_PAD_LEN {
            let b = if i < hlen {
                buf.get(i).copied().unwrap_or(0)
            } else {
                0
            };
            pad1[i] = 0x36 ^ b;
            pad2[i] = 0x5c ^ b;
            i += 1;
        }
        unsafe {
            (*hash_obj).ctx.reset();
            (*hash_obj).ctx.update(&pad1);
            if let Some(s) = buf.get_mut(..hlen) {
                (*hash_obj).ctx.finalize(s);
            }
            (*hash_obj).ctx.reset();
            (*hash_obj).ctx.update(&pad2);
            if let Some(s) = buf.get_mut(hlen..hlen * 2) {
                (*hash_obj).ctx.finalize(s);
            }
            secure_zero(pad1.as_mut_ptr(), pad1.len());
            secure_zero(pad2.as_mut_ptr(), pad2.len());
        }
    }
    unsafe { ptr::copy_nonoverlapping(buf.as_ptr(), key, keylen as usize) };
    unsafe { secure_zero(buf.as_mut_ptr(), buf.len()) };
    STATUS_SUCCESS
}

/// # Safety
/// Pointer parameters must obey Win32 `BCryptDeriveKeyPBKDF2` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptDeriveKeyPBKDF2(
    handle: *mut c_void,
    pwd: *mut u8,
    pwd_len: u32,
    salt: *mut u8,
    salt_len: u32,
    iterations: u64,
    dk: *mut u8,
    dk_len: u32,
    _flags: u32,
) -> i32 {
    let alg = unsafe { get_alg_object(handle) };
    if alg.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    let Some(hash_alg) = HashAlg::from_alg_id(unsafe { (*alg).id }) else {
        return STATUS_NOT_IMPLEMENTED;
    };
    if dk.is_null() || dk_len == 0 || iterations == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(pwd_slice) = (unsafe { opt_slice(pwd, pwd_len) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(salt_slice) = (unsafe { opt_slice(salt, salt_len) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let out = unsafe { core::slice::from_raw_parts_mut(dk, dk_len as usize) };
    if hash::pbkdf2(hash_alg, pwd_slice, salt_slice, iterations, out) {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

// --- Symmetric & asymmetric cipher/key exports (routed to bcrypt.so) ---

/// # Safety
/// Pointer parameters must obey Win32 `BCryptGenerateSymmetricKey` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptGenerateSymmetricKey(
    handle: *mut c_void,
    ret_handle: *mut *mut c_void,
    _object: *mut u8,
    _object_len: u32,
    secret: *mut u8,
    secret_len: u32,
    _flags: u32,
) -> i32 {
    if !unix_abi::is_available() {
        return STATUS_NOT_IMPLEMENTED;
    }
    let alg = unsafe { get_alg_object(handle) };
    if alg.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    unsafe { key_symmetric_generate(&*alg, ret_handle, secret, secret_len) }
}

/// # Safety
/// `ret_handle` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptGenerateKeyPair(
    handle: *mut c_void,
    ret_handle: *mut *mut c_void,
    key_len: u32,
    _flags: u32,
) -> i32 {
    let alg = unsafe { get_alg_object(handle) };
    if alg.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if ret_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut key: *mut Key = ptr::null_mut();
    let status = unsafe { key_asymmetric_create((*alg).id, (*alg).curve_id, key_len, &mut key) };
    if status == STATUS_SUCCESS {
        unsafe { *ret_handle = key.cast::<c_void>() };
    }
    status
}

/// # Safety
/// `handle` must be a valid unfinalized key pair handle.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptFinalizeKeyPair(handle: *mut c_void, _flags: u32) -> i32 {
    let key = unsafe { get_key_object(handle) };
    if key.is_null()
        || unsafe { is_symmetric_key(&*key) || ((*key).u.a.flags & KEY_FLAG_FINALIZED) != 0 }
    {
        return STATUS_INVALID_HANDLE;
    }
    let status = unsafe { unix_abi::call(KeyFuncs::KeyAsymmetricGenerate, key.cast::<c_void>()) };
    if status == STATUS_SUCCESS {
        unsafe { (*key).u.a.flags |= KEY_FLAG_FINALIZED };
    }
    status
}

/// # Safety
/// Pointer parameters must obey Win32 `BCryptImportKey` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptImportKey(
    handle: *mut c_void,
    decrypt_key_handle: *mut c_void,
    blob_type: *const u16,
    ret_handle: *mut *mut c_void,
    _object: *mut u8,
    _object_len: u32,
    input: *mut u8,
    input_len: u32,
    _flags: u32,
) -> i32 {
    let alg = unsafe { get_alg_object(handle) };
    if alg.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if ret_handle.is_null() || blob_type.is_null() || input.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let decrypt_key = if !decrypt_key_handle.is_null() {
        let dk = unsafe { get_key_object(decrypt_key_handle) };
        if dk.is_null() {
            return STATUS_INVALID_HANDLE;
        }
        dk
    } else {
        ptr::null_mut()
    };
    if !decrypt_key.is_null() && unsafe { !wcs_eq(blob_type, w!("Rfc3565KeyWrapBlob")) } {
        return STATUS_NOT_IMPLEMENTED;
    }
    if unsafe { wcs_eq(blob_type, w!("KeyDataBlob")) } {
        let hdr_sz = size_of::<BcryptKeyDataBlobHeader>();
        if (input_len as usize) < hdr_sz {
            return STATUS_BUFFER_TOO_SMALL;
        }
        let hdr = unsafe { ptr::read_unaligned(input.cast::<BcryptKeyDataBlobHeader>()) };
        if hdr.dw_magic != BCRYPT_KEY_DATA_BLOB_MAGIC
            || hdr.dw_version != BCRYPT_KEY_DATA_BLOB_VERSION1
        {
            return STATUS_INVALID_PARAMETER;
        }
        let Some(end) = (hdr_sz as u32).checked_add(hdr.cb_key_data) else {
            return STATUS_INVALID_PARAMETER;
        };
        if end > input_len {
            return STATUS_INVALID_PARAMETER;
        }
        return unsafe {
            key_symmetric_generate(&*alg, ret_handle, input.add(hdr_sz), hdr.cb_key_data)
        };
    }
    if unsafe { wcs_eq(blob_type, w!("OpaqueKeyBlob")) } {
        if (input_len as usize) < size_of::<u32>() {
            return STATUS_BUFFER_TOO_SMALL;
        }
        let len = unsafe { ptr::read_unaligned(input.cast::<u32>()) };
        let Some(end) = (size_of::<u32>() as u32).checked_add(len) else {
            return STATUS_INVALID_PARAMETER;
        };
        if end > input_len {
            return STATUS_INVALID_PARAMETER;
        }
        return unsafe {
            key_symmetric_generate(&*alg, ret_handle, input.add(size_of::<u32>()), len)
        };
    }
    if unsafe { wcs_eq(blob_type, w!("Rfc3565KeyWrapBlob")) } {
        if decrypt_key.is_null() || unsafe { !is_symmetric_key(&*decrypt_key) } || input_len < 8 {
            return STATUS_INVALID_PARAMETER;
        }
        let len = input_len - 8;
        if len < BLOCK_LENGTH_AES || (len & (BLOCK_LENGTH_AES - 1)) != 0 || len > 32 {
            return STATUS_INVALID_PARAMETER;
        }
        let mut output = [0u8; 32];
        let status = unsafe {
            aes_unwrap(
                (*decrypt_key).u.s.secret,
                (*decrypt_key).u.s.secret_len,
                input,
                len,
                output.as_mut_ptr(),
            )
        };
        if status != STATUS_SUCCESS {
            unsafe { secure_zero(output.as_mut_ptr(), output.len()) };
            return status;
        }
        let st = unsafe { key_symmetric_generate(&*alg, ret_handle, output.as_ptr(), len) };
        unsafe { secure_zero(output.as_mut_ptr(), output.len()) };
        return st;
    }
    STATUS_NOT_IMPLEMENTED
}

/// # Safety
/// Pointer parameters must obey Win32 `BCryptExportKey` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptExportKey(
    export_key_handle: *mut c_void,
    encrypt_key_handle: *mut c_void,
    blob_type: *const u16,
    output: *mut u8,
    output_len: u32,
    size: *mut u32,
    _flags: u32,
) -> i32 {
    let key = unsafe { get_key_object(export_key_handle) };
    if key.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if blob_type.is_null() || size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let encrypt_key = if !encrypt_key_handle.is_null() {
        let ek = unsafe { get_key_object(encrypt_key_handle) };
        if ek.is_null() {
            return STATUS_INVALID_HANDLE;
        }
        ek
    } else {
        ptr::null_mut()
    };
    if !encrypt_key.is_null() && unsafe { !wcs_eq(blob_type, w!("Rfc3565KeyWrapBlob")) } {
        return STATUS_NOT_IMPLEMENTED;
    }

    if unsafe { wcs_eq(blob_type, w!("KeyDataBlob")) } {
        if unsafe { !is_symmetric_key(&*key) } {
            return STATUS_NOT_SUPPORTED;
        }
        let slen = unsafe { (*key).u.s.secret_len };
        let req = (size_of::<BcryptKeyDataBlobHeader>() as u32).saturating_add(slen);
        unsafe { *size = req };
        if output_len < req {
            return STATUS_BUFFER_TOO_SMALL;
        }
        if !output.is_null() {
            let hdr = BcryptKeyDataBlobHeader {
                dw_magic: BCRYPT_KEY_DATA_BLOB_MAGIC,
                dw_version: BCRYPT_KEY_DATA_BLOB_VERSION1,
                cb_key_data: slen,
            };
            unsafe {
                ptr::write_unaligned(output.cast::<BcryptKeyDataBlobHeader>(), hdr);
                if slen != 0 {
                    ptr::copy_nonoverlapping(
                        (*key).u.s.secret,
                        output.add(size_of::<BcryptKeyDataBlobHeader>()),
                        slen as usize,
                    );
                }
            }
        }
        return STATUS_SUCCESS;
    }
    if unsafe { wcs_eq(blob_type, w!("OpaqueKeyBlob")) } {
        if unsafe { !is_symmetric_key(&*key) } {
            return STATUS_NOT_SUPPORTED;
        }
        let slen = unsafe { (*key).u.s.secret_len };
        let req = (size_of::<u32>() as u32).saturating_add(slen);
        unsafe { *size = req };
        if output_len < req {
            return STATUS_BUFFER_TOO_SMALL;
        }
        if !output.is_null() {
            unsafe {
                ptr::write_unaligned(output.cast::<u32>(), slen);
                if slen != 0 {
                    ptr::copy_nonoverlapping(
                        (*key).u.s.secret,
                        output.add(size_of::<u32>()),
                        slen as usize,
                    );
                }
            }
        }
        return STATUS_SUCCESS;
    }
    if unsafe { wcs_eq(blob_type, w!("Rfc3565KeyWrapBlob")) } {
        if unsafe { !is_symmetric_key(&*key) } {
            return STATUS_NOT_SUPPORTED;
        }
        if encrypt_key.is_null() || unsafe { !is_symmetric_key(&*encrypt_key) } {
            return STATUS_INVALID_PARAMETER;
        }
        let slen = unsafe { (*key).u.s.secret_len };
        let req = slen.saturating_add(8);
        unsafe { *size = req };
        if !output.is_null() {
            if output_len < req {
                return STATUS_BUFFER_TOO_SMALL;
            }
            return unsafe {
                aes_wrap(
                    (*encrypt_key).u.s.secret,
                    (*encrypt_key).u.s.secret_len,
                    (*key).u.s.secret,
                    slen,
                    output,
                )
            };
        }
        return STATUS_SUCCESS;
    }

    let flags = if unsafe {
        wcs_eq(blob_type, w!("DSAPRIVATEBLOB"))
            || wcs_eq(blob_type, w!("V2CAPIDSAPRIVATEBLOB"))
            || wcs_eq(blob_type, w!("ECCPRIVATEBLOB"))
            || wcs_eq(blob_type, w!("DHPRIVATEBLOB"))
            || wcs_eq(blob_type, w!("RSAPRIVATEBLOB"))
    } {
        0
    } else if unsafe { wcs_eq(blob_type, w!("RSAFULLPRIVATEBLOB")) } {
        KEY_EXPORT_FLAG_RSA_FULL
    } else if unsafe {
        wcs_eq(blob_type, w!("DSAPUBLICBLOB"))
            || wcs_eq(blob_type, w!("V2CAPIDSAPUBLICBLOB"))
            || wcs_eq(blob_type, w!("ECCPUBLICBLOB"))
            || wcs_eq(blob_type, w!("RSAPUBLICBLOB"))
            || wcs_eq(blob_type, w!("DHPUBLICBLOB"))
    } {
        KEY_EXPORT_FLAG_PUBLIC
    } else {
        return STATUS_NOT_IMPLEMENTED;
    };

    if unsafe { is_symmetric_key(&*key) } {
        return STATUS_NOT_SUPPORTED;
    }

    let mut params = KeyAsymmetricExportParams {
        key,
        flags,
        buf: output,
        len: output_len,
        ret_len: size,
    };
    unsafe {
        unix_abi::call(
            KeyFuncs::KeyAsymmetricExport,
            (&mut params as *mut KeyAsymmetricExportParams).cast::<c_void>(),
        )
    }
}

/// # Safety
/// `handle` must be a valid key handle; `handle_copy` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptDuplicateKey(
    handle: *mut c_void,
    handle_copy: *mut *mut c_void,
    _object: *mut u8,
    _object_len: u32,
    _flags: u32,
) -> i32 {
    let key_orig = unsafe { get_key_object(handle) };
    if key_orig.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if handle_copy.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut copy: *mut Key = ptr::null_mut();
    let status = unsafe { key_duplicate(key_orig, &mut copy) };
    if status == STATUS_SUCCESS {
        unsafe { *handle_copy = copy.cast::<c_void>() };
    }
    status
}

/// # Safety
/// Pointer parameters must obey Win32 `BCryptImportKeyPair` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptImportKeyPair(
    handle: *mut c_void,
    decrypt_key_handle: *mut c_void,
    blob_type: *const u16,
    ret_handle: *mut *mut c_void,
    input: *mut u8,
    input_len: u32,
    _flags: u32,
) -> i32 {
    let alg = unsafe { get_alg_object(handle) };
    if alg.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if ret_handle.is_null() || input.is_null() || blob_type.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let resolved = if unsafe { wcs_eq(blob_type, w!("PUBLICBLOB")) } {
        if (input_len as usize) < size_of::<BcryptKeyBlob>() {
            return STATUS_INVALID_PARAMETER;
        }
        let magic = unsafe { ptr::read_unaligned(input.cast::<BcryptKeyBlob>()).magic };
        match magic {
            BCRYPT_ECDH_PUBLIC_P256_MAGIC
            | BCRYPT_ECDH_PUBLIC_P384_MAGIC
            | BCRYPT_ECDH_PUBLIC_P521_MAGIC
            | BCRYPT_ECDSA_PUBLIC_P256_MAGIC
            | BCRYPT_ECDSA_PUBLIC_P384_MAGIC
            | BCRYPT_ECDSA_PUBLIC_P521_MAGIC => w!("ECCPUBLICBLOB"),
            BCRYPT_RSAPUBLIC_MAGIC => w!("RSAPUBLICBLOB"),
            BCRYPT_DSA_PUBLIC_MAGIC => w!("DSAPUBLICBLOB"),
            _ => return STATUS_INVALID_PARAMETER,
        }
    } else {
        blob_type
    };
    if !decrypt_key_handle.is_null() {
        return STATUS_NOT_IMPLEMENTED;
    }
    unsafe { key_import_pair(&*alg, resolved, ret_handle, input, input_len) }
}

/// # Safety
/// `handle` must be a valid key handle.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptDestroyKey(handle: *mut c_void) -> i32 {
    let key = unsafe { get_key_object(handle) };
    if key.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    unsafe { key_destroy(key) };
    STATUS_SUCCESS
}

/// # Safety
/// Pointer parameters must obey Win32 `BCryptEncrypt` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptEncrypt(
    handle: *mut c_void,
    input: *mut u8,
    input_len: u32,
    padding: *mut c_void,
    iv: *mut u8,
    iv_len: u32,
    output: *mut u8,
    output_len: u32,
    ret_len: *mut u32,
    flags: u32,
) -> i32 {
    let key = unsafe { get_key_object(handle) };
    if key.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if unsafe { is_symmetric_key(&*key) } {
        if (flags & !BCRYPT_BLOCK_PADDING) != 0 {
            return STATUS_NOT_IMPLEMENTED;
        }
        unsafe {
            sys::cs_enter(&mut (*key).u.s.cs);
            let ret = key_symmetric_encrypt_locked(
                key, input, input_len, padding, iv, iv_len, output, output_len, ret_len, flags,
            );
            sys::cs_leave(&mut (*key).u.s.cs);
            return ret;
        }
    }
    if unsafe { !is_asymmetric_encryption_key(&*key) } {
        return STATUS_NOT_SUPPORTED;
    }
    let mut params = KeyAsymmetricEncryptParams {
        key,
        input,
        input_len,
        padding,
        output,
        output_len,
        ret_len,
        flags,
    };
    unsafe {
        unix_abi::call(
            KeyFuncs::KeyAsymmetricEncrypt,
            (&mut params as *mut KeyAsymmetricEncryptParams).cast::<c_void>(),
        )
    }
}

/// # Safety
/// Pointer parameters must obey Win32 `BCryptDecrypt` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptDecrypt(
    handle: *mut c_void,
    input: *mut u8,
    input_len: u32,
    padding: *mut c_void,
    iv: *mut u8,
    iv_len: u32,
    output: *mut u8,
    output_len: u32,
    ret_len: *mut u32,
    flags: u32,
) -> i32 {
    let key = unsafe { get_key_object(handle) };
    if key.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if unsafe { is_symmetric_key(&*key) } {
        if (flags & !BCRYPT_BLOCK_PADDING) != 0 {
            return STATUS_NOT_IMPLEMENTED;
        }
        unsafe {
            sys::cs_enter(&mut (*key).u.s.cs);
            let ret = key_symmetric_decrypt_locked(
                key, input, input_len, padding, iv, iv_len, output, output_len, ret_len, flags,
            );
            sys::cs_leave(&mut (*key).u.s.cs);
            return ret;
        }
    }
    if unsafe { !is_asymmetric_encryption_key(&*key) } {
        return STATUS_NOT_SUPPORTED;
    }
    let mut params = KeyAsymmetricDecryptParams {
        key,
        input,
        input_len,
        padding,
        output,
        output_len,
        ret_len,
        flags,
    };
    unsafe {
        unix_abi::call(
            KeyFuncs::KeyAsymmetricDecrypt,
            (&mut params as *mut KeyAsymmetricDecryptParams).cast::<c_void>(),
        )
    }
}

/// # Safety
/// Pointer parameters must obey Win32 `BCryptSignHash` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptSignHash(
    handle: *mut c_void,
    padding: *mut c_void,
    input: *mut u8,
    input_len: u32,
    output: *mut u8,
    output_len: u32,
    ret_len: *mut u32,
    flags: u32,
) -> i32 {
    let key = unsafe { get_key_object(handle) };
    if key.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if unsafe { !is_signature_key(&*key) } {
        return STATUS_NOT_SUPPORTED;
    }
    let mut params = KeyAsymmetricSignParams {
        key,
        padding,
        input,
        input_len,
        output,
        output_len,
        ret_len,
        flags,
    };
    unsafe {
        unix_abi::call(
            KeyFuncs::KeyAsymmetricSign,
            (&mut params as *mut KeyAsymmetricSignParams).cast::<c_void>(),
        )
    }
}

/// # Safety
/// Pointer parameters must obey Win32 `BCryptVerifySignature` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptVerifySignature(
    handle: *mut c_void,
    padding: *mut c_void,
    hash_ptr: *mut u8,
    hash_len: u32,
    signature: *mut u8,
    signature_len: u32,
    flags: u32,
) -> i32 {
    let key = unsafe { get_key_object(handle) };
    if key.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if unsafe { !is_signature_key(&*key) } {
        return STATUS_NOT_SUPPORTED;
    }
    if hash_ptr.is_null() || hash_len == 0 || signature.is_null() || signature_len == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut params = KeyAsymmetricVerifyParams {
        key,
        padding,
        hash: hash_ptr,
        hash_len,
        signature,
        signature_len,
        flags,
    };
    unsafe {
        unix_abi::call(
            KeyFuncs::KeyAsymmetricVerify,
            (&mut params as *mut KeyAsymmetricVerifyParams).cast::<c_void>(),
        )
    }
}

/// # Safety
/// Pointer parameters must obey Win32 `BCryptSecretAgreement` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptSecretAgreement(
    privkey_handle: *mut c_void,
    pubkey_handle: *mut c_void,
    ret_handle: *mut *mut c_void,
    _flags: u32,
) -> i32 {
    let privkey = unsafe { get_key_object(privkey_handle) };
    let pubkey = unsafe { get_key_object(pubkey_handle) };
    if privkey.is_null() || pubkey.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if unsafe { !is_agreement_key(&*privkey) || !is_agreement_key(&*pubkey) } {
        return STATUS_NOT_SUPPORTED;
    }
    if ret_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let priv_alg = unsafe { (*privkey).alg_id };
    if priv_alg != unsafe { (*pubkey).alg_id } {
        return STATUS_INVALID_PARAMETER;
    }
    if priv_alg == AlgId::Dh
        && unsafe { ((*privkey).u.a.flags & (*pubkey).u.a.flags & KEY_FLAG_FINALIZED) == 0 }
    {
        return STATUS_INVALID_PARAMETER;
    }
    if unsafe { (*privkey).u.a.bitlen != (*pubkey).u.a.bitlen } {
        return STATUS_INVALID_PARAMETER;
    }
    let secret = unsafe { sys::heap_alloc_zero(size_of::<Secret>()) }.cast::<Secret>();
    if secret.is_null() {
        return STATUS_NO_MEMORY;
    }
    let mut priv_dup: *mut Key = ptr::null_mut();
    let st = unsafe { key_duplicate(privkey, &mut priv_dup) };
    if st != STATUS_SUCCESS {
        unsafe { sys::heap_free(secret.cast::<c_void>()) };
        return st;
    }
    let mut pub_dup: *mut Key = ptr::null_mut();
    let st = unsafe { key_duplicate(pubkey, &mut pub_dup) };
    if st != STATUS_SUCCESS {
        unsafe {
            key_destroy(priv_dup);
            sys::heap_free(secret.cast::<c_void>());
        }
        return st;
    }
    unsafe {
        (*secret).hdr.magic = MAGIC_SECRET;
        (*secret).privkey = priv_dup;
        (*secret).pubkey = pub_dup;
        *ret_handle = secret.cast::<c_void>();
    }
    STATUS_SUCCESS
}

/// # Safety
/// `handle` must be a valid secret handle allocated by `BCryptSecretAgreement`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptDestroySecret(handle: *mut c_void) -> i32 {
    let secret = unsafe { get_secret_object(handle) };
    if secret.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    unsafe {
        key_destroy((*secret).privkey);
        key_destroy((*secret).pubkey);
        destroy_object(&mut (*secret).hdr);
    }
    STATUS_SUCCESS
}

/// # Safety
/// Pointer parameters must obey Win32 `BCryptDeriveKey` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptDeriveKey(
    handle: *mut c_void,
    kdf: *const u16,
    desc: *mut BcryptBufferDesc,
    output: *mut u8,
    output_len: u32,
    ret_len: *mut u32,
    _flags: u32,
) -> i32 {
    let secret = unsafe { get_secret_object(handle) };
    if secret.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    if kdf.is_null() || ret_len.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if unsafe { wcs_eq(kdf, w!("TRUNCATE")) } {
        let mut params = KeyAsymmetricDeriveKeyParams {
            privkey: unsafe { (*secret).privkey },
            pubkey: unsafe { (*secret).pubkey },
            output,
            output_len,
            ret_len,
        };
        let status = unsafe {
            unix_abi::call(
                KeyFuncs::KeyAsymmetricDeriveKey,
                (&mut params as *mut KeyAsymmetricDeriveKeyParams).cast::<c_void>(),
            )
        };
        if status == STATUS_SUCCESS && !output.is_null() {
            let len = unsafe { *ret_len } as usize;
            let mut i = 0usize;
            while i < len / 2 {
                unsafe {
                    let a = *output.add(i);
                    let b = *output.add(len - i - 1);
                    *output.add(i) = b;
                    *output.add(len - i - 1) = a;
                }
                i += 1;
            }
        }
        return status;
    }
    if unsafe { wcs_eq(kdf, w!("HASH")) } {
        let mut alg: *mut Algorithm = ptr::null_mut();
        let mut prepend_len = 0usize;
        if !desc.is_null() {
            let count = unsafe { (*desc).c_buffers } as usize;
            let bufs = unsafe { (*desc).p_buffers };
            if count != 0 && bufs.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let mut i = 0usize;
            while i < count {
                let b = unsafe { ptr::read_unaligned(bufs.add(i)) };
                if b.buffer_type == KDF_HASH_ALGORITHM {
                    alg = unsafe { get_hash_alg_from_buffer(&b, false) };
                    if alg.is_null() {
                        return STATUS_NOT_SUPPORTED;
                    }
                } else if b.buffer_type == KDF_SECRET_PREPEND {
                    prepend_len = prepend_len.saturating_add(b.cb_buffer as usize);
                }
                i += 1;
            }
        }
        if alg.is_null() {
            alg = unsafe { get_alg_object(BCRYPT_SHA1_ALG_HANDLE) };
        }
        let Some(hash_alg) = HashAlg::from_alg_id(unsafe { (*alg).id }) else {
            return STATUS_NOT_SUPPORTED;
        };
        let derived_len = len_from_bitlen(unsafe { (*(*secret).privkey).u.a.bitlen }) as usize;
        let total = derived_len.saturating_add(prepend_len);
        let derived_buf = unsafe { sys::heap_alloc_zero(total.max(1)) };
        if derived_buf.is_null() {
            return STATUS_NO_MEMORY;
        }
        let mut params = KeyAsymmetricDeriveKeyParams {
            privkey: unsafe { (*secret).privkey },
            pubkey: unsafe { (*secret).pubkey },
            output: derived_buf,
            output_len: derived_len as u32,
            ret_len,
        };
        let status = unsafe {
            unix_abi::call(
                KeyFuncs::KeyAsymmetricDeriveKey,
                (&mut params as *mut KeyAsymmetricDeriveKeyParams).cast::<c_void>(),
            )
        };
        if status != STATUS_SUCCESS {
            unsafe {
                secure_zero(derived_buf, total);
                sys::heap_free(derived_buf.cast::<c_void>());
            }
            return status;
        }
        let actual_len = unsafe { *ret_len } as usize;
        if actual_len > derived_len {
            unsafe {
                secure_zero(derived_buf, total);
                sys::heap_free(derived_buf.cast::<c_void>());
            }
            return STATUS_UNSUCCESSFUL;
        }
        let mut used = actual_len;
        if prepend_len != 0 && !desc.is_null() {
            unsafe { ptr::copy(derived_buf, derived_buf.add(prepend_len), actual_len) };
            let count = unsafe { (*desc).c_buffers } as usize;
            let bufs = unsafe { (*desc).p_buffers };
            let mut pos = 0usize;
            let mut i = 0usize;
            while i < count {
                let b = unsafe { ptr::read_unaligned(bufs.add(i)) };
                if b.buffer_type == KDF_SECRET_PREPEND && b.cb_buffer != 0 && !b.pv_buffer.is_null()
                {
                    unsafe {
                        ptr::copy_nonoverlapping(
                            b.pv_buffer.cast::<u8>(),
                            derived_buf.add(pos),
                            b.cb_buffer as usize,
                        );
                    }
                    pos += b.cb_buffer as usize;
                }
                i += 1;
            }
            used = actual_len + prepend_len;
        }
        let hlen = hash_alg.digest_len();
        let mut hash_buf = [0u8; MAX_HASH_OUTPUT_BYTES];
        let input_slice = unsafe { core::slice::from_raw_parts(derived_buf, used) };
        if let Some(out_slice) = hash_buf.get_mut(..hlen) {
            hash::hash_single(hash_alg, false, &[], input_slice, out_slice);
        }
        unsafe {
            if output.is_null() {
                *ret_len = hlen as u32;
            } else {
                let n = hlen.min(output_len as usize);
                ptr::copy_nonoverlapping(hash_buf.as_ptr(), output, n);
                *ret_len = n as u32;
            }
            secure_zero(derived_buf, total);
            sys::heap_free(derived_buf.cast::<c_void>());
            secure_zero(hash_buf.as_mut_ptr(), hash_buf.len());
        }
        return STATUS_SUCCESS;
    }
    STATUS_NOT_SUPPORTED
}

/// # Safety
/// Pointer parameters must obey Win32 `BCryptKeyDerivation` contracts.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BCryptKeyDerivation(
    handle: *mut c_void,
    desc: *mut BcryptBufferDesc,
    output: *mut u8,
    output_size: u32,
    ret_len: *mut u32,
    _flags: u32,
) -> i32 {
    let key = unsafe { get_key_object(handle) };
    if key.is_null() || desc.is_null() || ret_len.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if unsafe { (*key).alg_id } != AlgId::Pbkdf2 {
        return STATUS_NOT_IMPLEMENTED;
    }
    let count = unsafe { (*desc).c_buffers } as usize;
    let bufs = unsafe { (*desc).p_buffers };
    if count != 0 && bufs.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut alg: *mut Algorithm = ptr::null_mut();
    let mut iter_count = 10_000u64;
    let mut salt: *const u8 = ptr::null();
    let mut salt_size = 0u32;
    let mut i = 0usize;
    while i < count {
        let b = unsafe { ptr::read_unaligned(bufs.add(i)) };
        match b.buffer_type {
            KDF_HASH_ALGORITHM => {
                alg = unsafe { get_hash_alg_from_buffer(&b, true) };
            }
            KDF_SALT => {
                salt = b.pv_buffer.cast::<u8>();
                salt_size = b.cb_buffer;
            }
            KDF_ITERATION_COUNT => {
                if (b.cb_buffer as usize) != size_of::<u64>() || b.pv_buffer.is_null() {
                    return STATUS_INVALID_PARAMETER;
                }
                iter_count = unsafe { ptr::read_unaligned(b.pv_buffer.cast::<u64>()) };
            }
            _ => {}
        }
        i += 1;
    }
    if alg.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(hash_alg) = HashAlg::from_alg_id(unsafe { (*alg).id }) else {
        return STATUS_NOT_IMPLEMENTED;
    };
    if output.is_null() || output_size == 0 || iter_count == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(pwd_slice) = (unsafe { opt_slice((*key).u.s.secret, (*key).u.s.secret_len) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(salt_slice) = (unsafe { opt_slice(salt, salt_size) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let out = unsafe { core::slice::from_raw_parts_mut(output, output_size as usize) };
    if hash::pbkdf2(hash_alg, pwd_slice, salt_slice, iter_count, out) {
        unsafe { *ret_len = output_size };
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};
    use unix_abi::{KeyAsymmetric, KeySymmetric};

    fn hex_decode<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        let b = s.as_bytes();
        assert_eq!(b.len(), N * 2);
        for i in 0..N {
            let hi = (b[i * 2] as char).to_digit(16).unwrap() as u8;
            let lo = (b[i * 2 + 1] as char).to_digit(16).unwrap() as u8;
            out[i] = (hi << 4) | lo;
        }
        out
    }

    fn digest(alg: HashAlg, msg: &[u8]) -> [u8; 64] {
        let mut out = [0u8; 64];
        hash::hash_single(alg, false, &[], msg, &mut out[..alg.digest_len()]);
        out
    }

    #[test]
    fn nist_rfc_hash_vectors_empty_and_abc() {
        // MD2 (RFC 1319)
        assert_eq!(
            &digest(HashAlg::Md2, b"")[..16],
            &hex_decode::<16>("8350e5a3e24c153df2275c9f80692773")
        );
        assert_eq!(
            &digest(HashAlg::Md2, b"abc")[..16],
            &hex_decode::<16>("da853b0d3f88d99b30283a69e6ded6bb")
        );
        // MD4 (RFC 1320)
        assert_eq!(
            &digest(HashAlg::Md4, b"")[..16],
            &hex_decode::<16>("31d6cfe0d16ae931b73c59d7e0c089c0")
        );
        assert_eq!(
            &digest(HashAlg::Md4, b"abc")[..16],
            &hex_decode::<16>("a448017aaf21d8525fc10ae87aa6729d")
        );
        // MD5 (RFC 1321)
        assert_eq!(
            &digest(HashAlg::Md5, b"")[..16],
            &hex_decode::<16>("d41d8cd98f00b204e9800998ecf8427e")
        );
        assert_eq!(
            &digest(HashAlg::Md5, b"abc")[..16],
            &hex_decode::<16>("900150983cd24fb0d6963f7d28e17f72")
        );
        // SHA-1 (FIPS 180-4)
        assert_eq!(
            &digest(HashAlg::Sha1, b"")[..20],
            &hex_decode::<20>("da39a3ee5e6b4b0d3255bfef95601890afd80709")
        );
        assert_eq!(
            &digest(HashAlg::Sha1, b"abc")[..20],
            &hex_decode::<20>("a9993e364706816aba3e25717850c26c9cd0d89d")
        );
        // SHA-256 (FIPS 180-4)
        assert_eq!(
            &digest(HashAlg::Sha256, b"")[..32],
            &hex_decode::<32>(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            )
        );
        assert_eq!(
            &digest(HashAlg::Sha256, b"abc")[..32],
            &hex_decode::<32>(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            )
        );
        // SHA-384 (FIPS 180-4)
        assert_eq!(
            &digest(HashAlg::Sha384, b"")[..48],
            &hex_decode::<48>(
                "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da\
                 274edebfe76f65fbd51ad2f14898b95b"
            )
        );
        assert_eq!(
            &digest(HashAlg::Sha384, b"abc")[..48],
            &hex_decode::<48>(
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
                 8086072ba1e7cc2358baeca134c825a7"
            )
        );
        // SHA-512 (FIPS 180-4)
        assert_eq!(
            &digest(HashAlg::Sha512, b"")[..64],
            &hex_decode::<64>(
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
                 47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
            )
        );
        assert_eq!(
            &digest(HashAlg::Sha512, b"abc")[..64],
            &hex_decode::<64>(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
    }

    #[test]
    fn rfc4231_hmac_sha256_case1_and_long_key() {
        let mut mac = [0u8; 32];
        hash::hash_single(HashAlg::Sha256, true, &[0x0bu8; 20], b"Hi There", &mut mac);
        assert_eq!(
            mac,
            hex_decode::<32>("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );

        let mut mac6 = [0u8; 32];
        hash::hash_single(
            HashAlg::Sha256,
            true,
            &[0xaau8; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            &mut mac6,
        );
        assert_eq!(
            mac6,
            hex_decode::<32>("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
        );
    }

    #[test]
    fn rfc6070_pbkdf2_hmac_sha1_case1() {
        let mut dk = [0u8; 20];
        assert!(hash::pbkdf2(HashAlg::Sha1, b"password", b"salt", 1, &mut dk));
        assert_eq!(
            dk,
            hex_decode::<20>("0c60c80f961f0e71f3a9b524af6012062fe037a6")
        );
    }

    #[test]
    fn abi_layout_matches_bcrypt_internal_h() {
        assert_eq!(KeyFuncs::Count as usize, 18);
        assert_eq!(size_of::<CriticalSection64>(), 40);
        assert_eq!(offset_of!(CriticalSection64, lock_count), 8);
        assert_eq!(offset_of!(CriticalSection64, recursion_count), 12);
        assert_eq!(offset_of!(CriticalSection64, owning_thread), 16);
        assert_eq!(offset_of!(CriticalSection64, lock_semaphore), 24);
        assert_eq!(offset_of!(CriticalSection64, spin_count), 32);

        assert_eq!(size_of::<KeySymmetric>(), 80);
        assert_eq!(offset_of!(KeySymmetric, mode), 0);
        assert_eq!(offset_of!(KeySymmetric, block_size), 4);
        assert_eq!(offset_of!(KeySymmetric, vector), 8);
        assert_eq!(offset_of!(KeySymmetric, vector_len), 16);
        assert_eq!(offset_of!(KeySymmetric, secret), 24);
        assert_eq!(offset_of!(KeySymmetric, secret_len), 32);
        assert_eq!(offset_of!(KeySymmetric, cs), 40);

        assert_eq!(size_of::<KeyAsymmetric>(), 36);
        assert_eq!(offset_of!(KeyAsymmetric, bitlen), 0);
        assert_eq!(offset_of!(KeyAsymmetric, curve_id), 4);
        assert_eq!(offset_of!(KeyAsymmetric, flags), 8);
        assert_eq!(offset_of!(KeyAsymmetric, dss_seed), 12);

        assert_eq!(size_of::<Key>(), 112);
        assert_eq!(offset_of!(Key, hdr), 0);
        assert_eq!(offset_of!(Key, alg_id), 4);
        assert_eq!(offset_of!(Key, private), 8);
        assert_eq!(offset_of!(Key, u), 32);

        assert_eq!(size_of::<Secret>(), 24);
        assert_eq!(size_of::<KeySymmetricSetAuthDataParams>(), 24);
        assert_eq!(size_of::<KeySymmetricEncryptParams>(), 40);
        assert_eq!(size_of::<KeySymmetricDecryptParams>(), 40);
        assert_eq!(size_of::<KeySymmetricGetTagParams>(), 24);
        assert_eq!(size_of::<KeyAsymmetricDecryptParams>(), 64);
        assert_eq!(size_of::<KeyAsymmetricEncryptParams>(), 64);
        assert_eq!(size_of::<KeyAsymmetricDuplicateParams>(), 16);
        assert_eq!(size_of::<KeyAsymmetricSignParams>(), 64);
        assert_eq!(size_of::<KeyAsymmetricVerifyParams>(), 48);
        assert_eq!(size_of::<KeyAsymmetricExportParams>(), 40);
        assert_eq!(size_of::<KeyAsymmetricImportParams>(), 32);
        assert_eq!(size_of::<KeyAsymmetricDeriveKeyParams>(), 40);
    }

    #[test]
    fn bcrypt_api_hash_duplicate_reusable_and_enum() {
        let mut alg: *mut c_void = ptr::null_mut();
        assert_eq!(
            unsafe { BCryptOpenAlgorithmProvider(&mut alg, w!("SHA256"), ptr::null(), 0) },
            STATUS_SUCCESS
        );
        let mut hlen: u32 = 0;
        let mut ret_len: u32 = 0;
        assert_eq!(
            unsafe {
                BCryptGetProperty(
                    alg,
                    w!("HashDigestLength"),
                    (&mut hlen as *mut u32).cast::<u8>(),
                    4,
                    &mut ret_len,
                    0,
                )
            },
            STATUS_SUCCESS
        );
        assert_eq!((hlen, ret_len), (32, 4));

        let mut h1: *mut c_void = ptr::null_mut();
        let mut h2: *mut c_void = ptr::null_mut();
        assert_eq!(
            unsafe {
                BCryptCreateHash(
                    alg,
                    &mut h1,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    0,
                    BCRYPT_HASH_REUSABLE_FLAG,
                )
            },
            STATUS_SUCCESS
        );
        let msg = b"abc";
        assert_eq!(unsafe { BCryptHashData(h1, msg.as_ptr() as *mut u8, 1, 0) }, STATUS_SUCCESS);
        assert_eq!(unsafe { BCryptDuplicateHash(h1, &mut h2, ptr::null_mut(), 0, 0) }, STATUS_SUCCESS);
        assert_eq!(unsafe { BCryptHashData(h1, msg[1..].as_ptr() as *mut u8, 2, 0) }, STATUS_SUCCESS);
        assert_eq!(unsafe { BCryptHashData(h2, msg[1..].as_ptr() as *mut u8, 2, 0) }, STATUS_SUCCESS);

        let mut d1 = [0u8; 32];
        let mut d2 = [0u8; 32];
        assert_eq!(unsafe { BCryptFinishHash(h1, d1.as_mut_ptr(), 32, 0) }, STATUS_SUCCESS);
        assert_eq!(unsafe { BCryptFinishHash(h2, d2.as_mut_ptr(), 32, 0) }, STATUS_SUCCESS);
        let exp = hex_decode::<32>(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        );
        assert_eq!(d1, exp);
        assert_eq!(d2, exp);

        // Reusable handle resets cleanly for empty input.
        assert_eq!(unsafe { BCryptFinishHash(h1, d1.as_mut_ptr(), 32, 0) }, STATUS_SUCCESS);
        assert_eq!(
            d1,
            hex_decode::<32>("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );

        assert_eq!(unsafe { BCryptDestroyHash(h1) }, STATUS_SUCCESS);
        assert_eq!(unsafe { BCryptDestroyHash(h2) }, STATUS_SUCCESS);
        assert_eq!(unsafe { BCryptCloseAlgorithmProvider(alg, 0) }, STATUS_SUCCESS);

        // Enum algorithms + FreeBuffer.
        let mut count: u32 = 0;
        let mut list: *mut BcryptAlgorithmIdentifier = ptr::null_mut();
        assert_eq!(
            unsafe { BCryptEnumAlgorithms(BCRYPT_HASH_OPERATION, &mut count, &mut list, 0) },
            STATUS_SUCCESS
        );
        assert_eq!(count, 7);
        assert!(!list.is_null());
        unsafe { BCryptFreeBuffer(list.cast::<c_void>()) };

        // Pseudo-handle BCryptHash + BCryptDeriveKeyPBKDF2.
        let mut out = [0u8; 20];
        assert_eq!(
            unsafe {
                BCryptDeriveKeyPBKDF2(
                    BCRYPT_HMAC_SHA1_ALG_HANDLE,
                    b"password".as_ptr() as *mut u8,
                    8,
                    b"salt".as_ptr() as *mut u8,
                    4,
                    1,
                    out.as_mut_ptr(),
                    20,
                    0,
                )
            },
            STATUS_SUCCESS
        );
        assert_eq!(out, hex_decode::<20>("0c60c80f961f0e71f3a9b524af6012062fe037a6"));
    }

    static MOCK_MODE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    static MOCK_TAG: [u8; 16] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    ];
    static MOCK_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

    struct MockGuard;

    impl MockGuard {
        fn lock() -> Self {
            while MOCK_LOCK
                .compare_exchange_weak(
                    false,
                    true,
                    core::sync::atomic::Ordering::Acquire,
                    core::sync::atomic::Ordering::Relaxed,
                )
                .is_err()
            {
                core::hint::spin_loop();
            }
            Self
        }
    }

    impl Drop for MockGuard {
        fn drop(&mut self) {
            unix_abi::set_mock_handler(None);
            MOCK_LOCK.store(false, core::sync::atomic::Ordering::Release);
        }
    }

    unsafe fn mock_unix(func: KeyFuncs, args: *mut c_void) -> i32 {
        let mode = MOCK_MODE.load(core::sync::atomic::Ordering::SeqCst);
        match func {
            KeyFuncs::KeySymmetricVectorReset
            | KeyFuncs::KeySymmetricSetAuthData
            | KeyFuncs::KeySymmetricDestroy
            | KeyFuncs::KeyAsymmetricDestroy => STATUS_SUCCESS,
            KeyFuncs::KeySymmetricEncrypt => {
                if mode == 1 {
                    return STATUS_UNSUCCESSFUL;
                }
                let p = unsafe { &*args.cast::<KeySymmetricEncryptParams>() };
                unsafe {
                    ptr::copy_nonoverlapping(p.input, p.output, p.input_len as usize);
                }
                STATUS_SUCCESS
            }
            KeyFuncs::KeySymmetricDecrypt => {
                if mode == 2 {
                    return STATUS_UNSUCCESSFUL;
                }
                let p = unsafe { &*args.cast::<KeySymmetricDecryptParams>() };
                let n = p.input_len as usize;
                // Mode 3: valid two-block CBC with PKCS#7 pad = 3 on final block.
                // Mode 4: bad inner PKCS#7 byte `[.., 0x01, 0x03, 0x03]`.
                // Mode 5: zero padding byte `[.., 0x00]`.
                // Mode 6: oversized padding byte `[.., 0x11]`.
                // Mode 7: GCM decrypt returning plaintext bytes 0xAA.
                // Mode 8: in-place CBC decrypt overwriting output with 0x55.
                // Mode 9: valid full-block PKCS#7 pad = 16.
                match mode {
                    3 | 4 | 5 | 6 | 9 => {
                        let first_byte = unsafe { *p.input };
                        if first_byte == 0xB0 {
                            unsafe { ptr::write_bytes(p.output, 0x42, n) };
                        } else if mode == 3 {
                            unsafe {
                                ptr::write_bytes(p.output, 0x41, n);
                                *p.output.add(n - 3) = 3;
                                *p.output.add(n - 2) = 3;
                                *p.output.add(n - 1) = 3;
                            }
                        } else if mode == 4 {
                            unsafe {
                                ptr::write_bytes(p.output, 0x41, n);
                                *p.output.add(n - 3) = 1;
                                *p.output.add(n - 2) = 3;
                                *p.output.add(n - 1) = 3;
                            }
                        } else if mode == 5 {
                            unsafe {
                                ptr::write_bytes(p.output, 0x41, n);
                                *p.output.add(n - 1) = 0;
                            }
                        } else if mode == 6 {
                            unsafe {
                                ptr::write_bytes(p.output, 0x41, n);
                                *p.output.add(n - 1) = 17;
                            }
                        } else {
                            unsafe { ptr::write_bytes(p.output, 16, n) };
                        }
                    }
                    7 => unsafe { ptr::write_bytes(p.output, 0xAA, n) },
                    8 => unsafe { ptr::write_bytes(p.output, 0x55, n) },
                    _ => unsafe { ptr::copy_nonoverlapping(p.input, p.output, n) },
                }
                STATUS_SUCCESS
            }
            KeyFuncs::KeySymmetricGetTag => {
                let p = unsafe { &*args.cast::<KeySymmetricGetTagParams>() };
                unsafe { ptr::copy_nonoverlapping(MOCK_TAG.as_ptr(), p.tag, p.len as usize) };
                STATUS_SUCCESS
            }
            _ => STATUS_NOT_IMPLEMENTED,
        }
    }

    #[test]
    fn round1_review_fixes_cover_all_8_findings() {
        let _guard = MockGuard::lock();
        unix_abi::set_mock_handler(Some(mock_unix));

        // Finding 3: NULL buffer size probes return STATUS_SUCCESS with required length.
        let mut needed = 0u32;
        assert_eq!(
            unsafe {
                BCryptGetProperty(
                    BCRYPT_SHA256_ALG_HANDLE,
                    w!("HashDigestLength"),
                    ptr::null_mut(),
                    0,
                    &mut needed,
                    0,
                )
            },
            STATUS_SUCCESS
        );
        assert_eq!(needed, 4);

        needed = 0;
        assert_eq!(
            unsafe {
                BCryptGetProperty(
                    BCRYPT_SHA256_ALG_HANDLE,
                    w!("AlgorithmName"),
                    ptr::null_mut(),
                    0,
                    &mut needed,
                    0,
                )
            },
            STATUS_SUCCESS
        );
        assert_eq!(needed, 14); // "SHA256\0" in UTF-16

        let mut aes_alg: *mut c_void = ptr::null_mut();
        assert_eq!(
            unsafe { BCryptOpenAlgorithmProvider(&mut aes_alg, w!("AES"), ptr::null(), 0) },
            STATUS_SUCCESS
        );
        needed = 0;
        assert_eq!(
            unsafe {
                BCryptGetProperty(aes_alg, w!("ChainingMode"), ptr::null_mut(), 0, &mut needed, 0)
            },
            STATUS_SUCCESS
        );
        assert_eq!(needed, 64);

        // Finding 7: Malformed odd pseudo-handles like 0x03 or out-of-range 0x1000_0001 rejected.
        let bad_odd = 0x03usize as *mut c_void;
        let bad_oob = 0x1000_0001usize as *mut c_void;
        let mut dummy = 0u8;
        assert_eq!(
            unsafe { BCryptGetProperty(bad_odd, w!("ObjectLength"), ptr::null_mut(), 0, &mut needed, 0) },
            STATUS_INVALID_HANDLE
        );
        assert_eq!(
            unsafe { BCryptGetProperty(bad_oob, w!("ObjectLength"), ptr::null_mut(), 0, &mut needed, 0) },
            STATUS_INVALID_HANDLE
        );
        assert_eq!(
            unsafe { BCryptSetProperty(bad_odd, w!("ChainingMode"), &mut dummy, 1, 0) },
            STATUS_INVALID_HANDLE
        );
        assert_eq!(
            unsafe { BCryptSetProperty(BCRYPT_SHA256_ALG_HANDLE, w!("ChainingMode"), &mut dummy, 1, 0) },
            STATUS_ACCESS_DENIED
        );
        assert_eq!(
            unsafe { BCryptGenRandom(bad_odd, &mut dummy, 1, 0) },
            STATUS_INVALID_HANDLE
        );
        assert_eq!(
            unsafe { BCryptGenRandom(BCRYPT_SHA256_ALG_HANDLE, &mut dummy, 1, 0) },
            STATUS_NOT_IMPLEMENTED
        );
        assert_eq!(
            unsafe { BCryptCloseAlgorithmProvider(bad_odd, 0) },
            STATUS_INVALID_HANDLE
        );

        // Finding 8: KeyStrength reports secret_len * 8 (e.g., 256 for 32-byte AES key).
        let mut sym_key: *mut c_void = ptr::null_mut();
        let secret32 = [0x22u8; 32];
        assert_eq!(
            unsafe {
                BCryptGenerateSymmetricKey(
                    aes_alg,
                    &mut sym_key,
                    ptr::null_mut(),
                    0,
                    secret32.as_ptr() as *mut u8,
                    32,
                    0,
                )
            },
            STATUS_SUCCESS
        );
        let mut strength = 0u32;
        assert_eq!(
            unsafe {
                BCryptGetProperty(
                    sym_key,
                    w!("KeyStrength"),
                    (&mut strength as *mut u32).cast::<u8>(),
                    4,
                    &mut needed,
                    0,
                )
            },
            STATUS_SUCCESS
        );
        assert_eq!(strength, 256);

        // Finding 2: KeyUnion mismatch rejection on symmetric and asymmetric handles.
        let mut rsa_alg: *mut c_void = ptr::null_mut();
        assert_eq!(
            unsafe { BCryptOpenAlgorithmProvider(&mut rsa_alg, w!("RSA"), ptr::null(), 0) },
            STATUS_SUCCESS
        );
        let mut asym_key: *mut c_void = ptr::null_mut();
        assert_eq!(
            unsafe { BCryptGenerateKeyPair(rsa_alg, &mut asym_key, 2048, 0) },
            STATUS_SUCCESS
        );
        let mode_cbc = w!("ChainingModeCBC");
        let mut key_len_val = 1024u32;
        let mut dhp = BcryptDhParameterHeader {
            cb_length: size_of::<BcryptDhParameterHeader>() as u32,
            dw_magic: BCRYPT_DH_PARAMETERS_MAGIC,
            cb_key_length: 256,
        };
        assert_eq!(
            unsafe { BCryptSetProperty(asym_key, w!("ChainingMode"), mode_cbc as *mut u8, 32, 0) },
            STATUS_NOT_SUPPORTED
        );
        assert_eq!(
            unsafe {
                BCryptSetProperty(
                    sym_key,
                    w!("KeyLength"),
                    (&mut key_len_val as *mut u32).cast::<u8>(),
                    4,
                    0,
                )
            },
            STATUS_NOT_SUPPORTED
        );
        assert_eq!(
            unsafe {
                BCryptSetProperty(
                    sym_key,
                    w!("DHParameters"),
                    (&mut dhp as *mut BcryptDhParameterHeader).cast::<u8>(),
                    size_of::<BcryptDhParameterHeader>() as u32,
                    0,
                )
            },
            STATUS_INVALID_PARAMETER
        );
        assert_eq!(unsafe { BCryptFinalizeKeyPair(sym_key, 0) }, STATUS_INVALID_HANDLE);
        let mut wrap_in = [0xAAu8; 24];
        let mut tmp_key: *mut c_void = ptr::null_mut();
        assert_eq!(
            unsafe {
                BCryptImportKey(
                    aes_alg,
                    asym_key,
                    w!("Rfc3565KeyWrapBlob"),
                    &mut tmp_key,
                    ptr::null_mut(),
                    0,
                    wrap_in.as_mut_ptr(),
                    24,
                    0,
                )
            },
            STATUS_INVALID_PARAMETER
        );
        let mut exp_sz = 0u32;
        let mut exp_buf = [0u8; 64];
        assert_eq!(
            unsafe {
                BCryptExportKey(asym_key, ptr::null_mut(), w!("KeyDataBlob"), exp_buf.as_mut_ptr(), 64, &mut exp_sz, 0)
            },
            STATUS_NOT_SUPPORTED
        );
        assert_eq!(
            unsafe {
                BCryptExportKey(asym_key, ptr::null_mut(), w!("OpaqueKeyBlob"), exp_buf.as_mut_ptr(), 64, &mut exp_sz, 0)
            },
            STATUS_NOT_SUPPORTED
        );
        assert_eq!(
            unsafe {
                BCryptExportKey(asym_key, sym_key, w!("Rfc3565KeyWrapBlob"), exp_buf.as_mut_ptr(), 64, &mut exp_sz, 0)
            },
            STATUS_NOT_SUPPORTED
        );
        assert_eq!(
            unsafe {
                BCryptExportKey(sym_key, asym_key, w!("Rfc3565KeyWrapBlob"), exp_buf.as_mut_ptr(), 64, &mut exp_sz, 0)
            },
            STATUS_INVALID_PARAMETER
        );
        assert_eq!(
            unsafe {
                BCryptExportKey(sym_key, ptr::null_mut(), w!("RSAPUBLICBLOB"), exp_buf.as_mut_ptr(), 64, &mut exp_sz, 0)
            },
            STATUS_NOT_SUPPORTED
        );

        // Finding 1: aes_wrap / aes_unwrap propagate cipher errors and zero output buffers.
        let mut cipher = [0xCCu8; 24];
        let plain = [0x77u8; 16];
        MOCK_MODE.store(1, core::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            unsafe { aes_wrap(secret32.as_ptr(), 16, plain.as_ptr(), 16, cipher.as_mut_ptr()) },
            STATUS_UNSUCCESSFUL
        );
        assert_eq!(cipher, [0u8; 24]);

        let mut unwrapped = [0xDDu8; 16];
        let wrapped_in = [0xEEu8; 24];
        MOCK_MODE.store(2, core::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            unsafe {
                aes_unwrap(secret32.as_ptr(), 16, wrapped_in.as_ptr(), 16, unwrapped.as_mut_ptr())
            },
            STATUS_UNSUCCESSFUL
        );
        assert_eq!(unwrapped, [0u8; 16]);

        // Finding 4: Legacy DSA v2 rejects header when ANY field is wrong (not only all 3).
        let mut dsa_alg: *mut c_void = ptr::null_mut();
        assert_eq!(
            unsafe { BCryptOpenAlgorithmProvider(&mut dsa_alg, w!("DSA"), ptr::null(), 0) },
            STATUS_SUCCESS
        );
        let mut dsa_blob = [0u8; 256];
        let bad_hdr = PublicKeyStruc {
            b_type: PRIVATEKEYBLOB,
            b_version: 99, // wrong version, right type & alg
            reserved: 0,
            ai_key_alg: CALG_DSS_SIGN,
        };
        unsafe { ptr::write_unaligned(dsa_blob.as_mut_ptr().cast::<PublicKeyStruc>(), bad_hdr) };
        let bad_pub = DssPubKey {
            magic: MAGIC_DSS2,
            bitlen: 512,
        };
        unsafe {
            ptr::write_unaligned(
                dsa_blob.as_mut_ptr().add(size_of::<PublicKeyStruc>()).cast::<DssPubKey>(),
                bad_pub,
            );
        }
        assert_eq!(
            unsafe {
                BCryptImportKeyPair(
                    dsa_alg,
                    ptr::null_mut(),
                    w!("V2CAPIDSAPRIVATEBLOB"),
                    &mut tmp_key,
                    dsa_blob.as_mut_ptr(),
                    dsa_blob.len() as u32,
                    0,
                )
            },
            STATUS_NOT_SUPPORTED
        );

        // Finding 5: PKCS#7 padding validation + zeroed partial plaintext on error.
        let mut ct2 = [0u8; 32];
        ct2[0] = 0xB0; // block 0 -> decrypts to 0x42
        ct2[16] = 0xC0; // block 1 -> final padded block
        let mut pt = [0x99u8; 32];
        let mut out_len = 0u32;

        // Valid pad = 3
        MOCK_MODE.store(3, core::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            unsafe {
                BCryptDecrypt(sym_key, ct2.as_mut_ptr(), 32, ptr::null_mut(), ptr::null_mut(), 0, pt.as_mut_ptr(), 32, &mut out_len, BCRYPT_BLOCK_PADDING)
            },
            STATUS_SUCCESS
        );
        assert_eq!(out_len, 29);
        assert_eq!(pt[0], 0x42);
        assert_eq!(pt[28], 0x41);

        // Valid full-block pad = 16
        MOCK_MODE.store(9, core::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            unsafe {
                BCryptDecrypt(sym_key, ct2.as_mut_ptr(), 32, ptr::null_mut(), ptr::null_mut(), 0, pt.as_mut_ptr(), 32, &mut out_len, BCRYPT_BLOCK_PADDING)
            },
            STATUS_SUCCESS
        );
        assert_eq!(out_len, 16);

        // Invalid inner padding byte, pad = 0, pad = 17 -> STATUS_UNSUCCESSFUL and block 0 cleared.
        for bad_mode in [4u32, 5, 6] {
            pt.fill(0x99);
            MOCK_MODE.store(bad_mode, core::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                unsafe {
                    BCryptDecrypt(sym_key, ct2.as_mut_ptr(), 32, ptr::null_mut(), ptr::null_mut(), 0, pt.as_mut_ptr(), 32, &mut out_len, BCRYPT_BLOCK_PADDING)
                },
                STATUS_UNSUCCESSFUL
            );
            assert_eq!(&pt[..16], &[0u8; 16]);
        }

        // Finding 5: GCM tag mismatch returns STATUS_AUTH_TAG_MISMATCH and zeros output.
        let mut gcm_key: *mut c_void = ptr::null_mut();
        assert_eq!(
            unsafe {
                BCryptSetProperty(aes_alg, w!("ChainingMode"), w!("ChainingModeGCM") as *mut u8, 32, 0)
            },
            STATUS_SUCCESS
        );
        assert_eq!(
            unsafe {
                BCryptGenerateSymmetricKey(
                    aes_alg,
                    &mut gcm_key,
                    ptr::null_mut(),
                    0,
                    secret32.as_ptr() as *mut u8,
                    16,
                    0,
                )
            },
            STATUS_SUCCESS
        );
        let mut nonce = [1u8; 12];
        let mut bad_tag = MOCK_TAG;
        bad_tag[15] ^= 0x01;
        let mut auth_info = BcryptAuthenticatedCipherModeInfo {
            cb_size: size_of::<BcryptAuthenticatedCipherModeInfo>() as u32,
            dw_info_version: 1,
            pb_nonce: nonce.as_mut_ptr(),
            cb_nonce: 12,
            pb_auth_data: ptr::null_mut(),
            cb_auth_data: 0,
            pb_tag: bad_tag.as_mut_ptr(),
            cb_tag: 16,
            pb_mac_context: ptr::null_mut(),
            cb_mac_context: 0,
            cb_aad: 0,
            cb_data: 0,
            dw_flags: 0,
        };
        let mut gcm_in = [0x33u8; 16];
        let mut gcm_out = [0x99u8; 16];
        MOCK_MODE.store(7, core::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            unsafe {
                BCryptDecrypt(
                    gcm_key,
                    gcm_in.as_mut_ptr(),
                    16,
                    (&mut auth_info as *mut BcryptAuthenticatedCipherModeInfo).cast::<c_void>(),
                    ptr::null_mut(),
                    0,
                    gcm_out.as_mut_ptr(),
                    16,
                    &mut out_len,
                    0,
                )
            },
            STATUS_AUTH_TAG_MISMATCH
        );
        assert_eq!(gcm_out, [0u8; 16]);

        // Matching tag succeeds.
        auth_info.pb_tag = MOCK_TAG.as_ptr() as *mut u8;
        assert_eq!(
            unsafe {
                BCryptDecrypt(
                    gcm_key,
                    gcm_in.as_mut_ptr(),
                    16,
                    (&mut auth_info as *mut BcryptAuthenticatedCipherModeInfo).cast::<c_void>(),
                    ptr::null_mut(),
                    0,
                    gcm_out.as_mut_ptr(),
                    16,
                    &mut out_len,
                    0,
                )
            },
            STATUS_SUCCESS
        );
        assert_eq!(gcm_out, [0xAAu8; 16]);

        // Finding 6: In-place CBC decryption (`input == output`) preserves trailing ciphertext as next IV.
        let mut iv = [0x01u8; 16];
        let mut inplace = [0u8; 32];
        for i in 0..16 {
            inplace[16 + i] = 0xD0 + (i as u8);
        }
        let expected_iv: [u8; 16] = inplace[16..32].try_into().unwrap();
        MOCK_MODE.store(8, core::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            unsafe {
                BCryptDecrypt(
                    sym_key,
                    inplace.as_mut_ptr(),
                    32,
                    ptr::null_mut(),
                    iv.as_mut_ptr(),
                    16,
                    inplace.as_mut_ptr(),
                    32,
                    &mut out_len,
                    0,
                )
            },
            STATUS_SUCCESS
        );
        assert_eq!(inplace, [0x55u8; 32]);
        assert_eq!(iv, expected_iv);

        unsafe {
            let _ = BCryptDestroyKey(gcm_key);
            let _ = BCryptDestroyKey(asym_key);
            let _ = BCryptDestroyKey(sym_key);
            let _ = BCryptCloseAlgorithmProvider(dsa_alg, 0);
            let _ = BCryptCloseAlgorithmProvider(rsa_alg, 0);
            let _ = BCryptCloseAlgorithmProvider(aes_alg, 0);
        }
        unix_abi::set_mock_handler(None);
    }

    #[test]
    fn pseudo_algorithms_magic_check_rejects_bogus_and_empty_handles() {
        let mut rng_buf = [0u8; 8];
        let mut prop_out = [0u8; 16];
        let mut prop_len = 0u32;
        let mut hash_handle: *mut c_void = ptr::null_mut();
        let mut digest = [0u8; 32];
        let mut dk = [0u8; 16];

        // Empty slots (hdr.magic == 0): idx 16 (AES_CMAC), 17 (AES_GMAC), 23 (3DES_112_CBC), 31 (DES_CBC), 37 (RC2_CBC)
        // Out-of-range index: 50 (0x321), huge (0x1000_0001)
        // Malformed low nibble: 0x003, 0x045
        for raw in [
            0x101usize, 0x111, 0x171, 0x1F1, 0x251, 0x321, 0x1000_0001, 0x003, 0x045,
        ] {
            let h = raw as *mut c_void;
            assert_eq!(
                unsafe { BCryptGenRandom(h, rng_buf.as_mut_ptr(), 8, 0) },
                STATUS_INVALID_HANDLE,
                "BCryptGenRandom accepted bogus pseudo-handle {raw:#x}"
            );
            assert_eq!(
                unsafe {
                    BCryptSetProperty(
                        h,
                        w!("ChainingMode"),
                        w!("ChainingModeCBC") as *mut u8,
                        32,
                        0,
                    )
                },
                STATUS_INVALID_HANDLE,
                "BCryptSetProperty accepted bogus pseudo-handle {raw:#x}"
            );
            assert_eq!(
                unsafe {
                    BCryptGetProperty(
                        h,
                        w!("AlgorithmName"),
                        prop_out.as_mut_ptr(),
                        prop_out.len() as u32,
                        &mut prop_len,
                        0,
                    )
                },
                STATUS_INVALID_HANDLE,
                "BCryptGetProperty accepted bogus pseudo-handle {raw:#x}"
            );
            assert_eq!(
                unsafe {
                    BCryptCreateHash(h, &mut hash_handle, ptr::null_mut(), 0, ptr::null_mut(), 0, 0)
                },
                STATUS_INVALID_HANDLE,
                "BCryptCreateHash accepted bogus pseudo-handle {raw:#x}"
            );
            assert_eq!(
                unsafe {
                    BCryptHash(
                        h,
                        ptr::null_mut(),
                        0,
                        rng_buf.as_mut_ptr(),
                        8,
                        digest.as_mut_ptr(),
                        32,
                    )
                },
                STATUS_INVALID_HANDLE,
                "BCryptHash accepted bogus pseudo-handle {raw:#x}"
            );
            assert_eq!(
                unsafe {
                    BCryptDeriveKeyPBKDF2(
                        h,
                        rng_buf.as_mut_ptr(),
                        8,
                        rng_buf.as_mut_ptr(),
                        8,
                        1,
                        dk.as_mut_ptr(),
                        16,
                        0,
                    )
                },
                STATUS_INVALID_HANDLE,
                "BCryptDeriveKeyPBKDF2 accepted bogus pseudo-handle {raw:#x}"
            );
        }

        // Valid non-RNG pseudo-handle (SHA256 = 0x41) keeps proper status codes.
        assert_eq!(
            unsafe { BCryptGenRandom(BCRYPT_SHA256_ALG_HANDLE, rng_buf.as_mut_ptr(), 8, 0) },
            STATUS_NOT_IMPLEMENTED
        );
        assert_eq!(
            unsafe {
                BCryptSetProperty(
                    BCRYPT_SHA256_ALG_HANDLE,
                    w!("ChainingMode"),
                    w!("ChainingModeCBC") as *mut u8,
                    32,
                    0,
                )
            },
            STATUS_ACCESS_DENIED
        );
    }
}
