//! Binary-exact `#[repr(C)]` ABI matching Wine's `dlls/bcrypt/bcrypt_internal.h`,
//! `dlls/bcrypt/gnutls.c` WoW64 structs, and `win32/dll/bcrypt/unix_abi.rs`.

#![allow(dead_code)]

use crate::runtime::NtStatus;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};

pub const STATUS_SUCCESS: NtStatus = 0x0000_0000;
pub const STATUS_INVALID_HANDLE: NtStatus = 0xC000_0008;
pub const STATUS_INVALID_PARAMETER: NtStatus = 0xC000_000D;
pub const STATUS_NO_MEMORY: NtStatus = 0xC000_0017;
pub const STATUS_BUFFER_TOO_SMALL: NtStatus = 0xC000_0023;
pub const STATUS_NOT_IMPLEMENTED: NtStatus = 0xC000_0002;
pub const STATUS_NOT_SUPPORTED: NtStatus = 0xC000_00BB;
pub const STATUS_INTERNAL_ERROR: NtStatus = 0xC000_00E5;
pub const STATUS_DLL_NOT_FOUND: NtStatus = 0xC000_0135;
pub const STATUS_INVALID_SIGNATURE: NtStatus = 0xC000_A000;

pub const MAGIC_DSS1: u32 =
    ('D' as u32) | (('S' as u32) << 8) | (('S' as u32) << 16) | (('1' as u32) << 24);
pub const MAGIC_DSS2: u32 =
    ('D' as u32) | (('S' as u32) << 8) | (('S' as u32) << 16) | (('2' as u32) << 24);
pub const MAGIC_KEY: u32 =
    (('K' as u32) << 24) | (('E' as u32) << 16) | (('Y' as u32) << 8) | ('0' as u32);

pub const KEY_FLAG_LEGACY_DSA_V2: u32 = 0x0000_0001;
pub const KEY_FLAG_FINALIZED: u32 = 0x0000_0002;
pub const KEY_FLAG_DH_PARAMS_SET: u32 = 0x0000_0004;

pub const KEY_EXPORT_FLAG_PUBLIC: u32 = 0x0000_0001;
pub const KEY_EXPORT_FLAG_RSA_FULL: u32 = 0x0000_0002;
pub const KEY_EXPORT_FLAG_DH_PARAMETERS: u32 = 0x0000_0004;

pub const KEY_IMPORT_FLAG_PUBLIC: u32 = 0x0000_0001;
pub const KEY_IMPORT_FLAG_DH_PARAMETERS: u32 = 0x0000_0002;

pub const BCRYPT_PAD_NONE: u32 = 0x0000_0001;
pub const BCRYPT_PAD_PKCS1: u32 = 0x0000_0002;
pub const BCRYPT_PAD_OAEP: u32 = 0x0000_0004;
pub const BCRYPT_PAD_PSS: u32 = 0x0000_0008;

pub const BCRYPT_RSAPUBLIC_MAGIC: u32 = 0x3141_5352;
pub const BCRYPT_RSAPRIVATE_MAGIC: u32 = 0x3241_5352;
pub const BCRYPT_RSAFULLPRIVATE_MAGIC: u32 = 0x3341_5352;
pub const BCRYPT_DSA_PUBLIC_MAGIC: u32 = 0x4250_5344;
pub const BCRYPT_DH_PUBLIC_MAGIC: u32 = 0x4250_4844;
pub const BCRYPT_DH_PRIVATE_MAGIC: u32 = 0x5650_4844;
pub const BCRYPT_DH_PARAMETERS_MAGIC: u32 = 0x4d50_4844;

pub const BCRYPT_ECDH_PUBLIC_P256_MAGIC: u32 = 0x314b_4345;
pub const BCRYPT_ECDH_PRIVATE_P256_MAGIC: u32 = 0x324b_4345;
pub const BCRYPT_ECDH_PUBLIC_P384_MAGIC: u32 = 0x334b_4345;
pub const BCRYPT_ECDH_PRIVATE_P384_MAGIC: u32 = 0x344b_4345;
pub const BCRYPT_ECDH_PUBLIC_P521_MAGIC: u32 = 0x354b_4345;
pub const BCRYPT_ECDH_PRIVATE_P521_MAGIC: u32 = 0x364b_4345;

pub const BCRYPT_ECDSA_PUBLIC_P256_MAGIC: u32 = 0x3153_4345;
pub const BCRYPT_ECDSA_PRIVATE_P256_MAGIC: u32 = 0x3253_4345;
pub const BCRYPT_ECDSA_PUBLIC_P384_MAGIC: u32 = 0x3353_4345;
pub const BCRYPT_ECDSA_PRIVATE_P384_MAGIC: u32 = 0x3453_4345;
pub const BCRYPT_ECDSA_PUBLIC_P521_MAGIC: u32 = 0x3553_4345;
pub const BCRYPT_ECDSA_PRIVATE_P521_MAGIC: u32 = 0x3653_4345;

pub const PUBLICKEYBLOB: u8 = 0x6;
pub const PRIVATEKEYBLOB: u8 = 0x7;
pub const CALG_DSS_SIGN: u32 = 0x0000_2200;

pub const ALG_ID_3DES: u32 = 0;
pub const ALG_ID_AES: u32 = 1;
pub const ALG_ID_RSA: u32 = 10;
pub const ALG_ID_DH: u32 = 11;
pub const ALG_ID_ECDH: u32 = 12;
pub const ALG_ID_ECDH_P256: u32 = 13;
pub const ALG_ID_ECDH_P384: u32 = 14;
pub const ALG_ID_ECDH_P521: u32 = 15;
pub const ALG_ID_RSA_SIGN: u32 = 16;
pub const ALG_ID_ECDSA: u32 = 17;
pub const ALG_ID_ECDSA_P256: u32 = 18;
pub const ALG_ID_ECDSA_P384: u32 = 19;
pub const ALG_ID_ECDSA_P521: u32 = 20;
pub const ALG_ID_DSA: u32 = 21;

pub const CHAIN_MODE_CBC: u32 = 0;
pub const CHAIN_MODE_ECB: u32 = 1;
pub const CHAIN_MODE_CFB: u32 = 2;
pub const CHAIN_MODE_CCM: u32 = 3;
pub const CHAIN_MODE_GCM: u32 = 4;

pub const ECC_CURVE_NONE: u32 = 0;
pub const ECC_CURVE_P256R1: u32 = 1;
pub const ECC_CURVE_P384R1: u32 = 2;
pub const ECC_CURVE_P521R1: u32 = 3;

pub const PRIVATE_DATA_SIZE: usize = 3;
pub const UNIX_FUNCS_COUNT: usize = 18;

pub type Ptr32 = u32;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Object {
    pub magic: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CriticalSection64 {
    pub debug_info: *mut c_void,
    pub lock_count: i32,
    pub recursion_count: i32,
    pub owning_thread: *mut c_void,
    pub lock_semaphore: *mut c_void,
    pub spin_count: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DssSeed {
    pub counter: u32,
    pub seed: [u8; 20],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeySymmetric {
    pub mode: u32,
    pub block_size: u32,
    pub vector: *mut u8,
    pub vector_len: u32,
    pub secret: *mut u8,
    pub secret_len: u32,
    pub cs: CriticalSection64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeyAsymmetric {
    pub bitlen: u32,
    pub curve_id: u32,
    pub flags: u32,
    pub dss_seed: DssSeed,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union KeyUnion {
    pub s: KeySymmetric,
    pub a: KeyAsymmetric,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Key {
    pub hdr: Object,
    pub alg_id: u32,
    pub private: [u64; PRIVATE_DATA_SIZE],
    pub u: KeyUnion,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeySymmetric32 {
    pub mode: u32,
    pub block_size: u32,
    pub vector: Ptr32,
    pub vector_len: u32,
    pub secret: Ptr32,
    pub secret_len: u32,
    pub __cs: [u32; 6],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union KeyUnion32 {
    pub s: KeySymmetric32,
    pub a: KeyAsymmetric,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Key32 {
    pub hdr: Object,
    pub alg_id: u32,
    pub private: [u64; PRIVATE_DATA_SIZE],
    pub u: KeyUnion32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeySymmetricSetAuthDataParams {
    pub key: *mut Key,
    pub auth_data: *mut u8,
    pub len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeySymmetricEncryptParams {
    pub key: *mut Key,
    pub input: *const u8,
    pub input_len: u32,
    pub output: *mut u8,
    pub output_len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeySymmetricDecryptParams {
    pub key: *mut Key,
    pub input: *const u8,
    pub input_len: u32,
    pub output: *mut u8,
    pub output_len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeySymmetricGetTagParams {
    pub key: *mut Key,
    pub tag: *mut u8,
    pub len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeyAsymmetricDecryptParams {
    pub key: *mut Key,
    pub input: *mut u8,
    pub input_len: u32,
    pub padding: *mut c_void,
    pub output: *mut u8,
    pub output_len: u32,
    pub ret_len: *mut u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeyAsymmetricEncryptParams {
    pub key: *mut Key,
    pub input: *mut u8,
    pub input_len: u32,
    pub padding: *mut c_void,
    pub output: *mut u8,
    pub output_len: u32,
    pub ret_len: *mut u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeyAsymmetricDuplicateParams {
    pub key_orig: *mut Key,
    pub key_copy: *mut Key,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeyAsymmetricSignParams {
    pub key: *mut Key,
    pub padding: *mut c_void,
    pub input: *mut u8,
    pub input_len: u32,
    pub output: *mut u8,
    pub output_len: u32,
    pub ret_len: *mut u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeyAsymmetricVerifyParams {
    pub key: *mut Key,
    pub padding: *mut c_void,
    pub hash: *mut u8,
    pub hash_len: u32,
    pub signature: *mut u8,
    pub signature_len: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeyAsymmetricExportParams {
    pub key: *mut Key,
    pub flags: u32,
    pub buf: *mut u8,
    pub len: u32,
    pub ret_len: *mut u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeyAsymmetricImportParams {
    pub key: *mut Key,
    pub flags: u32,
    pub buf: *mut u8,
    pub len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeyAsymmetricDeriveKeyParams {
    pub privkey: *mut Key,
    pub pubkey: *mut Key,
    pub output: *mut u8,
    pub output_len: u32,
    pub ret_len: *mut u32,
}

// WoW64 parameter structs matching `dlls/bcrypt/gnutls.c`.
#[repr(C)]
pub struct KeySymmetricSetAuthDataParams32 {
    pub key: Ptr32,
    pub auth_data: Ptr32,
    pub len: u32,
}

#[repr(C)]
pub struct KeySymmetricCryptParams32 {
    pub key: Ptr32,
    pub input: Ptr32,
    pub input_len: u32,
    pub output: Ptr32,
    pub output_len: u32,
}

#[repr(C)]
pub struct KeySymmetricGetTagParams32 {
    pub key: Ptr32,
    pub tag: Ptr32,
    pub len: u32,
}

#[repr(C)]
pub struct KeyAsymmetricCryptParams32 {
    pub key: Ptr32,
    pub input: Ptr32,
    pub input_len: u32,
    pub padding: Ptr32,
    pub output: Ptr32,
    pub output_len: u32,
    pub ret_len: Ptr32,
    pub flags: u32,
}

#[repr(C)]
pub struct KeyAsymmetricDuplicateParams32 {
    pub key_orig: Ptr32,
    pub key_copy: Ptr32,
}

#[repr(C)]
pub struct KeyAsymmetricSignParams32 {
    pub key: Ptr32,
    pub padding: Ptr32,
    pub input: Ptr32,
    pub input_len: u32,
    pub output: Ptr32,
    pub output_len: u32,
    pub ret_len: Ptr32,
    pub flags: u32,
}

#[repr(C)]
pub struct KeyAsymmetricVerifyParams32 {
    pub key: Ptr32,
    pub padding: Ptr32,
    pub hash: Ptr32,
    pub hash_len: u32,
    pub signature: Ptr32,
    pub signature_len: u32,
    pub flags: u32,
}

#[repr(C)]
pub struct KeyAsymmetricExportParams32 {
    pub key: Ptr32,
    pub flags: u32,
    pub buf: Ptr32,
    pub len: u32,
    pub ret_len: Ptr32,
}

#[repr(C)]
pub struct KeyAsymmetricImportParams32 {
    pub key: Ptr32,
    pub flags: u32,
    pub buf: Ptr32,
    pub len: u32,
}

#[repr(C)]
pub struct KeyAsymmetricDeriveKeyParams32 {
    pub privkey: Ptr32,
    pub pubkey: Ptr32,
    pub output: Ptr32,
    pub output_len: u32,
    pub ret_len: Ptr32,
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
pub struct BcryptPkcs1PaddingInfo {
    pub psz_alg_id: *const u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptPssPaddingInfo {
    pub psz_alg_id: *const u16,
    pub cb_salt: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BcryptOaepPaddingInfo {
    pub psz_alg_id: *const u16,
    pub pb_label: *mut u8,
    pub cb_label: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OaepPaddingInfo32 {
    pub psz_alg_id: Ptr32,
    pub pb_label: Ptr32,
    pub cb_label: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Pkcs1PaddingInfo32 {
    pub psz_alg_id: Ptr32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PssPaddingInfo32 {
    pub psz_alg_id: Ptr32,
    pub cb_salt: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BlobHeader {
    pub b_type: u8,
    pub b_version: u8,
    pub reserved: u16,
    pub ai_key_alg: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DssPubKey {
    pub magic: u32,
    pub bitlen: u32,
}

#[inline]
pub const fn len_from_bitlen(bitlen: u32) -> u32 {
    (bitlen >> 3) + if (bitlen & 7) != 0 { 1 } else { 0 }
}

const _: () = {
    assert!(size_of::<Object>() == 4);
    assert!(size_of::<CriticalSection64>() == 40);
    assert!(size_of::<DssSeed>() == 24);
    assert!(size_of::<KeySymmetric>() == 80);
    assert!(offset_of!(KeySymmetric, vector) == 8);
    assert!(offset_of!(KeySymmetric, secret) == 24);
    assert!(offset_of!(KeySymmetric, secret_len) == 32);
    assert!(offset_of!(KeySymmetric, cs) == 40);
    assert!(size_of::<KeyAsymmetric>() == 36);
    assert!(size_of::<Key>() == 112);
    assert!(offset_of!(Key, private) == 8);
    assert!(offset_of!(Key, u) == 32);

    assert!(size_of::<KeySymmetric32>() == 48);
    assert!(offset_of!(KeySymmetric32, secret) == 16);
    assert!(offset_of!(KeySymmetric32, secret_len) == 20);
    assert!(size_of::<Key32>() == 80);
    assert!(offset_of!(Key32, private) == 8);
    assert!(offset_of!(Key32, u) == 32);

    assert!(size_of::<KeySymmetricSetAuthDataParams>() == 24);
    assert!(size_of::<KeySymmetricEncryptParams>() == 40);
    assert!(size_of::<KeySymmetricDecryptParams>() == 40);
    assert!(size_of::<KeySymmetricGetTagParams>() == 24);
    assert!(size_of::<KeyAsymmetricDecryptParams>() == 64);
    assert!(size_of::<KeyAsymmetricEncryptParams>() == 64);
    assert!(size_of::<KeyAsymmetricDuplicateParams>() == 16);
    assert!(size_of::<KeyAsymmetricSignParams>() == 64);
    assert!(size_of::<KeyAsymmetricVerifyParams>() == 48);
    assert!(size_of::<KeyAsymmetricExportParams>() == 40);
    assert!(size_of::<KeyAsymmetricImportParams>() == 32);
    assert!(size_of::<KeyAsymmetricDeriveKeyParams>() == 40);

    assert!(size_of::<BcryptRsaKeyBlob>() == 24);
    assert!(size_of::<BcryptEccKeyBlob>() == 8);
    assert!(size_of::<BcryptDsaKeyBlob>() == 52);
    assert!(size_of::<BcryptDhKeyBlob>() == 8);
    assert!(size_of::<BcryptDhParameterHeader>() == 12);
    assert!(size_of::<BlobHeader>() == 8);
    assert!(size_of::<DssPubKey>() == 8);
};
