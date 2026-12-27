//! Binary-exact `#[repr(C)]` ABI matching Wine's `dlls/bcrypt/bcrypt_internal.h`
//! and `WINE_UNIX_CALL` dispatch into `x86_64-unix/bcrypt.so`.

use core::ffi::c_void;
use core::mem::{offset_of, size_of};
#[cfg(all(target_os = "windows", not(test)))]
use core::ptr;
#[cfg(all(target_os = "windows", not(test)))]
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

pub const MAGIC_DSS1: u32 =
    ('D' as u32) | (('S' as u32) << 8) | (('S' as u32) << 16) | (('1' as u32) << 24);
pub const MAGIC_DSS2: u32 =
    ('D' as u32) | (('S' as u32) << 8) | (('S' as u32) << 16) | (('2' as u32) << 24);

pub const MAGIC_ALG: u32 =
    (('A' as u32) << 24) | (('L' as u32) << 16) | (('G' as u32) << 8) | ('0' as u32);
pub const MAGIC_HASH: u32 =
    (('H' as u32) << 24) | (('A' as u32) << 16) | (('S' as u32) << 8) | ('H' as u32);
pub const MAGIC_KEY: u32 =
    (('K' as u32) << 24) | (('E' as u32) << 16) | (('Y' as u32) << 8) | ('0' as u32);
pub const MAGIC_SECRET: u32 =
    (('S' as u32) << 24) | (('C' as u32) << 16) | (('R' as u32) << 8) | ('T' as u32);

pub const KEY_FLAG_LEGACY_DSA_V2: u32 = 0x0000_0001;
pub const KEY_FLAG_FINALIZED: u32 = 0x0000_0002;
#[allow(dead_code)]
pub const KEY_FLAG_DH_PARAMS_SET: u32 = 0x0000_0004;

pub const KEY_EXPORT_FLAG_PUBLIC: u32 = 0x0000_0001;
pub const KEY_EXPORT_FLAG_RSA_FULL: u32 = 0x0000_0002;
pub const KEY_EXPORT_FLAG_DH_PARAMETERS: u32 = 0x0000_0004;

pub const KEY_IMPORT_FLAG_PUBLIC: u32 = 0x0000_0001;
pub const KEY_IMPORT_FLAG_DH_PARAMETERS: u32 = 0x0000_0002;

pub const PRIVATE_DATA_SIZE: usize = 3;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Object {
    pub magic: u32,
}

#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AlgId {
    /* cipher */
    Des3 = 0,
    Aes = 1,
    Rc4 = 2,

    /* hash */
    Sha256 = 3,
    Sha384 = 4,
    Sha512 = 5,
    Sha1 = 6,
    Md5 = 7,
    Md4 = 8,
    Md2 = 9,

    /* asymmetric encryption */
    Rsa = 10,

    /* secret agreement */
    Dh = 11,
    Ecdh = 12,
    EcdhP256 = 13,
    EcdhP384 = 14,
    EcdhP521 = 15,

    /* signature */
    RsaSign = 16,
    Ecdsa = 17,
    EcdsaP256 = 18,
    EcdsaP384 = 19,
    EcdsaP521 = 20,
    Dsa = 21,

    /* rng */
    Rng = 22,

    /* key derivation */
    Pbkdf2 = 23,
}

impl AlgId {
    pub const COUNT: usize = 24;

    pub const fn from_index(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::Des3),
            1 => Some(Self::Aes),
            2 => Some(Self::Rc4),
            3 => Some(Self::Sha256),
            4 => Some(Self::Sha384),
            5 => Some(Self::Sha512),
            6 => Some(Self::Sha1),
            7 => Some(Self::Md5),
            8 => Some(Self::Md4),
            9 => Some(Self::Md2),
            10 => Some(Self::Rsa),
            11 => Some(Self::Dh),
            12 => Some(Self::Ecdh),
            13 => Some(Self::EcdhP256),
            14 => Some(Self::EcdhP384),
            15 => Some(Self::EcdhP521),
            16 => Some(Self::RsaSign),
            17 => Some(Self::Ecdsa),
            18 => Some(Self::EcdsaP256),
            19 => Some(Self::EcdsaP384),
            20 => Some(Self::EcdsaP521),
            21 => Some(Self::Dsa),
            22 => Some(Self::Rng),
            23 => Some(Self::Pbkdf2),
            _ => None,
        }
    }
}

#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChainMode {
    Cbc = 0,
    Ecb = 1,
    Cfb = 2,
    Ccm = 3,
    Gcm = 4,
}

#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EccCurveId {
    None = 0,
    P256R1 = 1,
    P384R1 = 2,
    P521R1 = 3,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Algorithm {
    pub hdr: Object,
    pub id: AlgId,
    pub mode: ChainMode,
    pub flags: u32,
    pub curve_id: EccCurveId,
}

/// Win64 `RTL_CRITICAL_SECTION` / `CRITICAL_SECTION` (40 bytes).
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
    pub mode: ChainMode,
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
    pub curve_id: EccCurveId,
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
    pub alg_id: AlgId,
    pub private: [u64; PRIVATE_DATA_SIZE],
    pub u: KeyUnion,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Secret {
    pub hdr: Object,
    pub privkey: *mut Key,
    pub pubkey: *mut Key,
}

#[repr(C)]
pub struct KeySymmetricSetAuthDataParams {
    pub key: *mut Key,
    pub auth_data: *mut u8,
    pub len: u32,
}

#[repr(C)]
pub struct KeySymmetricEncryptParams {
    pub key: *mut Key,
    pub input: *const u8,
    pub input_len: u32,
    pub output: *mut u8,
    pub output_len: u32,
}

#[repr(C)]
pub struct KeySymmetricDecryptParams {
    pub key: *mut Key,
    pub input: *const u8,
    pub input_len: u32,
    pub output: *mut u8,
    pub output_len: u32,
}

#[repr(C)]
pub struct KeySymmetricGetTagParams {
    pub key: *mut Key,
    pub tag: *mut u8,
    pub len: u32,
}

#[repr(C)]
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
pub struct KeyAsymmetricDuplicateParams {
    pub key_orig: *mut Key,
    pub key_copy: *mut Key,
}

#[repr(C)]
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
pub struct KeyAsymmetricExportParams {
    pub key: *mut Key,
    pub flags: u32,
    pub buf: *mut u8,
    pub len: u32,
    pub ret_len: *mut u32,
}

#[repr(C)]
pub struct KeyAsymmetricImportParams {
    pub key: *mut Key,
    pub flags: u32,
    pub buf: *mut u8,
    pub len: u32,
}

#[repr(C)]
pub struct KeyAsymmetricDeriveKeyParams {
    pub privkey: *mut Key,
    pub pubkey: *mut Key,
    pub output: *mut u8,
    pub output_len: u32,
    pub ret_len: *mut u32,
}

#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyFuncs {
    ProcessAttach = 0,
    ProcessDetach = 1,
    KeySymmetricVectorReset = 2,
    KeySymmetricSetAuthData = 3,
    KeySymmetricEncrypt = 4,
    KeySymmetricDecrypt = 5,
    KeySymmetricGetTag = 6,
    KeySymmetricDestroy = 7,
    KeyAsymmetricGenerate = 8,
    KeyAsymmetricDecrypt = 9,
    KeyAsymmetricEncrypt = 10,
    KeyAsymmetricDuplicate = 11,
    KeyAsymmetricSign = 12,
    KeyAsymmetricVerify = 13,
    KeyAsymmetricDestroy = 14,
    KeyAsymmetricExport = 15,
    KeyAsymmetricImport = 16,
    KeyAsymmetricDeriveKey = 17,
    Count = 18,
}

#[inline]
pub const fn len_from_bitlen(bitlen: u32) -> u32 {
    (bitlen >> 3) + if (bitlen & 7) != 0 { 1 } else { 0 }
}

// Compile-time ABI pins cross-checked against `bcrypt_internal.h` via `x86_64-w64-mingw32-clang`.
const _: () = {
    assert!(KeyFuncs::Count as usize == 18);
    assert!(size_of::<Object>() == 4);
    assert!(size_of::<AlgId>() == 4);
    assert!(size_of::<ChainMode>() == 4);
    assert!(size_of::<EccCurveId>() == 4);
    assert!(size_of::<Algorithm>() == 20);
    assert!(size_of::<DssSeed>() == 24);
    assert!(size_of::<CriticalSection64>() == 40);
    assert!(offset_of!(CriticalSection64, lock_count) == 8);
    assert!(offset_of!(CriticalSection64, recursion_count) == 12);
    assert!(offset_of!(CriticalSection64, owning_thread) == 16);
    assert!(offset_of!(CriticalSection64, lock_semaphore) == 24);
    assert!(offset_of!(CriticalSection64, spin_count) == 32);

    assert!(size_of::<KeySymmetric>() == 80);
    assert!(offset_of!(KeySymmetric, mode) == 0);
    assert!(offset_of!(KeySymmetric, block_size) == 4);
    assert!(offset_of!(KeySymmetric, vector) == 8);
    assert!(offset_of!(KeySymmetric, vector_len) == 16);
    assert!(offset_of!(KeySymmetric, secret) == 24);
    assert!(offset_of!(KeySymmetric, secret_len) == 32);
    assert!(offset_of!(KeySymmetric, cs) == 40);

    assert!(size_of::<KeyAsymmetric>() == 36);
    assert!(offset_of!(KeyAsymmetric, bitlen) == 0);
    assert!(offset_of!(KeyAsymmetric, curve_id) == 4);
    assert!(offset_of!(KeyAsymmetric, flags) == 8);
    assert!(offset_of!(KeyAsymmetric, dss_seed) == 12);

    assert!(size_of::<Key>() == 112);
    assert!(offset_of!(Key, hdr) == 0);
    assert!(offset_of!(Key, alg_id) == 4);
    assert!(offset_of!(Key, private) == 8);
    assert!(offset_of!(Key, u) == 32);

    assert!(size_of::<Secret>() == 24);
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
};

#[cfg(all(target_os = "windows", not(test)))]
mod bridge {
    use super::*;

    const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;
    const STATUS_DLL_NOT_FOUND: i32 = 0xC000_0135u32 as i32;
    const MEMORY_WINE_LOAD_UNIX_LIB: u32 = 1000;
    const CURRENT_PROCESS: *mut c_void = usize::MAX as *mut c_void;

    type UnixCallDispatcher = unsafe extern "system" fn(u64, u32, *mut c_void) -> i32;

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    unsafe extern "system" {
        fn NtQueryVirtualMemory(
            process: *mut c_void,
            base_address: *const c_void,
            info_class: u32,
            buffer: *mut c_void,
            length: usize,
            return_length: *mut usize,
        ) -> i32;
        fn LdrGetDllHandle(
            search_path: *const u16,
            characteristics: *const u32,
            dll_name: *const UnicodeString,
            module: *mut *mut c_void,
        ) -> i32;
        fn RtlFindExportedRoutineByName(
            module: *mut c_void,
            name: *const u8,
        ) -> *mut c_void;
    }

    static UNIXLIB_HANDLE: AtomicU64 = AtomicU64::new(0);
    static UNIX_DISPATCHER: AtomicUsize = AtomicUsize::new(0);

    #[inline]
    pub fn is_available() -> bool {
        UNIXLIB_HANDLE.load(Ordering::Acquire) != 0
    }

    unsafe fn resolve_dispatcher() -> usize {
        const NTDLL_W: [u16; 10] = [
            b'n' as u16,
            b't' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            b'.' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            0,
        ];
        const DISP_NAME: &[u8] = b"__wine_unix_call_dispatcher\0";

        let us = UnicodeString {
            length: 18,
            maximum_length: 20,
            buffer: NTDLL_W.as_ptr() as *mut u16,
        };
        let mut module: *mut c_void = ptr::null_mut();
        if unsafe { LdrGetDllHandle(ptr::null(), ptr::null(), &us, &mut module) } != 0
            || module.is_null()
        {
            return 0;
        }
        let slot = unsafe { RtlFindExportedRoutineByName(module, DISP_NAME.as_ptr()) }
            as *const usize;
        if slot.is_null() {
            return 0;
        }
        // `ntdll!__wine_unix_call_dispatcher` is an exported data slot holding the function pointer.
        unsafe { *slot }
    }

    pub unsafe fn init(hinst: *mut c_void) {
        let mut handle: u64 = 0;
        let status = unsafe {
            NtQueryVirtualMemory(
                CURRENT_PROCESS,
                hinst,
                MEMORY_WINE_LOAD_UNIX_LIB,
                (&mut handle as *mut u64).cast::<c_void>(),
                size_of::<u64>(),
                ptr::null_mut(),
            )
        };
        if status != 0 || handle == 0 {
            UNIXLIB_HANDLE.store(0, Ordering::Release);
            return;
        }

        let disp = unsafe { resolve_dispatcher() };
        if disp == 0 {
            UNIXLIB_HANDLE.store(0, Ordering::Release);
            return;
        }
        UNIX_DISPATCHER.store(disp, Ordering::Release);
        UNIXLIB_HANDLE.store(handle, Ordering::Release);

        let attach_status = unsafe { call(KeyFuncs::ProcessAttach, ptr::null_mut()) };
        if attach_status != 0 {
            UNIXLIB_HANDLE.store(0, Ordering::Release);
        }
    }

    pub unsafe fn detach() {
        let handle = UNIXLIB_HANDLE.swap(0, Ordering::AcqRel);
        if handle == 0 {
            return;
        }
        let disp = UNIX_DISPATCHER.load(Ordering::Acquire);
        if disp != 0 {
            let func: UnixCallDispatcher = unsafe { core::mem::transmute(disp) };
            let _ = unsafe { func(handle, KeyFuncs::ProcessDetach as u32, ptr::null_mut()) };
        }
    }

    pub unsafe fn call(func_id: KeyFuncs, args: *mut c_void) -> i32 {
        let handle = UNIXLIB_HANDLE.load(Ordering::Acquire);
        if handle == 0 {
            return STATUS_NOT_IMPLEMENTED;
        }
        let mut disp = UNIX_DISPATCHER.load(Ordering::Acquire);
        if disp == 0 {
            disp = unsafe { resolve_dispatcher() };
            if disp == 0 {
                return STATUS_DLL_NOT_FOUND;
            }
            UNIX_DISPATCHER.store(disp, Ordering::Release);
        }
        let func: UnixCallDispatcher = unsafe { core::mem::transmute(disp) };
        unsafe { func(handle, func_id as u32, args) }
    }
}

#[cfg(not(all(target_os = "windows", not(test))))]
mod bridge {
    use super::*;

    const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;

    #[cfg(test)]
    pub type MockHandler = unsafe fn(KeyFuncs, *mut c_void) -> i32;

    #[cfg(test)]
    static MOCK_FN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

    #[cfg(test)]
    pub fn set_mock_handler(handler: Option<MockHandler>) {
        let addr = match handler {
            Some(f) => f as usize,
            None => 0,
        };
        MOCK_FN.store(addr, core::sync::atomic::Ordering::SeqCst);
    }

    #[inline]
    pub fn is_available() -> bool {
        #[cfg(test)]
        {
            MOCK_FN.load(core::sync::atomic::Ordering::SeqCst) != 0
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    #[allow(dead_code)]
    pub unsafe fn init(_hinst: *mut c_void) {}

    #[allow(dead_code)]
    pub unsafe fn detach() {}

    pub unsafe fn call(func_id: KeyFuncs, args: *mut c_void) -> i32 {
        #[cfg(test)]
        {
            let addr = MOCK_FN.load(core::sync::atomic::Ordering::SeqCst);
            if addr != 0 {
                let func: MockHandler = unsafe { core::mem::transmute(addr) };
                return unsafe { func(func_id, args) };
            }
        }
        STATUS_NOT_IMPLEMENTED
    }
}

pub use bridge::{call, detach, init, is_available};
#[cfg(test)]
pub use bridge::set_mock_handler;
