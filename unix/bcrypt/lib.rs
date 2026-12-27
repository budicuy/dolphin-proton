//! `#![no_std]` Rust ELF replacement for Wine's `x86_64-unix/bcrypt.so`.
//!
//! Exports the 18-entry `__wine_unix_call_funcs` and `__wine_unix_call_wow64_funcs`
//! tables matching `dlls/bcrypt/bcrypt_internal.h` and `dlls/bcrypt/gnutls.c`.
//! Symmetric AES/3DES execute purely in Rust (runtime `CPUID` AES-NI/PCLMULQDQ
//! with constant-time SW fallback); asymmetric ops lazily `dlopen` `libgnutls.so.30`
//! plus optional `libgmp.so.10` (DH) and `libgcrypt.so.20` (`BCRYPT_PAD_NONE`/OAEP/ECDH).

#![no_std]

#[path = "../common/dlopen.rs"]
mod dlopen;
#[path = "../common/runtime.rs"]
mod runtime;

mod abi;
mod aes;
mod aes_ni;
mod des3;
mod gnutls;

use abi::{
    ALG_ID_3DES, ALG_ID_AES, BCRYPT_PAD_OAEP, BCRYPT_PAD_PKCS1, BCRYPT_PAD_PSS,
    BcryptOaepPaddingInfo, BcryptPkcs1PaddingInfo, BcryptPssPaddingInfo, CHAIN_MODE_CBC,
    CHAIN_MODE_CCM, CHAIN_MODE_CFB, CHAIN_MODE_ECB, CHAIN_MODE_GCM, Key, Key32,
    KeyAsymmetricCryptParams32, KeyAsymmetricDecryptParams, KeyAsymmetricDeriveKeyParams,
    KeyAsymmetricDeriveKeyParams32, KeyAsymmetricDuplicateParams, KeyAsymmetricDuplicateParams32,
    KeyAsymmetricEncryptParams, KeyAsymmetricExportParams, KeyAsymmetricExportParams32,
    KeyAsymmetricImportParams, KeyAsymmetricImportParams32, KeyAsymmetricSignParams,
    KeyAsymmetricSignParams32, KeyAsymmetricVerifyParams, KeyAsymmetricVerifyParams32,
    KeySymmetricCryptParams32, KeySymmetricDecryptParams, KeySymmetricEncryptParams,
    KeySymmetricGetTagParams, KeySymmetricGetTagParams32, KeySymmetricSetAuthDataParams,
    KeySymmetricSetAuthDataParams32, OaepPaddingInfo32, Pkcs1PaddingInfo32, PssPaddingInfo32,
    STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
    UNIX_FUNCS_COUNT,
};
use aes::{AesKey, GcmState, aes_ccm_decrypt, aes_ccm_encrypt};
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;
use core::slice;
use des3::Des3Key;
use runtime::{NtStatus, UnixlibEntry, ptr32_to_const_ptr, ptr32_to_ptr, zeroize_bytes};

unsafe extern "C" {
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
}

enum SymCipher {
    AesEcb(AesKey),
    AesCbc { key: AesKey, iv: [u8; 16] },
    AesCfb8 { key: AesKey, iv: [u8; 16] },
    AesGcm(GcmState),
    AesCcm {
        key: [u8; 32],
        key_len: usize,
        nonce: [u8; 13],
        nonce_len: usize,
        aad: [u8; 128],
        aad_len: usize,
        tag: [u8; 16],
        has_tag: bool,
    },
    Des3Cbc { key: Des3Key, iv: [u8; 8] },
}

unsafe fn drop_sym_cipher(key: &mut Key) {
    let ptr = key.private[0] as *mut SymCipher;
    if ptr.is_null() {
        return;
    }
    unsafe {
        ptr::drop_in_place(ptr);
        zeroize_bytes(slice::from_raw_parts_mut(
            ptr.cast::<u8>(),
            size_of::<SymCipher>(),
        ));
        free(ptr.cast::<c_void>());
    }
    key.private[0] = 0;
}

unsafe fn alloc_sym_cipher(val: SymCipher) -> *mut SymCipher {
    let ptr = unsafe { calloc(1, size_of::<SymCipher>()) }.cast::<SymCipher>();
    if ptr.is_null() {
        return ptr::null_mut();
    }
    unsafe { ptr::write(ptr, val) };
    ptr
}

unsafe fn init_sym_cipher(key: &mut Key) -> Result<*mut SymCipher, NtStatus> {
    if key.private[0] != 0 {
        return Ok(key.private[0] as *mut SymCipher);
    }
    let s = unsafe { &key.u.s };
    if s.secret_len > 0 && s.secret.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let secret = if s.secret_len == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(s.secret, s.secret_len as usize) }
    };
    let vector = if s.vector.is_null() || s.vector_len == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(s.vector, s.vector_len as usize) }
    };

    let state = match key.alg_id {
        ALG_ID_3DES => match s.mode {
            CHAIN_MODE_CBC => {
                let Some(d3) = Des3Key::new(secret) else {
                    return Err(STATUS_INVALID_PARAMETER);
                };
                let mut iv = [0u8; 8];
                if !vector.is_empty() {
                    let n = vector.len().min(8);
                    iv[..n].copy_from_slice(&vector[..n]);
                }
                SymCipher::Des3Cbc { key: d3, iv }
            }
            _ => return Err(STATUS_NOT_SUPPORTED),
        },
        ALG_ID_AES => match s.mode {
            CHAIN_MODE_ECB => {
                let Some(aes) = AesKey::new(secret) else {
                    return Err(STATUS_NOT_SUPPORTED);
                };
                SymCipher::AesEcb(aes)
            }
            CHAIN_MODE_CBC => {
                let Some(aes) = AesKey::new(secret) else {
                    return Err(STATUS_NOT_SUPPORTED);
                };
                let mut iv = [0u8; 16];
                if !vector.is_empty() {
                    let n = vector.len().min(16);
                    iv[..n].copy_from_slice(&vector[..n]);
                }
                SymCipher::AesCbc { key: aes, iv }
            }
            CHAIN_MODE_CFB => {
                let Some(aes) = AesKey::new(secret) else {
                    return Err(STATUS_NOT_SUPPORTED);
                };
                let mut iv = [0u8; 16];
                if !vector.is_empty() {
                    let n = vector.len().min(16);
                    iv[..n].copy_from_slice(&vector[..n]);
                }
                SymCipher::AesCfb8 { key: aes, iv }
            }
            CHAIN_MODE_GCM => {
                let Some(gcm) = GcmState::new(secret, vector) else {
                    return Err(STATUS_INVALID_PARAMETER);
                };
                SymCipher::AesGcm(gcm)
            }
            CHAIN_MODE_CCM => {
                if !matches!(secret.len(), 16 | 24 | 32) || !(7..=13).contains(&vector.len()) {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let mut kb = [0u8; 32];
                kb[..secret.len()].copy_from_slice(secret);
                let mut nb = [0u8; 13];
                nb[..vector.len()].copy_from_slice(vector);
                SymCipher::AesCcm {
                    key: kb,
                    key_len: secret.len(),
                    nonce: nb,
                    nonce_len: vector.len(),
                    aad: [0u8; 128],
                    aad_len: 0,
                    tag: [0u8; 16],
                    has_tag: false,
                }
            }
            _ => return Err(STATUS_NOT_SUPPORTED),
        },
        _ => return Err(STATUS_NOT_SUPPORTED),
    };

    let ptr = unsafe { alloc_sym_cipher(state) };
    if ptr.is_null() {
        return Err(STATUS_NO_MEMORY);
    }
    key.private[0] = ptr as u64;
    Ok(ptr)
}

unsafe extern "C" fn key_symmetric_vector_reset(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let key = unsafe { &mut *(args as *mut Key) };
    unsafe { drop_sym_cipher(key) };
    STATUS_SUCCESS
}

unsafe extern "C" fn key_symmetric_set_auth_data(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &*(args as *const KeySymmetricSetAuthDataParams) };
    if p.key.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if p.auth_data.is_null() || p.len == 0 {
        return STATUS_SUCCESS;
    }
    let key = unsafe { &mut *p.key };
    let ptr = match unsafe { init_sym_cipher(key) } {
        Ok(c) => c,
        Err(st) => return st,
    };
    let aad = unsafe { slice::from_raw_parts(p.auth_data, p.len as usize) };
    match unsafe { &mut *ptr } {
        SymCipher::AesGcm(gcm) => {
            if gcm.add_auth(aad) {
                STATUS_SUCCESS
            } else {
                STATUS_INVALID_PARAMETER
            }
        }
        SymCipher::AesCcm {
            aad: buf, aad_len, ..
        } => {
            if *aad_len + aad.len() > buf.len() {
                return STATUS_NOT_SUPPORTED;
            }
            buf[*aad_len..*aad_len + aad.len()].copy_from_slice(aad);
            *aad_len += aad.len();
            STATUS_SUCCESS
        }
        _ => STATUS_NOT_SUPPORTED,
    }
}

unsafe fn sym_crypt(
    key_ptr: *mut Key,
    input: *const u8,
    input_len: u32,
    output: *mut u8,
    output_len: u32,
    encrypt: bool,
) -> NtStatus {
    if key_ptr.is_null()
        || (input_len > 0 && input.is_null())
        || (output_len > 0 && output.is_null())
        || output_len < input_len
    {
        return STATUS_INVALID_PARAMETER;
    }
    let key = unsafe { &mut *key_ptr };
    let ptr = match unsafe { init_sym_cipher(key) } {
        Ok(c) => c,
        Err(st) => return st,
    };
    let len = input_len as usize;
    let in_place = input == output;
    let cipher = unsafe { &mut *ptr };

    // Handle AES-GCM in-place vs disjoint cleanly without aliasing `&[u8]` and `&mut [u8]`.
    if let SymCipher::AesGcm(gcm) = cipher {
        if len == 0 {
            return STATUS_SUCCESS;
        }
        if in_place {
            let buf = unsafe { slice::from_raw_parts_mut(output, len) };
            if encrypt {
                gcm.encrypt_in_place(buf);
            } else {
                gcm.decrypt_in_place(buf);
            }
            return STATUS_SUCCESS;
        }
        let src = unsafe { slice::from_raw_parts(input, len) };
        let dst = unsafe { slice::from_raw_parts_mut(output, len) };
        let ok = if encrypt {
            gcm.encrypt(src, dst)
        } else {
            gcm.decrypt(src, dst)
        };
        return if ok {
            STATUS_SUCCESS
        } else {
            STATUS_INVALID_PARAMETER
        };
    }

    // For block/stream modes, copy into output first when disjoint or operate directly in-place.
    if len > 0 && !in_place {
        unsafe { ptr::copy(input, output, len) };
    }
    let buf = if len == 0 {
        &mut [][..]
    } else {
        unsafe { slice::from_raw_parts_mut(output, len) }
    };
    match cipher {
        SymCipher::AesEcb(aes) => {
            if len % 16 != 0 {
                return STATUS_INVALID_PARAMETER;
            }
            let mut blk = [0u8; 16];
            let mut out_b = [0u8; 16];
            let mut off = 0usize;
            while off < len {
                blk.copy_from_slice(&buf[off..off + 16]);
                if encrypt {
                    aes.encrypt_block(&blk, &mut out_b);
                } else {
                    aes.decrypt_block(&blk, &mut out_b);
                }
                buf[off..off + 16].copy_from_slice(&out_b);
                off += 16;
            }
            zeroize_bytes(&mut blk);
            zeroize_bytes(&mut out_b);
            STATUS_SUCCESS
        }
        SymCipher::AesCbc { key: aes, iv } => {
            if len % 16 != 0 {
                return STATUS_INVALID_PARAMETER;
            }
            let mut blk = [0u8; 16];
            let mut out_b = [0u8; 16];
            let mut off = 0usize;
            while off < len {
                blk.copy_from_slice(&buf[off..off + 16]);
                if encrypt {
                    for i in 0..16 {
                        blk[i] ^= iv[i];
                    }
                    aes.encrypt_block(&blk, iv);
                    buf[off..off + 16].copy_from_slice(iv);
                } else {
                    aes.decrypt_block(&blk, &mut out_b);
                    for i in 0..16 {
                        buf[off + i] = out_b[i] ^ iv[i];
                    }
                    *iv = blk;
                }
                off += 16;
            }
            zeroize_bytes(&mut blk);
            zeroize_bytes(&mut out_b);
            STATUS_SUCCESS
        }
        SymCipher::AesCfb8 { key: aes, iv } => {
            let mut ks = [0u8; 16];
            for b in buf.iter_mut() {
                aes.encrypt_block(iv, &mut ks);
                let orig = *b;
                let out_byte = orig ^ ks[0];
                *b = out_byte;
                iv.copy_within(1..16, 0);
                iv[15] = if encrypt { out_byte } else { orig };
            }
            zeroize_bytes(&mut ks);
            STATUS_SUCCESS
        }
        SymCipher::Des3Cbc { key: d3, iv } => {
            if len % 8 != 0 {
                return STATUS_INVALID_PARAMETER;
            }
            let mut blk = [0u8; 8];
            let mut out_b = [0u8; 8];
            let mut off = 0usize;
            while off < len {
                blk.copy_from_slice(&buf[off..off + 8]);
                if encrypt {
                    for i in 0..8 {
                        blk[i] ^= iv[i];
                    }
                    d3.encrypt_block(&blk, iv);
                    buf[off..off + 8].copy_from_slice(iv);
                } else {
                    d3.decrypt_block(&blk, &mut out_b);
                    for i in 0..8 {
                        buf[off + i] = out_b[i] ^ iv[i];
                    }
                    *iv = blk;
                }
                off += 8;
            }
            zeroize_bytes(&mut blk);
            zeroize_bytes(&mut out_b);
            STATUS_SUCCESS
        }
        SymCipher::AesCcm {
            key: kb,
            key_len,
            nonce,
            nonce_len,
            aad,
            aad_len,
            tag,
            has_tag,
        } => {
            let mut out_copy = if len == 0 {
                &mut [][..]
            } else {
                unsafe { slice::from_raw_parts_mut(output, len) }
            };
            // `buf` and `out_copy` would alias if we held both; re-read via temp stack or heap.
            let tmp = if len > 0 {
                let t = unsafe { calloc(1, len) }.cast::<u8>();
                if t.is_null() {
                    return STATUS_NO_MEMORY;
                }
                unsafe { ptr::copy_nonoverlapping(out_copy.as_ptr(), t, len) };
                t
            } else {
                ptr::null_mut()
            };
            let src = if len == 0 {
                &[][..]
            } else {
                unsafe { slice::from_raw_parts(tmp, len) }
            };
            let ok = if encrypt {
                aes_ccm_encrypt(
                    &kb[..*key_len],
                    &nonce[..*nonce_len],
                    &aad[..*aad_len],
                    src,
                    &mut out_copy,
                    tag,
                )
            } else {
                aes_ccm_decrypt(
                    &kb[..*key_len],
                    &nonce[..*nonce_len],
                    &aad[..*aad_len],
                    src,
                    &mut out_copy,
                    tag,
                )
            };
            if !tmp.is_null() {
                zeroize_bytes(unsafe { slice::from_raw_parts_mut(tmp, len) });
                unsafe { free(tmp.cast::<c_void>()) };
            }
            *has_tag = ok;
            if ok {
                STATUS_SUCCESS
            } else {
                STATUS_INVALID_PARAMETER
            }
        }
        SymCipher::AesGcm(_) => STATUS_SUCCESS,
    }
}

unsafe extern "C" fn key_symmetric_encrypt(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &*(args as *const KeySymmetricEncryptParams) };
    unsafe { sym_crypt(p.key, p.input, p.input_len, p.output, p.output_len, true) }
}

unsafe extern "C" fn key_symmetric_decrypt(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &*(args as *const KeySymmetricDecryptParams) };
    unsafe { sym_crypt(p.key, p.input, p.input_len, p.output, p.output_len, false) }
}

unsafe extern "C" fn key_symmetric_get_tag(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = unsafe { &*(args as *const KeySymmetricGetTagParams) };
    if p.key.is_null() || p.tag.is_null() || p.len > 16 {
        return STATUS_INVALID_PARAMETER;
    }
    let key = unsafe { &mut *p.key };
    let ptr = match unsafe { init_sym_cipher(key) } {
        Ok(c) => c,
        Err(st) => return st,
    };
    let out = unsafe { slice::from_raw_parts_mut(p.tag, p.len as usize) };
    match unsafe { &mut *ptr } {
        SymCipher::AesGcm(gcm) => {
            if gcm.compute_tag(out) {
                STATUS_SUCCESS
            } else {
                STATUS_INVALID_PARAMETER
            }
        }
        SymCipher::AesCcm { tag, has_tag, .. } if *has_tag => {
            out.copy_from_slice(&tag[..out.len()]);
            STATUS_SUCCESS
        }
        _ => STATUS_NOT_SUPPORTED,
    }
}

unsafe extern "C" fn key_symmetric_destroy(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let key = unsafe { &mut *(args as *mut Key) };
    unsafe { drop_sym_cipher(key) };
    STATUS_SUCCESS
}

// --- WoW64 32->64->32 thunks matching `dlls/bcrypt/gnutls.c` ---

union Padding64 {
    oaep: BcryptOaepPaddingInfo,
    pkcs1: BcryptPkcs1PaddingInfo,
    pss: BcryptPssPaddingInfo,
}

unsafe fn convert_padding32(pad32: u32, flags: u32, out: &mut Padding64) -> *mut c_void {
    if pad32 == 0 {
        return ptr::null_mut();
    }
    match flags {
        BCRYPT_PAD_OAEP => {
            let p = unsafe { &*ptr32_to_const_ptr::<OaepPaddingInfo32>(pad32) };
            out.oaep = BcryptOaepPaddingInfo {
                psz_alg_id: ptr32_to_const_ptr(p.psz_alg_id),
                pb_label: ptr32_to_ptr(p.pb_label),
                cb_label: p.cb_label,
            };
            (&raw mut out.oaep).cast::<c_void>()
        }
        BCRYPT_PAD_PKCS1 => {
            let p = unsafe { &*ptr32_to_const_ptr::<Pkcs1PaddingInfo32>(pad32) };
            out.pkcs1 = BcryptPkcs1PaddingInfo {
                psz_alg_id: ptr32_to_const_ptr(p.psz_alg_id),
            };
            (&raw mut out.pkcs1).cast::<c_void>()
        }
        BCRYPT_PAD_PSS => {
            let p = unsafe { &*ptr32_to_const_ptr::<PssPaddingInfo32>(pad32) };
            out.pss = BcryptPssPaddingInfo {
                psz_alg_id: ptr32_to_const_ptr(p.psz_alg_id),
                cb_salt: p.cb_salt,
            };
            (&raw mut out.pss).cast::<c_void>()
        }
        _ => ptr::null_mut(),
    }
}

unsafe fn sym_key_32to64(k32: &Key32) -> Key {
    let s32 = unsafe { &k32.u.s };
    Key {
        hdr: k32.hdr,
        alg_id: k32.alg_id,
        private: k32.private,
        u: abi::KeyUnion {
            s: abi::KeySymmetric {
                mode: s32.mode,
                block_size: s32.block_size,
                vector: ptr32_to_ptr(s32.vector),
                vector_len: s32.vector_len,
                secret: ptr32_to_ptr(s32.secret),
                secret_len: s32.secret_len,
                cs: abi::CriticalSection64 {
                    debug_info: ptr::null_mut(),
                    lock_count: 0,
                    recursion_count: 0,
                    owning_thread: ptr::null_mut(),
                    lock_semaphore: ptr::null_mut(),
                    spin_count: 0,
                },
            },
        },
    }
}

unsafe fn asym_key_32to64(k32: &Key32) -> Key {
    Key {
        hdr: k32.hdr,
        alg_id: k32.alg_id,
        private: k32.private,
        u: abi::KeyUnion {
            a: unsafe { k32.u.a },
        },
    }
}

unsafe fn put_asym_key32(src: &Key, dst: &mut Key32) {
    dst.private = src.private;
    unsafe {
        dst.u.a.curve_id = src.u.a.curve_id;
        dst.u.a.flags = src.u.a.flags;
        dst.u.a.dss_seed = src.u.a.dss_seed;
    }
}

unsafe extern "C" fn wow64_sym_vector_reset(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k32 = unsafe { &mut *(args as *mut Key32) };
    let mut k = unsafe { sym_key_32to64(k32) };
    let st = unsafe { key_symmetric_vector_reset((&raw mut k).cast::<c_void>()) };
    k32.private = k.private;
    st
}

unsafe extern "C" fn wow64_sym_set_auth_data(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const KeySymmetricSetAuthDataParams32) };
    let k32_ptr = ptr32_to_ptr::<Key32>(p32.key);
    if k32_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k32 = unsafe { &mut *k32_ptr };
    let mut k = unsafe { sym_key_32to64(k32) };
    let mut p = KeySymmetricSetAuthDataParams {
        key: &raw mut k,
        auth_data: ptr32_to_ptr(p32.auth_data),
        len: p32.len,
    };
    let st = unsafe { key_symmetric_set_auth_data((&raw mut p).cast::<c_void>()) };
    k32.private = k.private;
    st
}

unsafe extern "C" fn wow64_sym_encrypt(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const KeySymmetricCryptParams32) };
    let k32_ptr = ptr32_to_ptr::<Key32>(p32.key);
    if k32_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k32 = unsafe { &mut *k32_ptr };
    let mut k = unsafe { sym_key_32to64(k32) };
    let st = unsafe {
        sym_crypt(
            &raw mut k,
            ptr32_to_const_ptr(p32.input),
            p32.input_len,
            ptr32_to_ptr(p32.output),
            p32.output_len,
            true,
        )
    };
    k32.private = k.private;
    st
}

unsafe extern "C" fn wow64_sym_decrypt(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const KeySymmetricCryptParams32) };
    let k32_ptr = ptr32_to_ptr::<Key32>(p32.key);
    if k32_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k32 = unsafe { &mut *k32_ptr };
    let mut k = unsafe { sym_key_32to64(k32) };
    let st = unsafe {
        sym_crypt(
            &raw mut k,
            ptr32_to_const_ptr(p32.input),
            p32.input_len,
            ptr32_to_ptr(p32.output),
            p32.output_len,
            false,
        )
    };
    k32.private = k.private;
    st
}

unsafe extern "C" fn wow64_sym_get_tag(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const KeySymmetricGetTagParams32) };
    let k32_ptr = ptr32_to_ptr::<Key32>(p32.key);
    if k32_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k32 = unsafe { &mut *k32_ptr };
    let mut k = unsafe { sym_key_32to64(k32) };
    let mut p = KeySymmetricGetTagParams {
        key: &raw mut k,
        tag: ptr32_to_ptr(p32.tag),
        len: p32.len,
    };
    let st = unsafe { key_symmetric_get_tag((&raw mut p).cast::<c_void>()) };
    k32.private = k.private;
    st
}

unsafe extern "C" fn wow64_sym_destroy(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k32 = unsafe { &mut *(args as *mut Key32) };
    let mut k = unsafe { sym_key_32to64(k32) };
    let st = unsafe { key_symmetric_destroy((&raw mut k).cast::<c_void>()) };
    k32.private = k.private;
    st
}

unsafe extern "C" fn wow64_asym_generate(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k32 = unsafe { &mut *(args as *mut Key32) };
    let mut k = unsafe { asym_key_32to64(k32) };
    let st = unsafe { gnutls::key_asymmetric_generate((&raw mut k).cast::<c_void>()) };
    unsafe { put_asym_key32(&k, k32) };
    st
}

unsafe extern "C" fn wow64_asym_decrypt(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const KeyAsymmetricCryptParams32) };
    let k32_ptr = ptr32_to_ptr::<Key32>(p32.key);
    if k32_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k32 = unsafe { &mut *k32_ptr };
    let mut k = unsafe { asym_key_32to64(k32) };
    let mut pad = Padding64 {
        pkcs1: BcryptPkcs1PaddingInfo {
            psz_alg_id: ptr::null(),
        },
    };
    let mut p = KeyAsymmetricDecryptParams {
        key: &raw mut k,
        input: ptr32_to_ptr(p32.input),
        input_len: p32.input_len,
        padding: unsafe { convert_padding32(p32.padding, p32.flags, &mut pad) },
        output: ptr32_to_ptr(p32.output),
        output_len: p32.output_len,
        ret_len: ptr32_to_ptr(p32.ret_len),
        flags: p32.flags,
    };
    let st = unsafe { gnutls::key_asymmetric_decrypt((&raw mut p).cast::<c_void>()) };
    unsafe { put_asym_key32(&k, k32) };
    st
}

unsafe extern "C" fn wow64_asym_encrypt(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const KeyAsymmetricCryptParams32) };
    let k32_ptr = ptr32_to_ptr::<Key32>(p32.key);
    if k32_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k32 = unsafe { &mut *k32_ptr };
    let mut k = unsafe { asym_key_32to64(k32) };
    let mut pad = Padding64 {
        pkcs1: BcryptPkcs1PaddingInfo {
            psz_alg_id: ptr::null(),
        },
    };
    let mut p = KeyAsymmetricEncryptParams {
        key: &raw mut k,
        input: ptr32_to_ptr(p32.input),
        input_len: p32.input_len,
        padding: unsafe { convert_padding32(p32.padding, p32.flags, &mut pad) },
        output: ptr32_to_ptr(p32.output),
        output_len: p32.output_len,
        ret_len: ptr32_to_ptr(p32.ret_len),
        flags: p32.flags,
    };
    let st = unsafe { gnutls::key_asymmetric_encrypt((&raw mut p).cast::<c_void>()) };
    unsafe { put_asym_key32(&k, k32) };
    st
}

unsafe extern "C" fn wow64_asym_duplicate(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const KeyAsymmetricDuplicateParams32) };
    let orig_ptr = ptr32_to_ptr::<Key32>(p32.key_orig);
    let copy_ptr = ptr32_to_ptr::<Key32>(p32.key_copy);
    if orig_ptr.is_null() || copy_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let orig32 = unsafe { &*orig_ptr };
    let copy32 = unsafe { &mut *copy_ptr };
    let mut orig = unsafe { asym_key_32to64(orig32) };
    let mut copy = unsafe { asym_key_32to64(copy32) };
    let mut p = KeyAsymmetricDuplicateParams {
        key_orig: &raw mut orig,
        key_copy: &raw mut copy,
    };
    let st = unsafe { gnutls::key_asymmetric_duplicate((&raw mut p).cast::<c_void>()) };
    unsafe { put_asym_key32(&copy, copy32) };
    st
}

unsafe extern "C" fn wow64_asym_sign(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const KeyAsymmetricSignParams32) };
    let k32_ptr = ptr32_to_ptr::<Key32>(p32.key);
    if k32_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k32 = unsafe { &mut *k32_ptr };
    let mut k = unsafe { asym_key_32to64(k32) };
    let mut pad = Padding64 {
        pkcs1: BcryptPkcs1PaddingInfo {
            psz_alg_id: ptr::null(),
        },
    };
    let mut p = KeyAsymmetricSignParams {
        key: &raw mut k,
        padding: unsafe { convert_padding32(p32.padding, p32.flags, &mut pad) },
        input: ptr32_to_ptr(p32.input),
        input_len: p32.input_len,
        output: ptr32_to_ptr(p32.output),
        output_len: p32.output_len,
        ret_len: ptr32_to_ptr(p32.ret_len),
        flags: p32.flags,
    };
    let st = unsafe { gnutls::key_asymmetric_sign((&raw mut p).cast::<c_void>()) };
    unsafe { put_asym_key32(&k, k32) };
    st
}

unsafe extern "C" fn wow64_asym_verify(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const KeyAsymmetricVerifyParams32) };
    let k32_ptr = ptr32_to_ptr::<Key32>(p32.key);
    if k32_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k32 = unsafe { &mut *k32_ptr };
    let mut k = unsafe { asym_key_32to64(k32) };
    let mut pad = Padding64 {
        pkcs1: BcryptPkcs1PaddingInfo {
            psz_alg_id: ptr::null(),
        },
    };
    let mut p = KeyAsymmetricVerifyParams {
        key: &raw mut k,
        padding: unsafe { convert_padding32(p32.padding, p32.flags, &mut pad) },
        hash: ptr32_to_ptr(p32.hash),
        hash_len: p32.hash_len,
        signature: ptr32_to_ptr(p32.signature),
        signature_len: p32.signature_len,
        flags: p32.flags,
    };
    let st = unsafe { gnutls::key_asymmetric_verify((&raw mut p).cast::<c_void>()) };
    unsafe { put_asym_key32(&k, k32) };
    st
}

unsafe extern "C" fn wow64_asym_destroy(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k32 = unsafe { &mut *(args as *mut Key32) };
    let mut k = unsafe { asym_key_32to64(k32) };
    let st = unsafe { gnutls::key_asymmetric_destroy((&raw mut k).cast::<c_void>()) };
    k32.private = k.private;
    st
}

unsafe extern "C" fn wow64_asym_export(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const KeyAsymmetricExportParams32) };
    let k32_ptr = ptr32_to_ptr::<Key32>(p32.key);
    if k32_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k32 = unsafe { &mut *k32_ptr };
    let mut k = unsafe { asym_key_32to64(k32) };
    let mut p = KeyAsymmetricExportParams {
        key: &raw mut k,
        flags: p32.flags,
        buf: ptr32_to_ptr(p32.buf),
        len: p32.len,
        ret_len: ptr32_to_ptr(p32.ret_len),
    };
    let st = unsafe { gnutls::key_asymmetric_export((&raw mut p).cast::<c_void>()) };
    unsafe { put_asym_key32(&k, k32) };
    st
}

unsafe extern "C" fn wow64_asym_import(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const KeyAsymmetricImportParams32) };
    let k32_ptr = ptr32_to_ptr::<Key32>(p32.key);
    if k32_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let k32 = unsafe { &mut *k32_ptr };
    let mut k = unsafe { asym_key_32to64(k32) };
    let mut p = KeyAsymmetricImportParams {
        key: &raw mut k,
        flags: p32.flags,
        buf: ptr32_to_ptr(p32.buf),
        len: p32.len,
    };
    let st = unsafe { gnutls::key_asymmetric_import((&raw mut p).cast::<c_void>()) };
    unsafe { put_asym_key32(&k, k32) };
    st
}

unsafe extern "C" fn wow64_asym_derive_key(args: *mut c_void) -> NtStatus {
    if args.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p32 = unsafe { &*(args as *const KeyAsymmetricDeriveKeyParams32) };
    let priv_ptr = ptr32_to_ptr::<Key32>(p32.privkey);
    let pub_ptr = ptr32_to_ptr::<Key32>(p32.pubkey);
    if priv_ptr.is_null() || pub_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let priv32 = unsafe { &mut *priv_ptr };
    let pub32 = unsafe { &mut *pub_ptr };
    let mut privk = unsafe { asym_key_32to64(priv32) };
    let mut pubk = unsafe { asym_key_32to64(pub32) };
    let mut p = KeyAsymmetricDeriveKeyParams {
        privkey: &raw mut privk,
        pubkey: &raw mut pubk,
        output: ptr32_to_ptr(p32.output),
        output_len: p32.output_len,
        ret_len: ptr32_to_ptr(p32.ret_len),
    };
    let st = unsafe { gnutls::key_asymmetric_derive_key((&raw mut p).cast::<c_void>()) };
    unsafe {
        put_asym_key32(&privk, priv32);
        put_asym_key32(&pubk, pub32);
    }
    st
}

#[unsafe(no_mangle)]
pub static __wine_unix_call_funcs: [UnixlibEntry; UNIX_FUNCS_COUNT] = [
    gnutls::process_attach,
    gnutls::process_detach,
    key_symmetric_vector_reset,
    key_symmetric_set_auth_data,
    key_symmetric_encrypt,
    key_symmetric_decrypt,
    key_symmetric_get_tag,
    key_symmetric_destroy,
    gnutls::key_asymmetric_generate,
    gnutls::key_asymmetric_decrypt,
    gnutls::key_asymmetric_encrypt,
    gnutls::key_asymmetric_duplicate,
    gnutls::key_asymmetric_sign,
    gnutls::key_asymmetric_verify,
    gnutls::key_asymmetric_destroy,
    gnutls::key_asymmetric_export,
    gnutls::key_asymmetric_import,
    gnutls::key_asymmetric_derive_key,
];

#[unsafe(no_mangle)]
pub static __wine_unix_call_wow64_funcs: [UnixlibEntry; UNIX_FUNCS_COUNT] = [
    gnutls::process_attach,
    gnutls::process_detach,
    wow64_sym_vector_reset,
    wow64_sym_set_auth_data,
    wow64_sym_encrypt,
    wow64_sym_decrypt,
    wow64_sym_get_tag,
    wow64_sym_destroy,
    wow64_asym_generate,
    wow64_asym_decrypt,
    wow64_asym_encrypt,
    wow64_asym_duplicate,
    wow64_asym_sign,
    wow64_asym_verify,
    wow64_asym_destroy,
    wow64_asym_export,
    wow64_asym_import,
    wow64_asym_derive_key,
];
