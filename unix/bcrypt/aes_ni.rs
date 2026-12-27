//! Runtime `CPUID`-guarded AES-NI and PCLMULQDQ kernels (`x86_64` SSE2 + AES + PCLMULQDQ).
//!
//! No `#[target_feature(enable = "aes,pclmulqdq")]` function may be called unless
//! `has_aes_pclmul()` returned `true`. Compiled cleanly under default `DOLPHIN_MARCH=x86-64-v3`.

#[cfg(not(test))]
use crate::aes::aes_zeroize;
#[cfg(test)]
use super::aes_zeroize;

use core::arch::x86_64::{
    __m128i, _mm_aesdec_si128, _mm_aesdeclast_si128, _mm_aesenc_si128, _mm_aesenclast_si128,
    _mm_aesimc_si128, _mm_aeskeygenassist_si128, _mm_clmulepi64_si128, _mm_cvtsi128_si64,
    _mm_loadu_si128, _mm_or_si128, _mm_set_epi64x, _mm_shuffle_epi32,
    _mm_slli_epi32, _mm_slli_si128, _mm_srli_epi32, _mm_srli_si128, _mm_storeu_si128,
    _mm_xor_si128,
};

/// Returns `true` iff CPUID leaf 1 reports both AES-NI (`ECX` bit 25) and PCLMULQDQ (`ECX` bit 1).
#[inline]
pub fn has_aes_pclmul() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let leaf1 = core::arch::x86_64::__cpuid(1);
        (leaf1.ecx & (1 << 25)) != 0 && (leaf1.ecx & (1 << 1)) != 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

#[target_feature(enable = "aes,pclmulqdq")]
unsafe fn key_assist_128(mut temp1: __m128i, temp2: __m128i) -> __m128i {
    let temp2 = _mm_shuffle_epi32(temp2, 0xFF);
    let mut temp3 = _mm_slli_si128(temp1, 0x4);
    temp1 = _mm_xor_si128(temp1, temp3);
    temp3 = _mm_slli_si128(temp3, 0x4);
    temp1 = _mm_xor_si128(temp1, temp3);
    temp3 = _mm_slli_si128(temp3, 0x4);
    temp1 = _mm_xor_si128(temp1, temp3);
    _mm_xor_si128(temp1, temp2)
}

#[target_feature(enable = "aes,pclmulqdq")]
unsafe fn key_assist_192(temp1: &mut __m128i, temp2: __m128i, temp3: &mut __m128i) {
    let temp2 = _mm_shuffle_epi32(temp2, 0x55);
    let mut temp4 = _mm_slli_si128(*temp1, 0x4);
    *temp1 = _mm_xor_si128(*temp1, temp4);
    temp4 = _mm_slli_si128(temp4, 0x4);
    *temp1 = _mm_xor_si128(*temp1, temp4);
    temp4 = _mm_slli_si128(temp4, 0x4);
    *temp1 = _mm_xor_si128(*temp1, temp4);
    *temp1 = _mm_xor_si128(*temp1, temp2);
    let temp2 = _mm_shuffle_epi32(*temp1, 0xFF);
    let temp4 = _mm_slli_si128(*temp3, 0x4);
    *temp3 = _mm_xor_si128(*temp3, temp4);
    *temp3 = _mm_xor_si128(*temp3, temp2);
}

#[target_feature(enable = "aes,pclmulqdq")]
unsafe fn key_assist_256_1(mut temp1: __m128i, temp2: __m128i) -> __m128i {
    let temp2 = _mm_shuffle_epi32(temp2, 0xFF);
    let mut temp4 = _mm_slli_si128(temp1, 0x4);
    temp1 = _mm_xor_si128(temp1, temp4);
    temp4 = _mm_slli_si128(temp4, 0x4);
    temp1 = _mm_xor_si128(temp1, temp4);
    temp4 = _mm_slli_si128(temp4, 0x4);
    temp1 = _mm_xor_si128(temp1, temp4);
    _mm_xor_si128(temp1, temp2)
}

#[target_feature(enable = "aes,pclmulqdq")]
unsafe fn key_assist_256_2(temp1: __m128i, mut temp3: __m128i) -> __m128i {
    let temp4 = _mm_aeskeygenassist_si128(temp1, 0x00);
    let temp2 = _mm_shuffle_epi32(temp4, 0xAA);
    let mut temp4 = _mm_slli_si128(temp3, 0x4);
    temp3 = _mm_xor_si128(temp3, temp4);
    temp4 = _mm_slli_si128(temp4, 0x4);
    temp3 = _mm_xor_si128(temp3, temp4);
    temp4 = _mm_slli_si128(temp4, 0x4);
    temp3 = _mm_xor_si128(temp3, temp4);
    _mm_xor_si128(temp3, temp2)
}

#[target_feature(enable = "aes,pclmulqdq")]
unsafe fn store_rk(dst: &mut [u8; 16], v: __m128i) {
    unsafe { _mm_storeu_si128(dst.as_mut_ptr().cast::<__m128i>(), v) };
}

#[target_feature(enable = "aes,pclmulqdq")]
unsafe fn load_rk(src: &[u8; 16]) -> __m128i {
    unsafe { _mm_loadu_si128(src.as_ptr().cast::<__m128i>()) }
}

/// Expand AES-128/192/256 encryption and inverse-mix-columns decryption round keys using AES-NI.
///
/// # Safety
/// Caller must verify `has_aes_pclmul()` is `true`.
#[target_feature(enable = "aes,pclmulqdq")]
pub unsafe fn expand_keys(
    key: &[u8],
    enc_rk: &mut [[u8; 16]; 15],
    dec_rk: &mut [[u8; 16]; 15],
) -> usize {
    let nr = match key.len() {
        16 => {
            let mut k = unsafe { _mm_loadu_si128(key.as_ptr().cast::<__m128i>()) };
            unsafe {
                store_rk(&mut enc_rk[0], k);
                k = key_assist_128(k, _mm_aeskeygenassist_si128(k, 0x01));
                store_rk(&mut enc_rk[1], k);
                k = key_assist_128(k, _mm_aeskeygenassist_si128(k, 0x02));
                store_rk(&mut enc_rk[2], k);
                k = key_assist_128(k, _mm_aeskeygenassist_si128(k, 0x04));
                store_rk(&mut enc_rk[3], k);
                k = key_assist_128(k, _mm_aeskeygenassist_si128(k, 0x08));
                store_rk(&mut enc_rk[4], k);
                k = key_assist_128(k, _mm_aeskeygenassist_si128(k, 0x10));
                store_rk(&mut enc_rk[5], k);
                k = key_assist_128(k, _mm_aeskeygenassist_si128(k, 0x20));
                store_rk(&mut enc_rk[6], k);
                k = key_assist_128(k, _mm_aeskeygenassist_si128(k, 0x40));
                store_rk(&mut enc_rk[7], k);
                k = key_assist_128(k, _mm_aeskeygenassist_si128(k, 0x80));
                store_rk(&mut enc_rk[8], k);
                k = key_assist_128(k, _mm_aeskeygenassist_si128(k, 0x1B));
                store_rk(&mut enc_rk[9], k);
                k = key_assist_128(k, _mm_aeskeygenassist_si128(k, 0x36));
                store_rk(&mut enc_rk[10], k);
            }
            10
        }
        24 => {
            let mut raw = [0u8; 208];
            let mut t1 = unsafe { _mm_loadu_si128(key.as_ptr().cast::<__m128i>()) };
            let mut tail = [0u8; 16];
            tail[..8].copy_from_slice(&key[16..24]);
            let mut t3 = unsafe { load_rk(&tail) };
            let p = raw.as_mut_ptr();
            unsafe {
                _mm_storeu_si128(p.cast::<__m128i>(), t1);
                _mm_storeu_si128(p.add(16).cast::<__m128i>(), t3);

                let rcons = [0x01i32, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];
                let mut off = 24usize;
                for (i, &rc) in rcons.iter().enumerate() {
                    let t2 = match rc {
                        0x01 => _mm_aeskeygenassist_si128(t3, 0x01),
                        0x02 => _mm_aeskeygenassist_si128(t3, 0x02),
                        0x04 => _mm_aeskeygenassist_si128(t3, 0x04),
                        0x08 => _mm_aeskeygenassist_si128(t3, 0x08),
                        0x10 => _mm_aeskeygenassist_si128(t3, 0x10),
                        0x20 => _mm_aeskeygenassist_si128(t3, 0x20),
                        0x40 => _mm_aeskeygenassist_si128(t3, 0x40),
                        _ => _mm_aeskeygenassist_si128(t3, 0x80),
                    };
                    key_assist_192(&mut t1, t2, &mut t3);
                    if i == 7 {
                        _mm_storeu_si128(p.add(off).cast::<__m128i>(), t1);
                    } else {
                        _mm_storeu_si128(p.add(off).cast::<__m128i>(), t1);
                        _mm_storeu_si128(p.add(off + 16).cast::<__m128i>(), t3);
                    }
                    off += 24;
                }
            }
            for r in 0..13 {
                enc_rk[r].copy_from_slice(&raw[r * 16..(r + 1) * 16]);
            }
            aes_zeroize(&mut raw);
            aes_zeroize(&mut tail);
            12
        }
        32 => {
            let mut t1 = unsafe { _mm_loadu_si128(key.as_ptr().cast::<__m128i>()) };
            let mut t3 = unsafe { _mm_loadu_si128(key[16..].as_ptr().cast::<__m128i>()) };
            unsafe {
                store_rk(&mut enc_rk[0], t1);
                store_rk(&mut enc_rk[1], t3);
                t1 = key_assist_256_1(t1, _mm_aeskeygenassist_si128(t3, 0x01));
                store_rk(&mut enc_rk[2], t1);
                t3 = key_assist_256_2(t1, t3);
                store_rk(&mut enc_rk[3], t3);
                t1 = key_assist_256_1(t1, _mm_aeskeygenassist_si128(t3, 0x02));
                store_rk(&mut enc_rk[4], t1);
                t3 = key_assist_256_2(t1, t3);
                store_rk(&mut enc_rk[5], t3);
                t1 = key_assist_256_1(t1, _mm_aeskeygenassist_si128(t3, 0x04));
                store_rk(&mut enc_rk[6], t1);
                t3 = key_assist_256_2(t1, t3);
                store_rk(&mut enc_rk[7], t3);
                t1 = key_assist_256_1(t1, _mm_aeskeygenassist_si128(t3, 0x08));
                store_rk(&mut enc_rk[8], t1);
                t3 = key_assist_256_2(t1, t3);
                store_rk(&mut enc_rk[9], t3);
                t1 = key_assist_256_1(t1, _mm_aeskeygenassist_si128(t3, 0x10));
                store_rk(&mut enc_rk[10], t1);
                t3 = key_assist_256_2(t1, t3);
                store_rk(&mut enc_rk[11], t3);
                t1 = key_assist_256_1(t1, _mm_aeskeygenassist_si128(t3, 0x20));
                store_rk(&mut enc_rk[12], t1);
                t3 = key_assist_256_2(t1, t3);
                store_rk(&mut enc_rk[13], t3);
                t1 = key_assist_256_1(t1, _mm_aeskeygenassist_si128(t3, 0x40));
                store_rk(&mut enc_rk[14], t1);
            }
            14
        }
        _ => return 0,
    };

    dec_rk[0] = enc_rk[nr];
    for i in 1..nr {
        let k = unsafe { load_rk(&enc_rk[nr - i]) };
        unsafe { store_rk(&mut dec_rk[i], _mm_aesimc_si128(k)) };
    }
    dec_rk[nr] = enc_rk[0];
    nr
}

/// Encrypt one 16-byte block with AES-NI.
///
/// # Safety
/// Caller must verify `has_aes_pclmul()` is `true` and `nr` is 10, 12, or 14.
#[target_feature(enable = "aes,pclmulqdq")]
pub unsafe fn encrypt_block(enc_rk: &[[u8; 16]; 15], nr: usize, input: &[u8; 16], out: &mut [u8; 16]) {
    unsafe {
        let mut s = _mm_xor_si128(load_rk(input), load_rk(&enc_rk[0]));
        for r in 1..nr {
            s = _mm_aesenc_si128(s, load_rk(&enc_rk[r]));
        }
        s = _mm_aesenclast_si128(s, load_rk(&enc_rk[nr]));
        store_rk(out, s);
    }
}

/// Decrypt one 16-byte block with AES-NI (`dec_rk` prepared via `_mm_aesimc_si128`).
///
/// # Safety
/// Caller must verify `has_aes_pclmul()` is `true` and `nr` is 10, 12, or 14.
#[target_feature(enable = "aes,pclmulqdq")]
pub unsafe fn decrypt_block(dec_rk: &[[u8; 16]; 15], nr: usize, input: &[u8; 16], out: &mut [u8; 16]) {
    unsafe {
        let mut s = _mm_xor_si128(load_rk(input), load_rk(&dec_rk[0]));
        for r in 1..nr {
            s = _mm_aesdec_si128(s, load_rk(&dec_rk[r]));
        }
        s = _mm_aesdeclast_si128(s, load_rk(&dec_rk[nr]));
        store_rk(out, s);
    }
}

/// Multiply two 128-bit GHASH elements (`GF(2^128)`, NIST SP 800-38D) using PCLMULQDQ.
/// Uses baseline SSE2 + PCLMULQDQ only (no SSSE3 required).
///
/// # Safety
/// Caller must verify `has_aes_pclmul()` is `true`.
#[target_feature(enable = "aes,pclmulqdq")]
pub unsafe fn ghash_mul(x: &[u8; 16], y: &[u8; 16], out: &mut [u8; 16]) {
    let x_hi = u64::from_be_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]]);
    let x_lo = u64::from_be_bytes([x[8], x[9], x[10], x[11], x[12], x[13], x[14], x[15]]);
    let y_hi = u64::from_be_bytes([y[0], y[1], y[2], y[3], y[4], y[5], y[6], y[7]]);
    let y_lo = u64::from_be_bytes([y[8], y[9], y[10], y[11], y[12], y[13], y[14], y[15]]);

    let a = _mm_set_epi64x(x_hi as i64, x_lo as i64);
    let b = _mm_set_epi64x(y_hi as i64, y_lo as i64);

    let mut t3 = _mm_clmulepi64_si128(a, b, 0x00);
    let t4 = _mm_clmulepi64_si128(a, b, 0x10);
    let t5 = _mm_clmulepi64_si128(a, b, 0x01);
    let mut t6 = _mm_clmulepi64_si128(a, b, 0x11);

    let mid = _mm_xor_si128(t4, t5);
    t3 = _mm_xor_si128(t3, _mm_slli_si128(mid, 8));
    t6 = _mm_xor_si128(t6, _mm_srli_si128(mid, 8));

    // Shift 256-bit product left by 1 bit.
    let mut t7 = _mm_srli_epi32(t3, 31);
    let t8 = _mm_srli_epi32(t6, 31);
    t3 = _mm_slli_epi32(t3, 1);
    t6 = _mm_slli_epi32(t6, 1);
    let t9 = _mm_srli_si128(t7, 12);
    t7 = _mm_slli_si128(t7, 4);
    let t8 = _mm_slli_si128(t8, 4);
    t3 = _mm_or_si128(t3, t7);
    t6 = _mm_or_si128(t6, t8);
    t6 = _mm_or_si128(t6, t9);

    // First reduction phase.
    let r1 = _mm_xor_si128(
        _mm_xor_si128(_mm_slli_epi32(t3, 31), _mm_slli_epi32(t3, 30)),
        _mm_slli_epi32(t3, 25),
    );
    let r_hi = _mm_srli_si128(r1, 4);
    let r_lo = _mm_slli_si128(r1, 12);
    t3 = _mm_xor_si128(t3, r_lo);

    // Second reduction phase.
    let r2 = _mm_xor_si128(
        _mm_xor_si128(_mm_srli_epi32(t3, 1), _mm_srli_epi32(t3, 2)),
        _mm_srli_epi32(t3, 7),
    );
    let res = _mm_xor_si128(t6, _mm_xor_si128(t3, _mm_xor_si128(r2, r_hi)));

    let res_lo = _mm_cvtsi128_si64(res) as u64;
    let res_hi = _mm_cvtsi128_si64(_mm_srli_si128(res, 8)) as u64;
    out[..8].copy_from_slice(&res_hi.to_be_bytes());
    out[8..].copy_from_slice(&res_lo.to_be_bytes());
}
