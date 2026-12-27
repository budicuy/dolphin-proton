//! Pure `#![no_std]` port of Wine's `dlls/cryptbase/des.c` (`SystemFunction001..005`).

use core::ptr;

const STATUS_SUCCESS: i32 = 0;
const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
const STATUS_UNKNOWN_REVISION: i32 = 0xC000_0058u32 as i32;
const STATUS_INVALID_PARAMETER_2: i32 = 0xC000_00F0u32 as i32;

const LMHASH_MAGIC: [u8; 8] = *b"KGS!@#$%";

#[repr(C)]
pub struct Ustring {
    pub length: u32,
    pub maximum_length: u32,
    pub buffer: *mut u8,
}

static INITIAL_PERMUTE_MAP: [u8; 64] = [
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63,
    55, 47, 39, 31, 23, 15, 7, 56, 48, 40, 32, 24, 16, 8, 0, 58, 50, 42, 34, 26, 18, 10, 2, 60, 52,
    44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
];

static KEY_PERMUTE_MAP: [u8; 56] = [
    49, 42, 35, 28, 21, 14, 7, 0, 50, 43, 36, 29, 22, 15, 8, 1, 51, 44, 37, 30, 23, 16, 9, 2, 52,
    45, 38, 31, 55, 48, 41, 34, 27, 20, 13, 6, 54, 47, 40, 33, 26, 19, 12, 5, 53, 46, 39, 32, 25,
    18, 11, 4, 24, 17, 10, 3,
];

static KEY_ROTATION: [u8; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

static KEY_COMPRESSION: [u8; 48] = [
    13, 16, 10, 23, 0, 4, 2, 27, 14, 5, 20, 9, 22, 18, 11, 3, 25, 7, 15, 6, 26, 19, 12, 1, 40, 51,
    30, 36, 46, 54, 29, 39, 50, 44, 32, 47, 43, 48, 38, 55, 33, 52, 45, 41, 49, 35, 28, 31,
];

static DATA_EXPANSION: [u8; 48] = [
    31, 0, 1, 2, 3, 4, 3, 4, 5, 6, 7, 8, 7, 8, 9, 10, 11, 12, 11, 12, 13, 14, 15, 16, 15, 16, 17,
    18, 19, 20, 19, 20, 21, 22, 23, 24, 23, 24, 25, 26, 27, 28, 27, 28, 29, 30, 31, 0,
];

static S_BOX: [[u8; 64]; 8] = [
    [
        14, 0, 4, 15, 13, 7, 1, 4, 2, 14, 15, 2, 11, 13, 8, 1, 3, 10, 10, 6, 6, 12, 12, 11, 5, 9,
        9, 5, 0, 3, 7, 8, 4, 15, 1, 12, 14, 8, 8, 2, 13, 4, 6, 9, 2, 1, 11, 7, 15, 5, 12, 11, 9, 3,
        7, 14, 3, 10, 10, 0, 5, 6, 0, 13,
    ],
    [
        15, 3, 1, 13, 8, 4, 14, 7, 6, 15, 11, 2, 3, 8, 4, 14, 9, 12, 7, 0, 2, 1, 13, 10, 12, 6, 0,
        9, 5, 11, 10, 5, 0, 13, 14, 8, 7, 10, 11, 1, 10, 3, 4, 15, 13, 4, 1, 2, 5, 11, 8, 6, 12, 7,
        6, 12, 9, 0, 3, 5, 2, 14, 15, 9,
    ],
    [
        10, 13, 0, 7, 9, 0, 14, 9, 6, 3, 3, 4, 15, 6, 5, 10, 1, 2, 13, 8, 12, 5, 7, 14, 11, 12, 4,
        11, 2, 15, 8, 1, 13, 1, 6, 10, 4, 13, 9, 0, 8, 6, 15, 9, 3, 8, 0, 7, 11, 4, 1, 15, 2, 14,
        12, 3, 5, 11, 10, 5, 14, 2, 7, 12,
    ],
    [
        7, 13, 13, 8, 14, 11, 3, 5, 0, 6, 6, 15, 9, 0, 10, 3, 1, 4, 2, 7, 8, 2, 5, 12, 11, 1, 12,
        10, 4, 14, 15, 9, 10, 3, 6, 15, 9, 0, 0, 6, 12, 10, 11, 1, 7, 13, 13, 8, 15, 9, 1, 4, 3, 5,
        14, 11, 5, 12, 2, 7, 8, 2, 4, 14,
    ],
    [
        2, 14, 12, 11, 4, 2, 1, 12, 7, 4, 10, 7, 11, 13, 6, 1, 8, 5, 5, 0, 3, 15, 15, 10, 13, 3, 0,
        9, 14, 8, 9, 6, 4, 11, 2, 8, 1, 12, 11, 7, 10, 1, 13, 14, 7, 2, 8, 13, 15, 6, 9, 15, 12, 0,
        5, 9, 6, 10, 3, 4, 0, 5, 14, 3,
    ],
    [
        12, 10, 1, 15, 10, 4, 15, 2, 9, 7, 2, 12, 6, 9, 8, 5, 0, 6, 13, 1, 3, 13, 4, 14, 14, 0, 7,
        11, 5, 3, 11, 8, 9, 4, 14, 3, 15, 2, 5, 12, 2, 9, 8, 5, 12, 15, 3, 10, 7, 11, 0, 14, 4, 1,
        10, 7, 1, 6, 13, 0, 11, 8, 6, 13,
    ],
    [
        4, 13, 11, 0, 2, 11, 14, 7, 15, 4, 0, 9, 8, 1, 13, 10, 3, 14, 12, 3, 9, 5, 7, 12, 5, 2, 10,
        15, 6, 8, 1, 6, 1, 6, 4, 11, 11, 13, 13, 8, 12, 1, 3, 4, 7, 10, 14, 7, 10, 9, 15, 5, 6, 0,
        8, 15, 0, 14, 5, 2, 9, 3, 2, 12,
    ],
    [
        13, 1, 2, 15, 8, 13, 4, 8, 6, 10, 15, 3, 11, 7, 1, 4, 10, 12, 9, 5, 3, 6, 14, 11, 5, 0, 0,
        14, 12, 9, 7, 2, 7, 2, 11, 1, 4, 14, 1, 7, 9, 4, 12, 10, 14, 8, 2, 13, 0, 15, 6, 12, 10, 9,
        13, 0, 15, 3, 3, 5, 5, 6, 8, 11,
    ],
];

static P_BOX: [u8; 32] = [
    15, 6, 19, 20, 28, 11, 27, 16, 0, 14, 22, 25, 4, 17, 30, 9, 1, 7, 23, 13, 31, 26, 2, 8, 18, 12,
    29, 5, 21, 10, 3, 24,
];

static FINAL_PERMUTE_MAP: [u8; 64] = [
    7, 39, 15, 47, 23, 55, 31, 63, 6, 38, 14, 46, 22, 54, 30, 62, 5, 37, 13, 45, 21, 53, 29, 61, 4,
    36, 12, 44, 20, 52, 28, 60, 3, 35, 11, 43, 19, 51, 27, 59, 2, 34, 10, 42, 18, 50, 26, 58, 1,
    33, 9, 41, 17, 49, 25, 57, 0, 32, 8, 40, 16, 48, 24, 56,
];

#[inline(always)]
fn get_bit(buf: &[u8], idx: usize) -> u8 {
    let byte = unsafe { *buf.as_ptr().add(idx >> 3) };
    (byte >> (7 - (idx & 7))) & 0x01
}

#[inline(always)]
fn set_bit(buf: &mut [u8], idx: usize) {
    let p = unsafe { buf.as_mut_ptr().add(idx >> 3) };
    unsafe {
        *p |= 0x01 << (7 - (idx & 7));
    }
}

#[inline(always)]
fn clr_bit(buf: &mut [u8], idx: usize) {
    let p = unsafe { buf.as_mut_ptr().add(idx >> 3) };
    unsafe {
        *p &= !(0x01 << (7 - (idx & 7)));
    }
}

fn permute(dst: &mut [u8], src: &[u8], map: &[u8]) {
    dst.fill(0);
    let mp = map.as_ptr();
    for i in 0..map.len() {
        let src_bit = unsafe { *mp.add(i) } as usize;
        if get_bit(src, src_bit) != 0 {
            set_bit(dst, i);
        }
    }
}

fn key_shift_left(key: &mut [u8; 7], numbits: u8) {
    let mut keep = key[0];
    for _ in 0..numbits {
        for j in 0..7 {
            if j != 0 && (key[j] & 0x80) != 0 {
                key[j - 1] |= 0x01;
            }
            key[j] <<= 1;
        }
        if get_bit(key, 27) != 0 {
            clr_bit(key, 27);
            set_bit(key, 55);
        }
        if (keep & 0x80) != 0 {
            set_bit(key, 27);
        }
        keep <<= 1;
    }
}

fn key_shift_right(key: &mut [u8; 7], numbits: u8) {
    let mut keep = key[6];
    for _ in 0..numbits {
        for j in (0..7).rev() {
            if j != 6 && (key[j] & 0x01) != 0 {
                key[j + 1] |= 0x80;
            }
            key[j] >>= 1;
        }
        if get_bit(key, 28) != 0 {
            clr_bit(key, 28);
            set_bit(key, 0);
        }
        if (keep & 0x01) != 0 {
            set_bit(key, 28);
        }
        keep >>= 1;
    }
}

fn sbox(dst: &mut [u8; 4], src: &[u8; 6]) {
    *dst = [0; 4];
    let boxes = S_BOX.as_ptr();
    let dp = dst.as_mut_ptr();
    for i in 0..8 {
        let mut snum = 0usize;
        let base = i * 6;
        for j in 0..6 {
            snum = (snum << 1) | (get_bit(src, base + j) as usize);
        }
        let val = unsafe { *(*boxes.add(i)).as_ptr().add(snum) };
        let out_p = unsafe { dp.add(i >> 1) };
        if i & 1 == 0 {
            unsafe { *out_p |= val << 4 };
        } else {
            unsafe { *out_p |= val };
        }
    }
}

#[inline(always)]
fn xor_bytes<const N: usize>(dst: &mut [u8; N], a: &[u8; N], b: &[u8; N]) {
    for i in 0..N {
        dst[i] = a[i] ^ b[i];
    }
}

fn des_hash(dst: &mut [u8; 8], key: &[u8; 7], src: &[u8; 8]) {
    let mut k = [0u8; 7];
    let mut d = [0u8; 8];
    permute(&mut k, key, &KEY_PERMUTE_MAP);
    permute(&mut d, src, &INITIAL_PERMUTE_MAP);

    for &rot in &KEY_ROTATION {
        let mut sub_k = [0u8; 6];
        let mut r_exp = [0u8; 6];
        let mut r_xor = [0u8; 6];
        let mut rn = [0u8; 4];
        let mut p_out = [0u8; 4];

        key_shift_left(&mut k, rot);
        permute(&mut sub_k, &k, &KEY_COMPRESSION);
        permute(&mut r_exp, &d[4..8], &DATA_EXPANSION);
        xor_bytes(&mut r_xor, &r_exp, &sub_k);
        sbox(&mut rn, &r_xor);
        permute(&mut p_out, &rn, &P_BOX);

        let mut next_r = [0u8; 4];
        for j in 0..4 {
            next_r[j] = d[j] ^ p_out[j];
            d[j] = d[4 + j];
            d[4 + j] = next_r[j];
        }
    }

    permute(dst, &d, &FINAL_PERMUTE_MAP);
}

fn des_unhash(dst: &mut [u8; 8], key: &[u8; 7], src: &[u8; 8]) {
    let mut k = [0u8; 7];
    let mut d = [0u8; 8];
    permute(&mut k, key, &KEY_PERMUTE_MAP);
    permute(&mut d, src, &INITIAL_PERMUTE_MAP);

    for i in 0..16 {
        let mut sub_k = [0u8; 6];
        let mut r_exp = [0u8; 6];
        let mut r_xor = [0u8; 6];
        let mut rn = [0u8; 4];
        let mut p_out = [0u8; 4];

        permute(&mut sub_k, &k, &KEY_COMPRESSION);
        permute(&mut r_exp, &d[4..8], &DATA_EXPANSION);
        xor_bytes(&mut r_xor, &r_exp, &sub_k);
        sbox(&mut rn, &r_xor);
        permute(&mut p_out, &rn, &P_BOX);

        let mut next_r = [0u8; 4];
        for j in 0..4 {
            next_r[j] = d[j] ^ p_out[j];
            d[j] = d[4 + j];
            d[4 + j] = next_r[j];
        }
        key_shift_right(&mut k, KEY_ROTATION[15 - i]);
    }

    permute(dst, &d, &FINAL_PERMUTE_MAP);
}

#[inline]
unsafe fn read_key7(key: &Ustring) -> [u8; 7] {
    let mut deskey = [0u8; 7];
    let n = (key.length as usize).min(7);
    if !key.buffer.is_null() && n > 0 {
        unsafe {
            ptr::copy_nonoverlapping(key.buffer, deskey.as_mut_ptr(), n);
        }
    }
    deskey
}

/// # Safety
/// Pointers, when non-null, must reference valid 8/7/8-byte buffers.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SystemFunction001(
    data: *const u8,
    key: *const u8,
    output: *mut u8,
) -> i32 {
    if data.is_null() || key.is_null() || output.is_null() {
        return STATUS_UNSUCCESSFUL;
    }
    let mut in_blk = [0u8; 8];
    let mut key7 = [0u8; 7];
    let mut out_blk = [0u8; 8];
    unsafe {
        ptr::copy_nonoverlapping(data, in_blk.as_mut_ptr(), 8);
        ptr::copy_nonoverlapping(key, key7.as_mut_ptr(), 7);
    }
    des_hash(&mut out_blk, &key7, &in_blk);
    unsafe {
        ptr::copy_nonoverlapping(out_blk.as_ptr(), output, 8);
    }
    STATUS_SUCCESS
}

/// # Safety
/// Pointers, when non-null, must reference valid 8/7/8-byte buffers.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SystemFunction002(
    data: *const u8,
    key: *const u8,
    output: *mut u8,
) -> i32 {
    if data.is_null() || key.is_null() || output.is_null() {
        return STATUS_UNSUCCESSFUL;
    }
    let mut in_blk = [0u8; 8];
    let mut key7 = [0u8; 7];
    let mut out_blk = [0u8; 8];
    unsafe {
        ptr::copy_nonoverlapping(data, in_blk.as_mut_ptr(), 8);
        ptr::copy_nonoverlapping(key, key7.as_mut_ptr(), 7);
    }
    des_unhash(&mut out_blk, &key7, &in_blk);
    unsafe {
        ptr::copy_nonoverlapping(out_blk.as_ptr(), output, 8);
    }
    STATUS_SUCCESS
}

/// # Safety
/// Pointers, when non-null, must reference valid 7/8-byte buffers.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SystemFunction003(key: *const u8, output: *mut u8) -> i32 {
    if key.is_null() || output.is_null() {
        return STATUS_UNSUCCESSFUL;
    }
    let mut key7 = [0u8; 7];
    let mut out_blk = [0u8; 8];
    unsafe {
        ptr::copy_nonoverlapping(key, key7.as_mut_ptr(), 7);
    }
    des_hash(&mut out_blk, &key7, &LMHASH_MAGIC);
    unsafe {
        ptr::copy_nonoverlapping(out_blk.as_ptr(), output, 8);
    }
    STATUS_SUCCESS
}

/// # Safety
/// `input`, `key`, and `output` must reference valid `Ustring` descriptors and backing buffers.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SystemFunction004(
    input: *const Ustring,
    key: *const Ustring,
    output: *mut Ustring,
) -> i32 {
    if input.is_null() || key.is_null() || output.is_null() {
        return STATUS_UNSUCCESSFUL;
    }
    let in_u = unsafe { &*input };
    let key_u = unsafe { &*key };
    let out_u = unsafe { &mut *output };

    if key_u.length == 0 {
        return STATUS_INVALID_PARAMETER_2;
    }

    let in_len = in_u.length as usize;
    let crypt_len = (in_len + 7) & !7;
    if (out_u.maximum_length as usize) < crypt_len + 8 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if out_u.buffer.is_null() || (in_len > 0 && in_u.buffer.is_null()) {
        return STATUS_UNSUCCESSFUL;
    }

    let deskey = unsafe { read_key7(key_u) };
    let len_le = (in_len as u32).to_le_bytes();
    let header = [len_le[0], len_le[1], len_le[2], len_le[3], 1, 0, 0, 0];

    let mut enc = [0u8; 8];
    des_hash(&mut enc, &deskey, &header);
    unsafe {
        ptr::copy_nonoverlapping(enc.as_ptr(), out_u.buffer, 8);
    }

    let mut ofs = 0usize;
    while ofs + 8 < crypt_len {
        let mut blk = [0u8; 8];
        unsafe {
            ptr::copy_nonoverlapping(in_u.buffer.add(ofs), blk.as_mut_ptr(), 8);
        }
        des_hash(&mut enc, &deskey, &blk);
        unsafe {
            ptr::copy_nonoverlapping(enc.as_ptr(), out_u.buffer.add(8 + ofs), 8);
        }
        ofs += 8;
    }

    if in_len > ofs {
        let mut tail = [0u8; 8];
        let rem = in_len - ofs;
        unsafe {
            ptr::copy_nonoverlapping(in_u.buffer.add(ofs), tail.as_mut_ptr(), rem);
        }
        des_hash(&mut enc, &deskey, &tail);
        unsafe {
            ptr::copy_nonoverlapping(enc.as_ptr(), out_u.buffer.add(8 + ofs), 8);
        }
    }

    out_u.length = (crypt_len + 8) as u32;
    STATUS_SUCCESS
}

/// # Safety
/// `input`, `key`, and `output` must reference valid `Ustring` descriptors and backing buffers.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SystemFunction005(
    input: *const Ustring,
    key: *const Ustring,
    output: *mut Ustring,
) -> i32 {
    if input.is_null() || key.is_null() || output.is_null() {
        return STATUS_UNSUCCESSFUL;
    }
    let in_u = unsafe { &*input };
    let key_u = unsafe { &*key };
    let out_u = unsafe { &mut *output };

    if key_u.length == 0 {
        return STATUS_INVALID_PARAMETER_2;
    }
    if in_u.buffer.is_null() || in_u.length < 8 {
        return STATUS_UNSUCCESSFUL;
    }

    let deskey = unsafe { read_key7(key_u) };
    let mut header_enc = [0u8; 8];
    let mut header = [0u8; 8];
    unsafe {
        ptr::copy_nonoverlapping(in_u.buffer, header_enc.as_mut_ptr(), 8);
    }
    des_unhash(&mut header, &deskey, &header_enc);

    let crypt_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let rev = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if rev != 1 {
        return STATUS_UNKNOWN_REVISION;
    }
    if crypt_len > out_u.maximum_length as usize {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if crypt_len > 0 && out_u.buffer.is_null() {
        return STATUS_UNSUCCESSFUL;
    }
    let padded_len = (crypt_len + 7) & !7;
    if (in_u.length as usize) < 8 + padded_len {
        return STATUS_UNSUCCESSFUL;
    }

    let mut ofs = 0usize;
    let mut dec = [0u8; 8];
    let mut enc = [0u8; 8];
    while ofs + 8 < crypt_len {
        unsafe {
            ptr::copy_nonoverlapping(in_u.buffer.add(8 + ofs), enc.as_mut_ptr(), 8);
        }
        des_unhash(&mut dec, &deskey, &enc);
        unsafe {
            ptr::copy_nonoverlapping(dec.as_ptr(), out_u.buffer.add(ofs), 8);
        }
        ofs += 8;
    }

    if ofs < crypt_len {
        unsafe {
            ptr::copy_nonoverlapping(in_u.buffer.add(8 + ofs), enc.as_mut_ptr(), 8);
        }
        des_unhash(&mut dec, &deskey, &enc);
        unsafe {
            ptr::copy_nonoverlapping(dec.as_ptr(), out_u.buffer.add(ofs), crypt_len - ofs);
        }
    }

    out_u.length = crypt_len as u32;
    STATUS_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn des_single_block_and_lm_magic_vectors() {
        // Standard LM hash of empty password first 7 bytes (0x00 * 7) encrypted magic "KGS!@#$%".
        let zero_key = [0u8; 7];
        let mut out = [0u8; 8];
        let status = unsafe { SystemFunction003(zero_key.as_ptr(), out.as_mut_ptr()) };
        assert_eq!(status, STATUS_SUCCESS);
        // Verified LM empty-half vector: 0xAA,0xD3,0xB4,0x35,0xB5,0x14,0x04,0xEE
        assert_eq!(out, [0xAA, 0xD3, 0xB4, 0x35, 0xB5, 0x14, 0x04, 0xEE]);

        let mut rt = [0u8; 8];
        assert_eq!(
            unsafe { SystemFunction002(out.as_ptr(), zero_key.as_ptr(), rt.as_mut_ptr()) },
            STATUS_SUCCESS
        );
        assert_eq!(rt, LMHASH_MAGIC);

        let key = [0x13u8, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF];
        let plain = *b"01234567";
        let mut cipher = [0u8; 8];
        assert_eq!(
            unsafe { SystemFunction001(plain.as_ptr(), key.as_ptr(), cipher.as_mut_ptr()) },
            STATUS_SUCCESS
        );
        assert_ne!(cipher, plain);
        let mut dec = [0u8; 8];
        assert_eq!(
            unsafe { SystemFunction002(cipher.as_ptr(), key.as_ptr(), dec.as_mut_ptr()) },
            STATUS_SUCCESS
        );
        assert_eq!(dec, plain);
    }

    #[test]
    fn sf004_sf005_roundtrip_multiple_lengths() {
        let mut key_buf = *b"s3cr3";
        let key = Ustring {
            length: key_buf.len() as u32,
            maximum_length: key_buf.len() as u32,
            buffer: key_buf.as_mut_ptr(),
        };

        for msg_len in [0usize, 1, 7, 8, 9, 16, 23] {
            let mut plain: Vec<u8> = (0..msg_len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(5)).collect();
            let mut enc_buf = vec![0u8; ((msg_len + 7) & !7) + 8];
            let mut dec_buf = vec![0u8; msg_len.max(1)];

            let in_u = Ustring {
                length: plain.len() as u32,
                maximum_length: plain.len() as u32,
                buffer: plain.as_mut_ptr(),
            };
            let mut enc_u = Ustring {
                length: 0,
                maximum_length: enc_buf.len() as u32,
                buffer: enc_buf.as_mut_ptr(),
            };
            assert_eq!(unsafe { SystemFunction004(&in_u, &key, &mut enc_u) }, STATUS_SUCCESS);
            assert_eq!(enc_u.length as usize, enc_buf.len());

            let mut dec_u = Ustring {
                length: 0,
                maximum_length: dec_buf.len() as u32,
                buffer: dec_buf.as_mut_ptr(),
            };
            assert_eq!(unsafe { SystemFunction005(&enc_u, &key, &mut dec_u) }, STATUS_SUCCESS);
            assert_eq!(dec_u.length as usize, msg_len);
            assert_eq!(&dec_buf[..msg_len], &plain[..]);
        }
    }
}
