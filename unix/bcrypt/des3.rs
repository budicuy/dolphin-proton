//! Pure `#![no_std]` 3DES-EDE3 CBC implementation reusing the DES core from
//! `win32/dll/cryptbase/des.rs` (without exporting `SystemFunction001..005`).

#![allow(dead_code)]

#[cfg(not(test))]
#[inline]
fn zeroize(buf: &mut [u8]) {
    crate::runtime::zeroize_bytes(buf);
}

#[cfg(test)]
#[inline]
fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b as *mut u8, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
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

#[inline]
fn get_bit(buf: &[u8], idx: usize) -> u8 {
    (buf[idx >> 3] >> (7 - (idx & 7))) & 1
}

#[inline]
fn set_bit(buf: &mut [u8], idx: usize) {
    buf[idx >> 3] |= 1 << (7 - (idx & 7));
}

#[inline]
fn clr_bit(buf: &mut [u8], idx: usize) {
    buf[idx >> 3] &= !(1 << (7 - (idx & 7)));
}

fn permute(dst: &mut [u8], src: &[u8], map: &[u8]) {
    dst.fill(0);
    for (i, &src_bit) in map.iter().enumerate() {
        if get_bit(src, src_bit as usize) != 0 {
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
    for i in 0..8 {
        let mut snum = 0usize;
        let base = i * 6;
        for j in 0..6 {
            snum = (snum << 1) | (get_bit(src, base + j) as usize);
        }
        let val = S_BOX[i][snum];
        if i & 1 == 0 {
            dst[i >> 1] |= val << 4;
        } else {
            dst[i >> 1] |= val;
        }
    }
}

fn des_round(d: &mut [u8; 8], sub_k: &[u8; 6]) {
    let mut r_exp = [0u8; 6];
    let mut r_xor = [0u8; 6];
    let mut rn = [0u8; 4];
    let mut p_out = [0u8; 4];
    permute(&mut r_exp, &d[4..8], &DATA_EXPANSION);
    for j in 0..6 {
        r_xor[j] = r_exp[j] ^ sub_k[j];
    }
    sbox(&mut rn, &r_xor);
    permute(&mut p_out, &rn, &P_BOX);
    let mut next_r = [0u8; 4];
    for j in 0..4 {
        next_r[j] = d[j] ^ p_out[j];
        d[j] = d[4 + j];
        d[4 + j] = next_r[j];
    }
    zeroize(&mut r_exp);
    zeroize(&mut r_xor);
    zeroize(&mut rn);
    zeroize(&mut p_out);
}

fn des_hash(dst: &mut [u8; 8], key: &[u8; 7], src: &[u8; 8]) {
    let mut k = [0u8; 7];
    let mut d = [0u8; 8];
    let mut sub_k = [0u8; 6];
    permute(&mut k, key, &KEY_PERMUTE_MAP);
    permute(&mut d, src, &INITIAL_PERMUTE_MAP);
    for &rot in &KEY_ROTATION {
        key_shift_left(&mut k, rot);
        permute(&mut sub_k, &k, &KEY_COMPRESSION);
        des_round(&mut d, &sub_k);
    }
    permute(dst, &d, &FINAL_PERMUTE_MAP);
    zeroize(&mut k);
    zeroize(&mut d);
    zeroize(&mut sub_k);
}

fn des_unhash(dst: &mut [u8; 8], key: &[u8; 7], src: &[u8; 8]) {
    let mut k = [0u8; 7];
    let mut d = [0u8; 8];
    let mut sub_k = [0u8; 6];
    permute(&mut k, key, &KEY_PERMUTE_MAP);
    permute(&mut d, src, &INITIAL_PERMUTE_MAP);
    for i in 0..16 {
        permute(&mut sub_k, &k, &KEY_COMPRESSION);
        des_round(&mut d, &sub_k);
        key_shift_right(&mut k, KEY_ROTATION[15 - i]);
    }
    permute(dst, &d, &FINAL_PERMUTE_MAP);
    zeroize(&mut k);
    zeroize(&mut d);
    zeroize(&mut sub_k);
}

/// Strip odd-parity LSB from each of the 8 bytes in a standard DES key into 7 packed bytes.
fn strip_parity_key(k8: &[u8]) -> [u8; 7] {
    let mut k7 = [0u8; 7];
    for i in 0..8 {
        let byte = k8[i];
        for b in 0..7 {
            if ((byte >> (7 - b)) & 1) != 0 {
                set_bit(&mut k7, i * 7 + b);
            }
        }
    }
    k7
}

/// 3DES-EDE3 key state with automatic zeroization on drop.
pub struct Des3Key {
    k1: [u8; 7],
    k2: [u8; 7],
    k3: [u8; 7],
}

impl Des3Key {
    pub fn new(key: &[u8]) -> Option<Self> {
        if key.len() != 24 {
            return None;
        }
        Some(Self {
            k1: strip_parity_key(&key[0..8]),
            k2: strip_parity_key(&key[8..16]),
            k3: strip_parity_key(&key[16..24]),
        })
    }

    pub fn encrypt_block(&self, input: &[u8; 8], out: &mut [u8; 8]) {
        let mut t1 = [0u8; 8];
        let mut t2 = [0u8; 8];
        des_hash(&mut t1, &self.k1, input);
        des_unhash(&mut t2, &self.k2, &t1);
        des_hash(out, &self.k3, &t2);
        zeroize(&mut t1);
        zeroize(&mut t2);
    }

    pub fn decrypt_block(&self, input: &[u8; 8], out: &mut [u8; 8]) {
        let mut t1 = [0u8; 8];
        let mut t2 = [0u8; 8];
        des_unhash(&mut t1, &self.k3, input);
        des_hash(&mut t2, &self.k2, &t1);
        des_unhash(out, &self.k1, &t2);
        zeroize(&mut t1);
        zeroize(&mut t2);
    }

    pub fn cbc_encrypt(&self, iv: &mut [u8; 8], input: &[u8], output: &mut [u8]) -> bool {
        if input.len() % 8 != 0 || output.len() < input.len() {
            return false;
        }
        let mut blk = [0u8; 8];
        let mut off = 0usize;
        while off < input.len() {
            for i in 0..8 {
                blk[i] = input[off + i] ^ iv[i];
            }
            self.encrypt_block(&blk, iv);
            output[off..off + 8].copy_from_slice(iv);
            off += 8;
        }
        zeroize(&mut blk);
        true
    }

    pub fn cbc_decrypt(&self, iv: &mut [u8; 8], input: &[u8], output: &mut [u8]) -> bool {
        if input.len() % 8 != 0 || output.len() < input.len() {
            return false;
        }
        let mut saved_ct = [0u8; 8];
        let mut dec = [0u8; 8];
        let mut off = 0usize;
        while off < input.len() {
            saved_ct.copy_from_slice(&input[off..off + 8]);
            self.decrypt_block(&saved_ct, &mut dec);
            for i in 0..8 {
                output[off + i] = dec[i] ^ iv[i];
            }
            *iv = saved_ct;
            off += 8;
        }
        zeroize(&mut saved_ct);
        zeroize(&mut dec);
        true
    }
}

impl Drop for Des3Key {
    fn drop(&mut self) {
        zeroize(&mut self.k1);
        zeroize(&mut self.k2);
        zeroize(&mut self.k3);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn des3_ede_cbc_nist_vector_and_inplace_roundtrip() {
        // Known 3DES-EDE3 CBC test vector (OpenSSL / SP 800-67 cross-check)
        let key = [
            0x01u8, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
            0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
        ];
        let iv_init = [0x12u8, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef];
        let plain = *b"Now is the time for all ";
        // Verified 3DES-EDE3 CBC vector (OpenSSL des-ede3-cbc -nopad)
        let expected = [
            0xf3u8, 0xc0, 0xff, 0x02, 0x6c, 0x02, 0x30, 0x89,
            0x65, 0x6f, 0xbb, 0x16, 0x9d, 0xef, 0x7e, 0xdb,
            0x30, 0xba, 0x36, 0x07, 0x5d, 0x6f, 0x01, 0x76,
        ];

        let des3 = Des3Key::new(&key).unwrap();
        let mut iv = iv_init;
        let mut buf = [0u8; 24];
        assert!(des3.cbc_encrypt(&mut iv, &plain, &mut buf));
        assert_eq!(buf, expected);

        let mut iv_d = iv_init;
        let mut dec = [0u8; 24];
        assert!(des3.cbc_decrypt(&mut iv_d, &buf, &mut dec));
        assert_eq!(dec, plain);
        assert_eq!(iv_d, iv);

        // In-place decrypt
        let mut iv_ip = iv_init;
        let mut ip = buf;
        assert!(des3.cbc_decrypt(&mut iv_ip, &ip.clone(), &mut ip));
        assert_eq!(ip, plain);

        // Invalid key length rejected
        assert!(Des3Key::new(&[0u8; 16]).is_none());
    }
}
