//! Pure `#![no_std]` cryptographic hash, HMAC, and PBKDF2 implementations.
//!
//! Zero heap allocation; all contexts fit comfortably below the 4096-byte
//! Windows stack probe (`__chkstk`) threshold.

use crate::unix_abi::AlgId;

pub const MAX_HASH_OUTPUT_BYTES: usize = 64;
pub const MAX_HASH_BLOCK_BYTES: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HashAlg {
    Md2,
    Md4,
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    pub const fn from_alg_id(id: AlgId) -> Option<Self> {
        match id {
            AlgId::Md2 => Some(Self::Md2),
            AlgId::Md4 => Some(Self::Md4),
            AlgId::Md5 => Some(Self::Md5),
            AlgId::Sha1 => Some(Self::Sha1),
            AlgId::Sha256 => Some(Self::Sha256),
            AlgId::Sha384 => Some(Self::Sha384),
            AlgId::Sha512 => Some(Self::Sha512),
            _ => None,
        }
    }

    pub const fn digest_len(self) -> usize {
        match self {
            Self::Md2 | Self::Md4 | Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub const fn block_len(self) -> usize {
        match self {
            Self::Md2 => 16,
            Self::Md4 | Self::Md5 | Self::Sha1 | Self::Sha256 => 64,
            Self::Sha384 | Self::Sha512 => 128,
        }
    }
}

#[inline]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b as *mut u8, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline]
fn zeroize_u32s(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(w as *mut u32, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline]
fn zeroize_u64s(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(w as *mut u64, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline]
fn copy_bytes(dst: &mut [u8], src: &[u8]) {
    let n = if dst.len() < src.len() {
        dst.len()
    } else {
        src.len()
    };
    let mut i = 0usize;
    while i < n {
        if let (Some(d), Some(s)) = (dst.get_mut(i), src.get(i)) {
            *d = *s;
        }
        i += 1;
    }
}

#[inline]
fn read_u32_le(block: &[u8; 64], idx: usize) -> u32 {
    let o = idx * 4;
    let b0 = block.get(o).copied().unwrap_or(0);
    let b1 = block.get(o + 1).copied().unwrap_or(0);
    let b2 = block.get(o + 2).copied().unwrap_or(0);
    let b3 = block.get(o + 3).copied().unwrap_or(0);
    u32::from_le_bytes([b0, b1, b2, b3])
}

#[inline]
fn read_u32_be(block: &[u8; 64], idx: usize) -> u32 {
    let o = idx * 4;
    let b0 = block.get(o).copied().unwrap_or(0);
    let b1 = block.get(o + 1).copied().unwrap_or(0);
    let b2 = block.get(o + 2).copied().unwrap_or(0);
    let b3 = block.get(o + 3).copied().unwrap_or(0);
    u32::from_be_bytes([b0, b1, b2, b3])
}

#[inline]
fn read_u64_be(block: &[u8; 128], idx: usize) -> u64 {
    let o = idx * 8;
    let mut b = [0u8; 8];
    let mut i = 0usize;
    while i < 8 {
        if let (Some(d), Some(s)) = (b.get_mut(i), block.get(o + i)) {
            *d = *s;
        }
        i += 1;
    }
    u64::from_be_bytes(b)
}

// --- MD2 (RFC 1319) ---

const MD2_S: [u8; 256] = [
    41, 46, 67, 201, 162, 216, 124, 1, 61, 54, 84, 161, 236, 240, 6, 19,
    98, 167, 5, 243, 192, 199, 115, 140, 152, 147, 43, 217, 188, 76, 130, 202,
    30, 155, 87, 60, 253, 212, 224, 22, 103, 66, 111, 24, 138, 23, 229, 18,
    190, 78, 196, 214, 218, 158, 222, 73, 160, 251, 245, 142, 187, 47, 238, 122,
    169, 104, 121, 145, 21, 178, 7, 63, 148, 194, 16, 137, 11, 34, 95, 33,
    128, 127, 93, 154, 90, 144, 50, 39, 53, 62, 204, 231, 191, 247, 151, 3,
    255, 25, 48, 179, 72, 165, 181, 209, 215, 94, 146, 42, 172, 86, 170, 198,
    79, 184, 56, 210, 150, 164, 125, 182, 118, 252, 107, 226, 156, 116, 4, 241,
    69, 157, 112, 89, 100, 113, 135, 32, 134, 91, 207, 101, 230, 45, 168, 2,
    27, 96, 37, 173, 174, 176, 185, 246, 28, 70, 97, 105, 52, 64, 126, 15,
    85, 71, 163, 35, 221, 81, 175, 58, 195, 92, 249, 206, 186, 197, 234, 38,
    44, 83, 13, 110, 133, 40, 132, 9, 211, 223, 205, 244, 65, 129, 77, 82,
    106, 220, 55, 200, 108, 193, 171, 250, 36, 225, 123, 8, 12, 189, 177, 74,
    120, 136, 149, 139, 227, 99, 232, 109, 233, 203, 213, 254, 59, 0, 29, 57,
    242, 239, 183, 14, 102, 88, 208, 228, 166, 119, 114, 248, 235, 117, 75, 10,
    49, 68, 80, 180, 143, 237, 31, 26, 219, 153, 141, 51, 159, 17, 131, 20,
];

#[derive(Clone, Copy)]
struct Md2State {
    state: [u8; 16],
    checksum: [u8; 16],
    buf: [u8; 16],
    buf_len: u8,
}

impl Md2State {
    const fn new() -> Self {
        Self {
            state: [0; 16],
            checksum: [0; 16],
            buf: [0; 16],
            buf_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 16]) {
        let mut l = self.checksum[15];
        let mut j = 0usize;
        while j < 16 {
            let c = block[j];
            self.checksum[j] ^= MD2_S[(c ^ l) as usize];
            l = self.checksum[j];
            j += 1;
        }
        let mut x = [0u8; 48];
        let mut i = 0usize;
        while i < 16 {
            let s = self.state[i];
            let b = block[i];
            x[i] = s;
            x[16 + i] = b;
            x[32 + i] = s ^ b;
            i += 1;
        }
        let mut t = 0u8;
        let mut r = 0usize;
        while r < 18 {
            let mut k = 0usize;
            while k < 48 {
                t = x[k] ^ MD2_S[t as usize];
                x[k] = t;
                k += 1;
            }
            t = t.wrapping_add(r as u8);
            r += 1;
        }
        i = 0;
        while i < 16 {
            self.state[i] = x[i];
            i += 1;
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let cur = self.buf_len as usize;
            let take = (16 - cur).min(data.len());
            if let (Some(dst), Some(src)) = (self.buf.get_mut(cur..cur + take), data.get(..take)) {
                copy_bytes(dst, src);
            }
            self.buf_len = (cur + take) as u8;
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 16 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
    }

    fn finalize(&mut self, out: &mut [u8]) {
        let cur = self.buf_len as usize;
        let pad = (16 - cur) as u8;
        let mut i = cur;
        while i < 16 {
            self.buf[i] = pad;
            i += 1;
        }
        let block = self.buf;
        self.compress(&block);
        let csum = self.checksum;
        self.compress(&csum);
        copy_bytes(out, &self.state);
    }
}

// --- MD4 (RFC 1320) ---

#[derive(Clone, Copy)]
struct Md4State {
    h: [u32; 4],
    buf: [u8; 64],
    total: u64,
    buf_len: u8,
}

impl Md4State {
    const fn new() -> Self {
        Self {
            h: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            buf: [0; 64],
            total: 0,
            buf_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const S1: [u32; 4] = [3, 7, 11, 19];
        const S2: [u32; 4] = [3, 5, 9, 13];
        const S3: [u32; 4] = [3, 9, 11, 15];
        const G_IDX: [u8; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
        const H_IDX: [u8; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];

        let mut x = [0u32; 16];
        let mut i = 0usize;
        while i < 16 {
            x[i] = read_u32_le(block, i);
            i += 1;
        }
        let (mut a, mut b, mut c, mut d) = (self.h[0], self.h[1], self.h[2], self.h[3]);

        i = 0;
        while i < 16 {
            let f = (b & c) | ((!b) & d);
            let t = a.wrapping_add(f).wrapping_add(x[i]).rotate_left(S1[i & 3]);
            a = d;
            d = c;
            c = b;
            b = t;
            i += 1;
        }
        i = 0;
        while i < 16 {
            let f = (b & c) | (b & d) | (c & d);
            let idx = G_IDX[i] as usize;
            let t = a
                .wrapping_add(f)
                .wrapping_add(x[idx])
                .wrapping_add(0x5a82_7999)
                .rotate_left(S2[i & 3]);
            a = d;
            d = c;
            c = b;
            b = t;
            i += 1;
        }
        i = 0;
        while i < 16 {
            let f = b ^ c ^ d;
            let idx = H_IDX[i] as usize;
            let t = a
                .wrapping_add(f)
                .wrapping_add(x[idx])
                .wrapping_add(0x6ed9_eba1)
                .rotate_left(S3[i & 3]);
            a = d;
            d = c;
            c = b;
            b = t;
            i += 1;
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let cur = self.buf_len as usize;
            let take = (64 - cur).min(data.len());
            if let (Some(dst), Some(src)) = (self.buf.get_mut(cur..cur + take), data.get(..take)) {
                copy_bytes(dst, src);
            }
            self.buf_len = (cur + take) as u8;
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
    }

    fn finalize(&mut self, out: &mut [u8]) {
        let bits = self.total.wrapping_mul(8);
        let mut cur = self.buf_len as usize;
        if let Some(p) = self.buf.get_mut(cur) {
            *p = 0x80;
        }
        cur += 1;
        if cur > 56 {
            while cur < 64 {
                self.buf[cur] = 0;
                cur += 1;
            }
            let block = self.buf;
            self.compress(&block);
            cur = 0;
        }
        while cur < 56 {
            self.buf[cur] = 0;
            cur += 1;
        }
        let len_bytes = bits.to_le_bytes();
        if let Some(dst) = self.buf.get_mut(56..64) {
            copy_bytes(dst, &len_bytes);
        }
        let block = self.buf;
        self.compress(&block);
        let mut i = 0usize;
        while i < 4 {
            let b = self.h[i].to_le_bytes();
            if let Some(dst) = out.get_mut(i * 4..i * 4 + 4) {
                copy_bytes(dst, &b);
            }
            i += 1;
        }
    }
}

// --- MD5 (RFC 1321) ---

const MD5_K: [u32; 64] = [
    0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee, 0xf57c_0faf, 0x4787_c62a, 0xa830_4613,
    0xfd46_9501, 0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be, 0x6b90_1122, 0xfd98_7193,
    0xa679_438e, 0x49b4_0821, 0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa, 0xd62f_105d,
    0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8, 0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed,
    0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a, 0xfffa_3942, 0x8771_f681, 0x6d9d_6122,
    0xfde5_380c, 0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70, 0x289b_7ec6, 0xeaa1_27fa,
    0xd4ef_3085, 0x0488_1d05, 0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665, 0xf429_2244,
    0x432a_ff97, 0xab94_23a7, 0xfc93_a039, 0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
    0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1, 0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb,
    0xeb86_d391,
];

const MD5_S: [u8; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

#[derive(Clone, Copy)]
struct Md5State {
    h: [u32; 4],
    buf: [u8; 64],
    total: u64,
    buf_len: u8,
}

impl Md5State {
    const fn new() -> Self {
        Self {
            h: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            buf: [0; 64],
            total: 0,
            buf_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut m = [0u32; 16];
        let mut i = 0usize;
        while i < 16 {
            m[i] = read_u32_le(block, i);
            i += 1;
        }
        let (mut a, mut b, mut c, mut d) = (self.h[0], self.h[1], self.h[2], self.h[3]);
        i = 0;
        while i < 64 {
            let (f, g) = if i < 16 {
                ((b & c) | ((!b) & d), i)
            } else if i < 32 {
                ((d & b) | ((!d) & c), (5 * i + 1) & 15)
            } else if i < 48 {
                (b ^ c ^ d, (3 * i + 5) & 15)
            } else {
                (c ^ (b | (!d)), (7 * i) & 15)
            };
            let temp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(MD5_K[i])
                    .wrapping_add(m[g])
                    .rotate_left(MD5_S[i] as u32),
            );
            a = temp;
            i += 1;
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let cur = self.buf_len as usize;
            let take = (64 - cur).min(data.len());
            if let (Some(dst), Some(src)) = (self.buf.get_mut(cur..cur + take), data.get(..take)) {
                copy_bytes(dst, src);
            }
            self.buf_len = (cur + take) as u8;
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
    }

    fn finalize(&mut self, out: &mut [u8]) {
        let bits = self.total.wrapping_mul(8);
        let mut cur = self.buf_len as usize;
        if let Some(p) = self.buf.get_mut(cur) {
            *p = 0x80;
        }
        cur += 1;
        if cur > 56 {
            while cur < 64 {
                self.buf[cur] = 0;
                cur += 1;
            }
            let block = self.buf;
            self.compress(&block);
            cur = 0;
        }
        while cur < 56 {
            self.buf[cur] = 0;
            cur += 1;
        }
        let len_bytes = bits.to_le_bytes();
        if let Some(dst) = self.buf.get_mut(56..64) {
            copy_bytes(dst, &len_bytes);
        }
        let block = self.buf;
        self.compress(&block);
        let mut i = 0usize;
        while i < 4 {
            let b = self.h[i].to_le_bytes();
            if let Some(dst) = out.get_mut(i * 4..i * 4 + 4) {
                copy_bytes(dst, &b);
            }
            i += 1;
        }
    }
}

// --- SHA-1 (FIPS 180-4) ---

#[derive(Clone, Copy)]
struct Sha1State {
    h: [u32; 5],
    buf: [u8; 64],
    total: u64,
    buf_len: u8,
}

impl Sha1State {
    const fn new() -> Self {
        Self {
            h: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476, 0xc3d2_e1f0],
            buf: [0; 64],
            total: 0,
            buf_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        let mut i = 0usize;
        while i < 16 {
            w[i] = read_u32_be(block, i);
            i += 1;
        }
        while i < 80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            i += 1;
        }
        let (mut a, mut b, mut c, mut d, mut e) =
            (self.h[0], self.h[1], self.h[2], self.h[3], self.h[4]);
        i = 0;
        while i < 80 {
            let (f, k) = if i < 20 {
                ((b & c) | ((!b) & d), 0x5a82_7999u32)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ed9_eba1u32)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8f1b_bcdcu32)
            } else {
                (b ^ c ^ d, 0xca62_c1d6u32)
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
            i += 1;
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let cur = self.buf_len as usize;
            let take = (64 - cur).min(data.len());
            if let (Some(dst), Some(src)) = (self.buf.get_mut(cur..cur + take), data.get(..take)) {
                copy_bytes(dst, src);
            }
            self.buf_len = (cur + take) as u8;
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
    }

    fn finalize(&mut self, out: &mut [u8]) {
        let bits = self.total.wrapping_mul(8);
        let mut cur = self.buf_len as usize;
        if let Some(p) = self.buf.get_mut(cur) {
            *p = 0x80;
        }
        cur += 1;
        if cur > 56 {
            while cur < 64 {
                self.buf[cur] = 0;
                cur += 1;
            }
            let block = self.buf;
            self.compress(&block);
            cur = 0;
        }
        while cur < 56 {
            self.buf[cur] = 0;
            cur += 1;
        }
        let len_bytes = bits.to_be_bytes();
        if let Some(dst) = self.buf.get_mut(56..64) {
            copy_bytes(dst, &len_bytes);
        }
        let block = self.buf;
        self.compress(&block);
        let mut i = 0usize;
        while i < 5 {
            let b = self.h[i].to_be_bytes();
            if let Some(dst) = out.get_mut(i * 4..i * 4 + 4) {
                copy_bytes(dst, &b);
            }
            i += 1;
        }
    }
}

// --- SHA-256 (FIPS 180-4) ---

const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

#[derive(Clone, Copy)]
struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    total: u64,
    buf_len: u8,
}

impl Sha256State {
    const fn new() -> Self {
        Self {
            h: [
                0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
                0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
            ],
            buf: [0; 64],
            total: 0,
            buf_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        let mut i = 0usize;
        while i < 16 {
            w[i] = read_u32_be(block, i);
            i += 1;
        }
        while i < 64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
            i += 1;
        }
        let mut a = self.h[0];
        let mut b = self.h[1];
        let mut c = self.h[2];
        let mut d = self.h[3];
        let mut e = self.h[4];
        let mut f = self.h[5];
        let mut g = self.h[6];
        let mut h = self.h[7];
        i = 0;
        while i < 64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
            i += 1;
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let cur = self.buf_len as usize;
            let take = (64 - cur).min(data.len());
            if let (Some(dst), Some(src)) = (self.buf.get_mut(cur..cur + take), data.get(..take)) {
                copy_bytes(dst, src);
            }
            self.buf_len = (cur + take) as u8;
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
    }

    fn finalize(&mut self, out: &mut [u8]) {
        let bits = self.total.wrapping_mul(8);
        let mut cur = self.buf_len as usize;
        if let Some(p) = self.buf.get_mut(cur) {
            *p = 0x80;
        }
        cur += 1;
        if cur > 56 {
            while cur < 64 {
                self.buf[cur] = 0;
                cur += 1;
            }
            let block = self.buf;
            self.compress(&block);
            cur = 0;
        }
        while cur < 56 {
            self.buf[cur] = 0;
            cur += 1;
        }
        let len_bytes = bits.to_be_bytes();
        if let Some(dst) = self.buf.get_mut(56..64) {
            copy_bytes(dst, &len_bytes);
        }
        let block = self.buf;
        self.compress(&block);
        let mut i = 0usize;
        while i < 8 {
            let b = self.h[i].to_be_bytes();
            if let Some(dst) = out.get_mut(i * 4..i * 4 + 4) {
                copy_bytes(dst, &b);
            }
            i += 1;
        }
    }
}

// --- SHA-384 / SHA-512 (FIPS 180-4) ---

const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd, 0xb5c0_fbcf_ec4d_3b2f, 0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538, 0x59f1_11f1_b605_d019, 0x923f_82a4_af19_4f9b, 0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242, 0x1283_5b01_4570_6fbe, 0x2431_85be_4ee4_b28c, 0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f, 0x80de_b1fe_3b16_96b1, 0x9bdc_06a7_25c7_1235, 0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2, 0xefbe_4786_384f_25e3, 0x0fc1_9dc6_8b8c_d5b5, 0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275, 0x4a74_84aa_6ea6_e483, 0x5cb0_a9dc_bd41_fbd4, 0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab, 0xa831_c66d_2db4_3210, 0xb003_27c8_98fb_213f, 0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2, 0xd5a7_9147_930a_a725, 0x06ca_6351_e003_826f, 0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc, 0x2e1b_2138_5c26_c926, 0x4d2c_6dfc_5ac4_2aed, 0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de, 0x766a_0abb_3c77_b2a8, 0x81c2_c92e_47ed_aee6, 0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364, 0xa81a_664b_bc42_3001, 0xc24b_8b70_d0f8_9791, 0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218, 0xd699_0624_5565_a910, 0xf40e_3585_5771_202a, 0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8, 0x1e37_6c08_5141_ab53, 0x2748_774c_df8e_eb99, 0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63, 0x4ed8_aa4a_e341_8acb, 0x5b9c_ca4f_7763_e373, 0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc, 0x78a5_636f_4317_2f60, 0x84c8_7814_a1f0_ab72, 0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28, 0xa450_6ceb_de82_bde9, 0xbef9_a3f7_b2c6_7915, 0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c, 0xd186_b8c7_21c0_c207, 0xeada_7dd6_cde0_eb1e, 0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba, 0x0a63_7dc5_a2c8_98a6, 0x113f_9804_bef9_0dae, 0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84, 0x32ca_ab7b_40c7_2493, 0x3c9e_be0a_15c9_bebc, 0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6, 0x597f_299c_fc65_7e2a, 0x5fcb_6fab_3ad6_faec, 0x6c44_198c_4a47_5817,
];

#[derive(Clone, Copy)]
struct Sha512State {
    h: [u64; 8],
    buf: [u8; 128],
    total_lo: u64,
    total_hi: u64,
    buf_len: u8,
}

impl Sha512State {
    const fn new_384() -> Self {
        Self {
            h: [
                0xcbbb_9d5d_c105_9ed8, 0x629a_292a_367c_d507, 0x9159_015a_3070_dd17,
                0x152f_ecd8_f70e_5939, 0x6733_2667_ffc0_0b31, 0x8eb4_4a87_6858_1511,
                0xdb0c_2e0d_64f9_8fa7, 0x47b5_481d_befa_4fa4,
            ],
            buf: [0; 128],
            total_lo: 0,
            total_hi: 0,
            buf_len: 0,
        }
    }

    const fn new_512() -> Self {
        Self {
            h: [
                0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b, 0x3c6e_f372_fe94_f82b,
                0xa54f_f53a_5f1d_36f1, 0x510e_527f_ade6_82d1, 0x9b05_688c_2b3e_6c1f,
                0x1f83_d9ab_fb41_bd6b, 0x5be0_cd19_137e_2179,
            ],
            buf: [0; 128],
            total_lo: 0,
            total_hi: 0,
            buf_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 128]) {
        let mut w = [0u64; 80];
        let mut i = 0usize;
        while i < 16 {
            w[i] = read_u64_be(block, i);
            i += 1;
        }
        while i < 80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
            i += 1;
        }
        let mut a = self.h[0];
        let mut b = self.h[1];
        let mut c = self.h[2];
        let mut d = self.h[3];
        let mut e = self.h[4];
        let mut f = self.h[5];
        let mut g = self.h[6];
        let mut h = self.h[7];
        i = 0;
        while i < 80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
            i += 1;
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        let (new_lo, carry) = self.total_lo.overflowing_add(data.len() as u64);
        self.total_lo = new_lo;
        if carry {
            self.total_hi = self.total_hi.wrapping_add(1);
        }
        while !data.is_empty() {
            let cur = self.buf_len as usize;
            let take = (128 - cur).min(data.len());
            if let (Some(dst), Some(src)) = (self.buf.get_mut(cur..cur + take), data.get(..take)) {
                copy_bytes(dst, src);
            }
            self.buf_len = (cur + take) as u8;
            data = data.get(take..).unwrap_or(&[]);
            if self.buf_len == 128 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
    }

    fn finalize(&mut self, out: &mut [u8], words: usize) {
        let bit_lo = self.total_lo << 3;
        let bit_hi = (self.total_hi << 3) | (self.total_lo >> 61);
        let mut cur = self.buf_len as usize;
        if let Some(p) = self.buf.get_mut(cur) {
            *p = 0x80;
        }
        cur += 1;
        if cur > 112 {
            while cur < 128 {
                self.buf[cur] = 0;
                cur += 1;
            }
            let block = self.buf;
            self.compress(&block);
            cur = 0;
        }
        while cur < 112 {
            self.buf[cur] = 0;
            cur += 1;
        }
        let hi_bytes = bit_hi.to_be_bytes();
        let lo_bytes = bit_lo.to_be_bytes();
        if let Some(dst) = self.buf.get_mut(112..120) {
            copy_bytes(dst, &hi_bytes);
        }
        if let Some(dst) = self.buf.get_mut(120..128) {
            copy_bytes(dst, &lo_bytes);
        }
        let block = self.buf;
        self.compress(&block);
        let mut i = 0usize;
        while i < words {
            let b = self.h[i].to_be_bytes();
            if let Some(dst) = out.get_mut(i * 8..i * 8 + 8) {
                copy_bytes(dst, &b);
            }
            i += 1;
        }
    }
}

#[derive(Clone, Copy)]
enum RawState {
    Md2(Md2State),
    Md4(Md4State),
    Md5(Md5State),
    Sha1(Sha1State),
    Sha256(Sha256State),
    Sha384(Sha512State),
    Sha512(Sha512State),
}

impl RawState {
    const fn new(alg: HashAlg) -> Self {
        match alg {
            HashAlg::Md2 => Self::Md2(Md2State::new()),
            HashAlg::Md4 => Self::Md4(Md4State::new()),
            HashAlg::Md5 => Self::Md5(Md5State::new()),
            HashAlg::Sha1 => Self::Sha1(Sha1State::new()),
            HashAlg::Sha256 => Self::Sha256(Sha256State::new()),
            HashAlg::Sha384 => Self::Sha384(Sha512State::new_384()),
            HashAlg::Sha512 => Self::Sha512(Sha512State::new_512()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        match self {
            Self::Md2(s) => s.update(data),
            Self::Md4(s) => s.update(data),
            Self::Md5(s) => s.update(data),
            Self::Sha1(s) => s.update(data),
            Self::Sha256(s) => s.update(data),
            Self::Sha384(s) => s.update(data),
            Self::Sha512(s) => s.update(data),
        }
    }

    fn finalize(&mut self, out: &mut [u8]) {
        match self {
            Self::Md2(s) => s.finalize(out),
            Self::Md4(s) => s.finalize(out),
            Self::Md5(s) => s.finalize(out),
            Self::Sha1(s) => s.finalize(out),
            Self::Sha256(s) => s.finalize(out),
            Self::Sha384(s) => s.finalize(out, 6),
            Self::Sha512(s) => s.finalize(out, 8),
        }
    }

    fn zeroize(&mut self) {
        match self {
            Self::Md2(s) => {
                zeroize_bytes(&mut s.state);
                zeroize_bytes(&mut s.checksum);
                zeroize_bytes(&mut s.buf);
                s.buf_len = 0;
            }
            Self::Md4(s) => {
                zeroize_u32s(&mut s.h);
                zeroize_bytes(&mut s.buf);
                s.total = 0;
                s.buf_len = 0;
            }
            Self::Md5(s) => {
                zeroize_u32s(&mut s.h);
                zeroize_bytes(&mut s.buf);
                s.total = 0;
                s.buf_len = 0;
            }
            Self::Sha1(s) => {
                zeroize_u32s(&mut s.h);
                zeroize_bytes(&mut s.buf);
                s.total = 0;
                s.buf_len = 0;
            }
            Self::Sha256(s) => {
                zeroize_u32s(&mut s.h);
                zeroize_bytes(&mut s.buf);
                s.total = 0;
                s.buf_len = 0;
            }
            Self::Sha384(s) | Self::Sha512(s) => {
                zeroize_u64s(&mut s.h);
                zeroize_bytes(&mut s.buf);
                s.total_lo = 0;
                s.total_hi = 0;
                s.buf_len = 0;
            }
        }
    }
}

/// Reusable streaming hash / HMAC state with zero heap allocation.
#[derive(Clone, Copy)]
pub struct HashContext {
    alg: HashAlg,
    is_hmac: bool,
    is_reusable: bool,
    hmac_key: [u8; MAX_HASH_BLOCK_BYTES],
    inner: RawState,
    outer: RawState,
}

impl HashContext {
    pub fn new(alg: HashAlg, is_hmac: bool, is_reusable: bool, secret: &[u8]) -> Self {
        let mut ctx = Self {
            alg,
            is_hmac,
            is_reusable,
            hmac_key: [0u8; MAX_HASH_BLOCK_BYTES],
            inner: RawState::new(alg),
            outer: RawState::new(alg),
        };
        if is_hmac {
            let block_len = alg.block_len();
            if secret.len() > block_len {
                let mut tmp = RawState::new(alg);
                tmp.update(secret);
                tmp.finalize(&mut ctx.hmac_key);
                tmp.zeroize();
            } else {
                copy_bytes(&mut ctx.hmac_key, secret);
            }
        }
        ctx.reset();
        ctx
    }

    pub const fn alg(&self) -> HashAlg {
        self.alg
    }

    pub const fn digest_len(&self) -> usize {
        self.alg.digest_len()
    }

    pub fn reset(&mut self) {
        self.inner = RawState::new(self.alg);
        if !self.is_hmac {
            return;
        }
        self.outer = RawState::new(self.alg);
        let block_len = self.alg.block_len();
        let mut pad = [0u8; MAX_HASH_BLOCK_BYTES];
        let mut i = 0usize;
        while i < block_len {
            pad[i] = self.hmac_key[i] ^ 0x5c;
            i += 1;
        }
        if let Some(opad) = pad.get(..block_len) {
            self.outer.update(opad);
        }
        i = 0;
        while i < block_len {
            pad[i] = self.hmac_key[i] ^ 0x36;
            i += 1;
        }
        if let Some(ipad) = pad.get(..block_len) {
            self.inner.update(ipad);
        }
        zeroize_bytes(&mut pad);
    }

    pub fn zeroize(&mut self) {
        zeroize_bytes(&mut self.hmac_key);
        self.inner.zeroize();
        self.outer.zeroize();
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finalize(&mut self, out: &mut [u8]) {
        if !self.is_hmac {
            self.inner.finalize(out);
            if self.is_reusable {
                self.reset();
            }
            return;
        }
        let mut inner_digest = [0u8; MAX_HASH_OUTPUT_BYTES];
        let dlen = self.alg.digest_len();
        self.inner.finalize(&mut inner_digest);
        if let Some(d) = inner_digest.get(..dlen) {
            self.outer.update(d);
        }
        zeroize_bytes(&mut inner_digest);
        self.outer.finalize(out);
        if self.is_reusable {
            self.reset();
        }
    }
}

/// One-shot hash or HMAC computation matching `BCryptHash`.
pub fn hash_single(alg: HashAlg, is_hmac: bool, secret: &[u8], input: &[u8], output: &mut [u8]) {
    let mut ctx = HashContext::new(alg, is_hmac, false, secret);
    ctx.update(input);
    ctx.finalize(output);
    ctx.zeroize();
}

/// RFC 2898 / RFC 6070 PBKDF2-HMAC using the given hash algorithm (zero heap allocation).
pub fn pbkdf2(alg: HashAlg, pwd: &[u8], salt: &[u8], iterations: u64, dk: &mut [u8]) -> bool {
    let hlen = alg.digest_len();
    if iterations == 0 || dk.is_empty() || hlen == 0 {
        return false;
    }
    let max_dk = (u32::MAX as u64).saturating_mul(hlen as u64);
    if (dk.len() as u64) > max_dk {
        return false;
    }

    let mut ctx = HashContext::new(alg, true, true, pwd);
    let mut u_buf = [0u8; MAX_HASH_OUTPUT_BYTES];
    let mut t_buf = [0u8; MAX_HASH_OUTPUT_BYTES];
    let mut offset = 0usize;
    let mut block_idx = 1u32;

    while offset < dk.len() {
        let mut j = 0u64;
        while j < iterations {
            if j == 0 {
                if !salt.is_empty() {
                    ctx.update(salt);
                }
                let ctr = block_idx.to_be_bytes();
                ctx.update(&ctr);
            } else if let Some(prev) = u_buf.get(..hlen) {
                ctx.update(prev);
            }
            ctx.finalize(&mut u_buf);
            if j == 0 {
                copy_bytes(&mut t_buf, &u_buf);
            } else {
                let mut k = 0usize;
                while k < hlen {
                    t_buf[k] ^= u_buf[k];
                    k += 1;
                }
            }
            j += 1;
        }
        let take = (dk.len() - offset).min(hlen);
        if let (Some(dst), Some(src)) = (dk.get_mut(offset..offset + take), t_buf.get(..take)) {
            copy_bytes(dst, src);
        }
        offset += take;
        block_idx = block_idx.wrapping_add(1);
    }
    ctx.zeroize();
    zeroize_bytes(&mut u_buf);
    zeroize_bytes(&mut t_buf);
    true
}
