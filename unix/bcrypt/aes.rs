//! Pure `#![no_std]` AES-128/192/256 (ECB/CBC/CFB8/GCM/CCM/KW) with runtime
//! `CPUID` AES-NI/PCLMULQDQ dispatch and constant-time table-free SW fallback.

#![allow(dead_code)]

#[cfg(test)]
#[path = "aes_ni.rs"]
mod aes_ni;
#[cfg(not(test))]
use crate::aes_ni;

#[cfg(not(test))]
#[inline]
pub(crate) fn aes_zeroize(buf: &mut [u8]) {
    crate::runtime::zeroize_bytes(buf);
}

#[cfg(test)]
#[inline]
pub(crate) fn aes_zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b as *mut u8, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline]
fn xtime(a: u8) -> u8 {
    let hi = 0u8.wrapping_sub(a >> 7);
    (a << 1) ^ (0x1b & hi)
}

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & (0u8.wrapping_sub(b & 1));
        a = xtime(a);
        b >>= 1;
    }
    p
}

#[inline]
fn gf_inv(x: u8) -> u8 {
    let x2 = gf_mul(x, x);
    let x3 = gf_mul(x2, x);
    let x6 = gf_mul(x3, x3);
    let x12 = gf_mul(x6, x6);
    let x15 = gf_mul(x12, x3);
    let x30 = gf_mul(x15, x15);
    let x60 = gf_mul(x30, x30);
    let x120 = gf_mul(x60, x60);
    let x126 = gf_mul(x120, x6);
    let x252 = gf_mul(x126, x126);
    gf_mul(x252, x2)
}

/// Constant-time table-free AES S-box via `GF(2^8)` inversion + affine transform.
#[inline]
fn sbox_ct(x: u8) -> u8 {
    let y = gf_inv(x);
    y ^ y.rotate_left(1) ^ y.rotate_left(2) ^ y.rotate_left(3) ^ y.rotate_left(4) ^ 0x63
}

/// Constant-time table-free AES inverse S-box via inverse affine + `GF(2^8)` inversion.
#[inline]
fn inv_sbox_ct(x: u8) -> u8 {
    let y = x.rotate_left(1) ^ x.rotate_left(3) ^ x.rotate_left(6) ^ 0x05;
    gf_inv(y)
}

#[inline]
fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 {
        state[i] ^= rk[i];
    }
}

#[inline]
fn shift_rows(s: &mut [u8; 16]) {
    let t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;

    s.swap(2, 10);
    s.swap(6, 14);

    let t = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t;
}

#[inline]
fn inv_shift_rows(s: &mut [u8; 16]) {
    let t = s[13];
    s[13] = s[9];
    s[9] = s[5];
    s[5] = s[1];
    s[1] = t;

    s.swap(2, 10);
    s.swap(6, 14);

    let t = s[3];
    s[3] = s[7];
    s[7] = s[11];
    s[11] = s[15];
    s[15] = t;
}

#[inline]
fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        let t = a0 ^ a1 ^ a2 ^ a3;
        s[i] = a0 ^ t ^ xtime(a0 ^ a1);
        s[i + 1] = a1 ^ t ^ xtime(a1 ^ a2);
        s[i + 2] = a2 ^ t ^ xtime(a2 ^ a3);
        s[i + 3] = a3 ^ t ^ xtime(a3 ^ a0);
    }
}

#[inline]
fn inv_mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        let u = xtime(xtime(a0 ^ a2));
        let v = xtime(xtime(a1 ^ a3));
        s[i] ^= u;
        s[i + 1] ^= v;
        s[i + 2] ^= u;
        s[i + 3] ^= v;
    }
    mix_columns(s);
}

fn expand_keys_sw(key: &[u8], enc_rk: &mut [[u8; 16]; 15]) -> usize {
    let nk = key.len() / 4;
    let nr = match nk {
        4 => 10,
        6 => 12,
        8 => 14,
        _ => return 0,
    };
    let mut w = [[0u8; 4]; 60];
    for i in 0..nk {
        w[i].copy_from_slice(&key[i * 4..(i + 1) * 4]);
    }
    let mut rcon = 1u8;
    let total_words = (nr + 1) * 4;
    for i in nk..total_words {
        let mut temp = w[i - 1];
        if i % nk == 0 {
            temp.rotate_left(1);
            for b in &mut temp {
                *b = sbox_ct(*b);
            }
            temp[0] ^= rcon;
            rcon = xtime(rcon);
        } else if nk == 8 && i % nk == 4 {
            for b in &mut temp {
                *b = sbox_ct(*b);
            }
        }
        for j in 0..4 {
            w[i][j] = w[i - nk][j] ^ temp[j];
        }
    }
    for r in 0..=nr {
        for c in 0..4 {
            enc_rk[r][c * 4..(c + 1) * 4].copy_from_slice(&w[r * 4 + c]);
        }
    }
    for word in &mut w {
        aes_zeroize(word);
    }
    nr
}

pub fn encrypt_block_sw(enc_rk: &[[u8; 16]; 15], nr: usize, input: &[u8; 16], out: &mut [u8; 16]) {
    let mut s = *input;
    add_round_key(&mut s, &enc_rk[0]);
    for r in 1..nr {
        for b in &mut s {
            *b = sbox_ct(*b);
        }
        shift_rows(&mut s);
        mix_columns(&mut s);
        add_round_key(&mut s, &enc_rk[r]);
    }
    for b in &mut s {
        *b = sbox_ct(*b);
    }
    shift_rows(&mut s);
    add_round_key(&mut s, &enc_rk[nr]);
    *out = s;
    aes_zeroize(&mut s);
}

pub fn decrypt_block_sw(enc_rk: &[[u8; 16]; 15], nr: usize, input: &[u8; 16], out: &mut [u8; 16]) {
    let mut s = *input;
    add_round_key(&mut s, &enc_rk[nr]);
    for r in (1..nr).rev() {
        inv_shift_rows(&mut s);
        for b in &mut s {
            *b = inv_sbox_ct(*b);
        }
        add_round_key(&mut s, &enc_rk[r]);
        inv_mix_columns(&mut s);
    }
    inv_shift_rows(&mut s);
    for b in &mut s {
        *b = inv_sbox_ct(*b);
    }
    add_round_key(&mut s, &enc_rk[0]);
    *out = s;
    aes_zeroize(&mut s);
}

/// Constant-time table-free `GF(2^128)` multiplication per NIST SP 800-38D.
pub fn ghash_mul_sw(x: &[u8; 16], y: &[u8; 16], out: &mut [u8; 16]) {
    let x_hi = u64::from_be_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]]);
    let x_lo = u64::from_be_bytes([x[8], x[9], x[10], x[11], x[12], x[13], x[14], x[15]]);
    let mut v_hi = u64::from_be_bytes([y[0], y[1], y[2], y[3], y[4], y[5], y[6], y[7]]);
    let mut v_lo = u64::from_be_bytes([y[8], y[9], y[10], y[11], y[12], y[13], y[14], y[15]]);
    let mut z_hi = 0u64;
    let mut z_lo = 0u64;

    for i in 0..128 {
        let word = if i < 64 { x_hi } else { x_lo };
        let bit = (word >> (63 - (i & 63))) & 1;
        let mask = 0u64.wrapping_sub(bit);
        z_hi ^= v_hi & mask;
        z_lo ^= v_lo & mask;
        let lsb_mask = 0u64.wrapping_sub(v_lo & 1);
        v_lo = (v_lo >> 1) | (v_hi << 63);
        v_hi = (v_hi >> 1) ^ (0xE100_0000_0000_0000u64 & lsb_mask);
    }

    out[..8].copy_from_slice(&z_hi.to_be_bytes());
    out[8..].copy_from_slice(&z_lo.to_be_bytes());
}

/// Expanded AES key schedule with automatic zeroization on drop.
pub struct AesKey {
    enc_rk: [[u8; 16]; 15],
    dec_rk: [[u8; 16]; 15],
    nr: usize,
    use_ni: bool,
}

impl AesKey {
    /// Build an AES-128/192/256 key schedule using runtime `CPUID` AES-NI detection.
    pub fn new(key: &[u8]) -> Option<Self> {
        Self::new_with_backend(key, aes_ni::has_aes_pclmul())
    }

    /// Build an AES-128/192/256 key schedule with explicit backend selection (used in parity tests).
    pub fn new_with_backend(key: &[u8], use_ni: bool) -> Option<Self> {
        let mut ks = Self {
            enc_rk: [[0u8; 16]; 15],
            dec_rk: [[0u8; 16]; 15],
            nr: 0,
            use_ni: use_ni && aes_ni::has_aes_pclmul(),
        };
        if ks.use_ni {
            ks.nr = unsafe { aes_ni::expand_keys(key, &mut ks.enc_rk, &mut ks.dec_rk) };
        } else {
            ks.nr = expand_keys_sw(key, &mut ks.enc_rk);
        }
        if ks.nr == 0 {
            None
        } else {
            Some(ks)
        }
    }

    #[inline]
    pub fn encrypt_block(&self, input: &[u8; 16], out: &mut [u8; 16]) {
        if self.use_ni {
            unsafe { aes_ni::encrypt_block(&self.enc_rk, self.nr, input, out) };
        } else {
            encrypt_block_sw(&self.enc_rk, self.nr, input, out);
        }
    }

    #[inline]
    pub fn decrypt_block(&self, input: &[u8; 16], out: &mut [u8; 16]) {
        if self.use_ni {
            unsafe { aes_ni::decrypt_block(&self.dec_rk, self.nr, input, out) };
        } else {
            decrypt_block_sw(&self.enc_rk, self.nr, input, out);
        }
    }

    #[inline]
    pub fn ghash_mul(&self, x: &[u8; 16], y: &[u8; 16], out: &mut [u8; 16]) {
        if self.use_ni {
            unsafe { aes_ni::ghash_mul(x, y, out) };
        } else {
            ghash_mul_sw(x, y, out);
        }
    }

    pub fn ecb_encrypt(&self, input: &[u8], output: &mut [u8]) -> bool {
        if input.len() % 16 != 0 || output.len() < input.len() {
            return false;
        }
        let mut blk = [0u8; 16];
        let mut out_blk = [0u8; 16];
        let mut off = 0usize;
        while off < input.len() {
            blk.copy_from_slice(&input[off..off + 16]);
            self.encrypt_block(&blk, &mut out_blk);
            output[off..off + 16].copy_from_slice(&out_blk);
            off += 16;
        }
        aes_zeroize(&mut blk);
        aes_zeroize(&mut out_blk);
        true
    }

    pub fn ecb_decrypt(&self, input: &[u8], output: &mut [u8]) -> bool {
        if input.len() % 16 != 0 || output.len() < input.len() {
            return false;
        }
        let mut blk = [0u8; 16];
        let mut out_blk = [0u8; 16];
        let mut off = 0usize;
        while off < input.len() {
            blk.copy_from_slice(&input[off..off + 16]);
            self.decrypt_block(&blk, &mut out_blk);
            output[off..off + 16].copy_from_slice(&out_blk);
            off += 16;
        }
        aes_zeroize(&mut blk);
        aes_zeroize(&mut out_blk);
        true
    }

    pub fn cbc_encrypt(&self, iv: &mut [u8; 16], input: &[u8], output: &mut [u8]) -> bool {
        if input.len() % 16 != 0 || output.len() < input.len() {
            return false;
        }
        let mut blk = [0u8; 16];
        let mut off = 0usize;
        while off < input.len() {
            for i in 0..16 {
                blk[i] = input[off + i] ^ iv[i];
            }
            self.encrypt_block(&blk, iv);
            output[off..off + 16].copy_from_slice(iv);
            off += 16;
        }
        aes_zeroize(&mut blk);
        true
    }

    pub fn cbc_decrypt(&self, iv: &mut [u8; 16], input: &[u8], output: &mut [u8]) -> bool {
        if input.len() % 16 != 0 || output.len() < input.len() {
            return false;
        }
        let mut saved_ct = [0u8; 16];
        let mut dec_blk = [0u8; 16];
        let mut off = 0usize;
        while off < input.len() {
            saved_ct.copy_from_slice(&input[off..off + 16]);
            self.decrypt_block(&saved_ct, &mut dec_blk);
            for i in 0..16 {
                output[off + i] = dec_blk[i] ^ iv[i];
            }
            *iv = saved_ct;
            off += 16;
        }
        aes_zeroize(&mut saved_ct);
        aes_zeroize(&mut dec_blk);
        true
    }

    pub fn cfb8_encrypt(&self, iv: &mut [u8; 16], input: &[u8], output: &mut [u8]) -> bool {
        if output.len() < input.len() {
            return false;
        }
        let mut ks = [0u8; 16];
        for i in 0..input.len() {
            self.encrypt_block(iv, &mut ks);
            let c = input[i] ^ ks[0];
            output[i] = c;
            iv.copy_within(1..16, 0);
            iv[15] = c;
        }
        aes_zeroize(&mut ks);
        true
    }

    pub fn cfb8_decrypt(&self, iv: &mut [u8; 16], input: &[u8], output: &mut [u8]) -> bool {
        if output.len() < input.len() {
            return false;
        }
        let mut ks = [0u8; 16];
        for i in 0..input.len() {
            self.encrypt_block(iv, &mut ks);
            let c = input[i];
            output[i] = c ^ ks[0];
            iv.copy_within(1..16, 0);
            iv[15] = c;
        }
        aes_zeroize(&mut ks);
        true
    }
}

impl Drop for AesKey {
    fn drop(&mut self) {
        for r in &mut self.enc_rk {
            aes_zeroize(r);
        }
        for r in &mut self.dec_rk {
            aes_zeroize(r);
        }
    }
}

/// Streaming AES-GCM state supporting arbitrary nonce lengths, chunked AAD, chunked data,
/// in-place encrypt/decrypt, and auth-only GMAC.
pub struct GcmState {
    key: AesKey,
    h: [u8; 16],
    j0: [u8; 16],
    ctr: [u8; 16],
    keystream: [u8; 16],
    ghash: [u8; 16],
    buf: [u8; 16],
    buf_len: usize,
    aad_len: u64,
    data_len: u64,
    in_data: bool,
    ks_pos: usize,
}

#[inline]
fn inc32(counter: &mut [u8; 16]) {
    let val = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]).wrapping_add(1);
    counter[12..16].copy_from_slice(&val.to_be_bytes());
}

impl GcmState {
    pub fn new(key: &[u8], nonce: &[u8]) -> Option<Self> {
        Self::new_with_backend(key, nonce, aes_ni::has_aes_pclmul())
    }

    pub fn new_with_backend(key: &[u8], nonce: &[u8], use_ni: bool) -> Option<Self> {
        if nonce.is_empty() {
            return None;
        }
        let aes = AesKey::new_with_backend(key, use_ni)?;
        let zero = [0u8; 16];
        let mut h = [0u8; 16];
        aes.encrypt_block(&zero, &mut h);

        let mut j0 = [0u8; 16];
        if nonce.len() == 12 {
            j0[..12].copy_from_slice(nonce);
            j0[15] = 1;
        } else {
            let mut off = 0usize;
            while off + 16 <= nonce.len() {
                for i in 0..16 {
                    j0[i] ^= nonce[off + i];
                }
                let tmp = j0;
                aes.ghash_mul(&tmp, &h, &mut j0);
                off += 16;
            }
            if off < nonce.len() {
                for i in 0..(nonce.len() - off) {
                    j0[i] ^= nonce[off + i];
                }
                let tmp = j0;
                aes.ghash_mul(&tmp, &h, &mut j0);
            }
            let bits = (nonce.len() as u64).wrapping_mul(8);
            let mut len_blk = [0u8; 16];
            len_blk[8..16].copy_from_slice(&bits.to_be_bytes());
            for i in 0..16 {
                j0[i] ^= len_blk[i];
            }
            let tmp = j0;
            aes.ghash_mul(&tmp, &h, &mut j0);
        }

        let mut ctr = j0;
        inc32(&mut ctr);

        Some(Self {
            key: aes,
            h,
            j0,
            ctr,
            keystream: [0u8; 16],
            ghash: [0u8; 16],
            buf: [0u8; 16],
            buf_len: 0,
            aad_len: 0,
            data_len: 0,
            in_data: false,
            ks_pos: 16,
        })
    }

    #[inline]
    fn ghash_block(&mut self, blk: &[u8; 16]) {
        for i in 0..16 {
            self.ghash[i] ^= blk[i];
        }
        let tmp = self.ghash;
        self.key.ghash_mul(&tmp, &self.h, &mut self.ghash);
    }

    fn flush_partial(&mut self) {
        if self.buf_len > 0 {
            for b in &mut self.buf[self.buf_len..] {
                *b = 0;
            }
            let blk = self.buf;
            self.ghash_block(&blk);
            self.buf_len = 0;
        }
    }

    pub fn add_auth(&mut self, aad: &[u8]) -> bool {
        if self.in_data {
            return false;
        }
        if aad.is_empty() {
            return true;
        }
        self.aad_len = self.aad_len.wrapping_add(aad.len() as u64);
        let mut off = 0usize;
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(aad.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&aad[..take]);
            self.buf_len += take;
            off += take;
            if self.buf_len == 16 {
                let blk = self.buf;
                self.ghash_block(&blk);
                self.buf_len = 0;
            }
        }
        while off + 16 <= aad.len() {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(&aad[off..off + 16]);
            self.ghash_block(&blk);
            off += 16;
        }
        if off < aad.len() {
            let rem = aad.len() - off;
            self.buf[..rem].copy_from_slice(&aad[off..]);
            self.buf_len = rem;
        }
        true
    }

    fn enter_data(&mut self) {
        if !self.in_data {
            self.flush_partial();
            self.in_data = true;
        }
    }

    fn next_keystream_byte(&mut self) -> u8 {
        if self.ks_pos == 16 {
            self.key.encrypt_block(&self.ctr, &mut self.keystream);
            inc32(&mut self.ctr);
            self.ks_pos = 0;
        }
        let b = self.keystream[self.ks_pos];
        self.ks_pos += 1;
        b
    }

    #[inline]
    fn ghash_data_byte(&mut self, ct_byte: u8) {
        self.buf[self.buf_len] = ct_byte;
        self.buf_len += 1;
        if self.buf_len == 16 {
            let blk = self.buf;
            self.ghash_block(&blk);
            self.buf_len = 0;
        }
    }

    pub fn encrypt(&mut self, input: &[u8], output: &mut [u8]) -> bool {
        if output.len() < input.len() {
            return false;
        }
        self.enter_data();
        self.data_len = self.data_len.wrapping_add(input.len() as u64);
        for i in 0..input.len() {
            let c = input[i] ^ self.next_keystream_byte();
            output[i] = c;
            self.ghash_data_byte(c);
        }
        true
    }

    pub fn encrypt_in_place(&mut self, buf: &mut [u8]) {
        self.enter_data();
        self.data_len = self.data_len.wrapping_add(buf.len() as u64);
        for b in buf.iter_mut() {
            let c = *b ^ self.next_keystream_byte();
            *b = c;
            self.ghash_data_byte(c);
        }
    }

    pub fn decrypt(&mut self, input: &[u8], output: &mut [u8]) -> bool {
        if output.len() < input.len() {
            return false;
        }
        self.enter_data();
        self.data_len = self.data_len.wrapping_add(input.len() as u64);
        for i in 0..input.len() {
            let c = input[i];
            self.ghash_data_byte(c);
            output[i] = c ^ self.next_keystream_byte();
        }
        true
    }

    pub fn decrypt_in_place(&mut self, buf: &mut [u8]) {
        self.enter_data();
        self.data_len = self.data_len.wrapping_add(buf.len() as u64);
        for b in buf.iter_mut() {
            let c = *b;
            self.ghash_data_byte(c);
            *b = c ^ self.next_keystream_byte();
        }
    }

    pub fn compute_tag(&mut self, out: &mut [u8]) -> bool {
        if out.len() > 16 {
            return false;
        }
        self.flush_partial();
        let mut len_blk = [0u8; 16];
        len_blk[..8].copy_from_slice(&self.aad_len.wrapping_mul(8).to_be_bytes());
        len_blk[8..].copy_from_slice(&self.data_len.wrapping_mul(8).to_be_bytes());

        let mut g = self.ghash;
        for i in 0..16 {
            g[i] ^= len_blk[i];
        }
        let mut s = [0u8; 16];
        self.key.ghash_mul(&g, &self.h, &mut s);

        let mut e_j0 = [0u8; 16];
        self.key.encrypt_block(&self.j0, &mut e_j0);
        for i in 0..out.len() {
            out[i] = s[i] ^ e_j0[i];
        }
        aes_zeroize(&mut s);
        aes_zeroize(&mut e_j0);
        aes_zeroize(&mut g);
        true
    }
}

impl Drop for GcmState {
    fn drop(&mut self) {
        aes_zeroize(&mut self.h);
        aes_zeroize(&mut self.j0);
        aes_zeroize(&mut self.ctr);
        aes_zeroize(&mut self.keystream);
        aes_zeroize(&mut self.ghash);
        aes_zeroize(&mut self.buf);
    }
}

/// RFC 3610 AES-CCM helpers.
fn ccm_cbc_mac(
    aes: &AesKey,
    nonce: &[u8],
    aad: &[u8],
    payload: &[u8],
    tag_len: usize,
) -> [u8; 16] {
    let l = 15 - nonce.len();
    let mut b0 = [0u8; 16];
    let has_aad = if aad.is_empty() { 0u8 } else { 0x40u8 };
    let m_field = (((tag_len - 2) / 2) as u8) << 3;
    b0[0] = has_aad | m_field | ((l - 1) as u8);
    b0[1..1 + nonce.len()].copy_from_slice(nonce);
    let len_be = (payload.len() as u64).to_be_bytes();
    b0[16 - l..16].copy_from_slice(&len_be[8 - l..8]);

    let mut mac = [0u8; 16];
    aes.encrypt_block(&b0, &mut mac);

    let mut absorb = |blk: &[u8; 16]| {
        for i in 0..16 {
            mac[i] ^= blk[i];
        }
        let prev = mac;
        aes.encrypt_block(&prev, &mut mac);
    };

    if !aad.is_empty() {
        let mut blk = [0u8; 16];
        let mut pos;
        if aad.len() < 0xFF00 {
            blk[0..2].copy_from_slice(&(aad.len() as u16).to_be_bytes());
            pos = 2;
        } else if aad.len() <= u32::MAX as usize {
            blk[0] = 0xFF;
            blk[1] = 0xFE;
            blk[2..6].copy_from_slice(&(aad.len() as u32).to_be_bytes());
            pos = 6;
        } else {
            blk[0] = 0xFF;
            blk[1] = 0xFF;
            blk[2..10].copy_from_slice(&(aad.len() as u64).to_be_bytes());
            pos = 10;
        }
        let mut off = 0usize;
        while off < aad.len() {
            let take = (16 - pos).min(aad.len() - off);
            blk[pos..pos + take].copy_from_slice(&aad[off..off + take]);
            pos += take;
            off += take;
            if pos == 16 || off == aad.len() {
                if pos < 16 {
                    blk[pos..].fill(0);
                }
                absorb(&blk);
                pos = 0;
            }
        }
        aes_zeroize(&mut blk);
    }

    let mut blk = [0u8; 16];
    let mut off = 0usize;
    while off < payload.len() {
        let take = 16.min(payload.len() - off);
        blk[..take].copy_from_slice(&payload[off..off + take]);
        if take < 16 {
            blk[take..].fill(0);
        }
        absorb(&blk);
        off += 16;
    }
    aes_zeroize(&mut blk);
    aes_zeroize(&mut b0);
    mac
}

fn ccm_set_ctr(ctr: &mut [u8; 16], nonce: &[u8], counter: u64) {
    let l = 15 - nonce.len();
    ctr.fill(0);
    ctr[0] = (l - 1) as u8;
    ctr[1..1 + nonce.len()].copy_from_slice(nonce);
    let c_be = counter.to_be_bytes();
    ctr[16 - l..16].copy_from_slice(&c_be[8 - l..8]);
}

fn valid_ccm_params(nonce_len: usize, tag_len: usize) -> bool {
    (7..=13).contains(&nonce_len) && matches!(tag_len, 4 | 6 | 8 | 10 | 12 | 14 | 16)
}

pub fn aes_ccm_encrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
    tag: &mut [u8],
) -> bool {
    aes_ccm_encrypt_with_backend(key, nonce, aad, plaintext, ciphertext, tag, aes_ni::has_aes_pclmul())
}

pub fn aes_ccm_encrypt_with_backend(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
    tag: &mut [u8],
    use_ni: bool,
) -> bool {
    if !valid_ccm_params(nonce.len(), tag.len()) || ciphertext.len() < plaintext.len() {
        return false;
    }
    let l = 15 - nonce.len();
    if l < 8 && (plaintext.len() as u64) >= (1u64 << (l * 8)) {
        return false;
    }
    let Some(aes) = AesKey::new_with_backend(key, use_ni) else {
        return false;
    };
    let mut mac = ccm_cbc_mac(&aes, nonce, aad, plaintext, tag.len());

    let mut ctr = [0u8; 16];
    let mut s = [0u8; 16];
    ccm_set_ctr(&mut ctr, nonce, 0);
    aes.encrypt_block(&ctr, &mut s);
    for i in 0..tag.len() {
        tag[i] = mac[i] ^ s[i];
    }

    let mut off = 0usize;
    let mut blk_idx = 1u64;
    while off < plaintext.len() {
        ccm_set_ctr(&mut ctr, nonce, blk_idx);
        aes.encrypt_block(&ctr, &mut s);
        let take = 16.min(plaintext.len() - off);
        for i in 0..take {
            ciphertext[off + i] = plaintext[off + i] ^ s[i];
        }
        off += 16;
        blk_idx += 1;
    }
    aes_zeroize(&mut mac);
    aes_zeroize(&mut ctr);
    aes_zeroize(&mut s);
    true
}

pub fn aes_ccm_decrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    plaintext: &mut [u8],
    tag: &mut [u8],
) -> bool {
    aes_ccm_decrypt_with_backend(key, nonce, aad, ciphertext, plaintext, tag, aes_ni::has_aes_pclmul())
}

pub fn aes_ccm_decrypt_with_backend(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    plaintext: &mut [u8],
    tag: &mut [u8],
    use_ni: bool,
) -> bool {
    if !valid_ccm_params(nonce.len(), tag.len()) || plaintext.len() < ciphertext.len() {
        return false;
    }
    let l = 15 - nonce.len();
    if l < 8 && (ciphertext.len() as u64) >= (1u64 << (l * 8)) {
        return false;
    }
    let Some(aes) = AesKey::new_with_backend(key, use_ni) else {
        return false;
    };
    let mut ctr = [0u8; 16];
    let mut s = [0u8; 16];
    let mut off = 0usize;
    let mut blk_idx = 1u64;
    while off < ciphertext.len() {
        ccm_set_ctr(&mut ctr, nonce, blk_idx);
        aes.encrypt_block(&ctr, &mut s);
        let take = 16.min(ciphertext.len() - off);
        for i in 0..take {
            plaintext[off + i] = ciphertext[off + i] ^ s[i];
        }
        off += 16;
        blk_idx += 1;
    }

    let mut mac = ccm_cbc_mac(&aes, nonce, aad, &plaintext[..ciphertext.len()], tag.len());
    ccm_set_ctr(&mut ctr, nonce, 0);
    aes.encrypt_block(&ctr, &mut s);
    for i in 0..tag.len() {
        tag[i] = mac[i] ^ s[i];
    }
    aes_zeroize(&mut mac);
    aes_zeroize(&mut ctr);
    aes_zeroize(&mut s);
    true
}

/// RFC 3394 AES Key Wrap.
pub fn aes_kw_wrap(kek: &[u8], plaintext: &[u8], out: &mut [u8]) -> bool {
    aes_kw_wrap_with_backend(kek, plaintext, out, aes_ni::has_aes_pclmul())
}

pub fn aes_kw_wrap_with_backend(kek: &[u8], plaintext: &[u8], out: &mut [u8], use_ni: bool) -> bool {
    if plaintext.len() < 16 || plaintext.len() % 8 != 0 || out.len() < plaintext.len() + 8 {
        return false;
    }
    let Some(aes) = AesKey::new_with_backend(kek, use_ni) else {
        return false;
    };
    let n = plaintext.len() / 8;
    let mut a = [0xA6u8; 8];
    out[8..8 + plaintext.len()].copy_from_slice(plaintext);
    let mut b = [0u8; 16];
    let mut enc = [0u8; 16];
    for j in 0..6u64 {
        for i in 1..=n {
            b[..8].copy_from_slice(&a);
            b[8..16].copy_from_slice(&out[i * 8..(i + 1) * 8]);
            aes.encrypt_block(&b, &mut enc);
            let t = (n as u64) * j + (i as u64);
            a.copy_from_slice(&enc[..8]);
            let t_be = t.to_be_bytes();
            for k in 0..8 {
                a[k] ^= t_be[k];
            }
            out[i * 8..(i + 1) * 8].copy_from_slice(&enc[8..16]);
        }
    }
    out[..8].copy_from_slice(&a);
    aes_zeroize(&mut a);
    aes_zeroize(&mut b);
    aes_zeroize(&mut enc);
    true
}

/// RFC 3394 AES Key Unwrap with constant-time AIV verification.
pub fn aes_kw_unwrap(kek: &[u8], ciphertext: &[u8], out: &mut [u8]) -> bool {
    aes_kw_unwrap_with_backend(kek, ciphertext, out, aes_ni::has_aes_pclmul())
}

pub fn aes_kw_unwrap_with_backend(kek: &[u8], ciphertext: &[u8], out: &mut [u8], use_ni: bool) -> bool {
    if ciphertext.len() < 24 || ciphertext.len() % 8 != 0 || out.len() < ciphertext.len() - 8 {
        return false;
    }
    let Some(aes) = AesKey::new_with_backend(kek, use_ni) else {
        return false;
    };
    let n = (ciphertext.len() / 8) - 1;
    let mut a = [0u8; 8];
    a.copy_from_slice(&ciphertext[..8]);
    out[..n * 8].copy_from_slice(&ciphertext[8..]);
    let mut b = [0u8; 16];
    let mut dec = [0u8; 16];
    for j in (0..6u64).rev() {
        for i in (1..=n).rev() {
            let t = (n as u64) * j + (i as u64);
            let t_be = t.to_be_bytes();
            for k in 0..8 {
                b[k] = a[k] ^ t_be[k];
            }
            b[8..16].copy_from_slice(&out[(i - 1) * 8..i * 8]);
            aes.decrypt_block(&b, &mut dec);
            a.copy_from_slice(&dec[..8]);
            out[(i - 1) * 8..i * 8].copy_from_slice(&dec[8..16]);
        }
    }
    let mut diff = 0u8;
    for byte in &a {
        diff |= *byte ^ 0xA6;
    }
    aes_zeroize(&mut a);
    aes_zeroize(&mut b);
    aes_zeroize(&mut dec);
    if diff != 0 {
        aes_zeroize(&mut out[..n * 8]);
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len() / 2);
        let mut i = 0;
        while i + 1 < b.len() {
            out.push(u8::from_str_radix(&s[i..i + 2], 16).unwrap());
            i += 2;
        }
        out
    }

    #[test]
    fn sbox_and_inv_sbox_bijection_and_known_entries() {
        assert_eq!(sbox_ct(0x00), 0x63);
        assert_eq!(sbox_ct(0x53), 0xed);
        assert_eq!(sbox_ct(0xff), 0x16);
        for x in 0..=255u8 {
            assert_eq!(inv_sbox_ct(sbox_ct(x)), x);
            assert_eq!(sbox_ct(inv_sbox_ct(x)), x);
        }
    }

    #[test]
    fn fips197_aes_128_192_256_vectors_sw_and_ni() {
        let cases = [
            (
                "000102030405060708090a0b0c0d0e0f",
                "00112233445566778899aabbccddeeff",
                "69c4e0d86a7b0430d8cdb78070b4c55a",
            ),
            (
                "000102030405060708090a0b0c0d0e0f1011121314151617",
                "00112233445566778899aabbccddeeff",
                "dda97ca4864cdfe06eaf70a0ec0d7191",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "00112233445566778899aabbccddeeff",
                "8ea2b7ca516745bfeafc49904b496089",
            ),
        ];
        for (k_hex, p_hex, c_hex) in cases {
            let k = unhex(k_hex);
            let p: [u8; 16] = unhex(p_hex).try_into().unwrap();
            let c_exp: [u8; 16] = unhex(c_hex).try_into().unwrap();

            let sw = AesKey::new_with_backend(&k, false).unwrap();
            let mut c_sw = [0u8; 16];
            let mut p_sw = [0u8; 16];
            sw.encrypt_block(&p, &mut c_sw);
            assert_eq!(c_sw, c_exp);
            sw.decrypt_block(&c_sw, &mut p_sw);
            assert_eq!(p_sw, p);

            if aes_ni::has_aes_pclmul() {
                let ni = AesKey::new_with_backend(&k, true).unwrap();
                assert_eq!(ni.enc_rk, sw.enc_rk, "round key mismatch for {}B key", k.len());
                let mut c_ni = [0u8; 16];
                let mut p_ni = [0u8; 16];
                ni.encrypt_block(&p, &mut c_ni);
                assert_eq!(c_ni, c_sw);
                ni.decrypt_block(&c_ni, &mut p_ni);
                assert_eq!(p_ni, p);
            }
        }
    }

    #[test]
    fn ghash_sw_vs_pclmul_bit_exact_parity() {
        if !aes_ni::has_aes_pclmul() {
            return;
        }
        let edges = [
            ([0u8; 16], [0u8; 16]),
            ([0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            ([0xff; 16], [0xff; 16]),
            ([0x01; 16], [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]),
        ];
        for (a, b) in edges {
            let mut sw = [0u8; 16];
            let mut ni = [0u8; 16];
            ghash_mul_sw(&a, &b, &mut sw);
            unsafe { aes_ni::ghash_mul(&a, &b, &mut ni) };
            assert_eq!(ni, sw);
        }
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next_block = || -> [u8; 16] {
            let mut blk = [0u8; 16];
            for chunk in blk.chunks_exact_mut(8) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                chunk.copy_from_slice(&seed.to_le_bytes());
            }
            blk
        };
        for _ in 0..1024 {
            let a = next_block();
            let b = next_block();
            let mut sw = [0u8; 16];
            let mut ni = [0u8; 16];
            ghash_mul_sw(&a, &b, &mut sw);
            unsafe { aes_ni::ghash_mul(&a, &b, &mut ni) };
            assert_eq!(ni, sw);
        }
    }

    #[test]
    fn nist_sp800_38a_ecb_cbc_cfb8_vectors() {
        let k = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let iv_init: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let pt = unhex(
            "6bc1bee22e409f96e93d7e117393172a\
             ae2d8a571e03ac9c9eb76fac45af8e51\
             30c81c46a35ce411e5fbc1191a0a52ef\
             f69f2445df4f9b17ad2b417be66c3710",
        );
        let cbc_exp = unhex(
            "7649abac8119b246cee98e9b12e9197d\
             5086cb9b507219ee95db113a917678b2\
             73bed6b8e3c1743b7116e69e22229516\
             3ff1caa1681fac09120eca307586e1a7",
        );
        let ecb_exp = unhex("3ad77bb40d7a3660a89ecaf32466ef97");
        let cfb8_exp = unhex("3b79424c9c0dd436bace9e0ed4586a4f32b9de");
        for use_ni in [false, true] {
            if use_ni && !aes_ni::has_aes_pclmul() {
                continue;
            }
            let aes = AesKey::new_with_backend(&k, use_ni).unwrap();
            let mut ecb_ct = [0u8; 16];
            let mut ecb_pt = [0u8; 16];
            assert!(aes.ecb_encrypt(&pt[..16], &mut ecb_ct));
            assert_eq!(ecb_ct.as_slice(), ecb_exp.as_slice());
            assert!(aes.ecb_decrypt(&ecb_ct, &mut ecb_pt));
            assert_eq!(ecb_pt.as_slice(), &pt[..16]);

            let mut iv = iv_init;
            let mut ct = vec![0u8; pt.len()];
            assert!(aes.cbc_encrypt(&mut iv, &pt, &mut ct));
            assert_eq!(ct, cbc_exp);
            let mut iv_d = iv_init;
            assert!(aes.cbc_decrypt(&mut iv_d, &ct.clone(), &mut ct));
            assert_eq!(ct, pt);
            assert_eq!(iv_d, iv);

            // CFB8 (SP 800-38A F.3.11)
            let mut cfb_iv = iv_init;
            let mut cfb_ct = vec![0u8; 19];
            assert!(aes.cfb8_encrypt(&mut cfb_iv, &pt[..19], &mut cfb_ct));
            assert_eq!(cfb_ct, cfb8_exp);
            let mut cfb_iv_d = iv_init;
            let mut cfb_pt = vec![0u8; 19];
            assert!(aes.cfb8_decrypt(&mut cfb_iv_d, &cfb_ct, &mut cfb_pt));
            assert_eq!(cfb_pt, &pt[..19]);
        }
    }

    #[test]
    fn nist_gcm_vectors_and_non_96bit_nonce_sw_and_ni() {
        let cases = [
            // TC4: AES-128, 96-bit IV, AAD, 60-byte PT
            (
                "feffe9928665731c6d6a8f9467308308",
                "cafebabefacedbaddecaf888",
                "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
                "5bc94fbc3221a5db94fae95ae7121a47",
            ),
            // TC16: AES-256, 96-bit IV, AAD, 60-byte PT
            (
                "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
                "cafebabefacedbaddecaf888",
                "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
                "76fc6ece0f4e1768cddf8853bb2d551b",
            ),
            // TC6: AES-128, 60-byte IV (non-96-bit)
            (
                "feffe9928665731c6d6a8f9467308308",
                "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
                "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca701e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5",
                "619cc5aefffe0bfa462af43c1699d050",
            ),
        ];
        for (k_h, iv_h, aad_h, pt_h, ct_h, tag_h) in cases {
            let k = unhex(k_h);
            let iv = unhex(iv_h);
            let aad = unhex(aad_h);
            let pt = unhex(pt_h);
            let exp_ct = unhex(ct_h);
            let exp_tag = unhex(tag_h);

            for use_ni in [false, true] {
                if use_ni && !aes_ni::has_aes_pclmul() {
                    continue;
                }
                let mut g = GcmState::new_with_backend(&k, &iv, use_ni).unwrap();
                assert!(g.add_auth(&aad[..5]));
                assert!(g.add_auth(&aad[5..]));
                let mut ct = vec![0u8; pt.len()];
                assert!(g.encrypt(&pt[..17], &mut ct[..17]));
                assert!(g.encrypt(&pt[17..], &mut ct[17..]));
                let mut tag = [0u8; 16];
                assert!(g.compute_tag(&mut tag));
                assert_eq!(ct, exp_ct);
                assert_eq!(tag.as_slice(), exp_tag.as_slice());

                let mut gd = GcmState::new_with_backend(&k, &iv, use_ni).unwrap();
                assert!(gd.add_auth(&aad));
                gd.decrypt_in_place(&mut ct);
                let mut dtag = [0u8; 16];
                assert!(gd.compute_tag(&mut dtag));
                assert_eq!(ct, pt);
                assert_eq!(dtag.as_slice(), exp_tag.as_slice());
            }
        }
    }

    #[test]
    fn rfc3610_ccm_and_rfc3394_kw_vectors_sw_and_ni() {
        // RFC 3610 Packet Vector #1 (AES-128-CCM, 13-byte nonce, 8-byte tag)
        let k = unhex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
        let nonce = unhex("00000003020100a0a1a2a3a4a5");
        let aad = unhex("0001020304050607");
        let pt = unhex("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e");
        let exp_ct_tag = unhex(
            "588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0"
        );
        for use_ni in [false, true] {
            if use_ni && !aes_ni::has_aes_pclmul() {
                continue;
            }
            let mut ct = vec![0u8; pt.len()];
            let mut tag = [0u8; 8];
            assert!(aes_ccm_encrypt_with_backend(&k, &nonce, &aad, &pt, &mut ct, &mut tag, use_ni));
            assert_eq!(ct, &exp_ct_tag[..pt.len()]);
            assert_eq!(tag.as_slice(), &exp_ct_tag[pt.len()..]);

            let mut dec = vec![0u8; pt.len()];
            let mut dtag = [0u8; 8];
            assert!(aes_ccm_decrypt_with_backend(&k, &nonce, &aad, &ct, &mut dec, &mut dtag, use_ni));
            assert_eq!(dec, pt);
            assert_eq!(dtag, tag);
        }

        // RFC 3394 Section 4.1 (AES-128 KEK, 128-bit key data) and 4.6 (AES-256 KEK, 256-bit key data)
        let kw_cases = [
            (
                "000102030405060708090a0b0c0d0e0f",
                "00112233445566778899aabbccddeeff",
                "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f",
                "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21",
            ),
        ];
        for (kek_h, data_h, wrap_h) in kw_cases {
            let kek = unhex(kek_h);
            let data = unhex(data_h);
            let exp_wrap = unhex(wrap_h);
            for use_ni in [false, true] {
                if use_ni && !aes_ni::has_aes_pclmul() {
                    continue;
                }
                let mut wrapped = vec![0u8; data.len() + 8];
                assert!(aes_kw_wrap_with_backend(&kek, &data, &mut wrapped, use_ni));
                assert_eq!(wrapped, exp_wrap);
                let mut unwrapped = vec![0u8; data.len()];
                assert!(aes_kw_unwrap_with_backend(&kek, &wrapped, &mut unwrapped, use_ni));
                assert_eq!(unwrapped, data);

                let mut bad = wrapped.clone();
                bad[0] ^= 1;
                assert!(!aes_kw_unwrap_with_backend(&kek, &bad, &mut unwrapped, use_ni));
                assert!(unwrapped.iter().all(|&b| b == 0));
            }
        }
    }

    #[test]
    fn ccm_rejects_oversized_payload() {
        let key = [0x42u8; 16];
        let nonce = [0x11u8; 13]; // L = 15 - 13 = 2 -> max payload length is 65535
        let aad = [0xAAu8; 8];
        let oversized = vec![0x55u8; 65536];
        let mut out = vec![0u8; 65536];
        let mut tag = [0u8; 16];

        for use_ni in [false, true] {
            if use_ni && !aes_ni::has_aes_pclmul() {
                continue;
            }
            assert!(!aes_ccm_encrypt_with_backend(
                &key,
                &nonce,
                &aad,
                &oversized,
                &mut out,
                &mut tag,
                use_ni,
            ));
            assert!(!aes_ccm_decrypt_with_backend(
                &key,
                &nonce,
                &aad,
                &oversized,
                &mut out,
                &mut tag,
                use_ni,
            ));
        }

        // Exact boundary (2^16 - 1 = 65535) must still succeed.
        let max_pt = &oversized[..65535];
        let mut ct = vec![0u8; 65535];
        let mut dec = vec![0u8; 65535];
        let mut dtag = [0u8; 16];
        assert!(aes_ccm_encrypt_with_backend(&key, &nonce, &aad, max_pt, &mut ct, &mut tag, false));
        assert!(aes_ccm_decrypt_with_backend(&key, &nonce, &aad, &ct, &mut dec, &mut dtag, false));
        assert_eq!(dec.as_slice(), max_pt);
        assert_eq!(dtag, tag);
    }
}
