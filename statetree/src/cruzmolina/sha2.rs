//! FIPS 180-4 SHA-256 and SHA-384 (SHA-512 compression engine):
//! Portable + ARMv8 hardware acceleration (`FEAT_SHA256`, `FEAT_SHA512`).

pub const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// FIPS 180-4 §5.3.4 SHA-384 initial hash values.
pub const SHA384_IV: [u64; 8] = [
    0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
];

pub const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

#[inline]
pub fn sha256_compress_portable(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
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
    }
    let s = [a, b, c, d, e, f, g, h];
    for i in 0..8 {
        state[i] = state[i].wrapping_add(s[i]);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha2")]
pub unsafe fn sha256_compress_hw(state: &mut [u32; 8], block: &[u8; 64]) {
    use std::arch::aarch64::*;
    let init0 = vld1q_u32(state.as_ptr());
    let init1 = vld1q_u32(state.as_ptr().add(4));
    let mut s0 = init0;
    let mut s1 = init1;

    let load_be = |off: usize| -> uint32x4_t {
        let b = vld1q_u8(block.as_ptr().add(off));
        vreinterpretq_u32_u8(vrev32q_u8(b))
    };
    let mut m0 = load_be(0);
    let mut m1 = load_be(16);
    let mut m2 = load_be(32);
    let mut m3 = load_be(48);

    macro_rules! four_rounds {
        ($k_off:expr, $msg:expr) => {{
            let kv = vld1q_u32(SHA256_K.as_ptr().add($k_off));
            let t = vaddq_u32($msg, kv);
            let old_s0 = s0;
            s0 = vsha256hq_u32(s0, s1, t);
            s1 = vsha256h2q_u32(s1, old_s0, t);
        }};
    }
    macro_rules! sched_step {
        ($m0:expr, $m1:expr, $m2:expr, $m3:expr) => {{
            $m0 = vsha256su0q_u32($m0, $m1);
            $m0 = vsha256su1q_u32($m0, $m2, $m3);
        }};
    }

    four_rounds!(0, m0);  sched_step!(m0, m1, m2, m3);
    four_rounds!(4, m1);  sched_step!(m1, m2, m3, m0);
    four_rounds!(8, m2);  sched_step!(m2, m3, m0, m1);
    four_rounds!(12, m3); sched_step!(m3, m0, m1, m2);
    four_rounds!(16, m0); sched_step!(m0, m1, m2, m3);
    four_rounds!(20, m1); sched_step!(m1, m2, m3, m0);
    four_rounds!(24, m2); sched_step!(m2, m3, m0, m1);
    four_rounds!(28, m3); sched_step!(m3, m0, m1, m2);
    four_rounds!(32, m0); sched_step!(m0, m1, m2, m3);
    four_rounds!(36, m1); sched_step!(m1, m2, m3, m0);
    four_rounds!(40, m2); sched_step!(m2, m3, m0, m1);
    four_rounds!(44, m3); sched_step!(m3, m0, m1, m2);
    four_rounds!(48, m0);
    four_rounds!(52, m1);
    four_rounds!(56, m2);
    four_rounds!(60, m3);

    vst1q_u32(state.as_mut_ptr(), vaddq_u32(s0, init0));
    vst1q_u32(state.as_mut_ptr().add(4), vaddq_u32(s1, init1));
}

#[inline]
pub fn sha512_compress_portable(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for i in 0..16 {
        w[i] = u64::from_be_bytes(block[8 * i..8 * i + 8].try_into().unwrap());
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA512_K[i]).wrapping_add(w[i]);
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
    }
    let s = [a, b, c, d, e, f, g, h];
    for i in 0..8 {
        state[i] = state[i].wrapping_add(s[i]);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha3")]
pub unsafe fn sha512_compress_hw(state: &mut [u64; 8], block: &[u8; 128]) {
    use std::arch::aarch64::*;
    let i_ab = vld1q_u64(state.as_ptr());
    let i_cd = vld1q_u64(state.as_ptr().add(2));
    let i_ef = vld1q_u64(state.as_ptr().add(4));
    let i_gh = vld1q_u64(state.as_ptr().add(6));
    let (mut ab, mut cd, mut ef, mut gh) = (i_ab, i_cd, i_ef, i_gh);

    let load_be = |off: usize| -> uint64x2_t {
        let b = vld1q_u8(block.as_ptr().add(off));
        vreinterpretq_u64_u8(vrev64q_u8(b))
    };
    let mut w = [
        load_be(0), load_be(16), load_be(32), load_be(48),
        load_be(64), load_be(80), load_be(96), load_be(112),
    ];

    macro_rules! two_rounds {
        ($k_idx:expr, $wi:expr) => {{
            let kv = vld1q_u64(SHA512_K.as_ptr().add($k_idx));
            let wk = vaddq_u64($wi, kv);
            let sum = vaddq_u64(gh, vextq_u64(wk, wk, 1));
            let ms = vsha512hq_u64(sum, vextq_u64(ef, gh, 1), vextq_u64(cd, ef, 1));
            let new_cd = vaddq_u64(cd, ms);
            let new_ab = vsha512h2q_u64(ms, cd, ab);
            gh = ef;
            ef = new_cd;
            cd = ab;
            ab = new_ab;
        }};
    }

    for i in 0..40 {
        let idx = i & 7;
        two_rounds!(2 * i, w[idx]);
        if i < 32 {
            let w0 = w[idx];
            let w1 = w[(idx + 1) & 7];
            let w4 = w[(idx + 4) & 7];
            let w5 = w[(idx + 5) & 7];
            let w7 = w[(idx + 7) & 7];
            let t = vsha512su0q_u64(w0, w1);
            w[idx] = vsha512su1q_u64(t, w7, vextq_u64(w4, w5, 1));
        }
    }

    vst1q_u64(state.as_mut_ptr(), vaddq_u64(ab, i_ab));
    vst1q_u64(state.as_mut_ptr().add(2), vaddq_u64(cd, i_cd));
    vst1q_u64(state.as_mut_ptr().add(4), vaddq_u64(ef, i_ef));
    vst1q_u64(state.as_mut_ptr().add(6), vaddq_u64(gh, i_gh));
}

#[inline]
fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64], use_hw: bool) {
    #[cfg(target_arch = "aarch64")]
    if use_hw {
        unsafe { sha256_compress_hw(state, block) };
        return;
    }
    let _ = use_hw;
    sha256_compress_portable(state, block);
}

#[inline]
fn sha512_compress(state: &mut [u64; 8], block: &[u8; 128], use_hw: bool) {
    #[cfg(target_arch = "aarch64")]
    if use_hw {
        unsafe { sha512_compress_hw(state, block) };
        return;
    }
    let _ = use_hw;
    sha512_compress_portable(state, block);
}

/// Standard FIPS 180-4 SHA-256 returning `(digest, compression_count)`.
pub fn sha256_counted(data: &[u8], use_hw: bool) -> ([u8; 32], usize) {
    let mut state = SHA256_IV;
    let mut offset = 0usize;
    let mut blocks = 0usize;
    while offset + 64 <= data.len() {
        let block: &[u8; 64] = data[offset..offset + 64].try_into().unwrap();
        sha256_compress(&mut state, block, use_hw);
        blocks += 1;
        offset += 64;
    }
    let rem = data.len() - offset;
    let mut buf = [0u8; 128];
    buf[..rem].copy_from_slice(&data[offset..]);
    buf[rem] = 0x80;
    let total_bits = (data.len() as u64) * 8;
    let pad_len = if rem + 1 + 8 <= 64 { 64 } else { 128 };
    buf[pad_len - 8..pad_len].copy_from_slice(&total_bits.to_be_bytes());
    let mut pos = 0;
    while pos < pad_len {
        let block: &[u8; 64] = buf[pos..pos + 64].try_into().unwrap();
        sha256_compress(&mut state, block, use_hw);
        blocks += 1;
        pos += 64;
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&state[i].to_be_bytes());
    }
    (out, blocks)
}

/// Standard FIPS 180-4 SHA-384 returning `(digest, compression_count)`.
pub fn sha384_counted(data: &[u8], use_hw: bool) -> ([u8; 48], usize) {
    let mut state = SHA384_IV;
    let mut offset = 0usize;
    let mut blocks = 0usize;
    while offset + 128 <= data.len() {
        let block: &[u8; 128] = data[offset..offset + 128].try_into().unwrap();
        sha512_compress(&mut state, block, use_hw);
        blocks += 1;
        offset += 128;
    }
    let rem = data.len() - offset;
    let mut buf = [0u8; 256];
    buf[..rem].copy_from_slice(&data[offset..]);
    buf[rem] = 0x80;
    let total_bits = (data.len() as u128) * 8;
    let pad_len = if rem + 1 + 16 <= 128 { 128 } else { 256 };
    buf[pad_len - 16..pad_len].copy_from_slice(&total_bits.to_be_bytes());
    let mut pos = 0;
    while pos < pad_len {
        let block: &[u8; 128] = buf[pos..pos + 128].try_into().unwrap();
        sha512_compress(&mut state, block, use_hw);
        blocks += 1;
        pos += 128;
    }
    let mut out = [0u8; 48];
    for i in 0..6 {
        out[8 * i..8 * i + 8].copy_from_slice(&state[i].to_be_bytes());
    }
    (out, blocks)
}

#[inline]
pub fn sha256(data: &[u8], use_hw: bool) -> [u8; 32] {
    sha256_counted(data, use_hw).0
}

#[inline]
pub fn sha384(data: &[u8], use_hw: bool) -> [u8; 48] {
    sha384_counted(data, use_hw).0
}
