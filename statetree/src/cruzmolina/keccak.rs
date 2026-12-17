//! FIPS 202 Keccak-f[1600] & RFC 9861 Keccak-p[1600, 12] sponge implementations:
//! - Keccak-256      (Ethereum original domain suffix 0x01, rate = 136 B, output = 32 B, 24 rounds)
//! - SHA3-256        (FIPS-202 domain suffix 0x06, rate = 136 B, output = 32 B, 24 rounds)
//! - SHA3-384        (FIPS-202 domain suffix 0x06, rate = 104 B, output = 48 B, 24 rounds, plus trunc40)
//! - SHAKE256        (FIPS-202 domain suffix 0x1F, rate = 136 B, output = 40 B or 48 B, 24 rounds)
//! - TurboSHAKE256   (RFC 9861 domain byte 0x1F default, rate = 136 B, output = 40 B or 48 B, 12 rounds)

pub const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

#[inline(always)]
fn perm_rounds(a: &mut [u64; 25], rcs: &[u64]) {
    for &rc in rcs {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut cur = a[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = a[j];
            a[j] = cur.rotate_left(RHO[i]);
            cur = tmp;
        }
        for y in (0..25).step_by(5) {
            let t = [a[y], a[y + 1], a[y + 2], a[y + 3], a[y + 4]];
            for x in 0..5 {
                a[y + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        a[0] ^= rc;
    }
}

/// Portable scalar 64-bit FIPS 202 Keccak-f[1600] (24 rounds) permutation.
/// On Apple M2 Pro, keeping all 25 lanes in scalar 64-bit GPRs beats 128-bit NEON
/// lane-crossing for single-state hashing.
#[inline]
pub fn perm(a: &mut [u64; 25]) {
    perm_rounds(a, &RC);
}

/// Portable scalar 64-bit RFC 9861 Keccak-p[1600, 12] (last 12 rounds: RC[12..24]).
#[inline]
pub fn perm_12(a: &mut [u64; 25]) {
    perm_rounds(a, &RC[12..24]);
}

/// Generic stack-allocated sponge over Keccak-p[1600, ROUNDS], returning `(out, perm_count)`.
/// Assumes `OUT <= RATE` (true for all 32B/40B/48B/64B outputs at rate 104B or 136B).
#[inline]
pub fn sponge_fixed_rounds<const RATE: usize, const OUT: usize, const REDUCED12: bool>(
    domain_suffix: u8,
    data: &[u8],
) -> ([u8; OUT], usize) {
    let mut state = [0u64; 25];
    let mut offset = 0usize;
    let mut perms = 0usize;

    while offset + RATE <= data.len() {
        for i in 0..(RATE / 8) {
            let w = u64::from_le_bytes(data[offset + 8 * i..offset + 8 * i + 8].try_into().unwrap());
            state[i] ^= w;
        }
        if REDUCED12 {
            perm_12(&mut state);
        } else {
            perm(&mut state);
        }
        perms += 1;
        offset += RATE;
    }

    let mut block = [0u8; RATE];
    let rem = data.len() - offset;
    block[..rem].copy_from_slice(&data[offset..]);
    block[rem] ^= domain_suffix;
    block[RATE - 1] ^= 0x80;
    for i in 0..(RATE / 8) {
        let w = u64::from_le_bytes(block[8 * i..8 * i + 8].try_into().unwrap());
        state[i] ^= w;
    }
    if REDUCED12 {
        perm_12(&mut state);
    } else {
        perm(&mut state);
    }
    perms += 1;

    let mut out = [0u8; OUT];
    for i in 0..(OUT / 8) {
        out[8 * i..8 * i + 8].copy_from_slice(&state[i].to_le_bytes());
    }
    (out, perms)
}

#[inline]
pub fn sponge_fixed<const RATE: usize, const OUT: usize>(
    domain_suffix: u8,
    data: &[u8],
) -> ([u8; OUT], usize) {
    sponge_fixed_rounds::<RATE, OUT, false>(domain_suffix, data)
}

#[inline]
pub fn sponge_fixed_12<const RATE: usize, const OUT: usize>(
    domain_suffix: u8,
    data: &[u8],
) -> ([u8; OUT], usize) {
    sponge_fixed_rounds::<RATE, OUT, true>(domain_suffix, data)
}

#[inline]
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    sponge_fixed::<136, 32>(0x01, data).0
}

#[inline]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    sponge_fixed::<136, 32>(0x06, data).0
}

#[inline]
pub fn sha3_384(data: &[u8]) -> [u8; 48] {
    sponge_fixed::<104, 48>(0x06, data).0
}

#[inline]
pub fn sha3_384_trunc40(data: &[u8]) -> [u8; 40] {
    sponge_fixed::<104, 40>(0x06, data).0
}

#[inline]
pub fn shake256_320(data: &[u8]) -> [u8; 40] {
    sponge_fixed::<136, 40>(0x1F, data).0
}

#[inline]
pub fn shake256_384(data: &[u8]) -> [u8; 48] {
    sponge_fixed::<136, 48>(0x1F, data).0
}

#[inline]
pub fn turboshake256_64(domain_byte: u8, data: &[u8]) -> [u8; 64] {
    sponge_fixed_12::<136, 64>(domain_byte, data).0
}

#[inline]
pub fn turboshake256_384(data: &[u8]) -> [u8; 48] {
    sponge_fixed_12::<136, 48>(0x1F, data).0
}
