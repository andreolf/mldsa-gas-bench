//! Times the state-tree hash candidates of ethresear.ch/t/26397 with library
//! implementations, next to the thread's own portable code, on one machine.
//! Usage: statetree-hash-libs > out.json
mod cruzmolina;
use cruzmolina::{keccak as rk, sha2 as rs};
use std::hint::black_box;
use std::time::Instant;

/// Minimal one-shot sponge over the `keccak` crate permutation (48 bytes out).
#[inline(always)]
fn sponge<const RATE: usize, const ROUNDS: usize>(k: &keccak::Keccak, pad: u8, data: &[u8]) -> [u8; 48] {
    let mut st = [0u64; 25];
    k.with_p1600::<ROUNDS>(|p| {
        let mut chunks = data.chunks_exact(RATE);
        for c in &mut chunks {
            for (i, l) in c.chunks_exact(8).enumerate() {
                st[i] ^= u64::from_le_bytes(l.try_into().unwrap());
            }
            p(&mut st);
        }
        let rem = chunks.remainder();
        let mut last = [0u8; RATE];
        last[..rem.len()].copy_from_slice(rem);
        last[rem.len()] ^= pad;
        last[RATE - 1] ^= 0x80;
        for (i, l) in last.chunks_exact(8).enumerate() {
            st[i] ^= u64::from_le_bytes(l.try_into().unwrap());
        }
        p(&mut st);
    });
    let mut out = [0u8; 48];
    for i in 0..6 {
        out[i * 8..i * 8 + 8].copy_from_slice(&st[i].to_le_bytes());
    }
    out
}

/// 15 trials after a warm-up; returns (median, second fastest) in ns per call.
fn bench<F: FnMut()>(iters: usize, mut f: F) -> (f64, f64) {
    for _ in 0..(iters / 6).max(600).min(iters) {
        f();
    }
    let mut s = [0.0f64; 15];
    for x in &mut s {
        let t0 = Instant::now();
        for _ in 0..iters {
            f();
        }
        *x = t0.elapsed().as_nanos() as f64 / iters as f64;
    }
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (s[7], s[1])
}

type H = Box<dyn Fn(&[u8]) -> [u8; 48]>;

/// Copies a digest into a fixed 48-byte array so no case allocates.
#[inline(always)]
fn w(d: &[u8]) -> [u8; 48] {
    let mut o = [0u8; 48];
    o[..d.len()].copy_from_slice(d);
    o
}

fn features() -> String {
    let mut v: Vec<&str> = Vec::new();
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("sha2") { v.push("sha2"); }
        if std::arch::is_aarch64_feature_detected!("sha3") { v.push("sha3+sha512"); }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("sha") { v.push("sha_ni"); }
        if std::arch::is_x86_feature_detected!("avx2") { v.push("avx2"); }
        if std::arch::is_x86_feature_detected!("bmi2") { v.push("bmi2"); }
        if std::arch::is_x86_feature_detected!("avx512f") { v.push("avx512f"); }
        if std::arch::is_x86_feature_detected!("avx512vl") { v.push("avx512vl"); }
        if std::arch::is_x86_feature_detected!("sha512") { v.push("sha512"); }
    }
    v.join(",")
}

fn main() {
    let (hw256, hw512) = {
        #[cfg(target_arch = "aarch64")]
        { (std::arch::is_aarch64_feature_detected!("sha2"), std::arch::is_aarch64_feature_detected!("sha3")) }
        #[cfg(not(target_arch = "aarch64"))]
        { (false, false) }
    };
    let k = keccak::Keccak::new();
    // (function, implementation, input lengths, hasher); the first entry of each function is the reference.
    let node32: &[usize] = &[64, 72];
    let node48: &[usize] = &[96, 104, 112];
    let cases: Vec<(&str, &str, &[usize], H)> = vec![
        ("Keccak-256", "thread portable", node32, Box::new(|d| w(&rk::keccak256(d)))),
        ("Keccak-256", "keccak crate", node32, Box::new(move |d| w(&sponge::<136, 24>(&k, 0x01, d)[..32]))),
        ("Keccak-256", "sha3 crate", node32, Box::new(|d| w(&<sha3::Keccak256 as sha3::Digest>::digest(d)))),
        ("Keccak-256", "keccak-asm", node32, Box::new(|d| w(&<keccak_asm::Keccak256 as keccak_asm::Digest>::digest(d)))),
        ("SHA-256", "thread (hw on arm64 only)", node32, Box::new(move |d| w(&rs::sha256(d, hw256)))),
        ("SHA-256", "sha2 crate", node32, Box::new(|d| w(&<sha2::Sha256 as sha2::Digest>::digest(d)))),
        ("SHAKE256-384", "thread portable", node48, Box::new(|d| w(&rk::shake256_384(d)))),
        ("SHAKE256-384", "keccak crate", node48, Box::new(move |d| sponge::<136, 24>(&k, 0x1F, d))),
        ("TurboSHAKE256-384", "thread portable", node48, Box::new(|d| w(&rk::turboshake256_384(d)))),
        ("TurboSHAKE256-384", "keccak crate", node48, Box::new(move |d| sponge::<136, 12>(&k, 0x1F, d))),
        ("SHA3-384", "thread portable", node48, Box::new(|d| w(&rk::sha3_384(d)))),
        ("SHA3-384", "keccak crate", node48, Box::new(move |d| sponge::<104, 24>(&k, 0x06, d))),
        ("SHA3-384", "sha3 crate", node48, Box::new(|d| w(&<sha3::Sha3_384 as sha3::Digest>::digest(d)))),
        ("SHA3-384", "keccak-asm", node48, Box::new(|d| w(&<keccak_asm::Sha3_384 as keccak_asm::Digest>::digest(d)))),
        ("SHA-384", "thread (hw on arm64 only)", node48, Box::new(move |d| w(&rs::sha384(d, hw512)))),
        ("SHA-384", "sha2 crate", node48, Box::new(|d| w(&<sha2::Sha384 as sha2::Digest>::digest(d)))),
    ];

    // Correctness gate: every implementation equals the reference on lengths 0..=300 and on 1 MiB.
    let big: Vec<u8> = (0..1_048_576usize).map(|i| i.wrapping_mul(29) as u8).collect();
    let mut reference: std::collections::HashMap<&str, usize> = Default::default();
    for (i, c) in cases.iter().enumerate() {
        let r = *reference.entry(c.0).or_insert(i);
        for n in 0..=300usize {
            assert_eq!((c.3)(&big[..n]), (cases[r].3)(&big[..n]), "{} / {} differs at {} bytes", c.0, c.1, n);
        }
        assert_eq!((c.3)(&big), (cases[r].3)(&big), "{} / {} differs at 1 MiB", c.0, c.1);
    }

    println!("{{\"arch\":\"{}\",\"features\":\"{}\",\"gate\":\"all implementations agree on 0..=300 bytes and 1 MiB\",\"rows\":[", std::env::consts::ARCH, features());
    let mut first = true;
    for (func, imp, lens, h) in &cases {
        for &n in lens.iter().chain([1_048_576usize].iter()) {
            let buf: Vec<u8> = (0..n).map(|i| (i * 19 + 1) as u8).collect();
            let iters = if n > 1000 { 15 } else { 30_000 };
            let (med, p10) = bench(iters, || {
                black_box(h(black_box(&buf)));
            });
            println!("{}{{\"fn\":\"{}\",\"impl\":\"{}\",\"bytes\":{},\"ns_median\":{:.1},\"ns_p10\":{:.1}}}", if first { "" } else { "," }, func, imp, n, med, p10);
            first = false;
        }
    }
    println!("]}}");
}
