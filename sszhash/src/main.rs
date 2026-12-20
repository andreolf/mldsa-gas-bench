//! One SSZ Merkle parent node, SHA-256 (64 bytes in, 32 out) against SHAKE256/320
//! (80 bytes in, 40 out, EIP-8526), one node per call and several nodes per call.
//! Usage: sszhash-bench > out.json
use rand::{RngCore, SeedableRng};
use sha2::Digest;
use shake::digest::{ExtendableOutput, Update, XofReader};
use std::hint::black_box;
use std::time::Instant;

const N: usize = 1024; // nodes per layer
const REPS: usize = 20; // layers per timed sample
const ROUNDS: usize = 31;
const WARM: usize = 3;

type Layer = fn(&[u8], &mut [u8]);

// ---------- SHA-256, 64 -> 32 ----------
fn sha2_single(inp: &[u8], out: &mut [u8]) {
    for (c, o) in inp.chunks_exact(64).zip(out.chunks_exact_mut(32)) {
        o.copy_from_slice(&sha2::Sha256::digest(c));
    }
}
fn hashtree_layer(inp: &[u8], out: &mut [u8]) {
    hashtree_rs::hash(out, inp, inp.len() / 64);
}

// ---------- SHAKE256/320, 80 -> 40 ----------
fn shake_crate(inp: &[u8], out: &mut [u8]) {
    for (c, o) in inp.chunks_exact(80).zip(out.chunks_exact_mut(40)) {
        let mut h = shake::Shake256::default();
        h.update(c);
        h.finalize_xof().read(o);
    }
}
fn tiny(inp: &[u8], out: &mut [u8]) {
    use tiny_keccak::{Hasher, Shake};
    for (c, o) in inp.chunks_exact(80).zip(out.chunks_exact_mut(40)) {
        let mut h = Shake::v256();
        h.update(c);
        h.finalize(o);
    }
}
/// The `keccak` crate permutation under a one-block sponge written here.
fn keccak_crate(inp: &[u8], out: &mut [u8]) {
    let k = keccak::Keccak::new();
    k.with_p1600::<24>(|p| {
        for (c, o) in inp.chunks_exact(80).zip(out.chunks_exact_mut(40)) {
            let mut st = [0u64; 25];
            for (i, l) in c.chunks_exact(8).enumerate() {
                st[i] = u64::from_le_bytes(l.try_into().unwrap());
            }
            st[10] ^= 0x1f; // byte 80
            st[16] ^= 0x80u64 << 56; // byte 135
            p(&mut st);
            for i in 0..5 {
                o[i * 8..i * 8 + 8].copy_from_slice(&st[i].to_le_bytes());
            }
        }
    });
}
fn libcrux_portable(inp: &[u8], out: &mut [u8]) {
    for (c, o) in inp.chunks_exact(80).zip(out.chunks_exact_mut(40)) {
        libcrux_sha3::portable::shake256(o, c);
    }
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn libcrux_x4_inner(inp: &[u8], out: &mut [u8]) {
    for (c, o) in inp.chunks_exact(320).zip(out.chunks_exact_mut(160)) {
        let (o0, r) = o.split_at_mut(40);
        let (o1, r) = r.split_at_mut(40);
        let (o2, o3) = r.split_at_mut(40);
        libcrux_sha3::avx2::x4::shake256(&c[..80], &c[80..160], &c[160..240], &c[240..], o0, o1, o2, o3);
    }
}
#[cfg(target_arch = "x86_64")]
fn libcrux_batched(inp: &[u8], out: &mut [u8]) {
    unsafe { libcrux_x4_inner(inp, out) }
}
#[cfg(target_arch = "aarch64")]
fn libcrux_batched(inp: &[u8], out: &mut [u8]) {
    for (c, o) in inp.chunks_exact(160).zip(out.chunks_exact_mut(80)) {
        let (o0, o1) = o.split_at_mut(40);
        libcrux_sha3::neon::x2::shake256(&c[..80], &c[80..], o0, o1);
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    s[s.len() / 2]
}

fn main() {
    hashtree_rs::init();
    #[cfg(target_arch = "x86_64")]
    assert!(std::is_x86_feature_detected!("avx2"), "needs AVX2 for the 4-way SHAKE256");
    let batch = if cfg!(target_arch = "x86_64") { "libcrux-sha3 avx2::x4 (4 nodes per call)" } else { "libcrux-sha3 neon::x2 (2 nodes per call)" };
    let sha: Vec<(&str, Layer)> = vec![
        ("sha2 crate, one node per call", sha2_single),
        ("hashtree (several nodes per call)", hashtree_layer),
    ];
    let shake: Vec<(&str, Layer)> = vec![
        ("RustCrypto shake crate, one node per call", shake_crate),
        ("keccak crate permutation, one node per call", keccak_crate),
        ("tiny-keccak, one node per call", tiny),
        ("libcrux-sha3 portable, one node per call", libcrux_portable),
        (batch, libcrux_batched),
    ];

    // Gate 1: the node hashes in EIP-8526's test cases, with every SHAKE256/320 implementation.
    let c0 = hex("01000000000000000000000000000000020000000000000000000000000000000000000000000000");
    let c1 = hex("03000000000000000000000000000000040000000000000000000000000000000000000000000000");
    let c2 = hex("05000000000000000000000000000000000000000000000000000000000000000000000000000000");
    let left = hex("60db0ac6a32324a255268ade9b31709f6bcd38d7503e7309c88c50b34cbdeab67a1a3c838161c018");
    let right = hex("a58d71c48309f90ac937faf3d1092a2b9d9ce3f010bddd10d65d3df5156fc7baa2f4fc36f00e707b");
    let root = hex("4b8d49e8c364fec34f884a018c1886fe97eaac0fb68f4c50df9c88c82d17dfb12c08c90ec5841ebd");
    let r80: Vec<u8> = (0u8..80).collect();
    let e80 = hex("c2a11a26513bc86d6251bb14da1e7dd654e1072daa0bc8f06eadc4e6bf0d5a50ca54790545b0f2f9");
    let z80 = hex("e23705e003f45d695b63c3e87ab8fdc8226b493e61c42df923cc0f03b553aaafeb3e73f6eebbc399");
    let mut vin = Vec::new();
    let mut vout = Vec::new();
    for (i, o) in [
        ([&c0[..], &c1[..]].concat(), &left),
        ([&c2[..], &[0u8; 40][..]].concat(), &right),
        ([&left[..], &right[..]].concat(), &root),
        (r80.clone(), &e80),
        (vec![0u8; 80], &z80),
    ] {
        vin.extend_from_slice(&i);
        vout.extend_from_slice(o);
    }
    // pad to a multiple of 4 nodes for the 4-way code
    while vin.len() % 320 != 0 {
        vin.extend_from_slice(&[0u8; 80]);
        vout.extend_from_slice(&z80);
    }
    for (name, f) in &shake {
        let mut o = vec![0u8; vout.len()];
        f(&vin, &mut o);
        assert!(o == vout, "{name}: EIP-8526 vector mismatch");
    }

    // Gate 2: all implementations agree on the random layer that is timed.
    let mut rng = rand::rngs::StdRng::seed_from_u64(8526);
    let mut in_sha = vec![0u8; N * 64];
    let mut in_shake = vec![0u8; N * 80];
    rng.fill_bytes(&mut in_sha);
    rng.fill_bytes(&mut in_shake);
    let mut ref_sha = vec![0u8; N * 32];
    let mut ref_shake = vec![0u8; N * 40];
    sha[0].1(&in_sha, &mut ref_sha);
    shake[0].1(&in_shake, &mut ref_shake);
    for (name, f) in &sha {
        let mut o = vec![0u8; N * 32];
        f(&in_sha, &mut o);
        assert!(o == ref_sha, "{name}: disagrees");
    }
    for (name, f) in &shake {
        let mut o = vec![0u8; N * 40];
        f(&in_shake, &mut o);
        assert!(o == ref_shake, "{name}: disagrees");
    }

    // Timing: every round times every implementation once, back to back.
    let all: Vec<(&str, Layer, bool)> = sha.iter().map(|x| (x.0, x.1, true)).chain(shake.iter().map(|x| (x.0, x.1, false))).collect();
    let mut ns: Vec<Vec<f64>> = vec![Vec::new(); all.len()];
    let mut o_sha = vec![0u8; N * 32];
    let mut o_shake = vec![0u8; N * 40];
    for r in 0..ROUNDS + WARM {
        for (i, (_, f, is_sha)) in all.iter().enumerate() {
            let (inp, out) = if *is_sha { (&in_sha, &mut o_sha) } else { (&in_shake, &mut o_shake) };
            let t0 = Instant::now();
            for _ in 0..REPS {
                f(black_box(inp), black_box(out));
            }
            let t = t0.elapsed().as_nanos() as f64 / (REPS * N) as f64;
            if r >= WARM {
                ns[i].push(t);
            }
        }
    }
    let ratio = |a: usize, b: usize| median(&ns[a].iter().zip(&ns[b]).map(|(x, y)| x / y).collect::<Vec<_>>());
    let mut feats: Vec<&str> = Vec::new();
    #[cfg(target_arch = "x86_64")]
    for (n, d) in [("sha", std::is_x86_feature_detected!("sha")), ("avx2", std::is_x86_feature_detected!("avx2")), ("avx512f", std::is_x86_feature_detected!("avx512f")), ("avx512vl", std::is_x86_feature_detected!("avx512vl"))] {
        if d { feats.push(n); }
    }
    #[cfg(target_arch = "aarch64")]
    for (n, d) in [("sha2", std::arch::is_aarch64_feature_detected!("sha2")), ("sha3", std::arch::is_aarch64_feature_detected!("sha3"))] {
        if d { feats.push(n); }
    }
    println!("{{");
    println!("  \"arch\": \"{}\", \"os\": \"{}\", \"cpu_features\": {:?},", std::env::consts::ARCH, std::env::consts::OS, feats);
    println!("  \"keccak_backend_forced_soft\": {},", cfg!(keccak_backend = "soft"));
    println!("  \"nodes_per_layer\": {N}, \"layers_per_sample\": {REPS}, \"rounds\": {ROUNDS},");
    println!("  \"rows\": [");
    for (i, (name, _, is_sha)) in all.iter().enumerate() {
        println!(
            "    {{\"hash\": \"{}\", \"impl\": \"{}\", \"ns_per_node\": {:.2}, \"ratio_to_sha2_single\": {:.3}, \"ratio_to_hashtree\": {:.3}}}{}",
            if *is_sha { "SHA-256 64->32" } else { "SHAKE256/320 80->40" },
            name,
            median(&ns[i]),
            ratio(i, 0),
            ratio(i, 1),
            if i + 1 < all.len() { "," } else { "" }
        );
    }
    println!("  ]\n}}");
}
