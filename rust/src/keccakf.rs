//! One Keccak-f[1600] permutation against ECRECOVER, for the gas of the proposed
//! KECCAKF1600 opcode (ethereum/EIPs pull request 12961). The opcode's work is:
//! read 200 bytes of memory as 25 little-endian lanes, permute, write them back.
use std::hint::black_box;
use std::time::Instant;

type Op = fn(&mut [u8; 200]);

#[inline(always)]
fn lanes(b: &[u8; 200]) -> [u64; 25] {
    let mut s = [0u64; 25];
    for (i, l) in b.chunks_exact(8).enumerate() {
        s[i] = u64::from_le_bytes(l.try_into().unwrap());
    }
    s
}
#[inline(always)]
fn store(s: &[u64; 25], b: &mut [u8; 200]) {
    for (i, l) in b.chunks_exact_mut(8).enumerate() {
        l.copy_from_slice(&s[i].to_le_bytes());
    }
}
/// RustCrypto `keccak` crate; picks ARMv8 SHA-3, AVX-512 or AVX2 at run time unless
/// built with `--cfg keccak_backend="soft"`.
fn op_keccak_crate(b: &mut [u8; 200]) {
    let mut s = lanes(b);
    keccak::Keccak::new().with_f1600(|f| f(&mut s));
    store(&s, b);
}
fn op_tiny(b: &mut [u8; 200]) {
    let mut s = lanes(b);
    tiny_keccak::keccakf(&mut s);
    store(&s, b);
}
/// Not the opcode: a one-block Keccak-256 (135 bytes in, 32 out) through a library
/// that does not expose the bare permutation. Sponge overhead included.
fn hash_asm(b: &mut [u8; 200]) {
    let d = <keccak_asm::Keccak256 as keccak_asm::Digest>::digest(&b[..135]);
    b[..32].copy_from_slice(&d);
}
fn hash_sha3(b: &mut [u8; 200]) {
    let d = <sha3::Keccak256 as sha3::Digest>::digest(&b[..135]);
    b[..32].copy_from_slice(&d);
}

pub fn run<E>(ec: &[E], ec_c: fn(&E) -> bool) {
    let ops: [(&str, &str, Op); 4] = [
        ("RustCrypto keccak 0.2 (run-time back end)", "opcode", op_keccak_crate),
        ("tiny-keccak 2 keccakf", "opcode", op_tiny),
        ("keccak-asm 0.1.9 Keccak-256 of 135 bytes", "one-block hash", hash_asm),
        ("RustCrypto sha3 0.12 Keccak-256 of 135 bytes", "one-block hash", hash_sha3),
    ];
    // Gate 1: Keccak-f[1600] of the all-zero state (first lane from the Keccak reference).
    for (name, kind, f) in ops.iter().filter(|o| o.1 == "opcode") {
        let mut b = [0u8; 200];
        f(&mut b);
        assert_eq!(u64::from_le_bytes(b[..8].try_into().unwrap()), 0xF1258F7940E1DDE7, "{name} ({kind}): zero-state vector");
        // Gate 2: the permutation applied to the padded empty message gives Keccak-256("").
        let mut b = [0u8; 200];
        b[0] = 0x01;
        b[135] = 0x80;
        f(&mut b);
        assert_eq!(b[..4], [0xc5, 0xd2, 0x46, 0x01], "{name}: Keccak-256 of the empty string");
    }
    // Gate 3: both bare permutations agree on 1,000 chained states; both hashes agree on 1,000 inputs.
    let (mut x, mut y, mut hx, mut hy) = ([7u8; 200], [7u8; 200], [9u8; 200], [9u8; 200]);
    for _ in 0..1000 {
        op_keccak_crate(&mut x);
        op_tiny(&mut y);
        hash_asm(&mut hx);
        hash_sha3(&mut hy);
        assert!(x == y && hx == hy);
    }
    let (rounds, n) = (30usize, 20_000usize);
    let med = |v: &Vec<f64>, q: f64| {
        let mut s = v.clone();
        s.sort_by(|a, b| a.partial_cmp(b).unwrap());
        s[(q * (s.len() - 1) as f64 + 0.5) as usize]
    };
    let mut rows: Vec<[Vec<f64>; 3]> = ops.iter().map(|_| Default::default()).collect();
    let mut buf = [0x5au8; 200];
    for r in 0..rounds + 3 {
        for (i, (_, _, f)) in ops.iter().enumerate() {
            // ECRECOVER and the permutation back to back in every round.
            let t = Instant::now();
            for _ in 0..5 {
                for e in ec {
                    assert!(black_box(ec_c(black_box(e))));
                }
            }
            let e = t.elapsed().as_nanos() as f64 / (5 * ec.len()) as f64;
            let t = Instant::now();
            for _ in 0..n {
                f(black_box(&mut buf));
            }
            let p = t.elapsed().as_nanos() as f64 / n as f64;
            if r >= 3 {
                rows[i][0].push(e);
                rows[i][1].push(p);
                rows[i][2].push(3000.0 * p / e);
            }
        }
    }
    black_box(buf);
    println!("{{\n  \"mode\": \"keccakf\", \"stack\": \"rust\", \"arch\": \"{}\", \"os\": \"{}\", \"rounds\": {rounds}, \"calls_per_round\": {n},", std::env::consts::ARCH, std::env::consts::OS);
    println!("  \"keccak_backend_forced_soft\": {},\n  \"results\": [", cfg!(keccak_backend = "soft"));
    for (i, (name, kind, _)) in ops.iter().enumerate() {
        let r = &rows[i];
        println!(
            "    {{\"impl\": \"{name}\", \"what\": \"{kind}\", \"ecrecover_ns\": {:.0}, \"ns\": {:.1}, \"implied_gas\": {{\"p05\": {:.2}, \"median\": {:.2}, \"p95\": {:.2}}}}}{}",
            med(&r[0], 0.5), med(&r[1], 0.5), med(&r[2], 0.05), med(&r[2], 0.5), med(&r[2], 0.95),
            if i + 1 < ops.len() { "," } else { "" }
        );
    }
    println!("  ]\n}}");
}
