//! Times ML-DSA-65/87 verification (EIP-8051 input format: 32-byte message, raw
//! FIPS-204 signature and public key decoded on every call) against ECRECOVER
//! as revm computes it, and derives implied gas = 3000 * t(ML-DSA) / t(ECRECOVER).
use std::hint::black_box;
use std::time::Instant;

use fips204::traits::{SerDes, Verifier};
use k256::ecdsa::{RecoveryId as KRecId, Signature as KSig, SigningKey, VerifyingKey as KVk};
use tiny_keccak::{Hasher, Keccak};

struct V {
    msg: Vec<u8>,
    sig: Vec<u8>,
    pk: Vec<u8>,
}

fn load(path: &str, sig_len: usize) -> Vec<V> {
    let s = std::fs::read_to_string(path).expect("vector file");
    let (mut out, mut msg, mut pk) = (Vec::new(), Vec::new(), Vec::new());
    for l in s.lines() {
        if let Some((k, v)) = l.split_once(" = ") {
            match k {
                "msg" => msg = hex::decode(v).unwrap(),
                "pk" => pk = hex::decode(v).unwrap(),
                "sm" => {
                    let sm = hex::decode(v).unwrap();
                    out.push(V { msg: msg.clone(), sig: sm[..sig_len].to_vec(), pk: pk.clone() });
                }
                _ => {}
            }
        }
    }
    out
}

fn keccak_addr(pub64: &[u8]) -> [u8; 20] {
    let mut k = Keccak::v256();
    let mut h = [0u8; 32];
    k.update(pub64);
    k.finalize(&mut h);
    h[12..].try_into().unwrap()
}

// ---- ML-DSA, three libraries -------------------------------------------------
fn rc65(v: &V) -> bool {
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
    let Ok(enc) = EncodedVerifyingKey::<MlDsa65>::try_from(&v.pk[..]) else { return false };
    let Ok(sig) = Signature::<MlDsa65>::try_from(&v.sig[..]) else { return false };
    VerifyingKey::<MlDsa65>::decode(&enc).verify_with_context(&v.msg, &[], &sig)
}
fn rc87(v: &V) -> bool {
    use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
    let Ok(enc) = EncodedVerifyingKey::<MlDsa87>::try_from(&v.pk[..]) else { return false };
    let Ok(sig) = Signature::<MlDsa87>::try_from(&v.sig[..]) else { return false };
    VerifyingKey::<MlDsa87>::decode(&enc).verify_with_context(&v.msg, &[], &sig)
}
fn f65(v: &V) -> bool {
    use fips204::ml_dsa_65::*;
    let (Ok(pk), Ok(sig)) = (<[u8; PK_LEN]>::try_from(&v.pk[..]), <[u8; SIG_LEN]>::try_from(&v.sig[..])) else { return false };
    match PublicKey::try_from_bytes(pk) { Ok(p) => p.verify(&v.msg, &sig, &[]), Err(_) => false }
}
fn f87(v: &V) -> bool {
    use fips204::ml_dsa_87::*;
    let (Ok(pk), Ok(sig)) = (<[u8; PK_LEN]>::try_from(&v.pk[..]), <[u8; SIG_LEN]>::try_from(&v.sig[..])) else { return false };
    match PublicKey::try_from_bytes(pk) { Ok(p) => p.verify(&v.msg, &sig, &[]), Err(_) => false }
}
fn lc65(v: &V) -> bool {
    use libcrux_ml_dsa::ml_dsa_65::*;
    let (Ok(pk), Ok(sig)) = (<[u8; 1952]>::try_from(&v.pk[..]), <[u8; 3309]>::try_from(&v.sig[..])) else { return false };
    verify(&MLDSA65VerificationKey::new(pk), &v.msg, &[], &MLDSA65Signature::new(sig)).is_ok()
}
fn lc87(v: &V) -> bool {
    use libcrux_ml_dsa::ml_dsa_87::*;
    let (Ok(pk), Ok(sig)) = (<[u8; 2592]>::try_from(&v.pk[..]), <[u8; 4627]>::try_from(&v.sig[..])) else { return false };
    verify(&MLDSA87VerificationKey::new(pk), &v.msg, &[], &MLDSA87Signature::new(sig)).is_ok()
}
fn lc65_portable(v: &V) -> bool {
    use libcrux_ml_dsa::ml_dsa_65::*;
    let (Ok(pk), Ok(sig)) = (<[u8; 1952]>::try_from(&v.pk[..]), <[u8; 3309]>::try_from(&v.sig[..])) else { return false };
    portable::verify(&MLDSA65VerificationKey::new(pk), &v.msg, &[], &MLDSA65Signature::new(sig)).is_ok()
}
fn lc87_portable(v: &V) -> bool {
    use libcrux_ml_dsa::ml_dsa_87::*;
    let (Ok(pk), Ok(sig)) = (<[u8; 2592]>::try_from(&v.pk[..]), <[u8; 4627]>::try_from(&v.sig[..])) else { return false };
    portable::verify(&MLDSA87VerificationKey::new(pk), &v.msg, &[], &MLDSA87Signature::new(sig)).is_ok()
}

// ---- ECRECOVER, the two back ends revm ships ----------------------------------
struct E {
    hash: [u8; 32],
    rs: [u8; 64],
    v: u8,
    addr: [u8; 20],
}
fn gen_ec(n: usize) -> Vec<E> {
    (0..n)
        .map(|_| {
            let sk = SigningKey::random(&mut rand::rngs::OsRng);
            let hash: [u8; 32] = rand::random();
            let (sig, rid) = sk.sign_prehash_recoverable(&hash).unwrap();
            let pk = sk.verifying_key().to_encoded_point(false);
            E { hash, rs: sig.to_bytes().into(), v: rid.to_byte(), addr: keccak_addr(&pk.as_bytes()[1..]) }
        })
        .collect()
}
fn ec_c(e: &E) -> bool {
    use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
    use secp256k1::Message;
    let Ok(rid) = RecoveryId::try_from(e.v as i32) else { return false };
    let Ok(sig) = RecoverableSignature::from_compact(&e.rs, rid) else { return false };
    match sig.recover_ecdsa(Message::from_digest(e.hash)) {
        Ok(pk) => keccak_addr(&pk.serialize_uncompressed()[1..]) == e.addr,
        Err(_) => false,
    }
}
fn ec_k256(e: &E) -> bool {
    let (Ok(sig), Some(rid)) = (KSig::from_slice(&e.rs), KRecId::from_byte(e.v)) else { return false };
    match KVk::recover_from_prehash(&e.hash, &sig, rid) {
        Ok(vk) => keccak_addr(&vk.to_encoded_point(false).as_bytes()[1..]) == e.addr,
        Err(_) => false,
    }
}

/// Median ns/op over `rounds` rounds; each round runs every item `reps` times.
fn bench<T>(items: &[T], f: fn(&T) -> bool, rounds: usize, reps: usize) -> f64 {
    let mut r: Vec<f64> = (0..rounds)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..reps {
                for it in items {
                    assert!(black_box(f(black_box(it))));
                }
            }
            t.elapsed().as_nanos() as f64 / (items.len() * reps) as f64
        })
        .collect();
    r.sort_by(|a, b| a.partial_cmp(b).unwrap());
    r[rounds / 2]
}

fn main() {
    let dir = std::env::args().nth(1).unwrap_or("../vectors".into());
    let v65 = load(&format!("{dir}/mldsa65_32.rsp"), 3309);
    let v87 = load(&format!("{dir}/mldsa87_32.rsp"), 4627);
    assert!(v65.len() == 100 && v87.len() == 100);
    let libs65: [(&str, fn(&V) -> bool); 4] =
        [("RustCrypto ml-dsa 0.1.3", rc65), ("fips204 0.5.1", f65), ("libcrux-ml-dsa 0.0.13 (SIMD)", lc65), ("libcrux-ml-dsa 0.0.13 (portable)", lc65_portable)];
    let libs87: [(&str, fn(&V) -> bool); 4] = [("", rc87), ("", f87), ("", lc87), ("", lc87_portable)];
    // Correctness first: every vector verifies, a flipped message bit is rejected.
    for (i, (_, f)) in libs65.iter().enumerate() {
        for (a, b) in v65.iter().zip(&v87) {
            assert!(f(a) && libs87[i].1(b));
            let mut bad = V { msg: a.msg.clone(), sig: a.sig.clone(), pk: a.pk.clone() };
            bad.msg[0] ^= 1;
            let mut bad87 = V { msg: b.msg.clone(), sig: b.sig.clone(), pk: b.pk.clone() };
            bad87.msg[0] ^= 1;
            assert!(!f(&bad) && !libs87[i].1(&bad87));
        }
    }
    let ec = gen_ec(100);
    assert!(ec.iter().all(|e| ec_c(e) && ec_k256(e)));
    let (rounds, reps) = (15, 10);
    let t_c = bench(&ec, ec_c, rounds, reps * 2);
    let t_k = bench(&ec, ec_k256, rounds, reps);
    println!("{{\n  \"stack\": \"rust\", \"arch\": \"{}\", \"os\": \"{}\",", std::env::consts::ARCH, std::env::consts::OS);
    println!("  \"ecrecover_libsecp256k1_ns\": {t_c:.0}, \"ecrecover_k256_ns\": {t_k:.0},");
    println!("  \"vectors_verified_per_lib\": 200, \"tampered_rejected_per_lib\": 200,\n  \"mldsa\": [");
    for (i, (name, f)) in libs65.iter().enumerate() {
        let (a, b) = (bench(&v65, *f, rounds, reps), bench(&v87, libs87[i].1, rounds, reps));
        println!(
            "    {{\"lib\": \"{name}\", \"mldsa65_ns\": {a:.0}, \"mldsa87_ns\": {b:.0}, \"gas65_vs_libsecp\": {:.0}, \"gas87_vs_libsecp\": {:.0}, \"gas65_vs_k256\": {:.0}, \"gas87_vs_k256\": {:.0}}}{}",
            3000.0 * a / t_c, 3000.0 * b / t_c, 3000.0 * a / t_k, 3000.0 * b / t_k,
            if i + 1 < libs65.len() { "," } else { "" }
        );
    }
    println!("  ]\n}}");
}
