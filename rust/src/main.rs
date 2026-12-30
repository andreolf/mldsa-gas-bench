//! Times ML-DSA-65/87 verification (EIP-8051 input format: 32-byte message, raw
//! FIPS-204 signature and public key decoded on every call) against ECRECOVER
//! as revm computes it, and derives implied gas = 3000 * t(ML-DSA) / t(ECRECOVER).
mod keccakf;
mod leansphincs;
mod leanxmss;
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

/// Same as `bench`, for inputs the verifier has to reject.
fn bench_reject<T>(items: &[T], f: fn(&T) -> bool, rounds: usize, reps: usize) -> f64 {
    let mut r: Vec<f64> = (0..rounds)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..reps {
                for it in items {
                    assert!(!black_box(f(black_box(it))));
                }
            }
            t.elapsed().as_nanos() as f64 / (items.len() * reps) as f64
        })
        .collect();
    r.sort_by(|a, b| a.partial_cmp(b).unwrap());
    r[rounds / 2]
}

// ---- Extra schemes: ML-DSA-44 and SLH-DSA-SHA2-{128s,192s,256s} ----------------
// No 32-byte KAT files ship for these, so `gen` writes deterministic vectors
// (fips204 / fips205 as signer) and every other library has to accept them.
fn rc44(v: &V) -> bool {
    use ml_dsa::{EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};
    let Ok(enc) = EncodedVerifyingKey::<MlDsa44>::try_from(&v.pk[..]) else { return false };
    let Ok(sig) = Signature::<MlDsa44>::try_from(&v.sig[..]) else { return false };
    VerifyingKey::<MlDsa44>::decode(&enc).verify_with_context(&v.msg, &[], &sig)
}
fn f44(v: &V) -> bool {
    use fips204::ml_dsa_44::*;
    let (Ok(pk), Ok(sig)) = (<[u8; PK_LEN]>::try_from(&v.pk[..]), <[u8; SIG_LEN]>::try_from(&v.sig[..])) else { return false };
    match PublicKey::try_from_bytes(pk) { Ok(p) => p.verify(&v.msg, &sig, &[]), Err(_) => false }
}
fn lc44(v: &V) -> bool {
    use libcrux_ml_dsa::ml_dsa_44::*;
    let (Ok(pk), Ok(sig)) = (<[u8; 1312]>::try_from(&v.pk[..]), <[u8; 2420]>::try_from(&v.sig[..])) else { return false };
    verify(&MLDSA44VerificationKey::new(pk), &v.msg, &[], &MLDSA44Signature::new(sig)).is_ok()
}
fn lc44_portable(v: &V) -> bool {
    use libcrux_ml_dsa::ml_dsa_44::*;
    let (Ok(pk), Ok(sig)) = (<[u8; 1312]>::try_from(&v.pk[..]), <[u8; 2420]>::try_from(&v.sig[..])) else { return false };
    portable::verify(&MLDSA44VerificationKey::new(pk), &v.msg, &[], &MLDSA44Signature::new(sig)).is_ok()
}
macro_rules! slh_fns {
    ($rc:ident, $f:ident, $p:ident, $m:ident) => {
        fn $rc(v: &V) -> bool {
            use slh_dsa::signature::Verifier;
            let Ok(vk) = slh_dsa::VerifyingKey::<slh_dsa::$p>::try_from(&v.pk[..]) else { return false };
            let Ok(sig) = slh_dsa::Signature::<slh_dsa::$p>::try_from(&v.sig[..]) else { return false };
            vk.verify(&v.msg, &sig).is_ok()
        }
        fn $f(v: &V) -> bool {
            use fips205::traits::{SerDes as _, Verifier as _};
            use fips205::$m::*;
            let (Ok(pk), Ok(sig)) = (<[u8; PK_LEN]>::try_from(&v.pk[..]), <[u8; SIG_LEN]>::try_from(&v.sig[..])) else { return false };
            match PublicKey::try_from_bytes(pk) { Ok(p) => p.verify(&v.msg, &sig, &[]), Err(_) => false }
        }
    };
}
slh_fns!(rc_sha2_128s, f_sha2_128s, Sha2_128s, slh_dsa_sha2_128s);
slh_fns!(rc_sha2_128f, f_sha2_128f, Sha2_128f, slh_dsa_sha2_128f);
slh_fns!(rc_sha2_192s, f_sha2_192s, Sha2_192s, slh_dsa_sha2_192s);
slh_fns!(rc_sha2_192f, f_sha2_192f, Sha2_192f, slh_dsa_sha2_192f);
slh_fns!(rc_sha2_256s, f_sha2_256s, Sha2_256s, slh_dsa_sha2_256s);
slh_fns!(rc_sha2_256f, f_sha2_256f, Sha2_256f, slh_dsa_sha2_256f);
slh_fns!(rc_shake_128s, f_shake_128s, Shake128s, slh_dsa_shake_128s);
slh_fns!(rc_shake_128f, f_shake_128f, Shake128f, slh_dsa_shake_128f);
slh_fns!(rc_shake_192s, f_shake_192s, Shake192s, slh_dsa_shake_192s);
slh_fns!(rc_shake_192f, f_shake_192f, Shake192f, slh_dsa_shake_192f);
slh_fns!(rc_shake_256s, f_shake_256s, Shake256s, slh_dsa_shake_256s);
slh_fns!(rc_shake_256f, f_shake_256f, Shake256f, slh_dsa_shake_256f);

fn seed32(tag: &str, i: usize) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(tag.as_bytes());
    k.update(&(i as u64).to_be_bytes());
    let mut h = [0u8; 32];
    k.finalize(&mut h);
    h
}
fn write_vectors(path: &str, title: &str, rows: &[(Vec<u8>, Vec<u8>, Vec<u8>)]) {
    let mut out = format!("# {title}\n# generated by `mldsabench <dir> gen`, see vectors/README.md\n\n");
    for (i, (msg, pk, sig)) in rows.iter().enumerate() {
        let sm = [sig.as_slice(), msg.as_slice()].concat();
        out += &format!("count = {i}\nmlen = {}\nmsg = {}\npk = {}\nsm = {}\n\n", msg.len(), hex::encode_upper(msg), hex::encode_upper(pk), hex::encode_upper(sm));
    }
    std::fs::write(path, out).unwrap();
}
fn gen(dir: &str) {
    use rand::SeedableRng;
    {
        use fips204::ml_dsa_44::KG;
        use fips204::traits::{KeyGen as _, Signer as _};
        let rows: Vec<_> = (0..100)
            .map(|i| {
                let (pk, sk) = KG::keygen_from_seed(&seed32("mldsa44-key", i));
                let msg = seed32("mldsa44-msg", i).to_vec();
                let sig = sk.try_sign_with_seed(&seed32("mldsa44-rnd", i), &msg, &[]).unwrap();
                (msg, pk.into_bytes().to_vec(), sig.to_vec())
            })
            .collect();
        write_vectors(&format!("{dir}/mldsa44_32.rsp"), "ML-DSA-44, 32-byte messages, empty context, signer fips204 0.5.1", &rows);
    }
    macro_rules! slh_gen {
        ($m:ident, $file:expr, $title:expr, $n:expr) => {{
            use fips205::traits::{KeyGen as _, SerDes as _, Signer as _};
            use fips205::$m::KG;
            let mut rng = rand::rngs::StdRng::from_seed(seed32($file, 0));
            let rows: Vec<_> = (0..$n)
                .map(|i| {
                    let (pk, sk) = KG::try_keygen_with_rng(&mut rng).unwrap();
                    let msg = seed32($file, i + 1).to_vec();
                    let sig = sk.try_sign_with_rng(&mut rng, &msg, &[], false).unwrap();
                    (msg, pk.into_bytes().to_vec(), sig.to_vec())
                })
                .collect();
            write_vectors(&format!("{dir}/{}", $file), $title, &rows);
        }};
    }
    slh_gen!(slh_dsa_sha2_128s, "slhdsa_sha2_128s_32.rsp", "SLH-DSA-SHA2-128s, 32-byte messages, empty context, deterministic signing, signer fips205 0.5.0", 20);
    slh_gen!(slh_dsa_sha2_128f, "slhdsa_sha2_128f_32.rsp", "SLH-DSA-SHA2-128f, 32-byte messages, empty context, deterministic signing, signer fips205 0.5.0", 10);
    slh_gen!(slh_dsa_sha2_192s, "slhdsa_sha2_192s_32.rsp", "SLH-DSA-SHA2-192s, 32-byte messages, empty context, deterministic signing, signer fips205 0.5.0", 20);
    slh_gen!(slh_dsa_sha2_192f, "slhdsa_sha2_192f_32.rsp", "SLH-DSA-SHA2-192f, 32-byte messages, empty context, deterministic signing, signer fips205 0.5.0", 10);
    slh_gen!(slh_dsa_sha2_256s, "slhdsa_sha2_256s_32.rsp", "SLH-DSA-SHA2-256s, 32-byte messages, empty context, deterministic signing, signer fips205 0.5.0", 20);
    slh_gen!(slh_dsa_sha2_256f, "slhdsa_sha2_256f_32.rsp", "SLH-DSA-SHA2-256f, 32-byte messages, empty context, deterministic signing, signer fips205 0.5.0", 10);
    slh_gen!(slh_dsa_shake_128s, "slhdsa_shake_128s_32.rsp", "SLH-DSA-SHAKE-128s, 32-byte messages, empty context, deterministic signing, signer fips205 0.5.0", 20);
    slh_gen!(slh_dsa_shake_128f, "slhdsa_shake_128f_32.rsp", "SLH-DSA-SHAKE-128f, 32-byte messages, empty context, deterministic signing, signer fips205 0.5.0", 10);
    slh_gen!(slh_dsa_shake_192s, "slhdsa_shake_192s_32.rsp", "SLH-DSA-SHAKE-192s, 32-byte messages, empty context, deterministic signing, signer fips205 0.5.0", 20);
    slh_gen!(slh_dsa_shake_192f, "slhdsa_shake_192f_32.rsp", "SLH-DSA-SHAKE-192f, 32-byte messages, empty context, deterministic signing, signer fips205 0.5.0", 10);
    slh_gen!(slh_dsa_shake_256s, "slhdsa_shake_256s_32.rsp", "SLH-DSA-SHAKE-256s, 32-byte messages, empty context, deterministic signing, signer fips205 0.5.0", 20);
    slh_gen!(slh_dsa_shake_256f, "slhdsa_shake_256f_32.rsp", "SLH-DSA-SHAKE-256f, 32-byte messages, empty context, deterministic signing, signer fips205 0.5.0", 10);
}

fn extra(dir: &str) {
    let v44 = load(&format!("{dir}/mldsa44_32.rsp"), 2420);
    let s128 = load(&format!("{dir}/slhdsa_sha2_128s_32.rsp"), 7856);
    let s192 = load(&format!("{dir}/slhdsa_sha2_192s_32.rsp"), 16224);
    let s256 = load(&format!("{dir}/slhdsa_sha2_256s_32.rsp"), 29792);
    assert!(v44.len() == 100 && s128.len() == 20 && s192.len() == 20 && s256.len() == 20);
    let schemes: Vec<(&str, &str, &Vec<V>, fn(&V) -> bool, usize)> = vec![
        ("ML-DSA-44", "RustCrypto ml-dsa 0.1.3", &v44, rc44, 10),
        ("ML-DSA-44", "fips204 0.5.1", &v44, f44, 10),
        ("ML-DSA-44", "libcrux-ml-dsa 0.0.13 (SIMD)", &v44, lc44, 10),
        ("ML-DSA-44", "libcrux-ml-dsa 0.0.13 (portable)", &v44, lc44_portable, 10),
        ("SLH-DSA-SHA2-128s", "RustCrypto slh-dsa 0.2.0", &s128, rc_sha2_128s, 5),
        ("SLH-DSA-SHA2-128s", "fips205 0.5.0", &s128, f_sha2_128s, 5),
        ("SLH-DSA-SHA2-192s", "RustCrypto slh-dsa 0.2.0", &s192, rc_sha2_192s, 5),
        ("SLH-DSA-SHA2-192s", "fips205 0.5.0", &s192, f_sha2_192s, 5),
        ("SLH-DSA-SHA2-256s", "RustCrypto slh-dsa 0.2.0", &s256, rc_sha2_256s, 5),
        ("SLH-DSA-SHA2-256s", "fips205 0.5.0", &s256, f_sha2_256s, 5),
    ];
    let mut checked = 0;
    for (name, lib, vs, f, _) in &schemes {
        for v in vs.iter() {
            assert!(f(v), "{name} {lib}: vector rejected");
            let mut bad = V { msg: v.msg.clone(), sig: v.sig.clone(), pk: v.pk.clone() };
            bad.msg[0] ^= 1;
            assert!(!f(&bad), "{name} {lib}: tampered vector accepted");
            checked += 1;
        }
    }
    let ec = gen_ec(100);
    assert!(ec.iter().all(|e| ec_c(e) && ec_k256(e)));
    let rounds = 15;
    let t_c = bench(&ec, ec_c, rounds, 20);
    let t_k = bench(&ec, ec_k256, rounds, 10);
    println!("{{\n  \"mode\": \"extra\", \"stack\": \"rust\", \"arch\": \"{}\", \"os\": \"{}\",", std::env::consts::ARCH, std::env::consts::OS);
    println!("  \"ecrecover_libsecp256k1_ns\": {t_c:.0}, \"ecrecover_k256_ns\": {t_k:.0},");
    println!("  \"vectors_verified\": {checked}, \"tampered_vectors_rejected\": {checked},\n  \"results\": [");
    for (i, (name, lib, vs, f, reps)) in schemes.iter().enumerate() {
        let t = bench(vs, *f, rounds, *reps);
        println!(
            "    {{\"scheme\": \"{name}\", \"lib\": \"{lib}\", \"vectors\": {}, \"verify_ns\": {t:.0}, \"gas_vs_libsecp\": {:.0}, \"gas_vs_k256\": {:.0}}}{}",
            vs.len(), 3000.0 * t / t_c, 3000.0 * t / t_k,
            if i + 1 < schemes.len() { "," } else { "" }
        );
    }
    println!("  ]\n}}");
}

/// All twelve FIPS 205 parameter sets, two Rust libraries, against ECRECOVER.
fn slh(dir: &str) {
    let sets: Vec<(&str, &str, usize, fn(&V) -> bool, fn(&V) -> bool)> = vec![
        ("SLH-DSA-SHA2-128s", "slhdsa_sha2_128s_32.rsp", 7856, rc_sha2_128s, f_sha2_128s),
        ("SLH-DSA-SHA2-128f", "slhdsa_sha2_128f_32.rsp", 17088, rc_sha2_128f, f_sha2_128f),
        ("SLH-DSA-SHA2-192s", "slhdsa_sha2_192s_32.rsp", 16224, rc_sha2_192s, f_sha2_192s),
        ("SLH-DSA-SHA2-192f", "slhdsa_sha2_192f_32.rsp", 35664, rc_sha2_192f, f_sha2_192f),
        ("SLH-DSA-SHA2-256s", "slhdsa_sha2_256s_32.rsp", 29792, rc_sha2_256s, f_sha2_256s),
        ("SLH-DSA-SHA2-256f", "slhdsa_sha2_256f_32.rsp", 49856, rc_sha2_256f, f_sha2_256f),
        ("SLH-DSA-SHAKE-128s", "slhdsa_shake_128s_32.rsp", 7856, rc_shake_128s, f_shake_128s),
        ("SLH-DSA-SHAKE-128f", "slhdsa_shake_128f_32.rsp", 17088, rc_shake_128f, f_shake_128f),
        ("SLH-DSA-SHAKE-192s", "slhdsa_shake_192s_32.rsp", 16224, rc_shake_192s, f_shake_192s),
        ("SLH-DSA-SHAKE-192f", "slhdsa_shake_192f_32.rsp", 35664, rc_shake_192f, f_shake_192f),
        ("SLH-DSA-SHAKE-256s", "slhdsa_shake_256s_32.rsp", 29792, rc_shake_256s, f_shake_256s),
        ("SLH-DSA-SHAKE-256f", "slhdsa_shake_256f_32.rsp", 49856, rc_shake_256f, f_shake_256f),
    ];
    let loaded: Vec<Vec<V>> = sets.iter().map(|(_, file, sig_len, _, _)| load(&format!("{dir}/{file}"), *sig_len)).collect();
    let mut checked = 0;
    for ((name, _, _, a, b), vs) in sets.iter().zip(&loaded) {
        assert!(vs.len() >= 10, "{name}: vectors missing");
        for v in vs {
            let mut bad = V { msg: v.msg.clone(), sig: v.sig.clone(), pk: v.pk.clone() };
            bad.msg[0] ^= 1;
            let mut bad_sig = V { msg: v.msg.clone(), sig: v.sig.clone(), pk: v.pk.clone() };
            let last = bad_sig.sig.len() - 1;
            bad_sig.sig[last] ^= 1;
            for f in [a, b] {
                assert!(f(v), "{name}: vector rejected");
                assert!(!f(&bad) && !f(&bad_sig), "{name}: tampered vector accepted");
            }
            checked += 1;
        }
    }
    let ec = gen_ec(100);
    assert!(ec.iter().all(|e| ec_c(e) && ec_k256(e)));
    let rounds = 15;
    let t_c = bench(&ec, ec_c, rounds, 20);
    println!("{{\n  \"mode\": \"slh\", \"stack\": \"rust\", \"arch\": \"{}\", \"os\": \"{}\",", std::env::consts::ARCH, std::env::consts::OS);
    println!("  \"ecrecover_libsecp256k1_ns\": {t_c:.0}, \"vectors_checked_per_lib\": {checked},\n  \"results\": [");
    let n = sets.len();
    for (i, ((name, _, _, a, b), vs)) in sets.iter().zip(&loaded).enumerate() {
        for (j, (lib, f)) in [("RustCrypto slh-dsa 0.2.0", a), ("fips205 0.5.0", b)].into_iter().enumerate() {
            let t = bench(vs, *f, rounds, 5);
            println!(
                "    {{\"scheme\": \"{name}\", \"lib\": \"{lib}\", \"vectors\": {}, \"verify_ns\": {t:.0}, \"gas_vs_libsecp\": {:.0}}}{}",
                vs.len(), 3000.0 * t / t_c, if i + 1 == n && j == 1 { "" } else { "," }
            );
        }
    }
    println!("  ]\n}}");
}

/// Worst-case inputs: invalid signatures built by analysis/slh_worstcase.py to
/// maximise WOTS+ chain work, timed next to the valid vectors they were built from.
fn slh_worst(dir: &str) {
    let sets: Vec<(&str, &str, usize, fn(&V) -> bool, fn(&V) -> bool)> = vec![
        ("SLH-DSA-SHA2-128s", "slhdsa_sha2_128s_32", 7856, rc_sha2_128s, f_sha2_128s),
        ("SLH-DSA-SHA2-128f", "slhdsa_sha2_128f_32", 17088, rc_sha2_128f, f_sha2_128f),
        ("SLH-DSA-SHA2-192s", "slhdsa_sha2_192s_32", 16224, rc_sha2_192s, f_sha2_192s),
        ("SLH-DSA-SHA2-192f", "slhdsa_sha2_192f_32", 35664, rc_sha2_192f, f_sha2_192f),
        ("SLH-DSA-SHA2-256s", "slhdsa_sha2_256s_32", 29792, rc_sha2_256s, f_sha2_256s),
        ("SLH-DSA-SHA2-256f", "slhdsa_sha2_256f_32", 49856, rc_sha2_256f, f_sha2_256f),
        ("SLH-DSA-SHAKE-128s", "slhdsa_shake_128s_32", 7856, rc_shake_128s, f_shake_128s),
        ("SLH-DSA-SHAKE-128f", "slhdsa_shake_128f_32", 17088, rc_shake_128f, f_shake_128f),
        ("SLH-DSA-SHAKE-192s", "slhdsa_shake_192s_32", 16224, rc_shake_192s, f_shake_192s),
        ("SLH-DSA-SHAKE-192f", "slhdsa_shake_192f_32", 35664, rc_shake_192f, f_shake_192f),
        ("SLH-DSA-SHAKE-256s", "slhdsa_shake_256s_32", 29792, rc_shake_256s, f_shake_256s),
        ("SLH-DSA-SHAKE-256f", "slhdsa_shake_256f_32", 49856, rc_shake_256f, f_shake_256f),
    ];
    let mut loaded = Vec::new();
    for (name, file, sig_len, a, b) in &sets {
        let worst = load(&format!("{dir}/{file}_worst.rsp"), *sig_len);
        assert!(worst.len() >= 5, "{name}: worst-case vectors missing");
        // the valid vectors the worst-case ones were built from: same keys and messages
        let mut valid = load(&format!("{dir}/{file}.rsp"), *sig_len);
        valid.truncate(worst.len());
        for (v, w) in valid.iter().zip(&worst) {
            assert!(v.pk == w.pk && v.msg == w.msg && v.sig != w.sig, "{name}: vector sets do not line up");
            for f in [a, b] {
                assert!(f(v), "{name}: valid vector rejected");
                assert!(!f(w), "{name}: worst-case vector accepted");
            }
        }
        loaded.push((valid, worst));
    }
    let ec = gen_ec(100);
    assert!(ec.iter().all(|e| ec_c(e) && ec_k256(e)));
    let rounds = 15;
    let t_c = bench(&ec, ec_c, rounds, 20);
    println!("{{\n  \"mode\": \"slh-worst\", \"stack\": \"rust\", \"arch\": \"{}\", \"os\": \"{}\",", std::env::consts::ARCH, std::env::consts::OS);
    println!("  \"ecrecover_libsecp256k1_ns\": {t_c:.0},\n  \"results\": [");
    let n = sets.len();
    for (i, ((name, _, _, a, b), (valid, worst))) in sets.iter().zip(&loaded).enumerate() {
        for (j, (lib, f)) in [("RustCrypto slh-dsa 0.2.0", a), ("fips205 0.5.0", b)].into_iter().enumerate() {
            let tv = bench(valid, *f, rounds, 10);
            let tw = bench_reject(worst, *f, rounds, 10);
            println!(
                "    {{\"scheme\": \"{name}\", \"lib\": \"{lib}\", \"vectors\": {}, \"valid_verify_ns\": {tv:.0}, \"worst_verify_ns\": {tw:.0}, \"worst_over_valid\": {:.3}, \"valid_gas_vs_libsecp\": {:.0}, \"worst_gas_vs_libsecp\": {:.0}}}{}",
                worst.len(), tw / tv, 3000.0 * tv / t_c, 3000.0 * tw / t_c, if i + 1 == n && j == 1 { "" } else { "," }
            );
        }
    }
    println!("  ]\n}}");
}

// ---- leanSPHINCS (EIP-8141's hash-based scheme), three Keccak-256 back ends ----
struct L {
    name: String,
    accept: bool,
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}
fn k_tiny(x: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    let mut h = [0u8; 32];
    k.update(x);
    k.finalize(&mut h);
    h
}
fn k_sha3(x: &[u8]) -> [u8; 32] {
    use sha3::Digest;
    sha3::Keccak256::digest(x).into()
}
fn k_asm(x: &[u8]) -> [u8; 32] {
    keccak_asm::Keccak256::digest(x).into()
}
fn lean_tiny(v: &L) -> bool {
    leansphincs::verify(k_tiny, &v.pk, &v.msg, &v.sig).0
}
fn lean_sha3(v: &L) -> bool {
    leansphincs::verify(k_sha3, &v.pk, &v.msg, &v.sig).0
}
fn lean_asm(v: &L) -> bool {
    leansphincs::verify(k_asm, &v.pk, &v.msg, &v.sig).0
}
fn lean(dir: &str) {
    let s = std::fs::read_to_string(format!("{dir}/leansphincs_160.rsp")).expect("vector file");
    let (mut all, mut name, mut accept, mut pk, mut msg) = (Vec::new(), String::new(), false, Vec::new(), Vec::new());
    for l in s.lines() {
        if let Some((k, v)) = l.split_once(" = ") {
            match k {
                "name" => name = v.to_string(),
                "expect" => accept = v == "accept",
                "pk" => pk = hex::decode(v).unwrap(),
                "msg" => msg = hex::decode(v).unwrap(),
                "sm" => all.push(L { name: name.clone(), accept, pk: pk.clone(), msg: msg.clone(), sig: hex::decode(v).unwrap() }),
                _ => {}
            }
        }
    }
    let libs: [(&str, fn(&L) -> bool, leansphincs::Kf); 3] =
        [("tiny-keccak 2", lean_tiny, k_tiny), ("RustCrypto sha3 0.12", lean_sha3, k_sha3), ("keccak-asm 0.1.9", lean_asm, k_asm)];
    // Correctness first: every back end agrees with the expected result of every vector.
    let mut calls = Vec::new();
    for (lib, _, k) in libs {
        for v in &all {
            let (ok, n) = leansphincs::verify(k, &v.pk, &v.msg, &v.sig);
            assert!(ok == v.accept, "{lib}: wrong result on {}", v.name);
            if lib == libs[0].0 {
                calls.push((v.name.clone(), v.accept, n));
            }
        }
    }
    let valid: Vec<&L> = all.iter().filter(|v| v.accept).collect();
    // Rejected only at the final root comparison, i.e. after the full work.
    let late: Vec<&L> = all.iter().zip(&calls).filter(|(v, c)| !v.accept && c.2 == 900).map(|(v, _)| v).collect();
    let ec = gen_ec(100);
    assert!(ec.iter().all(ec_c));
    // Paired: ECRECOVER and each back end are timed back to back in every round.
    let rounds = 30;
    let once = |items: &[&L], f: fn(&L) -> bool, reps: usize, want: bool| {
        let t = Instant::now();
        for _ in 0..reps {
            for it in items {
                assert!(black_box(f(black_box(it))) == want);
            }
        }
        t.elapsed().as_nanos() as f64 / (items.len() * reps) as f64
    };
    let med = |x: &Vec<f64>, q: f64| {
        let mut s = x.clone();
        s.sort_by(|a, b| a.partial_cmp(b).unwrap());
        s[(q * (s.len() - 1) as f64 + 0.5) as usize]
    };
    let mut rows: Vec<[Vec<f64>; 5]> = libs.iter().map(|_| Default::default()).collect();
    for r in 0..rounds + 3 {
        for (i, (_, f, _)) in libs.iter().enumerate() {
            let e = bench(&ec, ec_c, 1, 10);
            let a = once(&valid, *f, 10, true);
            let b = once(&late, *f, 5, false);
            if r >= 3 {
                for (k, v) in [e, a, b, 3000.0 * a / e, 3000.0 * b / e].into_iter().enumerate() {
                    rows[i][k].push(v);
                }
            }
        }
    }
    println!("{{\n  \"mode\": \"leansphincs\", \"stack\": \"rust\", \"arch\": \"{}\", \"os\": \"{}\", \"rounds\": {rounds},", std::env::consts::ARCH, std::env::consts::OS);
    println!("  \"vectors\": {}, \"valid\": {}, \"rejected_after_full_work\": {},", all.len(), valid.len(), late.len());
    println!("  \"keccak_calls\": [{}],", calls.iter().map(|(n, a, c)| format!("[\"{n}\", {a}, {c}]")).collect::<Vec<_>>().join(", "));
    println!("  \"keccak_permutations_per_verify\": 920,\n  \"results\": [");
    for (i, (lib, _, _)) in libs.iter().enumerate() {
        let r = &rows[i];
        println!(
            "    {{\"keccak\": \"{lib}\", \"ecrecover_ns\": {:.0}, \"verify_valid_ns\": {:.0}, \"verify_rejected_ns\": {:.0}, \"ns_per_permutation\": {:.1}, \"implied_gas_valid\": {{\"p05\": {:.0}, \"median\": {:.0}, \"p95\": {:.0}, \"max\": {:.0}}}, \"implied_gas_rejected_median\": {:.0}}}{}",
            med(&r[0], 0.5), med(&r[1], 0.5), med(&r[2], 0.5), med(&r[1], 0.5) / 920.0,
            med(&r[3], 0.05), med(&r[3], 0.5), med(&r[3], 0.95), med(&r[3], 1.0), med(&r[4], 0.5),
            if i + 1 < libs.len() { "," } else { "" }
        );
    }
    println!("  ]\n}}");
}

// ---- leanXMSS (the consensus-layer scheme of EIP-8530 / EIP-8558), four Keccak-256 back ends ----
/// Keccak-256 as a sponge written here over the RustCrypto `keccak` permutation (ARMv8 SHA-3,
/// AVX-512 or AVX2 picked at run time): no hasher object, one permutation per 136-byte block.
fn k_perm(x: &[u8]) -> [u8; 32] {
    let mut s = [0u64; 25];
    let mut out = [0u8; 32];
    keccak::Keccak::new().with_f1600(|f| {
        let absorb = |s: &mut [u64; 25], b: &[u8]| {
            for (l, c) in s.iter_mut().zip(b.chunks_exact(8)) {
                *l ^= u64::from_le_bytes(c.try_into().unwrap());
            }
        };
        let mut blocks = x.chunks_exact(136);
        for b in &mut blocks {
            absorb(&mut s, b);
            f(&mut s);
        }
        let rem = blocks.remainder();
        let mut last = [0u8; 136];
        last[..rem.len()].copy_from_slice(rem);
        last[rem.len()] ^= 0x01;
        last[135] ^= 0x80;
        absorb(&mut s, &last);
        f(&mut s);
    });
    for (c, l) in out.chunks_exact_mut(8).zip(&s) {
        c.copy_from_slice(&l.to_le_bytes());
    }
    out
}
fn xmss_tiny(v: &L) -> bool {
    leanxmss::verify(k_tiny, &v.pk, &v.msg, &v.sig).0
}
fn xmss_sha3(v: &L) -> bool {
    leanxmss::verify(k_sha3, &v.pk, &v.msg, &v.sig).0
}
fn xmss_asm(v: &L) -> bool {
    leanxmss::verify(k_asm, &v.pk, &v.msg, &v.sig).0
}
fn xmss_perm(v: &L) -> bool {
    leanxmss::verify(k_perm, &v.pk, &v.msg, &v.sig).0
}
fn load_l(path: &str) -> Vec<L> {
    let s = std::fs::read_to_string(path).expect("vector file");
    let (mut all, mut name, mut accept, mut pk, mut msg) = (Vec::new(), String::new(), false, Vec::new(), Vec::new());
    for l in s.lines() {
        if let Some((k, v)) = l.split_once(" = ") {
            match k {
                "name" => name = v.to_string(),
                "expect" => accept = v == "accept",
                "pk" => pk = hex::decode(v).unwrap(),
                "msg" => msg = hex::decode(v).unwrap(),
                "sm" => all.push(L { name: name.clone(), accept, pk: pk.clone(), msg: msg.clone(), sig: hex::decode(v).unwrap() }),
                _ => {}
            }
        }
    }
    all
}
/// Reference vectors for correctness; 256 signatures by 256 keys (one slot of EIP-8558
/// attesters) for timing, against ECRECOVER and against BLS (blst) on the same machine.
fn xmss(dir: &str) {
    const CALLS: u32 = 114; // 1 digest + 80 chain steps + 1 WOTS public key + 32 tree nodes
    const PERMS: f64 = 126.0; // the WOTS public key hash absorbs 1,642 bytes: 13 blocks
    let reference = load_l(&format!("{dir}/leanxmss_160.rsp"));
    let slot = load_l(&format!("{dir}/leanxmss_160_slot.rsp"));
    assert!(slot.len() == 256 && slot.iter().all(|v| v.accept));
    assert!(k_perm(b"") == k_sha3(b"") && k_perm(&[7u8; 136]) == k_sha3(&[7u8; 136]) && k_perm(&[9u8; 1642]) == k_sha3(&[9u8; 1642]));
    let libs: [(&str, fn(&L) -> bool, leanxmss::Kf); 4] = [
        ("tiny-keccak 2", xmss_tiny, k_tiny),
        ("RustCrypto sha3 0.12", xmss_sha3, k_sha3),
        ("keccak-asm 0.1.9", xmss_asm, k_asm),
        ("RustCrypto keccak 0.2 permutation, sponge written here", xmss_perm, k_perm),
    ];
    // Rejected after the full work: the last byte of the path flipped (the digest does not cover it).
    let late: Vec<L> = slot
        .iter()
        .map(|v| {
            let mut sig = v.sig.clone();
            *sig.last_mut().unwrap() ^= 1;
            L { name: v.name.clone(), accept: false, pk: v.pk.clone(), msg: v.msg.clone(), sig }
        })
        .collect();
    // Rejected at the digit sum, after one hash: one bit of the message flipped.
    let early: Vec<L> = slot
        .iter()
        .map(|v| {
            let mut msg = v.msg.clone();
            msg[0] ^= 1;
            L { name: v.name.clone(), accept: false, pk: v.pk.clone(), msg, sig: v.sig.clone() }
        })
        .filter(|v| leanxmss::verify(k_sha3, &v.pk, &v.msg, &v.sig) == (false, 1))
        .collect();
    let mut ref_calls = Vec::new();
    for (lib, _, k) in libs {
        for v in &reference {
            let (ok, n) = leanxmss::verify(k, &v.pk, &v.msg, &v.sig);
            assert!(ok == v.accept, "{lib}: wrong result on {}", v.name);
            assert!(!ok || n == CALLS);
            if lib == libs[0].0 {
                ref_calls.push((v.name.clone(), v.accept, n));
            }
        }
        assert!(slot.iter().all(|v| leanxmss::verify(k, &v.pk, &v.msg, &v.sig) == (true, CALLS)), "{lib}: slot set");
        assert!(late.iter().all(|v| leanxmss::verify(k, &v.pk, &v.msg, &v.sig) == (false, CALLS)), "{lib}: late set");
        assert!(early.iter().all(|v| leanxmss::verify(k, &v.pk, &v.msg, &v.sig) == (false, 1)), "{lib}: early set");
    }

    // BLS as validators use it today (min-pk, proof-of-possession ciphersuite). Public keys are
    // decoded and checked once, outside the timing, as a client's key cache does.
    use blst::min_pk::{AggregateSignature, PublicKey, SecretKey, Signature};
    const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
    let bmsg: [u8; 32] = rand::random();
    let sks: Vec<SecretKey> = (0..256).map(|_| SecretKey::key_gen(&rand::random::<[u8; 32]>(), &[]).unwrap()).collect();
    let pks: Vec<PublicKey> = sks.iter().map(|k| k.sk_to_pk()).collect();
    let sigs: Vec<Signature> = sks.iter().map(|k| k.sign(&bmsg, DST, &[])).collect();
    let agg = AggregateSignature::aggregate(&sigs.iter().collect::<Vec<_>>(), true).unwrap().to_signature();
    let pk_refs: Vec<&PublicKey> = pks.iter().collect();
    let ok = blst::BLST_ERROR::BLST_SUCCESS;
    assert!(sigs[0].verify(true, &bmsg, DST, &[], &pks[0], false) == ok && agg.fast_aggregate_verify(true, &bmsg, DST, &pk_refs) == ok);

    let ec = gen_ec(100);
    assert!(ec.iter().all(ec_c));
    let rounds = 30;
    let once = |items: &[L], f: fn(&L) -> bool, reps: usize, want: bool| {
        let t = Instant::now();
        for _ in 0..reps {
            for it in items {
                assert!(black_box(f(black_box(it))) == want);
            }
        }
        t.elapsed().as_nanos() as f64 / (items.len() * reps) as f64
    };
    let med = |x: &Vec<f64>, q: f64| {
        let mut s = x.clone();
        s.sort_by(|a, b| a.partial_cmp(b).unwrap());
        s[(q * (s.len() - 1) as f64 + 0.5) as usize]
    };
    let q3 = |x: &Vec<f64>| format!("{{\"p05\": {:.0}, \"median\": {:.0}, \"p95\": {:.0}}}", med(x, 0.05), med(x, 0.5), med(x, 0.95));
    // Paired: ECRECOVER and each back end are timed back to back in every round.
    let mut rows: Vec<[Vec<f64>; 5]> = libs.iter().map(|_| Default::default()).collect();
    let (mut b_single, mut b_agg, mut b_ec): (Vec<f64>, Vec<f64>, Vec<f64>) = Default::default();
    for r in 0..rounds + 3 {
        for (i, (_, f, _)) in libs.iter().enumerate() {
            let e = bench(&ec, ec_c, 1, 10);
            let a = once(&slot, *f, 4, true); // 1,024 verifications: a full block under EIP-8558
            let b = once(&late, *f, 2, false);
            let c = once(&early, *f, 20, false);
            if r >= 3 {
                for (k, v) in [e, a, b, c, 3000.0 * a / e].into_iter().enumerate() {
                    rows[i][k].push(v);
                }
            }
        }
        let e = bench(&ec, ec_c, 1, 10);
        let t = Instant::now();
        for (s, p) in sigs.iter().zip(&pks) {
            assert!(black_box(s.verify(true, black_box(&bmsg), DST, &[], p, false)) == ok);
        }
        let single = t.elapsed().as_nanos() as f64 / 256.0;
        let t = Instant::now();
        for _ in 0..5 {
            assert!(black_box(agg.fast_aggregate_verify(true, black_box(&bmsg), DST, &pk_refs)) == ok);
        }
        let aggregate = t.elapsed().as_nanos() as f64 / 5.0;
        if r >= 3 {
            b_single.push(single);
            b_agg.push(aggregate);
            b_ec.push(e);
        }
    }
    println!("{{\n  \"mode\": \"leanxmss\", \"stack\": \"rust\", \"arch\": \"{}\", \"os\": \"{}\", \"rounds\": {rounds}, \"threads\": 1,", std::env::consts::ARCH, std::env::consts::OS);
    println!("  \"reference_vectors\": {}, \"reference_valid\": {}, \"slot_signatures\": {}, \"rejected_after_full_work\": {}, \"rejected_at_digit_sum\": {},", reference.len(), reference.iter().filter(|v| v.accept).count(), slot.len(), late.len(), early.len());
    println!("  \"reference_keccak_calls\": [{}],", ref_calls.iter().map(|(n, a, c)| format!("[\"{n}\", {a}, {c}]")).collect::<Vec<_>>().join(", "));
    println!("  \"keccak_calls_per_valid\": {CALLS}, \"keccak_permutations_per_valid\": {PERMS:.0}, \"signature_bytes\": {},", leanxmss::SIG);
    println!(
        "  \"bls\": {{\"lib\": \"blst 0.3 (min_pk)\", \"ecrecover_ns\": {:.0}, \"verify_one_signature_ns\": {}, \"fast_aggregate_verify_256_keys_ns\": {}}},\n  \"results\": [",
        med(&b_ec, 0.5), q3(&b_single), q3(&b_agg)
    );
    for (i, (lib, _, _)) in libs.iter().enumerate() {
        let r = &rows[i];
        println!(
            "    {{\"keccak\": \"{lib}\", \"ecrecover_ns\": {:.0}, \"verify_valid_ns\": {}, \"verify_rejected_full_work_ns\": {}, \"verify_rejected_at_digit_sum_ns\": {}, \"ns_per_permutation\": {:.1}, \"slot_256_ms\": {:.3}, \"block_1024_ms\": {:.3}, \"implied_gas_valid\": {}}}{}",
            med(&r[0], 0.5), q3(&r[1]), q3(&r[2]), q3(&r[3]), med(&r[1], 0.5) / PERMS,
            med(&r[1], 0.5) * 256.0 / 1e6, med(&r[1], 0.5) * 1024.0 / 1e6, q3(&r[4]),
            if i + 1 < libs.len() { "," } else { "" }
        );
    }
    println!("  ]\n}}");
}

fn main() {
    let dir = std::env::args().nth(1).unwrap_or("../vectors".into());
    match std::env::args().nth(2).as_deref() {
        Some("gen") => return gen(&dir),
        Some("extra") => return extra(&dir),
        Some("slh") => return slh(&dir),
        Some("slh-worst") => return slh_worst(&dir),
        Some("leansphincs") => return lean(&dir),
        Some("leanxmss") => return xmss(&dir),
        Some("keccakf") => {
            let ec = gen_ec(100);
            assert!(ec.iter().all(ec_c));
            return keccakf::run(&ec, ec_c);
        }
        _ => {}
    }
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
