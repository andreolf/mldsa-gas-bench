//! ECDSA verification on P-256, P-384 and P-521 against ECRECOVER, for the gas of the
//! P-384 and P-521 proof-frame verifiers proposed in ethereum/EIPs pull request 12955.
//! Each verification takes the raw inputs a verifier would get (uncompressed public
//! key, message, fixed-width r || s) and includes key decoding and the message hash
//! (SHA-256, SHA-384, SHA-512 for the three curves).
use std::hint::black_box;
use std::time::Instant;

struct V {
    msg: [u8; 32],
    pk: Vec<u8>,  // 0x04 || x || y
    sig: Vec<u8>, // r || s, fixed width
}

macro_rules! rustcrypto {
    ($gen:ident, $ver:ident, $c:ident) => {
        fn $gen(n: usize) -> Vec<V> {
            use $c::ecdsa::{signature::Signer, Signature, SigningKey, VerifyingKey};
            (0..n)
                .map(|_| {
                    let sk = SigningKey::random(&mut rand::rngs::OsRng);
                    let msg: [u8; 32] = rand::random();
                    let sig: Signature = sk.sign(&msg);
                    let vk = VerifyingKey::from(&sk);
                    V { msg, pk: vk.to_encoded_point(false).as_bytes().to_vec(), sig: sig.to_bytes().to_vec() }
                })
                .collect()
        }
        fn $ver(v: &V) -> bool {
            use $c::ecdsa::{signature::Verifier, Signature, VerifyingKey};
            let (Ok(vk), Ok(sig)) = (VerifyingKey::from_sec1_bytes(&v.pk), Signature::from_slice(&v.sig)) else { return false };
            vk.verify(&v.msg, &sig).is_ok()
        }
    };
}
rustcrypto!(gen256, rc256, p256);
rustcrypto!(gen384, rc384, p384);
rustcrypto!(gen521, rc521, p521);

fn awslc(alg: &'static aws_lc_rs::signature::EcdsaVerificationAlgorithm) -> Box<dyn Fn(&V) -> bool> {
    Box::new(move |v| aws_lc_rs::signature::UnparsedPublicKey::new(alg, &v.pk).verify(&v.msg, &v.sig).is_ok())
}

fn ossl(nid: openssl::nid::Nid, hash: fn(&[u8]) -> Vec<u8>) -> Box<dyn Fn(&V) -> bool> {
    use openssl::{bn::{BigNum, BigNumContext}, ec::{EcGroup, EcKey, EcPoint}, ecdsa::EcdsaSig};
    let group = EcGroup::from_curve_name(nid).unwrap();
    Box::new(move |v| {
        let mut ctx = BigNumContext::new().unwrap();
        let Ok(pt) = EcPoint::from_bytes(&group, &v.pk, &mut ctx) else { return false };
        let Ok(key) = EcKey::from_public_key(&group, &pt) else { return false };
        let h = v.sig.len() / 2;
        let (r, s) = (BigNum::from_slice(&v.sig[..h]).unwrap(), BigNum::from_slice(&v.sig[h..]).unwrap());
        let sig = EcdsaSig::from_private_components(r, s).unwrap();
        sig.verify(&hash(&v.msg), &key).unwrap_or(false)
    })
}

// ---- ECRECOVER through C libsecp256k1, as in the main harness ----
struct E {
    hash: [u8; 32],
    rs: [u8; 64],
    v: u8,
    addr: [u8; 20],
}
fn keccak_addr(xy: &[u8]) -> [u8; 20] {
    use tiny_keccak::{Hasher, Keccak};
    let (mut k, mut o) = (Keccak::v256(), [0u8; 32]);
    k.update(xy);
    k.finalize(&mut o);
    o[12..].try_into().unwrap()
}
fn gen_ec(n: usize) -> Vec<E> {
    (0..n)
        .map(|_| {
            let sk = k256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
            let hash: [u8; 32] = rand::random();
            let (sig, rid) = sk.sign_prehash_recoverable(&hash).unwrap();
            let pk = sk.verifying_key().to_encoded_point(false);
            E { hash, rs: sig.to_bytes().into(), v: rid.to_byte(), addr: keccak_addr(&pk.as_bytes()[1..]) }
        })
        .collect()
}
fn ec_c(e: &E) -> bool {
    use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
    let Ok(rid) = RecoveryId::try_from(e.v as i32) else { return false };
    let Ok(sig) = RecoverableSignature::from_compact(&e.rs, rid) else { return false };
    match sig.recover_ecdsa(secp256k1::Message::from_digest(e.hash)) {
        Ok(pk) => keccak_addr(&pk.serialize_uncompressed()[1..]) == e.addr,
        Err(_) => false,
    }
}

fn q(x: &[f64], p: f64) -> f64 {
    let mut s = x.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    s[(p * (s.len() - 1) as f64 + 0.5) as usize]
}

fn main() {
    const N: usize = 20;
    let vecs = [gen256(N), gen384(N), gen521(N)];
    let curves = ["P-256", "P-384", "P-521"];
    use aws_lc_rs::signature as a;
    use openssl::{nid::Nid, sha};
    let impls: Vec<(String, usize, Box<dyn Fn(&V) -> bool>)> = vec![
        ("RustCrypto p256/p384/p521 0.13".into(), 0, Box::new(rc256)),
        ("RustCrypto p256/p384/p521 0.13".into(), 1, Box::new(rc384)),
        ("RustCrypto p256/p384/p521 0.13".into(), 2, Box::new(rc521)),
        ("AWS-LC through aws-lc-rs".into(), 0, awslc(&a::ECDSA_P256_SHA256_FIXED)),
        ("AWS-LC through aws-lc-rs".into(), 1, awslc(&a::ECDSA_P384_SHA384_FIXED)),
        ("AWS-LC through aws-lc-rs".into(), 2, awslc(&a::ECDSA_P521_SHA512_FIXED)),
        (openssl::version::version().to_string(), 0, ossl(Nid::X9_62_PRIME256V1, |m| sha::sha256(m).to_vec())),
        (openssl::version::version().to_string(), 1, ossl(Nid::SECP384R1, |m| sha::sha384(m).to_vec())),
        (openssl::version::version().to_string(), 2, ossl(Nid::SECP521R1, |m| sha::sha512(m).to_vec())),
    ];
    // Gate: every library accepts every vector and rejects it with one message bit
    // or one signature bit flipped.
    for (name, c, f) in &impls {
        for v in &vecs[*c] {
            assert!(f(v), "{name} {}: valid signature rejected", curves[*c]);
            let mut m = V { msg: v.msg, pk: v.pk.clone(), sig: v.sig.clone() };
            m.msg[0] ^= 1;
            assert!(!f(&m), "{name} {}: wrong message accepted", curves[*c]);
            m.msg[0] ^= 1;
            let l = m.sig.len() - 1;
            m.sig[l] ^= 1;
            assert!(!f(&m), "{name} {}: altered signature accepted", curves[*c]);
        }
    }
    let ec = gen_ec(100);
    assert!(ec.iter().all(ec_c));
    const ROUNDS: usize = 30;
    const WARM: usize = 3;
    let mut t_ec = Vec::new();
    let mut t: Vec<Vec<f64>> = vec![Vec::new(); impls.len()];
    let mut g: Vec<Vec<f64>> = vec![Vec::new(); impls.len()];
    for r in 0..ROUNDS + WARM {
        let s = Instant::now();
        for _ in 0..5 {
            for e in &ec {
                assert!(black_box(ec_c(black_box(e))));
            }
        }
        let e = s.elapsed().as_nanos() as f64 / 500.0;
        if r >= WARM {
            t_ec.push(e);
        }
        for (i, (_, c, f)) in impls.iter().enumerate() {
            let s = Instant::now();
            for v in &vecs[*c] {
                assert!(black_box(f(black_box(v))));
            }
            let x = s.elapsed().as_nanos() as f64 / N as f64;
            if r >= WARM {
                t[i].push(x);
                g[i].push(3000.0 * x / e);
            }
        }
    }
    println!("{{\n  \"mode\": \"nistp\", \"stack\": \"rust\", \"arch\": \"{}\", \"os\": \"{}\", \"rounds\": {ROUNDS}, \"vectors_per_curve\": {N},", std::env::consts::ARCH, std::env::consts::OS);
    println!("  \"ecrecover_ns\": {:.0},\n  \"results\": [", q(&t_ec, 0.5));
    for (i, (name, c, _)) in impls.iter().enumerate() {
        println!(
            "    {{\"lib\": \"{name}\", \"curve\": \"{}\", \"verify_ns\": {:.0}, \"implied_gas\": {{\"p05\": {:.0}, \"median\": {:.0}, \"p95\": {:.0}}}}}{}",
            curves[*c], q(&t[i], 0.5), q(&g[i], 0.05), q(&g[i], 0.5), q(&g[i], 0.95), if i + 1 == impls.len() { "" } else { "," }
        );
    }
    println!("  ]\n}}");
}
