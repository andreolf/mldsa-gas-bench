//! leanXMSS verification (parameter set "leanXMSS:160-v1": one Merkle tree of
//! height 32, WOTS+C with v = 80, w = 4, T = 160, 20-byte hashes), written from
//! evm/xmss.py of github.com/ethereum/lean-xmss-specs (the Python reference
//! signer and verifier; the normative text is formal/Scheme/Spec.lean there).
//! Generic over the Keccak-256 implementation so that back ends can be compared.
//! Verification only. Not reviewed; for timing, not for production use.

pub type Kf = fn(&[u8]) -> [u8; 32];

const N: usize = 20;
const V: usize = 80;
const W: u32 = 4;
const T: u32 = 160;
const H: usize = 32;
pub const MSG_LEN: usize = 40;
pub const SIG: usize = 4 + N + V * N + H * N;
/// 0x00 || len(context) || context, the context being "leanXMSS:160-v1" and three zero bytes.
const FRAME: &[u8; 20] = b"\x00\x12leanXMSS:160-v1\x00\x00\x00";
const CHAIN: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;

/// The 22-byte compressed address at layer 0 and tree 0.
fn adrs(typ: u8, keypair: u32, w2: u32, w3: u32) -> [u8; 22] {
    let mut a = [0u8; 22];
    a[9] = typ;
    a[10..14].copy_from_slice(&keypair.to_be_bytes());
    a[14..18].copy_from_slice(&w2.to_be_bytes());
    a[18..22].copy_from_slice(&w3.to_be_bytes());
    a
}

/// Returns (accepted, Keccak-256 calls made).
pub fn verify(h: Kf, pk: &[u8], m: &[u8], sig: &[u8]) -> (bool, u32) {
    if pk.len() != 2 * N || m.len() != MSG_LEN || sig.len() != SIG {
        return (false, 0);
    }
    let (p, root) = pk.split_at(N);
    let e = u32::from_be_bytes(sig[..4].try_into().unwrap());
    let r = &sig[4..4 + N];
    let values = &sig[4 + N..4 + N + V * N];
    let path = &sig[4 + N + V * N..];
    let mut calls = 0u32;

    // The digest: R || P || root || FRAME || m || e, read as 80 two-bit digits.
    let mut buf = [0u8; 3 * N + 20 + MSG_LEN + 4];
    buf[..N].copy_from_slice(r);
    buf[N..2 * N].copy_from_slice(p);
    buf[2 * N..3 * N].copy_from_slice(root);
    buf[3 * N..3 * N + 20].copy_from_slice(FRAME);
    buf[3 * N + 20..3 * N + 20 + MSG_LEN].copy_from_slice(m);
    buf[3 * N + 20 + MSG_LEN..].copy_from_slice(&sig[..4]);
    calls += 1;
    let d = h(&buf);
    let digit = |i: usize| ((d[i / 4] >> (6 - 2 * (i % 4))) & 3) as u32;
    if (0..V).map(digit).sum::<u32>() != T {
        return (false, calls);
    }

    // P || address || x, with x of up to V values.
    let mut t = [0u8; N + 22 + V * N];
    t[..N].copy_from_slice(p);

    // The chains, each completed from its digit to position W - 1.
    let mut ends = [0u8; V * N];
    for i in 0..V {
        let mut value: [u8; N] = values[i * N..(i + 1) * N].try_into().unwrap();
        for j in digit(i)..W - 1 {
            t[N..N + 22].copy_from_slice(&adrs(CHAIN, e, i as u32, j));
            t[N + 22..N + 22 + N].copy_from_slice(&value);
            calls += 1;
            value.copy_from_slice(&h(&t[..N + 22 + N])[..N]);
        }
        ends[i * N..(i + 1) * N].copy_from_slice(&value);
    }
    t[N..N + 22].copy_from_slice(&adrs(WOTS_PK, e, 0, 0));
    t[N + 22..].copy_from_slice(&ends);
    calls += 1;
    let mut value: [u8; N] = h(&t)[..N].try_into().unwrap();

    // The path to the root.
    for (k, sib) in path.chunks_exact(N).enumerate() {
        let z = k as u32 + 1;
        t[N..N + 22].copy_from_slice(&adrs(TREE, 0, z, e.checked_shr(z).unwrap_or(0)));
        let (l, rr) = if (e >> (z - 1)) & 1 == 0 { (&value[..], sib) } else { (sib, &value[..]) };
        t[N + 22..N + 22 + N].copy_from_slice(l);
        t[N + 22 + N..N + 22 + 2 * N].copy_from_slice(rr);
        calls += 1;
        value.copy_from_slice(&h(&t[..N + 22 + 2 * N])[..N]);
    }
    (value[..] == *root, calls)
}
