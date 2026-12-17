//! leanSPHINCS verification (parameter set "leanSPHINCS:160-v1"), written from
//! evm/sphincs.py of github.com/ethereum/lean-sphincs (the Python reference
//! signer and verifier; the normative text is formal/Scheme/Spec.lean there).
//! Generic over the Keccak-256 implementation so that back ends can be compared.
//! Verification only. Not reviewed; for timing, not for production use.

pub type Kf = fn(&[u8]) -> [u8; 32];

const N: usize = 20;
const LAYERS: [u32; 3] = [5, 5, 20];
const K: usize = 17;
const A: u32 = 10;
const V: usize = 40;
const W: u32 = 16;
const T: u32 = 375;
pub const MSG_LEN: usize = 40;
pub const SIG: usize = N + K * (A as usize + 1) * N + 3 * (4 + V * N) + 30 * N;
const FRAME: &[u8] = b"\x00\x12leanSPHINCS:160-v1";
const CHAIN: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const FORS_TREE: u8 = 3;
const FORS_ROOTS: u8 = 4;
const ENCODING: u8 = 7;

struct Ctx<'a> {
    h: Kf,
    p: &'a [u8],
    calls: u32,
}

fn adrs(layer: u8, tree: u64, typ: u8, keypair: u32, w2: u32, w3: u32) -> [u8; 22] {
    let mut a = [0u8; 22];
    a[0] = layer;
    a[1..9].copy_from_slice(&tree.to_be_bytes());
    a[9] = typ;
    a[10..14].copy_from_slice(&keypair.to_be_bytes());
    a[14..18].copy_from_slice(&w2.to_be_bytes());
    a[18..22].copy_from_slice(&w3.to_be_bytes());
    a
}

impl Ctx<'_> {
    fn full(&mut self, a: &[u8; 22], x: &[u8], y: &[u8]) -> [u8; 32] {
        let mut buf = [0u8; N + 22 + V * N];
        let n = N + 22 + x.len() + y.len();
        buf[..N].copy_from_slice(self.p);
        buf[N..N + 22].copy_from_slice(a);
        buf[N + 22..N + 22 + x.len()].copy_from_slice(x);
        buf[N + 22 + x.len()..n].copy_from_slice(y);
        self.calls += 1;
        (self.h)(&buf[..n])
    }
    fn th(&mut self, a: &[u8; 22], x: &[u8], y: &[u8]) -> [u8; N] {
        self.full(a, x, y)[..N].try_into().unwrap()
    }
    /// The root from a leaf value and its siblings; `node(z, i)` gives the address of node i at height z.
    fn climb(&mut self, mut value: [u8; N], index: u32, path: &[u8], node: impl Fn(u32, u32) -> [u8; 22]) -> [u8; N] {
        for (k, sib) in path.chunks_exact(N).enumerate() {
            let z = k as u32 + 1;
            let a = node(z, index >> z);
            value = if (index >> (z - 1)) & 1 == 0 { self.th(&a, &value, sib) } else { self.th(&a, sib, &value) };
        }
        value
    }
}

fn position(index: u32, layer: usize) -> (u64, u32) {
    let below: u32 = LAYERS[..layer].iter().sum();
    let e = index >> below;
    ((e >> LAYERS[layer]) as u64, e % (1 << LAYERS[layer]))
}

/// Returns (accepted, Keccak-256 calls made).
pub fn verify(h: Kf, pk: &[u8], m: &[u8], sig: &[u8]) -> (bool, u32) {
    if pk.len() != 2 * N || m.len() != MSG_LEN || sig.len() != SIG {
        return (false, 0);
    }
    let (p, root) = pk.split_at(N);
    let mut c = Ctx { h, p, calls: 0 };

    // H_msg: R || P || root || FRAME || m
    let mut buf = [0u8; 3 * N + 20 + MSG_LEN];
    buf[..N].copy_from_slice(&sig[..N]);
    buf[N..2 * N].copy_from_slice(p);
    buf[2 * N..3 * N].copy_from_slice(root);
    buf[3 * N..3 * N + 20].copy_from_slice(FRAME);
    buf[3 * N + 20..].copy_from_slice(m);
    c.calls += 1;
    let d = h(&buf);
    let md = (K * A as usize + 7) / 8;
    let index = ((u32::from_be_bytes(d[md..md + 4].try_into().unwrap()) % (1 << 25)) << 5) | (d[md + 4] as u32 % 32);

    // FORS
    let (tree, leaf) = position(index, 0);
    let mut roots = [0u8; K * N];
    let mut at = N;
    for t in 0..K {
        let mut s = 0u32;
        for b in 0..A as usize {
            let pos = A as usize * t + b;
            s = (s << 1) | ((d[pos / 8] >> (7 - pos % 8)) & 1) as u32;
        }
        let node = |z: u32, i: u32| adrs(0, tree, FORS_TREE, leaf, z, ((t as u32) << (A - z)) + i);
        let opening = &sig[at..at + (A as usize + 1) * N];
        let leaf_value = c.th(&node(0, s), &opening[..N], &[]);
        let r = c.climb(leaf_value, s, &opening[N..], node);
        roots[t * N..(t + 1) * N].copy_from_slice(&r);
        at += (A as usize + 1) * N;
    }
    let mut msg = c.th(&adrs(0, tree, FORS_ROOTS, leaf, 0, 0), &roots, &[]);

    // Hypertree: three layers of WOTS+C and a Merkle path
    for (layer, height) in LAYERS.iter().enumerate() {
        let (tree, leaf) = position(index, layer);
        let l = layer as u8;
        let wots = &sig[at..at + 4 + V * N];
        let e = c.full(&adrs(l, tree, ENCODING, leaf, 0, 0), &msg, &wots[..4]);
        let digit = |i: usize| ((e[i / 2] >> (4 * (1 - i % 2))) & 15) as u32;
        if (0..V).map(digit).sum::<u32>() != T {
            return (false, c.calls);
        }
        let mut ends = [0u8; V * N];
        for i in 0..V {
            let mut value: [u8; N] = wots[4 + i * N..4 + (i + 1) * N].try_into().unwrap();
            for j in digit(i)..W - 1 {
                value = c.th(&adrs(l, tree, CHAIN, leaf, i as u32, j), &value, &[]);
            }
            ends[i * N..(i + 1) * N].copy_from_slice(&value);
        }
        at += 4 + V * N;
        let wpk = c.th(&adrs(l, tree, WOTS_PK, leaf, 0, 0), &ends, &[]);
        let path = &sig[at..at + *height as usize * N];
        msg = c.climb(wpk, leaf, path, |z, i| adrs(l, tree, TREE, 0, z, i));
        at += *height as usize * N;
    }
    (msg[..] == *root, c.calls)
}
