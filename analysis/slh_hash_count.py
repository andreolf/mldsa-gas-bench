#!/usr/bin/env python3
"""Count the hash work in SLH-DSA (FIPS 205) verification, per parameter set.

A plain FIPS 205 verifier (pure signing, empty context) written against the
standard, standard library only. It is not for production use: its job is to
count, for real signatures, how many hash calls and how many compression-function
calls (SHA-256 blocks, SHA-512 blocks, Keccak-f[1600] permutations) one
verification takes. It first has to accept every vector in ../vectors and reject
tampered copies, so the counts come from a verifier that agrees with circl,
RustCrypto slh-dsa and fips205.

Usage: python3 slh_hash_count.py ../vectors > ../results/slh-hash-counts.json
"""
import hashlib
import json
import math
import sys
from collections import Counter

# name: (n, h, d, h', a, k, m, signature bytes)
PARAMS = {
    "128s": (16, 63, 7, 9, 12, 14, 30, 7856),
    "128f": (16, 66, 22, 3, 6, 33, 34, 17088),
    "192s": (24, 63, 7, 9, 14, 17, 39, 16224),
    "192f": (24, 66, 22, 3, 8, 33, 42, 35664),
    "256s": (32, 64, 8, 8, 14, 22, 47, 29792),
    "256f": (32, 68, 17, 4, 9, 35, 49, 49856),
}
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS = 0, 1, 2, 3, 4


class Adrs:
    def __init__(self):
        self.b = bytearray(32)

    def copy(self):
        a = Adrs()
        a.b[:] = self.b
        return a

    def layer(self, v): self.b[0:4] = v.to_bytes(4, "big")
    def tree(self, v): self.b[4:16] = v.to_bytes(12, "big")
    def type_and_clear(self, v): self.b[16:20] = v.to_bytes(4, "big"); self.b[20:32] = bytes(12)
    def keypair(self, v): self.b[20:24] = v.to_bytes(4, "big")
    def word2(self, v): self.b[24:28] = v.to_bytes(4, "big")  # chain address / tree height
    def word3(self, v): self.b[28:32] = v.to_bytes(4, "big")  # hash address / tree index
    def get_keypair(self): return int.from_bytes(self.b[20:24], "big")
    def get_word3(self): return int.from_bytes(self.b[28:32], "big")
    def compressed(self): return bytes(self.b[3:4] + self.b[8:16] + self.b[19:20] + self.b[20:32])


class Hasher:
    """The F / H / T / H_msg functions of FIPS 205 section 11, with counters."""

    def __init__(self, family, n, m):
        self.family, self.n, self.m = family, n, m
        self.calls = Counter()       # hash calls by role
        self.units = Counter()       # compression calls by primitive
        self.units_midstate = Counter()  # same, with the fixed first block of F/H/T cached

    def _sha(self, name, data, role, seed_block):
        block, pad = (64, 9) if name == "sha256" else (128, 17)
        blocks = (len(data) + pad + block - 1) // block
        self.calls[role] += 1
        self.units[name] += blocks
        self.units_midstate[name] += blocks - (1 if seed_block else 0)
        return hashlib.new(name, data).digest()

    def _shake(self, data, out, role):
        self.calls[role] += 1
        perms = len(data) // 136 + 1 + max(0, (out - 1) // 136)
        self.units["keccak_f1600"] += perms
        self.units_midstate["keccak_f1600"] += perms
        return hashlib.shake_256(data).digest(out)

    def thash(self, role, seed, adrs, msg):
        n = self.n
        if self.family == "shake":
            return self._shake(seed + bytes(adrs.b) + msg, n, role)
        if role == "F" or n == 16:
            return self._sha("sha256", seed + bytes(64 - n) + adrs.compressed() + msg, role, True)[:n]
        return self._sha("sha512", seed + bytes(128 - n) + adrs.compressed() + msg, role, True)[:n]

    def h_msg(self, r, seed, root, msg):
        if self.family == "shake":
            return self._shake(r + seed + root + msg, self.m, "H_msg")
        name = "sha256" if self.n == 16 else "sha512"
        inner = self._sha(name, r + seed + root + msg, "H_msg", False)
        out, c = b"", 0
        while len(out) < self.m:
            out += self._sha(name, r + seed + inner + c.to_bytes(4, "big"), "H_msg", False)
            c += 1
        return out[: self.m]


def base_2b(x, b, out_len):
    out, acc, bits, i = [], 0, 0, 0
    for _ in range(out_len):
        while bits < b:
            acc = (acc << 8) | x[i]
            i += 1
            bits += 8
        bits -= b
        out.append((acc >> bits) & ((1 << b) - 1))
    return out


def verify(family, pset, pk, msg, sig, hs=None):
    n, h, d, hp, a, k, m, sig_len = PARAMS[pset]
    if len(pk) != 2 * n or len(sig) != sig_len:
        return False, None
    hs = hs or Hasher(family, n, m)
    seed, root = pk[:n], pk[n:]
    length = 2 * n + 3
    r, sig_fors, sig_ht = sig[:n], sig[n:n + k * (1 + a) * n], sig[n + k * (1 + a) * n:]
    digest = hs.h_msg(r, seed, root, b"\x00\x00" + msg)  # pure signing, empty context
    md_len, tree_len, leaf_len = math.ceil(k * a / 8), math.ceil((h - h // d) / 8), math.ceil(h / (8 * d))
    md = digest[:md_len]
    idx_tree = int.from_bytes(digest[md_len:md_len + tree_len], "big") % (1 << (h - h // d))
    idx_leaf = int.from_bytes(digest[md_len + tree_len:md_len + tree_len + leaf_len], "big") % (1 << (h // d))

    adrs = Adrs()
    adrs.tree(idx_tree)
    adrs.type_and_clear(FORS_TREE)
    adrs.keypair(idx_leaf)
    # fors_pkFromSig
    indices, roots = base_2b(md, a, k), b""
    for i in range(k):
        off = i * (1 + a) * n
        adrs.word2(0)
        adrs.word3((i << a) + indices[i])
        node = hs.thash("F", seed, adrs, sig_fors[off:off + n])
        for j in range(a):
            auth = sig_fors[off + (1 + j) * n: off + (2 + j) * n]
            adrs.word2(j + 1)
            if (indices[i] >> j) % 2 == 0:
                adrs.word3(adrs.get_word3() // 2)
                node = hs.thash("H", seed, adrs, node + auth)
            else:
                adrs.word3((adrs.get_word3() - 1) // 2)
                node = hs.thash("H", seed, adrs, auth + node)
        roots += node
    pk_adrs = adrs.copy()
    pk_adrs.type_and_clear(FORS_ROOTS)
    pk_adrs.keypair(adrs.get_keypair())
    node = hs.thash("T", seed, pk_adrs, roots)

    # ht_verify
    adrs = Adrs()
    xmss_len = (hp + length) * n
    for layer in range(d):
        if layer > 0:
            idx_leaf = idx_tree % (1 << hp)
            idx_tree >>= hp
        adrs.layer(layer)
        adrs.tree(idx_tree)
        xsig = sig_ht[layer * xmss_len:(layer + 1) * xmss_len]
        wsig, auth_path = xsig[:length * n], xsig[length * n:]
        # wots_pkFromSig
        adrs.type_and_clear(WOTS_HASH)
        adrs.keypair(idx_leaf)
        digits = base_2b(node, 4, 2 * n)
        csum = sum(15 - x for x in digits) << 4
        digits += base_2b(csum.to_bytes(2, "big"), 4, 3)
        tmp = b""
        for i in range(length):
            adrs.word2(i)
            x = wsig[i * n:(i + 1) * n]
            for j in range(digits[i], 15):
                adrs.word3(j)
                x = hs.thash("F", seed, adrs, x)
            tmp += x
        wpk_adrs = adrs.copy()
        wpk_adrs.type_and_clear(WOTS_PK)
        wpk_adrs.keypair(idx_leaf)
        node = hs.thash("T", seed, wpk_adrs, tmp)
        # climb the XMSS tree
        adrs.type_and_clear(TREE)
        adrs.word3(idx_leaf)
        for j in range(hp):
            auth = auth_path[j * n:(j + 1) * n]
            adrs.word2(j + 1)
            if (idx_leaf >> j) % 2 == 0:
                adrs.word3(adrs.get_word3() // 2)
                node = hs.thash("H", seed, adrs, node + auth)
            else:
                adrs.word3((adrs.get_word3() - 1) // 2)
                node = hs.thash("H", seed, adrs, auth + node)
    return node == root, hs


def load(path, sig_len):
    out, cur = [], {}
    for line in open(path):
        kv = line.rstrip("\n").split(" = ", 1)
        if len(kv) != 2:
            continue
        if kv[0] in ("msg", "pk"):
            cur[kv[0]] = bytes.fromhex(kv[1])
        elif kv[0] == "sm":
            out.append((cur["pk"], cur["msg"], bytes.fromhex(kv[1])[:sig_len]))
            cur = {}
    return out


def stats(xs):
    xs = sorted(xs)
    return {"min": xs[0], "median": xs[len(xs) // 2], "max": xs[-1]}


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "../vectors"
    results = []
    for family in ("sha2", "shake"):
        for pset, p in PARAMS.items():
            vecs = load(f"{d}/slhdsa_{family}_{pset}_32.rsp", p[7])
            assert len(vecs) >= 10, f"{family} {pset}: vectors missing"
            per = []
            for pk, msg, sig in vecs:
                ok, hs = verify(family, pset, pk, msg, sig)
                assert ok, f"{family} {pset}: vector rejected"
                bad_msg = bytes([msg[0] ^ 1]) + msg[1:]
                bad_sig = sig[:-1] + bytes([sig[-1] ^ 1])
                assert not verify(family, pset, pk, bad_msg, sig)[0], "tampered message accepted"
                assert not verify(family, pset, pk, msg, bad_sig)[0], "tampered signature accepted"
                per.append(hs)
            keys = sorted(set().union(*[h.units for h in per]))
            results.append({
                "scheme": f"SLH-DSA-{family.upper()}-{pset}",
                "vectors": len(vecs),
                "signature_bytes": p[7],
                "hash_calls": stats([sum(h.calls.values()) for h in per]),
                "calls_by_role_median": {r: stats([h.calls[r] for h in per])["median"] for r in ("F", "H", "T", "H_msg")},
                "compressions": {u: stats([h.units[u] for h in per]) for u in keys},
                "compressions_seed_block_cached": {u: stats([h.units_midstate[u] for h in per]) for u in keys},
            })
    json.dump({"what": "hash work per SLH-DSA verification, counted on the vectors in vectors/", "results": results}, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
