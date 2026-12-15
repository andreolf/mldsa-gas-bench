#!/usr/bin/env python3
"""Build invalid SLH-DSA signatures that make a verifier do close to the most work.

Verification cost varies because the number of WOTS+ chain steps per layer
depends on the digits of the value being signed at that layer: for a value with
digit checksum C the layer costs C + 45 - (sum of the three hex digits of C)
calls to F, against 510 / 750 / 990 at most for n = 16 / 24 / 32 (bernalli,
https://ethresear.ch/t/26443/2). A verifier only compares against PK.root at
the very end, so a signature does not have to be valid to be expensive.

This script starts from a valid vector and, bottom up, replaces one n-byte
node per layer so that the value handed to the next WOTS+ layer has a high
step count:

  - the top authentication node of the last FORS tree, which changes the FORS
    public key (the value signed by layer 0);
  - the top authentication node of each XMSS tree except the last, which
    changes that tree's root (the value signed by the next layer).

Each replacement is the best of 2^GRIND candidates (default 2^22), so the
whole thing costs d * 2^GRIND hash calls per signature. Everything else in the
signature is left alone. The result is rejected by every verifier, and the
script checks with the counting verifier in slh_hash_count.py that the number
of hash calls is the one predicted.

Usage: python3 slh_worstcase.py ../vectors [grind_bits] [vectors_per_set]
Writes ../vectors/slhdsa_<family>_<set>_32_worst.rsp and prints a JSON summary.
"""
import hashlib
import json
import math
import sys
from concurrent.futures import ProcessPoolExecutor

from slh_hash_count import (PARAMS, WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS,
                            Adrs, Hasher, base_2b, load, verify)

NIBBLE_SUM = bytes((b >> 4) + (b & 15) for b in range(256))


def steps_table(n):
    """WOTS+ chain steps in verification, indexed by the sum of the 2n message digits."""
    out = []
    for s in range(15 * 2 * n + 1):
        c = 15 * 2 * n - s
        out.append(c + 45 - ((c >> 8) & 15) - ((c >> 4) & 15) - (c & 15))
    return out


def ceiling_calls(pset):
    n, h, d, hp, a, k, m, _ = PARAMS[pset]
    return d * (max(steps_table(n)) + 1 + hp) + k * (a + 1) + 1


def prefix(family, role, n, seed, adrs):
    """Hash object primed with everything that precedes the message input of F / H / T."""
    if family == "shake":
        return hashlib.shake_256(seed + bytes(adrs.b))
    if role == "F" or n == 16:
        return hashlib.sha256(seed + bytes(64 - n) + adrs.compressed())
    return hashlib.sha512(seed + bytes(128 - n) + adrs.compressed())


def finish(family, h, n):
    return h.digest(n) if family == "shake" else h.digest()[:n]


def grind(family, n, seed, adrs, node, node_first, tries, salt, table, outer=None):
    """Best replacement for the sibling of `node` under the H call at `adrs`.

    Score is the WOTS+ step count of the resulting parent, or, when `outer`
    is given (FORS: (hash object primed up to the last root, )), of T(.. || parent).
    """
    base = prefix(family, "H", n, seed, adrs)
    if node_first:
        base.update(node)
    best, best_cand, best_out = -1, None, None
    pad = salt[: n - 8]
    for c in range(tries):
        cand = pad + c.to_bytes(8, "big")
        h = base.copy()
        h.update(cand if node_first else cand + node)
        out = finish(family, h, n)
        if outer is not None:
            o = outer.copy()
            o.update(out)
            out = finish(family, o, n)
        s = table[sum(out.translate(NIBBLE_SUM))]
        if s > best:
            best, best_cand, best_out = s, cand, out
    return best_cand, best_out, best


def build(job):
    family, pset, idx, pk, msg, sig, bits = job
    n, h, d, hp, a, k, m, sig_len = PARAMS[pset]
    tries, table = 1 << bits, steps_table(n)
    hs = Hasher(family, n, m)  # used for the parts that are not ground
    seed, root = pk[:n], pk[n:]
    length = 2 * n + 3
    sig = bytearray(sig)
    fors_len = k * (1 + a) * n
    sig_fors, ht_off = sig[n:n + fors_len], n + fors_len
    digest = hs.h_msg(bytes(sig[:n]), seed, root, b"\x00\x00" + msg)
    md_len, tree_len, leaf_len = math.ceil(k * a / 8), math.ceil((h - h // d) / 8), math.ceil(h / (8 * d))
    md = digest[:md_len]
    idx_tree = int.from_bytes(digest[md_len:md_len + tree_len], "big") % (1 << (h - h // d))
    idx_leaf = int.from_bytes(digest[md_len + tree_len:md_len + tree_len + leaf_len], "big") % (1 << (h // d))
    salt = hashlib.sha256(f"slh-worstcase {family} {pset} {idx}".encode()).digest()

    adrs = Adrs()
    adrs.tree(idx_tree)
    adrs.type_and_clear(FORS_TREE)
    adrs.keypair(idx_leaf)
    indices, roots = base_2b(md, a, k), b""
    pk_adrs = adrs.copy()
    pk_adrs.type_and_clear(FORS_ROOTS)
    pk_adrs.keypair(idx_leaf)
    per_layer = []
    for i in range(k):
        off = i * (1 + a) * n
        adrs.word2(0)
        adrs.word3((i << a) + indices[i])
        node = hs.thash("F", seed, adrs, bytes(sig_fors[off:off + n]))
        for j in range(a):
            adrs.word2(j + 1)
            even = (indices[i] >> j) % 2 == 0
            adrs.word3(adrs.get_word3() // 2 if even else (adrs.get_word3() - 1) // 2)
            if i == k - 1 and j == a - 1:
                outer = prefix(family, "T", n, seed, pk_adrs)
                outer.update(roots)
                cand, node, score = grind(family, n, seed, adrs, node, even, tries, salt, table, outer)
                pos = n + off + (1 + j) * n
                sig[pos:pos + n] = cand
                per_layer.append(score)
            else:
                auth = bytes(sig_fors[off + (1 + j) * n: off + (2 + j) * n])
                node = hs.thash("H", seed, adrs, node + auth if even else auth + node)
        roots += node
    # `node` is now the FORS public key (the last grind returned T(roots))

    adrs = Adrs()
    xmss_len = (hp + length) * n
    for layer in range(d):
        if layer > 0:
            idx_leaf = idx_tree % (1 << hp)
            idx_tree >>= hp
        adrs.layer(layer)
        adrs.tree(idx_tree)
        xoff = ht_off + layer * xmss_len
        wsig = bytes(sig[xoff:xoff + length * n])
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
        adrs.type_and_clear(TREE)
        adrs.word3(idx_leaf)
        for j in range(hp):
            adrs.word2(j + 1)
            even = (idx_leaf >> j) % 2 == 0
            adrs.word3(adrs.get_word3() // 2 if even else (adrs.get_word3() - 1) // 2)
            pos = xoff + length * n + j * n
            if j == hp - 1 and layer < d - 1:
                cand, node, score = grind(family, n, seed, adrs, node, even, tries, salt, table)
                sig[pos:pos + n] = cand
                per_layer.append(score)
            else:
                auth = bytes(sig[pos:pos + n])
                node = hs.thash("H", seed, adrs, node + auth if even else auth + node)
    sig = bytes(sig)
    predicted = sum(per_layer) + d * (1 + hp) + k * (a + 1) + 1 + hs.calls["H_msg"]
    ok, counted = verify(family, pset, pk, msg, sig)
    assert not ok, "ground signature verifies"
    calls = sum(counted.calls.values())
    assert calls == predicted, (family, pset, idx, calls, predicted)
    return family, pset, idx, pk, msg, sig, calls, per_layer, dict(counted.units), dict(counted.units_midstate), hs.calls["H_msg"]


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "../vectors"
    bits = int(sys.argv[2]) if len(sys.argv) > 2 else 22
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 5
    jobs = []
    for family in ("sha2", "shake"):
        for pset, p in PARAMS.items():
            vecs = load(f"{d}/slhdsa_{family}_{pset}_32.rsp", p[7])
            for i, (pk, msg, sig) in enumerate(vecs[:count]):
                jobs.append((family, pset, i, pk, msg, sig, bits))
    with ProcessPoolExecutor() as ex:
        done = list(ex.map(build, jobs))
    summary = []
    for family in ("sha2", "shake"):
        for pset, p in PARAMS.items():
            rows = [r for r in done if r[0] == family and r[1] == pset]
            name = f"SLH-DSA-{family.upper()}-{pset}"
            with open(f"{d}/slhdsa_{family}_{pset}_32_worst.rsp", "w") as f:
                f.write(f"# {name}, INVALID signatures built to maximise verification work, 2^{bits} candidates per layer\n")
                f.write("# generated by analysis/slh_worstcase.py from the first vectors of the valid set, see vectors/README.md\n")
                for _, _, i, pk, msg, sig, calls, _, _, _, _ in rows:
                    f.write(f"\ncount = {i}\nmlen = {len(msg)}\nhash_calls = {calls}\nmsg = {msg.hex().upper()}\npk = {pk.hex().upper()}\nsm = {(sig + msg).hex().upper()}\n")
            calls = sorted(r[6] for r in rows)
            keys = sorted(set().union(*[r[8] for r in rows]))
            summary.append({
                "scheme": name, "vectors": len(rows), "grind_bits_per_layer": bits,
                "hash_calls": {"min": calls[0], "median": calls[len(calls) // 2], "max": calls[-1]},
                "ceiling_hash_calls": ceiling_calls(pset) + rows[0][10],
                "steps_per_layer_max_possible": max(steps_table(p[0])),
                "steps_per_layer_reached": {"min": min(min(r[7]) for r in rows), "max": max(max(r[7]) for r in rows)},
                "compressions_max": {u: max(r[8].get(u, 0) for r in rows) for u in keys},
                "compressions_seed_block_cached_max": {u: max(r[9].get(u, 0) for r in rows) for u in keys},
            })
    json.dump({"what": "hash work per SLH-DSA verification of ground invalid signatures (vectors/*_worst.rsp)", "results": summary}, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
