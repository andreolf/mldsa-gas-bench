#!/usr/bin/env python3
"""leanXMSS vectors for the `leanxmss` harness mode.

  extract <LeanXmss.t.sol> <out.rsp>      the reference repo's Foundry vectors (accept and reject)
  slot <dir with xmss.py> <out.rsp> [n]   n (default 256) signatures by n different keys, made with the
                                          reference signer evm/xmss.py, one per key: a slot's attesters
                                          under EIP-8558. Each key is the specification's key pruned at
                                          b = 3 (leaf indices 0..7). Deterministic. Pure Python Keccak,
                                          so it takes minutes on all cores.

Reference: github.com/ethereum/lean-xmss-specs (MIT or Apache-2.0).
"""
import hashlib, os, re, sys
from multiprocessing import Pool

COMMIT = "94ad083f6ecf22098868c180d9776a14167f7229"


def extract(sol, out):
    src = open(sol).read()
    parts = re.split(r"\n    function (\w+)\(", src)
    rows = []
    for name, body in zip(parts[1::2], parts[2::2]):
        hexes = [bytes.fromhex(h) for h in re.findall(r'hex"([0-9a-fA-F]*)"', body)]
        i = 0
        while i + 2 < len(hexes) + 0 and i + 2 <= len(hexes) - 1:
            pk, m, sig = hexes[i:i + 3]
            if len(pk) == 40 and len(m) == 40 and len(sig) == 2264:
                if name == "pythonKey0_0" or "check(" in body:
                    rows.append((name.replace("test_python_", "").replace("pythonKey", "key"), "accept", pk, m, sig))
                elif "refused(" in body:
                    rows.append((name.replace("test_python_", ""), "reject", pk, m, sig))
                i += 3
            else:
                i += 1
    with open(out, "w") as f:
        f.write("# leanXMSS test vectors extracted from evm/test/LeanXmss.t.sol of github.com/ethereum/lean-xmss-specs at commit %s\n" % COMMIT)
        f.write("# (MIT or Apache-2.0). Fields: name, expect (accept or reject), pk, msg, sm (signature only).\n")
        for name, exp, pk, m, sig in rows:
            f.write("\nname = %s\nexpect = %s\npk = %s\nmsg = %s\nsm = %s\n" % (name, exp, pk.hex(), m.hex(), sig.hex()))
    print(len(rows), "vectors,", sum(r[1] == "accept" for r in rows), "accept")


def one(args):
    refdir, i = args
    sys.path.insert(0, refdir)
    import xmss
    seed = hashlib.sha256(b"leanxmss-bench-key-%d" % i).digest()
    m = hashlib.sha256(b"leanxmss-bench-msg-%d" % i).digest() + hashlib.sha256(b"leanxmss-bench-msg2-%d" % i).digest()[:8]
    e = seed[0] % 8
    pk, sk = xmss.keygen_range(seed, 0, 7)
    sig = xmss.sign(sk, e, m)
    assert xmss.verify(pk, m, sig)
    return i, pk, m, sig


def slot(refdir, out, n):
    with Pool(max(1, (os.cpu_count() or 2) - 2)) as p:
        rows = sorted(p.imap_unordered(one, [(refdir, i) for i in range(n)]))
    with open(out, "w") as f:
        f.write("# %d leanXMSS signatures by %d keys (one each), made with evm/xmss.py of github.com/ethereum/lean-xmss-specs at commit %s\n" % (n, n, COMMIT))
        f.write("# by analysis/leanxmss_vectors.py slot. Key i: seed sha256('leanxmss-bench-key-i'), pruned at b = 3; all verify with the reference verifier.\n")
        for i, pk, m, sig in rows:
            f.write("\nname = slot_%d\nexpect = accept\npk = %s\nmsg = %s\nsm = %s\n" % (i, pk.hex(), m.hex(), sig.hex()))
    print(len(rows), "signatures")


if __name__ == "__main__":
    if sys.argv[1] == "extract":
        extract(sys.argv[2], sys.argv[3])
    else:
        slot(sys.argv[2], sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 256)
