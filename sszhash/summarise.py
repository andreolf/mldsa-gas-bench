#!/usr/bin/env python3
"""Mean of the two runs per machine, ns per node, and the largest run-to-run difference.
Usage: python3 summarise.py results <tag> [<tag> ...]"""
import json, sys, os
d = sys.argv[1]; tags = sys.argv[2:]
rows = {}; worst = 0.0
for t in tags:
    for kind in ("rust", "rust-soft", "go"):
        runs = []
        for r in (1, 2):
            f = os.path.join(d, f"{t}-{kind}-sszhash-run{r}.json")
            runs.append(json.load(open(f))["rows"])
        for a, b in zip(*runs):
            assert a["impl"] == b["impl"]
            worst_here = abs(a["ns_per_node"] - b["ns_per_node"]) / min(a["ns_per_node"], b["ns_per_node"])
            worst = max(worst, worst_here)
            name = a["impl"]
            if kind == "rust-soft":
                if not name.startswith(("RustCrypto shake", "keccak crate")):
                    continue
                name += " [forced portable]"
            key = (kind.split("-")[0], a["hash"], name.replace("avx2::x4 (4 nodes per call)", "SIMD").replace("neon::x2 (2 nodes per call)", "SIMD"))
            rows.setdefault(key, {})[t] = ((a["ns_per_node"] + b["ns_per_node"]) / 2, worst_here)
print("| Language | Hash | Implementation | " + " | ".join(tags) + " |")
print("|---|---|---|" + "---:|" * len(tags))
for (lang, h, name), v in rows.items():
    print(f"| {lang} | {h} | {name} | " + " | ".join(f"{v[t][0]:.0f}" + ("*" if v[t][1] > 0.10 else "") if t in v else "" for t in tags) + " |")
print(f"\nLargest difference between the two runs of any figure: {worst*100:.1f}% (* marks figures above 10%)")
