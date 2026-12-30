#!/usr/bin/env python3
"""Summarises results/*leanxmss-run*.json: per machine and Keccak back end, both runs side by side.
Usage: python3 analysis/leanxmss_table.py [results-dir]"""
import glob, json, os, re, sys

d = sys.argv[1] if len(sys.argv) > 1 else "results"
rows, bls = {}, {}
for f in sorted(glob.glob(os.path.join(d, "*leanxmss-run*.json"))):
    m = re.match(r"(.+?)-(go|rust-soft|rust)-leanxmss-run(\d)\.json", os.path.basename(f))
    machine, build, run = m.groups()
    j = json.load(open(f))
    med = lambda x: x["median"] if isinstance(x, dict) else x
    for r in j["results"]:
        k = (machine, build, r["keccak"])
        rows.setdefault(k, {})[run] = (med(r["verify_valid_ns"]), med(r["verify_rejected_full_work_ns"]),
                                       med(r["verify_rejected_at_digit_sum_ns"]), med(r["implied_gas_valid"]), med(r["ecrecover_ns"]))
    if "bls" in j and build == "rust":
        bls.setdefault(machine, {})[run] = (j["bls"]["verify_one_signature_ns"]["median"], j["bls"]["fast_aggregate_verify_256_keys_ns"]["median"])

print("machine | build | keccak | valid us (run1, run2) | spread | 1,024 sigs ms | reject full us | reject early ns | implied gas | ecrecover us")
for (machine, build, lib), runs in sorted(rows.items()):
    a = [runs[r] for r in sorted(runs)]
    v = [x[0] for x in a]
    spread = (max(v) - min(v)) / min(v) * 100
    print("%s | %s | %s | %s | %.1f%% | %s | %s | %s | %s | %s" % (
        machine, build, lib[:44], ", ".join("%.1f" % (x / 1e3) for x in v), spread,
        ", ".join("%.1f" % (x * 1024 / 1e6) for x in v), ", ".join("%.1f" % (x[1] / 1e3) for x in a),
        ", ".join("%.0f" % x[2] for x in a), ", ".join("%.0f" % x[3] for x in a), ", ".join("%.1f" % (x[4] / 1e3) for x in a)))
print()
print("machine | BLS verify one signature us (run1, run2) | BLS fast aggregate verify, 256 keys, us")
for machine, runs in sorted(bls.items()):
    a = [runs[r] for r in sorted(runs)]
    print("%s | %s | %s" % (machine, ", ".join("%.0f" % (x[0] / 1e3) for x in a), ", ".join("%.0f" % (x[1] / 1e3) for x in a)))
