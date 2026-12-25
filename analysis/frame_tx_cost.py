#!/usr/bin/env python3
"""Gas of a frame transaction carrying one proof, under EIP-8141.

Arithmetic only, from constants in the EIP texts (EIP-8141 master ab15ef2315,
2026-12-24). Prints the table in the README section
"What one proof costs under EIP-8141".

  standard side = FRAME_TX_INTRINSIC_COST + 16 * proof_bytes + charge
  floor side    = FRAME_TX_INTRINSIC_COST + rate * proof_bytes   (rate 64 or 48)
  gas           = max(standard, floor)
  proof frames  = MAX_VERIFY_GAS // (charge + 100)

The 100 is the warm access a proof frame pays to enter its verifier.
Sender frame, value transfer, per-frame cost, state gas and tip are left out.
"""

FRAME_TX_INTRINSIC_COST = 9_000
STANDARD_PER_PROOF_BYTE = 16
MAX_VERIFY_GAS = 100_000
ENTRY = 100

# name, proof bytes, verification charge, rate the EIP states (None: 64 by the formula)
ROWS = [
    ("secp256k1", 65, 3_000, 48),
    ("P-384", 282, 63_100, None),
    ("P-521", 370, 260_600, None),
    ("ML-DSA-44", 3_732, 10_000, None),          # charge not set; 10,000 assumed
    ("ML-DSA-65", 3_309 + 1_952, 17_000, None),  # EIP-8051 precompile price
    ("leanSPHINCS", 6_772, 23_500, 48),
    ("SLH-DSA-SHA2-128s", 7_856 + 32, 230_000, None),  # EIP-8538 precompile base
    ("SLH-DSA-SHAKE-256s", 29_856, 215_700, None),
    ("SLH-DSA-SHAKE-256f", 49_920, 447_500, None),
]


def gas(nbytes, charge, rate):
    standard = FRAME_TX_INTRINSIC_COST + STANDARD_PER_PROOF_BYTE * nbytes + charge
    floor = FRAME_TX_INTRINSIC_COST + rate * nbytes
    return max(standard, floor), "verification" if standard >= floor else "bytes"


def main():
    print("| Scheme | Proof bytes | Verification charge | Gas at 64 per proof byte "
          "| Gas at 48 | What sets the fee | Proof frames under `MAX_VERIFY_GAS` |")
    print("|---|---:|---:|---:|---:|---|---:|")
    for name, nbytes, charge, stated in ROWS:
        g64, _ = gas(nbytes, charge, 64)
        g48, by48 = gas(nbytes, charge, 48)
        by = by48 if stated == 48 else gas(nbytes, charge, 64)[1]
        c64 = "n/a" if stated == 48 else f"{g64:,}"
        frames = MAX_VERIFY_GAS // (charge + ENTRY)
        print(f"| {name} | {nbytes:,} | {charge:,} | {c64} | {g48:,} | {by} | {frames} |")


if __name__ == "__main__":
    main()
