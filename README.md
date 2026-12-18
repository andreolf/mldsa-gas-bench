# ML-DSA precompile gas benchmark (EIP-8051)

**Thread:** https://ethereum-magicians.org/t/25857 (EIP-8051: ML-DSA verification)
**Open question it answers:** the EIP sets 17,000 gas (ML-DSA-65) and 27,000 gas (ML-DSA-87) from the reference C code and says the values are "subject to benchmarking on client implementations". As of 2026-12-14 nobody in the thread has posted Go or Rust library timings.

## Method

Same method as the EIP: `implied gas = 3000 × t(ML-DSA verify) / t(ECRECOVER)` on the same machine.

- **Input:** the EIP's own 32-byte-message vectors (`vectors/`, 100 per parameter set).
- **What is timed for ML-DSA:** the full precompile job on raw bytes: decode the public key (including expanding the matrix A), decode the signature, verify with an empty context string. Nothing is cached between calls.
- **What is timed for ECRECOVER:** public key recovery plus keccak256 of the key, on 100 random signatures.
- **Correctness gate before timing:** every library must accept all 200 vectors and reject all 200 with one message bit flipped. The program aborts otherwise.
- **Statistic:** median ns/op of 15 rounds; each round runs all 100 vectors 10 times (20 for C ECRECOVER).

Libraries:

| Stack | ECRECOVER | ML-DSA |
|---|---|---|
| Go (geth) | go-ethereum `crypto/secp256k1` (cgo libsecp256k1); decred pure Go as the no-cgo fallback | cloudflare/circl v1.6.1, with and without assembly (`-tags purego`) |
| Rust (revm/reth) | `secp256k1` 0.33 (C libsecp256k1, revm's default); `k256` 0.13 as revm's fallback | RustCrypto `ml-dsa` 0.1.3, `fips204` 0.5.1, `libcrux-ml-dsa` 0.0.13 (SIMD and portable) |

## Results

Implied gas, anchored to C libsecp256k1 ECRECOVER on the same machine. Each cell is the range over the runs listed. Raw output is in `results/`.

| Library | x86-64 ML-DSA-65 | x86-64 ML-DSA-87 | Apple M5 Max ML-DSA-65 | Apple M5 Max ML-DSA-87 |
|---|---:|---:|---:|---:|
| libcrux-ml-dsa, SIMD (AVX2 / NEON) | 5,500–5,600 | 8,800–9,600 | 6,000–6,100 | 9,600–9,700 |
| libcrux-ml-dsa, portable | 9,900–10,400 | 16,300–17,700 | 8,100–8,200 | 13,200–13,900 |
| RustCrypto ml-dsa | 9,300–9,800 | 15,000–16,000 | 10,900–11,300 | 17,300–17,400 |
| fips204 | 11,800–12,500 | 19,600–20,500 | 14,900–15,000 | 23,800–24,300 |
| circl (Go), assembly | 6,800–7,100 | 11,200–11,600 | no arm64 assembly | no arm64 assembly |
| circl (Go), no assembly | 10,900–11,600 | 18,600–18,800 | **15,500–16,600** | **25,600–28,100** |
| **EIP-8051 proposed** | **17,000** | **27,000** | **17,000** | **27,000** |

Machines:

- **x86-64:** shared 2-vCPU cloud VM, Intel Xeon 2.1 GHz with AVX2/AVX-512, Linux, Go 1.24.7, Rust 1.97. Two runs. ECRECOVER (libsecp256k1) 45–50 µs. A shared VM is noisy, so treat these as ±10%.
- **arm64:** MacBook Pro (Mac17,7), Apple M5 Max, macOS 27.2.1, on AC power, Go 1.27.4, Rust 1.100.1 (Homebrew), 2026-12-14. Two runs of `run.sh`, plus a third run of the two Go binaries. ECRECOVER (libsecp256k1) 14.9–15.8 µs. Runs agree within 5% except circl ML-DSA-87, where the six measurements span 10%.

circl v1.6.1 has assembly for the ML-DSA polynomial arithmetic on amd64 only. On arm64 the default build and the `-tags purego` build gave the same timings (80–82 µs and 133–140 µs), so they share one row, with the range over all six measurements.

Reading:

1. **On x86-64 every configuration is under the proposed gas; on Apple Silicon the Go library is not clearly under it.** circl on the M5 Max comes out at about 16,000 for ML-DSA-65 (3–9% under 17,000) and about 27,000 for ML-DSA-87 (from 5% under to 4% over 27,000). The "one third above the upper bound" margin the EIP claims is there on the x86 machine (about 1.35× for the slowest library) and gone on this one for Go. The slowest Rust library (fips204) keeps about 1.1×.
2. The reason is the anchor, not ML-DSA. libsecp256k1 ECRECOVER is 3.1× faster on the M5 Max than on the Xeon VM (15 µs vs 47 µs), while the ML-DSA libraries without hand-written SIMD are only 2.1–2.5× faster. The ratio to ECRECOVER is a property of the machine as much as of the library.
3. The spread between libraries is about 2.2× on x86-64 and about 2.7× on arm64. The SIMD builds would be priced at roughly 3× their real cost on both.
4. Which ECRECOVER is the anchor matters more than the ML-DSA library. Pure-Go and pure-Rust ECRECOVER (decred, k256) are about 4× slower than libsecp256k1 on x86-64 and 5–6× slower on arm64, so anchoring to them gives implied gas of 1,100–5,000. That is not a safety problem, but any client-reported ratio has to say which ECRECOVER it used.

Not measured: in-client precompile calls (these are library-level timings), any machine other than these two, a non-shared x86 machine, other Go ML-DSA libraries, and inputs other than the EIP's 32-byte vectors.

**Difference between the x86 run and the arm64 run:** the x86 run compiled a verbatim copy of go-ethereum's `crypto/secp256k1` package (commit e75934e, 2026-12-14) because the build machine could not fetch the full module. The arm64 run imports the package from go-ethereum directly; `go mod tidy` resolved it to release v1.17.11 (see `go/go.mod`), not that commit. The toolchains also differ (Go 1.24.7 vs 1.27.4, Rust 1.97 vs 1.100.1). The benchmark code is otherwise identical.

## Still to do

- [x] Run `./run.sh run1` and `./run.sh run2` on Apple Silicon (done 2026-12-14, M5 Max).
- [ ] Optional: one more x86 machine that is not a shared VM, to tighten the ±10%.
- [ ] Optional: a second arm64 machine (a Graviton or Ampere server), to see whether the circl result is Apple-specific or holds for arm64 servers, which is what validators run.
- [ ] Optional: Foundry gas of the ZKNox Solidity verifier as the "no precompile" baseline. The EIP already states about 1.2M / 1.6M gas of execution, so this only confirms it.
- [x] Wrong-length question: checked 2026-12-14 (thread at 19 posts). Not settled. Posts #18 (siriusthemaster) and #19 (pipavlo82) both ask the authors whether a wrong-length input should fail or return 0. It does not touch this benchmark: all timed inputs have the exact lengths, and the length check in this harness is in our wrapper, not in the libraries, so the reply does not comment on it.
- Thread check 2026-12-14: nobody has posted gas timings. Post #15 says "independent gas benchmarking remain[s] outside this review" and #19 says "No cross-client or gas calibration claim" (both pipavlo82).

## Follow-up: paired timings (2026-12-14)

Asked for in the EIP-8051 thread (post #21). `./bench ../vectors paired` in `go/` times ECRECOVER (C libsecp256k1), 100 valid verifications and 100 tampered ones back to back in every round, 200 rounds, and keeps every round's timings. Tampered means one message bit flipped: full-length signature, fails at the final challenge comparison.

Apple M5 Max, two runs per build, implied gas vs libsecp256k1:

| Go library | ML-DSA-65, median | ML-DSA-87, median | Rounds over 27,000 |
|---|---|---|---|
| circl v1.6.1 | 15,600–15,800 | 26,000–26,300 | 22 and 8 of 200 |
| circl v1.6.5, default build (arm64 assembly) | ~15,300 | 25,400–25,600 | 10 and 9 of 200 |
| circl v1.6.5, `purego` | 15,800–15,900 | 26,200–26,300 | 16 and 24 of 200 |
| Go `crypto/mldsa` (Go 1.27.4), default build | ~15,500 | 24,700–24,800 | 4 and 12 of 200 |

- Tampered signatures cost within 1% of valid ones (slightly less).
- Go `crypto/mldsa` built with `-tags purego` is slower: about 18,400 / 30,100. No client ships that build.
- The machine was under load during these runs (load average 8 to 12). Medians of the two runs agree within 2%.
- The module now needs Go 1.27 (`crypto/mldsa`) and pins circl v1.6.5. The v1.6.1 files (`*circl161*`) came from the same code with the SLH-DSA lines removed and circl pinned to v1.6.1.
- Not measured: x86-64, any arm64 server, Rust libraries in paired mode.

### Alternating the order inside a round (2026-12-17)

Asked for in the EIP-8051 thread (post #26). `./bench ../vectors paired-alt` is the paired mode with one change: odd rounds time the tampered batch before the valid one. The output adds `per_round_order` and, per order, how many rounds had only the valid batch, only the tampered batch, both or neither above the EIP-8051 multiple of ECRECOVER.

arm64 server (Google Cloud `c4a-standard-4`, Google Axion, Neoverse V2, Debian 12, Go 1.27.4; ECRECOVER about 40.2 µs), two runs per build, 100 rounds per order per run:

| Go library | ML-DSA-65, median | ML-DSA-87, median | Highest single round, ML-DSA-87 | Rounds over 17,000 / 27,000 |
|---|---|---|---|---|
| circl v1.6.5, default build | ~9,300 | ~15,300 | 15,885 | 0 of 400 |
| circl v1.6.5, `purego` | ~9,600 | ~15,800 | 16,020 | 0 of 400 |
| Go `crypto/mldsa`, default build | ~12,000 | ~19,400 | 19,597 | 0 of 400 |
| Go `crypto/mldsa`, `purego` | ~12,050 | ~19,500 | 19,732 | 0 of 400 |

- On this machine the medians for valid and tampered inputs, in either order, are within 0.5% of each other, and no round comes near the limit, so there are no crossings to split by order.
- One run in the old fixed order on the same VM gave the same medians (`arm64-linux-c4a-go-paired-run1.json`).

Apple M5 Max, where rounds do cross 27,000, ML-DSA-87, two runs summed (200 rounds per order):

| Build | Order | Valid only | Tampered only | Both | Neither |
|---|---|---|---|---|---|
| circl v1.6.5, default | valid first | 8 | 11 | 5 | 176 |
| circl v1.6.5, default | tampered first | 11 | 5 | 9 | 175 |
| circl v1.6.5, `purego` | valid first | 7 | 8 | 3 | 182 |
| circl v1.6.5, `purego` | tampered first | 18 | 3 | 5 | 174 |
| Go `crypto/mldsa`, default | valid first | 2 | 6 | 1 | 191 |
| Go `crypto/mldsa`, default | tampered first | 8 | 3 | 2 | 187 |

- In all three builds the batch timed second (further from that round's ECRECOVER timing) crosses alone more often than the batch timed first: 62 rounds against 28 in total. The difference follows position in the round, not the input.
- Counted by input, valid-only crossings (54) outnumber tampered-only ones (36), so these runs give no sign that tampered signatures are the worse case.
- Medians for valid and tampered stay within 1% of each other in either order.
- Limits: the M5 Max is a laptop with other programs running (ECRECOVER moved between 16.1 and 17.6 µs across runs); the server is one shared 4-vCPU VM; two runs each.

## Extra schemes: ML-DSA-44 and SLH-DSA (2026-12-14)

For EIP-8355 (ML-DSA-44/65/87 at 6,500 / 9,000 / 13,500 base gas) and the SLH-DSA precompile drafts. Apple M5 Max only, two runs, implied gas vs libsecp256k1 ECRECOVER (about 15 µs), same method as above. Vectors are generated (see `vectors/README.md`).

| Library | ML-DSA-44 | SLH-DSA-SHA2-128s | SLH-DSA-SHA2-192s | SLH-DSA-SHA2-256s |
|---|---|---|---|---|
| libcrux-ml-dsa 0.0.13 (NEON) | ~3,700 | | | |
| libcrux-ml-dsa 0.0.13 (portable) | ~4,600 | | | |
| RustCrypto ml-dsa 0.1.3 / slh-dsa 0.2.0 | ~7,000 | ~13,300 (high; see the correction in the next section: 10,700–11,000) | ~20,300 | ~29,000 |
| fips204 0.5.1 / fips205 0.5.0 | ~9,100 | ~97,000 | ~145,000 | ~215,000 |
| circl v1.6.5 (Go) | ~9,400 | ~21,500 | ~39,600 | ~55,800 |
| Go `crypto/mldsa` (Go 1.27.4) | ~10,000 | | | |

- Verify time: ML-DSA-44 19 to 52 µs; SLH-DSA-SHA2-128s 67 µs (RustCrypto; 55 µs on re-measurement), 110 µs (circl), 500 µs (fips205).
- fips205 is 7 to 8 times slower than RustCrypto slh-dsa on this machine. Not investigated; a guess is that it does not use the CPU's SHA-2 instructions.
- SLH-DSA verification cost depends on the signature (the WOTS+ chain lengths), so 20 vectors give a typical cost, not a worst case.
- Run-to-run agreement within 4%. The laptop was under load (load average above 10).
- Not measured: x86-64, any arm64 server, the SHAKE and "f" parameter sets, pre-hash variants, messages longer than 32 bytes.
- Reproduce: `./rust/target/release/mldsabench vectors extra` and `./bench ../vectors` in `go/`.

## SLH-DSA, all twelve FIPS 205 parameter sets (2026-12-15)

Question: what would native SLH-DSA verification cost, by two pricing rules? (1) Time against ECRECOVER, as above. (2) The rule EIP-8141 uses for its leanSPHINCS verifier: count the hash compressions and charge each at the EVM's rate for that hash (25.5 gas per Keccak-f permutation there; here also 24 gas per 64-byte SHA-256 block, the SHA-256 precompile's 12 gas per word, and 48 per 128-byte SHA-512 block by the same word rate, which is my assumption since the EVM has no SHA-512).

Apple M5 Max only. Rust: two runs. circl: runs 2 to 4 (run 1 was 5 to 17% higher on several rows and is kept in `results/` but not used). ECRECOVER (C libsecp256k1) 15.2 to 15.5 µs.

| Parameter set | Signature bytes | Hash calls, median (min–max) | RustCrypto slh-dsa, time | RustCrypto slh-dsa, implied gas | circl v1.6.5, implied gas | fips205, implied gas | Per-hash rule gas |
|---|---|---|---|---|---|---|---|
| SHA2-128s | 7,856 | 2,130 (1,980–2,220) | 55 µs | 10,700–10,800 | 20,900–21,300 | ~97,100 | 52,800 to 103,800 |
| SHA2-128f | 17,088 | 6,173 (5,933–6,278) | 158 µs | 30,900–31,100 | 61,300–63,200 | 280,000–282,000 | 153,200 to 301,200 |
| SHA2-192s | 16,224 | 3,073 (2,893–3,193) | 103 µs | 20,100–20,300 | 38,000–39,400 | 144,000–145,000 | 84,400 to 165,600 |
| SHA2-192f | 35,664 | 8,923 (8,803–9,328) | 273 µs | 53,400–53,700 | 99,900–102,000 | 415,000–422,000 | 232,500 to 455,100 |
| SHA2-256s | 29,792 | 4,470 (4,245–4,770) | 146 µs | 28,400–28,800 | 54,500–55,300 | 217,000–218,000 | 123,300 to 239,700 |
| SHA2-256f | 49,856 | 8,973 (8,718–9,378) | 291 µs | 57,000–57,300 | 101,000–102,000 | 429,000–470,000 | 239,400 to 464,400 |
| SHAKE-128s | 7,856 | 2,159 (2,009–2,234) | 290 µs | 55,000–58,800 | 106,000–109,000 | 127,000–131,000 | ~55,800 |
| SHAKE-128f | 17,088 | 6,201 (5,886–6,381) | 808 µs | 156,000–161,000 | 309,000–311,000 | 366,000–372,000 | ~160,500 |
| SHAKE-192s | 16,224 | 3,102 (2,982–3,237) | 416 µs | 79,400–83,900 | 153,000–155,000 | 187,000–188,000 | ~80,800 |
| SHAKE-192f | 35,664 | 9,057 (8,742–9,252) | 1210 µs | 232,000–243,000 | 451,000–468,000 | 537,000–541,000 | ~236,200 |
| SHAKE-256s | 29,792 | 4,469 (4,244–4,604) | 593 µs | 115,000–117,000 | 218,000–227,000 | ~272,000 | ~117,400 |
| SHAKE-256f | 49,856 | 8,912 (8,672–9,287) | 1203 µs | 230,000–242,000 | 438,000–452,000 | 542,000–572,000 | ~234,400 |

Hash counts come from `analysis/slh_hash_count.py`, a plain FIPS 205 verifier that first accepts every vector and rejects tampered ones, then counts. The two figures in the last column for SHA2 sets are with and without caching the fixed first block (the padded `PK.seed`), which every fast implementation caches.

Readings:

- With SHA-2 instructions in the CPU, SLH-DSA-SHA2 verification is cheap in time: about 10,800 implied gas for 128s, 20,200 for 192s, 28,600 for 256s with the fastest library. For comparison, EIP-8141 charges its leanSPHINCS verifier 21,200.
- The SHAKE sets cost 4 to 5 times more than the SHA2 sets on this machine (Keccak has no comparable hardware help in these libraries).
- The two pricing rules agree for Keccak and disagree for SHA-2. For the SHAKE sets, 25.5 gas per permutation lands within 5% of the time-based figure for RustCrypto. For the SHA2 sets, the SHA-256 word rate gives 4 to 10 times the time-based figure.
- Library choice moves the SHA2 result by 2 times (circl) to 7 to 9 times (fips205, which appears not to use the SHA-2 instructions; not investigated).
- The "f" sets cost 2 to 3 times the "s" sets to verify and have signatures 1.7 to 2.2 times as large.
- Verification cost varies by signature: hash calls span about ±7% around the median over these vectors. A precompile price has to cover the maximum, which these 10 to 20 vectors per set do not establish.
- One Keccak-f permutation through go-ethereum's `Keccak256` took 231 to 258 ns here, which would put 830 permutations (the leanSPHINCS verifier's work per EIP-8141) at 37,000 to 41,000 implied gas by the time rule; RustCrypto's SHAKE rate (about 128 ns per permutation including overhead) would put it near 21,000. This is a proxy from permutation counts, not a leanSPHINCS implementation.

Correction: the SLH-DSA-SHA2-128s figure for RustCrypto in the section above (~13,300, 14 December) was high. Five measurements on 15 December give 10,700 to 11,000. The 192s and 256s figures reproduce.

Not measured here (x86-64 is in the next section): any arm64 server, a contract verifier's gas (published by others for SHA2-128s, about 760K to 880K, their figure), calldata cost, pre-hash variants, non-empty contexts, worst-case signatures.

## x86-64 runs on two cloud machines (2026-12-15)

Two Google Cloud VMs, 4 vCPUs each, Debian 12, Go 1.27.4, Rust 1.100.1, this repo at commit c00e4ff, everything run twice:

- "Sapphire Rapids": c3-standard-4, Intel Xeon Platinum 8481C, has SHA-NI. ECRECOVER (C libsecp256k1) about 38 µs.
- "Skylake": n1-standard-4, Intel Xeon 2.0 GHz (Skylake), AVX2 and AVX-512 but no SHA-NI. ECRECOVER about 54 µs.

SLH-DSA, fastest library (RustCrypto slh-dsa 0.2.0), with the M5 Max for comparison:

| Parameter set | M5 Max: time, implied gas | Sapphire Rapids (SHA-NI): time, implied gas | Skylake (no SHA-NI): time, implied gas |
|---|---|---|---|
| SHA2-128s | 55 µs, 10,700–10,800 | 190 µs, 14,900–15,000 | 936 µs, 52,000–52,300 |
| SHA2-128f | 158 µs, 30,900–31,100 | 547 µs, ~43,100 | 2736 µs, 152,000–153,000 |
| SHA2-192s | 103 µs, 20,100–20,300 | 353 µs, ~27,800 | 1357 µs, 75,500–75,800 |
| SHA2-192f | 273 µs, 53,400–53,700 | 918 µs, 72,000–72,600 | 3960 µs, ~221,000 |
| SHA2-256s | 146 µs, 28,400–28,800 | 511 µs, 39,700–40,800 | 2014 µs, ~112,000 |
| SHA2-256f | 291 µs, 57,000–57,300 | 967 µs, ~76,200 | 4067 µs, 226,000–227,000 |
| SHAKE-128s | 290 µs, 55,000–58,800 | 763 µs, ~60,100 | 829 µs, 46,100–46,300 |
| SHAKE-128f | 808 µs, 156,000–161,000 | 2241 µs, 174,000–179,000 | 2413 µs, 134,000–135,000 |
| SHAKE-192s | 416 µs, 79,400–83,900 | 1125 µs, 88,400–88,900 | 1218 µs, 67,600–68,200 |
| SHAKE-192f | 1210 µs, 232,000–243,000 | 3252 µs, 255,000–257,000 | 3557 µs, 197,000–199,000 |
| SHAKE-256s | 593 µs, 115,000–117,000 | 1648 µs, 129,000–131,000 | 1784 µs, 98,400–100,000 |
| SHAKE-256f | 1203 µs, 230,000–242,000 | 3254 µs, 256,000–257,000 | 4343 µs, runs disagree (280,000 / 204,000) |

ML-DSA, implied gas (EIP-8051: 17,000 / 27,000; EIP-8355: 6,500 / 9,000 / 13,500):

| Library | ML-DSA-44: SPR, Skylake | ML-DSA-65: SPR, Skylake | ML-DSA-87: SPR, Skylake |
|---|---|---|---|
| libcrux-ml-dsa (AVX2) | ~3,600, ~3,300 | ~6,100, ~5,500 | 10,000–10,100, ~8,900 |
| libcrux-ml-dsa (portable) | ~6,600, 6,300–6,400 | ~11,200, ~10,900 | 18,100–18,200, 17,800–17,900 |
| RustCrypto ml-dsa | ~6,700, ~6,800 | ~10,300, 10,500–10,600 | ~16,300, ~16,300 |
| fips204 | 8,200–8,300, ~9,100 | ~13,000, ~14,700 | ~21,400, ~24,200 |
| circl v1.6.5 (assembly) | 4,600–4,700, 3,000–3,300 | ~7,700, ~5,100 (paired) | ~12,500, 8,100–8,200 (paired) |
| Go `crypto/mldsa` (1.27.4) | 8,900–9,100, 8,700–9,500 | 14,300–14,400, ~14,200 (paired) | ~23,200, 22,700–23,000 (paired) |

Readings:

- SLH-DSA-SHA2 pricing depends on SHA-2 instructions in the CPU. 128s is about 10,800 implied gas on the M5 Max, about 14,900 on Sapphire Rapids and about 52,200 on Skylake without SHA-NI: a 5 times spread across three machines.
- Without SHA-NI the SHAKE sets are no longer the expensive ones: on Skylake SHAKE-128s (about 46,200) is cheaper than SHA2-128s.
- One Keccak-f permutation through go-ethereum's `Keccak256` took 407 ns on Sapphire Rapids and 623 ns on Skylake, which puts 830 permutations at 24,000 to 26,000 implied gas on both, against the 21,200 EIP-8141 charges. Same proxy caveat as above.
- ML-DSA: 17,000 / 27,000 hold on both machines for every library; the slowest (fips204 on Skylake, Go `crypto/mldsa`) leave about 1.1 to 1.2 times headroom on ML-DSA-87. Against EIP-8355, libcrux with AVX2 and circl with assembly are under on both machines; the Go standard library is at about 1.4 (ML-DSA-44) to 1.7 times (ML-DSA-87).
- In paired mode no round exceeded 17,000 / 27,000 on either machine (0 of 200, four library and scheme pairs, two runs).
- The hash-work counts are identical on all three machines, as they must be.

Not usable: RustCrypto SLH-DSA-SHAKE-256f on Skylake (the two runs differ by 37%). The Skylake Go figures outside paired mode differ by about 10% between runs because the ECRECOVER anchor moved (59 to 65 µs); the paired figures are the ones to use there.

Not measured: AMD, any arm64 server, more than one VM per type, bare metal.

## Reproduce

Needs Go, Rust and a C compiler.

```bash
./run.sh run1
```

It builds both benchmarks, checks every library against the vectors, and writes JSON to `results/` named by architecture and run label. A full run takes about two minutes.

## Author and disclosure

Francesco Andreoli ([@francescoswiss](https://x.com/francescoswiss)). I work at MetaMask (Consensys). This is my own measurement, not a company position.

The test vectors in `vectors/` are copied unchanged from ethereum/EIPs pull request #12883.

## SLH-DSA worst case: invalid signatures built to maximise work (2026-12-15)

The SLH-DSA figures above are medians over valid signatures. Verification cost
varies with the WOTS+ chain lengths, and a verifier only compares against the
public key root at the very end, so an invalid signature can be built to cost
more than any honest one. bernalli gave the bound in
[the discussion](https://ethresear.ch/t/26443/2): at most 510 / 750 / 990 chain
steps per layer for n = 16 / 24 / 32, against about half that on random input.

`analysis/slh_worstcase.py` builds such signatures. Starting from a valid
vector it replaces one n-byte node per layer (the top authentication node of
the last FORS tree and of every XMSS tree but the last), each chosen as the
best of 2^24 candidates. That is 2^24 hash calls of offline work per layer.
The output is in `vectors/*_worst.rsp`, five per parameter set. Every one is
rejected by RustCrypto slh-dsa, fips205 and the counting verifier, and the
counted hash calls equal the predicted number.

`mldsabench <vectors> slh-worst` times them next to the valid vectors they were
built from. Gas is 3000 x t / t(ECRECOVER) on the same machine, RustCrypto
slh-dsa 0.2.0, with the ratio to the valid vectors in brackets:

| Set | Hash calls, valid median | Built worst case | Ceiling | Apple M5 Max | Sapphire Rapids (SHA-NI) | Skylake (no SHA-NI) |
|---|---|---|---|---|---|---|
| SHA2-128s | 2,130 | 3,090 (1.45x) | 3,825 (1.80x) | ~15,500 (1.46x) | ~21,600 (1.44x) | ~75,000 (1.45x) |
| SHA2-128f | 6,173 | 9,233 (1.50x) | 11,543 (1.87x) | ~47,000 (1.50x) | ~64,200 (1.48x) | ~223,000 (1.48x) |
| SHA2-192s | 3,073 | 4,273 (1.39x) | 5,578 (1.82x) | ~26,500 (1.29x) | ~36,400 (1.31x) | ~102,000 (1.39x) |
| SHA2-192f | 8,923 | 12,808 (1.44x) | 16,888 (1.89x) | ~73,800 (1.37x) | ~98,900 (1.39x) | ~306,000 (1.41x) |
| SHA2-256s | 4,470 | 6,015 (1.35x) | 8,325 (1.86x) | ~36,900 (1.30x) | ~51,400 (1.28x) | ~146,000 (1.35x) |
| SHA2-256f | 8,973 | 12,348 (1.38x) | 17,268 (1.92x) | ~72,000 (1.32x) | ~99,500 (1.32x) | ~305,000 (1.38x) |
| SHAKE-128s | 2,159 | 3,089 (1.43x) | 3,824 (1.77x) | ~76,300 (1.46x) | ~86,700 (1.46x) | ~65,900 (1.46x) |
| SHAKE-128f | 6,201 | 9,246 (1.49x) | 11,541 (1.86x) | ~235,000 (1.48x) | ~258,000 (1.48x) | ~197,000 (1.47x) |
| SHAKE-192s | 3,102 | 4,257 (1.37x) | 5,577 (1.80x) | ~110,000 (1.37x) | ~121,000 (1.35x) | ~91,600 (1.35x) |
| SHAKE-192f | 9,057 | 12,732 (1.41x) | 16,887 (1.86x) | ~321,000 (1.39x) | ~360,000 (1.40x) | ~281,000 (1.43x) |
| SHAKE-256s | 4,469 | 5,999 (1.34x) | 8,324 (1.86x) | ~152,000 (1.33x) | ~170,000 (1.34x) | ~129,000 (1.33x) |
| SHAKE-256f | 8,912 | 12,362 (1.39x) | 17,267 (1.94x) | ~311,000 (1.38x) | ~350,000 (1.38x) | ~266,000 (1.38x) |

Readings:

- With 2^24 work per layer an attacker reaches 1.34 to 1.50 times the median
  hash calls. The rest of the way to the ceiling needs exponentially more work.
- Time follows hash calls closely for the 128 sets and for all SHAKE sets, so
  scaling a median by the ceiling ratio is a fair upper bound there. For
  SHA2-128s that gives about 19,000 / 27,000 / 93,000 gas on the three machines.
- For SHA2-192 and SHA2-256 on CPUs with SHA-2 instructions, time grows less
  than calls (1.29 to 1.31 against 1.39 for 192s). The extra calls are all F,
  which is SHA-256 in those sets, while H and T use SHA-512. Scaling by call
  count overstates their worst case on those machines.

Limits: the ceiling itself is not measured, only extrapolated. Five signatures
per set. Machines as in the section above (Sapphire Rapids and Skylake are
4-vCPU cloud VMs, run from a copy of this tree, Rust 1.100.1). Two runs per
machine agree within 2% on x86, apart from SHAKE-192f on Skylake (6%). On the
M5 Max three runs were needed: SHAKE-128f and SHAKE-192s differed by 10 to 15%
in run 2, so the table uses the median of three and all three files are kept.
RustCrypto slh-dsa only in the table; fips205 is in the result files.

Correction to a figure posted in the discussion: the ceiling for SHA2-128f is
11,543 hash calls, not 11,542 (its message hash takes three calls, not two).

## leanSPHINCS verification with different Keccak libraries (2026-12-17)

Question: what does native leanSPHINCS verification cost against ECRECOVER, and how much does the Keccak-256 implementation matter? leanSPHINCS is the hash-based scheme EIP-8141 verifies natively; the comparison thread is https://ethereum-magicians.org/t/30776.

- Scheme: parameter set `leanSPHINCS:160-v1` (FORS k=17, a=10; hypertree 20+5+5; WOTS+C v=40, w=16, T=375; 6,772-byte signature), from github.com/ethereum/lean-sphincs at commit d06a1ad. That repo has a Lean specification, a Python signer and an EVM verifier, and no native code.
- Verifier: written here from the Python reference, once in Rust (`rust/src/leansphincs.rs`) and once in Go (`go/leansphincs.go`), each generic over the Keccak-256 implementation. Not reviewed; for timing only.
- Vectors: the 37 in the reference repo's Foundry tests, extracted to `vectors/leansphincs_160.rsp` (10 valid, 27 invalid). Every back end must give the expected result on all 37 before anything is timed.
- Work per verification: 900 Keccak-256 calls, 920 Keccak-f permutations, the same for every valid signature (the WOTS+C digit sum is fixed, so chain lengths do not vary). 21 of the invalid vectors are rejected only at the final root comparison, after the same 900 calls; the other 6 fail a digit-sum check after 190, 422 or 654 calls.
- Timing: paired. Each of 30 rounds times ECRECOVER (C libsecp256k1) and then the verifier; the figure is the median of the per-round ratios times 3000. Two runs per machine.

Implied gas, median of the two runs:

| Keccak-256 implementation | Apple M5 Max | Sapphire Rapids | Haswell | Axion (Neoverse V2) |
|---|---|---|---|---|
| keccak-asm 0.1.9 (Rust, cryptogams assembly) | ~21,800 | ~24,500 | ~26,500 | ~36,300 |
| RustCrypto sha3 0.12 | ~23,500 | ~23,900 | ~26,600 | ~42,800 |
| tiny-keccak 2 (Rust) | ~30,100 | ~29,900 | ~34,400 | ~23,800 |
| go-ethereum `crypto.NewKeccakState` (v1.17.11) | ~41,700 | ~29,400 | ~29,700 | ~25,100 |
| golang.org/x/crypto/sha3 legacy Keccak | ~41,300 | ~29,000 | ~33,600 | ~25,300 |
| Best on the machine: verify time, ns per permutation | (laptop under load) | 303 µs, 330 | 480 µs, 521 | 283 µs, 308 |

Machines: the M5 Max as above; Google Cloud VMs with 4 vCPUs, Debian 12, Go 1.27.4, Rust 1.100.1: c3-standard-4 (Xeon Platinum 8481C), n1-standard-4 (Intel Xeon 2.3 GHz, family 6 model 63, Haswell: AVX2, no AVX-512, no SHA-NI), c4a-standard-4 (Google Axion). ECRECOVER: about 38 µs, 54 µs and 36 µs on the three servers in the Rust harness (41, 62 and 40 µs through cgo in the Go harness; each stack is compared with its own ECRECOVER).

Readings:

- By the rule EIP-8141 uses (25.5 gas per Keccak-f permutation), 920 permutations come to 23,460. The published EIP text still describes an earlier parameter set (829 permutations, 21,200 gas).
- The fastest library on each machine lands at 21,800 to 26,500, so the per-permutation rule is about right for a client that uses the best Keccak for its CPU, and up to 13% low on Haswell.
- No library is fastest everywhere. The two Rust libraries that win on the M5 Max and on x86 are the slowest on Axion, by 1.5 to 1.8 times. RustCrypto sha3 uses the ARMv8 SHA-3 instructions when the CPU reports them (its `keccak` 0.2.3 back end; both the M5 Max and Axion report them), which is the likely reason; I did not profile it, and did not look into keccak-asm.
- go-ethereum's Keccak comes out at 1.07 (Axion) to 1.78 (M5 Max) times the rule.
- Run-to-run agreement: within 1% on the servers, within 5% on the M5 Max, whose ECRECOVER took 26 to 30 µs during these runs because the laptop was busy (about 15 µs when idle). The ratios still agree with three unpaired runs made earlier.
- A rejected signature costs the same as a valid one, or less. There is no input that costs more than 900 calls.

Not measured: in-client code paths, AMD, bare metal, more than one VM per type, the pruned and unpruned key profiles separately (verification does not distinguish them), other parameter proposals in the thread (by counting calls in the reference code, an 18th FORS tree adds 11 calls and a 16+6+6 hypertree leaves the count unchanged; not timed).

Reproduce: `./rust/target/release/mldsabench vectors leansphincs` and, in `go/`, `./bench ../vectors leansphincs`.

## One Keccak-f[1600] permutation against ECRECOVER (2026-12-17)

For the proposed `KECCAKF1600` opcode (ethereum/EIPs pull request 12961), which charges 60 gas for one permutation over a 200-byte memory buffer. `mldsabench <vectors> keccakf` (Rust) and `bench <vectors> keccakf` (Go) time the permutation and C libsecp256k1 ECRECOVER back to back in each of 30 rounds (20,000 permutations and 500 recoveries per round) and report the median of the per-round ratios times 3,000.

- "opcode" rows do the opcode's work: read 200 bytes as 25 little-endian lanes, permute, write back.
- "one-block hash" rows are a Keccak-256 of 135 bytes through a library that does not export the bare permutation (one permutation plus the sponge), so they are slightly high for the opcode.
- Gates: Keccak-f of the zero state, Keccak-256 of the empty string through the bare permutation, and agreement of the implementations on 1,000 chained inputs.

Implied gas for one permutation, mean of two runs (ECRECOVER 36 to 60 µs on these machines):

| Implementation | Sapphire Rapids | EPYC 9B14 | Haswell | Axion |
|---|---:|---:|---:|---:|
| RustCrypto `keccak` 0.2, run-time back end (opcode) | 22.7 | 20.6 | 27.1 | 44.0 |
| RustCrypto `keccak` 0.2, forced portable (opcode) | 29.9 | 28.1 | 35.2 | 23.3 |
| tiny-keccak 2 (opcode) | 29.9 | 27.7 | 35.3 | 23.1 |
| keccak-asm 0.1.9 (one-block hash) | 26.0 | 23.1 | 28.0 | 39.9 |
| RustCrypto `sha3` 0.12 (one-block hash) | 23.7 | 21.3 | 27.7 | 45.4 |
| go-ethereum `NewKeccakState` (one-block hash) | 28.3 | 26.0 | 28.7 | 24.1 |
| golang.org/x/crypto `NewLegacyKeccak256` (one-block hash) | 29.3 | 24.7 | 33.1 | 24.1 |
| go-ethereum, `purego` build (one-block hash) | 29.8 | 26.2 | 34.0 | 24.6 |

The two runs agree within 3% for the Rust rows and within 8% for the Go rows. Machines as in `statetree/README.md` (4-vCPU Google Cloud instances).

Readings:

- Every implementation on every server is under 60. The fastest per machine is 20.6 to 27.1; the slowest tested configuration is on the Axion, where RustCrypto `keccak` picks the ARMv8 SHA-3 instructions at run time: 44.0 for the permutation (45.4 for a one-block hash through `sha3`), against 23.3 with portable code.
- `KECCAK256` today costs 36 gas for an input of up to 32 bytes and 60 gas for 135 bytes, one permutation in both cases. By the ECRECOVER anchor the permutation itself is 23 to 35 gas with portable code.
- Apple M5 Max: the files are in `results/` (about 18 with SHA-3 instructions, 26 portable, 39 for the Go hashers), but the machine was under heavy unrelated load during these runs (ECRECOVER 45 µs instead of the usual 15 µs), and the ratio moved with the load. Treat them as indicative; they are not in the table.

Not measured: interpreter overhead and memory expansion in a client, zkVM proving cost (the proposal asks for both), a batched or multi-permutation call.
