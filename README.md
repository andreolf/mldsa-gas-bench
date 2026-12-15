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

Not measured: x86-64 (with and without SHA-NI), any arm64 server, a contract verifier's gas (published by others for SHA2-128s, about 760K to 880K, their figure), calldata cost, pre-hash variants, non-empty contexts, worst-case signatures.

## Reproduce

Needs Go, Rust and a C compiler.

```bash
./run.sh run1
```

It builds both benchmarks, checks every library against the vectors, and writes JSON to `results/` named by architecture and run label. A full run takes about two minutes.

## Author and disclosure

Francesco Andreoli ([@francescoswiss](https://x.com/francescoswiss)). I work at MetaMask (Consensys). This is my own measurement, not a company position.

The test vectors in `vectors/` are copied unchanged from ethereum/EIPs pull request #12883.
