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
| RustCrypto ml-dsa 0.1.3 / slh-dsa 0.2.0 | ~7,000 | ~13,300 | ~20,300 | ~29,000 |
| fips204 0.5.1 / fips205 0.5.0 | ~9,100 | ~97,000 | ~145,000 | ~215,000 |
| circl v1.6.5 (Go) | ~9,400 | ~21,500 | ~39,600 | ~55,800 |
| Go `crypto/mldsa` (Go 1.27.4) | ~10,000 | | | |

- Verify time: ML-DSA-44 19 to 52 µs; SLH-DSA-SHA2-128s 67 µs (RustCrypto), 110 µs (circl), 500 µs (fips205).
- fips205 is 7 to 8 times slower than RustCrypto slh-dsa on this machine. Not investigated; a guess is that it does not use the CPU's SHA-2 instructions.
- SLH-DSA verification cost depends on the signature (the WOTS+ chain lengths), so 20 vectors give a typical cost, not a worst case.
- Run-to-run agreement within 4%. The laptop was under load (load average above 10).
- Not measured: x86-64, any arm64 server, the SHAKE and "f" parameter sets, pre-hash variants, messages longer than 32 bytes.
- Reproduce: `./rust/target/release/mldsabench vectors extra` and `./bench ../vectors` in `go/`.

## Reproduce

Needs Go, Rust and a C compiler.

```bash
./run.sh run1
```

It builds both benchmarks, checks every library against the vectors, and writes JSON to `results/` named by architecture and run label. A full run takes about two minutes.

## Author and disclosure

Francesco Andreoli ([@francescoswiss](https://x.com/francescoswiss)). I work at MetaMask (Consensys). This is my own measurement, not a company position.

The test vectors in `vectors/` are copied unchanged from ethereum/EIPs pull request #12883.
