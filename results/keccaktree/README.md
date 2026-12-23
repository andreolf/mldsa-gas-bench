# keccaktree against hashtree, one layer of 1,024 nodes (2026-12-23)

A reproduction of the run etan-status posted in the EIP-8526 thread (https://ethereum-magicians.org/t/30554/5). His program `layer.c` is in that post and is not copied here; the copy used has SHA-256 `fccdfea298c6215cc2dc3ae63df67533924c7f188fc08e3522c7f664f40aa22c` after HTML unescaping. It was run unmodified.

- hashtree: github.com/OffchainLabs/hashtree at `955675d9b6d1c43312969eb9ffbebb8e48acedb5`
- keccaktree: github.com/pk910/keccaktree at `6ae495d1cf826ed82ab407a47b44b2918923b121`
- `pick.sh <dir>` expects `hashtree/`, `keccaktree/` and `layer.c` in `<dir>`. It builds both libraries, times every kernel the CPU can run (lines starting `S` and `K`), picks the fastest of each for one node per call and for all nodes in one call (`PICK`), then runs `layer.c` with those four.
- Machines: Apple M5 Max (Apple clang 21.0.0), and Google Cloud 4-vCPU instances with Debian 12 and clang 14.0.6: Xeon 8481C (Sapphire Rapids), EPYC 9B14, Haswell, Axion (Neoverse V2). Six runs each; the M5 Max file holds the six final runs only.

| CPU | SHAKE256/320 over SHA-256, one node per call | all in one call | SHA-256 ns per node, batched | SHAKE256/320 ns per node, batched | kernels: SHA-256, SHAKE256/320 (one per call / batched) |
|---|---:|---:|---:|---:|---|
| Apple M5 Max | 3.9x | 1.33x | 30 | 40 | sha_x1, sha3_x2 / sha_x1, sha3_x3r |
| Sapphire Rapids | 3.7x | 1.56x | 32 | 50 | shani_x2, avx512vl_x4 / avx512_x16, avx512_x8 |
| EPYC 9B14 | 5.0x | 1.46x | 33 | 48 | shani_x2, x86_x1 / avx512_x16, avx512_x9d |
| Haswell | 0.87x | 1.50x | 98 | 147 | sse_x1, avx2_x4 / avx2_x8, avx2_x4 |
| Axion | 4.3x | 2.55x | 46 | 118 | sha_x1, scalar_x1 / sha_x1, sha3_x3 |

The six runs of each machine agree within 3%. Not measured: keccaktree's Go bindings, trees larger than the cache, multi-threading.
