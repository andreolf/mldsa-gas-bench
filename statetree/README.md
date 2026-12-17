# State-tree hash candidates on server CPUs

Thread: https://ethresear.ch/t/26397 (CruzMolina, SHA3-384 vs SHAKE256-384 vs TurboSHAKE256-384 vs SHA-384 for 48-byte state trees). The thread's timings are from one Apple M2 Pro with its own portable Keccak code. This folder repeats them on server CPUs and adds library implementations, to see which of the thread's speed rankings depend on the machine.

Measured 2026-12-17. Not measured: STARK proving cost, multi-threaded layers with libraries, GPUs, AVX-512 batched (multi-buffer) Keccak, RISC-V.

## What is run

1. The thread's benchmark, unmodified (`CruzMolina/state-tree-hash-bench`, `bench/`, commit 3e365e7). Output in `results/*-thread-run*.txt`. On x86-64 its SHA-2 columns are portable code even where the header says "HW": it only has hardware SHA-2 for arm64.
2. `src/main.rs`: the same one-shot hashes of 64, 72, 96, 104 and 112 bytes and of 1 MiB, each with several implementations in one process:
   - "thread portable": the thread's `keccak.rs` and `sha2.rs`, copied unchanged into `src/cruzmolina/`.
   - "keccak crate": RustCrypto `keccak` 0.2.4 permutation (24 or 12 rounds) under a minimal sponge in `main.rs`. It picks ARMv8 SHA-3 instructions, AVX-512 or AVX2 at run time.
   - "sha3 crate": RustCrypto `sha3` 0.12 (same permutation, the crate's own sponge).
   - "keccak-asm": `keccak-asm` 0.1.9 (assembly from OpenSSL's CRYPTOGAMS).
   - "sha2 crate": RustCrypto `sha2` 0.11 (SHA-NI, AVX2, ARMv8 SHA-2 and SHA-512 instructions at run time).
   A second build with `RUSTFLAGS='--cfg keccak_backend="soft"'` forces the `keccak` crate to portable code (`results/*-libs-soft-run*.json`).

Gate: every implementation of a function must return the same digest as the thread's code for all lengths 0 to 300 bytes and for 1 MiB, or the program stops. The thread's own binary checks the NIST and RFC 9861 test vectors.

Timing: 15 trials of 30,000 calls after a warm-up, one thread, median trial (the JSON also has the second fastest, which is what the thread reports). Two runs per machine; the tables use their mean. Between the two runs, every figure in the tables below agrees within 6% (most within 1%), except where noted.

## Machines

| Name | CPU | Hash instructions reported |
|---|---|---|
| M5 Max | Apple M5 Max, macOS | SHA-2, SHA-512, SHA-3 |
| Sapphire Rapids | Intel Xeon Platinum 8481C, Google Cloud c3-standard-4 | SHA-NI, AVX2, AVX-512; no SHA-512 instructions |
| EPYC 9B14 | AMD EPYC 9B14 (family 25, model 17), Google Cloud c3d-standard-4 | SHA-NI, AVX2, AVX-512; no SHA-512 instructions |
| Haswell | Intel Xeon 2.3 GHz (family 6, model 63), Google Cloud n1-standard-4 | AVX2 only |
| Axion | Arm Neoverse V2, Google Cloud c4a-standard-4 | SHA-2, SHA-512, SHA-3 |

Cloud machines are shared virtual CPUs (4 vCPUs, Debian 12, rustc 1.100.1). The M5 Max is a laptop.

## Result 1: one tree node, fastest implementation on each machine

Nanoseconds per hash. Keccak-256 and SHA-256 hash 64 bytes (two 32-byte children); the 48-byte candidates hash 104 bytes (two 48-byte children plus an 8-byte tag, the case the thread uses for the SHA3-384 cliff).

| Function (input) | M5 Max | Sapphire Rapids | EPYC 9B14 | Haswell | Axion |
|---|---:|---:|---:|---:|---:|
| Keccak-256 (64 B), today | 117 | 311 | 279 | 514 | 276 |
| SHA-256 (64 B), today | 31 | 105 | 81 | 797 | 65 |
| SHAKE256-384 (104 B) | 125 | 310 | 280 | 517 | 278 |
| TurboSHAKE256-384 (104 B) | 57 | 172 | 150 | 279 | 148 |
| SHA3-384 (104 B) | 241 | 575 | 538 | 997 | 539 |
| SHA-384 (104 B) | 52 | 249 | 242 | 380 | 132 |
| SHAKE256-384 / SHA-384 | 2.4x | 1.25x | 1.16x | 1.36x | 2.1x |
| SHA-384 / TurboSHAKE256-384 | 0.91x | 1.45x | 1.61x | 1.36x | 0.89x |
| SHA3-384 / SHAKE256-384 | 1.92x | 1.85x | 1.92x | 1.93x | 1.94x |

One Sapphire Rapids run of SHA-256 gave 122 ns; the other three (two default, two soft builds share the same SHA-2 code) gave 105 ns.

- The SHA3-384 cliff (two permutations instead of one once the input passes 103 bytes) is the same 1.85x to 1.94x on every machine. It is a permutation count, so it does not depend on the CPU.
- The thread says SHA-384 beats SHA3-384 by 2.1x to 4.2x on CPUs with SHA-512 instructions. Both Arm machines here have them and agree (SHA-384 is 2.1x to 2.4x faster than SHAKE256-384). None of the three x86-64 servers has them. There SHA-384 is only 1.16x to 1.36x faster than SHAKE256-384, and TurboSHAKE256-384 is 1.36x to 1.61x faster than SHA-384.
- SHAKE256-384 costs the same as today's Keccak-256 node on every machine (same permutation, one call each).

## Result 2: SHA-3 instructions make Keccak slower on the Arm server

SHAKE256-384, 104 bytes, `keccak` crate, ns per hash:

| | M5 Max | Sapphire Rapids | EPYC 9B14 | Haswell | Axion |
|---|---:|---:|---:|---:|---:|
| run-time selected back end | 125 | 310 | 280 | 517 | 537 |
| forced portable | 155 | 389 | 385 | 646 | 286 |
| thread's portable code | 165 | 397 | 372 | 665 | 278 |
| selected / portable | 0.81x | 0.80x | 0.73x | 0.80x | 1.88x |

On the Axion (Neoverse V2) the library picks the ARMv8 SHA-3 instructions and is 1.88x slower than portable code. `keccak-asm`, an independent assembly implementation, is also slower than portable code there (935 ns for SHA3-384 at 104 bytes against 539 ns); which code path it takes was not checked. On Apple silicon the same instructions are 1.2x faster than portable. The cause on Neoverse V2 was not profiled.

So a default library build is the fastest tested option on four of the five machines and about half speed on the fifth. Anything priced from an Arm server number should say which back end was used.

## Reproduce

```bash
cargo run --release > out.json                                   # library defaults
RUSTFLAGS='--cfg keccak_backend="soft"' cargo run --release --target-dir target-soft > out-soft.json
python3 summarise.py results arm64-darwin-m5max x86_64-linux-c3 x86_64-linux-c3d x86_64-linux-n1 arm64-linux-c4a
```
