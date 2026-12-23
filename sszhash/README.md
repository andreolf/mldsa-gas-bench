# One SSZ Merkle node: SHA-256 against SHAKE256/320 (EIP-8526)

EIP-8526 defines SSZ Merkleization with SHAKE256/320: a parent node is `SHAKE256(left + right)` truncated to 40 bytes, over two 40-byte children, instead of SHA-256 over two 32-byte children. Its text says a node is slower with SHAKE256/320 than with SHA-256 on processors with SHA-256 instructions, and that "implementations can narrow the gap by hashing multiple nodes per call". It gives no numbers. This folder measures both statements.

Measured 2026-12-20. Not measured: an 8-way AVX-512 Keccak (libcrux only has 4-way AVX2 and 2-way NEON), a whole tree larger than the cache, multi-threading, Java, Nim and other client languages, proving cost.

## What is run

One layer of 1,024 parent nodes, random children, single thread.

- SHA-256, 64 bytes to 32: RustCrypto `sha2` 0.11.3 one node per call; `hashtree-rs` 0.2.6 (OffchainLabs hashtree, assembly, several nodes per call). In Go: `crypto/sha256`; `prysmaticlabs/gohashtree` v0.0.5-beta.
- SHAKE256/320, 80 bytes to 40, one node per call: RustCrypto `shake` 0.1.0; the `keccak` 0.2.4 permutation under a one-block sponge written here; `tiny-keccak` 2.0.2; `libcrux-sha3` 0.0.13 portable. A second build forces the `keccak` crate to portable code (`RUSTFLAGS='--cfg keccak_backend="soft"'`). In Go 1.27.4: `crypto/sha3` and `golang.org/x/crypto/sha3`.
- SHAKE256/320, several nodes per call: `libcrux-sha3` `avx2::x4` on x86-64 (four nodes) and `neon::x2` on arm64 (two nodes, written with the ARMv8 SHA-3 instructions).

Gate: every SHAKE256/320 implementation must reproduce five node hashes from EIP-8526's test cases (the three nodes of vector `b`, `bytes(range(80))` and `bytes(80)`; the Go mode checks the last two), and all implementations of a hash must agree on the timed layer, or the program stops.

Timing: 31 rounds after 3 warm-ups; each round times every implementation once, back to back, 20 passes over the layer. Figures are the median round, in nanoseconds per node, mean of two runs. The two runs agree within 3.2% for every figure.

Machines are the ones used elsewhere in this repository: Apple M5 Max (laptop), and Google Cloud 4-vCPU instances with Intel Sapphire Rapids (Xeon 8481C), AMD EPYC 9B14, Intel Haswell (family 6 model 63, no SHA instructions) and Google Axion (Arm Neoverse V2). Debian 12, rustc 1.100.1, Go 1.27.4.

## Result

Nanoseconds per node.

| | M5 Max | Sapphire Rapids | EPYC 9B14 | Haswell | Axion |
|---|---:|---:|---:|---:|---:|
| **SHA-256, one node per call** (`sha2`) | 30 | 111 | 98 | 762 | 77 |
| SHA-256, one node per call (Go `crypto/sha256`) | 42 | 143 | 127 | 516 | 101 |
| **SHA-256, several per call** (hashtree) | 30 | 64 | 34 | 98 | 46 |
| SHA-256, several per call (gohashtree) | 30 | 64 | 34 | 98 | 46 |
| **SHAKE256/320, one per call**, fastest Rust library in a default build | 113 | 276 | 264 | 492 | 280 |
| SHAKE256/320, one per call, `shake` crate default build | 114 | 330 | 289 | 518 | 537 |
| SHAKE256/320, one per call, `keccak` crate forced portable | 142 | 379 | 359 | 624 | 268 |
| SHAKE256/320, one per call (Go `crypto/sha3`) | 127 | 376 | 379 | 580 | 325 |
| **SHAKE256/320, several per call** (libcrux 4-way AVX2 / 2-way NEON) | 63 | 162 | 121 | 180 | 240 |
| Ratio, one per call (Rust, fastest of each) | 3.7x | 2.5x | 2.7x | 0.65x | 3.6x |
| Ratio, several per call (libcrux / hashtree) | 2.1x | 2.5x | 3.5x | 1.8x | 5.2x |
| Ratio, Go as shipped (`crypto/sha3` / gohashtree) | 4.2x | 5.9x | 11x | 5.9x | 7.0x |

- With SHA-256 instructions and one node per call, a SHAKE256/320 node costs 2.5 to 3.7 times a SHA-256 node. Without them (Haswell) it is cheaper in Rust (0.65 times) and 1.1 times in Go, whose SHA-256 has AVX2 assembly.
- Hashing several nodes per call does not narrow the gap on the servers, because SHA-256 gains from it too. The ratio is unchanged on Sapphire Rapids (2.5), larger on EPYC (2.7 to 3.5) and on Axion (3.6 to 5.2), and on Haswell it turns SHAKE256/320 from the cheaper hash into the dearer one (0.65 to 1.8). It narrows only on the M5 Max (3.7 to 2.1).
- A Go client today has a batched SHA-256 (gohashtree) and no batched SHAKE256 in the libraries tested, which is where the 4 to 11 times comes from.
- On the Axion the libraries that use the ARMv8 SHA-3 instructions are the slow ones again: the `shake` crate default build takes 537 ns against 268 to 293 ns for portable code, and the two-way NEON code (240 ns) is only 1.1 to 1.2 times faster than one portable call. Same finding as in `../statetree/`.
- A 40-byte chunk holds 25% more packed data than a 32-byte one, so for lists and vectors of basic values the cost per byte of data is 0.8 times the ratios above. For containers and lists of composites the node count is the same.

## Correction, 2026-12-23: keccaktree

The second point above holds for libcrux-sha3 only. etan-status answered in the EIP-8526 thread (https://ethereum-magicians.org/t/30554/5) with a program that times pk910/keccaktree against hashtree, choosing the fastest kernel of each. Run unmodified on the same five machines (six runs each, within 3%), SHAKE256/320 over SHA-256 is:

| | M5 Max | Sapphire Rapids | EPYC 9B14 | Haswell | Axion |
|---|---:|---:|---:|---:|---:|
| One node per call | 3.9x | 3.7x | 5.0x | 0.87x | 4.3x |
| All 1,024 in one call | 1.33x | 1.56x | 1.46x | 1.50x | 2.55x |
| SHAKE256/320 ns per node, batched (keccaktree) | 40 | 50 | 48 | 147 | 118 |
| SHA-256 ns per node, batched (fastest hashtree kernel) | 30 | 32 | 33 | 98 | 46 |

So with keccaktree, hashing several nodes per call narrows the gap on all four machines that have SHA-256 instructions, to 1.3 to 1.6 times except on Axion (2.55). Two more corrections to the table above: on Sapphire Rapids hashtree's AVX-512 kernel does 32 ns per node, half the 64 ns listed (which matches its SHA-NI kernel); and keccaktree has Go bindings, which were not timed, so the Go point is about the libraries tested. Outputs, commits and the kernels chosen are in `../results/keccaktree/`.

## Reproduce

```bash
cargo run --release > out.json
RUSTFLAGS='--cfg keccak_backend="soft"' cargo run --release --target-dir target-soft > out-soft.json
(cd ../go && go build -o bench . && ./bench ../vectors sszhash > out-go.json)
python3 summarise.py results arm64-darwin-m5max x86_64-linux-c3 x86_64-linux-c3d x86_64-linux-n1 arm64-linux-c4a
```
