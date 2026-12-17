# Test vectors

`mldsa65_32.rsp` and `mldsa87_32.rsp` are copied unchanged from `assets/eip-8051/` in
ethereum/EIPs pull request #12883 (fetched 2026-12-14). 100 entries each, 32-byte
messages, the input format of `VERIFY_MLDSA65` / `VERIFY_MLDSA87`. The signature is the
first 3309 (ML-DSA-65) or 4627 (ML-DSA-87) bytes of `sm`.

`mldsa44_32.rsp` (100 entries) and `slhdsa_{sha2,shake}_{128,192,256}{s,f}_32.rsp` (20 entries each for the "s" sets, 10 for the "f" sets)
are generated, not official: `./rust/target/release/mldsabench vectors gen` writes them
from fixed seeds (same bytes on every run), with fips204 0.5.1 and fips205 0.5.0 as the
signers, 32-byte messages, empty context, pure (not pre-hashed) signing. They are only
used after every other library in the harness has accepted them and rejected a tampered
copy. Same layout as the files above: the signature is the first 2420 (ML-DSA-44) or 7856 / 16224 / 29792 ("s" sets) or 17088 / 35664 / 49856
("f" sets) bytes of `sm`.

## Worst-case SLH-DSA vectors (`*_worst.rsp`)

Invalid signatures, built by `analysis/slh_worstcase.py ../vectors 24 5` from the
first five vectors of each valid set (same keys and messages). Every verifier
must reject them. `hash_calls` is the number of hash calls a FIPS 205 verifier
makes on that signature. Generation is deterministic.

## leanSPHINCS vectors (`leansphincs_160.rsp`)

The 37 test vectors of github.com/ethereum/lean-sphincs (evm/test/LeanSphincs.t.sol at commit d06a1ad, MIT or Apache-2.0), copied unchanged into this file format: `name`, `expect` (accept or reject), `pk` (40 bytes), `msg` (40 bytes), `sm` (the 6,772-byte signature).
