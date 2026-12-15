# Test vectors

`mldsa65_32.rsp` and `mldsa87_32.rsp` are copied unchanged from `assets/eip-8051/` in
ethereum/EIPs pull request #12883 (fetched 2026-12-14). 100 entries each, 32-byte
messages, the input format of `VERIFY_MLDSA65` / `VERIFY_MLDSA87`. The signature is the
first 3309 (ML-DSA-65) or 4627 (ML-DSA-87) bytes of `sm`.

`mldsa44_32.rsp` (100 entries) and `slhdsa_sha2_{128s,192s,256s}_32.rsp` (20 entries each)
are generated, not official: `./rust/target/release/mldsabench vectors gen` writes them
from fixed seeds (same bytes on every run), with fips204 0.5.1 and fips205 0.5.0 as the
signers, 32-byte messages, empty context, pure (not pre-hashed) signing. They are only
used after every other library in the harness has accepted them and rejected a tampered
copy. Same layout as the files above: the signature is the first 2420 / 7856 / 16224 /
29792 bytes of `sm`.
