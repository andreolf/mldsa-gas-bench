# Test vectors

`mldsa65_32.rsp` and `mldsa87_32.rsp` are copied unchanged from `assets/eip-8051/` in
ethereum/EIPs pull request #12883 (fetched 2026-12-14). 100 entries each, 32-byte
messages, the input format of `VERIFY_MLDSA65` / `VERIFY_MLDSA87`. The signature is the
first 3309 (ML-DSA-65) or 4627 (ML-DSA-87) bytes of `sm`.
