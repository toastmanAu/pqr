# bench-fndsa

CKB-VM cycle cost of verifying one FN-DSA / Falcon signature. Same shape as
`../bench-curves`: one `no_std` RISC-V binary per row, `argv[0]` picks the scenario,
`scripts/bench.sh` refuses to print a figure unless every exit code is as expected.

| row | scheme | verifier | signature made by |
|-----|--------|----------|-------------------|
| `fndsa512`, `fndsa1024` | FN-DSA as drafted (raw 32-byte message, empty context) | Rust `fn-dsa-vrfy` 0.4.0 | `c-fn-dsa` (C, same author, separate code) |
| `falcon<n>-pqclean` | round 3 Falcon, padded signatures | PQClean `falcon-padded-<n>/clean` as shipped | PQClean itself |
| `falcon<n>-pqclean-vartime` | same | same, with PQClean's variable-time hash-to-point | PQClean itself |

The two schemes do not interoperate: `fn-dsa` 0.4.0 packs keys, signatures and
hash-to-point samples little-endian, round 3 Falcon big-endian, and FN-DSA hashes the
public key into the message. So neither library can check the other's signatures.

Sources expected under `../third_party/` (git-ignored):

    git clone https://github.com/pornin/c-fn-dsa                      # vectors only
    git clone --filter=blob:none --sparse https://github.com/PQClean/PQClean pqclean
    git -C pqclean sparse-checkout set crypto_sign/falcon-padded-512 crypto_sign/falcon-padded-1024 common

`scripts/gen_vectors.py` makes key pairs in memory inside two small C programs and
writes public key, message and signature only; no private key is ever written to disk.
The C verifier is compiled by `build.rs` with clang-17 (`TARGET_CC` overrides).
