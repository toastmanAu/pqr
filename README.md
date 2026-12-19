# pqr

A CKB lock that needs both a secp256k1 ECDSA signature and a SHRINCS signature, with a
Tripwire cell that shows on chain when secp256k1 has been broken. Nothing here is deployed
or audited.

| Path | What |
|---|---|
| `shrincs-verify/` | `no_std` SHRINCS verifier, checked against the Python reference |
| `pqr-core/` | Spend format, sighash, Merkle leaves, secp256k1 verify, Tripwire rules |
| `contracts/` | `pqr-lock` and `tripwire` RISC-V binaries |
| `vm-tests/` | `ckb-testtool` tests that run the built binaries |
| `tools/pqr-tool/` | Data hash, script hash and key checks used by the build |
| `bench-shrincs/`, `bench-curves/`, `bench-p521/` | CKB-VM cycle benchmarks (`ckb-debugger`) |

## Cost

One input, measured under `ckb-testtool` (the per-transaction limit is 70M cycles):

| Spend | Witness | Cycles |
|---|---|---|
| secp256k1 + stateful SHRINCS | 747 B | 3,465,525 |
| secp256k1 + stateless SHRINCS | 5,944 B | 9,981,980 |
| stateful SHRINCS only | 650 B | 1,311,092 |
| secp256k1 only (needs the Tripwire) | 119 B | 2,220,103 |

The classical leg was P-521 at first. It cost 19.6M cycles a verification against 2.0M
for secp256k1 (`bench-curves/`), for a security margin the 128-bit SHRINCS leg does not
share.

## Build and test

```sh
scripts/build-contracts.sh test          # binaries into build/test/
(cd shrincs-verify && cargo test --release)
(cd pqr-core && cargo test --release)
(cd vm-tests && cargo test --release)
bench-shrincs/scripts/bench.sh
scripts/probe_guards.py                  # remove each guard in turn; a test must go red
```

## How it compares

[docs/signature-comparison.md](docs/signature-comparison.md) measures some 30 signature
schemes and parameter choices in CKB-VM: SHRINCS at seven chain lengths, xjd's two
Blockstream parameter sets, LMS, SLH-DSA, ML-DSA, FN-DSA, UOV and SQIsign. `scripts/compare.py`
prints its main table, and `scripts/stateless_limits.py` works out how many signatures each
stateless fallback allows.

Needs the `riscv64imac-unknown-none-elf` Rust target and `ckb-debugger`.

## Reference code

`shrincs-verify/reference/` is an unmodified copy of the SHRINCS Python reference
(`SHRINCS/shrincs-bip` at `f6ec72b`, CC0-1.0 OR MIT), used as the test oracle.

`third_party/` is not tracked. The comparison benchmarks used:

| Repository | Commit |
|---|---|
| `SHRINCS/shrincs-bip` | `f6ec72bce4835a4b881a759c464c34c1aeb6d7a8` |
| `XuJiandong/shrincs-rs` | `f597f7990635e626f0d550fd2ef45decfc6fb2c6` |
| `XuJiandong/shrincs-lock` | `d9326f524216acf3c6972e82ea600041631efeed` |
