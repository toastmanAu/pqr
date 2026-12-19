# pqr

A CKB lock that needs both a P-521 ECDSA signature and a SHRINCS signature, with a
Tripwire cell that shows on chain when P-521 has been broken. Nothing here is deployed
or audited.

| Path | What |
|---|---|
| `shrincs-verify/` | `no_std` SHRINCS verifier, checked against the Python reference |
| `pqr-core/` | Spend format, sighash, Merkle leaves, P-521 verify, Tripwire rules |
| `contracts/` | `pqr-lock` and `tripwire` RISC-V binaries |
| `vm-tests/` | `ckb-testtool` tests that run the built binaries |
| `tools/pqr-tool/` | Data hash, script hash and key checks used by the build |
| `bench-shrincs/`, `bench-p521/` | CKB-VM cycle benchmarks (`ckb-debugger`) |

## Build and test

```sh
scripts/build-contracts.sh test          # binaries into build/test/
(cd shrincs-verify && cargo test --release)
(cd pqr-core && cargo test --release)
(cd vm-tests && cargo test --release)
bench-shrincs/scripts/bench.sh
```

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
