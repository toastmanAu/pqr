# bench-sqisign

CKB-VM cycle cost of verifying one SQIsign level 1 signature (round-2 parameters,
p = 5 * 2^248 - 1, 65-byte public key, 148-byte signature).

The verifier is the official C reference, verification-only sources (`c/sources.txt`),
compiled by `build.rs` with clang for riscv64 and linked into a `no_std` Rust script.
No quaternion, GMP or signing code is built. The reference is not vendored:

    git clone https://github.com/SQISign/the-sqisign ../third_party/sqisign/the-sqisign
    git -C ../third_party/sqisign/the-sqisign worktree add ../v2 nist-v2   # 91e9e464

- `scripts/host_check.sh`: builds the same source list natively, checks the KAT vector is
  accepted and tries every single-bit flip of the signature.
- `scripts/bench.sh`: builds for CKB-VM, runs `base`, `valid`, `bad`, `badmsg` under
  ckb-debugger, fails on any unexpected exit code, prints one line.

Vector: `KAT/PQCsignKAT_353_SQIsign_lvl1.rsp`, count = 0 (signature = first 148 bytes of `sm`).

Known oddity of the nist-v2 reference: flipping the top bit of any of the four 16-byte
basis-change matrix entries (signature bits 655, 783, 911, 1039) still verifies for this
vector, so signatures are malleable. `flip <bit>` reproduces this in the VM.
