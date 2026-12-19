#!/usr/bin/env bash
# Build the SQIsign level 1 verifier for CKB-VM and measure it. Fails unless every
# scenario returns its expected exit code, so a cycle figure is only printed for a run
# that verified what it claims. The C reference is not vendored: SQISIGN_SRC must be a
# checkout of github.com/SQISign/the-sqisign at tag nist-v2 (see README.md).
set -euo pipefail
cd "$(dirname "$0")/.."
export SQISIGN_SRC=${SQISIGN_SRC:-../third_party/sqisign/v2}
# The default `clang` on this machine is a Swift toolchain without a RISC-V backend.
export TARGET_CC=${TARGET_CC:-clang-17} TARGET_AR=${TARGET_AR:-llvm-ar-17}
KAT="$SQISIGN_SRC/KAT/PQCsignKAT_353_SQIsign_lvl1.rsp"
sizes=$(python3.11 scripts/gen_vectors.py "$KAT" . ${BAD_BIT:-} 2>&1)
pubkey_bytes=$(sed -n 's/.*pubkey_bytes=\([0-9]*\).*/\1/p' <<<"$sizes")
sig_bytes=$(sed -n 's/.*sig_bytes=\([0-9]*\).*/\1/p' <<<"$sizes")
TARGET=riscv64imac-unknown-none-elf
cargo build --quiet --release --target "$TARGET" >&2
BIN=target/sqisign-lvl1
cp "target/$TARGET/release/bench-sqisign" "$BIN"
line="sqisign-lvl1 binary_bytes=$(stat -c %s "$BIN") pubkey_bytes=$pubkey_bytes sig_bytes=$sig_bytes"
# badmsg (good signature, one message bit flipped) is a second negative control: unlike
# most signature flips it runs the whole verification and fails at the final hash check.
for pair in base:0 valid:0 bad:1 badmsg:1; do
  mode=${pair%%:*}; want=${pair##*:}
  # Verification exceeds the 70M consensus limit, so lift the debugger's own cap.
  out=$(ckb-debugger --max-cycles 10000000000 --bin "$BIN" "$mode" 2>&1 || true)
  got=$(sed -n 's/^Run result: //p' <<<"$out")
  cycles=$(sed -n 's/^All cycles: \([0-9]*\).*/\1/p' <<<"$out")
  [ "$got" = "$want" ] || { echo "FAIL sqisign-lvl1 $mode: exit $got, wanted $want" >&2; echo "$out" | tail -5 >&2; exit 1; }
  line="$line $mode=$cycles"
done
echo "$line"
