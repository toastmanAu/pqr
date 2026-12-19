#!/usr/bin/env bash
# Build one binary per curve and measure it. Fails unless every scenario returns its
# expected exit code, so a cycle figure is only printed for a run that verified what it
# claims. Vectors are regenerated only when missing: pass --fresh for new keys.
set -euo pipefail
cd "$(dirname "$0")/.."
CURVES="k256 p256 p384 p521 ed25519"
if [ "${1:-}" = "--fresh" ] || [ ! -f src/vectors_p521.rs ]; then python3 scripts/gen_vectors.py src >&2; fi
TARGET=riscv64imac-unknown-none-elf
for curve in $CURVES; do
  cargo build --quiet --release --target "$TARGET" --features "$curve" >&2
  BIN="target/$curve"
  cp "target/$TARGET/release/bench-curves" "$BIN"
  line="$curve binary_bytes=$(stat -c %s "$BIN")"
  for pair in base:0 valid:0 bad:1; do
    mode=${pair%%:*}; want=${pair##*:}
    out=$(ckb-debugger --bin "$BIN" "$mode" 2>&1 || true)
    got=$(sed -n 's/^Run result: //p' <<<"$out")
    cycles=$(sed -n 's/^All cycles: \([0-9]*\).*/\1/p' <<<"$out")
    [ "$got" = "$want" ] || { echo "FAIL $curve $mode: exit $got, wanted $want" >&2; echo "$out" | tail -5 >&2; exit 1; }
    line="$line $mode=$cycles"
  done
  echo "$line"
done
