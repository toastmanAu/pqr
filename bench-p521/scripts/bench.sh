#!/usr/bin/env bash
# Rebuild and measure. Fails unless every scenario returns its expected exit code,
# so a cycle figure is only printed for a run that verified what it claims.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release --target riscv64imac-unknown-none-elf >&2
BIN=target/riscv64imac-unknown-none-elf/release/bench-p521
echo "binary_bytes $(stat -c %s "$BIN")"
for pair in base:0 parse:0 valid:0 bad:1; do
  mode=${pair%%:*}; want=${pair##*:}
  out=$(ckb-debugger --bin "$BIN" "$mode" 2>&1 || true)
  got=$(sed -n 's/^Run result: //p' <<<"$out")
  cycles=$(sed -n 's/^All cycles: \([0-9]*\).*/\1/p' <<<"$out")
  [ "$got" = "$want" ] || { echo "FAIL $mode: exit $got, wanted $want" >&2; exit 1; }
  echo "$mode exit=$got cycles=$cycles"
done
