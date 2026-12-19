#!/usr/bin/env bash
# Sign, rebuild and measure every parameter choice. Fails unless each good signature
# is accepted and each damaged one refused, so cycles are only reported for runs that
# verified what they claim.
set -euo pipefail
cd "$(dirname "$0")/.."
CASES=$(mktemp)
trap 'rm -f "$CASES"' EXIT
python3 scripts/gen_vectors.py > "$CASES"
cargo build --release --target riscv64imac-unknown-none-elf >&2
BIN=target/riscv64imac-unknown-none-elf/release/bench-wots
echo "binary_bytes $(stat -c %s "$BIN")"
run() { ckb-debugger --bin "$BIN" "$1" 2>&1 || true; }
echo "base cycles=$(run base | sed -n 's/^All cycles: \([0-9]*\).*/\1/p')"
while read -r name expected size steps tries bits chains sum; do
  out=$(run "$name")
  got=$(sed -n 's/^Run result: //p' <<<"$out")
  cycles=$(sed -n 's/^All cycles: \([0-9]*\).*/\1/p' <<<"$out")
  want=$([ "$expected" = 1 ] && echo 0 || echo 1)
  [ "$got" = "$want" ] || { echo "FAIL $name: exit $got, wanted $want" >&2; exit 1; }
  echo "$name bits=$bits chains=$chains sum=$sum sig_bytes=$size chain_steps=$steps log2_tries=$tries exit=$got cycles=$cycles"
done < "$CASES"
