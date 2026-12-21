#!/usr/bin/env bash
# Embed the vectors, rebuild, and measure every case. Fails unless each case returns
# the verdict the Python reference gave it, so cycles are only reported for runs that
# verified what they claim.
set -euo pipefail
cd "$(dirname "$0")/.."
CASES=$(mktemp)
python3 scripts/embed_vectors.py > "$CASES"
trap 'rm -f "$CASES"' EXIT
# FEATURES=opt-sha256 measures the C SHA-256 (needs CLANG=clang-17).
# The C SHA-256 reads and writes memory through pointers of another type.
case "${FEATURES:-}" in *opt-sha256*) export CFLAGS_riscv64imac_unknown_none_elf="-fno-strict-aliasing" ;; esac
cargo build --release --target riscv64imac-unknown-none-elf ${FEATURES:+--features "$FEATURES"} >&2
BIN=target/riscv64imac-unknown-none-elf/release/bench-shrincs
echo "binary_bytes $(stat -c %s "$BIN")"
run() { ckb-debugger --bin "$BIN" "$1" 2>&1 || true; }
echo "base cycles=$(run base | sed -n 's/^All cycles: \([0-9]*\).*/\1/p')"
while read -r name expected size; do
  out=$(run "$name")
  got=$(sed -n 's/^Run result: //p' <<<"$out")
  cycles=$(sed -n 's/^All cycles: \([0-9]*\).*/\1/p' <<<"$out")
  want=$([ "$expected" = 1 ] && echo 0 || echo 1)
  [ "$got" = "$want" ] || { echo "FAIL $name: exit $got, wanted $want" >&2; exit 1; }
  echo "$name sig_bytes=$size exit=$got cycles=$cycles"
done < "$CASES"
