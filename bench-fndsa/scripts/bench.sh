#!/usr/bin/env bash
# Build one binary per verifier and degree and measure it. Fails unless every scenario
# returns its expected exit code, so a cycle figure is only printed for a run that
# verified what it claims. Vectors are regenerated only when missing: pass --fresh for
# new keys (needs ../third_party/c-fn-dsa and ../third_party/pqclean, see README.md).
#   fndsa<n>                  FN-DSA, Rust fn-dsa-vrfy, signature made by c-fn-dsa
#   falcon<n>-pqclean         round 3 Falcon, PQClean clean C as shipped (constant-time
#                             hash-to-point), signature made by PQClean
#   falcon<n>-pqclean-vartime same with PQClean's variable-time hash-to-point
# Each main line is followed by a "<name>-controls" line with two more negative controls.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "${1:-}" = "--fresh" ] || [ ! -f src/vectors_1024.rs ]; then python3.11 scripts/gen_vectors.py src >&2; fi
TARGET=riscv64imac-unknown-none-elf
MAX_CYCLES=1000000000   # far above the 70,000,000 on-chain limit, so an over-limit run still reports

measure() { # <binary> <scenario> <wanted exit code>; prints the cycle count
  local out got
  out=$(ckb-debugger --max-cycles "$MAX_CYCLES" --bin "$1" "$2" 2>&1 || true)
  got=$(sed -n 's/^Run result: //p' <<<"$out")
  [ "$got" = "$3" ] || { echo "FAIL $1 $2: exit '$got', wanted $3" >&2; echo "$out" | tail -5 >&2; exit 1; }
  sed -n 's/^All cycles: \([0-9]*\).*/\1/p' <<<"$out"
}

# <name> <features> <degree> <vector prefix: "" or X_>
for row in "fndsa512 n512 512 -" "fndsa1024 n1024 1024 -" \
           "falcon512-pqclean pq512 512 X_" "falcon512-pqclean-vartime pq512,vartime 512 X_" \
           "falcon1024-pqclean pq1024 1024 X_" "falcon1024-pqclean-vartime pq1024,vartime 1024 X_"; do
  read -r name features n prefix <<<"$row"
  [ "$prefix" = "-" ] && prefix=""
  cargo build --quiet --release --target "$TARGET" --features "$features" >&2
  BIN="target/$name"
  cp "target/$TARGET/release/bench-fndsa" "$BIN"
  size() { sed -n "s/^pub const $1: \[u8; \([0-9]*\)\].*/\1/p" "src/vectors_$n.rs"; }
  line="$name binary_bytes=$(stat -c %s "$BIN") pubkey_bytes=$(size "${prefix}PUBKEY") sig_bytes=$(size "${prefix}SIG")"
  for pair in base:0 valid:0 bad:1; do
    line="$line ${pair%%:*}=$(measure "$BIN" "${pair%%:*}" "${pair##*:}")"
  done
  echo "$line"
  line="$name-controls"
  for pair in badmsg:1 badpad:1 nosuchmode:3; do
    line="$line ${pair%%:*}=$(measure "$BIN" "${pair%%:*}" "${pair##*:}")"
  done
  echo "$line"
done
