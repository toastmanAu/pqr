#!/usr/bin/env bash
# Build one binary per scheme and measure it. Fails unless every scenario returns its
# expected exit code, so a cycle figure is only printed for a run that verified what it
# claims. Vectors are regenerated only when missing: pass --fresh to regenerate (the two
# self-signed LMS vectors then get a new throwaway key).
set -euo pipefail
cd "$(dirname "$0")/.."
SCHEMES="${SCHEMES:-slh_sha2_128s slh_sha2_128f slh_shake_128s slh_sha2_192s mldsa44 mldsa65 lms_m32_h10_w8 lms_m24_h10_w8 lms_m24_h10_w2 hss_rfc8554_tc1 hss_rfc8554_tc2}"
if [ "${1:-}" = "--fresh" ] || [ ! -f src/vectors_lms_m24_h10_w8.rs ]; then
  python3.11 -I scripts/gen_vectors.py src ../third_party >&2
fi
TARGET=riscv64imac-unknown-none-elf
for scheme in $SCHEMES; do
  cargo build --quiet --release --target "$TARGET" --features "$scheme" >&2
  BIN="target/$scheme"
  cp "target/$TARGET/release/bench-pq" "$BIN"
  sizes=$(sed -n 's/^\/\/ \(pubkey_bytes=[0-9]* sig_bytes=[0-9]*\).*/\1/p' "src/vectors_$scheme.rs")
  [ -n "$sizes" ] || { echo "FAIL $scheme: no size line in vector file" >&2; exit 1; }
  line="$scheme binary_bytes=$(stat -c %s "$BIN") $sizes"
  for pair in base:0 valid:0 bad:1; do
    mode=${pair%%:*}; want=${pair##*:}
    out=$(ckb-debugger --max-cycles 100000000000 --bin "$BIN" "$mode" 2>&1 || true)
    got=$(sed -n 's/^Run result: //p' <<<"$out")
    cycles=$(sed -n 's/^All cycles: \([0-9]*\).*/\1/p' <<<"$out")
    [ "$got" = "$want" ] || { echo "FAIL $scheme $mode: exit $got, wanted $want" >&2; echo "$out" | tail -5 >&2; exit 1; }
    line="$line $mode=$cycles"
  done
  echo "$line"
done
