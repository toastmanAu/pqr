#!/usr/bin/env bash
# Build one binary per (round, variant) and measure it. Fails unless every scenario returns
# its expected exit code, so a cycle figure is only printed for a run that verified what it
# claims. Vectors are regenerated from the official KATs only when missing (--fresh forces).
#   classic : uncompressed public key, static in the binary        (ckb-debugger --bin)
#   pkc     : compressed public key, static, expanded before use   (ckb-debugger --bin)
#   dep     : uncompressed public key read from cell dep 0 with load_cell_data, inside a
#             mock transaction (ckb-debugger --tx-file); the scenario is the lock args.
#             `load` = read the key and stop, so valid - load is the verification itself.
# Set UOV_BLAS=ref to build pqov's 32-bit-word reference arithmetic instead of the 64-bit one.
set -euo pipefail
cd "$(dirname "$0")/.."
export TARGET_CC=${TARGET_CC:-clang-17} TARGET_AR=${TARGET_AR:-llvm-ar-17}
if [ "${1:-}" = "--fresh" ] || [ ! -f vectors/r3/ip_pkc_pk.bin ]; then bash scripts/gen_vectors.sh; fi
TARGET=riscv64imac-unknown-none-elf
BLAS=${UOV_BLAS:-u64}
mkdir -p target/bench
for round in ${UOV_ROUNDS:-2 3}; do
  for variant in classic pkc dep; do
    name="uov-Ip-r$round-$variant"; [ "$BLAS" = u64 ] || name="$name-$BLAS"
    UOV_ROUND=$round UOV_BLAS=$BLAS cargo build --quiet --release --target "$TARGET" --features "$variant" >&2
    BIN="target/bench/$name"
    cp "target/$TARGET/release/bench-uov" "$BIN"
    pk=vectors/r$round/ip_classic_pk.bin; [ "$variant" = pkc ] && pk=vectors/r$round/ip_pkc_pk.bin
    line="$name binary_bytes=$(stat -c %s "$BIN") pubkey_bytes=$(stat -c %s "$pk") sig_bytes=$(stat -c %s "vectors/r$round/ip_classic_sig.bin")"
    scenarios="base:0 valid:0 bad:1"; [ "$variant" = dep ] && scenarios="base:0 load:0 valid:0 bad:1"
    for pair in $scenarios; do
      mode=${pair%%:*}; want=${pair##*:}
      if [ "$variant" = dep ]; then
        python3.11 scripts/mock_tx.py "$BIN" "$pk" "$mode" "$BIN.$mode.json"
        out=$(ckb-debugger --tx-file "$BIN.$mode.json" --script input.0.lock 2>&1 || true)
      else
        out=$(ckb-debugger --bin "$BIN" "$mode" 2>&1 || true)
      fi
      got=$(sed -n 's/^Run result: //p' <<<"$out")
      cycles=$(sed -n 's/^All cycles: \([0-9]*\).*/\1/p' <<<"$out")
      [ "$got" = "$want" ] || { echo "FAIL $name $mode: exit $got, wanted $want" >&2; echo "$out" | tail -5 >&2; exit 1; }
      line="$line $mode=$cycles"
    done
    if [ "$variant" = dep ]; then
      # Second negative control: the right signature against a cell dep whose key has one bit
      # flipped must be rejected, which shows the key really comes from the cell dep.
      python3.11 -c 'import sys; b=bytearray(open(sys.argv[1],"rb").read()); b[1000]^=1; open(sys.argv[2],"wb").write(b)' "$pk" "$BIN.badkey.bin"
      python3.11 scripts/mock_tx.py "$BIN" "$BIN.badkey.bin" valid "$BIN.badkey.json"
      out=$(ckb-debugger --tx-file "$BIN.badkey.json" --script input.0.lock 2>&1 || true)
      got=$(sed -n 's/^Run result: //p' <<<"$out")
      [ "$got" = 1 ] || { echo "FAIL $name badkey: exit $got, wanted 1" >&2; exit 1; }
      line="$line badkey=$(sed -n 's/^All cycles: \([0-9]*\).*/\1/p' <<<"$out")"
    fi
    echo "$line"
  done
done
