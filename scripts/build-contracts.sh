#!/usr/bin/env bash
# Builds the contracts into build/<label>/.
#
#   scripts/build-contracts.sh test
#       Tripwire with the public test key, and a lock pinned to a Tripwire cell whose
#       type args are 32 bytes of 0x7e. For ckb-testtool only.
#   scripts/build-contracts.sh release [tripwire-type-args]
#       Tripwire with the unknown-key point. The lock is built only when the 32-byte
#       type args of the live Tripwire cell are given. The cell must run this exact
#       Tripwire binary by data hash (hash type data2); its type script hash is then
#       computed here and compiled into the lock.
#
# One cargo invocation per contract and per feature set: building two packages at once
# unifies their features, which would put the test key into a release binary.
set -euo pipefail

label="${1:?usage: build-contracts.sh test | release [tripwire-type-args]}"
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/build/$label"
target="riscv64imac-unknown-none-elf"
TEST_TRIPWIRE_ARGS="$(printf '7e%.0s' {1..32})"
case "$label" in test|release) ;; *) echo "unknown label: $label" >&2; exit 2 ;; esac
# Start clean, so a binary from an earlier run is never listed as current.
rm -rf "$out"
mkdir -p "$out"

# The C SHA-256 reads and writes memory through pointers of another type.
case "${PQR_LOCK_FEATURES:-}" in *opt-sha256*) export CFLAGS_riscv64imac_unknown_none_elf="-fno-strict-aliasing" ;; esac

build() { # package, extra cargo args...
  local package="$1"; shift
  (cd "$root/contracts" && cargo build --release --target "$target" -p "$package" "$@")
  cp "$root/contracts/target/$target/release/$package" "$out/$package"
}

tool() { (cd "$root/tools/pqr-tool" && cargo run --quiet --release -- "$@"); }

case "$label" in
  test)
    build tripwire --features test-key
    tool key-check "$out/tripwire" test
    PQR_TRIPWIRE_TYPE_HASH="$(tool script-hash "$out/tripwire" "$TEST_TRIPWIRE_ARGS")" build pqr-lock ${PQR_LOCK_FEATURES:+--features "$PQR_LOCK_FEATURES"}
    ;;
  release)
    build tripwire
    tool key-check "$out/tripwire" release
    if [ -n "${2:-}" ]; then
      [[ "$2" =~ ^[0-9a-f]{64}$ ]] || { echo "type args must be 64 lowercase hex digits" >&2; exit 2; }
      # The hash is derived here from the binary just built, never typed in.
      PQR_TRIPWIRE_TYPE_HASH="$(tool script-hash "$out/tripwire" "$2")" build pqr-lock ${PQR_LOCK_FEATURES:+--features "$PQR_LOCK_FEATURES"}
    else
      echo "lock not built: pass the live Tripwire cell's type args to build it"
    fi
    ;;
  *) echo "unknown label: $label" >&2; exit 2 ;;
esac

for f in "$out"/*; do printf '%-28s %8d bytes  data hash %s\n' "$label/$(basename "$f")" "$(stat -c %s "$f")" "$(tool data-hash "$f")"; done
