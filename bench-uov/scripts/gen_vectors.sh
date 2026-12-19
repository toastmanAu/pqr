#!/usr/bin/env bash
# Regenerate vectors/r2 and vectors/r3 from the official KATs: build pqov's PQCgenKAT_sign on
# the host (needs OpenSSL headers) in a throwaway copy, require each .rsp SHA-256 to equal the
# one pqov publishes in its SHA256SUMS, extract vector 0 (public parts only), delete the copy
# (the .rsp files hold secret keys, so they never touch this directory).
set -euo pipefail
cd "$(dirname "$0")/.."
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
#        round  pqov checkout              pk     cpk   sig
for spec in "2 ../third_party/pqov-round2 278432 43576 128" "3 ../third_party/pqov 321300 46591 135"; do
  set -- $spec; round=$1 PQOV=$2
  cp -r "$PQOV" "$TMP/pqov$round"
  for variant in 1 2; do
    ( cd "$TMP/pqov$round" && { make clean >/dev/null 2>&1 || true; }
      make CC="${HOST_CC:-clang-17}" KAT=1 PROJ=amd64 PARAM=3 VARIANT=$variant PQCgenKAT_sign >/dev/null 2>&1
      mkdir "$TMP/kat$round$variant" && cd "$TMP/kat$round$variant" && "$TMP/pqov$round/PQCgenKAT_sign" >/dev/null )
    hash=$(sha256sum "$TMP/kat$round$variant"/*.rsp | awk '{print $1}')
    grep -q "^$hash 3 $variant " "$PQOV/SHA256SUMS" || { echo "round $round variant $variant: KAT hash $hash is not in $PQOV/SHA256SUMS" >&2; exit 1; }
    echo "round $round variant $variant: KAT sha256 $hash matches pqov SHA256SUMS" >&2
  done
  python3.11 -I scripts/gen_vectors.py "$TMP/kat${round}1"/*.rsp "$TMP/kat${round}2"/*.rsp "vectors/r$round" "$3" "$4" "$5"
done
