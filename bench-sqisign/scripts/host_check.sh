#!/usr/bin/env bash
# Build the SAME verification-only source list natively and check it accepts the KAT
# vector and rejects every single-bit flip of the signature.
set -euo pipefail
cd "$(dirname "$0")/.."
SQI=${SQISIGN_SRC:-../third_party/sqisign/v2}
python3.11 scripts/gen_vectors.py "$SQI/KAT/PQCsignKAT_353_SQIsign_lvl1.rsp" . ${BAD_BIT:-} >&2
SRCS=$(grep -v '^#' c/sources.txt | sed "s|^|$SQI/src/|")
INCS=$(sed "s|^|-I$SQI/src/|" c/include_dirs.txt)
mkdir -p target
clang-17 -O2 -std=gnu11 -DNDEBUG -DSQISIGN_VARIANT=lvl1 -DSQISIGN_BUILD_TYPE_REF -DSQISIGN_GF_IMPL_REF \
  -DRADIX_64 -DHAVE_UINT128 -w $INCS $SRCS host/host_check.c host/randombytes_abort.c -o target/host_check
./target/host_check $(cat host/vector.txt)
