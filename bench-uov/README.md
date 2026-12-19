# bench-uov

CKB-VM verification cost of UOV (parameter set uov-Ip, rounds 2 and 3), with the public
key in the binary, compressed in the binary, or read from a cell dep.

    TARGET_CC=clang-17 TARGET_AR=llvm-ar-17 scripts/bench.sh

Needs the pqov reference code, unmodified, from https://github.com/pqov/pqov:
`../third_party/pqov` at `7409e03` (round 3) and `../third_party/pqov-round2` at tag
`round2` (`49dc53c`).

Vectors are case 0 of the official KAT. `scripts/gen_vectors.sh` rebuilds them on the
host and requires the result to match pqov's own checksums; only the message, public key
and signature are kept.

The build passes `-DPQOV_MEMCPY=__builtin_memcpy`. Without it every unaligned load is a
real `memcpy` call and round-3 verification costs 28M cycles instead of 1M.
