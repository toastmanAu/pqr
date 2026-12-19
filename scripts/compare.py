#!/usr/bin/env python3
"""Prints the comparison table in docs/signature-comparison.md from measured rows.

Every cycle figure is one `ckb-debugger` run of a verifier compiled for CKB-VM, and
each was accepted only alongside a damaged input that the same binary refused. The
`source` column names the benchmark that reproduces it.

The weight model, so schemes with different shapes can be put on one axis:

    bytes  = public key + signature + OTHER_BYTES      (key 0 if it lives in a cell dep)
    cycles = verification + LOCK_CYCLES
    weight = max(bytes, cycles * BYTES_PER_CYCLE)

`weight` is what CKB's pool charges fees on and what fills a block. OTHER_BYTES and
LOCK_CYCLES are what the pqr lock adds around a bare verifier (see bench-wots/scripts/
weigh.py for the two measurements they come from).
"""
from typing import NamedTuple

BYTES_PER_CYCLE = 0.000_170_571_4  # ckb: MAX_BLOCK_BYTES / MAX_BLOCK_CYCLES
OTHER_BYTES = 383  # 1007-byte spend, less its 580-byte signature and 48-byte key, plus 4
LOCK_CYCLES = 134_125
MAX_TX_CYCLES = 70_000_000


class Row(NamedTuple):
    family: str
    name: str
    public_key: int
    signature: int
    cycles: int | None  # None: not measured
    source: str
    key_in_dep: bool = False


ROWS = [
    Row("classical", "secp256k1 ECDSA", 33, 64, 2_027_948, "bench-curves"),
    Row("classical", "Ed25519", 32, 64, 2_019_049, "bench-curves"),
    Row("classical", "P-256 ECDSA", 33, 64, 3_757_234, "bench-curves"),
    Row("hash, stateful", "SHRINCS draft (this repo), 4-bit digits", 48, 548, 1_217_975, "bench-shrincs"),
    Row("hash, stateful", "same, 5-bit digits, 2^12 tries", 48, 452, 1_341_153, "bench-wots"),
    Row("hash, stateful", "same, 6-bit digits", 48, 386, 3_216_277, "bench-wots"),
    Row("hash, stateful", "same, 6-bit digits, 2^12 tries", 48, 388, 2_269_978, "bench-wots"),
    Row("hash, stateful", "same, 7-bit digits, 2^12 tries", 48, 340, 3_971_188, "bench-wots"),
    Row("hash, stateful", "same, 8-bit digits, 2^20 tries", 48, 292, 4_361_547, "bench-wots"),
    Row("hash, stateful", "SHRINCS-B (Blockstream; xjd)", 32, 324, 7_648_262, "shrincs-rs"),
    Row("hash, stateful", "SHRINCS-L (Blockstream; xjd)", 32, 1092, 415_869, "shrincs-rs"),
    Row("hash, stateful", "LMS SHA-256/192 H10 W8", 48, 900, 16_474_240, "bench-pq"),
    Row("hash, stateful", "LMS SHA-256 H10 W8", 56, 1452, 17_898_696, "bench-pq"),
    Row("hash, stateful", "LMS SHA-256/192 H10 W2", 48, 2700, 1_066_318, "bench-pq"),
    Row("hash, stateless", "SHRINCS-B fallback (xjd)", 32, 2568, 16_316_536, "shrincs-rs"),
    Row("hash, stateless", "SLH-DSA-SHA2-128-24 (SP 800-230 draft)", 32, 3856, None, "not built"),
    Row("hash, stateless", "SHRINCS-L fallback (xjd)", 32, 4104, 1_847_555, "shrincs-rs"),
    Row("hash, stateless", "SHRINCS draft fallback (this repo)", 48, 5777, 7_974_162, "bench-shrincs"),
    Row("hash, stateless", "SLH-DSA-SHA2-128s", 32, 7856, 10_562_784, "bench-pq"),
    Row("hash, stateless", "SLH-DSA-SHAKE-128s", 32, 7856, 16_740_763, "bench-pq"),
    Row("hash, stateless", "SLH-DSA-SHA2-192s", 48, 16224, 16_008_616, "bench-pq"),
    Row("hash, stateless", "SLH-DSA-SHA2-128f", 32, 17088, 31_055_178, "bench-pq"),
    Row("lattice", "FN-DSA-512 (draft, fn-dsa 0.4.0)", 897, 666, 659_684, "bench-fndsa"),
    Row("lattice", "FN-DSA-1024 (draft)", 1793, 1280, 1_349_959, "bench-fndsa"),
    Row("lattice", "ML-DSA-44", 1312, 2420, 3_304_008, "bench-pq"),
    Row("lattice", "ML-DSA-65", 1952, 3309, 4_956_488, "bench-pq"),
    Row("isogeny", "SQIsign level 1 (round 2)", 65, 148, 98_907_849, "bench-sqisign"),
    Row("multivariate", "UOV-Ip round 2, key in a cell dep", 278_432, 128, 1_707_875, "bench-uov", True),
    Row("multivariate", "UOV-Ip round 3, key in a cell dep", 321_300, 135, 1_301_730, "bench-uov", True),
    Row("multivariate", "UOV-Ip round 2, compressed key in witness", 43_576, 128, 38_681_201, "bench-uov"),
    Row("multivariate", "UOV-Ip round 2, full key in witness", 278_432, 128, 1_496_837, "bench-uov"),
]


def main() -> None:
    print("| Family | Scheme | Key B | Sig B | Verify cycles | Spend B | Cycles as B | Weight | Bound by |")
    print("|---|---|--:|--:|--:|--:|--:|--:|---|")
    for r in ROWS:
        size = r.signature + OTHER_BYTES + (37 if r.key_in_dep else r.public_key)
        if r.cycles is None:
            print(f"| {r.family} | {r.name} | {r.public_key:,} | {r.signature:,} | not measured | {size:,} | | | |")
            continue
        as_bytes = (r.cycles + LOCK_CYCLES) * BYTES_PER_CYCLE
        bound = "bytes" if size >= as_bytes else "cycles"
        if r.cycles > MAX_TX_CYCLES:
            bound = "over the 70M limit"
        print(
            f"| {r.family} | {r.name} | {r.public_key:,} | {r.signature:,} | {r.cycles:,} | {size:,} | "
            f"{as_bytes:,.0f} | {max(size, as_bytes):,.0f} | {bound} |"
        )


if __name__ == "__main__":
    main()
