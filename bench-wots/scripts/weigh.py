#!/usr/bin/env python3
"""Turns bench.sh output into what a spend through the pqr lock would weigh.

CKB's pool charges a transaction for `max(bytes, cycles * BYTES_PER_CYCLE)`, and a
block holds a fixed budget of each, so the cheapest signature is the one where neither
side is wasted. The lock's own overhead is taken from two measured anchors (see
ANCHOR_*): the real lock's stateful SHRINCS spend, and this sweep's run of the same
parameters.

Usage: scripts/bench.sh | scripts/weigh.py
"""
import re
import sys

# DEFAULT_BYTES_PER_CYCLES in ckb/util/types/src/core/tx_pool.rs:
# MAX_BLOCK_BYTES / MAX_BLOCK_CYCLES = 597,000 / 3,500,000,000.
BYTES_PER_CYCLE = 0.000_170_571_4
# vm-tests `the_dearest_spend_fits_the_pool_limit`: stateful SHRINCS leaf, signature
# under a tree of depth 3 (580 B), one input, one output, the Tripwire dep.
ANCHOR_TX_BYTES = 1007
ANCHOR_SIGNATURE_BYTES = 580
ANCHOR_CYCLES = 1_311_092
ANCHOR_CASE = "b4-s240"  # the draft's parameters: 32 chains of 15 steps, sum 240
DEPTH_3_EXTRA = 32  # two more tree siblings than the sweep's depth-1 signatures
IN_BLOCK_EXTRA = 4  # the offset a transaction occupies in a block


def main() -> None:
    rows = []
    for line in sys.stdin:
        fields = dict(f.split("=") for f in line.split()[1:] if "=" in f)
        name = line.split()[0]
        if "chain_steps" in fields and not name.endswith("-bad"):
            rows.append((name, {k: float(v) for k, v in fields.items()}))
    anchor = dict(rows)[ANCHOR_CASE]
    lock_cycles = ANCHOR_CYCLES - anchor["cycles"]
    other_bytes = ANCHOR_TX_BYTES - ANCHOR_SIGNATURE_BYTES + DEPTH_3_EXTRA + IN_BLOCK_EXTRA
    print(f"lock overhead: {lock_cycles:.0f} cycles, {other_bytes} bytes besides the signature")
    print(f"{'case':<10} {'chains':>6} {'steps':>6} {'tries':>7} {'sig B':>6} {'tx B':>6} {'cycles':>10} {'as bytes':>8} {'weight':>7}  bound by")
    best = {}
    for name, f in rows:
        size = f["sig_bytes"] + other_bytes
        cycles = f["cycles"] + lock_cycles
        as_bytes = cycles * BYTES_PER_CYCLE
        weight = max(size, as_bytes)
        print(
            f"{name:<10} {f['chains']:>6.0f} {f['chain_steps']:>6.0f} {'2^%.1f' % f['log2_tries']:>7} {f['sig_bytes']:>6.0f} "
            f"{size:>6.0f} {cycles:>10.0f} {as_bytes:>8.0f} {weight:>7.0f}  {'bytes' if size >= as_bytes else 'cycles'}"
        )
        effort = round(f["log2_tries"] / 4) * 4
        if effort not in best or weight < best[effort][0]:
            best[effort] = (weight, name)
    for effort in sorted(best):
        print(f"lightest at about 2^{effort} signer tries: {best[effort][1]} ({best[effort][0]:.0f})")


if __name__ == "__main__":
    main()
