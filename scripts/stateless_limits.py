#!/usr/bin/env python3
"""How many signatures each stateless fallback allows before its security drops.

A stateless hash-based signature picks one of 2^h few-time keys by hashing the message,
and that key reveals a few of its secret values. Every extra signature that lands on the
same few-time key reveals more, so a forger's chance per attempt grows with the number of
signatures q ever made under the public key. This is the standard SPHINCS+ estimate:

    chance(q) = sum over r of  P[r of the q signatures share the forger's key] * hit(r)
    (r is Poisson with mean q / 2^h)

    FORS (k trees of 2^a leaves):    hit(r) = (1 - (1 - 2^-a)^r)^k
    PORS (k of t leaves, one tree):  hit(r) = C(m, k) / C(t, k),  m = t(1 - (1 - k/t)^r)

and the security level is -log2(chance). It covers only this few-time-key attack: every
set here is also capped at 128 bits by its 16-byte hashes. For PORS+FP it ignores the
signer's grinding for a short authentication path, which can only help the defender.

The two standard sets are in the table as a check: they must hold their level at the
limits their specifications state (2^64 and 2^24).
"""
import math
from typing import NamedTuple


class Scheme(NamedTuple):
    name: str
    tree_height: int  # h: log2 of the number of few-time keys
    reveals: int  # k
    leaves: float  # per FORS tree (2^a), or in the one PORS tree (t)
    pors: bool
    signature_bytes: int


SCHEMES = [
    Scheme("SLH-DSA-SHA2-128s (FIPS 205)", 63, 14, 2**12, False, 7856),
    Scheme("SLH-DSA-SHA2-128-24 (SP 800-230 draft)", 22, 6, 2**24, False, 3856),
    Scheme("SHRINCS draft fallback (this repo)", 45, 10, 2**13, False, 5777),
    Scheme("SHRINCS-B / SHRINCS-L fallback (xjd)", 24, 6, 9245141, True, 2568),
]
LOG2_Q = (0, 4, 8, 10, 12, 16, 20, 24, 30, 40, 50, 64)
LEVELS = (128, 120, 112, 100)
CROWDED = 5000


def log2_hit(s: Scheme, r: int) -> float:
    if r == 0:
        return -math.inf
    if s.pors:
        revealed = s.leaves * -math.expm1(r * math.log1p(-s.reveals / s.leaves))
        if revealed < s.reveals:
            return -math.inf
        log_choose = lambda n: math.lgamma(n + 1) - math.lgamma(n - s.reveals + 1)
        return (log_choose(revealed) - log_choose(s.leaves)) / math.log(2)
    one_tree = -math.expm1(r * math.log1p(-1 / s.leaves))
    return s.reveals * math.log2(one_tree)


def security_bits(s: Scheme, log2_q: float) -> float:
    """-log2 of the forger's chance per attempt after 2^log2_q signatures."""
    q = 2.0**log2_q
    mean = q * 2.0**-s.tree_height
    if mean > CROWDED:
        # So many signatures per key that the count barely varies around its mean.
        return -log2_hit(s, round(mean))
    spread = 12 * math.sqrt(mean) + 60
    low, high = max(0, int(mean - spread)), int(min(q, mean + spread))
    terms = []
    for r in range(low, high + 1):
        hit = log2_hit(s, r)
        if hit == -math.inf:
            continue
        # Poisson(mean) at r, in logs. With p at most 2^-22 it is the binomial to many
        # digits, and unlike the binomial's factorials it keeps its precision at q = 2^64.
        log_poisson = (-mean + r * math.log(mean) - math.lgamma(r + 1)) / math.log(2)
        terms.append(log_poisson + hit)
    top = max(terms)
    return -(top + math.log2(sum(2.0 ** (t - top) for t in terms)))


def limit(s: Scheme, level: float) -> float | None:
    """The largest log2(q) that still gives `level` bits, by bisection; None if never."""
    if security_bits(s, 0) < level:
        return None
    low, high = 0.0, 70.0
    if security_bits(s, high) >= level:
        return high
    for _ in range(50):
        mid = (low + high) / 2
        low, high = (mid, high) if security_bits(s, mid) >= level else (low, mid)
    return low


def main() -> None:
    print("| Scheme | Sig B | " + " | ".join(f"2^{e}" for e in LOG2_Q) + " |")
    print("|---|--:|" + "--:|" * len(LOG2_Q))
    for s in SCHEMES:
        cells = " | ".join(f"{min(security_bits(s, e), 999):.0f}" for e in LOG2_Q)
        print(f"| {s.name} | {s.signature_bytes:,} | {cells} |")
    print()
    print("| Scheme | " + " | ".join(f"{level} bits until" for level in LEVELS) + " |")
    print("|---|" + "--:|" * len(LEVELS))
    for s in SCHEMES:
        cells = []
        for level in LEVELS:
            found = limit(s, level)
            cells.append("never" if found is None else ("over 2^70" if found >= 70 else f"2^{found:.1f}"))
        print(f"| {s.name} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main()
