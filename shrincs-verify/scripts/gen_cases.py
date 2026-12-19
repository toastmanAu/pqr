#!/usr/bin/env python3
"""Build vectors/cases.csv for the Rust verifier, using the vendored Python reference
as the oracle. Needs Python 3.11+ (the reference uses int.to_bytes(1)).

1. Re-runs the authors' own generator and requires its output to hash to the
   fingerprints they committed, which proves this copy of the reference is theirs.
2. Signs extra cases (contexts, message sizes, every tree shape and size limit).
3. Mutates every valid signature and records the REFERENCE's verdict for each mutant.

Every `expected` value in the output is what `shrincs_verify` returned, never an
assumption made here.
"""
from __future__ import annotations

import csv
import hashlib
import os
import sys
from pathlib import Path
from typing import NamedTuple, Optional

ROOT = Path(__file__).resolve().parent.parent
REFERENCE = ROOT / "reference"
sys.path.insert(0, str(REFERENCE))
os.chdir(REFERENCE)  # the authors' generator writes to ./test_vectors

import gen_test_vectors as official  # noqa: E402
from impl import shrincs  # noqa: E402


class Case(NamedTuple):
    name: str
    pubkey: bytes
    message: bytes
    ctx: bytes
    signature: bytes
    expected: bool


def check_official_fingerprints() -> None:
    official.generate_test_vectors()
    for stem in ("keygen", "signatures_valid"):
        produced = hashlib.sha256((REFERENCE / "test_vectors" / f"{stem}.csv").read_bytes()).hexdigest()
        committed = (REFERENCE / "test_vectors" / f"{stem}.csv.fp.committed").read_text().strip()
        if produced != committed:
            sys.exit(f"{stem}.csv hashes to {produced}, the authors committed {committed}")
        sys.stderr.write(f"official {stem}.csv matches the committed fingerprint\n")


def keygen(label: bytes, balanced: bool, depth: int) -> bytes:
    shape = shrincs.FXMSS_SHAPE_BALANCED if balanced else shrincs.FXMSS_SHAPE_UNBALANCED
    seed = (shrincs.sha256(label + b"1") + shrincs.sha256(label + b"2"))[:48]
    result = shrincs.shrincs_keygen(seed, bytes([shape, depth]))
    if isinstance(result, shrincs.Err):
        sys.exit(f"keygen failed for {label!r}: {result.error!r}")
    return result[0]


def sign(name: str, seckey: bytes, message: bytes, ctx: bytes,
         state_ctr: Optional[int], opt_rand: Optional[bytes] = None) -> Case:
    signature = shrincs.shrincs_sign(message, ctx, seckey, state_ctr, opt_rand)
    if isinstance(signature, shrincs.Err):
        sys.exit(f"signing failed for {name}: {signature.error!r}")
    pubkey = shrincs.shrincs_pubkey_from_seckey(seckey)
    if not shrincs.shrincs_verify(message, signature, ctx, pubkey):
        sys.exit(f"the reference rejects its own signature for {name}")
    sys.stderr.write(f"signed {name}: {len(signature)} bytes\n")
    return Case(name, pubkey, message, ctx, signature, True)


def judged(name: str, pubkey: bytes, message: bytes, ctx: bytes, signature: bytes) -> Case:
    verdict = shrincs.shrincs_verify(message, signature, ctx, pubkey)
    return Case(name, pubkey, message, ctx, signature, verdict)


def flip(data: bytes, position: int) -> bytes:
    out = bytearray(data)
    out[position] ^= 0x01
    return bytes(out)


def mutants(case: Case) -> list[Case]:
    n, pk, msg, ctx, sig = case.name, case.pubkey, case.message, case.ctx, case.signature
    out: list[Case] = []
    # Bit flips: the whole header region, then evenly spread, then the last byte.
    positions = sorted(set(range(1, 30)) | set(range(30, len(sig), max(1, len(sig) // 40))) | {len(sig) - 1})
    for p in positions:
        out.append(judged(f"{n}/flip@{p}", pk, msg, ctx, flip(sig, p)))
    for delta in (-1, 1):
        indicator = sig[0] + delta
        if 0 <= indicator <= 255:
            out.append(judged(f"{n}/indicator{delta:+d}", pk, msg, ctx, bytes([indicator]) + sig[1:]))
    out.append(judged(f"{n}/truncated", pk, msg, ctx, sig[:-1]))
    out.append(judged(f"{n}/extended", pk, msg, ctx, sig + b"\x00"))
    out.append(judged(f"{n}/other-message", pk, msg + b"x", ctx, sig))
    other_ctx = ctx + b"x" if len(ctx) < 255 else ctx[:-1]
    out.append(judged(f"{n}/other-ctx", pk, msg, other_ctx, sig))
    for label, p in (("pk_seed", 0), ("sl_root", 16), ("sf_root", 32)):
        out.append(judged(f"{n}/pubkey-{label}", flip(pk, p), msg, ctx, sig))
    out.append(judged(f"{n}/pubkey-roots-swapped", pk[:16] + pk[32:] + pk[16:32], msg, ctx, sig))
    out.append(judged(f"{n}/pubkey-short", pk[:-1], msg, ctx, sig))
    if sig[0] != shrincs.FXMSS_HEIGHT:
        depth = shrincs.FXMSS_HEIGHT - sig[0]
        index_size = shrincs.ceildiv(min(depth, shrincs.FXMSS_INDEX_BITS), 8)
        # Largest encodable index; out of range whenever depth is not a multiple of 8.
        out.append(judged(f"{n}/index-max", pk, msg, ctx, sig[:17] + b"\xff" * index_size + sig[17 + index_size:]))
        counter_at = 17 + index_size
        for bump in (1, 2, 3):
            counter = (int.from_bytes(sig[counter_at:counter_at + 2], "big") + bump) % 65536
            out.append(judged(f"{n}/counter+{bump}", pk, msg, ctx,
                              sig[:counter_at] + counter.to_bytes(2, "big") + sig[counter_at + 2:]))
    return out


def main() -> None:
    check_official_fingerprints()

    valid: list[Case] = []
    for number, inp in enumerate(official.SIGNATURES_VALID_TEST_VEC_INPUTS, start=1):
        valid.append(sign(f"official-{number}", inp.seckey, inp.message, inp.ctx, inp.state_ctr, inp.opt_rand))

    uxmss6 = official.SIGNATURES_VALID_TEST_VEC_INPUTS[0].seckey
    bxmss5 = official.SIGNATURES_VALID_TEST_VEC_INPUTS[2].seckey
    uxmss255 = official.SIGNATURES_VALID_TEST_VEC_INPUTS[4].seckey
    bxmss1 = keygen(b"pqr-bxmss-1", True, 1)
    uxmss1 = keygen(b"pqr-uxmss-1", False, 1)
    ctx255 = bytes(range(255))

    valid += [
        sign("uxmss6-last-leaf", uxmss6, b"hello", b"", 6),
        sign("uxmss6-ctx", uxmss6, bytes(range(32)), b"ckb-testnet", 1),
        sign("bxmss5-leaf0", bxmss5, b"hello", b"", 0),
        sign("bxmss5-leaf31-ctx255-empty-message", bxmss5, b"", ctx255, 31),
        sign("bxmss5-long-message", bxmss5, bytes(i % 251 for i in range(1000)), b"", 7),
        sign("bxmss1-leaf0-min-size", bxmss1, b"hello", b"", 0),
        sign("bxmss1-leaf1", bxmss1, b"hello", b"x", 1),
        sign("uxmss1-leaf-index0", uxmss1, b"hello", b"", 1),
        sign("uxmss255-leaf-index0-max-size", uxmss255, b"hello", b"", 255),
        sign("stateless-ctx-hedged", uxmss6, bytes(range(32)), b"ckb-testnet", None, bytes(range(16))),
        sign("stateless-empty-message-ctx255", bxmss5, b"", ctx255, None),
        sign("stateless-exhausted-counter", bxmss1, b"hello", b"", 2),
    ]

    cases = list(valid)
    for case in valid:
        cases += mutants(case)
    pk = valid[0].pubkey
    cases += [
        judged("empty-signature", pk, b"hello", b"", b""),
        judged("one-byte-stateless", pk, b"hello", b"", b"\xff"),
        judged("one-byte-stateful", pk, b"hello", b"", b"\x00"),
        judged("zero-filled-stateless", pk, b"hello", b"", b"\xff" + bytes(5776)),
        judged("zero-filled-stateful", pk, b"hello", b"", b"\xfe" + bytes(547)),
    ]

    accepted_mutants = [c.name for c in cases if c.expected and c not in valid]
    out_path = ROOT / "vectors" / "cases.csv"
    with open(out_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["name", "pubkey", "message", "ctx", "signature", "expected"])
        for c in cases:
            writer.writerow([c.name, c.pubkey.hex(), c.message.hex(), c.ctx.hex(), c.signature.hex(), int(c.expected)])
    sys.stderr.write(f"wrote {out_path}: {len(valid)} valid, {len(cases) - len(valid)} mutated or malformed\n")
    if accepted_mutants:
        sys.stderr.write("the reference ACCEPTS these mutants (kept, with expected=1):\n  "
                         + "\n  ".join(accepted_mutants) + "\n")


if __name__ == "__main__":
    main()
