#!/usr/bin/env python3
"""Build vectors/cases.csv for the Rust verifier, using the vendored Python reference
as the oracle. Needs Python 3.11+ (the reference uses int.to_bytes(1)).

TRIAL: this branch runs the draft at `WOTS_C_CHAIN_BITS = 5`. The reference derives the
chain count and digit sum from that constant, so the oracle is the authors' code with
exactly one line changed, in memory; the vendored file stays as they published it.

1. Re-runs the authors' own generator, unmodified, in a separate process and requires
   its output to hash to the fingerprints they committed, which proves this copy of the
   reference is theirs.
2. Loads the reference with the one constant changed and writes the authors' vector
   files again, into vectors/trial/, for the Rust signer tests. Their key-generation
   inputs are used as they are. Their signing inputs are secret keys that store the
   stateful root computed with 4-bit digits, so that one field is recomputed first
   (`rebased`), with the reference's own function.
3. Signs extra cases (contexts, message sizes, every tree shape and size limit).
4. Mutates every valid signature and records the REFERENCE's verdict for each mutant.

Every `expected` value in the output is what `shrincs_verify` returned, never an
assumption made here.
"""
from __future__ import annotations

import csv
import hashlib
import os
import subprocess
import sys
import types
from pathlib import Path
from typing import NamedTuple, Optional

ROOT = Path(__file__).resolve().parent.parent
REFERENCE = ROOT / "reference"
TRIAL = ROOT / "vectors" / "trial"
DRAFT_LINE = "WOTS_C_CHAIN_BITS  = 4\n"
TRIAL_LINE = "WOTS_C_CHAIN_BITS  = 5\n"
CHECK_FLAG = "--check-official"
sys.path.insert(0, str(REFERENCE))

if CHECK_FLAG in sys.argv:
    os.chdir(REFERENCE)  # the authors' generator writes to ./test_vectors
    from impl import shrincs  # noqa: E402
else:
    # The reference with one constant changed. It must be in place before the authors'
    # generator is imported, because that imports `impl.shrincs` itself.
    source = (REFERENCE / "impl" / "shrincs.py").read_text()
    if source.count(DRAFT_LINE) != 1:
        sys.exit("the reference no longer has exactly one WOTS_C_CHAIN_BITS line")
    shrincs = types.ModuleType("impl.shrincs")
    shrincs.__file__ = str(REFERENCE / "impl" / "shrincs.py")
    sys.modules["impl.shrincs"] = shrincs
    exec(compile(source.replace(DRAFT_LINE, TRIAL_LINE), shrincs.__file__, "exec"), shrincs.__dict__)  # noqa: S102
    import impl  # noqa: E402

    impl.shrincs = shrincs
    TRIAL.mkdir(parents=True, exist_ok=True)
    os.chdir(TRIAL)  # the authors' generator writes to ./test_vectors

import gen_test_vectors as official  # noqa: E402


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


def rebased(seckey: bytes) -> bytes:
    """`seckey` with its stored stateful root recomputed for the trial parameters.

    Layout, from `shrincs_keygen`: sk_seed | sk_prf | pk_seed | sl_root | structure | sf_root.
    """
    sk_seed, pk_seed, (shape, depth) = seckey[:16], seckey[32:48], seckey[64:66]
    balanced = shape == shrincs.FXMSS_SHAPE_BALANCED
    return seckey[:66] + shrincs.fxmss_node(sk_seed, 0, shrincs.FXMSS_HEIGHT, pk_seed, balanced, depth)


def write_trial_vector_files(inputs: list) -> None:
    """keygen.csv from the authors' generator; signatures_valid.csv in their format."""
    os.makedirs("test_vectors", exist_ok=True)
    official.generate_keygen_vectors()
    with open("test_vectors/signatures_valid.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["seckey", "pubkey", "message", "ctx", "opt_rand", "state_ctr", "signature"])
        for inp in inputs:
            signature = shrincs.shrincs_sign(inp.message, inp.ctx, inp.seckey, inp.state_ctr, inp.opt_rand)
            pubkey = shrincs.shrincs_pubkey_from_seckey(inp.seckey)
            if isinstance(signature, shrincs.Err) or not shrincs.shrincs_verify(inp.message, signature, inp.ctx, pubkey):
                sys.exit("the reference cannot sign and verify one of the authors' inputs")
            writer.writerow([
                inp.seckey.hex(), pubkey.hex(), inp.message.hex(), inp.ctx.hex(),
                "" if inp.opt_rand is None else inp.opt_rand.hex(),
                "" if inp.state_ctr is None else inp.state_ctr, signature.hex(),
            ])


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
    if CHECK_FLAG in sys.argv:
        check_official_fingerprints()
        return
    subprocess.run([sys.executable, __file__, CHECK_FLAG], check=True)
    if (shrincs.WOTS_C_CHAIN_BITS, shrincs.WOTS_C_CHAIN_COUNT) != (5, 26):
        sys.exit("the trial constant did not take effect")
    sys.stderr.write(f"trial parameters: {shrincs.WOTS_C_CHAIN_COUNT} chains, digit sum {shrincs.WOTS_C_CONSTANT_SUM}\n")
    inputs = [
        official.SignVectorInput(i.message, i.ctx, rebased(i.seckey), i.state_ctr, i.opt_rand)
        for i in official.SIGNATURES_VALID_TEST_VEC_INPUTS
    ]
    write_trial_vector_files(inputs)

    valid: list[Case] = []
    for number, inp in enumerate(inputs, start=1):
        valid.append(sign(f"official-{number}", inp.seckey, inp.message, inp.ctx, inp.state_ctr, inp.opt_rand))

    uxmss6 = inputs[0].seckey
    bxmss5 = inputs[2].seckey
    uxmss255 = inputs[4].seckey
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
        judged("zero-filled-stateful", pk, b"hello", b"", b"\xfe" + bytes(shrincs.SHRINCS_SF_SIGNATURE_SIZE_MIN - 1)),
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
