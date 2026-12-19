#!/usr/bin/env python3
"""Mutation probes: remove one guard at a time and check that a test goes red.

For each probe the source is changed, the host tests run, both sets of contract
binaries are rebuilt, the VM tests run, and the source is put back. A probe is
"killed" when some test fails for a reason other than a stale or missing binary.
A probe that survives means no test pins that guard. Exits 1 if a probe survives that
is not listed in EQUIVALENT.

A probe edits a source file in place. The run refuses to start unless the probed files
match git, restores the file on any exit short of SIGKILL, and checks at the end that
nothing is left changed. Never commit while it is running.

Usage: scripts/probe_guards.py [probe-id ...]     (no ids: all of them)
"""
import pathlib
import signal
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORE = "pqr-core/src/"
TRIPWIRE = "contracts/tripwire/src/main.rs"

HYBRID = """        LEAF_HYBRID => Ok(Requirements {
            shrincs: true,
            secp256k1: true,
            tripwire: false,
        }),"""
EC_ONLY = """        LEAF_SECP256K1 => Ok(Requirements {
            shrincs: false,
            secp256k1: true,
            tripwire: true,
        }),"""

# id, file, text to find (must occur exactly once), replacement
PROBES = [
    # lock.rs: the decision
    ("lock-field-too-large", CORE + "lock.rs", "if field.len() > MAX_SPEND_SIZE {", "if false {"),
    ("lock-root-mismatch", CORE + "lock.rs", "? != root {", "? != root && false {"),
    ("lock-tripwire-dep", CORE + "lock.rs", "if spend.requirements.tripwire && ", "if false && spend.requirements.tripwire && "),
    ("lock-ec-verify", CORE + "lock.rs", "secp256k1_ecdsa::verify(key, &digest, signature)?;",
     "let _ = secp256k1_ecdsa::verify(key, &digest, signature);"),
    ("lock-shrincs-verify", CORE + "lock.rs", ".map_err(|_| Error::ShrincsVerify)?;", ".map_err(|_| Error::ShrincsVerify).ok();"),
    ("lock-shrincs-context", CORE + "lock.rs", "&digest, SHRINCS_CONTEXT, signature", '&digest, b"other", signature'),
    ("lock-zeroed-range", CORE + "lock.rs", "field.start + spend.signatures_offset..field.end", "field.start..field.end"),
    # secp256k1_ecdsa.rs
    ("ec-compressed-tag", CORE + "secp256k1_ecdsa.rs", "if public_key[0] != 0x02 && public_key[0] != 0x03 {", "if false {"),
    ("ec-low-s", CORE + "secp256k1_ecdsa.rs", "if bool::from(signature.s().is_high()) {", "if false {"),
    # policy.rs: what each leaf demands
    ("policy-ec-leaf-needs-tripwire", CORE + "policy.rs", EC_ONLY, EC_ONLY.replace("tripwire: true", "tripwire: false")),
    ("policy-hybrid-skips-tripwire", CORE + "policy.rs", HYBRID, HYBRID.replace("tripwire: false", "tripwire: true")),
    ("policy-hybrid-needs-ec", CORE + "policy.rs", HYBRID, HYBRID.replace("secp256k1: true", "secp256k1: false")),
    ("policy-hybrid-needs-shrincs", CORE + "policy.rs", HYBRID, HYBRID.replace("shrincs: true", "shrincs: false")),
    ("policy-unknown-version", CORE + "policy.rs", "_ => Err(Error::UnknownLeafVersion),",
     "_ => Ok(Requirements { shrincs: false, secp256k1: false, tripwire: false }),"),
    # spend.rs and merkle.rs: shape of the proof
    ("spend-depth", CORE + "spend.rs", "if depth > MAX_DEPTH {", "if false {"),
    ("spend-trailing-bytes", CORE + "spend.rs", "if !requirements.shrincs && !rest.is_empty() {", "if false {"),
    ("merkle-depth", CORE + "merkle.rs", "if proof.len() / 32 > MAX_DEPTH {", "if false {"),
    ("merkle-ragged", CORE + "merkle.rs", "if !proof.len().is_multiple_of(32) {", "if false {"),
    ("merkle-branch-tag", CORE + "merkle.rs", "tagged_hash(BRANCH_TAG, &[low, high])", "tagged_hash(LEAF_TAG, &[low, high])"),
    # witness.rs: the WitnessArgs table
    ("witness-total-size", CORE + "witness.rs", "if size < HEADER_SIZE || u32_at(&header, 0) != size {", "if size < HEADER_SIZE {"),
    ("witness-first-offset", CORE + "witness.rs", "if bounds[0] != HEADER_SIZE || bounds.windows(2).any(|w| w[0] > w[1]) {",
     "if bounds.windows(2).any(|w| w[0] > w[1]) {"),
    ("witness-offsets-ordered", CORE + "witness.rs", "if bounds[0] != HEADER_SIZE || bounds.windows(2).any(|w| w[0] > w[1]) {",
     "if bounds[0] != HEADER_SIZE {"),
    ("witness-field-absent", CORE + "witness.rs", "if start == end {", "if false {"),
    ("witness-field-short", CORE + "witness.rs", "if end - start < 4 {", "if false {"),
    ("witness-field-length", CORE + "witness.rs", "if u32_at(&length, 0) != end - start - 4 {", "if false {"),
    # sighash.rs: what a signature commits to
    ("sighash-domain", CORE + "sighash.rs", "    h.update(domain);\n", ""),
    ("sighash-tx-hash", CORE + "sighash.rs", "h.update(tx.tx_hash()?);", "let _ = tx.tx_hash()?;"),
    ("sighash-length-prefix", CORE + "sighash.rs", "    h.update((size as u64).to_le_bytes());\n", ""),
    ("sighash-group-witnesses", CORE + "sighash.rs", "while absorb(&mut h, tx, Scope::Group, index, &nothing)? {",
     "while false && absorb(&mut h, tx, Scope::Group, index, &nothing)? {"),
    ("sighash-extra-witnesses", CORE + "sighash.rs", "while absorb(&mut h, tx, Scope::All, index, &nothing)? {",
     "while false && absorb(&mut h, tx, Scope::All, index, &nothing)? {"),
    # chain.rs
    ("chain-dep-type-hash", CORE + "chain.rs", "Ok(32) if &found == type_hash => return Ok(true),", "Ok(32) => return Ok(true),"),
    # the Tripwire type script
    ("tripwire-type-id", TRIPWIRE, "if &type_id(&first_input, own_output_index()?) != id {", "if false {"),
    ("tripwire-own-lock", TRIPWIRE, "if lock != own {", "if false {"),
    ("tripwire-signature-size", TRIPWIRE, "if field.len() != SIGNATURE_SIZE {", "if false {"),
    ("tripwire-shape", TRIPWIRE, "_ => Err(Error::TripwireShape),", "_ => Ok(()),"),
    ("tripwire-verify", TRIPWIRE, "    secp256k1_ecdsa::verify(core::hint::black_box(&KEY), &digest, &signature)\n",
     "    let _ = secp256k1_ecdsa::verify(core::hint::black_box(&KEY), &digest, &signature);\n    Ok(())\n"),
]


# Probes no test can kill, with the reason.
EQUIVALENT = {
    "ec-compressed-tag": "a 33-byte key with any other SEC1 tag is already refused by its length",
}


def stop(signum: int, _frame: object) -> None:
    """Turns a termination signal into an exception, so `finally` restores the source."""
    raise SystemExit(f"stopped by signal {signum}")


def changed_sources() -> str:
    files = sorted({probe[1] for probe in PROBES})
    return subprocess.run(["git", "status", "--porcelain", "--", *files], cwd=ROOT, capture_output=True, text=True).stdout


def run(cmd: list[str], cwd: str) -> tuple[int, str]:
    result = subprocess.run(cmd, cwd=ROOT / cwd, capture_output=True, text=True)
    return result.returncode, result.stdout + result.stderr


def failed_tests(output: str) -> list[str]:
    return sorted({line.split()[1] for line in output.splitlines() if line.startswith("test ") and line.endswith("FAILED")})


def build() -> str | None:
    for label in ("test", "release"):
        code, out = run(["bash", "scripts/build-contracts.sh", label], ".")
        if code != 0:
            return out
    return None


def measure() -> tuple[str, str]:
    """Returns (verdict, detail). Host tests first, then the real binaries."""
    code, host = run(["cargo", "test", "--release"], "pqr-core")
    if code != 0 and not failed_tests(host):
        return "BUILD-ERROR", host.strip().splitlines()[-1]
    error = build()
    if error:
        return "BUILD-ERROR", error.strip().splitlines()[-1]
    code, vm = run(["cargo", "test", "--release"], "vm-tests")
    if "is older than" in vm or "missing " in vm and "run scripts/build-contracts.sh" in vm:
        return "HARNESS-ERROR", "the VM tests saw a stale or missing binary"
    if code != 0 and not failed_tests(vm):
        return "BUILD-ERROR", vm.strip().splitlines()[-1]
    failed = failed_tests(host) + failed_tests(vm)
    return ("killed", ", ".join(failed)) if failed else ("SURVIVED", "no test failed")


def main() -> None:
    for signum in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, stop)
    if changed_sources():
        sys.exit("probed files differ from git; commit or restore them first:\n" + changed_sources())
    wanted = set(sys.argv[1:])
    unknown = wanted - {p[0] for p in PROBES}
    if unknown:
        sys.exit(f"unknown probe: {', '.join(sorted(unknown))}")
    verdict, detail = measure()
    print(f"{'baseline':<32} {'ok' if verdict == 'SURVIVED' else verdict + ': ' + detail}", flush=True)
    if verdict != "SURVIVED":
        sys.exit("the unmodified tree must pass before probing")
    survivors = 0
    for name, file, old, new in PROBES:
        if wanted and name not in wanted:
            continue
        path = ROOT / file
        original = path.read_text()
        if original.count(old) != 1:
            sys.exit(f"{name}: expected exactly one match in {file}, found {original.count(old)}")
        path.write_text(original.replace(old, new))
        try:
            verdict, detail = measure()
        finally:
            path.write_text(original)  # also gives the file a fresh mtime, so nothing stale survives
        if verdict == "SURVIVED" and name in EQUIVALENT:
            verdict, detail = "equivalent", EQUIVALENT[name]
        elif verdict == "killed" and name in EQUIVALENT:
            verdict, detail = "UNEXPECTED", "listed as equivalent, yet killed by " + detail
        survivors += verdict not in ("killed", "equivalent")
        print(f"{name:<32} {verdict:<13} {detail}", flush=True)
    if changed_sources():
        sys.exit("a probed file was left changed:\n" + changed_sources())
    if build():
        sys.exit("rebuilding the unmodified tree failed")
    print(f"{survivors} probe(s) neither killed nor known equivalent", flush=True)
    sys.exit(1 if survivors else 0)


if __name__ == "__main__":
    main()
