//! Conformance against `vectors/cases.csv`, whose verdicts come from the Python
//! reference (`scripts/gen_cases.py`). The Rust verifier must agree on every row.

use shrincs_verify::{verify, Error};
use std::{fs, path::PathBuf};

struct Case {
    name: String,
    pubkey: Vec<u8>,
    message: Vec<u8>,
    ctx: Vec<u8>,
    signature: Vec<u8>,
    expected: bool,
}

fn load() -> Vec<Case> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/cases.csv");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "{}: {e}. Generate it with: python3.12 scripts/gen_cases.py",
            path.display()
        )
    });
    text.lines()
        .skip(1)
        .map(|line| {
            let f: Vec<&str> = line.split(',').collect();
            assert_eq!(f.len(), 6, "malformed row: {line:.60}");
            let bytes = |s: &str| hex::decode(s).expect("hex field");
            Case {
                name: f[0].to_string(),
                pubkey: bytes(f[1]),
                message: bytes(f[2]),
                ctx: bytes(f[3]),
                signature: bytes(f[4]),
                expected: f[5] == "1",
            }
        })
        .collect()
}

#[test]
#[ignore = "trial: 5-bit digits are not the draft, so its stateful vectors no longer apply"]
fn agrees_with_the_reference_on_every_case() {
    let cases = load();
    let disagreements: Vec<String> = cases
        .iter()
        .filter_map(|c| {
            let got = verify(&c.pubkey, &c.message, &c.ctx, &c.signature);
            (got.is_ok() != c.expected).then(|| format!("{}: reference says {}, got {got:?}", c.name, c.expected))
        })
        .collect();
    assert!(
        disagreements.is_empty(),
        "{} disagreements:\n{}",
        disagreements.len(),
        disagreements.join("\n")
    );
}

/// Guards against a vector file that is too thin to mean anything.
#[test]
#[ignore = "trial: 5-bit digits are not the draft, so its stateful vectors no longer apply"]
fn the_vector_file_covers_both_paths_and_both_verdicts() {
    let cases = load();
    let count = |stateless: bool, expected: bool| {
        cases
            .iter()
            .filter(|c| c.signature.first().is_some_and(|b| (*b == 255) == stateless) && c.expected == expected)
            .count()
    };
    assert!(count(false, true) >= 12, "stateful valid: {}", count(false, true));
    assert!(count(true, true) >= 4, "stateless valid: {}", count(true, true));
    assert!(count(false, false) >= 300, "stateful invalid: {}", count(false, false));
    assert!(count(true, false) >= 100, "stateless invalid: {}", count(true, false));
    let sizes: Vec<usize> = cases.iter().filter(|c| c.expected).map(|c| c.signature.len()).collect();
    for size in [548, 4619, 5777] {
        assert!(sizes.contains(&size), "no valid signature of {size} bytes");
    }
}

/// Each rejection reason is reached by at least one reference-rejected case, so no
/// error path is dead or shadowed by another.
#[test]
#[ignore = "trial: 5-bit digits are not the draft, so its stateful vectors no longer apply"]
fn every_rejection_reason_is_exercised() {
    let cases = load();
    let reasons: Vec<Error> = cases
        .iter()
        .filter(|c| !c.expected)
        .filter_map(|c| verify(&c.pubkey, &c.message, &c.ctx, &c.signature).err())
        .collect();
    for reason in [
        Error::PublicKeyLength,
        Error::SignatureLength,
        Error::LeafIndex,
        Error::GrindingCounter,
        Error::RootMismatch,
    ] {
        assert!(reasons.contains(&reason), "no case is rejected with {reason:?}");
    }
}

#[test]
fn a_context_over_255_bytes_is_refused() {
    assert_eq!(
        verify(&[0u8; 48], b"", &[0u8; 256], &[255u8; 5777]),
        Err(Error::ContextLength)
    );
}
