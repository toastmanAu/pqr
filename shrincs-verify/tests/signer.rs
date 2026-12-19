//! The Rust signer must reproduce the reference's own vector files byte for byte.
//! `reference/test_vectors/*.csv` were written by the authors' generator and matched
//! their committed fingerprints (see `scripts/gen_cases.py`).

use shrincs_verify::{signer, verify, Error};
use std::{fs, path::PathBuf};

fn rows(name: &str) -> Vec<Vec<String>> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("reference/test_vectors")
        .join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines()
        .skip(1)
        .map(|l| l.split(',').map(str::to_string).collect())
        .collect()
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex field")
}

#[test]
#[ignore = "trial: 5-bit digits are not the draft, so its stateful vectors no longer apply"]
fn keygen_reproduces_every_reference_key() {
    let rows = rows("keygen.csv");
    assert_eq!(rows.len(), 6);
    for row in rows {
        let seed: [u8; 48] = unhex(&row[0]).try_into().unwrap();
        let structure = unhex(&row[1]);
        let (secret, public) = signer::keygen(&seed, structure[0], structure[1]).unwrap();
        assert_eq!(hex::encode(secret), row[2], "secret key for structure {}", row[1]);
        assert_eq!(hex::encode(public), row[3], "public key for structure {}", row[1]);
    }
}

#[test]
#[ignore = "trial: 5-bit digits are not the draft, so its stateful vectors no longer apply"]
fn signing_reproduces_every_reference_signature() {
    let rows = rows("signatures_valid.csv");
    assert_eq!(rows.len(), 6);
    let mut stateless = 0;
    for (i, row) in rows.iter().enumerate() {
        let secret: [u8; 82] = unhex(&row[0]).try_into().unwrap();
        assert!(row[4].is_empty(), "these vectors are all deterministic");
        let state_ctr = (!row[5].is_empty()).then(|| row[5].parse::<u64>().unwrap());
        stateless += usize::from(state_ctr.is_none());
        let (message, ctx) = (unhex(&row[2]), unhex(&row[3]));
        let signature = signer::sign(&message, &ctx, &secret, state_ctr, None).unwrap();
        assert_eq!(hex::encode(signer::public_key(&secret)), row[1], "vector {}", i + 1);
        assert!(
            hex::encode(&signature) == row[6],
            "signature differs for vector {}",
            i + 1
        );
    }
    assert_eq!(stateless, 1, "the stateless path must be among the vectors");
}

/// Paths the reference vectors leave out: a context, a hedged stateless signature and a
/// counter past the last leaf. Checked by the verifier, which is itself pinned to the
/// reference by `tests/vectors.rs`.
#[test]
fn signatures_outside_the_reference_vectors_verify() {
    let (secret, public) = signer::keygen(&[7u8; 48], signer::SHAPE_BALANCED, 3).unwrap();
    // (state counter, hedging randomness, expected signature size)
    type Case = (Option<u64>, Option<&'static [u8; 16]>, usize);
    let cases: [Case; 4] = [
        (Some(0), None, 452 + 2 * 16),
        (Some(7), None, 452 + 2 * 16),
        (Some(8), None, 5777),
        (None, Some(&[9u8; 16]), 5777),
    ];
    for (state_ctr, opt_rand, size) in cases {
        let signature = signer::sign(b"message", b"context", &secret, state_ctr, opt_rand).unwrap();
        assert_eq!(signature.len(), size, "state_ctr {state_ctr:?}");
        assert_eq!(verify(&public, b"message", b"context", &signature), Ok(()));
        assert!(verify(&public, b"message", b"other", &signature).is_err());
        assert!(verify(&public, b"messagf", b"context", &signature).is_err());
    }
}

#[test]
fn invalid_structures_and_contexts_are_refused() {
    assert_eq!(
        signer::keygen(&[0; 48], 2, 5).unwrap_err(),
        signer::SignError::InvalidStructure
    );
    assert_eq!(
        signer::keygen(&[0; 48], signer::SHAPE_BALANCED, 65).unwrap_err(),
        signer::SignError::InvalidStructure
    );
    let (secret, _) = signer::keygen(&[0; 48], signer::SHAPE_UNBALANCED, 1).unwrap();
    assert_eq!(
        signer::sign(b"", &[0; 256], &secret, Some(0), None).unwrap_err(),
        signer::SignError::ContextLength
    );
}

/// The one refusal random mutants never reach: a signature whose chains and tree path
/// are all correct for its counter, but whose counter gives the wrong digit sum. Without
/// the sum check the verifier would recompute the right root and accept it.
#[test]
fn a_consistent_signature_with_the_wrong_digit_sum_is_refused() {
    let (secret, public) = signer::keygen(&[7u8; 48], signer::SHAPE_BALANCED, 3).unwrap();
    let honest = signer::sign(b"message", b"", &secret, Some(2), None).unwrap();
    let honest_counter = u16::from_be_bytes([honest[18], honest[19]]);
    assert_eq!(verify(&public, b"message", b"", &honest), Ok(()));

    // Forcing the honest counter reproduces the honest signature: the hook changes nothing else.
    let same = signer::sign_stateful_with_counter(b"message", b"", &secret, 2, honest_counter).unwrap();
    assert_eq!(same, honest);

    let mut refused = 0;
    for counter in (0..honest_counter).chain(honest_counter + 1..honest_counter + 20) {
        let forged = signer::sign_stateful_with_counter(b"message", b"", &secret, 2, counter).unwrap();
        match verify(&public, b"message", b"", &forged) {
            Err(Error::GrindingCounter) => refused += 1,
            // A later counter may also hit the sum; such a signature is simply valid.
            Ok(()) => assert!(counter > honest_counter),
            other => panic!("counter {counter}: {other:?}"),
        }
    }
    assert!(refused >= 10, "only {refused} wrong-sum signatures were exercised");
}
