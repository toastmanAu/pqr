//! P-521 ECDSA with the low-s rule, signed here with RustCrypto's RFC 6979 signer.

use p521::ecdsa::signature::hazmat::PrehashSigner;
use p521::ecdsa::{Signature, SigningKey};
use p521::elliptic_curve::scalar::IsHigh;
use pqr_core::p521_ecdsa::verify;
use pqr_core::tripwire::{TEST_KEY, TEST_SCALAR_TAG};
use pqr_core::Error;
use sha2::{Digest, Sha512};

fn test_key() -> SigningKey {
    let mut scalar = [0u8; 66];
    scalar[2..].copy_from_slice(&Sha512::digest(TEST_SCALAR_TAG));
    SigningKey::from_slice(&scalar).unwrap()
}

fn public(key: &SigningKey) -> [u8; 133] {
    key.verifying_key().to_sec1_point(false).as_bytes().try_into().unwrap()
}

/// Both spellings of one signature: (low-s, high-s).
fn both(key: &SigningKey, digest: &[u8; 64]) -> ([u8; 132], [u8; 132]) {
    let signature: Signature = key.sign_prehash(digest).unwrap();
    let flipped = Signature::from_scalars(signature.r().to_bytes(), (-*signature.s()).to_bytes()).unwrap();
    let (low, high) = if bool::from(signature.s().is_high()) {
        (flipped, signature)
    } else {
        (signature, flipped)
    };
    (
        low.to_bytes().as_slice().try_into().unwrap(),
        high.to_bytes().as_slice().try_into().unwrap(),
    )
}

#[test]
fn the_test_key_constant_matches_its_published_scalar() {
    assert_eq!(hex::encode(public(&test_key())), hex::encode(TEST_KEY));
}

#[test]
fn low_s_verifies_and_its_high_s_twin_is_refused() {
    let key = test_key();
    // Several digests, so both natural low-s and natural high-s signatures occur.
    for i in 0u8..16 {
        let digest: [u8; 64] = Sha512::digest([i]).into();
        let (low, high) = both(&key, &digest);
        assert_eq!(verify(&public(&key), &digest, &low), Ok(()), "digest {i}");
        assert_eq!(
            verify(&public(&key), &digest, &high),
            Err(Error::P521HighS),
            "digest {i}"
        );
    }
}

#[test]
fn wrong_digest_key_or_signature_is_refused() {
    let key = test_key();
    let digest: [u8; 64] = Sha512::digest(b"message").into();
    let (low, _) = both(&key, &digest);
    let pk = public(&key);

    let other: [u8; 64] = Sha512::digest(b"messagf").into();
    assert_eq!(verify(&pk, &other, &low), Err(Error::P521Verify));

    let other_key = public(&SigningKey::from_slice(&[&[0u8; 65][..], &[7]].concat()).unwrap());
    assert_eq!(verify(&other_key, &digest, &low), Err(Error::P521Verify));

    let mut flipped_r = low;
    flipped_r[65] ^= 1;
    assert_eq!(verify(&pk, &digest, &flipped_r), Err(Error::P521Verify));
}

#[test]
fn malformed_keys_and_scalars_are_refused() {
    let key = test_key();
    let digest: [u8; 64] = Sha512::digest(b"message").into();
    let (low, _) = both(&key, &digest);
    let pk = public(&key);

    let mut off_curve = pk;
    off_curve[132] ^= 1;
    assert_eq!(verify(&off_curve, &digest, &low), Err(Error::P521Key));
    // A compressed-point tag on 133 bytes.
    let mut wrong_tag = pk;
    wrong_tag[0] = 0x02;
    assert_eq!(verify(&wrong_tag, &digest, &low), Err(Error::P521Key));
    assert_eq!(verify(&[0u8; 133], &digest, &low), Err(Error::P521Key));

    let zero_r = [&[0u8; 66][..], &low[66..]].concat();
    assert_eq!(
        verify(&pk, &digest, zero_r.as_slice().try_into().unwrap()),
        Err(Error::P521Signature)
    );
    let zero_s = [&low[..66], &[0u8; 66][..]].concat();
    assert_eq!(
        verify(&pk, &digest, zero_s.as_slice().try_into().unwrap()),
        Err(Error::P521Signature)
    );
    // 2^528 - 1 is far above the group order.
    let huge_s = [&low[..66], &[0xFFu8; 66][..]].concat();
    assert_eq!(
        verify(&pk, &digest, huge_s.as_slice().try_into().unwrap()),
        Err(Error::P521Signature)
    );
}
