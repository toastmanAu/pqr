//! secp256k1 ECDSA with the low-s rule, signed here with RustCrypto's RFC 6979 signer.

use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{Signature, SigningKey};
use k256::elliptic_curve::scalar::IsHigh;
use pqr_core::secp256k1_ecdsa::verify;
use pqr_core::tripwire::{TEST_KEY, TEST_SCALAR_TAG};
use pqr_core::Error;
use sha2::{Digest, Sha256};

fn test_key() -> SigningKey {
    SigningKey::from_slice(&Sha256::digest(TEST_SCALAR_TAG)).unwrap()
}

fn public(key: &SigningKey) -> [u8; 33] {
    key.verifying_key().to_sec1_point(true).as_bytes().try_into().unwrap()
}

/// Both spellings of one signature: (low-s, high-s).
fn both(key: &SigningKey, digest: &[u8; 32]) -> ([u8; 64], [u8; 64]) {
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
    for i in 0u8..16 {
        let digest: [u8; 32] = Sha256::digest([i]).into();
        let (low, high) = both(&key, &digest);
        assert_eq!(verify(&public(&key), &digest, &low), Ok(()), "digest {i}");
        assert_eq!(
            verify(&public(&key), &digest, &high),
            Err(Error::Secp256k1HighS),
            "digest {i}"
        );
    }
}

#[test]
fn wrong_digest_key_or_signature_is_refused() {
    let key = test_key();
    let digest: [u8; 32] = Sha256::digest(b"message").into();
    let (low, _) = both(&key, &digest);
    let pk = public(&key);

    let other: [u8; 32] = Sha256::digest(b"messagf").into();
    assert_eq!(verify(&pk, &other, &low), Err(Error::Secp256k1Verify));

    let other_key = public(&SigningKey::from_slice(&[&[0u8; 31][..], &[7]].concat()).unwrap());
    assert_eq!(verify(&other_key, &digest, &low), Err(Error::Secp256k1Verify));

    // The same point with the other y is a different key.
    let mut other_y = pk;
    other_y[0] ^= 1;
    assert_eq!(verify(&other_y, &digest, &low), Err(Error::Secp256k1Verify));

    let mut flipped_r = low;
    flipped_r[31] ^= 1;
    assert_eq!(verify(&pk, &digest, &flipped_r), Err(Error::Secp256k1Verify));
}

#[test]
fn malformed_keys_and_scalars_are_refused() {
    let key = test_key();
    let digest: [u8; 32] = Sha256::digest(b"message").into();
    let (low, _) = both(&key, &digest);
    let pk = public(&key);

    // About half of all x values are not on the curve; take the first such neighbour.
    let off_curve = (1u8..=255)
        .map(|i| {
            let mut k = pk;
            k[32] ^= i;
            k
        })
        .find(|k| k256::PublicKey::from_sec1_bytes(k).is_err())
        .expect("an x that is not on the curve");
    assert_eq!(verify(&off_curve, &digest, &low), Err(Error::Secp256k1Key));
    // x = p is not a field element.
    let mut x_is_p = [0xFFu8; 33];
    x_is_p[0] = 0x02;
    x_is_p[29..].copy_from_slice(&[0xFE, 0xFF, 0xFF, 0xFC, 0x2F][1..]);
    x_is_p[28] = 0xFE;
    assert_eq!(verify(&x_is_p, &digest, &low), Err(Error::Secp256k1Key));
    // Tags of the other SEC1 encodings, on 33 bytes.
    for tag in [0x00, 0x04, 0x06, 0x07] {
        let mut wrong_tag = pk;
        wrong_tag[0] = tag;
        assert_eq!(verify(&wrong_tag, &digest, &low), Err(Error::Secp256k1Key), "tag {tag}");
    }
    assert_eq!(verify(&[0u8; 33], &digest, &low), Err(Error::Secp256k1Key));

    let zero_r = [&[0u8; 32][..], &low[32..]].concat();
    assert_eq!(
        verify(&pk, &digest, zero_r.as_slice().try_into().unwrap()),
        Err(Error::Secp256k1Signature)
    );
    let zero_s = [&low[..32], &[0u8; 32][..]].concat();
    assert_eq!(
        verify(&pk, &digest, zero_s.as_slice().try_into().unwrap()),
        Err(Error::Secp256k1Signature)
    );
    // 2^256 - 1 is above the group order.
    let huge_s = [&low[..32], &[0xFFu8; 32][..]].concat();
    assert_eq!(
        verify(&pk, &digest, huge_s.as_slice().try_into().unwrap()),
        Err(Error::Secp256k1Signature)
    );
}
