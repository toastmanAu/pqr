//! Test keys and the three kinds of leaf.

use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{Signature, SigningKey};
use k256::elliptic_curve::scalar::IsHigh;
use sha2::{Digest, Sha256};
use shrincs_verify::signer;

pub const SECP256K1_SIGNATURE_SIZE: usize = 64;

/// A secp256k1 key from a label. Deterministic, and obviously not secret.
pub fn secp256k1_key(label: &[u8]) -> SigningKey {
    SigningKey::from_slice(&Sha256::digest(label)).unwrap()
}

/// The key a `test-key` Tripwire accepts.
pub fn tripwire_test_key() -> SigningKey {
    secp256k1_key(pqr_core::tripwire::TEST_SCALAR_TAG)
}

pub fn secp256k1_public(key: &SigningKey) -> [u8; 33] {
    key.verifying_key().to_sec1_point(true).as_bytes().try_into().unwrap()
}

/// Both spellings of the RFC 6979 signature on `digest`: (low-s, high-s).
pub fn secp256k1_sign_both(key: &SigningKey, digest: &[u8; 32]) -> ([u8; 64], [u8; 64]) {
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

pub fn secp256k1_sign(key: &SigningKey, digest: &[u8; 32]) -> [u8; 64] {
    secp256k1_sign_both(key, digest).0
}

#[derive(Clone)]
pub struct ShrincsSigner {
    pub secret: [u8; signer::SECRET_KEY_SIZE],
    /// Which one-time leaf to sign with; `None` signs statelessly.
    pub state: Option<u64>,
}

impl ShrincsSigner {
    /// A key with a balanced stateful tree of the given depth.
    pub fn new(seed: u8, depth: u8, state: Option<u64>) -> Self {
        let (secret, _) = signer::keygen(&[seed; 48], signer::SHAPE_BALANCED, depth).unwrap();
        Self { secret, state }
    }

    pub fn public(&self) -> [u8; 48] {
        signer::public_key(&self.secret)
    }

    pub fn sign(&self, message: &[u8], context: &[u8]) -> Vec<u8> {
        signer::sign(message, context, &self.secret, self.state, None).unwrap()
    }

    /// Signature length, which does not depend on the message.
    pub fn signature_size(&self) -> usize {
        match self.state {
            // indicator, R, one index byte (depth <= 8), counter, 26 chains, the path
            Some(_) => 1 + 16 + 1 + 2 + 26 * 16 + 16 * usize::from(self.secret[65]),
            None => 5777,
        }
    }
}

#[derive(Clone)]
pub enum Leaf {
    Secp256k1(SigningKey),
    Shrincs(ShrincsSigner),
    Hybrid(ShrincsSigner, SigningKey),
}

impl Leaf {
    /// `version | keys`: SHRINCS key first, then secp256k1.
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            Leaf::Secp256k1(key) => [&[0x01][..], &secp256k1_public(key)].concat(),
            Leaf::Shrincs(s) => [&[0x02][..], &s.public()].concat(),
            Leaf::Hybrid(s, key) => [&[0x03][..], &s.public(), &secp256k1_public(key)].concat(),
        }
    }

    pub fn signatures_size(&self) -> usize {
        match self {
            Leaf::Secp256k1(_) => SECP256K1_SIGNATURE_SIZE,
            Leaf::Shrincs(s) => s.signature_size(),
            Leaf::Hybrid(s, _) => SECP256K1_SIGNATURE_SIZE + s.signature_size(),
        }
    }

    /// secp256k1 signature first, then SHRINCS.
    pub fn sign(&self, digest: &[u8; 32], shrincs_context: &[u8]) -> Vec<u8> {
        match self {
            Leaf::Secp256k1(key) => secp256k1_sign(key, digest).to_vec(),
            Leaf::Shrincs(s) => s.sign(digest, shrincs_context),
            Leaf::Hybrid(s, key) => [&secp256k1_sign(key, digest)[..], &s.sign(digest, shrincs_context)].concat(),
        }
    }
}
