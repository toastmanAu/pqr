//! secp256k1 ECDSA over a 32-byte SHA-256 digest, with the low-s rule.
//!
//! RustCrypto's `k256` refuses high-s signatures itself. The check here runs first so
//! that refusal has its own error code, and so the rule does not rest on a library default.

use crate::Error;
use k256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use k256::elliptic_curve::scalar::IsHigh;

/// SEC1 compressed point: `0x02` or `0x03`, then X.
pub const PUBLIC_KEY_SIZE: usize = 33;
/// Fixed-width `r || s`, 32 bytes each, big-endian.
pub const SIGNATURE_SIZE: usize = 64;
pub const DIGEST_SIZE: usize = 32;

/// The digest must be computed by the caller from data it hashed itself. Letting a
/// spender supply it would let them forge: ECDSA is only secure over a real hash.
pub fn verify(
    public_key: &[u8; PUBLIC_KEY_SIZE],
    digest: &[u8; DIGEST_SIZE],
    signature: &[u8; SIGNATURE_SIZE],
) -> Result<(), Error> {
    // One encoding only: a leaf commits to the key bytes, so a second spelling of the
    // same point would be a different leaf. The length already rules out the others.
    if public_key[0] != 0x02 && public_key[0] != 0x03 {
        return Err(Error::Secp256k1Key);
    }
    let key = VerifyingKey::from_sec1_bytes(public_key).map_err(|_| Error::Secp256k1Key)?;
    let signature = Signature::from_slice(signature).map_err(|_| Error::Secp256k1Signature)?;
    if bool::from(signature.s().is_high()) {
        return Err(Error::Secp256k1HighS);
    }
    key.verify_prehash(digest, &signature).map_err(|_| Error::Secp256k1Verify)
}
