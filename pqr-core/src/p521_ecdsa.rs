//! P-521 ECDSA over a 64-byte SHA-512 digest, with the low-s rule.
//!
//! RustCrypto's `p521` accepts both `(r, s)` and `(r, n - s)` (`NORMALIZE_S = false`),
//! so the low-s check here is the only thing making a signature unique.

use crate::Error;
use p521::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use p521::elliptic_curve::scalar::IsHigh;

/// SEC1 uncompressed point: `0x04 || X || Y`.
pub const PUBLIC_KEY_SIZE: usize = 133;
/// Fixed-width `r || s`, 66 bytes each, big-endian.
pub const SIGNATURE_SIZE: usize = 132;
pub const DIGEST_SIZE: usize = 64;

/// The digest must be computed by the caller from data it hashed itself. Letting a
/// spender supply it would let them forge: ECDSA is only secure over a real hash.
pub fn verify(
    public_key: &[u8; PUBLIC_KEY_SIZE],
    digest: &[u8; DIGEST_SIZE],
    signature: &[u8; SIGNATURE_SIZE],
) -> Result<(), Error> {
    // One encoding only: `from_sec1_bytes` would also take compressed points of other lengths.
    if public_key[0] != 0x04 {
        return Err(Error::P521Key);
    }
    let key = VerifyingKey::from_sec1_bytes(public_key).map_err(|_| Error::P521Key)?;
    let signature = Signature::from_slice(signature).map_err(|_| Error::P521Signature)?;
    if bool::from(signature.s().is_high()) {
        return Err(Error::P521HighS);
    }
    key.verify_prehash(digest, &signature).map_err(|_| Error::P521Verify)
}
