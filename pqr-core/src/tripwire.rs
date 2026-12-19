//! The Tripwire: one cell that exists only while secp256k1 is unbroken.
//!
//! Its type script lets the cell be destroyed by a secp256k1 signature under a point nobody
//! has the private key to. Elliptic-curve leaves need that cell as a live dep, so the
//! first person to forge such a signature switches every elliptic-curve leaf off and
//! takes the cell's capacity as the bounty.

use crate::secp256k1_ecdsa::PUBLIC_KEY_SIZE;
use crate::tagged::{tagged_hash, Hash};

/// Tag hashed to pick the point. See `scripts/derive_nums.py` for the rule.
pub const NUMS_TAG: &[u8] = b"pqr/tripwire/nums/v0";
pub const TYPE_ID_TAG: &[u8] = b"pqr/tripwire/id/v0";
/// A serialized `CellInput`: since (8) | tx hash (32) | index (4).
pub const CELL_INPUT_SIZE: usize = 44;

/// SEC1 compressed encoding of the point derived from `NUMS_TAG` (counter 1, even y).
pub const NUMS_KEY: [u8; PUBLIC_KEY_SIZE] = [
    0x02, 0x65, 0x08, 0x84, 0x93, 0x09, 0x9c, 0xed, 0x3d, 0x1e, 0x33, 0xbf, 0xbe, 0xc6, 0x47, 0xce, 0x11, 0xc9, 0x88, 0x63, 0x39, 0xed, 0x49, 0xaa, 0xc4, 0x23, 0x0f, 0xde, 0xc7, 0x86, 0x08, 0xc8, 0x71,
];

/// Private scalar of `TEST_KEY`: SHA-256 of this tag. Public on
/// purpose, so tests can trip a Tripwire built with the `test-key` feature.
pub const TEST_SCALAR_TAG: &[u8] = b"pqr/tripwire/test-key/v0";

/// Public key for test builds ONLY. Anyone can sign for it, so a Tripwire built with it
/// protects nothing.
pub const TEST_KEY: [u8; PUBLIC_KEY_SIZE] = [
    0x03, 0x8e, 0xe0, 0xd6, 0xbb, 0x7c, 0xad, 0x26, 0xe0, 0x02, 0xf7, 0xd7, 0x51, 0x0f, 0xc0, 0x0d, 0x17, 0xf0, 0x55, 0x23, 0x61, 0x36, 0x5c, 0xa0, 0xbf, 0xa8, 0xcc, 0xfa, 0xdc, 0x4a, 0x44, 0x0a, 0x76,
];

/// The only args a new Tripwire cell may carry. It commits to the first input of the
/// creating transaction, and an input can be spent once, so the resulting type script
/// can be created once.
pub fn type_id(first_input: &[u8; CELL_INPUT_SIZE], output_index: u64) -> Hash {
    tagged_hash(TYPE_ID_TAG, &[first_input, &output_index.to_le_bytes()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::elliptic_curve::{point::DecompressPoint, sec1::ToSec1Point, subtle::Choice};
    use k256::{AffinePoint, FieldBytes};
    use sha2::{Digest, Sha256};

    /// Repeats `scripts/derive_nums.py` with RustCrypto arithmetic.
    #[test]
    fn the_key_is_the_first_point_the_tag_hashes_to() {
        let derived = (0u8..=255).find_map(|counter| {
            let x: FieldBytes = Sha256::new().chain_update(NUMS_TAG).chain_update([counter]).finalize();
            // `decompress` refuses an x that is not below p or not on the curve.
            Option::<AffinePoint>::from(AffinePoint::decompress(&x, Choice::from(0)))
        });
        let point = derived.expect("a point within 256 tries").to_sec1_point(true);
        assert_eq!(point.as_bytes(), &NUMS_KEY[..]);
    }

    #[test]
    fn the_type_id_depends_on_the_input_and_the_output_index() {
        let id = type_id(&[1; CELL_INPUT_SIZE], 0);
        assert_ne!(id, type_id(&[2; CELL_INPUT_SIZE], 0));
        assert_ne!(id, type_id(&[1; CELL_INPUT_SIZE], 1));
    }
}
