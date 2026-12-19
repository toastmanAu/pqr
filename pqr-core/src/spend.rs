//! The proof a spender puts in `WitnessArgs.lock`:
//!
//! ```text
//! version (1) | keys | depth (1) | depth * 32 sibling hashes | signatures
//! keys        = [SHRINCS public key (48)] [secp256k1 public key (33)]   per version
//! signatures  = [secp256k1 r||s (64)] [SHRINCS signature (to the end)]  per version
//! ```
//!
//! `version | keys` is the Merkle leaf. Everything before `signatures` is covered by
//! the sighash; the signatures are hashed as zeros.

use crate::policy::{requirements, Requirements};
use crate::{merkle::MAX_DEPTH, secp256k1_ecdsa, Error};
use shrincs_verify::params as shrincs;

/// Largest valid spend: a hybrid leaf, the deepest proof and a stateless SHRINCS signature.
pub const MAX_SPEND_SIZE: usize = 1
    + shrincs::PUBLIC_KEY_SIZE
    + secp256k1_ecdsa::PUBLIC_KEY_SIZE
    + 1
    + 32 * MAX_DEPTH
    + secp256k1_ecdsa::SIGNATURE_SIZE
    + shrincs::SHRINCS_SL_SIGNATURE_SIZE;

#[derive(Debug, PartialEq, Eq)]
pub struct Spend<'a> {
    pub requirements: Requirements,
    /// `version | keys`, the bytes the Merkle leaf hash covers.
    pub leaf: &'a [u8],
    pub shrincs_key: Option<&'a [u8]>,
    pub secp256k1_key: Option<&'a [u8; secp256k1_ecdsa::PUBLIC_KEY_SIZE]>,
    pub proof: &'a [u8],
    pub secp256k1_signature: Option<&'a [u8; secp256k1_ecdsa::SIGNATURE_SIZE]>,
    pub shrincs_signature: Option<&'a [u8]>,
    /// Offset of `signatures` within the spend.
    pub signatures_offset: usize,
}

/// Splits `n` bytes off the front, or fails if there are not that many.
fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
    if rest.len() < n {
        return Err(Error::SpendMalformed);
    }
    let (head, tail) = rest.split_at(n);
    *rest = tail;
    Ok(head)
}

pub fn parse(bytes: &[u8]) -> Result<Spend<'_>, Error> {
    let version = *bytes.first().ok_or(Error::SpendMalformed)?;
    let requirements = requirements(version)?;
    let mut rest = bytes;
    let leaf = take(&mut rest, 1 + requirements.keys_size())?;

    let mut keys = &leaf[1..];
    let shrincs_key = requirements
        .shrincs
        .then(|| take(&mut keys, shrincs::PUBLIC_KEY_SIZE))
        .transpose()?;
    let secp256k1_key = requirements
        .secp256k1
        .then(|| take(&mut keys, secp256k1_ecdsa::PUBLIC_KEY_SIZE))
        .transpose()?
        .map(|k| k.try_into().expect("33 bytes"));

    let depth = usize::from(take(&mut rest, 1)?[0]);
    if depth > MAX_DEPTH {
        return Err(Error::ProofTooDeep);
    }
    let proof = take(&mut rest, 32 * depth)?;
    let signatures_offset = bytes.len() - rest.len();

    let secp256k1_signature = requirements
        .secp256k1
        .then(|| take(&mut rest, secp256k1_ecdsa::SIGNATURE_SIZE))
        .transpose()?
        .map(|s| s.try_into().expect("64 bytes"));
    // A SHRINCS signature states its own length, so it takes whatever is left and the
    // verifier refuses a wrong size. Without one, nothing may be left.
    let shrincs_signature = requirements.shrincs.then_some(rest);
    if !requirements.shrincs && !rest.is_empty() {
        return Err(Error::SpendMalformed);
    }

    Ok(Spend {
        requirements,
        leaf,
        shrincs_key,
        secp256k1_key,
        proof,
        secp256k1_signature,
        shrincs_signature,
        signatures_offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::*;
    extern crate alloc;
    use alloc::vec::Vec;

    fn spend(version: u8, keys: usize, depth: u8, signatures: usize) -> Vec<u8> {
        [
            &[version][..],
            &alloc::vec![0xAA; keys],
            &[depth],
            &alloc::vec![0xBB; 32 * usize::from(depth)],
            &alloc::vec![0xCC; signatures],
        ]
        .concat()
    }

    #[test]
    fn each_version_splits_into_its_parts() {
        let bytes = spend(LEAF_SECP256K1, 33, 2, 64);
        let s = parse(&bytes).unwrap();
        assert_eq!((s.leaf.len(), s.proof.len(), s.signatures_offset), (34, 64, 99));
        assert!(s.shrincs_key.is_none() && s.shrincs_signature.is_none());
        assert_eq!(s.secp256k1_signature.unwrap(), &[0xCC; 64]);

        let bytes = spend(LEAF_SHRINCS, 48, 0, 548);
        let s = parse(&bytes).unwrap();
        assert_eq!((s.leaf.len(), s.signatures_offset), (49, 50));
        assert_eq!(s.shrincs_signature.unwrap().len(), 548);
        assert!(s.secp256k1_key.is_none() && s.secp256k1_signature.is_none());

        let bytes = spend(LEAF_HYBRID, 81, 1, 64 + 5777);
        let s = parse(&bytes).unwrap();
        assert_eq!((s.leaf.len(), s.signatures_offset), (82, 115));
        assert_eq!(s.shrincs_key.unwrap().len(), 48);
        assert_eq!(s.shrincs_signature.unwrap().len(), 5777);
    }

    #[test]
    fn the_largest_spend_fits_the_bound_exactly() {
        let bytes = spend(LEAF_HYBRID, 81, MAX_DEPTH as u8, 64 + 5777);
        assert_eq!(bytes.len(), MAX_SPEND_SIZE);
        assert!(parse(&bytes).is_ok());
    }

    #[test]
    fn malformed_spends_are_refused() {
        assert_eq!(parse(&[]), Err(Error::SpendMalformed));
        assert_eq!(parse(&[0x00]), Err(Error::UnknownLeafVersion));
        assert_eq!(parse(&[0x04]), Err(Error::UnknownLeafVersion));
        assert_eq!(parse(&spend(LEAF_SECP256K1, 32, 0, 0)[..33]), Err(Error::SpendMalformed));
        assert_eq!(parse(&spend(LEAF_SECP256K1, 33, 0, 63)), Err(Error::SpendMalformed));
        assert_eq!(parse(&spend(LEAF_SECP256K1, 33, 0, 65)), Err(Error::SpendMalformed));
        assert_eq!(parse(&spend(LEAF_SECP256K1, 33, 33, 64)), Err(Error::ProofTooDeep));
        assert_eq!(parse(&spend(LEAF_SECP256K1, 33, 2, 64)[..50]), Err(Error::SpendMalformed));
        assert_eq!(parse(&spend(LEAF_HYBRID, 81, 0, 63)), Err(Error::SpendMalformed));
    }
}
