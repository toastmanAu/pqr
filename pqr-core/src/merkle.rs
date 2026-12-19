//! The Merkle tree a lock's args commit to.
//!
//! Leaves and branches hash under different tags, so a branch can never be passed off
//! as a leaf. Siblings are sorted before hashing (as in BIP 341), so a proof is a bare
//! list of sibling hashes with no direction bits.

use crate::tagged::{tagged_hash, Hash};
use crate::Error;

pub const LEAF_TAG: &[u8] = b"pqr/leaf/v0";
pub const BRANCH_TAG: &[u8] = b"pqr/branch/v0";
/// Deepest proof accepted: 2^32 leaves is far more than a wallet will ever commit to.
pub const MAX_DEPTH: usize = 32;

pub fn leaf_hash(leaf: &[u8]) -> Hash {
    tagged_hash(LEAF_TAG, &[leaf])
}

pub fn branch_hash(a: &Hash, b: &Hash) -> Hash {
    let (low, high) = if a <= b { (a, b) } else { (b, a) };
    tagged_hash(BRANCH_TAG, &[low, high])
}

/// The root implied by `leaf` and its sibling path. `proof` is a whole number of
/// 32-byte hashes, deepest sibling first.
pub fn root(leaf: &[u8], proof: &[u8]) -> Result<Hash, Error> {
    if !proof.len().is_multiple_of(32) {
        return Err(Error::SpendMalformed);
    }
    if proof.len() / 32 > MAX_DEPTH {
        return Err(Error::ProofTooDeep);
    }
    Ok(proof.chunks_exact(32).fold(leaf_hash(leaf), |node, sibling| {
        branch_hash(&node, sibling.try_into().expect("32 bytes"))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_leaf_is_its_own_root() {
        assert_eq!(root(b"leaf", &[]).unwrap(), leaf_hash(b"leaf"));
    }

    #[test]
    fn both_children_prove_the_same_parent() {
        let (a, b) = (leaf_hash(b"a"), leaf_hash(b"b"));
        assert_eq!(root(b"a", &b).unwrap(), root(b"b", &a).unwrap());
        assert_eq!(root(b"a", &b).unwrap(), branch_hash(&a, &b));
    }

    #[test]
    fn a_branch_cannot_stand_in_for_a_leaf() {
        let (a, b) = (leaf_hash(b"a"), leaf_hash(b"b"));
        let branch_preimage = [a, b].concat();
        assert_ne!(leaf_hash(&branch_preimage), branch_hash(&a, &b));
    }

    #[test]
    fn ragged_and_over_deep_proofs_are_refused() {
        assert_eq!(root(b"a", &[0; 31]), Err(Error::SpendMalformed));
        assert!(root(b"a", &[0; 32 * MAX_DEPTH]).is_ok());
        assert_eq!(root(b"a", &[0; 32 * (MAX_DEPTH + 1)]), Err(Error::ProofTooDeep));
    }
}
