//! Builds the Merkle tree a lock commits to. The contract only ever walks one proof;
//! this builds whole trees, so the two share no code.

use crate::tagged;

pub struct Tree {
    /// `levels[0]` are the leaf hashes; the last level is the root alone.
    levels: Vec<Vec<[u8; 32]>>,
}

fn branch(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (low, high) = if a <= b { (a, b) } else { (b, a) };
    tagged(b"pqr/branch/v0", &[low, high])
}

impl Tree {
    /// A node without a sibling moves up unchanged, so its proof is one hash shorter.
    pub fn new(leaves: &[Vec<u8>]) -> Self {
        assert!(!leaves.is_empty());
        let mut levels = vec![leaves.iter().map(|l| tagged(b"pqr/leaf/v0", &[l])).collect::<Vec<_>>()];
        while levels.last().unwrap().len() > 1 {
            let next = levels
                .last()
                .unwrap()
                .chunks(2)
                .map(|pair| {
                    if pair.len() == 2 {
                        branch(&pair[0], &pair[1])
                    } else {
                        pair[0]
                    }
                })
                .collect();
            levels.push(next);
        }
        Self { levels }
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }

    pub fn proof(&self, leaf: usize) -> Vec<[u8; 32]> {
        let mut index = leaf;
        let mut proof = vec![];
        for level in &self.levels[..self.levels.len() - 1] {
            if let Some(sibling) = level.get(index ^ 1) {
                proof.push(*sibling);
            }
            index /= 2;
        }
        proof
    }
}
