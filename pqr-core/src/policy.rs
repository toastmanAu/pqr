//! What each leaf version demands of a spend. This table IS the lock's policy.

use crate::{secp256k1_ecdsa, Error};

pub const LEAF_SECP256K1: u8 = 0x01;
pub const LEAF_SHRINCS: u8 = 0x02;
pub const LEAF_HYBRID: u8 = 0x03;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Requirements {
    /// A SHRINCS key is in the leaf and its signature must verify.
    pub shrincs: bool,
    /// A secp256k1 key is in the leaf and its signature must verify.
    pub secp256k1: bool,
    /// The live Tripwire cell must be among the cell deps.
    pub tripwire: bool,
}

/// An unknown version is refused outright. Bitcoin can leave unknown versions spendable
/// and tighten them later by soft fork; a CKB lock cannot be changed after deployment,
/// so "unknown" here would mean "anyone can spend" for ever.
///
/// The hybrid leaf does not need the Tripwire: once secp256k1 is broken its secp256k1 half is
/// worthless, but the SHRINCS half still has to verify.
pub fn requirements(version: u8) -> Result<Requirements, Error> {
    match version {
        LEAF_SECP256K1 => Ok(Requirements {
            shrincs: false,
            secp256k1: true,
            tripwire: true,
        }),
        LEAF_SHRINCS => Ok(Requirements {
            shrincs: true,
            secp256k1: false,
            tripwire: false,
        }),
        LEAF_HYBRID => Ok(Requirements {
            shrincs: true,
            secp256k1: true,
            tripwire: false,
        }),
        _ => Err(Error::UnknownLeafVersion),
    }
}

impl Requirements {
    /// Bytes of key material after the version byte: SHRINCS key first, then secp256k1.
    pub const fn keys_size(self) -> usize {
        (if self.shrincs {
            shrincs_verify::params::PUBLIC_KEY_SIZE
        } else {
            0
        }) + (if self.secp256k1 { secp256k1_ecdsa::PUBLIC_KEY_SIZE } else { 0 })
    }
}
