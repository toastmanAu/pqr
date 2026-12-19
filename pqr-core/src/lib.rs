//! Rules shared by the Merkle-root lock and the Tripwire type script.
//!
//! The design follows the Delving Bitcoin "cryptography upgrade" proposal: an output
//! commits to a Merkle root of leaves; a leaf is a SHRINCS key, an elliptic-curve key,
//! or both. The proposal's curve is P-521. This lock uses secp256k1 instead: on CKB-VM a
//! P-521 verification costs about 19.6M cycles and a secp256k1 one about 2.0M, and
//! SHRINCS here targets the same 128-bit level secp256k1 does. The thread leaves the
//! byte formats and the sighash open, so everything concrete in this crate is this
//! project's own choice, version-tagged `v0`.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "ckb")]
pub mod chain;
pub mod error;
pub mod lock;
pub mod merkle;
pub mod secp256k1_ecdsa;
pub mod policy;
pub mod sighash;
pub mod spend;
pub mod tagged;
pub mod tripwire;
pub mod witness;

pub use error::Error;

/// Context string every SHRINCS signature for this lock is made under.
pub const SHRINCS_CONTEXT: &[u8] = b"pqr/lock/v0";
