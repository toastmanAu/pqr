//! Rules shared by the Merkle-root lock and the Tripwire type script.
//!
//! The design follows the Delving Bitcoin "cryptography upgrade" proposal: an output
//! commits to a Merkle root of leaves; a leaf is a SHRINCS key, a P-521 key, or both.
//! The thread leaves the byte formats, the P-521 scheme and the sighash open, so
//! everything concrete in this crate is this project's own choice, version-tagged `v0`.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "ckb")]
pub mod chain;
pub mod error;
pub mod lock;
pub mod merkle;
pub mod p521_ecdsa;
pub mod policy;
pub mod sighash;
pub mod spend;
pub mod tagged;
pub mod tripwire;
pub mod witness;

pub use error::Error;

/// Context string every SHRINCS signature for this lock is made under.
pub const SHRINCS_CONTEXT: &[u8] = b"pqr/lock/v0";
