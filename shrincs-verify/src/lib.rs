//! Verifier for SHRINCS signatures, written from the draft at
//! `SHRINCS/shrincs-bip` commit `f6ec72b` and tested against its Python reference.
//!
//! A SHRINCS public key is `pk_seed || sl_root || sf_root`. A signature is either
//! stateless (indicator byte 255, SLH-DSA-style) or stateful (indicator byte = leaf
//! height, WOTS+C under an XMSS tree). Verifying recomputes one of the two roots.
//!
//! The verifier allocates nothing, uses no unsafe code (unless the `opt-sha256` feature
//! swaps in a C hash) and handles no secret data, so
//! nothing in it needs to be constant-time. The optional `signer` feature adds a
//! test-grade signer; contracts must not enable it.
#![no_std]
#![cfg_attr(not(feature = "opt-sha256"), forbid(unsafe_code))]
#![deny(unsafe_code)]

mod hash;
mod sha;
pub use sha::Sha256;
pub mod params;
#[cfg(feature = "signer")]
pub mod signer;
mod stateful;
mod stateless;

use hash::{node, Node};
use params::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The public key is not 48 bytes.
    PublicKeyLength,
    /// The context is longer than 255 bytes.
    ContextLength,
    /// The signature length does not match what its indicator byte requires.
    SignatureLength,
    /// The stateful leaf index does not exist at the stated depth.
    LeafIndex,
    /// The WOTS+C grinding counter does not produce the constant digit sum.
    GrindingCounter,
    /// The recomputed root is not the one in the public key.
    RootMismatch,
}

/// Returns `Ok(())` iff `signature` is a valid SHRINCS signature on `message` with
/// context `ctx` under `public_key`. Mirrors `shrincs_verify` in the reference.
pub fn verify(public_key: &[u8], message: &[u8], ctx: &[u8], signature: &[u8]) -> Result<(), Error> {
    if public_key.len() != PUBLIC_KEY_SIZE {
        return Err(Error::PublicKeyLength);
    }
    if ctx.len() > MAX_CONTEXT_SIZE {
        return Err(Error::ContextLength);
    }
    let (pk_seed, sl_root, sf_root) = (node(public_key, 0), node(public_key, 1), node(public_key, 2));

    let Some(&indicator) = signature.first() else {
        return Err(Error::SignatureLength);
    };
    let (recovered, expected): (Node, &Node) = if indicator == FXMSS_HEIGHT {
        let body: &[u8; SPHX_SIGNATURE_SIZE] = signature[1..].try_into().map_err(|_| Error::SignatureLength)?;
        (
            stateless::recover_root(body, pk_seed, sl_root, sf_root, ctx, message),
            sl_root,
        )
    } else {
        (
            stateful::recover_root(signature, pk_seed, sl_root, sf_root, ctx, message)?,
            sf_root,
        )
    };
    if &recovered == expected {
        Ok(())
    } else {
        Err(Error::RootMismatch)
    }
}
