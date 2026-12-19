//! Signature verification cycle benchmark for CKB-VM, one curve per binary.
//! argv[0] picks the scenario, so every scenario of a curve runs the SAME binary:
//!   base  : return immediately (startup + allocator cost)
//!   valid : verify the OpenSSL-made signature          -> exit 0
//!   bad   : verify the same signature with a bit flipped -> exit 1 (negative control)
#![no_std]
#![no_main]

use ckb_std::{default_alloc, entry};

default_alloc!(16384, 1048576, 64);
entry!(program_entry);

const OK: i8 = 0;
const REJECTED: i8 = 1;
const MALFORMED: i8 = 2;
const USAGE: i8 = 3;

#[cfg(feature = "k256")]
#[path = "vectors_k256.rs"]
mod vectors;
#[cfg(feature = "p256")]
#[path = "vectors_p256.rs"]
mod vectors;
#[cfg(feature = "p384")]
#[path = "vectors_p384.rs"]
mod vectors;
#[cfg(feature = "p521")]
#[path = "vectors_p521.rs"]
mod vectors;
#[cfg(feature = "ed25519")]
#[path = "vectors_ed25519.rs"]
mod vectors;

#[cfg(feature = "k256")]
use k256 as curve;
#[cfg(feature = "p256")]
use p256 as curve;
#[cfg(feature = "p384")]
use p384 as curve;
#[cfg(feature = "p521")]
use p521 as curve;

/// ECDSA over a digest the generator made with the curve's usual hash.
#[cfg(not(feature = "ed25519"))]
fn verify(sig: &[u8]) -> i8 {
    use curve::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
    let Ok(key) = VerifyingKey::from_sec1_bytes(&vectors::PUBKEY) else { return MALFORMED };
    let Ok(sig) = Signature::from_slice(sig) else { return MALFORMED };
    match key.verify_prehash(&vectors::MESSAGE, &sig) {
        Ok(()) => OK,
        Err(_) => REJECTED,
    }
}

/// Ed25519 signs the message itself; the SHA-512 inside is part of the cost.
#[cfg(feature = "ed25519")]
fn verify(sig: &[u8]) -> i8 {
    use ed25519_dalek::{Signature, VerifyingKey};
    let Ok(key) = VerifyingKey::from_bytes(&vectors::PUBKEY) else { return MALFORMED };
    let Ok(sig) = Signature::from_slice(sig) else { return MALFORMED };
    match key.verify_strict(&vectors::MESSAGE, &sig) {
        Ok(()) => OK,
        Err(_) => REJECTED,
    }
}

fn program_entry() -> i8 {
    let argv = ckb_std::env::argv();
    let Some(mode) = argv.first() else { return USAGE };
    match mode.to_bytes() {
        b"base" => OK,
        b"valid" => verify(&vectors::SIG),
        b"bad" => verify(&vectors::SIG_BAD),
        _ => USAGE,
    }
}
