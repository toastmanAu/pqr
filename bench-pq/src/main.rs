//! Post-quantum signature verification cycle benchmark for CKB-VM, one scheme per binary.
//! argv[0] picks the scenario, so every scenario of a scheme runs the SAME binary:
//!   base  : return immediately (startup + allocator cost)
//!   valid : verify the embedded signature                -> exit 0
//!   bad   : verify the same signature with a bit flipped -> exit 1 (negative control)
//! Signatures are statics in .rodata; nothing is copied to the heap by this file.
#![no_std]
#![no_main]

use ckb_std::{default_alloc, entry};

default_alloc!(16384, 1048576, 64);
entry!(program_entry);

const OK: i8 = 0;
const REJECTED: i8 = 1;
#[allow(dead_code)]
const MALFORMED: i8 = 2;
const USAGE: i8 = 3;

#[cfg_attr(feature = "slh_sha2_128s", path = "vectors_slh_sha2_128s.rs")]
#[cfg_attr(feature = "slh_sha2_128f", path = "vectors_slh_sha2_128f.rs")]
#[cfg_attr(feature = "slh_shake_128s", path = "vectors_slh_shake_128s.rs")]
#[cfg_attr(feature = "slh_sha2_192s", path = "vectors_slh_sha2_192s.rs")]
#[cfg_attr(feature = "mldsa44", path = "vectors_mldsa44.rs")]
#[cfg_attr(feature = "mldsa65", path = "vectors_mldsa65.rs")]
#[cfg_attr(feature = "lms_m32_h10_w8", path = "vectors_lms_m32_h10_w8.rs")]
#[cfg_attr(feature = "lms_m24_h10_w8", path = "vectors_lms_m24_h10_w8.rs")]
#[cfg_attr(feature = "lms_m24_h10_w2", path = "vectors_lms_m24_h10_w2.rs")]
#[cfg_attr(feature = "hss_rfc8554_tc1", path = "vectors_hss_rfc8554_tc1.rs")]
#[cfg_attr(feature = "hss_rfc8554_tc2", path = "vectors_hss_rfc8554_tc2.rs")]
mod vectors;

/// FIPS 205 slh_verify: external interface, pure (no pre-hash), with the vector's context.
#[cfg(feature = "slh")]
fn verify(sig: &[u8]) -> i8 {
    use slh_dsa::{Signature, VerifyingKey};
    #[cfg(feature = "slh_sha2_128s")]
    type P = slh_dsa::Sha2_128s;
    #[cfg(feature = "slh_sha2_128f")]
    type P = slh_dsa::Sha2_128f;
    #[cfg(feature = "slh_shake_128s")]
    type P = slh_dsa::Shake128s;
    #[cfg(feature = "slh_sha2_192s")]
    type P = slh_dsa::Sha2_192s;
    let Ok(key) = VerifyingKey::<P>::try_from(&vectors::PUBKEY[..]) else { return MALFORMED };
    let Ok(sig) = Signature::<P>::try_from(sig) else { return MALFORMED };
    match key.try_verify_with_context(&vectors::MESSAGE, &vectors::CONTEXT, &sig) {
        Ok(()) => OK,
        Err(_) => REJECTED,
    }
}

/// FIPS 204 ML-DSA.Verify: external interface, pure (no pre-hash), with the vector's
/// context. Decoding the key (expanding the matrix A) is part of the measured cost.
#[cfg(feature = "mldsa")]
fn verify(sig: &[u8]) -> i8 {
    use ml_dsa::{EncodedVerifyingKey, Signature, VerifyingKey};
    #[cfg(feature = "mldsa44")]
    type P = ml_dsa::MlDsa44;
    #[cfg(feature = "mldsa65")]
    type P = ml_dsa::MlDsa65;
    let Ok(enc) = EncodedVerifyingKey::<P>::try_from(&vectors::PUBKEY[..]) else { return MALFORMED };
    let key = VerifyingKey::<P>::decode(&enc);
    let Ok(sig) = Signature::<P>::try_from(sig) else { return MALFORMED };
    if key.verify_with_context(&vectors::MESSAGE, &vectors::CONTEXT, &sig) {
        OK
    } else {
        REJECTED
    }
}

/// RFC 8554 HSS verification. hbs-lms returns one opaque error for both a malformed and
/// a wrong signature, so this cannot tell them apart: the generator flips a bit of hash
/// material only, and `bad` costing about as much as `valid` shows it was fully checked.
#[cfg(feature = "lms")]
fn verify(sig: &[u8]) -> i8 {
    #[cfg(not(any(feature = "lms_m24_h10_w8", feature = "lms_m24_h10_w2")))]
    type H = hbs_lms::Sha256_256;
    #[cfg(any(feature = "lms_m24_h10_w8", feature = "lms_m24_h10_w2"))]
    type H = hbs_lms::Sha256_192;
    let _ = &vectors::CONTEXT;
    match hbs_lms::verify::<H>(&vectors::MESSAGE, sig, &vectors::PUBKEY) {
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
