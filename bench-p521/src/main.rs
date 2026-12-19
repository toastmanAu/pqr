//! P-521 ECDSA verification cycle benchmark for CKB-VM.
//! argv[0] picks the scenario so every scenario runs the SAME binary:
//!   base  : return immediately (startup + allocator cost)
//!   parse : decode the SEC1 public key and the signature, no verification
//!   valid : verify the OpenSSL-made signature        -> exit 0
//!   bad   : verify the same signature with s flipped -> exit 1 (negative control)
#![no_std]
#![no_main]

mod vectors;

use ckb_std::{default_alloc, entry};
use p521::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use vectors::{PREHASH, PUBKEY, SIG, SIG_BAD};

default_alloc!(16384, 1048576, 64);
entry!(program_entry);

const OK: i8 = 0;
const REJECTED: i8 = 1;
const MALFORMED: i8 = 2;
const USAGE: i8 = 3;

fn verify(sig: &[u8]) -> i8 {
    let Ok(key) = VerifyingKey::from_sec1_bytes(&PUBKEY) else { return MALFORMED };
    let Ok(sig) = Signature::from_slice(sig) else { return MALFORMED };
    match key.verify_prehash(&PREHASH, &sig) {
        Ok(()) => OK,
        Err(_) => REJECTED,
    }
}

fn program_entry() -> i8 {
    let argv = ckb_std::env::argv();
    let Some(mode) = argv.first() else { return USAGE };
    match mode.to_bytes() {
        b"base" => OK,
        b"parse" => {
            let key = VerifyingKey::from_sec1_bytes(&PUBKEY);
            let sig = Signature::from_slice(&SIG);
            if key.is_ok() && sig.is_ok() { OK } else { MALFORMED }
        }
        b"valid" => verify(&SIG),
        b"bad" => verify(&SIG_BAD),
        _ => USAGE,
    }
}
