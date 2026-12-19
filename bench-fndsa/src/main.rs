//! FN-DSA / Falcon signature verification cycle benchmark for CKB-VM, one verifier and
//! one degree per binary. argv[0] picks the scenario, so every scenario runs the SAME
//! binary:
//!   base   : return immediately (startup + allocator cost)
//!   valid  : verify a good signature                           -> exit 0
//!   bad    : same signature, one nonce bit flipped: it decodes, the whole
//!            verification runs, and the norm bound fails       -> exit 1
//!   badmsg : good signature, one message bit flipped           -> exit 1
//!   badpad : same signature, one bit of the trailing zero padding flipped: refused
//!            by the decoder before any lattice arithmetic      -> exit 1
//! Features n512/n1024: FN-DSA (raw message, empty context) with fn-dsa-vrfy; the
//! signature was made by c-fn-dsa. Features pq512/pq1024: original round 3 Falcon with
//! PQClean's C verifier; the signature was made by PQClean itself. The two schemes are
//! NOT interoperable (bit order of every encoding and of hash-to-point differs).
#![no_std]
#![no_main]

use ckb_std::{default_alloc, entry};

default_alloc!(16384, 1048576, 64);
entry!(program_entry);

const OK: i8 = 0;
const REJECTED: i8 = 1;
#[allow(dead_code)] // the C verifier folds a malformed key into "rejected"
const MALFORMED: i8 = 2;
const USAGE: i8 = 3;

#[cfg(any(feature = "n512", feature = "pq512"))]
#[path = "vectors_512.rs"]
#[allow(dead_code)]
mod vectors;
#[cfg(any(feature = "n1024", feature = "pq1024"))]
#[path = "vectors_1024.rs"]
#[allow(dead_code)]
mod vectors;

#[cfg(any(feature = "n512", feature = "n1024"))]
mod scheme {
    use super::{vectors, MALFORMED, OK, REJECTED};
    use fn_dsa_vrfy::{VerifyingKey, DOMAIN_NONE, HASH_ID_RAW};
    pub use vectors::{MESSAGE, MESSAGE_BAD, SIG, SIG_BAD, SIG_BADPAD};

    #[cfg(feature = "n512")]
    type Key = fn_dsa_vrfy::VerifyingKey512;
    #[cfg(feature = "n1024")]
    type Key = fn_dsa_vrfy::VerifyingKey1024;

    pub fn verify(sig: &[u8], message: &[u8]) -> i8 {
        let Some(key) = Key::decode(&vectors::PUBKEY) else { return MALFORMED };
        if key.verify(sig, &DOMAIN_NONE, &HASH_ID_RAW, message) { OK } else { REJECTED }
    }
}

#[cfg(any(feature = "pq512", feature = "pq1024"))]
mod pqclean;

#[cfg(any(feature = "pq512", feature = "pq1024"))]
mod scheme {
    use super::{pqclean, vectors, OK, REJECTED};
    pub use vectors::{
        X_MESSAGE as MESSAGE, X_MESSAGE_BAD as MESSAGE_BAD, X_SIG as SIG, X_SIG_BAD as SIG_BAD,
        X_SIG_BADPAD as SIG_BADPAD,
    };

    pub fn verify(sig: &[u8], message: &[u8]) -> i8 {
        if pqclean::verify(sig, message, &vectors::X_PUBKEY) { OK } else { REJECTED }
    }
}

fn program_entry() -> i8 {
    let argv = ckb_std::env::argv();
    let Some(mode) = argv.first() else { return USAGE };
    match mode.to_bytes() {
        b"base" => OK,
        b"valid" => scheme::verify(&scheme::SIG, &scheme::MESSAGE),
        b"bad" => scheme::verify(&scheme::SIG_BAD, &scheme::MESSAGE),
        b"badmsg" => scheme::verify(&scheme::SIG, &scheme::MESSAGE_BAD),
        b"badpad" => scheme::verify(&scheme::SIG_BADPAD, &scheme::MESSAGE),
        _ => USAGE,
    }
}
