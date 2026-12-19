//! SQIsign level 1 (round-2 parameters) verification cycle benchmark for CKB-VM.
//! The verifier is the official C reference, verification-only sources, linked in by
//! build.rs. argv[0] picks the scenario, so every scenario runs the SAME binary:
//!   base  : return immediately (startup + allocator cost)
//!   valid : verify the official KAT signature               -> exit 0
//!   bad   : verify the same signature with one bit flipped  -> exit 1 (negative control)
//!   badmsg: verify the good signature over a message with one bit flipped -> exit 1;
//!           this one runs the whole verification and fails at the final hash check
//!   flip N: verify the signature with bit N flipped (decimal), for exploring where a
//!           forgery is rejected; not part of the published line
#![no_std]
#![no_main]

use ckb_std::{default_alloc, entry};

// The C code does not allocate; keep the heap small so the stack has the rest of the 4 MB.
default_alloc!(4096, 65536, 64);
entry!(program_entry);

mod vectors;

const OK: i8 = 0;
const REJECTED: i8 = 1;
const USAGE: i8 = 3;

extern "C" {
    /// `sqisign_verify` after the reference's per-variant renaming
    /// (include/sqisign_namespace.h). Returns 0 when the signature is valid.
    #[link_name = "sqisign_lvl1_ref_sqisign_verify"]
    fn sqisign_verify(m: *const u8, mlen: u64, sig: *const u8, siglen: u64, pk: *const u8) -> i32;
}

/// Reached only if the C code calls abort, printf or randombytes (c/shim.c).
#[no_mangle]
extern "C" fn bench_trap(code: i32) -> ! {
    ckb_std::syscalls::exit(code as i8)
}

fn verify(sig: &[u8; 148]) -> i8 {
    verify_message(sig, &vectors::MESSAGE)
}

fn verify_message(sig: &[u8; 148], msg: &[u8]) -> i8 {
    // SAFETY: all pointers are to live arrays of the stated lengths; the public key is
    // the fixed 65 bytes the reference reads.
    let ret = unsafe {
        sqisign_verify(msg.as_ptr(), msg.len() as u64, sig.as_ptr(), sig.len() as u64, vectors::PUBKEY.as_ptr())
    };
    if ret == 0 { OK } else { REJECTED }
}

fn parse_decimal(text: &[u8]) -> Option<usize> {
    if text.is_empty() || text.len() > 6 {
        return None;
    }
    text.iter().try_fold(0usize, |acc, &c| c.is_ascii_digit().then(|| acc * 10 + (c - b'0') as usize))
}

fn program_entry() -> i8 {
    let argv = ckb_std::env::argv();
    let Some(mode) = argv.first() else { return USAGE };
    match mode.to_bytes() {
        b"base" => OK,
        b"valid" => verify(&vectors::SIG),
        b"bad" => verify(&vectors::SIG_BAD),
        b"badmsg" => {
            let mut msg = vectors::MESSAGE;
            msg[0] ^= 1;
            verify_message(&vectors::SIG, &msg)
        }
        b"flip" => {
            let Some(bit) = argv.get(1).and_then(|a| parse_decimal(a.to_bytes())) else { return USAGE };
            if bit >= vectors::SIG.len() * 8 {
                return USAGE;
            }
            let mut sig = vectors::SIG;
            sig[bit / 8] ^= 1 << (bit % 8);
            verify(&sig)
        }
        _ => USAGE,
    }
}
