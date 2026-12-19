//! Lock script. Args: the 32-byte Merkle root of the owner's leaves.
//! The spend format and every rule live in `pqr-core`; this file only wires syscalls in.
#![no_std]
#![no_main]

use ckb_std::{default_alloc, entry};
use pqr_core::chain::{args32, Chain};

include!(concat!(env!("OUT_DIR"), "/tripwire.rs"));

default_alloc!(16384, 1048576, 64);
entry!(program_entry);

fn program_entry() -> i8 {
    let result = args32().and_then(|root| pqr_core::lock::verify(&Chain, &root, &TRIPWIRE_TYPE_HASH));
    match result {
        Ok(()) => 0,
        Err(error) => error.code(),
    }
}
