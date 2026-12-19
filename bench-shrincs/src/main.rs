//! SHRINCS verification cycle benchmark for CKB-VM. argv[0] names an embedded case
//! (or `base` for startup cost only). Exit 0 = accepted, 1 = rejected, 3 = no such case.
#![no_std]
#![no_main]

mod vectors;

use ckb_std::{default_alloc, entry};

default_alloc!(16384, 1048576, 64);
entry!(program_entry);

pub struct Case {
    pub name: &'static [u8],
    pub pubkey: &'static [u8],
    pub message: &'static [u8],
    pub ctx: &'static [u8],
    pub signature: &'static [u8],
}

fn program_entry() -> i8 {
    let argv = ckb_std::env::argv();
    let Some(wanted) = argv.first().map(|a| a.to_bytes()) else { return 3 };
    if wanted == b"base" {
        return 0;
    }
    let Some(case) = vectors::CASES.iter().find(|c| c.name == wanted) else { return 3 };
    match shrincs_verify::verify(case.pubkey, case.message, case.ctx, case.signature) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}
