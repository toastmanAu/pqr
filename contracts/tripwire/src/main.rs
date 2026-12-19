//! Type script of the Tripwire cell. Args: a 32-byte one-time id.
//!
//! The script's group may take exactly two shapes:
//! - no input, one output: creation. The args must be the id derived from the
//!   transaction's first input, so this type script can come into being once. The cell's
//!   lock must be this same script: were it anyone's key, that person could veto the
//!   destruction and keep elliptic-curve leaves alive after secp256k1 is broken.
//! - one input, no output: destruction. `WitnessArgs.input_type` must hold a secp256k1
//!   signature of the transaction under the Tripwire key.
//!
//! Run as a lock, the group is always "one input, no output", so the lock demands the
//! same signature and nothing else. Destroying the cell therefore verifies it twice.
//!
//! Moving the cell (one in, one out) is refused: a forger who could sign for the key
//! would otherwise keep the cell alive and elliptic-curve leaves spendable.
#![no_std]
#![no_main]

use ckb_std::ckb_constants::{CellField, Source};
use ckb_std::error::SysError;
use ckb_std::{default_alloc, entry, syscalls};
use pqr_core::chain::{args32, group_count, Chain};
use pqr_core::secp256k1_ecdsa::{self, PUBLIC_KEY_SIZE, SIGNATURE_SIZE};
use pqr_core::sighash::{sighash, Scope, Tx, TRIPWIRE_DOMAIN};
use pqr_core::tripwire::{type_id, CELL_INPUT_SIZE};
use pqr_core::witness::{field_content, FIELD_INPUT_TYPE};
use pqr_core::Error;

#[cfg(not(feature = "test-key"))]
use pqr_core::tripwire::NUMS_KEY as CHOSEN_KEY;
#[cfg(feature = "test-key")]
use pqr_core::tripwire::TEST_KEY as CHOSEN_KEY;

/// A static read through `black_box`, so the key stays in the binary as 33 contiguous
/// bytes. `pqr-tool key-check` looks for exactly those bytes to tell a test build from
/// a release build; a constant this short would otherwise be folded into instructions.
static KEY: [u8; PUBLIC_KEY_SIZE] = CHOSEN_KEY;

default_alloc!(16384, 1048576, 64);
entry!(program_entry);

/// Index, among all outputs, of the one output carrying this type script.
fn own_output_index() -> Result<u64, Error> {
    let mut own = [0u8; 32];
    if syscalls::load_script_hash(&mut own, 0) != Ok(32) {
        return Err(Error::Syscall);
    }
    let mut found = [0u8; 32];
    for index in 0.. {
        match syscalls::load_cell_by_field(&mut found, 0, index, Source::Output, CellField::TypeHash) {
            Ok(32) if found == own => return Ok(index as u64),
            Ok(_) | Err(SysError::ItemMissing) => {}
            _ => return Err(Error::Syscall),
        }
    }
    Err(Error::Syscall)
}

fn check_creation(id: &[u8; 32]) -> Result<(), Error> {
    let mut first_input = [0u8; CELL_INPUT_SIZE];
    if syscalls::load_input(&mut first_input, 0, 0, Source::Input) != Ok(CELL_INPUT_SIZE) {
        return Err(Error::Syscall);
    }
    if &type_id(&first_input, own_output_index()?) != id {
        return Err(Error::TripwireTypeId);
    }
    let (mut own, mut lock) = ([0u8; 32], [0u8; 32]);
    let loaded = syscalls::load_script_hash(&mut own, 0) == Ok(32)
        && syscalls::load_cell_by_field(&mut lock, 0, 0, Source::GroupOutput, CellField::LockHash) == Ok(32);
    if !loaded {
        return Err(Error::Syscall);
    }
    if lock != own {
        return Err(Error::TripwireLock);
    }
    Ok(())
}

fn check_destruction() -> Result<(), Error> {
    let field = field_content(&Chain, Scope::Group, 0, FIELD_INPUT_TYPE)?;
    let mut signature = [0u8; SIGNATURE_SIZE];
    if field.len() != SIGNATURE_SIZE {
        return Err(Error::SpendMalformed);
    }
    Chain
        .witness(Scope::Group, 0, field.start, &mut signature)?
        .ok_or(Error::Syscall)?;
    let digest = sighash(&Chain, TRIPWIRE_DOMAIN, field)?;
    secp256k1_ecdsa::verify(core::hint::black_box(&KEY), &digest, &signature)
}

fn run() -> Result<(), Error> {
    let id = args32()?;
    match (group_count(Source::GroupInput)?, group_count(Source::GroupOutput)?) {
        (0, 1) => check_creation(&id),
        (1, 0) => check_destruction(),
        _ => Err(Error::TripwireShape),
    }
}

fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(error) => error.code(),
    }
}
