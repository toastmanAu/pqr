//! The transaction as a running CKB script sees it, through syscalls.

use crate::lock::CellDeps;
use crate::sighash::{Scope, Tx};
use crate::tagged::Hash;
use crate::Error;
use ckb_std::ckb_constants::{CellField, InputField, Source};
use ckb_std::error::SysError;
use ckb_std::syscalls;

pub struct Chain;

/// A loaded length, whether or not the buffer was big enough to hold it all.
fn length(result: Result<usize, SysError>) -> Result<Option<usize>, Error> {
    match result {
        Ok(n) | Err(SysError::LengthNotEnough(n)) => Ok(Some(n)),
        Err(SysError::IndexOutOfBound) => Ok(None),
        Err(_) => Err(Error::Syscall),
    }
}

impl Tx for Chain {
    fn tx_hash(&self) -> Result<[u8; 32], Error> {
        let mut hash = [0u8; 32];
        match syscalls::load_tx_hash(&mut hash, 0) {
            Ok(32) => Ok(hash),
            _ => Err(Error::Syscall),
        }
    }

    fn input_count(&self) -> Result<usize, Error> {
        let mut since = [0u8; 8];
        let mut count = 0;
        while length(syscalls::load_input_by_field(
            &mut since,
            0,
            count,
            Source::Input,
            InputField::Since,
        ))?
        .is_some()
        {
            count += 1;
        }
        Ok(count)
    }

    fn witness(&self, scope: Scope, index: usize, offset: usize, buf: &mut [u8]) -> Result<Option<usize>, Error> {
        let source = match scope {
            Scope::Group => Source::GroupInput,
            Scope::All => Source::Input,
        };
        length(syscalls::load_witness(buf, offset, index, source))
    }
}

impl CellDeps for Chain {
    fn has_dep_with_type(&self, type_hash: &Hash) -> Result<bool, Error> {
        let mut found = [0u8; 32];
        for index in 0.. {
            match syscalls::load_cell_by_field(&mut found, 0, index, Source::CellDep, CellField::TypeHash) {
                Ok(32) if &found == type_hash => return Ok(true),
                Ok(_) | Err(SysError::ItemMissing) => {}
                Err(SysError::IndexOutOfBound) => return Ok(false),
                Err(_) => return Err(Error::Syscall),
            }
        }
        Ok(false)
    }
}

/// Number of cells of the running script's group on one side of the transaction.
pub fn group_count(source: Source) -> Result<usize, Error> {
    let mut capacity = [0u8; 8];
    let mut count = 0;
    while length(syscalls::load_cell_by_field(
        &mut capacity,
        0,
        count,
        source,
        CellField::Capacity,
    ))?
    .is_some()
    {
        count += 1;
    }
    Ok(count)
}

/// The running script's args, which must be exactly 32 bytes.
///
/// A `Script` with 32-byte args serializes to 85 bytes: a 16-byte table header,
/// code hash (32), hash type (1), then the args as length (4) | bytes (32).
pub fn args32() -> Result<Hash, Error> {
    let mut script = [0u8; 85];
    match syscalls::load_script(&mut script, 0) {
        Ok(85) => Ok(script[53..].try_into().expect("32 bytes")),
        Ok(_) | Err(SysError::LengthNotEnough(_)) => Err(Error::ArgsLength),
        Err(_) => Err(Error::Syscall),
    }
}
