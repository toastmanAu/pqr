//! Finds a field inside a `WitnessArgs` table without loading the whole witness.
//!
//! `WitnessArgs` is a molecule table of three optional byte strings:
//! `total (4) | offset[3] (4 each) | lock | input_type | output_type`, all little-endian.
//! A present field is `length (4) | content`; an absent one is zero bytes long.

use crate::sighash::{Scope, Tx};
use crate::Error;
use core::ops::Range;

pub const FIELD_LOCK: usize = 0;
pub const FIELD_INPUT_TYPE: usize = 1;
pub const FIELD_COUNT: usize = 3;
const HEADER_SIZE: usize = 4 + 4 * FIELD_COUNT;

fn u32_at(bytes: &[u8], i: usize) -> usize {
    u32::from_le_bytes(bytes[i..i + 4].try_into().expect("4 bytes")) as usize
}

/// Byte range, within the witness, of the content of `field`.
pub fn field_content<T: Tx>(tx: &T, scope: Scope, index: usize, field: usize) -> Result<Range<usize>, Error> {
    let mut header = [0u8; HEADER_SIZE];
    let size = tx.witness(scope, index, 0, &mut header)?.ok_or(Error::WitnessMissing)?;
    if size < HEADER_SIZE || u32_at(&header, 0) != size {
        return Err(Error::WitnessMalformed);
    }
    // Field boundaries: the three offsets, then the end of the table.
    let bounds = [u32_at(&header, 4), u32_at(&header, 8), u32_at(&header, 12), size];
    if bounds[0] != HEADER_SIZE || bounds.windows(2).any(|w| w[0] > w[1]) {
        return Err(Error::WitnessMalformed);
    }
    let (start, end) = (bounds[field], bounds[field + 1]);
    if start == end {
        return Err(Error::FieldAbsent);
    }
    if end - start < 4 {
        return Err(Error::WitnessMalformed);
    }
    let mut length = [0u8; 4];
    tx.witness(scope, index, start, &mut length)?.ok_or(Error::Syscall)?;
    if u32_at(&length, 0) != end - start - 4 {
        return Err(Error::WitnessMalformed);
    }
    Ok(start + 4..end)
}
