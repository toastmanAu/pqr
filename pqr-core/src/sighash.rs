//! The 32-byte message every signature in a spend signs:
//!
//! ```text
//! SHA-256( domain (16)
//!        | transaction hash (32)
//!        | len | first witness of the script group, signatures hashed as zeros
//!        | len | every other witness of the script group, in order
//!        | len | every witness at an index past the last input, in order )
//! ```
//!
//! `len` is the witness length as 8 little-endian bytes. This is the shape of CKB's
//! `sighash_all`, with SHA-256 in place of blake2b so that the result is directly a
//! secp256k1 ECDSA-with-SHA-256 digest. SHRINCS signs the same 32 bytes. Witnesses are streamed, so their size is not capped
//! (the genesis secp256k1 lock refuses any it hashes over 32 KiB).

use crate::Error;
use core::ops::Range;
use sha2::{Digest, Sha256};

pub const LOCK_DOMAIN: &[u8; 16] = b"pqr/lock/v0\0\0\0\0\0";
pub const TRIPWIRE_DOMAIN: &[u8; 16] = b"pqr/tripwire/v0\0";
pub const DIGEST_SIZE: usize = 32;
const CHUNK: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Index counts the inputs of the running script's group.
    Group,
    /// Index counts all witnesses of the transaction.
    All,
}

/// What the sighash needs from the transaction. Implemented over syscalls in the
/// contracts and over plain vectors in tests.
pub trait Tx {
    fn tx_hash(&self) -> Result<[u8; 32], Error>;
    fn input_count(&self) -> Result<usize, Error>;
    /// Copies bytes of a witness, from `offset`, into `buf` (as many as fit) and returns
    /// how many bytes the witness has from `offset` on. `None` when there is no such witness.
    fn witness(&self, scope: Scope, index: usize, offset: usize, buf: &mut [u8]) -> Result<Option<usize>, Error>;
}

/// Hashes `len | witness`, with the bytes in `zeroed` replaced by zeros. Returns false
/// when the witness does not exist.
fn absorb<T: Tx>(h: &mut Sha256, tx: &T, scope: Scope, index: usize, zeroed: &Range<usize>) -> Result<bool, Error> {
    let mut buf = [0u8; CHUNK];
    let Some(size) = tx.witness(scope, index, 0, &mut buf)? else {
        return Ok(false);
    };
    h.update((size as u64).to_le_bytes());
    let mut offset = 0;
    while offset < size {
        let n = CHUNK.min(size - offset);
        // The first chunk is already loaded; a later read must agree on the size.
        if offset > 0 && tx.witness(scope, index, offset, &mut buf)? != Some(size - offset) {
            return Err(Error::Syscall);
        }
        let (from, to) = (
            zeroed.start.clamp(offset, offset + n),
            zeroed.end.clamp(offset, offset + n),
        );
        buf[from - offset..to - offset].fill(0);
        h.update(&buf[..n]);
        offset += n;
    }
    Ok(true)
}

/// `zeroed` is the byte range of the signatures inside the group's first witness.
pub fn sighash<T: Tx>(tx: &T, domain: &[u8; 16], zeroed: Range<usize>) -> Result<[u8; DIGEST_SIZE], Error> {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(tx.tx_hash()?);
    if !absorb(&mut h, tx, Scope::Group, 0, &zeroed)? {
        return Err(Error::WitnessMissing);
    }
    let nothing = 0..0;
    let mut index = 1;
    while absorb(&mut h, tx, Scope::Group, index, &nothing)? {
        index += 1;
    }
    let mut index = tx.input_count()?;
    while absorb(&mut h, tx, Scope::All, index, &nothing)? {
        index += 1;
    }
    Ok(h.finalize().into())
}
