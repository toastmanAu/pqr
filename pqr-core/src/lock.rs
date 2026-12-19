//! The whole decision the lock makes, over an abstract transaction.

use crate::sighash::{sighash, Scope, Tx, LOCK_DOMAIN};
use crate::spend::{self, MAX_SPEND_SIZE};
use crate::tagged::Hash;
use crate::witness::{field_content, FIELD_LOCK};
use crate::{merkle, secp256k1_ecdsa, Error, SHRINCS_CONTEXT};

pub trait CellDeps {
    /// Whether some cell dep of the transaction has a type script with this hash.
    fn has_dep_with_type(&self, type_hash: &Hash) -> Result<bool, Error>;
}

/// Accepts iff the first witness of the script group proves a leaf under `root` and
/// carries every signature that leaf's version demands. Cheap checks run first.
pub fn verify<T: Tx + CellDeps>(tx: &T, root: &Hash, tripwire_type_hash: &Hash) -> Result<(), Error> {
    let field = field_content(tx, Scope::Group, 0, FIELD_LOCK)?;
    if field.len() > MAX_SPEND_SIZE {
        return Err(Error::FieldTooLarge);
    }
    let mut buf = [0u8; MAX_SPEND_SIZE];
    let bytes = &mut buf[..field.len()];
    tx.witness(Scope::Group, 0, field.start, bytes)?.ok_or(Error::Syscall)?;
    let spend = spend::parse(bytes)?;

    if &merkle::root(spend.leaf, spend.proof)? != root {
        return Err(Error::RootMismatch);
    }
    if spend.requirements.tripwire && !tx.has_dep_with_type(tripwire_type_hash)? {
        return Err(Error::TripwireMissing);
    }

    let digest = sighash(tx, LOCK_DOMAIN, field.start + spend.signatures_offset..field.end)?;
    if let (Some(key), Some(signature)) = (spend.secp256k1_key, spend.secp256k1_signature) {
        secp256k1_ecdsa::verify(key, &digest, signature)?;
    }
    if let (Some(key), Some(signature)) = (spend.shrincs_key, spend.shrincs_signature) {
        shrincs_verify::verify(key, &digest, SHRINCS_CONTEXT, signature).map_err(|_| Error::ShrincsVerify)?;
    }
    Ok(())
}
