//! BIP-340 style tagged SHA-256: `sha256(sha256(tag) || sha256(tag) || parts...)`.

use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

pub fn tagged_hash(tag: &[u8], parts: &[&[u8]]) -> Hash {
    let tag_hash = Sha256::digest(tag);
    let mut h = Sha256::new();
    h.update(tag_hash);
    h.update(tag_hash);
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}
