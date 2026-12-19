//! Compiles the Tripwire cell's type script hash into the lock. It plays the part of
//! the consensus constant in the Bitcoin proposal: one fixed cell for every user.

use std::{env, fs, path::PathBuf};

const VAR: &str = "PQR_TRIPWIRE_TYPE_HASH";

fn main() {
    println!("cargo:rerun-if-env-changed={VAR}");
    let hex =
        env::var(VAR).unwrap_or_else(|_| panic!("{VAR} must be set to the Tripwire type script hash (64 hex digits)"));
    let hex = hex.trim_start_matches("0x");
    assert!(
        hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "{VAR} must be 64 hex digits"
    );
    let bytes: Vec<String> = (0..32).map(|i| format!("0x{}", &hex[2 * i..2 * i + 2])).collect();
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("tripwire.rs");
    fs::write(
        out,
        format!("pub const TRIPWIRE_TYPE_HASH: [u8; 32] = [{}];\n", bytes.join(", ")),
    )
    .unwrap();
}
