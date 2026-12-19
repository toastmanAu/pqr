//! `pqr-tool script-hash <binary> <args-hex>` prints the hash of the script that runs
//! `<binary>` by its data hash (hash type `data2`) with the given args.
//! `pqr-tool data-hash <binary>` prints the binary's CKB data hash.
//! `pqr-tool key-check <binary> test|release` fails unless the binary holds exactly the
//! Tripwire key that build is meant to have, and not the other one.

use blake2b_ref::Blake2bBuilder;
use std::{env, fs, process::exit};

/// Molecule byte for `ScriptHashType::Data2`: code located by data hash, newest VM.
const HASH_TYPE_DATA2: u8 = 4;

fn ckb_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2bBuilder::new(32).personal(b"ckb-default-hash").build();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

/// A `Script` table: total size, three field offsets, then code hash, hash type and
/// the args as a length-prefixed byte string. All integers little-endian u32.
fn script(code_hash: &[u8; 32], hash_type: u8, args: &[u8]) -> Vec<u8> {
    let total = 16 + 32 + 1 + 4 + args.len() as u32;
    [
        &total.to_le_bytes()[..],
        &16u32.to_le_bytes(),
        &48u32.to_le_bytes(),
        &49u32.to_le_bytes(),
        code_hash,
        &[hash_type],
        &(args.len() as u32).to_le_bytes(),
        args,
    ]
    .concat()
}

fn main() {
    let argv: Vec<String> = env::args().collect();
    let read = |path: &String| {
        fs::read(path).unwrap_or_else(|e| {
            eprintln!("{path}: {e}");
            exit(1)
        })
    };
    let out = match argv.iter().map(String::as_str).collect::<Vec<_>>()[1..] {
        ["data-hash", _] => ckb_hash(&read(&argv[2])),
        ["script-hash", _, args] => {
            let args = hex::decode(args.trim_start_matches("0x")).unwrap_or_else(|e| {
                eprintln!("args: {e}");
                exit(1)
            });
            ckb_hash(&script(&ckb_hash(&read(&argv[2])), HASH_TYPE_DATA2, &args))
        }
        ["key-check", _, build] => {
            let binary = read(&argv[2]);
            let holds = |key: &[u8]| binary.windows(key.len()).any(|w| w == key);
            let (test, nums) = (
                holds(&pqr_core::tripwire::TEST_KEY),
                holds(&pqr_core::tripwire::NUMS_KEY),
            );
            let ok = match build {
                "test" => test && !nums,
                "release" => nums && !test,
                _ => false,
            };
            if !ok {
                eprintln!(
                    "{}: wrong keys for a {build} build (test key: {test}, unknown-key point: {nums})",
                    argv[2]
                );
                exit(1)
            }
            return;
        }
        _ => {
            eprintln!("usage: pqr-tool data-hash <binary> | script-hash <binary> <args-hex> | key-check <binary> test|release");
            exit(2)
        }
    };
    println!("{}", hex::encode(out));
}
