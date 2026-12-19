//! Harness for running the optimized RISC-V contracts from `build/` under ckb-testtool.
//!
//! What this cannot show: ckb-testtool does not enforce cell liveness, capacity rules or
//! pool policy. "The Tripwire cell is dead, so no transaction can name it as a dep" is a
//! full-node rule and is not exercised here.

pub mod keys;
pub mod tree;

use ckb_testtool::{
    builtin::ALWAYS_SUCCESS,
    ckb_error::Error as CkbError,
    ckb_types::{
        bytes::Bytes,
        core::{DepType, ScriptHashType, TransactionBuilder, TransactionView},
        packed::{CellDep, CellInput, CellOutput, OutPoint, Script, WitnessArgs},
        prelude::*,
    },
    context::Context,
};
use sha2::{Digest, Sha256, Sha512};
use std::{fs, ops::Range, path::PathBuf, time::SystemTime};

pub use keys::{Leaf, ShrincsSigner};
pub use tree::Tree;

/// The pool's per-transaction limit: a spend that needs more can never be relayed.
pub const MAX_CYCLES: u64 = 70_000_000;
/// Type args of the Tripwire cell the test lock is pinned to (scripts/build-contracts.sh).
pub const TEST_TRIPWIRE_ARGS: [u8; 32] = [0x7e; 32];
pub const REBUILD: &str = "scripts/build-contracts.sh test && scripts/build-contracts.sh release";
/// Where the content of `WitnessArgs.lock` starts: 16-byte table header, 4-byte length.
pub const LOCK_CONTENT_OFFSET: usize = 20;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn newest_mtime(dir: &PathBuf) -> SystemTime {
    let Ok(entries) = fs::read_dir(dir) else {
        return SystemTime::UNIX_EPOCH;
    };
    entries
        .flatten()
        .filter(|e| e.file_name() != "target")
        .map(|e| {
            let path = e.path();
            if path.is_dir() {
                newest_mtime(&path)
            } else {
                e.metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH)
            }
        })
        .max()
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

/// Loads `build/<label>/<name>`, refusing a binary older than any source that links into
/// it. `cargo test` does not rebuild RISC-V contracts, so without this a forgotten
/// rebuild tests the previous binary and makes a broken guard look unpinned.
pub fn read_bin(label: &str, name: &str) -> Bytes {
    let path = root().join("build").join(label).join(name);
    let built = fs::metadata(&path)
        .and_then(|m| m.modified())
        .unwrap_or_else(|_| panic!("missing {}; run {REBUILD}", path.display()));
    for source in [
        format!("contracts/{name}"),
        "pqr-core/src".into(),
        "shrincs-verify/src".into(),
    ] {
        assert!(
            newest_mtime(&root().join(&source)) <= built,
            "{label}/{name} is older than {source}; run {REBUILD}"
        );
    }
    Bytes::from(fs::read(path).unwrap())
}

pub fn ckb(n: u64) -> u64 {
    n * 100_000_000
}

pub fn dep(out_point: &OutPoint) -> CellDep {
    CellDep::new_builder()
        .out_point(out_point.clone())
        .dep_type(DepType::Code)
        .build()
}

/// `sha256(sha256(tag) || sha256(tag) || parts...)`, written out again for the tests.
pub fn tagged(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag);
    let mut h = Sha256::new();
    h.update(tag_hash);
    h.update(tag_hash);
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

pub fn witness_args(lock: Option<&[u8]>, input_type: Option<&[u8]>, output_type: Option<&[u8]>) -> Vec<u8> {
    let pack = |field: Option<&[u8]>| field.map(Bytes::copy_from_slice).pack();
    WitnessArgs::new_builder()
        .lock(pack(lock))
        .input_type(pack(input_type))
        .output_type(pack(output_type))
        .build()
        .as_slice()
        .to_vec()
}

pub fn witnesses_of(tx: &TransactionView) -> Vec<Vec<u8>> {
    tx.witnesses().into_iter().map(|w| w.raw_data().to_vec()).collect()
}

pub fn with_witnesses(tx: &TransactionView, witnesses: Vec<Vec<u8>>) -> TransactionView {
    tx.as_advanced_builder()
        .set_witnesses(witnesses.into_iter().map(|w| Bytes::from(w).pack()).collect())
        .build()
}

/// Replaces witness `index`, padding with empty witnesses if needed.
pub fn set_witness(tx: &TransactionView, index: usize, bytes: Vec<u8>) -> TransactionView {
    let mut witnesses = witnesses_of(tx);
    if witnesses.len() <= index {
        witnesses.resize(index + 1, vec![]);
    }
    witnesses[index] = bytes;
    with_witnesses(tx, witnesses)
}

/// The sighash rule, computed from whole witnesses in memory:
/// `SHA-512(domain | tx hash | len|w for the group's first witness with `zeroed` cleared,
/// the group's other witnesses, then every witness past the last input)`.
pub fn sighash(tx: &TransactionView, domain: &[u8; 16], group: &[usize], zeroed: Range<usize>) -> [u8; 64] {
    let witnesses = witnesses_of(tx);
    let mut h = Sha512::new();
    h.update(domain);
    h.update(tx.hash().as_slice());
    let mut put = |w: &[u8]| {
        h.update((w.len() as u64).to_le_bytes());
        h.update(w);
    };
    let mut first = witnesses[group[0]].clone();
    first[zeroed].fill(0);
    put(&first);
    group[1..].iter().filter_map(|i| witnesses.get(*i)).for_each(|w| put(w));
    witnesses.iter().skip(tx.inputs().len()).for_each(|w| put(w));
    h.finalize().into()
}

/// `version | keys | depth | proof | signatures`.
pub fn spend_bytes(leaf: &[u8], proof: &[[u8; 32]], signatures: &[u8]) -> Vec<u8> {
    [leaf, &[proof.len() as u8], &proof.concat(), signatures].concat()
}

pub struct World {
    pub ctx: Context,
    pub lock_code: OutPoint,
    pub tripwire_code: OutPoint,
    pub always_code: OutPoint,
    pub always_lock: Script,
    /// The live Tripwire cell the test lock is pinned to.
    pub tripwire_cell: OutPoint,
}

impl World {
    pub fn new() -> Self {
        Self::with_tripwire_binary("test")
    }

    /// `label` picks the Tripwire build: "test" (public test key) or "release".
    pub fn with_tripwire_binary(label: &str) -> Self {
        let mut ctx = Context::default();
        let lock_code = ctx.deploy_cell(read_bin("test", "pqr-lock"));
        let tripwire_code = ctx.deploy_cell(read_bin(label, "tripwire"));
        let always_code = ctx.deploy_cell(ALWAYS_SUCCESS.clone());
        let always_lock = ctx.build_script(&always_code, Bytes::new()).unwrap();
        let mut world = Self {
            ctx,
            lock_code,
            tripwire_code,
            always_code,
            always_lock,
            tripwire_cell: OutPoint::default(),
        };
        let tripwire = world.tripwire_script(&TEST_TRIPWIRE_ARGS);
        // The Tripwire locks itself: see the creation rule.
        world.tripwire_cell = world.cell(ckb(200), &tripwire, Some(&tripwire));
        world
    }

    fn data2_script(&mut self, code: &OutPoint, args: &[u8]) -> Script {
        self.ctx
            .build_script_with_hash_type(code, ScriptHashType::Data2, Bytes::copy_from_slice(args))
            .unwrap()
    }

    /// The lock, for arbitrary args (a valid lock has a 32-byte Merkle root).
    pub fn lock_script(&mut self, args: &[u8]) -> Script {
        let code = self.lock_code.clone();
        self.data2_script(&code, args)
    }

    pub fn tripwire_script(&mut self, args: &[u8]) -> Script {
        let code = self.tripwire_code.clone();
        self.data2_script(&code, args)
    }

    pub fn cell(&mut self, capacity: u64, lock: &Script, type_: Option<&Script>) -> OutPoint {
        let output = CellOutput::new_builder()
            .capacity(capacity)
            .lock(lock.clone())
            .type_(type_.cloned().pack())
            .build();
        self.ctx.create_cell(output, Bytes::new())
    }

    pub fn code_deps(&self) -> Vec<CellDep> {
        vec![dep(&self.lock_code), dep(&self.tripwire_code), dep(&self.always_code)]
    }

    pub fn tripwire_dep(&self) -> CellDep {
        dep(&self.tripwire_cell)
    }

    /// An unsigned transaction spending `inputs` into one always-success output.
    pub fn tx(&self, inputs: &[OutPoint], extra_deps: &[CellDep]) -> TransactionView {
        let output = CellOutput::new_builder()
            .capacity(ckb(100))
            .lock(self.always_lock.clone())
            .build();
        TransactionBuilder::default()
            .inputs(inputs.iter().map(|o| CellInput::new(o.clone(), 0)))
            .output(output)
            .output_data(Bytes::new().pack())
            .cell_deps(self.code_deps())
            .cell_deps(extra_deps.to_vec())
            .build()
    }

    /// An unsigned transaction spending `count` cells locked to `root`.
    pub fn spend(&mut self, root: &[u8; 32], count: usize, extra_deps: &[CellDep]) -> TransactionView {
        let lock = self.lock_script(root);
        let inputs: Vec<OutPoint> = (0..count).map(|_| self.cell(ckb(200), &lock, None)).collect();
        self.tx(&inputs, extra_deps)
    }

    pub fn run(&self, tx: &TransactionView) -> Result<u64, CkbError> {
        self.ctx.verify_tx(tx, MAX_CYCLES)
    }
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

/// Signs `tx` for the lock group at input indexes `group`, proving leaf `index` of `tree`.
/// Witness `group[0]` is replaced; any `input_type`/`output_type` given is kept in it.
pub fn sign_lock(
    tx: &TransactionView,
    group: &[usize],
    tree: &Tree,
    index: usize,
    leaf: &Leaf,
    input_type: Option<&[u8]>,
) -> TransactionView {
    sign_lock_with(
        tx,
        group,
        tree,
        index,
        leaf,
        input_type,
        pqr_core::sighash::LOCK_DOMAIN,
        pqr_core::SHRINCS_CONTEXT,
    )
}

/// As `sign_lock`, with the sighash domain and SHRINCS context exposed for negative tests.
#[allow(clippy::too_many_arguments)]
pub fn sign_lock_with(
    tx: &TransactionView,
    group: &[usize],
    tree: &Tree,
    index: usize,
    leaf: &Leaf,
    input_type: Option<&[u8]>,
    domain: &[u8; 16],
    shrincs_context: &[u8],
) -> TransactionView {
    let leaf_bytes = leaf.bytes();
    let proof = tree.proof(index);
    let unsigned = spend_bytes(&leaf_bytes, &proof, &vec![0; leaf.signatures_size()]);
    let signatures_at = LOCK_CONTENT_OFFSET + unsigned.len() - leaf.signatures_size();
    let placeholder = set_witness(tx, group[0], witness_args(Some(&unsigned), input_type, None));
    let end = LOCK_CONTENT_OFFSET + unsigned.len();
    let digest = sighash(&placeholder, domain, group, signatures_at..end);
    let signatures = leaf.sign(&digest, shrincs_context);
    assert_eq!(signatures.len(), leaf.signatures_size());
    let spend = spend_bytes(&leaf_bytes, &proof, &signatures);
    set_witness(tx, group[0], witness_args(Some(&spend), input_type, None))
}

/// Script exit code from a failed verification, parsed from the CKB error text.
pub fn exit_code(error: &CkbError) -> Option<i8> {
    let text = format!("{error}");
    let start = text.find("error code ")? + "error code ".len();
    let digits: String = text[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    digits.parse().ok()
}

#[track_caller]
pub fn assert_rejected(result: Result<u64, CkbError>, want: pqr_core::Error) {
    match result {
        Ok(cycles) => panic!("transaction ACCEPTED ({cycles} cycles), expected {want:?}"),
        Err(e) => assert_eq!(
            exit_code(&e),
            Some(want.code()),
            "expected {want:?} ({}), got: {e}",
            want.code()
        ),
    }
}

#[track_caller]
pub fn assert_accepted(result: Result<u64, CkbError>) -> u64 {
    result.unwrap_or_else(|e| panic!("transaction REJECTED: {e}"))
}
