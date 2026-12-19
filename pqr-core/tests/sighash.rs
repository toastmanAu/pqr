//! The streaming sighash against a direct, whole-buffer computation of the same rule,
//! and the WitnessArgs field finder against hand-built tables.

use pqr_core::sighash::{sighash, Scope, Tx, LOCK_DOMAIN, TRIPWIRE_DOMAIN};
use pqr_core::witness::{field_content, FIELD_INPUT_TYPE, FIELD_LOCK};
use pqr_core::Error;
use sha2::{Digest, Sha256};

struct MockTx {
    hash: [u8; 32],
    inputs: usize,
    /// Absolute input indexes of the script group.
    group: Vec<usize>,
    witnesses: Vec<Vec<u8>>,
}

impl Tx for MockTx {
    fn tx_hash(&self) -> Result<[u8; 32], Error> {
        Ok(self.hash)
    }
    fn input_count(&self) -> Result<usize, Error> {
        Ok(self.inputs)
    }
    fn witness(&self, scope: Scope, index: usize, offset: usize, buf: &mut [u8]) -> Result<Option<usize>, Error> {
        let absolute = match scope {
            Scope::Group => self.group.get(index).copied(),
            Scope::All => Some(index),
        };
        let Some(w) = absolute.and_then(|i| self.witnesses.get(i)) else {
            return Ok(None);
        };
        let rest = &w[offset.min(w.len())..];
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        Ok(Some(rest.len()))
    }
}

fn witness_args(fields: [Option<&[u8]>; 3]) -> Vec<u8> {
    let encoded: Vec<Vec<u8>> = fields
        .iter()
        .map(|f| f.map_or(vec![], |c| [&(c.len() as u32).to_le_bytes()[..], c].concat()))
        .collect();
    let mut offset = 16u32;
    let mut out = vec![0u8; 4];
    for field in &encoded {
        out.extend(offset.to_le_bytes());
        offset += field.len() as u32;
    }
    out.extend(encoded.concat());
    out[..4].copy_from_slice(&offset.to_le_bytes());
    out
}

/// The rule written the obvious way, with every witness in memory.
fn direct(tx: &MockTx, domain: &[u8; 16], zeroed: std::ops::Range<usize>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(tx.hash);
    let mut put = |w: &[u8]| {
        h.update((w.len() as u64).to_le_bytes());
        h.update(w);
    };
    let mut first = tx.witnesses[tx.group[0]].clone();
    first[zeroed].fill(0);
    put(&first);
    tx.group[1..]
        .iter()
        .filter_map(|i| tx.witnesses.get(*i))
        .for_each(|w| put(w));
    tx.witnesses.iter().skip(tx.inputs).for_each(|w| put(w));
    h.finalize().into()
}

fn sample() -> MockTx {
    // Sizes straddle the 1024-byte chunk the streaming hash reads in.
    let big: Vec<u8> = (0..5000u32).map(|i| (i * 7 + 3) as u8).collect();
    MockTx {
        hash: [0x11; 32],
        inputs: 3,
        group: vec![1, 2],
        witnesses: vec![
            vec![0xEE; 70],
            big,
            vec![0x22; 1024],
            vec![0x33; 1025],
            vec![],
            vec![0x44; 9],
        ],
    }
}

#[test]
fn streaming_matches_the_direct_computation() {
    let tx = sample();
    for zeroed in [0..0, 10..20, 1000..1030, 1024..2048, 4990..5000, 0..5000] {
        assert_eq!(
            sighash(&tx, LOCK_DOMAIN, zeroed.clone()).unwrap(),
            direct(&tx, LOCK_DOMAIN, zeroed)
        );
    }
}

#[test]
fn every_committed_part_changes_the_digest() {
    let base = sighash(&sample(), LOCK_DOMAIN, 10..20).unwrap();
    let changed = |edit: &dyn Fn(&mut MockTx)| {
        let mut tx = sample();
        edit(&mut tx);
        sighash(&tx, LOCK_DOMAIN, 10..20).unwrap()
    };
    assert_ne!(base, sighash(&sample(), TRIPWIRE_DOMAIN, 10..20).unwrap(), "domain");
    assert_ne!(base, changed(&|t| t.hash[31] ^= 1), "transaction hash");
    assert_ne!(
        base,
        changed(&|t| t.witnesses[1][9] ^= 1),
        "first witness, before the signatures"
    );
    assert_ne!(
        base,
        changed(&|t| t.witnesses[1][20] ^= 1),
        "first witness, after the signatures"
    );
    assert_ne!(base, changed(&|t| t.witnesses[1].push(0)), "first witness length");
    assert_ne!(base, changed(&|t| t.witnesses[2][0] ^= 1), "second group witness");
    assert_ne!(base, changed(&|t| t.witnesses[3][1024] ^= 1), "extra witness");
    assert_ne!(base, changed(&|t| t.witnesses[4].push(0)), "empty extra witness");
    assert_ne!(base, changed(&|t| t.witnesses.push(vec![])), "extra witness count");
    assert_ne!(
        base,
        changed(&|t| {
            t.witnesses.pop();
        }),
        "extra witness removed"
    );
}

#[test]
fn only_the_zeroed_range_and_foreign_witnesses_are_left_out() {
    let base = sighash(&sample(), LOCK_DOMAIN, 10..20).unwrap();
    for i in 10..20 {
        let mut tx = sample();
        tx.witnesses[1][i] ^= 0xFF;
        assert_eq!(
            base,
            sighash(&tx, LOCK_DOMAIN, 10..20).unwrap(),
            "byte {i} is a signature byte"
        );
    }
    // Witness 0 belongs to another lock's input: that lock signs for it.
    let mut tx = sample();
    tx.witnesses[0][0] ^= 1;
    assert_eq!(base, sighash(&tx, LOCK_DOMAIN, 10..20).unwrap());
}

#[test]
fn a_group_without_a_first_witness_is_refused() {
    let mut tx = sample();
    tx.witnesses.truncate(1);
    assert_eq!(sighash(&tx, LOCK_DOMAIN, 0..0), Err(Error::WitnessMissing));
}

#[test]
fn fields_are_found_where_the_table_says() {
    let w = witness_args([Some(&[0xAA; 7]), Some(&[0xBB; 3]), None]);
    let tx = MockTx {
        hash: [0; 32],
        inputs: 1,
        group: vec![0],
        witnesses: vec![w.clone()],
    };
    let lock = field_content(&tx, Scope::Group, 0, FIELD_LOCK).unwrap();
    assert_eq!(&w[lock.clone()], &[0xAA; 7]);
    assert_eq!(lock, 20..27);
    let input_type = field_content(&tx, Scope::Group, 0, FIELD_INPUT_TYPE).unwrap();
    assert_eq!(&w[input_type], &[0xBB; 3]);
}

#[test]
fn malformed_tables_are_refused() {
    let good = witness_args([Some(&[0xAA; 7]), None, Some(&[0xCC; 2])]);
    let find = |w: Vec<u8>| {
        let tx = MockTx {
            hash: [0; 32],
            inputs: 1,
            group: vec![0],
            witnesses: vec![w],
        };
        field_content(&tx, Scope::Group, 0, FIELD_LOCK)
    };
    let patched = |at: usize, value: u32| {
        let mut w = good.clone();
        w[at..at + 4].copy_from_slice(&value.to_le_bytes());
        w
    };
    assert!(find(good.clone()).is_ok());
    assert_eq!(find(witness_args([None, Some(&[1]), None])), Err(Error::FieldAbsent));
    assert_eq!(find(vec![]), Err(Error::WitnessMalformed));
    assert_eq!(find(good[..15].to_vec()), Err(Error::WitnessMalformed));
    assert_eq!(
        find([&good[..], &[0]].concat()),
        Err(Error::WitnessMalformed),
        "trailing byte"
    );
    assert_eq!(
        find(patched(0, good.len() as u32 + 1)),
        Err(Error::WitnessMalformed),
        "total size"
    );
    assert_eq!(find(patched(4, 12)), Err(Error::WitnessMalformed), "first offset");
    // Fields that start four bytes late in a table that is otherwise consistent: the
    // sizes, the order and the length prefix all agree, so only the first-offset rule
    // refuses it.
    let gapped = {
        let shift = |at: usize| (u32::from_le_bytes(good[at..at + 4].try_into().unwrap()) + 4).to_le_bytes();
        [&shift(0)[..], &shift(4), &shift(8), &shift(12), &[0; 4], &good[16..]].concat()
    };
    assert_eq!(find(gapped), Err(Error::WitnessMalformed), "gap after the header");
    // A lock field two bytes long cannot hold its own four-byte length.
    let short_field = [18u32, 16, 18, 18].map(u32::to_le_bytes).concat();
    assert_eq!(
        find([&short_field[..], &[0, 0]].concat()),
        Err(Error::WitnessMalformed),
        "field shorter than a length"
    );
    assert_eq!(
        find(patched(8, 15)),
        Err(Error::WitnessMalformed),
        "offsets out of order"
    );
    assert_eq!(
        find(patched(12, good.len() as u32 + 4)),
        Err(Error::WitnessMalformed),
        "offset past the end"
    );
    assert_eq!(
        find(patched(8, 18)),
        Err(Error::WitnessMalformed),
        "field shorter than its length prefix"
    );
    assert_eq!(find(patched(16, 6)), Err(Error::WitnessMalformed), "inner length");
    let tx = MockTx {
        hash: [0; 32],
        inputs: 1,
        group: vec![],
        witnesses: vec![],
    };
    assert_eq!(
        field_content(&tx, Scope::Group, 0, FIELD_LOCK),
        Err(Error::WitnessMissing)
    );
}
