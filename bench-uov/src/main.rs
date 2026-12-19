//! UOV (uov-Ip; round-2 or round-3 parameters, chosen by UOV_ROUND at build time) verification
//! cycle benchmark for CKB-VM, using the pqov reference C code. One variant per binary.
//! The scenario is argv[0]; when there is no argv (run inside a mock transaction) it is the
//! lock script's args, so every scenario of a variant runs the SAME binary:
//!   base  : return immediately (startup + allocator cost)
//!   load  : (dep only) read the public key from cell dep 0, check its length -> exit 0
//!   valid : verify the KAT signature                       -> exit 0
//!   bad   : verify the same signature with one bit flipped -> exit 1 (negative control)
#![no_std]
#![no_main]

use alloc::alloc::{alloc, dealloc, Layout};
use alloc::vec::Vec;
use ckb_std::{default_alloc, entry};

default_alloc!(16384, 1048576, 64);
entry!(program_entry);

const OK: i8 = 0;
const REJECTED: i8 = 1;
const MALFORMED: i8 = 2;
const USAGE: i8 = 3;

// Vectors: count = 0 of the official KAT for the round chosen at build time (build.rs).
macro_rules! vector {
    ($name:literal) => { include_bytes!(concat!("../vectors/", env!("UOV_VEC"), "/", $name)) };
}
#[cfg(not(feature = "pkc"))]
static MESSAGE: &[u8] = vector!("ip_classic_msg.bin");
#[cfg(not(feature = "pkc"))]
static SIG: &[u8] = vector!("ip_classic_sig.bin");
#[cfg(feature = "classic")]
static PUBKEY: &[u8] = vector!("ip_classic_pk.bin");

#[cfg(feature = "pkc")]
static MESSAGE: &[u8] = vector!("ip_pkc_msg.bin");
#[cfg(feature = "pkc")]
static SIG: &[u8] = vector!("ip_pkc_sig.bin");
#[cfg(feature = "pkc")]
static PUBKEY: &[u8] = vector!("ip_pkc_pk.bin");

extern "C" {
    static uov_bench_pk_bytes: u64;
    static uov_bench_sig_bytes: u64;
    fn uov_bench_verify(sig: *const u8, siglen: usize, m: *const u8, mlen: usize, pk: *const u8) -> i32;
}

// malloc/free for the C code (the compressed-key path allocates the expanded key, and the
// SHAKE context is heap-allocated). The size is kept in a header in front of the block.
const HDR: usize = 32;
#[no_mangle]
pub unsafe extern "C" fn malloc(n: usize) -> *mut u8 {
    let Ok(layout) = Layout::from_size_align(n + HDR, HDR) else { return core::ptr::null_mut() };
    let p = alloc(layout);
    if p.is_null() { return p; }
    (p as *mut usize).write(n);
    p.add(HDR)
}
#[no_mangle]
pub unsafe extern "C" fn free(p: *mut u8) {
    if p.is_null() { return; }
    let base = p.sub(HDR);
    let n = (base as *const usize).read();
    dealloc(base, Layout::from_size_align_unchecked(n + HDR, HDR));
}

fn verify(pk: &[u8], sig: &[u8]) -> i8 {
    // The C side was compiled for one key size: refuse anything else before it reads.
    let (want_pk, want_sig) = unsafe { (uov_bench_pk_bytes as usize, uov_bench_sig_bytes as usize) };
    if pk.len() != want_pk || sig.len() != want_sig { return MALFORMED; }
    let r = unsafe { uov_bench_verify(sig.as_ptr(), sig.len(), MESSAGE.as_ptr(), MESSAGE.len(), pk.as_ptr()) };
    match r { 0 => OK, -1 => REJECTED, _ => MALFORMED }
}

fn flipped() -> Vec<u8> {
    let mut s = SIG.to_vec();
    s[40] ^= 0x04;
    s
}

#[cfg(not(feature = "dep"))]
fn run(mode: &[u8]) -> i8 {
    match mode {
        b"base" => OK,
        b"valid" => verify(PUBKEY, SIG),
        b"bad" => verify(PUBKEY, &flipped()),
        _ => USAGE,
    }
}

/// Whole public key from cell dep 0 in ONE load_cell_data call.
#[cfg(feature = "dep")]
fn load_pubkey() -> Option<Vec<u8>> {
    use ckb_std::{ckb_constants::Source, syscalls::load_cell_data};
    let want = unsafe { uov_bench_pk_bytes as usize };
    let mut pk: Vec<u8> = alloc::vec![0u8; want];
    match load_cell_data(&mut pk, 0, 0, Source::CellDep) {
        Ok(n) if n == want => Some(pk),
        _ => None, // shorter, longer (LengthNotEnough) or missing
    }
}

#[cfg(feature = "dep")]
fn run(mode: &[u8]) -> i8 {
    match mode {
        b"base" => OK,
        b"load" => if load_pubkey().is_some() { OK } else { MALFORMED },
        b"valid" => match load_pubkey() { Some(pk) => verify(&pk, SIG), None => MALFORMED },
        b"bad" => match load_pubkey() { Some(pk) => verify(&pk, &flipped()), None => MALFORMED },
        _ => USAGE,
    }
}

fn program_entry() -> i8 {
    let argv = ckb_std::env::argv();
    if let Some(mode) = argv.first() {
        return run(mode.to_bytes());
    }
    // Script is a molecule table: u32 size, 3 u32 offsets, code_hash, hash_type, args (u32 len + bytes).
    let mut script = [0u8; 256];
    let Ok(len) = ckb_std::syscalls::load_script(&mut script, 0) else { return USAGE };
    if len < 16 { return USAGE; }
    let at = u32::from_le_bytes([script[12], script[13], script[14], script[15]]) as usize;
    if at + 4 > len { return USAGE; }
    let n = u32::from_le_bytes([script[at], script[at + 1], script[at + 2], script[at + 3]]) as usize;
    if at + 4 + n > len { return USAGE; }
    run(&script[at + 4..at + 4 + n])
}
