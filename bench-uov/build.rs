//! Compiles the pqov reference C (third_party/pqov, unmodified) for uov-Ip verification.
//! There is no libc for the target: c/shim supplies the few headers pqov includes, and an
//! <openssl/evp.h> that maps pqov's default SHAKE256 calls onto pqov's own utils/fips202.c.
use std::{env, path::PathBuf};

fn main() {
    let here = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    // UOV_ROUND=2: pqov tag round2, uov-Ip = OV(256,112,44): pk 278,432 B, sig 96 B.
    // UOV_ROUND=3: pqov main (round 3), uov-Ip = OV(256,119,45): pk 321,300 B, sig 135 B.
    let round = env::var("UOV_ROUND").unwrap_or_else(|_| "2".into());
    let (dir, param) = match round.as_str() {
        "2" => ("../third_party/pqov-round2", "_OV256_112_44"),
        "3" => ("../third_party/pqov", "_OV256_119_45"),
        other => panic!("UOV_ROUND must be 2 or 3, got {other}"),
    };
    let pqov = env::var("PQOV_DIR").map(PathBuf::from).unwrap_or_else(|_| here.join(dir));
    println!("cargo:rustc-env=UOV_VEC=r{round}");
    println!("cargo:rerun-if-env-changed=UOV_ROUND");
    assert!(pqov.join("src/ov.c").exists(), "pqov not found at {}", pqov.display());
    // u64 = pqov "amd64" (plain C on 64-bit words, -D_BLAS_UINT64_); ref = 32-bit words.
    let blas = env::var("UOV_BLAS").unwrap_or_else(|_| "u64".into());
    let pkc = env::var("CARGO_FEATURE_PKC").is_ok();

    let mut b = cc::Build::new();
    if env::var("TARGET_CC").is_err() { b.compiler("clang-17"); }
    if env::var("TARGET_AR").is_err() { b.archiver("llvm-ar-17"); }
    b.warnings(false)
        .flag("-march=rv64imac_zba_zbb_zbc_zbs").flag("-mabi=lp64")
        .flag("-ffreestanding").flag("-nostdlibinc")
        // pqov round 3 reads and writes unaligned words through PQOV_MEMCPY(…, 8). Freestanding
        // C turns each into a real call to memcpy (measured: 28.4M cycles per verification
        // instead of 1.7M), so point pqov's own hook at the builtin, which is inlined.
        .define("PQOV_MEMCPY", "__builtin_memcpy")
        // CKB-VM allows unaligned loads and stores at no extra cost. Without this, clang
        // assembles every unaligned 64-bit word pqov reads (memcpy of 8 bytes) from single bytes.
        .flag("-Xclang").flag("-target-feature").flag("-Xclang").flag("+unaligned-scalar-mem")
        .flag("-ffunction-sections").flag("-fdata-sections")
        .flag("-fno-stack-protector")
        .define(param, None)
        .define(if pkc { "_OV_PKC" } else { "_OV_CLASSIC" }, None)
        .define("_UTILS_OPENSSL_", None)
        .include(here.join("c/shim"))
        .include(pqov.join("src")).include(pqov.join("utils")).include(pqov.join("src/ref"));
    match blas.as_str() {
        "u64" => { b.define("_BLAS_UINT64_", None).include(pqov.join("src/amd64")); }
        "ref" => {}
        other => panic!("UOV_BLAS must be u64 or ref, got {other}"),
    }
    if pqov.join("src/gf16.c").exists() { b.file(pqov.join("src/gf16.c")); } // round 3 only
    for f in ["src/blas_matrix.c", "src/ov.c", "src/ov_keypair.c",
              "src/ov_keypair_computation.c", "src/ov_publicmap.c", "src/parallel_matrix_op.c",
              "src/sign.c", "src/ref/blas_matrix_ref.c", "utils/fips202.c", "utils/utils_hash.c",
              "utils/utils_prng.c", "utils/aes128_4r_ffs.c"] {
        b.file(pqov.join(f));
        println!("cargo:rerun-if-changed={}", pqov.join(f).display());
    }
    b.file(here.join("c/shim.c"));
    b.compile("uovref");
    for f in ["c/shim.c", "c/shim/string.h", "c/shim/stdlib.h", "c/shim/stdio.h", "c/shim/openssl/evp.h"] {
        println!("cargo:rerun-if-changed={f}");
    }
    println!("cargo:rerun-if-env-changed=UOV_BLAS");
    println!("cargo:rerun-if-env-changed=PQOV_DIR");
}
