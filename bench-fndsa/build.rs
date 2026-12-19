//! Compiles the PQClean Falcon verifier for the pq512 / pq1024 features only.
//! clang-17 is named explicitly (the `clang` on PATH here is a Swift toolchain);
//! TARGET_CC / TARGET_AR override it.
use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=c");
    println!("cargo:rerun-if-env-changed=TARGET_CC");
    let (n, logn) = if env::var_os("CARGO_FEATURE_PQ512").is_some() {
        ("512", "9")
    } else if env::var_os("CARGO_FEATURE_PQ1024").is_some() {
        ("1024", "10")
    } else {
        return;
    };
    let here = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let pq = here.join("../third_party/pqclean");
    let clean = pq.join(format!("crypto_sign/falcon-padded-{n}/clean"));
    assert!(clean.join("vrfy.c").exists(), "missing {}: see README.md", clean.display());
    let mut build = cc::Build::new();
    if env::var_os("TARGET_CC").is_none() {
        build.compiler("clang-17");
    }
    if env::var_os("TARGET_AR").is_none() {
        build.archiver("llvm-ar-17");
    }
    build
        .files(["vrfy.c", "codec.c", "common.c"].map(|f| clean.join(f)))
        .file(pq.join("common/fips202.c"))
        .file(here.join("c/falcon_vrfy.c"))
        .include(here.join("c/include"))
        .include(&clean)
        .include(pq.join("common"))
        .define("LOGN", logn)
        .define("NS", format!("PQCLEAN_FALCONPADDED{n}_CLEAN").as_str())
        .flag("-march=rv64imac_zba_zbb_zbc_zbs")
        .flag("-mabi=lp64")
        .flag("-ffreestanding")
        .flag("-nostdlibinc")
        .flag("-fno-builtin-printf")
        .flag("-ffunction-sections")
        .flag("-fdata-sections")
        .opt_level(3)
        .warnings(false);
    if env::var_os("CARGO_FEATURE_VARTIME").is_some() {
        build.define("HTP_VARTIME", None);
    }
    build.compile("falcon_vrfy");
}
