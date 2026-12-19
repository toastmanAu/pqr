//! Compiles the verification-only part of the SQIsign C reference for CKB-VM.
//! The source tree is NOT vendored: point SQISIGN_SRC at a checkout of
//! github.com/SQISign/the-sqisign at tag nist-v2 (default ../third_party/sqisign/v2).
use std::{env, fs, path::PathBuf};

fn lines(path: &str) -> Vec<String> {
    println!("cargo:rerun-if-changed={path}");
    fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect()
}

fn main() {
    println!("cargo:rerun-if-env-changed=SQISIGN_SRC");
    println!("cargo:rerun-if-changed=c/shim.c");
    let root = PathBuf::from(env::var("SQISIGN_SRC").unwrap_or_else(|_| "../third_party/sqisign/v2".into()));
    let src = root.join("src");
    assert!(src.join("sqisign.c").exists(), "SQIsign sources not found under {}", root.display());

    let mut build = cc::Build::new();
    build
        .warnings(false)
        .opt_level(3)
        .std("gnu11")
        // Same B-extension set as the Rust side (.cargo/config.toml).
        .flag("-march=rv64imac_zba_zbb_zbc_zbs")
        .flag("-mabi=lp64")
        .flag("-ffreestanding")
        .flag("-nostdlibinc")
        .flag("-ffunction-sections")
        .flag("-fdata-sections")
        // fp_p5248_64.c uses NULL without including a header that defines it.
        .flag("-include")
        .flag("stddef.h")
        .include("c/shim")
        // Release build of the reference: assertions off.
        .define("NDEBUG", None)
        .define("SQISIGN_VARIANT", "lvl1")
        .define("SQISIGN_BUILD_TYPE_REF", None)
        .define("SQISIGN_GF_IMPL_REF", None)
        // Portable 64-bit field arithmetic (unsigned __int128 products, no assembly).
        .define("RADIX_64", None)
        .define("HAVE_UINT128", None);
    for dir in lines("c/include_dirs.txt") {
        build.include(src.join(dir));
    }
    for file in lines("c/sources.txt") {
        let path = src.join(file);
        println!("cargo:rerun-if-changed={}", path.display());
        build.file(path);
    }
    // Extra C flags for experiments only (e.g. "-O2 -funroll-loops"); the published
    // figure uses none.
    println!("cargo:rerun-if-env-changed=SQISIGN_EXTRA_CFLAGS");
    for flag in env::var("SQISIGN_EXTRA_CFLAGS").unwrap_or_default().split_whitespace() {
        build.flag(flag);
    }
    build.file("c/shim.c");
    build.compile("sqisign_verify_lvl1");
}
