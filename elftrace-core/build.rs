//! Android-only link fixes for the vendored Unicorn dependency.
//!
//! `unicorn-engine-sys` emits `cargo:rustc-link-lib=pthread` for every
//! non-MSVC target. Android has no libpthread (its symbols live in libc), so
//! the final `libelftrace.so` link fails with "unable to find library
//! -lpthread". Point that flag at an empty archive so lld finds a library and
//! the real pthread symbols still come from libc.
//!
//! Unicorn's TCG core also calls `__clear_cache`, which the NDK provides
//! through its compiler-rt builtins. rustc links with `-nodefaultlibs`, so
//! clang never adds that archive; link it here or `ld.lld` reports
//! "undefined symbol: __clear_cache".

use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target = std::env::var("TARGET").unwrap_or_default();
    if !target.contains("android") {
        return;
    }

    let stub = Path::new(env!("CARGO_MANIFEST_DIR")).join("android");
    println!("cargo:rustc-link-search=native={}", stub.display());

    let arch = target.split('-').next().unwrap_or("aarch64");
    match builtins_dir(arch) {
        Some(dir) => {
            println!("cargo:rustc-link-search=native={}", dir.display());
            println!("cargo:rustc-link-lib=static=clang_rt.builtins-{arch}-android");
        }
        None => println!(
            "cargo:warning=could not find libclang_rt.builtins-{arch}-android.a; \
             set ANDROID_NDK_HOME if the link fails on __clear_cache"
        ),
    }
}

/// Directory holding the NDK's `libclang_rt.builtins-<arch>-android.a`.
fn builtins_dir(arch: &str) -> Option<PathBuf> {
    let want = format!("libclang_rt.builtins-{arch}-android.a");
    for var in [
        "ANDROID_NDK_HOME",
        "ANDROID_NDK_ROOT",
        "ANDROID_NDK",
        "_CARGO_NDK_LINK_CLANG",
    ] {
        let Some(value) = std::env::var_os(var) else {
            continue;
        };
        let path = PathBuf::from(value);
        // `_CARGO_NDK_LINK_CLANG` is the clang binary (…/prebuilt/<host>/bin/clang).
        let prebuilt = if var == "_CARGO_NDK_LINK_CLANG" {
            path.parent()?.parent()?.to_path_buf()
        } else {
            path.join("toolchains/llvm/prebuilt")
        };
        for host in read_dirs(&prebuilt) {
            for version in read_dirs(&host.join("lib/clang")) {
                let dir = version.join("lib/linux");
                if dir.join(&want).is_file() {
                    return Some(dir);
                }
            }
        }
    }
    None
}

fn read_dirs(path: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(path)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| path.is_dir())
                .collect()
        })
        .unwrap_or_default()
}
