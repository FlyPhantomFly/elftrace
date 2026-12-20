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
//!
//! It also records the toolchain the engine was built with (rustc, target,
//! profile, NDK revision, cargo-ndk, the pinned hermes-decomp commit) as
//! `ELFTRACE_BUILD_*` compile-time variables. `server_status` and
//! `elftrace-mcp --version` report them, so a shipped APK says how it was
//! built instead of having to be dated from its notes.

use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target = std::env::var("TARGET").unwrap_or_default();
    record_build_info(&target);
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

/// Emit `cargo:rustc-env=ELFTRACE_BUILD_*` for the toolchain in use. A value
/// that cannot be found is emitted empty, which the engine reports as null.
fn record_build_info(target: &str) {
    for var in [
        "RUSTC",
        "ANDROID_NDK_HOME",
        "ANDROID_NDK_ROOT",
        "ANDROID_NDK",
        "ELFTRACE_CARGO_NDK_VERSION",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }
    println!("cargo:rerun-if-changed=Cargo.lock");
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let rustc_version = std::process::Command::new(rustc)
        .arg("-V")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .unwrap_or_default();
    let ndk = if target.contains("android") {
        ndk_revision().unwrap_or_default()
    } else {
        String::new()
    };
    let profile = std::env::var("PROFILE").unwrap_or_default();
    let cargo_ndk = std::env::var("ELFTRACE_CARGO_NDK_VERSION").unwrap_or_default();
    let hermes = hermes_decomp_commit().unwrap_or_default();
    for (key, value) in [
        ("RUSTC", rustc_version.as_str()),
        ("TARGET", target),
        ("PROFILE", profile.as_str()),
        ("NDK", ndk.as_str()),
        ("CARGO_NDK", cargo_ndk.as_str()),
        ("HERMES_DECOMP", hermes.as_str()),
    ] {
        // A newline would end the directive early.
        let value = value.replace(['\n', '\r'], " ");
        println!("cargo:rustc-env=ELFTRACE_BUILD_{key}={value}");
    }
}

/// `Pkg.Revision` from the NDK's `source.properties`, e.g. `29.0.14206865`.
fn ndk_revision() -> Option<String> {
    for var in ["ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "ANDROID_NDK"] {
        let Some(root) = std::env::var_os(var) else {
            continue;
        };
        let Ok(text) = std::fs::read_to_string(PathBuf::from(root).join("source.properties"))
        else {
            continue;
        };
        for line in text.lines() {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim() == "Pkg.Revision" {
                    return Some(value.trim().to_string());
                }
            }
        }
    }
    None
}

/// The hermes-decomp commit `Cargo.lock` pins (the `#<commit>` of its source).
fn hermes_decomp_commit() -> Option<String> {
    let lock =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock")).ok()?;
    lock.lines()
        .filter(|line| line.starts_with("source = \"git+") && line.contains("hermes-decomp"))
        .find_map(|line| {
            let commit = line.trim_end_matches('"').rsplit_once('#')?.1;
            Some(commit.to_string())
        })
}
