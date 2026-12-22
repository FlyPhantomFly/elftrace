//! The structured decompiler on a large JNI_OnLoad: a long row of checks with
//! one shared error tail (`tests/fixtures_src/onload.c`).

mod common;

use common::{function, skip};
use elftrace::decompiler::{decompile_to_c_in_house, decompile_to_c_structured_in_house};

fn count_occurrences(haystack: &str, needle: &str) -> usize {
    haystack.matches(needle).count()
}

/// Baseline: JNI_OnLoad in onload_aarch64.so must decompile (both linear and
/// structured) and the structured output must remain compilable C. This test
/// records the current goto count so structurer changes that reduce it can be
/// asserted against a stable fixture, and so a regression that EXPLODES the
/// goto count is caught.
#[test]
fn jni_onload_baseline() {
    let (ctx, addr) = function("onload_aarch64.so", "JNI_OnLoad");

    let linear = decompile_to_c_in_house(&ctx, addr);
    assert!(!linear.is_empty(), "linear decompile must be non-empty");
    assert!(
        linear.contains("JNI_OnLoad"),
        "linear output must name the function"
    );

    let structured = decompile_to_c_structured_in_house(&ctx, addr);
    assert!(
        !structured.is_empty(),
        "structured decompile must be non-empty"
    );

    let gotos = count_occurrences(&structured, "goto loc_");
    let partial = structured.contains("partial structure");
    eprintln!(
        "JNI_OnLoad @ 0x{:x}: structured gotos = {}, partial = {}",
        addr, gotos, partial
    );

    // Hard ceiling: a structurer regression that turns this into a pathological
    // jumble of gotos should be caught. Baseline was ~92; the ladder-collapse
    // pass brought it down. Allow headroom so unrelated small changes don't
    // flake, but catch blow-ups.
    assert!(
        gotos < 400,
        "structured goto count exploded to {} (baseline ~92)",
        gotos
    );

    // Structural sanity (no compiler needed): the emitted C must have balanced
    // braces and every `goto loc_X;` must have a matching `loc_X:` label. A
    // mis-nested fold that drags a label inside an if-block produces either an
    // imbalance or an undefined-label reference — both caught here deterministically.
    let opens = structured.matches('{').count();
    let closes = structured.matches('}').count();
    assert_eq!(
        opens, closes,
        "unbalanced braces in structured output ({} open, {} close) — structurer produced invalid C",
        opens, closes
    );

    // Every referenced goto label must be defined.
    let mut referenced: std::collections::HashSet<String> = std::collections::HashSet::new();
    for line in structured.lines() {
        if let Some(pos) = line.find("goto loc_") {
            let rest = &line[pos + "goto loc_".len()..];
            let end = rest
                .find(|c: char| !c.is_ascii_hexdigit())
                .unwrap_or(rest.len());
            if end > 0 {
                referenced.insert(rest[..end].to_string());
            }
        }
    }
    for label in &referenced {
        let def = format!("loc_{}:", label);
        assert!(
            structured.contains(&def),
            "goto references undefined label `loc_{}` — structurer dropped a label",
            label
        );
    }

    // Compiler-verified gate (best-effort): when an AArch64 cross-compiler is
    // available (CI installs gcc-aarch64-linux-gnu), the real function's
    // structured output MUST compile. If no such compiler is present (e.g. on
    // the Android device itself) we skip silently — the brace/label checks
    // above still gate correctness deterministically.
    if let Some((cc, target_args)) = aarch64_compiler() {
        let tu = format!("#include <stdint.h>\n#include <stddef.h>\n{}\n", structured);
        let tmp = std::env::temp_dir().join("elftrace_jni_onload.c");
        std::fs::write(&tmp, &tu).unwrap();
        let out = std::process::Command::new(cc)
            .args(target_args)
            .arg("-std=c11")
            .arg("-Werror")
            .arg("-w") // suppress warnings about unused locals from decompiled noise
            .arg("-c")
            .arg(&tmp)
            .arg("-o")
            .arg("/dev/null")
            .output()
            .expect("run cross-compiler");
        assert!(
            out.status.success(),
            "structured JNI_OnLoad failed to compile:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    } else {
        skip("no AArch64 cross-compiler");
    }
}

/// Return an available AArch64 C compiler and its target args, or None.
fn aarch64_compiler() -> Option<(&'static str, &'static [&'static str])> {
    for (cc, args) in [
        ("aarch64-linux-gnu-gcc", &[][..]),
        ("clang", &["--target=aarch64-linux-gnu"][..]),
    ] {
        if std::process::Command::new(cc)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return Some((cc, args));
        }
    }
    None
}

/// 44 checks share one error tail (`log(); return -1;`). It is short enough to
/// follow each check, or stands once with the checks nested around it; either
/// way no check needs a `goto`, and the text stays short.
#[test]
fn the_shared_error_tail_needs_no_gotos() {
    let (ctx, addr) = function("onload_aarch64.so", "JNI_OnLoad");
    let code = decompile_to_c_structured_in_house(&ctx, addr);
    assert_eq!(count_occurrences(&code, "goto loc_"), 0, "{code}");
    assert!(count_occurrences(&code, "find_class(") >= 14, "{code}");
    assert!(code.lines().count() < 1_500, "{}", code.lines().count());
}

#[test]
fn android_backend_build_refuses_archive_without_signed_char() {
    // Plain `char` is unsigned on the Android arm64 target, so Ghidra's
    // `while ((c1>0)&&(c2>0))` hex decoder never sees end-of-stream and every
    // binary image load spins for minutes. The build must reject an archive
    // that was not compiled with -fsigned-char.
    let dir = std::env::temp_dir().join(format!("elftrace-sleigh-nosigned-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(
        dir.join("CMakeCache.txt"),
        "CMAKE_CXX_FLAGS:STRING=-O3 -DNDEBUG\n",
    )
    .expect("write cache");

    let out = std::process::Command::new("bash")
        .arg("../tools/ghidra-decompiler/build-android.sh")
        .env("NDK", "/nonexistent-ndk")
        .env("SLEIGH_BUILD", &dir)
        .output()
        .expect("run build-android.sh");
    let _ = std::fs::remove_dir_all(&dir);

    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "build script accepted an archive without -fsigned-char"
    );
    assert!(
        err.contains("-fsigned-char"),
        "guard did not explain the flag: {err}"
    );
}
