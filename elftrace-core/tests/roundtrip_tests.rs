//! The in-house decompiler checked by running what it writes. Each function in
//! `tests/fixtures_src/roundtrip.c` (AArch64 and x86-64) and `roundtrip32.c`
//! (i386, ARM and Thumb) was built ahead of time; here its decompiled C is
//! compiled for this machine and must return what the original source returns.
//! `switches.c` is the same for the ways a compiler dispatches a `switch`.
//! Output that says it did not model an instruction (`__asm__`, a synthetic
//! flag) is allowed; output that is quietly wrong is not.

mod common;

use elftrace::decompiler::{decompile_to_c_in_house, decompile_to_c_structured_in_house};
use elftrace::elf_parser::ElfContext;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;

fn root(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)
}

/// Markers of an instruction or a condition the decompiler says it left out.
fn admits_a_gap(c: &str) -> bool {
    c.contains("__asm__")
        || c.contains("flags_cond")
        || c.contains("branch to unmapped")
        || c.contains("unlowered")
        || c.contains("indirect branch ->")
}

type Decompile = fn(&ElfContext, u64) -> String;

fn run(build: &str, form: &str, decompile: Decompile) -> (Vec<String>, Vec<String>, usize) {
    let fixture = root(&format!("tests/fixtures/{build}.so"));
    let ctx = ElfContext::open(fixture.to_str().unwrap()).unwrap();
    // Two 32-bit arguments instead of two 64-bit ones.
    let switches = build.starts_with("switches_");
    let narrow = switches || !(build.contains("aarch64") || build.contains("x86_64"));
    let work = root("target/roundtrip").join(form).join(build);
    std::fs::create_dir_all(&work).unwrap();
    let mut functions: Vec<(String, u64)> = ctx
        .syms_map
        .values()
        .filter(|s| s.sym.starts_with("rt_") || s.sym.starts_with("sw_"))
        .map(|s| (s.sym.clone(), s.value))
        .collect();
    functions.sort();
    assert!(functions.len() > if switches { 7 } else { 30 }, "{build}");

    let (mut wrong, mut gaps, mut objects) = (Vec::new(), Vec::new(), Vec::new());
    let mut table = String::new();
    let compile = |source: &PathBuf, object: &PathBuf| {
        Command::new("clang")
            .args(["-c", "-O0", "-w", "-fwrapv", "-o"])
            .arg(object)
            .arg(source)
            .output()
            .unwrap()
    };
    for (name, address) in &functions {
        let c = decompile(&ctx, *address);
        if admits_a_gap(&c) {
            std::fs::write(work.join(format!("{name}.gap.c")), &c).unwrap();
            gaps.push(name.clone());
            continue;
        }
        let source = work.join(format!("{name}.c"));
        let object = work.join(format!("{name}.o"));
        let renamed = c.replace(&format!("{name}("), &format!("dec_{name}("));
        let text = format!("#include <stdint.h>\n#include <stddef.h>\n{renamed}");
        std::fs::write(&source, text).unwrap();
        let out = compile(&source, &object);
        if !out.status.success() {
            let error = String::from_utf8_lossy(&out.stderr);
            wrong.push(format!("{name} does not compile\n{error}\n{c}"));
            continue;
        }
        let bits = if narrow || renamed.contains(&format!("int32_t dec_{name}(")) {
            32
        } else {
            64
        };
        let pointer =
            name.contains("field28") || name.contains("two_fields") || name.starts_with("rt_load");
        let _ = writeln!(table, "T({name}, {bits}, {})", i32::from(pointer));
        objects.push(object);
    }

    std::fs::write(work.join("table.inc"), &table).unwrap();
    let main = work.join("main.c");
    std::fs::write(
        &main,
        format!(
            r#"#define _GNU_SOURCE
#include "{}"
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <sys/mman.h>
typedef int64_t i64; typedef i64 (*fn)(i64, i64);
#define T(n, b, p) extern i64 dec_##n();
#include "table.inc"
#undef T
static const i64 V[] = {{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 15, 20, 21, 29, 30, 99, 100, 101, 103, 104, 105, 108, 109, 110, 255, 1024, 0x8000, 0x12345678,
    0x7fffffff, 0x80000000LL, 0xffffffffLL, 0x100000000LL, -1, -2, -3, -4, -5, -7, -128, -0x80000001LL,
    0x7fffffffffffffffLL, (i64)0x8000000000000001ULL, 0x123456789abcdefLL}};
static void check(const char *name, fn want, fn got, int bits, int pointer) {{
    int n = sizeof V / sizeof *V;
    for (int i = 0; i < n; i++) for (int j = 0; j < n; j++) {{
        i64 s1[8], s2[8], a = V[i], a2 = V[i];
        if (pointer) {{
            for (int k = 0; k < 8; k++) s1[k] = s2[k] = V[(i + k) % n];
            a = (i64)s1; a2 = (i64)s2;
        }}
        i64 w = want(a, V[j]), g = got(a2, V[j]);
        if (bits == 32) {{ w = (i32)w; g = (i32)g; }}
        if (w != g || (pointer && memcmp(s1, s2, sizeof s1))) {{
            printf("%s(%#llx, %#llx) = %#llx, want %#llx\n", name, (long long)V[i], (long long)V[j],
                   (long long)g, (long long)w);
            return;
        }}
    }}
}}
static void *run(void *unused) {{
#define T(n, b, p) check(#n, (fn)n, (fn)dec_##n, b, p);
#include "table.inc"
    return unused;
}}
/* 32-bit code keeps addresses in 32 bits, so its stack must be low. */
int main(void) {{
    pthread_attr_t attr;
    pthread_t thread;
    size_t size = 1 << 20;
    void *stack = mmap(0, size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (stack == MAP_FAILED || pthread_attr_init(&attr)) return 9;
    if (pthread_attr_setstack(&attr, stack, size)) return 9;
    if (pthread_create(&thread, &attr, run, 0)) return 9;
    return pthread_join(thread, 0);
}}
"#,
            root("tests/fixtures_src")
                .join(if switches {
                    "switches.c"
                } else if narrow {
                    "roundtrip32.c"
                } else {
                    "roundtrip.c"
                })
                .display()
        ),
    )
    .unwrap();
    let exe = work.join("main");
    let out = Command::new("clang")
        .args(["-O1", "-w", "-fwrapv", "-pthread", "-o"])
        .arg(&exe)
        .arg(&main)
        .args(&objects)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = Command::new("timeout")
        .arg("20")
        .arg(&exe)
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&out.stdout).to_string();
    if !out.status.success() {
        wrong.push(format!("the decompiled code stopped with {}", out.status));
    }
    for line in printed.lines() {
        let name = line.split('(').next().unwrap();
        let address = functions.iter().find(|(n, _)| n == name).unwrap().1;
        wrong.push(format!("{line}\n{}", decompile(&ctx, address)));
    }
    (wrong, gaps, functions.len())
}

/// `known` names the functions that may say they left something out.
fn check(build: &str, known: &[&str]) {
    if Command::new("clang").arg("--version").output().is_err() {
        common::skip("no clang");
        return;
    }
    // The plain form and the one with loops and ifs.
    let forms: [(&str, Decompile); 2] = [
        ("linear", decompile_to_c_in_house),
        ("structured", decompile_to_c_structured_in_house),
    ];
    for (form, decompile) in forms {
        let (wrong, gaps, total) = run(build, form, decompile);
        println!(
            "{build} {form}: {total} functions, {} wrong, {} with a stated gap: {gaps:?}",
            wrong.len(),
            gaps.len()
        );
        assert!(wrong.is_empty(), "{build} {form}:\n{}", wrong.join("\n"));
        assert_eq!(gaps, known, "{build} {form}");
    }
}

#[test]
fn aarch64_o1_output_computes_what_the_source_computes() {
    check("roundtrip_aarch64_O1", &[]);
}

#[test]
fn aarch64_o2_output_computes_what_the_source_computes() {
    check("roundtrip_aarch64_O2", &[]);
}

#[test]
fn x86_64_o1_output_computes_what_the_source_computes() {
    check("roundtrip_x86_64_O1", &[]);
}

#[test]
fn x86_64_o2_output_computes_what_the_source_computes() {
    check("roundtrip_x86_64_O2", &[]);
}

#[test]
fn i686_o1_output_computes_what_the_source_computes() {
    check("roundtrip_i686_O1", &[]);
}

#[test]
fn i686_o2_output_computes_what_the_source_computes() {
    check("roundtrip_i686_O2", &[]);
}

#[test]
fn arm_o1_output_computes_what_the_source_computes() {
    check("roundtrip_arm_O1", &[]);
}

#[test]
fn arm_o2_output_computes_what_the_source_computes() {
    check("roundtrip_arm_O2", &[]);
}

#[test]
fn thumb_o1_output_computes_what_the_source_computes() {
    check("roundtrip_thumb_O1", &[]);
}

#[test]
fn thumb_o2_output_computes_what_the_source_computes() {
    check("roundtrip_thumb_O2", &[]);
}

#[test]
fn switches_compute_what_the_source_computes() {
    for arch in ["aarch64", "arm", "thumb", "x86_64", "i686"] {
        for level in ["O0", "O2"] {
            check(&format!("switches_{arch}_{level}"), &[]);
        }
    }
}
