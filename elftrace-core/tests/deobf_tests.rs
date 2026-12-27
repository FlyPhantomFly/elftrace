//! The deobfuscation scan, checked against `fixtures_src/deobf.c` as compiled
//! for AArch64, Thumb and x86_64, and through the MCP tools.

mod common;

use common::fixture;
use elftrace::deobf::{auto_scan, Finding, Report};
use elftrace::elf_parser::ElfContext;
use elftrace::mcp::{self, Host};
use serde_json::{json, Value};

const BUILDS: [&str; 3] = ["deobf_aarch64.so", "deobf_thumb.so", "deobf_x86_64.so"];

fn open(name: &str) -> ElfContext {
    ElfContext::open(&fixture(name)).expect("the fixture opens")
}

fn scan(name: &str) -> (ElfContext, Report) {
    let ctx = open(name);
    let report = auto_scan(&ctx, false).unwrap();
    (ctx, report)
}

/// The function a finding's instruction is in.
fn function_of(ctx: &ElfContext, address: u64) -> String {
    let stubs = ctx.plt_stubs().collect();
    let start = *ctx
        .code_functions()
        .range(..=address)
        .next_back()
        .expect("a function holds it");
    ctx.code_name(&stubs, start).unwrap_or_default()
}

/// `(function, kind, title, patchable, safe)` of the findings in code.
fn code_findings(ctx: &ElfContext, report: &Report) -> Vec<(String, String, String, bool, bool)> {
    let in_code = |f: &&Finding| f.kind != "Anti-debug string";
    report
        .patterns
        .iter()
        .filter(in_code)
        .map(|f| {
            (
                function_of(ctx, f.address),
                f.kind.to_string(),
                f.title.clone(),
                f.patchable,
                f.safe,
            )
        })
        .collect()
}

#[test]
fn every_planted_pattern_is_found_where_it_is_and_nothing_else() {
    for name in BUILDS {
        let (ctx, report) = scan(name);
        let found = code_findings(&ctx, &report);
        let expected = [
            (
                "anti_debug",
                "Anti-debug call",
                "Call to ptrace",
                true,
                true,
            ),
            ("anti_debug", "Anti-debug call", "Call to kill", true, false),
            (
                "raw_ptrace",
                "Direct syscall",
                "Direct ptrace system call",
                true,
                true,
            ),
            (
                "bogus_flow",
                "Obfuscation",
                "Jump to the next instruction",
                true,
                true,
            ),
            ("trap_if", "Debug trap", "", true, false),
        ];
        for (function, kind, title, patchable, safe) in expected {
            assert!(
                found.iter().any(|f| f.0 == function
                    && f.1 == kind
                    && f.2.starts_with(title)
                    && f.3 == patchable
                    && f.4 == safe),
                "{name}: no {kind} '{title}' in {function}: {found:#?}"
            );
        }
        assert_eq!(found.len(), expected.len(), "{name}: {found:#?}");
        assert!(
            report
                .patterns
                .iter()
                .any(|f| f.kind == "Anti-debug string" && f.title.contains("/proc/self/status")),
            "{name}"
        );
        assert!(!report.truncated);
    }
}

#[test]
fn strings_built_on_the_stack_are_read() {
    for name in BUILDS {
        let (ctx, report) = scan(name);
        for (function, text) in [("stack_bytes", "secret!"), ("stack_word", "!world!")] {
            assert!(
                report
                    .stack_strings
                    .iter()
                    .any(|s| s.text == text && function_of(&ctx, s.address) == function),
                "{name}: {text}: {:?}",
                report.stack_strings
            );
        }
    }
}

#[test]
fn a_string_is_decoded_with_the_key_the_code_uses() {
    for name in BUILDS {
        let (_, report) = scan(name);
        assert!(
            report
                .decoded
                .iter()
                .any(|d| d.text == "hidden message" && d.label == "XOR code key 0x5a"),
            "{name}: {:?}",
            report.decoded
        );
        assert!(
            report.decryptors.iter().any(|c| c.name == "xor_decrypt"),
            "{name}: {:?}",
            report.decryptors
        );
    }
}

#[test]
fn a_decryptor_found_by_its_shape_decrypts_under_the_emulator() {
    for name in BUILDS {
        let report = auto_scan(&open(name), true).unwrap();
        assert!(
            report
                .emulated
                .iter()
                .any(|d| d.text == "hidden message" && d.source == "emulation"),
            "{name}: {:?} of {:?}",
            report.emulated,
            report.decryptor_inputs
        );
    }
    // Without its name, the loop with an XOR still marks it.
    let report = auto_scan(&open("deobf_aarch64_stripped.so"), true).unwrap();
    assert!(
        report.emulated.iter().any(|d| d.text == "hidden message"),
        "{:?} of {:?}",
        report.emulated,
        report.decryptors
    );
}

fn call(host: &Host, name: &str, arguments: Value) -> Value {
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments}});
    let reply = mcp::handle_message(host, &request.to_string()).expect("a response");
    let reply: Value = serde_json::from_str(&reply).unwrap();
    assert_ne!(reply["result"]["isError"], true, "{name}: {reply}");
    serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[test]
fn patching_without_addresses_takes_only_what_is_safe_to_skip() {
    let host = Host::new();
    let path = fixture("deobf_aarch64.so");
    let count = |reply: &Value| reply["patched"].as_array().unwrap().len();

    let safe = call(&host, "deobf_patch", json!({"path": path}));
    assert_eq!(count(&safe), 3, "ptrace, its system call, the jump: {safe}");
    let left = call(&host, "deobf_scan", json!({"path": path, "emulate": false}));
    let kinds: Vec<&str> = left["patterns"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["patchable"] == true)
        .map(|f| f["title"].as_str().unwrap())
        .collect();
    assert_eq!(kinds.len(), 2, "kill and the trap stay: {kinds:?}");

    let all = call(&host, "deobf_patch", json!({"path": path, "all": true}));
    assert_eq!(count(&all), 2, "{all}");
}
