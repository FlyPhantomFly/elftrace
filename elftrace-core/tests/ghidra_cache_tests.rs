//! Ghidra listing cache, helper health and progress, driven end to end
//! through the real helper binary and the stand-in decompiler library.
//!
//! This is its own integration-test binary because the decompiler backend is
//! process-global (`OnceLock`) and the helper is selected from the environment
//! before the first backend lookup.

mod common;

use elftrace::elf_parser::ElfContext;
use elftrace::ghidra;
use elftrace::mcp::{self, Host};
use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

fn fake_library(dir: &std::path::Path) -> Option<PathBuf> {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures_src/fake_decomp/fake_decomp.c");
    let out = dir.join("fake_decomp.so");
    for cc in ["cc", "gcc", "/usr/bin/clang"] {
        let built = Command::new(cc)
            .args(["-shared", "-fPIC", "-O1", "-o"])
            .arg(&out)
            .arg(&src)
            .status();
        if matches!(built, Ok(status) if status.success()) {
            return Some(out);
        }
    }
    None
}

fn pid_of(listing: &str) -> String {
    listing
        .split("pid ")
        .nth(1)
        .and_then(|rest| {
            rest.split(|c: char| !c.is_ascii_digit())
                .next()
                .filter(|digits| !digits.is_empty())
        })
        .expect("pid in listing")
        .to_string()
}

#[test]
fn decompiled_listings_are_cached_per_image_key_and_helper_is_introspectable() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("ghidra_cache_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let Some(lib) = fake_library(&dir) else {
        common::skip("no host C compiler");
        return;
    };
    std::env::set_var(
        "ELFTRACE_DECOMP_HELPER",
        env!("CARGO_BIN_EXE_elftrace_decomp"),
    );
    std::env::set_var("ELFTRACE_DECOMP_LIB", &lib);
    std::env::remove_var("ELFTRACE_DECOMP_INPROCESS");
    std::env::set_var("ELFTRACE_SLEIGH_HOME", &dir);
    std::env::set_var("ELFTRACE_CACHE_DIR", &dir);

    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/emu_sample.so");
    let mut ctx = ElfContext::open(fixture).unwrap();
    let (addr, name) = ctx
        .syms_map
        .values()
        .find(|sym| sym.sym == "emu_add")
        .map(|sym| (sym.value, sym.sym.clone()))
        .expect("fixture exports emu_add");

    // First decompile loads the image and calls the decompiler once.
    let first = ghidra::decompile(&ctx, addr, &name).expect("first listing");
    assert!(first.contains("void emu_add(void)"), "{first}");
    assert!(first.contains("opened 1"), "{first}");
    assert!(first.contains("calls 1"), "{first}");
    let first_pid = pid_of(&first);

    // The same image/address/name/options hit the listing cache without
    // entering the decompiler again (the fake counter stays at 1).
    let second = ghidra::decompile(&ctx, addr, &name).expect("cached listing");
    assert_eq!(first, second, "a cache hit returns the same annotated text");

    // An address inside the function asks for the function, not for the rest of it.
    let inside = elftrace::decompiler::decompile_to_c(&ctx, addr + 4);
    assert_eq!(first, inside);
    assert_eq!(
        first,
        elftrace::decompiler::decompile_to_c_structured(&ctx, addr + 4)
    );

    // A rename changes the symbol edition and the name: the listing is made
    // again and the image reloaded with the new symbol table.
    assert_eq!(ctx.rename_function(addr, "renamed_add"), addr);
    let renamed = ghidra::decompile(&ctx, addr, "renamed_add").expect("renamed listing");
    assert!(renamed.contains("void renamed_add(void)"), "{renamed}");
    assert!(renamed.contains("opened 2"), "{renamed}");
    assert!(renamed.contains("calls 2"), "{renamed}");
    assert_eq!(pid_of(&renamed), first_pid, "same helper process");
    assert_ne!(renamed, first);

    // Renaming back changes the symbol edition again even though the name is
    // the old one: the old pre-rename cache entry must not answer.
    assert_eq!(ctx.rename_function(addr, &name), addr);
    let renamed_back = ghidra::decompile(&ctx, addr, &name).expect("renamed-back listing");
    assert!(
        renamed_back.contains("void emu_add(void)"),
        "{renamed_back}"
    );
    assert!(renamed_back.contains("opened 3"), "{renamed_back}");
    assert!(renamed_back.contains("calls 3"), "{renamed_back}");
    assert_ne!(renamed_back, first);

    // A patch bumps the revision and reloads the image.
    let offset = ctx.vaddr_to_offset(addr).unwrap() as usize;
    let mut patched_bytes = ctx.raw[offset..offset + 4].to_vec();
    patched_bytes[0] ^= 0xff;
    ctx.patch_bytes(addr, &patched_bytes).unwrap();
    let patched = ghidra::decompile(&ctx, addr, &name).expect("patched listing");
    assert!(patched.contains("opened 4"), "{patched}");
    assert!(patched.contains("calls 4"), "{patched}");
    assert_ne!(patched, renamed_back);

    // Undo also bumps the revision: even the restored bytes are a fresh image
    // state, not the cached pre-patch text.
    assert_eq!(ctx.undo_last(), Some(addr));
    let undone = ghidra::decompile(&ctx, addr, &name).expect("undone listing");
    assert!(undone.contains("opened 5"), "{undone}");
    assert!(undone.contains("calls 5"), "{undone}");
    assert_ne!(undone, patched);

    // A helper crash makes the next call start a fresh process. Its generation
    // changes the cache key, the image is opened again in the new process, and
    // the fake counters (opened/calls) start from 1 again.
    assert!(ghidra::decompile(&ctx, 0xdead, "boom").is_none());
    let after_crash = ghidra::decompile(&ctx, addr, &name).expect("post-crash listing");
    assert!(after_crash.contains("opened 1"), "{after_crash}");
    assert!(after_crash.contains("calls 1"), "{after_crash}");
    assert_ne!(pid_of(&after_crash), first_pid);

    // `server_status` exposes the helper's health and stderr tail to MCP
    // clients while the helper backend is active.
    let mut tail = String::new();
    for _ in 0..100 {
        if let Some(status) = elftrace::ghidra_helper::status() {
            tail = status.stderr_tail;
            if tail.contains("fake stderr from open") {
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(tail.contains("fake stderr from open"), "{tail}");
    let host = Host::new();
    let request = serde_json::json!({
        "jsonrpc": "2.0", "id": 9, "method": "tools/call",
        "params": {"name": "server_status", "arguments": {}},
    });
    let raw = mcp::handle_message(&host, &request.to_string()).expect("status response");
    let envelope: Value = serde_json::from_str(&raw).unwrap();
    let text = envelope["result"]["content"][0]["text"]
        .as_str()
        .expect("status text");
    let status: Value = serde_json::from_str(text).expect("status JSON");
    let decompiler = &status["decompiler"];
    assert_eq!(decompiler["mode"], "helper", "{status}");
    assert!(
        decompiler["helper"]
            .as_str()
            .unwrap_or_default()
            .contains("elftrace_decomp"),
        "{status}"
    );
    assert_eq!(decompiler["restarts"], 1, "{status}");
    assert!(
        decompiler["stderr_tail"]
            .as_str()
            .unwrap_or_default()
            .contains("fake stderr from open"),
        "{status}"
    );
    let keys: Vec<&str> = decompiler
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    for key in &keys {
        assert!(
            ["mode", "helper", "restarts", "stderr_tail", "note"].contains(key),
            "undeclared server_status.decompiler key '{key}': {decompiler}"
        );
    }
}
