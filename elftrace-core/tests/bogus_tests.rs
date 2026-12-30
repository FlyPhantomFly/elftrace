//! Folding bogus control flow: branches that data nothing writes decides. The
//! fixtures are `fixtures_src/bogus.c`, built for every instruction set.

use elftrace::cff::opaque::{self, Folding};
use elftrace::elf_parser::ElfContext;
use elftrace::emulator::{emulate_function, EmulationOptions};
use elftrace::mcp::{self, Host};
use elftrace::patcher;
use serde_json::{json, Value};

const BUILDS: [&str; 14] = [
    "aarch64_O0",
    "aarch64_O2",
    "lse_O0",
    "lse_O2",
    "llsc_O0",
    "llsc_O2",
    "arm_O0",
    "arm_O2",
    "thumb_O0",
    "thumb_O2",
    "x86_64_O0",
    "x86_64_O2",
    "i686_O0",
    "i686_O2",
];

/// The functions with a test that always goes one way.
const OPAQUE: [&str; 3] = ["opaque_hidden", "opaque_loop", "opaque_once"];

/// The functions that only look like it.
const HONEST: [&str; 7] = [
    "plain",
    "reads_counter",
    "reads_flag",
    "reads_kept",
    "reads_pointed",
    "reads_slot",
    "reads_swapped",
];

fn path(build: &str) -> String {
    format!(
        "{}/tests/fixtures/bogus_{build}.so",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn open(build: &str) -> ElfContext {
    ElfContext::open(&path(build)).unwrap()
}

fn address(ctx: &ElfContext, name: &str) -> u64 {
    let mut symbols = ctx.syms_map.values();
    symbols.find(|s| s.sym == name).expect(name).value
}

/// The optimized 32-bit ARM builds compute both arms of this one and pick by
/// condition codes: there is no branch to fold.
fn has_a_branch(build: &str, name: &str) -> bool {
    !(name == "opaque_hidden" && matches!(build, "arm_O2" | "thumb_O2"))
}

fn planned(ctx: &ElfContext, name: &str) -> Folding {
    opaque::plan(ctx, address(ctx, name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn every_build_folds_the_fixed_branches_and_no_other() {
    for build in BUILDS {
        let ctx = open(build);
        for name in OPAQUE {
            let folding = planned(&ctx, name);
            if !has_a_branch(build, name) {
                assert!(folding.branches.is_empty(), "{build} {name}");
                continue;
            }
            assert!(!folding.branches.is_empty(), "{build} {name}");
            assert!(
                folding.left.is_empty(),
                "{build} {name}: {:?}",
                folding.left
            );
            assert!(folding.runs_compared > 0, "{build} {name}");
            for branch in &folding.branches {
                assert_ne!(branch.original, branch.patched, "{build} {name}");
                assert!(!branch.reads.is_empty(), "{build} {name}");
                for global in &branch.reads {
                    let known = ["x", "y", "hidden_x", "hidden_y"];
                    let named = global.name.as_deref().unwrap_or_default();
                    assert!(known.contains(&named), "{build} {name}: {global:x?}");
                    assert_eq!(global.value, 0, "{build} {name}");
                }
            }
        }
        for name in HONEST {
            let folding = planned(&ctx, name);
            assert!(
                folding.branches.is_empty(),
                "{build} {name}: {:x?}",
                folding.branches
            );
        }
    }
}

/// The reason a branch is left names what would change the global.
#[test]
fn a_branch_on_data_that_can_change_says_why_it_stays() {
    let ctx = open("aarch64_O0");
    let why = |name: &str| {
        let folding = planned(&ctx, name);
        assert_eq!(folding.left.len(), 1, "{name}: {:?}", folding.left);
        folding.left[0].why.clone()
    };
    let flag = why("reads_flag");
    assert!(flag.starts_with("flag ("), "{flag}");
    assert!(flag.contains("it is written at"), "{flag}");
    let kept = why("reads_kept");
    assert!(kept.starts_with("kept ("), "{kept}");
    assert!(kept.contains("its address leaves"), "{kept}");
    // The store through the pointer kept in data is followed to its global.
    let pointed = why("reads_pointed");
    assert!(pointed.starts_with("pointed ("), "{pointed}");
    assert!(pointed.contains("it is written at"), "{pointed}");
}

fn observe(ctx: &ElfContext, at: u64, arg: u64) -> String {
    let run = emulate_function(
        &ctx.raw,
        at,
        &EmulationOptions {
            args: vec![arg],
            memory_diff: true,
            ..Default::default()
        },
    )
    .unwrap();
    let data: Vec<(u64, Vec<u8>)> = run
        .memory
        .iter()
        .flat_map(|d| &d.changes)
        .filter(|c| c.region == "image")
        .map(|c| (c.address, c.after.clone()))
        .collect();
    let value = run.returned.then_some(run.return_value & 0xffff_ffff);
    format!(
        "{} {value:?} {:?} {data:?}",
        run.stop_reason, run.imports_called
    )
}

#[test]
fn folded_functions_do_what_the_originals_did() {
    for build in BUILDS {
        for name in OPAQUE {
            let original = open(build);
            let mut patched = open(build);
            let at = address(&original, name);
            let folding = planned(&patched, name);
            opaque::apply(&mut patched, &folding).unwrap();
            assert_eq!(
                original.raw[..] != patched.raw[..],
                has_a_branch(build, name),
                "{build} {name}"
            );
            for arg in [0, 1, 5, 9, 10, 31, 0xffff_ffff] {
                assert_eq!(
                    observe(&original, at, arg),
                    observe(&patched, at, arg),
                    "{build} {name}({arg})"
                );
            }
            // Nothing is left to fold in a folded function.
            let again = planned(&patched, name);
            assert!(again.branches.is_empty(), "{build} {name}");
            while patched.undo_last().is_some() {}
            assert_eq!(original.raw[..], patched.raw[..], "{build} {name}: undo");
        }
    }
}

/// A plan is a claim about bytes: it is not written over different ones.
#[test]
fn a_stale_folding_is_not_applied() {
    let mut ctx = open("aarch64_O2");
    let folding = planned(&ctx, "opaque_once");
    opaque::apply(&mut ctx, &folding).unwrap();
    let error = opaque::apply(&mut ctx, &folding).unwrap_err();
    assert!(error.contains("changed since"), "{error}");
}

#[test]
fn a_scan_names_the_opaque_functions_only() {
    for build in BUILDS {
        let ctx = open(build);
        let listing = opaque::scan(&ctx, 1000).unwrap();
        let mut found: Vec<&str> = listing.hits.iter().map(|h| h.name.as_str()).collect();
        found.sort_unstable();
        let wanted: Vec<&str> = OPAQUE
            .into_iter()
            .filter(|name| has_a_branch(build, name))
            .collect();
        assert_eq!(found, wanted, "{build}");
        assert_eq!(listing.left, 0, "{build}");
    }
}

/// A store found after a scan was surveyed still bars the global: a patch that
/// makes one is seen.
#[test]
fn another_patch_is_surveyed_afresh() {
    let mut ctx = open("aarch64_O0");
    assert!(!planned(&ctx, "opaque_once").branches.is_empty());
    // `set_flag` now stores into `x`: the address it loads from the global
    // offset table is replaced by the address of `x` itself.
    let writer = address(&ctx, "set_flag");
    let x = address(&ctx, "x");
    let host = Host::new();
    let code = tool(
        &host,
        "disassemble",
        json!({"path": path("aarch64_O0"), "address": writer, "size": 40}),
    )
    .unwrap();
    let load = code["instructions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| {
            let operands = i["op_str"].as_str().unwrap();
            i["mnemonic"] == "ldr" && operands.starts_with("x9, [x9")
        })
        .unwrap_or_else(|| panic!("no load of an address in set_flag: {code}"));
    let at = u64::from_str_radix(&load["address"].as_str().unwrap()[2..], 16).unwrap();
    let patched = patcher::assemble_and_patch(&mut ctx, at, &format!("adr x9, {x:#x}"));
    assert!(patched.success, "{patched:?}");
    let after = planned(&ctx, "opaque_once");
    assert!(after
        .left
        .iter()
        .any(|l| l.why.contains("it is written at")));
}

#[test]
fn a_scan_works_without_section_headers() {
    let ctx = open("sectionless");
    let listing = opaque::scan(&ctx, 1000).unwrap();
    assert_eq!(listing.hits.len(), 3);
    for hit in listing.hits {
        let folding = opaque::plan(&ctx, hit.address).unwrap();
        assert_eq!(folding.branches.len(), hit.branches, "{}", hit.name);
    }
}

fn tool(host: &Host, name: &str, arguments: Value) -> Result<Value, String> {
    let message = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments}});
    let text = mcp::handle_message(host, &message.to_string()).expect("a response");
    let response: Value = serde_json::from_str(&text).unwrap();
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("text content")
        .to_string();
    if response["result"]["isError"] == json!(true) {
        return Err(text);
    }
    Ok(serde_json::from_str(&text).unwrap())
}

/// Scan, plan, fold and undo, as an AI client does it. Read-only mode lets it
/// look and plan, not patch.
#[test]
fn the_mcp_tool_finds_and_folds() {
    let path = path("x86_64_O0");
    let host = Host::new();
    let scan = tool(&host, "bcf_fold", json!({"path": path})).unwrap();
    assert_eq!(scan["foldable_count"], 3, "{scan}");
    let functions = scan["functions"].as_array().unwrap();
    let found = functions
        .iter()
        .find(|f| f["name"] == "opaque_loop")
        .unwrap();
    let address = found["address"].clone();

    let error = tool(&host, "bcf_fold", json!({"path": path, "apply": true})).unwrap_err();
    assert!(error.contains("'address'"), "{error}");

    let listing = |host: &Host| {
        tool(
            host,
            "disassemble",
            json!({"path": path, "address": address, "size": found["size"]}),
        )
        .unwrap()
    };
    let before = listing(&host);

    mcp::set_read_only(true);
    let planned = tool(&host, "bcf_fold", json!({"path": path, "address": address}));
    let refused = tool(
        &host,
        "bcf_fold",
        json!({"path": path, "address": address, "apply": true}),
    );
    mcp::set_read_only(false);
    let planned = planned.unwrap();
    assert!(refused.unwrap_err().contains("read-only"));
    assert_eq!(planned["applied"], false);
    assert_eq!(planned["undo_entries"], 0);
    assert_eq!(listing(&host), before, "a plan changes nothing");

    let applied = tool(
        &host,
        "bcf_fold",
        json!({"path": path, "address": address, "apply": true}),
    )
    .unwrap();
    let count = applied["branches"].as_array().unwrap().len();
    assert!(count > 0);
    assert_eq!(applied["applied"], true);
    assert_eq!(applied["branches"], planned["branches"]);
    assert_eq!(applied["undo_entries"], count);
    assert_ne!(listing(&host), before);

    let undone = tool(&host, "undo", json!({"path": path, "count": count})).unwrap();
    assert_eq!(undone["remaining"], 0);
    assert_eq!(listing(&host), before);
}
