//! Control flow flattening: `tests/fixtures_src/flatten.c` at -O0 and -O2 on
//! every architecture. Recovered edges are checked against the source, patched
//! code is run by the full emulator beside the original, and wrong patches have
//! to be refused.

use elftrace::cff::patch::{self, Plan};
use elftrace::cff::recover::{Edge, Node, Recovery, Target};
use elftrace::elf_parser::ElfContext;
use elftrace::emulator::{emulate_function, EmulationOptions};
use elftrace::mcp::{self, Host};
use serde_json::{json, Value};

const BUILDS: [&str; 10] = [
    "aarch64_O0",
    "aarch64_O2",
    "arm_O0",
    "arm_O2",
    "thumb_O0",
    "thumb_O2",
    "x86_64_O0",
    "x86_64_O2",
    "i686_O0",
    "i686_O2",
];

fn open(build: &str) -> ElfContext {
    let path = format!(
        "{}/tests/fixtures/flatten_{build}.so",
        env!("CARGO_MANIFEST_DIR")
    );
    ElfContext::open(&path).unwrap()
}

fn address(ctx: &ElfContext, name: &str) -> u64 {
    let mut symbols = ctx.syms_map.values();
    symbols.find(|s| s.sym == name).expect(name).value
}

fn recovery(ctx: &ElfContext, name: &str) -> Recovery {
    elftrace::cff::analyze(ctx, address(ctx, name))
        .unwrap()
        .recovery
}

fn node(r: &Recovery, target: Target) -> &Node {
    let Target::Case(at) = target else {
        panic!("{target:?} is not a case block");
    };
    r.cases
        .iter()
        .find(|n| n.address == at)
        .unwrap_or_else(|| panic!("no node at {at:#x}"))
}

fn one(n: &Node) -> Target {
    match n.edge {
        Edge::One(to) => to,
        ref other => panic!("{:#x}: one way expected, found {other:?}", n.address),
    }
}

fn two<'a>(r: &'a Recovery, n: &Node) -> [&'a Node; 2] {
    match n.edge {
        Edge::Two { yes, no, .. } => [node(r, yes), node(r, no)],
        ref other => panic!("{:#x}: two ways expected, found {other:?}", n.address),
    }
}

/// The one of a pair that has a single way on, then the other.
fn single_first(pair: [&Node; 2]) -> [&Node; 2] {
    if matches!(pair[0].edge, Edge::One(_)) {
        pair
    } else {
        [pair[1], pair[0]]
    }
}

#[test]
fn unoptimized_builds_recover_the_graph_of_the_source() {
    for build in BUILDS.iter().filter(|b| b.ends_with("O0")) {
        let ctx = open(build);

        let r = recovery(&ctx, "flat_sum");
        assert!(r.confident() && r.unreached.is_empty(), "{build}: {r:?}");
        let init = node(&r, one(&r.entry));
        let check = node(&r, one(init));
        let [done, body] = single_first(two(&r, check));
        assert_eq!(one(done), Target::Return, "{build}");
        let [a, b] = two(&r, body);
        let inc = node(&r, one(a));
        assert_eq!(one(a), one(b), "{build}");
        assert_eq!(one(inc), Target::Case(check.address), "{build}");
        assert_eq!(r.cases.len(), 7, "{build}");

        let r = recovery(&ctx, "flat_grade");
        assert!(r.confident() && r.unreached.is_empty(), "{build}: {r:?}");
        let negative = node(&r, one(&r.entry));
        let [abort, add] = single_first(two(&r, negative));
        assert_eq!(one(abort), Target::Exit, "{build}");
        let [high, mid] = single_first(two(&r, add));
        let end = node(&r, one(high));
        for way in two(&r, mid) {
            assert_eq!(one(way), Target::Case(end.address), "{build}");
        }
        assert_eq!(one(end), Target::Return, "{build}");
        assert_eq!(r.cases.len(), 8, "{build}");
    }
}

/// Clang keeps the condition of one block in the loop header, where it cannot
/// be told from the block alone. That is said, not guessed.
#[test]
fn optimized_builds_say_what_they_cannot_tell() {
    for build in BUILDS.iter().filter(|b| b.ends_with("O2")) {
        let ctx = open(build);
        for name in ["flat_sum", "flat_grade"] {
            let r = recovery(&ctx, name);
            assert!(r.confident() && r.unreached.is_empty(), "{build} {name}");
            let unresolved: Vec<&str> = r
                .cases
                .iter()
                .filter_map(|n| match &n.edge {
                    Edge::Unresolved(why) => Some(why.as_str()),
                    _ => None,
                })
                .collect();
            assert!(!unresolved.is_empty(), "{build} {name}");
            for why in unresolved {
                assert_eq!(why, "where it goes depends on how it is reached");
            }
        }
    }
}

/// Everything a run shows: how it ended, what it returned, what it called and
/// what it left in the library's data.
fn observe(ctx: &ElfContext, at: u64, args: &[u64]) -> String {
    let run = emulate_function(
        &ctx.raw,
        at,
        &EmulationOptions {
            args: args.to_vec(),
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

fn inputs(name: &str) -> Vec<Vec<u64>> {
    match name {
        "flat_sum" => [0, 1, 2, 3, 4, 7, 10, 0xffff_ffff]
            .iter()
            .map(|&n| vec![n])
            .collect(),
        _ => [
            (0, 0),
            (10, 5),
            (49, 2),
            (51, 0),
            (60, 30),
            (90, 1),
            (100, 100),
            (0xffff_fff0, 3),
        ]
        .iter()
        .map(|&(a, b)| vec![a, b])
        .collect(),
    }
}

fn planned(ctx: &ElfContext, name: &str) -> Plan {
    patch::plan(ctx, address(ctx, name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn patched_functions_do_what_the_originals_did() {
    for build in BUILDS {
        for name in ["flat_sum", "flat_grade"] {
            let original = open(build);
            let mut patched = open(build);
            let at = address(&original, name);
            let plan = planned(&patched, name);
            assert!(!plan.patches.is_empty(), "{build} {name}");
            patch::apply(&mut patched, &plan).unwrap();
            assert_ne!(original.raw[..], patched.raw[..], "{build} {name}");
            for args in inputs(name) {
                assert_eq!(
                    observe(&original, at, &args),
                    observe(&patched, at, &args),
                    "{build} {name}{args:?}"
                );
            }
            while patched.undo_last().is_some() {}
            assert_eq!(original.raw[..], patched.raw[..], "{build} {name}: undo");
        }
    }
}

/// A plan is a claim about bytes: it is not written over different ones.
#[test]
fn a_stale_plan_is_not_applied() {
    let mut ctx = open("aarch64_O0");
    let plan = planned(&ctx, "flat_sum");
    patch::apply(&mut ctx, &plan).unwrap();
    let error = patch::apply(&mut ctx, &plan).unwrap_err();
    assert!(error.contains("changed since"), "{error}");
}

#[test]
fn a_jump_to_the_wrong_case_block_is_refused() {
    for build in ["aarch64_O0", "arm_O0", "thumb_O0", "x86_64_O0", "i686_O2"] {
        let ctx = open(build);
        let at = address(&ctx, "flat_sum");
        let plan = planned(&ctx, "flat_sum");
        let changes: Vec<(u64, Vec<u8>)> = plan
            .patches
            .iter()
            .map(|p| (p.address, p.patched.clone()))
            .collect();
        patch::prove(&ctx, at, &changes).expect("the plan itself");

        let machine = ctx.get_info().unwrap().e_machine;
        let thumb = build.starts_with("thumb");
        let mut tried = 0;
        for (which, made) in plan.patches.iter().enumerate() {
            // The unconditional jumps: one target each.
            let [right] = made.targets[..] else { continue };
            let first = &made.after[0];
            if !(first.starts_with("b ") || first.starts_with("b.w ") || first.starts_with("jmp "))
            {
                continue;
            }
            let jump = first.split(' ').next().unwrap();
            for &wrong in &plan.analysis.shape.cases {
                if wrong == right {
                    continue;
                }
                let text = format!("{jump} {wrong:#x}");
                let Ok(mut bytes) =
                    elftrace::patcher::assemble_text(machine, thumb, &text, made.address)
                else {
                    continue;
                };
                if bytes.len() > made.patched.len() {
                    continue;
                }
                bytes.extend_from_slice(&made.patched[bytes.len()..]);
                let mut broken = changes.clone();
                broken[which].1 = bytes;
                let outcome = patch::prove(&ctx, at, &broken);
                assert!(outcome.is_err(), "{build}: {first} turned into {text}");
                tried += 1;
            }
        }
        assert!(tried >= 6, "{build}: only {tried} wrong targets tried");
    }
}

#[test]
fn losing_work_is_refused() {
    let ctx = open("aarch64_O0");
    let at = address(&ctx, "flat_sum");
    let analysis = elftrace::cff::analyze(&ctx, at).unwrap();
    // Every store that is not the next state is something the function does.
    let state = &analysis.shape.state;
    let mut tried = 0;
    for ins in &analysis.loaded.function.code {
        let store = ins.mnemonic.starts_with("st")
            && ins.mnemonic != "stp"
            && !analysis.shape.in_dispatch(ins.address)
            && !ins.operands.contains(state.as_str());
        // The prologue keeps its argument and constants; take the case blocks.
        let in_case = analysis.shape.cases.iter().any(|&c| ins.address >= c);
        if store && in_case {
            let nop = vec![0x1f, 0x20, 0x03, 0xd5];
            let outcome = patch::prove(&ctx, at, &[(ins.address, nop)]);
            assert!(
                outcome.is_err(),
                "{} {} at {:#x} could be dropped",
                ins.mnemonic,
                ins.operands,
                ins.address
            );
            tried += 1;
        }
    }
    assert!(tried >= 3, "only {tried} stores");
}

/// `folded.s`: one step of the function is done by the dispatcher itself, as
/// optimizing compilers leave very small steps. A jump past the dispatcher on
/// the way through it would lose that work.
#[test]
fn a_step_folded_into_the_dispatcher_is_not_jumped_over() {
    let original = open("folded");
    let mut patched = open("folded");
    let at = address(&original, "folded_step");
    let case_a = address(&original, "case_a");

    let plan = planned(&patched, "folded_step");
    let left: Vec<(u64, &str)> = plan.left.iter().map(|l| (l.case, l.why.as_str())).collect();
    assert_eq!(
        left,
        [(case_a, "the dispatcher also changes x0 on this way")]
    );
    // The entry and the other case block.
    assert_eq!(plan.patches.len(), 2);

    patch::apply(&mut patched, &plan).unwrap();
    for x in [0, 1, 2, 3, 100, 101, 0xffff_fffe, 0xffff_ffff] {
        assert_eq!(
            observe(&original, at, &[x]),
            observe(&patched, at, &[x]),
            "folded_step({x})"
        );
    }
}

/// The comparison itself has to catch it too: what the dispatcher writes is
/// not all its own business.
#[test]
fn a_patch_that_loses_a_folded_step_is_refused() {
    let ctx = open("folded");
    let at = address(&ctx, "folded_step");
    let case_a = address(&ctx, "case_a");
    let machine = ctx.get_info().unwrap().e_machine;
    // `case_a`'s last instruction, sent straight to where its state leads.
    let jump_at = address(&ctx, "case_b") - 4;
    let text = format!("b {:#x}", address(&ctx, "case_end"));
    let bytes = elftrace::patcher::assemble_text(machine, false, &text, jump_at).unwrap();
    assert!(case_a < jump_at);
    let outcome = patch::prove(&ctx, at, &[(jump_at, bytes)]);
    assert!(outcome.is_err(), "{outcome:?}");
}

/// A store that optimization sank into the loop header: only the dispatcher
/// makes it, so the function is left as it is.
#[test]
fn a_store_in_the_dispatcher_is_not_jumped_over() {
    let ctx = open("folded");
    let at = address(&ctx, "folded_store");
    let error = patch::plan(&ctx, at).map(|p| p.patches).unwrap_err();
    assert!(
        error.contains("the dispatcher does other work as well"),
        "{error}"
    );
}

/// The pointer of the folded step is moved by `ldrb w9, [x26], #1`, which no
/// operand shows as written. Skipping the step would read one byte for ever.
#[test]
fn a_pointer_moved_on_by_a_load_is_seen() {
    let original = open("folded");
    let mut patched = open("folded");
    let at = address(&original, "folded_length");
    // 100, the eight letters and their end, and 1000.
    let run = observe(&original, at, &[100]);
    assert!(run.contains("Some(1109)"), "{run}");

    let plan = planned(&patched, "folded_length");
    let look = address(&original, "length_look");
    let loop_back: Vec<&str> = plan
        .left
        .iter()
        .filter(|l| l.case == look)
        .map(|l| l.why.as_str())
        .collect();
    assert!(
        matches!(loop_back[..], [why] if why.starts_with("the dispatcher also changes x")),
        "{loop_back:?}"
    );
    patch::apply(&mut patched, &plan).unwrap();
    for x in [0, 1, 100] {
        assert_eq!(
            observe(&original, at, &[x]),
            observe(&patched, at, &[x]),
            "folded_length({x})"
        );
    }
}

#[test]
fn interpreters_and_plain_loops_are_not_patched() {
    for build in BUILDS {
        let ctx = open(build);
        for name in ["interpret", "plain_sum"] {
            let outcome = patch::plan(&ctx, address(&ctx, name));
            assert!(outcome.is_err(), "{build} {name}");
        }
    }
}

#[test]
fn a_scan_names_the_flattened_functions_only() {
    for build in BUILDS {
        let ctx = open(build);
        let scan = elftrace::cff::scan(&ctx, 1000).unwrap();
        let mut found: Vec<&str> = scan
            .hits
            .iter()
            .filter(|h| h.flattened)
            .map(|h| h.name.as_str())
            .collect();
        found.sort_unstable();
        assert_eq!(found, ["flat_grade", "flat_sum"], "{build}");
        assert_eq!(scan.left, 0);
    }
}

/// The state a block goes on to was chosen at the start by the argument: kept
/// in a slot and loaded by the block, or in a register that the dispatcher
/// itself puts in the state's place. The graph says it cannot tell, and no jump
/// there is fixed.
#[test]
fn a_state_chosen_long_before_is_not_taken_for_fixed() {
    // The function, the block whose way on must be left alone, and results.
    type Case = (&'static str, &'static str, [(u64, u64); 3]);
    let cases: [Case; 3] = [
        (
            "saved_choice",
            "saved_one",
            [(0, 111), (5, 106), (0xffff_ffff, 100)],
        ),
        (
            "picked_step",
            "picked_one",
            [(0, 111), (5, 106), (0xffff_ffff, 100)],
        ),
        // Two ways, and a second choice that two ways do not account for.
        (
            "crossed_choice",
            "crossed_parity",
            [(0, 1010), (5, 105), (77, 87)],
        ),
    ];
    for (function, block, results) in cases {
        let original = open("folded");
        let mut patched = open("folded");
        let at = address(&original, function);
        let block = address(&original, block);
        let graph = recovery(&original, function);
        let Edge::Unresolved(why) = &node(&graph, Target::Case(block)).edge else {
            panic!("{graph:?}");
        };
        assert_eq!(why, "the next state can hold other values than were seen");

        let plan = planned(&patched, function);
        assert!(plan.patches.iter().all(|p| p.case != block));
        assert!(!plan.patches.is_empty());
        patch::apply(&mut patched, &plan).unwrap();
        for (x, sum) in results {
            let run = observe(&original, at, &[x]);
            assert!(run.contains(&format!("Some({sum})")), "{run}");
            assert_eq!(run, observe(&patched, at, &[x]), "{function}({x})");
        }
    }
}

/// A dispatcher that reads its next block from a table of pointers or offsets
/// and jumps through it: no compare tree, and no bounds check before the read.
#[test]
fn table_dispatch_recovers_and_patches() {
    for build in [
        "table_aarch64",
        "table_x86_64",
        "table_arm",
        "table_thumb",
        "table_i686",
    ] {
        let original = open(build);
        let mut patched = open(build);
        let at = address(&original, "table_choice");
        let graph = recovery(&original, "table_choice");
        assert!(graph.confident(), "{build}: {graph:?}");
        assert_eq!(graph.cases.len(), 3, "{build}: {graph:?}");
        let first = match graph.entry.edge.targets()[..] {
            [Target::Case(at)] => at,
            _ => panic!("{build}: entry {:?}", graph.entry.edge),
        };
        let second = one(node(&graph, Target::Case(first)));
        let third = one(node(&graph, second));
        assert_eq!(one(node(&graph, third)), Target::Return, "{build}");
        let plan = planned(&patched, "table_choice");
        assert!(
            plan.patches.len() >= 1,
            "{build}: {} patches",
            plan.patches.len()
        );
        patch::apply(&mut patched, &plan).unwrap();
        for x in [0, 1, 7, 100, 0xffff_ffff] {
            assert_eq!(
                observe(&original, at, &[x]),
                observe(&patched, at, &[x]),
                "{build} table_choice({x})"
            );
        }
        let scan = elftrace::cff::scan(&original, 1000).unwrap();
        assert!(
            scan.hits
                .iter()
                .any(|h| h.name == "table_choice" && h.flattened),
            "{build}: table_choice not listed as flattened"
        );
    }
}

/// The compare tree is entered in the middle, not only at its root: the shape
/// still covers the function and its edges can be patched.
#[test]
fn a_compare_tree_entered_at_several_points_is_patched() {
    let original = open("multi");
    let mut patched = open("multi");
    let at = address(&original, "multi_entry");
    let graph = recovery(&original, "multi_entry");
    assert!(graph.confident(), "{graph:?}");
    assert!(graph.unreached.is_empty(), "{graph:?}");
    assert_eq!(graph.cases.len(), 4, "{graph:?}");
    let scan = elftrace::cff::scan(&original, 1000).unwrap();
    assert!(
        scan.hits
            .iter()
            .any(|h| h.name == "multi_entry" && h.flattened),
        "multi_entry not listed as flattened"
    );
    let plan = planned(&patched, "multi_entry");
    assert!(plan.patches.len() >= 3, "{} patches", plan.patches.len());
    patch::apply(&mut patched, &plan).unwrap();
    for x in [0, 1, 7, 100, 0xffff_ffff] {
        assert_eq!(
            observe(&original, at, &[x]),
            observe(&patched, at, &[x]),
            "multi_entry({x})"
        );
    }
}

/// Nested dispatchers: both loops are found, the outer one is the shape of
/// the function, and its ways out are patched.
#[test]
fn nested_dispatchers_are_both_found_and_the_outer_is_patched() {
    let original = open("nested");
    let at = address(&original, "flat_nested");
    let image = elftrace::cff::run::Image::load(&original.raw).unwrap();
    let loaded = elftrace::cff::load(&original, &image, at).unwrap();
    let shapes = elftrace::cff::shape::find_all(&loaded.function);
    assert!(shapes.len() >= 2, "{} shapes", shapes.len());
    let graph = recovery(&original, "flat_nested");
    assert!(graph.confident(), "{graph:?}");
    assert!(graph.unreached.is_empty(), "{graph:?}");
    let mut patched = open("nested");
    let plan = planned(&patched, "flat_nested");
    assert!(plan.patches.len() >= 3, "{} patches", plan.patches.len());
    patch::apply(&mut patched, &plan).unwrap();
    for x in [0, 1, 7, 20, 21, 50, 0xffff_ffff] {
        let _ = observe(&original, at, &[x]);
        // The nested fixture's inner loop may need many steps; the emulator
        // stops by its own budget, and both copies must stop the same way.
        assert_eq!(
            observe(&original, at, &[x]),
            observe(&patched, at, &[x]),
            "flat_nested({x})"
        );
    }
}

/// The dispatcher moves a runtime value into x8; the case calls a function
/// that does not read x8, so the jump can still go straight there.
#[test]
fn a_call_that_does_not_read_x8_stays_patchable() {
    let original = open("folded_call");
    let mut patched = open("folded_call");
    let at = address(&original, "folded_call");
    let plan = planned(&patched, "folded_call");
    assert!(plan.patches.len() >= 2, "{} patches", plan.patches.len());
    assert!(
        plan.left.iter().all(|l| !l.why.contains("x8")),
        "{:?}",
        plan.left
    );
    patch::apply(&mut patched, &plan).unwrap();
    for x in [0, 1, 2, 3, 10, 0xffff_ffff] {
        assert_eq!(
            observe(&original, at, &[x]),
            observe(&patched, at, &[x]),
            "folded_call({x})"
        );
    }
}

/// Without section headers there are no names and no `.eh_frame` section; the
/// program headers still lead to the functions.
#[test]
fn a_scan_works_without_section_headers() {
    let ctx = open("sectionless");
    assert!(ctx.syms_map.values().all(|s| s.sym != "flat_sum"));
    let scan = elftrace::cff::scan(&ctx, 1000).unwrap();
    let flattened: Vec<u64> = scan
        .hits
        .iter()
        .filter(|h| h.flattened)
        .map(|h| h.address)
        .collect();
    assert_eq!(flattened.len(), 2, "{flattened:x?}");
    // And the whole of each is read, not its first instructions: the same
    // patches as with the names.
    let named = open("aarch64_O2");
    let count = |ctx: &ElfContext, at: u64| patch::plan(ctx, at).unwrap().patches.len();
    let mut found: Vec<usize> = flattened.iter().map(|&at| count(&ctx, at)).collect();
    let mut wanted: Vec<usize> = ["flat_sum", "flat_grade"]
        .iter()
        .map(|name| count(&named, address(&named, name)))
        .collect();
    found.sort_unstable();
    wanted.sort_unstable();
    assert_eq!(found, wanted);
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

/// Scan, recover, plan, patch and undo, as an AI client does it. Read-only
/// mode lets it look and plan, not patch.
#[test]
fn the_mcp_tools_find_recover_and_deflatten() {
    let path = format!(
        "{}/tests/fixtures/flatten_aarch64_O0.so",
        env!("CARGO_MANIFEST_DIR")
    );
    let host = Host::new();
    let scan = tool(&host, "cff_scan", json!({"path": path})).unwrap();
    assert_eq!(scan["flattened_count"], 2, "{scan}");
    let functions = scan["functions"].as_array().unwrap();
    let found = functions.iter().find(|f| f["name"] == "flat_sum").unwrap();
    let address = found["address"].clone();

    let graph = tool(
        &host,
        "cff_recover",
        json!({"path": path, "address": address}),
    )
    .unwrap();
    assert_eq!(graph["patchable"], true, "{graph}");
    assert_eq!(graph["entry"]["kind"], "one");
    let cases = graph["cases"].as_array().unwrap();
    assert!(cases.iter().any(|c| c["kind"] == "two"), "{graph}");

    let listing = |host: &Host| {
        tool(
            host,
            "disassemble",
            json!({"path": path, "address": address, "size": graph["size"]}),
        )
        .unwrap()
    };
    let before = listing(&host);
    assert!(
        before["instructions"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| {
                row["comment"]
                    .as_str()
                    .is_some_and(|c| c.contains("flattened:") && c.contains("0x"))
            })),
        "Disasm should show the recovered successors: {before}"
    );

    mcp::set_read_only(true);
    let arguments = json!({"path": path, "address": address});
    let planned = tool(&host, "cff_deflatten", arguments);
    let refused = tool(
        &host,
        "cff_deflatten",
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
        "cff_deflatten",
        json!({"path": path, "address": address, "apply": true}),
    )
    .unwrap();
    let count = applied["patches"].as_array().unwrap().len();
    assert_eq!(applied["applied"], true);
    assert_eq!(applied["patches"], planned["patches"]);
    assert_eq!(applied["undo_entries"], count);
    assert_ne!(listing(&host), before);

    let undone = tool(&host, "undo", json!({"path": path, "count": count})).unwrap();
    assert_eq!(undone["remaining"], 0);
    assert_eq!(listing(&host), before);
}
