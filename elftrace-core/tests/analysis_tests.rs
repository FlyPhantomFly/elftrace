//! The whole-image analyses, checked against `fixtures_src/analysis.c`: the
//! listing, the call graph, clones, the string heatmap and the radar.

mod common;

use common::fixture;
use elftrace::elf_parser::ElfContext;
use std::collections::BTreeMap;

const BUILDS: [&str; 3] = [
    "analysis_aarch64.so",
    "analysis_thumb.so",
    "analysis_x86_64.so",
];

fn open(name: &str) -> ElfContext {
    ElfContext::open(&fixture(name)).expect("the fixture opens")
}

/// Edges by name, with their call counts.
fn edges(ctx: &ElfContext) -> BTreeMap<(String, String), u32> {
    elftrace::call_graph::build(ctx, 10_000)
        .unwrap()
        .rows
        .into_iter()
        .map(|edge| ((edge.from_name, edge.to_name), edge.count))
        .collect()
}

fn count(edges: &BTreeMap<(String, String), u32>, from: &str, to: &str) -> u32 {
    edges
        .get(&(from.to_string(), to.to_string()))
        .copied()
        .unwrap_or(0)
}

#[test]
fn the_call_graph_has_every_call_with_its_count() {
    for name in BUILDS {
        let ctx = open(name);
        let edges = edges(&ctx);
        for callee in [
            "speak",
            "speak_once",
            "watch",
            "tail",
            "twin_b",
            "cousin",
            "leaf",
            "shared",
        ] {
            assert_eq!(
                count(&edges, "entry", callee),
                1,
                "{name}: entry -> {callee}: {edges:?}"
            );
        }
        for twin in ["twin_a", "twin_b", "cousin"] {
            assert_eq!(
                count(&edges, twin, "leaf"),
                2,
                "{name}: {twin} -> leaf: {edges:?}"
            );
        }
        assert_eq!(
            count(&edges, "tail", "twin_a"),
            1,
            "{name}: the tail call: {edges:?}"
        );
        // A call to an export goes to the export, not to its import stub.
        assert_eq!(count(&edges, "entry", "shared@plt"), 0, "{name}: {edges:?}");
        // The stubs' own jumps are not calls.
        assert!(
            edges.keys().all(|(from, _)| !from.ends_with("@plt")),
            "{name}: {edges:?}"
        );
        let to_puts: u32 = edges
            .iter()
            .filter(|((from, to), _)| from == "speak" && to.contains("puts"))
            .map(|(_, count)| *count)
            .sum();
        assert_eq!(to_puts, 2, "{name}: speak calls puts twice: {edges:?}");
    }
}

#[test]
fn a_short_call_graph_says_it_was_cut() {
    let ctx = open("analysis_aarch64.so");
    let whole = elftrace::call_graph::build(&ctx, 10_000).unwrap();
    assert!(!whole.truncated);
    assert_eq!(whole.edges, whole.rows.len());
    let cut = elftrace::call_graph::build(&ctx, 3).unwrap();
    assert!(cut.truncated);
    assert_eq!(
        (cut.rows.len(), cut.edges, cut.nodes),
        (3, whole.edges, whole.nodes)
    );
}

#[test]
fn a_stripped_library_still_has_a_call_graph() {
    let ctx = open("analysis_aarch64_stripped.so");
    let graph = elftrace::call_graph::build(&ctx, 10_000).unwrap();
    // `entry` is the only name left; its callees are found by their calls.
    let from_entry = graph
        .rows
        .iter()
        .filter(|edge| edge.from_name == "entry")
        .count();
    assert_eq!(from_entry, 8, "{:?}", graph.rows);
    assert!(graph
        .rows
        .iter()
        .any(|edge| edge.to_name.starts_with("sub_")));
}

#[test]
fn copies_of_a_function_are_clones_and_near_copies_are_not() {
    for name in BUILDS {
        let ctx = open(name);
        let groups = elftrace::clones::detect(&ctx).unwrap();
        let group = groups
            .iter()
            .find(|group| group.names.iter().any(|n| n == "twin_a"))
            .unwrap_or_else(|| panic!("{name}: the twins are not grouped: {groups:?}"));
        assert_eq!(group.names, ["twin_a", "twin_b"], "{name}");
        assert_eq!(group.members.len(), 2);
        assert!(
            groups
                .iter()
                .all(|g| !g.names.iter().any(|n| n == "cousin")),
            "{name}: a different constant is different code: {groups:?}"
        );
    }
}

#[test]
fn the_heatmap_counts_the_strings_each_function_loads() {
    for name in BUILDS {
        let ctx = open(name);
        let heat = elftrace::string_heatmap::build(&ctx).unwrap();
        let of = |function: &str| {
            heat.rows
                .iter()
                .find(|row| row.function_name == function)
                .map_or_else(Vec::new, |row| {
                    let mut sample = row.sample.clone();
                    sample.sort();
                    sample
                })
        };
        assert_eq!(
            of("speak"),
            ["the first message", "the second message"],
            "{name}"
        );
        assert_eq!(of("speak_once"), ["only one message here"], "{name}");
        assert_eq!(of("watch").len(), 3, "{name}: {:?}", of("watch"));
        // The names table points at its strings from data; no function loads them.
        assert!(
            heat.rows
                .iter()
                .all(|row| row.sample.iter().all(|s| !s.contains("table"))),
            "{name}: {:?}",
            heat.rows
        );
        assert_eq!(heat.cells, 6, "{name}: {:?}", heat.rows);
        assert!(!heat.truncated);
    }
}

#[test]
fn the_listing_covers_all_code_and_data_in_pages() {
    for name in BUILDS {
        let ctx = open(name);
        let whole = ctx.full_listing(None, 100_000).unwrap();
        assert!(!whole.truncated && whole.next.is_none(), "{name}");
        let lowest = ctx.executable_regions()[0].0;
        assert_eq!(
            whole.instructions[0].address, lowest,
            "{name}: starts where the code does"
        );
        assert!(
            whole
                .instructions
                .windows(2)
                .all(|w| w[0].address < w[1].address),
            "{name}: in address order"
        );
        let names: Vec<&str> = whole.headers.iter().map(|h| h.name.as_str()).collect();
        for function in ["entry", "leaf", "twin_a", "speak", "watch"] {
            assert!(
                names.contains(&function),
                "{name}: no banner for {function}: {names:?}"
            );
        }
        assert!(
            whole
                .instructions
                .iter()
                .any(|i| i.section.as_deref() == Some(".text")),
            "{name}"
        );
        assert!(
            whole
                .data
                .iter()
                .any(|d| d.value.contains("the first message")),
            "{name}"
        );
        assert!(
            whole
                .data
                .iter()
                .any(|d| d.kind == "pointer" && d.value.contains("alpha_table_entry")),
            "{name}: the names table: {:?}",
            whole.data
        );

        // Pages of a few rows add up to the whole listing, with no row twice.
        let (mut instructions, mut headers, mut data) = (Vec::new(), Vec::new(), Vec::new());
        let mut from = None;
        for _ in 0..1000 {
            let page = ctx.full_listing(from, 7).unwrap();
            assert!(page.instructions.len() + page.data.len() <= 7, "{name}");
            assert_eq!(page.truncated, page.next.is_some());
            instructions.extend(page.instructions.iter().map(|i| i.address));
            headers.extend(page.headers.iter().map(|h| h.address));
            data.extend(page.data.iter().map(|d| d.address));
            from = page.next;
            if from.is_none() {
                break;
            }
        }
        assert_eq!(
            instructions,
            whole
                .instructions
                .iter()
                .map(|i| i.address)
                .collect::<Vec<_>>(),
            "{name}"
        );
        assert_eq!(
            headers,
            whole.headers.iter().map(|h| h.address).collect::<Vec<_>>(),
            "{name}"
        );
        assert_eq!(
            data,
            whole.data.iter().map(|d| d.address).collect::<Vec<_>>(),
            "{name}"
        );
    }
    let thumb = open("analysis_thumb.so")
        .full_listing(None, 100_000)
        .unwrap();
    let leaf = thumb.headers.iter().find(|h| h.name == "leaf").unwrap();
    assert!(leaf.thumb, "Thumb functions are decoded as Thumb");
}

#[test]
fn the_radar_groups_the_scan_by_category() {
    let ctx = open("analysis_aarch64.so");
    let report = elftrace::scanner::scan_security(&ctx);
    let radar = elftrace::scanner::radar(&report);
    let categories = radar["categories"].as_array().unwrap();
    assert!(!categories.is_empty(), "{radar}");
    let total: u64 = categories
        .iter()
        .map(|c| c["count"].as_u64().unwrap())
        .sum();
    assert_eq!(total, report.total_findings as u64);
    assert_eq!(radar["radar_score"], report.radar_score);
    let weights: Vec<u64> = categories
        .iter()
        .map(|c| c["weight"].as_u64().unwrap())
        .collect();
    assert!(
        weights.windows(2).all(|w| w[0] >= w[1]),
        "heaviest first: {weights:?}"
    );
}

#[test]
fn the_app_reaches_every_analysis_through_one_call() {
    let ctx = open("analysis_aarch64.so");
    let args = serde_json::json!({});
    for kind in [
        "listing",
        "call_graph",
        "radar",
        "clones",
        "heatmap",
        "signatures",
        "deobf",
    ] {
        let reply = elftrace::analysis::run(Some(&ctx), kind, &args)
            .unwrap_or_else(|error| panic!("{kind}: {error}"));
        serde_json::from_str::<serde_json::Value>(&reply)
            .unwrap_or_else(|error| panic!("{kind}: {error}: {reply}"));
        assert_eq!(
            elftrace::analysis::run(None, kind, &args),
            Err("no library is open".to_string())
        );
    }
    let decoded = elftrace::analysis::run(
        None,
        "decode",
        &serde_json::json!({"input": "68656c6c6f", "mode": "hex"}),
    );
    assert!(decoded.unwrap().contains("hello"));
    assert!(elftrace::analysis::run(Some(&ctx), "nonsense", &args).is_err());

    // A cancelled question has no answer, not half of one.
    let token = elftrace::request::token("analyze");
    elftrace::request::cancel_token(token);
    let reply = elftrace::request::with_token(token, || {
        elftrace::analysis::run(Some(&ctx), "listing", &args)
    });
    assert!(reply.is_err(), "{reply:?}");
}

#[test]
fn thumb_code_that_loads_a_string_is_a_reference_to_it() {
    let ctx = open("analysis_thumb.so");
    let strings = ctx.extract_strings().unwrap();
    let message = strings
        .data
        .iter()
        .find(|item| item.string == "only one message here")
        .unwrap();
    let refs = elftrace::xref::find_callers_to(&ctx, message.vaddr).unwrap();
    assert!(
        refs.iter()
            .any(|r| r.caller_func.as_deref() == Some("speak_once")),
        "{refs:?}"
    );
}

/// Run `guarded` with these import overrides and the call log on.
fn guarded(stubs: &[(&str, i64)]) -> elftrace::emulator::Emulation {
    let (ctx, address) = common::function("analysis_aarch64.so", "guarded");
    let options = elftrace::emulator::EmulationOptions {
        args: vec![0],
        stub_returns: stubs
            .iter()
            .map(|&(name, value)| {
                let value = elftrace::emulator::StubReturn::Value(value as u64);
                (name.to_string(), value)
            })
            .collect(),
        stub_log: true,
        ..Default::default()
    };
    elftrace::emulator::emulate_function(&ctx.raw, address, &options).unwrap()
}

#[test]
fn the_closest_stub_override_answers_whatever_the_order() {
    let calls = |run: &elftrace::emulator::Emulation| {
        run.stub_log
            .iter()
            .map(|call| (call.name.clone(), call.return_value, call.handled.clone()))
            .collect::<Vec<_>>()
    };
    // "*" sorts before every name, and must still not shadow one.
    let run = guarded(&[("*", 0), ("pu*", 3), ("puts", 5)]);
    assert_eq!(
        calls(&run),
        [("puts".to_string(), Some(5), "override".to_string())]
    );
    assert_eq!(run.return_value, 7);
    let run = guarded(&[("*", 0), ("*ts", 4), ("put*", 3)]);
    assert_eq!(run.stub_log[0].return_value, Some(3), "{:?}", calls(&run));
}

#[test]
fn a_call_that_ends_the_run_returns_nothing() {
    let run = guarded(&[("puts", -1)]);
    assert_eq!(run.stub_log[0].return_value, Some(u64::MAX));
    let last = run.stub_log.last().unwrap();
    assert_eq!(
        (last.name.as_str(), last.return_value, last.handled.as_str()),
        ("abort", None, "aborted")
    );
}

#[test]
fn an_exported_signature_file_names_the_functions_of_a_stripped_copy() {
    let full = open("analysis_aarch64.so");
    let built = elftrace::signatures::build(&full, elftrace::signatures::MAX_SIGNATURES).unwrap();
    let text = elftrace::signatures::to_json(&built).unwrap();

    let file = elftrace::signatures::picked(&text, "mine", "aarch64").unwrap();
    let mut stripped = open("analysis_aarch64_stripped.so");
    let report = elftrace::signatures::identify(&mut stripped, &file, false);
    assert!(
        report
            .matches
            .iter()
            .any(|m| m.to == "speak" && m.library == "mine"),
        "{:?}",
        report.matches
    );
    assert_eq!(report.renamed, 0);

    let other = elftrace::signatures::picked(&text, "mine", "arm").unwrap_err();
    assert!(other.contains("aarch64"), "{other}");
    assert!(elftrace::signatures::picked("{}", "mine", "aarch64").is_err());
}
