//! Build diffing: identical builds stay unchanged, a changed body/strings/calls
//! pair is reported as changed, and a function present on only one side is
//! added or removed.

use elftrace::diff::{self, DiffOptions};
use elftrace::elf_parser::ElfContext;
use elftrace::hermes::HermesBundle;

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{}", env!("CARGO_MANIFEST_DIR"), name)
}

fn row<'a>(report: &'a diff::BuildDiff, name: &str) -> &'a diff::FunctionDiff {
    report
        .functions
        .iter()
        .find(|row| row.name == name)
        .unwrap_or_else(|| {
            panic!(
                "{name} missing from {}",
                serde_json::to_string(report).unwrap()
            )
        })
}

#[test]
fn the_same_build_diffs_to_nothing() {
    let old = ElfContext::open(&fixture("emu_sample.so")).expect("old opens");
    let new = ElfContext::open(&fixture("emu_sample.so")).expect("new opens");
    let report = diff::diff_builds(&old, &new, &DiffOptions::default()).expect("diff");

    assert!(report.changed == 0, "{} changed", report.changed);
    assert_eq!(report.added, 0);
    assert_eq!(report.removed, 0);
    assert_eq!(report.matched, report.unchanged);
    assert!(report.unchanged > 0, "fixture has functions");
}

#[test]
fn filter_and_paging_narrow_the_reply() {
    let old = ElfContext::open(&fixture("diff_v1.so")).expect("old opens");
    let new = ElfContext::open(&fixture("diff_v2.so")).expect("new opens");
    let options = DiffOptions {
        filter: Some("diff_".to_string()),
        offset: 1,
        limit: 1,
        detail_limit: 4,
    };
    let report = diff::diff_builds(&old, &new, &options).expect("diff");
    assert_eq!(report.returned, 1);
    assert!(report.total_functions > 1);
    assert_eq!(report.offset, 1);
}

#[test]
fn changed_added_and_removed_functions_are_reported() {
    let old = ElfContext::open(&fixture("diff_v1.so")).expect("old opens");
    let new = ElfContext::open(&fixture("diff_v2.so")).expect("new opens");
    let report = diff::diff_builds(&old, &new, &DiffOptions::default()).expect("diff");

    assert!(
        report.changed >= 2,
        "expected changed bodies, got {report:?}"
    );
    assert_eq!(report.added, 1);
    assert!(report.removed >= 1);
    assert!(report.unchanged >= 1);

    let changed = row(&report, "diff_changed");
    assert_eq!(changed.status, "changed");
    assert_eq!(changed.calls_removed, vec!["diff_helper".to_string()]);
    assert!(changed.blocks_added > 0 || changed.blocks_removed > 0);
    assert!(!changed.detail.is_empty(), "changed rows carry a listing");

    let string_change = row(&report, "diff_string");
    assert_eq!(string_change.status, "changed");
    assert!(string_change.strings_added.contains(&"after".to_string()));
    assert!(string_change
        .strings_removed
        .contains(&"before".to_string()));

    let added = row(&report, "diff_added");
    assert_eq!(added.status, "added");
    assert!(added.old.is_none());
    assert!(added.new.is_some());
    assert!(!added.detail.is_empty());

    let removed = report
        .functions
        .iter()
        .find(|function| function.status == "removed")
        .expect("a removed function");
    assert!(removed.new.is_none());
    assert!(removed.old.is_some());
    assert!(!removed.detail.is_empty());
}

#[test]
fn a_mismatched_architecture_is_rejected() {
    let old = ElfContext::open(&fixture("emu_sample.so")).expect("old opens");
    let new = ElfContext::open(&fixture("arm32_sample.so")).expect("new opens");
    let error =
        diff::diff_builds(&old, &new, &DiffOptions::default()).expect_err("architectures differ");
    assert!(error.contains("different architectures"), "{error}");
}

fn bundle(name: &str) -> HermesBundle {
    HermesBundle::open_path(&fixture(&format!("hermes/{name}")), "").expect("bundle opens")
}

fn diff_bundles(old: &HermesBundle, new: &HermesBundle) -> diff::BuildDiff {
    let options = DiffOptions {
        limit: 5000,
        ..DiffOptions::default()
    };
    diff::diff_bundles(old, new, ("old", "new"), &options).expect("diff")
}

#[test]
fn a_bundle_that_was_edited_differs_in_what_was_edited() {
    let old = bundle("jsx_cycle_v96.hbc");
    let same = diff_bundles(&old, &old);
    assert_eq!((same.changed, same.added, same.removed), (0, 0, 0));
    assert_eq!(same.unchanged, old.summary().function_count as usize);
    let strings = same.string_table.expect("bundles compare their strings");
    assert_eq!((strings.added, strings.removed), (0, 0));

    let mut new = bundle("jsx_cycle_v96.hbc");
    let entry = new
        .strings(0, 5000, "")
        .items
        .into_iter()
        .find(|s| s.value.len() > 3 && !new.string_xrefs(s.id).unwrap().is_empty())
        .expect("a string some function uses");
    let users: std::collections::BTreeSet<u32> = new
        .string_xrefs(entry.id)
        .unwrap()
        .iter()
        .map(|x| x.function_id)
        .collect();
    new.patch_string(entry.id, "edited text").unwrap();
    let report = diff_bundles(&old, &new);
    let strings = report.string_table.as_ref().unwrap();
    assert_eq!(strings.added_values, ["edited text"]);
    assert_eq!(strings.removed_values, [entry.value.as_str()]);
    assert_eq!((report.added, report.removed), (0, 0));
    let changed: std::collections::BTreeSet<u32> = report
        .functions
        .iter()
        .filter(|row| row.status == "changed")
        .map(|row| {
            row.new
                .as_ref()
                .unwrap()
                .id
                .expect("a bundle row has an id")
        })
        .collect();
    assert_eq!(changed, users);
    let row = report.functions.iter().find(|r| r.status == "changed");
    let row = row.unwrap();
    assert_eq!(row.strings_added, ["edited text"]);
    assert!(row.detail.iter().any(|line| line.kind != "same"));
}

/// The same source built by two compilers: other opcodes, other ids.
#[test]
fn bundles_of_two_bytecode_versions_compare() {
    let report = diff_bundles(&bundle("jsx_cycle_v84.hbc"), &bundle("jsx_cycle_v96.hbc"));
    assert_eq!((report.added, report.removed), (0, 0));
    assert_eq!(
        (report.old.arch.as_str(), report.new.arch.as_str()),
        ("hermes v84", "hermes v96")
    );
}

#[test]
fn a_bundle_and_a_library_do_not_compare() {
    let host = elftrace::mcp::Host::new();
    let arguments = serde_json::json!({
        "old": fixture("emu_sample.so"), "new": fixture("hermes/jsx_cycle_v96.hbc")});
    let message = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "diff_builds", "arguments": arguments}});
    let reply = elftrace::mcp::handle_message(&host, &message.to_string()).unwrap();
    assert!(reply.contains("the other is not"), "{reply}");
}
