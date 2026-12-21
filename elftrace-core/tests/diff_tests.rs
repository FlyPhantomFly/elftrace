//! Build diffing: identical builds stay unchanged, a changed body/strings/calls
//! pair is reported as changed, and a function present on only one side is
//! added or removed.

use elftrace::diff::{self, DiffOptions};
use elftrace::elf_parser::ElfContext;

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
