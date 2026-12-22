//! What a plugin may cost, and that its mistakes are reported.

use elftrace::elf_parser::ElfContext;
use elftrace::plugins::{run_plugin, PluginReport};
use elftrace::request::{with_request, RequestState};
use serde_json::{json, Value};

fn run(manifest: Value) -> PluginReport {
    let path = format!(
        "{}/tests/fixtures/jni_sample.so",
        env!("CARGO_MANIFEST_DIR")
    );
    let ctx = ElfContext::open(&path).expect("open the fixture");
    run_plugin(&ctx, &manifest.to_string())
}

fn script(text: &str) -> PluginReport {
    run(json!({"id": "t", "name": "t", "script": text}))
}

#[test]
fn a_script_cannot_scan_the_file_forever() {
    for call in [
        "find_bytes(\"DE AD BE EF 01 02\")",
        "find_strings(\"no such text\")",
        "find_jni_methods()",
        "get_xrefs(0)",
        "callers(0)",
    ] {
        let few = script(&format!("for i in 0..20 {{ {call}; }}"));
        assert_eq!(few.error, None, "{call}");
        let many = script(&format!(
            "report(\"first\", 0, \"INFO\", \"kept\"); for i in 0..5000 {{ {call}; }}"
        ));
        let error = many.error.unwrap_or_default();
        assert!(error.contains("scan budget"), "{call}: {error}");
        assert_eq!(many.findings.len(), 1, "{call}: earlier findings stay");
    }
}

#[test]
fn a_mistake_in_one_rule_is_named_and_the_others_run() {
    let report = run(json!({"id": "t", "name": "t", "rules": [
        {"name": "typo", "type": "byte_patern", "pattern": "7F 45"},
        {"name": "bad hex", "type": "byte_pattern", "pattern": "7F GG"},
        {"name": "blank", "type": "string", "pattern": ""},
        {"name": "header", "type": "byte_pattern", "pattern": "7F 45 4C 46"},
    ]}));
    let error = report.error.unwrap_or_default();
    for name in ["typo", "bad hex", "blank"] {
        assert!(error.contains(name), "{name} missing: {error}");
    }
    assert!(report.findings.iter().any(|f| f.rule_name == "header"));
}

#[test]
fn a_bad_pattern_in_a_script_is_an_error() {
    let error = script("find_bytes(\"7F GG\");").error.unwrap_or_default();
    assert!(error.contains("GG") || error.contains("pattern"), "{error}");
}

#[test]
fn a_cancelled_request_stops_rules_and_scripts() {
    let state = RequestState::new("run_plugin");
    state.cancel();
    let report = with_request(&state, || {
        run(json!({"id": "t", "name": "t",
            "rules": [{"name": "header", "type": "byte_pattern", "pattern": "7F 45 4C 46"}],
            "script": "report(\"r\", 0, \"INFO\", \"ran\");"}))
    });
    assert!(report.findings.is_empty());
    assert!(report.error.unwrap_or_default().contains("cancelled"));
}
