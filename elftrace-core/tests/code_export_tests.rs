//! `export_code`: many functions in one file.

mod common;

use elftrace::code_export::{self, Format, Options, Scope};
use elftrace::elf_parser::ElfContext;
use elftrace::mcp::SessionManager;
use elftrace::request::{self, RequestState};
use serde_json::{json, Value};

const LIBRARY: &str = "accuracy_aarch64_O0.so";

fn export(ctx: &ElfContext, options: &Options) -> (code_export::Summary, String) {
    let mut out = Vec::new();
    let summary = code_export::write(ctx, options, &mut out).expect("exports");
    assert_eq!(summary.bytes as usize, out.len());
    (summary, String::from_utf8(out).unwrap())
}

fn call(host: &elftrace::mcp::Host, arguments: Value) -> Value {
    let message = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "export_code", "arguments": arguments}});
    let text = elftrace::mcp::handle_message(host, &message.to_string()).unwrap();
    serde_json::from_str::<Value>(&text).unwrap()["result"].clone()
}

#[test]
fn every_named_function_is_in_the_file_once() {
    let ctx = ElfContext::open(&common::fixture(LIBRARY)).unwrap();
    let named = common::functions(&ctx);
    let (summary, text) = export(&ctx, &Options::default());
    assert_eq!(summary.decompiled, summary.total);
    assert_eq!(summary.failed, 0, "{:?}", summary.errors);
    assert_eq!(summary.next_offset, None);
    let stubs: Vec<u64> = ctx.plt_stubs().map(|(address, _)| address).collect();
    for (name, address) in named {
        if stubs.contains(&address) {
            continue;
        }
        let heading = format!("{name} @ 0x{address:x} (");
        assert_eq!(text.matches(&heading).count(), 1, "{name}");
    }
}

#[test]
fn the_json_form_lists_calls_and_code() {
    let ctx = ElfContext::open(&common::fixture(LIBRARY)).unwrap();
    let options = Options {
        format: Format::Json,
        ..Options::default()
    };
    let (summary, text) = export(&ctx, &options);
    let file: Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(file["format"], "elftrace-code");
    assert_eq!(file["library"]["name"], LIBRARY);
    assert_eq!(file["total"], summary.total);
    let functions = file["functions"].as_array().unwrap();
    assert_eq!(functions.len(), summary.total);
    let names: Vec<&str> = functions
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    assert!(functions.iter().any(|row| {
        row["calls"].as_array().unwrap().iter().any(|callee| {
            names.contains(&callee["name"].as_str().unwrap()) && callee["address"].is_string()
        })
    }));
    for row in functions {
        assert!(row["code"].as_str().unwrap().contains('{'), "{row}");
        assert_eq!(row["error"], Value::Null);
    }
}

#[test]
fn callees_are_followed_to_the_depth_asked_for() {
    let ctx = ElfContext::open(&common::fixture(LIBRARY)).unwrap();
    // It calls `no_arguments` through the PLT, as exported functions are.
    let (_, caller) = common::function(LIBRARY, "calls_no_arguments");
    let from = |depth| {
        let options = Options {
            scope: Scope::Callees,
            address: caller,
            depth,
            ..Options::default()
        };
        code_export::targets(&ctx, &options).unwrap()
    };
    assert_eq!(from(0).len(), 1);
    let near = from(1);
    let names: Vec<&str> = near.iter().map(|target| target.name.as_str()).collect();
    assert_eq!(names, ["calls_no_arguments", "no_arguments"]);
    assert!(from(5).len() >= near.len());

    let nowhere = Options {
        scope: Scope::Callees,
        address: 1,
        ..Options::default()
    };
    assert!(code_export::targets(&ctx, &nowhere).is_err());
}

#[test]
fn discovery_adds_the_functions_of_a_stripped_library() {
    let ctx = ElfContext::open(&common::fixture("arm32_stripped.so")).unwrap();
    let count = |scope| {
        let options = Options {
            scope,
            ..Options::default()
        };
        code_export::targets(&ctx, &options).unwrap().len()
    };
    assert!(count(Scope::All) > count(Scope::Named));
}

#[test]
fn pages_join_up_and_a_deadline_leaves_a_whole_file() {
    let ctx = ElfContext::open(&common::fixture(LIBRARY)).unwrap();
    let mut offset = 0;
    let mut seen = 0;
    loop {
        let options = Options {
            offset,
            limit: 5,
            ..Options::default()
        };
        let (summary, _) = export(&ctx, &options);
        seen += summary.decompiled;
        match summary.next_offset {
            Some(next) => offset = next,
            None => {
                assert_eq!(seen, summary.total);
                break;
            }
        }
    }

    let state = RequestState::new("export_code");
    state.set_timeout_ms(1);
    std::thread::sleep(std::time::Duration::from_millis(5));
    let options = Options {
        format: Format::Json,
        ..Options::default()
    };
    let (summary, text) = request::with_request(&state, || export(&ctx, &options));
    assert_eq!(summary.stopped, Some("timeout"));
    assert_eq!(summary.next_offset, Some(0));
    let file: Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(file["stopped"], "timeout");
}

/// Patches and renames of the session are in the export, and a cancel keeps
/// the file that was there.
#[test]
fn the_tool_exports_the_session_and_a_cancel_writes_nothing() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("code_export_tests");
    std::fs::create_dir_all(&dir).unwrap();
    let library = dir.join("lib.so");
    std::fs::copy(common::fixture(LIBRARY), &library).unwrap();
    let output = dir.join("out.c");
    let sessions = SessionManager::new();
    let host = sessions.default_host();
    let (name, address) = {
        let mut ctx = host.context_mut(library.to_str().unwrap()).unwrap();
        let (name, address) = common::functions(&ctx)[0].clone();
        ctx.rename_function(address, "renamed_here");
        (name, address)
    };
    let arguments = json!({"path": library, "address": address, "depth": 0, "output": output});
    let result = call(&host, arguments.clone());
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(result["structuredContent"]["decompiled"], 1, "{result}");
    let text = std::fs::read_to_string(&output).unwrap();
    assert!(text.contains("renamed_here @"), "{name}: {text}");

    std::fs::write(&output, "before").unwrap();
    let state = RequestState::new("export_code");
    state.cancel();
    let result = request::with_request(&state, || call(&host, arguments.clone()));
    assert_eq!(result["isError"], true, "{result}");
    assert_eq!(std::fs::read_to_string(&output).unwrap(), "before");
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.ends_with(".tmp"))
        .collect();
    assert!(left.is_empty(), "{left:?}");

    for bad in [
        json!({"path": library, "scope": "everything"}),
        json!({"path": library, "format": "xml"}),
        json!({"path": library, "scope": "callees"}),
        json!({"path": library, "filter": "no such name"}),
        json!({"path": library, "output": library}),
    ] {
        assert_eq!(call(&host, bad.clone())["isError"], true, "{bad}");
    }
}

/// The path the app takes: a session of its own, counted and run by JSON.
#[test]
fn the_app_exports_from_a_copy() {
    let ctx = ElfContext::open(&common::fixture(LIBRARY)).unwrap();
    let id = code_export::open(&ctx).unwrap();
    drop(ctx);
    let options = r#"{"scope":"named","format":"json","filter":"","limit":3}"#;
    let count = code_export::count(id, options).unwrap()["functions"]
        .as_u64()
        .unwrap();
    assert!(count > 3);
    let output = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("app_export.json");
    let output = output.to_str().unwrap();
    let summary = code_export::run(id, options, output).unwrap();
    assert_eq!(summary["decompiled"], 3);
    assert!(std::fs::metadata(output).unwrap().len() > 0);
    assert!(code_export::run(id, r#"{"filter":"no such name"}"#, output).is_err());
    assert!(!std::path::Path::new(output).exists());
    assert!(code_export::close(id));
    assert!(code_export::count(id, options).is_err());
}
