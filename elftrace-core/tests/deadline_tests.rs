//! A deadline or a cancel holds everywhere, and nothing takes far longer than
//! its input suggests (`tests/fixtures_src/deep_nesting.c`).

mod common;

use elftrace::decompiler::{decompile_to_c_in_house, decompile_to_c_structured_in_house};
use elftrace::elf_parser::ElfContext;
use elftrace::request::{lock_unless_stopped, with_request, RequestState};
use std::time::{Duration, Instant};

fn nested() -> (ElfContext, u64) {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/deep_nesting.so"
    );
    let ctx = ElfContext::open(path).unwrap();
    let symbol = ctx.syms_map.values().find(|s| s.sym == "nested").unwrap();
    let address = symbol.value;
    (ctx, address)
}

/// 256 nested ifs took a minute and wrote a megabyte of indentation.
#[test]
fn deep_nesting_is_decompiled_quickly_and_compactly() {
    let (ctx, address) = nested();
    let started = Instant::now();
    let text = decompile_to_c_structured_in_house(&ctx, address);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(text.matches("if (").count() >= 200, "{}", text.len());
    assert!(text.len() < 700_000, "{} bytes", text.len());
    assert_eq!(
        text,
        decompile_to_c_structured_in_house(&ctx, address),
        "the same input gives the same text"
    );
}

/// A pass that was stopped half way must not pass for a listing.
#[test]
fn the_in_house_engine_stops_at_a_cancel_and_a_deadline() {
    let (ctx, address) = nested();
    let cancelled = RequestState::new("decompile");
    cancelled.cancel();
    let late = RequestState::new("decompile");
    late.set_timeout_ms(3);
    for state in [cancelled, late] {
        for decompile in [decompile_to_c_in_house, decompile_to_c_structured_in_house] {
            let text = with_request(&state, || decompile(&ctx, address));
            assert!(text.starts_with("/* Decompilation error: "), "{text}");
            assert!(text.len() < 200);
        }
    }
}

/// A list of callers cut short would be patched or read as the whole one.
#[test]
fn a_stopped_search_for_callers_is_an_error() {
    let path = format!("{}/tests/fixtures/", env!("CARGO_MANIFEST_DIR"));
    for arch in ["aarch64", "armv7a", "x86_64", "i686"] {
        let mut ctx = ElfContext::open(&format!("{path}accuracy_{arch}_O2.so")).unwrap();
        let address = ctx
            .get_info()
            .unwrap()
            .syms
            .iter()
            .find(|sym| sym.sym == "no_arguments")
            .unwrap()
            .value;
        assert!(!elftrace::find_callers_to(&ctx, address).unwrap().is_empty());
        let state = RequestState::new("xrefs");
        state.cancel();
        with_request(&state, || {
            let stopped = elftrace::find_callers_to(&ctx, address).unwrap_err();
            assert!(stopped.contains("cancelled"), "{arch}: {stopped}");
            assert!(elftrace::get_hierarchy(&ctx, address).is_err());
            let options = elftrace::propagation::PropagateOptions {
                dry_run: false,
                ..Default::default()
            };
            let before = ctx.raw.to_vec();
            let report = elftrace::propagate_callers(&mut ctx, address, &[0x90], &options);
            assert!(report.error.is_some());
            assert!(before == ctx.raw[..], "{arch}: a caller was patched");
        });
    }
}

#[test]
fn a_lock_is_given_up_with_the_request() {
    let mutex = parking_lot::Mutex::new(());
    assert!(
        lock_unless_stopped(&mutex).is_some(),
        "no request, no limit"
    );
    let held = mutex.lock();
    let state = RequestState::new("decompile");
    state.set_timeout_ms(100);
    let started = Instant::now();
    with_request(&state, || assert!(lock_unless_stopped(&mutex).is_none()));
    assert!(started.elapsed() < Duration::from_secs(2));
    drop(held);
    with_request(&state, || {
        assert!(lock_unless_stopped(&mutex).is_none(), "nothing left to do")
    });
}

fn call(
    host: &elftrace::mcp::Host,
    id: u64,
    tool: &str,
    arguments: serde_json::Value,
) -> (String, bool) {
    let message = serde_json::json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments}});
    let reply = elftrace::mcp::handle_message(host, &message.to_string()).unwrap();
    let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
    let result = &reply["result"];
    (
        result["content"][0]["text"].as_str().unwrap().to_string(),
        result["isError"].as_bool().unwrap(),
    )
}

/// Every tool takes `timeout_ms`, and the wait for a busy file is part of it.
#[test]
fn a_deadline_covers_the_wait_for_a_busy_file() {
    let host = elftrace::mcp::Host::new();
    let path = common::fixture("emu_sample.so");
    let held = host.context(&path).expect("open file");
    let started = Instant::now();
    let (text, is_error) = std::thread::scope(|scope| {
        let (host, path) = (&host, &path);
        scope
            .spawn(move || {
                call(
                    host,
                    1,
                    "elf_info",
                    serde_json::json!({"path": path, "timeout_ms": 300}),
                )
            })
            .join()
            .unwrap()
    });
    assert!(
        is_error && text.contains("busy") && text.contains("timed out"),
        "{text}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    drop(held);
    let arguments = serde_json::json!({"path": path, "timeout_ms": 20_000});
    assert!(!call(&host, 2, "elf_info", arguments).1);

    for bad in [0u64, 3_600_001] {
        let arguments = serde_json::json!({"path": path, "timeout_ms": bad});
        let (text, is_error) = call(&host, 3, "elf_info", arguments);
        assert!(is_error && text.contains("timeout_ms"), "{text}");
    }
}

/// Whatever stopped early is an error, never a short answer that looks whole.
#[test]
fn no_reading_tool_answers_with_a_partial_result_after_its_deadline() {
    let host = elftrace::mcp::Host::new();
    let path = common::fixture("heap_sample.so");
    // Parsed beforehand, so each call gets as far as its own work.
    assert!(!call(&host, 1, "elf_info", serde_json::json!({"path": path})).1);
    for tool in ["entropy", "security_scan", "strings", "discover_functions"] {
        let state = RequestState::new(tool);
        std::thread::sleep(Duration::from_millis(5));
        let arguments = serde_json::json!({"path": path, "timeout_ms": 1});
        let (text, is_error) = with_request(&state, || call(&host, 1, tool, arguments));
        assert!(is_error && text.contains("timed out"), "{tool}: {text}");
    }
}

#[test]
fn a_running_call_says_where_it_is_in_the_queue() {
    let state = RequestState::new("decompile");
    let id = serde_json::json!("queued");
    let _registered = elftrace::request::register_in("queue-test", &id, &state);
    let row = || elftrace::request::running_in("queue-test")[0].clone();
    assert_eq!(row().queue, None);
    with_request(&state, || {
        let _turn = elftrace::decompile_queue::enter().unwrap();
        assert_eq!(row().queue, Some(0));
        assert_eq!(row().to_json()["queue_position"], 0);
    });
    assert_eq!(row().queue, None);
}
