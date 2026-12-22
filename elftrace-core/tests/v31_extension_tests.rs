//! Tests for the 3.1 extensions: close_file, paged replies, cancellation and
//! progress, user plugins, the new script functions, named signature
//! libraries, and server_status.
//!
//! Home folder, plugins and signatures folders are process global, so every
//! test takes `LOCK` and puts them back before it returns.

use elftrace::mcp::{self, Host};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn message(id: u64, name: &str, arguments: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    .to_string()
}

fn result_of(text: &str) -> (String, bool) {
    let response: Value = serde_json::from_str(text).expect("response must be valid JSON");
    let result = &response["result"];
    (
        result["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        result["isError"].as_bool().unwrap_or(true),
    )
}

fn call_tool(host: &Host, name: &str, arguments: Value) -> (String, bool) {
    let text = mcp::handle_message(host, &message(1, name, arguments)).expect("a response");
    result_of(&text)
}

fn ok_json(host: &Host, name: &str, arguments: Value) -> Value {
    let (text, is_error) = call_tool(host, name, arguments);
    assert!(!is_error, "{name} failed: {text}");
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}: {text}"))
}

fn temp_dir(tag: &str) -> String {
    let dir = std::env::temp_dir().join(format!("elftrace-v31-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create dir");
    dir.to_string_lossy().into_owned()
}

fn copy_fixture(dir: &str, name: &str) -> String {
    let copy = format!("{dir}/{name}");
    std::fs::copy(fixture(name), &copy).expect("copy fixture");
    copy
}

/// The Hermes run left a string patch in the session, and the next run
/// decompiled the patched bundle. close_file is the way out.
#[test]
fn close_file_discards_unsaved_patches() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let dir = temp_dir("close");
    let lib = copy_fixture(&dir, "jni_sample.so");
    let host = Host::new();

    ok_json(
        &host,
        "patch",
        json!({"path": lib, "address": "0x10e4c", "kind": "nop"}),
    );
    let listed = ok_json(&host, "list_patches", json!({"path": lib}));
    assert!(listed.to_string().contains("10e4c"), "{listed}");

    let closed = ok_json(&host, "close_file", json!({"path": lib}));
    assert_eq!(closed["was_open"], json!(true), "{closed}");
    let discarded: u64 = closed["closed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["discarded_patches"].as_u64().unwrap_or(0))
        .sum();
    assert_eq!(discarded, 1, "{closed}");

    // Reopened from disk: the patch is gone, and the file on disk never had it.
    let listed = ok_json(&host, "list_patches", json!({"path": lib}));
    assert!(!listed.to_string().contains("10e4c"), "{listed}");
    assert_eq!(
        std::fs::read(&lib).unwrap(),
        std::fs::read(fixture("jni_sample.so")).unwrap()
    );

    // list_patches reopened it; close it, then closing a file that is not
    // open is not an error.
    ok_json(&host, "close_file", json!({"path": lib}));
    let again = ok_json(&host, "close_file", json!({"path": lib}));
    assert_eq!(again["was_open"], json!(false), "{again}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn close_file_works_on_hermes_bundles() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let host = Host::new();
    let bundle = fixture("sample.hbc");
    ok_json(&host, "hbc_info", json!({"path": bundle}));
    let closed = ok_json(&host, "close_file", json!({"path": bundle}));
    assert_eq!(closed["was_open"], json!(true), "{closed}");
    assert!(closed.to_string().contains("hermes"), "{closed}");
}

#[test]
fn decompile_pages_by_line() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let host = Host::new();
    let lib = fixture("jni_sample.so");
    let (whole, is_error) = call_tool(
        &host,
        "decompile",
        json!({"path": lib, "address": "0x10e4c"}),
    );
    assert!(!is_error, "{whole}");
    assert!(
        !whole.contains("line_offset"),
        "unpaged by default: {whole}"
    );

    let (first, is_error) = call_tool(
        &host,
        "decompile",
        json!({"path": lib, "address": "0x10e4c", "line_limit": 3}),
    );
    assert!(!is_error, "{first}");
    assert!(first.contains("lines 0-3 of"), "{first}");
    assert!(first.contains("next line_offset 3"), "{first}");

    let (last, is_error) = call_tool(
        &host,
        "decompile",
        json!({"path": lib, "address": "0x10e4c", "line_offset": 100000}),
    );
    assert!(!is_error, "{last}");
    assert!(last.contains("; end"), "{last}");
}

#[test]
fn hbc_disasm_pages_rows() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let host = Host::new();
    let bundle = fixture("sample.hbc");
    let page = ok_json(
        &host,
        "hbc_disasm",
        json!({"path": bundle, "id": 0, "line_limit": 2}),
    );
    let info = &page["page"];
    assert_eq!(info["line_offset"], json!(0), "{page}");
    assert!(info["returned_rows"].as_u64().unwrap() <= 2, "{page}");
    if info["total_rows"].as_u64().unwrap() > 2 {
        assert_eq!(info["next_line_offset"], json!(2), "{page}");
    }
}

#[test]
fn strings_pages_with_offset_and_limit() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let host = Host::new();
    let lib = fixture("jni_sample.so");
    let first = ok_json(
        &host,
        "strings",
        json!({"path": lib, "limit": 2, "offset": 0}),
    );
    let second = ok_json(
        &host,
        "strings",
        json!({"path": lib, "limit": 2, "offset": 2}),
    );
    assert!(first["total_matched"].as_u64().unwrap() > 2, "{first}");
    assert_eq!(first["offset"], json!(0), "{first}");
    assert_eq!(second["offset"], json!(2), "{second}");
    let first_rows = first["strings"].as_array().unwrap();
    let second_rows = second["strings"].as_array().unwrap();
    assert_eq!(first_rows.len(), 2, "{first}");
    assert!(second_rows.len() <= 2, "{second}");
    assert!(
        !first_rows.iter().any(|row| second_rows
            .iter()
            .any(|other| row["address"] == other["address"])),
        "pages must not overlap: {first} vs {second}"
    );
}

/// A call waiting on a busy file stops as soon as the client cancels it,
/// instead of sitting out the 30 s wait.
#[test]
fn cancelled_request_stops_waiting() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let host = std::sync::Arc::new(Host::new());
    let lib = fixture("print_sample.so");
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = {
        let host = std::sync::Arc::clone(&host);
        let lib = lib.clone();
        std::thread::spawn(move || {
            let _ctx = host.context(&lib).expect("open file");
            held_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(20));
        })
    };
    held_rx.recv().unwrap();

    let waiter = {
        let host = std::sync::Arc::clone(&host);
        let lib = lib.clone();
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let reply =
                mcp::handle_message(&host, &message(4242, "elf_info", json!({"path": lib})))
                    .expect("a response");
            (reply, started.elapsed())
        })
    };
    // Wait until the call is registered, then cancel it the way a client does.
    let mut seen = false;
    for _ in 0..50 {
        if elftrace::request::running()
            .iter()
            .any(|call| call.id == "4242")
        {
            seen = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(seen, "the call never showed up as running");
    let note = json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {"requestId": 4242, "reason": "test"},
    });
    assert!(mcp::handle_message(&host, &note.to_string()).is_none());

    let (reply, elapsed) = waiter.join().unwrap();
    let (text, is_error) = result_of(&reply);
    assert!(is_error && text.contains("cancelled"), "{text}");
    assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
    assert!(elftrace::request::running().is_empty());
    release_tx.send(()).unwrap();
    holder.join().unwrap();
}

/// `decompile` takes a wall-clock budget: out-of-range values are refused
/// and a budget that covers a busy-file wait stops it with a timeout error
/// instead of the fixed 30 s busy error.
#[test]
fn decompile_timeout_argument_is_validated_and_covers_busy_wait() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let host = std::sync::Arc::new(Host::new());
    let lib = fixture("jni_sample.so");
    for (bad, expected) in [
        (json!(0), "timeout_ms must be between 1 and 600000"),
        (json!(600001), "timeout_ms must be between 1 and 600000"),
        (json!(-5), "non-negative integer"),
    ] {
        let (text, is_error) = call_tool(
            &host,
            "decompile",
            json!({"path": lib, "address": "0x10e4c", "timeout_ms": bad}),
        );
        assert!(is_error, "{text}");
        assert!(text.contains(expected), "{text}");
    }
    let (text, is_error) = call_tool(
        &host,
        "decompile",
        json!({"path": lib, "address": "0x10e4c", "timeout_ms": 10000}),
    );
    assert!(!is_error, "a generous budget still answers: {text}");

    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = {
        let host = std::sync::Arc::clone(&host);
        let lib = lib.clone();
        std::thread::spawn(move || {
            let _ctx = host.context(&lib).expect("open file");
            held_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(20));
        })
    };
    held_rx.recv().unwrap();
    let waiter = {
        let host = std::sync::Arc::clone(&host);
        let lib = lib.clone();
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let reply = mcp::handle_message(
                &host,
                &message(
                    5150,
                    "decompile",
                    json!({"path": lib, "address": "0x10e4c", "timeout_ms": 250}),
                ),
            )
            .expect("a response");
            (reply, started.elapsed())
        })
    };
    let (reply, elapsed) = waiter.join().unwrap();
    let (text, is_error) = result_of(&reply);
    assert!(is_error, "{text}");
    assert!(text.contains("timed out"), "{text}");
    assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
    release_tx.send(()).unwrap();
    holder.join().unwrap();
}

#[test]
fn server_status_reports_running_calls_and_files() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let host = Host::new();
    ok_json(&host, "elf_info", json!({"path": fixture("jni_sample.so")}));
    let status = ok_json(&host, "server_status", json!({}));
    // The status call itself is the one running call.
    let running = status["running"].as_array().unwrap();
    assert_eq!(running.len(), 1, "{status}");
    assert_eq!(running[0]["tool"], json!("server_status"));
    assert!(
        status["open_files"].to_string().contains("jni_sample.so"),
        "{status}"
    );
    assert!(status["decompiler"]["mode"].is_string(), "{status}");
}

/// A client that sends a progress token and accepts an event stream gets the
/// answer as an SSE `message` event.
#[test]
fn progress_requests_are_answered_as_an_event_stream() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = mcp::serve_http_listener(listener);
    });
    let body = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "elf_info",
            "arguments": {"path": fixture("jni_sample.so")},
            "_meta": {"progressToken": "p1"},
        },
    })
    .to_string();
    let mut stream = TcpStream::connect(address).expect("connect");
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: {address}\r\nOrigin: http://127.0.0.1\r\n\
         Accept: application/json, text/event-stream\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.contains("Content-Type: text/event-stream"),
        "{response}"
    );
    let last = response
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .next_back()
        .expect("a data line");
    let value: Value = serde_json::from_str(last).expect("JSON event");
    assert_eq!(value["id"], json!(7), "{value}");
    assert_eq!(value["result"]["isError"], json!(false), "{value}");
    for line in response.lines().filter_map(|l| l.strip_prefix("data: ")) {
        let event: Value = serde_json::from_str(line).unwrap();
        if event["method"] == "notifications/progress" {
            assert_eq!(event["params"]["progressToken"], json!("p1"));
        }
    }
}

fn write_manifest(dir: &str, file: &str, id: &str, name: &str) {
    std::fs::write(
        format!("{dir}/{file}"),
        json!({"id": id, "name": name, "version": "1", "description": "d", "rules": []})
            .to_string(),
    )
    .unwrap();
}

#[test]
fn home_plugins_are_listed_and_override_bundled_ones() {
    let _guard = lock();
    if std::env::var_os("ELFTRACE_PLUGINS_DIR").is_some() {
        return;
    }
    let bundled = temp_dir("bundled");
    write_manifest(&bundled, "a.json", "shared-id", "Bundled");
    write_manifest(&bundled, "b.json", "bundled-only", "Only bundled");
    let home = temp_dir("home");
    std::fs::create_dir_all(format!("{home}/plugins")).unwrap();
    write_manifest(&format!("{home}/plugins"), "mine.json", "shared-id", "Mine");
    std::fs::copy(fixture("jni_sample.so"), format!("{home}/lib.so")).unwrap();
    mcp::set_plugins_dir(Some(bundled.clone()));
    mcp::set_home_dir(Some(home.clone()));
    let host = Host::new();

    let listed = ok_json(&host, "list_plugins", json!({}));
    let rows = listed["plugins"].as_array().unwrap();
    let mine = rows
        .iter()
        .find(|r| r["id"] == "shared-id" && r["source"] == "home")
        .unwrap_or_else(|| panic!("home plugin missing: {listed}"));
    assert_eq!(mine["name"], json!("Mine"));
    let theirs = rows
        .iter()
        .find(|r| r["id"] == "shared-id" && r["source"] == "bundled")
        .unwrap_or_else(|| panic!("bundled copy missing: {listed}"));
    assert_eq!(theirs["overridden"], json!(true), "{listed}");
    assert!(rows.iter().any(|r| r["id"] == "bundled-only"));

    // run_plugin by id takes the home copy.
    let report = ok_json(
        &host,
        "run_plugin",
        json!({"path": "lib.so", "plugin": "shared-id"}),
    );
    assert!(report.to_string().contains("Mine"), "{report}");

    mcp::set_plugins_dir(None);
    mcp::set_home_dir(None);
    let _ = std::fs::remove_dir_all(bundled);
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn new_script_functions() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let host = Host::new();
    let script = r#"
        let a = 0x10e4c;
        let f = function_at(a);
        let b = read_bytes(a, 8);
        report("bytes", a, "INFO", b.len().to_string() + " " + read_u8(a).to_string() + " " + b[0].to_string());
        report("function", a, "INFO", f.name + " " + hex(f.start) + " " + f.size.to_string());
        report("unmapped", 0, "INFO", read_u8(0x7fffffff0000).to_string() + " " + read_bytes(0x7fffffff0000, 4).len().to_string());
        report("big", a, "INFO", read_bytes(a, 100000).len().to_string());
        let c = callers(f.start);
        report("callers", a, "INFO", c.len().to_string());
    "#;
    let manifest = json!({"id": "t", "name": "t", "script": script});
    let report = ok_json(
        &host,
        "run_plugin",
        json!({"path": fixture("jni_sample.so"), "plugin": manifest.to_string()}),
    );
    let findings = report["findings"].as_array().expect("findings");
    let by_rule = |rule: &str| -> String {
        findings
            .iter()
            .find(|f| f["rule_name"] == rule)
            .unwrap_or_else(|| panic!("no '{rule}' finding: {report}"))["description"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let bytes = by_rule("bytes");
    let parts: Vec<&str> = bytes.split(' ').collect();
    assert_eq!(parts[0], "8", "{bytes}");
    assert_eq!(
        parts[1], parts[2],
        "read_u8 and read_bytes disagree: {bytes}"
    );
    let function = by_rule("function");
    assert!(
        !function.starts_with(' '),
        "function_at gave no name: {function}"
    );
    assert!(
        !function.contains(" 0 ") || !function.ends_with(" 0"),
        "{function}"
    );
    assert_eq!(by_rule("unmapped"), "-1 0");
    assert_eq!(by_rule("big"), "4096", "read_bytes is capped at 4096");
    by_rule("callers");
}

#[test]
fn emulate_from_a_script_is_budgeted() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let host = Host::new();
    // 20 calls: the first 16 run, the rest report the exhausted budget.
    let script = r#"
        let s = find_symbols("emu_add");
        let a = s[0].address;
        let budget = 0;
        let sum = -1;
        for i in 0..20 {
            let r = emulate(a, [40, 2]);
            if r.stop_reason.contains("budget") { budget += 1; } else { sum = r.return_value; }
        }
        report("budget", a, "INFO", budget.to_string() + " " + sum.to_string());
    "#;
    let manifest = json!({"id": "e", "name": "e", "script": script});
    let report = ok_json(
        &host,
        "run_plugin",
        json!({"path": fixture("emu_sample.so"), "plugin": manifest.to_string()}),
    );
    let finding = report["findings"]
        .as_array()
        .and_then(|f| f.iter().find(|f| f["rule_name"] == "budget"))
        .unwrap_or_else(|| panic!("{report}"));
    // emu_add(40, 2) returns 42 under the emulator.
    assert_eq!(finding["description"], json!("4 42"), "{report}");
}

#[test]
fn named_signature_libraries() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let host = Host::new();
    // A library built from one fixture names its own functions in a copy
    // whose symbols are hidden behind the name lookup.
    let dir = temp_dir("sigs");
    let out = format!("{dir}/fixture-a.sig.json");
    ok_json(
        &host,
        "build_signatures",
        json!({"reference": fixture("print_sample.so"), "out": out}),
    );
    std::fs::copy(&out, format!("{dir}/fixture-b.sig.json")).unwrap();
    mcp::set_signatures_dir(Some(dir.clone()));
    let previous = std::env::var_os("ELFTRACE_SIGNATURES_DIR");
    std::env::remove_var("ELFTRACE_SIGNATURES_DIR");

    let listed = ok_json(&host, "list_signatures", json!({}));
    assert_eq!(listed["count"], json!(2), "{listed}");
    assert_eq!(listed["libraries"][0]["source"], json!("bundled"));

    let found = ok_json(
        &host,
        "identify_functions",
        json!({"path": fixture("print_sample.so"), "signatures": "fixture"}),
    );
    assert_eq!(
        found["libraries"],
        json!(["fixture-a", "fixture-b"]),
        "a prefix selects every release: {found}"
    );
    let (text, is_error) = call_tool(
        &host,
        "identify_functions",
        json!({"path": fixture("print_sample.so"), "signatures": "nothing-here"}),
    );
    assert!(is_error && text.contains("fixture-a"), "{text}");

    mcp::set_signatures_dir(None);
    if let Some(value) = previous {
        std::env::set_var("ELFTRACE_SIGNATURES_DIR", value);
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// A stripped image has no `sub_*` symbols; the discovered functions are
/// matched instead. arm32_stripped.so is arm32_sample.so without symbols.
#[test]
fn identify_matches_discovered_functions_in_a_stripped_image() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let host = Host::new();
    let dir = temp_dir("strip");
    let out = format!("{dir}/ref.sig.json");
    ok_json(
        &host,
        "build_signatures",
        json!({"reference": fixture("arm32_sample.so"), "out": out}),
    );
    let found = ok_json(
        &host,
        "identify_functions",
        json!({"path": fixture("arm32_stripped.so"), "signatures": out}),
    );
    assert!(found["considered"].as_u64().unwrap() > 0, "{found}");
    assert!(found["matched"].as_u64().unwrap() > 0, "{found}");
    // No name is handed to two addresses.
    let names: Vec<&str> = found["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["to"].as_str().unwrap())
        .collect();
    let mut unique = names.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(names.len(), unique.len(), "{found}");
    let _ = std::fs::remove_dir_all(dir);
}
