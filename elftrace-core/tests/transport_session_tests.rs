//! HTTP transport edge cases and MCP session lifetime.
//!
//! Lives in its own binary because `start_server` and the in-app session
//! cache are process global.

use elftrace::mcp::{self, Host};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;

fn rpc(host: &Host, message: Value) -> Value {
    let text = mcp::handle_message(host, &message.to_string()).expect("expected a response");
    serde_json::from_str(&text).expect("response must be valid JSON")
}

fn call_tool(host: &Host, name: &str, arguments: Value) -> (String, bool) {
    let response = rpc(
        host,
        json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }),
    );
    let result = &response["result"];
    let text = result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    (text, result["isError"].as_bool().unwrap_or(true))
}

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// A private copy of a fixture, so patches never touch the original and each
/// copy is a distinct cache entry.
fn scratch_copy(name: &str, tag: &str) -> String {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("transport_session_tests");
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let target = dir.join(format!("{tag}_{name}"));
    std::fs::copy(fixture(name), &target).expect("copy fixture");
    target.to_string_lossy().into_owned()
}

fn spawn_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test port");
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = mcp::serve_http_listener(listener);
    });
    address
}

/// Send raw bytes and read the whole response.
fn raw(address: SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(address).expect("connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    stream.write_all(request).expect("write request");
    stream.flush().unwrap();
    // A half-close tells the server no more bytes are coming, which is what
    // the truncated-body case needs; for complete requests it changes nothing.
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

/// `start_server` is process global: the tests that use it take turns.
fn lock_server() -> std::sync::MutexGuard<'static, ()> {
    static SERVER: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERVER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn ping_body() -> String {
    json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string()
}

#[test]
fn a_chunked_body_is_decoded() {
    let address = spawn_server();
    let body = ping_body();
    let (first, second) = body.split_at(10);
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n\
         {:x}\r\n{first}\r\n{:x};ext=1\r\n{second}\r\n0\r\nX-Trailer: y\r\n\r\n",
        first.len(),
        second.len()
    );
    let response = raw(address, request.as_bytes());
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.contains("\"result\":{}"), "{response}");
}

#[test]
fn malformed_requests_get_a_clear_status() {
    let address = spawn_server();
    let body = ping_body();
    let cases: Vec<(String, &str)> = vec![
        // Empty body: used to be 202 as if it were a notification.
        (
            "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n".to_string(),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            format!("POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n{body}"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            format!(
                "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nContent-Length: 3\r\n\r\n{body}",
                body.len()
            ),
            "HTTP/1.1 400 Bad Request",
        ),
        // The peer closes before the declared length arrives.
        (
            format!(
                "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}",
                body.len() + 50
            ),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            format!("POST /mcp HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n\r\n{body}"),
            "HTTP/1.1 501 Not Implemented",
        ),
        (
            format!(
                "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
            "HTTP/1.1 415 Unsupported Media Type",
        ),
        (
            format!(
                "POST /mcp HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "POST /mcp HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n".to_string(),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            format!(
                "POST /mcp HTTP/1.1\r\nHost: x\r\nX-Big: {}\r\n\r\n",
                "a".repeat(200 * 1024)
            ),
            "HTTP/1.1 431 Request Header Fields Too Large",
        ),
        (
            "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999\r\n\r\n".to_string(),
            "HTTP/1.1 413 Content Too Large",
        ),
    ];
    for (request, expected) in cases {
        let response = raw(address, request.as_bytes());
        assert!(
            response.starts_with(expected),
            "expected {expected} for {:?}…, got: {}",
            &request[..request.len().min(120)],
            &response[..response.len().min(200)]
        );
    }
}

#[test]
fn a_missing_token_is_401_unauthorized_not_401_ok() {
    let _guard = lock_server();
    let url = mcp::start_server("127.0.0.1:0", "reason-token").expect("server starts");
    let address: SocketAddr = url
        .trim_start_matches("http://")
        .trim_end_matches("/mcp")
        .parse()
        .unwrap();
    let body = ping_body();
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = raw(address, request.as_bytes());
    assert!(
        response.starts_with("HTTP/1.1 401 Unauthorized"),
        "{response}"
    );
    assert!(mcp::stop_server());
}

/// Changing a setting restarts the listener; the parsed sessions stay, so an
/// unsaved patch survives a port or token change.
#[test]
fn unsaved_patches_survive_a_server_restart() {
    let _guard = lock_server();
    let path = scratch_copy("arm32_sample.so", "restart");
    let post = |address: SocketAddr, token: &str, name: &str, arguments: Value| -> Value {
        let body = json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        })
        .to_string();
        let request = format!(
            "POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let response = raw(address, request.as_bytes());
        let payload = response.split("\r\n\r\n").nth(1).expect("body");
        let value: Value = serde_json::from_str(payload.trim()).expect("JSON body");
        let text = value["result"]["content"][0]["text"].as_str().unwrap_or("");
        serde_json::from_str(text).unwrap_or_else(|_| json!({"raw": text}))
    };
    let address_of = |url: String| -> SocketAddr {
        url.trim_start_matches("http://")
            .trim_end_matches("/mcp")
            .parse()
            .unwrap()
    };

    let first = address_of(mcp::start_server("127.0.0.1:0", "first").expect("start"));
    let patched = post(
        first,
        "first",
        "patch",
        json!({"path": path, "address": "0x3b4", "kind": "nop"}),
    );
    assert_eq!(patched["undo_entries"], 1, "{patched}");

    // A token change restarts the listener on a new port.
    let second = address_of(mcp::start_server("127.0.0.1:0", "second").expect("restart"));
    let listed = post(second, "second", "list_patches", json!({"path": path}));
    assert_eq!(
        listed["count"], 1,
        "the patch was dropped by the restart: {listed}"
    );
    assert!(mcp::stop_server());
}

/// Opening more files than the cache holds must not silently drop a session
/// that has unsaved edits.
#[test]
fn the_cache_keeps_edited_sessions_when_it_evicts() {
    let host = Host::new();
    let edited = scratch_copy("arm32_sample.so", "evict_edited");
    let (text, is_error) = call_tool(
        &host,
        "patch",
        json!({"path": edited, "address": "0x3b4", "kind": "nop"}),
    );
    assert!(!is_error, "{text}");
    let renamed = scratch_copy("arm32_sample.so", "evict_renamed");
    let (text, is_error) = call_tool(
        &host,
        "rename_function",
        json!({"path": renamed, "address": "0x3d5", "name": "kept_name"}),
    );
    assert!(!is_error, "{text}");
    for index in 0..12 {
        let other = scratch_copy("arm32_sample.so", &format!("evict_other{index}"));
        let (text, is_error) = call_tool(&host, "elf_info", json!({"path": other}));
        assert!(!is_error, "{text}");
    }
    let (text, _) = call_tool(&host, "list_patches", json!({"path": edited}));
    let listed: Value = serde_json::from_str(&text).expect("list_patches JSON");
    assert_eq!(
        listed["count"], 1,
        "the patched session was evicted: {text}"
    );
    let (text, _) = call_tool(
        &host,
        "function_info",
        json!({"path": renamed, "address": "0x3d4"}),
    );
    assert!(text.contains("kept_name"), "the rename was evicted: {text}");
}

/// ARM32 quick patches pick Thumb or ARM encodings by the function, and a
/// Thumb address with bit 0 set is accepted.
#[test]
fn arm32_quick_patches_follow_the_function_mode() {
    let host = Host::new();
    let path = scratch_copy("arm32_sample.so", "mode");

    // arm_entry (0x3b4) is ARM code: the 4-byte A32 nop, not a Thumb one.
    let (text, is_error) = call_tool(
        &host,
        "patch",
        json!({"path": path, "address": "0x3b4", "kind": "nop"}),
    );
    assert!(!is_error, "{text}");
    let reply: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(reply["patched"], "00 f0 20 e3", "{text}");

    // thumb_entry is 0x3d5 in the symbol table: Thumb, written at 0x3d4.
    let (text, is_error) = call_tool(
        &host,
        "patch",
        json!({"path": path, "address": "0x3d5", "kind": "nop"}),
    );
    assert!(!is_error, "{text}");
    let reply: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(reply["patched"], "00 bf", "{text}");
    assert_eq!(reply["address"], "0x3d4", "{text}");

    // The even address of the same Thumb function is detected as Thumb too.
    let (text, is_error) = call_tool(
        &host,
        "patch",
        json!({"path": path, "address": "0x3d6", "kind": "nop"}),
    );
    assert!(!is_error, "{text}");
    let reply: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(reply["patched"], "00 bf", "{text}");
}

#[test]
fn input_bytes_text_works_on_its_own() {
    let fixture = fixture("emu_sample.so");
    let ctx = elftrace::elf_parser::ElfContext::open(&fixture).expect("fixture parses");
    let function = ctx
        .syms_map
        .values()
        .find(|sym| sym.sym == "emu_fill_scratch")
        .map(|sym| sym.value)
        .expect("fixture exports emu_fill_scratch");
    let host = Host::new();
    let (text, is_error) = call_tool(
        &host,
        "emulate_function",
        json!({
            "path": fixture,
            "address": format!("0x{function:x}"),
            "input_bytes_text": "hello",
            "output_len": 5,
        }),
    );
    assert!(!is_error, "{text}");
    let report: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(report["output_text"], "hello", "{text}");
}

/// A cancelled discovery sweep returns the cancel instead of a partial list.
#[test]
fn a_cancelled_discovery_returns_the_cancel() {
    let host = Host::new();
    let state = elftrace::request::RequestState::new("discover_functions");
    state.cancel();
    let (text, is_error) = elftrace::request::with_request(&state, || {
        call_tool(
            &host,
            "discover_functions",
            json!({"path": fixture("arm32_sample.so")}),
        )
    });
    assert!(is_error, "{text}");
    assert_eq!(text, elftrace::request::CANCELLED);
    // Without the cancel the same call answers.
    let (text, is_error) = call_tool(
        &host,
        "discover_functions",
        json!({"path": fixture("arm32_sample.so")}),
    );
    assert!(!is_error, "{text}");
}
