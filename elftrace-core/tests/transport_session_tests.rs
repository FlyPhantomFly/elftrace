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

fn http_post(address: SocketAddr, body: &str, session: Option<&str>) -> String {
    let session_header = match session {
        Some(id) => format!("Mcp-Session-Id: {id}\r\n"),
        None => String::new(),
    };
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\n{session_header}\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    raw(address, request.as_bytes())
}

fn response_header(response: &str, name: &str) -> Option<String> {
    let head = response.split("\r\n\r\n").next()?;
    head.split("\r\n").find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}

fn response_json(response: &str) -> Value {
    let body = response.split("\r\n\r\n").nth(1).unwrap_or_default();
    serde_json::from_str(body.trim()).unwrap_or_else(|_| json!({"raw": body}))
}

fn initialize_session(address: SocketAddr) -> (String, String) {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "session-test", "version": "1"},
        },
    })
    .to_string();
    let response = http_post(address, &body, None);
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    let id = response_header(&response, "mcp-session-id").expect("session id header");
    (id, response)
}

fn tool_call_http(
    address: SocketAddr,
    session: Option<&str>,
    name: &str,
    arguments: Value,
) -> Value {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    .to_string();
    let response = http_post(address, &body, session);
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    let value = response_json(&response);
    let text = value["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        value["result"]["isError"].as_bool() != Some(true),
        "tool {name} failed: {text}"
    );
    serde_json::from_str(text).unwrap_or_else(|_| json!({"raw": text}))
}

/// `initialize` creates a session and returns its id; two clients get
/// different ids, each with its own patches, renames and `close_file`.
#[test]
fn initialize_issues_a_session_id_and_isolates_patches_between_clients() {
    let address = spawn_server();
    let (id_a, first) = initialize_session(address);
    let (id_b, _) = initialize_session(address);
    assert_ne!(id_a, id_b, "each initialize must get its own session id");
    assert_eq!(id_a.len(), 32, "{id_a}");
    assert!(id_a.bytes().all(|byte| byte.is_ascii_hexdigit()), "{id_a}");
    assert_eq!(
        response_header(&first, "mcp-session-id").as_deref(),
        Some(id_a.as_str())
    );

    // A request without a session header stays on the legacy default session
    // and gets no session id handed out.
    let body = ping_body();
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = raw(address, request.as_bytes());
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(
        response_header(&response, "mcp-session-id").is_none(),
        "{response}"
    );

    let path = scratch_copy("arm32_sample.so", "sessions_isolated");
    let patched = tool_call_http(
        address,
        Some(&id_a),
        "patch",
        json!({"path": path, "address": "0x3b4", "kind": "nop"}),
    );
    assert_eq!(patched["undo_entries"], 1, "{patched}");

    let in_a = tool_call_http(address, Some(&id_a), "list_patches", json!({"path": path}));
    assert_eq!(in_a["count"], 1, "session A lost its own patch: {in_a}");
    let in_b = tool_call_http(address, Some(&id_b), "list_patches", json!({"path": path}));
    assert_eq!(in_b["count"], 0, "session B saw session A's patch: {in_b}");
    let in_default = tool_call_http(address, None, "list_patches", json!({"path": path}));
    assert_eq!(
        in_default["count"], 0,
        "the default session saw session A's patch: {in_default}"
    );

    // B patches the same file on a separate copy.
    let patched_b = tool_call_http(
        address,
        Some(&id_b),
        "patch",
        json!({"path": path, "address": "0x3d5", "kind": "nop"}),
    );
    assert_eq!(patched_b["undo_entries"], 1, "{patched_b}");
    let in_a = tool_call_http(address, Some(&id_a), "list_patches", json!({"path": path}));
    assert_eq!(in_a["count"], 1, "session A saw session B's patch: {in_a}");
    let in_b = tool_call_http(address, Some(&id_b), "list_patches", json!({"path": path}));
    assert_eq!(in_b["count"], 1, "{in_b}");

    // close_file forgets only the calling session's copy.
    let closed = tool_call_http(address, Some(&id_a), "close_file", json!({"path": path}));
    assert_eq!(closed["was_open"], true, "{closed}");
    let in_a = tool_call_http(address, Some(&id_a), "list_patches", json!({"path": path}));
    assert_eq!(in_a["count"], 0, "session A kept the closed file: {in_a}");
    let in_b = tool_call_http(address, Some(&id_b), "list_patches", json!({"path": path}));
    assert_eq!(in_b["count"], 1, "closing in A dropped B's session: {in_b}");
}

/// Hermes bundles are isolated per session too: a string patch in one
/// client's session leaves another's parse and export on the original bytes.
#[test]
fn hermes_patch_sessions_are_isolated_too() {
    let address = spawn_server();
    let (id_a, _) = initialize_session(address);
    let (id_b, _) = initialize_session(address);
    let path = fixture("hermes/jsx_cycle_v96.hbc");
    let strings = tool_call_http(
        address,
        Some(&id_a),
        "hbc_strings",
        json!({"path": path, "limit": 1}),
    );
    let string_id = strings["strings"][0]["id"].as_u64().expect("string id");
    let report = tool_call_http(
        address,
        Some(&id_a),
        "hbc_patch_string",
        json!({"path": path, "id": string_id, "text": "patched-in-session-a"}),
    );
    assert_eq!(report["patches"], 1, "{report}");

    let info_a = tool_call_http(address, Some(&id_a), "hbc_info", json!({"path": path}));
    assert_eq!(info_a["patches"], 1, "{info_a}");
    let info_b = tool_call_http(address, Some(&id_b), "hbc_info", json!({"path": path}));
    assert_eq!(
        info_b["patches"], 0,
        "session B saw session A's Hermes patch: {info_b}"
    );
    let strings_b = tool_call_http(
        address,
        Some(&id_b),
        "hbc_strings",
        json!({"path": path, "limit": 5000}),
    );
    assert!(
        !strings_b["strings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|string| string["value"] == "patched-in-session-a"),
        "session B's string table carries session A's patch: {strings_b}"
    );
}

/// Unknown session ids are answered 404 (so the client initializes again),
/// and DELETE ends a session so its old id stops working.
#[test]
fn unknown_session_ids_get_404_and_delete_ends_the_session() {
    let address = spawn_server();
    let body = ping_body();
    let post_unknown = format!(
        "POST /mcp HTTP/1.1\r\nHost: x\r\nMcp-Session-Id: not-a-session\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    for request in [
        post_unknown,
        "GET /mcp HTTP/1.1\r\nHost: x\r\nMcp-Session-Id: not-a-session\r\n\r\n".to_string(),
        "DELETE /mcp HTTP/1.1\r\nHost: x\r\nMcp-Session-Id: not-a-session\r\n\r\n".to_string(),
    ] {
        let response = raw(address, request.as_bytes());
        assert!(
            response.starts_with("HTTP/1.1 404 Not Found"),
            "unknown session id must be 404: {response}"
        );
        assert!(response.contains("unknown MCP session"), "{response}");
    }

    let (id, _) = initialize_session(address);
    let post = format!(
        "POST /mcp HTTP/1.1\r\nHost: x\r\nMcp-Session-Id: {id}\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    assert!(
        raw(address, post.as_bytes()).starts_with("HTTP/1.1 200 OK"),
        "the initialized session must work"
    );

    let delete = format!("DELETE /mcp HTTP/1.1\r\nHost: x\r\nMcp-Session-Id: {id}\r\n\r\n");
    let response = raw(address, delete.as_bytes());
    assert!(
        response.starts_with("HTTP/1.1 204 No Content"),
        "{response}"
    );

    for request in [
        post,
        format!("GET /mcp HTTP/1.1\r\nHost: x\r\nMcp-Session-Id: {id}\r\n\r\n"),
    ] {
        let response = raw(address, request.as_bytes());
        assert!(
            response.starts_with("HTTP/1.1 404 Not Found"),
            "a deleted session id must be 404: {response}"
        );
    }

    // DELETE without a header stays a harmless no-op for legacy clients, and
    // the client can initialize again with a fresh id.
    let response = raw(address, b"DELETE /mcp HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(
        response.starts_with("HTTP/1.1 204 No Content"),
        "{response}"
    );
    let (fresh, _) = initialize_session(address);
    assert_ne!(fresh, id, "re-initializing must issue a new session id");
}

/// Cancellation and running-request reports are scoped to the session; two
/// clients using request id 9 do not cancel each other, and deleting a
/// session cancels its running calls.
#[test]
fn request_ids_are_scoped_to_their_session() {
    use elftrace::request::{self, RequestState};
    let sessions = mcp::SessionManager::new();
    let (id_a, host_a) = sessions.create();
    let (id_b, host_b) = sessions.create();
    assert_ne!(id_a, id_b);

    let state_a = RequestState::new("decompile");
    let state_b = RequestState::new("decompile");
    let guard_a = request::register_in(&id_a, &json!(9), &state_a);
    let guard_b = request::register_in(&id_b, &json!(9), &state_b);
    assert_eq!(request::running_in(&id_a).len(), 1);
    assert_eq!(request::running_in(&id_b).len(), 1);
    assert!(request::running_in("").is_empty());
    assert_eq!(request::running_all().len(), 2);

    let cancel = json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {"requestId": 9},
    })
    .to_string();
    assert!(mcp::handle_message(&host_b, &cancel).is_none());
    assert!(
        !state_a.is_cancelled(),
        "a cancel in session B stopped session A's request with the same id"
    );
    assert!(state_b.is_cancelled());
    assert!(mcp::handle_message(&host_a, &cancel).is_none());
    assert!(state_a.is_cancelled());

    // server_status reports the calling session's running requests only.
    drop(guard_b);
    let status = tool_text(
        &host_a,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "server_status", "arguments": {}}}),
    );
    let running = status["running"].as_array().unwrap();
    assert!(
        running
            .iter()
            .any(|row| row["id"] == "9" && row["tool"] == "decompile"),
        "{status}"
    );
    let status = tool_text(
        &host_b,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "server_status", "arguments": {}}}),
    );
    let running = status["running"].as_array().unwrap();
    assert!(
        running
            .iter()
            .all(|row| row["id"] != "9" && row["tool"] != "decompile"),
        "session B saw session A's running call: {status}"
    );

    drop(guard_a);

    let state_c = RequestState::new("decompile");
    let _guard_c = request::register_in(&id_b, &json!(12), &state_c);
    assert!(sessions.remove(&id_b));
    assert!(
        state_c.is_cancelled(),
        "deleting a session must cancel its running calls"
    );
    assert!(sessions.get(&id_b).is_none());
    assert!(
        !sessions.remove(""),
        "the default session cannot be deleted"
    );
}

/// Past the session cap, idle sessions are dropped while a session with
/// unsaved edits stays; the default session is never evicted.
#[test]
fn session_eviction_drops_idle_sessions_and_keeps_edited_ones() {
    let sessions = mcp::SessionManager::new();
    let (kept_id, kept_host) = sessions.create();
    let path = scratch_copy("arm32_sample.so", "session_evict");
    let (text, is_error) = call_tool(
        &kept_host,
        "patch",
        json!({"path": path, "address": "0x3b4", "kind": "nop"}),
    );
    assert!(!is_error, "{text}");

    let mut ids = Vec::new();
    for _ in 0..64 {
        let (id, _host) = sessions.create();
        ids.push(id);
    }
    let alive = ids.iter().filter(|id| sessions.get(id).is_some()).count();
    assert!(
        alive < ids.len(),
        "64 sessions created past the cap must have evicted some"
    );
    assert!(
        alive < 31,
        "session count stayed above the cap: {alive} idle + kept + default > 32"
    );
    assert!(
        sessions.get(&kept_id).is_some(),
        "an edited session must survive eviction"
    );
    assert!(
        sessions.get("").is_some(),
        "the default session is permanent"
    );
    let (text, _) = call_tool(&kept_host, "list_patches", json!({"path": path}));
    let listed: Value = serde_json::from_str(&text).expect("list_patches JSON");
    assert_eq!(
        listed["count"], 1,
        "the kept session lost its patch: {text}"
    );
}

/// `server_status` takes a JSON-RPC message and returns the parsed tool JSON.
fn tool_text(host: &Host, message: Value) -> Value {
    let response = rpc(host, message);
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("no tool text in {response}"));
    serde_json::from_str(text).unwrap_or_else(|_| panic!("not JSON: {text}"))
}

/// The in-app activity panel sees files opened by every client session; the
/// same path held by two sessions is listed once.
#[test]
fn app_activity_lists_open_files_from_all_client_sessions() {
    let _guard = lock_server();
    let url = mcp::start_server("127.0.0.1:0", "activity-token").expect("start");
    let address: SocketAddr = url
        .trim_start_matches("http://")
        .trim_end_matches("/mcp")
        .parse()
        .unwrap();
    let path = scratch_copy("jni_sample.so", "activity");
    let mut ids = Vec::new();
    for _ in 0..2 {
        let body = json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "activity-test", "version": "1"},
            },
        })
        .to_string();
        let request = format!(
            "POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer activity-token\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let response = raw(address, request.as_bytes());
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        let id = response_header(&response, "mcp-session-id").expect("session id");
        let body = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "elf_info", "arguments": {"path": path}},
        })
        .to_string();
        let request = format!(
            "POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer activity-token\r\n\
             Mcp-Session-Id: {id}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let response = raw(address, request.as_bytes());
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(
            response.contains("\"result\""),
            "elf_info failed: {response}"
        );
        ids.push(id);
    }

    let activity = mcp::app_activity();
    let files = activity["open_files"].as_array().expect("open_files");
    let matches: Vec<_> = files
        .iter()
        .filter(|file| file["path"].as_str() == Some(path.as_str()))
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "the same file open in two sessions must be listed once: {activity}"
    );
    assert_eq!(matches[0]["kind"], "elf", "{activity}");

    for id in ids {
        let delete =
            format!("DELETE /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer activity-token\r\nMcp-Session-Id: {id}\r\n\r\n");
        let response = raw(address, delete.as_bytes());
        assert!(
            response.starts_with("HTTP/1.1 204 No Content"),
            "{response}"
        );
    }
    assert!(mcp::stop_server());
}

/// `start_server` is process global: the tests that use it take turns.
fn lock_server() -> std::sync::MutexGuard<'static, ()> {
    static SERVER: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERVER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn address_of(url: String) -> SocketAddr {
    url.trim_start_matches("http://")
        .trim_end_matches("/mcp")
        .parse()
        .unwrap()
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

mod files_that_change {
    use super::*;
    use elftrace::mcp::Host;

    fn tool(host: &Host, name: &str, arguments: Value) -> Result<Value, String> {
        let request = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        });
        let reply = elftrace::mcp::handle_message(host, &request.to_string()).unwrap();
        let reply: Value = serde_json::from_str(&reply).unwrap();
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        if reply["result"]["isError"] == json!(true) {
            return Err(text.to_string());
        }
        Ok(serde_json::from_str(text).unwrap())
    }

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    fn folder(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("elftrace-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_replaced_file_is_parsed_again_unless_it_holds_edits() {
        let dir = folder("replaced");
        let path = dir.join("lib.so");
        std::fs::write(&path, fixture("emu_sample.so")).unwrap();
        let host = Host::new();
        let machine = |host: &Host| {
            tool(host, "elf_info", json!({"path": path})).unwrap()["e_machine"]
                .as_u64()
                .unwrap()
        };
        assert_eq!(machine(&host), 183);

        let swap = |name: &str| {
            let other = dir.join("next");
            std::fs::write(&other, fixture(name)).unwrap();
            std::fs::rename(&other, &path).unwrap();
        };
        swap("x86_sample.so");
        assert_eq!(machine(&host), 62, "the new file must be read");

        // An unsaved rename keeps the session on the image it was made on.
        tool(
            &host,
            "rename_function",
            json!({"path": path, "address": "0x1001", "name": "mine"}),
        )
        .unwrap();
        swap("emu_sample.so");
        assert_eq!(machine(&host), 62);

        // A deleted file can still be closed.
        std::fs::remove_file(&path).unwrap();
        let closed = tool(&host, "close_file", json!({"path": path})).unwrap();
        assert_eq!(closed["was_open"], json!(true));
        assert!(tool(&host, "elf_info", json!({"path": path})).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Saving over a file another session has mapped must not truncate the
    /// mapping: reading it would kill the process with SIGBUS.
    #[test]
    fn saving_over_an_open_file_leaves_its_session_readable() {
        let dir = folder("over-open");
        let (a, b) = (dir.join("a.so"), dir.join("b.so"));
        std::fs::write(&a, fixture("x86_sample32.so")).unwrap();
        std::fs::write(&b, fixture("emu_sample.so")).unwrap();
        let mapped = elftrace::elf_parser::ElfContext::open(&b.to_string_lossy()).unwrap();
        let before = fixture("emu_sample.so");

        let host = Host::new();
        tool(&host, "save", json!({"path": a, "output": b})).unwrap();
        assert_eq!(&mapped.raw[..], &before[..]);
        assert_eq!(std::fs::read(&b).unwrap(), fixture("x86_sample32.so"));
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 2, "no temporary file is left: {names:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rename_keeps_an_odd_x86_address_and_refuses_a_bad_name() {
        let dir = folder("rename");
        let path = dir.join("x.so");
        std::fs::write(&path, fixture("x86_sample.so")).unwrap();
        let host = Host::new();
        let rename = |name: &str| {
            tool(
                &host,
                "rename_function",
                json!({"path": path, "address": "0x1001", "name": name}),
            )
        };
        assert_eq!(rename("odd").unwrap()["address"], json!("0x1001"));
        assert!(rename("two\nlines").is_err());
        assert!(rename("  ").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// On stdio the cancel arrives on the same pipe the call came from.
    #[test]
    fn a_stdio_cancel_stops_a_queued_request() {
        let lines = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
            json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
        ]
        .map(|line| line.to_string())
        .join("\n");
        // The reader thread sees the cancel before request 2 in the same
        // stream, so the order is the same on every run.
        let mut output = Vec::new();
        elftrace::mcp::serve_lines(std::io::Cursor::new(lines), &mut output).unwrap();
        let ids: Vec<u64> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| {
                serde_json::from_str::<Value>(line).unwrap()["id"]
                    .as_u64()
                    .unwrap()
            })
            .collect();
        assert_eq!(ids, vec![1, 3]);
    }
}

/// Sockets that never finish their request used to hold every place, and
/// everyone else got 503.
#[test]
fn unfinished_requests_do_not_lock_others_out() {
    let _turn = lock_server();
    let address = spawn_server();
    let stuck: Vec<TcpStream> = (0..80)
        .map(|_| {
            let mut stream = TcpStream::connect(address).expect("connect");
            let _ = stream.write_all(b"P");
            stream
        })
        .collect();
    for _ in 0..5 {
        let started = std::time::Instant::now();
        let response = http_post(address, r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#, None);
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
    drop(stuck);
}

/// A client without the token is told so before it sends its body.
#[test]
fn the_token_is_checked_before_the_body() {
    let _turn = lock_server();
    let url = mcp::start_server("127.0.0.1:0", "early-token").expect("start");
    let address = address_of(url);
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(b"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: 16000000\r\n\r\n{")
        .unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    mcp::stop_server();
}

/// Two starts at the same moment used to leave a listener nothing could stop.
#[test]
fn simultaneous_starts_leave_one_server() {
    let _turn = lock_server();
    for _ in 0..5 {
        let starts: Vec<_> = (0..4)
            .map(|_| std::thread::spawn(|| mcp::start_server("127.0.0.1:0", "race").unwrap()))
            .collect();
        let urls: Vec<String> = starts.into_iter().map(|t| t.join().unwrap()).collect();
        assert!(mcp::stop_server());
        for url in urls {
            assert!(
                TcpStream::connect(address_of(url.clone())).is_err(),
                "{url} still listens"
            );
        }
    }
}

#[test]
fn an_address_open_to_the_network_needs_a_token() {
    let error = mcp::serve_http("0.0.0.0:0", None).expect_err("refused");
    assert!(error.to_string().contains("ELFTRACE_MCP_TOKEN"), "{error}");
    assert!(mcp::serve_http("0.0.0.0:0", Some("  ")).is_err());
}
