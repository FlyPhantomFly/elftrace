//! MCP revision 2026-07-28: no `initialize`, no session, a version in every
//! request, and `workspace` handles for what sessions used to keep apart.

mod common;

use elftrace::mcp::{self, Host, SessionManager, STATELESS_VERSION};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

const VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";

fn request(method: &str, mut params: Value) -> Value {
    params["_meta"] = json!({VERSION: STATELESS_VERSION, CAPABILITIES: {}});
    json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
}

fn tool(name: &str, arguments: Value) -> Value {
    request("tools/call", json!({"name": name, "arguments": arguments}))
}

fn ask(host: &Host, message: &Value) -> Value {
    let text = mcp::handle_message(host, &message.to_string()).expect("an answer");
    serde_json::from_str(&text).unwrap()
}

fn scratch_copy(name: &str, tag: &str) -> String {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("stateless_mcp_tests");
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join(format!("{tag}_{name}"));
    std::fs::copy(common::fixture(name), &target).unwrap();
    target.to_string_lossy().into_owned()
}

fn serve() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || mcp::serve_http_listener(listener));
    address
}

/// The headers a client of this revision derives from its body.
fn headers_for(message: &Value) -> Vec<(&'static str, String)> {
    let mut headers = vec![("MCP-Protocol-Version", STATELESS_VERSION.to_string())];
    if let Some(method) = message["method"].as_str() {
        headers.push(("Mcp-Method", method.to_string()));
    }
    if let Some(name) = message.pointer("/params/name").and_then(Value::as_str) {
        headers.push(("Mcp-Name", name.to_string()));
    }
    headers
}

fn open(address: SocketAddr, message: &Value, headers: &[(&str, String)]) -> TcpStream {
    let body = message.to_string();
    let mut text = format!(
        "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        text += &format!("{name}: {value}\r\n");
    }
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    stream
        .write_all(format!("{text}\r\n{body}").as_bytes())
        .unwrap();
    stream
}

/// Status, header block and body.
fn post_with(
    address: SocketAddr,
    message: &Value,
    headers: &[(&str, String)],
) -> (u16, String, String) {
    let mut response = String::new();
    open(address, message, headers)
        .read_to_string(&mut response)
        .unwrap();
    let (head, body) = response.split_once("\r\n\r\n").expect("a whole response");
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head.to_ascii_lowercase(), body.to_string())
}

fn post(address: SocketAddr, message: &Value) -> (u16, Value) {
    let (status, head, body) = post_with(address, message, &headers_for(message));
    assert!(
        !head.contains("\r\nmcp-session-id:"),
        "no session id may be issued: {head}"
    );
    // A call that takes a while is answered as an event stream; the reply is
    // the last event.
    let last_event = body
        .lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .next_back();
    let text = last_event.unwrap_or(&body);
    (status, serde_json::from_str(text).unwrap_or(json!(body)))
}

fn reply(answer: &Value) -> Value {
    let result = &answer["result"];
    assert_eq!(result["isError"], false, "{answer}");
    assert_eq!(result["resultType"], "complete", "{answer}");
    result["structuredContent"].clone()
}

#[test]
fn discovery_and_the_tool_list_need_no_handshake() {
    let host = Host::new();
    let found = ask(&host, &request("server/discover", json!({})));
    let result = &found["result"];
    assert_eq!(result["supportedVersions"][0], STATELESS_VERSION, "{found}");
    assert!(
        result["supportedVersions"]
            .as_array()
            .unwrap()
            .contains(&json!(mcp::PROTOCOL_VERSION)),
        "{found}"
    );
    assert!(result["capabilities"]["tools"].is_object(), "{found}");
    assert!(
        result["instructions"]
            .as_str()
            .unwrap()
            .contains("open_workspace"),
        "{found}"
    );

    let list = ask(&host, &request("tools/list", json!({})));
    for answer in [&found, &list] {
        let result = &answer["result"];
        assert_eq!(result["resultType"], "complete");
        assert!(result["ttlMs"].as_u64().unwrap() > 0);
        assert_eq!(result["cacheScope"], "public");
        let server = &result["_meta"]["io.modelcontextprotocol/serverInfo"];
        assert_eq!(server["name"], "elftrace-mcp", "{answer}");
    }
    let old = ask(
        &host,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    );
    assert_eq!(list["result"]["tools"], old["result"]["tools"]);
    assert!(old["result"].get("resultType").is_none(), "{old}");
}

#[test]
fn a_request_without_its_metadata_or_with_another_version_is_refused() {
    let host = Host::new();
    let code = |message: &Value| ask(&host, message)["error"]["code"].clone();

    let bare = json!({"jsonrpc": "2.0", "id": 1, "method": "server/discover"});
    assert_eq!(code(&bare), -32602);
    let mut no_capabilities = request("tools/list", json!({}));
    no_capabilities["params"]["_meta"]
        .as_object_mut()
        .unwrap()
        .remove(CAPABILITIES);
    assert_eq!(code(&no_capabilities), -32602);

    let mut later = request("tools/list", json!({}));
    later["params"]["_meta"][VERSION] = json!("2199-01-01");
    let answer = ask(&host, &later);
    assert_eq!(answer["error"]["code"], -32022, "{answer}");
    assert_eq!(answer["error"]["data"]["requested"], "2199-01-01");
    assert_eq!(answer["error"]["data"]["supported"][0], STATELESS_VERSION);

    // Methods this revision dropped.
    for gone in ["ping", "initialize", "logging/setLevel"] {
        assert_eq!(code(&request(gone, json!({}))), -32601, "{gone}");
    }
}

#[test]
fn http_headers_must_repeat_the_body() {
    let address = serve();
    let message = tool("server_status", json!({}));
    let (status, answer) = post(address, &message);
    assert_eq!(status, 200, "{answer}");
    reply(&answer);

    let good = headers_for(&message);
    for (index, (name, _)) in good.iter().enumerate() {
        let mut missing = good.clone();
        missing.remove(index);
        let mut wrong = good.clone();
        wrong[index].1 = "something-else".to_string();
        for headers in [missing, wrong] {
            let (status, head, body) = post_with(address, &message, &headers);
            assert_eq!(status, 400, "{name}: {body}");
            assert!(head.contains("application/json"), "{head}");
            let answer: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(answer["error"]["code"], -32020, "{name}: {answer}");
            assert_eq!(answer["id"], 1);
        }
    }

    // A name may come Base64 encoded.
    let mut encoded = good.clone();
    encoded[2].1 = "=?base64?c2VydmVyX3N0YXR1cw==?=".to_string();
    assert_eq!(post_with(address, &message, &encoded).0, 200);

    // An unknown version, whether or not the body repeats it.
    let mut later = message.clone();
    later["params"]["_meta"][VERSION] = json!("2199-01-01");
    let mut headers = good.clone();
    headers[0].1 = "2199-01-01".to_string();
    let plain = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
    for message in [&later, &plain] {
        let (status, _, body) = post_with(address, message, &headers);
        assert_eq!(status, 400);
        assert!(body.contains("-32022"), "{body}");
    }
    let batch = json!([message]);
    let (status, _, body) = post_with(address, &batch, &good);
    assert_eq!(status, 400, "{body}");

    let (status, answer) = post(address, &request("logging/setLevel", json!({})));
    assert_eq!((status, &answer["error"]["code"]), (404, &json!(-32601)));

    // A resource is named in the header by its URI, a prompt by its name.
    let read = request("resources/read", json!({"uri": "elftrace://current"}));
    let mut headers = headers_for(&read);
    assert_eq!(post_with(address, &read, &headers).0, 400);
    headers.push(("Mcp-Name", "elftrace://current".to_string()));
    assert_eq!(post_with(address, &read, &headers).0, 200);
    let mut prompt = request(
        "prompts/get",
        json!({"name": "triage_app",
        "arguments": {"path": "app.apk"}}),
    );
    assert_eq!(post(address, &prompt).0, 200);
    let headers = headers_for(&prompt);
    prompt["params"]["name"] = json!("triage_library");
    assert_eq!(post_with(address, &prompt, &headers).0, 400);

    let notification = json!({"jsonrpc": "2.0", "method": "notifications/anything",
        "params": {"_meta": {VERSION: STATELESS_VERSION, CAPABILITIES: {}}}});
    assert_eq!(post(address, &notification).0, 202);
}

/// Both kinds of client on one server, each with its own edits.
#[test]
fn workspaces_keep_edits_apart_without_sessions() {
    let address = serve();
    let path = scratch_copy("arm32_sample.so", "workspaces");
    let open_one = || {
        let answer = post(address, &tool("open_workspace", json!({}))).1;
        reply(&answer)["workspace"].as_str().unwrap().to_string()
    };
    let (a, b) = (open_one(), open_one());
    assert_ne!(a, b);
    let patches = |workspace: Option<&str>| {
        let mut arguments = json!({"path": path});
        if let Some(id) = workspace {
            arguments["workspace"] = json!(id);
        }
        reply(&post(address, &tool("list_patches", arguments)).1)["count"].clone()
    };
    let patched = post(
        address,
        &tool(
            "patch",
            json!({"path": path, "address": "0x3b4", "kind": "nop", "workspace": a}),
        ),
    );
    assert_eq!(reply(&patched.1)["undo_entries"], 1);
    assert_eq!(patches(Some(&a)), 1);
    assert_eq!(patches(Some(&b)), 0);
    assert_eq!(patches(None), 0);

    // An earlier client can use the handle too, and its session is no handle.
    let opened = post_with(
        address,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}}}),
        &[],
    );
    assert!(opened.2.contains("\"2025-11-25\""), "{}", opened.2);
    let session = opened
        .1
        .lines()
        .find_map(|line| line.strip_prefix("mcp-session-id: "))
        .expect("a session")
        .to_string();
    let old = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "list_patches", "arguments": {"path": path, "workspace": a}}});
    let (_, _, body) = post_with(address, &old, &[("Mcp-Session-Id", session.clone())]);
    let answer: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(answer["result"]["structuredContent"]["count"], 1, "{body}");
    for bad in [json!(session), json!("ws_00"), json!(5)] {
        let (status, answer) = post(address, &tool("current_file", json!({"workspace": bad})));
        assert_eq!(status, 200);
        assert_eq!(answer["result"]["isError"], true, "{answer}");
    }

    let closed = post(address, &tool("close_workspace", json!({"workspace": a}))).1;
    let closed = reply(&closed);
    assert_eq!(closed["closed"], true);
    assert_eq!(closed["had_unsaved_edits"], true);
    let gone = post(
        address,
        &tool("list_patches", json!({"path": path, "workspace": a})),
    )
    .1;
    assert_eq!(gone["result"]["isError"], true);
    assert!(
        gone["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("open_workspace"),
        "{gone}"
    );
    assert_eq!(patches(Some(&b)), 0);
}

/// Closing the connection is the only cancel this revision has over HTTP, so
/// a slow call streams even when no progress was asked for.
#[test]
fn hanging_up_cancels_a_slow_call() {
    let address = serve();
    let path = scratch_copy("emu_sample.so", "endless");
    let workspace =
        reply(&post(address, &tool("open_workspace", json!({}))).1)["workspace"].clone();
    let patched = post(
        address,
        &tool(
            "patch",
            json!({"path": path, "address": "0x1061c", 
                "bytes": "00000014", "workspace": workspace}),
        ),
    )
    .1;
    reply(&patched);
    // The trace is what makes it slow: a fast machine runs this many plain
    // instructions within the second the server waits before it streams.
    let endless = tool(
        "emulate_function",
        json!({"path": path, "address": "0x1061c", "timeout_ms": 10_000,
            "max_instructions": 20_000_000, "instruction_trace": 1,
            "workspace": workspace}),
    );
    let mut stream = open(address, &endless, &headers_for(&endless));
    let mut head = [0u8; 400];
    let read = stream.read(&mut head).unwrap();
    let head = String::from_utf8_lossy(&head[..read]).into_owned();
    assert!(head.contains("text/event-stream"), "{head}");
    let running = || {
        let status = post(
            address,
            &tool("server_status", json!({"workspace": workspace})),
        )
        .1;
        reply(&status)["running"]
            .as_array()
            .unwrap()
            .iter()
            .any(|call| call["tool"] == "emulate_function")
    };
    assert!(running());
    drop(stream);
    let since = Instant::now();
    while running() {
        assert!(
            since.elapsed() < Duration::from_secs(4),
            "the call kept running after its client left"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Over stdio both kinds of request may follow each other on one stream, and
/// a cancel reaches a call made in a workspace.
#[test]
fn stdio_serves_both_revisions() {
    let lines = [
        request("server/discover", json!({})),
        tool("open_workspace", json!({})),
        json!({"jsonrpc": "2.0", "id": 3, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"}}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "ping"}),
    ]
    .map(|message| message.to_string())
    .join("\n");
    let mut output = Vec::new();
    mcp::serve_lines(std::io::Cursor::new(lines), &mut output).unwrap();
    let answers: Vec<Value> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(answers.len(), 4);
    assert_eq!(answers[0]["result"]["resultType"], "complete");
    assert!(reply(&answers[1])["workspace"].is_string());
    assert_eq!(answers[2]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(answers[3]["result"], json!({}));

    let sessions = SessionManager::new();
    let host = sessions.default_host();
    let id = json!("slow");
    let state = elftrace::request::RequestState::new("decompile");
    let _running = elftrace::request::register_for(host.session(), "ws_test", &id, &state);
    let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": {"requestId": id}});
    assert!(mcp::handle_message(&host, &cancel.to_string()).is_none());
    assert!(state.is_canceled());
}
