//! `resources/*` and `prompts/*`, in the revisions with and without sessions.

mod common;

use elftrace::mcp::{self, Host, STATELESS_VERSION};
use serde_json::{json, Value};

fn ask(host: &Host, method: &str, params: Value) -> Value {
    let message = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let text = mcp::handle_message(host, &message.to_string()).expect("an answer");
    serde_json::from_str(&text).unwrap()
}

fn stateless(host: &Host, method: &str, mut params: Value) -> Value {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": STATELESS_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    ask(host, method, params)
}

fn read(host: &Host, uri: &str) -> Value {
    let answer = ask(host, "resources/read", json!({"uri": uri}));
    let contents = &answer["result"]["contents"][0];
    assert_eq!(contents["uri"], uri, "{answer}");
    serde_json::from_str(contents["text"].as_str().unwrap()).unwrap()
}

#[test]
fn the_server_says_it_offers_them() {
    let host = Host::new();
    let old = ask(
        &host,
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
    );
    let new = stateless(&host, "server/discover", json!({}));
    for answer in [old, new] {
        for kind in ["tools", "resources", "prompts"] {
            assert!(
                answer["result"]["capabilities"][kind].is_object(),
                "{answer}"
            );
        }
    }
}

#[test]
fn every_listed_resource_can_be_read() {
    let host = Host::new();
    let list = ask(&host, "resources/list", json!({}));
    let resources = list["result"]["resources"].as_array().unwrap();
    assert!(resources.len() > 20, "{}", resources.len());
    for resource in resources {
        assert_eq!(resource["mimeType"], "application/json");
        read(&host, resource["uri"].as_str().unwrap());
    }
}

#[test]
fn patches_show_what_a_tool_changed() {
    let host = Host::new();
    assert_eq!(read(&host, "elftrace://patches"), json!({"files": []}));
    let path = common::fixture("jni_sample.so");
    let call = |name: &str, arguments: Value| {
        let answer = ask(
            &host,
            "tools/call",
            json!({"name": name, "arguments": arguments}),
        );
        assert_eq!(answer["result"]["isError"], false, "{answer}");
        answer["result"]["structuredContent"].clone()
    };
    let symbols = call(
        "list_symbols",
        json!({"path": path, "filter": "JNI_OnLoad"}),
    );
    let address = symbols["symbols"][0]["address"].clone();
    call(
        "patch",
        json!({"path": path, "address": address, "kind": "nop"}),
    );
    let file = &read(&host, "elftrace://patches")["files"][0];
    assert_eq!((&file["kind"], &file["count"]), (&json!("elf"), &json!(1)));
    assert_eq!(file["patches"][0]["patched"], "1f 20 03 d5");
}

#[test]
fn a_uri_never_becomes_a_path() {
    let host = Host::new();
    for uri in [
        "file:///etc/passwd",
        "elftrace://plugins/../../secret",
        "elftrace://plugins/..%2F..%2Fsecret",
        "elftrace://plugins/%zz",
        "elftrace://plugins/",
        "elftrace://patches?workspace=ws_unknown",
        "elftrace://current/x",
        "",
    ] {
        let old = ask(&host, "resources/read", json!({"uri": uri}));
        assert_eq!(old["error"]["code"], -32002, "{uri}: {old}");
        assert_eq!(old["error"]["data"]["uri"], uri);
        let new = stateless(&host, "resources/read", json!({"uri": uri}));
        assert_eq!(new["error"]["code"], -32602, "{uri}: {new}");
    }
    let none = ask(&host, "resources/read", json!({}));
    assert_eq!(none["error"]["code"], -32602);
}

#[test]
fn the_newer_revision_says_how_long_a_reply_keeps() {
    let host = Host::new();
    for (method, params) in [
        ("resources/list", json!({})),
        ("resources/templates/list", json!({})),
        ("resources/read", json!({"uri": "elftrace://current"})),
        ("prompts/list", json!({})),
    ] {
        let result = &stateless(&host, method, params)["result"];
        assert_eq!(result["resultType"], "complete", "{method}: {result}");
        assert!(result["ttlMs"].is_u64(), "{method}: {result}");
        assert!(result["cacheScope"].is_string(), "{method}: {result}");
    }
}

#[test]
fn prompts_are_filled_in() {
    let host = Host::new();
    let list = ask(&host, "prompts/list", json!({}));
    for prompt in list["result"]["prompts"].as_array().unwrap() {
        let arguments: serde_json::Map<String, Value> = prompt["arguments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|argument| {
                let name = argument["name"].as_str().unwrap();
                (name.to_string(), json!(format!("<{name}>")))
            })
            .collect();
        let answer = ask(
            &host,
            "prompts/get",
            json!({"name": prompt["name"], "arguments": arguments}),
        );
        let message = &answer["result"]["messages"][0];
        assert_eq!(message["role"], "user", "{answer}");
        let text = message["content"]["text"].as_str().unwrap();
        for name in arguments.keys() {
            assert!(text.contains(&format!("<{name}>")), "{text}");
        }
    }
    for params in [
        json!({"name": "triage_app"}),
        json!({"name": "triage_app", "arguments": {"path": 5}}),
        json!({"name": "no_such_prompt"}),
        json!({}),
    ] {
        assert_eq!(ask(&host, "prompts/get", params)["error"]["code"], -32602);
    }
}
