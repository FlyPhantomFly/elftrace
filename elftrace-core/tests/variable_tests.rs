//! Names and types for the variables of decompiled code (`rename_variable`).
use elftrace::mcp::Host;
use serde_json::{json, Value};

fn call(host: &Host, name: &str, arguments: Value) -> (String, bool) {
    let request = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    });
    let reply = elftrace::mcp::handle_message(host, &request.to_string()).unwrap();
    let reply: Value = serde_json::from_str(&reply).unwrap();
    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    (text, reply["result"]["isError"] == json!(true))
}

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// The first parameter or local of the listing, whatever the decompiler on
/// this host calls it.
fn first_variable(listing: &str) -> String {
    let words = listing
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty());
    for word in words {
        let generated = ["param_", "local_", "iVar", "uVar", "lVar", "arg", "var_"]
            .iter()
            .any(|p| word.starts_with(p) && word.len() > p.len())
            // The in-house engine: a0, a1 for parameters, v0... for values.
            || (word.len() > 1
                && (word.starts_with('a') || word.starts_with('v'))
                && word[1..].bytes().all(|b| b.is_ascii_digit()));
        if generated {
            return word.to_string();
        }
    }
    panic!("no generated variable name in\n{listing}");
}

#[test]
fn a_named_and_typed_variable_shows_in_every_later_listing() {
    let host = Host::new();
    let path = fixture("emu_sample.so");
    let (before, error) = call(
        &host,
        "decompile",
        json!({"path": path, "address": "0x1061c"}),
    );
    assert!(!error, "{before}");
    let variable = first_variable(&before);

    let (reply, error) = call(
        &host,
        "rename_variable",
        json!({"path": path, "address": "0x10620", "variable": variable, "name": "total", "type": "long"}),
    );
    assert!(!error, "{reply}");
    let reply: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(
        reply["function"],
        json!("0x1061c"),
        "named by its function's start"
    );
    assert_eq!(reply["name"], json!("total"));
    assert_eq!(reply["type"], json!("long"));
    assert_eq!(reply["variables"][0]["variable"], json!(variable));

    let (after, _) = call(
        &host,
        "decompile",
        json!({"path": path, "address": "0x1061c"}),
    );
    assert!(after.contains("total"), "{after}");
    assert!(
        !after
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|w| w == variable),
        "{variable} is gone from\n{after}"
    );
    assert!(
        after.contains("long total"),
        "the type is in its declaration:\n{after}"
    );

    // Forgetting it brings the decompiler's name back.
    let (_, error) = call(
        &host,
        "rename_variable",
        json!({"path": path, "address": "0x1061c", "variable": variable, "name": ""}),
    );
    assert!(!error);
    let (again, _) = call(
        &host,
        "decompile",
        json!({"path": path, "address": "0x1061c"}),
    );
    assert_eq!(again, before);
}

#[test]
fn a_bad_name_or_type_is_refused_with_the_reason() {
    let host = Host::new();
    let path = fixture("emu_sample.so");
    let (text, error) = call(
        &host,
        "rename_variable",
        json!({"path": path, "address": "0x1061c", "variable": "param_1", "name": "two words"}),
    );
    assert!(error && text.contains("is not a C name"), "{text}");
    let (text, error) = call(
        &host,
        "rename_variable",
        json!({"path": path, "address": "0x1061c", "variable": "param_1", "name": "ok", "type": "int; x"}),
    );
    assert!(error && text.contains("is not a type"), "{text}");
}
