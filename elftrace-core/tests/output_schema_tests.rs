//! Every tool's reply against its published `outputSchema` (roadmap #5).
//!
//! The published schemas leave objects open; the validator here is strict and
//! fails on any key a schema does not declare, so a reply and its schema cannot
//! drift apart. Each tool is called with real arguments on the fixtures, and
//! the shapes named in a tool's description must exist in its schema.

use std::collections::{BTreeSet, HashSet};

use elftrace::mcp::{self, Host};
use serde_json::{json, Value};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn fixture(name: &str) -> String {
    format!("{FIXTURES}/{name}")
}

fn scratch(name: &str) -> String {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("output_schema");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name).to_string_lossy().into_owned()
}

fn rpc(host: &Host, message: Value) -> Value {
    let text = mcp::handle_message(host, &message.to_string()).expect("a response");
    serde_json::from_str(&text).expect("valid JSON")
}

fn tools(host: &Host) -> Vec<Value> {
    rpc(
        host,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )["result"]["tools"]
        .as_array()
        .expect("tools array")
        .clone()
}

/// Call a tool and return its `result`, failing on a tool error.
fn call(host: &Host, name: &str, arguments: Value) -> Value {
    let response = rpc(
        host,
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }),
    );
    let result = response["result"].clone();
    assert_eq!(
        result["isError"],
        json!(false),
        "{name} failed: {}",
        result["content"][0]["text"]
    );
    result
}

/// Strict JSON Schema check for the subset `output_schema` emits.
fn validate(schema: &Value, value: &Value, at: &str, errors: &mut Vec<String>) {
    if let Some(kind) = schema.get("type") {
        let kinds: Vec<&str> = match kind {
            Value::String(one) => vec![one.as_str()],
            Value::Array(many) => many.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        let ok = kinds.iter().any(|kind| match *kind {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "integer" => value.is_i64() || value.is_u64(),
            "number" => value.is_number(),
            "boolean" => value.is_boolean(),
            "null" => value.is_null(),
            _ => false,
        });
        if !ok {
            errors.push(format!("{at}: expected {kinds:?}, got {value}"));
            return;
        }
    }
    match value {
        Value::Object(map) => {
            if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
                for key in schema["required"].as_array().into_iter().flatten() {
                    let key = key.as_str().unwrap();
                    if !map.contains_key(key) {
                        errors.push(format!("{at}: missing required key '{key}'"));
                    }
                }
                for (key, item) in map {
                    match properties.get(key) {
                        Some(sub) => validate(sub, item, &format!("{at}.{key}"), errors),
                        None => errors.push(format!("{at}: undeclared key '{key}'")),
                    }
                }
            }
            if let Some(values) = schema.get("additionalProperties").filter(|v| v.is_object()) {
                for (key, item) in map {
                    validate(values, item, &format!("{at}.{key}"), errors);
                }
            }
        }
        Value::Array(items) => {
            if let Some(item_schema) = schema.get("items") {
                for (index, item) in items.iter().enumerate() {
                    validate(item_schema, item, &format!("{at}[{index}]"), errors);
                }
            }
        }
        _ => {}
    }
}

fn property_names(schema: &Value, names: &mut HashSet<String>) {
    match schema {
        Value::Object(map) => {
            if let Some(properties) = map.get("properties").and_then(Value::as_object) {
                names.extend(properties.keys().cloned());
            }
            for value in map.values() {
                property_names(value, names);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| property_names(item, names)),
        _ => {}
    }
}

/// Key names inside the `{...}` shape hints of a description.
fn described_keys(description: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut depth = 0usize;
    let mut word = String::new();
    for c in description.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if depth > 0 && (c.is_ascii_alphanumeric() || c == '_') {
            word.push(c);
            continue;
        }
        if !word.is_empty() {
            let ends_a_key = matches!(c, ',' | '}' | ':' | '[' | ']') || c.is_whitespace();
            if ends_a_key && word.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
                keys.push(word.clone());
            }
            word.clear();
        }
    }
    keys
}

#[test]
fn every_json_tool_publishes_an_output_schema_and_decompile_says_text() {
    let host = Host::new();
    for tool in tools(&host) {
        let name = tool["name"].as_str().unwrap();
        if name == "decompile" {
            assert!(tool.get("outputSchema").is_none());
            assert!(tool["description"].as_str().unwrap().contains("plain text"));
            continue;
        }
        let schema = tool
            .get("outputSchema")
            .unwrap_or_else(|| panic!("{name} has no outputSchema"));
        assert_eq!(schema["type"], "object", "{name}");
    }
}

#[test]
fn descriptions_only_name_keys_the_schema_declares() {
    let host = Host::new();
    for tool in tools(&host) {
        let name = tool["name"].as_str().unwrap();
        let Some(schema) = tool.get("outputSchema") else {
            continue;
        };
        let mut names = HashSet::new();
        property_names(schema, &mut names);
        for key in described_keys(tool["description"].as_str().unwrap()) {
            assert!(
                names.contains(&key),
                "{name}: the description names '{key}', which the reply does not have"
            );
        }
    }
}

#[test]
fn described_keys_reads_nested_shapes() {
    assert_eq!(
        described_keys("paged: {total, functions:[{id, name}]} and 'page' {line_offset}"),
        ["total", "functions", "id", "name", "line_offset"]
    );
}

#[test]
fn every_tool_reply_matches_its_schema_strictly() {
    let sessions = elftrace::mcp::SessionManager::new();
    let host = sessions.default_host();
    let workspace =
        call(&host, "open_workspace", json!({}))["structuredContent"]["workspace"].clone();
    let advertised = tools(&host);
    let schema_of = |name: &str| -> Value {
        advertised
            .iter()
            .find(|tool| tool["name"] == name)
            .and_then(|tool| tool.get("outputSchema"))
            .cloned()
            .unwrap_or_else(|| panic!("{name} has no outputSchema"))
    };

    let print = fixture("print_sample.so");
    let emu = fixture("emu_sample.so");
    let jni = fixture("jni_sample.so");
    let hbc = fixture("sample.hbc");
    let apk = fixture("sample.apk");
    let batch_dir = scratch("apks");
    std::fs::create_dir_all(&batch_dir).unwrap();
    std::fs::copy(&apk, format!("{batch_dir}/sample.apk")).unwrap();
    let signatures = scratch("emu.sig.json");

    // A callee of emu_printf_line is a PLT stub: resolve_import's best case.
    let callees = call(
        &host,
        "call_hierarchy",
        json!({"path": print, "address": "0x6a4"}),
    );
    let stub = callees["structuredContent"]["callees"][0]["address"]
        .as_str()
        .expect("emu_printf_line calls an import")
        .to_string();

    // One flattened build the scan finds, and one with ways left unresolved.
    let flat = fixture("flatten_x86_64_O0.so");
    let optimized = fixture("flatten_aarch64_O2.so");
    let flattened = |path: &str| {
        call(&host, "cff_scan", json!({"path": path}))["structuredContent"]["functions"][0]
            ["address"]
            .as_str()
            .expect("a flattened function")
            .to_string()
    };
    let (flat_at, optimized_at) = (flattened(&flat), flattened(&optimized));
    // One build with branches to fold, and one with a branch left alone.
    let bogus = fixture("bogus_aarch64_O2.so");
    let bogus_thumb = fixture("bogus_thumb_O0.so");
    let folds = |path: &str| {
        call(&host, "bcf_fold", json!({"path": path}))["structuredContent"]["functions"][0]
            ["address"]
            .as_str()
            .expect("a function with branches to fold")
            .to_string()
    };
    let (bogus_at, thumb_at) = (folds(&bogus), folds(&bogus_thumb));
    let kept_at = elftrace::elf_parser::ElfContext::open(&bogus)
        .unwrap()
        .syms_map
        .values()
        .find(|s| s.sym == "reads_kept")
        .map(|s| format!("{:#x}", s.value))
        .unwrap();

    let hasm = call(
        &host,
        "hbc_disasm",
        json!({"path": hbc, "id": 0, "hasm": true}),
    )["structuredContent"]["hasm"]
        .as_str()
        .unwrap()
        .to_string();

    // The deobfuscation fixture's decryptor, and a call it makes to ptrace.
    let deobf = fixture("deobf_aarch64.so");
    let scan = call(
        &host,
        "deobf_scan",
        json!({"path": deobf, "emulate": false}),
    )["structuredContent"]
        .clone();
    let decryptor = scan["decryptors"][0]["address"]
        .as_str()
        .expect("a decryptor")
        .to_string();
    let call_site = scan["patterns"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["title"] == "Call to ptrace")
        .expect("the ptrace call")["address"]
        .clone();
    let script = scratch("script.json");
    std::fs::write(
        &script,
        r#"{"ScriptMethod": [{"Address": 4096, "Name": "Player$$Add"}]}"#,
    )
    .unwrap();
    let plugin = r#"{"id": "schema-check", "name": "Schema check",
        "rules": [{"name": "ret", "type": "byte_pattern", "pattern": "c0 03 5f d6"}]}"#;

    let calls: Vec<(&str, Value)> = vec![
        ("current_file", json!({})),
        ("list_imports", json!({})),
        ("elf_info", json!({"path": print})),
        ("list_symbols", json!({"path": jni, "limit": 50})),
        (
            "disassemble",
            json!({"path": print, "address": "0x6a4", "size": 32}),
        ),
        ("xrefs", json!({"path": print, "address": stub})),
        ("call_hierarchy", json!({"path": print, "address": "0x6a4"})),
        (
            "trace_value",
            json!({"path": print, "address": "0x6a4", "target": "x0"}),
        ),
        ("security_scan", json!({"path": jni})),
        ("security_radar", json!({"path": jni})),
        ("deobf_scan", json!({"path": deobf})),
        (
            "decode_string",
            json!({"input": "33 2e 2e 2a", "hex": true}),
        ),
        ("deobf_stack_strings", json!({"path": deobf})),
        (
            "deobf_emulate_decryptor",
            json!({"path": deobf, "address": decryptor, "input": "hello"}),
        ),
        ("patch_ideas", json!({"path": deobf, "address": call_site})),
        (
            "patch_callers",
            json!({"path": deobf, "address": decryptor, "dry_run": true}),
        ),
        ("deobf_patch", json!({"path": deobf})),
        ("cff_scan", json!({"path": flat, "all": true})),
        ("cff_recover", json!({"path": flat, "address": flat_at})),
        (
            "cff_recover",
            json!({"path": optimized, "address": optimized_at}),
        ),
        (
            "cff_deflatten",
            json!({"path": optimized, "address": optimized_at}),
        ),
        (
            "cff_deflatten",
            json!({"path": flat, "address": flat_at, "apply": true}),
        ),
        ("bcf_fold", json!({"path": bogus})),
        ("bcf_fold", json!({"path": bogus, "address": bogus_at})),
        ("bcf_fold", json!({"path": bogus, "address": kept_at})),
        (
            "bcf_fold",
            json!({"path": bogus_thumb, "address": thumb_at, "apply": true}),
        ),
        ("find_clones", json!({"path": fixture("clones_aarch64.so")})),
        ("string_heatmap", json!({"path": print})),
        ("call_graph", json!({"path": print, "max_edges": 50})),
        ("load_il2cpp_script", json!({"path": jni, "script": script})),
        ("validate_plugin", json!({"plugin": plugin, "path": jni})),
        ("validate_plugin", json!({"plugin": "{"})),
        (
            "apk_rebuild",
            json!({"path": apk, "entry": "resources.arsc", "source": script,
                "out": scratch("rebuilt.apk")}),
        ),
        (
            "emulate_function",
            json!({"path": print, "address": "0x6a4", "stub_log": true}),
        ),
        ("entropy", json!({"path": print})),
        ("strings", json!({"path": print, "limit": 10})),
        ("discover_functions", json!({"path": print, "limit": 10})),
        ("list_plugins", json!({})),
        (
            "run_plugin",
            json!({"path": jni, "plugin": "builtin-jni-toolkit"}),
        ),
        (
            "read_bytes",
            json!({"path": print, "address": "0x6a4", "length": 16}),
        ),
        ("binary_facts", json!({"path": print})),
        ("resolve_jni", json!({"path": jni, "offset": "0x2b8"})),
        ("resolve_import", json!({"path": print, "address": stub})),
        ("resolve_import", json!({"path": print, "address": "0x6a4"})),
        ("function_info", json!({"path": print, "address": "0x6a4"})),
        (
            "find_pattern",
            json!({"path": print, "pattern": "fd 7b ?? a9", "max": 4}),
        ),
        ("path_to_offset", json!({"path": print, "address": "0x6b0"})),
        (
            "read_crash",
            json!({"path": print, "text": "#00 pc 00000000000006b0  /data/app/x/lib/arm64/print_sample.so (main+4)"}),
        ),
        ("list_signatures", json!({})),
        ("server_status", json!({})),
        ("open_workspace", json!({})),
        ("close_workspace", json!({"workspace": workspace})),
        (
            "rename_function",
            json!({"path": emu, "address": "0x1061c", "name": "add2"}),
        ),
        (
            "rename_variable",
            json!({"path": emu, "address": "0x1061c", "variable": "param_1", "name": "left", "type": "long"}),
        ),
        (
            "assemble",
            json!({"path": emu, "address": "0x1061c", "instruction": "nop"}),
        ),
        (
            "patch",
            json!({"path": emu, "address": "0x1061c", "kind": "nop"}),
        ),
        ("list_patches", json!({"path": emu})),
        (
            "save",
            json!({"path": emu, "output": scratch("emu_patched.so")}),
        ),
        ("undo", json!({"path": emu})),
        ("list_patches", json!({"path": emu})),
        (
            "emulate_function",
            json!({"path": emu, "address": "0x1061c", "args": [1, 2],
                "instruction_trace": 10, "memory_diff": true}),
        ),
        (
            "triage_constant",
            json!({"path": emu, "address": "0x1061c"}),
        ),
        (
            "build_signatures",
            json!({"reference": emu, "out": signatures}),
        ),
        (
            "identify_functions",
            json!({"path": emu, "signatures": signatures}),
        ),
        ("diff_builds", json!({"old": emu, "new": emu})),
        (
            "export_code",
            json!({"path": emu, "limit": 2, "output": scratch("emu.c")}),
        ),
        (
            "search_code",
            json!({"path": emu, "kind": "instruction", "text": "ret", "limit": 3}),
        ),
        ("close_file", json!({"path": emu})),
        ("apk_list", json!({"path": apk})),
        (
            "apk_extract",
            json!({"path": apk, "abi": "arm64-v8a", "out": scratch("x.so")}),
        ),
        ("apk_info", json!({"path": apk})),
        ("apk_native_links", json!({"path": apk})),
        ("apk_resources", json!({"path": apk})),
        ("apk_resources", json!({"path": apk, "id": "0x7f010000"})),
        ("apk_components", json!({"path": apk})),
        ("apk_icon", json!({"path": apk})),
        ("apk_batch", json!({"directory": batch_dir})),
        ("dex_classes", json!({"path": apk})),
        (
            "dex_classes",
            json!({"path": apk, "class": "io.elftrace.app.ui.WindowLayout"}),
        ),
        ("dex_strings", json!({"path": apk, "limit": 5})),
        (
            "dex_disasm",
            json!({"path": apk, "class": "io.elftrace.app.ui.WindowLayout", "method": "copy$default"}),
        ),
        (
            "dex_patch",
            json!({"path": apk, "class": "io.elftrace.app.ui.WindowLayout",
                "method": "copy$default", "kind": "return", "value": "null"}),
        ),
        ("dex_patches", json!({"path": apk})),
        ("dex_undo", json!({"path": apk})),
        (
            "dex_xrefs",
            json!({"path": apk, "kind": "field", "target": "widthDp"}),
        ),
        ("hbc_info", json!({"path": hbc})),
        ("hbc_functions", json!({"path": hbc, "limit": 5})),
        ("hbc_strings", json!({"path": hbc, "limit": 5})),
        ("hbc_disasm", json!({"path": hbc, "id": 0})),
        (
            "hbc_disasm",
            json!({"path": hbc, "id": 0, "hasm": true, "line_limit": 2}),
        ),
        ("hbc_decompile", json!({"path": hbc, "id": 0})),
        (
            "hbc_decompile",
            json!({"path": hbc, "id": 0, "line_limit": 2}),
        ),
        ("hbc_string_xrefs", json!({"path": hbc, "id": 1})),
        ("hbc_function_calls", json!({"path": hbc, "id": 0})),
        (
            "hbc_patch_function",
            json!({"path": hbc, "id": 0, "hasm": hasm}),
        ),
        (
            "hbc_patch_string",
            json!({"path": hbc, "id": 1, "text": "patched", "dry_run": true}),
        ),
        (
            "hbc_patch_string",
            json!({"path": hbc, "id": 1, "text": "patched"}),
        ),
        ("diff_builds", json!({"old": hbc, "new": hbc})),
        (
            "export_code",
            json!({"path": hbc, "limit": 2, "source_map": true, "output": scratch("b.js")}),
        ),
        (
            "hbc_save",
            json!({"path": hbc, "output": scratch("sample_patched.hbc")}),
        ),
        ("close_file", json!({"path": hbc})),
    ];

    let mut seen = BTreeSet::new();
    let mut errors = Vec::new();
    for (name, arguments) in calls {
        let result = call(&host, name, arguments);
        let text = result["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap_or_else(|e| {
            panic!("{name} replied with text that is not JSON ({e}): {text:.200}")
        });
        assert_eq!(
            result["structuredContent"], parsed,
            "{name}: structuredContent must equal the text reply"
        );
        validate(&schema_of(name), &parsed, name, &mut errors);
        seen.insert(name);
    }
    // add_plugin installs into the home folder, so it needs one.
    mcp::set_home_dir(Some(scratch("plugin_home")));
    let added = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        call(
            &host,
            "add_plugin",
            json!({"plugin": plugin, "replace": true}),
        )
    }));
    mcp::set_home_dir(None);
    validate(
        &schema_of("add_plugin"),
        &added.expect("add_plugin")["structuredContent"],
        "add_plugin",
        &mut errors,
    );
    seen.insert("add_plugin");

    assert!(
        errors.is_empty(),
        "replies off their schema:\n{}",
        errors.join("\n")
    );

    let untested: Vec<&str> = elftrace::output_schema::tools()
        .filter(|tool| !seen.contains(tool))
        .collect();
    assert!(untested.is_empty(), "no reply checked for {untested:?}");
}

/// A home plugin that overrides a bundled one adds `overridden`, and a broken
/// manifest becomes a `{file, source, error}` row (found on the phone, where
/// the home folder holds such plugins).
#[test]
fn list_plugins_with_overrides_and_broken_manifests_matches_its_schema() {
    let host = Host::new();
    let schema = tools(&host)
        .into_iter()
        .find(|tool| tool["name"] == "list_plugins")
        .unwrap()["outputSchema"]
        .clone();
    let bundled = call(&host, "list_plugins", json!({}))["structuredContent"]["plugins"][0]["file"]
        .as_str()
        .expect("a bundled plugin")
        .to_string();
    let home = scratch("home");
    let plugins = format!("{home}/plugins");
    std::fs::create_dir_all(&plugins).unwrap();
    std::fs::copy(&bundled, format!("{plugins}/override.json")).unwrap();
    std::fs::write(format!("{plugins}/broken.json"), "{ not json").unwrap();
    mcp::set_home_dir(Some(home.clone()));
    let result = std::panic::catch_unwind(|| call(&host, "list_plugins", json!({})));
    mcp::set_home_dir(None);
    let reply = result.unwrap()["structuredContent"].clone();

    let rows = reply["plugins"].as_array().unwrap();
    assert!(
        rows.iter().any(|row| row["overridden"] == json!(true)),
        "{reply}"
    );
    assert!(rows.iter().any(|row| row.get("error").is_some()), "{reply}");
    let mut errors = Vec::new();
    validate(&schema, &reply, "list_plugins", &mut errors);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn tool_errors_and_text_replies_carry_no_structured_content() {
    let host = Host::new();
    let response = rpc(
        &host,
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "elf_info", "arguments": {"path": "/nonexistent.so"}},
        }),
    );
    assert_eq!(response["result"]["isError"], json!(true));
    assert!(response["result"].get("structuredContent").is_none());

    let result = call(
        &host,
        "decompile",
        json!({"path": fixture("emu_sample.so"), "address": "0x1061c"}),
    );
    assert!(result.get("structuredContent").is_none());
    assert!(result["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("emu_add"));
}

#[test]
fn an_unknown_argument_is_refused() {
    let host = Host::new();
    let path = fixture("jni_sample.so");
    let ask = |name: &str, arguments: Value| {
        rpc(
            &host,
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": name, "arguments": arguments}}),
        )["result"]
            .clone()
    };
    let result = ask("list_symbols", json!({"path": path, "query": "JNI"}));
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("'query'") && text.contains("filter"),
        "{text}"
    );
    assert_eq!(ask("list_symbols", json!([1]))["isError"], true);
    assert_eq!(ask("server_status", Value::Null)["isError"], false);
    for tool in tools(&host) {
        assert_eq!(tool["inputSchema"]["additionalProperties"], false, "{tool}");
        assert!(tool["title"].is_string(), "{tool}");
    }
}

#[test]
fn the_schemas_for_generators_are_closed() {
    fn objects(schema: &Value, closed: &mut usize) {
        match schema {
            Value::Object(map) => {
                if map.contains_key("properties") {
                    assert_eq!(schema["additionalProperties"], false, "{schema}");
                    *closed += 1;
                }
                map.values().for_each(|value| objects(value, closed));
            }
            Value::Array(items) => items.iter().for_each(|item| objects(item, closed)),
            _ => {}
        }
    }
    let strict = mcp::strict_tools();
    let mut closed = 0;
    for tool in strict.as_array().unwrap() {
        objects(&tool["outputSchema"], &mut closed);
    }
    assert!(closed > 100, "{closed}");
    let open = &tools(&Host::new())[0]["outputSchema"];
    assert!(open["additionalProperties"].is_null(), "{open}");
}
