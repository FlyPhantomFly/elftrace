//! What the server offers besides tools: resources a client can attach to a
//! conversation, and prompts, which are recipes for common jobs.
//!
//! A resource is only ever looked up by a name this module made. No URI turns
//! into a path, so nothing here can leave the home folder.

use serde_json::{json, Value};

use super::{
    manifest_files, patch_rows, plugin_sources, rpc_error, tool_current_file, Host, RpcError,
    INVALID_PARAMS,
};

const JSON: &str = "application/json";
const CURRENT: &str = "elftrace://current";
const PATCHES: &str = "elftrace://patches";
const PLUGIN: &str = "elftrace://plugins/";

pub fn list_resources() -> Value {
    let mut resources = vec![
        json!({
            "uri": CURRENT, "name": "current-file", "title": "Open file", "mimeType": JSON,
            "description": "The file open in the app: name, path and kind (elf or hermes).",
        }),
        json!({
            "uri": PATCHES, "name": "patches", "title": "Unsaved patches", "mimeType": JSON,
            "description": "The files this session has open and what is patched in each, \
                            the newest first. Nothing is written until save, hbc_save or \
                            apk_rebuild.",
        }),
    ];
    for (id, text) in plugins() {
        let manifest: Value = serde_json::from_str(&text).unwrap_or_default();
        resources.push(json!({
            "uri": format!("{PLUGIN}{}", encode(&id)),
            "name": format!("plugin-{id}"),
            "title": manifest["name"].as_str().unwrap_or(&id),
            "description": manifest["description"].as_str().unwrap_or("Plugin manifest"),
            "mimeType": JSON,
            "size": text.len(),
        }));
    }
    json!({ "resources": resources })
}

pub fn list_templates() -> Value {
    json!({"resourceTemplates": [
        {
            "uriTemplate": format!("{PATCHES}{{?workspace}}"), "name": "workspace-patches",
            "title": "Unsaved patches of a workspace", "mimeType": JSON,
            "description": "The same as elftrace://patches for a handle from open_workspace.",
        },
        {
            "uriTemplate": format!("{PLUGIN}{{id}}"), "name": "plugin",
            "title": "Plugin manifest", "mimeType": JSON,
            "description": "The rules and script of a plugin, by its id from list_plugins.",
        },
    ]})
}

/// `missing` is the error code for a resource that does not exist: it changed
/// between protocol revisions.
pub fn read_resource(host: &Host, params: &Value, missing: i64) -> Result<Value, RpcError> {
    let uri = params
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| rpc_error(INVALID_PARAMS, "resources/read requires a 'uri'"))?;
    let text = contents(host, uri).ok_or_else(|| RpcError {
        data: Some(json!({ "uri": uri })),
        ..rpc_error(missing, format!("Resource not found: {uri}"))
    })?;
    Ok(json!({"contents": [{"uri": uri, "mimeType": JSON, "text": text}]}))
}

fn contents(host: &Host, uri: &str) -> Option<String> {
    if uri == CURRENT {
        return tool_current_file(host, &Value::Null).ok();
    }
    if uri == PATCHES {
        return Some(patches(host));
    }
    if let Some(handle) = uri
        .strip_prefix(PATCHES)
        .and_then(|rest| rest.strip_prefix("?workspace="))
    {
        let workspace = host.sessions().ok()?.workspace(&decode(handle)?)?;
        return Some(patches(&workspace));
    }
    let id = decode(uri.strip_prefix(PLUGIN)?)?;
    plugins()
        .into_iter()
        .find(|(known, _)| *known == id)
        .map(|(_, text)| text)
}

/// Every readable plugin as `(id, manifest text)`; of two with one id, the
/// first, which is the one `run_plugin` picks.
fn plugins() -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for (dir, _) in plugin_sources(&Value::Null).unwrap_or_default() {
        for path in manifest_files(&dir).unwrap_or_default() {
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(manifest) = serde_json::from_str::<crate::plugins::PluginManifest>(&text) else {
                continue;
            };
            if !found.iter().any(|(id, _)| *id == manifest.id) {
                found.push((manifest.id, text));
            }
        }
    }
    found
}

/// A file some call is using is named without its patches: reading a resource
/// must not wait minutes for a decompiler.
fn patches(host: &Host) -> String {
    let mut files = Vec::new();
    for slot in host.files.snapshot() {
        let row = match slot.value.try_lock() {
            Some(ctx) => json!({"kind": "elf", "path": slot.key, "busy": false,
                                "count": ctx.undo_entries().len(), "patches": patch_rows(&ctx)}),
            None => json!({"kind": "elf", "path": slot.key, "busy": true}),
        };
        files.push(row);
    }
    for slot in host.bundles.snapshot() {
        let row = match slot.value.try_lock() {
            Some(bundle) => json!({"kind": "hermes", "path": slot.key, "busy": false,
                                   "count": bundle.summary().patches}),
            None => json!({"kind": "hermes", "path": slot.key, "busy": true}),
        };
        files.push(row);
    }
    for slot in host.dexes.snapshot() {
        let row = match slot.value.try_lock() {
            Some(kept) => json!({"kind": "dex", "path": slot.key, "busy": false,
                                 "count": kept.len(), "patches": kept.rows()}),
            None => json!({"kind": "dex", "path": slot.key, "busy": true}),
        };
        files.push(row);
    }
    json!({ "files": files }).to_string()
}

/// Percent-encodes all but the characters a URI never needs encoded.
fn encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

fn decode(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        rest = tail;
        if first != b'%' {
            bytes.push(first);
            continue;
        }
        let digits = std::str::from_utf8(tail.get(..2)?).ok()?;
        if !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
            return None;
        }
        bytes.push(u8::from_str_radix(digits, 16).ok()?);
        rest = &tail[2..];
    }
    String::from_utf8(bytes).ok()
}

struct Argument {
    name: &'static str,
    description: &'static str,
    required: bool,
}

struct Prompt {
    name: &'static str,
    title: &'static str,
    description: &'static str,
    arguments: &'static [Argument],
    /// `{name}` is replaced by the argument. Tool names are in backticks, and
    /// a test checks that they exist.
    text: &'static str,
}

const fn required(name: &'static str, description: &'static str) -> Argument {
    Argument {
        name,
        description,
        required: true,
    }
}

const PROMPTS: &[Prompt] = &[
    Prompt {
        name: "triage_app",
        title: "Triage an app",
        description: "What an APK is, what it asks for, and where its interesting code is.",
        arguments: &[required("path", "The .apk, .apks, .xapk or .apkm file")],
        text: "Triage the Android app at {path}.\n\n\
1. `apk_info`: package, version, permissions, exported components, signing and anomalies.\n\
2. `apk_native_links`: which Java methods are native, and which library has each.\n\
3. `dex_strings` and `dex_xrefs` for URLs, keys and the code that uses them; read that code \
with `dex_disasm`.\n\
4. Take the libraries that look like the app's own, not a framework's, out with `apk_extract`, \
then `elf_info` and `security_scan` on each.\n\n\
Report: what the app is, what it can do that a user may not expect, how it is protected, and \
the three places most worth reading next, each with its address or method. Say which findings \
you read in the code and which you infer from a name.",
    },
    Prompt {
        name: "triage_library",
        title: "Triage a native library",
        description: "What a .so does, what it exposes to Java, and what to read first.",
        arguments: &[required("path", "The .so file")],
        text: "Triage the native library at {path}.\n\n\
1. `elf_info` and `security_scan`: architecture, protections, sections that look packed.\n\
2. `identify_functions` lists the functions that come from known libraries; set those aside, \
the rest is the app's own code.\n\
3. `list_symbols` filtered by Java_ for the methods Java calls, and unfiltered for the imports. \
Without Java_ symbols, `decompile` JNI_OnLoad: it registers the methods.\n\
4. `strings`, then `xrefs` on the telling ones.\n\
5. `decompile` the two or three functions that matter most.\n\n\
Report: its purpose, its entry points with addresses, any checks for root, debuggers or \
tampering, and what to read next.",
    },
    Prompt {
        name: "triage_bundle",
        title: "Triage a React Native bundle",
        description: "What the JavaScript of a Hermes bundle does and which servers it calls.",
        arguments: &[required("path", "The .hbc or index.android.bundle file")],
        text: "Triage the Hermes bundle at {path}.\n\n\
1. `hbc_info`: bytecode version and size.\n\
2. `hbc_strings` with filters such as http, token, key and secret.\n\
3. `hbc_string_xrefs` on each telling string, then `hbc_decompile` on the functions that use \
it.\n\
4. `hbc_function_calls` to follow a function to its callers.\n\n\
Report: the servers and endpoints, how requests are authorised, values that should not be in a \
client, and the function ids to read next.",
    },
    Prompt {
        name: "explain_function",
        title: "Explain a function",
        description: "What one native function does, checked by running it when that is possible.",
        arguments: &[
            required("path", "The .so file"),
            required("address", "The function's address, such as 0x1234"),
        ],
        text: "Explain the function at {address} in {path}.\n\n\
1. `function_info`, then `decompile`. Compare anything surprising with `disassemble`.\n\
2. `call_hierarchy` for who calls it and what it calls; `decompile` a callee when the answer \
depends on it.\n\
3. If it computes a value from its arguments, run it with `emulate_function` on two or three \
inputs and compare the results with your reading.\n\n\
Say what it takes, returns and changes, in plain words first and as pseudocode after. Suggest \
a name. Mark what you did not verify.",
    },
    Prompt {
        name: "compare_builds",
        title: "Compare two builds",
        description: "What changed between two versions of a library or a bundle.",
        arguments: &[
            required("old", "The older .so or bundle"),
            required("new", "The newer one, of the same kind"),
        ],
        text: "Compare {old} (older) with {new} (newer).\n\n\
Start with `diff_builds`. Read the changed and added functions, the largest first, with \
`decompile`, or `hbc_decompile` for a bundle, in both builds.\n\n\
Report the changes in behaviour, not in code: fixed bugs, new checks, new endpoints, removed \
features. Leave out what only moved or was compiled differently, and say how many functions \
you did not read.",
    },
];

pub fn list_prompts() -> Value {
    let prompts: Vec<Value> = PROMPTS
        .iter()
        .map(|prompt| {
            let arguments: Vec<Value> = prompt
                .arguments
                .iter()
                .map(|argument| {
                    json!({"name": argument.name, "description": argument.description,
                           "required": argument.required})
                })
                .collect();
            json!({"name": prompt.name, "title": prompt.title,
                   "description": prompt.description, "arguments": arguments})
        })
        .collect();
    json!({ "prompts": prompts })
}

pub fn get_prompt(params: &Value) -> Result<Value, RpcError> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| rpc_error(INVALID_PARAMS, "prompts/get requires a prompt 'name'"))?;
    let prompt = PROMPTS
        .iter()
        .find(|prompt| prompt.name == name)
        .ok_or_else(|| rpc_error(INVALID_PARAMS, format!("unknown prompt: {name}")))?;
    let mut values = Vec::new();
    for argument in prompt.arguments {
        let value = params
            .get("arguments")
            .and_then(|given| given.get(argument.name))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                rpc_error(
                    INVALID_PARAMS,
                    format!("the prompt {name} needs '{}' (a string)", argument.name),
                )
            })?;
        values.push((argument.name, value));
    }
    Ok(json!({
        "description": prompt.description,
        "messages": [{"role": "user", "content": {"type": "text", "text": fill(prompt.text, &values)}}],
    }))
}

/// Replaces each `{name}` once over, so a value that contains one stays as it is.
fn fill(text: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        rest = &rest[open..];
        let known = values.iter().find(|(name, _)| {
            rest[1..].starts_with(name) && rest[1 + name.len()..].starts_with('}')
        });
        match known {
            Some((name, value)) => {
                out.push_str(value);
                rest = &rest[name.len() + 2..];
            }
            None => {
                out.push('{');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompts_name_only_tools_that_exist() {
        for prompt in PROMPTS {
            let names: Vec<&str> = prompt.text.split('`').skip(1).step_by(2).collect();
            assert!(!names.is_empty(), "{}", prompt.name);
            for name in names {
                assert!(super::super::is_known_tool(name), "{}: {name}", prompt.name);
            }
            for argument in prompt.arguments {
                let placeholder = format!("{{{}}}", argument.name);
                assert!(prompt.text.contains(&placeholder), "{placeholder}");
            }
        }
    }

    #[test]
    fn a_value_is_not_expanded_again() {
        let values = [("old", "{new}"), ("new", "b")];
        assert_eq!(fill("{old} {new} {other} {", &values), "{new} b {other} {");
    }

    #[test]
    fn plugin_ids_survive_the_uri() {
        for id in ["root-check", "a b/ü%", "../x"] {
            assert_eq!(decode(&encode(id)).as_deref(), Some(id));
        }
        assert_eq!(encode("../x"), "..%2Fx");
        for broken in ["%", "%2", "%zz", "%+1", "%ff"] {
            assert_eq!(decode(broken), None, "{broken}");
        }
    }
}
