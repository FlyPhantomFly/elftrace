//! What `tools/list` says about a tool besides its description: a title for
//! people, the values an argument may have, examples of arguments that are
//! easy to get wrong. Also refuses arguments a tool does not have.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde_json::{json, Value};

use super::tool_definitions;

const TITLES: &[(&str, &str)] = &[
    ("current_file", "Open file"),
    ("list_imports", "Files in the home folder"),
    ("elf_info", "Library overview"),
    ("list_symbols", "Symbols"),
    ("disassemble", "Disassemble"),
    ("decompile", "Decompile"),
    ("export_code", "Export decompiled code"),
    ("search_code", "Search all the code"),
    ("xrefs", "References to an address"),
    ("call_hierarchy", "Callers and callees"),
    ("trace_value", "Trace a value"),
    ("security_scan", "Protection scan"),
    ("entropy", "Entropy"),
    ("strings", "Strings"),
    ("deobf_scan", "Deobfuscation scan"),
    ("decode_string", "Decode string"),
    ("apk_rebuild", "Rebuild APK"),
    ("load_il2cpp_script", "Load Il2Cpp script"),
    ("find_clones", "Find clone functions"),
    ("string_heatmap", "String heatmap"),
    ("call_graph", "Call graph"),
    ("security_radar", "Security radar"),
    ("deobf_patch", "Patch deobfuscation findings"),
    ("cff_scan", "Find flattened functions"),
    ("cff_recover", "Recover flattened branches"),
    ("cff_deflatten", "Undo control flow flattening"),
    ("bcf_fold", "Fold bogus control flow"),
    ("deobf_emulate_decryptor", "Emulate decryptor"),
    ("deobf_stack_strings", "Stack strings"),
    ("patch_ideas", "Patch ideas"),
    ("patch_callers", "Patch callers"),
    ("validate_plugin", "Validate plugin"),
    ("add_plugin", "Add plugin"),
    ("discover_functions", "Find functions"),
    ("list_plugins", "Plugins"),
    ("run_plugin", "Run a plugin"),
    ("read_bytes", "Read bytes"),
    ("binary_facts", "Loader facts"),
    ("resolve_jni", "JNI function at an offset"),
    ("resolve_import", "Import behind an address"),
    ("function_info", "Function bounds"),
    ("find_pattern", "Find a byte pattern"),
    ("list_patches", "Unsaved patches"),
    ("list_signatures", "Signature libraries"),
    ("open_workspace", "Open a workspace"),
    ("close_workspace", "Close a workspace"),
    ("server_status", "Server status"),
    ("close_file", "Close a file"),
    ("rename_function", "Rename a function"),
    ("rename_variable", "Name or type a variable"),
    ("assemble", "Assemble (preview)"),
    ("patch", "Patch code"),
    ("undo", "Undo a patch"),
    ("save", "Save the patched library"),
    ("emulate_function", "Run a function"),
    ("path_to_offset", "Conditions to reach an address"),
    ("read_crash", "Read a crash report"),
    ("apk_list", "Files in an app"),
    ("apk_extract", "Extract a file from an app"),
    ("apk_info", "App overview"),
    ("apk_native_links", "Native methods and their libraries"),
    ("apk_resources", "App resources"),
    ("apk_components", "App components"),
    ("apk_icon", "App icon"),
    ("apk_batch", "Overview of many apps"),
    ("dex_classes", "Java classes"),
    ("dex_strings", "Java strings"),
    ("dex_disasm", "Disassemble a Java method"),
    ("dex_xrefs", "References in Java code"),
    ("dex_patch", "Change a Java method"),
    ("dex_patches", "Kept bytecode edits"),
    ("dex_undo", "Undo a bytecode edit"),
    ("triage_constant", "Does it return a constant?"),
    ("build_signatures", "Learn a signature library"),
    ("identify_functions", "Name known library functions"),
    ("diff_builds", "Compare two builds"),
    ("hbc_info", "Bundle overview"),
    ("hbc_functions", "Bundle functions"),
    ("hbc_strings", "Bundle strings"),
    ("hbc_disasm", "Disassemble a bundle function"),
    ("hbc_decompile", "Decompile a bundle function"),
    ("hbc_string_xrefs", "Uses of a bundle string"),
    ("hbc_function_calls", "Callers and closures"),
    ("hbc_patch_function", "Replace a bundle function"),
    ("hbc_patch_string", "Replace a bundle string"),
    ("hbc_save", "Save the patched bundle"),
];

/// Arguments with a fixed set of values.
const VALUES: &[(&str, &str, &[&str])] = &[
    (
        "patch",
        "kind",
        &[
            "nop",
            "true",
            "false",
            "void",
            "always",
            "never",
            "invert",
            "skip",
            "skip_true",
            "skip_false",
        ],
    ),
    ("export_code", "scope", &["named", "all", "callees"]),
    (
        "search_code",
        "kind",
        &["text", "instruction", "constant", "import"],
    ),
    ("search_code", "scope", &["named", "all"]),
    ("search_code", "engine", &["best", "in_house"]),
    ("export_code", "engine", &["best", "in_house"]),
    ("emulate_function", "jni", &["env", "vm"]),
    ("dex_xrefs", "kind", &["string", "method", "field", "type"]),
    (
        "dex_patch",
        "kind",
        &[
            "return",
            "constant",
            "branch",
            "body",
            "call",
            "add_method",
            "add_field",
            "add_class",
        ],
    ),
    (
        "decode_string",
        "mode",
        &["auto", "xor", "rc4", "base64", "hex"],
    ),
    ("deobf_emulate_decryptor", "mode", &["buffer", "stack"]),
    (
        "apk_components",
        "kind",
        &[
            "activity",
            "activity-alias",
            "service",
            "receiver",
            "provider",
        ],
    ),
];

/// Arguments for tools whose description alone leaves room for mistakes. They
/// name no `path`, which stands for the file open in the app.
const EXAMPLES: &[(&str, &[&str])] = &[
    ("list_symbols", &[r#"{"filter": "Java_", "limit": 50}"#]),
    (
        "trace_value",
        &[r#"{"address": "0x1c4b0", "target": "x0"}"#],
    ),
    (
        "find_pattern",
        &[r#"{"pattern": "f4 4f ?? a9 fd 7b", "section": ".text"}"#],
    ),
    (
        "patch",
        &[
            r#"{"address": "0x1c4b0", "kind": "true"}"#,
            r#"{"address": "0x1c4b0", "instruction": "mov w0, #0; ret"}"#,
        ],
    ),
    (
        "emulate_function",
        &[
            r#"{"address": "0x1c4b0", "args": [5, "0x10"]}"#,
            r#"{"symbol": "decrypt", "input_bytes": "8a 1f 02", "output_len": 3}"#,
            r#"{"symbol": "Java_com_example_App_check", "jni": "env", "string_args": [{"index": 2, "value": "key"}]}"#,
        ],
    ),
    (
        "export_code",
        &[r#"{"address": "0x1c4b0", "depth": 2, "output": "check.c"}"#],
    ),
    (
        "apk_extract",
        &[r#"{"entry": "lib/arm64-v8a/libfoo.so", "out": "libfoo.so"}"#],
    ),
    (
        "dex_disasm",
        &[
            r#"{"class": "com.example.Foo", "method": "isValid", "signature": "(Ljava/lang/String;)Z"}"#,
        ],
    ),
    (
        "dex_xrefs",
        &[
            r#"{"kind": "method", "target": "Cipher->getInstance"}"#,
            r#"{"kind": "string", "target": "https://"}"#,
        ],
    ),
    (
        "dex_patch",
        &[
            r#"{"path": "app.apk", "class": "com.example.Foo", "method": "isValid", "kind": "return", "value": "true", "dry_run": true}"#,
            r#"{"path": "app.apk", "class": "com.example.Foo", "method": "limit", "kind": "constant", "at": 4, "value": 100}"#,
        ],
    ),
    (
        "apk_rebuild",
        &[
            r#"{"path": "app.apk", "files": [{"entry": "lib/arm64-v8a/libfoo.so", "source": "libfoo_patched.so"}], "manifest": {"debuggable": true}}"#,
        ],
    ),
    (
        "identify_functions",
        &[r#"{"signatures": "flutter", "apply": true}"#],
    ),
    ("hbc_functions", &[r#"{"filter": "1:48213"}"#]),
    (
        "decode_string",
        &[r#"{"input": "33 2e 2e 2a", "mode": "xor", "hex": true}"#],
    ),
    (
        "deobf_emulate_decryptor",
        &[r#"{"address": "0x1c4b0", "input_hex": "8a 1f 02"}"#],
    ),
];

/// Adds the title, the values and the examples to a tool definition.
pub fn describe(tool: &mut Value) {
    let name = tool["name"].as_str().unwrap_or_default().to_string();
    if let Some((_, title)) = TITLES.iter().find(|(known, _)| *known == name) {
        tool["title"] = json!(title);
    }
    for (_, argument, values) in VALUES.iter().filter(|(known, _, _)| *known == name) {
        tool["inputSchema"]["properties"][*argument]["enum"] = json!(values);
    }
    if let Some((_, examples)) = EXAMPLES.iter().find(|(known, _)| *known == name) {
        let examples: Vec<Value> = examples
            .iter()
            .map(|text| serde_json::from_str(text).expect("a JSON example"))
            .collect();
        tool["inputSchema"]["examples"] = json!(examples);
    }
    tool["inputSchema"]["additionalProperties"] = json!(false);
}

/// An argument no tool reads used to be ignored: `query` instead of `filter`
/// returned everything, which reads like a search that matched everything.
pub fn check_arguments(tool: &str, args: &Value) -> Result<(), String> {
    static KNOWN: OnceLock<BTreeMap<String, Vec<String>>> = OnceLock::new();
    let known = KNOWN.get_or_init(|| {
        let tools = tool_definitions();
        let tools = tools.as_array().into_iter().flatten();
        tools
            .map(|tool| {
                let properties = tool["inputSchema"]["properties"].as_object();
                (
                    tool["name"].as_str().unwrap_or_default().to_string(),
                    properties
                        .into_iter()
                        .flat_map(|p| p.keys().cloned())
                        .collect(),
                )
            })
            .collect()
    });
    let args = match args {
        Value::Null => return Ok(()),
        Value::Object(args) => args,
        _ => return Err(format!("the arguments of {tool} must be a JSON object")),
    };
    let Some(takes) = known.get(tool) else {
        return Ok(());
    };
    let unknown: Vec<String> = args
        .keys()
        .filter(|name| !takes.contains(name))
        .map(|name| format!("'{name}'"))
        .collect();
    if unknown.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{tool} has no argument {}. It takes: {}",
        unknown.join(", "),
        if takes.is_empty() {
            "nothing".to_string()
        } else {
            takes.join(", ")
        }
    ))
}

/// The tool list for a code generator: the reply shapes are closed, so a
/// generated type has exactly the keys this version sends. `tools/list` leaves
/// them open, for clients that must survive an update.
pub fn strict_tools() -> Value {
    let mut tools = tool_definitions();
    for tool in tools.as_array_mut().into_iter().flatten() {
        if let Some(schema) = tool.get_mut("outputSchema") {
            crate::output_schema::close(schema);
        }
    }
    tools
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tool_has_a_title_of_its_own() {
        let titles: BTreeMap<&str, &str> = TITLES.iter().map(|(a, b)| (*b, *a)).collect();
        assert_eq!(titles.len(), super::super::TOOL_NAMES.len());
        for tool in super::super::TOOL_NAMES {
            assert!(TITLES.iter().any(|(name, _)| name == tool), "{tool}");
        }
    }

    #[test]
    fn values_and_examples_fit_the_schemas() {
        let tools = tool_definitions();
        let schema = |name: &str| {
            let tool = tools.as_array().unwrap().iter().find(|t| t["name"] == name);
            tool.unwrap_or_else(|| panic!("{name}"))["inputSchema"].clone()
        };
        for (tool, argument, _) in VALUES {
            let argument = &schema(tool)["properties"][argument];
            assert_eq!(argument["type"], "string", "{tool}");
            assert!(argument["description"].is_string(), "{tool}");
        }
        for (tool, examples) in EXAMPLES {
            let schema = schema(tool);
            for text in *examples {
                let example: Value = serde_json::from_str(text).unwrap();
                check_arguments(tool, &example).unwrap();
                for name in schema["required"].as_array().unwrap() {
                    assert!(example.get(name.as_str().unwrap()).is_some(), "{text}");
                }
                for (name, value) in example.as_object().unwrap() {
                    if let Some(values) = schema["properties"][name]["enum"].as_array() {
                        assert!(values.contains(value), "{text}");
                    }
                }
            }
        }
    }
}
