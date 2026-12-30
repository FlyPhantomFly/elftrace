//! The MCP home folder: the one tree the AI may read and write, with everything
//! outside it denied.
//!
//! These tests live in their own binary because the home folder is process
//! global: setting one here would deny the temp paths the protocol tests use,
//! and both files run in parallel threads.

use elftrace::mcp::{self, Host};
use serde_json::{json, Value};

/// The home folder is global state, so the tests in this file take turns.
static HOME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_home() -> std::sync::MutexGuard<'static, ()> {
    HOME_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn call_tool(host: &Host, name: &str, arguments: Value) -> (String, bool) {
    let message = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    });
    let text = mcp::handle_message(host, &message.to_string()).expect("expected a response");
    let response: Value = serde_json::from_str(&text).expect("response must be valid JSON");
    let result = &response["result"];
    let text = result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    (text, result["isError"].as_bool().unwrap_or(true))
}

/// A fresh home folder for one test, removed by the caller.
fn fresh_home(tag: &str) -> String {
    let dir = std::env::temp_dir().join(format!("elftrace-mcp-home-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create home folder");
    dir.to_string_lossy().into_owned()
}

#[test]
fn the_home_folder_is_the_only_reachable_tree() {
    let _guard = lock_home();
    let home = fresh_home("reach");
    mcp::set_home_dir(Some(home.clone()));
    let host = Host::new();

    // A relative path is taken below the home folder.
    let (relative, _) = call_tool(&host, "elf_info", json!({"path": "lib.so"}));
    assert!(
        relative.contains(&format!("{home}/lib.so")),
        "a relative path must resolve inside the home folder: {relative}"
    );

    // A path inside it gets as far as the file layer, which is what an
    // existing file would need; the refusal here is about the file, not the
    // folder.
    let (inside, _) = call_tool(&host, "elf_info", json!({"path": format!("{home}/lib.so")}));
    assert!(
        !inside.contains("outside the MCP home folder"),
        "a path inside the home folder must reach the file layer: {inside}"
    );

    // Anything else is denied, and the refusal names the folder and the way to
    // change it.
    for outside in [
        "/storage/emulated/0/DCIM/lib.so".to_string(),
        "/data/local/tmp/lib.so".to_string(),
        format!("{home}/../../../DCIM/lib.so"),
        format!("{home}/../lib.so"),
    ] {
        let (denied, is_error) = call_tool(&host, "elf_info", json!({"path": outside}));
        assert!(is_error, "'{outside}' must be denied: {denied}");
        assert!(
            denied.contains("outside the MCP home folder") && denied.contains(&home),
            "the denial must name the home folder: {denied}"
        );
        assert!(
            denied.contains("MCP server settings"),
            "the denial must name the way to change it: {denied}"
        );
    }

    // A folder argument follows the same rule.
    let (denied, is_error) = call_tool(
        &host,
        "apk_list",
        json!({"path": "/storage/emulated/0/DCIM/app.apk"}),
    );
    assert!(is_error, "an apk outside the home folder must be denied");
    assert!(
        denied.contains("outside the MCP home folder"),
        "unexpected refusal: {denied}"
    );

    mcp::set_home_dir(None);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn every_tool_that_takes_a_side_path_confines_it() {
    let _guard = lock_home();
    let home = fresh_home("side-paths");
    let lib = format!("{home}/lib.so");
    std::fs::copy(
        format!(
            "{}/tests/fixtures/emu_sample.so",
            env!("CARGO_MANIFEST_DIR")
        ),
        &lib,
    )
    .expect("copy fixture");
    let bundle = format!("{home}/app.hbc");
    std::fs::copy(
        format!(
            "{}/tests/fixtures/hermes/jsx_cycle_v96.hbc",
            env!("CARGO_MANIFEST_DIR")
        ),
        &bundle,
    )
    .expect("copy fixture");
    mcp::set_home_dir(Some(home.clone()));
    let host = Host::new();

    // build_signatures used the raw reference argument.
    let (text, is_error) = call_tool(
        &host,
        "build_signatures",
        json!({"reference": "/etc/hostname", "out": "host.sig.json"}),
    );
    assert!(
        is_error && text.contains("outside the MCP home folder"),
        "{text}"
    );

    for arguments in [
        json!({"path": "/etc/hostname"}),
        json!({"path": lib, "output": "/etc/elftrace.c"}),
        json!({"path": lib, "output": "../elftrace.c"}),
        json!({"path": bundle, "output": "/etc/elftrace.js", "source_map": true}),
    ] {
        let (text, is_error) = call_tool(&host, "export_code", arguments);
        assert!(
            is_error && text.contains("outside the MCP home folder"),
            "{text}"
        );
    }

    // The DEX and APK readers open the package themselves.
    for (tool, mut arguments) in [
        ("dex_classes", json!({})),
        ("dex_strings", json!({})),
        ("dex_disasm", json!({"class": "a.B", "method": "c"})),
        ("dex_xrefs", json!({"kind": "string", "target": "x"})),
        ("apk_info", json!({})),
        ("apk_native_links", json!({})),
        ("apk_resources", json!({})),
        ("apk_components", json!({})),
        ("apk_icon", json!({})),
    ] {
        arguments["path"] = json!("/etc/hostname");
        let (text, is_error) = call_tool(&host, tool, arguments);
        assert!(
            is_error && text.contains("outside the MCP home folder"),
            "{tool}: {text}"
        );
    }

    // emulate_function used to write output_out to the raw argument.
    let outside = format!(
        "{}/elftrace-outside-output-{}.bin",
        std::env::temp_dir().display(),
        std::process::id()
    );
    let _ = std::fs::remove_file(&outside);
    let ctx = elftrace::elf_parser::ElfContext::open(&lib).expect("fixture parses");
    let symbol = |name: &str| {
        ctx.syms_map
            .values()
            .find(|sym| sym.sym == name)
            .map(|sym| sym.value)
            .unwrap_or_else(|| panic!("fixture exports {name}"))
    };
    let function = symbol("emu_fill_scratch");
    let scratch = symbol("emu_scratch");
    let (text, is_error) = call_tool(
        &host,
        "emulate_function",
        json!({
            "path": "lib.so",
            "address": format!("0x{function:x}"),
            "output_from": {"address": format!("0x{scratch:x}"), "len": 6},
            "output_out": outside,
        }),
    );
    assert!(
        is_error && text.contains("outside the MCP home folder"),
        "{text}"
    );
    assert!(!std::path::Path::new(&outside).exists());

    mcp::set_home_dir(None);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn diff_builds_confines_both_paths() {
    let _guard = lock_home();
    let home = fresh_home("diff-paths");
    mcp::set_home_dir(Some(home.clone()));
    let host = Host::new();

    let (text, is_error) = call_tool(
        &host,
        "diff_builds",
        json!({"old": "/etc/hostname", "new": "lib.so"}),
    );
    assert!(
        is_error && text.contains("outside the MCP home folder"),
        "{text}"
    );

    mcp::set_home_dir(None);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn write_tools_refuse_to_overwrite_the_input_file() {
    let _guard = lock_home();
    let home = fresh_home("overwrite");
    mcp::set_home_dir(Some(home.clone()));
    let host = Host::new();
    let fixtures = format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"));

    // apk_extract used write_output without comparing the input.
    let apk = format!("{home}/app.apk");
    std::fs::copy(format!("{fixtures}/sample.apk"), &apk).expect("copy apk");
    let original = std::fs::read(&apk).expect("apk bytes");
    let (text, is_error) = call_tool(
        &host,
        "apk_extract",
        json!({"path": "app.apk", "entry": "classes.dex", "out": "app.apk"}),
    );
    assert!(
        is_error && text.contains("overwrite the input file"),
        "{text}"
    );
    assert_eq!(std::fs::read(&apk).expect("apk bytes"), original);

    // build_signatures with out == reference would replace the library with JSON.
    let lib = format!("{home}/lib.so");
    std::fs::copy(format!("{fixtures}/emu_sample.so"), &lib).expect("copy lib");
    let before = std::fs::read(&lib).expect("lib bytes");
    let (text, is_error) = call_tool(
        &host,
        "build_signatures",
        json!({"reference": "lib.so", "out": "lib.so"}),
    );
    assert!(
        is_error && text.contains("overwrite the input file"),
        "{text}"
    );
    assert_eq!(std::fs::read(&lib).expect("lib bytes"), before);

    // emulate_function(output_out) would overwrite the image with read-back data.
    let ctx = elftrace::elf_parser::ElfContext::open(&lib).expect("fixture parses");
    let symbol = |name: &str| {
        ctx.syms_map
            .values()
            .find(|sym| sym.sym == name)
            .map(|sym| sym.value)
            .unwrap_or_else(|| panic!("fixture exports {name}"))
    };
    let function = symbol("emu_fill_scratch");
    let scratch = symbol("emu_scratch");
    let (text, is_error) = call_tool(
        &host,
        "emulate_function",
        json!({
            "path": "lib.so",
            "address": format!("0x{function:x}"),
            "output_from": {"address": format!("0x{scratch:x}"), "len": 6},
            "output_out": "lib.so",
        }),
    );
    assert!(
        is_error && text.contains("overwrite the input file"),
        "{text}"
    );
    assert_eq!(std::fs::read(&lib).expect("lib bytes"), before);

    mcp::set_home_dir(None);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn list_imports_lists_the_home_folder_newest_first() {
    let _guard = lock_home();
    let home = fresh_home("list");
    let old = std::fs::File::create(format!("{home}/home_old.so")).expect("old file");
    old.set_times(
        std::fs::FileTimes::new().set_modified(
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000),
        ),
    )
    .ok();
    drop(old);
    std::fs::write(format!("{home}/home_new.so"), b"new").expect("new file");
    std::fs::create_dir_all(format!("{home}/subdir.so")).expect("subdir");
    mcp::set_home_dir(Some(home.clone()));
    let host = Host::new();

    let (listing, is_error) = call_tool(&host, "list_imports", json!({}));
    assert!(!is_error, "list_imports failed: {listing}");
    let listing: Value = serde_json::from_str(&listing).expect("list_imports JSON");
    assert_eq!(listing["dir"].as_str(), Some(home.as_str()));
    let names: Vec<&str> = listing["files"]
        .as_array()
        .expect("files array")
        .iter()
        .filter_map(|file| file["name"].as_str())
        .collect();
    assert_eq!(
        names,
        vec!["home_new.so", "home_old.so"],
        "newest file first, directories skipped"
    );

    mcp::set_home_dir(None);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn save_writes_into_the_home_folder_and_never_outside_it() {
    let _guard = lock_home();
    let elf = std::env::current_exe().expect("test binary path");
    let path = elf.to_string_lossy().into_owned();
    let home = fresh_home("save");
    mcp::set_home_dir(Some(home.clone()));
    // The file the user opened may live outside the home folder (a SAF pick is
    // cached in app storage); it stays usable as the current file.
    mcp::set_current_file(Some(path.clone()));
    let host = Host::new();

    let (saved, is_error) = call_tool(
        &host,
        "save",
        json!({"path": path, "output": "libx_patched.so"}),
    );
    assert!(!is_error, "save refused: {saved}");
    let saved: Value = serde_json::from_str(&saved).expect("save JSON");
    assert_eq!(
        saved["output"].as_str(),
        Some(format!("{home}/libx_patched.so").as_str())
    );
    assert_eq!(saved["where"].as_str(), Some(home.as_str()));
    assert_eq!(
        std::fs::read(format!("{home}/libx_patched.so")).expect("written file"),
        std::fs::read(&elf).expect("source"),
        "saved copy differs"
    );

    // Without an output name the file is `<stem>_patched.<ext>` in the home
    // folder.
    let (saved, is_error) = call_tool(&host, "save", json!({"path": path}));
    assert!(!is_error, "save without output refused: {saved}");
    let saved: Value = serde_json::from_str(&saved).expect("save JSON");
    let name = saved["name"].as_str().expect("name").to_string();
    assert!(name.ends_with("_patched"), "default name: {name}");
    assert_eq!(
        saved["output"].as_str(),
        Some(format!("{home}/{name}").as_str())
    );

    // A full path inside the home folder is honored as written.
    let nested = format!("{home}/libx_nested.so");
    let (saved, is_error) = call_tool(&host, "save", json!({"path": path, "output": nested}));
    assert!(!is_error, "save inside the home folder refused: {saved}");
    assert!(
        std::path::Path::new(&nested).exists(),
        "the nested path must be written"
    );

    // The input name, escapes and anything outside the home folder are refused
    // before anything is written.
    let input_name = std::path::Path::new(&path)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let outside = std::env::temp_dir().join("elftrace-outside.so");
    let _ = std::fs::remove_file(&outside);
    for output in [
        input_name,
        "../x.so".to_string(),
        "/storage/emulated/0/Download/x.so".to_string(),
        outside.to_string_lossy().into_owned(),
    ] {
        let (refused, is_error) = call_tool(&host, "save", json!({"path": path, "output": output}));
        assert!(is_error, "'{output}' must be refused: {refused}");
    }
    assert!(
        !outside.exists(),
        "nothing may be written outside the home folder"
    );

    // A symlinked directory inside the home folder cannot carry a write out.
    let outside_dir =
        std::env::temp_dir().join(format!("elftrace-outside-dir-{}", std::process::id()));
    std::fs::create_dir_all(&outside_dir).expect("outside dir");
    std::os::unix::fs::symlink(&outside_dir, format!("{home}/link")).expect("symlink");
    let (refused, is_error) = call_tool(
        &host,
        "save",
        json!({"path": path, "output": format!("{home}/link/escape.so")}),
    );
    assert!(
        is_error,
        "a symlinked directory must not carry a write out: {refused}"
    );
    assert!(
        !outside_dir.join("escape.so").exists(),
        "nothing may be written through a symlink"
    );
    let _ = std::fs::remove_dir_all(&outside_dir);

    mcp::set_home_dir(None);
    mcp::set_current_file(None);
    let _ = std::fs::remove_dir_all(&home);
}

/// A symlink inside the home folder that points outside it cannot carry a
/// write out through folders that do not exist yet. The check used to look
/// only at the direct parent, which did not exist, and `create_dir_all` then
/// followed the link.
#[test]
fn a_symlink_cannot_carry_a_write_out_through_new_folders() {
    let _guard = lock_home();
    let home = fresh_home("symlink");
    let outside = fresh_home("symlink-outside");
    std::os::unix::fs::symlink(&outside, format!("{home}/link")).expect("symlink");
    mcp::set_home_dir(Some(home.clone()));

    let fixture = format!(
        "{}/tests/fixtures/emu_sample.so",
        env!("CARGO_MANIFEST_DIR")
    );
    let ctx = elftrace::elf_parser::ElfContext::open(&fixture).expect("fixture parses");
    let symbol = |name: &str| {
        ctx.syms_map
            .values()
            .find(|sym| sym.sym == name)
            .map(|sym| sym.value)
            .unwrap_or_else(|| panic!("fixture exports {name}"))
    };
    // The open file is reachable wherever it lives, so the read side passes
    // and only the write is judged.
    mcp::set_current_file(Some(fixture.clone()));
    let host = Host::new();
    let (text, is_error) = call_tool(
        &host,
        "emulate_function",
        json!({
            "address": format!("0x{:x}", symbol("emu_fill_scratch")),
            "output_from": {"address": format!("0x{:x}", symbol("emu_scratch")), "len": 6},
            "output_out": "link/new/deeper/out.bin",
        }),
    );
    mcp::set_current_file(None);
    mcp::set_home_dir(None);
    assert!(
        is_error,
        "the write through the symlink was accepted: {text}"
    );
    assert!(text.contains("outside the MCP home folder"), "{text}");
    assert!(
        !std::path::Path::new(&format!("{outside}/new")).exists(),
        "a folder was created outside the home folder"
    );
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&outside);
}

/// `~` expands like the home-folder setting does (`$HOME` on a desktop build)
/// instead of naming a literal `~` folder inside the home folder.
#[test]
fn a_tilde_path_expands_before_it_is_confined() {
    let _guard = lock_home();
    let home = fresh_home("tilde");
    mcp::set_home_dir(Some(home.clone()));
    let saved_home = std::env::var_os("HOME");
    std::env::set_var("HOME", &home);
    let host = Host::new();

    let (inside, _) = call_tool(&host, "elf_info", json!({"path": "~/lib.so"}));
    // Outside the home folder: denied, and not turned into `<home>/~/...`.
    std::env::set_var("HOME", "/data/local");
    let (outside, outside_error) = call_tool(&host, "elf_info", json!({"path": "~/lib.so"}));

    match saved_home {
        Some(value) => std::env::set_var("HOME", value),
        None => std::env::remove_var("HOME"),
    }
    mcp::set_home_dir(None);
    let _ = std::fs::remove_dir_all(&home);

    assert!(
        inside.contains(&format!("{home}/lib.so")) && !inside.contains("/~/"),
        "'~/lib.so' must expand to the home folder: {inside}"
    );
    assert!(outside_error, "{outside}");
    assert!(outside.contains("outside the MCP home folder"), "{outside}");
}

#[test]
fn the_analysis_patch_and_plugin_tools_confine_their_paths() {
    let _guard = lock_home();
    let home = fresh_home("new-tools");
    let fixtures = format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"));
    std::fs::copy(
        format!("{fixtures}/emu_sample.so"),
        format!("{home}/lib.so"),
    )
    .unwrap();
    std::fs::copy(format!("{fixtures}/sample.apk"), format!("{home}/app.apk")).unwrap();
    std::fs::write(format!("{home}/new.bin"), b"new").unwrap();
    mcp::set_home_dir(Some(home.clone()));
    let host = Host::new();
    let refused = |tool: &str, arguments: Value| {
        let (text, is_error) = call_tool(&host, tool, arguments.clone());
        assert!(
            is_error && text.contains("outside the MCP home folder"),
            "{tool} {arguments}: {text}"
        );
    };

    let outside = format!("{fixtures}/emu_sample.so");
    for (tool, mut arguments) in [
        ("deobf_scan", json!({})),
        ("deobf_patch", json!({})),
        ("deobf_stack_strings", json!({})),
        ("deobf_emulate_decryptor", json!({"address": "0x1000"})),
        ("find_clones", json!({})),
        ("string_heatmap", json!({})),
        ("call_graph", json!({})),
        ("security_radar", json!({})),
        ("patch_ideas", json!({"address": "0x1000"})),
        ("patch_callers", json!({"address": "0x1000"})),
        ("load_il2cpp_script", json!({"script": "new.bin"})),
        (
            "apk_rebuild",
            json!({"entry": "classes.dex", "source": "new.bin"}),
        ),
        (
            "dex_patch",
            json!({"class": "A", "method": "a", "kind": "return"}),
        ),
        ("dex_patches", json!({})),
        ("dex_undo", json!({})),
        ("cff_scan", json!({})),
        ("cff_recover", json!({"address": "0x1000"})),
        ("cff_deflatten", json!({"address": "0x1000"})),
        ("cff_deflatten", json!({"address": "0x1000", "apply": true})),
    ] {
        arguments["path"] = json!(outside);
        refused(tool, arguments);
    }

    // The second path arguments.
    refused(
        "load_il2cpp_script",
        json!({"path": "lib.so", "script": "/etc/hostname"}),
    );
    refused(
        "apk_rebuild",
        json!({"path": "app.apk", "entry": "classes.dex", "source": "/etc/hostname"}),
    );
    refused(
        "apk_rebuild",
        json!({"path": "app.apk", "files": [
            {"entry": "resources.arsc", "source": "new.bin"},
            {"entry": "classes.dex", "source": "/etc/hostname"}]}),
    );
    let escaped = format!(
        "{}/elftrace-outside-{}.apk",
        std::env::temp_dir().display(),
        std::process::id()
    );
    let _ = std::fs::remove_file(&escaped);
    refused(
        "apk_rebuild",
        json!({"path": "app.apk", "entry": "classes.dex", "source": "new.bin", "out": escaped}),
    );
    assert!(!std::path::Path::new(&escaped).exists());

    // A plugin file, and the file a plugin is test-run against.
    let plugin = r#"{"id": "x", "name": "x",
        "rules": [{"name": "r", "type": "string", "pattern": "a"}]}"#;
    refused("validate_plugin", json!({"plugin": "/etc/hostname"}));
    refused(
        "validate_plugin",
        json!({"plugin": plugin, "path": outside}),
    );
    refused("add_plugin", json!({"plugin": "/etc/hostname"}));

    // An APK is never rebuilt over itself.
    let before = std::fs::read(format!("{home}/app.apk")).unwrap();
    let (text, is_error) = call_tool(
        &host,
        "apk_rebuild",
        json!({"path": "app.apk", "entry": "classes.dex", "source": "new.bin", "out": "app.apk"}),
    );
    assert!(
        is_error && text.contains("overwrite the input file"),
        "{text}"
    );
    assert_eq!(std::fs::read(format!("{home}/app.apk")).unwrap(), before);

    // A `plugins` link cannot carry an installed plugin out of the folder.
    let elsewhere = fresh_home("plugin-target");
    std::os::unix::fs::symlink(&elsewhere, format!("{home}/plugins")).unwrap();
    refused("add_plugin", json!({"plugin": plugin}));
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);

    mcp::set_home_dir(None);
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&elsewhere);
}

#[test]
fn an_installed_plugin_is_replaced_only_when_asked() {
    let _guard = lock_home();
    let home = fresh_home("plugin-replace");
    mcp::set_home_dir(Some(home.clone()));
    let host = Host::new();
    let manifest = |version: &str| {
        format!(
            r#"{{"id": "mine", "name": "Mine", "version": "{version}",
                "rules": [{{"name": "r", "type": "string", "pattern": "a"}}]}}"#
        )
    };
    let add = |arguments: Value| call_tool(&host, "add_plugin", arguments);

    let (text, is_error) = add(json!({"plugin": manifest("1")}));
    assert!(!is_error && text.contains(r#""replaced":false"#), "{text}");
    let installed = format!("{home}/plugins/mine.json");
    let (text, is_error) = add(json!({"plugin": manifest("2")}));
    assert!(is_error && text.contains("replace=true"), "{text}");
    assert!(std::fs::read_to_string(&installed)
        .unwrap()
        .contains(r#""version": "1""#));

    // The file that holds the id keeps it, whatever it is called.
    std::fs::rename(&installed, format!("{home}/plugins/renamed.json")).unwrap();
    let (text, is_error) = add(json!({"plugin": manifest("2"), "replace": true}));
    assert!(!is_error && text.contains("renamed.json"), "{text}");
    assert_eq!(
        std::fs::read_dir(format!("{home}/plugins"))
            .unwrap()
            .count(),
        1
    );

    // A manifest that would not work is not installed.
    let (text, is_error) = add(json!({"plugin":
        r#"{"id": "bad", "name": "Bad", "rules": [{"name": "r", "type": "byte_pattern", "pattern": "zz"}]}"#}));
    assert!(is_error && text.contains("Rule 'r'"), "{text}");
    assert!(!std::path::Path::new(&format!("{home}/plugins/bad.json")).exists());

    mcp::set_home_dir(None);
    let _ = std::fs::remove_dir_all(&home);
}
