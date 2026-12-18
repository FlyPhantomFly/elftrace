//! Regression tests for the 3.0.0 fixes. Each test names the 2.0.0 behaviour
//! it guards against; the reconstruction's patches/README.md has the device
//! evidence for every one of them.
//!
//! The home folder is process global, so every test in this binary takes
//! `LOCK` and resets the home folder before it returns.

use elftrace::elf_parser::ElfContext;
use elftrace::mcp::{self, Host};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn call_tool(host: &Host, name: &str, arguments: Value) -> (String, bool) {
    let message = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    });
    let text = mcp::handle_message(host, &message.to_string()).expect("expected a response");
    let response: Value = serde_json::from_str(&text).expect("response must be valid JSON");
    let result = &response["result"];
    (
        result["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        result["isError"].as_bool().unwrap_or(true),
    )
}

fn fresh_home(tag: &str) -> String {
    let dir = std::env::temp_dir().join(format!("elftrace-v3-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create home folder");
    dir.to_string_lossy().into_owned()
}

/// 2.0.0 accepted any section whose name contained "text", "plt", "init" or
/// "fini", so patches went into .got.plt, .rela.plt and the constructor arrays.
#[test]
fn data_tables_are_not_executable() {
    let _guard = lock();
    let arm = ElfContext::open(&fixture("jni_sample.so")).expect("open jni_sample.so");
    assert!(
        arm.is_executable_address(0x10e4c),
        ".text must stay executable"
    );
    assert!(!arm.is_executable_address(0x21dd8), ".got.plt is data");
    assert!(!arm.is_executable_address(0x808), ".rela.plt is data");

    let x86 = ElfContext::open(&fixture("x86_sample.so")).expect("open x86_sample.so");
    assert!(!x86.is_executable_address(0x3e38), ".init_array is data");
    assert!(!x86.is_executable_address(0x3e40), ".fini_array is data");
}

/// The MCP `patch` tool goes through the same check.
#[test]
fn patch_refuses_the_got() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let dir = fresh_home("patch");
    let copy = format!("{dir}/jni_sample.so");
    std::fs::copy(fixture("jni_sample.so"), &copy).expect("copy fixture");
    let host = Host::new();
    let (text, is_error) = call_tool(
        &host,
        "patch",
        json!({"path": copy, "address": "0x21dd8", "kind": "nop"}),
    );
    assert!(is_error, "a patch into .got.plt must fail: {text}");
    assert!(text.contains("not in an executable segment"), "{text}");
    let _ = std::fs::remove_dir_all(dir);
}

/// The symbol table iterates in address order, so plugin results (and which
/// matches survive a per-rule cap) are the same in every process.
#[test]
fn symbols_iterate_in_address_order() {
    let _guard = lock();
    let ctx = ElfContext::open(&fixture("jni_sample.so")).expect("open jni_sample.so");
    let addresses: Vec<u64> = ctx.syms_map.keys().copied().collect();
    let mut sorted = addresses.clone();
    sorted.sort_unstable();
    assert_eq!(addresses, sorted);
}

/// 2.0.0 held one lock for every call, so a long call on one file blocked
/// every client. Now only requests on the same file wait.
#[test]
fn a_busy_file_does_not_block_other_requests() {
    let _guard = lock();
    mcp::set_home_dir(None);
    let host = std::sync::Arc::new(Host::new());
    let busy = fixture("jni_sample.so");
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let holder = {
        let host = std::sync::Arc::clone(&host);
        std::thread::spawn(move || {
            let _ctx = host.context(&busy).expect("open busy file");
            held_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(1500));
        })
    };
    held_rx.recv().unwrap();

    let started = Instant::now();
    let list = mcp::handle_message(
        &host,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).to_string(),
    )
    .expect("tools/list answer");
    assert!(list.contains("\"tools\""));
    let (info, is_error) = call_tool(
        &host,
        "elf_info",
        json!({"path": fixture("print_sample.so")}),
    );
    assert!(!is_error, "another file must be served: {info}");
    assert!(
        started.elapsed() < Duration::from_millis(1000),
        "requests on other files waited for the busy one ({:?})",
        started.elapsed()
    );
    holder.join().unwrap();
}

/// `apk_batch` refused the home folder itself while accepting its subfolders.
#[test]
fn the_home_folder_itself_is_inside_it() {
    let _guard = lock();
    let home = fresh_home("self");
    mcp::set_home_dir(Some(home.clone()));
    let host = Host::new();
    for directory in [".", home.as_str()] {
        let (text, _) = call_tool(&host, "apk_batch", json!({"directory": directory}));
        assert!(
            !text.contains("outside the MCP home folder"),
            "'{directory}' must be accepted: {text}"
        );
    }
    let (outside, is_error) = call_tool(&host, "apk_batch", json!({"directory": "/"}));
    assert!(
        is_error && outside.contains("outside the MCP home folder"),
        "{outside}"
    );
    mcp::set_home_dir(None);
    let _ = std::fs::remove_dir_all(home);
}

/// `identify_functions signatures=`, `run_plugin plugin=` and `list_plugins
/// dir=` read their path as given: from the process cwd, and from anywhere.
#[test]
fn side_paths_are_confined_to_the_home_folder() {
    let _guard = lock();
    let home = fresh_home("side");
    let lib = format!("{home}/lib.so");
    std::fs::copy(fixture("jni_sample.so"), &lib).expect("copy fixture");
    mcp::set_home_dir(Some(home.clone()));
    let host = Host::new();

    let (text, is_error) = call_tool(
        &host,
        "identify_functions",
        json!({"path": "lib.so", "signatures": "/etc/hostname"}),
    );
    assert!(
        is_error && text.contains("outside the MCP home folder"),
        "{text}"
    );

    // A bare name is looked for in the home folder, not in the cwd.
    let (text, is_error) = call_tool(
        &host,
        "identify_functions",
        json!({"path": "lib.so", "signatures": "missing.sig.json"}),
    );
    assert!(is_error && text.contains(&home), "{text}");

    let (text, is_error) = call_tool(
        &host,
        "run_plugin",
        json!({"path": "lib.so", "plugin": "/etc/hostname"}),
    );
    assert!(
        is_error && text.contains("outside the MCP home folder"),
        "{text}"
    );

    let (text, is_error) = call_tool(&host, "list_plugins", json!({"dir": "/etc"}));
    assert!(
        is_error && text.contains("outside the MCP home folder"),
        "{text}"
    );

    mcp::set_home_dir(None);
    let _ = std::fs::remove_dir_all(home);
}

/// The app registers its unpacked plugins; `list_plugins` and `run_plugin
/// <id>` found none on a phone in 2.0.0.
#[test]
fn registered_plugins_dir_is_used() {
    let _guard = lock();
    if std::env::var_os("ELFTRACE_PLUGINS_DIR").is_some() {
        return; // an explicit override wins, by design
    }
    let dir = fresh_home("plugins");
    std::fs::write(
        format!("{dir}/p.json"),
        json!({"id": "t-plugin", "name": "T", "version": "1", "description": "d", "rules": []})
            .to_string(),
    )
    .unwrap();
    mcp::set_plugins_dir(Some(dir.clone()));
    let host = Host::new();
    let (text, is_error) = call_tool(&host, "list_plugins", json!({}));
    mcp::set_plugins_dir(None);
    assert!(!is_error && text.contains("t-plugin"), "{text}");
    let _ = std::fs::remove_dir_all(dir);
}
