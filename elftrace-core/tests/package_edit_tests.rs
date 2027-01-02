//! `dex_patch`, `dex_patches`, `dex_undo` and what `apk_rebuild` writes with
//! them, on an app put together from the fixtures.

mod common;

use common::{fixture, zip};
use elftrace::apk;
use elftrace::dex::{integrity, Dex};
use elftrace::mcp::{self, Host, SessionManager};
use serde_json::{json, Value};

fn reply(host: &Host, name: &str, arguments: Value) -> (bool, String) {
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments}});
    let reply = mcp::handle_message(host, &request.to_string()).expect("a response");
    let reply: Value = serde_json::from_str(&reply).unwrap();
    let text = reply["result"]["content"][0]["text"].as_str().unwrap();
    (reply["result"]["isError"] == true, text.to_string())
}

fn call(host: &Host, name: &str, arguments: Value) -> Value {
    let (failed, text) = reply(host, name, arguments);
    assert!(!failed, "{name}: {text}");
    serde_json::from_str(&text).unwrap()
}

fn refusal(host: &Host, name: &str, arguments: Value) -> String {
    let (failed, text) = reply(host, name, arguments.clone());
    assert!(failed, "{name} {arguments}: {text}");
    text
}

fn scratch(name: &str) -> String {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("package_edits");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name).to_string_lossy().into_owned()
}

fn member(apk: &[u8], name: &str) -> Vec<u8> {
    let package = apk::open("a.apk", apk).unwrap();
    let entry = package.entries.iter().find(|e| e.name == name);
    apk::extract(apk, entry.unwrap_or_else(|| panic!("no {name}"))).unwrap()
}

fn gate() -> Vec<u8> {
    std::fs::read(fixture("dexpatch/gate.dex")).unwrap()
}

fn app() -> Vec<u8> {
    let sample = std::fs::read(fixture("sample.apk")).unwrap();
    zip(&[
        (
            "AndroidManifest.xml",
            &member(&sample, "AndroidManifest.xml"),
            8,
        ),
        ("resources.arsc", &member(&sample, "resources.arsc"), 0),
        ("classes.dex", &gate(), 8),
        ("lib/arm64-v8a/libone.so", &[7; 64], 0),
        ("META-INF/CERT.SF", b"signature", 8),
    ])
}

fn write(name: &str, bytes: &[u8]) -> String {
    let path = scratch(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

/// The first instruction of a method in a DEX image.
fn first(dex: &[u8], method: &str) -> String {
    let dex = Dex::parse(dex).unwrap();
    let (_, methods) = dex.outline(0).unwrap();
    let row = methods.iter().find(|m| m.name == method).unwrap();
    let code = dex.disassemble(row.code_offset).unwrap();
    format!(
        "{} {}",
        code.instructions[0].mnemonic, code.instructions[0].operands
    )
}

fn licensed(path: &str) -> Value {
    json!({"path": path, "class": "Gate", "method": "licensed", "kind": "return", "value": true})
}

#[test]
fn an_edit_is_kept_shown_and_taken_back() {
    let host = Host::new();
    let path = write("kept.apk", &app());
    let mut dry = licensed(&path);
    dry["dry_run"] = json!(true);
    let shown = call(&host, "dex_patch", dry);
    assert_eq!(shown["edits"], 0);
    assert_eq!(shown["after"][0], "0000  const/4 v0, 1");
    assert_eq!(
        call(&host, "dex_patches", json!({"path": path}))["count"],
        0
    );

    let kept = call(&host, "dex_patch", licensed(&path));
    assert_eq!(kept["before"], shown["before"]);
    assert_eq!(
        (&kept["edits"], &kept["value"]),
        (&json!(1), &json!("true"))
    );
    let code = |host: &Host| {
        call(
            host,
            "dex_disasm",
            json!({"path": path, "class": "Gate", "method": "licensed"}),
        )
    };
    let now = code(&host);
    assert_eq!(now["edits"], 1);
    assert_eq!(now["instructions"][0]["mnemonic"], "const/4");

    // Another value for the same method takes its place, and undo brings it back.
    let mut other = licensed(&path);
    other["value"] = json!("false");
    let replaced = call(&host, "dex_patch", other);
    assert_eq!(
        (&replaced["replaced"], &replaced["edits"]),
        (&json!(1), &json!(1))
    );
    let undone = call(&host, "dex_undo", json!({"path": path}));
    assert_eq!(undone["undone"][0]["value"], "false");
    let left = call(&host, "dex_patches", json!({"path": path}));
    assert_eq!(left["patches"][0]["value"], "true");
    assert_eq!(left["undo_depth"], 1);
    let undone = call(&host, "dex_undo", json!({"path": path, "count": 9}));
    assert_eq!(
        (&undone["edits"], &undone["undo_depth"]),
        (&json!(0), &json!(0))
    );
    assert_eq!(code(&host)["edits"], 0);
}

#[test]
fn a_constant_and_a_branch_are_kept_side_by_side() {
    let host = Host::new();
    let path = write("two.apk", &app());
    let code = call(
        &host,
        "dex_disasm",
        json!({"path": path, "class": "Gate", "method": "mode"}),
    );
    let rows = code["instructions"].as_array().unwrap();
    let at = |start: &str| {
        let row = rows
            .iter()
            .find(|r| r["mnemonic"].as_str().unwrap().starts_with(start));
        row.unwrap()["offset"].clone()
    };
    let edit = |kind: &str, at: Value, value: Value| json!({"path": path, "class": "Gate", "method": "mode", "kind": kind, "at": at, "value": value});
    call(&host, "dex_patch", edit("branch", at("if-"), Value::Null));
    let second = call(
        &host,
        "dex_patch",
        edit("constant", at("const-string"), json!("log")),
    );
    assert_eq!(second["edits"], 2, "{second}");
    // A return covers the method, so it takes the place of both.
    let whole = call(
        &host,
        "dex_patch",
        edit("return", Value::Null, json!("null")),
    );
    assert_eq!(
        (&whole["replaced"], &whole["edits"]),
        (&json!(2), &json!(1))
    );

    let fails = |arguments: Value| refusal(&host, "dex_patch", arguments);
    assert!(fails(edit("constant", at("const-string"), Value::Null)).contains("needs a 'value'"));
    assert!(fails(edit("branch", Value::Null, Value::Null)).contains("'at'"));
    assert!(fails(edit("swap", Value::Null, Value::Null)).contains("unknown kind"));
    assert!(fails(edit(
        "constant",
        at("const-string"),
        json!("not in the DEX")
    ))
    .contains("has no string"));
    let missing = json!({"path": path, "class": "Gate", "method": "nothing", "kind": "return"});
    assert!(fails(missing).contains("no method"));
    assert_eq!(
        call(&host, "dex_patches", json!({"path": path}))["count"],
        1
    );
}

#[test]
fn a_rebuild_takes_files_edits_and_switches_together() {
    let host = Host::new();
    let path = write("all.apk", &app());
    let library = write("libone.so", &[9; 100]);
    let out = scratch("all_out.apk");
    let nothing = refusal(&host, "apk_rebuild", json!({"path": path, "out": out}));
    assert!(nothing.contains("nothing to change"), "{nothing}");

    call(&host, "dex_patch", licensed(&path));
    let done = call(
        &host,
        "apk_rebuild",
        json!({"path": path, "out": out, "manifest": {"debuggable": true},
            "files": [{"entry": "lib/arm64-v8a/libone.so", "source": library}]}),
    );
    assert_eq!(
        done["entries"],
        json!([
            "AndroidManifest.xml",
            "classes.dex",
            "lib/arm64-v8a/libone.so"
        ])
    );
    assert_eq!(
        (&done["dex_edits"], &done["signed"]),
        (&json!(1), &json!(false))
    );
    assert_eq!(done["removed"], json!(["META-INF/CERT.SF"]));
    assert!(
        done["manifest"][0].as_str().unwrap().contains("debuggable"),
        "{done}"
    );

    let rebuilt = std::fs::read(&out).unwrap();
    let dex = member(&rebuilt, "classes.dex");
    assert_eq!(first(&dex, "licensed"), "const/4 v0, 1");
    assert_eq!(integrity(&dex), Some((true, true)));
    assert_eq!(member(&rebuilt, "lib/arm64-v8a/libone.so"), [9; 100]);
    let package = apk::open("a.apk", &rebuilt).unwrap();
    let facts = apk::manifest(&package, &rebuilt).unwrap();
    assert_eq!(facts.debuggable, Some(true));

    // The DEX cannot be both replaced and edited.
    let twice = refusal(
        &host,
        "apk_rebuild",
        json!({"path": path, "out": out, "entry": "classes.dex", "source": library}),
    );
    assert!(twice.contains("changed twice"), "{twice}");
    for (wrong, says) in [
        (
            json!({"manifest": {"debugable": true}}),
            "no switch 'debugable'",
        ),
        (
            json!({"manifest": {"debuggable": "maybe"}}),
            "true or false",
        ),
        (json!({"files": [{"entry": "x"}]}), "needs 'source'"),
        (json!({"entry": "x"}), "go together"),
        (
            json!({"files": [{"entry": "x", "source": library}]}),
            "no entry named 'x'",
        ),
    ] {
        let mut arguments = wrong;
        arguments["path"] = json!(path);
        arguments["out"] = json!(out);
        let text = refusal(&host, "apk_rebuild", arguments);
        assert!(text.contains(says), "{text}");
    }
    assert_eq!(
        std::fs::read(&out).unwrap(),
        rebuilt,
        "a refusal leaves the file"
    );
}

#[test]
fn a_split_bundle_is_rebuilt_inside_its_base() {
    let split = zip(&[
        ("lib/arm64-v8a/libtwo.so", &[1; 32], 0),
        ("META-INF/A.RSA", b"s", 0),
    ]);
    let whole = zip(&[
        ("base.apk", &app(), 0),
        ("split_abi.apk", &split, 8),
        ("icon.png", b"png", 0),
    ]);
    let host = Host::new();
    let path = write("app.apks", &whole);
    let kept = call(&host, "dex_patch", licensed(&path));
    assert_eq!(kept["dex"], "base.apk!/classes.dex");
    let out = scratch("out.apks");
    let done = call(&host, "apk_rebuild", json!({"path": path, "out": out}));
    assert_eq!(done["entries"], json!(["base.apk!/classes.dex"]));
    assert_eq!(done["removed"], json!(["base.apk!/META-INF/CERT.SF"]));

    let bytes = std::fs::read(&out).unwrap();
    assert_eq!(
        first(&member(&bytes, "base.apk!/classes.dex"), "licensed"),
        "const/4 v0, 1"
    );
    assert_eq!(
        member(&bytes, "split_abi.apk!/lib/arm64-v8a/libtwo.so"),
        [1; 32]
    );
    assert_eq!(member(&bytes, "icon.png"), b"png");
    let left: Vec<_> = std::fs::read_dir(std::path::Path::new(&out).parent().unwrap())
        .unwrap()
        .filter(|f| {
            f.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".elftrace")
        })
        .collect();
    assert!(left.is_empty(), "work files stay: {left:?}");
}

#[test]
fn a_dex_file_on_its_own_is_written_with_its_edits() {
    let host = Host::new();
    let path = write("alone.dex", &gate());
    let out = scratch("alone_out.dex");
    let ask = json!({"path": path, "out": out});
    assert!(refusal(&host, "apk_rebuild", ask.clone()).contains("nothing to change"));
    call(&host, "dex_patch", licensed(&path));
    let done = call(&host, "apk_rebuild", ask);
    assert_eq!(done["entries"], json!(["alone.dex"]));
    let written = std::fs::read(&out).unwrap();
    assert_eq!(first(&written, "licensed"), "const/4 v0, 1");
    assert_eq!(integrity(&written), Some((true, true)));
    let more = json!({"path": path, "out": out, "manifest": {"debuggable": true}});
    assert!(refusal(&host, "apk_rebuild", more).contains("no manifest"));
}

#[test]
fn edits_do_not_go_into_another_version_of_the_app() {
    let host = Host::new();
    let path = write("updated.apk", &app());
    call(&host, "dex_patch", licensed(&path));
    let sample = std::fs::read(fixture("sample.apk")).unwrap();
    write("updated.apk", &sample);
    let text = refusal(
        &host,
        "apk_rebuild",
        json!({"path": path, "out": scratch("u.apk")}),
    );
    assert!(text.contains("changed since"), "{text}");
    let closed = call(&host, "close_file", json!({"path": path}));
    assert_eq!(
        closed["closed"],
        json!([{"kind": "dex", "discarded_patches": 1}])
    );
    assert_eq!(
        call(&host, "dex_patches", json!({"path": path}))["count"],
        0
    );
}

#[test]
fn a_workspace_keeps_its_own_edits() {
    let sessions = SessionManager::new();
    let host = sessions.default_host();
    let path = write("shared.apk", &app());
    let workspace = call(&host, "open_workspace", json!({}))["workspace"].clone();
    let mut mine = licensed(&path);
    mine["workspace"] = workspace.clone();
    call(&host, "dex_patch", mine);
    let count = |arguments| call(&host, "dex_patches", arguments)["count"].clone();
    assert_eq!(count(json!({"path": path, "workspace": workspace})), 1);
    assert_eq!(count(json!({"path": path})), 0);
    let closed = call(&host, "close_workspace", json!({"workspace": workspace}));
    assert_eq!(closed["had_unsaved_edits"], true);
}

#[test]
fn the_app_can_ask_which_code_it_has() {
    let session = elftrace::dex_query::open(&[&fixture("dexpatch/gate.dex")]).unwrap();
    let answer = elftrace::dex_query::answer(session, r#"{"op": "hashes"}"#).unwrap();
    assert_eq!(answer["dexes"][0]["dex"], "gate.dex");
    assert_eq!(answer["dexes"][0]["sha256"].as_str().unwrap().len(), 64);
    elftrace::dex_query::close(session);
}

#[test]
fn the_new_dex_edits_need_the_in_app_writer() {
    let host = Host::new();
    let path = write("surgery.apk", &app());
    let base = |kind: &str| json!({"path": path, "class": "Gate", "method": "limit", "signature": "()I", "kind": kind});
    for (kind, extra) in [
        (
            "body",
            json!({"smali": ".registers 1\nconst/4 v0, 0x1\nreturn v0"}),
        ),
        (
            "call",
            json!({"position": "start", "target": "LGate;->hook()V"}),
        ),
    ] {
        let mut arguments = base(kind);
        for (key, value) in extra.as_object().unwrap() {
            arguments[key] = value.clone();
        }
        let refused = refusal(&host, "dex_patch", arguments);
        assert!(
            refused.contains("in-app DexFile editor"),
            "{kind}: {refused}"
        );
    }
    let member = |kind: &str| json!({"path": path, "class": "Gate", "kind": kind, "smali": ".field public static X:I"});
    for kind in ["add_method", "add_field"] {
        let refused = refusal(&host, "dex_patch", member(kind));
        assert!(
            refused.contains("in-app DexFile editor"),
            "{kind}: {refused}"
        );
    }
    let mut add_class = json!({"path": path, "kind": "add_class",
        "smali": ".class public Lp/Extra;\n.super Ljava/lang/Object;"});
    let refused = refusal(&host, "dex_patch", add_class.clone());
    assert!(refused.contains("in-app DexFile editor"), "{refused}");
    add_class["dex"] = json!("classes9.dex");
    let missing = refusal(&host, "dex_patch", add_class);
    assert!(missing.contains("no classes9.dex"), "{missing}");
    let no_smali = refusal(
        &host,
        "dex_patch",
        json!({"path": path, "kind": "body", "class": "Gate", "method": "limit", "signature": "()I"}),
    );
    assert!(no_smali.contains("needs 'smali'"), "{no_smali}");
    let no_method = refusal(
        &host,
        "dex_patch",
        json!({"path": path, "kind": "body", "class": "Gate",
            "smali": ".registers 1\nreturn-void"}),
    );
    assert!(no_method.contains("'method'"), "{no_method}");
}
