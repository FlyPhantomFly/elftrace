//! What the APK rebuild, caller patching, decryptor, script and plugin tools
//! do, beyond the shape of their replies.

mod common;

use std::io::{Read, Write};

use common::fixture;
use elftrace::apk::rewrite::{is_signature, replace_member};
use elftrace::elf_parser::ElfContext;
use elftrace::mcp::{self, Host};
use serde_json::{json, Value};

fn call(host: &Host, name: &str, arguments: Value) -> Value {
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments}});
    let reply = mcp::handle_message(host, &request.to_string()).expect("a response");
    let reply: Value = serde_json::from_str(&reply).unwrap();
    assert_ne!(reply["result"]["isError"], true, "{name}: {reply}");
    serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

fn scratch(name: &str) -> String {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("feature_tools");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name).to_string_lossy().into_owned()
}

/// A zip with the given members, each stored (0) or deflated (8).
fn zip(members: &[(&str, &[u8], u16)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for (name, data, method) in members {
        let mut crc = flate2::Crc::new();
        crc.update(data);
        let packed = if *method == 8 {
            let mut packed = Vec::new();
            flate2::read::DeflateEncoder::new(*data, flate2::Compression::fast())
                .read_to_end(&mut packed)
                .unwrap();
            packed
        } else {
            data.to_vec()
        };
        let offset = out.len() as u32;
        let mut shared = Vec::new();
        shared.write_all(&0u16.to_le_bytes()).unwrap();
        shared.extend_from_slice(&method.to_le_bytes());
        shared.extend_from_slice(&0x0021_0000u32.to_le_bytes());
        shared.extend_from_slice(&crc.sum().to_le_bytes());
        shared.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        shared.extend_from_slice(&(data.len() as u32).to_le_bytes());
        shared.extend_from_slice(&(name.len() as u16).to_le_bytes());

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&shared);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&packed);

        directory.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        directory.extend_from_slice(&20u16.to_le_bytes());
        directory.extend_from_slice(&20u16.to_le_bytes());
        directory.extend_from_slice(&shared);
        directory.extend_from_slice(&[0; 12]);
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name.as_bytes());
    }
    let start = out.len() as u32;
    let count = members.len() as u16;
    out.extend_from_slice(&directory);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// `(method, data offset, the bytes as stored)` of a member, from its headers.
fn raw_member(apk: &[u8], name: &str) -> (u16, usize, Vec<u8>) {
    let u16_at = |at: usize| u16::from_le_bytes(apk[at..at + 2].try_into().unwrap());
    let u32_at = |at: usize| u32::from_le_bytes(apk[at..at + 4].try_into().unwrap());
    let end = apk.len() - 22;
    let mut cursor = u32_at(end + 16) as usize;
    for _ in 0..u16_at(end + 10) {
        let name_len = u16_at(cursor + 28) as usize;
        if &apk[cursor + 46..cursor + 46 + name_len] == name.as_bytes() {
            let local = u32_at(cursor + 42) as usize;
            let start = local + 30 + u16_at(local + 26) as usize + u16_at(local + 28) as usize;
            let packed = u32_at(cursor + 20) as usize;
            return (
                u16_at(cursor + 10),
                start,
                apk[start..start + packed].to_vec(),
            );
        }
        cursor += 46 + name_len + u16_at(cursor + 30) as usize + u16_at(cursor + 32) as usize;
    }
    panic!("no {name}");
}

#[test]
fn a_rebuilt_apk_keeps_its_members_aligned_and_drops_the_signature() {
    let library = vec![7u8; 5000];
    let text = b"the same bytes again and again ".repeat(40);
    let apk = zip(&[
        ("AndroidManifest.xml", &text, 8),
        ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0", 8),
        ("META-INF/CERT.SF", b"sf", 8),
        ("META-INF/CERT.RSA", b"rsa", 0),
        ("META-INF/services/a.b.C", b"kept", 8),
        ("a", b"x", 0),
        ("lib/arm64-v8a/libone.so", &library, 0),
        ("lib/arm64-v8a/libtwo.so", &library, 8),
        ("resources.arsc", &text, 0),
        ("classes.dex", &text, 8),
    ]);

    let patched = vec![9u8; 7001];
    let mut out = Vec::new();
    let done = replace_member(&apk, "lib/arm64-v8a/libone.so", &patched, &mut out).unwrap();
    assert_eq!(done.bytes, out.len() as u64);
    assert_eq!(
        done.removed,
        [
            "META-INF/MANIFEST.MF",
            "META-INF/CERT.SF",
            "META-INF/CERT.RSA"
        ]
    );

    let package = elftrace::apk::open("out.apk", &out).unwrap();
    assert!(package.anomalies.is_empty(), "{:?}", package.anomalies);
    let names: Vec<&str> = package.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "AndroidManifest.xml",
            "META-INF/services/a.b.C",
            "a",
            "lib/arm64-v8a/libone.so",
            "lib/arm64-v8a/libtwo.so",
            "resources.arsc",
            "classes.dex",
        ]
    );
    for entry in &package.entries {
        let data = elftrace::apk::extract(&out, entry).unwrap();
        if entry.name == "lib/arm64-v8a/libone.so" {
            assert_eq!(data, patched);
            continue;
        }
        // Untouched members keep their compressed bytes and method.
        let before = raw_member(&apk, &entry.name);
        let after = raw_member(&out, &entry.name);
        assert_eq!(before.0, after.0, "{}", entry.name);
        assert_eq!(before.2, after.2, "{}", entry.name);
    }
    for (name, alignment) in [
        ("a", 4),
        ("resources.arsc", 4),
        ("lib/arm64-v8a/libone.so", 16384),
    ] {
        let (method, start, _) = raw_member(&out, name);
        assert_eq!((method, start % alignment), (0, 0), "{name} at {start}");
    }

    // A deflated member stays deflated when it is the one replaced.
    let mut out = Vec::new();
    replace_member(&apk, "classes.dex", &patched, &mut out).unwrap();
    let (method, _, packed) = raw_member(&out, "classes.dex");
    assert_eq!(method, 8);
    assert!(packed.len() < patched.len());
}

#[test]
fn an_apk_is_not_rebuilt_from_what_it_does_not_hold() {
    let apk = zip(&[("classes.dex", b"dex", 8), ("META-INF/CERT.SF", b"sf", 8)]);
    let mut out = Vec::new();
    let fails = |apk: &[u8], member: &str| {
        replace_member(apk, member, b"new", &mut Vec::new()).unwrap_err()
    };
    assert!(fails(&apk, "missing").contains("no entry named"));
    assert!(fails(&apk, "META-INF/CERT.SF").contains("signature"));
    assert!(fails(b"not a zip at all, not even close", "a").contains("not a zip"));
    assert!(fails(&apk[5..], "classes.dex").contains("damaged"));
    let odd = zip(&[("classes.dex", b"dex", 12)]);
    assert!(fails(&odd, "classes.dex").contains("cannot be copied"));
    replace_member(&apk, "classes.dex", b"new", &mut out).unwrap();

    assert!(is_signature("META-INF/x.ec") && is_signature("stamp-cert-sha256"));
    assert!(!is_signature("META-INF/services/x.SF") && !is_signature("assets/a.RSA"));
}

#[test]
fn the_tool_rebuilds_an_apk_with_its_library_page_aligned() {
    let apk = fixture("sample.apk");
    let out = scratch("rebuilt.apk");
    let library = "lib/arm64-v8a/libjni_sample.so";
    let reply = call(
        &Host::new(),
        "apk_rebuild",
        json!({"path": apk, "entry": library, "source": fixture("emu_sample.so"), "out": out}),
    );
    assert_eq!(reply["signed"], false);
    let rebuilt = std::fs::read(&out).unwrap();
    assert_eq!(reply["bytes"], rebuilt.len() as u64);
    let (method, start, data) = raw_member(&rebuilt, library);
    assert_eq!((method, start % 16384), (0, 0));
    assert_eq!(data, std::fs::read(fixture("emu_sample.so")).unwrap());
}

#[test]
fn patch_callers_replaces_every_call_and_a_dry_run_none() {
    let host = Host::new();
    let path = fixture("deobf_aarch64.so");
    let scan = call(&host, "deobf_scan", json!({"path": path, "emulate": false}));
    let target = scan["decryptors"][0]["address"].clone();

    let dry = call(
        &host,
        "patch_callers",
        json!({"path": path, "address": target, "dry_run": true}),
    );
    let sites = dry["callers"].as_array().unwrap().clone();
    assert!(!sites.is_empty(), "{dry}");
    assert_eq!(dry["patched"], json!([]));
    assert_eq!(dry["undo_entries"], 0);

    let done = call(
        &host,
        "patch_callers",
        json!({"path": path, "address": target}),
    );
    assert_eq!(done["patched"].as_array().unwrap(), &sites);
    assert_eq!(done["undo_entries"], sites.len());
    for site in &sites {
        let bytes = call(
            &host,
            "read_bytes",
            json!({"path": path, "address": site, "length": 4}),
        );
        assert_eq!(bytes["hex"], "1f 20 03 d5", "a nop at {site}");
    }
}

#[test]
fn the_decryptor_returns_the_plain_text() {
    let host = Host::new();
    let path = fixture("deobf_aarch64.so");
    let scan = call(&host, "deobf_scan", json!({"path": path, "emulate": false}));
    let address = scan["decryptors"][0]["address"].clone();
    let reply = call(
        &host,
        "deobf_emulate_decryptor",
        json!({"path": path, "address": address, "input": "23>>?4z7?));=?"}),
    );
    assert_eq!(reply["output_text"], "hidden message", "{reply}");
    assert_eq!(reply["input_len"], 14);
}

#[test]
fn names_from_a_script_count_as_unsaved_work() {
    let script = scratch("script.json");
    std::fs::write(
        &script,
        r#"{"ScriptMethod": [{"Address": 4096, "Name": "Player$$Add"}]}"#,
    )
    .unwrap();
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).unwrap();
    assert!(!ctx.has_unsaved_edits());
    assert_eq!(elftrace::load_script_json(&mut ctx, &script).unwrap(), 1);
    assert!(ctx.has_unsaved_edits());

    let reply = call(
        &Host::new(),
        "load_il2cpp_script",
        json!({"path": fixture("emu_sample.so"), "script": script}),
    );
    assert_eq!(reply["methods"], 1);
}

#[test]
fn validate_plugin_names_every_mistake() {
    let host = Host::new();
    let validate = |plugin: &str| call(&host, "validate_plugin", json!({"plugin": plugin}));
    let bad = validate(
        r#"{"id": "", "name": "n", "arch": ["arm64"], "script": "let x = ;", "rules": [
            {"name": "a", "type": "byte_pattern", "pattern": "zz"},
            {"name": "b", "type": "regex", "pattern": "x"},
            {"name": "c", "type": "string", "pattern": "x", "match_mode": "glob"},
            {"name": "d", "type": "symbol", "pattern": " "}]}"#,
    );
    assert_eq!(bad["valid"], false);
    let errors = bad["errors"].to_string();
    for part in [
        "id is empty",
        "unknown arch 'arm64'",
        "Rule 'a'",
        "unknown type 'regex'",
        "invalid match_mode 'glob'",
        "Rule 'd' has an empty pattern",
        "script does not parse",
    ] {
        assert!(errors.contains(part), "no '{part}' in {errors}");
    }
    assert_eq!(validate("{")["valid"], false);

    // Every plugin the app ships passes.
    let shipped = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../app/src/main/assets/plugins"
    );
    let mut seen = 0;
    for file in std::fs::read_dir(shipped).unwrap() {
        let file = file.unwrap().path();
        if file.extension().is_some_and(|e| e == "json") {
            let text = std::fs::read_to_string(&file).unwrap();
            let manifest = serde_json::from_str(&text).unwrap();
            let problems = elftrace::plugins::check_manifest(&manifest);
            assert!(problems.is_empty(), "{}: {problems:?}", file.display());
            seen += 1;
        }
    }
    assert!(seen >= 20, "{seen}");
}
