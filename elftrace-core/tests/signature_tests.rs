//! Signature matching: masking of link-dependent immediates, and the
//! build → strip → identify round trip on a committed fixture.

use elftrace::elf_parser::ElfContext;
use elftrace::signatures;

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{}", env!("CARGO_MANIFEST_DIR"), name)
}

#[test]
fn branch_immediates_are_masked() {
    // bl 0x1010 / bl 0x2ff0 differ only in the displacement.
    let a = 0x9400_0404u32.to_le_bytes(); // bl +0x1010
    let b = 0x9400_0bfcu32.to_le_bytes(); // bl +0x2ff0
    assert_eq!(
        signatures::mask_relocatable("aarch64", &a),
        signatures::mask_relocatable("aarch64", &b),
        "same instruction at a different link address must hash the same"
    );
    // Different opcode stays different.
    let c = 0xd503_201fu32.to_le_bytes(); // nop
    assert_ne!(
        signatures::mask_relocatable("aarch64", &a),
        signatures::mask_relocatable("aarch64", &c)
    );
}

#[test]
fn x86_call_displacement_is_masked() {
    let a = [0x55u8, 0x48, 0x89, 0xe5, 0xe8, 0x10, 0x00, 0x00, 0x00];
    let b = [0x55u8, 0x48, 0x89, 0xe5, 0xe8, 0x40, 0x20, 0x00, 0x00];
    assert_eq!(
        signatures::mask_relocatable("x86_64", &a),
        signatures::mask_relocatable("x86_64", &b)
    );
}

#[test]
fn roundtrip_renames_stripped_functions() {
    let mut ctx = ElfContext::open(&fixture("jni_sample.so")).expect("fixture opens");
    let file = signatures::build(&ctx, 20_000).expect("signatures build");
    assert!(
        file.functions.len() >= 3,
        "fixture should expose symbols, got {}",
        file.functions.len()
    );

    let named: Vec<(u64, String)> = file
        .functions
        .iter()
        .filter(|sig| !sig.name.is_empty()) // equal bodies have none
        .map(|sig| (sig.address, sig.name.to_string()))
        .collect();
    assert!(!named.is_empty(), "expected named functions in the fixture");
    for (addr, _) in &named {
        let stripped = format!("sub_{:x}", addr);
        ctx.rename_function(*addr, &stripped);
    }

    let report = signatures::identify(&mut ctx, &file, true);
    assert!(
        report.matches.len() >= named.len(),
        "expected at least {} matches, got {}",
        named.len(),
        report.matches.len()
    );
    assert_eq!(report.renamed, report.matches.len());
    for (addr, name) in &named {
        let restored = ctx
            .syms_map
            .get(addr)
            .map(|sym| sym.sym.clone())
            .unwrap_or_default();
        assert_eq!(&restored, name, "address {addr:#x} was not renamed back");
    }
}

#[test]
fn ambiguous_prologues_are_not_renamed() {
    // Two reference functions with the same body but different names: the
    // matcher must leave the target alone rather than pick one.
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).expect("fixture opens");
    let mut file = signatures::build(&ctx, 20_000).expect("signatures build");
    let mut twin = file.functions[0].clone();
    twin.name = "not_the_same_function".into();
    let name = file.functions[0].name.clone();
    file.functions.push(twin);
    let file = signatures::merge(vec![file]).unwrap();

    let address = file.functions[0].address;
    assert_eq!(&*file.functions[0].name, "", "the body names nothing");
    ctx.rename_function(address, &format!("sub_{address:x}"));
    let report = signatures::identify(&mut ctx, &file, true);
    assert!(
        !report.matches.iter().any(|m| m.address == address),
        "{name} was renamed despite an ambiguous signature"
    );
}

#[test]
fn mismatched_architecture_matches_nothing() {
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).expect("fixture opens");
    let mut file = signatures::build(&ctx, 20_000).expect("signatures build");
    file.arch = "x86_64".to_string();
    let report = signatures::identify(&mut ctx, &file, false);
    assert_eq!(report.matches.len(), 0);
    assert_eq!(report.renamed, 0);
}

fn body(address: u64, words: &[u32]) -> (u64, Vec<(u32, u64)>) {
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    signatures::body_hash(address, &bytes)
}

/// `bl` and `b` to `target` from `pc`.
fn jump(op: u32, pc: u64, target: u64) -> u32 {
    op | ((target.wrapping_sub(pc) >> 2) as u32 & 0x03FF_FFFF)
}

#[test]
fn a_body_hash_ignores_what_the_linker_fills_in() {
    const BL: u32 = 0x9400_0000;
    const B: u32 = 0x1400_0000;
    let build = |at: u64, helper: u64, page: u32, low: u32| {
        body(
            at,
            &[
                0x9000_0000 | page << 5,         // adrp x0, page
                0x9100_0000 | low << 10,         // add  x0, x0, #low
                0xF940_0401,                     // ldr  x1, [x0, #8]
                jump(BL, at + 12, helper),       // bl   helper
                jump(B, at + 16, helper + 0x40), // b    another
            ],
        )
    };
    let (one, calls) = build(0x1000, 0x5000, 3, 0x120);
    assert_eq!(calls, [(3, 0x5000), (4, 0x5040)]);
    let (two, _) = build(0x8_0000, 0x9_1000, 77, 0xAB8);
    assert_eq!(one, two);

    // The same address through the GOT, and as the linker relaxes it.
    let tail = [0xF940_0401, 0xD65F_03C0];
    let add = body(0, &[0x9000_0020, 0x9104_8000, tail[0], tail[1]]).0;
    let got = body(0, &[0xB000_0100, 0xF941_2000, tail[0], tail[1]]).0;
    let adr = body(0, &[0xD503_201F, 0x1000_8000, tail[0], tail[1]]).0;
    assert_eq!(add, got);
    assert_eq!(add, adr);
}

#[test]
fn a_body_hash_keeps_offsets_and_inner_jumps() {
    let ret = 0xD65F_03C0;
    // ldr x0, [x0, #8] against #16: two different accessors.
    assert_ne!(
        body(0, &[0xF940_0400, ret]).0,
        body(0, &[0xF940_0800, ret]).0
    );
    // add x0, x0, #1 against #2.
    assert_ne!(
        body(0, &[0x9100_0400, ret]).0,
        body(0, &[0x9100_0800, ret]).0
    );
    // A jump inside the function is part of it and no call.
    let (near, calls) = body(0, &[0x1400_0002, ret, ret, ret]);
    assert!(calls.is_empty());
    assert_ne!(near, body(0, &[0x1400_0003, ret, ret, ret]).0);
    // After a call x0 is no page any more, so its offset counts.
    let after = |offset: u32| {
        body(
            0,
            &[0x9000_0000, 0x9400_0100, 0xF940_0000 | offset << 10, ret],
        )
        .0
    };
    assert_ne!(after(1), after(2));
}

fn signature(name: &str, hash: u64, calls: &[(u32, &str)]) -> signatures::Signature {
    signatures::Signature {
        name: name.into(),
        size: 64,
        hash,
        calls: calls.iter().map(|(at, n)| (*at, (*n).into())).collect(),
        ..Default::default()
    }
}

fn library(source: &str, functions: Vec<signatures::Signature>) -> signatures::SignatureFile {
    signatures::SignatureFile {
        arch: "aarch64".into(),
        source: source.into(),
        functions,
    }
}

#[test]
fn releases_merge_into_one_file() {
    let old = library(
        "a-1.so",
        vec![
            signature("_ZN2ns4drawEPK6SkRect", 1, &[(3, "same"), (5, "was")]),
            signature("first", 2, &[]),
            signature("gone", 3, &[]),
        ],
    );
    let new = library(
        "a-2.so",
        vec![
            signature("_ZN2ns4drawERKN2im4RectE", 1, &[(3, "same"), (5, "is")]),
            signature("second", 2, &[]),
        ],
    );
    let all = signatures::merge(vec![old, new]).unwrap();
    assert_eq!(all.source, "a-1.so, a-2.so");
    let of = |hash| all.functions.iter().find(|f| f.hash == hash).unwrap();
    assert_eq!(
        &*of(1).name,
        "_ZN2ns4drawERKN2im4RectE",
        "only its types changed"
    );
    assert_eq!(of(1).calls, [(3, "same".into())]);
    assert_eq!(&*of(2).name, "", "two names, so none");
    assert_eq!(&*of(3).name, "gone");

    // A file keeps all of it, plain and compressed.
    let dir = std::env::temp_dir().join(format!("elftrace-sigz-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["all.sig.json", "all.sigz"] {
        let path = dir.join(name);
        std::fs::write(&path, signatures::encode(&all, name).unwrap()).unwrap();
        let mut read = signatures::read(&path).unwrap().functions;
        read.sort_by_key(|f| f.hash);
        assert_eq!(read, all.functions, "{name}");
    }
    std::fs::remove_dir_all(dir).unwrap();

    let mut arm = library("b.so", vec![]);
    arm.arch = "arm".into();
    assert!(signatures::merge(vec![all, arm]).is_err());
}

#[test]
fn damaged_and_newer_files_are_refused() {
    for (text, want) in [
        (
            r#"{"format":3,"arch":"aarch64","functions":[]}"#,
            "format 3",
        ),
        (
            r#"{"format":2,"arch":"aarch64","names":["a"],"functions":{"name":[0],"size":[],"body":[1],"calls":[[]]}}"#,
            "different lengths",
        ),
        (
            r#"{"format":2,"arch":"aarch64","names":["a"],"functions":{"name":[7],"size":[64],"body":[1],"calls":[[]]}}"#,
            "a name is missing",
        ),
        ("[]", "not a signature file"),
    ] {
        let error = signatures::from_json(text).unwrap_err();
        assert!(error.contains(want), "{error}");
    }
}

/// Files of versions before 3.5 hold prefixes for AArch64 too.
#[test]
fn prefix_files_of_older_versions_still_match() {
    let mut ctx = ElfContext::open(&fixture("emu_sample.so")).expect("fixture opens");
    let known = signatures::build(&ctx, 20_000).unwrap();
    let target = &known.functions[0];
    let old = signatures::fingerprint(&ctx, "aarch64", target.address, 24).unwrap();
    let text = serde_json::json!({
        "arch": "aarch64", "source": "old.so", "prefix_len": 24,
        "functions": [{"name": &*target.name, "address": 1, "size": target.size,
                       "hash": old.hash, "prefix": old.prefix}],
    });
    let file = signatures::from_json(&text.to_string()).unwrap();
    ctx.rename_function(target.address, &format!("sub_{:x}", target.address));
    let report = signatures::identify(&mut ctx, &file, false);
    assert_eq!(report.matches.len(), 1, "{:?}", report.matches);
    assert_eq!(report.matches[0].to, *target.name);
    assert_eq!(report.matches[0].by, "prefix");
    assert_eq!(report.renamed, 0);
}

/// A function that is too common to match alone takes its name from a matched
/// caller, and a C++ name is shown demangled.
#[test]
fn callers_name_what_their_body_calls() {
    let mut ctx = ElfContext::open(&fixture("jni_sample.so")).expect("fixture opens");
    let functions = signatures::build(&ctx, 20_000).unwrap().functions;
    let mut named = functions.iter().filter(|f| !f.name.is_empty());
    let (caller, callee) = (named.next().unwrap(), named.next().unwrap());
    // No fixture calls a function of its own directly, so make one.
    let address = callee.address;
    let call = jump(0x9400_0000, caller.address + 4, address);
    ctx.patch_bytes(caller.address + 4, &call.to_le_bytes())
        .unwrap();
    let callee = callee.name.clone();
    let mut file = signatures::build(&ctx, 20_000).unwrap();
    file.functions.retain(|f| f.name != callee);
    let renamed = "_ZN4demo4stepEi";
    for (_, name) in file.functions.iter_mut().flat_map(|f| f.calls.iter_mut()) {
        if *name == callee {
            *name = renamed.into();
        }
    }
    ctx.rename_function(address, &format!("sub_{address:x}"));
    let report = signatures::identify(&mut ctx, &file, true);
    let hit = report
        .matches
        .iter()
        .find(|m| m.address == address)
        .unwrap();
    assert_eq!((hit.to.as_str(), hit.by.as_str()), (renamed, "calls"));
    assert_eq!(
        ctx.syms_map[&address].demangled.as_deref(),
        Some("demo::step(int)")
    );
}

/// The libraries in the app: readable, for arm64, each from several releases.
#[test]
fn shipped_libraries_are_complete() {
    let dir = format!(
        "{}/../app/src/main/assets/signatures",
        env!("CARGO_MANIFEST_DIR")
    );
    for (name, sources, least, function) in [
        ("libcxx-ndk", 3, 2_000, "_Znwm"),
        ("openssl", 14, 15_000, "X509_verify_cert"),
        ("boringssl", 4, 5_000, "SSL_CTX_new"),
        ("flutter", 9, 60_000, "_ZN7flutter5ShellD2Ev"),
    ] {
        let path = format!("{dir}/{name}-arm64.sigz");
        let file = signatures::read(std::path::Path::new(&path)).unwrap();
        assert_eq!(file.arch, "aarch64");
        assert!(
            file.source.split(", ").count() >= sources,
            "{}",
            file.source
        );
        assert!(
            file.functions.len() >= least,
            "{name}: {}",
            file.functions.len()
        );
        assert!(
            file.functions.iter().any(|f| &*f.name == function),
            "{name} has no {function}"
        );
    }
}
