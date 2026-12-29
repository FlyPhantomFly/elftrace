//! Edits to Java and Kotlin bytecode (`dex_patch`), on `fixtures/dexpatch/gate.dex`.
use elftrace::dex::{integrity, Dex};
use elftrace::dex_patch::{apply, plan, Change, DexEdit};

fn gate() -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/dexpatch/gate.dex",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn edit(method: &str, signature: &str, change: Change) -> DexEdit {
    DexEdit {
        dex: "classes.dex".into(),
        class: "Gate".into(),
        method: method.into(),
        signature: signature.into(),
        change,
    }
}

/// The method's instructions as `mnemonic operands`.
fn code(image: &[u8], method: &str) -> Vec<String> {
    let dex = Dex::parse(image).unwrap();
    let (_, methods) = dex.outline(0).unwrap();
    let m = methods.iter().find(|m| m.name == method).unwrap();
    dex.disassemble(m.code_offset)
        .unwrap()
        .instructions
        .iter()
        .map(|i| format!("{} {}", i.mnemonic, i.operands).trim().to_string())
        .collect()
}

fn ret(value: &str) -> Change {
    Change::Return {
        value: value.into(),
    }
}

#[test]
fn a_method_returns_a_fixed_value_and_the_header_is_written_again() {
    let image = gate();
    let out = apply(&image, &[&edit("licensed", "(I)Z", ret("true"))]).unwrap();
    assert_eq!(out.len(), image.len(), "nothing moves");
    let after = code(&out, "licensed");
    assert_eq!(after[0], "const/4 v0, 1", "{after:?}");
    assert_eq!(after[1], "return v0", "{after:?}");
    assert_eq!(integrity(&out), Some((true, true)));
    assert_ne!(out, image);

    let long = apply(&image, &[&edit("since", "()J", ret("5"))]).unwrap();
    assert!(
        code(&long, "since")[0].starts_with("const-wide/16 v0"),
        "{:?}",
        code(&long, "since")
    );
    let none = apply(
        &image,
        &[&edit("host", "()Ljava/lang/String;", ret("null"))],
    )
    .unwrap();
    assert_eq!(
        code(&none, "host")[..2],
        ["const/4 v0, 0", "return-object v0"]
    );
    let quiet = apply(&image, &[&edit("log", "(Ljava/lang/String;)V", ret(""))]).unwrap();
    let log = code(&quiet, "log");
    assert_eq!(log[0], "return-void");
    // The 2-unit sget-object it covers becomes a nop; the rest is left, unreached.
    assert_eq!(log[1], "nop", "{log:?}");
    assert!(log[2].starts_with("invoke-virtual"), "{log:?}");
}

#[test]
fn a_constant_is_replaced_by_one_of_the_same_size() {
    let image = gate();
    let at0 = |value: &str| Change::Constant {
        at: 0,
        value: value.into(),
    };
    let out = apply(&image, &[&edit("limit", "()I", at0("1000"))]).unwrap();
    assert!(
        code(&out, "limit")[0].contains("1000"),
        "{:?}",
        code(&out, "limit")
    );
    let wide = plan(&image, &edit("limit", "()I", at0("70000"))).unwrap_err();
    assert!(
        wide.contains("does not fit this instruction: -32768 to 32767"),
        "{wide}"
    );
    // A string the DEX holds already.
    let host = apply(
        &image,
        &[&edit("host", "()Ljava/lang/String;", at0("full"))],
    )
    .unwrap();
    assert!(
        code(&host, "host")[0].contains("\"full\""),
        "{:?}",
        code(&host, "host")
    );
    let missing = plan(
        &image,
        &edit("host", "()Ljava/lang/String;", at0("https://other")),
    )
    .unwrap_err();
    assert!(missing.contains("no string"), "{missing}");
    let not_const = plan(
        &image,
        &edit(
            "limit",
            "()I",
            Change::Constant {
                at: 2,
                value: "1".into(),
            },
        ),
    )
    .unwrap_err();
    assert!(
        not_const.contains("does not load a constant"),
        "{not_const}"
    );
}

#[test]
fn a_branch_is_turned_round() {
    let image = gate();
    let before = code(&image, "mode");
    let at = before.iter().position(|i| i.starts_with("if-")).unwrap();
    let dex = Dex::parse(&image).unwrap();
    let (_, methods) = dex.outline(0).unwrap();
    let m = methods.iter().find(|m| m.name == "mode").unwrap();
    let offset = dex.disassemble(m.code_offset).unwrap().instructions[at].offset;
    let out = apply(
        &image,
        &[&edit(
            "mode",
            "(I)Ljava/lang/String;",
            Change::Branch { at: offset },
        )],
    )
    .unwrap();
    let after = code(&out, "mode");
    assert_eq!(
        before[at].replace("if-le", "if-gt"),
        after[at],
        "{before:?} -> {after:?}"
    );
    let refused = plan(
        &image,
        &edit("mode", "(I)Ljava/lang/String;", Change::Branch { at: 0 }),
    )
    .unwrap_err();
    assert!(
        refused.contains("not an if") || refused.contains("no instruction"),
        "{refused}"
    );
}

#[test]
fn wrong_values_and_clashing_edits_say_why() {
    let image = gate();
    let bad = |e: DexEdit| plan(&image, &e).unwrap_err();
    assert!(bad(edit("licensed", "(I)Z", ret("2"))).contains("true or false"));
    assert!(
        bad(edit("host", "()Ljava/lang/String;", ret("x"))).contains("only be made to return null")
    );
    assert!(bad(edit("limit", "()I", ret("many"))).contains("is not a number"));
    assert!(bad(edit("nothing", "()V", ret(""))).contains("has no method"));
    let twice = apply(
        &image,
        &[
            &edit("limit", "()I", ret("1")),
            &edit(
                "limit",
                "()I",
                Change::Constant {
                    at: 0,
                    value: "2".into(),
                },
            ),
        ],
    )
    .unwrap_err();
    assert!(twice.contains("two edits change the same code"), "{twice}");
}

#[test]
fn an_open_package_previews_an_edit_and_writes_the_changed_dex() {
    let path = format!(
        "{}/tests/fixtures/dexpatch/gate.dex",
        env!("CARGO_MANIFEST_DIR")
    );
    let session = elftrace::dex_query::open(&[&path]).unwrap();
    let licensed = DexEdit {
        dex: "gate.dex".into(),
        ..edit("licensed", "(I)Z", ret("true"))
    };
    let query = serde_json::json!({"op": "patch", "edit": licensed}).to_string();
    let shown = elftrace::dex_query::answer(session, &query).unwrap();
    assert_eq!(
        shown["before"][0], "0000  mul-int/lit8 p0, p0, 31",
        "{shown}"
    );
    assert_eq!(
        shown["after"],
        serde_json::json!(["0000  const/4 v0, 1", "0001  return v0"])
    );

    let dir = std::env::temp_dir().join(format!("elftrace-dexpatch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let written =
        elftrace::dex_query::write_patched(session, std::slice::from_ref(&licensed), &dir).unwrap();
    let file = written["files"][0]["path"].as_str().unwrap().to_string();
    assert_eq!(written["files"][0]["dex"], "gate.dex");
    let bytes = std::fs::read(&file).unwrap();
    assert_eq!(integrity(&bytes), Some((true, true)));
    assert_eq!(code(&bytes, "licensed")[0], "const/4 v0, 1");
    let unknown = DexEdit {
        dex: "classes9.dex".into(),
        ..licensed
    };
    assert!(
        elftrace::dex_query::write_patched(session, &[unknown], &dir)
            .unwrap_err()
            .contains("has no classes9.dex")
    );
    elftrace::dex_query::close(session);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_constructor_cannot_return_before_its_parent_ran() {
    let refused = plan(&gate(), &edit("<init>", "()V", ret(""))).unwrap_err();
    assert!(refused.contains("constructor"), "{refused}");
}
