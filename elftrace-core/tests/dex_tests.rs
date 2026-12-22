//! The DEX reader and the `dex_*` tools on the sample class file.

use elftrace::dex::{Dex, Target};
use elftrace::mcp::{self, Host};
use serde_json::{json, Value};

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn call(name: &str, arguments: Value) -> Result<Value, String> {
    let request = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    });
    let reply = mcp::handle_message(&Host::new(), &request.to_string()).expect("a reply");
    let reply: Value = serde_json::from_str(&reply).unwrap();
    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    if reply["result"]["isError"] == json!(true) {
        Err(text)
    } else {
        Ok(serde_json::from_str(&text).unwrap())
    }
}

const LAYOUT: &str = "Lio/elftrace/app/ui/WindowLayout;";

#[test]
fn classes_are_listed_filtered_and_paged() {
    let dex = fixture("sample.dex");
    let all = call("dex_classes", json!({"path": dex})).unwrap();
    let total = all["total"].as_u64().unwrap();
    assert!(total >= 2, "{all}");
    assert_eq!(all["truncated"], json!(false));

    // The same classes through the APK, named after its member.
    let apk = call("dex_classes", json!({"path": fixture("sample.apk")})).unwrap();
    assert_eq!(apk["total"], json!(total));
    assert_eq!(apk["classes"][0]["dex"], json!("classes.dex"));

    let page = call("dex_classes", json!({"path": dex, "offset": 1, "limit": 1})).unwrap();
    assert_eq!(page["classes"][0], all["classes"][1]);
    assert_eq!(page["truncated"], json!(total > 2));

    let found = call(
        "dex_classes",
        json!({"path": dex, "filter": "elftrace.app.ui.windowlayout$"}),
    )
    .unwrap();
    assert_eq!(found["total"], json!(1), "{found}");
    assert_eq!(
        found["classes"][0]["class"],
        json!("Lio/elftrace/app/ui/WindowLayout$Companion;")
    );
}

#[test]
fn one_class_shows_its_members() {
    let reply = call(
        "dex_classes",
        json!({"path": fixture("sample.dex"), "class": "io.elftrace.app.ui.WindowLayout"}),
    )
    .unwrap();
    let class = &reply["classes"][0];
    assert_eq!(class["class"], json!(LAYOUT));
    assert_eq!(class["superclass"], json!("Ljava/lang/Object;"));
    let fields = class["field_list"].as_array().unwrap();
    assert!(
        fields
            .iter()
            .any(|field| field["name"] == "isLandscape" && field["type"] == "Z"),
        "{reply}"
    );
    let methods = class["method_list"].as_array().unwrap();
    let constructor = methods
        .iter()
        .find(|method| method["name"] == "<init>")
        .unwrap();
    assert_eq!(constructor["signature"], json!("(IIZ)V"));
    assert_eq!(constructor["code_bytes"], json!(20));

    let missing = call(
        "dex_classes",
        json!({"path": fixture("sample.dex"), "class": "no.such.Thing"}),
    );
    assert!(missing.unwrap_err().contains("Lno/such/Thing;"));
}

/// The listing `dexdump -d` prints for this constructor, with the parameter
/// registers named as smali names them.
#[test]
fn a_method_disassembles_like_dexdump() {
    let reply = call(
        "dex_disasm",
        json!({"path": fixture("sample.apk"), "class": LAYOUT, "method": "<init>"}),
    )
    .unwrap();
    let rows: Vec<(u64, &str, &str)> = reply["instructions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["offset"].as_u64().unwrap(),
                row["mnemonic"].as_str().unwrap(),
                row["operands"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            (0, "invoke-direct", "{p0}, Ljava/lang/Object;-><init>()V"),
            (
                3,
                "iput",
                "p1, p0, Lio/elftrace/app/ui/WindowLayout;->widthDp:I"
            ),
            (
                5,
                "iput",
                "p2, p0, Lio/elftrace/app/ui/WindowLayout;->heightDp:I"
            ),
            (
                7,
                "iput-boolean",
                "p3, p0, Lio/elftrace/app/ui/WindowLayout;->isLandscape:Z"
            ),
            (9, "return-void", ""),
        ]
    );
    assert_eq!(
        (&reply["registers"], &reply["parameters"]),
        (&json!(4), &json!(4))
    );
    assert_eq!(reply["error"], Value::Null);

    // Two constructors: the reply says which signatures there are.
    let overloaded = json!({
        "path": fixture("sample.dex"),
        "class": "io.elftrace.app.ui.WindowLayout$Companion",
        "method": "<init>",
    });
    let error = call("dex_disasm", overloaded.clone()).unwrap_err();
    assert!(
        error.contains("2 overloads")
            && error.contains("(Lkotlin/jvm/internal/DefaultConstructorMarker;)V"),
        "{error}"
    );
    let mut chosen = overloaded;
    chosen["signature"] = json!("()V");
    assert_eq!(call("dex_disasm", chosen).unwrap()["total"], json!(2));
}

#[test]
fn references_name_the_using_method() {
    let dex = fixture("sample.dex");
    let reply = call(
        "dex_xrefs",
        json!({"path": dex, "kind": "field", "target": "WindowLayout->widthDp"}),
    )
    .unwrap();
    let rows = reply["references"].as_array().unwrap();
    assert!(
        rows.iter().any(|row| row["class"] == LAYOUT
            && row["method"] == "<init>"
            && row["offset"] == 3
            && row["mnemonic"] == "iput"),
        "{reply}"
    );
    let count = rows.len();
    assert!(count > 1);
    let page = call(
        "dex_xrefs",
        json!({"path": dex, "kind": "field", "target": "WindowLayout->widthDp", "offset": 1, "limit": 1}),
    )
    .unwrap();
    assert_eq!(page["references"][0], rows[1]);
    assert_eq!(page["truncated"], json!(count > 2));

    // `exact` wants the whole target, which a type name is.
    let exact = |target: &str| {
        call(
            "dex_xrefs",
            json!({"path": dex, "kind": "type", "target": target, "exact": true}),
        )
        .unwrap()["returned"]
            .as_u64()
            .unwrap()
    };
    assert!(exact("io.elftrace.app.ui.WindowLayout$Companion") > 0);
    assert_eq!(exact("WindowLayout$Companion"), 0);

    let error = call(
        "dex_xrefs",
        json!({"path": dex, "kind": "class", "target": "x"}),
    );
    assert!(error.unwrap_err().contains("string, method, field or type"));
}

#[test]
fn strings_are_filtered_and_other_files_are_refused() {
    let found = call(
        "dex_strings",
        json!({"path": fixture("sample.apk"), "filter": "WINDOWLAYOUT.KT#HJ"}),
    )
    .unwrap();
    assert_eq!(found["total"], json!(1), "{found}");
    assert!(found["strings"][0]["value"]
        .as_str()
        .unwrap()
        .ends_with("WindowLayout.kt#hjmixr"));

    let error = call("dex_strings", json!({"path": fixture("emu_sample.so")})).unwrap_err();
    assert!(error.contains("neither a DEX file nor an APK"), "{error}");
}

#[test]
fn damaged_code_ends_with_an_error_instead_of_a_panic() {
    let clean = std::fs::read(fixture("sample.dex")).unwrap();
    // Overwrite each instruction word of the code area in turn.
    for at in (0x5c8..0x9a0).step_by(2) {
        for value in [0xffffu16, 0x0100, 0x002b] {
            let mut bytes = clean.clone();
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
            let Ok(dex) = Dex::parse(&bytes) else {
                continue;
            };
            for index in 0..dex.class_count() {
                if let Ok((_, methods)) = dex.outline(index) {
                    for method in methods.iter().filter(|method| method.code_offset != 0) {
                        let _ = dex.disassemble(method.code_offset);
                    }
                }
            }
            let _ = dex.references(Target::Method, &|_| true, &mut |_| true);
        }
    }
}
