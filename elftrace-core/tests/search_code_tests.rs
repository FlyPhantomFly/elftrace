//! Searching every function of a library (`code_export::search`, `search_code`).

mod common;

use elftrace::code_export::{self, search};
use elftrace::elf_parser::ElfContext;
use serde_json::{json, Value};

const LIBRARY: &str = "accuracy_aarch64_O0.so";

fn lines(answer: &Value) -> Vec<String> {
    answer["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            format!(
                "{} {}",
                h["name"].as_str().unwrap(),
                h["line"].as_str().unwrap()
            )
        })
        .collect()
}

fn ask(id: u64, kind: &str, text: &str) -> Value {
    search::search(
        id,
        &json!({"kind": kind, "text": text}).to_string(),
        0,
        10_000,
    )
    .unwrap()
}

#[test]
fn imports_instructions_constants_and_text_are_found() {
    let ctx = ElfContext::open(&common::fixture(LIBRARY)).unwrap();
    let id = code_export::open(&ctx).unwrap();

    let calls = ask(id, "import", "EXTERN");
    assert_eq!(calls["done"], json!(true));
    assert!(
        lines(&calls).contains(&"no_arguments bl external".to_string()),
        "{calls}"
    );
    assert!(
        lines(&calls).iter().all(|l| l.ends_with("bl external")),
        "{calls}"
    );

    // Case and spacing do not matter.
    let muls = ask(id, "instruction", "MUL   w8,");
    assert!(
        lines(&muls).contains(&"negative_offsets mul w8, w8, w9".to_string()),
        "{muls}"
    );

    // 12 is the 0xc of a stack offset; a branch target is no constant.
    let twelve = ask(id, "constant", "12");
    assert!(
        lines(&twelve)
            .iter()
            .any(|l| l.ends_with("str w0, [sp, #0xc]")),
        "{twelve}"
    );
    assert!(lines(&ask(id, "constant", "0xa00")).is_empty());

    let text = search::search(
        id,
        &json!({"kind": "text", "text": "return", "in_house": true}).to_string(),
        0,
        10_000,
    )
    .unwrap();
    assert!(!lines(&text).is_empty());
    let hit = &text["hits"][0];
    assert_eq!(
        hit["address"], hit["function"],
        "a text hit points at its function"
    );
    code_export::close(id);
}

#[test]
fn batches_go_on_where_the_last_one_stopped() {
    let ctx = ElfContext::open(&common::fixture(LIBRARY)).unwrap();
    let id = code_export::open(&ctx).unwrap();
    let query = json!({"kind": "instruction", "text": "ret"}).to_string();
    let whole = search::search(id, &query, 0, 10_000).unwrap();
    let (mut from, mut parts) = (0, Vec::new());
    loop {
        let batch = search::search(id, &query, from, 3).unwrap();
        parts.extend(lines(&batch));
        from = batch["next"].as_u64().unwrap() as usize;
        if batch["done"] == json!(true) {
            break;
        }
        assert_eq!(batch["total"], whole["total"]);
    }
    assert_eq!(parts, lines(&whole));
    code_export::close(id);
}

#[test]
fn an_empty_or_wrong_question_says_why() {
    let ctx = ElfContext::open(&common::fixture(LIBRARY)).unwrap();
    let id = code_export::open(&ctx).unwrap();
    let wrong = |kind: &str, text: &str| {
        search::search(id, &json!({"kind": kind, "text": text}).to_string(), 0, 10).unwrap_err()
    };
    assert_eq!(wrong("text", "  "), "type what to look for");
    assert!(wrong("constant", "many").contains("is not a number"));
    code_export::close(id);
    assert!(search::search(id, &json!({"kind": "text", "text": "x"}).to_string(), 0, 1).is_err());
}

#[test]
fn the_mcp_tool_answers_in_pages() {
    let host = elftrace::mcp::Host::new();
    let call = |arguments: Value| {
        let message = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "search_code", "arguments": arguments}});
        let reply: Value = serde_json::from_str(
            &elftrace::mcp::handle_message(&host, &message.to_string()).unwrap(),
        )
        .unwrap();
        let text = reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        (text, reply["result"]["isError"] == json!(true))
    };
    let path = common::fixture(LIBRARY);
    let (text, error) =
        call(json!({"path": path, "kind": "import", "text": "external", "limit": 4}));
    assert!(!error, "{text}");
    let page: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(page["next"], json!(4));
    let (text, _) = call(json!({"path": path, "kind": "import", "text": "external", "offset": 4}));
    let rest: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(rest["done"], json!(true));
    let (text, error) = call(json!({"path": path, "kind": "constant", "text": "x"}));
    assert!(error && text.contains("is not a number"), "{text}");
}
