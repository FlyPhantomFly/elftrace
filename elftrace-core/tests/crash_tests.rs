//! Reading a crash report against the open library (`crash`, `read_crash`).

mod common;

use elftrace::crash;
use elftrace::elf_parser::ElfContext;
use serde_json::{json, Value};

/// Has a build ID.
const LIBRARY: &str = "print_sample.so";
/// Has none.
const NO_ID: &str = "accuracy_aarch64_O0.so";

/// A tombstone as debuggerd writes it, with the library's frames at known places.
fn tombstone(library: &str, build_id: &str) -> String {
    format!(
        "*** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***\n\
         Build fingerprint: 'example/device:14/AP1A/1:user/release-keys'\n\
         pid: 4242, tid: 4242, name: example  >>> com.example.app <<<\n\
         signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0000000000000000\n\
         Abort message: 'stack corruption detected'\n\
         \n\
         backtrace:\n\
         \x20     #00 pc 00000000000006f0  /data/app/~~Q1==/com.example.app-2/lib/arm64/{library} (emu_snprintf_hash+28) (BuildId: {build_id})\n\
         \x20     #01 pc 0000000000000650  /data/app/~~Q1==/com.example.app-2/lib/arm64/{library} (BuildId: {build_id})\n\
         \x20     #02 pc 000000000005a1c4  /apex/com.android.runtime/lib64/bionic/libc.so (__libc_init+108) (BuildId: 00aa)\n\
         \n\
         --- --- --- --- --- --- --- --- --- --- --- --- --- --- --- ---\n\
         pid: 4242, tid: 4250, name: worker  >>> com.example.app <<<\n\
         \x20     #00 pc 00000000000c1a2c  /apex/com.android.runtime/lib64/bionic/libc.so (syscall+28)\n"
    )
}

#[test]
fn frames_of_the_library_are_named_by_build_id() {
    let ctx = ElfContext::open(&common::fixture(LIBRARY)).unwrap();
    let id = crash::build_id(&ctx).expect("the fixture has a build ID");
    let report = crash::read(&ctx, &tombstone("libother.so", &id), "").unwrap();
    assert_eq!(report.process.as_deref(), Some("com.example.app"));
    assert!(report
        .signal
        .as_deref()
        .unwrap()
        .starts_with("signal 11 (SIGSEGV)"));
    assert_eq!(report.abort.as_deref(), Some("stack corruption detected"));
    assert_eq!(
        (report.frames, report.matched, report.stacks.len()),
        (4, 2, 2)
    );
    assert!(!report.different_build);
    let first = &report.stacks[0].frames[0];
    // The build ID decides, even under another file name.
    assert_eq!(first.r#match, Some("build_id"));
    assert_eq!(first.function.as_deref(), Some("emu_snprintf_hash"));
    assert_eq!(first.function_address.as_deref(), Some("0x6d4"));
    assert_eq!(first.offset, Some(0x1c));
    assert_eq!(
        report.stacks[0].frames[1].function.as_deref(),
        Some("fmt_into")
    );
    assert_eq!(report.stacks[0].frames[2].r#match, None);
}

#[test]
fn another_build_of_the_same_library_is_reported_and_not_matched() {
    let ctx = ElfContext::open(&common::fixture(LIBRARY)).unwrap();
    let report = crash::read(&ctx, &tombstone(LIBRARY, "0123456789abcdef"), "").unwrap();
    assert_eq!(report.matched, 0);
    assert!(report.different_build);
}

#[test]
fn without_build_ids_the_name_decides_and_a_copy_can_be_named() {
    let ctx = ElfContext::open(&common::fixture(NO_ID)).unwrap();
    assert_eq!(crash::build_id(&ctx), None);
    let text = "E AndroidRuntime: #00 pc 0006dc  /data/app/x/lib/arm64/libgame.so (divide+28)";
    let report = crash::read(&ctx, text, "").unwrap();
    assert_eq!(report.matched, 0);
    let report = crash::read(&ctx, text, "/storage/emulated/0/Download/libgame.so").unwrap();
    assert_eq!(report.matched, 1);
    assert_eq!(report.stacks[0].frames[0].r#match, Some("name"));
    assert_eq!(report.library.name, "libgame.so");
}

#[test]
fn a_report_without_frames_says_what_to_paste() {
    let ctx = ElfContext::open(&common::fixture(LIBRARY)).unwrap();
    let error = crash::read(&ctx, "Fatal signal 6 (SIGABRT)", "").unwrap_err();
    assert!(error.contains("#00 pc"), "{error}");
    let huge = "x".repeat(crash::MAX_TEXT + 1);
    assert!(crash::read(&ctx, &huge, "")
        .unwrap_err()
        .contains("at most 4 MB"));
}

#[test]
fn the_mcp_tool_names_the_frames() {
    let host = elftrace::mcp::Host::new();
    let ctx = ElfContext::open(&common::fixture(LIBRARY)).unwrap();
    let id = crash::build_id(&ctx).unwrap();
    let message = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "read_crash", "arguments": {
            "path": common::fixture(LIBRARY), "text": tombstone("libother.so", &id)}}});
    let reply: Value =
        serde_json::from_str(&elftrace::mcp::handle_message(&host, &message.to_string()).unwrap())
            .unwrap();
    let text = reply["result"]["content"][0]["text"].as_str().unwrap();
    let report: Value = serde_json::from_str(text).unwrap();
    assert_eq!(report["matched"], json!(2));
    assert_eq!(report["library"]["build_id"], json!(id));
    assert_eq!(
        report["stacks"][0]["frames"][0]["function"],
        json!("emu_snprintf_hash")
    );
}
