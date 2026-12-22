//! What the test files share.
#![allow(dead_code)]

use elftrace::elf_parser::ElfContext;

/// Path of a committed fixture. A missing one is a broken checkout, never a
/// reason to pass without testing.
pub fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    assert!(std::path::Path::new(&path).is_file(), "no fixture {path}");
    path
}

/// Open a fixture and find one of its functions.
pub fn function(fixture_name: &str, symbol: &str) -> (ElfContext, u64) {
    let ctx = ElfContext::open(&fixture(fixture_name)).expect("the fixture opens");
    let address = ctx
        .get_info()
        .unwrap()
        .syms
        .iter()
        .find(|s| s.sym == symbol)
        .unwrap_or_else(|| panic!("{fixture_name} has no {symbol}"))
        .value;
    (ctx, address)
}

/// Every named function of a library. A name with a dot is data of one.
pub fn functions(ctx: &ElfContext) -> Vec<(String, u64)> {
    ctx.get_info()
        .unwrap()
        .syms
        .iter()
        .filter(|s| s.size > 0 && !s.sym.starts_with(['_', '$']) && !s.sym.contains('.'))
        .map(|s| (s.sym.clone(), s.value))
        .collect()
}

/// Say that this machine lacks something a test needs. Counts as passed, so
/// only for tools and builds; CI sets `ELFTRACE_NO_SKIP=1`, which makes it a
/// failure there.
pub fn skip(reason: &str) {
    if std::env::var_os("ELFTRACE_NO_SKIP").is_some_and(|value| value == "1") {
        panic!("this test may not skip here: {reason}");
    }
    eprintln!("SKIP: {reason}");
}

/// The arm64 engine `tools/build_engine.sh` made, when it was built.
pub fn engine() -> Option<String> {
    let path = std::env::var("ELFTRACE_TEST_ELF").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../app/src/main/jniLibs/arm64-v8a/libelftrace.so"
        )
        .to_string()
    });
    if std::path::Path::new(&path).is_file() {
        return Some(path);
    }
    skip("the arm64 engine is not built (tools/build_engine.sh)");
    None
}
