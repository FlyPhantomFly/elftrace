//! The decompiler helper process (`elftrace-decomp`, ghidra_helper.rs),
//! driven against a stand-in decompiler library: a crash or a hang inside the
//! decompiler costs one call, and the next call gets a fresh process.

use elftrace::ghidra_helper::Helper;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

/// Both tests set the same environment variables.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Builds the stand-in library with the host C compiler. `None` (test skipped)
/// when there is no compiler.
fn fake_library() -> Option<PathBuf> {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures_src/fake_decomp/fake_decomp.c");
    let out = std::env::temp_dir().join(format!("fake_decomp_{}.so", std::process::id()));
    for cc in ["cc", "gcc", "/usr/bin/clang"] {
        let built = Command::new(cc)
            .args(["-shared", "-fPIC", "-O1", "-o"])
            .arg(&out)
            .arg(&src)
            .status();
        if matches!(built, Ok(status) if status.success()) {
            return Some(out);
        }
    }
    None
}

fn helper(lib: &PathBuf) -> Helper {
    std::env::set_var(
        "ELFTRACE_DECOMP_HELPER",
        env!("CARGO_BIN_EXE_elftrace_decomp"),
    );
    std::env::set_var("ELFTRACE_DECOMP_LIB", lib);
    std::env::remove_var("ELFTRACE_DECOMP_INPROCESS");
    Helper::locate().expect("helper and library exist")
}

fn pid_of(listing: &str) -> String {
    listing
        .split("pid ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .expect("pid in listing")
        .to_string()
}

#[test]
fn helper_survives_crash_and_hang() {
    let _guard = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let Some(lib) = fake_library() else {
        eprintln!("no host C compiler; skipped");
        return;
    };
    let helper = helper(&lib);

    let caps = helper.caps();
    assert!(caps.signature && caps.context && caps.jumptable, "{caps:?}");
    assert!(!caps.jni_slots, "the stand-in has no ghidra_set_jni_slots");

    // The library's own stdout noise must not break the protocol.
    assert_eq!(helper.open("/home", "/image.xml"), 0);
    helper.set_signature("JNI_OnLoad", 10, &[4, 0]);
    helper.set_context("TMode", 1, 0x1000, 0x2000);
    helper.set_jumptable(0x1100, 0, &[0x1200, 0x1300]);
    let first = helper.decompile(0x1000, "f").expect("listing");
    assert!(first.contains("void f(void)"), "{first}");
    assert!(
        first.contains("opened 1, sig JNI_OnLoad/2, ctx 1, jt 1"),
        "state went across: {first}"
    );
    let generation = helper.generation();

    // A crash: this call fails, the next one runs in a new process that has
    // to be given the image again (the generation tells the cache).
    assert!(helper.decompile(0xdead, "boom").is_none());
    let after_crash = helper
        .decompile(0x1000, "g")
        .expect("fresh process answers");
    assert_ne!(pid_of(&first), pid_of(&after_crash));
    assert!(after_crash.contains("opened 0"), "{after_crash}");
    assert!(helper.generation() > generation);

    // A hang, stopped by a client cancel instead of the 120 s deadline.
    let state = elftrace::request::RequestState::new("decompile");
    let canceller = {
        let state = std::sync::Arc::clone(&state);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(600));
            state.cancel();
        })
    };
    let started = Instant::now();
    let hung = elftrace::request::with_request(&state, || helper.decompile(0xbeef, "hang"));
    canceller.join().unwrap();
    assert!(hung.is_none());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    let after_hang = helper
        .decompile(0x1000, "h")
        .expect("fresh process answers");
    assert_ne!(pid_of(&after_crash), pid_of(&after_hang));

    let _ = std::fs::remove_file(lib);
}

#[test]
fn missing_library_means_no_helper() {
    let _guard = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    std::env::set_var(
        "ELFTRACE_DECOMP_HELPER",
        env!("CARGO_BIN_EXE_elftrace_decomp"),
    );
    std::env::set_var("ELFTRACE_DECOMP_LIB", "/nonexistent/libnative_rt.so");
    assert!(Helper::locate().is_none());
}
