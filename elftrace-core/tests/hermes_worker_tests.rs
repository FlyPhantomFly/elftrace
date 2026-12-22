//! The process hermes-decomp runs in (hermes_worker.rs): the same answers as
//! in-process, one worker reused and ended with its bundle, and a cancel that
//! kills it.

use elftrace::hermes::HermesBundle;
use elftrace::hermes_worker;
use elftrace::request::{with_request, RequestState, CANCELLED};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The tests share one environment variable and one idle worker.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn turn() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

fn sample_bytes() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sample.hbc"
    ))
    .unwrap()
}

fn sample() -> HermesBundle {
    HermesBundle::open(sample_bytes(), "sample.hbc").unwrap()
}

fn use_worker(exe: &str) {
    std::env::set_var("ELFTRACE_HERMES_WORKER", exe);
}

fn alive(pid: u32) -> bool {
    // A killed child is waited for, so it leaves no zombie behind.
    Path::new(&format!("/proc/{pid}")).exists()
}

#[test]
fn the_worker_gives_the_same_answers_and_ends_with_its_bundle() {
    let _turn = turn();
    // No worker to be found: the function is decompiled right here.
    std::env::remove_var("ELFTRACE_HERMES_WORKER");
    let bundle = sample();
    let ids: Vec<u32> = (0..bundle.summary().function_count).collect();
    let here: Vec<_> = ids.iter().map(|id| bundle.decompile(*id)).collect();
    assert!(hermes_worker::idle_pid().is_none());
    assert!(here[0].is_ok());

    use_worker(env!("CARGO_BIN_EXE_elftrace-mcp"));
    let there: Vec<_> = ids.iter().map(|id| bundle.decompile(*id)).collect();
    assert_eq!(here, there);
    let pid = hermes_worker::idle_pid().expect("the worker is kept");
    assert!(bundle.decompile(u32::MAX).is_err());
    assert_eq!(hermes_worker::idle_pid(), Some(pid), "one worker for all");

    // A second session over the same bytes shares it and keeps it alive.
    let copy = bundle.session_copy().unwrap();
    drop(bundle);
    assert_eq!(copy.decompile(0), here[0]);
    assert_eq!(hermes_worker::idle_pid(), Some(pid));

    // Ended behind our back, as Android may do: the next call starts another.
    unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    assert_eq!(copy.decompile(0), here[0]);
    let next = hermes_worker::idle_pid().expect("a fresh worker");
    assert_ne!(next, pid);

    drop(copy);
    assert!(hermes_worker::idle_pid().is_none());
    assert!(!alive(next), "a closed bundle leaves no process behind");
}

#[test]
fn a_patched_bundle_is_decompiled_from_its_patched_bytes() {
    let _turn = turn();
    use_worker(env!("CARGO_BIN_EXE_elftrace-mcp"));
    let mut bundle = sample();
    let all = |bundle: &HermesBundle| -> String {
        (0..bundle.summary().function_count)
            .filter_map(|id| bundle.decompile(id).ok())
            .collect()
    };
    let before = all(&bundle);
    let (id, old) = bundle
        .strings(0, 10_000, "")
        .items
        .iter()
        .map(|s| (s.id, s.value.clone()))
        .find(|(_, value)| value.len() > 4 && before.contains(&format!("\"{value}\"")))
        .expect("a string literal in the decompiled code");
    let new = "Z".repeat(old.len());
    let unpatched = bundle.session_copy().unwrap();
    bundle.patch_string(id, &new).unwrap();
    assert!(all(&bundle).contains(&new));
    assert!(!all(&unpatched).contains(&new));
}

/// A worker that opens anything and then never answers, like hermes-decomp in
/// a huge function. It leaves its pid beside itself.
fn stuck_worker() -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::temp_dir().join(format!("stuck_hbc_{}.sh", std::process::id()));
    std::fs::write(
        &path,
        "#!/bin/sh\necho $$ > \"$0.pid\"\necho '{\"ready\":true}'\nread -r open\n\
         size=${open##*:}\nhead -c \"${size%\\}}\" > /dev/null\necho '{\"ok\":true}'\n\
         read -r job\nexec sleep 120\n",
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn a_cancel_or_a_deadline_kills_the_decompiler() {
    let _turn = turn();
    let script = stuck_worker();
    use_worker(script.to_str().unwrap());
    let bundle = sample();
    let pid_file = PathBuf::from(format!("{}.pid", script.display()));

    let state = RequestState::new("hbc_decompile");
    let canceller = {
        let state = std::sync::Arc::clone(&state);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(700));
            state.cancel();
        })
    };
    let started = Instant::now();
    let result = with_request(&state, || bundle.decompile_or_disasm(0));
    canceller.join().unwrap();
    assert_eq!(result.unwrap_err(), CANCELLED);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    let pid = || -> u32 {
        let text = std::fs::read_to_string(&pid_file).unwrap();
        text.trim().parse().unwrap()
    };
    assert!(!alive(pid()), "the process must be gone, not abandoned");
    assert!(hermes_worker::idle_pid().is_none());
    assert_eq!(state.progress().2, "decompiling function 0");

    let state = RequestState::new("hbc_decompile");
    state.set_timeout_ms(600);
    let late = with_request(&state, || bundle.decompile(0)).unwrap_err();
    assert!(late.contains("deadline"), "{late}");
    assert!(!alive(pid()));

    // The next call works again.
    use_worker(env!("CARGO_BIN_EXE_elftrace-mcp"));
    assert!(bundle.decompile_or_disasm(0).unwrap().decompiled);
    let _ = std::fs::remove_file(pid_file);
    let _ = std::fs::remove_file(script);
}

#[test]
fn a_worker_that_dies_costs_one_function() {
    let _turn = turn();
    use_worker("/bin/false");
    // It never says it is ready: decompiled in this process instead.
    assert!(sample().decompile(0).is_ok());

    let script = stuck_worker();
    let text = std::fs::read_to_string(&script).unwrap();
    std::fs::write(&script, text.replace("exec sleep 120", "exit 139")).unwrap();
    use_worker(script.to_str().unwrap());
    let shown = sample().decompile_or_disasm(0).unwrap();
    assert!(!shown.decompiled);
    assert!(shown.note.unwrap().contains("process crashed"));
    let _ = std::fs::remove_file(format!("{}.pid", script.display()));
    let _ = std::fs::remove_file(script);
}

/// On a device the decompiler helper loads the engine library and runs the
/// worker inside it.
#[test]
fn the_helper_runs_the_worker_from_the_engine_library() {
    let deps = std::env::current_exe().unwrap();
    let engine = deps
        .ancestors()
        .skip(1)
        .take(2)
        .map(|d| d.join("libelftrace.so"));
    let engine = engine.into_iter().find(|p| p.is_file()).expect("cdylib");
    let mut child = Command::new(env!("CARGO_BIN_EXE_elftrace_decomp"))
        .arg(hermes_worker::HELPER_ARG)
        .arg(engine)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut next =
        || -> serde_json::Value { serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap() };
    assert_eq!(next()["ready"], true);
    let bytes = sample_bytes();
    writeln!(stdin, r#"{{"op":"decompile","id":0}}"#).unwrap();
    assert_eq!(next()["error"], "no bundle is open");
    writeln!(stdin, r#"{{"op":"open","size":4}}"#).unwrap();
    stdin.write_all(b"junk").unwrap();
    assert!(next()["error"].is_string());
    writeln!(stdin, r#"{{"op":"open","size":{}}}"#, bytes.len()).unwrap();
    stdin.write_all(&bytes).unwrap();
    assert_eq!(next()["ok"], true);
    writeln!(stdin, r#"{{"op":"decompile","id":0}}"#).unwrap();
    assert!(next()["text"].is_string());
    // The engine is gone: so is the worker.
    drop(stdin);
    assert!(child.wait().unwrap().success());
}
