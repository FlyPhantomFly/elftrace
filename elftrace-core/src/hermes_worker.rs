//! Runs hermes-decomp in a process of its own, so a cancel can end it.
//!
//! hermes-decomp cannot be stopped inside a function, and a few functions of a
//! large bundle take minutes. A thread that is abandoned keeps a core busy
//! until it is done; a process is killed. It also keeps a stack overflow in
//! the decompiler from taking the app down.
//!
//! The worker is this engine again, started through an executable that exists
//! anyway: on a device the decompiler helper (`libelftrace_decomp.so
//! --hermes libelftrace.so`), on a desktop `elftrace-mcp --hermes-worker`.
//! Without either (the unit tests, other embedders) hermes-decomp runs on a
//! thread, as before.
//!
//! Protocol, over the child's stdin and stdout: one JSON object per line.
//! `{"op": "open", "size": n}` is followed by the `n` bytes of the bundle, and
//! answered with `{"ok": true}` or `{"error": s}`; `{"op": "decompile",
//! "id": n}` with `{"text": s}` or `{"error": s}`. The first line the child
//! writes is `{"ready": true}`. It exits when its stdin closes, also in the
//! middle of a function.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::FromRawFd;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The argument that turns `elftrace-mcp` into a worker.
pub const WORKER_ARG: &str = "--hermes-worker";
/// The argument that makes the decompiler helper load the engine instead.
pub const HELPER_ARG: &str = "--hermes";
const ENGINE_NAME: &str = "libelftrace.so";
const START_TIMEOUT: Duration = Duration::from_secs(20);
/// How often a waiting call looks at its cancel flag and deadline.
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Names one state of a bundle's bytes. Sessions over the same bytes share it;
/// a patch makes a new one. The idle worker that holds the bundle ends with it.
pub struct Image(u64);

impl Image {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        let mut idle = IDLE.lock().unwrap_or_else(|p| p.into_inner());
        let ended = idle.take_if(|worker| worker.image == self.0);
        drop(idle);
        drop(ended);
    }
}

/// `Err` once the request was cancelled or has used up its time.
fn stopped() -> Result<(), String> {
    crate::request::check()?;
    match crate::request::timed_out() {
        true => Err("the decompiler was stopped at the deadline".to_string()),
        false => Ok(()),
    }
}

struct Worker {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    /// The [`Image`] it has open; 0 before the first.
    image: u64,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One worker is kept between calls: opening a large bundle costs more than
/// most functions. Calls that overlap start their own.
static IDLE: Mutex<Option<Worker>> = Mutex::new(None);

/// Why a call has no answer from the worker.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// There is no worker to run it in; the caller does it itself.
    Unavailable,
    /// The answer is this error: hermes-decomp's own, a cancel, or a crash.
    Failed(String),
}

fn command() -> Option<Command> {
    if std::env::var_os("ELFTRACE_DECOMP_INPROCESS").is_some_and(|v| v == "1") {
        return None;
    }
    if let Some(exe) = std::env::var_os("ELFTRACE_HERMES_WORKER") {
        let mut command = Command::new(exe);
        command.arg(WORKER_ARG);
        return Some(command);
    }
    if let Some(dir) = crate::ghidra_helper::own_library_dir() {
        let (exe, engine): (PathBuf, PathBuf) = (
            dir.join(crate::ghidra_helper::HELPER_NAME),
            dir.join(ENGINE_NAME),
        );
        if exe.is_file() && engine.is_file() {
            let mut command = Command::new(exe);
            command.arg(HELPER_ARG).arg(engine);
            return Some(command);
        }
    }
    let exe = std::env::current_exe().ok()?;
    if exe.file_stem()? != "elftrace-mcp" {
        return None;
    }
    let mut command = Command::new(exe);
    command.arg(WORKER_ARG);
    Some(command)
}

fn start() -> Option<Worker> {
    let mut child = command()?
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (stdin, stdout) = (child.stdin.take(), child.stdout.take());
    let (tx, lines) = std::sync::mpsc::channel();
    let reader = stdout.map(|stdout| {
        std::thread::Builder::new()
            .name("hbc-reader".into())
            .spawn(move || {
                for line in BufReader::new(stdout).lines() {
                    let Ok(line) = line else { break };
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            })
    });
    let (Some(stdin), Some(Ok(_))) = (stdin, reader) else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let worker = Worker {
        child,
        stdin,
        lines,
        image: 0,
    };
    let ready = worker.lines.recv_timeout(START_TIMEOUT).ok()?;
    let ready: Value = serde_json::from_str(&ready).ok()?;
    (ready["ready"] == true).then_some(worker)
}

impl Worker {
    /// The reply to the request just sent. Any `Err` leaves the worker in the
    /// middle of something: the caller drops it, which kills it.
    fn wait(&self, doing: &str) -> Result<Value, String> {
        let started = Instant::now();
        let mut shown = u64::MAX;
        loop {
            match self.lines.recv_timeout(POLL_INTERVAL) {
                Ok(line) => {
                    return serde_json::from_str(&line)
                        .map_err(|e| format!("{doing}: the worker answered nonsense ({e})"))
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(format!("{doing}: the decompiler process crashed"))
                }
                Err(RecvTimeoutError::Timeout) => {
                    stopped()?;
                    let seconds = started.elapsed().as_secs();
                    if seconds != shown {
                        shown = seconds;
                        crate::request::progress(seconds, 0, doing);
                    }
                }
            }
        }
    }

    fn open(&mut self, image: &Image, bytes: &[u8]) -> Result<(), String> {
        let doing = "opening the bundle in the decompiler process";
        self.image = 0;
        // The child reads the bundle as fast as it is written; only then does
        // it parse, so a cancel waits for the copy at most.
        writeln!(self.stdin, "{}", json!({"op": "open", "size": bytes.len()}))
            .and_then(|_| self.stdin.write_all(bytes))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("{doing}: {e}"))?;
        match self.wait(doing)?["error"].as_str() {
            Some(error) => Err(format!("{doing}: {error}")),
            None => {
                self.image = image.0;
                Ok(())
            }
        }
    }

    /// The outer error means the worker is gone (and why); the inner one is
    /// its answer about this function. A worker that answered is kept.
    fn decompile(mut self, id: u32) -> Result<Result<String, String>, String> {
        let doing = format!("decompiling function {id}");
        writeln!(self.stdin, "{}", json!({"op": "decompile", "id": id}))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("{doing}: {e}"))?;
        let reply = self.wait(&doing)?;
        let previous = IDLE.lock().unwrap_or_else(|p| p.into_inner()).replace(self);
        drop(previous);
        Ok(match (reply["text"].as_str(), reply["error"].as_str()) {
            (Some(text), _) => Ok(text.to_string()),
            (None, Some(error)) => Err(error.to_string()),
            (None, None) => Err(format!("{doing}: an empty answer")),
        })
    }
}

/// Decompile function `id` of the bundle `bytes` in the worker process.
pub fn decompile(image: &Image, bytes: &[u8], id: u32) -> Result<String, Failure> {
    stopped().map_err(Failure::Failed)?;
    let idle = IDLE.lock().unwrap_or_else(|p| p.into_inner()).take();
    // Another bundle's worker goes first, to free its memory.
    if let Some(worker) = idle.filter(|worker| worker.image == image.0) {
        match worker.decompile(id) {
            Ok(text) => return text.map_err(Failure::Failed),
            // Android may end an idle process at any time; that says nothing
            // about this function, so it gets a fresh one. A cancel does not.
            Err(_) if stopped().is_ok() => {}
            Err(error) => return Err(Failure::Failed(error)),
        }
    }
    let mut worker = start().ok_or(Failure::Unavailable)?;
    worker.open(image, bytes).map_err(Failure::Failed)?;
    worker
        .decompile(id)
        .and_then(|text| text)
        .map_err(Failure::Failed)
}

/// The process id of the worker kept between calls, for the tests.
#[doc(hidden)]
pub fn idle_pid() -> Option<u32> {
    let idle = IDLE.lock().unwrap_or_else(|p| p.into_inner());
    idle.as_ref().map(|worker| worker.child.id())
}

/// The worker's side: serve requests on stdin until it closes.
pub fn serve() -> i32 {
    // The protocol gets a private copy of stdout; whatever a library prints
    // goes to stderr instead of into a reply.
    let protocol = unsafe { libc::dup(1) };
    if protocol < 0 || unsafe { libc::dup2(2, 1) } < 0 {
        return 2;
    }
    let mut out = unsafe { std::fs::File::from_raw_fd(protocol) };
    if writeln!(out, "{}", json!({"ready": true})).is_err() {
        return 1;
    }
    enum Job {
        Open(Vec<u8>),
        Decompile(u32),
    }
    let (tx, jobs) = std::sync::mpsc::channel::<Job>();
    let started = std::thread::Builder::new()
        .name("hbc-serve".into())
        .spawn(move || {
            let mut bundle = None;
            for job in jobs {
                let reply = match job {
                    Job::Open(bytes) => {
                        // The old bundle goes first: two may not fit.
                        drop(bundle.take());
                        match crate::hermes::HermesBundle::open(bytes, "") {
                            Ok(opened) => {
                                bundle = Some(opened);
                                json!({"ok": true})
                            }
                            Err(error) => json!({"error": error}),
                        }
                    }
                    Job::Decompile(id) => match &bundle {
                        Some(bundle) => match bundle.decompile_here(id) {
                            Ok(text) => json!({"text": text}),
                            Err(error) => json!({"error": error}),
                        },
                        None => json!({"error": "no bundle is open"}),
                    },
                };
                if writeln!(out, "{reply}").is_err() {
                    std::process::exit(1);
                }
            }
        });
    if started.is_err() {
        return 2;
    }
    // This thread only reads, so it sees the pipe close (the engine is gone)
    // while a function is still being decompiled, and ends the process.
    let mut input = BufReader::new(std::io::stdin().lock());
    let mut line = String::new();
    loop {
        line.clear();
        if !matches!(input.read_line(&mut line), Ok(n) if n > 0) {
            return 0;
        }
        let Ok(request) = serde_json::from_str::<Value>(&line) else {
            return 1;
        };
        let job = match request["op"].as_str() {
            Some("open") => {
                let size = request["size"].as_u64().unwrap_or(0);
                let mut bytes = Vec::new();
                match input.by_ref().take(size).read_to_end(&mut bytes) {
                    Ok(read) if read as u64 == size => Job::Open(bytes),
                    _ => return 0,
                }
            }
            Some("decompile") => Job::Decompile(request["id"].as_u64().unwrap_or(0) as u32),
            _ => return 1,
        };
        if tx.send(job).is_err() {
            return 1;
        }
    }
}

/// Entry point for the decompiler helper, which loads this library and calls
/// it by name.
#[no_mangle]
pub extern "C" fn elftrace_hermes_worker() -> i32 {
    std::panic::catch_unwind(serve).unwrap_or(1)
}
