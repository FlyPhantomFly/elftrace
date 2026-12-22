//! Client side of `elftrace-decomp`, the decompiler helper process.
//!
//! The Ghidra decompiler (`libnative_rt.so`) is C++ with no thread-safety or
//! input-validation promises; in 2.0.0 a fault inside it took the whole app
//! down, and a hang held every caller. On a device the app ships the helper as
//! `libelftrace_decomp.so` next to the other libraries (Android extracts it as
//! an executable), and this module runs the decompiler there instead:
//!
//! - one request/reply line of JSON each way over the child's stdin/stdout;
//! - every call has a deadline, and an MCP request that is cancelled stops
//!   waiting at once; either way the child is killed, the call fails (the
//!   caller falls back to the in-house decompiler) and the next call starts a
//!   fresh child, whose [`Helper::generation`] tells the image cache to reload;
//! - the child's stderr is drained into a bounded tail for `server_status`,
//!   and `{"progress": "..."}` lines are forwarded to the current MCP request
//!   while the reply is pending;
//! - a crash is just a closed pipe: same recovery.
//!
//! Without the helper binary (desktop builds, tests) the decompiler is loaded
//! in-process as before.

use serde_json::{json, Value};
use std::ffi::c_int;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// File name the app ships the helper under: `lib*.so`, so the package manager
/// extracts it with the other native libraries.
pub const HELPER_NAME: &str = "libelftrace_decomp.so";
const LIB_NAME: &str = "libnative_rt.so";
/// The same two beside a desktop `elftrace-mcp`.
const DESKTOP_HELPER_NAME: &str = "elftrace_decomp";
const DESKTOP_LIB_NAME: &str = if cfg!(target_os = "macos") {
    "libnative_rt.dylib"
} else {
    LIB_NAME
};

/// Loading an image builds the architecture from the sleigh spec, which takes
/// a while on a phone the first time.
const OPEN_TIMEOUT: Duration = Duration::from_secs(300);
/// One function. A decompile that runs this long is treated as hung.
const DECOMPILE_TIMEOUT: Duration = Duration::from_secs(120);
const SETTER_TIMEOUT: Duration = Duration::from_secs(30);
const START_TIMEOUT: Duration = Duration::from_secs(20);
/// How much of the helper's stderr is kept for `server_status`.
pub const STDERR_TAIL_LIMIT: usize = 4096;
/// How often a blocked call checks its deadline, cancel flag and request budget.
const POLL_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Clone, Copy, Default, Debug)]
pub struct Caps {
    pub signature: bool,
    pub context: bool,
    pub jni_slots: bool,
    pub jumptable: bool,
}

struct Proc {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The changing part of the helper's health report: restart count and the
/// tail of what it wrote to stderr (its own diagnostics plus anything the
/// decompiler library printed). Shared with the drain thread of every child,
/// so the tail survives restarts.
#[derive(Default)]
struct Shared {
    restarts: u64,
    stderr_tail: Vec<u8>,
}

/// What `server_status` reports while the helper process is the backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub helper: String,
    pub restarts: u64,
    pub stderr_tail: String,
}

pub struct Helper {
    exe: PathBuf,
    lib: PathBuf,
    proc: parking_lot::Mutex<Option<Proc>>,
    caps: Mutex<Option<Caps>>,
    generation: AtomicU64,
    shared: Arc<Mutex<Shared>>,
}

/// The helper in use and its health, for `server_status`.
pub fn status() -> Option<Status> {
    let status = STATUS.lock().ok()?;
    let (helper, shared) = status.as_ref()?;
    let shared = shared.lock().unwrap_or_else(|p| p.into_inner());
    Some(Status {
        helper: helper.clone(),
        restarts: shared.restarts,
        stderr_tail: bounded_tail(&shared.stderr_tail),
    })
}

static STATUS: Mutex<Option<(String, Arc<Mutex<Shared>>)>> = Mutex::new(None);

/// Append bytes to the bounded stderr tail, dropping the oldest bytes when it
/// grows past [`STDERR_TAIL_LIMIT`].
fn append_stderr(shared: &Mutex<Shared>, chunk: &[u8]) {
    let mut shared = shared.lock().unwrap_or_else(|p| p.into_inner());
    shared.stderr_tail.extend_from_slice(chunk);
    if shared.stderr_tail.len() > STDERR_TAIL_LIMIT {
        let drop = shared.stderr_tail.len() - STDERR_TAIL_LIMIT;
        shared.stderr_tail.drain(..drop);
    }
}

/// Lossy UTF-8 view of the tail, capped at the byte limit even when invalid
/// bytes expand to replacement characters.
fn bounded_tail(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut end = text.len().min(STDERR_TAIL_LIMIT);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

impl Helper {
    /// The helper next to this library (or `ELFTRACE_DECOMP_HELPER`), if
    /// both it and the decompiler library exist. `ELFTRACE_DECOMP_INPROCESS=1`
    /// forces the old in-process path.
    pub fn locate() -> Option<Self> {
        if std::env::var_os("ELFTRACE_DECOMP_INPROCESS").is_some_and(|v| v == "1") {
            return None;
        }
        let (exe, lib) = match std::env::var_os("ELFTRACE_DECOMP_HELPER") {
            Some(exe) => {
                let exe = PathBuf::from(exe);
                let lib = std::env::var_os("ELFTRACE_DECOMP_LIB")
                    .map(PathBuf::from)
                    .or_else(|| exe.parent().map(|d| d.join(LIB_NAME)))?;
                (exe, lib)
            }
            None => {
                let packaged = own_library_dir()
                    .map(|dir| (dir.join(HELPER_NAME), dir.join(LIB_NAME)))
                    .filter(|(exe, _)| exe.is_file());
                match packaged {
                    Some(files) => files,
                    None => {
                        let dir = crate::install::dir()?;
                        (dir.join(DESKTOP_HELPER_NAME), dir.join(DESKTOP_LIB_NAME))
                    }
                }
            }
        };
        if !exe.is_file() || !lib.is_file() {
            return None;
        }
        let shared = Arc::new(Mutex::new(Shared::default()));
        if let Ok(mut status) = STATUS.lock() {
            *status = Some((exe.display().to_string(), Arc::clone(&shared)));
        }
        Some(Self {
            exe,
            lib,
            proc: parking_lot::Mutex::new(None),
            caps: Mutex::new(None),
            generation: AtomicU64::new(0),
            shared,
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    fn spawn(&self) -> Option<Proc> {
        let mut child = Command::new(&self.exe)
            .arg(&self.lib)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .ok()?;
        let stdin = child.stdin.take()?;
        let stdout = child.stdout.take()?;
        let stderr = child.stderr.take()?;
        let (tx, lines) = std::sync::mpsc::channel();
        let reader = std::thread::Builder::new()
            .name("decomp-helper-reader".into())
            .spawn(move || {
                for line in BufReader::new(stdout).lines() {
                    let Ok(line) = line else { break };
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            });
        let shared = Arc::clone(&self.shared);
        let stderr_reader = std::thread::Builder::new()
            .name("decomp-helper-stderr".into())
            .spawn(move || {
                let mut pipe = stderr;
                let mut buf = [0u8; 1024];
                loop {
                    match pipe.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => append_stderr(&shared, &buf[..n]),
                    }
                }
            });
        if reader.is_err() || stderr_reader.is_err() {
            // No reader means the pipe would fill and stall the child; kill it
            // rather than leaving an orphan behind.
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        let proc = Proc {
            child,
            stdin,
            lines,
        };
        // The first line says whether the library loaded. Poll so a cancel or
        // deadline during startup does not wait out the whole start timeout.
        let started = Instant::now();
        loop {
            match proc.lines.recv_timeout(POLL_INTERVAL) {
                Ok(line) => {
                    let ready = serde_json::from_str::<Value>(&line)
                        .ok()
                        .and_then(|v| v.get("ready").and_then(Value::as_bool))
                        == Some(true);
                    return ready.then_some(proc);
                }
                Err(RecvTimeoutError::Disconnected) => return None,
                Err(RecvTimeoutError::Timeout) => {
                    if started.elapsed() >= START_TIMEOUT
                        || crate::request::cancelled()
                        || crate::request::timed_out()
                    {
                        return None;
                    }
                }
            }
        }
    }

    /// Kill the child (if any) and make the next call start a fresh one.
    fn reset(&self, slot: &mut Option<Proc>) {
        if slot.take().is_some() {
            self.generation.fetch_add(1, Ordering::Relaxed);
            let mut shared = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            shared.restarts += 1;
        }
    }

    /// One request, one reply. `None` when the child could not start, died,
    /// timed out, or the MCP request was cancelled or ran past its budget; the
    /// child is then gone, except when the budget was already spent before
    /// anything was sent.
    fn call(&self, request: Value, timeout: Duration) -> Option<Value> {
        // A request whose deadline (or cancel) arrived before sending has no
        // work to do and must not cost the idle helper its loaded image.
        if crate::request::cancelled() || crate::request::timed_out() {
            return None;
        }
        let mut slot = crate::request::lock_unless_stopped(&self.proc)?;
        if slot.is_none() {
            // A fresh child holds no image: the cache key must change even if
            // the previous child ended without a call noticing.
            *slot = Some(self.spawn()?);
            self.generation.fetch_add(1, Ordering::Relaxed);
        }
        let proc = slot.as_mut()?;
        if writeln!(proc.stdin, "{request}")
            .and_then(|_| proc.stdin.flush())
            .is_err()
        {
            self.reset(&mut slot);
            return None;
        }
        let started = Instant::now();
        loop {
            let stop = |started: &Instant| {
                started.elapsed() >= timeout
                    || crate::request::cancelled()
                    || crate::request::timed_out()
            };
            match proc.lines.recv_timeout(POLL_INTERVAL) {
                Ok(line) => {
                    let Ok(value) = serde_json::from_str::<Value>(&line) else {
                        // Whether this was the reply is unknown. Keeping the
                        // helper would hand the next call this call's answer.
                        self.reset(&mut slot);
                        return None;
                    };
                    if let Some(message) = value.get("progress").and_then(Value::as_str) {
                        // A progress note, not the reply: surface it on the
                        // MCP request and keep waiting for the answer.
                        crate::request::note(message);
                        if stop(&started) {
                            self.reset(&mut slot);
                            return None;
                        }
                        continue;
                    }
                    return Some(value);
                }
                Err(RecvTimeoutError::Disconnected) => {
                    // Crashed: a closed pipe, nothing else.
                    self.reset(&mut slot);
                    return None;
                }
                Err(RecvTimeoutError::Timeout) => {
                    if stop(&started) {
                        self.reset(&mut slot);
                        return None;
                    }
                }
            }
        }
    }

    fn rc(&self, request: Value, timeout: Duration) -> c_int {
        self.call(request, timeout)
            .and_then(|v| v.get("rc").and_then(Value::as_i64))
            .map(|rc| rc as c_int)
            .unwrap_or(-1)
    }

    pub fn caps(&self) -> Caps {
        if let Some(caps) = *self.caps.lock().unwrap_or_else(|p| p.into_inner()) {
            return caps;
        }
        let Some(reply) = self.call(json!({"op": "caps"}), SETTER_TIMEOUT) else {
            return Caps::default();
        };
        let flag = |name: &str| {
            reply
                .pointer(&format!("/caps/{name}"))
                .and_then(Value::as_bool)
                == Some(true)
        };
        let caps = Caps {
            signature: flag("signature"),
            context: flag("context"),
            jni_slots: flag("jni_slots"),
            jumptable: flag("jumptable"),
        };
        *self.caps.lock().unwrap_or_else(|p| p.into_inner()) = Some(caps);
        caps
    }

    pub fn open(&self, home: &str, xml: &str) -> c_int {
        self.rc(
            json!({"op": "open", "home": home, "xml": xml}),
            OPEN_TIMEOUT,
        )
    }

    pub fn decompile(&self, address: u64, name: &str) -> Option<String> {
        let reply = self.call(
            json!({"op": "decompile", "addr": address, "name": name}),
            DECOMPILE_TIMEOUT,
        )?;
        reply
            .get("text")
            .and_then(Value::as_str)
            .map(str::to_string)
    }

    pub fn set_signature(&self, name: &str, ret: c_int, kinds: &[c_int]) {
        self.rc(
            json!({"op": "signature", "name": name, "ret": ret, "kinds": kinds}),
            SETTER_TIMEOUT,
        );
    }

    pub fn set_context(&self, reg: &str, value: i64, lo: u64, hi: u64) {
        self.rc(
            json!({"op": "context", "reg": reg, "value": value, "lo": lo, "hi": hi}),
            SETTER_TIMEOUT,
        );
    }

    pub fn set_jni_slots(&self, names: &[String]) {
        self.rc(json!({"op": "jni_slots", "names": names}), SETTER_TIMEOUT);
    }

    pub fn set_jumptable(&self, at: u64, start: u64, targets: &[u64]) {
        self.rc(
            json!({"op": "jumptable", "at": at, "start": start, "targets": targets}),
            SETTER_TIMEOUT,
        );
    }
}

/// Directory of the shared object this code is in (`libelftrace.so`). When
/// Android loads the library straight from the APK the path is inside the
/// archive (`base.apk!/lib/...`), no helper file exists there, and `locate`
/// falls back to the in-process decompiler.
pub(crate) fn own_library_dir() -> Option<PathBuf> {
    let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
    let here = own_library_dir as *const ();
    if unsafe { libc::dladdr(here as *const libc::c_void, &mut info) } == 0
        || info.dli_fname.is_null()
    {
        return None;
    }
    let path = unsafe { std::ffi::CStr::from_ptr(info.dli_fname) }
        .to_string_lossy()
        .into_owned();
    Path::new(&path).parent().map(Path::to_path_buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stderr_tail_keeps_the_newest_bytes_and_stays_bounded() {
        let shared = Mutex::new(Shared::default());
        append_stderr(&shared, b"oldest ");
        append_stderr(&shared, &vec![b'x'; STDERR_TAIL_LIMIT]);
        let guard = shared.lock().unwrap();
        assert_eq!(guard.stderr_tail.len(), STDERR_TAIL_LIMIT);
        assert!(guard.stderr_tail.iter().all(|&b| b == b'x'));
        drop(guard);
        append_stderr(&shared, b"newest");
        let status = bounded_tail(&shared.lock().unwrap().stderr_tail);
        assert_eq!(status.len(), STDERR_TAIL_LIMIT);
        assert!(status.ends_with("newest"));
        assert!(status.starts_with('x'));
    }

    #[test]
    fn invalid_utf8_in_the_tail_is_replaced_within_the_limit() {
        let mut bytes = vec![0xff; 32];
        bytes.extend_from_slice(b"tail");
        let text = bounded_tail(&bytes);
        assert!(text.len() <= STDERR_TAIL_LIMIT);
        assert!(text.ends_with("tail"));
        assert!(text.contains('\u{fffd}'));
    }
}
