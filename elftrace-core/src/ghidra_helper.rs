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
//! - a crash is just a closed pipe: same recovery.
//!
//! Without the helper binary (desktop builds, tests) the decompiler is loaded
//! in-process as before.

use serde_json::{json, Value};
use std::ffi::c_int;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// File name the app ships the helper under: `lib*.so`, so the package manager
/// extracts it with the other native libraries.
pub const HELPER_NAME: &str = "libelftrace_decomp.so";
const LIB_NAME: &str = "libnative_rt.so";

/// Loading an image builds the architecture from the sleigh spec, which takes
/// a while on a phone the first time.
const OPEN_TIMEOUT: Duration = Duration::from_secs(300);
/// One function. A decompile that runs this long is treated as hung.
const DECOMPILE_TIMEOUT: Duration = Duration::from_secs(120);
const SETTER_TIMEOUT: Duration = Duration::from_secs(30);
const START_TIMEOUT: Duration = Duration::from_secs(20);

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

pub struct Helper {
    exe: PathBuf,
    lib: PathBuf,
    proc: Mutex<Option<Proc>>,
    caps: Mutex<Option<Caps>>,
    generation: AtomicU64,
    /// Calls that ended with the child killed or dead, for `server_status`.
    restarts: AtomicU64,
}

/// Counters for status reports: `(helper in use, restarts)`.
pub fn status() -> Option<(String, u64)> {
    STATUS.lock().ok().and_then(|s| s.clone())
}

static STATUS: Mutex<Option<(String, u64)>> = Mutex::new(None);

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
                let dir = own_library_dir()?;
                (dir.join(HELPER_NAME), dir.join(LIB_NAME))
            }
        };
        if !exe.is_file() || !lib.is_file() {
            return None;
        }
        if let Ok(mut status) = STATUS.lock() {
            *status = Some((exe.display().to_string(), 0));
        }
        Some(Self {
            exe,
            lib,
            proc: Mutex::new(None),
            caps: Mutex::new(None),
            generation: AtomicU64::new(0),
            restarts: AtomicU64::new(0),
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
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let stdin = child.stdin.take()?;
        let stdout = child.stdout.take()?;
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
        if reader.is_err() {
            // No reader means the stdout pipe would fill and stall the child;
            // kill it rather than leaving an orphan behind.
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        let proc = Proc {
            child,
            stdin,
            lines,
        };
        // The first line says whether the library loaded.
        match proc.lines.recv_timeout(START_TIMEOUT) {
            Ok(line)
                if serde_json::from_str::<Value>(&line)
                    .ok()
                    .and_then(|v| v.get("ready").and_then(Value::as_bool))
                    == Some(true) =>
            {
                Some(proc)
            }
            _ => None,
        }
    }

    /// Kill the child (if any) and make the next call start a fresh one.
    fn reset(&self, slot: &mut Option<Proc>) {
        if slot.take().is_some() {
            self.generation.fetch_add(1, Ordering::Relaxed);
            let restarts = self.restarts.fetch_add(1, Ordering::Relaxed) + 1;
            if let Ok(mut status) = STATUS.lock() {
                if let Some(s) = status.as_mut() {
                    s.1 = restarts;
                }
            }
        }
    }

    /// One request, one reply. `None` when the child could not start, died,
    /// timed out, or the MCP request was cancelled; the child is then gone.
    fn call(&self, request: Value, timeout: Duration) -> Option<Value> {
        let mut slot = self.proc.lock().unwrap_or_else(|p| p.into_inner());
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
            match proc.lines.recv_timeout(Duration::from_millis(200)) {
                Ok(line) => return serde_json::from_str(&line).ok(),
                Err(RecvTimeoutError::Disconnected) => {
                    // Crashed: a closed pipe, nothing else.
                    self.reset(&mut slot);
                    return None;
                }
                Err(RecvTimeoutError::Timeout) => {
                    if started.elapsed() >= timeout || crate::request::cancelled() {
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
fn own_library_dir() -> Option<PathBuf> {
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
