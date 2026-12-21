//! Per-request state for the MCP server: cancellation and progress.
//!
//! Every `tools/call` registers a [`RequestState`] under its JSON-RPC id and
//! installs it as the current request of the thread that runs it. Code with a
//! long loop calls [`check`] (returns an error once the client cancelled) and
//! [`progress`] (work done / total). `notifications/cancelled` from the client
//! sets the flag through [`cancel`]; the HTTP layer reads the progress to send
//! `notifications/progress`, and cancels the request when the client hangs up.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// The message a cancelled tool call returns.
pub const CANCELLED: &str = "cancelled by the client";

#[derive(Debug)]
pub struct RequestState {
    cancelled: AtomicBool,
    done: AtomicU64,
    total: AtomicU64,
    message: Mutex<String>,
    pub tool: String,
    pub started: Instant,
}

impl RequestState {
    pub fn new(tool: &str) -> Arc<Self> {
        Arc::new(Self {
            cancelled: AtomicBool::new(false),
            done: AtomicU64::new(0),
            total: AtomicU64::new(0),
            message: Mutex::new(String::new()),
            tool: tool.to_string(),
            started: Instant::now(),
        })
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    /// `(done, total, message)`; `total` 0 means unknown.
    pub fn progress(&self) -> (u64, u64, String) {
        (
            self.done.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed),
            self.message
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
        )
    }
}

std::thread_local! {
    static CURRENT: RefCell<Option<Arc<RequestState>>> = const { RefCell::new(None) };
}

struct Entry {
    session: String,
    key: String,
    state: Arc<RequestState>,
}

static REGISTRY: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

/// Run `f` with `state` as this thread's current request.
pub fn with_request<R>(state: &Arc<RequestState>, f: impl FnOnce() -> R) -> R {
    let previous = CURRENT.with(|current| current.borrow_mut().replace(Arc::clone(state)));
    struct Restore(Option<Arc<RequestState>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            CURRENT.with(|current| *current.borrow_mut() = previous);
        }
    }
    let _restore = Restore(previous);
    f()
}

/// This thread's current request, if any.
pub fn current() -> Option<Arc<RequestState>> {
    CURRENT.with(|current| current.borrow().clone())
}

/// True once the client cancelled the current request.
pub fn cancelled() -> bool {
    current().is_some_and(|state| state.is_cancelled())
}

/// `Err` once the client cancelled the current request: `?` it in long loops.
pub fn check() -> Result<(), String> {
    if cancelled() {
        Err(CANCELLED.to_string())
    } else {
        Ok(())
    }
}

/// Report progress for the current request (`total` 0 = unknown).
pub fn progress(done: u64, total: u64, message: &str) {
    if let Some(state) = current() {
        state.done.store(done, Ordering::Relaxed);
        state.total.store(total, Ordering::Relaxed);
        if !message.is_empty() {
            *state.message.lock().unwrap_or_else(|p| p.into_inner()) = message.to_string();
        }
    }
}

/// The registry key for a JSON-RPC id (numbers and strings are distinct ids).
pub fn key(id: &serde_json::Value) -> String {
    id.to_string()
}

/// Register a running request so `notifications/cancelled` can reach it.
/// The returned guard unregisters it. `session` scopes the id: two MCP
/// clients both number their requests from 1, and a cancel from one must not
/// stop the other's call with the same id.
pub fn register_in(session: &str, id: &serde_json::Value, state: &Arc<RequestState>) -> Registered {
    let key = key(id);
    REGISTRY
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(Entry {
            session: session.to_string(),
            key: key.clone(),
            state: Arc::clone(state),
        });
    Registered {
        session: session.to_string(),
        key,
        state: Arc::clone(state),
    }
}

/// Register on the default (stdio or session-less) client.
pub fn register(id: &serde_json::Value, state: &Arc<RequestState>) -> Registered {
    register_in("", id, state)
}

pub struct Registered {
    session: String,
    key: String,
    state: Arc<RequestState>,
}

impl Drop for Registered {
    fn drop(&mut self) {
        let mut registry = REGISTRY.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(pos) = registry.iter().position(|entry| {
            entry.session == self.session
                && entry.key == self.key
                && Arc::ptr_eq(&entry.state, &self.state)
        }) {
            registry.remove(pos);
        }
    }
}

/// Cancel every running request with this id in `session`. Returns how many
/// were found.
pub fn cancel_in(session: &str, id: &serde_json::Value) -> usize {
    let key = key(id);
    let registry = REGISTRY.lock().unwrap_or_else(|p| p.into_inner());
    let mut found = 0;
    for entry in registry
        .iter()
        .filter(|entry| entry.session == session && entry.key == key)
    {
        entry.state.cancel();
        found += 1;
    }
    found
}

/// Cancel every running request of a client session (used when its session
/// is deleted). Returns how many were found.
pub fn cancel_session(session: &str) -> usize {
    let registry = REGISTRY.lock().unwrap_or_else(|p| p.into_inner());
    let mut found = 0;
    for entry in registry.iter().filter(|entry| entry.session == session) {
        entry.state.cancel();
        found += 1;
    }
    found
}

/// Cancel every running request with this id in the default session.
pub fn cancel(id: &serde_json::Value) -> usize {
    cancel_in("", id)
}

/// Snapshot of one session's running requests:
/// `(id, tool, seconds, done, total)`.
pub fn running_in(session: &str) -> Vec<(String, String, u64, u64, u64)> {
    snapshot(|entry| entry.session == session)
}

/// Snapshot of every running request in the process (the app's activity
/// panel), same tuple layout.
pub fn running_all() -> Vec<(String, String, u64, u64, u64)> {
    snapshot(|_| true)
}

/// Snapshot of the default session's running requests.
pub fn running() -> Vec<(String, String, u64, u64, u64)> {
    running_in("")
}

fn snapshot(filter: impl Fn(&Entry) -> bool) -> Vec<(String, String, u64, u64, u64)> {
    let registry = REGISTRY.lock().unwrap_or_else(|p| p.into_inner());
    registry
        .iter()
        .filter(|entry| filter(entry))
        .map(|entry| {
            let (done, total, _) = entry.state.progress();
            (
                entry.key.clone(),
                entry.state.tool.clone(),
                entry.state.started.elapsed().as_secs(),
                done,
                total,
            )
        })
        .collect()
}
