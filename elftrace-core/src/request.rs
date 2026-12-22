//! Per-request state for the MCP server: cancellation, progress and deadlines.
//!
//! Every `tools/call` registers a [`RequestState`] under its JSON-RPC id and
//! installs it as the current request of the thread that runs it. Code with a
//! long loop calls [`check`] (returns an error once the call should stop) and
//! [`progress`] (work done / total). `notifications/cancelled` from the client
//! sets the flag through [`cancel`]; the HTTP layer reads the progress to send
//! `notifications/progress`, and cancels the request when the client hangs up.
//!
//! A tool with a `timeout_ms` argument sets a wall-clock budget with
//! [`set_timeout_ms`]. Past it [`check`] fails like after a cancel, with a
//! message of its own; [`cancelled`] and [`timed_out`] tell the two apart.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

/// The message a cancelled tool call returns.
pub const CANCELLED: &str = "cancelled by the client";
/// How the message of a call past its deadline starts.
const TIMED_OUT: &str = "timed out after";
/// Tokens used by the app's own JNI calls, which are not MCP requests. The
/// Android app creates one before a long native call and cancels it from the
/// UI thread; the native side then runs under it with [`with_token`].
static TOKENS: LazyLock<Mutex<HashMap<u64, Arc<RequestState>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_TOKEN: AtomicU64 = AtomicU64::new(0);

/// Reserve a fresh cancellation token. The state stays registered until
/// [`with_token`] has run, so a cancel that arrives during the call is seen.
pub fn token(tool: &str) -> u64 {
    let id = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed) + 1;
    let state = RequestState::new(tool);
    TOKENS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(id, state);
    id
}

/// Set the cancel flag on a token. Returns true when a token with that id was
/// still there; false when the call already finished (and the token went away).
pub fn cancel_token(token: u64) -> bool {
    let guard = TOKENS.lock().unwrap_or_else(|p| p.into_inner());
    match guard.get(&token) {
        Some(state) => {
            state.cancel();
            true
        }
        None => false,
    }
}

/// `(done, total, message)` of the call running under a token; `None` once it
/// has finished.
pub fn token_progress(token: u64) -> Option<(u64, u64, String)> {
    let guard = TOKENS.lock().unwrap_or_else(|p| p.into_inner());
    guard.get(&token).map(|state| state.progress())
}

/// Run `f` under the token's request state and drop the token afterwards, not
/// before: [`cancel_token`] has to find it while `f` runs.
/// A missing token is fine: the call just runs without a request.
pub fn with_token<R>(token: u64, f: impl FnOnce() -> R) -> R {
    struct Forget(u64);
    impl Drop for Forget {
        fn drop(&mut self) {
            TOKENS
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&self.0);
        }
    }
    let _forget = Forget(token);
    let state = TOKENS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&token)
        .cloned();
    match state {
        Some(state) => with_request(&state, f),
        None => f(),
    }
}

#[derive(Debug)]
pub struct RequestState {
    cancelled: AtomicBool,
    done: AtomicU64,
    total: AtomicU64,
    /// Wall-clock budget in milliseconds; 0 means none.
    timeout_ms: AtomicU64,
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
            timeout_ms: AtomicU64::new(0),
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

    /// Give this request a wall-clock budget measured from when it started.
    pub fn set_timeout_ms(&self, ms: u64) {
        self.timeout_ms.store(ms, Ordering::Relaxed);
    }

    pub fn timeout_ms(&self) -> Option<u64> {
        match self.timeout_ms.load(Ordering::Relaxed) {
            0 => None,
            ms => Some(ms),
        }
    }

    /// True once the request's own budget, if any, has run out.
    pub fn timed_out(&self) -> bool {
        match self.timeout_ms() {
            Some(ms) => self.started.elapsed() >= Duration::from_millis(ms),
            None => false,
        }
    }

    /// Time left before the request's deadline; `None` when it has no budget.
    pub fn remaining(&self) -> Option<Duration> {
        self.timeout_ms()
            .map(|ms| Duration::from_millis(ms).saturating_sub(self.started.elapsed()))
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
    /// Who asked, and so who may cancel by id.
    session: String,
    /// Whose files the call uses; mostly the same.
    workspace: String,
    key: String,
    state: Arc<RequestState>,
}

impl Entry {
    fn is_in(&self, session: &str) -> bool {
        self.session == session || self.workspace == session
    }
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

/// Give the current request a wall-clock budget in milliseconds.
pub fn set_timeout_ms(ms: u64) {
    if let Some(state) = current() {
        state.set_timeout_ms(ms);
    }
}

/// The current request's budget, if it has one.
pub fn timeout_ms() -> Option<u64> {
    current().and_then(|state| state.timeout_ms())
}

/// True once the current request has run past its own deadline.
pub fn timed_out() -> bool {
    current().is_some_and(|state| state.timed_out())
}

/// True once the work of the current request has no use: it was cancelled or
/// ran past its deadline. For code that cannot return an error; whoever called
/// it asks again and drops what came back.
pub fn stopped() -> bool {
    CURRENT.with(|current| {
        current
            .borrow()
            .as_ref()
            .is_some_and(|state| state.is_cancelled() || state.timed_out())
    })
}

/// Lock a mutex for the current request. `None` once the request [`stopped`],
/// also while someone else holds it: a caller with one second to spare must not wait
/// minutes for another client's decompile. Without a request it just waits.
pub fn lock_unless_stopped<T>(
    mutex: &parking_lot::Mutex<T>,
) -> Option<parking_lot::MutexGuard<'_, T>> {
    loop {
        let step = remaining()
            .unwrap_or(Duration::MAX)
            .min(Duration::from_millis(50));
        if let Some(guard) = mutex.try_lock_for(step) {
            return (!stopped()).then_some(guard);
        }
        if stopped() {
            return None;
        }
    }
}

/// Time left before the current request's deadline (`None` = no deadline).
pub fn remaining() -> Option<Duration> {
    current().and_then(|state| state.remaining())
}

/// `Err` once the current request was cancelled or ran past its deadline:
/// `?` it in long loops.
pub fn check() -> Result<(), String> {
    match current() {
        Some(state) if state.is_cancelled() => Err(CANCELLED.to_string()),
        Some(state) if state.timed_out() => Err(format!(
            "{TIMED_OUT} {} ms, the deadline of this call",
            state.timeout_ms().unwrap_or_default()
        )),
        _ => Ok(()),
    }
}

/// True for the errors [`check`] returns: the call was stopped, so no other
/// way to answer it is worth trying.
pub fn is_stop(error: &str) -> bool {
    error == CANCELLED || error.starts_with(TIMED_OUT)
}

/// Say what the current request is doing or waiting for, without touching its
/// counts.
pub fn note(message: &str) {
    if let Some(state) = current() {
        *state.message.lock().unwrap_or_else(|p| p.into_inner()) = message.to_string();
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
    register_for(session, session, id, state)
}

/// Like [`register_in`], for a call that `session` makes in another session's
/// files (a workspace). Only `session` can cancel it by id, but it counts as
/// running in both.
pub fn register_for(
    session: &str,
    workspace: &str,
    id: &serde_json::Value,
    state: &Arc<RequestState>,
) -> Registered {
    let key = key(id);
    REGISTRY
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(Entry {
            session: session.to_string(),
            workspace: workspace.to_string(),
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
    for entry in registry.iter().filter(|entry| entry.is_in(session)) {
        entry.state.cancel();
        found += 1;
    }
    found
}

/// Cancel every running request with this id in the default session.
pub fn cancel(id: &serde_json::Value) -> usize {
    cancel_in("", id)
}

/// One running request, for `server_status` and the app's activity panel.
#[derive(Debug, Clone)]
pub struct Running {
    pub id: String,
    pub tool: String,
    pub seconds: u64,
    pub done: u64,
    pub total: u64,
    /// Calls ahead of it at the decompiler; 0 has the turn, `None` is not
    /// waiting for it.
    pub queue: Option<usize>,
}

impl Running {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "tool": self.tool,
            "seconds": self.seconds,
            "done": self.done,
            "total": self.total,
            "queue_position": self.queue,
        })
    }
}

/// Snapshot of one session's running requests.
pub fn running_in(session: &str) -> Vec<Running> {
    snapshot(|entry| entry.is_in(session))
}

/// Snapshot of every running request in the process (the app's activity
/// panel).
pub fn running_all() -> Vec<Running> {
    snapshot(|_| true)
}

/// Snapshot of the default session's running requests.
pub fn running() -> Vec<Running> {
    running_in("")
}

fn snapshot(filter: impl Fn(&Entry) -> bool) -> Vec<Running> {
    let registry = REGISTRY.lock().unwrap_or_else(|p| p.into_inner());
    registry
        .iter()
        .filter(|entry| filter(entry))
        .map(|entry| {
            let (done, total, _) = entry.state.progress();
            Running {
                id: entry.key.clone(),
                tool: entry.state.tool.clone(),
                seconds: entry.state.started.elapsed().as_secs(),
                done,
                total,
                queue: crate::decompile_queue::position(&entry.state),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deadline_is_separate_from_a_client_cancel() {
        let state = RequestState::new("decompile");
        assert_eq!(state.timeout_ms(), None);
        assert_eq!(state.remaining(), None);
        assert!(!state.timed_out());

        state.set_timeout_ms(20);
        assert_eq!(state.timeout_ms(), Some(20));
        assert!(
            state.remaining().unwrap() <= Duration::from_millis(20),
            "remaining must count down from the start"
        );
        std::thread::sleep(Duration::from_millis(30));
        assert!(state.timed_out());
        assert_eq!(state.remaining(), Some(Duration::ZERO));
        assert!(!state.is_cancelled());

        // `check` stops for both, and says which it was.
        with_request(&state, || {
            assert!(timed_out());
            assert_eq!(timeout_ms(), Some(20));
            let late = check().unwrap_err();
            assert!(late.contains("20 ms") && is_stop(&late), "{late}");
            assert_ne!(late, CANCELLED);
            set_timeout_ms(0);
            assert_eq!(timeout_ms(), None);
            assert!(!timed_out());
            assert!(check().is_ok());
        });

        state.cancel();
        with_request(&state, || assert_eq!(check().unwrap_err(), CANCELLED));
    }
}

#[cfg(test)]
mod token_tests {
    use super::*;

    #[test]
    fn a_token_is_cancellable_while_the_call_is_running() {
        let token = token("app-decompile");
        with_token(token, || {
            assert!(!cancelled());
            // What the app's cancel button does, on another thread.
            assert!(std::thread::spawn(move || cancel_token(token))
                .join()
                .unwrap());
            assert!(cancelled());
        });
        assert!(!cancel_token(token), "gone once the call ended");
    }

    #[test]
    fn an_unknown_token_runs_without_a_request() {
        let state = with_token(0, current);
        assert!(state.is_none());
    }
}
