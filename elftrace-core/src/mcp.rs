//! MCP (Model Context Protocol) server for the elftrace analysis engine.
//!
//! Exposes the same analysis the Android app uses to an AI agent: ELF metadata,
//! symbols, disassembly, decompilation, xrefs, call hierarchy, the security
//! scanner, entropy, string extraction, function discovery and the JSON plugin
//! runtime, plus the Hermes bytecode set (`hbc_*`) for React Native bundles.
//! Transport is newline-delimited JSON-RPC 2.0 on stdio (what desktop clients
//! spawn) or Streamable HTTP (`elftrace-mcp --http`).
//!
//! Most tools only parse the target and return text. Tools listed in
//! `WRITE_TOOLS` change a session or write a file: the patch set and the
//! `hbc_` patches edit an in-memory copy, renames change the session symbol
//! table, `close_file` drops a cached session, and the save/export tools write
//! a new file — never the input. `tools/list` marks every one of them with
//! `readOnlyHint: false` so a client can gate them before calling.

use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

mod contracts;
mod offer;
mod packages;
mod stateless;

pub use contracts::strict_tools;

use crate::elf_parser::{arch_name, ElfContext};
use crate::emulator::{self, EmulationOptions, JavaEnv};
use crate::hermes::HermesBundle;
use crate::model::{CodeIns, SymsDTO};
use crate::pattern;

/// Newest protocol revision that opens with `initialize`. The one after it,
/// [`STATELESS_VERSION`], has no handshake and is served by [`stateless`].
pub const PROTOCOL_VERSION: &str = "2025-11-25";

/// Newest protocol revision this server implements.
pub const STATELESS_VERSION: &str = stateless::VERSION;

const SUPPORTED_PROTOCOL_VERSIONS: [&str; 4] =
    ["2024-11-05", "2025-03-26", "2025-06-18", PROTOCOL_VERSION];

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
/// Revisions before 2026-07-28 have a code of their own for this.
const RESOURCE_NOT_FOUND: i64 = -32002;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

/// Tool output cap, kept equal to the HTTP body limit. It used to be 400,000
/// bytes, which cut large Hermes replies (`hbc_decompile 0` on a real bundle is
/// over 418 KB) in the middle of their JSON, so no client could parse them.
/// Tools that can return a lot take `limit`/`offset` instead; this cap is only
/// a backstop, and a cut reply is now marked so a client does not parse it.
const MAX_RESULT_CHARS: usize = 16 * 1024 * 1024;

/// Parsed ELFs kept open per process. Analysis tools revisit the same file
/// constantly (decompile, xrefs, callers), and re-parsing a 100 MB `.so` for
/// every call would dominate the run time.
const MAX_CACHED_FILES: usize = 8;

/// Sessions with unsaved edits (or a request running on them) may push the
/// cache past [`MAX_CACHED_FILES`], but not past this.
const MAX_CACHED_FILES_HARD: usize = 16;

const MAX_HTTP_BODY: usize = 16 * 1024 * 1024;

/// Request line plus headers. Larger blocks get 431.
const MAX_HTTP_HEADER: usize = 64 * 1024;

/// Connections served at once (each holds a thread). Past this a new one gets
/// 503 straight away instead of another thread.
const MAX_HTTP_CONNECTIONS: usize = 64;

/// How long a client may take to send its request line and headers, all of it
/// together: a limit per read lets one byte every few seconds hold a place
/// forever.
const MAX_HEAD_TIME: Duration = Duration::from_secs(10);

/// The same for the body, which can be 16 MiB over slow Wi-Fi.
const MAX_BODY_TIME: Duration = Duration::from_secs(120);

/// Idle `GET /mcp` event streams held open at once. They carry only
/// keep-alives, so a client that opens one per reconnect cannot pin threads.
const MAX_SSE_STREAMS: usize = 8;

/// How long a request waits for a file another request is using before it
/// gives up with a "busy" error instead of hanging the client.
const BUSY_WAIT: Duration = Duration::from_secs(30);

/// Default wall-clock budget for one `decompile` call: enough for the helper's
/// image open (300 s) plus one function (120 s) when `timeout_ms` is omitted.
const DEFAULT_DECOMPILE_TIMEOUT_MS: u64 = 420_000;
/// Largest `timeout_ms` a client may pass to `decompile`.
const MAX_DECOMPILE_TIMEOUT_MS: u64 = 600_000;

/// Budget of one `export_code` call when `timeout_ms` is omitted, and the most
/// it may be: a large library takes the phone the better part of an hour.
const DEFAULT_EXPORT_TIMEOUT_MS: u64 = 600_000;
const MAX_EXPORT_TIMEOUT_MS: u64 = 7_200_000;

type Shared<T> = Arc<parking_lot::Mutex<T>>;

/// Who holds a cached file: the tool name and when it took the lock.
type BusyNote = Arc<Mutex<Option<(String, Instant)>>>;

/// What the file looked like when it was parsed (device, inode, length,
/// modification time), to notice that it was replaced or rewritten since.
type Stamp = Option<(u64, u64, u64, i64, i64)>;

fn stamp_of(key: &str) -> Stamp {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(key).ok()?;
    Some((
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
    ))
}

/// The cache key of `path`: its real path. A file that was deleted since it
/// was opened keeps the key it had (`known` says which are cached), so its
/// session can still be saved or closed.
fn cache_key(text: &str, known: impl Fn(&str) -> bool) -> Result<String, String> {
    let path = std::path::Path::new(text);
    let error = match std::fs::canonicalize(path) {
        Ok(real) => return Ok(real.to_string_lossy().into_owned()),
        Err(error) => error,
    };
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        let parent = if parent.as_os_str().is_empty() {
            std::path::Path::new(".")
        } else {
            parent
        };
        if let Ok(parent) = std::fs::canonicalize(parent) {
            let key = parent.join(name).to_string_lossy().into_owned();
            if known(&key) {
                return Ok(key);
            }
        }
    }
    Err(format!("cannot open '{text}': {error}"))
}

struct Slot<T> {
    key: String,
    stamp: Stamp,
    value: Shared<T>,
    busy: BusyNote,
}

impl<T> Clone for Slot<T> {
    fn clone(&self) -> Self {
        Self {
            key: self.key.clone(),
            stamp: self.stamp,
            value: Arc::clone(&self.value),
            busy: Arc::clone(&self.busy),
        }
    }
}

std::thread_local! {
    /// The tool the current thread is running, for the busy message.
    static CURRENT_TOOL: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// Exclusive access to one cached file for the rest of a tool call. Dropping it
/// releases the file and clears the busy note.
pub struct Locked<T> {
    guard: parking_lot::ArcMutexGuard<parking_lot::RawMutex, T>,
    busy: BusyNote,
}

impl<T> std::ops::Deref for Locked<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> std::ops::DerefMut for Locked<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

impl<T> Drop for Locked<T> {
    fn drop(&mut self) {
        *self.busy.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

/// A most-recently-used list of parsed files. The list lock is held only to
/// find or insert an entry, never while a file is parsed or analyzed.
struct Cache<T> {
    slots: Mutex<Vec<Slot<T>>>,
}

impl<T> Default for Cache<T> {
    fn default() -> Self {
        Self {
            slots: Mutex::new(Vec::new()),
        }
    }
}

impl<T> Cache<T> {
    fn holds(&self, key: &str) -> bool {
        let slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        slots.iter().any(|slot| slot.key == key)
    }

    /// Every entry, the most recently used first.
    fn snapshot(&self) -> Vec<Slot<T>> {
        self.slots.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn find(&self, key: &str) -> Option<Slot<T>> {
        let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        let pos = slots.iter().position(|slot| slot.key == key)?;
        let slot = slots.remove(pos);
        slots.insert(0, slot.clone());
        Some(slot)
    }

    /// The cached value for `key`, unless the file on disk changed since it was
    /// parsed. A value with unsaved edits is kept anyway (dropping it would
    /// lose the edits), as is one a request is running on.
    fn find_current(&self, key: &str, dirty: fn(&T) -> bool) -> Option<Slot<T>> {
        let slot = self.find(key)?;
        if slot.stamp == stamp_of(key) || slot.value.try_lock().is_none_or(|value| dirty(&value)) {
            return Some(slot);
        }
        self.slots
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|other| !Arc::ptr_eq(&other.value, &slot.value));
        None
    }

    /// Insert a freshly parsed value, unless another request parsed the same
    /// file meanwhile: then theirs wins, so patches made through it are kept.
    /// `dirty` says whether a cached value holds unsaved edits; see
    /// [`evict_one`].
    fn insert(&self, key: String, stamp: Stamp, value: T, dirty: fn(&T) -> bool) -> Slot<T> {
        let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(pos) = slots.iter().position(|slot| slot.key == key) {
            let slot = slots.remove(pos);
            slots.insert(0, slot.clone());
            return slot;
        }
        let slot = Slot {
            key,
            stamp,
            value: Arc::new(parking_lot::Mutex::new(value)),
            busy: Arc::new(Mutex::new(None)),
        };
        slots.insert(0, slot.clone());
        // An evicted file stays alive while a running request still holds it.
        while slots.len() > MAX_CACHED_FILES {
            if !evict_one(&mut slots, dirty) {
                break;
            }
        }
        slot
    }
}

/// Drop the least recently used entry that is idle and has no unsaved edits.
/// Plain truncation used to throw away the oldest session even when it held
/// patches or renames a client had not saved yet, silently, as soon as a ninth
/// file was opened. Edited or busy sessions are kept beyond the soft cap, up
/// to [`MAX_CACHED_FILES_HARD`]; past that the oldest entry goes regardless.
/// Returns false when nothing may be evicted (the list stays over the soft cap).
fn evict_one<T>(slots: &mut Vec<Slot<T>>, dirty: fn(&T) -> bool) -> bool {
    // Index 0 is the entry just inserted or found: never the victim.
    let clean = (1..slots.len()).rev().find(|&index| {
        slots[index]
            .value
            .try_lock()
            .is_some_and(|value| !dirty(&value))
    });
    match clean {
        Some(index) => {
            slots.remove(index);
            true
        }
        None if slots.len() > MAX_CACHED_FILES_HARD => {
            slots.pop();
            true
        }
        None => false,
    }
}

impl<T> Cache<T> {
    /// Drop the entry for `key`. A request still running on it keeps its own
    /// reference and finishes; the next request parses the file afresh.
    fn remove(&self, key: &str) -> Option<Slot<T>> {
        let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        let pos = slots.iter().position(|slot| slot.key == key)?;
        Some(slots.remove(pos))
    }
}

/// What dropping one cached file threw away.
fn describe_closed<T>(slot: &Slot<T>, kind: &str, patches: impl Fn(&T) -> usize) -> Value {
    match slot.value.try_lock() {
        Some(value) => json!({"kind": kind, "discarded_patches": patches(&value)}),
        None => {
            let tool = slot
                .busy
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                .map(|(tool, _)| tool.clone());
            json!({
                "kind": kind,
                "in_use_by": tool,
                "note": "a request is still running on it; it finishes on the old copy, \
                         and the next request opens the file afresh",
            })
        }
    }
}

/// Take a cached file for the current tool call, waiting up to [`BUSY_WAIT`],
/// or to the deadline of a call whose client chose one.
fn lock_slot<T>(slot: Slot<T>, path: &str) -> Result<Locked<T>, String> {
    let started = Instant::now();
    let limit = PATIENCE
        .with(|patience| patience.get())
        .unwrap_or(BUSY_WAIT);
    let mut guard = None;
    while started.elapsed() < limit && !crate::request::timed_out() {
        crate::request::check()?;
        let step = crate::request::remaining()
            .map(|left| left.min(Duration::from_millis(200)))
            .unwrap_or(Duration::from_millis(200));
        if let Some(locked) = slot.value.try_lock_arc_for(step) {
            guard = Some(locked);
            break;
        }
    }
    match guard {
        Some(guard) => {
            let tool = CURRENT_TOOL.with(|tool| tool.borrow().clone());
            *slot.busy.lock().unwrap_or_else(|p| p.into_inner()) = Some((tool, Instant::now()));
            Ok(Locked {
                guard,
                busy: slot.busy,
            })
        }
        None => {
            let busy = busy_message(&slot, path);
            // The deadline ended the wait: say so, and what it waited for.
            match crate::request::check() {
                Err(stopped) => Err(format!("{stopped}: {busy}")),
                Ok(()) => Err(busy),
            }
        }
    }
}

/// The error for a file another request kept busy until the wait ended.
fn busy_message<T>(slot: &Slot<T>, path: &str) -> String {
    let holder = slot.busy.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let detail = match holder {
        Some((tool, since)) if !tool.is_empty() => format!(
            "another request ({tool}) has been running on it for {}s",
            since.elapsed().as_secs()
        ),
        _ => "another request is still running on it".to_string(),
    };
    format!(
        "'{path}' is busy: {detail}. Requests on other files are not blocked; \
         retry this one when that request finishes."
    )
}

/// The shared base parse for all client sessions.
///
/// The base is never edited: a session clones the parsed image on its first
/// call for a file (`ElfContext::session_copy` / `HermesBundle::session_copy`),
/// so the expensive parse happens once while patches and renames stay
/// isolated per client. A file-backed image gets its own private mapping, not
/// a copy of its bytes.
#[derive(Default)]
struct BaseCache {
    files: Cache<ElfContext>,
    bundles: Cache<HermesBundle>,
}

impl BaseCache {
    fn context(&self, path: &str, key: &str) -> Result<Locked<ElfContext>, String> {
        if let Some(slot) = self.files.find_current(key, |_| false) {
            return lock_slot(slot, path);
        }
        let stamp = stamp_of(key);
        let ctx = ElfContext::open(key)?;
        let slot = self.files.insert(key.to_string(), stamp, ctx, |_| false);
        lock_slot(slot, path)
    }

    fn bundle(&self, path: &str, key: &str) -> Result<Locked<HermesBundle>, String> {
        if let Some(slot) = self.bundles.find_current(key, |_| false) {
            return lock_slot(slot, path);
        }
        let stamp = stamp_of(key);
        let name = display_name(key);
        let bundle = HermesBundle::open_path(key, &name)?;
        let slot = self
            .bundles
            .insert(key.to_string(), stamp, bundle, |_| false);
        lock_slot(slot, path)
    }
}

/// The file name to show for a cached path: the open file's user-visible name
/// when it is that file, else the path's own last component.
fn display_name(key: &str) -> String {
    open_file_name(key).unwrap_or_else(|| {
        std::path::Path::new(key)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| key.to_string())
    })
}

/// Holds the parsed ELFs and Hermes bundles for one client session.
///
/// Each file has its own lock, so the server answers requests in parallel:
/// a long `hbc_decompile` or `decompile` only holds back requests on the same
/// file, and `initialize`, `tools/list` and every other file stay responsive.
/// Before, one lock around the whole host made the server serial.
///
/// A session created by [`SessionManager`] clones its files from the shared
/// [`BaseCache`]; a standalone host (`Host::new()`, what stdio and the tests
/// use) parses them itself.
#[derive(Default)]
pub struct Host {
    files: Cache<ElfContext>,
    /// Parsed Hermes bundles. They carry their own patch session, so a second
    /// `hbc_*` call must find this value rather than re-parse the file.
    bundles: Cache<HermesBundle>,
    /// Bytecode edits by package (`dex_patch`).
    dexes: Cache<packages::DexEdits>,
    /// Shared parse source, when this is a client session.
    base: Option<Arc<BaseCache>>,
    /// Client session id; empty for the default (stdio) session.
    session: String,
    /// The sessions this one belongs to, to reach a workspace by its handle.
    siblings: std::sync::Weak<Sessions>,
}

impl Host {
    pub fn new() -> Self {
        Self::default()
    }

    fn session_host(
        session: String,
        base: Arc<BaseCache>,
        siblings: std::sync::Weak<Sessions>,
    ) -> Self {
        Self {
            base: Some(base),
            session,
            siblings,
            ..Self::default()
        }
    }

    fn sessions(&self) -> Result<SessionManager, String> {
        self.siblings
            .upgrade()
            .map(|inner| SessionManager { inner })
            .ok_or_else(|| "this server keeps no workspaces".to_string())
    }

    /// The client session id this view belongs to (empty for the default,
    /// stateless session used by stdio and session-less HTTP clients).
    pub fn session(&self) -> &str {
        &self.session
    }

    /// Parse `path` once and lock the cached context for this call.
    pub fn context(&self, path: &str) -> Result<Locked<ElfContext>, String> {
        let key = cache_key(path, |key| self.files.holds(key))?;
        if let Some(slot) = self.files.find_current(&key, ElfContext::has_unsaved_edits) {
            return lock_slot(slot, path);
        }
        let stamp = stamp_of(&key);
        if is_hermes_bundle(&key) {
            return Err(format!(
                "'{path}' is a Hermes bytecode bundle, not an ELF: use hbc_info, then \
                 hbc_functions or hbc_strings, then hbc_decompile or hbc_disasm"
            ));
        }
        let ctx = match &self.base {
            Some(base) => base.context(path, &key)?.session_copy()?,
            None => ElfContext::open(&key)?,
        };
        let slot = self
            .files
            .insert(key, stamp, ctx, ElfContext::has_unsaved_edits);
        lock_slot(slot, path)
    }

    /// Same cache: the patch/rename/save tools change the in-memory image
    /// through the returned guard.
    pub fn context_mut(&self, path: &str) -> Result<Locked<ElfContext>, String> {
        self.context(path)
    }

    /// Parse `path` as a Hermes bundle once and lock the cached session.
    pub fn bundle(&self, path: &str) -> Result<Locked<HermesBundle>, String> {
        let key = cache_key(path, |key| self.bundles.holds(key))?;
        if let Some(slot) = self
            .bundles
            .find_current(&key, HermesBundle::has_unsaved_edits)
        {
            return lock_slot(slot, path);
        }
        let stamp = stamp_of(&key);
        let mut head = [0u8; 8];
        let hermes = match std::fs::File::open(&key) {
            Ok(mut file) => match std::io::Read::read_exact(&mut file, &mut head) {
                Ok(()) => u64::from_le_bytes(head) == HBC_MAGIC,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => false,
                Err(e) => return Err(format!("cannot open '{path}': {e}")),
            },
            Err(e) => return Err(format!("cannot open '{path}': {e}")),
        };
        if !hermes {
            return Err(format!(
                "'{path}' is not a Hermes bytecode bundle (no HBC magic): for an ELF use \
                 elf_info, disassemble and decompile"
            ));
        }
        let bundle = match &self.base {
            Some(base) => base.bundle(path, &key)?.session_copy()?,
            None => {
                let name = display_name(&key);
                HermesBundle::open_path(&key, &name)?
            }
        };
        let slot = self
            .bundles
            .insert(key, stamp, bundle, HermesBundle::has_unsaved_edits);
        lock_slot(slot, path)
    }

    /// Same cache: `hbc_patch_*` rewrite the session buffer through the guard.
    pub fn bundle_mut(&self, path: &str) -> Result<Locked<HermesBundle>, String> {
        self.bundle(path)
    }

    /// True when any cached file in this session carries unsaved edits.
    fn has_unsaved_edits(&self) -> bool {
        fn any_dirty<T>(cache: &Cache<T>, dirty: fn(&T) -> bool) -> bool {
            let slots = cache.slots.lock().unwrap_or_else(|p| p.into_inner());
            slots
                .iter()
                .any(|slot| slot.value.try_lock().is_some_and(|value| dirty(&value)))
        }
        any_dirty(&self.files, ElfContext::has_unsaved_edits)
            || any_dirty(&self.bundles, HermesBundle::has_unsaved_edits)
            || any_dirty(&self.dexes, packages::DexEdits::is_edited)
    }

    /// The cached files, most recent first: `(kind, path, busy tool, seconds)`.
    pub fn open_files(&self) -> Vec<Value> {
        fn rows<T>(cache: &Cache<T>, kind: &str) -> Vec<Value> {
            let slots = cache.slots.lock().unwrap_or_else(|p| p.into_inner());
            slots
                .iter()
                .map(|slot| {
                    let busy = slot.busy.lock().unwrap_or_else(|p| p.into_inner()).clone();
                    json!({
                        "kind": kind,
                        "path": slot.key,
                        "busy_with": busy.as_ref().map(|(tool, _)| tool.clone()),
                        "busy_seconds": busy.as_ref().map(|(_, since)| since.elapsed().as_secs()),
                    })
                })
                .collect()
        }
        let mut out = rows(&self.files, "elf");
        out.extend(rows(&self.bundles, "hermes"));
        out.extend(rows(&self.dexes, "dex"));
        out
    }

    /// Forget this session's parsed copy of `path` (ELF and Hermes), with
    /// every unsaved patch, bytecode edit and rename made through it. Other client sessions
    /// keep their copies; the next request in this session opens it afresh.
    pub fn close(&self, path: &str) -> Result<Value, String> {
        let key = cache_key(path, |key| {
            self.files.holds(key) || self.bundles.holds(key) || self.dexes.holds(key)
        })?;
        let mut closed = Vec::new();
        if let Some(slot) = self.files.remove(&key) {
            closed.push(describe_closed(&slot, "elf", |ctx: &ElfContext| {
                ctx.undo_entries().len()
            }));
        }
        if let Some(slot) = self.bundles.remove(&key) {
            closed.push(describe_closed(&slot, "hermes", |bundle: &HermesBundle| {
                bundle.summary().patches as usize
            }));
        }
        if let Some(slot) = self.dexes.remove(&key) {
            closed.push(describe_closed(&slot, "dex", packages::DexEdits::len));
        }
        // Drop the shared parse too, so the next open in any session reads the
        // file as it is now (other sessions keep their own copies unchanged).
        if let Some(base) = &self.base {
            base.files.remove(&key);
            base.bundles.remove(&key);
        }
        Ok(json!({
            "path": key,
            "was_open": !closed.is_empty(),
            "closed": closed,
        }))
    }
}

/// Client sessions kept warm before idle ones are dropped.
const MAX_SESSIONS: usize = 32;
/// Sessions with unsaved edits or a running call may push past
/// [`MAX_SESSIONS`] up to this.
const MAX_SESSIONS_HARD: usize = 128;

struct SessionEntry {
    id: String,
    host: Arc<Host>,
    last_used: Instant,
}

/// Owns the shared parse cache and one cache view per MCP client session.
///
/// The transport creates a session on `initialize` and returns its
/// `Mcp-Session-Id`; every request carrying that header runs in that session's
/// view (its own unsaved patches, renames, cached files and request-id
/// namespace). An unknown id is answered with 404 so the client initializes
/// again. The default session (`""`) serves stdio and HTTP clients that never
/// send the header.
///
/// A workspace is the same thing chosen by the client: `open_workspace`
/// returns its handle and any call that passes it as `workspace` runs there.
/// Revision 2026-07-28 has no sessions, so this is how its clients keep their
/// edits apart.
#[derive(Clone)]
pub struct SessionManager {
    inner: Arc<Sessions>,
}

struct Sessions {
    base: Arc<BaseCache>,
    entries: Mutex<Vec<SessionEntry>>,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionManager {
    pub fn new() -> Self {
        Self::with_default(|base, siblings| {
            Host::session_host(String::new(), Arc::clone(base), siblings)
        })
    }

    /// For stdio, where one client owns the process: the default session
    /// parses its files itself, so they are not held twice.
    fn for_one_client() -> Self {
        Self::with_default(|_, siblings| Host {
            siblings,
            ..Host::default()
        })
    }

    fn with_default(host: impl FnOnce(&Arc<BaseCache>, std::sync::Weak<Sessions>) -> Host) -> Self {
        let base = Arc::new(BaseCache::default());
        Self {
            inner: Arc::new_cyclic(|siblings| Sessions {
                entries: Mutex::new(vec![SessionEntry {
                    id: String::new(),
                    host: Arc::new(host(&base, siblings.clone())),
                    last_used: Instant::now(),
                }]),
                base,
            }),
        }
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, Vec<SessionEntry>> {
        self.inner.entries.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Create a fresh client session and its id.
    pub fn create(&self) -> (String, Arc<Host>) {
        self.create_named("")
    }

    fn create_named(&self, prefix: &str) -> (String, Arc<Host>) {
        let mut sessions = self.entries();
        if sessions.len() >= MAX_SESSIONS {
            // Drop the oldest idle session that holds no unsaved edits. Past
            // the hard cap even an edited or busy session goes, with its
            // running calls canceled first.
            let idle = |entry: &SessionEntry| {
                !entry.id.is_empty()
                    && crate::request::running_in(&entry.id).is_empty()
                    && !entry.host.has_unsaved_edits()
            };
            let mut victim = sessions
                .iter()
                .enumerate()
                .filter(|(_, entry)| idle(entry))
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(index, _)| index);
            if victim.is_none() && sessions.len() >= MAX_SESSIONS_HARD {
                victim = sessions
                    .iter()
                    .enumerate()
                    .filter(|(_, entry)| !entry.id.is_empty())
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(index, _)| index);
            }
            if let Some(index) = victim {
                let removed = sessions.remove(index);
                crate::request::cancel_session(&removed.id);
            }
        }
        let mut id = format!("{prefix}{}", new_session_id());
        while sessions.iter().any(|entry| entry.id == id) {
            id = format!("{prefix}{}", new_session_id());
        }
        let host = Arc::new(Host::session_host(
            id.clone(),
            Arc::clone(&self.inner.base),
            Arc::downgrade(&self.inner),
        ));
        sessions.insert(
            0,
            SessionEntry {
                id: id.clone(),
                host: Arc::clone(&host),
                last_used: Instant::now(),
            },
        );
        (id, host)
    }

    /// The session with this id, refreshing its recency.
    pub fn get(&self, id: &str) -> Option<Arc<Host>> {
        let mut sessions = self.entries();
        let entry = sessions.iter_mut().find(|entry| entry.id == id)?;
        entry.last_used = Instant::now();
        Some(Arc::clone(&entry.host))
    }

    fn workspace(&self, id: &str) -> Option<Arc<Host>> {
        id.starts_with(WORKSPACE_PREFIX)
            .then(|| self.get(id))
            .flatten()
    }

    /// The session for requests that carry no `Mcp-Session-Id`.
    pub fn default_host(&self) -> Arc<Host> {
        self.get("").expect("the default session always exists")
    }

    /// Delete a client session and cancel its running calls. Returns false
    /// when no such session exists (the default session cannot be deleted).
    pub fn remove(&self, id: &str) -> bool {
        if id.is_empty() {
            return false;
        }
        let removed = {
            let mut sessions = self.entries();
            let Some(index) = sessions.iter().position(|entry| entry.id == id) else {
                return false;
            };
            sessions.remove(index)
        };
        crate::request::cancel_session(&removed.id);
        true
    }

    /// Open files across every session for the app's activity panel, each path
    /// once even if several sessions hold it.
    pub fn all_open_files(&self) -> Vec<Value> {
        let hosts: Vec<Arc<Host>> = {
            let sessions = self.entries();
            sessions
                .iter()
                .map(|entry| Arc::clone(&entry.host))
                .collect()
        };
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for host in hosts {
            for row in host.open_files() {
                let path = row
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if seen.insert(path) {
                    out.push(row);
                }
            }
        }
        out
    }
}

/// A fresh session id: 16 random bytes as 32 hex characters. Falls back to
/// time, pid and a counter if `/dev/urandom` cannot be read.
fn new_session_id() -> String {
    let mut bytes = [0u8; 16];
    let random = std::fs::File::open("/dev/urandom")
        .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut bytes))
        .is_ok();
    if !random {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let mut state = nanos ^ ((std::process::id() as u128) << 64);
        for chunk in bytes.chunks_mut(8) {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let raw = ((state >> 64) as u64 ^ state as u64).to_le_bytes();
            chunk.copy_from_slice(&raw[..chunk.len()]);
        }
    }
    let mut id = String::with_capacity(32);
    for byte in bytes {
        id.push_str(&format!("{byte:02x}"));
    }
    id
}

/// Hermes bytecode header magic: the first eight bytes of every `.hbc` and
/// `index.android.bundle`, little-endian.
const HBC_MAGIC: u64 = 0x1F19_03C1_03BC_1FC6;

/// Whether the file at `path` starts with the Hermes bytecode magic. The
/// extension is not enough (`index.android.bundle` has none) and a wrong guess
/// turns "this is a bundle" into a parse error.
fn is_hermes_bundle(path: &str) -> bool {
    let mut head = [0u8; 8];
    std::fs::File::open(path)
        .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut head))
        .is_ok()
        && u64::from_le_bytes(head) == HBC_MAGIC
}

struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

fn rpc_error(code: i64, message: impl Into<String>) -> RpcError {
    RpcError {
        code,
        message: message.into(),
        data: None,
    }
}

fn ok_response(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn err_response(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn failed(id: Value, error: RpcError) -> Value {
    let mut response = err_response(id, error.code, &error.message);
    if let Some(data) = error.data {
        response["error"]["data"] = data;
    }
    response
}

/// Handle one transport message (a single JSON value on one line, or an HTTP
/// body). Returns the response text, or `None` for notifications and blank
/// input.
pub fn handle_message(host: &Host, raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let value: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            return Some(
                err_response(Value::Null, PARSE_ERROR, &format!("invalid JSON: {e}")).to_string(),
            )
        }
    };
    if let Value::Array(items) = value {
        // MCP dropped JSON-RPC batching in 2025-06-18, but an older client may
        // still send an array; answer each element instead of failing.
        let responses: Vec<Value> = items
            .iter()
            .filter_map(|m| handle_one(host, host.session(), m))
            .collect();
        return if responses.is_empty() {
            None
        } else {
            Some(Value::Array(responses).to_string())
        };
    }
    handle_one(host, host.session(), &value).map(|v| v.to_string())
}

/// `caller` is the namespace of the request id: who may cancel this call.
fn handle_one(host: &Host, caller: &str, msg: &Value) -> Option<Value> {
    // A message without an id is a notification (initialized, canceled,
    // progress): JSON-RPC forbids replying to it. "id": null is still a request.
    let Some(id) = msg.get("id").cloned() else {
        // `notifications/cancelled` {requestId}: stop that call if it is still
        // running (it then returns "canceled by the client").
        if msg.get("method").and_then(Value::as_str) == Some("notifications/cancelled") {
            if let Some(request) = msg.pointer("/params/requestId") {
                crate::request::cancel_in(caller, request);
            }
        }
        return None;
    };
    let method = match msg.get("method").and_then(Value::as_str) {
        Some(m) => m,
        None => {
            return Some(err_response(id, INVALID_REQUEST, "missing 'method'"));
        }
    };
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let stateless = stateless::is_stateless(msg);
    if stateless {
        if let Err(error) = stateless::check(msg) {
            return Some(failed(id, error));
        }
    }
    let run = || {
        let answer = if stateless {
            stateless::dispatch(host, method, &params)
        } else {
            dispatch(host, method, &params)
        };
        match answer {
            Ok(result) => ok_response(id.clone(), result),
            Err(error) => failed(id.clone(), error),
        }
    };
    if method != "tools/call" {
        return Some(run());
    }
    // A tools/call is registered under its id for cancellation; the HTTP layer
    // may already have installed the state (to send progress for it).
    let tool = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let state =
        crate::request::current().unwrap_or_else(|| crate::request::RequestState::new(tool));
    let workspace = params
        .pointer("/arguments/workspace")
        .and_then(Value::as_str)
        .filter(|id| !id.trim().is_empty())
        .unwrap_or(host.session());
    let _registered = crate::request::register_for(caller, workspace, &id, &state);
    Some(crate::request::with_request(&state, run))
}

/// Access mode set from the app's MCP settings: when true, every tool that
/// changes a session or writes a file is refused.
static READ_ONLY: AtomicBool = AtomicBool::new(false);

/// Set the MCP access mode (read-only blocks every write tool).
pub fn set_read_only(value: bool) {
    READ_ONLY.store(value, Ordering::Relaxed);
}

/// Whether the server is currently in read-only mode.
pub fn read_only() -> bool {
    READ_ONLY.load(Ordering::Relaxed)
}

fn dispatch(host: &Host, method: &str, params: &Value) -> Result<Value, RpcError> {
    match method {
        "initialize" => Ok(initialize_result(params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tool_definitions()})),
        "tools/call" => call_tool_message(host, params),
        "resources/list" => Ok(offer::list_resources()),
        "resources/templates/list" => Ok(offer::list_templates()),
        "resources/read" => offer::read_resource(host, params, RESOURCE_NOT_FOUND),
        "prompts/list" => Ok(offer::list_prompts()),
        "prompts/get" => offer::get_prompt(params),
        other => Err(rpc_error(
            METHOD_NOT_FOUND,
            format!("unknown method: {other}"),
        )),
    }
}

fn initialize_result(params: &Value) -> Value {
    // Echo the client's revision when we speak it; otherwise advertise ours and
    // let the client decide whether it can downgrade.
    let requested = params.get("protocolVersion").and_then(Value::as_str);
    let version = match requested {
        Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v,
        _ => PROTOCOL_VERSION,
    };
    json!({
        "protocolVersion": version,
        "capabilities": {
            "tools": {"listChanged": false},
            "resources": {"subscribe": false, "listChanged": false},
            "prompts": {"listChanged": false},
        },
        "serverInfo": server_info(),
        "instructions": INSTRUCTIONS,
    })
}

fn server_info() -> Value {
    json!({"name": "elftrace-mcp", "version": env!("CARGO_PKG_VERSION")})
}

/// What a client tells its model about this server.
const INSTRUCTIONS: &str =
    "Static analysis for Android native libraries (.so), APKs and their DEX \
     bytecode, and React Native Hermes bytecode bundles (.hbc, index.android.bundle). \
     Call current_file first: its 'kind' says which tool set applies, and its 'path' \
     lets every other tool work without one. For an ELF call elf_info, then \
     list_symbols, then decompile or disassemble a specific address. For a bundle call \
     hbc_info, then hbc_functions or hbc_strings, then hbc_decompile, hbc_disasm, \
     hbc_string_xrefs or hbc_function_calls on an id. For an APK or split bundle call \
     apk_info, then dex_classes, dex_xrefs and dex_disasm for its Java code, or \
     apk_native_links and apk_extract for its libraries. Tools marked readOnlyHint false \
     in tools/list change a session or write files: patch, undo and hbc_patch_* edit \
     the in-memory image (an HBC patch is reassembled and re-parsed before it is \
     accepted), dex_patch and dex_undo keep edits to Java code that apk_rebuild writes \
     into an unsigned copy of the app, which only the user can sign, rename_function and identify_functions(apply) rename functions, \
     rename_variable names a variable in the decompiled code, \
     cff_deflatten(apply) turns a flattened dispatch back into branches in the image, \
     bcf_fold(apply) turns branches that always go one way into jumps or NOPs there, \
     close_file discards a cached session, open_workspace and close_workspace manage \
     separate sets of edits, save / hbc_save / apk_extract / apk_rebuild / \
     export_code / build_signatures / emulate_function(output_out) write a file. The input file \
     is never overwritten. Before editing over a connection that others may share, call \
     open_workspace and pass the 'workspace' it returns to every later call.";

fn call_tool_message(host: &Host, params: &Value) -> Result<Value, RpcError> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| rpc_error(INVALID_PARAMS, "tools/call requires a tool 'name'"))?;
    if !is_known_tool(name) {
        return Err(rpc_error(INVALID_PARAMS, format!("unknown tool: {name}")));
    }
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    // The parsers are hardened but operate on hostile input; a panic must not
    // take the server down (same reasoning as the JNI bridge's guard).
    CURRENT_TOOL.with(|tool| *tool.borrow_mut() = name.to_string());
    PATIENCE.with(|patience| patience.set(None));
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| -> Result<String, String> {
        contracts::check_arguments(name, &args)?;
        if read_only() && writes(name, &args) {
            return Err(format!(
                "MCP server is in read-only mode: '{name}' changes a session or writes a file. Switch MCP Settings → Access mode to Read & write to allow it."
            ));
        }
        set_common_deadline(name, &args)?;
        let text = match workspace_host(host, name, &args)? {
            Some(workspace) => call_tool(&workspace, name, &args),
            None => call_tool(host, name, &args),
        }?;
        // A scan that cannot return an error ends early instead; its partial
        // result must not pass for the whole. A tool that changed something
        // did change it, so it reports what it did.
        if !WRITE_TOOLS.contains(&name) {
            crate::request::check()?;
        }
        Ok(text)
    }));
    CURRENT_TOOL.with(|tool| tool.borrow_mut().clear());
    Ok(match outcome {
        Ok(Ok(text)) => with_structured_content(tool_result(&text, false), name, &text),
        Ok(Err(message)) => tool_result(&message, true),
        Err(_) => tool_result(
            "internal error: the analysis panicked; the input is probably malformed",
            true,
        ),
    })
}

/// Tools whose own `timeout_ms` says something else or has other bounds.
const OWN_TIMEOUT: [&str; 5] = [
    "decompile",
    "deobf_emulate_decryptor",
    "export_code",
    "emulate_function",
    "triage_constant",
];
/// Tools that read no file, so there is nothing to wait for.
const NO_TIMEOUT: [&str; 5] = [
    "current_file",
    "server_status",
    "open_workspace",
    "close_workspace",
    "list_signatures",
];
/// Largest `timeout_ms` for the other tools.
const MAX_TIMEOUT_MS: u64 = 3_600_000;

std::thread_local! {
    /// How long the current call may wait for a busy file, when its client
    /// gave a `timeout_ms`.
    static PATIENCE: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

/// The `timeout_ms` every tool takes: a budget for the whole call, the wait
/// for a busy file included.
fn set_common_deadline(tool: &str, args: &Value) -> Result<(), String> {
    let ms = optional_u64(args, "timeout_ms", 0)?;
    let given = args.get("timeout_ms").is_some_and(|value| !value.is_null());
    // An emulation budget is about the emulated code, not about the queue.
    if !given
        || NO_TIMEOUT.contains(&tool)
        || matches!(
            tool,
            "emulate_function" | "triage_constant" | "deobf_emulate_decryptor"
        )
    {
        return Ok(());
    }
    if !OWN_TIMEOUT.contains(&tool) {
        if ms == 0 || ms > MAX_TIMEOUT_MS {
            return Err(format!("timeout_ms must be between 1 and {MAX_TIMEOUT_MS}"));
        }
        crate::request::set_timeout_ms(ms);
    }
    PATIENCE.with(|patience| patience.set(Some(Duration::from_millis(ms))));
    Ok(())
}

/// The session a call names with `workspace`, or `None` to stay in the
/// caller's own. The tools that manage workspaces always stay.
fn workspace_host(host: &Host, tool: &str, args: &Value) -> Result<Option<Arc<Host>>, String> {
    if matches!(tool, "open_workspace" | "close_workspace") {
        return Ok(None);
    }
    match args.get("workspace") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(id)) if id.trim().is_empty() => Ok(None),
        Some(Value::String(id)) => host
            .sessions()?
            .workspace(id.trim())
            .map(Some)
            .ok_or_else(|| NO_WORKSPACE.to_string()),
        Some(_) => Err("'workspace' must be the string open_workspace returned".to_string()),
    }
}

const NO_WORKSPACE: &str = "unknown workspace: it was closed, dropped after long disuse, or \
     belongs to an earlier run of the server; call open_workspace for a new one";

/// Handles start with this, so a session id does not pass for one.
const WORKSPACE_PREFIX: &str = "ws_";

fn tool_result(text: &str, is_error: bool) -> Value {
    // A cut reply is flagged as an error: its text is no longer the JSON the
    // tool describes, and a client that parses it would fail anyway.
    let cut = text.len() > MAX_RESULT_CHARS;
    json!({
        "content": [{"type": "text", "text": truncate_result(text)}],
        "isError": is_error || cut,
    })
}

/// A tool that publishes an `outputSchema` also returns its reply as
/// `structuredContent` (MCP 2025-06-18). The text block keeps the same JSON
/// for older clients. A reply cut by [`MAX_RESULT_CHARS`] is already an error
/// and gets no structured copy.
fn with_structured_content(mut result: Value, tool: &str, text: &str) -> Value {
    if result["isError"].as_bool() == Some(true) || !has_output_schema(tool) {
        return result;
    }
    if let Ok(value @ Value::Object(_)) = serde_json::from_str::<Value>(text) {
        result["structuredContent"] = value;
    }
    result
}

fn has_output_schema(tool: &str) -> bool {
    crate::output_schema::tools().any(|name| name == tool)
}

fn truncate_result(text: &str) -> String {
    if text.len() <= MAX_RESULT_CHARS {
        return text.to_string();
    }
    let mut cut = MAX_RESULT_CHARS;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    format!(
        "{}\n\n[truncated: {} of {} bytes shown]",
        &text[..cut],
        cut,
        text.len()
    )
}

/// How this engine was built (recorded by `build.rs`). An empty value, such
/// as the NDK of a desktop build, is null.
pub fn build_info() -> Value {
    fn value(text: &'static str) -> Value {
        if text.is_empty() {
            Value::Null
        } else {
            Value::String(text.to_string())
        }
    }
    json!({
        "rustc": value(env!("ELFTRACE_BUILD_RUSTC")),
        "target": value(env!("ELFTRACE_BUILD_TARGET")),
        "profile": value(env!("ELFTRACE_BUILD_PROFILE")),
        "ndk": value(env!("ELFTRACE_BUILD_NDK")),
        "cargo_ndk": value(env!("ELFTRACE_BUILD_CARGO_NDK")),
        "hermes_decomp": value(env!("ELFTRACE_BUILD_HERMES_DECOMP")),
    })
}

fn is_known_tool(name: &str) -> bool {
    TOOL_NAMES.contains(&name)
}

pub const TOOL_NAMES: &[&str] = &[
    "current_file",
    "list_imports",
    "elf_info",
    "list_symbols",
    "disassemble",
    "decompile",
    "export_code",
    "search_code",
    "xrefs",
    "call_hierarchy",
    "trace_value",
    "security_scan",
    "entropy",
    "strings",
    "deobf_scan",
    "decode_string",
    "apk_rebuild",
    "load_il2cpp_script",
    "find_clones",
    "string_heatmap",
    "call_graph",
    "security_radar",
    "deobf_patch",
    "deobf_emulate_decryptor",
    "deobf_stack_strings",
    "cff_scan",
    "cff_recover",
    "cff_deflatten",
    "bcf_fold",
    "patch_ideas",
    "patch_callers",
    "validate_plugin",
    "add_plugin",
    "discover_functions",
    "list_plugins",
    "run_plugin",
    "read_bytes",
    "binary_facts",
    "resolve_jni",
    "resolve_import",
    "function_info",
    "find_pattern",
    "list_patches",
    "rename_function",
    "rename_variable",
    "assemble",
    "patch",
    "undo",
    "save",
    "emulate_function",
    "path_to_offset",
    "read_crash",
    "build_signatures",
    "identify_functions",
    "diff_builds",
    "triage_constant",
    "apk_list",
    "apk_extract",
    "apk_info",
    "apk_native_links",
    "apk_resources",
    "apk_components",
    "apk_icon",
    "apk_batch",
    "dex_classes",
    "dex_strings",
    "dex_disasm",
    "dex_xrefs",
    "dex_patch",
    "dex_patches",
    "dex_undo",
    "hbc_info",
    "hbc_functions",
    "hbc_strings",
    "hbc_disasm",
    "hbc_decompile",
    "hbc_string_xrefs",
    "hbc_function_calls",
    "hbc_patch_function",
    "hbc_patch_string",
    "hbc_save",
    "close_file",
    "server_status",
    "open_workspace",
    "close_workspace",
    "list_signatures",
];

/// Tools that change a session or write files: memory edits, renames,
/// discarding a cached file, and tools that write an output file. Everything
/// else is read-only, and `tools/list` says so through `annotations`.
pub const WRITE_TOOLS: [&str; 25] = [
    "export_code",
    "open_workspace",
    "close_workspace",
    "close_file",
    "rename_function",
    "rename_variable",
    "patch",
    "undo",
    "save",
    "emulate_function",
    "apk_extract",
    "build_signatures",
    "identify_functions",
    "hbc_patch_function",
    "hbc_patch_string",
    "hbc_save",
    "dex_patch",
    "dex_undo",
    "apk_rebuild",
    "load_il2cpp_script",
    "deobf_patch",
    "patch_callers",
    "add_plugin",
    "cff_deflatten",
    "bcf_fold",
];

/// Whether this call changes a session or writes a file: every write tool,
/// but for the five that only do so when asked to (or not).
fn writes(name: &str, args: &Value) -> bool {
    match name {
        "emulate_function" => optional_string(args, "output_out").is_some(),
        "identify_functions" | "cff_deflatten" | "bcf_fold" => optional_bool(args, "apply", false),
        "patch_callers" | "dex_patch" => !optional_bool(args, "dry_run", false),
        _ => WRITE_TOOLS.contains(&name),
    }
}

fn tool_definitions() -> Value {
    let defs = json!([
        {
            "name": "current_file",
            "description": "The binary ELFTrace currently has open: {name, path, kind, open}, where 'name' is the file name the user sees (the path itself is a sandbox copy) and 'kind' is 'elf' or 'hermes'. Call this first when you do not know which file is on screen.",
            "inputSchema": object_schema(json!({}), &[])
        },
        {
            "name": "list_imports",
            "description": "The open binary as 'open' ({name, path, size}) plus the files in the MCP home folder 'dir' (the one folder the AI may read and write), listed newest first as {name, path, size, modified_unix}. Pass a returned path to any tool.",
            "inputSchema": object_schema(json!({}), &[])
        },
        {
            "name": "elf_info",
            "description": "ELF header, architecture, soname, DT_NEEDED libraries, program segments and sections. relocations.formats names the forms the loader's pointer list has (RELA, REL, RELR, APS2), and relocations.problem says when part of it could not be read, so pointers may be missing. Symbol count only; use list_symbols for names.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file (.so, .dylib or executable) on this machine")
            }), &["path"])
        },
        {
            "name": "list_symbols",
            "description": "Symbol table as {name, demangled, address, size, thumb}. Filter is a case-insensitive substring match over the symbol and demangled names.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "filter": string_prop("Optional case-insensitive substring, e.g. 'JNI_OnLoad' or 'verify'"),
                "limit": int_prop("Maximum symbols to return (default 200, max 5000)"),
                "offset": int_prop("Skip this many matches, for paging through a long list")
            }), &["path"])
        },
        {
            "name": "disassemble",
            "description": "Disassemble machine code at a virtual address. The size is clamped to the enclosing function so output never runs into the next symbol.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address: 0x-prefixed hex or decimal (ARM Thumb low bit is accepted)"),
                "size": int_prop("Bytes to decode (default 128)"),
                "thumb": bool_prop("Force ARM Thumb decoding (auto-detected from the symbol otherwise)")
            }), &["path", "address"])
        },
        {
            "name": "decompile",
            "description": "Decompile the function containing an address to pseudo-C, returned as plain text (the only tool whose reply is not JSON; a paged reply ends with a comment naming the next line_offset). style: structured (default, real if/while/switch), linear (non-structured; both styles use the same engine chain, so they differ only where the backend cannot serve the file), disassembly (annotated listing), flowchart (text graph). The call has a wall-clock budget set by timeout_ms; a cached listing answers immediately, and progress is streamed while the decompiler helper works on a function.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address inside the function"),
                "style": {
                    "type": "string",
                    "enum": ["structured", "linear", "disassembly", "flowchart"],
                    "description": "Output style (default structured)"
                },
                "line_offset": int_prop("Page: first line to return (default 0). Paging starts when either line_offset or line_limit is given"),
                "line_limit": int_prop("Page: lines to return (default 2000, at most 200000). A reply too large for one message is paged automatically and says next_line_offset"),
                "timeout_ms": int_prop("Wall-clock budget for the whole call in milliseconds (default 420000, at most 600000); when it expires a running decompiler helper is restarted and the call fails")
            }), &["path", "address"])
        },
        {
            "name": "export_code",
            "description": "Decompile many functions of a library or a Hermes bundle into one file, much faster than one decompile call each, and return {output, bytes, functions, decompiled, in_house, failed, errors, stopped, next_offset}. 'functions' is how many the scope selects, 'in_house' how many of the decompiled ones Ghidra could not do, 'errors' the first failures as {name, address, error}. When the time or size limit ends it early, 'stopped' says which, the file holds the functions so far, and 'next_offset' is the 'offset' to go on from. A canceled export writes nothing. Reports progress per function. A bundle gives JavaScript; functions that cannot be decompiled, or are over 512 KB, are written as HASM and counted in 'failed'. With source_map a map is written beside it ('source_map' in the reply): metro-symbolicate and similar tools then turn 'address at index.android.bundle:1:48213' in a crash report into a line of the exported file.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file or Hermes bundle"),
                "scope": string_prop("named (functions with a symbol, default), all (also those discovery finds; for stripped files) or callees (the function at 'address' and what it calls; default when 'address' is given)"),
                "address": address_prop("Function to start from, for scope callees"),
                "id": int_prop("The same for a bundle: a function id. Callees are the closures it creates"),
                "depth": int_prop("How many calls deep to follow for scope callees (default 1, at most 16)"),
                "filter": string_prop("Only functions whose name or demangled name contains this, for scope named and all"),
                "offset": int_prop("Skip this many functions (default 0)"),
                "limit": int_prop("Export at most this many functions (default all)"),
                "format": string_prop("c (one listing, default; js for a bundle) or json (name, address, size, calls, engine and code per function)"),
                "engine": string_prop("best (Ghidra, else the in-house decompiler; default) or in_house (faster, rougher)"),
                "output": string_prop("File name to write, in the MCP home folder inside the app (default the library's name with .c, .js or .json added)"),
                "source_map": bool_prop("Bundles, format js: also write <output>.map (default false)"),
                "timeout_ms": int_prop("Budget in milliseconds, default 600000, at most 7200000")
            }), &[])
        },
        {
            "name": "search_code",
            "description": "Search every function of a library at once and return {hits, more, next, total, done}. kind text looks for words in the decompiled code (slow: it decompiles each function), instruction for part of an instruction as the disassembly writes it ('svc', 'mrs x0, tpidr_el0'), constant for a number used as an immediate (42, -1 or 0x2a; branch targets are not counted), import for calls to an imported function whose name contains the text. Each hit is {function, name, address, line}. Functions are searched in order: 'next' is the 'offset' to go on from, 'total' how many functions there are, 'done' whether that was the last one, and 'more' how many hits were found but not listed (at most 20 per function, 500 per call). Reports progress per function.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "kind": string_prop("text, instruction, constant or import"),
                "text": string_prop("What to look for; case does not matter"),
                "scope": string_prop("named (functions with a symbol, default) or all (also those discovery finds; for stripped files)"),
                "engine": string_prop("For kind text: best (Ghidra, else the in-house decompiler; default) or in_house (faster, rougher)"),
                "offset": int_prop("The function to start from (default 0)"),
                "limit": int_prop("Search at most this many functions (default all; at most 200 for kind text)")
            }), &["path", "kind", "text"])
        },
        {
            "name": "xrefs",
            "description": "Every instruction that references an address (calls, branches, literal loads), with the containing function name.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Target virtual address")
            }), &["path", "address"])
        },
        {
            "name": "call_hierarchy",
            "description": "Callers and callees of the function containing an address, with call counts.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address inside the function")
            }), &["path", "address"])
        },
        {
            "name": "trace_value",
            "description": "Definition chain and uses of a register or stack slot inside one function (AArch64, ARM32, x86-64 and x86). Reports the origin of the value and an ordered timeline of the instructions that define, change and read it.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address of the instruction that reads or writes the value"),
                "target": string_prop("Register or stack slot to trace, e.g. x0, w8, [sp, #0x10], edi, [rbp-0x8]")
            }), &["path", "address", "target"])
        },
        {
            "name": "security_scan",
            "description": "Protection and hardening scan: packers, root/emulator checks, anti-debug, integrity checks, exported JNI surface, dangerous permissions.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "entropy",
            "description": "Shannon entropy per section and the overall file, to spot packed or encrypted regions.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "strings",
            "description": "Extract printable strings with their virtual addresses. Filter is a case-insensitive substring match. Page a long list with offset and limit.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "filter": string_prop("Optional case-insensitive substring, e.g. 'http' or 'license'"),
                "min_length": int_prop("Minimum string length (default 4)"),
                "limit": int_prop("Maximum strings to return (default 200, max 5000)"),
                "offset": int_prop("Skip this many matches before returning rows")
            }), &["path"])
        },
        {
            "name": "deobf_scan",
            "description": "Automatic deobfuscation scan of an ELF: decodes suspicious strings (base64/hex/single-byte XOR), reconstructs stack-built strings, finds anti-debug/OLLVM patterns (calls, syscalls, traps, indirect branches, marker strings), lists detected decryptor candidate functions under 'decryptors', and optionally emulates them on suspicious inputs. Feed any decryptor to deobf_emulate_decryptor with your own input.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "emulate": bool_prop("Try detected decryptor functions under Unicorn (default true)")
            }), &["path"])
        },
        {
            "name": "decode_string",
            "description": "Decode an obfuscated string: single/2-byte XOR brute force, repeating XOR with a key, RC4, Base64 or Hex. Returns ranked decoded candidates.",
            "inputSchema": object_schema(json!({
                "input": string_prop("Ciphertext as text, hex or base64"),
                "mode": string_prop("auto, xor, rc4, base64 or hex (default auto)"),
                "key": string_prop("XOR/RC4 key (text or hex:...); empty XOR key brute-forces single-byte keys"),
                "hex": bool_prop("Treat input as hex bytes"),
                "brute_two": bool_prop("Brute force 2-byte repeating XOR keys (slow)")
            }), &["input"])
        },
        {
            "name": "apk_rebuild",
            "description": "Write a copy of an app with changes into the MCP home folder: the 'files' you pass, every dex_patch edit of this session ('dex_edits' counts them) and the 'manifest' switches ('manifest' in the reply lists what they changed, 'manifest_notes' what to know about it). Takes an APK or a bundle of split APKs (of a .dex file it writes a copy with the edits). 'entries' names the changed members; every other member keeps its compressed bytes, stored libraries stay page aligned, and the old signature files are left out ('removed'). The copy is unsigned and there is no tool to sign it: the user opens it in ELFTrace and taps Rebuild App.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, or a bundle of split APKs (.apks, .xapk, .apkm)"),
                "files": {
                    "type": "array",
                    "description": "Members to replace, each with its new file",
                    "items": object_schema(json!({
                        "entry": string_prop("Entry name as apk_list shows it, e.g. lib/arm64-v8a/libx.so, or base.apk!/lib/arm64-v8a/libx.so in a bundle"),
                        "source": string_prop("Path to the new file (inside the home folder)")
                    }), &["entry", "source"])
                },
                "entry": string_prop("The same for a single file: the entry name; needs 'source'"),
                "source": string_prop("Path to the new file for 'entry' (inside the home folder)"),
                "manifest": {
                    "type": "object",
                    "description": "Manifest switches; one that is left out stays as the app has it",
                    "properties": {
                        "debuggable": bool_prop("Let debuggers attach"),
                        "cleartext": bool_prop("Allow plain HTTP"),
                        "exported": bool_prop("Export every component (true) or none (false)"),
                        "trust_user_certs": bool_prop("Trust the CA certificates the user installed")
                    },
                    "additionalProperties": false
                },
                "out": string_prop("Optional output name/path inside the home folder; default <name>_rebuilt.apk")
            }), &["path"])
        },
        {
            "name": "load_il2cpp_script",
            "description": "Load an Il2CppDumper script.json and name the C# methods of the ELF by address, for this session. 'methods' counts the script entries applied; a symbol the file already names keeps its name.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "script": string_prop("Path to script.json (plain or .gz, inside the home folder)")
            }), &["path", "script"])
        },
        {
            "name": "find_clones",
            "description": "Group functions whose code is identical once what depends on where it was placed is taken out (copies of one template or inlined helper). At most 40000 functions are compared.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "string_heatmap",
            "description": "Per-function string counts: which functions reference the most strings, with a sample.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "call_graph",
            "description": "Whole-image caller to callee graph with node/edge counts and edges.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "max_edges": int_prop("Maximum edges to return (default 20000)")
            }), &["path"])
        },
        {
            "name": "security_radar",
            "description": "Anti-analysis radar: aggregate score and findings grouped by category.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "deobf_patch",
            "description": "NOP-patch findings of the deobfuscation scan. Without 'addresses', only the ones safe to skip (ptrace calls and system calls, jumps to the next instruction); 'all' adds the other patchable ones (other anti-debug calls, traps), which can change what the program does.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "addresses": json!({"type": "array", "items": {"type": ["integer", "string"]}, "description": "Optional explicit addresses to NOP"}),
                "all": bool_prop("Patch every patchable finding, not only the safe ones, when addresses is omitted (default false)")
            }), &["path"])
        },
        {
            "name": "deobf_emulate_decryptor",
            "description": "Run one detected/custom string decryptor under Unicorn and read back its output: buffer mode passes the input as the first argument buffer and reads it back in place (decrypt(buf, len)); stack mode places the input as a C string on the stack and returns the string the function returns in x0. Use deobf_scan (field 'decryptors') to find candidates.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Function address"),
                "mode": string_prop("'buffer' (default, in-place buffer with args [len]) or 'stack' (input C string at x0, reads return_string)"),
                "input": string_prop("Input text"),
                "input_hex": string_prop("Input bytes as hex in buffer mode (takes precedence over input)"),
                "max_instructions": int_prop("Instruction budget (default 200000)"),
                "timeout_ms": int_prop("Timeout in milliseconds (default 3000)")
            }), &["path", "address"])
        },
        {
            "name": "deobf_stack_strings",
            "description": "Reconstruct stack-built strings from mov/movk + str/mov-store instruction sequences.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "cff_scan",
            "description": "Find functions whose control flow looks flattened: a loop around a dispatcher that compares a state value or reads a table of targets and jumps through a register, as obfuscator passes produce. Looks at every function with a symbol or an unwind entry and emulates only the few with that shape; changes nothing. 'functions' lists {name, address, size, score, cases, dispatcher, state, flattened}; with 'all' also weaker leads, such as a program's own switch or state machine ('flattened' false). Reply: {path, scanned, not_scanned, not_confirmed, flattened_count, candidates, offset, returned, functions}; 'not_confirmed' counts functions with the shape that the emulation budget did not reach (list them with 'all', then try cff_recover). An empty list means none was recognized, not that the code is not obfuscated.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "all": bool_prop("Also list the leads that did not pass (default false)"),
                "offset": int_prop("First function of the list (default 0)"),
                "limit": int_prop("Most functions to list (default 100, at most 1000)")
            }), &["path"])
        },
        {
            "name": "cff_recover",
            "description": "Emulate a flattened function to find where each case block really goes, both sides of every condition included, including compare trees entered at several points and dispatchers through a table. Changes nothing. Reply: {path, function, address, size, score, dispatcher, predispatcher, state, patchable, doubts, entry, cases, unreached}. 'entry' is the way in and 'cases' are the case blocks, each {address, kind, next, condition, at, why}: kind 'one' has one successor; 'two' is decided by 'condition' as read at 'at', and 'next' holds where it goes when the condition holds, then when not; 'several' has no single condition; 'unresolved' says 'why', such as a way that depends on data. 'next' holds addresses, 'return' or 'exit'. 'doubts' lists reasons this may not be flattening; nothing is patched while there is one.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("An address in the function")
            }), &["path", "address"])
        },
        {
            "name": "cff_deflatten",
            "description": "Turn the dispatch of a flattened function back into direct branches. Patches come only from edges that emulation proved, and the patched copy must then behave like the original on every path through each case block and on several runs of the whole function (calls and their arguments, memory writes and results are compared), or nothing is offered. Without 'apply' this only shows the plan. With 'apply' the patches go to the in-memory image, one undo entry each (undo with 'count' takes them back), and save writes a file. Reply: {path, function, address, applied, patches, left, paths_compared, runs_compared, undo_entries}; each patch is {address, case, targets, original, patched, before, after}, and 'left' lists the ways that still go through the dispatcher as {case, at, why}. Called functions are not entered while comparing, so this is strong evidence, not a proof.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("An address in the function"),
                "apply": bool_prop("Patch the in-memory image with the plan (default false)")
            }), &["path", "address"])
        },
        {
            "name": "bcf_fold",
            "description": "Find and fold bogus control flow: conditional branches that go the same way on every run because their condition is made of constants and of globals that nothing writes, such as the x * (x - 1) % 2 tests obfuscator passes add. A global counts as never written only if no instruction of the library stores into it and its address goes nowhere it cannot be followed; a test of a value the function is given or reads at run time is not touched. Without 'address' it lists the functions that have such branches and changes nothing: {path, scanned, not_scanned, foldable_count, offset, returned, functions}, each function {name, address, size, branches}. With 'address' it plans that function: each branch becomes a jump (always taken) or a NOP (never taken), and the patched copy must make the same calls, memory writes and results as the original on several runs, or nothing is offered. Reply: {path, function, address, applied, branches, left, runs_compared, undo_entries}; each branch is {address, instruction, taken, target, original, patched, reads} with 'reads' the globals that decide it as {address, name, value}, and 'left' lists branches kept as {address, instruction, why}. With 'apply' the patches go to the in-memory image, one undo entry each, and save writes a file. Called functions are not entered while comparing.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("An address in the function to fold; without it, the whole file is listed"),
                "apply": bool_prop("Patch the in-memory image; needs 'address' (default false)"),
                "offset": int_prop("First function of the list (default 0)"),
                "limit": int_prop("Most functions to list (default 100, at most 1000)")
            }), &["path"])
        },
        {
            "name": "patch_ideas",
            "description": "Suggest suitable one-tap patches for an instruction (NOP, return true/false, always/never branch, skip call).",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Instruction address")
            }), &["path", "address"])
        },
        {
            "name": "patch_callers",
            "description": "NOP every instruction that calls the target (calls through its own import stub included; jumps and data references are left alone). The result register then holds whatever it held before the call. dry_run lists the sites without patching.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Target function/address"),
                "dry_run": bool_prop("Only list call sites without patching (default false)")
            }), &["path", "address"])
        },
        {
            "name": "validate_plugin",
            "description": "Check a plugin manifest (JSON text or a .json file) without installing it: id and name, rule types, byte patterns, match modes, architectures and whether the script parses. With 'path' a valid plugin is also run against that file ('test').",
            "inputSchema": object_schema(json!({
                "plugin": string_prop("Plugin JSON text or path to a .json file"),
                "path": string_prop("Optional ELF path to test-run the plugin against")
            }), &["plugin"])
        },
        {
            "name": "add_plugin",
            "description": "Check a plugin manifest as validate_plugin does and install it into <home folder>/plugins. An installed plugin with the same id is only overwritten with replace=true.",
            "inputSchema": object_schema(json!({
                "plugin": string_prop("Plugin JSON text or path to a .json file"),
                "replace": bool_prop("Overwrite an installed plugin with the same id (default false)")
            }), &["plugin"])
        },
        {
            "name": "discover_functions",
            "description": "Recover functions the symbol table does not name (BL targets, .eh_frame FDEs, PLT imports, vtables, rodata string references). Read-only: nothing is added to the symbol table.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "max_scanned_bytes": int_prop("Cap on executable bytes decoded (default 32 MiB)"),
                "limit": int_prop("Maximum entries per list in the result (default 200)")
            }), &["path"])
        },
        {
            "name": "list_plugins",
            "description": "List the elftrace JSON plugins (rules-based detectors) with id, name, rule count, whether each ships a Rhai script, and 'source': 'home' for manifests in <home folder>/plugins (write a .json there to add a plugin, no rebuild needed; it overrides a bundled plugin with the same id) or 'bundled' for the app's own.",
            "inputSchema": object_schema(json!({
                "dir": string_prop("Only this plugins directory (inside the home folder). Default: <home>/plugins, then the bundled plugins")
            }), &[])
        },
        {
            "name": "run_plugin",
            "description": "Run one JSON plugin against an ELF and return its findings (rule name, address, severity, matched value). 'plugin' is a path to a .json manifest, the manifest JSON itself, or the id/name that list_plugins reports (resolved in the plugins directory). A manifest that fails to parse or targets another architecture is a tool error. A rule with a bad pattern or an unknown type, or a script that stops halfway, is named in 'error' beside what the rest found, and is a tool error when nothing was found.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "plugin": string_prop("Plugin manifest: file path, the id or name from list_plugins, or inline JSON starting with '{'")
            }), &["path", "plugin"])
        },
        {
            "name": "read_bytes",
            "description": "Hex dump of bytes at a virtual address (default 64, max 4096). Useful to inspect a patch site before writing an external patch.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address"),
                "length": int_prop("Bytes to read (default 64, max 4096)")
            }), &["path", "address"])
        },
        {
            "name": "binary_facts",
            "description": "Binary-level facts that the section tables do not show: DT_RUNPATH/DT_RPATH and the number of DT_INIT/INIT_ARRAY constructors.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "resolve_jni",
            "description": "Map a JNIEnv vtable byte offset (the displacement of an `ldr x9, [x9, #offset]` in a Java_* function) to the JNI method name, e.g. 0x2b8 -> FindClass.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "offset": address_prop("Byte offset into the JNIEnv vtable, as written in the load instruction")
            }), &["path", "offset"])
        },
        {
            "name": "resolve_import",
            "description": "Name the import behind an address: a PLT stub, a GOT slot, or a pointer slot. Answers 'what library function does this `bl`/`ldr` reach'.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address of a PLT stub or GOT slot")
            }), &["path", "address"])
        },
        {
            "name": "function_info",
            "description": "Bounds and unwind facts for the function containing an address: start, end, size, thumb, and the .eh_frame entry when the file has one.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Any virtual address inside the function")
            }), &["path", "address"])
        },
        {
            "name": "find_pattern",
            "description": "Scan a section for a byte pattern with ?? wildcards (per byte or per nibble), e.g. 'ff 03 01 d1 ?? ?? ?? ??'. Read-only; returns matching virtual addresses.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "pattern": string_prop("Hex bytes with wildcards, space-separated: 'f4 4f 03 a9 ?? ?? ?? ??'"),
                "section": string_prop("Section name to scan. Defaults to .text"),
                "max": int_prop("Maximum matches to return. Default 16, max 128")
            }), &["path", "pattern"])
        },
        {
            "name": "list_patches",
            "description": "Every patch applied this session, newest first in the order `undo` reverts them: address, original bytes, current bytes. Shows what `save` would write.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file")
            }), &["path"])
        },
        {
            "name": "list_signatures",
            "description": "Signature libraries identify_functions can use by name: the ones the app ships (arm64: libcxx-ndk for libc++/libc++abi/libunwind, openssl, boringssl, and flutter for the Flutter engine, each from several releases) and any *.sigz or *.sig.json in <home>/signatures (same name wins). Make your own with build_signatures from a build that still has symbols.",
            "inputSchema": object_schema(json!({}), &[])
        },
        {
            "name": "open_workspace",
            "description": "Start a separate set of edits: {workspace}. Pass that handle as 'workspace' to any other tool and its patches, renames and open files stay apart from every other client's. Without a handle a call uses the connection's own set, which clients without a session share. At most a few dozen are kept; an unused one without unsaved edits goes first.",
            "inputSchema": object_schema(json!({}), &[])
        },
        {
            "name": "close_workspace",
            "description": "End a workspace, cancel its running calls and discard its unsaved edits: {workspace, closed, had_unsaved_edits}. Save first what should be kept.",
            "inputSchema": object_schema(json!({
                "workspace": string_prop("Handle from open_workspace")
            }), &["workspace"])
        },
        {
            "name": "server_status",
            "description": "What the server is doing: the tool calls running now (JSON-RPC id, tool, seconds, progress), the files it holds parsed (and which call is using each), how many calls line up at the one Ghidra decompiler ('decompiler_queue', and 'queue_position' per call: 0 has the turn, null is not waiting), and where it runs ('helper' process with its restart count and latest stderr tail, or in-process). A running call can be stopped with the MCP notifications/cancelled message.",
            "inputSchema": object_schema(json!({}), &[])
        },
        {
            "name": "close_file",
            "description": "Forget the server's parsed copy of a file (ELF, Hermes bundle or edited package), discarding every unsaved patch, rename, HBC patch and bytecode edit made to it. Patched sessions otherwise last for the whole server process and every client sees them. The file on disk is not touched; the next call opens it afresh. Returns how many patches were discarded.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the file; defaults to the file open in the app")
            }), &[])
        },
        {
            "name": "rename_function",
            "description": "Give a function a readable name for the rest of this session. Changes names only in memory; no bytes are written. Later disassemble/decompile/xrefs calls use the new name.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address of the function"),
                "name": string_prop("New function name")
            }), &["path", "address", "name"])
        },
        {
            "name": "rename_variable",
            "description": "Give a parameter or local variable of a function a name, a type or both, for the rest of this session. 'variable' is the name decompile shows now (iVar1, param_2, local_28). Later decompile calls write the name in its place and the type in its declaration; the type does not change how the body is decompiled. An empty 'name' and no 'type' forget the variable. Reply: {function, variable, name, type, variables}, where 'function' is the start of the function, 'type' is null when none was given and 'variables' lists every named variable of the function as {variable, name, type}.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("An address inside the function"),
                "variable": string_prop("The variable's name in the listing now, as the decompiler wrote it"),
                "name": string_prop("New name: a C identifier. Empty keeps the decompiler's name"),
                "type": string_prop("Type for its declaration, e.g. 'char *' or 'struct session *'")
            }), &["path", "address", "variable", "name"])
        },
        {
            "name": "assemble",
            "description": "Assemble one or more instructions for an address and return their bytes without applying them: 'bytes', 'text' (the new code as disassemble will show it), 'replaces' (the instructions it covers now) and 'padding' (bytes of nop at the end, so that nothing of a longer x86 or Thumb instruction is left). AArch64, ARM, Thumb, x86 and x86-64, in the syntax disassemble prints; ARM or Thumb follows the address. Moves, arithmetic, compares, loads, stores, branches, calls and returns are covered. On AArch64, ARM and Thumb other lines typed as disassemble prints them also assemble, floating point and vector ones included. For anything refused, use raw hex bytes.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address the code would be placed at"),
                "instruction": string_prop("Assembly text, several instructions separated by ';', e.g. 'mov w0, #0; ret' or 'xor eax, eax'")
            }), &["path", "address", "instruction"])
        },
        {
            "name": "patch",
            "description": "Change code in the loaded image and record an undo entry. Give exactly one of 'instruction' (assembled as by assemble, with nop padding), 'kind' or 'bytes' (written as they are). Kinds for any instruction: nop, true, false, void (the last three return from the function). Kinds for a conditional branch: always, never, invert. Kinds for a call: skip, skip_true, skip_false (leave it out and pretend it returned 1 or 0). Nothing is written to disk until save. 'warning' says when the loader will write over the patched bytes. Rejects misaligned targets and, except for 'bytes', non-executable ones.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Virtual address to patch"),
                "kind": string_prop("nop, true, false, void, always, never, invert, skip, skip_true or skip_false"),
                "instruction": string_prop("Assembly text, several instructions separated by ';'"),
                "bytes": string_prop("Raw replacement bytes as hex, e.g. '1f2003d5'")
            }), &["path", "address"])
        },
        {
            "name": "undo",
            "description": "Revert the most recent patches. Returns the addresses that were restored; use count to undo several at once.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "count": int_prop("How many patches to revert (default 1)")
            }), &["path"])
        },
        {
            "name": "save",
            "description": "Write the current, patched image to a new file. Never overwrites the input. Inside the app the file lands in the MCP home folder, the only folder the AI may write: a bare name picks the name there, and a full path is honored only when it already lies inside the home folder. A desktop build with no home folder writes an absolute path as given. Omit output for '<name>_patched.so'.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "output": string_prop("Optional file name saved into the MCP home folder (e.g. 'libfoo_patched.so'); a full path is honored only inside the home folder")
            }), &["path"])
        },
        {
            "name": "emulate_function",
            "description": "Run one function in a sandboxed CPU emulator and report what it actually does: the return value, the string the return register points at, which imported functions it called, and the memory it wrote. Runs AArch64, ARM32 (ARM and Thumb), x86-64 and i386 images. Takes the file's exported symbols and imports from the same image; common libc calls (memory, strings, printf, threads, time) and raw syscalls are answered by a small simulated system without files, network or other processes, and any other import returns 0; 'warnings' names every value that was assumed. 'syscalls' lists the raw ones. Bounded by max_instructions and timeout_ms. Addresses are image-relative, the same values disassemble and xrefs report.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Function address to run (hex or decimal). Give this or 'symbol'."),
                "symbol": string_prop("Exported function name to run instead of an address, e.g. 'JNI_OnLoad'"),
                "args": {
                    "type": "array",
                    "items": {"type": ["integer", "string"]},
                    "description": "Values for x0..x7, in order, as integers or '0x' hex strings (at most 8)"
                },
                "stack_string": string_prop("Place a NUL-terminated copy of this string on the stack and pass it in x0; numeric args then start at x1"),
                "max_instructions": int_prop("Instruction budget, default 1000000, at most 20000000"),
                "timeout_ms": int_prop("Wall-clock budget in milliseconds, default 2000, at most 10000"),
                "capture_writes": bool_prop("Record the memory the function writes (default true)"),
                "instruction_trace": int_prop("Also return the last this many executed instructions (at most 2000) with the registers each one changed, as 'instructions'. Combine with stop_at to see what led to an address. Slows the run down several times"),
                "memory_diff": bool_prop("Also return what is different in memory after the run, before and after, as 'memory_changes' (default false). Finds decrypted strings and self-modified code; addresses in the 'image' region are image-relative, so disassemble takes them. The stack is left out"),
                "construct_this": bool_prop("Build the receiver first: run the class's argument-less C++ constructor in the same emulator and pass the object it returns as this/self (default false; ignored when args or stack_string are given)"),
                "synthetic_this": bool_prop("Pass a zeroed 4 KiB block as this/self when no arguments are given, so a method runs past its first field load; the report marks the object as synthetic and says field reads return 0 (default false)"),
                "input_bytes": string_prop("Data placed in guest memory and passed as the first argument, as hex ('41 42' or '4142') or 'text:hello'. Use it for in-place routines like decrypt(buf)"),
                "input_bytes_text": string_prop("Plain-text alternative to input_bytes: these UTF-8 bytes become the buffer (takes precedence over input_bytes)"),
                "string_args": {
                    "type": "array",
                    "description": "Java strings for the call's parameters: [{\"index\": 1, \"value\": \"text\"}]. The slot holds an opaque jstring handle, so a native that reads a String parameter with GetStringUTFChars gets this text instead of a null. The index numbers slots the same way args does (a native's second parameter, after JNIEnv*, is index 1).",
                    "items": {
                        "type": "object",
                        "properties": {
                            "index": int_prop("Argument slot the string goes in"),
                            "value": string_prop("The string's text")
                        },
                        "required": ["index", "value"]
                    }
                },
                "object_args": {
                    "type": "array",
                    "description": "Java objects for the call's parameters: [{\"index\": 1, \"class\": \"android/content/Context\"}]. The slot holds a non-null handle carrying that class (slash or dotted, with or without L...;), so a native that needs a Context, Application or Object parameter gets one whose class GetObjectClass and IsInstanceOf report. Only the class is carried: no Android method is answered from it.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "index": int_prop("Argument slot the object goes in"),
                            "class": string_prop("Class name, e.g. android/content/Context or Landroid/app/Application;")
                        },
                        "required": ["index", "class"]
                    }
                },
                "java_env": {
                    "type": "object",
                    "description": "The app the native belongs to, for the Context methods a packer asks: {\"package_name\": \"com.example.app\", \"code_path\": \"/data/app/.../base.apk\"}. Read the values from the APK under analysis (its manifest and its install path); answers to getPackageName and getPackageCodePath come from here, and without it those calls are refused instead of invented.",
                    "properties": {
                        "package_name": string_prop("Package name from the manifest"),
                        "code_path": string_prop("Path the base APK would sit at on the device")
                    },
                    "required": ["package_name", "code_path"]
                },
                "output_len": int_prop("With input_bytes: how many bytes to read back from that buffer after the run (the in-place result)"),
                "output_from": {
                    "type": "object",
                    "description": "Read bytes back from any guest address after the run, not just the input buffer: {\"address\": \"0x...\", \"len\": 193268}. Where a routine decrypts into its own heap block or code page, this is how the result is read. The address may be guest-absolute (as 'writes' reports it) or image-relative (as disassembly shows it); the absolute form is tried first. Up to 16 MiB.",
                    "properties": {
                        "address": address_prop("Guest-absolute or image-relative address to read from"),
                        "len": int_prop("How many bytes to read (at least 1)")
                    },
                    "required": ["address", "len"]
                },
                "output_out": string_prop("Write the bytes read back to this file instead of returning them as hex in the reply (good for a decrypted payload of hundreds of KB); inside the app the file must lie in the MCP home folder. The reply then gives output_file, output_bytes and output_sha256"),
                "stop_at": address_prop("Stop cleanly when execution reaches this image-relative address; stop_reason then reads 'reached target 0x...'"),
                "jni": string_prop("Force the JNI dispatch table for this entry point: 'env' hands it a JNIEnv*, 'vm' a JavaVM*. A Java_* export, JNI_OnLoad and a method in a RegisterNatives table get theirs without it; give it for a native method nothing marks as one, or to pass args as well"),
                "setup": {
                    "type": ["object", "integer", "string"],
                    "description": "Run this call first in the same image and keep what it leaves behind (carved code, heap, registered natives): {\"address\": \"0x84ed0\", \"args\": []}. Use it to run a packer's loader before a function it registers"
                },
                "stub_returns": {
                    "type": "object",
                    "description": "Override imported-function stubs before built-in servicing: {\"name-or-pattern\": integer-or-string}. A number is returned directly (e.g. {\"fgets\": 0, \"open\": -1}); a string is allocated as a C string on the emulator heap and its pointer is returned (e.g. {\"getenv\": \"1\"}); patterns support '*' at the start or end (\"*printf\", \"rand*\") and \"*\" matches every import; an exact name wins over a pattern, and a longer pattern over a shorter one. Overrides run before terminating imports too, so an overridden abort returns normally.",
                    "additionalProperties": {"type": ["integer", "string"]}
                },
                "stub_log": bool_prop("Record every intercepted import call with its first four arguments, return value (null when the call ended the run) and how it was handled ('override', 'serviced', 'unserviced', 'aborted') as 'stub_log' (default false; capped at 128 calls)")
            }), &["path"])
        },
        {
            "name": "path_to_offset",
            "description": "Static path to a target address: find the function and basic block that contain it, walk the CFG backwards from the function entry, and list every branch decision on the shortest path (branch address, condition + branch, TRUE/FALSE/case N/default, and the edge's target). Use it on a crash offset or backtrace address to see which checks select that path. Addresses are image-relative.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "address": address_prop("Target virtual address (hex or decimal), e.g. from a crash log or backtrace")
            }), &["path", "address"])
        },
        {
            "name": "read_crash",
            "description": "Read an Android crash report (a tombstone, or the stack trace logcat prints) and match its frames to the library at 'path'. Returns {library, process, signal, abort, frames, matched, different_build, stacks}. 'library' is {name, build_id} of the open file. Each stack (one per thread; the first is the one that crashed) has frames [{index, pc, library, symbol, build_id, match, function, function_address, offset}]: 'match' is build_id or name when the frame is in this library, and then 'function' and 'offset' name the place, ready for decompile or path_to_offset. 'different_build' is true when a frame names this library but another build ID: its offsets point at other code. Frames are lines like '#00 pc 000000000006bc98  /data/app/…/libfoo.so (BuildId: …)'.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the ELF file"),
                "text": string_prop("The crash report, at most 4 MB"),
                "name": string_prop("The library's file name as the report writes it, when the open file is a renamed copy")
            }), &["path", "text"])
        },
        {
            "name": "apk_list",
            "description": "List the members of an APK worth analyzing: native libraries (lib/<abi>/*.so, with ABI folders), classes*.dex and Hermes bundles. In a bundle of split APKs ('splits') the members of every split are listed as '<split>.apk!/<member>'. 'anomalies' reports zip tricks used against analysis tools (duplicate names, unknown compression methods). Returns {path, libraries, dex_files, abis, splits, anomalies, total, offset, returned, truncated, entries:[{name, size, compressed_size, method, kind}]}.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, or to a bundle of split APKs (.apks, .xapk, .apkm)"),
                "kind": string_prop("Only this kind: 'native', 'dex', 'hermes' or 'other' (default all)"),
                "offset": int_prop("Members to skip (default 0)"),
                "limit": int_prop("Members to return (default 500, max 5000)")
            }), &["path"])
        },
        {
            "name": "apk_extract",
            "description": "Extract one .so (or a classes.dex) out of an APK and write it where the app can open it. Choose with 'entry' (exact member name), 'abi' (arm64-v8a, armeabi-v7a, ...) or nothing for the best native library. Returns {output, entry, kind, bytes}.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, or to a bundle of split APKs (.apks, .xapk, .apkm)"),
                "entry": string_prop("Exact member name, e.g. lib/arm64-v8a/libfoo.so"),
                "abi": string_prop("ABI folder to take the first library from (arm64-v8a, armeabi-v7a, x86_64, x86)"),
                "out": string_prop("Where to write the result; inside the app a bare name lands in the MCP home folder")
            }), &["path"])
        },
        {
            "name": "apk_info",
            "description": "Read the APK as a package: manifest identity (package, versionName/Code, min/targetSdk, launcher, permissions, components, debuggable/allowBackup/extractNativeLibs), native libraries per ABI, classes*.dex with class/method/string counts, and the signing schemes (v1, v2, v3, v3.1 and v3.2 hybrid ML-DSA) with the signer certificate SHA-256; after a proven key rotation 'signing.lineage' lists every certificate, oldest first, with the 'capabilities' Android still grants it. Each DEX row says whether its own checksum and SHA-1 fit ('checksum_ok', 'signature_ok'). 'fingerprints' names packers, protections, frameworks and hooking libraries recognized by shipped file names (a lead, with the file as 'evidence'), 'splits' the APKs of a bundle and 'anomalies' zip tricks used against analysis tools. A missing or unreadable manifest is reported in 'manifest_error', not fatal.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, or to a bundle of split APKs (.apks, .xapk, .apkm)"),
                "libraries": bool_prop("Include the full native library list (default true)")
            }), &["path"])
        },
        {
            "name": "apk_native_links",
            "description": "Link the Java `native` methods an APK's DEX files declare to the code that implements them: `Java_<mangled class>_<method>` exports in its .so libraries and `RegisterNatives` tables found in them. Reports per method the ABI, library, address and how it was found ('export' or 'register_natives'), the ABI folders where a method is declared but not implemented, near-miss exports with a different signature, and Java_* exports no DEX declares. Use the address with disassemble/decompile on the library.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, or to a bundle of split APKs (.apks, .xapk, .apkm)"),
                "filter": string_prop("Case-insensitive substring of the class descriptor or method name"),
                "missing_only": bool_prop("Only methods not implemented in every ABI (default false)"),
                "limit": int_prop("Maximum methods to return (default 500, max 5000)")
            }), &["path"])
        },
        {
            "name": "apk_resources",
            "description": "Query an APK's compiled resource table (resources.arsc) by name instead of by id: list its named resources with the resolved default value, filtered by 'filter' (case-insensitive substring of type/entry) and 'type' (e.g. string, drawable, layout), or look one up with 'id' (0x7f010000 or decimal). Also returns how many resources of each type the table names. In a table without name pools the list is empty and the counts stay zero, but 'id' still resolves the value (package, type and name are then null). A style, array, plural or attribute definition has 'kind' bag: its 'value' holds the 'parent' style and the 'items', each with a name (attribute, position or quantity) and a value. Colors, dimensions and fractions are text (#ff112233, 16dp, 50%), and 'kind' attribute is a theme attribute id. 'truncated' says 'limit' cut the list.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, or to a bundle of split APKs (.apks, .xapk, .apkm)"),
                "filter": string_prop("Case-insensitive substring of 'type/entry'"),
                "type": string_prop("Keep one resource type, e.g. string, drawable, layout"),
                "id": string_prop("One resource id to resolve, e.g. 0x7f010000"),
                "limit": int_prop("Maximum resources to return (default 200, max 2000)")
            }), &["path"])
        },
        {
            "name": "apk_components",
            "description": "The APK's declared components (activities, services, receivers, providers) with who can reach them: 'exported' is what the manifest declares and 'effective_exported' what Android will treat it as (a component with an intent filter and no android:exported counts as exported), plus permission, a provider's read_permission and write_permission, process, provider authorities, intent filters, the deep links they accept, and 'concerns' — plain-language review leads such as exported without a permission or reachable from a link. 'surface' lists app-level flags (debuggable, allowBackup, cleartext). Concerns are leads, not proof of a vulnerability.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, or to a bundle of split APKs (.apks, .xapk, .apkm)"),
                "kind": string_prop("One component kind: activity, activity-alias, service, receiver, provider"),
                "filter": string_prop("Case-insensitive substring of the name, a deep link or an authority"),
                "exported_only": bool_prop("Only components reachable from outside the app (default false)"),
                "limit": int_prop("Maximum components to return (default 200, max 1000)")
            }), &["path"])
        },
        {
            "name": "apk_icon",
            "description": "Take the APK's launcher icon out of the package: the zip member chosen ('path'), its mime type, byte size, density bucket and intrinsic width/height, plus the image itself as base64 in 'data_base64' (omitted above 1 MiB). 'declared' is the manifest's own value and 'adaptive' is true when it points at an <adaptive-icon> XML, in which case the raster chosen is the bitmap layer a pre-API-26 launcher would use; 'candidates' lists every raster sharing that name, highest density first.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, or to a bundle of split APKs (.apks, .xapk, .apkm)")
            }), &["path"])
        },
        {
            "name": "apk_batch",
            "description": "Triage a whole folder of APKs and split bundles in one call: one compact row per package with its file, size, package name, label, version, min/target SDK, ABIs, DEX file and class counts, native library count, signing verdict and schemes, fingerprints (packers and frameworks recognized by file names), app-level reachability notes and how many components carry concerns. A file that fails to parse becomes a row with 'error' instead of failing the batch; files above 512 MiB go to 'skipped'. 'scanned' counts matching APKs, 'truncated' says 'limit' cut the rows.",
            "inputSchema": object_schema(json!({
                "directory": string_prop("Folder to scan for .apk, .apks, .xapk and .apkm files"),
                "recursive": bool_prop("Walk sub-folders too (default false, depth 8)"),
                "filter": string_prop("Case-insensitive substring of the relative path"),
                "limit": int_prop("Rows to report, default 50, at most 500")
            }), &["directory"])
        },
        {
            "name": "dex_classes",
            "description": "List the classes defined in an APK's DEX files (or in one .dex): descriptor, access flags, superclass, interfaces, source file and member counts, with the DEX they are in. Give 'class' to get one class with its 'field_list' and 'method_list' (name, signature, access, code_bytes).",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, a bundle of split APKs, or a .dex file"),
                "filter": string_prop("Case-insensitive substring of the class name, e.g. com.example"),
                "class": string_prop("One class in full: com.example.Foo or Lcom/example/Foo;"),
                "offset": int_prop("Classes to skip (default 0)"),
                "limit": int_prop("Classes to return (default 200, max 5000)")
            }), &["path"])
        },
        {
            "name": "dex_strings",
            "description": "List the string constants of an APK's DEX files, with the DEX and string index of each. The pool also holds class, method and field names. Find the code that loads one with dex_xrefs (kind 'string').",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, a bundle of split APKs, or a .dex file"),
                "filter": string_prop("Case-insensitive substring"),
                "offset": int_prop("Strings to skip (default 0)"),
                "limit": int_prop("Strings to return (default 200, max 5000)")
            }), &["path"])
        },
        {
            "name": "dex_disasm",
            "description": "Disassemble one Java/Kotlin method to Dalvik bytecode: 'instructions' with offset (in 16-bit code units), mnemonic and operands (strings, types, fields and methods by name; parameter registers as p0, p1, ..., others as v0, v1, ...), register and parameter counts, and the try/catch 'handlers'. dex_patch edits of this session are in the code shown ('edits' counts those of the method). 'error' says where a damaged body stopped decoding. An overloaded method needs 'signature'. A native method has no bytecode; use apk_native_links.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, a bundle of split APKs, or a .dex file"),
                "class": string_prop("Class in full: com.example.Foo or Lcom/example/Foo;"),
                "method": string_prop("Method name, e.g. onCreate or <init>"),
                "signature": string_prop("JNI signature of the overload, e.g. (Ljava/lang/String;)Z"),
                "offset": int_prop("Instructions to skip (default 0)"),
                "limit": int_prop("Instructions to return (default 1000, max 20000)")
            }), &["path", "class", "method"])
        },
        {
            "name": "dex_xrefs",
            "description": "Find every bytecode instruction that uses a string, method, field or type: the using class, method and signature, the instruction offset and mnemonic, and the full 'target' it names. Matches a case-sensitive substring unless 'exact'. A method target reads Lcom/example/Foo;->bar(I)V and a field target Lcom/example/Foo;->baz:I, so 'Cipher->getInstance' and 'com.example.Foo->bar' both work.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, a bundle of split APKs, or a .dex file"),
                "kind": string_prop("What 'target' is: string, method, field or type"),
                "target": string_prop("The text to look for"),
                "exact": bool_prop("Match the whole target, not a part of it (default false)"),
                "offset": int_prop("References to skip (default 0)"),
                "limit": int_prop("References to return (default 200, max 5000)")
            }), &["path", "kind", "target"])
        },
        {
            "name": "dex_patch",
            "description": "Change the bytecode of one Java/Kotlin method. 'kind' return: the method returns 'value' at once (true, false, a number, a string for String/CharSequence/Object, null for another object, nothing for void). constant: the instruction at 'at' loads 'value' instead; any number that fits the register type, and any string (a new string is added to the DEX and the instruction widened when needed, in the app). branch: the if at 'at' takes the opposite way. body: replace the whole body with 'smali' (a body fragment or a full .method block). call: insert a call to a no-argument static void method 'target' (e.g. Lcom/example/Hook;->log()V) at 'position' start or returns. add_method, add_field and add_class take smali for a new member or class; add_class may name a 'dex' (default classes.dex). Offsets are those of dex_disasm. The reply shows the instructions 'before' and 'after'. The edit is kept for this session (a workspace keeps its own) and replaces an earlier one at the same place or method ('replaced'); 'edits' counts what is kept. dex_disasm shows it, dex_undo takes it back, apk_rebuild writes it into a copy of the app; a DEX that fills a 64K table is split into another DEX. With 'dry_run' nothing is kept.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, a bundle of split APKs, or a .dex file"),
                "class": string_prop("Class in full: com.example.Foo or Lcom/example/Foo; (needed except add_class)"),
                "method": string_prop("Method name, e.g. isPremium (not add_class, add_method or add_field)"),
                "signature": string_prop("JNI signature of the overload, e.g. (Ljava/lang/String;)Z"),
                "dex": string_prop("DEX member to add a class to (for add_class; default the first DEX)"),
                "kind": string_prop("return, constant, branch, body, call, add_method, add_field or add_class"),
                "at": address_prop("Offset of the instruction as dex_disasm gives it, for constant and branch"),
                "value": {"type": ["string", "integer", "number", "boolean"], "description": "What to return or load"},
                "smali": string_prop("Smali text for body, add_method, add_field or add_class"),
                "position": string_prop("Where to insert a call: start or returns"),
                "target": string_prop("Static method reference to call, e.g. Lcom/example/Hook;->log()V"),
                "dry_run": bool_prop("Only show what would change (default false)")
            }), &["path", "kind"])
        },
        {
            "name": "dex_patches",
            "description": "The bytecode edits this session keeps for a package, in the order they were made: 'patches' with dex, class, method, signature, kind and the fields of that kind (at, value, smali, position, target). These are what apk_rebuild puts into the copy. 'undo_depth' is how many steps dex_undo can take back.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, a bundle of split APKs, or a .dex file")
            }), &["path"])
        },
        {
            "name": "dex_undo",
            "description": "Take back the most recent dex_patch edits, the newest first ('undone'). An edit that one of them replaced is back afterwards. 'edits' says how many are left.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .apk, a bundle of split APKs, or a .dex file"),
                "count": int_prop("How many edits to take back (default 1)")
            }), &["path"])
        },
        {
            "name": "triage_constant",
            "description": "Run a function with several argument sets and say whether its result depends on them. A constant return with identical writes and strings usually marks a license/integrity gate, a stub, or a counter. Returns {attempted, returned, constant_return, same_writes, same_strings, is_constant, return_value}.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the binary"),
                "address": string_prop("Function address, e.g. 0x1a2b"),
                "symbol": string_prop("Function name instead of address"),
                "samples": int_prop("How many argument sets to try, 2..6 (default 4)"),
                "timeout_ms": int_prop("Budget per run in milliseconds, default 2000")
            }), &["path"])
        },
        {
            "name": "build_signatures",
            "description": "Fingerprint every named function of a reference binary and write a signature file. Build it once from a build that still has symbols (Unity's libunity.sym.so, libssl, your own release before stripping) and reuse it on stripped targets with identify_functions. arm64 signatures cover the whole body and whom it calls, without what the linker fills in, so they fit another link of the same compiled code; other architectures use the first 24 bytes. With append, further releases of the same library go into one file.",
            "inputSchema": object_schema(json!({
                "reference": string_prop("Path to the binary WITH symbols to learn signatures from"),
                "out": string_prop("Where to write the signature file (a bare name lands in the home folder; default: <reference stem>.sig.json there). A name ending in .sigz is compressed; put it in <home>/signatures to use it by name"),
                "limit": int_prop("Most functions to fingerprint (default and most 60000)"),
                "append": bool_prop("Add to the file at 'out' if it exists (default false: replace it). Add older releases first")
            }), &["reference"])
        },
        {
            "name": "identify_functions",
            "description": "Match signatures against the unnamed functions of a binary (its `sub_*` symbols plus the functions discovery finds in a stripped image) and optionally rename them. A match is by its whole body, or by 'calls': a matched function calls it. A name that fits more than one place is left out. Returns {libraries, considered, matched, renamed, matches:[{address, from, to, by, library}]}. The signatures' architecture must match the target.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the stripped target binary"),
                "signatures": string_prop("A signature library name from list_signatures ('flutter' selects every flutter-*), or the path of a file written by build_signatures (default: every library for the binary's architecture)"),
                "apply": bool_prop("Install the matched names in the symbol table (default false: report only)"),
                "limit": int_prop("Most matches to return (default 200, max 5000)")
            }), &["path"])
        },
        {
            "name": "diff_builds",
            "description": "Compare two builds of the same library or of the same Hermes bundle: match functions by stable names, exact bodies, basic-block hashes and string/call references, then report {old, new, matched, unchanged, changed, added, removed, offset, returned, total_functions, truncated, functions}. Rows are ordered changed first, then added, removed and unchanged; each row is {status, name, match_reason, similarity, block_similarity, string_similarity, call_similarity, old, new, strings_added, strings_removed, calls_added, calls_removed, blocks_added, blocks_removed, detail_truncated, detail}. 'old'/'new' refs are {address, name, size, thumb, blocks, strings, calls}; 'detail' rows are {kind, old, new} with {address, text} on the side they belong to. Both paths must be the same architecture. For two bundles a function is matched by its code without register numbers, by name, by its strings and closures or by its place ('place'), so ids and Metro module numbers may move; refs carry the function 'id', 'blocks' counts instructions, and 'string_table' lists the strings only one side has as {added, removed, added_values, removed_values} (the first 200 of each).",
            "inputSchema": object_schema(json!({
                "old": string_prop("Path to the older build (.so, or .hbc / index.android.bundle)"),
                "new": string_prop("Path to the newer build, of the same kind"),
                "filter": string_prop("Case-insensitive substring of the function name"),
                "offset": int_prop("First function row to return (default 0)"),
                "limit": int_prop("Rows to return (default 200, max 2000)"),
                "detail_limit": int_prop("Most side-by-side rows per changed/added/removed function (default 40, max 200)")
            }), &["old", "new"])
        },
        {
            "name": "hbc_info",
            "description": "Open a Hermes bytecode bundle (.hbc, or an unpacked index.android.bundle) and return its header: {path, kind, name, version, function_count, string_count, size_bytes, opened_bytes, patches, source_hash}. Use it first for a React Native bundle: the ELF tools reject these files. 'path' may be omitted when the app has a bundle open (current_file reports kind 'hermes').",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle")
            }), &[])
        },
        {
            "name": "hbc_functions",
            "description": "List a bundle's functions, paged: {total, offset, returned, functions:[{id, name, param_count, registers, offset, virtual_offset, size}]}. Unnamed functions are 'func_<id>'. 'filter' matches the name case-insensitively, or the exact id. A place in a stack trace of a release build ('address at index.android.bundle:1:48213', or ':48213') finds the function there; 'virtual_offset' is where each one starts in that count. Pass a returned id to hbc_disasm, hbc_decompile or hbc_function_calls.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "offset": int_prop("First row to return (default 0, for paging)"),
                "limit": int_prop("Rows to return (default 200, max 5000)"),
                "filter": string_prop("Case-insensitive substring of the function name, an id, or a stack trace place such as 1:48213")
            }), &[])
        },
        {
            "name": "hbc_strings",
            "description": "List a bundle's string table, paged: {total, offset, returned, strings:[{id, value, utf16, identifier}]}. 'identifier' marks a property name held in the hash table. 'filter' matches the value case-insensitively. Pass an id to hbc_string_xrefs to see which functions load it.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "offset": int_prop("First row to return (default 0, for paging)"),
                "limit": int_prop("Rows to return (default 200, max 5000)"),
                "filter": string_prop("Case-insensitive substring of the string value")
            }), &[])
        },
        {
            "name": "hbc_disasm",
            "description": "Disassemble one function by id: {id, name, base_offset, rows:[{offset, size, mnemonic, operands}]}. Set 'hasm' to true to also get the whole function as HASM text, which is the input hbc_patch_function expects; an L<n> line stands above each place a jump, a switch case or a try leads to.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "id": int_prop("Function id from hbc_functions"),
                "hasm": bool_prop("Include the whole-function HASM text (default false)"),
                "line_offset": int_prop("Page: first row/HASM line to return (default 0). Paging starts when either line_offset or line_limit is given"),
                "line_limit": int_prop("Page: rows and HASM lines to return (default 2000, at most 200000). A reply too large for one message is paged automatically and says next_line_offset")
            }), &["id"])
        },
        {
            "name": "hbc_decompile",
            "description": "Decompile one function by id to JavaScript: {id, name, code, decompiled}, plus 'page' {line_offset, returned_lines, total_lines, next_line_offset} when paged. The whole function is returned unless line_offset/line_limit are given or it is too large for one reply; use hbc_functions first to find the id. When hermes-decomp cannot decompile a function (it fails on a small share of real bundles), 'decompiled' is false, 'code' holds the function's HASM disassembly instead and 'note' gives the decompiler's error.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "id": int_prop("Function id from hbc_functions"),
                "line_offset": int_prop("Page: first line to return (default 0). Paging starts when either line_offset or line_limit is given"),
                "line_limit": int_prop("Page: lines to return (default 2000, at most 200000). A reply too large for one message is paged automatically and says next_line_offset")
            }), &["id"])
        },
        {
            "name": "hbc_string_xrefs",
            "description": "Which functions use one string, also in object and array literals, from one static scan of every body: {id, value, total, xrefs:[{function_id, name, offset, function_offset, opcode}]}. A string that looks like a license key, URL or API host leads straight to the code that reads it; take function_id to hbc_decompile.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "id": int_prop("String id from hbc_strings")
            }), &["id"])
        },
        {
            "name": "hbc_function_calls",
            "description": "Callers and closures of one function, read off CreateClosure/CreateAsyncClosure/CreateGeneratorClosure and the class forms: {id, name, callers:[{function_id, name, offset, function_offset, opcode}], closures:[{function_id, name, offset, function_offset, opcode}]}. 'callers' instantiate this function as a closure; 'closures' are the nested bodies this function creates.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "id": int_prop("Function id from hbc_functions")
            }), &["id"])
        },
        {
            "name": "hbc_patch_function",
            "description": "Replace one function body with edited HASM and keep it in the server's copy of the bundle. Jumps, switch cases and try blocks lead to their L<n> labels wherever those are, so lines can be added or removed; keep each label above the instruction it names. A number that does not fit its instruction is refused. A function that shares its bytes with another gets a copy of its own. The full function is reassembled and the result re-parsed before the patch is accepted, so a mistake changes nothing and returns the assembler message. Nothing reaches disk until hbc_save.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "id": int_prop("Function id to replace"),
                "hasm": string_prop("The whole function as HASM text, as returned by hbc_disasm with hasm=true")
            }), &["id", "hasm"])
        },
        {
            "name": "hbc_patch_string",
            "description": "Rewrite one string-table entry and keep it in the server's copy of the bundle. The rewritten buffer is re-parsed before the patch is accepted; the reply is {id, from, to, patches, size_bytes, opened_bytes}. With dry_run nothing changes and the reply is {id, from, to, identifier, uses, functions, places, notes}: how many instructions in how many functions use the string, the first 50 of them as {function_id, name, offset, before, after}, and what else to expect, such as a property name that every object shares. Nothing reaches disk until hbc_save. The upstream writer packs string storage so entries can share bytes; a patch that changes shared bytes rebuilds the storage unpacked, a one-time growth (about +2% on a packed React Native bundle) that does not compound across patches.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "id": int_prop("String id from hbc_strings"),
                "text": string_prop("The replacement string"),
                "dry_run": bool_prop("Only show what would change (default false)")
            }), &["id", "text"])
        },
        {
            "name": "hbc_save",
            "description": "Write the current, patched bundle to a new file. Never overwrites the input. Inside the app the file lands in the MCP home folder: a bare name picks the name there, and a full path is honored only when it already lies inside the home folder. A desktop build with no home folder writes an absolute path as given. Omit output for '<name>_patched.hbc'.",
            "inputSchema": object_schema(json!({
                "path": string_prop("Path to the .hbc / index.android.bundle"),
                "output": string_prop("Optional file name saved into the MCP home folder (e.g. 'index.android_patched.bundle'); a full path is honored only inside the home folder")
            }), &[])
        }
    ]);

    with_annotations(defs)
}

/// Attach MCP tool annotations so clients can label write tools before running
/// them instead of guessing from descriptions.
fn with_annotations(list: Value) -> Value {
    let Value::Array(tools) = list else {
        return list;
    };
    Value::Array(
        tools
            .into_iter()
            .map(|mut tool| {
                // `path` became optional once the app could report its open file.
                if let Some(required) = tool["inputSchema"]["required"].as_array_mut() {
                    required.retain(|name| name.as_str() != Some("path"));
                }
                if !matches!(
                    tool["name"].as_str(),
                    Some("open_workspace" | "close_workspace")
                ) {
                    tool["inputSchema"]["properties"]["workspace"] =
                        string_prop("Optional handle from open_workspace");
                }
                if tool["name"]
                    .as_str()
                    .is_some_and(|name| !OWN_TIMEOUT.contains(&name) && !NO_TIMEOUT.contains(&name))
                {
                    tool["inputSchema"]["properties"]["timeout_ms"] =
                        int_prop("Optional budget in ms, waiting for a busy file included");
                }
                let write = tool["name"]
                    .as_str()
                    .is_some_and(|name| WRITE_TOOLS.contains(&name));
                if let Some(schema) = tool["name"]
                    .as_str()
                    .and_then(crate::output_schema::for_tool)
                {
                    tool["outputSchema"] = schema;
                }
                contracts::describe(&mut tool);
                tool["annotations"] = if write {
                    json!({
                        "readOnlyHint": false,
                        "destructiveHint": true,
                        "idempotentHint": false,
                        "openWorldHint": false,
                    })
                } else {
                    json!({
                        "readOnlyHint": true,
                        "destructiveHint": false,
                        "idempotentHint": true,
                        "openWorldHint": false,
                    })
                };
                tool
            })
            .collect(),
    )
}

fn object_schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
    })
}

fn string_prop(description: &str) -> Value {
    json!({"type": "string", "description": description})
}

fn int_prop(description: &str) -> Value {
    json!({"type": "integer", "description": description})
}

/// Addresses arrive as either a JSON integer or a "0x..." string, and models do
/// both, so the schema allows the union and the parser accepts either.
fn address_prop(description: &str) -> Value {
    json!({"type": ["integer", "string"], "description": description})
}

fn bool_prop(description: &str) -> Value {
    json!({"type": "boolean", "description": description})
}

fn string_arg(args: &Value, key: &str) -> Result<String, String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("missing required argument '{key}' (string)"))
}

fn optional_string(args: &Value, key: &str) -> Option<String> {
    args.get(key).and_then(Value::as_str).map(str::to_string)
}

/// `path`, or the file the app has open when the call omits it. This is what
/// lets an agent work on "the binary on screen" without knowing where it lives.
fn file_arg(args: &Value) -> Result<String, String> {
    if let Some(path) = optional_string(args, "path").filter(|path| !path.trim().is_empty()) {
        return resolve_path(&path, "path");
    }
    let path = current_file().ok_or_else(|| {
        "no 'path' given and ELFTrace has no file open; open a binary in the app or pass 'path'"
            .to_string()
    })?;
    resolve_path(&path, "path")
}

/// A folder argument, confined to the home folder the same way as `file_arg`.
fn dir_arg(args: &Value, key: &str) -> Result<String, String> {
    let path = string_arg(args, key)?;
    resolve_path(&path, key)
}

/// Resolve a client-supplied path against the MCP home folder, the one
/// directory the AI may read and write. A relative path is taken below it, an
/// absolute one must already sit inside it, and anything else is denied, so a
/// model cannot reach outside the folder the user chose.
fn resolve_path(raw: &str, key: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(format!("'{key}' is empty"));
    }
    // The file the user opened is reachable by the user's own choice, even when
    // it lives outside the home folder: a SAF pick is copied into app storage,
    // which is not shared storage the AI can browse.
    if current_file().as_deref() == Some(raw) {
        return Ok(raw.to_string());
    }
    let expanded = expand_tilde(raw);
    let raw = expanded.as_str();
    let Some(home) = home_dir() else {
        // No home folder registered (desktop binary, tests): nothing to
        // confine to, so only the shared-storage paths Android cannot open are
        // refused here.
        if is_shared_storage_path(raw) {
            return Err(format!(
                "Android denies this app every path under /storage ({raw}) unless it lies \
                 inside the MCP home folder. Open the file in ELFTrace (Files > Open) so it \
                 becomes the current file, pass a path inside the home folder, or set one in \
                 the MCP server settings."
            ));
        }
        return Ok(raw.to_string());
    };
    let home = home.trim_end_matches('/').to_string();
    let joined = if raw.starts_with('/') {
        raw.to_string()
    } else {
        format!("{home}/{raw}")
    };
    if !path_within(&joined, &home) || !physically_within(&joined, &home) {
        return Err(format!(
            "'{raw}' is outside the MCP home folder ({home}). The AI can only read and write \
             inside that folder; move the file into it, or ask the user to change the home \
             folder in the MCP server settings."
        ));
    }
    if let Err(error) = std::fs::metadata(&joined) {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(permission_denied(&joined));
        }
    }
    Ok(joined)
}

/// Expand a leading `~` the way the home-folder setting does
/// (`McpServer.normalizeHomeFolder`): on the phone `~` is the shared-storage
/// root, on a desktop build it is `$HOME`. Without this, `~/x` became a
/// literal `~` folder inside the home folder (or the working directory). The
/// expanded path is then confined like any other absolute path.
fn expand_tilde(raw: &str) -> String {
    let rest = if raw == "~" {
        ""
    } else if let Some(rest) = raw.strip_prefix("~/") {
        rest
    } else {
        return raw.to_string();
    };
    let base = if cfg!(target_os = "android") {
        Some("/storage/emulated/0".to_string())
    } else {
        std::env::var("HOME")
            .ok()
            .filter(|home| home.starts_with('/'))
    };
    match base {
        Some(base) if rest.is_empty() => base,
        Some(base) => format!("{}/{rest}", base.trim_end_matches('/')),
        None => raw.to_string(),
    }
}

/// Follow symlinks so a link inside the home folder cannot point the tools at
/// something outside it. An existing target is resolved whole; a target that
/// does not exist yet (a save) is judged by its parent, so a symlinked
/// directory cannot carry the write out either.
fn physically_within(path: &str, home: &str) -> bool {
    let Ok(home) = std::fs::canonicalize(home) else {
        return true;
    };
    if let Ok(path) = std::fs::canonicalize(path) {
        return path.starts_with(&home);
    }
    // The target does not exist yet (a save, or a file in a folder still to be
    // created). Judge it by its nearest existing ancestor, resolved through
    // symlinks: checking only the direct parent let `home/link/new/out` pass
    // when `link` pointed outside, because `home/link/new` did not exist yet
    // and `create_dir_all` then followed the link.
    let mut ancestor = std::path::Path::new(path).parent();
    while let Some(dir) = ancestor {
        if let Ok(resolved) = std::fs::canonicalize(dir) {
            return resolved.starts_with(&home);
        }
        if std::fs::symlink_metadata(dir).is_ok() {
            // It exists but does not resolve: a dangling symlink, whose
            // target `create_dir_all` would create wherever it points.
            return false;
        }
        ancestor = dir.parent();
    }
    false
}

/// The message a permission failure earns: the one grant that fixes it.
fn permission_denied(path: &str) -> String {
    format!(
        "Android denies ELFTrace access to {path}: grant All files access to ELFTrace in the \
         MCP server settings, then retry."
    )
}

/// Shared-storage locations. Without a home folder Android refuses every one of
/// them; with one, only the home folder itself is reachable.
fn is_shared_storage_path(path: &str) -> bool {
    let lowered = path.to_ascii_lowercase();
    lowered.starts_with("/storage/emulated")
        || lowered.starts_with("/sdcard")
        || lowered.starts_with("/mnt/media")
        || lowered.starts_with("/mnt/sdcard")
}

fn optional_bool(args: &Value, key: &str, default: bool) -> bool {
    match args.get(key) {
        Some(Value::Bool(value)) => *value,
        // Some clients send every argument as text.
        Some(Value::String(text)) if text.trim().eq_ignore_ascii_case("true") => true,
        Some(Value::String(text)) if text.trim().eq_ignore_ascii_case("false") => false,
        _ => default,
    }
}

/// One register value or address: an integer, or a "0x..." string.
fn u64_value(value: &Value, label: &str) -> Result<u64, String> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| format!("'{label}' must be a non-negative integer")),
        Value::String(text) => parse_u64(text).map_err(|e| format!("'{label}': {e}")),
        _ => Err(format!("'{label}' must be a number or a string")),
    }
}

/// A list of register values: integers, or "0x..." strings.
fn u64_values(value: &Value, label: &str) -> Result<Vec<u64>, String> {
    match value {
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(index, item)| u64_value(item, &format!("{label}[{index}]")))
            .collect(),
        _ => Err(format!("'{label}' must be an array of values")),
    }
}

/// A list of register values: integers, or "0x..." strings, since models send
/// both shapes for the same thing.
fn u64_list(args: &Value, key: &str) -> Result<Vec<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(value) => u64_values(value, key),
    }
}

/// Accept 4096, "4096" or "0x1000".
fn optional_u64(args: &Value, key: &str, default: u64) -> Result<u64, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| format!("'{key}' must be a non-negative integer")),
        Some(Value::String(s)) => parse_u64(s).map_err(|e| format!("'{key}': {e}")),
        Some(_) => Err(format!("'{key}' must be an integer")),
    }
}

/// Bytes for an emulation buffer: a hex string ("41 42" or "4142"), or a
/// plain text string given as `{"text": "..."}`-free form via `key`+"_text".
fn optional_bytes(args: &Value, key: &str) -> Result<Option<Vec<u8>>, String> {
    // `<key>_text` stands on its own: it used to be read only when `key` was
    // present as well, so a call with just `input_bytes_text` ran with no
    // buffer at all.
    let text_key = format!("{key}_text");
    if let Some(text) = args.get(&text_key).and_then(Value::as_str) {
        return Ok(Some(text.as_bytes().to_vec()));
    }
    let Some(raw) = args.get(key).and_then(Value::as_str) else {
        return Ok(None);
    };
    if let Some(text) = raw.strip_prefix("text:") {
        return Ok(Some(text.as_bytes().to_vec()));
    }
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',')
        .collect();
    let cleaned = cleaned.trim_start_matches("0x");
    if !cleaned.len().is_multiple_of(2) {
        return Err(format!(
            "'{key}' must be an even number of hex digits (or use {text_key} for plain text)"
        ));
    }
    let mut bytes = Vec::with_capacity(cleaned.len() / 2);
    let chars: Vec<char> = cleaned.chars().collect();
    for pair in chars.chunks(2) {
        let pair: String = pair.iter().collect();
        let byte = u8::from_str_radix(&pair, 16)
            .map_err(|_| format!("'{key}' is not hex (pair '{pair}')"))?;
        bytes.push(byte);
    }
    Ok(Some(bytes))
}

fn optional_usize(args: &Value, key: &str, default: usize) -> Result<usize, String> {
    let value = optional_u64(args, key, default as u64)?;
    usize::try_from(value).map_err(|_| format!("'{key}' is too large"))
}

fn address_arg(args: &Value, key: &str) -> Result<u64, String> {
    match args.get(key) {
        None | Some(Value::Null) => Err(format!("missing required argument '{key}' (address)")),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| format!("'{key}' must be a non-negative address")),
        Some(Value::String(s)) => parse_u64(s).map_err(|e| format!("'{key}': {e}")),
        Some(_) => Err(format!("'{key}' must be an address")),
    }
}

fn parse_u64(text: &str) -> Result<u64, String> {
    let trimmed = text.trim().replace('_', "");
    let result = match trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => trimmed.parse::<u64>(),
    };
    result.map_err(|_| format!("'{text}' is not a number (use 0x-prefixed hex or decimal)"))
}

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

fn call_tool(host: &Host, name: &str, args: &Value) -> Result<String, String> {
    match name {
        "current_file" => tool_current_file(host, args),
        "list_imports" => tool_list_imports(host, args),
        "elf_info" => tool_elf_info(host, args),
        "list_symbols" => tool_list_symbols(host, args),
        "disassemble" => tool_disassemble(host, args),
        "decompile" => tool_decompile(host, args),
        "export_code" => tool_export_code(host, args),
        "search_code" => tool_search_code(host, args),
        "xrefs" => tool_xrefs(host, args),
        "call_hierarchy" => tool_call_hierarchy(host, args),
        "trace_value" => tool_trace_value(host, args),
        "security_scan" => tool_security_scan(host, args),
        "entropy" => tool_entropy(host, args),
        "strings" => tool_strings(host, args),
        "deobf_scan" => tool_deobf_scan(host, args),
        "decode_string" => tool_decode_string(args),
        "apk_rebuild" => packages::tool_apk_rebuild(host, args),
        "load_il2cpp_script" => tool_load_il2cpp_script(host, args),
        "find_clones" => tool_find_clones(host, args),
        "string_heatmap" => tool_string_heatmap(host, args),
        "call_graph" => tool_call_graph(host, args),
        "security_radar" => tool_security_radar(host, args),
        "deobf_patch" => tool_deobf_patch(host, args),
        "cff_scan" => tool_cff_scan(host, args),
        "cff_recover" => tool_cff_recover(host, args),
        "cff_deflatten" => tool_cff_deflatten(host, args),
        "bcf_fold" => tool_bcf_fold(host, args),
        "deobf_emulate_decryptor" => tool_deobf_emulate_decryptor(host, args),
        "deobf_stack_strings" => tool_deobf_stack_strings(host, args),
        "patch_ideas" => tool_patch_ideas(host, args),
        "patch_callers" => tool_patch_callers(host, args),
        "validate_plugin" => tool_validate_plugin(host, args),
        "add_plugin" => tool_add_plugin(args),
        "discover_functions" => tool_discover_functions(host, args),
        "list_plugins" => tool_list_plugins(args),
        "run_plugin" => tool_run_plugin(host, args),
        "read_bytes" => tool_read_bytes(host, args),
        "binary_facts" => tool_binary_facts(host, args),
        "resolve_jni" => tool_resolve_jni(host, args),
        "resolve_import" => tool_resolve_import(host, args),
        "function_info" => tool_function_info(host, args),
        "find_pattern" => tool_find_pattern(host, args),
        "list_patches" => tool_list_patches(host, args),
        "list_signatures" => tool_list_signatures(args),
        "server_status" => Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "build": build_info(),
            "read_only": read_only(),
            "running": crate::request::running_in(host.session())
                .into_iter()
                .map(|call| call.to_json())
                .collect::<Vec<_>>(),
            "open_files": host.open_files(),
            "decompiler_queue": crate::decompile_queue::len(),
            // `available` also picks the backend, so the answer is right
            // before the first decompile too.
            "decompiler": match (crate::ghidra::available(), crate::ghidra_helper::status()) {
                (true, Some(status)) => json!({
                    "mode": "helper",
                    "helper": status.helper,
                    "restarts": status.restarts,
                    "stderr_tail": status.stderr_tail,
                }),
                (true, None) => json!({"mode": "in-process"}),
                (false, _) => json!({"mode": "unavailable", "note": "the in-house decompiler is used"}),
            },
        })
        .to_string()),
        "open_workspace" => {
            let (id, _) = host.sessions()?.create_named(WORKSPACE_PREFIX);
            Ok(json!({ "workspace": id }).to_string())
        }
        "close_workspace" => {
            let id = args
                .get("workspace")
                .and_then(Value::as_str)
                .map(str::trim)
                .ok_or("missing 'workspace': the handle open_workspace returned")?;
            let sessions = host.sessions()?;
            let edited = sessions
                .workspace(id)
                .ok_or(NO_WORKSPACE)?
                .has_unsaved_edits();
            Ok(json!({
                "workspace": id,
                "closed": sessions.remove(id),
                "had_unsaved_edits": edited,
            })
            .to_string())
        }
        "close_file" => {
            let path = file_arg(args)?;
            host.close(&path).map(|value| value.to_string())
        }
        "rename_function" => tool_rename_function(host, args),
        "rename_variable" => tool_rename_variable(host, args),
        "assemble" => tool_assemble(host, args),
        "patch" => tool_patch(host, args),
        "undo" => tool_undo(host, args),
        "save" => tool_save(host, args),
        "emulate_function" => tool_emulate_function(host, args),
        "path_to_offset" => tool_path_to_offset(host, args),
        "read_crash" => tool_read_crash(host, args),
        "build_signatures" => tool_build_signatures(host, args),
        "identify_functions" => tool_identify_functions(host, args),
        "diff_builds" => tool_diff_builds(host, args),
        "triage_constant" => tool_triage_constant(host, args),
        "apk_list" => tool_apk_list(host, args),
        "apk_extract" => tool_apk_extract(host, args),
        "apk_info" => tool_apk_info(host, args),
        "apk_native_links" => tool_apk_native_links(host, args),
        "apk_resources" => tool_apk_resources(host, args),
        "apk_components" => tool_apk_components(host, args),
        "apk_icon" => tool_apk_icon(host, args),
        "apk_batch" => tool_apk_batch(host, args),
        "dex_classes" => tool_dex_classes(args),
        "dex_strings" => tool_dex_strings(args),
        "dex_disasm" => packages::tool_dex_disasm(host, args),
        "dex_xrefs" => tool_dex_xrefs(args),
        "dex_patch" => packages::tool_dex_patch(host, args),
        "dex_patches" => packages::tool_dex_patches(host, args),
        "dex_undo" => packages::tool_dex_undo(host, args),
        "hbc_info" => tool_hbc_info(host, args),
        "hbc_functions" => tool_hbc_functions(host, args),
        "hbc_strings" => tool_hbc_strings(host, args),
        "hbc_disasm" => tool_hbc_disasm(host, args),
        "hbc_decompile" => tool_hbc_decompile(host, args),
        "hbc_string_xrefs" => tool_hbc_string_xrefs(host, args),
        "hbc_function_calls" => tool_hbc_function_calls(host, args),
        "hbc_patch_function" => tool_hbc_patch_function(host, args),
        "hbc_patch_string" => tool_hbc_patch_string(host, args),
        "hbc_save" => tool_hbc_save(host, args),
        other => Err(format!("unknown tool: {other}")),
    }
}
fn tool_current_file(_host: &Host, _args: &Value) -> Result<String, String> {
    let path = current_file();
    let name = path.as_deref().and_then(open_file_name).or_else(|| {
        path.as_deref().and_then(|path| {
            std::path::Path::new(path)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
    });
    Ok(json!({
        "name": name,
        "path": path,
        "kind": current_file_kind(),
        "open": path.is_some(),
    })
    .to_string())
}

fn tool_list_imports(_host: &Host, _args: &Value) -> Result<String, String> {
    let dir = home_dir();
    let open_path = current_file();
    let mut files = Vec::new();

    // The open binary travels as its own entry, under the name the user sees:
    // the app copies every pick to the same cache path, so the path alone would
    // not say which binary is on screen.
    let open = open_path.as_deref().map(|open| {
        let meta = std::fs::metadata(open).ok();
        let name = open_file_name(open).unwrap_or_else(|| {
            std::path::Path::new(open)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| open.to_string())
        });
        json!({
            "name": name,
            "path": open,
            "size": meta.as_ref().map(|meta| meta.len()).unwrap_or(0),
        })
    });

    if let Some(dir) = dir.as_deref() {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let Ok(meta) = entry.metadata() else { continue };
                if !meta.is_file() {
                    continue;
                }
                if entry.file_name().to_string_lossy().starts_with('.') {
                    continue;
                }
                if open_path.as_deref() == Some(&*entry.path().to_string_lossy()) {
                    continue;
                }
                let modified = meta
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|age| age.as_secs())
                    .unwrap_or(0);
                files.push(json!({
                    "name": entry.file_name().to_string_lossy(),
                    "path": entry.path().to_string_lossy(),
                    "size": meta.len(),
                    "modified_unix": modified,
                }));
            }
        }
    }
    files.sort_by_key(|file| std::cmp::Reverse(file["modified_unix"].as_u64().unwrap_or(0)));
    let hint = if files.is_empty() {
        Some(match dir.as_deref() {
            Some(dir) if std::fs::read_dir(dir).is_err() => permission_denied(dir),
            _ => IMPORT_HINT.to_string(),
        })
    } else {
        None
    };
    Ok(json!({ "open": open, "dir": dir, "files": files, "hint": hint }).to_string())
}

const IMPORT_HINT: &str =
    "Nothing available yet. Open a binary in ELFTrace (Files > Open) and it becomes the current file. \
     Files in the MCP home folder shown by `dir` are listed too; everything outside that folder is \
     denied, so set it in the MCP server settings if it is empty.";

fn tool_binary_facts(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let facts = crate::scanner::build_binary_facts(ctx);
    serde_json::to_string(&facts).map_err(|e| e.to_string())
}

fn tool_resolve_jni(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let offset = address_arg(args, "offset")?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let is_64 = ctx.get_info().map(|info| info.is_64).unwrap_or(true);
    let width = if is_64 { 8 } else { 4 };
    Ok(json!({
        "offset": hex(offset),
        "index": offset / width,
        "method": crate::jni_resolver::resolve_jni_offset(offset, is_64),
    })
    .to_string())
}

/// Read `len` bytes at a virtual address from the in-memory image.
fn read_vaddr(ctx: &ElfContext, address: u64, len: usize) -> Option<Vec<u8>> {
    let offset = ctx.vaddr_to_offset(address)? as usize;
    let end = offset.checked_add(len)?;
    ctx.raw.get(offset..end).map(|bytes| bytes.to_vec())
}

fn bytes_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn tool_resolve_import(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    // ARM32 callers pass the Thumb bit in the address; nothing else uses bit 0.
    let is_thumb_machine = ctx
        .get_info()
        .map(|info| info.e_machine == 40)
        .unwrap_or(false);
    let address = if is_thumb_machine {
        address & !1
    } else {
        address
    };

    // A PLT stub is the most useful answer for a `bl` target: it names the
    // library function without the caller having to follow the GOT.
    if let Some(name) = ctx.stub_import(address) {
        return Ok(json!({
            "address": hex(address),
            "kind": "plt_stub",
            "symbol": name,
        })
        .to_string());
    }
    if let Some((name, stub)) = ctx.got_import(address) {
        return Ok(json!({
            "address": hex(address),
            "kind": "got_slot",
            "symbol": name,
            "plt_stub": stub.map(hex),
        })
        .to_string());
    }

    let is_64 = ctx.get_info().map(|info| info.is_64).unwrap_or(true);
    let width = if is_64 { 8 } else { 4 };
    let pointed = read_vaddr(ctx, address, width).and_then(|bytes| {
        let mut buf = [0u8; 8];
        buf[..width].copy_from_slice(&bytes);
        let target = u64::from_le_bytes(buf);
        (target != 0).then_some((target, if is_64 { target } else { target & !1 }))
    });
    if let Some((slot_target, normalized)) = pointed {
        // A resolved GOT slot points at the import; an unresolved one points
        // back into the PLT resolver.
        if let Some(name) = ctx.stub_import(normalized) {
            return Ok(json!({
                "address": hex(address),
                "kind": "pointer_to_plt_stub",
                "symbol": name,
                "target": hex(slot_target),
            })
            .to_string());
        }
        if let Some(sym) = ctx.syms_map.get(&normalized) {
            return Ok(json!({
                "address": hex(address),
                "kind": "pointer",
                "symbol": &sym.sym,
                "target": hex(slot_target),
            })
            .to_string());
        }
        if let Some((name, _)) = ctx.got_import(normalized) {
            return Ok(json!({
                "address": hex(address),
                "kind": "pointer_to_got_slot",
                "symbol": name,
                "target": hex(slot_target),
            })
            .to_string());
        }
        return Ok(json!({
            "address": hex(address),
            "kind": "pointer",
            "symbol": Value::Null,
            "target": hex(slot_target),
            "hint": "The slot points outside every known import; it may be unresolved or rewritten at load time.",
        })
        .to_string());
    }

    if let Some(sym) = ctx.syms_map.get(&address) {
        return Ok(json!({
            "address": hex(address),
            "kind": "symbol",
            "symbol": sym.sym,
            "hint": "Not an import: this address carries its own symbol.",
        })
        .to_string());
    }

    Ok(json!({
        "address": hex(address),
        "kind": "unknown",
        "symbol": Value::Null,
        "hint": "No relocation, stub or symbol covers this address. Check it with read_bytes or xrefs.",
    })
    .to_string())
}

fn tool_function_info(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;

    let range = crate::decompiler::find_function_range(ctx, address);
    let fde = crate::discovery::fde_bounds_for(ctx, address);
    let exact = ctx.syms_map.get(&range.start);

    // Say where the size came from, so a caller knows how much to trust it:
    // a declared symbol size and an FDE length are facts, a scan is a guess.
    let source = if exact.is_some_and(|sym| sym.size > 0) {
        "symbol"
    } else if fde.is_some_and(|(start, _)| start == range.start) {
        "eh_frame"
    } else {
        "scan"
    };

    Ok(json!({
        "address": hex(address),
        "name": range.name,
        "start": hex(range.start),
        "end": hex(range.start.saturating_add(range.size)),
        "size": range.size,
        "thumb": range.thumb,
        "source": source,
        "eh_frame": fde.map(|(start, size)| json!({
            "start": hex(start),
            "size": size,
        })),
    })
    .to_string())
}

fn tool_find_pattern(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let pattern = optional_string(args, "pattern").ok_or_else(|| {
        "find_pattern needs a 'pattern' argument, e.g. 'ff 03 01 d1 ?? ?? ?? ??'".to_string()
    })?;
    let parsed = pattern::parse(&pattern)?;
    let section = optional_string(args, "section").unwrap_or_else(|| ".text".to_string());
    let max = optional_usize(args, "max", 16)?.clamp(1, 128);
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;

    let info = ctx.get_info().map_err(|e| e.to_string())?;
    let Some(sec) = info.sections.iter().find(|s| {
        s.name.eq_ignore_ascii_case(&section) || s.name == section.trim_start_matches('.')
    }) else {
        return Err(format!(
            "no section named '{section}'; elf_info lists the names with their sizes"
        ));
    };
    if sec.sh_type.starts_with("Uninitialized") {
        return Err(format!("'{}' has no bytes in the file (NOBITS)", sec.name));
    }

    let offset = usize::try_from(sec.offset).unwrap_or(usize::MAX);
    let end = offset
        .saturating_add(usize::try_from(sec.size).unwrap_or(usize::MAX))
        .min(ctx.raw.len());
    let data = ctx.raw.get(offset..end).unwrap_or(&[]);

    let (hits, truncated) = pattern::find(data, &parsed, max)?;
    let matches: Vec<Value> = hits
        .iter()
        .map(|&hit| {
            json!({
                "address": hex(sec.vaddr.wrapping_add(hit as u64)),
                "section_offset": hex(hit as u64),
            })
        })
        .collect();

    Ok(json!({
        "pattern": pattern,
        "section": sec.name,
        "scanned_bytes": data.len(),
        "count": matches.len(),
        "truncated": truncated,
        "matches": matches,
    })
    .to_string())
}

/// The session's patches of one file, the newest first.
fn patch_rows(ctx: &ElfContext) -> Vec<Value> {
    let mut patches = Vec::new();
    // Undo is LIFO, so the most recent patch is the one `undo` reverts next.
    // `original`/`patched` come from the entry itself, so each row keeps its
    // own timeline even when a later patch overwrote the same address.
    for (index, entry) in ctx.undo_entries().iter().rev().enumerate() {
        patches.push(json!({
            "patch": index + 1,
            "address": hex(entry.address),
            "original": bytes_hex(&entry.original),
            "patched": bytes_hex(&entry.patched),
            "length": entry.original.len(),
        }));
    }
    patches
}

fn tool_list_patches(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx = host.context(&path)?;
    let patches = patch_rows(&ctx);
    let total = patches.len();
    let hint = if total == 0 {
        Some("Nothing patched this session; save would write the file unchanged.")
    } else {
        None
    };
    Ok(json!({
        "count": total,
        "undo_depth": total,
        "patches": patches,
        "hint": hint,
    })
    .to_string())
}

fn tool_rename_function(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let name = string_arg(args, "name")?.trim().to_string();
    if name.is_empty() || name.len() > 1024 || name.chars().any(char::is_control) {
        return Err(
            "'name' must be 1 to 1024 characters without line breaks or control characters"
                .to_string(),
        );
    }
    let mut ctx_guard = host.context_mut(&path)?;
    let ctx = &mut *ctx_guard;
    let address = ctx.rename_function(address, &name);
    Ok(json!({"address": hex(address), "name": name}).to_string())
}

fn tool_rename_variable(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let variable = string_arg(args, "variable")?;
    let name = string_arg(args, "name")?;
    let ty = optional_string(args, "type");
    let mut ctx_guard = host.context_mut(&path)?;
    let ctx = &mut *ctx_guard;
    let start = ctx.set_variable(address, &variable, &name, ty.as_deref())?;
    let variables: Vec<Value> = ctx
        .variables
        .get(&start)
        .into_iter()
        .flatten()
        .map(|(original, v)| json!({"variable": original, "name": v.name, "type": v.ty}))
        .collect();
    let set = ctx
        .variables
        .get(&start)
        .and_then(|of| of.get(variable.trim()));
    Ok(json!({
        "function": hex(start),
        "variable": variable.trim(),
        "name": set.map(|v| v.name.as_str()).unwrap_or(variable.trim()),
        "type": set.and_then(|v| v.ty.as_deref()),
        "variables": variables,
    })
    .to_string())
}

fn tool_assemble(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let instruction = string_arg(args, "instruction")?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let plan = crate::patcher::plan_patch(ctx, address, &instruction)?;
    let rendered: Vec<String> = plan.bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(json!({
        "address": hex(plan.address),
        "length": plan.bytes.len(),
        "bytes": rendered.join(" "),
        "text": plan.text,
        "replaces": plan.replaces,
        "padding": plan.padding,
        "predictable": !ctx.raw.is_empty(),
    })
    .to_string())
}

fn tool_patch(host: &Host, args: &Value) -> Result<String, String> {
    use crate::patcher::QuickPatchType;

    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let kind = optional_string(args, "kind");
    let bytes = optional_string(args, "bytes");
    let mut ctx_guard = host.context_mut(&path)?;
    let ctx = &mut *ctx_guard;

    let instruction = optional_string(args, "instruction");
    let result = match (kind, bytes, instruction) {
        (None, None, Some(text)) => crate::patcher::assemble_and_patch(ctx, address, &text),
        (Some(kind), None, None) => {
            let kind = kind.to_ascii_lowercase();
            let patch_type = match kind.as_str() {
                "nop" => QuickPatchType::Nop,
                "true" => QuickPatchType::ReturnTrue,
                "false" => QuickPatchType::ReturnFalse,
                "void" => QuickPatchType::ReturnVoid,
                "always" | "never" | "invert" | "skip" | "skip_true" | "skip_false" => {
                    let ideas = crate::patcher::patch_ideas(ctx, address);
                    let Some(idea) = ideas.iter().find(|idea| idea.kind == kind) else {
                        let fit: Vec<&str> = ideas.iter().map(|idea| idea.kind).collect();
                        return Err(format!(
                            "'{kind}' does not suit the instruction at {}; {}",
                            hex(address),
                            if fit.is_empty() {
                                "it is neither a conditional branch nor a call".to_string()
                            } else {
                                format!("possible here: {}", fit.join(", "))
                            }
                        ));
                    };
                    let mut result =
                        crate::patcher::assemble_and_patch(ctx, address, &idea.instruction);
                    result.patch_type = kind.clone();
                    return patch_reply(ctx, result);
                }
                other => return Err(format!("unknown patch kind: {other}")),
            };
            let is_thumb = crate::patcher::is_thumb_at(ctx, address);
            crate::patcher::apply_quick_patch(ctx, address, patch_type, is_thumb)
        }
        (None, Some(bytes), None) => {
            let e_machine = ctx.get_info().map(|info| info.e_machine).unwrap_or(183);
            // Bit 0 of a Thumb code address is the mode, not a byte offset.
            let address = if ctx.is_executable_address(address) {
                ctx.code_address(address)
            } else {
                address
            };
            let thumb = crate::patcher::is_thumb_at(ctx, address);
            let patch = crate::patcher::assemble_text(e_machine, thumb, &bytes, address)?;
            let offset = ctx
                .vaddr_to_offset(address)
                .ok_or_else(|| format!("{} is not mapped in any program segment", hex(address)))?;
            let offset = usize::try_from(offset).map_err(|_| "file offset is too large")?;
            let Some(end) = offset
                .checked_add(patch.len())
                .filter(|end| *end <= ctx.raw.len())
            else {
                return Err("patch runs past the end of the file".to_string());
            };
            let original = ctx.raw[offset..end].to_vec();
            // `patch_bytes` records the undo entry itself.
            ctx.patch_bytes(address, &patch)?;
            crate::patcher::PatchResult {
                address,
                original_bytes: original,
                patched_bytes: patch,
                patch_type: "bytes".to_string(),
                success: true,
                error: None,
            }
        }
        _ => return Err("give exactly one of kind, instruction or bytes".to_string()),
    };
    patch_reply(ctx, result)
}

fn patch_reply(ctx: &ElfContext, result: crate::patcher::PatchResult) -> Result<String, String> {
    if !result.success {
        return Err(result.error.unwrap_or_else(|| "patch failed".to_string()));
    }
    let original: Vec<String> = result
        .original_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let patched: Vec<String> = result
        .patched_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(json!({
        "address": hex(result.address),
        "kind": result.patch_type,
        "original": original.join(" "),
        "patched": patched.join(" "),
        "undo_entries": ctx.undo_len(),
        "warning": crate::relocs::effect_on_patch(
            &ctx.raw,
            result.address,
            result.patched_bytes.len(),
        ),
    })
    .to_string())
}

fn tool_undo(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let count = optional_usize(args, "count", 1)?.clamp(1, 256);
    let mut ctx_guard = host.context_mut(&path)?;
    let ctx = &mut *ctx_guard;
    let mut restored = Vec::new();
    for _ in 0..count {
        match ctx.undo_last() {
            Some(address) => restored.push(hex(address)),
            None => break,
        }
    }
    Ok(json!({
        "restored": restored,
        "remaining": ctx.undo_len(),
    })
    .to_string())
}

fn tool_save(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let output = optional_string(args, "output").unwrap_or_default();
    save_output(&path, &ctx.raw, &output)
}

/// Write `bytes` (the patched image of the file at `path`) to a new file. Shared
/// by `save` and `hbc_save` so both follow the same rule: inside the app the
/// file lands in the MCP home folder and a full path is honored only there; a
/// desktop build with no home folder writes the path as given. Neither can
/// overwrite the input.
fn save_output(path: &str, bytes: &[u8], output: &str) -> Result<String, String> {
    let output = output.trim();
    let input_name = std::path::Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned());

    if is_absolute_output(output) {
        let target = resolve_path(output, "output")?;
        let same = match (std::fs::canonicalize(path), std::fs::canonicalize(&target)) {
            (Ok(a), Ok(b)) => a == b,
            _ => path == target,
        };
        if same {
            return Err(
                "refusing to overwrite the input file; choose another output path".to_string(),
            );
        }
        write_file(std::path::Path::new(&target), bytes)?;
        return Ok(json!({"output": target, "bytes": bytes.len()}).to_string());
    }

    let name = if output.is_empty() {
        default_output_name(&open_file_name(path).unwrap_or_else(|| path.to_string()))
    } else {
        export_name(output)?
    };
    if input_name.as_deref() == Some(name.as_str()) {
        return Err(format!(
            "refusing to overwrite the input file; pass a different name than '{name}'"
        ));
    }
    let saved = write_output(Some(path), &name, &name, bytes)?;
    let where_saved = std::path::Path::new(&saved)
        .parent()
        .map(|dir| dir.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(json!({
        "output": saved,
        "name": name,
        "bytes": bytes.len(),
        "where": where_saved,
    })
    .to_string())
}

/// The function or string id a Hermes tool works on: an integer, or the same
/// number as a string (agents tend to copy ids out of JSON either way).
fn hbc_id_arg(args: &Value) -> Result<u32, String> {
    let value = args
        .get("id")
        .ok_or_else(|| "missing required argument 'id' (integer)".to_string())?;
    let id = match value {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
    .ok_or_else(|| format!("'id' must be a non-negative integer, got {value}"))?;
    u32::try_from(id).map_err(|_| format!("'id' {id} does not fit in 32 bits"))
}

/// Display name of one function, read before a patch takes the mutable borrow.
fn hbc_function_name(bundle: &HermesBundle, id: u32) -> String {
    bundle
        .functions(id as usize, 1, "")
        .items
        .first()
        .map(|function| function.name.clone())
        .unwrap_or_else(|| format!("func_{id}"))
}

fn tool_hbc_info(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let summary = host.bundle(&path)?.summary();
    Ok(json!({
        "path": path,
        "kind": "hermes",
        "name": summary.file,
        "version": summary.version,
        "function_count": summary.function_count,
        "string_count": summary.string_count,
        "size_bytes": summary.size_bytes,
        "opened_bytes": summary.opened_bytes,
        "patches": summary.patches,
        "source_hash": summary.source_hash,
    })
    .to_string())
}

fn hbc_page_args(args: &Value) -> Result<(usize, usize, String), String> {
    let offset = optional_usize(args, "offset", 0)?;
    let limit = optional_usize(args, "limit", 200)?.clamp(1, 5000);
    let filter = optional_string(args, "filter").unwrap_or_default();
    Ok((offset, limit, filter))
}

fn tool_hbc_functions(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (offset, limit, filter) = hbc_page_args(args)?;
    let page = host.bundle(&path)?.functions(offset, limit, &filter);
    Ok(json!({
        "total": page.total,
        "offset": offset,
        "returned": page.items.len(),
        "functions": page.items,
    })
    .to_string())
}

fn tool_hbc_strings(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (offset, limit, filter) = hbc_page_args(args)?;
    let page = host.bundle(&path)?.strings(offset, limit, &filter);
    Ok(json!({
        "total": page.total,
        "offset": offset,
        "returned": page.items.len(),
        "strings": page.items,
    })
    .to_string())
}

/// Line paging for the tools whose output is one long text (`decompile`,
/// `hbc_decompile`, `hbc_disasm`). `None` means the client asked for no page.
/// A reply that would come near [`MAX_RESULT_CHARS`] is paged anyway, so it
/// stays valid JSON with a `next_line_offset` instead of being cut.
const DEFAULT_PAGE_LINES: usize = 2_000;
const MAX_PAGE_LINES: usize = 200_000;
const AUTO_PAGE_LINES: usize = 20_000;

fn page_request(args: &Value) -> Result<Option<(usize, usize)>, String> {
    if args.get("line_offset").is_none() && args.get("line_limit").is_none() {
        return Ok(None);
    }
    let offset = optional_usize(args, "line_offset", 0)?;
    let limit = optional_usize(args, "line_limit", DEFAULT_PAGE_LINES)?.clamp(1, MAX_PAGE_LINES);
    Ok(Some((offset, limit)))
}

/// The page to serve: the client's, or an automatic first page when the whole
/// text (`size` bytes) would not fit in one reply.
fn effective_page(requested: Option<(usize, usize)>, size: usize) -> Option<(usize, usize, bool)> {
    match requested {
        Some((offset, limit)) => Some((offset, limit, false)),
        None if size > MAX_RESULT_CHARS / 2 => Some((0, AUTO_PAGE_LINES, true)),
        None => None,
    }
}

/// Lines `[offset, offset+limit)` of `text`, and the page description.
fn page_lines(text: &str, offset: usize, limit: usize, auto: bool) -> (String, Value) {
    let total = text.lines().count();
    let start = offset.min(total);
    let end = start.saturating_add(limit).min(total);
    let body: Vec<&str> = text.lines().skip(start).take(end - start).collect();
    let mut page = json!({
        "line_offset": start,
        "returned_lines": end - start,
        "total_lines": total,
        "next_line_offset": if end < total { json!(end) } else { Value::Null },
    });
    if auto {
        page["note"] = json!("the whole text is too large for one reply; pass line_offset = next_line_offset for the rest");
    }
    (body.join("\n"), page)
}

fn tool_hbc_disasm(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let id = hbc_id_arg(args)?;
    let with_hasm = optional_bool(args, "hasm", false);
    let requested = page_request(args)?;
    let disassembly = host.bundle(&path)?.disasm(id)?;
    let size = disassembly.rows.len() * 64 + if with_hasm { disassembly.hasm.len() } else { 0 };
    let Some((offset, limit, auto)) = effective_page(requested, size) else {
        let mut out = json!({
            "id": disassembly.id,
            "name": disassembly.name,
            "base_offset": disassembly.base_offset,
            "rows": disassembly.rows,
        });
        if with_hasm {
            out["hasm"] = json!(disassembly.hasm);
        }
        return Ok(out.to_string());
    };
    // Rows and HASM lines are paged with the same offset/limit; the page says
    // how many of each there are.
    let total_rows = disassembly.rows.len();
    let start = offset.min(total_rows);
    let end = start.saturating_add(limit).min(total_rows);
    let mut out = json!({
        "id": disassembly.id,
        "name": disassembly.name,
        "base_offset": disassembly.base_offset,
        "rows": disassembly.rows[start..end],
    });
    let mut next_offset = (end < total_rows).then_some(end);
    let mut page =
        json!({"line_offset": offset, "total_rows": total_rows, "returned_rows": end - start});
    if with_hasm {
        let (hasm, hasm_page) = page_lines(&disassembly.hasm, offset, limit, false);
        if let Some(next) = hasm_page["next_line_offset"].as_u64() {
            next_offset = Some(next as usize);
        }
        page["total_hasm_lines"] = hasm_page["total_lines"].clone();
        page["returned_hasm_lines"] = hasm_page["returned_lines"].clone();
        out["hasm"] = json!(hasm);
    }
    page["next_line_offset"] = match next_offset {
        Some(next) => json!(next),
        None => Value::Null,
    };
    if auto {
        page["note"] = json!("the whole function is too large for one reply; pass line_offset = next_line_offset for the rest");
    }
    out["page"] = page;
    Ok(out.to_string())
}

fn tool_hbc_decompile(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let id = hbc_id_arg(args)?;
    let bundle_guard = host.bundle(&path)?;
    let bundle = &*bundle_guard;
    let name = hbc_function_name(bundle, id);
    let result = bundle.decompile_or_disasm(id)?;
    let mut out = json!({"id": id, "name": name, "decompiled": result.decompiled});
    if let Some(note) = &result.note {
        out["note"] = json!(note);
    }
    match effective_page(page_request(args)?, result.code.len()) {
        None => out["code"] = json!(result.code),
        Some((offset, limit, auto)) => {
            let (code, page) = page_lines(&result.code, offset, limit, auto);
            out["code"] = json!(code);
            out["page"] = page;
        }
    }
    Ok(out.to_string())
}

fn tool_hbc_string_xrefs(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let id = hbc_id_arg(args)?;
    let bundle_guard = host.bundle(&path)?;
    let bundle = &*bundle_guard;
    let page = bundle.strings(id as usize, 1, "");
    let value = page
        .items
        .first()
        .map(|string| string.value.clone())
        .ok_or_else(|| format!("no string {id} in this bundle"))?;
    let xrefs = bundle.string_xrefs(id)?;
    Ok(json!({
        "id": id,
        "value": value,
        "total": xrefs.len(),
        "xrefs": xrefs,
    })
    .to_string())
}

fn tool_hbc_function_calls(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let id = hbc_id_arg(args)?;
    let calls = host.bundle(&path)?.function_calls(id)?;
    Ok(json!(calls).to_string())
}

fn tool_hbc_patch_function(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let id = hbc_id_arg(args)?;
    let hasm = string_arg(args, "hasm")?;
    // One bundle guard for the lookup and the mutation, so close_file or
    // another patch cannot swap the session between the two steps.
    let mut guard = host.bundle_mut(&path)?;
    let name = hbc_function_name(&guard, id);
    let report = guard.patch_function(id, &hasm)?;
    Ok(json!({
        "id": id,
        "name": name,
        "patches": report.patches,
        "size_bytes": report.size_bytes,
        "opened_bytes": report.opened_bytes,
    })
    .to_string())
}

fn tool_hbc_patch_string(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let id = hbc_id_arg(args)?;
    let text = string_arg(args, "text")?;
    if optional_bool(args, "dry_run", false) {
        let preview = host.bundle(&path)?.preview_string(id, &text)?;
        return serde_json::to_string(&preview).map_err(|e| format!("cannot encode this: {e}"));
    }
    let mut guard = host.bundle_mut(&path)?;
    let from = guard
        .strings(id as usize, 1, "")
        .items
        .first()
        .map(|string| string.value.clone())
        .ok_or_else(|| format!("no string {id} in this bundle"))?;
    let report = guard.patch_string(id, &text)?;
    Ok(json!({
        "id": id,
        "from": from,
        "to": text,
        "patches": report.patches,
        "size_bytes": report.size_bytes,
        "opened_bytes": report.opened_bytes,
    })
    .to_string())
}

fn tool_hbc_save(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let output = optional_string(args, "output").unwrap_or_default();
    let (bytes, patches) = {
        let bundle_guard = host.bundle(&path)?;
        (
            bundle_guard.export().to_vec(),
            bundle_guard.summary().patches,
        )
    };
    let mut saved: Value = serde_json::from_str(&save_output(&path, &bytes, &output)?)
        .map_err(|e| format!("internal: save result is not JSON: {e}"))?;
    saved["patches"] = json!(patches);
    Ok(saved.to_string())
}

/// Run one function in the emulator. This is the only tool that executes the
/// image, so the parsed bytes are handed over read-only and every limit comes
/// from the caller (or the emulator's own caps).
/// The inputs of a run, as `emulate_function` and the app's form name them.
pub(crate) fn emulation_options(args: &Value) -> Result<EmulationOptions, String> {
    let register_args = u64_list(args, "args")?;
    let output_from = match args.get("output_from") {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => {
            let address = match map.get("address") {
                Some(value) => u64_value(value, "output_from.address")?,
                None => return Err("output_from needs an 'address'".to_string()),
            };
            let len = match map.get("len") {
                Some(value) => u64_value(value, "output_from.len")? as usize,
                None => return Err("output_from needs a 'len'".to_string()),
            };
            if len == 0 {
                return Err("output_from.len must be at least 1".to_string());
            }
            Some((address, len))
        }
        Some(_) => {
            return Err(
                "output_from is {\"address\": \"0x1234\", \"len\": 64}, not a bare value"
                    .to_string(),
            )
        }
    };
    let output_len = match optional_usize(args, "output_len", 0)? {
        0 => None,
        len => Some(len),
    };
    if output_from.is_some() && output_len.is_some() {
        return Err(
            "give 'output_len' (reads the input buffer) or 'output_from' (reads any address), not both"
                .to_string(),
        );
    }
    let string_args = match args.get("string_args") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut list = Vec::with_capacity(items.len());
            for item in items {
                let index = match item.get("index") {
                    Some(value) => u64_value(value, "string_args.index")? as usize,
                    None => return Err("each string_args entry needs an 'index'".to_string()),
                };
                let value = match item.get("value").and_then(Value::as_str) {
                    Some(value) => value.to_string(),
                    None => return Err("each string_args entry needs a 'value' string".to_string()),
                };
                list.push((index, value));
            }
            list
        }
        Some(_) => return Err("string_args is [{\"index\": 1, \"value\": \"text\"}]".to_string()),
    };
    let object_args = match args.get("object_args") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut list = Vec::with_capacity(items.len());
            for item in items {
                let index = match item.get("index") {
                    Some(value) => u64_value(value, "object_args.index")? as usize,
                    None => return Err("each object_args entry needs an 'index'".to_string()),
                };
                let class = match item.get("class").and_then(Value::as_str) {
                    Some(value) if !value.trim().is_empty() => value.to_string(),
                    _ => return Err("each object_args entry needs a 'class' name".to_string()),
                };
                list.push((index, class));
            }
            list
        }
        Some(_) => {
            return Err(
                "object_args is [{\"index\": 1, \"class\": \"android/content/Context\"}]"
                    .to_string(),
            )
        }
    };
    let java_env = match args.get("java_env") {
        None | Some(Value::Null) => None,
        Some(Value::Object(object)) => {
            let package_name = object
                .get("package_name")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .ok_or("java_env needs a 'package_name' read from the APK's manifest")?;
            let code_path = object
                .get("code_path")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .ok_or("java_env needs a 'code_path' (where the base APK sits on the device)")?;
            Some(JavaEnv {
                package_name: package_name.to_string(),
                code_path: code_path.to_string(),
            })
        }
        Some(_) => {
            return Err(
                "java_env is {\"package_name\": \"com.example.app\", \"code_path\": \"/data/app/.../base.apk\"}"
                    .to_string(),
            )
        }
    };
    let stub_returns = match args.get("stub_returns") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Object(map)) => {
            let mut list = Vec::with_capacity(map.len());
            for (name, value) in map {
                let name = name.trim();
                if name.is_empty() {
                    return Err("stub_returns names cannot be empty".to_string());
                }
                let spec = match value {
                    // A negative number is its two's complement: -1 is how
                    // most imports fail.
                    Value::Number(number) => number
                        .as_u64()
                        .or_else(|| number.as_i64().map(|value| value as u64))
                        .map(emulator::StubReturn::Value)
                        .ok_or_else(|| {
                            format!("stub_returns.{name} must be an integer or a string")
                        })?,
                    Value::String(text) => emulator::StubReturn::String(text.clone()),
                    _ => {
                        return Err(format!(
                            "stub_returns.{name} must be an integer (return value) or a string (C string pointer)"
                        ))
                    }
                };
                list.push((name.to_string(), spec));
            }
            list
        }
        Some(_) => {
            return Err(
                "stub_returns is an object like {\"fgets\": 0, \"getenv\": \"value\"}".to_string(),
            )
        }
    };
    Ok(EmulationOptions {
        args: register_args,
        string_args,
        object_args,
        java_env,
        stack_string: optional_string(args, "stack_string"),
        input_buffer: optional_bytes(args, "input_bytes")?,
        output_len,
        output_from,
        max_instructions: optional_u64(
            args,
            "max_instructions",
            emulator::DEFAULT_MAX_INSTRUCTIONS,
        )?,
        timeout_ms: optional_u64(args, "timeout_ms", emulator::DEFAULT_TIMEOUT_MS)?,
        capture_writes: optional_bool(args, "capture_writes", true),
        construct_this: optional_bool(args, "construct_this", false),
        synthetic_this: optional_bool(args, "synthetic_this", false),
        stop_at: match args.get("stop_at") {
            None | Some(Value::Null) => None,
            _ => Some(address_arg(args, "stop_at")?),
        },
        jni: optional_string(args, "jni").filter(|s| !s.trim().is_empty()),
        registered_natives: Vec::new(),
        instruction_trace: match optional_usize(args, "instruction_trace", 0)? {
            steps if steps > emulator::MAX_INSTRUCTION_TRACE => {
                return Err(format!(
                    "instruction_trace must be at most {}",
                    emulator::MAX_INSTRUCTION_TRACE
                ))
            }
            steps => steps,
        },
        memory_diff: optional_bool(args, "memory_diff", false),
        setup: match args.get("setup") {
            None | Some(Value::Null) => None,
            Some(Value::Object(map)) => Some(emulator::SetupCall {
                address: match map.get("address") {
                    Some(value) => u64_value(value, "setup.address")?,
                    None => return Err("setup needs an 'address'".to_string()),
                },
                args: match map.get("args") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(value) => u64_values(value, "setup.args")?,
                },
            }),
            Some(value) => Some(emulator::SetupCall {
                address: u64_value(value, "setup")?,
                args: Vec::new(),
            }),
        },
        stub_returns,
        stub_log: optional_bool(args, "stub_log", false),
    })
}

fn tool_emulate_function(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let symbol = optional_string(args, "symbol").filter(|s| !s.trim().is_empty());
    let address = match args.get("address") {
        None | Some(Value::Null) => None,
        _ => Some(address_arg(args, "address")?),
    };
    if address.is_none() && symbol.is_none() {
        return Err(
            "give 'address' (e.g. 0x1a2b) or 'symbol' (a function name); use list_symbols to find one"
                .to_string(),
        );
    }
    let options = emulation_options(args)?;
    // Same home-folder rule as every other write path: a bare name lands in
    // the home folder, a full path must already lie inside it.
    let output_out = match optional_string(args, "output_out")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let target = resolve_path(&raw, "output_out")?;
            if same_file(&path, &target) {
                return Err(
                    "refusing to overwrite the input file; choose another output_out path"
                        .to_string(),
                );
            }
            Some(target)
        }
        None => None,
    };
    if output_out.is_some() && options.output_from.is_none() && options.output_len.is_none() {
        return Err(
            "output_out writes what a run reads back, so give 'output_from' or 'output_len' too"
                .to_string(),
        );
    }
    let ctx_guard = host.context(&path)?;

    let ctx = &*ctx_guard;
    let address = match (address, &symbol) {
        (Some(address), _) => address,
        (None, Some(name)) => ctx.find_symbol(name).map(|sym| sym.value).ok_or_else(|| {
            format!("no symbol named '{name}' in {path}; use list_symbols or an address")
        })?,
        (None, None) => unreachable!("checked above"),
    };
    reject_undefined_import(ctx, address)?;

    let run = emulator::emulate_in(ctx, address, &options)?;
    let mut warnings: Vec<String> = Vec::new();
    if run.stop_reason == "instruction_limit" {
        warnings.push(format!(
            "stopped at the instruction budget ({}); the result is partial, raise max_instructions if the function is longer",
            options.max_instructions
        ));
    }
    if let Some(fault) = &run.fault {
        warnings.push(format!(
            "the function {} unmapped memory at {:#x}; the image would need a mapped buffer there to continue",
            fault.access, fault.address
        ));
    }
    if let Some(hint) =
        run.null_argument_hint(!options.args.is_empty() || options.stack_string.is_some())
    {
        warnings.push(hint);
    }
    if run.skipped_relocations > 0 {
        warnings.push(format!(
            "{} left unresolved (unsupported type or outside the image); calls through them may fault",
            crate::plural(
                run.skipped_relocations,
                "dynamic relocation",
                "dynamic relocations"
            )
        ));
    }
    if let Some(note) = &run.construct_note {
        warnings.push(note.clone());
    }
    if let Some(note) = &run.setup_note {
        warnings.push(note.clone());
    }
    if let Some(note) = &run.lock_note {
        warnings.push(note.clone());
    }
    for note in &run.stub_notes {
        warnings.push(note.clone());
    }
    if run.imports_called.is_empty() && run.stub_imports > 0 {
        warnings.push(format!(
            "{} prepared but none were called",
            crate::plural(run.stub_imports as u64, "import stub", "import stubs")
        ));
    }

    let mut output_hex = run
        .output
        .as_ref()
        .map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let mut output_text = run.output.as_ref().map(|bytes| {
        String::from_utf8_lossy(bytes)
            .trim_end_matches('\0')
            .to_string()
    });
    let mut file_note = json!({});
    if let Some(target) = &output_out {
        let bytes = run.output.as_deref().ok_or_else(|| {
            format!(
                "nothing was read back from {}, so {target} was not written; that address is not mapped after the run — use an address 'writes' reports, or a mapped image offset",
                run.output_address.map(hex).unwrap_or_else(|| "the requested address".to_string())
            )
        })?;
        write_file(std::path::Path::new(target), bytes)?;
        let sha256 = crate::signing::sha256_hex(bytes);
        file_note = json!({
            "output_file": target,
            "output_bytes": bytes.len(),
            "output_sha256": sha256,
        });
        output_hex = None;
        output_text = None;
    }

    let mut reply = json!({
        "path": ctx.path,
        "function": hex(run.function),
        "symbol": symbol,
        "returned": run.returned,
        "stop_reason": run.stop_reason,
        "return_value": run.return_value,
        "return_value_hex": hex(run.return_value),
        "return_string": run.return_string,
        "return_jstring": run.return_jstring,
        "arg_registers": run.arg_registers.iter().map(|v| hex(*v)).collect::<Vec<_>>(),
        "stack_pointer": hex(run.stack_pointer),
        "imports_called": run
            .imports_called
            .iter()
            .map(|(name, calls)| json!({"name": name, "calls": calls}))
            .collect::<Vec<_>>(),
        "stub_log": run
            .stub_log
            .iter()
            .map(|call| json!({
                "name": call.name,
                "args": call.args.iter().map(|arg| hex(*arg)).collect::<Vec<_>>(),
                "return_value": call.return_value.map(hex),
                "handled": call.handled,
                "return_string": call.return_string,
            }))
            .collect::<Vec<_>>(),
        "syscalls": run
            .syscalls
            .iter()
            .map(|(name, calls)| json!({"name": name, "calls": calls}))
            .collect::<Vec<_>>(),
        "writes": run
            .writes
            .iter()
            .map(|(addr, end)| json!({"address": hex(*addr), "size": end - addr}))
            .collect::<Vec<_>>(),
        "write_bytes": run.write_bytes,
        "trace": run
            .trace
            .iter()
            .map(|step| json!({
                "address": hex(step.address),
                "symbol": step.symbol,
                "kind": step.kind,
                "count": step.count,
            }))
            .collect::<Vec<_>>(),
        "trace_dropped": run.trace_dropped,
        "strings": run.strings,
        "buffer_address": run.buffer_address.map(hex),
        "output_address": run.output_address.map(hex),
        "output": output_hex,
        "output_text": output_text,
        "output_len": run.output.as_ref().map(Vec::len),
        "fault": run.fault.as_ref().map(|f| json!({"access": f.access, "address": hex(f.address)})),
        "skipped_relocations": run.skipped_relocations,
        "stub_imports": run.stub_imports,
        "constructed": run.constructed.map(hex),
        "setup_note": run.setup_note,
        "jni": run.jni.as_ref().map(|jni| {
            json!({
                "table": jni.table,
                "live_vm": jni.live_vm,
                "served": jni
                    .served
                    .iter()
                    .map(|(name, calls)| json!({"name": name, "calls": calls}))
                    .collect::<Vec<_>>(),
                "refused": jni.refused,
            })
        }),
        "warnings": warnings,
        "summary": run.summary(),
    });
    if let Some(trace) = &run.instructions {
        reply["instructions"] = json!({
            "executed": trace.executed,
            "steps": trace.steps.iter().map(|step| json!({
                "address": hex(step.address),
                "text": step.text,
                "changed": step
                    .changed
                    .iter()
                    .map(|(name, value)| format!("{name}={value:#x}"))
                    .collect::<Vec<_>>()
                    .join(" "),
            })).collect::<Vec<_>>(),
        });
    }
    if let Some(memory) = &run.memory {
        let bytes = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        reply["memory_changes"] = json!({
            "changes": memory.changes.iter().map(|change| json!({
                "region": change.region,
                "address": hex(change.address),
                "size": change.size,
                "before": bytes(&change.before),
                "after": bytes(&change.after),
            })).collect::<Vec<_>>(),
            "dropped": memory.dropped,
        });
    }
    if let (Some(map), Some(extra)) = (reply.as_object_mut(), file_note.as_object()) {
        for (key, value) in extra {
            map.insert(key.clone(), value.clone());
        }
    }
    Ok(reply.to_string())
}

/// Static path to a crash offset: function, block and the branch decisions on
/// the shortest entry-to-target path.
fn tool_path_to_offset(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let found = crate::xref::path_to_offset(ctx, address);
    if let Some(error) = &found.error {
        return Err(error.clone());
    }
    serde_json::to_string(&found).map_err(|e| format!("Failed to encode path: {}", e))
}

fn tool_read_crash(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let text = optional_string(args, "text").unwrap_or_default();
    let name = optional_string(args, "name").unwrap_or_default();
    let ctx = host.context(&path)?;
    let report = crate::crash::read(&ctx, &text, &name)?;
    serde_json::to_string(&report).map_err(|e| format!("cannot encode the report: {e}"))
}

/// The forms a library lists its relocations in, and what could not be read.
fn relocations_of(raw: &[u8]) -> Value {
    let read = object::File::parse(raw)
        .map(|obj| crate::relocs::read(&obj))
        .unwrap_or_default();
    json!({
        "formats": read.formats,
        "count": read.entries.len(),
        "problem": read.problem,
    })
}

fn tool_elf_info(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let info = ctx.get_info()?;
    let segments: Vec<Value> = info
        .segments
        .iter()
        .map(|s| {
            json!({
                "type": s.p_type,
                "flags": s.flags,
                "vaddr": hex(s.vaddr),
                "offset": hex(s.offset),
                "filesz": s.filesz,
                "memsz": s.memsz,
            })
        })
        .collect();
    let sections: Vec<Value> = info
        .sections
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "type": s.sh_type,
                "flags": s.flags,
                "vaddr": hex(s.vaddr),
                "offset": hex(s.offset),
                "size": s.size,
            })
        })
        .collect();
    Ok(json!({
        "path": ctx.path,
        "e_machine": info.e_machine,
        "arch": arch_name(info.e_machine),
        "is_64": info.is_64,
        "entry": hex(info.entry),
        "soname": info.soname,
        "interpreter": info.interpreter,
        "libraries": info.libraries,
        "relocations": relocations_of(&ctx.raw),
        "symbol_count": info.syms.len(),
        "segment_count": segments.len(),
        "segments": segments,
        "sections": sections,
    })
    .to_string())
}

fn tool_list_symbols(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let filter = optional_string(args, "filter").map(|f| f.to_lowercase());
    let limit = optional_usize(args, "limit", 200)?.min(5000);
    let offset = optional_usize(args, "offset", 0)?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let info = ctx.get_info()?;

    let mut matched = 0usize;
    let mut symbols = Vec::new();
    for sym in &info.syms {
        if let Some(needle) = &filter {
            if !symbol_matches(sym, needle) {
                continue;
            }
        }
        matched += 1;
        if matched <= offset || symbols.len() >= limit {
            continue;
        }
        symbols.push(json!({
            "name": sym.sym,
            "demangled": sym.demangled,
            "address": hex(sym.value),
            "size": sym.size,
            "thumb": sym.thumb,
            "jni_class": sym.jni_class,
            "jni_method": sym.jni_method,
            // Undefined import: its address is filled in by the dynamic
            // linker at load time, so 0x0 is a placeholder, not code.
            "defined": sym.value != 0,
        }));
    }
    Ok(json!({
        "total_matched": matched,
        "offset": offset,
        "returned": symbols.len(),
        "symbols": symbols,
    })
    .to_string())
}

fn symbol_matches(sym: &SymsDTO, needle: &str) -> bool {
    sym.sym.to_lowercase().contains(needle)
        || sym
            .demangled
            .as_ref()
            .is_some_and(|d| d.to_lowercase().contains(needle))
}

/// Mirrors the JNI disassembly path (jni_bridge.rs `handle_disasm`): the same
/// address normalization, function clamping and symbol/string resolution, so an
/// agent sees byte-identical output to the app.
fn disassemble_at(
    ctx: &ElfContext,
    address: u64,
    size: u64,
    thumb: bool,
) -> Result<CodeIns, String> {
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let vaddr = if e_machine == 40 {
        address & !1
    } else {
        address
    };
    let offset = ctx
        .vaddr_to_offset(vaddr)
        .ok_or_else(|| format!("{} is not mapped in any program segment", hex(vaddr)))?;
    let offset = usize::try_from(offset).map_err(|_| "file offset is too large")?;
    if offset >= ctx.raw.len() {
        return Err(format!("{} points past the end of the file", hex(vaddr)));
    }
    let code_slice = &ctx.raw[offset..];
    let fn_range = crate::decompiler::find_function_range(ctx, vaddr);
    let is_thumb = if e_machine == 40 {
        thumb || (address & 1) != 0 || fn_range.thumb
    } else {
        false
    };
    let max_available = (ctx.raw.len() - offset) as u64;
    let requested = if size > 0 { size } else { 256 };
    let fn_remaining = if fn_range.size > 0 {
        fn_range
            .start
            .saturating_add(fn_range.size)
            .saturating_sub(vaddr)
            .max(4)
    } else {
        requested
    };
    let clamped = requested.min(fn_remaining).min(max_available);
    let is_jni = ctx.syms_map.get(&vaddr).is_some_and(|s| {
        s.sym.starts_with("Java_") || s.sym == "JNI_OnLoad" || s.jni_method.is_some()
    });
    let resolver = |v: u64| {
        if let Some(sym) = ctx.syms_map.get(&v) {
            return Some(sym.demangled.clone().unwrap_or_else(|| sym.sym.clone()));
        }
        ctx.get_string_at_vaddr(v)
            .map(|s| crate::decompiler::c_string_literal(&s))
    };
    let mut code = crate::disasm::disassemble_with_resolver(
        code_slice,
        vaddr,
        clamped,
        e_machine,
        is_thumb,
        Some(&resolver),
        is_jni,
    )?;
    crate::cff::annotate(ctx, &mut code);
    Ok(code)
}

/// A symbol at address 0 is an undefined import: the dynamic linker resolves
/// its address at load time, so the binary holds no code at 0x0 to disassemble
/// or emulate. 0x0 without a symbol points at the ELF headers, which is just
/// as wrong; both refuse with the same explanation.
fn reject_undefined_import(ctx: &ElfContext, address: u64) -> Result<(), String> {
    if address != 0 {
        return Ok(());
    }
    match ctx.syms_map.get(&0) {
        Some(sym) => Err(format!(
            "'{}' is an undefined import at 0x0; the dynamic linker fills its address at load time, so this binary has no code of its own to disassemble or emulate (call the PLT stub instead, see resolve_import, or plt_imports in discover_functions)",
            sym.sym
        )),
        None => Err(
            "0x0 is not code (the ELF headers live there); undefined imports report 0x0 because their address is filled in by the dynamic linker at load time"
                .to_string(),
        ),
    }
}

fn tool_disassemble(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let size = optional_u64(args, "size", 128)?;
    let thumb = optional_bool(args, "thumb", false);
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    reject_undefined_import(ctx, address)?;
    let code = disassemble_at(ctx, address, size, thumb)?;
    let instructions: Vec<Value> = code
        .data
        .iter()
        .map(|i| {
            json!({
                "address": hex(i.address),
                "bytes": i.bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                "mnemonic": i.mnemonic,
                "op_str": i.op_str,
                "comment": i.comment,
            })
        })
        .collect();
    Ok(json!({
        "address": hex(address),
        "count": instructions.len(),
        "instructions": instructions,
    })
    .to_string())
}

fn tool_decompile(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let style = optional_string(args, "style").unwrap_or_else(|| "structured".to_string());
    let timeout_ms = optional_u64(args, "timeout_ms", DEFAULT_DECOMPILE_TIMEOUT_MS)?;
    if timeout_ms == 0 || timeout_ms > MAX_DECOMPILE_TIMEOUT_MS {
        return Err(format!(
            "timeout_ms must be between 1 and {}",
            MAX_DECOMPILE_TIMEOUT_MS
        ));
    }
    // The budget covers waiting for the file, loading the Ghidra image and
    // decompiling the function.
    crate::request::set_timeout_ms(timeout_ms);
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    crate::request::check()?;
    reject_undefined_import(ctx, address)?;
    let text = match style.as_str() {
        "structured" | "c" => crate::decompiler::decompile_to_c_structured(ctx, address),
        "linear" => crate::decompiler::decompile_to_c(ctx, address),
        "disassembly" | "asm" => crate::decompiler::generate_disassembly_text(ctx, address),
        "flowchart" => crate::decompiler::generate_flowchart_text(ctx, address),
        other => {
            return Err(format!(
                "unknown style '{other}': use structured, linear, disassembly or flowchart"
            ))
        }
    };
    // A cancel or the deadline killed the decompiler helper, and the in-house
    // fallback then answered; that is not the answer asked for.
    crate::request::check()?;
    if let Some(message) = crate::decompiler::failure(&text) {
        return Err(message);
    }
    let range = crate::decompiler::find_function_range(ctx, address);
    let header = crate::decompiler::codegen::c_comment(&format!(
        "{} @ {} (size {})",
        range.name,
        hex(range.start),
        range.size
    ));
    // Plain text, so the page is described in a trailing comment.
    match effective_page(page_request(args)?, text.len()) {
        None => Ok(format!("{header}\n{text}")),
        Some((offset, limit, auto)) => {
            let (body, page) = page_lines(&text, offset, limit, auto);
            let first = page["line_offset"].as_u64().unwrap_or(0);
            let last = first + page["returned_lines"].as_u64().unwrap_or(0);
            let next = match page["next_line_offset"].as_u64() {
                Some(next) => format!("; next line_offset {next}"),
                None => "; end".to_string(),
            };
            Ok(format!(
                "{header}\n{body}\n{}",
                crate::decompiler::codegen::c_comment(&format!(
                    "lines {first}-{last} of {}{next}",
                    page["total_lines"]
                ))
            ))
        }
    }
}

fn tool_export_code(host: &Host, args: &Value) -> Result<String, String> {
    use crate::code_export::{Format, Options, Scope};
    let path = file_arg(args)?;
    let choice = |key: &str| {
        optional_string(args, key)
            .map(|text| text.trim().to_lowercase())
            .filter(|text| !text.is_empty())
    };
    let scope = match choice("scope").as_deref() {
        None if ["address", "id"]
            .iter()
            .any(|key| args.get(key).is_some_and(|value| !value.is_null())) =>
        {
            Scope::Callees
        }
        None | Some("named") => Scope::Named,
        Some("all") => Scope::All,
        Some("callees") => Scope::Callees,
        Some(other) => {
            return Err(format!(
                "unknown scope '{other}': use named, all or callees"
            ))
        }
    };
    let format = match choice("format").as_deref() {
        None | Some("c" | "js") => Format::C,
        Some("json") => Format::Json,
        Some(other) => return Err(format!("unknown format '{other}': use c or json")),
    };
    let in_house = match choice("engine").as_deref() {
        None | Some("best") => false,
        Some("in_house") => true,
        Some(other) => return Err(format!("unknown engine '{other}': use best or in_house")),
    };
    let timeout_ms = optional_u64(args, "timeout_ms", DEFAULT_EXPORT_TIMEOUT_MS)?;
    if timeout_ms == 0 || timeout_ms > MAX_EXPORT_TIMEOUT_MS {
        return Err(format!(
            "timeout_ms must be between 1 and {MAX_EXPORT_TIMEOUT_MS}"
        ));
    }
    let title = open_file_name(&path).unwrap_or_else(|| {
        std::path::Path::new(&path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    });
    let bundle = is_hermes_bundle(&path);
    let extension = match format {
        Format::Json => "json",
        Format::C if bundle => "js",
        Format::C => "c",
    };
    let target = output_target(
        Some(&path),
        &optional_string(args, "output").unwrap_or_default(),
        &format!("{title}.{extension}"),
    )?;
    let options = Options {
        scope,
        format,
        address: if scope == Scope::Callees {
            let key = if bundle { "id" } else { "address" };
            address_arg(args, key)?
        } else {
            0
        },
        depth: optional_usize(args, "depth", 1)?,
        filter: optional_string(args, "filter").unwrap_or_default(),
        offset: optional_usize(args, "offset", 0)?,
        limit: optional_usize(args, "limit", 0)?,
        in_house,
        source_map: optional_bool(args, "source_map", false),
        title,
    };
    if bundle {
        let copy = host.bundle(&path)?.session_copy()?;
        crate::request::set_timeout_ms(timeout_ms);
        let name = target.file_name().unwrap_or_default().to_string_lossy();
        let beside = target.with_file_name(format!("{name}.map"));
        let beside = output_target(Some(&path), &beside.to_string_lossy(), "")?;
        let mut map = None;
        let summary = write_file_with(&target, |out| {
            let (summary, made) = crate::code_export::bundle::write(&copy, &options, &name, out)?;
            map = made;
            Ok(summary)
        })?;
        let mut reply = summary.to_json();
        reply["output"] = json!(target.to_string_lossy());
        if let Some(map) = map {
            write_file(&beside, map.as_bytes())?;
            reply["source_map"] = json!(beside.to_string_lossy());
        }
        return Ok(reply.to_string());
    }
    // A copy, so the file is not busy for everyone else meanwhile.
    let ctx = host.context(&path)?.snapshot()?;
    crate::request::set_timeout_ms(timeout_ms);
    let summary = write_file_with(&target, |out| {
        crate::code_export::write(&ctx, &options, out)
    })?;
    let mut reply = summary.to_json();
    reply["output"] = json!(target.to_string_lossy());
    Ok(reply.to_string())
}

fn tool_search_code(host: &Host, args: &Value) -> Result<String, String> {
    use crate::code_export::search;
    let path = file_arg(args)?;
    let all = match optional_string(args, "scope")
        .map(|s| s.trim().to_lowercase())
        .as_deref()
    {
        None | Some("" | "named") => false,
        Some("all") => true,
        Some(other) => return Err(format!("unknown scope '{other}': use named or all")),
    };
    let in_house = match optional_string(args, "engine")
        .map(|s| s.trim().to_lowercase())
        .as_deref()
    {
        None | Some("" | "best") => false,
        Some("in_house") => true,
        Some(other) => return Err(format!("unknown engine '{other}': use best or in_house")),
    };
    let query = json!({
        "kind": optional_string(args, "kind").unwrap_or_default().trim().to_lowercase(),
        "text": optional_string(args, "text").unwrap_or_default(),
        "all": all,
        "in_house": in_house,
    });
    let query = search::parse_query(&query.to_string()).map_err(|e| {
        if e.starts_with("bad search") {
            "unknown kind: use text, instruction, constant or import".to_string()
        } else {
            e
        }
    })?;
    let offset = optional_usize(args, "offset", 0)?;
    let cap = if query.kind == search::Kind::Text {
        200
    } else {
        usize::MAX
    };
    let limit = optional_usize(args, "limit", cap)?.clamp(1, cap);
    let ctx = host.context(&path)?;
    Ok(search::search_once(&ctx, &query, offset, limit)?.to_string())
}

fn tool_xrefs(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let refs: Vec<Value> = crate::xref::find_callers_to(ctx, address)?
        .iter()
        .map(xref_json)
        .collect();
    Ok(json!({
        "target_address": hex(address),
        "count": refs.len(),
        "refs": refs,
    })
    .to_string())
}

fn xref_json(item: &crate::xref::XRefItem) -> Value {
    json!({
        "from": hex(item.from_address),
        "to": hex(item.to_address),
        "kind": item.kind,
        "instruction": item.instruction,
        "caller_function": item.caller_func,
    })
}

fn tool_call_hierarchy(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let hierarchy = crate::xref::get_hierarchy(ctx, address)?;
    let callers: Vec<Value> = hierarchy.callers.iter().map(xref_json).collect();
    let callees: Vec<Value> = hierarchy
        .callees
        .iter()
        .map(|c| {
            json!({
                "name": c.target_name,
                "address": hex(c.target_address),
                "instruction": c.instruction,
                "call_count": c.call_count,
            })
        })
        .collect();
    Ok(json!({
        "function_name": hierarchy.function_name,
        "function_address": hex(hierarchy.function_address),
        "callers": callers,
        "callees": callees,
    })
    .to_string())
}

fn tool_trace_value(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let target = args
        .get("target")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing string argument 'target'".to_string())?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    reject_undefined_import(ctx, address)?;
    let report = crate::dataflow::trace_value(ctx, address, target);
    if let Some(error) = report.error.as_ref() {
        return Err(error.clone());
    }
    let steps: Vec<Value> = report
        .steps
        .iter()
        .map(|s| {
            json!({
                "address": hex(s.address),
                "role": s.role,
                "instruction": s.instruction,
                "note": s.note,
            })
        })
        .collect();
    Ok(json!({
        "function_name": report.function_name,
        "function_address": hex(report.function_address),
        "target": report.target,
        "origin": report.origin,
        "registers": report.registers,
        "steps": steps,
    })
    .to_string())
}

fn tool_security_scan(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let report = crate::scanner::scan_security(ctx);
    crate::request::check()?;
    serde_json::to_string(&report).map_err(|e| format!("could not serialize the scan report: {e}"))
}

fn tool_entropy(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    serde_json::to_string(&crate::scanner::calculate_entropy_report(ctx))
        .map_err(|e| format!("could not serialize the entropy report: {e}"))
}

fn tool_strings(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let filter = optional_string(args, "filter").map(|f| f.to_lowercase());
    let min_length = optional_usize(args, "min_length", 4)?;
    let limit = optional_usize(args, "limit", 200)?.min(5000);
    let offset = optional_usize(args, "offset", 0)?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let data = ctx.extract_strings()?;

    let mut matched = 0usize;
    let mut strings = Vec::new();
    for item in &data.data {
        if item.string.chars().count() < min_length {
            continue;
        }
        if let Some(needle) = &filter {
            if !item.string.to_lowercase().contains(needle) {
                continue;
            }
        }
        matched += 1;
        if matched <= offset || strings.len() >= limit {
            continue;
        }
        strings.push(json!({
            "address": hex(item.vaddr),
            "offset": hex(item.paddr),
            "size": item.size,
            "string": item.string,
        }));
    }
    Ok(json!({
        "total_matched": matched,
        "offset": offset,
        "returned": strings.len(),
        "strings": strings,
    })
    .to_string())
}

fn tool_deobf_scan(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let emulate = optional_bool(args, "emulate", true);
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    crate::request::check()?;
    let report = crate::deobf::auto_scan(ctx, emulate)?;
    crate::request::check()?;
    let decoded = |rows: &[crate::deobf::Decoded]| -> Vec<Value> {
        rows.iter()
            .map(|row| {
                json!({
                    "address": hex(row.address),
                    "original": row.original,
                    "text": row.text,
                    "label": row.label,
                    "source": row.source,
                })
            })
            .collect()
    };
    Ok(json!({
        "decoded": decoded(&report.decoded),
        "emulated": decoded(&report.emulated),
        "decryptors": report
            .decryptors
            .iter()
            .map(|c| json!({"address": hex(c.address), "name": c.name}))
            .collect::<Vec<_>>(),
        "decryptor_inputs": report.decryptor_inputs,
        "stack_strings": stack_string_rows(&report.stack_strings),
        "patterns": report
            .patterns
            .iter()
            .map(|f| json!({
                "kind": f.kind,
                "title": f.title,
                "detail": f.detail,
                "address": hex(f.address),
                "patchable": f.patchable,
                "safe": f.safe,
            }))
            .collect::<Vec<_>>(),
        "summary": {
            "decoded": report.decoded.len(),
            "emulated": report.emulated.len(),
            "decryptors": report.decryptors.len(),
            "stack_strings": report.stack_strings.len(),
            "patterns": report.patterns.len(),
        },
        "truncated": report.truncated,
    })
    .to_string())
}

fn stack_string_rows(rows: &[crate::deobf::StackString]) -> Vec<Value> {
    rows.iter()
        .map(|row| json!({"address": hex(row.address), "text": row.text}))
        .collect()
}

fn tool_decode_string(args: &Value) -> Result<String, String> {
    let report = crate::deobf::decode_tool(args)?;
    crate::request::check()?;
    serde_json::to_string(&report).map_err(|e| format!("could not serialize decode result: {e}"))
}

// ---------------------------------------------------------------------------
// Extended tools: rebuild, Il2Cpp, discovery, clones, heatmap, graph, radar,
// Hermes diff, workspace, deobf automation, patch helpers, plugins, APK info
// ---------------------------------------------------------------------------

fn tool_load_il2cpp_script(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let script = string_arg(args, "script")?;
    let script_path = resolve_path(&script, "script")?;
    let mut ctx_guard = host.context_mut(&path)?;
    let ctx = &mut *ctx_guard;
    let count = crate::il2cpp::load_script_json(ctx, &script_path)?;
    let syms = ctx.get_info().map(|i| i.syms.len()).unwrap_or(0);
    Ok(json!({
        "path": path,
        "script": script_path,
        "methods": count,
        "symbols": syms,
    })
    .to_string())
}

fn tool_find_clones(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let groups = crate::clones::detect(ctx)?;
    let clones: Vec<Value> = groups
        .iter()
        .map(|group| {
            json!({
                "fingerprint": group.fingerprint,
                "size": group.size,
                "members": group.members.iter().map(|&a| hex(a)).collect::<Vec<_>>(),
                "names": group.names,
            })
        })
        .collect();
    Ok(json!({"path": path, "count": clones.len(), "clones": clones}).to_string())
}

fn tool_string_heatmap(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let heat = crate::string_heatmap::build(ctx)?;
    let rows: Vec<Value> = heat
        .rows
        .iter()
        .map(|row| {
            json!({
                "function": hex(row.function),
                "function_name": row.function_name,
                "strings": row.strings,
                "sample": row.sample,
            })
        })
        .collect();
    Ok(
        json!({"path": path, "rows": rows, "cells": heat.cells, "truncated": heat.truncated})
            .to_string(),
    )
}

fn tool_call_graph(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let max_edges = optional_usize(args, "max_edges", 20_000)?.clamp(1, 200_000);
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let graph = crate::call_graph::build(ctx, max_edges)?;
    let rows: Vec<Value> = graph
        .rows
        .iter()
        .map(|edge| {
            json!({
                "from": hex(edge.from),
                "to": hex(edge.to),
                "from_name": edge.from_name,
                "to_name": edge.to_name,
                "count": edge.count,
            })
        })
        .collect();
    Ok(json!({
        "path": path,
        "nodes": graph.nodes,
        "edges": graph.edges,
        "truncated": graph.truncated,
        "rows": rows,
    })
    .to_string())
}

fn tool_security_radar(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let report = crate::scanner::scan_security(ctx);
    crate::request::check()?;
    let mut radar = crate::scanner::radar(&report);
    radar["path"] = json!(path);
    Ok(radar.to_string())
}

fn tool_deobf_patch(host: &Host, args: &Value) -> Result<String, String> {
    use crate::patcher::QuickPatchType;
    let path = file_arg(args)?;
    let explicit: Option<Vec<u64>> = match args.get("addresses") {
        None | Some(Value::Null) => None,
        Some(Value::Array(rows)) => {
            let mut out = Vec::new();
            for row in rows {
                out.push(match row {
                    Value::String(s) => parse_hex_u64(s)?,
                    other => u64_value(other, "addresses[]")?,
                });
            }
            Some(out)
        }
        Some(_) => return Err("'addresses' must be an array".to_string()),
    };
    let all = optional_bool(args, "all", false);
    let mut ctx_guard = host.context_mut(&path)?;
    let ctx = &mut *ctx_guard;
    let addresses: Vec<u64> = if let Some(list) = explicit {
        list
    } else {
        crate::deobf::auto_scan(&*ctx, false)?
            .patterns
            .iter()
            .filter(|finding| finding.safe || (all && finding.patchable))
            .map(|finding| finding.address)
            .collect()
    };
    let mut patched = Vec::new();
    let mut skipped = Vec::new();
    for addr in addresses {
        let is_thumb = crate::patcher::is_thumb_at(ctx, addr);
        let res = crate::patcher::apply_quick_patch(ctx, addr, QuickPatchType::Nop, is_thumb);
        if res.success {
            patched.push(hex(addr));
        } else {
            skipped.push(hex(addr));
        }
    }
    Ok(json!({
        "path": path,
        "patched": patched,
        "skipped": skipped,
        "undo_entries": ctx.undo_len(),
    })
    .to_string())
}

fn tool_cff_scan(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let all = optional_bool(args, "all", false);
    let offset = optional_usize(args, "offset", 0)?;
    let limit = optional_usize(args, "limit", 100)?.clamp(1, 1000);
    let ctx_guard = host.context(&path)?;
    let found = crate::cff::scan(&ctx_guard, crate::cff::MAX_SCANNED)?;
    let mut reply = crate::cff::report::scan(&found, all, offset, limit);
    reply["path"] = json!(path);
    Ok(reply.to_string())
}

fn tool_cff_recover(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let ctx_guard = host.context(&path)?;
    reject_undefined_import(&ctx_guard, address)?;
    let analysis = crate::cff::analyze(&ctx_guard, address)?;
    let mut reply = crate::cff::report::recovery(&analysis);
    reply["path"] = json!(path);
    Ok(reply.to_string())
}

fn tool_cff_deflatten(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let (mut reply, undo_entries) = if optional_bool(args, "apply", false) {
        // One lock from the plan to the patch: they speak of the same bytes.
        let mut ctx_guard = host.context_mut(&path)?;
        let ctx = &mut *ctx_guard;
        reject_undefined_import(ctx, address)?;
        let plan = crate::cff::patch::plan(ctx, address)?;
        crate::cff::patch::apply(ctx, &plan)?;
        (crate::cff::report::plan(&plan, true), ctx.undo_len())
    } else {
        let ctx_guard = host.context(&path)?;
        reject_undefined_import(&ctx_guard, address)?;
        let plan = crate::cff::patch::plan(&ctx_guard, address)?;
        (crate::cff::report::plan(&plan, false), ctx_guard.undo_len())
    };
    reply["path"] = json!(path);
    reply["undo_entries"] = json!(undo_entries);
    Ok(reply.to_string())
}

fn tool_bcf_fold(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let apply = optional_bool(args, "apply", false);
    if args.get("address").is_none_or(Value::is_null) {
        if apply {
            return Err("'apply' needs the 'address' of the function to fold".to_string());
        }
        let offset = optional_usize(args, "offset", 0)?;
        let limit = optional_usize(args, "limit", 100)?.clamp(1, 1000);
        let ctx_guard = host.context(&path)?;
        let found = crate::cff::opaque::scan(&ctx_guard, crate::cff::opaque::MAX_SCANNED)?;
        let mut reply = crate::cff::report::folding_scan(&found, offset, limit);
        reply["path"] = json!(path);
        return Ok(reply.to_string());
    }
    let address = address_arg(args, "address")?;
    let (mut reply, undo_entries) = if apply {
        // One lock from the plan to the patch: they speak of the same bytes.
        let mut ctx_guard = host.context_mut(&path)?;
        let ctx = &mut *ctx_guard;
        reject_undefined_import(ctx, address)?;
        let found = crate::cff::opaque::plan(ctx, address)?;
        crate::cff::opaque::apply(ctx, &found)?;
        let applied = !found.branches.is_empty();
        (crate::cff::report::folding(&found, applied), ctx.undo_len())
    } else {
        let ctx_guard = host.context(&path)?;
        reject_undefined_import(&ctx_guard, address)?;
        let found = crate::cff::opaque::plan(&ctx_guard, address)?;
        (
            crate::cff::report::folding(&found, false),
            ctx_guard.undo_len(),
        )
    };
    reply["path"] = json!(path);
    reply["undo_entries"] = json!(undo_entries);
    Ok(reply.to_string())
}

fn parse_hex_u64(text: &str) -> Result<u64, String> {
    let trimmed = text.trim();
    if let Some(hex_text) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex_text, 16).map_err(|_| format!("invalid address: {trimmed}"))
    } else {
        trimmed
            .parse::<u64>()
            .or_else(|_| u64::from_str_radix(trimmed, 16))
            .map_err(|_| format!("invalid address: {trimmed}"))
    }
}

fn tool_deobf_emulate_decryptor(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let mode = optional_string(args, "mode")
        .map(|m| m.trim().to_lowercase())
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| "buffer".to_string());
    if mode != "buffer" && mode != "stack" {
        return Err(
            "mode is 'buffer' (in-place buffer) or 'stack' (char* on the stack)".to_string(),
        );
    }
    let hex_text = optional_string(args, "input_hex").filter(|s| !s.trim().is_empty());
    let input_text = optional_string(args, "input").unwrap_or_default();
    if mode == "stack" && hex_text.is_some() {
        return Err(
            "stack mode takes text 'input' only; use buffer mode for input_hex".to_string(),
        );
    }
    let input_bytes = if let Some(hex_text) = hex_text {
        crate::deobf::parse_hex_bytes(&hex_text).ok_or_else(|| "invalid input_hex".to_string())?
    } else {
        input_text.clone().into_bytes()
    };
    let max_instructions =
        optional_usize(args, "max_instructions", 200_000)?.clamp(1, 10_000_000) as u64;
    let timeout_ms = optional_usize(args, "timeout_ms", 3000)?.clamp(1, 60_000) as u64;
    let options = if mode == "stack" {
        crate::emulator::EmulationOptions {
            stack_string: Some(input_text),
            max_instructions,
            timeout_ms,
            capture_writes: false,
            ..Default::default()
        }
    } else {
        crate::emulator::EmulationOptions {
            args: vec![input_bytes.len() as u64],
            input_buffer: Some(input_bytes.clone()),
            output_len: Some(input_bytes.len()),
            max_instructions,
            timeout_ms,
            capture_writes: false,
            ..Default::default()
        }
    };
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let run = crate::emulator::emulate_function(&ctx.raw[..], address, &options)?;
    let output = run.output.clone().unwrap_or_default();
    // Buffer mode decrypts in place; stack mode returns the string.
    let output_text = match run.return_string.clone() {
        Some(text) if mode == "stack" => text,
        _ => crate::deobf::render_text(&output),
    };
    Ok(json!({
        "function": hex(address),
        "mode": mode,
        "returned": run.returned,
        "stop_reason": run.stop_reason,
        "return_value": hex(run.return_value),
        "return_string": run.return_string,
        "output": output.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "),
        "output_text": output_text,
        "input_len": input_bytes.len(),
    })
    .to_string())
}

fn tool_deobf_stack_strings(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let (rows, truncated) = crate::deobf::stack_strings(ctx)?;
    Ok(json!({
        "count": rows.len(),
        "stack_strings": stack_string_rows(&rows),
        "truncated": truncated,
    })
    .to_string())
}

fn tool_patch_ideas(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let ideas = crate::patcher::patch_ideas(ctx, address);
    Ok(json!({"address": hex(address), "ideas": ideas}).to_string())
}

fn tool_patch_callers(host: &Host, args: &Value) -> Result<String, String> {
    use crate::patcher::QuickPatchType;
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let dry_run = optional_bool(args, "dry_run", false);
    let mut ctx_guard = host.context_mut(&path)?;
    let ctx = &mut *ctx_guard;
    let refs = crate::xref::find_callers_to(&*ctx, address)?;
    let callers: Vec<u64> = refs
        .iter()
        .filter(|r| r.kind.eq_ignore_ascii_case("call"))
        .map(|r| r.from_address)
        .collect();
    // Sorted by address, and one patch per site.
    let mut callers = callers;
    callers.dedup();
    let mut patched = Vec::new();
    let mut skipped = Vec::new();
    if !dry_run {
        for addr in &callers {
            let is_thumb = crate::patcher::is_thumb_at(ctx, *addr);
            let res = crate::patcher::apply_quick_patch(ctx, *addr, QuickPatchType::Nop, is_thumb);
            if res.success {
                patched.push(hex(*addr));
            } else {
                skipped.push(hex(*addr));
            }
        }
    }
    Ok(json!({
        "path": path,
        "target": hex(address),
        "dry_run": dry_run,
        "callers": callers.iter().map(|a| hex(*a)).collect::<Vec<_>>(),
        "patched": patched,
        "skipped": skipped,
        "undo_entries": ctx.undo_len(),
    })
    .to_string())
}

/// Largest plugin manifest read or installed.
const MAX_PLUGIN: u64 = 1 << 20;

/// The `plugin` argument: the manifest itself, or a file holding it.
fn read_plugin_text(args: &Value) -> Result<String, String> {
    let too_large = || format!("the plugin is over {} KB", MAX_PLUGIN / 1024);
    let plugin = string_arg(args, "plugin")?;
    if plugin.trim_start().starts_with('{') {
        if plugin.len() as u64 > MAX_PLUGIN {
            return Err(too_large());
        }
        return Ok(plugin);
    }
    let path = resolve_path(&plugin, "plugin")?;
    let fail = |e: std::io::Error| format!("cannot read plugin '{path}': {e}");
    let meta = std::fs::metadata(&path).map_err(fail)?;
    if !meta.is_file() {
        return Err(format!("cannot read plugin '{path}': not a file"));
    }
    if meta.len() > MAX_PLUGIN {
        return Err(too_large());
    }
    std::fs::read_to_string(&path).map_err(fail)
}

fn tool_validate_plugin(host: &Host, args: &Value) -> Result<String, String> {
    let text = read_plugin_text(args)?;
    let manifest: crate::plugins::PluginManifest = match serde_json::from_str(&text) {
        Ok(m) => m,
        Err(e) => {
            return Ok(
                json!({"valid": false, "errors": [format!("invalid plugin JSON: {e}")]})
                    .to_string(),
            )
        }
    };
    let errors = crate::plugins::check_manifest(&manifest);
    let mut reply = json!({
        "valid": errors.is_empty(),
        "errors": errors,
        "id": manifest.id,
        "name": manifest.name,
        "version": manifest.version,
        "rules": manifest.rules.len(),
        "has_script": manifest.script.is_some(),
    });
    let test_run = optional_string(args, "path").is_some_and(|p| !p.trim().is_empty());
    if test_run && reply["valid"] == json!(true) {
        // Confined like every other file the server reads.
        let path = file_arg(args)?;
        let ctx_guard = host.context(&path)?;
        let report = crate::plugins::run_plugin(&ctx_guard, &text);
        reply["test"] = json!({
            "plugin_id": report.plugin_id,
            "findings": report.total_findings,
            "error": report.error,
            "truncated": report.truncated,
        });
    }
    Ok(reply.to_string())
}

fn tool_add_plugin(args: &Value) -> Result<String, String> {
    let text = read_plugin_text(args)?;
    let manifest: crate::plugins::PluginManifest =
        serde_json::from_str(&text).map_err(|e| format!("invalid plugin JSON: {e}"))?;
    let errors = crate::plugins::check_manifest(&manifest);
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    if home_dir().is_none() {
        return Err("MCP home folder is not set".to_string());
    }
    // Resolved like any other path, so that a `plugins` link cannot carry the
    // write out of the home folder.
    let dir = resolve_path("plugins", "plugin")?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create plugins folder: {e}"))?;
    let dir = std::path::Path::new(&dir);
    let replace = optional_bool(args, "replace", false);
    // The file that already holds this id keeps it: two files with one id
    // would leave one of them silently unused.
    let installed = manifest_files(dir)?.into_iter().find(|file| {
        std::fs::read_to_string(file)
            .ok()
            .and_then(|text| serde_json::from_str::<crate::plugins::PluginManifest>(&text).ok())
            .is_some_and(|other| other.id == manifest.id)
    });
    let file = installed.unwrap_or_else(|| {
        let safe_id: String = manifest
            .id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        dir.join(format!("{safe_id}.json"))
    });
    let replaced = file.exists();
    if replaced && !replace {
        return Err(format!(
            "{} is already installed; pass replace=true to overwrite it",
            file.display()
        ));
    }
    let target = resolve_path(&file.to_string_lossy(), "plugin")?;
    write_file(std::path::Path::new(&target), text.as_bytes())?;
    Ok(json!({
        "path": target,
        "id": manifest.id,
        "name": manifest.name,
        "rules": manifest.rules.len(),
        "has_script": manifest.script.is_some(),
        "replaced": replaced,
    })
    .to_string())
}

fn tool_discover_functions(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let max_scanned = optional_u64(
        args,
        "max_scanned_bytes",
        crate::discovery::MAX_SCANNED_BYTES,
    )?;
    let limit = optional_usize(args, "limit", 200)?.min(5000);
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let report = crate::discovery::discover(ctx, max_scanned);
    crate::request::check()?;
    let functions: Vec<Value> = report
        .functions
        .iter()
        .take(limit)
        .map(|f| {
            json!({
                "name": f.name,
                "address": hex(f.address),
                "size": f.size,
                "thumb": f.thumb,
            })
        })
        .collect();
    let imports: Vec<Value> = report
        .plt_imports
        .iter()
        .take(limit)
        .map(|(address, name)| json!({"stub": hex(*address), "name": name}))
        .collect();
    let vtables: Vec<Value> = report
        .vtables
        .iter()
        .take(limit)
        .map(|(address, name)| json!({"address": hex(*address), "class": name}))
        .collect();
    Ok(json!({
        "added": report.added,
        "known": report.known,
        "scanned_bytes": report.scanned_bytes,
        "truncated": report.truncated,
        "function_count": report.functions.len(),
        "fde_count": report.fde_sizes.len(),
        "string_ref_count": report.string_refs.len(),
        "functions": functions,
        "plt_imports": imports,
        "vtables": vtables,
    })
    .to_string())
}

/// The folders plugins come from, in lookup order. With no `dir` argument:
/// the user's `<home>/plugins` (manifests an agent or the user dropped there,
/// no rebuild needed), then the bundled plugins. A user manifest with the id
/// of a bundled one overrides it.
fn plugin_sources(args: &Value) -> Result<Vec<(std::path::PathBuf, &'static str)>, String> {
    if optional_string(args, "dir").is_some() {
        return Ok(vec![(
            std::path::PathBuf::from(dir_arg(args, "dir")?),
            "dir",
        )]);
    }
    let mut sources = Vec::new();
    if let Some(home) = home_dir() {
        let user = std::path::Path::new(home.trim_end_matches('/')).join("plugins");
        if user.is_dir() {
            sources.push((user, "home"));
        }
    }
    match default_plugins_dir() {
        Ok(dir) => sources.push((dir, "bundled")),
        Err(e) if sources.is_empty() => return Err(e),
        Err(_) => {}
    }
    Ok(sources)
}

fn manifest_files(dir: &std::path::Path) -> Result<Vec<std::path::PathBuf>, String> {
    let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read plugins directory {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    entries.sort();
    Ok(entries)
}

fn tool_list_plugins(args: &Value) -> Result<String, String> {
    let sources = plugin_sources(args)?;
    let mut plugins = Vec::new();
    let mut seen_ids: Vec<String> = Vec::new();
    let mut count = 0;
    for (dir, source) in &sources {
        for path in manifest_files(dir)? {
            count += 1;
            let file = path.display().to_string();
            match std::fs::read_to_string(&path) {
                Ok(text) => match serde_json::from_str::<crate::plugins::PluginManifest>(&text) {
                    Ok(manifest) => {
                        // Lookup order is list order, so a later entry with a
                        // seen id is the one `run_plugin <id>` does not pick.
                        let overridden = seen_ids.contains(&manifest.id);
                        seen_ids.push(manifest.id.clone());
                        let mut row = json!({
                            "id": manifest.id,
                            "name": manifest.name,
                            "version": manifest.version,
                            "description": manifest.description,
                            "rule_count": manifest.rules.len(),
                            "has_script": manifest.script.is_some(),
                            "file": file,
                            "source": source,
                        });
                        if overridden {
                            row["overridden"] = json!(true);
                        }
                        plugins.push(row);
                    }
                    Err(e) => plugins
                        .push(json!({"file": file, "source": source, "error": e.to_string()})),
                },
                Err(e) => {
                    plugins.push(json!({"file": file, "source": source, "error": e.to_string()}))
                }
            }
        }
    }
    // `dir` stays the bundled (or named) folder, as in 2.0.0; `dirs` lists all.
    let primary = sources
        .iter()
        .find(|(_, source)| *source != "home")
        .or(sources.first())
        .map(|(dir, _)| dir.display().to_string());
    Ok(json!({
        "dir": primary,
        "dirs": sources.iter().map(|(dir, source)| json!({"dir": dir.display().to_string(), "source": source})).collect::<Vec<_>>(),
        "count": count,
        "plugins": plugins,
    })
    .to_string())
}

/// The manifests ship as Android assets, so the server looks for the app tree
/// when no explicit directory is given.
/// The plugins folder the app registered (its bundled manifests, unpacked
/// into app storage). Without it the server only found plugins through
/// `ELFTRACE_PLUGINS_DIR` or a development checkout, so on a phone
/// `list_plugins` and `run_plugin <id>` always failed.
static PLUGINS_DIR: Mutex<Option<String>> = Mutex::new(None);

/// Record (or clear, with `None`) the app's plugins folder.
pub fn set_plugins_dir(dir: Option<String>) {
    let mut current = PLUGINS_DIR.lock().unwrap_or_else(|p| p.into_inner());
    *current = dir.filter(|dir| !dir.trim().is_empty());
}

fn default_plugins_dir() -> Result<std::path::PathBuf, String> {
    if let Ok(dir) = std::env::var("ELFTRACE_PLUGINS_DIR") {
        return Ok(absolute(std::path::PathBuf::from(dir)));
    }
    if let Some(dir) = PLUGINS_DIR
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
    {
        return Ok(std::path::PathBuf::from(dir));
    }
    if let Some(dir) = crate::install::share("plugins") {
        return Ok(dir);
    }
    const CANDIDATES: [&str; 4] = [
        "app/src/main/assets/plugins",
        "../app/src/main/assets/plugins",
        "assets/plugins",
        "plugins",
    ];
    if let Some(path) = CANDIDATES
        .iter()
        .map(std::path::PathBuf::from)
        .find(|path| path.is_dir())
    {
        return Ok(absolute(path));
    }
    // The standalone binary runs from target/<profile>, where none of the
    // relative candidates exist; walk up to the repository root.
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(5) {
            let path = ancestor.join("app/src/main/assets/plugins");
            if path.is_dir() {
                return Ok(absolute(path));
            }
        }
    }
    Err("no plugins directory found; pass 'dir' or set ELFTRACE_PLUGINS_DIR".to_string())
}

/// The signature libraries the app ships (assets/signatures, unpacked into
/// app storage), registered like the plugins folder.
static SIGNATURES_DIR: Mutex<Option<String>> = Mutex::new(None);

/// Record (or clear, with `None`) the app's bundled signatures folder.
pub fn set_signatures_dir(dir: Option<String>) {
    let mut current = SIGNATURES_DIR.lock().unwrap_or_else(|p| p.into_inner());
    *current = dir.filter(|dir| !dir.trim().is_empty());
}

fn bundled_signatures_dir() -> Option<std::path::PathBuf> {
    if let Ok(dir) = std::env::var("ELFTRACE_SIGNATURES_DIR") {
        return Some(absolute(std::path::PathBuf::from(dir)));
    }
    if let Some(dir) = SIGNATURES_DIR
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
    {
        return Some(std::path::PathBuf::from(dir));
    }
    // Development checkout: next to the bundled plugins.
    let plugins = default_plugins_dir().ok()?;
    let dir = plugins.parent()?.join("signatures");
    dir.is_dir().then_some(dir)
}

/// Where named signature libraries come from, searched in order: the user's
/// own (`<home>/signatures`), then the ones the app ships.
fn signature_sources() -> Vec<(&'static str, std::path::PathBuf)> {
    let mut out = Vec::new();
    if let Some(home) = home_dir() {
        let dir = std::path::Path::new(&home).join("signatures");
        if dir.is_dir() {
            out.push(("home", dir));
        }
    }
    if let Some(dir) = bundled_signatures_dir() {
        out.push(("bundled", dir));
    }
    out
}

const SIGNATURE_SUFFIXES: [&str; 2] = [".sigz", ".sig.json"];

/// Every `*.sigz` and `*.sig.json` in the sources: `(name, source, path)`. A user library
/// with the same name as a bundled one replaces it.
fn signature_libraries() -> Vec<(String, &'static str, std::path::PathBuf)> {
    let mut out: Vec<(String, &'static str, std::path::PathBuf)> = Vec::new();
    for (source, dir) in signature_sources() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut found: Vec<(String, std::path::PathBuf)> = entries
            .filter_map(Result::ok)
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let stem = SIGNATURE_SUFFIXES
                    .iter()
                    .find_map(|suffix| name.strip_suffix(suffix))?
                    .to_string();
                Some((stem, e.path()))
            })
            .collect();
        found.sort();
        for (name, path) in found {
            if !out.iter().any(|(n, _, _)| *n == name) {
                out.push((name, source, path));
            }
        }
    }
    out
}

/// A `signatures` argument that names libraries rather than a file: no path
/// separator and no `.json` or `.sigz`. `openssl` selects every `openssl-*`
/// library, and nothing or `all` selects them all.
fn named_signature_libraries(
    arg: &str,
) -> Option<Result<Vec<(String, std::path::PathBuf)>, String>> {
    let arg = arg.trim();
    if arg.contains('/') || arg.ends_with(".json") || arg.ends_with(".sigz") {
        return None;
    }
    let all = arg.is_empty() || arg == "all";
    let libraries = signature_libraries();
    let picked: Vec<(String, std::path::PathBuf)> = libraries
        .iter()
        .filter(|(name, _, _)| all || name == arg || name.starts_with(&format!("{arg}-")))
        .map(|(name, _, path)| (name.clone(), path.clone()))
        .collect();
    if picked.is_empty() {
        let known: Vec<&str> = libraries.iter().map(|(n, _, _)| n.as_str()).collect();
        return Some(Err(format!(
            "no signature library named '{arg}'; available: {}",
            if known.is_empty() {
                "none".to_string()
            } else {
                known.join(", ")
            }
        )));
    }
    Some(Ok(picked))
}

/// The libraries that are for `arch`, put together. A body that two of them
/// name differently names nothing, which is the safe answer.
fn load_signature_libraries(
    picked: Vec<(String, std::path::PathBuf)>,
    arch: &str,
) -> Result<(Vec<String>, crate::signatures::SignatureFile), String> {
    let mut used = Vec::new();
    let mut files = Vec::new();
    let mut other_arch = Vec::new();
    for (name, path) in picked {
        crate::request::check()?;
        let mut file = crate::signatures::read(&path)?;
        if file.arch == arch {
            let library: std::sync::Arc<str> = name.as_str().into();
            for signature in &mut file.functions {
                signature.library = library.clone();
            }
            used.push(name);
            files.push(file);
        } else {
            other_arch.push(format!("{name} ({})", file.arch));
        }
    }
    if files.is_empty() {
        return Err(format!(
            "no matching signature library for this {arch} binary; found {}",
            other_arch.join(", ")
        ));
    }
    Ok((used, crate::signatures::merge(files)?))
}

/// Every signature library for `arch`: the user's own and the ones the app
/// ships.
pub fn all_signature_libraries(arch: &str) -> Result<crate::signatures::SignatureFile, String> {
    let picked = named_signature_libraries("all").ok_or("no signature libraries")??;
    Ok(load_signature_libraries(picked, arch)?.1)
}

fn tool_list_signatures(_args: &Value) -> Result<String, String> {
    let rows: Vec<Value> = signature_libraries()
        .into_iter()
        .map(
            |(name, source, path)| match crate::signatures::read(&path) {
                Ok(file) => json!({
                    "name": name,
                    "source": source,
                    "arch": file.arch,
                    "built_from": file.source,
                    "functions": file.functions.len(),
                }),
                Err(e) => json!({"name": name, "source": source, "error": e}),
            },
        )
        .collect();
    Ok(json!({
        "dirs": signature_sources()
            .into_iter()
            .map(|(source, dir)| json!({"source": source, "dir": dir.display().to_string()}))
            .collect::<Vec<_>>(),
        "count": rows.len(),
        "libraries": rows,
    })
    .to_string())
}

fn absolute(path: std::path::PathBuf) -> std::path::PathBuf {
    std::fs::canonicalize(&path).unwrap_or(path)
}

/// Resolve a manifest by the id or name `list_plugins` reports.
fn plugin_manifest_by_id(key: &str) -> Result<String, String> {
    let mut known = Vec::new();
    for (dir, _) in plugin_sources(&json!({}))? {
        for path in manifest_files(&dir)? {
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(manifest) = serde_json::from_str::<crate::plugins::PluginManifest>(&text) else {
                continue;
            };
            if manifest.id == key || manifest.name == key {
                return Ok(text);
            }
            known.push(manifest.id);
        }
    }
    Err(format!(
        "no plugin with id or name '{key}'; known ids: {}",
        known.join(", ")
    ))
}

fn read_package(path: &str) -> Result<(crate::apk::Package, crate::elf_parser::RawImage), String> {
    let bytes = crate::elf_parser::RawImage::open(path)
        .map_err(|e| format!("cannot read '{path}': {e}"))?;
    let package = crate::apk::open(path, &bytes)?;
    Ok((package, bytes))
}

fn tool_apk_list(_host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (package, _) = read_package(&path)?;
    let kind = optional_string(args, "kind").filter(|k| !k.is_empty());
    let entries: Vec<&crate::apk::Entry> = package
        .entries
        .iter()
        .filter(|entry| kind.as_deref().map(|k| entry.kind == k).unwrap_or(true))
        .collect();
    let offset = optional_usize(args, "offset", 0)?;
    let limit = optional_usize(args, "limit", 500)?.clamp(1, 5000);
    let shown: Vec<&crate::apk::Entry> = entries.iter().skip(offset).take(limit).copied().collect();
    Ok(json!({
        "path": package.path,
        "libraries": package.libraries,
        "dex_files": package.dex_files,
        "abis": package.abis,
        "splits": package.parts.iter().map(|part| &part.name).collect::<Vec<_>>(),
        "anomalies": package.anomalies,
        "total": entries.len(),
        "offset": offset,
        "returned": shown.len(),
        "truncated": offset.saturating_add(shown.len()) < entries.len(),
        "entries": shown,
    })
    .to_string())
}

fn tool_apk_extract(_host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (package, bytes) = read_package(&path)?;
    let name = optional_string(args, "entry").filter(|n| !n.is_empty());
    let abi = optional_string(args, "abi").filter(|a| !a.is_empty());
    let entry = crate::apk::pick_library(&package, abi.as_deref(), name.as_deref())
        .ok_or_else(|| {
            if let Some(name) = name {
                format!("no member named '{name}' in {path}")
            } else if let Some(abi) = abi.as_deref().filter(|_| package.libraries > 0) {
                format!(
                    "no native library for '{abi}' in this package; it has {}",
                    package.abis.join(", ")
                )
            } else {
                "no native library in this package; pass 'entry' to take a classes.dex".to_string()
            }
        })?
        .clone();
    let data = crate::apk::extract(&bytes, &entry)?;
    let base = entry
        .name
        .rsplit('/')
        .next()
        .unwrap_or("extracted.so")
        .to_string();
    let out_name = optional_string(args, "out")
        .map(|out| out.trim().to_string())
        .filter(|out| !out.is_empty())
        .unwrap_or_else(|| base.clone());
    let written = write_output(Some(&path), &out_name, &base, &data)?;
    Ok(json!({
        "output": written,
        "entry": entry.name,
        "kind": entry.kind,
        "bytes": data.len(),
    })
    .to_string())
}

fn tool_apk_info(_host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (_, bytes) = read_package(&path)?;
    let mut summary = crate::apk::summarize(&path, &bytes)?;
    // The digest loops stop early on a cancel and would report a bad signature.
    crate::request::check()?;
    if !optional_bool(args, "libraries", true) {
        summary.libraries.clear();
    }
    serde_json::to_string(&summary).map_err(|e| e.to_string())
}

fn tool_apk_native_links(_host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (_, bytes) = read_package(&path)?;
    let filter = optional_string(args, "filter");
    let missing_only = optional_bool(args, "missing_only", false);
    let limit = optional_usize(args, "limit", 500)?.min(5000);
    let value = crate::link::report_json(&bytes, filter.as_deref(), missing_only, limit)?;
    serde_json::to_string(&value).map_err(|e| e.to_string())
}

/// A resource value as JSON; a bag's items carry their name instead of a key.
fn tool_apk_resources(_host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (package, bytes) = read_package(&path)?;
    let table = crate::apk::resource_table(&package, &bytes)?;
    let query = crate::package_report::ResourceQuery {
        id: optional_string(args, "id"),
        filter: optional_string(args, "filter"),
        type_name: optional_string(args, "type"),
        ..Default::default()
    };
    let limit = optional_usize(args, "limit", 200)?.min(2000);
    let mut value = crate::package_report::resources(&table, &query, limit)?;
    value["path"] = json!(path);
    Ok(value.to_string())
}

fn dex_page(args: &Value, limit: usize, most: usize) -> Result<crate::dex_query::Page, String> {
    Ok(crate::dex_query::Page {
        offset: optional_usize(args, "offset", 0)?,
        limit: optional_usize(args, "limit", limit)?.clamp(1, most),
    })
}

fn tool_dex_classes(args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let filter = optional_string(args, "filter").filter(|text| !text.is_empty());
    let class = optional_string(args, "class").filter(|text| !text.is_empty());
    let page = dex_page(args, 200, 5000)?;
    crate::dex_query::classes(&path, filter.as_deref(), class.as_deref(), page)
        .map(|value| value.to_string())
}

fn tool_dex_strings(args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let filter = optional_string(args, "filter").filter(|text| !text.is_empty());
    let page = dex_page(args, 200, 5000)?;
    crate::dex_query::strings(&path, filter.as_deref(), page).map(|value| value.to_string())
}

fn tool_dex_xrefs(args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let kind = string_arg(args, "kind")?;
    let target = string_arg(args, "target")?;
    let exact = optional_bool(args, "exact", false);
    let page = dex_page(args, 200, 5000)?;
    crate::dex_query::xrefs(
        &path,
        &kind.trim().to_ascii_lowercase(),
        &target,
        exact,
        page,
    )
    .map(|value| value.to_string())
}

/// One triage row per APK in a folder.
fn tool_apk_batch(_host: &Host, args: &Value) -> Result<String, String> {
    let directory = dir_arg(args, "directory")?;
    let recursive = optional_bool(args, "recursive", false);
    let filter = optional_string(args, "filter").filter(|text| !text.is_empty());
    let limit = optional_usize(args, "limit", 50)?;
    let batch = crate::batch::scan(&directory, recursive, filter.as_deref(), limit)?;
    serde_json::to_string(&batch).map_err(|error| error.to_string())
}

/// The launcher icon's bytes plus where they came from.
fn tool_apk_icon(_host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (package, bytes) = read_package(&path)?;
    let icon = crate::apk::icon(&package, &bytes)?;
    serde_json::to_string(&icon).map_err(|error| error.to_string())
}

fn tool_apk_components(_host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let (package, bytes) = read_package(&path)?;
    let facts = crate::apk::manifest(&package, &bytes)?;
    let query = crate::package_report::ComponentQuery {
        kind: optional_string(args, "kind"),
        filter: optional_string(args, "filter"),
        exported_only: optional_bool(args, "exported_only", false),
    };
    let limit = optional_usize(args, "limit", 200)?.min(1000);
    let mut value = crate::package_report::components(&facts, &query, limit);
    value["path"] = json!(path);
    Ok(value.to_string())
}

fn tool_triage_constant(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let symbol = optional_string(args, "symbol").filter(|s| !s.trim().is_empty());
    let address = match args.get("address") {
        None | Some(Value::Null) => None,
        _ => Some(address_arg(args, "address")?),
    };
    if address.is_none() && symbol.is_none() {
        return Err("give 'address' (e.g. 0x1a2b) or 'symbol' (a function name)".to_string());
    }
    let samples = optional_usize(args, "samples", 4)?;
    let timeout_ms = optional_u64(args, "timeout_ms", emulator::DEFAULT_TIMEOUT_MS)?;
    if timeout_ms == 0 || timeout_ms > emulator::MAX_TIMEOUT_MS {
        return Err(format!(
            "timeout_ms must be between 1 and {}",
            emulator::MAX_TIMEOUT_MS
        ));
    }
    let base = EmulationOptions {
        max_instructions: emulator::DEFAULT_MAX_INSTRUCTIONS,
        timeout_ms,
        capture_writes: true,
        ..Default::default()
    };
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let address = match (address, &symbol) {
        (Some(address), _) => address,
        (None, Some(name)) => ctx
            .find_symbol(name)
            .map(|sym| sym.value)
            .ok_or_else(|| format!("no symbol named '{name}' in {path}"))?,
        (None, None) => unreachable!("checked above"),
    };
    reject_undefined_import(ctx, address)?;
    let triage = crate::triage::probe(&ctx.raw[..], address, samples, &base)?;
    Ok(json!({
        "path": ctx.path,
        "function": hex(address),
        "symbol": symbol,
        "attempted": triage.attempted,
        "returned": triage.returned,
        "constant_return": triage.constant_return,
        "same_writes": triage.same_writes,
        "same_strings": triage.same_strings,
        "is_constant": triage.is_constant(),
        "return_value": triage.return_value.map(hex),
        "notes": triage.notes,
    })
    .to_string())
}

fn tool_build_signatures(host: &Host, args: &Value) -> Result<String, String> {
    let reference = resolve_path(&string_arg(args, "reference")?, "reference")?;
    let limit = optional_usize(args, "limit", crate::signatures::MAX_SIGNATURES)?
        .min(crate::signatures::MAX_SIGNATURES);
    let mut file = {
        let ctx_guard = host.context(&reference)?;
        let ctx = &*ctx_guard;
        crate::signatures::build(ctx, limit)?
    };
    let stem = std::path::Path::new(&reference)
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "signatures".to_string());
    // The same write rule as every other tool: inside the home folder on the
    // app, the path as given on a desktop build with no home folder.
    let out_name = optional_string(args, "out")
        .map(|out| out.trim().to_string())
        .unwrap_or_default();
    let default_name = format!("{stem}.sig.json");
    if optional_bool(args, "append", false) {
        let target = output_target(Some(&reference), &out_name, &default_name)?;
        if target.exists() {
            let known = crate::signatures::read(&target)?;
            file = crate::signatures::merge(vec![known, file])?;
        }
    }
    let bytes = crate::signatures::encode(&file, &out_name)?;
    let written = write_output(Some(&reference), &out_name, &default_name, &bytes)?;
    Ok(json!({
        "output": written,
        "source": file.source,
        "arch": file.arch,
        "functions": file.functions.len(),
    })
    .to_string())
}

fn tool_identify_functions(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let signature_arg = optional_string(args, "signatures").unwrap_or_default();
    let arch = {
        let ctx_guard = host.context(&path)?;
        crate::signatures::arch_of(ctx_guard.get_info()?.e_machine)
    };
    let mut libraries_used: Vec<String> = Vec::new();
    let file = if signature_arg.trim_start().starts_with('{') {
        crate::signatures::from_json(&signature_arg)?
    } else if let Some(named) = named_signature_libraries(&signature_arg) {
        let (used, file) = load_signature_libraries(named?, arch)?;
        libraries_used = used;
        file
    } else {
        // Same confinement as every other path: relative to the home folder,
        // and never outside it. This read used the raw argument, so a bare
        // name was opened against the process cwd (`/` on Android) and an
        // absolute path could read any file the app can.
        let signature_path = resolve_path(&signature_arg, "signatures")?;
        crate::signatures::read(std::path::Path::new(&signature_path))?
    };
    let apply = optional_bool(args, "apply", false);
    let limit = optional_usize(args, "limit", 200)?.min(5000);
    let mut ctx_guard = host.context_mut(&path)?;
    let ctx = &mut *ctx_guard;
    if file.arch != arch {
        return Err(format!(
            "these signatures are for {}, the binary is {arch}",
            file.arch
        ));
    }
    let report = crate::signatures::identify(ctx, &file, apply);
    // Nothing is renamed by a stopped run; one that got to rename is complete.
    if report.renamed == 0 {
        crate::request::check()?;
    }
    let matches: Vec<Value> = report
        .matches
        .iter()
        .take(limit)
        .map(|m| {
            json!({"address": hex(m.address), "from": m.from, "to": m.to, "by": m.by,
                   "library": m.library})
        })
        .collect();
    Ok(json!({
        "libraries": libraries_used,
        "considered": report.considered,
        "matched": report.matches.len(),
        "renamed": report.renamed,
        "returned": matches.len(),
        "matches": matches,
    })
    .to_string())
}

fn tool_diff_builds(host: &Host, args: &Value) -> Result<String, String> {
    let old_path = dir_arg(args, "old")?;
    let new_path = dir_arg(args, "new")?;
    let options = crate::diff::DiffOptions::from_args(args)?;
    let bundles = (is_hermes_bundle(&old_path), is_hermes_bundle(&new_path));
    if bundles.0 != bundles.1 {
        return Err("one file is a Hermes bundle and the other is not".to_string());
    }
    if bundles.1 {
        let new = host.bundle(&new_path)?;
        let old = HermesBundle::open_path(&old_path, "")?;
        let paths = (old_path.as_str(), new_path.as_str());
        let report = crate::diff::diff_bundles(&old, &new, paths, &options)?;
        return serde_json::to_string(&report)
            .map_err(|e| format!("cannot encode the build diff: {e}"));
    }
    // The newer build goes through the shared parse cache; the older one is
    // opened directly so a client can diff a file against itself without two
    // locks on one slot.
    let new_guard = host.context(&new_path)?;
    let old_ctx = crate::elf_parser::ElfContext::open(&old_path)?;
    let report = crate::diff::diff_builds(&old_ctx, &new_guard, &options)?;
    crate::request::check()?;
    serde_json::to_string(&report).map_err(|e| format!("cannot encode the build diff: {e}"))
}

fn tool_run_plugin(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let plugin = string_arg(args, "plugin")?;
    let manifest = if plugin.trim_start().starts_with('{') {
        plugin
    } else {
        // An installed plugin id first, then a manifest file. The file is
        // resolved like every other path (relative to the home folder, never
        // outside it); it used to be read as given, from the process cwd.
        match plugin_manifest_by_id(&plugin) {
            Ok(text) => text,
            Err(lookup_error) => {
                let manifest_path = resolve_path(&plugin, "plugin")
                    .map_err(|path_error| format!("{lookup_error}; {path_error}"))?;
                std::fs::read_to_string(&manifest_path).map_err(|read_error| {
                    format!("cannot read plugin '{manifest_path}': {read_error}; {lookup_error}")
                })?
            }
        }
    };
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let report = crate::plugins::run_plugin(ctx, &manifest);
    crate::request::check()?;
    match report.error {
        // One bad rule does not hide what the others found: the reply then has
        // both, and `error` says what is missing.
        Some(error) if report.findings.is_empty() => Err(error),
        _ => serde_json::to_string(&report).map_err(|e| e.to_string()),
    }
}

fn tool_read_bytes(host: &Host, args: &Value) -> Result<String, String> {
    let path = file_arg(args)?;
    let address = address_arg(args, "address")?;
    let length = optional_usize(args, "length", 64)?.min(4096);
    let ctx_guard = host.context(&path)?;
    let ctx = &*ctx_guard;
    let mapped = ctx
        .vaddr_to_offset(address)
        .ok_or_else(|| format!("{} is not mapped in any program segment", hex(address)))?;
    let offset = usize::try_from(mapped).map_err(|_| "file offset is too large")?;
    let end = offset.saturating_add(length).min(ctx.raw.len());
    let bytes = ctx
        .raw
        .get(offset..end)
        .ok_or_else(|| format!("{} lies past the end of the file", hex(address)))?;
    let hex_bytes: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let ascii: String = bytes
        .iter()
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            }
        })
        .collect();
    Ok(json!({
        "address": hex(address),
        "file_offset": hex(offset as u64),
        "length": bytes.len(),
        "hex": hex_bytes.join(" "),
        "ascii": ascii,
    })
    .to_string())
}

/// Serve MCP on stdin/stdout: one JSON-RPC message per line, one response line
/// per request. This is the transport desktop clients launch the binary with.
pub fn serve_stdio() -> std::io::Result<()> {
    let input = std::io::BufReader::new(std::io::stdin());
    serve_lines(input, &mut std::io::stdout())
}

/// The stdio loop over any pair of streams. Requests run one at a time, in
/// order. Lines are read on another thread meanwhile, so that a
/// `notifications/cancelled` reaches the call that is running.
pub fn serve_lines(
    mut input: impl BufRead + Send + 'static,
    output: &mut impl Write,
) -> std::io::Result<()> {
    let sessions = SessionManager::for_one_client();
    let host = sessions.default_host();
    let (sender, lines) = std::sync::mpsc::channel::<std::io::Result<String>>();
    // Requests canceled before their turn came.
    let dropped: Arc<Mutex<Vec<Value>>> = Arc::default();
    let reader_host = Arc::clone(&host);
    let reader_dropped = Arc::clone(&dropped);
    std::thread::spawn(move || {
        let mut line = Vec::new();
        loop {
            line.clear();
            match input.read_until(b'\n', &mut line) {
                Ok(0) => return,
                Ok(_) => {}
                Err(error) => {
                    let _ = sender.send(Err(error));
                    return;
                }
            }
            let text = String::from_utf8_lossy(&line).into_owned();
            if let Some(id) = canceled_id(&text) {
                if crate::request::cancel_in(reader_host.session(), &id) == 0 {
                    let mut dropped = reader_dropped.lock().unwrap_or_else(|p| p.into_inner());
                    // An id that already finished never comes back; keep only
                    // the newest so such cancels cannot pile up.
                    if dropped.len() == 64 {
                        dropped.remove(0);
                    }
                    dropped.push(id);
                }
                continue;
            }
            if sender.send(Ok(text)).is_err() {
                return;
            }
        }
    });
    for line in lines {
        let line = line?;
        {
            let mut dropped = dropped.lock().unwrap_or_else(|p| p.into_inner());
            if !dropped.is_empty() {
                let id = serde_json::from_str::<Value>(&line)
                    .ok()
                    .and_then(|message| message.get("id").cloned());
                if let Some(index) = dropped.iter().position(|other| Some(other) == id.as_ref()) {
                    dropped.remove(index);
                    continue;
                }
            }
        }
        if let Some(response) = handle_message(&host, &line) {
            output.write_all(response.as_bytes())?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
    Ok(())
}

/// The request id in a `notifications/cancelled` line.
fn canceled_id(line: &str) -> Option<Value> {
    if !line.contains("notifications/cancelled") {
        return None;
    }
    let message: Value = serde_json::from_str(line).ok()?;
    if message.get("id").is_some() || message.get("method")? != "notifications/cancelled" {
        return None;
    }
    message.pointer("/params/requestId").cloned()
}

/// Serve MCP over Streamable HTTP at `http://<addr>/mcp`.
///
/// Each `initialize` creates a client session whose id is returned in the
/// `Mcp-Session-Id` response header. Requests carrying that header run in the
/// session's own cache view (the parse is shared, patches and renames are
/// not), an unknown id gets 404 so the client initializes again, and
/// `DELETE /mcp` ends the session. Requests without the header keep using
/// the default session, as does stdio. A request that names revision
/// 2026-07-28 in its `_meta` has no session at all ([`stateless`]). Bodies come with `Content-Length` or
/// `Transfer-Encoding: chunked` (16 MiB either way); compressed bodies get
/// 415, other transfer codings 501. At most [`MAX_HTTP_CONNECTIONS`]
/// connections and [`MAX_SSE_STREAMS`] idle event streams are served at once;
/// past that the connection that has been sending its request the longest is
/// closed ([`Arriving`]), and with none a client gets 503 with `Retry-After`.
/// Without a token this must
/// stay bound to loopback; the in-app server passes one unless the user turns
/// auth off, and then may listen on the LAN.
///
/// Here `token` is what clients must send, if anything. An address other
/// machines can reach is refused without one.
pub fn serve_http(addr: &str, token: Option<&str>) -> std::io::Result<()> {
    let token = token.map(str::trim).filter(|token| !token.is_empty());
    let listener = TcpListener::bind(addr)?;
    let bound = listener.local_addr()?;
    if token.is_none() && !bound.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{bound} is open to the network: set ELFTRACE_MCP_TOKEN to a token that clients must send, or use 127.0.0.1"),
        ));
    }
    eprintln!("elftrace-mcp: listening on http://{bound}/mcp");
    let token = token.map(|token| Arc::new(token.to_string()));
    serve_listener(listener, Arc::new(SessionManager::new()), token, None)
}

/// Accept loop split out from [`serve_http`] so tests can bind port 0 and keep
/// the listener that was actually bound.
pub fn serve_http_listener(listener: TcpListener) -> std::io::Result<()> {
    serve_listener(listener, Arc::new(SessionManager::new()), None, None)
}

/// The in-app server's client sessions. They outlive the listener, so changing
/// the port, the token switch or the home folder (which restarts the listener)
/// keeps unsaved MCP patches and renames instead of starting from an empty
/// cache.
fn app_sessions() -> Arc<SessionManager> {
    static APP_SESSIONS: std::sync::OnceLock<Arc<SessionManager>> = std::sync::OnceLock::new();
    Arc::clone(APP_SESSIONS.get_or_init(|| Arc::new(SessionManager::new())))
}

/// What the in-app server is doing right now, for the app's MCP dialog: the
/// running tool calls (with progress) and the files its sessions hold. Same
/// data as the `server_status` tool, without a round trip over HTTP.
pub fn app_activity() -> Value {
    json!({
        "running": crate::request::running_all()
            .into_iter()
            .map(|call| call.to_json())
            .collect::<Vec<_>>(),
        "open_files": app_sessions().all_open_files(),
    })
}

/// Counts a running connection (or event stream) until dropped.
struct Admission(&'static AtomicUsize);

impl Admission {
    /// Take one of `limit` places, or `None` when all are taken.
    fn try_take(counter: &'static AtomicUsize, limit: usize) -> Option<Self> {
        let mut running = counter.load(Ordering::Acquire);
        loop {
            if running >= limit {
                return None;
            }
            match counter.compare_exchange_weak(
                running,
                running + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Admission(counter)),
                Err(now) => running = now,
            }
        }
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A connection whose request has not fully arrived yet. Listed oldest first,
/// so when every place is taken the one that has been sending the longest makes
/// room: sockets that trickle bytes cannot keep other clients out.
struct Arriving(u64);

static ARRIVING: Mutex<Vec<(u64, TcpStream)>> = Mutex::new(Vec::new());

impl Arriving {
    fn list() -> std::sync::MutexGuard<'static, Vec<(u64, TcpStream)>> {
        ARRIVING.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn new(stream: &TcpStream) -> std::io::Result<Self> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        Self::list().push((id, stream.try_clone()?));
        Ok(Arriving(id))
    }

    /// Close the oldest one. False when every client has sent its request.
    fn close_oldest() -> bool {
        let mut list = Self::list();
        if list.is_empty() {
            return false;
        }
        let (_, stream) = list.remove(0);
        let _ = stream.shutdown(std::net::Shutdown::Both);
        true
    }
}

impl Drop for Arriving {
    fn drop(&mut self) {
        Self::list().retain(|(id, _)| *id != self.0);
    }
}

/// A place for a new connection, made free if need be.
fn admit() -> Option<Admission> {
    let take = || Admission::try_take(&OPEN_CONNECTIONS, MAX_HTTP_CONNECTIONS);
    if let Some(place) = take() {
        return Some(place);
    }
    if !Arriving::close_oldest() {
        return None;
    }
    // Its thread wakes from the read at once and gives the place back.
    for _ in 0..50 {
        std::thread::sleep(Duration::from_millis(5));
        if let Some(place) = take() {
            return Some(place);
        }
    }
    None
}

static OPEN_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static OPEN_SSE_STREAMS: AtomicUsize = AtomicUsize::new(0);

/// Shared accept loop. `token` turns on bearer auth; `stop` switches the
/// listener to non-blocking and makes the loop exit once the flag is set, which
/// is how the in-app toggle shuts the server down.
fn serve_listener(
    listener: TcpListener,
    sessions: Arc<SessionManager>,
    token: Option<Arc<String>>,
    stop: Option<Arc<AtomicBool>>,
) -> std::io::Result<()> {
    if stop.is_some() {
        listener.set_nonblocking(true)?;
    }
    loop {
        if let Some(stop) = &stop {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
        }
        let stream = match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                stream
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            // Out of file descriptors (EMFILE) and similar: back off. A bare
            // `continue` spun at full speed on a blocking listener, since the
            // pending connection that caused the error stays queued.
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let Some(admission) = admit() else {
            let mut stream = stream;
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let _ = write_response(&mut stream, 503, "too many open connections; retry shortly");
            continue;
        };
        let Ok(arriving) = Arriving::new(&stream) else {
            continue;
        };
        let sessions = Arc::clone(&sessions);
        let token = token.clone();
        let stop = stop.clone();
        std::thread::spawn(move || {
            let _admission = admission;
            if let Err(e) = handle_connection(
                stream,
                arriving,
                &sessions,
                token.as_ref().map(|t| t.as_str()),
                stop.as_deref(),
            ) {
                eprintln!("elftrace-mcp: connection error: {e}");
            }
        });
    }
}

struct RunningServer {
    url: String,
    stop: Arc<AtomicBool>,
    /// Whether auth is on for this instance.
    auth: bool,
    /// The accept loop, joined on stop/restart so the listening socket is
    /// closed before the next bind tries the same port.
    thread: Option<std::thread::JoinHandle<()>>,
}

static RUNNING: Mutex<Option<RunningServer>> = Mutex::new(None);

/// The file the app currently has open. Tools then work without a `path`, which
/// is how an agent asks about "the binary on screen" instead of guessing where
/// the app put it.
static CURRENT_FILE: Mutex<Option<String>> = Mutex::new(None);

/// The name the user sees for the open file. The cache copy is named by its
/// content hash, which tells a person or an agent nothing about which binary
/// it is.
static CURRENT_NAME: Mutex<Option<String>> = Mutex::new(None);

/// Whether the open file is an ELF or a Hermes bundle, decided once when it
/// opens. `current_file` reports it so an agent picks the right tool set, and so
/// an HBC tool called with no `path` can say why the open ELF is not one.
static CURRENT_KIND: Mutex<Option<&'static str>> = Mutex::new(None);

/// Record (or clear, with `None`) the file the app has open.
pub fn set_current_file(path: Option<String>) {
    let path = path.filter(|path| !path.trim().is_empty());
    // Reads the file, so before the lock that every tool call takes.
    let kind = path.as_deref().map(|path| {
        if is_hermes_bundle(path) {
            "hermes"
        } else {
            "elf"
        }
    });
    let mut current = match CURRENT_FILE.lock() {
        Ok(current) => current,
        Err(poisoned) => poisoned.into_inner(),
    };
    *current = path;
    if current.is_none() {
        set_current_name(None);
    }
    drop(current);
    let mut current_kind = match CURRENT_KIND.lock() {
        Ok(kind) => kind,
        Err(poisoned) => poisoned.into_inner(),
    };
    *current_kind = kind;
}

/// `"elf"` or `"hermes"` for the open file, `None` when nothing is open.
pub fn current_file_kind() -> Option<&'static str> {
    match CURRENT_KIND.lock() {
        Ok(kind) => *kind,
        Err(poisoned) => *poisoned.into_inner(),
    }
}

/// Record (or clear, with `None`) the display name of the open file.
pub fn set_current_name(name: Option<String>) {
    let mut current = match CURRENT_NAME.lock() {
        Ok(current) => current,
        Err(poisoned) => poisoned.into_inner(),
    };
    *current = name.filter(|name| !name.trim().is_empty());
}

/// Record the open file and the name the user sees for it in one call.
pub fn set_current_file_named(path: Option<String>, name: Option<String>) {
    set_current_file(path);
    set_current_name(name);
}

/// Path of the file the app has open, if any.
pub fn current_file() -> Option<String> {
    match CURRENT_FILE.lock() {
        Ok(current) => current.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

/// Display name of `path` when it is the open file. `None` for any other path,
/// so a caller that names a different file keeps getting a name derived from it.
fn open_file_name(path: &str) -> Option<String> {
    let open = current_file();
    let name = match CURRENT_NAME.lock() {
        Ok(current) => current.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };
    name_for_open(path, open.as_deref(), name.as_deref())
}

/// The name the user sees for `path`, and only when `path` is the open file.
fn name_for_open(path: &str, open: Option<&str>, name: Option<&str>) -> Option<String> {
    if open != Some(path) {
        return None;
    }
    name.filter(|name| !name.trim().is_empty())
        .map(str::to_string)
}

/// The one folder the AI may read and write: the home folder the user picks in
/// the MCP server settings. Everything outside it is denied.
static HOME_DIR: Mutex<Option<String>> = Mutex::new(None);

/// Whether `path` is `dir` or lies below it, compared lexically so `..` cannot
/// climb out and no filesystem access is needed.
fn path_within(path: &str, dir: &str) -> bool {
    fn parts(p: &str) -> Vec<&str> {
        let mut out = Vec::new();
        for part in p.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    out.pop();
                }
                other => out.push(other),
            }
        }
        out
    }
    let dir = parts(dir);
    let path = parts(path);
    // `>=`: the home folder itself is inside it (`apk_batch "."` or the home
    // path). `>` refused it while every subfolder was accepted.
    !dir.is_empty() && path.len() >= dir.len() && path.starts_with(&dir)
}

/// Record (or clear, with `None`) the home folder.
pub fn set_home_dir(dir: Option<String>) {
    let mut current = match HOME_DIR.lock() {
        Ok(current) => current,
        Err(poisoned) => poisoned.into_inner(),
    };
    *current = dir.filter(|dir| !dir.trim().is_empty());
}

/// The home folder, if the app registered one.
pub fn home_dir() -> Option<String> {
    match HOME_DIR.lock() {
        Ok(current) => current.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

/// Write a tool's output file and return the path. Inside the app every write
/// lands in the MCP home folder, the only tree the AI may write: a bare name
/// goes to its root and a full path must already lie inside it. A desktop build
/// with no home folder writes the path as given.
fn write_output(
    input: Option<&str>,
    raw: &str,
    default_name: &str,
    bytes: &[u8],
) -> Result<String, String> {
    let target = output_target(input, raw, default_name)?;
    write_file(&target, bytes)?;
    Ok(target.to_string_lossy().into_owned())
}

/// Where [`write_output`] writes.
fn output_target(
    input: Option<&str>,
    raw: &str,
    default_name: &str,
) -> Result<std::path::PathBuf, String> {
    let raw = raw.trim();
    let name = if raw.is_empty() { default_name } else { raw };
    let target = if home_dir().is_some() {
        let path = resolve_path(name, "output")?;
        if input.is_some_and(|input| same_file(input, &path)) {
            return Err(
                "refusing to overwrite the input file; choose another output path".to_string(),
            );
        }
        std::path::PathBuf::from(path)
    } else {
        let name = expand_tilde(name);
        if input.is_some_and(|input| same_file(input, &name)) {
            return Err(
                "refusing to overwrite the input file; choose another output path".to_string(),
            );
        }
        std::path::PathBuf::from(name)
    };
    Ok(target)
}

/// Write a file by filling a temporary one beside it and renaming that over
/// the target. A target some session has mapped keeps its old bytes for that
/// session; truncating it in place would crash the server with SIGBUS on the
/// next read, and a failed write would leave half a file.
fn write_file(target: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    write_file_with(target, |file| {
        file.write_all(bytes).map_err(|e| write_failure(target, &e))
    })
}

/// [`write_file`] for output that is produced piece by piece. When `fill`
/// fails, the target keeps what it had.
fn write_file_with<T>(
    target: &std::path::Path,
    fill: impl FnOnce(&mut dyn Write) -> Result<T, String>,
) -> Result<T, String> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    // A symlink keeps pointing where it did: its target is what gets replaced.
    let target = &std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let existing = std::fs::metadata(target).ok();
    if existing.as_ref().is_some_and(|meta| meta.is_dir()) {
        return Err(format!("cannot write {}: it is a folder", target.display()));
    }
    if existing.as_ref().is_some_and(|meta| !meta.is_file()) {
        // A device or pipe cannot be replaced by a rename.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(target)
            .map_err(|e| write_failure(target, &e))?;
        return fill(&mut file);
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| write_failure(parent, &e))?;
    }
    let temporary = target.with_file_name(format!(
        ".elftrace-{}-{}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let written = std::fs::File::create(&temporary)
        .map_err(|e| write_failure(target, &e))
        .and_then(|file| {
            let mut out = std::io::BufWriter::new(file);
            let value = fill(&mut out)?;
            out.flush().map_err(|e| write_failure(target, &e))?;
            if let Some(meta) = &existing {
                // Shared storage on Android has no modes to set.
                let _ = std::fs::set_permissions(&temporary, meta.permissions());
            }
            std::fs::rename(&temporary, target).map_err(|e| write_failure(target, &e))?;
            Ok(value)
        });
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

/// True when `target` names the same file as `input`. Both paths are resolved
/// through symlinks when they exist; otherwise their normalized components are
/// compared (the target is normally a file that does not exist yet).
fn same_file(input: &str, target: &str) -> bool {
    if let (Ok(a), Ok(b)) = (std::fs::canonicalize(input), std::fs::canonicalize(target)) {
        return a == b;
    }
    let normalize = |path: &str| -> Vec<std::ffi::OsString> {
        let mut parts: Vec<std::ffi::OsString> = Vec::new();
        for part in std::path::Path::new(path).components() {
            match part {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    parts.pop();
                }
                other => parts.push(other.as_os_str().to_os_string()),
            }
        }
        parts
    };
    normalize(input) == normalize(target)
}

/// A failed write: a permission denial names the one grant that fixes it.
fn write_failure(target: &std::path::Path, error: &std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        return permission_denied(&target.to_string_lossy());
    }
    format!("cannot write {}: {error}", target.display())
}

/// The file name inside `output`. Saves land in the home folder, so only a bare
/// name is accepted here; a full path is resolved and checked against the home
/// folder by the caller.
fn export_name(output: &str) -> Result<String, String> {
    let name = output.trim().replace('\\', "/");
    let valid = !name.is_empty()
        && !name.contains('/')
        && !name.contains('\0')
        && !name.contains("..")
        && name != ".";
    if !valid {
        return Err(format!(
            "'{output}' is not a file name. Pass a name such as 'libfoo_patched.so' \
             (it is saved into the MCP home folder), or an absolute path inside the home folder."
        ));
    }
    Ok(name)
}

/// `<stem>_patched.<ext>` for the file being saved, used when the client does
/// not pick a name.
fn default_output_name(path: &str) -> String {
    let file = std::path::Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "image".to_string());
    match file.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem}_patched.{ext}"),
        _ => format!("{file}_patched"),
    }
}

/// A path the caller wrote out in full. It is honored only inside the home
/// folder, which is the one tree the AI may write.
fn is_absolute_output(output: &str) -> bool {
    output.starts_with('/')
        || output.starts_with("~/")
        || (output.len() > 2 && output.as_bytes()[1] == b':' && output.as_bytes()[2] == b'\\')
}

/// Stop the server in `server` (if any) and wait for its accept loop to drop
/// the listening socket. The loop polls the stop flag every 50 ms, so this is
/// bounded; joining removes the race where a quick restart bound the port
/// while the old loop had not yet closed it.
fn stop_running(server: Option<RunningServer>) -> bool {
    let Some(server) = server else {
        return false;
    };
    server.stop.store(true, Ordering::Relaxed);
    if let Some(thread) = server.thread {
        let _ = thread.join();
    }
    true
}

/// Held while the server starts or stops. Two starts at once each took down
/// the old server and then bound a port of their own; the first of the two new
/// listeners was forgotten and nothing could stop it.
static CHANGING: Mutex<()> = Mutex::new(());

/// Start the in-app HTTP server on `addr` and return the client URL
/// (`http://<bound>/mcp`).
///
/// A non-empty `token` turns on auth: every request must present it as
/// `Authorization: Bearer <token>`, as the bare token in `Authorization`, or as
/// `X-MCP-Token`. An empty `token` serves without auth (the app's switch for
/// clients that cannot send headers); `running_auth` reports which mode is up.
/// Starting while already running stops the previous instance first.
pub fn start_server(addr: &str, token: &str) -> Result<String, String> {
    let _changing = CHANGING.lock().unwrap_or_else(|p| p.into_inner());
    // Stop and join the old server before binding. Previously this set the
    // stop flag and retried the bind for only 250 ms without waiting, so a
    // busy or slow thread could still hold the port and the start failed with
    // "Address already in use".
    let previous = RUNNING.lock().unwrap_or_else(|p| p.into_inner()).take();
    stop_running(previous);
    let mut listener = None;
    let mut last_err = String::new();
    for _ in 0..10 {
        match TcpListener::bind(addr) {
            Ok(l) => {
                listener = Some(l);
                break;
            }
            Err(e) => {
                last_err = e.to_string();
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
    }
    let listener = match listener {
        Some(l) => l,
        None => return Err(format!("cannot bind {addr}: {last_err}")),
    };
    let bound = listener.local_addr().map_err(|e| e.to_string())?;
    let url = format!("http://{bound}/mcp");

    let stop = Arc::new(AtomicBool::new(false));
    let token = token.trim();
    let auth = !token.is_empty();
    let token = auth.then(|| Arc::new(token.to_string()));
    let thread_stop = Arc::clone(&stop);
    let thread = std::thread::Builder::new()
        .name("mcp-http".into())
        .spawn(move || {
            if let Err(e) = serve_listener(listener, app_sessions(), token, Some(thread_stop)) {
                eprintln!("elftrace-mcp: server stopped: {e}");
            }
        })
        .map_err(|e| format!("cannot start the server thread: {e}"))?;

    let mut running = RUNNING.lock().unwrap_or_else(|p| p.into_inner());
    *running = Some(RunningServer {
        url: url.clone(),
        stop,
        auth,
        thread: Some(thread),
    });
    Ok(url)
}

/// Stop the in-app server if it is running. Returns whether one was running.
pub fn stop_server() -> bool {
    let _changing = CHANGING.lock().unwrap_or_else(|p| p.into_inner());
    let previous = RUNNING.lock().unwrap_or_else(|p| p.into_inner()).take();
    stop_running(previous)
}

/// URL of the running in-app server, or `None`.
pub fn running_url() -> Option<String> {
    RUNNING
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .map(|server| server.url.clone())
}

/// Whether the running server demands a token, or `None` when it is stopped.
pub fn running_auth() -> Option<bool> {
    RUNNING
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .map(|server| server.auth)
}

struct HttpRequest {
    method: String,
    path: String,
    /// Everything after `?` in the request target, without the `?`.
    query: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// `?token=`/`?key=`/`?access_token=` in the URL. Some clients drop their
    /// configured headers on the first request, and a bare 401 sends them into
    /// an OAuth flow this server does not have.
    fn query_token(&self) -> Option<&str> {
        self.query.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            match key {
                "token" | "key" | "access_token" if !value.is_empty() => Some(value),
                _ => None,
            }
        })
    }
}

fn handle_connection(
    mut stream: TcpStream,
    arriving: Arriving,
    sessions: &SessionManager,
    token: Option<&str>,
    stop: Option<&AtomicBool>,
) -> std::io::Result<()> {
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;
    let (mut request, pending) = match read_http_head(&mut stream) {
        Ok(Some(head)) => head,
        Ok(None) => return Ok(()),
        Err(error) => return answer_read_error(&mut stream, error),
    };

    // DNS-rebinding guard from the MCP spec: a browser-originated request from a
    // foreign origin must not reach this server. Loopback and private LAN
    // origins are allowed; the token is the actual gate. The `*` in the CORS
    // headers of the replies opens nothing: another origin ends here.
    if let Some(origin) = request.header("origin") {
        if !origin_is_local(origin) {
            return refuse(&mut stream, 403, "origin not allowed");
        }
    }

    // CORS preflight carries no credentials, so answer it before the bearer
    // check: a browser sends OPTIONS without Authorization and only sends the
    // real POST (which still needs the token) when the preflight succeeds.
    if request.method.eq_ignore_ascii_case("OPTIONS") {
        return write_response(&mut stream, 204, "");
    }

    // The token before the body: the in-app server may listen on Wi-Fi, where
    // a neighbor must neither read the user's binaries nor make the server
    // hold 16 MiB for each connection.
    if let Some(expected) = token {
        if !request_has_token(&request, expected) {
            return refuse(&mut stream, 401, "missing or invalid access token");
        }
    }

    match read_http_body(&mut stream, &request, pending) {
        Ok(body) => request.body = body,
        Err(error) => return answer_read_error(&mut stream, error),
    }
    drop(arriving);
    // What is left to read is whether the client hung up.
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;

    if request.method == "POST" && matches!(request.path.as_str(), "/mcp" | "/") {
        let body = serde_json::from_str::<Value>(request.body.trim());
        let asked = stateless::header_is_stateless(request.header("mcp-protocol-version"));
        // A client that opens with `initialize` wants an earlier revision,
        // whatever version its transport puts in the header.
        let stateless = match &body {
            Ok(body) => {
                stateless::is_stateless(body)
                    || (asked && body.get("method").and_then(Value::as_str) != Some("initialize"))
            }
            Err(_) => false,
        };
        if let (true, Ok(body)) = (stateless, body) {
            return serve_stateless(&mut stream, sessions, &request, &body);
        }
    }

    // `Mcp-Session-Id` selects the client session whose cache view and
    // request-id namespace this request uses. An unknown id gets 404 so the
    // client initializes again instead of silently sharing another client's
    // state, as the Streamable HTTP spec asks.
    let session_header = request
        .header("mcp-session-id")
        .map(str::trim)
        .filter(|id| !id.is_empty());
    let existing = match session_header {
        Some(id) => match sessions.get(id) {
            Some(host) => Some((id.to_string(), host)),
            None => {
                return write_response(&mut stream, 404, "unknown MCP session; initialize again")
            }
        },
        None => None,
    };

    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/mcp") | ("POST", "/") => {
            // An empty body is never a JSON-RPC message. It used to be
            // answered 202 like a notification, so a client whose body was
            // lost (or sent in a form the server did not read) waited forever.
            if request.body.trim().is_empty() {
                return write_response(&mut stream, 400, "empty request body");
            }
            // `initialize` without a session header starts a client session
            // and returns its id in the `Mcp-Session-Id` response header.
            // Requests without the header (and stdio) keep using the default
            // session, so stateless clients behave as before.
            let (session_id, host) = match existing {
                Some((id, host)) => (Some(id), host),
                None if is_initialize(&request.body) => {
                    let (id, host) = sessions.create();
                    (Some(id), host)
                }
                None => (None, sessions.default_host()),
            };
            if let Some((token, tool)) = progress_request(&request) {
                return serve_with_progress(
                    &mut stream,
                    || handle_message(&host, &request.body),
                    Some(token),
                    &tool,
                    false,
                );
            }
            let response = handle_message(&host, &request.body);
            match response {
                Some(text) => {
                    write_response_with_session(&mut stream, 200, &text, session_id.as_deref())
                }
                None => write_response_with_session(&mut stream, 202, "", session_id.as_deref()),
            }
        }
        // The spec's other GET branch: hold the connection open as a server-sent
        // event stream. Clients probe GET before POST and treat 405 as "no
        // connection", so an idle stream is what keeps them talking to us.
        ("GET", "/mcp") | ("GET", "/") => {
            match Admission::try_take(&OPEN_SSE_STREAMS, MAX_SSE_STREAMS) {
                Some(_stream_place) => serve_sse_stream(&mut stream, stop),
                None => write_response(&mut stream, 503, "too many open event streams"),
            }
        }
        // DELETE ends the client session (canceling its running calls).
        ("DELETE", "/mcp") => {
            if let Some((id, _)) = existing {
                sessions.remove(&id);
            }
            write_response(&mut stream, 204, "")
        }
        _ => write_response(&mut stream, 404, "not found"),
    }
}

/// Refuse a request whose body was not read. Closing a socket with unread data
/// resets it, and the client may then never see the answer, so take in a
/// little more first.
fn refuse(stream: &mut TcpStream, status: u16, message: &str) -> std::io::Result<()> {
    write_response(stream, status, message)?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut chunk = [0u8; 8192];
    for _ in 0..128 {
        match read_before(stream, &mut chunk, deadline) {
            Ok(read) if read > 0 => {}
            _ => break,
        }
    }
    Ok(())
}

fn answer_read_error(stream: &mut TcpStream, error: ReadError) -> std::io::Result<()> {
    match error {
        ReadError::Reject(status, message) => write_response(stream, status, &message),
        ReadError::Io(error) => Err(error),
    }
}

/// Answer a request of revision 2026-07-28. No session is read or issued; the
/// request id belongs to this connection alone, because closing it is how
/// such a client cancels.
fn serve_stateless(
    stream: &mut TcpStream,
    sessions: &SessionManager,
    request: &HttpRequest,
    message: &Value,
) -> std::io::Result<()> {
    if message.is_object() && message.get("id").is_none() {
        return write_response(stream, 202, "");
    }
    if let Err(error) = stateless::check_http(message, |name| request.header(name)) {
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        return write_json(stream, 400, &failed(id, error).to_string());
    }
    static CONNECTION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let caller = format!("http-{}", CONNECTION.fetch_add(1, Ordering::Relaxed));
    let host = sessions.default_host();
    let answer = || handle_one(&host, &caller, message);
    let streams = request
        .header("accept")
        .is_some_and(|accept| accept.contains("text/event-stream"));
    if streams && message.get("method").and_then(Value::as_str) == Some("tools/call") {
        return serve_with_progress(
            stream,
            || answer().map(|response| response.to_string()),
            message.pointer("/params/_meta/progressToken").cloned(),
            message
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            true,
        );
    }
    match answer() {
        Some(response) => write_json(
            stream,
            stateless::http_status(&response),
            &response.to_string(),
        ),
        None => write_response(stream, 202, ""),
    }
}

/// True when a request body carries an `initialize` method call (a single
/// JSON object, not a batch).
fn is_initialize(body: &str) -> bool {
    serde_json::from_str::<Value>(body.trim())
        .ok()
        .is_some_and(|value| value.get("method").and_then(Value::as_str) == Some("initialize"))
}

/// Accepts `Authorization: Bearer <token>`, the bare token in `Authorization`
/// (clients whose header field is filled in by hand), and `X-MCP-Token`.
fn request_has_token(request: &HttpRequest, expected: &str) -> bool {
    let presented = request
        .header("authorization")
        .map(|value| {
            let value = value.trim();
            // `get(..7)` instead of `value[..7]`: a client can send a header
            // whose 7th byte splits a multi-byte character, and slicing by a
            // non-boundary index panics the connection thread.
            match value.get(..7) {
                Some(prefix) if prefix.eq_ignore_ascii_case("bearer ") => value[7..].trim(),
                _ => value,
            }
        })
        .or_else(|| request.header("x-mcp-token"))
        .or_else(|| request.query_token())
        .unwrap_or_default()
        .trim();
    // Length-independent comparison so a wrong token leaks no timing signal.
    let (a, b) = (presented.as_bytes(), expected.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn origin_is_local(origin: &str) -> bool {
    // Parse the authority strictly. The previous byte-filtering parser turned
    // `http://192.168.1.42.evil.com` into [192, 168, 1, 42] and accepted it,
    // so a page on a rebinding domain could pass the DNS-rebinding guard.
    let Some((_, authority)) = origin.split_once("://") else {
        return false;
    };
    let authority = authority.split('/').next().unwrap_or_default();
    let host = if let Some(rest) = authority.strip_prefix('[') {
        // IPv6 literal: [::1] or [::1]:8080. Nothing may follow the bracket
        // except an optional all-digit port.
        let Some((host, tail)) = rest.split_once(']') else {
            return false;
        };
        if !tail.is_empty() {
            let Some(port) = tail.strip_prefix(':') else {
                return false;
            };
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        host
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if !port.is_empty() && !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        host
    } else {
        authority
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return ip.is_loopback() || ip.is_private() || ip.is_unspecified();
    }
    if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        return ip.is_loopback() || ip.is_unspecified();
    }
    false
}

/// Why a request could not be read: a status to send back, or a socket error
/// (the peer is gone, so there is nobody to answer).
enum ReadError {
    Reject(u16, String),
    Io(std::io::Error),
}

impl From<std::io::Error> for ReadError {
    fn from(error: std::io::Error) -> Self {
        ReadError::Io(error)
    }
}

fn reject(status: u16, message: impl Into<String>) -> ReadError {
    ReadError::Reject(status, message.into())
}

/// Read once, failing at `deadline` however steadily the bytes arrive.
fn read_before(
    stream: &mut TcpStream,
    chunk: &mut [u8],
    deadline: Instant,
) -> std::io::Result<usize> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "the request took too long to arrive",
        ));
    }
    stream.set_read_timeout(Some(left))?;
    stream.read(chunk)
}

/// The bytes after the header block, then the socket.
struct BodyReader<'a> {
    deadline: Instant,
    pending: Vec<u8>,
    position: usize,
    stream: &'a mut TcpStream,
}

impl BodyReader<'_> {
    /// One more byte, or `None` at end of stream.
    fn byte(&mut self) -> std::io::Result<Option<u8>> {
        if self.position == self.pending.len() {
            let mut chunk = [0u8; 8192];
            let read = read_before(self.stream, &mut chunk, self.deadline)?;
            if read == 0 {
                return Ok(None);
            }
            self.pending.clear();
            self.pending.extend_from_slice(&chunk[..read]);
            self.position = 0;
        }
        let byte = self.pending[self.position];
        self.position += 1;
        Ok(Some(byte))
    }

    /// Exactly `count` bytes appended to `out`; false if the stream ended first.
    fn take(&mut self, count: usize, out: &mut Vec<u8>) -> std::io::Result<bool> {
        let mut left = count;
        while left > 0 {
            if self.position < self.pending.len() {
                let available = (self.pending.len() - self.position).min(left);
                out.extend_from_slice(&self.pending[self.position..self.position + available]);
                self.position += available;
                left -= available;
                continue;
            }
            match self.byte()? {
                Some(byte) => {
                    out.push(byte);
                    left -= 1;
                }
                None => return Ok(false),
            }
        }
        Ok(true)
    }

    /// One CRLF-terminated line (without the CRLF), at most `limit` bytes.
    fn line(&mut self, limit: usize) -> Result<String, ReadError> {
        let mut line = Vec::new();
        loop {
            match self.byte()? {
                None => return Err(reject(400, "request body ended inside a chunk header")),
                Some(b'\n') => {
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    return Ok(String::from_utf8_lossy(&line).into_owned());
                }
                Some(byte) => {
                    line.push(byte);
                    if line.len() > limit {
                        return Err(reject(400, "chunk header line too long"));
                    }
                }
            }
        }
    }
}

/// Decode a `Transfer-Encoding: chunked` body, capped at [`MAX_HTTP_BODY`].
fn read_chunked(reader: &mut BodyReader) -> Result<Vec<u8>, ReadError> {
    let mut body = Vec::new();
    loop {
        let line = reader.line(1024)?;
        // Chunk extensions (`;name=value`) are allowed and ignored.
        let size_text = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| reject(400, format!("bad chunk size '{size_text}'")))?;
        if size == 0 {
            // Trailer fields until the empty line, a bounded number of them so
            // an endless trailer cannot hold the connection thread.
            for _ in 0..64 {
                if reader.line(8192)?.is_empty() {
                    return Ok(body);
                }
            }
            return Err(reject(431, "too many trailer fields"));
        }
        if body.len().saturating_add(size) > MAX_HTTP_BODY {
            return Err(reject(413, "request body too large"));
        }
        if !reader.take(size, &mut body)? {
            return Err(reject(400, "request body ended inside a chunk"));
        }
        if !reader.line(2)?.is_empty() {
            return Err(reject(400, "chunk data is not followed by CRLF"));
        }
    }
}

/// The request line and headers, with an empty body, and the bytes of the body
/// that came along. `None` when the client closed without asking anything.
fn read_http_head(stream: &mut TcpStream) -> Result<Option<(HttpRequest, Vec<u8>)>, ReadError> {
    let deadline = Instant::now() + MAX_HEAD_TIME;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buffer) {
            break pos;
        }
        let read = read_before(stream, &mut chunk, deadline)?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&chunk[..read]);
        // Body bytes may arrive in the same read as the headers, so only a
        // buffer still without the blank line counts against the limit.
        if buffer.len() > MAX_HTTP_HEADER + chunk.len() && find_header_end(&buffer).is_none() {
            return Err(reject(431, "request headers too large"));
        }
    };

    let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or("/");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = path.to_string();
    let query = query.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            Some((key.trim().to_string(), value.trim().to_string()))
        })
        .collect();
    let request = HttpRequest {
        method,
        path,
        query,
        headers,
        body: String::new(),
    };
    Ok(Some((request, buffer.split_off(header_end + 4))))
}

/// The body of `request`; `pending` is what arrived with the headers.
fn read_http_body(
    stream: &mut TcpStream,
    request: &HttpRequest,
    pending: Vec<u8>,
) -> Result<String, ReadError> {
    let values = |name: &str| -> Vec<&str> {
        request
            .headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    };

    // Compressed bodies are not decoded; say so instead of parsing garbage.
    if let Some(encoding) = values("content-encoding")
        .into_iter()
        .find(|value| !value.eq_ignore_ascii_case("identity"))
    {
        return Err(reject(
            415,
            format!("Content-Encoding '{encoding}' is not supported; send the body uncompressed"),
        ));
    }

    let mut reader = BodyReader {
        deadline: Instant::now() + MAX_BODY_TIME,
        pending,
        position: 0,
        stream,
    };
    let transfer: Vec<&str> = values("transfer-encoding");
    let body = if !transfer.is_empty() {
        let codings: Vec<String> = transfer
            .iter()
            .flat_map(|value| value.split(','))
            .map(|coding| coding.trim().to_ascii_lowercase())
            .filter(|coding| !coding.is_empty())
            .collect();
        if codings.as_slice() != ["chunked"] {
            return Err(reject(
                501,
                format!(
                    "Transfer-Encoding '{}' is not supported; use chunked or Content-Length",
                    codings.join(", ")
                ),
            ));
        }
        // RFC 9112: with chunked, a Content-Length must be ignored; a client
        // that sends both is suspect, so refuse it rather than guess.
        if !values("content-length").is_empty() {
            return Err(reject(
                400,
                "both Transfer-Encoding and Content-Length given",
            ));
        }
        read_chunked(&mut reader)?
    } else {
        let lengths = values("content-length");
        let content_length = match lengths.first() {
            None => 0,
            Some(first) => {
                let parsed = first
                    .parse::<usize>()
                    .map_err(|_| reject(400, format!("bad Content-Length '{first}'")))?;
                if lengths.iter().any(|other| other.trim() != first.trim()) {
                    return Err(reject(400, "conflicting Content-Length headers"));
                }
                parsed
            }
        };
        if content_length > MAX_HTTP_BODY {
            return Err(reject(413, "request body too large"));
        }
        let mut body = Vec::with_capacity(content_length.min(1 << 20));
        if !reader.take(content_length, &mut body)? {
            // The peer closed early. Handling a cut JSON body would answer a
            // different request than the one sent.
            return Err(reject(
                400,
                format!(
                    "request body ended after {} of {content_length} bytes",
                    body.len()
                ),
            ));
        }
        body
    };

    Ok(String::from_utf8_lossy(&body).into_owned())
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Holds the connection open as a `text/event-stream`, which is what the MCP
/// spec expects for server-initiated messages. Nothing is queued on it yet, so
/// it carries keep-alive comments only; the point is that a client probing GET
/// sees a live stream instead of a 405.
fn serve_sse_stream(stream: &mut TcpStream, stop: Option<&AtomicBool>) -> std::io::Result<()> {
    let header = "HTTP/1.1 200 OK\r\n\
         Content-Type: text/event-stream\r\n\
         Cache-Control: no-cache\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Connection: close\r\n\r\n";
    stream.write_all(header.as_bytes())?;
    stream.write_all(b": stream open\n\n")?;
    stream.flush()?;
    loop {
        if let Some(stop) = stop {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_secs(2));
        if stream
            .write_all(b": keep-alive\n\n")
            .and_then(|_| stream.flush())
            .is_err()
        {
            return Ok(());
        }
    }
}

/// A `tools/call` whose client asked for progress (`params._meta.progressToken`)
/// and accepts an event stream: `(token, tool name)`.
fn progress_request(request: &HttpRequest) -> Option<(Value, String)> {
    let accepts_sse = request
        .header("accept")
        .is_some_and(|accept| accept.contains("text/event-stream"));
    if !accepts_sse {
        return None;
    }
    let body: Value = serde_json::from_str(request.body.trim()).ok()?;
    if body.get("method").and_then(Value::as_str) != Some("tools/call") || body.get("id").is_none()
    {
        return None;
    }
    let token = body.pointer("/params/_meta/progressToken")?.clone();
    let tool = body
        .pointer("/params/name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Some((token, tool))
}

/// Answer a `tools/call` as an event stream: a `notifications/progress` every
/// second while the tool runs (work done and total when the tool reports
/// them, else seconds elapsed), then the response. Clients that reset their
/// timeout on progress therefore keep waiting for a long decompile instead of
/// giving up. If the client hangs up, the request is canceled. Without a
/// `token` the stream carries only comments, which still notice that. With
/// `quick`, an answer that is ready within a second is sent as plain JSON.
fn serve_with_progress(
    stream: &mut TcpStream,
    answer: impl FnOnce() -> Option<String> + Send,
    token: Option<Value>,
    tool: &str,
    quick: bool,
) -> std::io::Result<()> {
    let header = "HTTP/1.1 200 OK\r\n\
         Content-Type: text/event-stream\r\n\
         Cache-Control: no-cache\r\n\
         X-Accel-Buffering: no\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Connection: close\r\n\r\n";
    let state = crate::request::RequestState::new(tool);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let worker_state = std::sync::Arc::clone(&state);
        scope.spawn(move || {
            let response = crate::request::with_request(&worker_state, answer);
            let _ = tx.send(response);
        });
        if quick {
            if let Ok(Some(response)) = rx.recv_timeout(Duration::from_secs(1)) {
                return write_json(stream, 200, &response);
            }
        }
        let mut connected = stream
            .write_all(header.as_bytes())
            .and_then(|_| stream.flush())
            .is_ok();
        let mut last_sent = 0u64;
        let response = loop {
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(response) => break response,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break None,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if !connected {
                        continue;
                    }
                    let (done, total, message) = state.progress();
                    let elapsed = state.started.elapsed().as_secs();
                    // `progress` must grow: work done when the tool counts it,
                    // otherwise seconds elapsed.
                    let value = if total > 0 { done } else { elapsed }.max(last_sent);
                    last_sent = value;
                    let Some(token) = &token else {
                        if stream
                            .write_all(b": working\n\n")
                            .and_then(|_| stream.flush())
                            .is_err()
                        {
                            connected = false;
                            state.cancel();
                        }
                        continue;
                    };
                    let mut params = json!({
                        "progressToken": token,
                        "progress": value,
                        "message": if message.is_empty() {
                            format!("{tool}: running for {elapsed}s")
                        } else {
                            format!("{message} ({elapsed}s)")
                        },
                    });
                    if total > 0 {
                        params["total"] = json!(total);
                    }
                    let event = json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": params});
                    if stream
                        .write_all(format!("event: message\ndata: {event}\n\n").as_bytes())
                        .and_then(|_| stream.flush())
                        .is_err()
                    {
                        // Nobody is waiting for the answer any more.
                        connected = false;
                        state.cancel();
                    }
                }
            }
        };
        if connected {
            if let Some(response) = response {
                stream.write_all(format!("event: message\ndata: {response}\n\n").as_bytes())?;
            }
            stream.flush()?;
        }
        Ok(())
    })
}

fn write_response(stream: &mut TcpStream, status: u16, body: &str) -> std::io::Result<()> {
    write_response_with_session(stream, status, body, None)
}

/// A JSON-RPC answer with a status of its own.
fn write_json(stream: &mut TcpStream, status: u16, body: &str) -> std::io::Result<()> {
    write_http(stream, status, "application/json", body, None)
}

/// Like [`write_response`], adding the `Mcp-Session-Id` header when the
/// response belongs to a client session.
fn write_response_with_session(
    stream: &mut TcpStream,
    status: u16,
    body: &str,
    session: Option<&str>,
) -> std::io::Result<()> {
    // A JSON-RPC answer is JSON; an error status carries a plain message.
    let content_type = if status == 200 {
        "application/json"
    } else {
        "text/plain; charset=utf-8"
    };
    write_http(stream, status, content_type, body, session)
}

fn write_http(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &str,
    session: Option<&str>,
) -> std::io::Result<()> {
    let session_header = match session {
        Some(id) if !id.is_empty() => format!("Mcp-Session-Id: {id}\r\n"),
        _ => String::new(),
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         {retry}\
         {session_header}\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: POST, GET, DELETE, OPTIONS\r\n\
         Access-Control-Allow-Headers: content-type, authorization, x-mcp-token, mcp-session-id, mcp-protocol-version, mcp-method, mcp-name\r\n\
         Access-Control-Expose-Headers: mcp-session-id\r\n\
         Connection: close\r\n\r\n",
        body.len(),
        reason = status_reason(status),
        retry = if status == 503 { "Retry-After: 1\r\n" } else { "" },
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

/// The reason phrase for every status this server sends. Statuses missing
/// from the old table (401 among them) went out as "401 OK".
fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_refuses_the_calls_that_write_and_no_others() {
        let none = json!({});
        for name in WRITE_TOOLS {
            let conditional = matches!(
                name,
                "emulate_function" | "identify_functions" | "cff_deflatten" | "bcf_fold"
            );
            assert_eq!(writes(name, &none), !conditional, "{name}");
        }
        assert!(!writes("patch_callers", &json!({"dry_run": true})));
        assert!(writes("patch_callers", &json!({"dry_run": false})));
        assert!(writes(
            "emulate_function",
            &json!({"output_out": "out.bin"})
        ));
        assert!(writes("identify_functions", &json!({"apply": true})));
        assert!(writes("identify_functions", &json!({"apply": "TRUE"})));
        assert!(!writes("identify_functions", &json!({"apply": false})));
        assert!(writes("cff_deflatten", &json!({"apply": true})));
        assert!(!writes("cff_deflatten", &json!({"apply": false})));
        assert!(writes("bcf_fold", &json!({"apply": true})));
        assert!(!writes("bcf_fold", &json!({})));
        assert!(!writes("decompile", &none));
    }

    #[test]
    fn parses_addresses_in_every_shape_a_model_sends() {
        assert_eq!(parse_u64("0x1000").unwrap(), 0x1000);
        assert_eq!(parse_u64("4096").unwrap(), 4096);
        assert_eq!(parse_u64("0x1_000").unwrap(), 0x1000);
        assert!(parse_u64("not-a-number").is_err());
    }

    #[test]
    fn address_argument_accepts_integer_and_string() {
        let args = json!({"address": 4096});
        assert_eq!(address_arg(&args, "address").unwrap(), 4096);
        let args = json!({"address": "0x1000"});
        assert_eq!(address_arg(&args, "address").unwrap(), 0x1000);
        assert!(address_arg(&json!({}), "address").is_err());
    }

    #[test]
    fn accepts_the_token_with_and_without_the_bearer_prefix() {
        let request = |authorization: &str| HttpRequest {
            method: "POST".into(),
            path: "/mcp".into(),
            query: String::new(),
            headers: vec![("Authorization".into(), authorization.into())],
            body: String::new(),
        };
        assert!(request_has_token(&request("Bearer s3cret"), "s3cret"));
        assert!(request_has_token(&request("bearer s3cret"), "s3cret"));
        // Clients with a hand-typed header field send the bare token.
        assert!(request_has_token(&request("s3cret"), "s3cret"));
        assert!(!request_has_token(&request("Bearer wrong"), "s3cret"));
        assert!(!request_has_token(&request(""), "s3cret"));
        // A token in the URL survives clients that drop their custom headers.
        let in_url = HttpRequest {
            method: "POST".into(),
            path: "/mcp".into(),
            query: "client=app&token=s3cret".into(),
            headers: Vec::new(),
            body: String::new(),
        };
        assert!(request_has_token(&in_url, "s3cret"));
        assert_eq!(
            HttpRequest {
                query: String::new(),
                ..in_url
            }
            .query_token(),
            None
        );
    }

    #[test]
    fn auth_header_with_multibyte_value_does_not_panic() {
        let with_header = |value: &str| HttpRequest {
            method: "POST".into(),
            path: "/mcp".into(),
            query: String::new(),
            headers: vec![("Authorization".into(), value.into())],
            body: String::new(),
        };
        // Byte index 7 splits the fourth 'é' (each is two bytes). Slicing the
        // header at a non-char boundary used to panic the connection thread.
        assert!(!request_has_token(&with_header("ééééé"), "s3cret"));
        assert!(!request_has_token(&with_header("Béarer s3cret"), "s3cret"));
    }

    #[test]
    fn a_trickle_of_bytes_does_not_extend_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let sender = std::thread::spawn(move || {
            while client.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let started = Instant::now();
        let deadline = started + Duration::from_millis(300);
        let mut chunk = [0u8; 16];
        let error = loop {
            if let Err(error) = read_before(&mut server, &mut chunk, deadline) {
                break error;
            }
            assert!(started.elapsed() < Duration::from_secs(5), "never ended");
        };
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ));
        drop(server);
        sender.join().unwrap();
    }

    #[test]
    fn start_server_can_restart_on_the_same_port() {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap().to_string();
        drop(probe);
        assert!(start_server(&addr, "tok").is_ok(), "first start");
        assert!(
            start_server(&addr, "tok").is_ok(),
            "restart on the same port must stop the previous listener first"
        );
        stop_server();
    }

    #[test]
    fn an_over_limit_body_gets_a_413_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let sessions = SessionManager::new();
            let arriving = Arriving::new(&stream).unwrap();
            let _ = handle_connection(stream, arriving, &sessions, None, None);
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(
                b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 999999999\r\n\r\n",
            )
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        server.join().unwrap();
        assert!(response.starts_with("HTTP/1.1 413"), "{response}");
        assert!(response.contains("request body too large"), "{response}");
    }

    #[test]
    fn cors_preflight_is_answered_without_a_token() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let sessions = SessionManager::new();
            let arriving = Arriving::new(&stream).unwrap();
            let _ = handle_connection(stream, arriving, &sessions, Some("s3cret"), None);
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(
                b"OPTIONS /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1:3000\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: authorization\r\n\r\n",
            )
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        server.join().unwrap();
        assert!(response.starts_with("HTTP/1.1 204"), "{response}");
        assert!(
            response.contains("Access-Control-Allow-Headers: content-type, authorization"),
            "{response}"
        );
    }

    #[test]
    fn truncates_at_a_char_boundary() {
        let text = "a".repeat(MAX_RESULT_CHARS + 10);
        let cut = truncate_result(&text);
        assert!(cut.len() > MAX_RESULT_CHARS);
        assert!(cut.contains("[truncated:"));
    }

    #[test]
    fn local_and_lan_origins() {
        assert!(origin_is_local("http://localhost:3000"));
        assert!(origin_is_local("http://127.0.0.1"));
        assert!(origin_is_local("http://[::1]:8989"));
        assert!(origin_is_local("http://192.168.1.42:8765"));
        assert!(origin_is_local("http://10.0.0.7"));
        assert!(origin_is_local("http://172.16.5.4:3000"));
        assert!(!origin_is_local("http://172.32.5.4"));
        assert!(!origin_is_local("https://evil.example"));
        // A numeric prefix with extra labels is a foreign hostname, not a
        // private address: the old octet filter accepted these.
        assert!(!origin_is_local("http://192.168.1.42.evil.com"));
        assert!(!origin_is_local("http://10.evil.com"));
        assert!(!origin_is_local("http://127.0.0.1.evil.com"));
        assert!(!origin_is_local("http://10.0.0.1:80@evil.com"));
        assert!(!origin_is_local("http://[::1].evil.com"));
        assert!(!origin_is_local("null"));
    }

    #[test]
    fn save_output_names_are_bare_file_names() {
        assert_eq!(export_name("libx.so").unwrap(), "libx.so");
        assert!(export_name("").is_err());
        assert!(export_name("   ").is_err());
        assert!(export_name("../libx.so").is_err());
        assert!(export_name("Download/libx.so").is_err());
        assert!(export_name(".").is_err());
    }

    #[test]
    fn save_defaults_to_a_patched_copy_of_the_input_name() {
        assert_eq!(
            default_output_name("/data/app/libexample.so"),
            "libexample_patched.so"
        );
        assert_eq!(default_output_name("libfoo"), "libfoo_patched");
        assert_eq!(default_output_name(".hidden"), ".hidden_patched");
    }

    #[test]
    fn only_desktop_style_outputs_are_written_verbatim() {
        assert!(is_absolute_output("/tmp/out.so"));
        assert!(is_absolute_output("~/out.so"));
        assert!(is_absolute_output(r"C:\out\app.so"));
        assert!(!is_absolute_output("out.so"));
        assert!(!is_absolute_output("Download/out.so"));
    }

    #[test]
    fn the_open_file_is_known_by_the_name_the_user_sees() {
        let open = "/data/user/0/io.elftrace.app/cache/input_target.so";
        assert_eq!(
            name_for_open(open, Some(open), Some("libexample.so")).as_deref(),
            Some("libexample.so")
        );
        // Naming another file must not borrow the open file's name, or a saved
        // copy would be mislabeled after whichever binary happens to be open.
        assert_eq!(
            name_for_open("/cache/other.so", Some(open), Some("libexample.so")),
            None
        );
        assert_eq!(name_for_open(open, Some(open), None), None);
        assert_eq!(name_for_open(open, Some(open), Some("   ")), None);
        assert_eq!(name_for_open(open, None, Some("libx.so")), None);
    }

    #[test]
    fn the_home_folder_confines_paths_and_relative_names_resolve_inside_it() {
        let home = std::env::temp_dir().join("elftrace-home-unit");
        std::fs::create_dir_all(&home).expect("home");
        let home = home.to_string_lossy().into_owned();
        set_home_dir(Some(home.clone()));

        assert_eq!(
            resolve_path("libx.so", "path").unwrap(),
            format!("{home}/libx.so")
        );
        assert_eq!(
            resolve_path(&format!("{home}/sub/libx.so"), "path").unwrap(),
            format!("{home}/sub/libx.so")
        );
        for outside in [
            "/storage/emulated/0/Download/libx.so",
            "/data/local/tmp/libx.so",
            "../libx.so",
            "sub/../../libx.so",
        ] {
            let error = resolve_path(outside, "path").expect_err(outside);
            assert!(
                error.contains("outside the MCP home folder"),
                "{outside}: {error}"
            );
        }
        assert!(resolve_path("  ", "path").is_err());

        set_home_dir(None);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_bare_output_name_is_the_only_shape_export_name_accepts() {
        assert_eq!(export_name("libx.so").unwrap(), "libx.so");
        assert!(export_name("").is_err());
        assert!(export_name("   ").is_err());
        assert!(export_name("../libx.so").is_err());
        assert!(export_name("Download/libx.so").is_err());
        assert!(export_name("/sdcard/Download/libx.so").is_err());
        assert!(export_name(".").is_err());
    }

    #[test]
    fn the_default_output_name_uses_the_real_binary_name() {
        assert_eq!(
            default_output_name("libexample.so"),
            "libexample_patched.so"
        );
    }
}
