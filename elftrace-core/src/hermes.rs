//! Hermes bytecode (`.hbc`, `index.android.bundle`) session: read, disassemble,
//! decompile and patch.
//!
//! Hermes is the JavaScript engine React Native ships, so an app's business
//! logic sits in one of these files rather than in DEX. Parsing, HASM assembly
//! and the write-back come from `hbc-decomp`; this module is the session around
//! it: the bytes in memory, the parsed tables that mirror them, and the rule
//! that a patched buffer is re-parsed before it is ever exported.
//!
//! Two things here are deliberate and cheap to get wrong:
//!
//! * `hbc-decomp` builds the global Rayon pool with 64 MB worker stacks. On a
//!   phone that is the wrong default, so [`tune_workers`] builds the pool first
//!   with a capped worker count; the dependency's own `build_global()` is then a
//!   no-op. Every entry point that can recurse deeply runs on a thread with the
//!   same sized stack, because the caller is a JVM thread with about 1 MB.
//! * A patch rewrites tables and shifts function offsets inside the buffer, so
//!   an offset captured before the patch is stale afterwards. Every mutation
//!   re-parses through `reopen` and fails loudly if the result no longer
//!   parses, instead of handing out a corrupt bundle.

use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap};
use std::sync::Once;

use crate::elf_parser::RawImage;
use crate::hermes_worker::{Failure, Image};

use hbc_decomp::{
    assemble_function_hasm, disassemble_function, patch_string_by_id, BytecodeFile, BytecodeFormat,
    DecompileOptionsV2, Decompiler, DisasmOptions, FunctionHeader, OperandType, PatchOptions,
};

/// Stack for the decode/decompile call itself, matching what `hbc-decomp` asks
/// for: its own recursion overflows 2 MB on large bundles.
const DESKTOP_STACK: usize = 64 * 1024 * 1024;
/// Android warns above roughly 700 MB of native thread stacks in one process,
/// so the workers share less there.
const ANDROID_STACK: usize = 32 * 1024 * 1024;
const DESKTOP_MAX_WORKERS: usize = 4;
const ANDROID_MAX_WORKERS: usize = 2;

fn stack_size() -> usize {
    if cfg!(target_os = "android") {
        ANDROID_STACK
    } else {
        DESKTOP_STACK
    }
}

/// Build the global Rayon pool with phone-sized settings before `hbc-decomp`
/// gets a chance to build it with 64 MB stacks and one worker per core.
fn tune_workers() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        let cap = if cfg!(target_os = "android") {
            ANDROID_MAX_WORKERS
        } else {
            DESKTOP_MAX_WORKERS
        };
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(cores.min(cap).max(1))
            .stack_size(stack_size())
            .build_global();
    });
}

/// Run `f` on a thread with the stack the decompiler needs. The JNI caller is a
/// JVM thread, and a stack overflow there kills the process instead of failing.
fn with_worker_stack<T, F>(f: F) -> T
where
    T: Send,
    F: FnOnce() -> T + Send,
{
    // The request state is thread-local: hand it to the worker so a long
    // scan there can see a cancel and report progress.
    let request = crate::request::current();
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name("hbc-worker".into())
            .stack_size(stack_size())
            .spawn_scoped(scope, move || match request {
                Some(state) => crate::request::with_request(&state, f),
                None => f(),
            })
            .expect("spawn hbc worker");
        match handle.join() {
            Ok(value) => value,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    })
}

/// Every 256 functions of a whole-bundle scan: stop on a cancel and report
/// how far the scan got. A 50,000-function bundle takes many seconds to scan,
/// and before this a canceled `hbc_string_xrefs` ran to the end regardless.
fn scan_checkpoint(index: usize, total: u64, what: &str) -> Result<(), String> {
    if index.is_multiple_of(256) {
        crate::request::check()?;
        crate::request::progress(index as u64, total, what);
    }
    Ok(())
}

/// One function's decompile result; see [`HermesBundle::decompile_or_disasm`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct Decompiled {
    pub code: String,
    /// False when `code` is the HASM fallback.
    pub decompiled: bool,
    /// Why the decompiler failed, when it did.
    pub note: Option<String>,
}

/// Lets the unit tests make the decompiler panic on one function id: no
/// bundle that ships with the tests makes hermes-decomp itself panic.
mod test_hook {
    #[cfg(test)]
    pub static PANIC_ON: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(u32::MAX);

    #[cfg(test)]
    pub fn maybe_panic(id: u32) {
        if PANIC_ON.load(std::sync::atomic::Ordering::SeqCst) == id {
            panic!("range start is greater than range end in BTreeMap (forced by a test)");
        }
    }

    #[cfg(not(test))]
    #[inline(always)]
    pub fn maybe_panic(_id: u32) {}
}

/// A decompiler panic as an error message, keeping the panic's own text.
fn panic_error(id: u32, payload: &(dyn std::any::Any + Send)) -> String {
    let message = payload
        .downcast_ref::<&str>()
        .map(|text| text.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "no message".to_string());
    format!("hermes-decomp failed on function {id} (it panicked: {message})")
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Summary {
    pub file: String,
    /// HBC format version from the header.
    pub version: u32,
    pub function_count: u32,
    pub string_count: u32,
    /// Bytes in the current buffer; patches can grow it.
    pub size_bytes: usize,
    /// Bytes as opened, so the app can show what the export gained.
    pub opened_bytes: usize,
    /// Patches applied in this session.
    pub patches: u32,
    /// SHA-1 of the source, as hex: identifies the Metro build.
    pub source_hash: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct FunctionInfo {
    pub id: u32,
    pub name: String,
    pub param_count: u32,
    /// Frame size: registers the function body can address.
    pub registers: u32,
    /// Bytecode offset of the body inside the file.
    pub offset: u32,
    /// Where stack traces of a build without debug info say it starts.
    pub virtual_offset: u32,
    pub size: u32,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct StringInfo {
    pub id: u32,
    pub value: String,
    /// Stored as UTF-16 rather than ASCII in the string storage.
    pub utf16: bool,
    /// The string is also an identifier (a property name in the hash table).
    pub identifier: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StringXref {
    pub function_id: u32,
    /// Display name of the referencing function (`func_4` when unnamed).
    pub name: String,
    /// Bytecode offset of the instruction that loads the string.
    pub offset: u32,
    /// Offset of the referencing function in the bundle, for a jump to it.
    pub function_offset: u32,
    pub opcode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FunctionRef {
    pub function_id: u32,
    /// Display name of the function (`func_4` when unnamed).
    pub name: String,
    /// Bytecode offset of the closure-creating instruction.
    pub offset: u32,
    /// Offset of the function body in the bundle, for a jump to it.
    pub function_offset: u32,
    pub opcode: String,
}

/// Callers and closures of one function, both read off the same static scan.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FunctionCalls {
    pub id: u32,
    pub name: String,
    /// Functions whose body instantiates `id` as a closure.
    pub callers: Vec<FunctionRef>,
    /// Functions `id` instantiates as closures: its nested bodies.
    pub closures: Vec<FunctionRef>,
}

/// Opcodes whose last unsigned operand names the function the new object runs.
/// `hbc-decomp` reads the same shapes in `created_function_and_env`: the
/// closure forms are `(dst, env, function)` and the class forms
/// `(dst, home, env, …, function)`, so the function id is last either way.
const CREATES_CLOSURE: &[&str] = &[
    "CreateClosure",
    "CreateClosureLongIndex",
    "CreateAsyncClosure",
    "CreateGeneratorClosure",
    "CreateGenerator",
    "CreateGeneratorLongIndex",
    "CreateBaseClass",
    "CreateBaseClassLongIndex",
    "CreateDerivedClass",
    "CreateDerivedClassLongIndex",
];

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Row {
    /// Bytecode offset of the instruction.
    pub offset: u32,
    pub size: u32,
    pub mnemonic: String,
    pub operands: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Disassembly {
    pub id: u32,
    pub name: String,
    /// File offset of the function body; rows are numbered from this base.
    pub base_offset: u32,
    /// The whole function as HASM text: what an edit sheet starts from.
    pub hasm: String,
    pub rows: Vec<Row>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Page<T> {
    pub total: usize,
    pub items: Vec<T>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PatchReport {
    pub patches: u32,
    pub size_bytes: usize,
    pub opened_bytes: usize,
}

/// One instruction that uses the string, now and with the new text.
#[derive(Debug, Clone, serde::Serialize)]
pub struct StringUse {
    pub function_id: u32,
    pub name: String,
    pub offset: u32,
    pub before: String,
    pub after: String,
}

/// What a string edit would change.
#[derive(Debug, Clone, serde::Serialize)]
pub struct StringPreview {
    pub id: u32,
    pub from: String,
    pub to: String,
    /// The string is the name of a property or a variable.
    pub identifier: bool,
    pub uses: usize,
    pub functions: usize,
    /// The first of them.
    pub places: Vec<StringUse>,
    /// Consequences that the list does not show.
    pub notes: Vec<String>,
}

/// Uses a preview lists.
const PREVIEW_PLACES: usize = 50;

pub struct HermesBundle {
    file: String,
    /// The live buffer: what `export` hands back and what every patch rewrites.
    /// A bundle opened from disk is a private mapping, so the file bytes are
    /// never read into the JVM heap and the session holds no second heap copy
    /// of a 100 MB+ bundle; a patch replaces it with the new in-memory buffer.
    bytes: RawImage,
    opened_bytes: usize,
    parsed: BytecodeFile,
    format: BytecodeFormat,
    patches: u32,
    /// Built on the first string xref question and reused: the scan decodes
    /// every function, which is too expensive to repeat per tapped string.
    string_xrefs: OnceCell<HashMap<u32, Vec<StringXref>>>,
    /// Built on the first Calls question and reused, for the same reason: the
    /// scan decodes every function's instructions.
    closure_edges: OnceCell<Vec<(u32, u32, u32, String)>>,
    /// Built from `parsed` on the first decompile and reused: constructing it
    /// used to re-parse the whole bundle, which cost more than the function
    /// being decompiled for every function under a few kilobytes.
    /// Shared so a decompile can run on a detached worker: a canceled
    /// request returns at once and releases the bundle while the abandoned
    /// computation finishes on its own copy.
    decompiler: OnceCell<std::sync::Arc<Decompiler>>,
    /// The file this bundle was mapped from, when opened via
    /// [`HermesBundle::open_path`]. A session copy maps it again from here.
    source_path: Option<String>,
    /// Names these bytes to the decompiler process, which keeps them open.
    image: std::sync::Arc<Image>,
}

impl HermesBundle {
    /// Parse a bundle held in memory. The name is only for display.
    pub fn open(bytes: Vec<u8>, file: &str) -> Result<Self, String> {
        Self::open_image(RawImage::Owned(bytes), file, None)
    }

    /// Parse a bundle straight from its file through a private mapping. The
    /// bytes never pass through a `Vec` in the JVM or another heap buffer.
    pub fn open_path(path: &str, file: &str) -> Result<Self, String> {
        let raw = RawImage::open(path).map_err(|e| format!("cannot read '{path}': {e}"))?;
        Self::open_image(raw, file, Some(path.to_string()))
    }

    /// A fresh, unpatched session over this parsed bundle: the tables are
    /// cloned (so a patch in one MCP client session never reaches another) and
    /// a file-backed bundle gets its own private mapping instead of a copy.
    pub fn session_copy(&self) -> Result<Self, String> {
        let bytes = match &self.bytes {
            RawImage::Mapped(_) => match self.source_path.as_deref() {
                Some(path) => match RawImage::open(path) {
                    Ok(map) if map.len() == self.bytes.len() => map,
                    _ => RawImage::Owned(self.bytes.to_vec()),
                },
                None => RawImage::Owned(self.bytes.to_vec()),
            },
            RawImage::Owned(_) => RawImage::Owned(self.bytes.to_vec()),
        };
        let mut parsed = self.parsed.clone();
        parsed.raw_bytes = None;
        Ok(Self {
            file: self.file.clone(),
            bytes,
            opened_bytes: self.opened_bytes,
            parsed,
            format: self.format.clone(),
            patches: 0,
            string_xrefs: OnceCell::new(),
            closure_edges: OnceCell::new(),
            decompiler: OnceCell::new(),
            source_path: self.source_path.clone(),
            image: std::sync::Arc::clone(&self.image),
        })
    }

    fn open_image(
        bytes: RawImage,
        file: &str,
        source_path: Option<String>,
    ) -> Result<Self, String> {
        if bytes.len() < 12 {
            return Err(format!(
                "not a Hermes bundle: {} bytes is shorter than the header",
                bytes.len()
            ));
        }
        tune_workers();
        let mut parsed = with_worker_stack(|| BytecodeFile::parse_auto(&bytes))
            .map_err(|e| format!("not a Hermes bundle: {e}"))?;
        let version = parsed.header.version;
        let (format, used) = BytecodeFormat::for_version_or_latest(version)
            .map_err(|e| format!("HBC v{version}: {e}"))?;
        if used != version {
            return Err(format!(
                "HBC v{version} is not supported; the newest table known is v{used}"
            ));
        }
        let opened_bytes = bytes.len();
        // `parse_auto` clones the whole input into `raw_bytes` for the write
        // path. The session already holds the bytes in `bytes`, so drop the
        // duplicate; `ensure_raw_bytes` hands it back when a patch needs it.
        parsed.raw_bytes = None;
        Ok(Self {
            file: file.to_string(),
            bytes,
            opened_bytes,
            parsed,
            format,
            patches: 0,
            string_xrefs: OnceCell::new(),
            closure_edges: OnceCell::new(),
            decompiler: OnceCell::new(),
            source_path,
            image: std::sync::Arc::new(Image::new()),
        })
    }

    /// True once a patch has been applied to this session's buffer.
    pub fn has_unsaved_edits(&self) -> bool {
        self.patches > 0
    }

    pub fn summary(&self) -> Summary {
        Summary {
            file: self.file.clone(),
            version: self.parsed.header.version,
            function_count: self.parsed.header.function_count,
            string_count: self.parsed.header.string_count,
            size_bytes: self.bytes.len(),
            opened_bytes: self.opened_bytes,
            patches: self.patches,
            source_hash: hex(&self.parsed.header.source_hash),
        }
    }

    /// Functions in file order, filtered by a case-insensitive substring of the
    /// name and cut to one page. `total` is the count before the page cut. A
    /// filter that is a place in a stack trace (`1:48213`, `:48213` or the whole
    /// `address at …:1:48213`) finds the function there.
    pub fn functions(&self, offset: usize, limit: usize, filter: &str) -> Page<FunctionInfo> {
        let place = trace_position(filter);
        let needle = filter.trim().to_lowercase();
        let starts = self.virtual_offsets();
        let mut items: Vec<FunctionInfo> = Vec::new();
        let mut total = 0;
        for (header, start) in self.parsed.function_headers.iter().zip(starts) {
            let name = self.function_name(header);
            let size = header.bytecode_size_in_bytes();
            let wanted = match place {
                Some(place) => place.checked_sub(start).is_some_and(|into| into < size),
                None => {
                    needle.is_empty()
                        || name.to_lowercase().contains(&needle)
                        || needle.parse() == Ok(header.function_id())
                }
            };
            if !wanted {
                continue;
            }
            total += 1;
            if items.len() >= limit || total <= offset {
                continue;
            }
            items.push(FunctionInfo {
                id: header.function_id(),
                name,
                param_count: header.param_count(),
                registers: header.frame_size(),
                offset: header.offset(),
                virtual_offset: start,
                size,
            });
        }
        Page { total, items }
    }

    pub fn strings(&self, offset: usize, limit: usize, filter: &str) -> Page<StringInfo> {
        let needle = filter.trim().to_lowercase();
        let mut items = Vec::new();
        let mut total = 0;
        for (id, entry) in self.parsed.strings.iter().enumerate() {
            if !needle.is_empty() && !entry.value.to_lowercase().contains(&needle) {
                continue;
            }
            total += 1;
            if items.len() >= limit || total <= offset {
                continue;
            }
            items.push(StringInfo {
                id: id as u32,
                value: entry.value.clone(),
                utf16: entry.is_utf16,
                identifier: entry.is_identifier,
            });
        }
        Page { total, items }
    }

    /// HASM for one function, as text plus one row per instruction for the list.
    pub fn disasm(&self, id: u32) -> Result<Disassembly, String> {
        let header = self
            .parsed
            .function_headers
            .get(id as usize)
            .ok_or_else(|| format!("no function {id} in this bundle"))?;
        let options = DisasmOptions {
            show_offsets: true,
            // A label on its own line marks each place a jump, a switch or a try
            // goes to, so an edit can move it. The rows skip those lines.
            show_labels: true,
            resolve_strings: true,
            enable_color: false,
        };
        let name = self.function_name(header);
        let base_offset = header.offset();
        let body_size = header.bytecode_size_in_bytes();
        let parsed = &self.parsed;
        let format = &self.format;
        let hasm = with_worker_stack(|| disassemble_function(parsed, format, id, &options))
            .map_err(|e| format!("disassemble function {id}: {e}"))?;
        let rows = parse_rows(&hasm, body_size);
        Ok(Disassembly {
            id,
            name,
            base_offset,
            hasm,
            rows,
        })
    }

    /// Decompiled JavaScript for one function.
    pub fn decompile(&self, id: u32) -> Result<String, String> {
        if self.parsed.function_headers.get(id as usize).is_none() {
            return Err(format!("no function {id} in this bundle"));
        }
        // In a process of its own, which a cancel can end; see hermes_worker.
        match crate::hermes_worker::decompile(&self.image, &self.bytes, id) {
            Ok(code) => Ok(code),
            Err(Failure::Failed(error)) => Err(error),
            Err(Failure::Unavailable) => self.decompile_here(id),
        }
    }

    /// Decompile in this process. A cancel frees the caller, but the thread
    /// that runs hermes-decomp goes on until the function is done.
    pub(crate) fn decompile_here(&self, id: u32) -> Result<String, String> {
        if self.parsed.function_headers.get(id as usize).is_none() {
            return Err(format!("no function {id} in this bundle"));
        }
        let options = DecompileOptionsV2 {
            resolve_strings: true,
            include_offsets: false,
            propagate: true,
            simplify: true,
            recover_structures: true,
            assembly_mode: false,
            deep: false,
            stable: false,
            cascade: None,
        };
        let decompiler = std::sync::Arc::clone(self.decompiler.get_or_init(|| {
            std::sync::Arc::new(Decompiler::from_parts(
                self.parsed.clone(),
                self.format.clone(),
            ))
        }));
        // Outside an MCP request (the app's JNI calls) nothing can cancel, so
        // the plain scoped worker is enough.
        if crate::request::current().is_none() {
            return with_worker_stack(|| {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    test_hook::maybe_panic(id);
                    decompiler
                        .decompile_function(id, &options)
                        .map_err(|e| format!("decompile function {id}: {e}"))
                }))
                .unwrap_or_else(|payload| Err(panic_error(id, payload.as_ref())))
            });
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("hbc-worker".into())
            .stack_size(stack_size())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    test_hook::maybe_panic(id);
                    decompiler
                        .decompile_function(id, &options)
                        .map_err(|e| format!("decompile function {id}: {e}"))
                }));
                let _ = tx.send(result);
            })
            .map_err(|e| format!("cannot start the decompiler worker: {e}"))?;
        let started = std::time::Instant::now();
        loop {
            match rx.recv_timeout(std::time::Duration::from_millis(200)) {
                Ok(Ok(result)) => return result,
                Ok(Err(payload)) => return Err(panic_error(id, payload.as_ref())),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    crate::request::check()?;
                    crate::request::progress(
                        started.elapsed().as_secs(),
                        0,
                        &format!("decompiling function {id}"),
                    );
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(format!("decompile function {id}: the worker stopped"))
                }
            }
        }
    }

    /// Decompiled JavaScript, or the function's HASM when hermes-decomp fails
    /// on it. Upstream panics on a small share of real functions (122 of the
    /// 50,334 in one React Native bundle) and its own CLI fails on the same
    /// ones; the disassembly still shows what the function does. A cancel and
    /// an unknown id stay errors.
    pub fn decompile_or_disasm(&self, id: u32) -> Result<Decompiled, String> {
        let failure = match self.decompile(id) {
            Ok(code) => {
                return Ok(Decompiled {
                    code,
                    decompiled: true,
                    note: None,
                })
            }
            Err(e) if crate::request::is_stop(&e) => return Err(e),
            Err(e) if self.parsed.function_headers.get(id as usize).is_none() => return Err(e),
            Err(e) => e,
        };
        self.disasm_instead(id, &failure)
    }

    /// The HASM of a function with `failure` as a comment above it.
    pub(crate) fn disasm_instead(&self, id: u32, failure: &str) -> Result<Decompiled, String> {
        let disassembly = self
            .disasm(id)
            .map_err(|e| format!("{failure}; the disassembly failed too: {e}"))?;
        let note = format!("{failure}. Showing the HASM disassembly instead.");
        let mut code = String::new();
        for line in note.lines() {
            code.push_str("// ");
            code.push_str(line);
            code.push('\n');
        }
        code.push('\n');
        code.push_str(&disassembly.hasm);
        Ok(Decompiled {
            code,
            decompiled: false,
            note: Some(note),
        })
    }

    /// Re-parse the unpatched buffer after a failed mutation. The library
    /// edits `self.parsed` in place before some of its errors, so the tables
    /// must match `self.bytes` again before the next call uses them.
    fn restore_parsed(&mut self) {
        if let Ok(mut parsed) = with_worker_stack(|| BytecodeFile::parse_auto(&self.bytes)) {
            parsed.raw_bytes = None;
            self.parsed = parsed;
        }
    }

    /// The write path reads the current buffer from `BytecodeFile::raw_bytes`.
    /// A freshly parsed session drops that duplicate of the session buffer;
    /// hand it back only when a patch actually needs it.
    fn ensure_raw_bytes(&mut self) {
        if self.parsed.raw_bytes.is_none() {
            self.parsed.raw_bytes = Some(self.bytes.to_vec());
        }
    }

    /// Replace a function body from HASM text. The new buffer is re-parsed
    /// before it becomes the session buffer.
    pub fn patch_function(&mut self, id: u32, hasm: &str) -> Result<PatchReport, String> {
        if self.parsed.function_headers.get(id as usize).is_none() {
            return Err(format!("no function {id} in this bundle"));
        }
        self.ensure_raw_bytes();
        let outcome = {
            let parsed = &mut self.parsed;
            let format = &self.format;
            with_worker_stack(|| assemble_function_hasm(parsed, format, id, hasm))
        };
        let bytes = match outcome {
            Ok(bytes) => bytes,
            Err(error) => {
                self.restore_parsed();
                return Err(format!("assemble function {id}: {error}"));
            }
        };
        self.reopen(bytes)
    }

    /// What [`patch_string`](Self::patch_string) would change. Nothing is
    /// written. Scans the bundle the first time, like
    /// [`string_xrefs`](Self::string_xrefs).
    pub fn preview_string(&self, id: u32, text: &str) -> Result<StringPreview, String> {
        let entry = self
            .parsed
            .strings
            .get(id as usize)
            .ok_or_else(|| format!("no string {id} in this bundle"))?;
        let uses = self.string_xrefs(id)?;
        let functions: BTreeSet<u32> = uses.iter().map(|place| place.function_id).collect();
        let mut places = Vec::new();
        for place in uses.iter().take(PREVIEW_PLACES) {
            let (before, after) = crate::diff::line_with_string(
                self,
                place.function_id,
                place.offset,
                &entry.value,
                text,
            );
            places.push(StringUse {
                function_id: place.function_id,
                name: place.name.clone(),
                offset: place.offset,
                before,
                after,
            });
        }
        let mut notes = Vec::new();
        let named = self.parsed.function_headers.iter();
        let named = named.filter(|header| header.function_name() == id).count();
        if entry.is_identifier && !uses.is_empty() {
            notes.push(
                "A property or variable name: it changes on every object, also on those of \
                 React Native and of native modules, which keep the old name."
                    .to_string(),
            );
        }
        if named > 0 && !entry.value.is_empty() {
            notes.push(match named {
                1 => "Also the name of a function.".to_string(),
                _ => format!("Also the name of {named} functions."),
            });
        }
        if uses.is_empty() {
            notes.push("No instruction uses this string.".to_string());
        }
        let mut others = self.parsed.strings.iter().enumerate();
        if let Some((other, _)) = others.find(|(at, s)| *at != id as usize && s.value == text) {
            notes.push(format!("String {other} has this text already."));
        }
        if !entry.is_utf16 && !text.is_ascii() {
            notes.push("Stored as UTF-16 from now on: it is no longer plain ASCII.".to_string());
        }
        Ok(StringPreview {
            id,
            from: entry.value.clone(),
            to: text.to_string(),
            identifier: entry.is_identifier,
            uses: uses.len(),
            functions: functions.len(),
            places,
            notes,
        })
    }

    /// Replace one string in the string table.
    pub fn patch_string(&mut self, id: u32, text: &str) -> Result<PatchReport, String> {
        if self.parsed.strings.get(id as usize).is_none() {
            return Err(format!("no string {id} in this bundle"));
        }
        self.ensure_raw_bytes();
        let outcome = {
            let parsed = &mut self.parsed;
            let format = &self.format;
            let options = PatchOptions::default();
            with_worker_stack(|| patch_string_by_id(parsed, format, id, text, &options))
        };
        let bytes = match outcome {
            Ok(bytes) => bytes,
            Err(error) => {
                self.restore_parsed();
                return Err(format!("patch string {id}: {error}"));
            }
        };
        self.reopen(bytes)
    }

    /// Every function whose bytecode loads string `id`, in file order. One row
    /// per instruction, so a function that loads the same string twice appears
    /// twice at its two offsets.
    ///
    /// The first call scans every function. Inside an MCP request that scan
    /// reports progress and stops on a cancel; a canceled scan is not cached,
    /// so the next call starts it again.
    pub fn string_xrefs(&self, id: u32) -> Result<Vec<StringXref>, String> {
        if self.parsed.strings.get(id as usize).is_none() {
            return Ok(Vec::new());
        }
        if self.string_xrefs.get().is_none() {
            let built = self.build_string_xrefs()?;
            let _ = self.string_xrefs.set(built);
        }
        let index = self.string_xrefs.get().expect("index was just built");
        Ok(index.get(&id).cloned().unwrap_or_default())
    }

    fn build_string_xrefs(&self) -> Result<HashMap<u32, Vec<StringXref>>, String> {
        // The string operand types are the ones `hbc-decomp` itself uses for
        // `LoadConstString` and friends: a signed width the string table holds.
        let parsed = &self.parsed;
        let format = &self.format;
        let found: Vec<(u32, u32, u32, String)> = with_worker_stack(|| {
            let mut out: Vec<(u32, u32, u32, String)> = Vec::new();
            let total = parsed.function_headers.len() as u64;
            // The keys and values of object literals come as text.
            let ids: HashMap<&str, u32> = parsed
                .strings
                .iter()
                .enumerate()
                .map(|(id, entry)| (entry.value.as_str(), id as u32))
                .collect();
            for (function_id, _) in parsed.function_headers.iter().enumerate() {
                scan_checkpoint(function_id, total, "indexing string references")?;
                let Ok(instructions) =
                    parsed.decode_function_instructions(format, function_id as u32)
                else {
                    continue;
                };
                for instruction in &instructions {
                    // `CreateRegExp` and the object literals name more than
                    // one string. One that points outside the table is a
                    // different operand overload, not a reference.
                    let mut strings: BTreeSet<u32> = instruction
                        .operands
                        .iter()
                        .filter(|operand| {
                            matches!(
                                operand.ty,
                                OperandType::UInt8S | OperandType::UInt16S | OperandType::UInt32S
                            )
                        })
                        .filter_map(|operand| operand.value.as_u32())
                        .filter(|id| parsed.strings.get(*id as usize).is_some())
                        .collect();
                    let definition = format.definitions.get(instruction.opcode as usize);
                    if definition.is_some_and(|d| d.name.contains("WithBuffer")) {
                        let literal = crate::diff::literal_strings(parsed, format, instruction);
                        strings.extend(literal.iter().filter_map(|text| ids.get(text.as_str())));
                    }
                    if strings.is_empty() {
                        continue;
                    }
                    let opcode = definition
                        .map(|definition| definition.name.clone())
                        .unwrap_or_else(|| format!("op{}", instruction.opcode));
                    for string_id in strings {
                        out.push((
                            string_id,
                            function_id as u32,
                            instruction.offset,
                            opcode.clone(),
                        ));
                    }
                }
            }
            Ok::<_, String>(out)
        })?;

        let mut index: HashMap<u32, Vec<StringXref>> = HashMap::new();
        for (string_id, function_id, offset, opcode) in found {
            let header = self.parsed.function_headers.get(function_id as usize);
            let name = header
                .map(|header| self.function_name(header))
                .unwrap_or_else(|| format!("func_{function_id}"));
            index.entry(string_id).or_default().push(StringXref {
                function_id,
                name,
                offset,
                function_offset: header.map(|header| header.offset()).unwrap_or(0),
                opcode,
            });
        }
        Ok(index)
    }

    /// Functions that create a closure for `id`, and the closures `id` creates.
    ///
    /// Hermes binds nested bodies statically: a `CreateClosure`-family
    /// instruction carries the child's function id, so one scan of every
    /// function's decoded instructions answers both directions of that edge.
    /// A function that creates the same closure twice appears twice, at its two
    /// offsets, like a string xref does.
    pub fn function_calls(&self, id: u32) -> Result<FunctionCalls, String> {
        let header = self
            .parsed
            .function_headers
            .get(id as usize)
            .ok_or_else(|| format!("no function #{id} in this bundle"))?;
        let name = self.function_name(header);
        let mut callers = Vec::new();
        let mut closures = Vec::new();
        if self.closure_edges.get().is_none() {
            // Not cached when canceled: the next call scans again.
            let built = self.build_closure_edges()?;
            let _ = self.closure_edges.set(built);
        }
        for edge in self.closure_edges.get().expect("edges were just built") {
            let (parent, child, offset, opcode) = edge;
            if *child == id {
                callers.push(self.function_ref(*parent, *offset, opcode));
            }
            if *parent == id {
                closures.push(self.function_ref(*child, *offset, opcode));
            }
        }
        Ok(FunctionCalls {
            id,
            name,
            callers,
            closures,
        })
    }

    fn function_ref(&self, function_id: u32, offset: u32, opcode: &str) -> FunctionRef {
        let header = self.parsed.function_headers.get(function_id as usize);
        FunctionRef {
            function_id,
            name: header
                .map(|header| self.function_name(header))
                .unwrap_or_else(|| format!("func_{function_id}")),
            offset,
            function_offset: header.map(|header| header.offset()).unwrap_or(0),
            opcode: opcode.to_string(),
        }
    }

    /// Every closure-creating instruction in the bundle, as
    /// `(parent, child, instruction offset, opcode)` in file order.
    fn build_closure_edges(&self) -> Result<Vec<(u32, u32, u32, String)>, String> {
        let parsed = &self.parsed;
        let format = &self.format;
        with_worker_stack(|| {
            let mut out: Vec<(u32, u32, u32, String)> = Vec::new();
            let total = parsed.function_headers.len() as u64;
            for (function_id, _) in parsed.function_headers.iter().enumerate() {
                scan_checkpoint(function_id, total, "indexing closures")?;
                let Ok(instructions) =
                    parsed.decode_function_instructions(format, function_id as u32)
                else {
                    continue;
                };
                for instruction in &instructions {
                    let Some(definition) = format.definitions.get(instruction.opcode as usize)
                    else {
                        continue;
                    };
                    if !CREATES_CLOSURE.contains(&definition.name.as_str()) {
                        continue;
                    }
                    // The function being instantiated is the last unsigned
                    // operand, after the destination register and the
                    // environment (and the home object, for class bodies).
                    let Some(child) = instruction.operands.iter().rev().find_map(|operand| {
                        if matches!(
                            operand.ty,
                            OperandType::UInt8 | OperandType::UInt16 | OperandType::UInt32
                        ) {
                            operand.value.as_u32()
                        } else {
                            None
                        }
                    }) else {
                        continue;
                    };
                    // An index past the table is a different operand overload,
                    // not a reference.
                    if parsed.function_headers.get(child as usize).is_none() {
                        continue;
                    }
                    out.push((
                        function_id as u32,
                        child,
                        instruction.offset,
                        definition.name.clone(),
                    ));
                }
            }
            Ok(out)
        })
    }

    /// The patched bundle, ready to write out.
    pub fn export(&self) -> &[u8] {
        &self.bytes[..]
    }

    fn reopen(&mut self, bytes: Vec<u8>) -> Result<PatchReport, String> {
        // The write path mutates `self.parsed` in place before handing back the
        // new buffer, so a buffer that fails to re-parse must also roll the
        // tables back to the bytes the session is still on.
        match with_worker_stack(|| BytecodeFile::parse_auto(&bytes)) {
            Ok(mut parsed) => {
                parsed.raw_bytes = None;
                self.bytes = RawImage::Owned(bytes);
                self.parsed = parsed;
                self.patches += 1;
                // Offsets and the string table both move under a patch, so the
                // cached scan describes code that no longer exists.
                self.string_xrefs = OnceCell::new();
                self.closure_edges = OnceCell::new();
                self.decompiler = OnceCell::new();
                self.image = std::sync::Arc::new(Image::new());
                // The patched image is an in-memory copy, no longer the file.
                self.source_path = None;
                Ok(PatchReport {
                    patches: self.patches,
                    size_bytes: self.bytes.len(),
                    opened_bytes: self.opened_bytes,
                })
            }
            Err(error) => {
                self.restore_parsed();
                Err(format!("patched bundle no longer parses: {error}"))
            }
        }
    }

    /// Where each body starts when all are laid end to end. Hermes counts like
    /// this in the stack traces of a build without debug info.
    pub fn virtual_offsets(&self) -> Vec<u32> {
        let mut next = 0u32;
        let headers = self.parsed.function_headers.iter();
        headers
            .map(|header| {
                let start = next;
                next = next.wrapping_add(header.bytecode_size_in_bytes());
                start
            })
            .collect()
    }

    pub(crate) fn file(&self) -> &BytecodeFile {
        &self.parsed
    }

    pub(crate) fn format(&self) -> &BytecodeFormat {
        &self.format
    }

    pub(crate) fn name_of(&self, id: u32) -> String {
        let header = self.parsed.function_headers.get(id as usize);
        header.map_or_else(|| format!("func_{id}"), |header| self.function_name(header))
    }

    fn function_name(&self, header: &FunctionHeader) -> String {
        let id = header.function_name();
        match self.parsed.strings.get(id as usize) {
            Some(entry) if !entry.value.is_empty() => entry.value.clone(),
            _ => format!("func_{}", header.function_id()),
        }
    }
}

/// The column of a stack trace line without debug info.
fn trace_position(text: &str) -> Option<u32> {
    let text = text.trim().trim_end_matches(')');
    let (before, column) = text.rsplit_once(':')?;
    let known = before.is_empty() || before == "1" || before.contains("address at ");
    known.then(|| column.parse().ok()).flatten()
}

/// One row per instruction. The HASM text is the single source of truth, so a
/// row can never disagree with what an edit sheet shows.
fn parse_rows(hasm: &str, body_size: u32) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    for line in hasm.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let Some((offset, rest)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(offset) = u32::from_str_radix(offset, 16) else {
            continue;
        };
        let rest = rest.trim_start();
        let (mnemonic, operands) = match rest.split_once(char::is_whitespace) {
            Some((mnemonic, operands)) => (mnemonic, operands.trim()),
            None => (rest, ""),
        };
        rows.push(Row {
            offset,
            size: 0,
            mnemonic: mnemonic.to_string(),
            operands: operands.to_string(),
        });
    }
    for index in 0..rows.len() {
        let end = rows
            .get(index + 1)
            .map(|row| row.offset)
            .unwrap_or(body_size);
        rows[index].size = end.saturating_sub(rows[index].offset);
    }
    rows
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod fallback_tests {
    use super::*;
    use std::sync::atomic::Ordering;

    /// The forced panic is one switch for the whole process, so the tests that
    /// decompile take turns.
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn my_turn() -> std::sync::MutexGuard<'static, ()> {
        TURN.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sample() -> HermesBundle {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/sample.hbc");
        HermesBundle::open(std::fs::read(path).unwrap(), "sample.hbc").unwrap()
    }

    #[test]
    fn a_decompiler_panic_falls_back_to_hasm_and_the_next_call_still_decompiles() {
        let _turn = my_turn();
        let bundle = sample();
        test_hook::PANIC_ON.store(0, Ordering::SeqCst);
        let fallback = bundle.decompile_or_disasm(0);
        test_hook::PANIC_ON.store(u32::MAX, Ordering::SeqCst);
        let fallback = fallback.expect("a panic is not an error any more");
        assert!(!fallback.decompiled);
        let note = fallback.note.expect("the reason is kept");
        assert!(
            note.contains("hermes-decomp failed on function 0"),
            "{note}"
        );
        assert!(
            note.contains("range start is greater than range end"),
            "{note}"
        );
        let hasm = bundle.disasm(0).unwrap().hasm;
        assert!(fallback.code.starts_with("// hermes-decomp failed"));
        assert!(
            fallback.code.ends_with(&hasm),
            "the HASM follows the comment"
        );

        let again = bundle.decompile_or_disasm(0).unwrap();
        assert!(again.decompiled);
        assert!(again.note.is_none());
        assert_eq!(again.code, bundle.decompile(0).unwrap());
    }

    #[test]
    fn a_canceled_whole_bundle_scan_stops_and_is_not_cached() {
        let bundle = sample();
        let state = crate::request::RequestState::new("hbc_string_xrefs");
        state.cancel();
        let string = bundle.strings(0, 1, "").items[0].id;
        let canceled = crate::request::with_request(&state, || bundle.string_xrefs(string));
        assert_eq!(canceled.unwrap_err(), crate::request::CANCELED);
        let calls = crate::request::with_request(&state, || bundle.function_calls(0));
        assert_eq!(calls.unwrap_err(), crate::request::CANCELED);
        // Nothing half-built was cached: a fresh request scans in full.
        assert!(bundle.string_xrefs.get().is_none());
        assert!(bundle.closure_edges.get().is_none());
        let fresh = crate::request::RequestState::new("hbc_string_xrefs");
        let result = crate::request::with_request(&fresh, || bundle.string_xrefs(string));
        assert!(result.is_ok());
        assert!(bundle.string_xrefs.get().is_some());
        // The worker reported how far it got.
        assert!(fresh.progress().1 > 0, "{:?}", fresh.progress());
    }

    #[test]
    fn inside_an_mcp_request_the_detached_worker_falls_back_too() {
        let _turn = my_turn();
        let bundle = sample();
        let state = crate::request::RequestState::new("hbc_decompile");
        test_hook::PANIC_ON.store(0, Ordering::SeqCst);
        let result = crate::request::with_request(&state, || bundle.decompile_or_disasm(0));
        test_hook::PANIC_ON.store(u32::MAX, Ordering::SeqCst);
        let result = result.unwrap();
        assert!(!result.decompiled);
        assert!(result.note.unwrap().contains("forced by a test"));
    }

    #[test]
    fn a_cancel_is_not_turned_into_a_fallback() {
        let _turn = my_turn();
        let bundle = sample();
        let state = crate::request::RequestState::new("hbc_decompile");
        state.cancel();
        // The first poll of the worker sees the cancel unless the function
        // finished first; either way the answer is never a fallback.
        match crate::request::with_request(&state, || bundle.decompile_or_disasm(0)) {
            Err(error) => assert_eq!(error, crate::request::CANCELED),
            Ok(result) => assert!(result.decompiled),
        }
    }

    #[test]
    fn a_failed_patch_keeps_the_parsed_tables_on_the_unpatched_bytes() {
        let mut bundle = sample();
        let before = bundle.disasm(0).unwrap().hasm;
        let error = bundle
            .patch_function(0, "not a valid HASM instruction")
            .expect_err("bad HASM must fail");
        assert!(error.contains("assemble function 0"), "{error}");
        assert_eq!(bundle.summary().patches, 0);
        assert_eq!(
            bundle.export(),
            std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/sample.hbc"
            ))
            .unwrap()
            .as_slice()
        );
        assert_eq!(bundle.disasm(0).unwrap().hasm, before);
        assert!(bundle.decompile_or_disasm(0).is_ok());
    }

    #[test]
    fn an_unknown_function_stays_an_error() {
        let bundle = sample();
        let error = bundle.decompile_or_disasm(999_999).unwrap_err();
        assert!(error.contains("no function 999999"), "{error}");
    }

    #[test]
    fn a_bundle_opened_from_a_path_is_mapped_without_a_heap_copy() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/sample.hbc");
        let mut bundle = HermesBundle::open_path(path, "sample.hbc").unwrap();
        assert!(
            matches!(bundle.bytes, crate::elf_parser::RawImage::Mapped(_)),
            "open_path must map the file, not read it into a Vec"
        );
        assert!(
            bundle.parsed.raw_bytes.is_none(),
            "the parser's full-buffer copy must be dropped after parsing"
        );
        // Patching still supplies raw_bytes on demand.
        let strings = bundle.strings(0, 64, "");
        let target = strings
            .items
            .iter()
            .find(|s| !s.identifier && s.value.len() > 3)
            .expect("a patchable string");
        let report = bundle.patch_string(target.id, "MAPPED_PATCH").unwrap();
        assert_eq!(report.patches, 1);
        assert!(
            bundle.parsed.raw_bytes.is_none(),
            "reopen drops the copy again"
        );
    }

    #[test]
    fn panic_messages_of_both_payload_types_are_kept() {
        let text: Box<dyn std::any::Any + Send> = Box::new("static text");
        let owned: Box<dyn std::any::Any + Send> = Box::new(String::from("owned text"));
        let other: Box<dyn std::any::Any + Send> = Box::new(7u8);
        assert!(panic_error(3, text.as_ref()).contains("static text"));
        assert!(panic_error(3, owned.as_ref()).contains("owned text"));
        assert!(panic_error(3, other.as_ref()).contains("no message"));
    }
}
