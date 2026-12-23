//! Bridge to the optional native decompiler backend (`libnative_rt.so`).
//!
//! The backend is Ghidra's decompiler built as a standalone shared object. It
//! is loaded lazily with `dlopen`, so neither the Rust build nor the process
//! start depends on it: without the library, the app keeps using the in-house
//! engine. The image is handed over as a `<binaryimage>` XML written once per
//! `(path, revision)`, so a patch or undo forces a reload instead of a stale
//! decompilation.
//!
//! Environment:
//! - `ELFTRACE_SLEIGH_HOME` — directory holding the Sleigh specs, `AARCH64.sla`
//!   among them (default: `share/sleigh` beside `elftrace-mcp`).
//! - `ELFTRACE_CACHE_DIR` — writable directory for the generated XML
//!   (defaults to the process temp dir).
//!
//! Android cannot set either variable before the process starts, so the app
//! hands the same two directories in through [`set_paths`]; those win over the
//! environment, which stays in use for host builds and tests.

use crate::disasm::{detail_branch_target, is_arm_call};
use crate::elf_parser::ElfContext;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

/// Shipped under a neutral name; nothing in the release names the backend.
const LIB_NAME: &str = "libnative_rt.so";

type OpenFn = unsafe extern "C" fn(*const c_char, *const c_char) -> c_int;
type DecompileFn = unsafe extern "C" fn(u64, *const c_char) -> *mut c_char;
type SignatureFn = unsafe extern "C" fn(*const c_char, c_int, *const c_int, c_int) -> c_int;
type ContextFn = unsafe extern "C" fn(*const c_char, i64, u64, u64) -> c_int;
type JniSlotsFn = unsafe extern "C" fn(*const *const c_char, c_int) -> c_int;
type JumpTableFn = unsafe extern "C" fn(u64, u64, *const u64, c_int) -> c_int;

struct NativeFns {
    open: OpenFn,
    decompile: DecompileFn,
    signature: Option<SignatureFn>,
    /// Sets a context register (ARM32's `TMode`) over an address range. Absent
    /// in a shared object built before ARM32 support, which then simply has no
    /// Thumb decoding.
    context: Option<ContextFn>,
    /// Hands the JNI dispatch slot names to the adapter, which builds its
    /// `JNIEnv`/`JavaVM` datatypes from them. Absent in an older shared object,
    /// which then prints a typed `JNIEnv *` with unnamed slot accesses.
    jni_slots: Option<JniSlotsFn>,
    /// Hands the switch table our own CFG pass recovered to the adapter as a
    /// jump-table override. Absent in an older shared object, which is then
    /// left to Ghidra's own recovery.
    jumptable: Option<JumpTableFn>,
}

/// Signatures the file itself cannot carry, keyed by exact symbol name. Kinds
/// are the adapter's: 0 = `void *`, 1 = `int`, 2 = `long`, 3 = `JNIEnv *`,
/// 4 = `JavaVM *`, 5 = `jobject *`, 6 = `jclass *`, 10 = `jint`, 12 = `jboolean`;
/// the return value uses the same numbering, and `-1` means only the leading
/// parameters are known. Only shapes that are fixed by a contract belong here —
/// a JNI entry point always takes `(JavaVM *, void *)`.
fn known_signature(name: &str) -> Option<(c_int, &'static [c_int])> {
    const ON_LOAD: &[c_int] = &[4, 0];
    // `(JNIEnv *, jobject)`: the receiver is a `jclass` on a static native
    // method, but the symbol does not say which, and both are opaque pointers.
    const JAVA_ENTRY: &[c_int] = &[3, 5];
    // Every `Java_*` entry starts this way; how many arguments follow, and what
    // it returns, lives in the Java declaration, so the adapter applies this
    // prototype with its arity and return type left open.
    if name.starts_with("Java_") {
        return Some((-1, JAVA_ENTRY));
    }
    match name {
        "JNI_OnLoad" => Some((10, ON_LOAD)),
        "JNI_OnUnload" => Some((0, ON_LOAD)),
        _ => libc_signature(name),
    }
}

/// Imported libc / bionic calls whose argument counts are fixed by their
/// contract. Without these a caller's listing invents arguments — `signal(8,1)`
/// instead of `signal(8,(void *)0x1)` — because the image carries no prototypes
/// for the PLT stubs. Variadic functions (`__android_log_print`, `snprintf`,
/// `execl`) are deliberately absent: locking them to a fixed arity hides real
/// arguments.
fn libc_signature(name: &str) -> Option<(c_int, &'static [c_int])> {
    const NONE: &[c_int] = &[];
    const PTR1: &[c_int] = &[0];
    const PTR2: &[c_int] = &[0, 0];
    const PTR_INT: &[c_int] = &[0, 1];
    const PTR_LEN: &[c_int] = &[0, 2];
    const PTR_PTR_LEN: &[c_int] = &[0, 0, 2];
    const PTR_LEN_INT: &[c_int] = &[0, 2, 1];
    const BUF_LEN: &[c_int] = &[1, 0, 2];
    const PRCTL: &[c_int] = &[1, 2, 2, 2, 2];
    const MMAP: &[c_int] = &[0, 2, 1, 1, 1, 2];
    const QSORT: &[c_int] = &[0, 2, 2, 0];
    match name {
        "signal" => Some((0, &[1, 0])),
        "prctl" => Some((1, PRCTL)),
        "malloc" => Some((0, &[2])),
        "calloc" => Some((0, &[2, 2])),
        "realloc" => Some((0, PTR_LEN)),
        "free" | "__cxa_finalize" => Some((0, PTR1)),
        "__stack_chk_fail" | "abort" => Some((0, NONE)),
        "memcpy" | "memmove" => Some((0, PTR_PTR_LEN)),
        "memset" => Some((0, &[0, 1, 2])),
        "memcmp" => Some((1, PTR_PTR_LEN)),
        "strlen" => Some((2, PTR1)),
        "strcmp" => Some((1, PTR2)),
        "strncmp" => Some((1, PTR_PTR_LEN)),
        "strdup" => Some((0, PTR1)),
        "mmap" => Some((0, MMAP)),
        "munmap" => Some((1, PTR_LEN)),
        "mprotect" => Some((1, PTR_LEN_INT)),
        "open" => Some((1, &[0, 1, 1])),
        "close" => Some((1, &[1])),
        "read" | "write" => Some((2, BUF_LEN)),
        "lseek" => Some((2, &[1, 2, 1])),
        "pthread_create" => Some((1, &[0, 0, 0, 0])),
        "pthread_join" => Some((1, &[2, 0])),
        "pthread_mutex_lock" | "pthread_mutex_unlock" => Some((1, PTR1)),
        "pthread_mutex_init" => Some((1, PTR2)),
        "dlopen" => Some((0, PTR_INT)),
        "dlsym" => Some((0, PTR2)),
        "dlclose" => Some((1, PTR1)),
        "dlerror" => Some((0, NONE)),
        "getenv" => Some((0, PTR1)),
        "atoi" => Some((1, PTR1)),
        "usleep" | "sleep" => Some((1, &[1])),
        "nanosleep" => Some((1, PTR2)),
        "clock_gettime" => Some((1, PTR_INT)),
        "qsort" => Some((0, QSORT)),
        // Android logging (non-variadic forms only).
        "__android_log_write" => Some((1, &[1, 0, 0])),
        "__android_log_buf_write" => Some((1, &[1, 1, 0, 0])),
        "__android_log_is_loggable" => Some((1, &[1, 0, 1])),
        // Asset manager.
        "AAssetManager_open" => Some((0, &[0, 0, 1])),
        "AAsset_read" => Some((2, &[0, 0, 2])),
        "AAsset_close" => Some((1, &[0])),
        "AAsset_getLength" | "AAsset_getLength64" => Some((2, &[0])),
        "AAsset_seek" => Some((2, &[0, 2, 1])),
        // pthreads the table above misses.
        "pthread_mutex_destroy" | "pthread_mutex_trylock" => Some((1, PTR1)),
        "pthread_cond_signal" | "pthread_cond_broadcast" | "pthread_cond_destroy" => {
            Some((1, PTR1))
        }
        "pthread_cond_wait" => Some((1, PTR2)),
        "pthread_detach" => Some((1, PTR1)),
        "pthread_equal" => Some((1, PTR2)),
        "pthread_self" => Some((0, NONE)),
        "pthread_key_create" => Some((1, &[0, 0])),
        "pthread_key_delete" => Some((1, &[1])),
        // Strings / memory the table above misses.
        "strcpy" | "strcat" => Some((0, &[0, 0])),
        "strchr" | "strrchr" | "strstr" => Some((0, PTR2)),
        "strchrnul" => Some((0, PTR2)),
        "strcasecmp" | "strcoll" => Some((1, PTR2)),
        "strtol" => Some((2, &[0, 0, 1])),
        "strtoll" => Some((2, &[0, 0, 1])),
        "fopen" => Some((0, PTR2)),
        "fclose" | "fileno" => Some((1, PTR1)),
        "fread" | "fwrite" => Some((2, &[0, 2, 2, 0])),
        "fork" | "getpid" | "gettid" => Some((1, NONE)),
        "kill" => Some((1, &[1, 1])),
        "__cxa_throw" => Some((0, &[0, 0, 0])),
        "__cxa_atexit" => Some((1, &[0, 0, 0])),
        _ => None,
    }
}

// SAFETY: the backend is stateless apart from the engine it owns internally;
// `decompile` calls take turns (`decompile_queue`).
unsafe impl Send for NativeFns {}
unsafe impl Sync for NativeFns {}

/// Where the decompiler runs. `Helper` (the app on a device) keeps it in a
/// child process, `elftrace-decomp`, so a crash or hang inside it costs one
/// call instead of the whole app; `Native` loads it into this process, which
/// is what desktop builds and tests without the helper get.
enum Backend {
    Native(NativeFns),
    Helper(crate::ghidra_helper::Helper),
}

impl Backend {
    /// Bumped when the helper restarts: the image it held is gone.
    fn generation(&self) -> u64 {
        match self {
            Backend::Native(_) => 0,
            Backend::Helper(h) => h.generation(),
        }
    }

    fn open(&self, home: &str, xml: &str) -> c_int {
        match self {
            Backend::Native(f) => {
                let (Ok(h), Ok(x)) = (CString::new(home), CString::new(xml)) else {
                    return -1;
                };
                unsafe { (f.open)(h.as_ptr(), x.as_ptr()) }
            }
            Backend::Helper(h) => h.open(home, xml),
        }
    }

    fn decompile(&self, address: u64, name: &str) -> Option<String> {
        match self {
            Backend::Native(f) => {
                let c_name = CString::new(name).ok()?;
                unsafe {
                    let ptr = (f.decompile)(address, c_name.as_ptr());
                    if ptr.is_null() {
                        return None;
                    }
                    let s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
                    libc::free(ptr as *mut libc::c_void);
                    Some(s)
                }
            }
            Backend::Helper(h) => h.decompile(address, name),
        }
    }

    fn has_signature(&self) -> bool {
        match self {
            Backend::Native(f) => f.signature.is_some(),
            Backend::Helper(h) => h.caps().signature,
        }
    }

    fn set_signature(&self, name: &str, ret: c_int, kinds: &[c_int]) {
        match self {
            Backend::Native(f) => {
                if let (Some(sig), Ok(c_name)) = (f.signature, CString::new(name)) {
                    unsafe { sig(c_name.as_ptr(), ret, kinds.as_ptr(), kinds.len() as c_int) };
                }
            }
            Backend::Helper(h) => h.set_signature(name, ret, kinds),
        }
    }

    fn has_context(&self) -> bool {
        match self {
            Backend::Native(f) => f.context.is_some(),
            Backend::Helper(h) => h.caps().context,
        }
    }

    fn set_context(&self, reg: &str, value: i64, lo: u64, hi: u64) {
        match self {
            Backend::Native(f) => {
                if let (Some(set), Ok(c_reg)) = (f.context, CString::new(reg)) {
                    unsafe { set(c_reg.as_ptr(), value, lo, hi) };
                }
            }
            Backend::Helper(h) => h.set_context(reg, value, lo, hi),
        }
    }

    fn set_jni_slots(&self, names: &[CString]) {
        match self {
            Backend::Native(f) => {
                if let Some(set) = f.jni_slots {
                    let ptrs: Vec<*const c_char> = names.iter().map(|n| n.as_ptr()).collect();
                    unsafe { set(ptrs.as_ptr(), ptrs.len() as c_int) };
                }
            }
            Backend::Helper(h) => {
                if h.caps().jni_slots {
                    let names: Vec<String> = names
                        .iter()
                        .map(|n| n.to_string_lossy().into_owned())
                        .collect();
                    h.set_jni_slots(&names);
                }
            }
        }
    }

    fn has_jumptable(&self) -> bool {
        match self {
            Backend::Native(f) => f.jumptable.is_some(),
            Backend::Helper(h) => h.caps().jumptable,
        }
    }

    fn set_jumptable(&self, at: u64, start: u64, targets: &[u64]) {
        match self {
            Backend::Native(f) => {
                if let Some(set) = f.jumptable {
                    let ptr = if targets.is_empty() {
                        std::ptr::null()
                    } else {
                        targets.as_ptr()
                    };
                    unsafe { set(at, start, ptr, targets.len() as c_int) };
                }
            }
            Backend::Helper(h) => h.set_jumptable(at, start, targets),
        }
    }
}

static BACKEND: OnceLock<Option<Backend>> = OnceLock::new();
static LOADED: Mutex<Option<String>> = Mutex::new(None);

/// Bounds on the decompiled-listing cache: a few hundred functions fit, and a
/// large listing cannot evict the whole cache by itself.
const LISTING_CACHE_ENTRIES: usize = 128;
const LISTING_CACHE_BYTES: usize = 8 * 1024 * 1024;

/// Everything a cached listing depends on. The image key includes the globally
/// unique patch revision and symbol epoch, so an edited session never hits a
/// listing made before the edit, while session copies of the same untouched
/// image do share entries. `generation` changes when the helper restarts and
/// `address`/`name`/`arm32`/`is_64`/`thumb` are the decompile options.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ListingKey {
    path: String,
    revision: u64,
    image_id: u64,
    symbol_epoch: u64,
    generation: u64,
    address: u64,
    name: String,
    arm32: bool,
    is_64: bool,
    thumb: bool,
}

struct ListingEntry {
    key: ListingKey,
    text: String,
    bytes: usize,
}

struct ListingCache {
    entries: Vec<ListingEntry>,
    bytes: usize,
}

impl ListingCache {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
            bytes: 0,
        }
    }

    fn get(&mut self, key: &ListingKey) -> Option<String> {
        let pos = self.entries.iter().position(|entry| &entry.key == key)?;
        let entry = self.entries.remove(pos);
        let text = entry.text.clone();
        self.entries.push(entry);
        Some(text)
    }

    fn put(&mut self, key: ListingKey, text: &str) {
        if let Some(pos) = self.entries.iter().position(|entry| entry.key == key) {
            let old = self.entries.remove(pos);
            self.bytes = self.bytes.saturating_sub(old.bytes);
        }
        let bytes = text.len()
            + key.path.len()
            + key.name.len()
            + std::mem::size_of::<ListingKey>()
            + std::mem::size_of::<ListingEntry>();
        if bytes > LISTING_CACHE_BYTES {
            return;
        }
        self.bytes += bytes;
        self.entries.push(ListingEntry {
            key,
            text: text.to_string(),
            bytes,
        });
        while self.entries.len() > LISTING_CACHE_ENTRIES || self.bytes > LISTING_CACHE_BYTES {
            if self.entries.is_empty() {
                break;
            }
            let evicted = self.entries.remove(0);
            self.bytes = self.bytes.saturating_sub(evicted.bytes);
        }
    }
}

static LISTINGS: Mutex<ListingCache> = Mutex::new(ListingCache::new());

fn cached_listing(key: &ListingKey) -> Option<String> {
    LISTINGS.lock().unwrap_or_else(|p| p.into_inner()).get(key)
}

fn store_listing(key: ListingKey, text: &str) {
    LISTINGS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .put(key, text);
}

/// `(sleigh home, cache dir)` supplied by the app over JNI.
static PATHS: Mutex<(Option<String>, Option<String>)> = Mutex::new((None, None));

/// Point the backend at the directories the app owns. Called once at startup on
/// Android, where neither environment variable can be set beforehand.
pub fn set_paths(sleigh_home: Option<String>, cache_dir: Option<String>) {
    if let Ok(mut paths) = PATHS.lock() {
        *paths = (sleigh_home, cache_dir);
    }
}

fn sleigh_home() -> Option<String> {
    if let Ok(paths) = PATHS.lock() {
        if let Some(home) = paths.0.clone() {
            return Some(home);
        }
    }
    std::env::var("ELFTRACE_SLEIGH_HOME").ok().or_else(|| {
        let dir = crate::install::share("sleigh")?;
        Some(dir.to_string_lossy().into_owned())
    })
}

fn path_cache_dir() -> Option<String> {
    PATHS.lock().ok().and_then(|p| p.1.clone())
}

fn backend() -> Option<&'static Backend> {
    BACKEND
        .get_or_init(|| {
            if let Some(helper) = crate::ghidra_helper::Helper::locate() {
                return Some(Backend::Helper(helper));
            }
            native_backend().map(Backend::Native)
        })
        .as_ref()
}

fn native_backend() -> Option<NativeFns> {
    (|| unsafe {
        let name = CString::new(LIB_NAME).ok()?;
        let handle = libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if handle.is_null() {
            return None;
        }
        let open_sym = libc::dlsym(handle, c"ghidra_open".as_ptr());
        let decomp_sym = libc::dlsym(handle, c"ghidra_decompile_addr".as_ptr());
        let sig_sym = libc::dlsym(handle, c"ghidra_set_signature".as_ptr());
        let ctx_sym = libc::dlsym(handle, c"ghidra_set_context".as_ptr());
        let slots_sym = libc::dlsym(handle, c"ghidra_set_jni_slots".as_ptr());
        let jt_sym = libc::dlsym(handle, c"ghidra_set_jumptable".as_ptr());
        if open_sym.is_null() || decomp_sym.is_null() {
            return None;
        }
        Some(NativeFns {
            open: std::mem::transmute::<*mut std::ffi::c_void, OpenFn>(open_sym),
            decompile: std::mem::transmute::<*mut std::ffi::c_void, DecompileFn>(decomp_sym),
            // Optional so an older shared object still loads.
            signature: if sig_sym.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut std::ffi::c_void, SignatureFn>(
                    sig_sym,
                ))
            },
            context: if ctx_sym.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut std::ffi::c_void, ContextFn>(
                    ctx_sym,
                ))
            },
            jni_slots: if slots_sym.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut std::ffi::c_void, JniSlotsFn>(
                    slots_sym,
                ))
            },
            jumptable: if jt_sym.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut std::ffi::c_void, JumpTableFn>(
                    jt_sym,
                ))
            },
        })
    })()
}

/// The JNI dispatch table in jni.h order (slot 0 is `reserved0`), taken from
/// the resolver the listing annotations use, so the name the adapter prints on
/// a slot and the name the annotation writes for the same offset cannot
/// disagree.
fn jni_slot_names() -> Vec<CString> {
    (0..crate::jni_resolver::JNI_ENV_SLOTS)
        .filter_map(|idx| {
            let name = if idx < 4 {
                format!("reserved{idx}")
            } else {
                crate::jni_resolver::resolve_jni_offset(idx * 8, true)?.to_string()
            };
            CString::new(name).ok()
        })
        .collect()
}

/// True when the shared object is present and loadable in this process.
pub fn available() -> bool {
    backend().is_some()
}

/// TMode ranges applied to the image the backend currently holds, so a request
/// for a Thumb pointer the walk never reached can still get a range.
static THUMB_RANGES: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// True when the 16 bytes at `address` are the Thumb import veneer the linker
/// emits for out-of-range `bl` to the PLT (`movw/movt r12; add r12,pc; bx r12`),
/// so a refusal there means "trampoline, no body", not "bad code".
fn is_thumb_veneer(ctx: &ElfContext, address: u64) -> bool {
    // `address` is a virtual address; map it to a file offset before reading.
    let Some(offset) = ctx.vaddr_to_offset(address) else {
        return false;
    };
    let Ok(offset) = usize::try_from(offset) else {
        return false;
    };
    let Some(word) = ctx.raw.get(offset..offset.saturating_add(16)) else {
        return false;
    };
    let w: Vec<u32> = word
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let (w0, w1, w2) = (w[0], w[1], w[2]);
    (w0 & 0x0000_FFF0) == 0x0000_F240
        && (w0 >> 24) & 0xF == 0xC
        && (w1 & 0x0000_FFF0) == 0x0000_F2C0
        && (w1 >> 24) & 0xF == 0xC
        && (w2 & 0xFFFF) == 0x44FC
        && (w2 >> 16) == 0x4760
}

/// Calls the backend's decompile entry and takes the text it returns.
fn backend_decompile(be: &Backend, address: u64, name: &CStr) -> Option<String> {
    be.decompile(address, &name.to_string_lossy())
}

const REFUSED_SWITCH: &str = "Could not recover jumptable at ";

/// The addresses of the indirect jumps the listing says it could not follow.
fn refused_switches(text: &str) -> Vec<u64> {
    text.split(REFUSED_SWITCH)
        .skip(1)
        .filter_map(|rest| {
            let digits = rest.trim_start_matches("0x");
            let end = digits.find(|c: char| !c.is_ascii_hexdigit())?;
            u64::from_str_radix(&digits[..end], 16).ok()
        })
        .collect()
}

/// The backend keeps a function's warnings, so the listing made with the tables
/// still has those of the one made without. `refused` are the switches the
/// first one gave up on.
fn without_old_warnings(text: &str, refused: &[u64]) -> String {
    // A switch that was handed over but is still a call keeps its warning.
    let solved = text.matches("Switch is manually overridden").count() >= refused.len();
    let is_old = |line: &str| {
        let line = line.trim();
        solved
            && line.starts_with("/* WARNING:")
            && line.ends_with("*/")
            && (line.contains(REFUSED_SWITCH) || line.contains("Treating indirect jump as call"))
    };
    text.split_inclusive('\n')
        .filter(|line| !is_old(line))
        .collect()
}

/// Hands Ghidra the switch tables this crate's own CFG pass recovered for the
/// function at `address` and the jumps in `refused`, so the backend emits a
/// `switch` instead of an indirect call. Returns whether any table was found.
///
/// Ghidra derives a table's bounds from the guard on the switch variable; when
/// that fails it reports `Could not recover jumptable ... Too many branches`,
/// prints the dispatch as a call through the table, and then reads the table
/// bytes as code while tracing flow.
fn push_jump_tables(ctx: &ElfContext, address: u64, be: &Backend, refused: &[u64]) -> bool {
    if !be.has_jumptable() {
        return false;
    }
    // Clear whatever the previous function left behind: the adapter keeps one
    // engine per process.
    be.set_jumptable(0, 0, &[]);
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let range = crate::decompiler::find_function_range(ctx, address);
    let pipeline = crate::decompiler::analysis::DecompilerPipeline::new(
        crate::decompiler::arch::ArchKind::from_e_machine(e_machine),
    );
    let Ok(func) = pipeline.analyze_function(
        ctx,
        range.name.clone(),
        range.start,
        range.size,
        range.thumb,
    ) else {
        return false;
    };
    let tables = &func.jump_tables;
    let mut installed = false;
    for b in &func.blocks {
        let Some(jt) = tables.get(&b.start_address) else {
            continue;
        };
        if jt.cases.is_empty() || !refused.contains(&jt.branch) {
            continue;
        }
        // Only the case targets: an out-of-range default is not a table entry,
        // and listing it would shift every case by one.
        let targets: Vec<u64> = jt.cases.iter().map(|(_, t)| *t).collect();
        let start = jt.cases[0].0 as u64;
        be.set_jumptable(b.end_address, start, &targets);
        installed = true;
    }
    installed
}

/// Decompile one function through the backend. `None` means "not available or
/// the backend refused" and the caller should fall back to the in-house engine.
pub fn decompile(ctx: &ElfContext, address: u64, name: &str) -> Option<String> {
    // Validate the backend and its configuration before consulting the cache:
    // a host without either must keep returning `None` (in-house fallback).
    let be = backend()?;
    let home = sleigh_home()?;
    // ARM32 pointers carry the Thumb bit: passing one decompiles the halfword
    // after the function as ARM code, which is what `halt_unimplemented` in a
    // Thumb function's listing means. The bit itself says the mode. Other
    // architectures have no mode bit — an odd i386 or x86-64 address is a real
    // address, and masking it decompiles the byte before the function.
    let arm32 = ctx.get_info().map(|i| i.e_machine == 40).unwrap_or(false);
    // Pointer stride of the interface tables the listing indexes: 8 bytes on
    // AArch64/x86-64, 4 on ARMv7/x86.
    let is_64 = ctx.get_info().map(|i| i.is_64).unwrap_or(true);
    let thumb_pointer = arm32 && address & 1 != 0;
    let address = if thumb_pointer { address & !1 } else { address };
    let key = listing_key(ctx, be, address, name, arm32, is_64, thumb_pointer);
    if let Some(text) = cached_listing(&key) {
        return Some(text);
    }
    // One `Engine` per process holds one image with its own mutable state, and
    // libdecomp makes no thread-safety promise: two threads inside it at once
    // corrupt the symbol table and segfault. The Android app and the test
    // harness both call in from several threads, so the whole backend call —
    // load, context, signature, decompile — is serialised here. A cache hit
    // above never waits for this lock.
    let _turn = crate::decompile_queue::enter()?;
    // Another request may have filled the cache while this one waited.
    if let Some(text) = cached_listing(&key) {
        return Some(text);
    }
    ensure_loaded(ctx, be, &home)?;
    if thumb_pointer {
        mark_thumb(ctx, be, address);
    }
    // Loading the image replaced the TMode ranges, so the effective mode (and
    // therefore the cache key) can differ from the pre-lock guess.
    let key = listing_key(ctx, be, address, name, arm32, is_64, thumb_pointer);
    if let Some(text) = cached_listing(&key) {
        return Some(text);
    }
    let finish = |text: String| -> String {
        let key = listing_key(ctx, be, address, name, arm32, is_64, thumb_pointer);
        store_listing(key, &text);
        text
    };
    let c_name = CString::new(name).ok()?;
    if let (true, Some((ret, kinds))) = (be.has_signature(), known_signature(name)) {
        be.set_signature(name, ret, kinds);
    }
    // Ghidra goes first: the switches it recovers itself have the case values
    // of the source and no bounds check left over, which a table handed to it
    // does not give. The adapter keeps the tables of the function before.
    if be.has_jumptable() {
        be.set_jumptable(0, 0, &[]);
    }
    let mut text = backend_decompile(be, address, &c_name)?;
    // A refusal to recover a switch table makes the listing read as an indirect
    // call and sends flow through the table bytes. This crate's CFG pass
    // recovers those tables, so pass what it found to the decompiler and take
    // its second answer.
    let refused = refused_switches(&text);
    if !refused.is_empty() && push_jump_tables(ctx, address, be, &refused) {
        if let Some(again) = backend_decompile(be, address, &c_name) {
            if again.contains("Switch is manually overridden") {
                text = without_old_warnings(&again, &refused);
            }
        }
    }
    if text.trim_start().starts_with("/* error") || text.trim_start().starts_with("/* load failed")
    {
        return None;
    }
    // The backend answered, but with an address it could not decode (a stub, an
    // address outside the image, code in the other instruction mode). A body
    // that decoded and only met bad data in a dead tail is the opposite: far
    // better than the in-house text, and the warning stays visible in it.
    if text.contains("halt_baddata") && !has_body(&text) {
        // An ARM32 export can sit on a Thumb import veneer: .dynsym names the
        // trampoline, and the function the name really points at lives at a
        // sibling address. Follow that shared name once before giving up.
        let veneer_here = if arm32 && is_thumb_veneer(ctx, address) {
            // The veneer test only looks at the bytes at `address`; a stripped
            // image can have veneer-shaped code with no symbol there, and
            // indexing the map would panic.
            ctx.syms_map.get(&address)
        } else {
            None
        };
        if let Some(here) = veneer_here {
            let sibling = ctx
                .syms_map
                .values()
                .find(|s| s.sym == here.sym && s.value != address && s.value != 0)
                .map(|s| s.value);
            if let Some(real) = sibling {
                if let Ok(c_real) = CString::new(
                    ctx.syms_map
                        .get(&real)
                        .map(|s| s.sym.as_str())
                        .unwrap_or(""),
                ) {
                    if let Some(retry) = backend_decompile(be, real, &c_real) {
                        if has_body(&retry)
                            && !(retry.trim_start().starts_with("/* error")
                                || retry.trim_start().starts_with("/* load failed"))
                        {
                            return Some(finish(annotate_c_listing(&retry, ctx, is_64)));
                        }
                    }
                }
            }
        }
        // An even ARM32 address that refuses as ARM is usually a Thumb function
        // the image walk never reached, so no TMode range covers it. Retry once
        // as Thumb before giving the address to the in-house engine.
        if arm32 && !thumb_pointer {
            mark_thumb(ctx, be, address);
            if let Ok(ranges) = THUMB_RANGES.lock() {
                if ranges
                    .iter()
                    .any(|(lo, hi)| address >= *lo && address < *hi)
                {
                    if let Some(retry) = backend_decompile(be, address, &c_name) {
                        if !(retry.trim_start().starts_with("/* error")
                            || retry.trim_start().starts_with("/* load failed"))
                            && has_body(&retry)
                        {
                            drop(ranges);
                            return Some(finish(annotate_c_listing(&retry, ctx, is_64)));
                        }
                    }
                }
            }
        }
        return None;
    }
    Some(finish(annotate_c_listing(&text, ctx, is_64)))
}

/// True when the listing holds a statement beyond the signature, the locals,
/// the braces, comments and a `halt_*()` call — i.e. the decompiler actually
/// decoded the function.
fn has_body(text: &str) -> bool {
    text.lines().map(str::trim).any(|line| {
        !line.is_empty()
            && !line.starts_with("/*")
            && !line.starts_with("//")
            && line != "{"
            && line != "}"
            && !line.starts_with("halt_")
            // skip the signature: a `)` that is not a call's `);`
            && (!line.ends_with(')') || line.ends_with(");"))
            // skip a local declaration: a statement with no call in it
            && (!line.ends_with(';') || line.contains('('))
    })
}

/// Give one address a Thumb range on demand. The image's own walk covers every
/// entry it reached; this covers a Thumb pointer the caller supplied from
/// elsewhere (an xref, a literal pool, a vtable) whose function the walk never
/// visited. The range stops at the next known symbol so it cannot leak into a
/// following ARM function.
fn mark_thumb(ctx: &ElfContext, be: &Backend, address: u64) {
    if !be.has_context() {
        return;
    }
    let covered = match THUMB_RANGES.lock() {
        Ok(ranges) => ranges
            .iter()
            .any(|(lo, hi)| address >= *lo && address < *hi),
        Err(_) => true,
    };
    if covered {
        return;
    }
    let end = ctx
        .next_symbol_start(address)
        .filter(|next| *next > address)
        .unwrap_or(address + 256)
        .min(address + 4096);
    if end <= address {
        return;
    }
    be.set_context("TMode", 1, address, end);
    if let Ok(mut ranges) = THUMB_RANGES.lock() {
        ranges.push((address, end));
    }
}

/// True when `address` lies in a TMode range currently applied to the backend
/// image (Thumb code in an ARM32 image).
fn in_thumb_range(address: u64) -> bool {
    THUMB_RANGES
        .lock()
        .map(|ranges| ranges.iter().any(|&(lo, hi)| address >= lo && address < hi))
        .unwrap_or(false)
}

fn listing_key(
    ctx: &ElfContext,
    be: &Backend,
    address: u64,
    name: &str,
    arm32: bool,
    is_64: bool,
    thumb_pointer: bool,
) -> ListingKey {
    ListingKey {
        path: ctx.path.clone(),
        revision: ctx.revision(),
        image_id: ctx.image_id(),
        symbol_epoch: ctx.symbol_epoch(),
        generation: be.generation(),
        address,
        name: name.to_string(),
        arm32,
        is_64,
        thumb: thumb_pointer || (arm32 && in_thumb_range(address)),
    }
}

fn ensure_loaded(ctx: &ElfContext, be: &Backend, home: &str) -> Option<()> {
    let key = format!(
        "{}#{}#{}#{}#{}",
        ctx.path,
        ctx.revision(),
        ctx.image_id(),
        ctx.symbol_epoch(),
        be.generation()
    );
    let mut loaded = LOADED.lock().ok()?;
    if loaded.as_deref() == Some(key.as_str()) {
        return Some(());
    }
    let (xml, thumb_ranges) = build_image(ctx)?;
    let dir = cache_dir()?;
    let file = dir.join("decomp_image.xml");
    std::fs::write(&file, xml).ok()?;
    let rc = be.open(home, &file.to_string_lossy());
    if rc != 0 {
        return None;
    }
    // The JNI datatypes belong to the architecture `open` just built, so the
    // slot names go across after it. Without them the adapter still types a
    // `JNIEnv *`, but every slot access stays an anonymous offset.
    be.set_jni_slots(&jni_slot_names());
    // The XML carries bytes and names only; ARM32's instruction mode lives in
    // the decompiler's context database, which has to be told after the image
    // is open and before anything is decompiled.
    if be.has_context() {
        for &(lo, hi) in &thumb_ranges {
            be.set_context("TMode", 1, lo, hi);
        }
    }
    if let Ok(mut ranges) = THUMB_RANGES.lock() {
        *ranges = thumb_ranges;
    }
    *loaded = Some(key);
    seed_import_signatures(ctx, be);
    Some(())
}

/// Lock the known libc prototypes onto the image's import stubs, so a caller's
/// body is decompiled against the real arity instead of a derived one.
fn seed_import_signatures(ctx: &ElfContext, be: &Backend) {
    use object::Object;
    if !be.has_signature() {
        return;
    }
    let mut names: Vec<String> = ctx.plt_stubs().map(|(_, n)| n.to_string()).collect();
    // x86 stubs live in `.plt`/`.plt.sec` with no symbol table entry, so the
    // context's relocation scan does not decode them; they only come from the
    // byte-pattern scan `build_image` also uses.
    if let Ok(obj) = object::File::parse(&*ctx.raw) {
        if matches!(
            obj.architecture(),
            object::Architecture::X86_64 | object::Architecture::I386
        ) {
            names.extend(x86_plt_stubs(&obj).into_iter().map(|(_, n)| n));
        }
    }
    for name in &names {
        let Some((ret, kinds)) = libc_signature(name) else {
            continue;
        };
        be.set_signature(name, ret, kinds);
    }
}

fn cache_dir() -> Option<PathBuf> {
    let dir = match path_cache_dir().or_else(|| std::env::var("ELFTRACE_CACHE_DIR").ok()) {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => std::env::temp_dir(),
    };
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

/// The language id each supported machine maps to, or `None` when the backend
/// has no spec for it (the caller then falls back to the in-house engine).
fn arch_id(arch: object::Architecture) -> Option<&'static str> {
    use object::Architecture::*;
    match arch {
        Aarch64 => Some("AARCH64:LE:64:v8A"),
        Arm => Some("ARM:LE:32:v7"),
        X86_64 => Some("x86:LE:64:default"),
        I386 => Some("x86:LE:32:default"),
        _ => None,
    }
}

/// x86 PLT stubs, keyed to the `.rela.plt` entry they serve. The stub layout is
/// not fixed: a modern `-z now` / IBT image has a short `.plt` resolver plus
/// `.plt.sec` stubs at `16 * i`, a classic image has stubs at `.plt + 16 * (i +
/// 1)`, and PIE builds add `.plt.got`. So rather than assume a stride, match each
/// relocation's GOT slot to the stub that jumps through it: `ff 25 rel32`.
pub(crate) fn x86_plt_stubs(obj: &object::File) -> Vec<(u64, String)> {
    use object::{Object, ObjectSection, ObjectSymbol};
    // 64-bit ELF uses `.rela.plt` (24-byte RELA); i386 keeps the addend in the
    // GOT and therefore uses `.rel.plt` (8-byte REL).
    let mut entries: Vec<(u64, usize)> = Vec::new();
    if let Some(rela) = obj.section_by_name(".rela.plt").and_then(|s| s.data().ok()) {
        for e in rela.chunks_exact(24) {
            entries.push((
                u64::from_le_bytes(e[0..8].try_into().unwrap()),
                (u64::from_le_bytes(e[8..16].try_into().unwrap()) >> 32) as usize,
            ));
        }
    } else if let Some(rel) = obj.section_by_name(".rel.plt").and_then(|s| s.data().ok()) {
        for e in rel.chunks_exact(8) {
            entries.push((
                u32::from_le_bytes(e[0..4].try_into().unwrap()) as u64,
                (u32::from_le_bytes(e[4..8].try_into().unwrap()) >> 8) as usize,
            ));
        }
    }
    let plts: Vec<(u64, Vec<u8>)> = [".plt", ".plt.sec", ".plt.got"]
        .iter()
        .filter_map(|n| obj.section_by_name(n))
        .filter_map(|s| Some((s.address(), s.data().ok()?.to_vec())))
        .collect();
    let syms: std::collections::HashMap<object::SymbolIndex, _> =
        obj.dynamic_symbols().map(|s| (s.index(), s)).collect();
    let got = obj
        .symbol_by_name("_GLOBAL_OFFSET_TABLE_")
        .map(|s| s.address());
    let mut out = Vec::new();
    for (slot, sym_index) in entries {
        let Some(sym) = syms.get(&object::SymbolIndex(sym_index)) else {
            continue;
        };
        let Ok(name) = sym.name() else { continue };
        for (base, bytes) in &plts {
            let hit = (0..bytes.len().saturating_sub(6))
                .find(|&i| plt_stub_slot(bytes, i, *base, got) == Some(slot));
            if let Some(i) = hit {
                // CET stubs start with `endbr64` / `endbr32`; calls target the entry.
                let cet = i >= 4
                    && (bytes[i - 4..i] == [0xf3, 0x0f, 0x1e, 0xfa]
                        || bytes[i - 4..i] == [0xf3, 0x0f, 0x1e, 0xfb]);
                out.push((*base + i as u64 - if cet { 4 } else { 0 }, name.to_string()));
                break;
            }
        }
    }
    out
}

/// The GOT slot a `jmp *...` at `i` reads: `ff 25 rel32` (absolute, 64-bit and
/// modern 32-bit) or `ff a3 disp32` (EBX-relative, classic i386 PIC stubs).
fn plt_stub_slot(bytes: &[u8], i: usize, base: u64, got: Option<u64>) -> Option<u64> {
    let disp = |at: usize| i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    match (bytes[i], bytes[i + 1]) {
        (0xff, 0x25) => Some((base + i as u64 + 6).wrapping_add_signed(disp(i + 2) as i64)),
        (0xff, 0xa3) => Some(got?.wrapping_add_signed(disp(i + 2) as i64)),
        _ => None,
    }
}

/// Pointer values from `.rela.dyn` / `.rela.plt`, keyed by the address they are
/// stored at. Only the forms an image can express are applied: relative
/// relocations (rebased internal pointers), absolute 64-bit symbol pointers,
/// and `GLOB_DAT`/`JUMP_SLOT` for imports, which point at the import's stub so
/// a call through the GOT reads as a call to the import. AArch64 and x86-64
/// both use 24-byte RELA entries; 32-bit ELF uses REL (addend in the image) and
/// stays on the in-house engine.
fn relocation_patches(
    obj: &object::File,
    stub_by_name: &std::collections::HashMap<String, u64>,
) -> std::collections::BTreeMap<u64, u64> {
    use object::Architecture::*;
    use object::{Object, ObjectSection, ObjectSymbol, ObjectSymbolTable};
    let mut out = std::collections::BTreeMap::new();
    let arch = obj.architecture();
    // Import slots (GLOB_DAT/JUMP_SLOT) are in `.rela.plt`/`.rel.plt`; the rest
    // in `.rela.dyn`/`.rel.dyn`. 64-bit sections are RELA (24 bytes, addend
    // explicit); i386 uses REL (8 bytes, addend lives in the image).
    let sections: Vec<(Vec<u8>, bool)> = if matches!(arch, I386 | Arm) {
        [".rel.dyn", ".rel.plt"]
            .iter()
            .filter_map(|name| obj.section_by_name(name))
            .filter_map(|section| section.data().ok().map(|data| (data.to_vec(), true)))
            .collect()
    } else {
        [".rela.dyn", ".rela.plt"]
            .iter()
            .filter_map(|name| obj.section_by_name(name))
            .filter_map(|section| section.data().ok().map(|data| (data.to_vec(), false)))
            .collect()
    };
    for (data, is_rel) in sections {
        let stride = if is_rel { 8 } else { 24 };
        for entry in data.chunks_exact(stride) {
            let (offset, info, addend) = if is_rel {
                (
                    u32::from_le_bytes(entry[0..4].try_into().unwrap()) as u64,
                    u32::from_le_bytes(entry[4..8].try_into().unwrap()) as u64,
                    0i64,
                )
            } else {
                let word = |at: usize| u64::from_le_bytes(entry[at..at + 8].try_into().unwrap());
                (word(0), word(8), word(16) as i64)
            };
            let sym_index = (info >> if is_rel { 8 } else { 32 }) as usize;
            // ELF32 packs the type into the low byte, below the symbol index.
            let rtype = (info & if is_rel { 0xff } else { 0xffff_ffff }) as u32;
            // By table index: the symbol iterator leaves out the null entry.
            let symbol = || {
                let table = obj.dynamic_symbol_table()?;
                table.symbol_by_index(object::SymbolIndex(sym_index)).ok()
            };
            let stub = || {
                symbol()
                    .and_then(|sym| sym.name().ok())
                    .and_then(|name| stub_by_name.get(name).copied())
            };
            let value = match arch {
                Aarch64 => match rtype {
                    1027 => Some(addend as u64), // R_AARCH64_RELATIVE
                    257 => symbol().map(|s| s.address().wrapping_add(addend as u64)), // ABS64
                    1025 | 1026 => stub(),       // GLOB_DAT | JUMP_SLOT
                    _ => None,
                },
                X86_64 => match rtype {
                    8 => Some(addend as u64), // R_X86_64_RELATIVE
                    1 => symbol().map(|s| s.address().wrapping_add(addend as u64)), // R_X86_64_64
                    6 | 7 => stub().or_else(|| symbol().map(|s| s.address())), // GLOB_DAT | JUMP_SLOT
                    _ => None,
                },
                I386 => match rtype {
                    // R_386_32: addend is already the stored word.
                    1 => symbol().map(|s| {
                        s.address()
                            .wrapping_add(image_u32(obj, offset).unwrap_or(0) as u64)
                    }),
                    // GLOB_DAT | JUMP_SLOT
                    6 | 7 => stub().or_else(|| symbol().map(|s| s.address())),
                    // R_386_RELATIVE already holds its link-time value.
                    _ => None,
                },
                Arm => match rtype {
                    // R_ARM_ABS32: addend is already the stored word. A Thumb
                    // entry keeps bit 0, which is what marks it Thumb.
                    2 => symbol().map(|s| {
                        s.address()
                            .wrapping_add(image_u32(obj, offset).unwrap_or(0) as u64)
                    }),
                    // R_ARM_GLOB_DAT | R_ARM_JUMP_SLOT
                    21 | 22 => stub().or_else(|| symbol().map(|s| s.address() & !1)),
                    // R_ARM_RELATIVE already holds its link-time value.
                    _ => None,
                },
                _ => None,
            };
            if let Some(value) = value {
                out.insert(offset, value);
            }
        }
    }
    out
}

/// The 4-byte word stored at `addr` in the unrelocated image.
fn image_u32(obj: &object::File, addr: u64) -> Option<u32> {
    use object::{Object, ObjectSection};
    for section in obj.sections() {
        let base = section.address();
        if addr >= base && addr + 4 <= base + section.size() {
            let data = section.data().ok()?;
            let off = (addr - base) as usize;
            return Some(u32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?));
        }
    }
    None
}

/// Executable regions as `(base address, bytes)`, for the ARM32 walker.
fn exec_regions(obj: &object::File) -> Vec<(u64, Vec<u8>)> {
    use object::{Object, ObjectSection, ObjectSegment};
    let mut out: Vec<(u64, Vec<u8>)> = obj
        .sections()
        .filter(|s| s.kind() == object::SectionKind::Text)
        .filter_map(|s| Some((s.address(), s.data().ok()?.to_vec())))
        .filter(|(_, d)| !d.is_empty())
        .collect();
    if out.is_empty() {
        for seg in obj.segments() {
            let exec = matches!(seg.flags(), object::SegmentFlags::Elf { p_flags, .. }
                if p_flags.0 & object::elf::PF_X.0 != 0);
            if !exec {
                continue;
            }
            if let Ok(d) = seg.data() {
                if !d.is_empty() {
                    out.push((seg.address(), d.to_vec()));
                }
            }
        }
    }
    out
}

fn region_at(regions: &[(u64, Vec<u8>)], addr: u64) -> Option<&[u8]> {
    for (base, data) in regions {
        let len = data.len() as u64;
        if addr >= *base && addr < base + len {
            return Some(&data[(addr - base) as usize..]);
        }
    }
    None
}

fn in_regions(regions: &[(u64, Vec<u8>)], addr: u64) -> bool {
    regions
        .iter()
        .any(|(base, d)| addr >= *base && addr < base + d.len() as u64)
}

fn arm_cs(thumb: bool) -> Option<capstone::Capstone> {
    use capstone::arch::arm::{ArchExtraMode, ArchMode};
    use capstone::prelude::*;
    let mut cs = Capstone::new()
        .arm()
        .mode(if thumb {
            ArchMode::Thumb
        } else {
            ArchMode::Arm
        })
        .extra_mode([ArchExtraMode::V8].iter().copied())
        .build()
        .ok()?;
    cs.set_detail(true).ok()?;
    Some(cs)
}

/// An ARM32 image has no single instruction mode: `.symtab`/`.dynsym` mark a
/// Thumb function with the low bit of `st_value`, and a stripped image marks
/// nothing. Follow direct calls from every known entry — `bl` keeps the mode,
/// `blx` switches it — so the decompiler can be told each address's `TMode`.
struct Arm32CodeModes {
    /// Call targets that carried no symbol.
    discovered: Vec<(u64, bool)>,
    /// Thumb ranges for the backend's context database.
    thumb_ranges: Vec<(u64, u64)>,
}

/// Whether an address the ELF symbol tables do not cover was reached as Thumb
/// by the call walk (`bl` keeps the mode, `blx` switches it). Used by the
/// emulator for recovered `sub_<addr>` functions.
pub(crate) fn arm32_discovered_thumb(obj: &object::File, target: u64) -> Option<bool> {
    let modes = arm32_code_modes(obj);
    modes
        .discovered
        .iter()
        .find(|(addr, _)| *addr == target)
        .map(|(_, thumb)| *thumb)
}

fn arm32_code_modes(obj: &object::File) -> Arm32CodeModes {
    use object::{Object, ObjectSymbol};
    use std::collections::{BTreeMap, VecDeque};

    let mut sizes: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    let mut modes: BTreeMap<u64, bool> = BTreeMap::new();
    for sym in obj.dynamic_symbols().chain(obj.symbols()) {
        if !sym.is_definition() || sym.kind() != object::SymbolKind::Text {
            continue;
        }
        let raw = sym.address();
        if raw == 0 {
            continue;
        }
        let addr = raw & !1;
        // A symbol's bit wins over anything the walk infers.
        modes.insert(addr, raw & 1 != 0);
        if sym.size() > 0 {
            sizes.insert(addr, sym.size());
        }
    }
    let regions = exec_regions(obj);
    let mut queue: VecDeque<(u64, bool, u64)> = modes
        .iter()
        .map(|(&a, &t)| (a, t, *sizes.get(&a).unwrap_or(&0)))
        .collect();
    let mut discovered: Vec<(u64, bool)> = Vec::new();
    let mut seen: std::collections::HashSet<(u64, bool)> =
        queue.iter().map(|(a, t, _)| (*a, *t)).collect();
    let mut budget = 400_000usize;
    let (Some(mut cs_arm), Some(mut cs_thumb)) = (arm_cs(false), arm_cs(true)) else {
        return Arm32CodeModes {
            discovered,
            thumb_ranges: Vec::new(),
        };
    };

    while let Some((start, thumb, size)) = queue.pop_front() {
        let Some(text) = region_at(&regions, start) else {
            continue;
        };
        // An unsized function is walked for at most one page, and any walk stops
        // at a return or an unconditional branch: past that is data or the next
        // function, and decoding it as code invents call targets.
        let limit = if size > 0 {
            (size as usize).min(text.len())
        } else {
            text.len().min(4096)
        };
        let mut dot = 0usize;
        while dot + 2 <= limit && budget > 0 {
            let cs = if thumb { &mut cs_thumb } else { &mut cs_arm };
            let at = start + dot as u64;
            let Ok(insns) = cs.disasm_count(&text[dot..limit], at, 1) else {
                break;
            };
            let Some(insn) = insns.iter().next() else {
                break;
            };
            budget -= 1;
            let mnem = insn.mnemonic().unwrap_or("");
            let ops = insn.op_str().unwrap_or("");
            dot += insn.bytes().len().max(2);
            if is_arm_call(mnem) {
                if let Some(target) = detail_branch_target(cs, insn) {
                    // `bl` stays in the caller's mode; `blx` is how ARMv7 code
                    // switches between ARM and Thumb.
                    let mode = if mnem.starts_with("blx") {
                        !thumb
                    } else {
                        thumb
                    };
                    let target = target & !1;
                    if in_regions(&regions, target) && seen.insert((target, mode)) {
                        queue.push_back((target, mode, 0));
                        discovered.push((target, mode));
                    }
                }
            }
            // A conditional return falls through, and a literal load only
            // names `pc` as its base.
            let returns = match mnem.split('.').next().unwrap_or("") {
                "bx" => ops.starts_with("lr"),
                "pop" => ops.contains("pc"),
                "ldr" => ops.starts_with("pc"),
                "udf" | "undef" | "b" => true,
                _ => false,
            };
            if returns {
                break;
            }
        }
    }
    for (addr, thumb) in &discovered {
        modes.entry(*addr).or_insert(*thumb);
    }
    let all: Vec<(u64, bool)> = modes.iter().map(|(&a, &t)| (a, t)).collect();
    let mut thumb_ranges = Vec::new();
    for (i, (start, thumb)) in all.iter().enumerate() {
        if !thumb {
            continue;
        }
        // Bound the range at the next entry so Thumb mode never leaks into a
        // following ARM function. `st_size` is not used as the bound: Ghidra
        // follows a tail branch or a shared epilogue past it, and stopping at
        // the size cuts that code into the default mode, which is the classic
        // "bad instruction data" listing.
        // The last function runs to the end of its section.
        let mut end = match all.get(i + 1) {
            Some((next, _)) => *next,
            None => *start + region_at(&regions, *start).map_or(4, |text| text.len() as u64),
        };
        if end <= *start {
            end = *start + 4;
        }
        thumb_ranges.push((*start, end));
    }
    Arm32CodeModes {
        discovered,
        thumb_ranges,
    }
}

/// Write relocated pointers into a segment loaded at `base`. A 32-bit slot is
/// one word (`pointer` = 4): writing eight bytes would clear the one after it.
fn apply_pointers(
    bytes: &mut [u8],
    base: u64,
    patches: &std::collections::BTreeMap<u64, u64>,
    pointer: usize,
) {
    let end = base.saturating_add(bytes.len() as u64);
    for (addr, value) in patches.range(base..end) {
        let at = (*addr - base) as usize;
        if at + pointer <= bytes.len() {
            bytes[at..at + pointer].copy_from_slice(&value.to_le_bytes()[..pointer]);
        }
    }
}

/// Build the `<binaryimage>` XML the backend's loader reads, plus the Thumb
/// address ranges ARM32 needs in the decompiler's context database. A machine
/// with no Sleigh spec returns `None` so the caller falls back.
fn build_image(ctx: &ElfContext) -> Option<(String, Vec<(u64, u64)>)> {
    use object::{Object, ObjectSegment, ObjectSymbol};

    let obj = object::File::parse(&*ctx.raw).ok()?;
    let language = arch_id(obj.architecture())?;
    let mut xml = String::with_capacity(ctx.raw.len() * 2 + 4096);
    xml.push_str(&format!(
        "<binaryimage arch=\"{}\" space=\"ram\">\n",
        language
    ));
    // A linked .so keeps its pointers (jump tables, string and vtable slots) as
    // relocations applied at load time. The XML is a flat image, so apply the
    // ones we can read ourselves: without them a switch table entry is a pointer
    // to nothing and Ghidra treats the switch as an indirect jump.
    let arch = obj.architecture();
    let mut stub_by_name: std::collections::HashMap<String, u64> = ctx
        .plt_stubs()
        .map(|(addr, name)| (name.to_string(), addr))
        .collect();
    // x86 keeps its stubs in `.plt` with no symbol table entry, so the context's
    // table does not carry them; read `.rela.plt` order instead.
    let x86_stubs = if matches!(
        arch,
        object::Architecture::X86_64 | object::Architecture::I386
    ) {
        x86_plt_stubs(&obj)
    } else {
        Vec::new()
    };
    for (addr, name) in &x86_stubs {
        stub_by_name.entry(name.clone()).or_insert(*addr);
    }
    let patches = relocation_patches(&obj, &stub_by_name);
    let pointer = if obj.is_64() { 8 } else { 4 };
    for seg in obj.segments() {
        let Ok(data) = seg.data() else { continue };
        if data.is_empty() {
            continue;
        }
        let mut bytes = data.to_vec();
        let base = seg.address();
        apply_pointers(&mut bytes, base, &patches, pointer);
        xml.push_str(&format!(
            "  <bytechunk space=\"ram\" offset=\"0x{:x}\">",
            seg.address()
        ));
        for b in &bytes {
            xml.push_str(&format!("{:02x}", b));
        }
        xml.push_str("</bytechunk>\n");
    }
    let mut named = std::collections::HashSet::new();
    for sym in obj.dynamic_symbols() {
        if !sym.is_definition() || sym.address() == 0 {
            continue;
        }
        let Ok(name) = sym.name() else { continue };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
            continue;
        }
        // ARM32 marks a Thumb function with bit 0 of st_value; an odd symbol
        // offset would name the halfword after the function, so drop the bit.
        let addr = if arch == object::Architecture::Arm && sym.kind() == object::SymbolKind::Text {
            sym.address() & !1
        } else {
            sym.address()
        };
        named.insert(addr);
        xml.push_str(&format!(
            "  <symbol space=\"ram\" offset=\"0x{:x}\" name=\"{}\"/>\n",
            addr,
            escape(name)
        ));
    }
    // The context's own table carries what .dynsym does not: PLT stubs named
    // after the import they jump to, local symbols, and anything the app
    // renamed. Without them every PLT call is an indirect jump to unnamed data,
    // which Ghidra reports as "Possible PIC construction" and leaves as
    // `func_0x...`.
    let mut seen: std::collections::HashSet<u64> = named.clone();
    let mut extra: Vec<(u64, String)> = Vec::new();
    for (addr, sym) in ctx.syms_map.iter() {
        if *addr == 0
            || sym.sym.is_empty()
            || !sym.sym.bytes().all(|b| b.is_ascii_graphic())
            || !seen.insert(*addr)
        {
            continue;
        }
        extra.push((*addr, sym.sym.clone()));
    }
    for (stub, name) in ctx.plt_stubs() {
        if stub != 0 && name.bytes().all(|b| b.is_ascii_graphic()) && seen.insert(stub) {
            extra.push((stub, name.to_string()));
        }
    }
    for (stub, name) in &x86_stubs {
        if *stub != 0 && name.bytes().all(|b| b.is_ascii_graphic()) && seen.insert(*stub) {
            extra.push((*stub, name.clone()));
        }
    }
    // Ghidra only turns `bl` into a call when the target is a known function, and
    // the XML loader creates none by itself. So name every direct call target:
    // the BTI stubs LLD puts in .text for imports (call sites branch to the
    // `bti c`, not to the .plt entry), and stripped local functions, which
    // otherwise show up as "Possible PIC construction" plus `func_0x...`.
    let plt_names: std::collections::HashMap<u64, &str> = ctx.plt_stubs().collect();
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for seg in obj.segments() {
        if let Ok(data) = seg.data() {
            ranges.push((seg.address(), seg.address() + data.len() as u64));
        }
    }
    let in_image = |a: u64| ranges.iter().any(|(lo, hi)| a >= *lo && a < *hi);
    for seg in obj.segments() {
        let Ok(data) = seg.data() else { continue };
        let base = seg.address();
        match arch {
            object::Architecture::Aarch64 => {
                for (i, word) in data.chunks_exact(4).enumerate() {
                    let w = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
                    let is_branch = w & 0xfc00_0000 == 0x1400_0000;
                    let is_call = w & 0xfc00_0000 == 0x9400_0000;
                    if !is_branch && !is_call {
                        continue;
                    }
                    let off = ((w & 0x03ff_ffff) << 6) as i32 >> 6;
                    let addr = base + (i as u64) * 4;
                    let target = addr.wrapping_add_signed((off as i64) * 4);
                    if is_call {
                        if target != 0 && in_image(target) && seen.insert(target) {
                            // Same spelling the disassembly sheet, flowchart and
                            // XREFs use for an unnamed function.
                            extra.push((target, format!("sub_{:08X}", target)));
                        }
                        continue;
                    }
                    if let Some(name) = plt_names.get(&target) {
                        // Call sites branch to the stub's first word, which is the
                        // `bti c` ahead of this `b`; name the entry, not the branch.
                        let mut entry = addr;
                        if i > 0 {
                            let prev = u32::from_le_bytes([
                                data[(i - 1) * 4],
                                data[(i - 1) * 4 + 1],
                                data[(i - 1) * 4 + 2],
                                data[(i - 1) * 4 + 3],
                            ]);
                            if prev == 0xd503_245f || (prev & 0xffff_fc1f) == 0xd503_241f {
                                entry = addr - 4;
                            }
                        }
                        if seen.insert(entry) {
                            extra.push((entry, name.to_string()));
                        }
                    }
                }
            }
            object::Architecture::X86_64 | object::Architecture::I386 => {
                // `call rel32` is the only direct call form; every PLT jump is
                // indirect through the GOT, which the relocations already
                // point at the named stub.
                for i in 0..data.len().saturating_sub(4) {
                    if data[i] != 0xe8 {
                        continue;
                    }
                    let rel =
                        i32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]);
                    let addr = base + i as u64;
                    let target = addr.wrapping_add(5).wrapping_add_signed(rel as i64);
                    if target != 0 && in_image(target) && seen.insert(target) {
                        extra.push((target, format!("sub_{:08X}", target)));
                    }
                }
            }
            _ => {}
        }
    }
    // ARM32: the same walk names discovered call targets and yields the Thumb
    // ranges the backend's context database needs.
    let mut thumb_ranges: Vec<(u64, u64)> = Vec::new();
    if arch == object::Architecture::Arm {
        let modes = arm32_code_modes(&obj);
        for (addr, _) in modes.discovered {
            if seen.insert(addr) {
                extra.push((addr, format!("sub_{:08X}", addr)));
            }
        }
        thumb_ranges = modes.thumb_ranges;
    }
    extra.sort_unstable_by_key(|(addr, _)| *addr);
    for (addr, name) in extra {
        xml.push_str(&format!(
            "  <symbol space=\"ram\" offset=\"0x{:x}\" name=\"{}\"/>\n",
            addr,
            escape(&name)
        ));
    }
    xml.push_str("</binaryimage>\n");
    Some((xml, thumb_ranges))
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// Names the JNI interface slots, JNI version constants and `.rodata`/`.data`
/// string pointers in a backend listing, and gives `JNI_OnLoad`/`JNI_OnUnload`
/// the signature `jni.h` declares for them.
///
/// Ghidra prints an interface call as `(**(code **)(*env + 0x6d8))(env, …)`, so
/// a reader gets a slot number instead of a method name, and a string argument
/// as a bare address (`find_class(env,0x84c)`). Everything added here is a
/// comment or a parameter name; the code the backend produced keeps its shape.
fn annotate_c_listing(text: &str, ctx: &ElfContext, is_64: bool) -> String {
    let mut body = text.to_string();
    let mut vm_param: Option<String> = None;
    for name in ["JNI_OnLoad", "JNI_OnUnload"] {
        let Some((line_idx, params)) = signature_params(&body, name) else {
            continue;
        };
        let ret = if name == "JNI_OnLoad" { "jint" } else { "void" };
        let mut lines: Vec<String> = body.lines().map(str::to_string).collect();
        lines[line_idx] = format!("{ret} {name}(JavaVM *vm, void *reserved)");
        body = lines.join("\n");
        // The body still refers to Ghidra's `p1`/`p2`: give every use the name
        // the signature now declares, so nothing in it goes unbound.
        if let Some(first) = params.first().filter(|p| *p != "vm") {
            body = rename_ident(&body, first, "vm");
        }
        if !params.is_empty() {
            vm_param = Some("vm".to_string());
        }
        if let Some(second) = params.get(1).filter(|p| *p != "reserved") {
            body = rename_ident(&body, second, "reserved");
        }
        break;
    }

    if vm_param.is_some() {
        body = name_vm_global(&body);
    }
    body = fold_unaffiliated_returns(&body);

    let data = data_sections(ctx);
    let mut out = String::with_capacity(body.len() + 512);
    let mut in_comment = false;
    for line in body.lines() {
        annotate_line(
            &mut out,
            line,
            is_64,
            ctx,
            &data,
            vm_param.as_deref(),
            &mut in_comment,
        );
        out.push('\n');
    }
    // No `typedef` prelude: the `j*` and `JNIEnv`/`JavaVM` names are Ghidra's
    // own output, and the listing starts at the signature line the way a
    // Hex-Rays view does. The names stand in for their C definitions.
    out
}

/// One listing line, with comments and string literals left untouched. `state`
/// carries an open `/* …` across lines.
fn annotate_line(
    out: &mut String,
    line: &str,
    is_64: bool,
    ctx: &ElfContext,
    data: &[(u64, u64)],
    vm_param: Option<&str>,
    state: &mut bool,
) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if *state {
            if line[i..].starts_with("*/") {
                out.push_str("*/");
                *state = false;
                i += 2;
            } else {
                let c = line[i..].chars().next().unwrap();
                out.push(c);
                i += c.len_utf8();
            }
            continue;
        }
        if line[i..].starts_with("/*") {
            out.push_str("/*");
            *state = true;
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            let end = string_end(line, i);
            out.push_str(&line[i..end]);
            i = end;
            continue;
        }
        if line[i..].starts_with("(code **)(") {
            if let Some(end) = annotate_vtable(out, line, i, is_64, vm_param) {
                i = end;
                continue;
            }
        }
        if line[i..].starts_with("0x")
            && (i == 0 || {
                let prev = bytes[i - 1];
                !prev.is_ascii_alphanumeric() && prev != b'_'
            })
        {
            if let Some(end) = annotate_constant(out, line, i, ctx, data) {
                i = end;
                continue;
            }
        }
        if bytes[i].is_ascii_digit()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_')
        {
            if let Some(end) = annotate_decimal(out, line, i) {
                i = end;
                continue;
            }
        }
        let c = line[i..].chars().next().unwrap();
        out.push(c);
        i += c.len_utf8();
    }
}

/// `(code **)(BASE + 0xNN)` is an interface-table call: name the slot, 8-byte
/// stride on 64-bit images and 4-byte on 32-bit. Returns the index just past
/// the offset literal when a comment was written.
fn annotate_vtable(
    out: &mut String,
    line: &str,
    start: usize,
    is_64: bool,
    vm_param: Option<&str>,
) -> Option<usize> {
    let open = start + "(code **)".len();
    let close = matching_paren(line, open)?;
    let expr = &line[open + 1..close];
    let (offset, plus, lit_end) = trailing_offset(expr)?;
    let note = jni_slot_note(offset, is_64, last_ident(&expr[..plus]), vm_param)?;
    let end = open + 1 + lit_end;
    out.push_str(&line[start..end]);
    out.push_str(&format!(" /* {note} */"));
    Some(end)
}

/// Names the interface slot an offset selects. The first argument of
/// `JNI_OnLoad`/`JNI_OnUnload` is the `JavaVM`; every other table access in a
/// listing is the `JNIEnv`.
fn jni_slot_note(
    offset: u64,
    is_64: bool,
    base: Option<&str>,
    vm_param: Option<&str>,
) -> Option<String> {
    if vm_param.is_some() && base == vm_param {
        let get_env = if is_64 { 0x30 } else { 0x18 };
        return (offset == get_env).then(|| "JavaVM->GetEnv".to_string());
    }
    crate::jni_resolver::resolve_jni_offset(offset, is_64).map(|name| format!("JNI: {name}"))
}

/// A standalone `0x…` literal that is a JNI version, a named constant or the
/// address of a printable string is replaced by that name or string. Literals
/// used as an offset (`base + 0x3c`) or in arithmetic are left alone.
fn annotate_constant(
    out: &mut String,
    line: &str,
    start: usize,
    ctx: &ElfContext,
    data: &[(u64, u64)],
) -> Option<usize> {
    let prev = previous_non_space(line, start);
    if let Some(c) = prev {
        if matches!(
            c,
            '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^' | '<' | '>' | '~'
        ) {
            return None;
        }
    }
    let hex = &line[start + 2..];
    let digits = hex
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(hex.len());
    if digits == 0 {
        return None;
    }
    let end = start + 2 + digits;
    let value = u64::from_str_radix(&hex[..digits], 16).ok()?;

    let argument = matches!(prev, Some(',') | Some('('));
    if argument {
        if let Some(version) = jni_version_name(value) {
            out.push_str(version);
            return Some(end);
        }
    }
    if let Some(text) = string_at(ctx, data, value) {
        out.push_str(&format!("\"{}\"", escape_c_string(&text)));
        return Some(end);
    }
    if let Some((callee, arg)) = call_site(line, start) {
        if let Some(note) = named_call_argument(&callee, arg, value) {
            out.push_str(&note);
            return Some(end);
        }
    }
    // `BASE + 0xOFF`: neither half names the string, their sum does.
    let (offset, sum_end) = literal_plus_offset(line, end)?;
    let text = string_at(ctx, data, value.checked_add(offset)?)?;
    out.push_str(&format!("\"{}\"", escape_c_string(&text)));
    Some(sum_end)
}

/// The printable string an address names, when that address is in `.rodata` or
/// `.data` of this image.
fn string_at(ctx: &ElfContext, data: &[(u64, u64)], value: u64) -> Option<String> {
    if !data.iter().any(|(lo, hi)| value >= *lo && value < *hi) {
        return None;
    }
    ctx.get_string_at_vaddr(value).filter(|s| s.len() >= 2)
}

/// `0x834 + 0x18` after `after`: the offset value and the index past it.
fn literal_plus_offset(line: &str, after: usize) -> Option<(u64, usize)> {
    let rest = line[after..].trim_start().strip_prefix('+')?.trim_start();
    let lit = rest.strip_prefix("0x")?;
    let digits = lit
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(lit.len());
    if digits == 0 {
        return None;
    }
    let value = u64::from_str_radix(&lit[..digits], 16).ok()?;
    let end = line.len() - lit.len() + digits;
    Some((value, end))
}

fn jni_version_name(value: u64) -> Option<&'static str> {
    match value {
        0x10006 => Some("JNI_VERSION_1_6"),
        0x10004 => Some("JNI_VERSION_1_4"),
        0x10002 => Some("JNI_VERSION_1_2"),
        _ => None,
    }
}

/// Bytes of one listing line that sit inside a string literal or a comment, so
/// a scan skips punctuation there.
fn opaque_mask(line: &str) -> Vec<bool> {
    let bytes = line.as_bytes();
    let mut mask = vec![false; bytes.len()];
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let end = line[i + 2..]
                .find("*/")
                .map(|e| i + 2 + e + 2)
                .unwrap_or(bytes.len());
            mask[i..end].fill(true);
            i = end;
        } else if bytes[i] == b'"' {
            let end = string_end(line, i);
            mask[i..end].fill(true);
            i = end;
        } else {
            i += 1;
        }
    }
    mask
}

/// The call a literal sits in: the callee's name and the index of the argument
/// it belongs to. A cast is stepped over, so the `0x1` of
/// `signal(8,(void *)0x1)` is argument 1 of `signal`.
fn call_site(line: &str, at: usize) -> Option<(String, usize)> {
    let mask = opaque_mask(line);
    let bytes = line.as_bytes();
    let mut stack: Vec<(usize, usize)> = Vec::new();
    for i in 0..at {
        if mask[i] {
            continue;
        }
        match bytes[i] {
            b'(' => stack.push((i, 0)),
            b',' => {
                if let Some(top) = stack.last_mut() {
                    top.1 += 1;
                }
            }
            b')' => {
                stack.pop();
            }
            _ => {}
        }
    }
    loop {
        let (open, commas) = *stack.last()?;
        if is_cast_paren(line, open, at) {
            stack.pop();
            continue;
        }
        return Some((ident_before(line, open, &mask)?, commas));
    }
}

fn is_cast_paren(line: &str, open: usize, at: usize) -> bool {
    const TYPES: [&str; 14] = [
        "void", "int", "long", "short", "char", "unsigned", "signed", "float", "double", "int32_t",
        "uint32_t", "int64_t", "uint64_t", "size_t",
    ];
    let inner = line[open + 1..at].trim();
    TYPES.contains(&inner)
        || (inner.contains('*')
            && inner.len() <= 32
            && inner
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ' ' || c == '*'))
}

/// The name written directly before an open paren.
fn ident_before(line: &str, open: usize, mask: &[bool]) -> Option<String> {
    let bytes = line.as_bytes();
    let mut end = open;
    while end > 0 && ((bytes[end - 1] as char).is_whitespace() || mask[end - 1]) {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    (start < end).then(|| line[start..end].to_string())
}

/// The C name of a constant the call's ABI gives a meaning, by callee and
/// argument index.
fn named_call_argument(callee: &str, arg: usize, value: u64) -> Option<String> {
    let name = match (callee, arg) {
        ("signal", 0) | ("sigaction", 0) => signal_name(value),
        ("signal", 1) | ("sigaction", 1) => match value {
            0 => Some("SIG_DFL"),
            1 => Some("SIG_IGN"),
            _ => None,
        },
        ("prctl", 0) => prctl_option(value),
        ("__android_log_print", 0) | ("__android_log_vprint", 0) => log_priority(value),
        _ => None,
    };
    name.map(str::to_string)
}

fn signal_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        10 => "SIGUSR1",
        11 => "SIGSEGV",
        12 => "SIGUSR2",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        16 => "SIGSTKFLT",
        17 => "SIGCHLD",
        18 => "SIGCONT",
        19 => "SIGSTOP",
        20 => "SIGTSTP",
        21 => "SIGTTIN",
        22 => "SIGTTOU",
        23 => "SIGURG",
        24 => "SIGXCPU",
        25 => "SIGXFSZ",
        26 => "SIGVTALRM",
        27 => "SIGPROF",
        28 => "SIGWINCH",
        29 => "SIGIO",
        30 => "SIGPWR",
        31 => "SIGSYS",
        _ => return None,
    })
}

fn prctl_option(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "PR_SET_PDEATHSIG",
        2 => "PR_GET_PDEATHSIG",
        3 => "PR_GET_DUMPABLE",
        4 => "PR_SET_DUMPABLE",
        5 => "PR_GET_KEEPCAPS",
        6 => "PR_SET_KEEPCAPS",
        7 => "PR_GET_FPEMU",
        8 => "PR_SET_FPEMU",
        9 => "PR_GET_FPEXC",
        10 => "PR_SET_FPEXC",
        15 => "PR_SET_NAME",
        16 => "PR_GET_NAME",
        21 => "PR_GET_SECCOMP",
        22 => "PR_SET_SECCOMP",
        23 => "PR_CAPBSET_READ",
        24 => "PR_CAPBSET_DROP",
        36 => "PR_SET_CHILD_SUBREAPER",
        37 => "PR_GET_CHILD_SUBREAPER",
        38 => "PR_SET_NO_NEW_PRIVS",
        39 => "PR_GET_NO_NEW_PRIVS",
        _ => return None,
    })
}

fn log_priority(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "ANDROID_LOG_UNKNOWN",
        1 => "ANDROID_LOG_DEFAULT",
        2 => "ANDROID_LOG_VERBOSE",
        3 => "ANDROID_LOG_DEBUG",
        4 => "ANDROID_LOG_INFO",
        5 => "ANDROID_LOG_WARN",
        6 => "ANDROID_LOG_ERROR",
        7 => "ANDROID_LOG_FATAL",
        8 => "ANDROID_LOG_SILENT",
        _ => return None,
    })
}

/// A decimal literal in a named argument position (`prctl(4,…)`) becomes the
/// constant's C name; every other number keeps the form the backend printed.
fn annotate_decimal(out: &mut String, line: &str, start: usize) -> Option<usize> {
    if let Some(c) = previous_non_space(line, start) {
        if !matches!(c, ',' | '(' | ')') {
            return None;
        }
    }
    let bytes = line.as_bytes();
    let mut end = start;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if end == start {
        return None;
    }
    if end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'.')
    {
        return None;
    }
    let value: u64 = line[start..end].parse().ok()?;
    let (callee, arg) = call_site(line, start)?;
    let note = named_call_argument(&callee, arg, value)?;
    out.push_str(&note);
    Some(end)
}

/// `pvRam00000000009e1fe0 = vm;` — the backend's unnamed global holding the
/// `JavaVM*` the entry point was handed. The name is what every later use
/// reads, so `g_vm` replaces it wherever it appears.
fn name_vm_global(body: &str) -> String {
    if body.contains("g_vm") {
        return body.to_string();
    }
    let stored = body.lines().find_map(|line| {
        let (lhs, rhs) = line.split_once('=')?;
        if !line.trim_end().ends_with(';') || rhs.trim().trim_end_matches(';').trim() != "vm" {
            return None;
        }
        let lhs = lhs.trim();
        is_ram_symbol(lhs).then(|| lhs.to_string())
    });
    let Some(name) = stored else {
        return body.to_string();
    };
    let renamed = rename_ident(body, &name, "g_vm");
    let mut out = String::with_capacity(renamed.len() + 48);
    for line in renamed.lines() {
        out.push_str(line);
        if line.trim_start().starts_with("g_vm = vm;") {
            out.push_str(" /* the JavaVM this entry point was handed */");
        }
        out.push('\n');
    }
    out
}

/// `pvRam` followed by at least eight hex digits: the backend's name for a
/// global it has no symbol for.
fn is_ram_symbol(name: &str) -> bool {
    let Some(pos) = name.find("Ram") else {
        return false;
    };
    let (head, tail) = (&name[..pos], &name[pos + 3..]);
    !head.is_empty()
        && head.chars().all(|c| c.is_ascii_lowercase())
        && tail.len() >= 8
        && tail.chars().all(|c| c.is_ascii_hexdigit())
}

/// `unaff_w19 = -1;` … `return unaff_w19;`: a register the backend never
/// declared. Each return folds to the constant written before it, and the
/// register's stores and declaration go when nothing else reads it.
fn fold_unaffiliated_returns(body: &str) -> String {
    let mut lines: Vec<String> = body.lines().map(str::to_string).collect();
    let mut folded: Vec<String> = Vec::new();
    for idx in 0..lines.len() {
        let Some(ident) = return_unaff(&lines[idx]) else {
            continue;
        };
        let mut literal = None;
        for prev in lines[..idx].iter().rev() {
            if let Some((name, lit)) = unaff_store(prev) {
                if name != ident {
                    break;
                }
                literal = Some(lit);
                break;
            }
            if prev.contains(&ident) {
                break;
            }
        }
        let Some(lit) = literal else {
            continue;
        };
        lines[idx] = lines[idx].replace(&format!("return {ident};"), &format!("return {lit};"));
        if !folded.contains(&ident) {
            folded.push(ident);
        }
    }
    let mut drop: Vec<usize> = Vec::new();
    for ident in &folded {
        let read = lines.iter().any(|line| {
            line.contains(ident.as_str())
                && !is_unaff_store(line, ident)
                && !is_declaration(line, ident)
        });
        if read {
            continue;
        }
        drop.extend(
            lines
                .iter()
                .enumerate()
                .filter(|(_, line)| is_unaff_store(line, ident) || is_declaration(line, ident))
                .map(|(i, _)| i),
        );
    }
    let mut out = String::with_capacity(body.len());
    for (idx, line) in lines.iter().enumerate() {
        if drop.contains(&idx) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn return_unaff(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let ident = trimmed.strip_prefix("return ")?.strip_suffix(';')?.trim();
    ident.starts_with("unaff_").then(|| ident.to_string())
}

/// `unaff_w19 = -1;` gives the register's name and the literal stored.
fn unaff_store(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    let (lhs, rhs) = trimmed.split_once('=')?;
    let ident = lhs.trim();
    if !ident.starts_with("unaff_") || ident.contains(|c: char| c.is_whitespace()) {
        return None;
    }
    let lit = rhs.trim().strip_suffix(';')?.trim();
    is_int_literal(lit).then(|| (ident.to_string(), lit.to_string()))
}

fn is_unaff_store(line: &str, ident: &str) -> bool {
    unaff_store(line).is_some_and(|(name, _)| name == ident)
}

fn is_declaration(line: &str, ident: &str) -> bool {
    let trimmed = line.trim();
    !trimmed.starts_with("return")
        && trimmed.ends_with(&format!("{ident};"))
        && !trimmed.contains('=')
        && trimmed.contains(' ')
}

fn is_int_literal(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    match digits.strip_prefix("0x") {
        Some(hex) => !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()),
        None => !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()),
    }
}

fn escape_c_string(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"")
}

/// `.rodata`/`.data` address ranges of the image, where a literal can name a
/// string.
fn data_sections(ctx: &ElfContext) -> Vec<(u64, u64)> {
    use object::{Object, ObjectSection};
    let Ok(file) = object::File::parse(&*ctx.raw) else {
        return Vec::new();
    };
    file.sections()
        .filter(|s| {
            let name = s.name().unwrap_or("");
            name.starts_with(".rodata") || name == ".data" || name == ".data.rel.ro"
        })
        .map(|s| (s.address(), s.address() + s.size()))
        .collect()
}

/// `(JavaVM *vm, void *reserved)` from a line holding `<ret> NAME(params)`, with
/// the parameter names as the backend spelled them.
fn signature_params(text: &str, name: &str) -> Option<(usize, Vec<String>)> {
    let needle = format!("{name}(");
    for (idx, line) in text.lines().enumerate() {
        let t = line.trim_end();
        if !t.ends_with(')') || t.contains(';') {
            continue;
        }
        let Some(pos) = t.find(&needle) else {
            continue;
        };
        if pos > 0 {
            let prev = t.as_bytes()[pos - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                continue;
            }
        }
        let params = t[pos + needle.len()..t.len() - 1]
            .split(',')
            .map(|p| {
                let p = p.trim();
                let start = p
                    .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .map(|i| i + 1)
                    .unwrap_or(0);
                p[start..].to_string()
            })
            .filter(|p| !p.is_empty())
            .collect();
        return Some((idx, params));
    }
    None
}

fn rename_ident(text: &str, from: &str, to: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &text[start..i];
            out.push_str(if word == from { to } else { word });
        } else {
            let c = text[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

fn matching_paren(line: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, b) in line.as_bytes().iter().enumerate().skip(open) {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// The trailing `+ 0x…` of a slot expression: `*env + 0x2b8` gives (0x2b8,
/// index of the `+`, index just past the literal).
fn trailing_offset(expr: &str) -> Option<(u64, usize, usize)> {
    let mut depth = 0i32;
    let mut plus = None;
    for (i, b) in expr.as_bytes().iter().enumerate() {
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b'+' if depth == 0 => plus = Some(i),
            _ => {}
        }
    }
    let plus = plus?;
    let rest = expr[plus + 1..].trim_start();
    let lit = rest.strip_prefix("0x")?;
    let digits = lit
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(lit.len());
    if digits == 0 || !lit[digits..].trim().is_empty() {
        return None;
    }
    let value = u64::from_str_radix(&lit[..digits], 16).ok()?;
    let start = expr.len() - rest.len();
    Some((value, plus, start + 2 + digits))
}

/// The identifier a slot expression dereferences: `*apiStack_20[0]` gives
/// `apiStack_20`, `*(long long *)env` gives `env`.
fn last_ident(expr: &str) -> Option<&str> {
    let bytes = expr.as_bytes();
    let mut end = bytes.len();
    while end > 0 && (bytes[end - 1] as char).is_whitespace() {
        end -= 1;
    }
    if end > 0 && bytes[end - 1] == b']' {
        let mut depth = 0i32;
        let mut j = end;
        while j > 0 {
            j -= 1;
            match bytes[j] {
                b']' => depth += 1,
                b'[' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
        }
        end = j;
        while end > 0 && (bytes[end - 1] as char).is_whitespace() {
            end -= 1;
        }
    }
    let mut start = end;
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    (start < end).then(|| &expr[start..end])
}

fn previous_non_space(line: &str, index: usize) -> Option<char> {
    line[..index].chars().rev().find(|c| !c.is_whitespace())
}

/// Index just past the closing quote of the string literal opening at `open`.
fn string_end(line: &str, open: usize) -> usize {
    let bytes = line.as_bytes();
    let mut i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    bytes.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_switches_that_were_solved_lose_their_warning() {
        let refused = "x();\n  /* WARNING: Could not recover jumptable at 0x0000055e. Too many \
                       branches */\n  /* WARNING: Treating indirect jump as call */\n";
        assert_eq!(refused_switches(refused), [0x55e]);
        assert!(refused_switches("switch(a) {}").is_empty());
        let solved = format!("{refused}  /* WARNING: Switch is manually overridden */\nswitch\n");
        let text = without_old_warnings(&solved, &[0x55e]);
        assert_eq!(
            text,
            "x();\n  /* WARNING: Switch is manually overridden */\nswitch\n"
        );
        // One of two is still a call: nobody can say which warning is old.
        assert_eq!(without_old_warnings(&solved, &[0x55e, 0x600]), solved);
    }

    #[test]
    fn arm_branches_below_or_equal_are_not_calls() {
        for call in ["bl", "blx", "bleq", "blne", "bllt", "blxeq", "bl.w"] {
            assert!(is_arm_call(call), "{call}");
        }
        for branch in ["b", "ble", "blt", "bls", "blo", "ble.w", "bx", "bge"] {
            assert!(!is_arm_call(branch), "{branch}");
        }
    }

    /// `.text` ends with a Thumb function here; it was given four bytes.
    #[test]
    fn the_last_thumb_function_is_thumb_to_its_end() {
        let path = format!(
            "{}/tests/fixtures/natives_table_arm32.so",
            env!("CARGO_MANIFEST_DIR")
        );
        let raw = std::fs::read(path).unwrap();
        let obj = object::File::parse(&raw[..]).unwrap();
        assert_eq!(arm32_code_modes(&obj).thumb_ranges, [(0x294, 0x2ba)]);
    }

    #[test]
    fn a_32_bit_pointer_leaves_the_next_word_alone() {
        let patches = std::collections::BTreeMap::from([(0x1000, 0x2278), (0x100c, 0x10)]);
        let mut bytes = [0xaa; 16];
        apply_pointers(&mut bytes, 0x1000, &patches, 4);
        assert_eq!(bytes[..4], [0x78, 0x22, 0, 0]);
        assert_eq!(bytes[4..12], [0xaa; 8]);
        assert_eq!(bytes[12..], [0x10, 0, 0, 0]);
        let mut bytes = [0xaa; 16];
        apply_pointers(&mut bytes, 0x1000, &patches, 8);
        assert_eq!(bytes[..8], 0x2278u64.to_le_bytes());
        assert_eq!(bytes[8..], [0xaa; 8], "a pointer cut off by the end");
    }

    /// `third` holds `&table[2]`: symbol 4 plus an addend. Counting symbols
    /// without the null entry read symbol 5 instead.
    #[test]
    fn symbol_relocations_use_the_symbol_they_name() {
        for (file, slot, value) in [
            ("emu_loader.so", 0x8440, 0x8438),
            ("emu_loader_arm32.so", 0x2280, 0x2278),
        ] {
            let path = format!("{}/tests/fixtures/{file}", env!("CARGO_MANIFEST_DIR"));
            let raw = std::fs::read(path).unwrap();
            let obj = object::File::parse(&raw[..]).unwrap();
            let patches = relocation_patches(&obj, &std::collections::HashMap::new());
            assert_eq!(patches.get(&slot), Some(&value), "{file}");
        }
    }
    use object::Object;

    // Both assertions live in one test: the paths are process-global, so two
    // tests would race each other's `set_paths`.
    #[test]
    fn app_paths_win_and_unset_paths_fall_back_to_the_temp_dir() {
        set_paths(
            Some("/data/app/sleigh".to_string()),
            Some("/data/app/cache".to_string()),
        );
        assert_eq!(sleigh_home().as_deref(), Some("/data/app/sleigh"));
        assert_eq!(path_cache_dir().as_deref(), Some("/data/app/cache"));

        set_paths(None, None);
        assert_eq!(cache_dir(), Some(std::env::temp_dir()));
    }

    #[test]
    fn x86_64_gets_a_language_and_named_plt_stubs() {
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/x86_sample.so"
        ))
        .expect("x86 fixture");
        let obj = object::File::parse(&*bytes).expect("parse fixture");
        assert_eq!(arch_id(obj.architecture()), Some("x86:LE:64:default"));
        // `compute` calls `helper` through a CET-style `.plt.sec` stub: the
        // entry is the `endbr64`, four bytes before the `jmp *GOT`.
        let stubs = x86_plt_stubs(&obj);
        assert!(
            stubs.iter().any(|(_, name)| name == "helper"),
            "stub names: {:?}",
            stubs.iter().map(|(_, n)| n).collect::<Vec<_>>()
        );
        // 32-bit ELF uses REL entries; i386 shares the stub walk but reads them.
        assert_eq!(
            arch_id(object::Architecture::I386),
            Some("x86:LE:32:default")
        );
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/x86_sample32.so"
        ))
        .expect("x86-32 fixture");
        let obj = object::File::parse(&*bytes).expect("parse fixture");
        let stubs = x86_plt_stubs(&obj);
        assert!(
            stubs.iter().any(|(_, name)| name == "helper"),
            "i386 stub names: {:?}",
            stubs.iter().map(|(_, n)| n).collect::<Vec<_>>()
        );
        // ARM32 uses the v7 language; its Thumb regions travel through the
        // context database rather than the XML, which is asserted below.
        assert_eq!(arch_id(object::Architecture::Arm), Some("ARM:LE:32:v7"));
    }

    fn arm32_addresses(path: &str) -> (u64, u64) {
        let bytes = std::fs::read(path).expect("arm32 fixture");
        let obj = object::File::parse(&*bytes).expect("parse fixture");
        use object::{Object, ObjectSymbol};
        let (mut arm, mut thumb) = (0, 0);
        for sym in obj.dynamic_symbols() {
            match sym.name().unwrap_or("") {
                "arm_entry" => {
                    assert_eq!(sym.address() & 1, 0, "ARM code is halfword-aligned");
                    arm = sym.address();
                }
                "thumb_entry" => {
                    assert_ne!(sym.address() & 1, 0, "Thumb code sets st_value bit 0");
                    thumb = sym.address() & !1;
                }
                _ => {}
            }
        }
        assert!(arm != 0 && thumb != 0, "fixture lost its exports");
        (arm, thumb)
    }

    #[test]
    fn arm32_image_masks_thumb_bits_and_marks_thumb_ranges() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/arm32_sample.so"
        );
        let (arm, thumb) = arm32_addresses(path);
        let ctx = ElfContext::open(path).expect("open fixture");
        let (xml, thumb_ranges) = build_image(&ctx).expect("arm32 image");
        assert!(xml.contains("arch=\"ARM:LE:32:v7\""), "wrong language");
        // A Thumb symbol is planted at its even address: the odd st_value would
        // name the halfword after the function.
        assert!(xml.contains(&format!("offset=\"0x{:x}\" name=\"thumb_entry\"", thumb)));
        assert!(!xml.contains(&format!("offset=\"0x{:x}\"", thumb + 1)));
        assert!(
            thumb_ranges
                .iter()
                .any(|(lo, hi)| *lo <= thumb && thumb < *hi),
            "thumb_entry has no TMode range: {thumb_ranges:?}"
        );
        assert!(
            !thumb_ranges.iter().any(|(lo, hi)| *lo <= arm && arm < *hi),
            "arm_entry was marked Thumb: {thumb_ranges:?}"
        );
    }

    #[test]
    fn arm32_stripped_image_is_walked_for_modes_and_names() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/arm32_stripped.so"
        );
        let bytes = std::fs::read(path).expect("stripped fixture");
        let obj = object::File::parse(&*bytes).expect("parse fixture");
        use object::{Object, ObjectSection};
        assert!(
            obj.sections().all(|s| s.name() != Ok(".symtab")),
            "the fixture still carries .symtab, so the walk is not what is tested"
        );
        let ctx = ElfContext::open(path).expect("open fixture");
        let (xml, thumb_ranges) = build_image(&ctx).expect("arm32 image");
        // The hidden Thumb helper has no symbol at all: it is only reachable as
        // a `bl` target from the exported Thumb function.
        assert!(
            xml.contains("name=\"sub_"),
            "the mode walk discovered no call targets"
        );
        assert!(
            thumb_ranges.len() >= 2,
            "the hidden Thumb helper got no TMode range: {thumb_ranges:?}"
        );
    }

    fn fixture(name: &str) -> Option<ElfContext> {
        ElfContext::open(&format!("tests/fixtures/{name}")).ok()
    }

    // The backend's own shape for a JNI entry point: the second argument is the
    // `JNIEnv` the entry was handed back, and a string argument is its address.
    const ONLOAD_64: &str = "int JNI_OnLoad(void *p1,void *p2)\n\n{\n  int iVar1;\n  long long *piStack_28;\n\n  piStack_28 = (long long *)0x0;\n  iVar1 = (**(code **)(*(long long *)p1 + 0x30))(p1,&piStack_28,0x10006);\n  if (iVar1 == 0) {\n    iVar1 = (**(code **)(*piStack_28 + 0x2b8))(piStack_28);\n    iVar1 = (**(code **)(*piStack_28 + 0x6d8))(piStack_28,&iVar1);\n    iVar1 = find_class(piStack_28,0x848);\n  }\n  return iVar1;\n}\n";

    const ONLOAD_32: &str = "int JNI_OnLoad(void *p1,void *p2)\n\n{\n  int iVar1;\n  int *piStack_14;\n\n  piStack_14 = (int *)0x0;\n  iVar1 = (**(code **)(*(int *)p1 + 0x18))(p1,&piStack_14,0x10004);\n  if (iVar1 == 0) {\n    iVar1 = (**(code **)(*piStack_14 + 0x2a4))(piStack_14,0x84c);\n    iVar1 = (**(code **)(*piStack_14 + 0x2a8))(piStack_14,0x84c);\n  }\n  return iVar1;\n}\n";

    #[test]
    fn jni_slots_are_named_on_a_64_bit_image() {
        let Some(ctx) = fixture("jni_sample.so") else {
            eprintln!("SKIP: tests/fixtures/jni_sample.so not found");
            return;
        };
        let out = annotate_c_listing(ONLOAD_64, &ctx, true);
        // The `JavaVM` is the entry point's first argument, so its 0x30 slot is
        // `GetEnv`; the same 0x30 on the `JNIEnv` is `FindClass`.
        assert!(
            out.contains("(*(long long *)vm + 0x30 /* JavaVM->GetEnv */)"),
            "{out}"
        );
        assert!(
            out.contains("/* JNI: CallNonvirtualFloatMethodA */"),
            "{out}"
        );
        assert!(out.contains("/* JNI: GetJavaVM */"), "{out}");
        assert!(out.contains(",JNI_VERSION_1_6);"), "{out}");
        assert!(out.contains(",\"java/lang/Object\");"), "{out}");
        assert!(
            out.contains("jint JNI_OnLoad(JavaVM *vm, void *reserved)"),
            "{out}"
        );
        assert!(
            !out.contains("p1") && !out.contains("p2"),
            "a body use kept the backend's parameter name: {out}"
        );
    }

    #[test]
    fn jni_slots_are_named_on_a_32_bit_image() {
        let Some(ctx) = fixture("jni_sample_arm32.so") else {
            eprintln!("SKIP: tests/fixtures/jni_sample_arm32.so not found");
            return;
        };
        let out = annotate_c_listing(ONLOAD_32, &ctx, false);
        assert!(
            out.contains("(*(int *)vm + 0x18 /* JavaVM->GetEnv */)"),
            "{out}"
        );
        assert!(out.contains("/* JNI: GetStringUTFChars */"), "{out}");
        assert!(out.contains("/* JNI: ReleaseStringUTFChars */"), "{out}");
        assert!(out.contains(",JNI_VERSION_1_4);"), "{out}");
        // The same offset means a different slot at a 4-byte stride: 0x2a4 is
        // index 169 here, where the 64-bit table puts 0x2a4 at index 84.
        assert!(out.contains("/* JNI: GetStringUTFChars */"), "{out}");
        assert!(out.contains(",\"java/lang/Object\");"), "{out}");
    }

    #[test]
    fn jni_slots_are_named_on_an_x86_64_image() {
        let Some(ctx) = fixture("jni_sample_x64.so") else {
            eprintln!("SKIP: tests/fixtures/jni_sample_x64.so not found");
            return;
        };
        let text = ONLOAD_64.replace("0x848", "0x2000");
        let out = annotate_c_listing(&text, &ctx, true);
        assert!(out.contains("/* JavaVM->GetEnv */"), "{out}");
        assert!(out.contains("/* JNI: GetJavaVM */"), "{out}");
        assert!(
            out.contains(",\"java/lang/Object\");"),
            "the x86-64 image keeps its strings at a different address: {out}"
        );
    }

    #[test]
    fn jni_slots_are_named_on_an_i386_image() {
        let Some(ctx) = fixture("x86_sample32.so") else {
            eprintln!("SKIP: tests/fixtures/x86_sample32.so not found");
            return;
        };
        assert!(
            ctx.get_info().map(|i| !i.is_64).unwrap_or(false),
            "the fixture stopped being 32-bit"
        );
        // The 32-bit table layout is the same for ARMv7 and x86.
        let text = "int JNI_OnLoad(void *p1,void *p2)\n\n{\n  iVar1 = (**(code **)(*(int *)p1 + 0x18))(p1,&piStack_14,0x10006);\n  pcVar = *(code **)(*piStack_14 + 0x2a4);\n}\n";
        let out = annotate_c_listing(text, &ctx, false);
        assert!(out.contains("/* JavaVM->GetEnv */"), "{out}");
        assert!(out.contains("/* JNI: GetStringUTFChars */"), "{out}");
        assert!(out.contains(",JNI_VERSION_1_6);"), "{out}");
    }

    #[test]
    fn unload_signature_and_older_versions_are_named() {
        let Some(ctx) = fixture("jni_sample.so") else {
            eprintln!("SKIP: tests/fixtures/jni_sample.so not found");
            return;
        };
        let text = "void JNI_OnUnload(void *p1,void *p2)\n\n{\n  (**(code **)(*(long long *)p1 + 0x30))(p1,&p2,0x10002);\n  (**(code **)(*(long long *)p1 + 0x30))(p1,&p2,0x10004);\n}\n";
        let out = annotate_c_listing(text, &ctx, true);
        assert!(
            out.contains("void JNI_OnUnload(JavaVM *vm, void *reserved)"),
            "{out}"
        );
        assert!(out.contains(",JNI_VERSION_1_2);"), "{out}");
        assert!(out.contains(",JNI_VERSION_1_4);"), "{out}");
    }

    #[test]
    fn base_plus_offset_names_the_string() {
        let Some(ctx) = fixture("jni_sample_arm32.so") else {
            eprintln!("SKIP: tests/fixtures/jni_sample_arm32.so not found");
            return;
        };
        // Neither 0x830 (just before .rodata) nor 0x1c is the string; their sum is.
        let out = annotate_c_listing("  find_class(env,0x830 + 0x1c);\n", &ctx, false);
        assert!(out.contains("\"java/lang/Object\");"), "{out}");
        // A plain arithmetic offset that lands on no string stays untouched.
        let out = annotate_c_listing("  x = 0x10000 + 0x4;\n", &ctx, false);
        assert!(!out.contains("/* \""), "{out}");
    }

    #[test]
    fn comments_and_string_literals_are_left_alone() {
        let Some(ctx) = fixture("jni_sample.so") else {
            eprintln!("SKIP: tests/fixtures/jni_sample.so not found");
            return;
        };
        let text = "  /* (**(code **)(*env + 0x6d8)) 0x848 */\n  f(\"0x848\");\n";
        let out = annotate_c_listing(text, &ctx, true);
        assert_eq!(out, text, "an existing comment or literal was rewritten");
    }

    // The real `JNI_OnLoad` of an obfuscated library, trimmed: decimal
    // constants at named call positions, the global holding the `JavaVM`, and
    // a return through a register the backend never declared.
    const CORE_ONLOAD: &str = "jint JNI_OnLoad(JavaVM *vm, void *reserved)\n\n{\n  long long *piVar1;\n  int unaff_w19;\n  int iVar2;\n\n  piVar1 = (long long *)tpidr_el0;\n  signal(8,(void *)0x1);\n  prctl(4,1,0,0,0);\n  pvRam00000000009e1fe0 = vm;\n  unaff_w19 = 0x10006;\n  iVar2 = (**(code **)(*(long long *)vm + 0x30))(vm,&piVar1,0x10006);\n  if (iVar2 == 0) {\n    unaff_w19 = -1;\n    while( true ) {\n      __android_log_print(6,0x5f34a,0x5f34a);\n      return unaff_w19;\n    }\n  }\n  return 0;\n}\n";

    #[test]
    fn signal_prctl_and_log_priority_are_named() {
        let Some(ctx) = fixture("jni_sample.so") else {
            eprintln!("SKIP: tests/fixtures/jni_sample.so not found");
            return;
        };
        let out = annotate_c_listing(CORE_ONLOAD, &ctx, true);
        assert!(out.contains("signal(SIGFPE,"), "{out}");
        assert!(
            out.contains("(void *)SIG_IGN)"),
            "the handler is argument 1, past the cast: {out}"
        );
        assert!(
            out.contains("__android_log_print(ANDROID_LOG_ERROR,"),
            "{out}"
        );
        // Only the option is named; the four values after it are not.
        assert_eq!(out.matches("PR_SET_DUMPABLE").count(), 1, "{out}");
        assert!(out.contains("prctl(PR_SET_DUMPABLE,1,0,0,0)"), "{out}");
    }

    #[test]
    fn the_java_vm_global_is_named() {
        let Some(ctx) = fixture("jni_sample.so") else {
            eprintln!("SKIP: tests/fixtures/jni_sample.so not found");
            return;
        };
        let out = annotate_c_listing(CORE_ONLOAD, &ctx, true);
        assert!(out.contains("g_vm = vm;"), "{out}");
        assert!(
            out.contains("g_vm = vm; /* the JavaVM this entry point was handed */"),
            "{out}"
        );
        assert!(!out.contains("pvRam"), "the RAM name survived: {out}");
        // A name that is not the backend's RAM form is left as it is.
        let text = "jint JNI_OnLoad(JavaVM *vm, void *reserved)\n\n{\n  g_state = vm;\n}\n";
        let out = annotate_c_listing(text, &ctx, true);
        assert!(
            out.contains("g_state = vm;") && !out.contains("g_vm"),
            "{out}"
        );
    }

    #[test]
    fn unaffiliated_return_folds_to_its_constant() {
        let Some(ctx) = fixture("jni_sample.so") else {
            eprintln!("SKIP: tests/fixtures/jni_sample.so not found");
            return;
        };
        let out = annotate_c_listing(CORE_ONLOAD, &ctx, true);
        assert!(out.contains("return -1;"), "{out}");
        assert!(!out.contains("unaff_w19"), "the register survived: {out}");
        // The register is kept when something still reads it.
        let text = "int f(void)\n\n{\n  int unaff_w19;\n\n  unaff_w19 = 7;\n  iVar2 = unaff_w19 + 1;\n  return unaff_w19;\n}\n";
        let out = annotate_c_listing(text, &ctx, true);
        assert!(out.contains("return unaff_w19;"), "{out}");
        assert!(out.contains("unaff_w19 = 7;"), "{out}");
    }

    #[test]
    fn backend_listing_carries_the_annotations() {
        if !available() {
            eprintln!("SKIP: libnative_rt.so not loadable");
            return;
        }
        let Some(ctx) = fixture("jni_sample.so") else {
            eprintln!("SKIP: tests/fixtures/jni_sample.so not found");
            return;
        };
        let Some((&addr, _)) = ctx.syms_map.iter().find(|(_, s)| s.sym == "JNI_OnLoad") else {
            eprintln!("SKIP: fixture has no JNI_OnLoad symbol");
            return;
        };
        let Some(text) = decompile(&ctx, addr, "JNI_OnLoad") else {
            eprintln!("SKIP: backend refused the fixture");
            return;
        };
        // `GetEnv` carries a real prototype, so its out-parameter types the
        // local and the VM slots print as named table fields.
        assert!(
            text.contains("(*vm->functions->GetEnv)(vm,&pJStack_28,JNI_VERSION_1_6);"),
            "{text}"
        );
        assert!(
            text.contains("pJStack_28->functions->GetVersion;"),
            "{text}"
        );
        assert!(
            text.contains("(*pJStack_28->functions->GetJavaVM)(pJStack_28,&pJStack_30);"),
            "{text}"
        );
        assert!(
            text.trim_start()
                .starts_with("jint JNI_OnLoad(JavaVM *vm, void *reserved)"),
            "the listing starts at the signature: {text}"
        );
        assert!(!text.contains("typedef "), "no typedef prelude: {text}");

        let Some((&entry, _)) = ctx
            .syms_map
            .iter()
            .find(|(_, s)| s.sym == "Java_elftrace_probe_arg_string")
        else {
            panic!("fixture has no Java_* entry");
        };
        let Some(java) = decompile(&ctx, entry, "Java_elftrace_probe_arg_string") else {
            panic!("backend refused the Java_* entry");
        };
        assert!(
            java.contains("Java_elftrace_probe_arg_string(JNIEnv *env,jobject *thiz,"),
            "{java}"
        );
        assert!(
            java.contains("(*env->functions->GetStringUTFChars)(env,param_3,"),
            "{java}"
        );
        assert!(!java.contains("typedef struct JNIEnv"), "{java}");
    }

    fn key(tag: &str) -> ListingKey {
        ListingKey {
            path: "/tmp/image.so".into(),
            revision: 1,
            image_id: 2,
            symbol_epoch: 0,
            generation: 3,
            address: 0x1000,
            name: tag.into(),
            arm32: false,
            is_64: true,
            thumb: false,
        }
    }

    #[test]
    fn listing_cache_is_lru_and_bounded_by_entries_and_bytes() {
        let mut cache = ListingCache::new();
        for i in 0..LISTING_CACHE_ENTRIES {
            cache.put(key(&format!("f{i}")), &format!("body {i}"));
        }
        assert_eq!(cache.entries.len(), LISTING_CACHE_ENTRIES);
        // Touch the oldest so it is no longer the eviction candidate.
        assert_eq!(cache.get(&key("f0")).as_deref(), Some("body 0"));
        cache.put(key("new"), "body new");
        assert_eq!(cache.entries.len(), LISTING_CACHE_ENTRIES);
        assert!(cache.get(&key("f0")).is_some(), "recently used entry kept");
        assert!(cache.get(&key("f1")).is_none(), "oldest entry evicted");
        assert!(cache.get(&key("new")).is_some());

        // A single listing larger than the byte budget is not cached.
        let mut small = ListingCache::new();
        let huge = "x".repeat(LISTING_CACHE_BYTES + 1);
        small.put(key("huge"), &huge);
        assert!(small.entries.is_empty());
        assert!(small.get(&key("huge")).is_none());

        // Oversized totals evict from the front until the budget is met.
        let mut cache = ListingCache::new();
        let chunk = "y".repeat(1024 * 1024);
        for i in 0..12 {
            cache.put(key(&format!("big{i}")), &chunk);
        }
        assert!(cache.bytes <= LISTING_CACHE_BYTES);
        assert!(cache.entries.len() <= LISTING_CACHE_ENTRIES);
        assert!(cache.get(&key("big0")).is_none());
        assert!(cache.get(&key("big11")).is_some());
    }

    #[test]
    fn listing_key_separates_addresses_names_and_image_keys() {
        let base = key("f");
        let mut other = base.clone();
        assert_eq!(base, other);
        other.address = 0x2000;
        assert_ne!(base, other);
        other = base.clone();
        other.revision = 2;
        assert_ne!(base, other);
        other = base.clone();
        other.symbol_epoch = 1;
        assert_ne!(base, other);
        other = base.clone();
        other.generation = 4;
        assert_ne!(base, other);
        other = base.clone();
        other.thumb = true;
        assert_ne!(base, other);
        other = base.clone();
        other.name = "g".into();
        assert_ne!(base, other);
    }
}
