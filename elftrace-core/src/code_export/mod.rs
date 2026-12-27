//! Decompile many functions into one file.
//!
//! The Ghidra helper keeps the image it opened, so a whole library costs one
//! image load instead of one request per function. The work runs on a copy of
//! the session ([`ElfContext::snapshot`]): it can take many minutes, and the
//! file must stay usable, and patchable, meanwhile.

pub mod bundle;
pub mod search;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::Write;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::elf_parser::ElfContext;
use crate::hermes::HermesBundle;

/// Largest file written; a listing past it is not read by anyone.
const MAX_BYTES: u64 = 512 * 1024 * 1024;
/// Failures named in the summary. The file itself names all of them.
const MAX_ERRORS: usize = 20;
/// Calls followed from the chosen function.
pub const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Functions with a symbol.
    #[default]
    Named,
    /// Those and the ones discovery finds.
    All,
    /// One function and what it calls, `depth` calls deep.
    Callees,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// One C-like listing.
    #[default]
    C,
    /// Name, address, size, calls and listing per function.
    Json,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Options {
    pub scope: Scope,
    pub format: Format,
    /// The function to start from, for [`Scope::Callees`]. In a Hermes bundle
    /// its id.
    pub address: u64,
    pub depth: usize,
    /// Case-insensitive part of the name, for the other scopes.
    pub filter: String,
    pub offset: usize,
    /// 0 means no limit.
    pub limit: usize,
    /// Skip Ghidra: faster and rougher.
    pub in_house: bool,
    /// Hermes bundles: also write a source map.
    pub source_map: bool,
    /// The name of the library to print.
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub address: u64,
    pub name: String,
    pub demangled: Option<String>,
}

/// Import stubs that lead back into the library. An exported function can be
/// replaced at load time, so even its own library calls it through the PLT.
struct Stubs(HashMap<u64, Option<u64>>);

impl Stubs {
    fn new(ctx: &ElfContext) -> Self {
        let stubs: Vec<(u64, &str)> = ctx.plt_stubs().collect();
        let addresses: HashSet<u64> = stubs.iter().map(|(address, _)| *address).collect();
        let defined: HashMap<&str, u64> = ctx
            .syms_map
            .iter()
            .filter(|(address, _)| **address != 0 && !addresses.contains(address))
            .map(|(address, symbol)| (symbol.sym.as_str(), *address))
            .collect();
        Self(
            stubs
                .into_iter()
                .map(|(stub, name)| (stub, defined.get(name).copied()))
                .collect(),
        )
    }

    fn contains(&self, address: u64) -> bool {
        self.0.contains_key(&address)
    }

    /// The function a call to `address` reaches, when it is in this library.
    fn follow(&self, address: u64) -> u64 {
        self.0.get(&address).copied().flatten().unwrap_or(address)
    }
}

/// The functions `options` selects, before `offset` and `limit`.
pub fn targets(ctx: &ElfContext, options: &Options) -> Result<Vec<Target>, String> {
    let regions = crate::diff::exec_regions(ctx);
    let stubs = Stubs::new(ctx);
    let is_code = |address: u64| {
        address != 0 && crate::diff::in_exec_regions(&regions, address) && !stubs.contains(address)
    };
    if options.scope == Scope::Callees {
        return callee_tree(ctx, options, &stubs, is_code);
    }
    let mut found: BTreeMap<u64, Target> = BTreeMap::new();
    for (&address, symbol) in &ctx.syms_map {
        let name = symbol.sym.as_str();
        if name.is_empty() || name.starts_with('$') || name.starts_with(".L") || !is_code(address) {
            continue;
        }
        found.insert(
            address,
            Target {
                address,
                name: name.to_string(),
                demangled: symbol.demangled.clone(),
            },
        );
    }
    if options.scope == Scope::All {
        crate::request::progress(0, 0, "looking for functions");
        let discovery = crate::discovery::discover(ctx, crate::discovery::MAX_SCANNED_BYTES);
        crate::request::check()?;
        for function in discovery.functions {
            if is_code(function.address) {
                found.entry(function.address).or_insert(Target {
                    address: function.address,
                    name: function.name,
                    demangled: None,
                });
            }
        }
    }
    let filter = options.filter.trim().to_lowercase();
    Ok(found
        .into_values()
        .filter(|target| {
            filter.is_empty()
                || target.name.to_lowercase().contains(&filter)
                || target
                    .demangled
                    .as_ref()
                    .is_some_and(|name| name.to_lowercase().contains(&filter))
        })
        .collect())
}

/// Breadth first, so the functions nearest to the chosen one come first.
fn callee_tree(
    ctx: &ElfContext,
    options: &Options,
    stubs: &Stubs,
    is_code: impl Fn(u64) -> bool,
) -> Result<Vec<Target>, String> {
    let start = crate::decompiler::find_function_range(ctx, options.address).start;
    if !is_code(start) {
        return Err(format!(
            "0x{:x} is not a function of this library",
            options.address
        ));
    }
    let mut seen = BTreeSet::from([start]);
    let mut queue = VecDeque::from([(start, 0usize)]);
    let mut out = Vec::new();
    while let Some((address, depth)) = queue.pop_front() {
        crate::request::check()?;
        let range = crate::decompiler::find_function_range(ctx, address);
        out.push(Target {
            address,
            name: range.name,
            demangled: ctx
                .syms_map
                .get(&address)
                .and_then(|symbol| symbol.demangled.clone()),
        });
        if depth >= options.depth.min(MAX_DEPTH) {
            continue;
        }
        for callee in crate::xref::callees(ctx, address) {
            let target = stubs.follow(callee.target_address);
            if is_code(target) && seen.insert(target) {
                queue.push_back((target, depth + 1));
            }
        }
    }
    Ok(out)
}

/// What an export wrote.
#[derive(Debug, Default)]
pub struct Summary {
    /// Functions the options select, all pages together.
    pub total: usize,
    pub decompiled: usize,
    /// Of those, how many the in-house engine wrote.
    pub in_house: usize,
    pub failed: usize,
    /// The first failures.
    pub errors: Vec<Value>,
    pub bytes: u64,
    /// Why it ended early: `timeout` or `size`.
    pub stopped: Option<&'static str>,
    /// Where to go on, when functions are left.
    pub next_offset: Option<usize>,
}

impl Summary {
    pub fn to_json(&self) -> Value {
        json!({
            "functions": self.total,
            "decompiled": self.decompiled,
            "in_house": self.in_house,
            "failed": self.failed,
            "errors": self.errors,
            "bytes": self.bytes,
            "stopped": self.stopped,
            "next_offset": self.next_offset,
        })
    }
}

struct Counted<'a> {
    out: &'a mut dyn Write,
    bytes: u64,
}

impl Counted<'_> {
    fn put(&mut self, text: &str) -> Result<(), String> {
        self.bytes += text.len() as u64;
        self.out
            .write_all(text.as_bytes())
            .map_err(|e| format!("cannot write the export: {e}"))
    }
}

/// The part of `targets` that `offset` and `limit` select.
fn page<'a, T>(targets: &'a [T], options: &Options) -> Result<&'a [T], String> {
    if targets.is_empty() {
        return Err("no function matches".to_string());
    }
    if options.offset >= targets.len() {
        return Err(format!(
            "offset {} is past the last of {} functions",
            options.offset,
            targets.len()
        ));
    }
    let end = match options.limit {
        0 => targets.len(),
        limit => targets.len().min(options.offset.saturating_add(limit)),
    };
    Ok(&targets[options.offset..end])
}

/// Decompile the selected functions into `out`. A function that fails is
/// noted in place and does not end the export; a cancel does, and a deadline
/// leaves a complete file with the functions so far.
pub fn write(ctx: &ElfContext, options: &Options, out: &mut dyn Write) -> Result<Summary, String> {
    let targets = targets(ctx, options)?;
    let selected = page(&targets, options)?;
    let mut summary = Summary {
        total: targets.len(),
        ..Summary::default()
    };
    let mut out = Counted { out, bytes: 0 };
    let info = ctx.get_info()?;
    let arch = crate::elf_parser::arch_name(info.e_machine);
    let title = match options.title.trim() {
        "" => ctx.path.rsplit('/').next().unwrap_or_default(),
        title => title,
    };
    match options.format {
        Format::C => out.put(&format!(
            "{}\n",
            crate::decompiler::codegen::c_comment(&format!(
                "{title} ({arch}), {} of {} functions, decompiled by ELFTrace {}",
                selected.len(),
                targets.len(),
                env!("CARGO_PKG_VERSION")
            ))
        ))?,
        Format::Json => out.put(&format!(
            "{{\"format\":\"elftrace-code\",\"version\":1,\"library\":{},\"functions\":[",
            json!({"name": title, "arch": arch, "e_machine": info.e_machine,
                "elftrace": env!("CARGO_PKG_VERSION")})
        ))?,
    }

    let names: HashMap<u64, &str> = targets
        .iter()
        .map(|target| (target.address, target.name.as_str()))
        .collect();
    let stubs = Stubs::new(ctx);
    let mut written = 0usize;
    for target in selected {
        crate::request::progress(written as u64, selected.len() as u64, &target.name);
        let listing = listing(ctx, target.address, options.in_house);
        if crate::request::timed_out() && !crate::request::cancelled() {
            summary.stopped = Some("timeout");
            break;
        }
        crate::request::check()?;
        let range = crate::decompiler::find_function_range(ctx, target.address);
        let row = match options.format {
            Format::C => {
                let shown = target.demangled.as_deref().unwrap_or(&target.name);
                let head = crate::decompiler::codegen::c_comment(&format!(
                    "{shown} @ 0x{:x} (size {})",
                    target.address, range.size
                ));
                let body = match &listing {
                    Ok((text, _)) => text.trim_end().to_string(),
                    Err(error) => {
                        crate::decompiler::codegen::c_comment(&format!("not decompiled: {error}"))
                    }
                };
                format!("\n{head}\n{body}\n")
            }
            Format::Json => {
                let calls: Vec<Value> = crate::xref::callees(ctx, target.address)
                    .into_iter()
                    .map(|callee| {
                        let target = stubs.follow(callee.target_address);
                        let known = names.get(&target).copied();
                        json!({
                            "name": known.unwrap_or(&callee.target_name),
                            "address": (target != 0).then(|| format!("0x{target:x}")),
                        })
                    })
                    .collect();
                let (code, engine, error) = match &listing {
                    Ok((text, engine)) => (Some(text), Some(engine), None),
                    Err(error) => (None, None, Some(error)),
                };
                let row = json!({
                    "name": target.name,
                    "demangled": target.demangled,
                    "address": format!("0x{:x}", target.address),
                    "size": range.size,
                    "calls": calls,
                    "engine": engine,
                    "code": code,
                    "error": error,
                });
                format!("{}\n{row}", if written == 0 { "" } else { "," })
            }
        };
        if out.bytes + row.len() as u64 > MAX_BYTES {
            summary.stopped = Some("size");
            break;
        }
        out.put(&row)?;
        written += 1;
        match listing {
            Ok((_, engine)) => {
                summary.decompiled += 1;
                summary.in_house += usize::from(engine == IN_HOUSE);
            }
            Err(error) => {
                summary.failed += 1;
                if summary.errors.len() < MAX_ERRORS {
                    summary.errors.push(json!({
                        "name": target.name,
                        "address": format!("0x{:x}", target.address),
                        "error": error,
                    }));
                }
            }
        }
    }
    let next = options.offset + written;
    summary.next_offset = (next < targets.len()).then_some(next);
    match (options.format, summary.stopped) {
        (Format::Json, stopped) => out.put(&format!(
            "\n],\"total\":{},\"stopped\":{}}}\n",
            targets.len(),
            json!(stopped)
        ))?,
        (Format::C, Some(reason)) => out.put(&format!(
            "\n{}\n",
            crate::decompiler::codegen::c_comment(&format!(
                "stopped early ({reason}): {} functions are missing",
                selected.len() - written
            ))
        ))?,
        (Format::C, None) => {}
    }
    summary.bytes = out.bytes;
    Ok(summary)
}

const GHIDRA: &str = "ghidra";
const IN_HOUSE: &str = "in_house";

/// One function's text and the engine that wrote it. A panic on hostile code
/// costs that function only.
fn listing(
    ctx: &ElfContext,
    address: u64,
    in_house: bool,
) -> Result<(String, &'static str), String> {
    let run = || {
        if !in_house {
            let name = crate::decompiler::find_function_range(ctx, address).name;
            if let Some(text) = crate::ghidra::decompile(ctx, address, &name) {
                return (text, GHIDRA);
            }
        }
        (
            crate::decompiler::decompile_to_c_structured_in_house(ctx, address),
            IN_HOUSE,
        )
    };
    let (text, engine) = std::panic::catch_unwind(AssertUnwindSafe(run))
        .map_err(|_| "the decompiler panicked on this function".to_string())?;
    match crate::decompiler::failure(&text) {
        Some(error) => Err(error),
        None => Ok((text, engine)),
    }
}

/// A copy the app exports from. The app's own handle must not be held for
/// minutes: patches need it exclusively.
#[derive(Clone)]
enum Copy {
    Library(Arc<ElfContext>),
    Bundle(Arc<Mutex<HermesBundle>>),
}

static SESSIONS: LazyLock<Mutex<HashMap<u64, Copy>>> = LazyLock::new(Mutex::default);
static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

fn sessions() -> std::sync::MutexGuard<'static, HashMap<u64, Copy>> {
    SESSIONS.lock().unwrap_or_else(|p| p.into_inner())
}

fn session(id: u64) -> Result<Copy, String> {
    sessions()
        .get(&id)
        .cloned()
        .ok_or_else(|| "the export was closed".to_string())
}

fn keep(copy: Copy) -> u64 {
    let id = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
    sessions().insert(id, copy);
    id
}

/// Copy `ctx` for [`count`] and [`run`]; [`close`] frees it.
pub fn open(ctx: &ElfContext) -> Result<u64, String> {
    Ok(keep(Copy::Library(Arc::new(ctx.snapshot()?))))
}

/// The same for a Hermes bundle.
pub fn open_bundle(bundle: &HermesBundle) -> Result<u64, String> {
    let copy = bundle.session_copy()?;
    Ok(keep(Copy::Bundle(Arc::new(Mutex::new(copy)))))
}

pub fn close(id: u64) -> bool {
    search::forget(id);
    sessions().remove(&id).is_some()
}

fn parse(options: &str) -> Result<Options, String> {
    serde_json::from_str(options).map_err(|e| format!("bad export options: {e}"))
}

/// How many functions `options` (JSON) selects.
pub fn count(id: u64, options: &str) -> Result<Value, String> {
    let options = parse(options)?;
    let count = match session(id)? {
        Copy::Library(ctx) => targets(&ctx, &options)?.len(),
        Copy::Bundle(copy) => {
            let bundle = copy.lock().unwrap_or_else(|p| p.into_inner());
            bundle::targets(&bundle, &options)?.len()
        }
    };
    Ok(json!({ "functions": count }))
}

/// Export into `output`, which is removed again when that fails. A source map
/// goes to `<output>.map`.
pub fn run(id: u64, options: &str, output: &str) -> Result<Value, String> {
    let copy = session(id)?;
    let options = parse(options)?;
    let file = std::fs::File::create(output).map_err(|e| format!("cannot write {output}: {e}"))?;
    let mut out = std::io::BufWriter::new(file);
    let result = match copy {
        Copy::Library(ctx) => write(&ctx, &options, &mut out).map(|summary| (summary, None)),
        Copy::Bundle(copy) => {
            let bundle = copy.lock().unwrap_or_else(|p| p.into_inner());
            bundle::write(
                &bundle,
                &options,
                &format!("{}.js", options.title),
                &mut out,
            )
        }
    }
    .and_then(|(summary, map)| {
        let failed = |e| format!("cannot write the export: {e}");
        out.flush().map_err(failed)?;
        if let Some(map) = map {
            std::fs::write(format!("{output}.map"), map).map_err(failed)?;
        }
        Ok(summary.to_json())
    });
    if result.is_err() {
        let _ = std::fs::remove_file(output);
        let _ = std::fs::remove_file(format!("{output}.map"));
    }
    result
}
