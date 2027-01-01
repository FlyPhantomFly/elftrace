//! Control-flow flattening: find it, recover the real edges by emulation, and
//! patch them back.
//!
//! The method follows ghidra-deobfuscation-lab
//! (<https://github.com/XiaoTong6666/ghidra-deobfuscation-lab>), rewritten here
//! in Rust. Its notice:
//!
//! > MIT License. Copyright (c) 2026 xubin0903.
//! >
//! > Permission is hereby granted, free of charge, to any person obtaining a
//! > copy of this software and associated documentation files (the
//! > "Software"), to deal in the Software without restriction, including
//! > without limitation the rights to use, copy, modify, merge, publish,
//! > distribute, sublicense, and/or sell copies of the Software, and to permit
//! > persons to whom the Software is furnished to do so, subject to the
//! > following conditions:
//! >
//! > The above copyright notice and this permission notice shall be included in
//! > all copies or substantial portions of the Software.
//! >
//! > THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//! > IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//! > FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//! > AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//! > LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
//! > FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
//! > DEALINGS IN THE SOFTWARE.

pub mod code;
mod effect;
pub mod opaque;
pub mod patch;
pub mod recover;
pub mod report;
pub mod run;
pub mod shape;
pub mod table;
mod values;

/// Which tables a read follows: none, our own direct ones only, or also the
/// compiler switch tables of the decompiler.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TableMode {
    None,
    Fast,
    Full,
}

use crate::decompiler::FunctionRange;
use crate::elf_parser::ElfContext;
use code::Arch;
use shape::{Function, Shape};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The largest function read.
const MAX_FUNCTION: u64 = 0x4_0000;

/// One function, decoded and split into blocks.
pub struct Loaded {
    pub name: String,
    pub start: u64,
    pub size: u64,
    pub function: Function,
}

fn terminates(name: &str) -> bool {
    let name = name.split('@').next().unwrap_or(name);
    crate::emulator::is_terminating_import(name)
        || matches!(
            name,
            "exit"
                | "__cxa_throw"
                | "__cxa_rethrow"
                | "longjmp"
                | "siglongjmp"
                | "__assert"
                | "__assert_fail"
                | "pthread_exit"
        )
}

/// What a function is read with, gathered once for a whole file.
struct Reader<'a> {
    ctx: &'a ElfContext,
    image: &'a run::Image,
    machine: u32,
    stubs: HashMap<u64, &'a str>,
}

impl<'a> Reader<'a> {
    fn new(ctx: &'a ElfContext, image: &'a run::Image) -> Result<Reader<'a>, String> {
        let object =
            object::File::parse(&*ctx.raw).map_err(|e| format!("Failed to parse ELF: {e}"))?;
        Ok(Reader {
            ctx,
            image,
            machine: crate::elf_parser::machine_of(&object),
            stubs: ctx.stub_names(),
        })
    }

    fn name_of(&self, address: u64) -> Option<&str> {
        let name = self
            .stubs
            .get(&address)
            .copied()
            .or_else(|| self.ctx.syms_map.get(&address).map(|s| s.sym.as_str()))?;
        Some(name.split('@').next().unwrap_or(name))
    }

    /// `tables` also recovers the targets of jump tables, which takes the
    /// decompiler's analysis of the function.
    fn read(
        &self,
        range: &FunctionRange,
        thumb: bool,
        tables: TableMode,
    ) -> Result<Loaded, String> {
        let arch = Arch::of(self.machine, thumb)?;
        if range.size > MAX_FUNCTION {
            return Err(format!(
                "{} is larger than {MAX_FUNCTION:#x} bytes",
                range.name
            ));
        }
        let bytes = self
            .image
            .read(range.start, range.size as usize)
            .ok_or_else(|| format!("{:#x} is not code in a program segment", range.start))?;
        let code = code::decode(arch, bytes, range.start)?;

        let mut noreturn = BTreeSet::new();
        let mut arity = BTreeMap::new();
        for ins in &code {
            let code::Kind::Call(Some(to)) = ins.kind else {
                continue;
            };
            let Some(name) = self.name_of(to) else {
                continue;
            };
            if terminates(name) {
                noreturn.insert(ins.address);
            }
            if let Some(count) = crate::decompiler::codegen::libc_arity(name) {
                arity.insert(ins.address, count);
            }
        }

        let mut jumps = BTreeMap::new();
        if tables != TableMode::None && code.iter().any(|ins| ins.kind == code::Kind::Jump(None)) {
            let end = code.last().map_or(range.start, |ins| ins.next());
            let found = table::find(arch, &code, self.image, range.start, end);
            jumps.extend(found.branches);
            if tables == TableMode::Full {
                let listing = crate::disasm::disassemble(
                    bytes,
                    range.start,
                    range.size,
                    self.machine,
                    thumb,
                )?;
                for table in
                    crate::decompiler::function_switches(self.ctx, range, &listing.data).values()
                {
                    jumps.entry(table.branch).or_insert_with(|| table.targets());
                }
            }
        }

        let mut function = Function::new(arch, code, noreturn, &jumps)?;
        function.arity = arity;
        Ok(Loaded {
            name: range.name.clone(),
            start: range.start,
            size: range.size,
            function,
        })
    }
}

/// The function `address` lies in.
pub fn load(ctx: &ElfContext, image: &run::Image, address: u64) -> Result<Loaded, String> {
    let reader = Reader::new(ctx, image)?;
    let range = crate::decompiler::find_function_range(ctx, address);
    let thumb = reader.machine == 40 && (range.thumb || address & 1 != 0);
    reader.read(&range, thumb, TableMode::Full)
}

/// The instructions whose writes belong to the flattening, not to what the
/// function does: the stores of the next state.
pub(crate) fn quiet(function: &Function, shape: &Shape) -> HashSet<u64> {
    if !shape.state.starts_with('[') {
        return HashSet::new();
    }
    function
        .code
        .iter()
        .filter(|ins| run::state_access(function.arch, ins, &shape.state) == run::Access::Write)
        .map(|ins| ins.address)
        .collect()
}

pub struct Analysis {
    pub loaded: Loaded,
    pub shape: Shape,
    pub recovery: recover::Recovery,
}

/// Find the flattening of the function at `address` and recover its edges.
pub fn analyze(ctx: &ElfContext, address: u64) -> Result<Analysis, String> {
    let image = run::Image::load(&ctx.raw)?;
    let loaded = load(ctx, &image, address)?;
    let shape = shape::find(&loaded.function).ok_or_else(|| {
        format!(
            "{} does not look flattened: no dispatcher that compares one value and leads to case blocks",
            loaded.name
        )
    })?;
    let mut machine = run::Machine::new(loaded.function.arch, &image)?;
    let recovery = recover::recover(
        &mut machine,
        &loaded.function,
        &shape,
        quiet(&loaded.function, &shape),
        false,
        recover::BUDGET,
    )?;
    Ok(Analysis {
        loaded,
        shape,
        recovery,
    })
}

/// Whether emulating the function bears the shape out. One machine for each
/// instruction set serves every candidate.
fn confirm(
    machines: &mut Vec<(Arch, run::Machine)>,
    image: &run::Image,
    function: &Function,
    shape: &Shape,
    budget: usize,
) -> (bool, usize) {
    let arch = function.arch;
    if !machines.iter().any(|(a, _)| *a == arch) {
        let Ok(machine) = run::Machine::new(arch, image) else {
            return (false, 0);
        };
        machines.push((arch, machine));
    }
    let Some((_, machine)) = machines.iter_mut().find(|(a, _)| *a == arch) else {
        return (false, 0);
    };
    match recover::recover(
        machine,
        function,
        shape,
        quiet(function, shape),
        false,
        budget,
    ) {
        Ok(recovered) => (recovered.confident(), recovered.steps),
        // It ran out, or could not run: the whole allowance is gone.
        Err(_) => (false, budget),
    }
}

/// How many different constants a function has that look like the names a
/// flattening tool gives its states (`effect::state_like`). A program's own
/// `switch` compares small numbers.
fn state_like_constants(function: &Function, image: &run::Image) -> usize {
    let number = |text: &str| -> Option<u64> {
        let text = text.trim().trim_start_matches('#');
        let (negative, text) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        let value = match text.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16).ok()?,
            None => text.parse().ok()?,
        };
        Some(if negative {
            value.wrapping_neg()
        } else {
            value
        })
    };
    let mut found = BTreeSet::new();
    // Constants still being put together, by register.
    let mut building: HashMap<String, u64> = HashMap::new();
    for ins in &function.code {
        if matches!(
            ins.kind,
            code::Kind::Jump(_) | code::Kind::Call(_) | code::Kind::Test { .. }
        ) {
            continue;
        }
        let parts = ins.parts();
        let name = ins.mnemonic.trim_end_matches(".w");
        // `mov` then `movk`/`movt` build one constant, 16 bits at a time.
        if let (true, [to, value, rest @ ..]) = (matches!(name, "movk" | "movt"), parts.as_slice())
        {
            if let Some(part) = number(value) {
                let shift = rest
                    .first()
                    .and_then(|text| text.strip_prefix("lsl "))
                    .and_then(number)
                    .unwrap_or(if name == "movt" { 16 } else { 0 });
                let whole = building.entry((*to).to_string()).or_default();
                *whole = *whole & !(0xffff << (shift & 48)) | (part & 0xffff) << (shift & 48);
                if to.starts_with('w') {
                    *whole &= 0xffff_ffff;
                }
            }
            continue;
        }
        if let (true, [to, value]) = (name.starts_with("mov"), parts.as_slice()) {
            if let Some(value) = number(value) {
                // The one built here before is done with.
                found.extend(building.insert((*to).to_string(), value));
            }
        }
        // ARM keeps wide constants beside the code.
        if function.arch.is_arm32() && name == "ldr" {
            if let Some(offset) = parts
                .get(1)
                .and_then(|p| p.strip_prefix("[pc, "))
                .and_then(|p| p.strip_suffix(']'))
                .and_then(number)
            {
                let base = match function.arch {
                    Arch::Thumb => (ins.address + 4) & !3,
                    _ => ins.address + 8,
                };
                if let Some(word) = image.read(base.wrapping_add(offset), 4) {
                    found.insert(u64::from(u32::from_le_bytes([
                        word[0], word[1], word[2], word[3],
                    ])));
                }
            }
        }
        found.extend(
            parts
                .iter()
                .filter(|p| !p.contains('['))
                .filter_map(|p| number(p)),
        );
    }
    found.extend(building.into_values());
    found
        .into_iter()
        .filter(|&value| effect::state_like(value))
        .count()
}

/// A function that looks flattened.
#[derive(Debug, Clone)]
pub struct Hit {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub score: f64,
    pub cases: usize,
    pub dispatcher: u64,
    pub state: String,
    /// The shape and the constants are there, and a short emulation found the
    /// dispatcher going by constants alone. Anything else is only a lead.
    pub flattened: bool,
}

/// Instructions spent confirming one candidate of a scan, and all of them.
const CONFIRM_BUDGET: usize = 200_000;
const CONFIRM_TOTAL: usize = 40_000_000;

pub struct Scan {
    pub hits: Vec<Hit>,
    pub scanned: usize,
    /// Functions left out because the limit was reached.
    pub left: usize,
    /// Candidates with the shape that there was no budget left to emulate.
    pub unconfirmed: usize,
}

/// Functions a scan looks at before it stops.
pub const MAX_SCANNED: usize = 100_000;

/// Look at every function with a known start. Only the few that have the shape
/// and the constants of flattening are emulated, briefly.
pub fn scan(ctx: &ElfContext, max_functions: usize) -> Result<Scan, String> {
    let image = run::Image::load(&ctx.raw)?;
    let reader = Reader::new(ctx, &image)?;
    // Start to size and Thumb state: the symbols first, then the unwind table
    // for a library whose names are gone.
    let mut starts: BTreeMap<u64, (u64, bool)> = ctx
        .syms_map
        .iter()
        .filter(|(at, sym)| **at != 0 && sym.size >= 32 && !sym.sym.starts_with('$'))
        .map(|(at, sym)| (ctx.code_address(*at), (sym.size, sym.thumb)))
        .collect();
    for row in ctx.unwind_table() {
        if row.size >= 32 {
            starts
                .entry(ctx.code_address(row.start))
                .or_insert((row.size, row.start & 1 != 0));
        }
    }
    let total = starts.len();
    let mut hits = Vec::new();
    let mut scanned = 0;
    let mut budget = CONFIRM_TOTAL;
    let mut unconfirmed = 0;
    let mut machines: Vec<(Arch, run::Machine)> = Vec::new();
    for (start, (size, thumb)) in starts.into_iter().take(max_functions) {
        crate::request::check()?;
        if scanned % 256 == 0 {
            crate::request::progress(scanned as u64, total as u64, "looking for dispatchers");
        }
        scanned += 1;
        let symbol = ctx.syms_map.get(&start);
        let range = FunctionRange {
            name: symbol.map_or_else(
                || format!("sub_{start:08x}"),
                |s| s.demangled.clone().unwrap_or_else(|| s.sym.clone()),
            ),
            start,
            size,
            thumb,
        };
        // A data symbol or an oversized range is not an error of the scan.
        let Ok(loaded) = reader.read(&range, reader.machine == 40 && thumb, TableMode::Fast) else {
            continue;
        };
        let Some(shape) = shape::find(&loaded.function) else {
            continue;
        };
        if shape.score < 0.6 || shape.cases.len() < 3 {
            continue;
        }
        let keyed = shape.indirect
            || state_like_constants(&loaded.function, &image) > shape.cases.len() / 2;
        let mut flattened = false;
        if shape.is_flattened() && keyed && !shape.busy {
            let allowed = budget.min(CONFIRM_BUDGET);
            if allowed == 0 {
                unconfirmed += 1;
            } else {
                let (held, spent) =
                    confirm(&mut machines, &image, &loaded.function, &shape, allowed);
                flattened = held;
                budget -= spent.min(budget);
            }
        }
        hits.push(Hit {
            name: loaded.name,
            address: loaded.start,
            size: loaded.size,
            score: shape.score,
            cases: shape.cases.len(),
            dispatcher: shape.dispatcher,
            flattened,
            state: shape.state,
        });
    }
    hits.sort_by(|a, b| {
        b.flattened
            .cmp(&a.flattened)
            .then(b.cases.cmp(&a.cases))
            .then(a.address.cmp(&b.address))
    });
    Ok(Scan {
        hits,
        scanned,
        left: total - scanned,
        unconfirmed,
    })
}

/// The loadable image, kept for one revision of the file.
fn image_of(ctx: &ElfContext) -> Result<std::sync::Arc<run::Image>, String> {
    let revision = ctx.revision();
    if let Some((seen, image)) = ctx
        .cff_image()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
    {
        if *seen == revision {
            return Ok(image.clone());
        }
    }
    let image = std::sync::Arc::new(run::Image::load(&ctx.raw)?);
    *ctx.cff_image().write().unwrap_or_else(|e| e.into_inner()) = Some((revision, image.clone()));
    Ok(image)
}

fn target_text(target: recover::Target) -> String {
    match target {
        recover::Target::Case(at) => format!("{at:#x}"),
        recover::Target::Return => "return".to_string(),
        recover::Target::Exit => "exit".to_string(),
    }
}

/// Recovered successors of one function, by the instruction they belong on.
/// Cached per function start and file revision: a Disasm view asks often.
pub fn notes(ctx: &ElfContext, address: u64) -> std::sync::Arc<BTreeMap<u64, String>> {
    let range = crate::decompiler::find_function_range(ctx, address);
    let start = if range.size > 0 { range.start } else { address };
    let revision = ctx.revision();
    {
        let cache = ctx.cff_notes().read().unwrap_or_else(|e| e.into_inner());
        if let Some((seen, notes)) = cache.get(&start) {
            if *seen == revision {
                return notes.clone();
            }
        }
    }
    let mut out: BTreeMap<u64, String> = BTreeMap::new();
    let computed = (|| -> Result<bool, String> {
        let image = image_of(ctx)?;
        let loaded = load(ctx, &image, start)?;
        let Some(shape) = shape::find(&loaded.function) else {
            return Ok(false);
        };
        let mut machine = run::Machine::new(loaded.function.arch, &image)?;
        let recovery = recover::recover(
            &mut machine,
            &loaded.function,
            &shape,
            quiet(&loaded.function, &shape),
            false,
            recover::BUDGET,
        )?;
        let arch = loaded.function.arch;
        for node in std::iter::once(&recovery.entry).chain(&recovery.cases) {
            let note = match &node.edge {
                recover::Edge::One(to) => {
                    Some(format!("; flattened: goes to {}", target_text(*to)))
                }
                recover::Edge::Two { cond, yes, no, .. } => {
                    let when = cond.map(|c| c.name(arch)).unwrap_or("condition");
                    Some(format!(
                        "; flattened: {when} -> {}, else -> {}",
                        target_text(*yes),
                        target_text(*no)
                    ))
                }
                recover::Edge::Several(all) => Some(format!(
                    "; flattened: one of {}",
                    all.iter()
                        .map(|t| target_text(*t))
                        .collect::<Vec<_>>()
                        .join(", ")
                )),
                recover::Edge::Unresolved(_) => None,
            };
            let Some(note) = note else {
                continue;
            };
            match &node.edge {
                recover::Edge::Two { at, .. } => {
                    out.insert(*at, note);
                }
                _ => {
                    if node.leaves.is_empty() {
                        out.insert(node.address, note);
                    } else {
                        for &at in node.leaves.keys() {
                            out.insert(at, note.clone());
                        }
                    }
                }
            }
        }
        Ok(true)
    })();
    if computed.is_err() {
        out.clear();
    }
    let notes = std::sync::Arc::new(out);
    ctx.cff_notes()
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(start, (revision, notes.clone()));
    notes
}

/// Add recovered flattening successors to a disassembly listing's comments.
pub fn annotate(ctx: &ElfContext, code: &mut crate::model::CodeIns) {
    let Some(first) = code.data.first() else {
        return;
    };
    let notes = notes(ctx, first.address);
    if notes.is_empty() {
        return;
    }
    for item in &mut code.data {
        let Some(note) = notes.get(&item.address) else {
            continue;
        };
        item.comment = Some(match item.comment.take() {
            Some(old) => format!("{old} {note}"),
            None => note.clone(),
        });
    }
}
