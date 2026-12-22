//! Function-level diffing between two builds of one library.
//!
//! A rebuild keeps its semantics but not its layout: functions move, imports
//! land on other PLT slots, constants sit at other addresses. Matching those
//! builds by name alone misses a stripped build, and matching by exact
//! prologue bytes misses every small edit. The matcher therefore uses three
//! pieces of evidence per function:
//!
//! 1. Stable names, when both builds still carry them.
//! 2. A hash of its basic blocks, with every link-dependent immediate masked
//!    out (the same masks [`crate::signatures`] uses for FLIRT signatures),
//!    so a function that moved but did not change hashes the same.
//! 3. The strings it loads and the calls it makes, as a set. A change that
//!    keeps the instruction count identical — a different literal, a new or
//!    removed call — still shows up here.
//!
//! Report rows are ordered changed → added → removed → unchanged so a reader
//! sees the interesting part first. A matched row carries a bounded,
//! side-by-side block diff; added and removed rows show their one side.

mod hermes;

pub use hermes::diff_bundles;
pub(crate) use hermes::{line_with_string, literal_strings};

use crate::discovery::{discover, MAX_SCANNED_BYTES};
use crate::elf_parser::ElfContext;
use crate::model::CodeInsItem;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Upper bound on functions per side. Keeps extraction and the report bounded
/// on a hostile or accidentally huge input.
pub const MAX_FUNCTIONS: usize = 20_000;
/// Longest function span extracted, so a bad or missing size cannot pull a
/// whole section into one "function".
pub const MAX_FUNCTION_BYTES: u64 = 0x8000;
/// Defaults and caps for the MCP/JNI callers.
pub const DEFAULT_LIMIT: usize = 200;
pub const MAX_LIMIT: usize = 2_000;
pub const DEFAULT_DETAIL_ROWS: usize = 40;
pub const MAX_DETAIL_ROWS: usize = 200;
/// A pair must at least share this much of its evidence to be called the same
/// function without a name or an exact body match.
const MATCH_THRESHOLD: f64 = 0.55;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildSide {
    pub path: String,
    /// `aarch64`, `arm`, `x86`, `x86_64` (the signature matcher's names).
    pub arch: String,
    pub function_count: usize,
    pub named: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionRef {
    pub address: String,
    pub name: String,
    /// The function id in a Hermes bundle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<u32>,
    pub size: u64,
    pub thumb: bool,
    /// Basic blocks; instructions in a Hermes bundle.
    pub blocks: usize,
    pub strings: usize,
    pub calls: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetailRef {
    pub address: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffRow {
    /// `same`, `old` or `new`: the side this line belongs to.
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old: Option<DetailRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new: Option<DetailRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionDiff {
    /// `unchanged`, `changed`, `added` or `removed`.
    pub status: String,
    pub name: String,
    /// What put this pair together: `name`, `body` or `similarity`, and
    /// `place` between two paired neighbours in a Hermes bundle.
    pub match_reason: String,
    pub similarity: f64,
    pub block_similarity: f64,
    pub string_similarity: f64,
    pub call_similarity: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old: Option<FunctionRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new: Option<FunctionRef>,
    pub strings_added: Vec<String>,
    pub strings_removed: Vec<String>,
    pub calls_added: Vec<String>,
    pub calls_removed: Vec<String>,
    pub blocks_added: usize,
    pub blocks_removed: usize,
    pub detail_truncated: bool,
    pub detail: Vec<DiffRow>,
}

/// Strings that only one bundle has in its table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringChanges {
    pub added: usize,
    pub removed: usize,
    pub added_values: Vec<String>,
    pub removed_values: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildDiff {
    pub old: BuildSide,
    pub new: BuildSide,
    pub matched: usize,
    pub unchanged: usize,
    pub changed: usize,
    pub added: usize,
    pub removed: usize,
    /// First function row of this page.
    pub offset: usize,
    pub returned: usize,
    /// Function rows after `filter`, not the unfiltered image's count.
    pub total_functions: usize,
    pub truncated: bool,
    /// Hermes bundles only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub string_table: Option<StringChanges>,
    pub functions: Vec<FunctionDiff>,
}

/// One function's extracted evidence.
#[derive(Debug, Clone)]
struct Function {
    name: String,
    id: Option<u32>,
    address: u64,
    size: u64,
    thumb: bool,
    named: bool,
    body_hash: u64,
    block_count: usize,
    /// Empty for a Hermes bundle: its rows are read again for one page.
    blocks: Vec<Block>,
    block_hashes: BTreeSet<u64>,
    strings: BTreeSet<String>,
    calls: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct Block {
    hash: u64,
    instructions: Vec<DiffInsn>,
}

#[derive(Debug, Clone)]
struct DiffInsn {
    address: u64,
    bytes: Vec<u8>,
    text: String,
    kind: InsnKind,
    target: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InsnKind {
    Other,
    Call,
    Jump,
    Ret,
}

#[derive(Debug, Clone)]
struct Start {
    name: String,
    /// Symbol size when the table has one, otherwise 0 and the extract step
    /// falls back to the FDE / bounded scan.
    size: u64,
    thumb: bool,
}

#[derive(Debug, Clone)]
pub struct DiffOptions {
    /// Only rows whose name contains this text (case-insensitive).
    pub filter: Option<String>,
    /// First row of the returned page.
    pub offset: usize,
    pub limit: usize,
    /// Most side-by-side rows per changed/added/removed function.
    pub detail_limit: usize,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            filter: None,
            offset: 0,
            limit: DEFAULT_LIMIT,
            detail_limit: DEFAULT_DETAIL_ROWS,
        }
    }
}

impl DiffOptions {
    pub fn limit(&self) -> usize {
        if self.limit == 0 {
            DEFAULT_LIMIT
        } else {
            self.limit.min(MAX_LIMIT)
        }
    }

    pub fn detail_limit(&self) -> usize {
        if self.detail_limit == 0 {
            DEFAULT_DETAIL_ROWS
        } else {
            self.detail_limit.min(MAX_DETAIL_ROWS)
        }
    }

    /// The MCP/JNI argument object: strings stay optional, counts clamp.
    pub fn from_args(args: &Value) -> Result<Self, String> {
        let get_int = |key: &str| -> Result<Option<usize>, String> {
            match args.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(value) => {
                    let text = value.as_str().and_then(|text| text.trim().parse().ok());
                    let n = value.as_u64().or(text).ok_or_else(|| {
                        format!("'{key}' must be a non-negative integer, not {value}")
                    })?;
                    usize::try_from(n)
                        .map(Some)
                        .map_err(|_| format!("'{key}' is out of range"))
                }
            }
        };
        Ok(Self {
            filter: args
                .get("filter")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(str::to_string),
            offset: get_int("offset")?.unwrap_or(0),
            limit: get_int("limit")?.unwrap_or(DEFAULT_LIMIT),
            detail_limit: get_int("detail_limit")?.unwrap_or(DEFAULT_DETAIL_ROWS),
        })
    }
}

/// Parse one image's functions, once per side.
fn extract(ctx: &ElfContext) -> Result<(Vec<Function>, bool), String> {
    let discovery = discover(ctx, MAX_SCANNED_BYTES);
    crate::request::check()?;

    let e_machine = match ctx.get_info() {
        Ok(info) => info.e_machine,
        Err(_) => {
            let obj =
                object::File::parse(&*ctx.raw).map_err(|e| format!("cannot parse ELF: {e}"))?;
            crate::elf_parser::machine_of(&obj)
        }
    };
    let arch = crate::signatures::arch_of(e_machine);
    if arch == "unknown" {
        return Err(format!(
            "unsupported architecture: {} (e_machine {e_machine})",
            crate::elf_parser::arch_name(e_machine)
        ));
    }
    let regions = exec_regions(ctx);
    // Direct `b <function>` is a tail call, not an intra-function branch. The
    // symbol table is the only cheap way to tell; without it a tail call to an
    // import was lost from the call set.
    let named_targets: HashMap<u64, String> = ctx
        .syms_map
        .iter()
        .filter(|(_, sym)| !sym.sym.is_empty())
        .map(|(address, sym)| {
            let aligned = if e_machine == 40 {
                *address & !1
            } else {
                *address
            };
            (
                aligned,
                sym.demangled
                    .as_deref()
                    .unwrap_or(sym.sym.as_str())
                    .to_string(),
            )
        })
        .collect();
    let mut starts: BTreeMap<u64, Start> = BTreeMap::new();
    let put = |address: u64, next: Start, map: &mut BTreeMap<u64, Start>| {
        let aligned = if e_machine == 40 {
            address & !1
        } else {
            address
        };
        if aligned == 0 || !in_exec_regions(&regions, aligned) {
            return;
        }
        let entry = map.entry(aligned).or_insert_with(|| next.clone());
        if entry.size == 0 && next.size > 0 {
            entry.size = next.size;
        }
        if entry.name.is_empty() && !next.name.is_empty() {
            entry.name = next.name;
            entry.thumb = next.thumb;
        }
    };
    for (address, sym) in &ctx.syms_map {
        let name = sym.demangled.as_deref().unwrap_or(sym.sym.as_str());
        if name.is_empty() || name.starts_with('$') || name.starts_with(".L") {
            continue;
        }
        put(
            *address,
            Start {
                name: name.to_string(),
                size: sym.size,
                thumb: sym.thumb,
            },
            &mut starts,
        );
    }
    for found in &discovery.functions {
        put(
            found.address,
            Start {
                name: found.name.clone(),
                size: found.size,
                thumb: found.thumb,
            },
            &mut starts,
        );
    }
    let starts = starts;
    let addresses: Vec<u64> = starts.keys().copied().collect();
    let next_start = |start: u64| -> Option<u64> {
        let pos = addresses.partition_point(|probe| *probe <= start);
        addresses.get(pos).copied()
    };

    let mut functions = Vec::new();
    let mut truncated = discovery.truncated;
    // `(code address, string address)`, to look up one function's range.
    let mut string_refs: Vec<(u64, u64)> = discovery
        .string_refs
        .iter()
        .map(|(string, code)| (*code, *string))
        .collect();
    string_refs.sort_unstable();
    let total = starts.len();
    for (index, (start, info)) in starts.into_iter().enumerate() {
        if index.is_multiple_of(256) {
            crate::request::check()?;
            crate::request::progress(index as u64, total as u64, "extracting functions");
        }
        if functions.len() == MAX_FUNCTIONS {
            truncated = true;
            break;
        }
        // A symbol's own size is the truth; an FDE size is next best; the
        // decompiler's bounded scan is the fallback. Never read into the next
        // function start or past the extraction cap.
        let mut size = if info.size > 0 {
            info.size
        } else {
            discovery
                .fde_sizes
                .get(&start)
                .copied()
                .unwrap_or_else(|| crate::decompiler::find_function_range(ctx, start).size)
        };
        if let Some(next) = next_start(start) {
            size = size.min(next.saturating_sub(start));
        }
        size = size.min(MAX_FUNCTION_BYTES);
        if size == 0 {
            continue;
        }
        let Some(offset) = ctx.vaddr_to_offset(start) else {
            continue;
        };
        let offset = offset as usize;
        let end = offset + size as usize;
        if end > ctx.raw.len() {
            continue;
        }
        let code = ctx.raw[offset..end].to_vec();
        // The resolver answers only when the referenced address holds a
        // printable string, so any comment it produces is string evidence.
        let string_resolver = |address: u64| ctx.get_string_at_vaddr(address);
        let mut instructions: Vec<DiffInsn> = Vec::new();
        let mut strings = BTreeSet::new();
        if let Ok(list) = crate::disasm::disassemble_with_resolver(
            &code,
            start,
            size,
            e_machine,
            info.thumb,
            Some(&string_resolver),
            false,
        ) {
            for item in &list.data {
                if let Some(text) = string_from_comment(item.comment.as_deref()) {
                    strings.insert(text);
                }
                if let Some(text) = direct_string_ref(ctx, &item.mnemonic, &item.op_str) {
                    strings.insert(text);
                }
                instructions.push(insn_of(item, arch, info.thumb, e_machine, &named_targets));
            }
        }
        let blocks = split_blocks(&instructions, start, size, arch, info.thumb);
        let body_hash = fnv1a(
            &instructions
                .iter()
                .flat_map(|insn| masked_bytes(arch, info.thumb, &insn.bytes))
                .collect::<Vec<u8>>(),
        );
        let first = string_refs.partition_point(|(code, _)| *code < start);
        for (_, string_addr) in string_refs[first..]
            .iter()
            .take_while(|(code, _)| *code < start.saturating_add(size))
        {
            if let Some(text) = ctx.get_string_at_vaddr(*string_addr) {
                strings.insert(text);
            }
        }
        functions.push(Function {
            id: None,
            block_count: blocks.len(),
            name: info.name.clone(),
            address: start,
            size,
            thumb: info.thumb,
            named: is_named(&info.name),
            body_hash,
            block_hashes: blocks.iter().map(|block| block.hash).collect(),
            blocks,
            strings,
            // Filled after every function exists, so an unnamed call target can
            // use the target's own body fingerprint instead of its address.
            calls: BTreeSet::new(),
        });
    }
    resolve_calls(ctx, e_machine, arch, &mut functions)?;
    Ok((functions, truncated))
}

#[allow(clippy::too_many_arguments)]
fn insn_of(
    item: &CodeInsItem,
    arch: &str,
    thumb: bool,
    e_machine: u32,
    named_targets: &HashMap<u64, String>,
) -> DiffInsn {
    let text = if item.op_str.is_empty() {
        item.mnemonic.clone()
    } else {
        format!("{} {}", item.mnemonic, item.op_str)
    };
    let (kind, target) = classify(item, arch, thumb, e_machine, named_targets);
    DiffInsn {
        address: item.address,
        bytes: item.bytes.clone(),
        text,
        kind,
        target,
    }
}

fn classify(
    item: &CodeInsItem,
    arch: &str,
    thumb: bool,
    e_machine: u32,
    named_targets: &HashMap<u64, String>,
) -> (InsnKind, Option<u64>) {
    let mnemonic = item.mnemonic.as_str();
    let target = parse_target(&item.op_str);
    if e_machine == 183 {
        if let Some(word) = instruction_word(&item.bytes) {
            if let Some((to, kind, _)) = crate::xref::decode_arm64_branch_insn(word, item.address) {
                // A bare `b` to a named symbol is a tail call to that function
                // (often through its PLT stub). A conditional branch to one is
                // still a jump inside the caller.
                let kind = match kind {
                    "Call" => InsnKind::Call,
                    _ if mnemonic == "b" && named_targets.contains_key(&to) => InsnKind::Call,
                    _ => InsnKind::Jump,
                };
                return (kind, Some(to));
            }
        }
    }
    let is_call = match (e_machine, mnemonic) {
        (40, _) if crate::disasm::is_arm_call(mnemonic) => true,
        (62 | 3, "call" | "callq") => true,
        _ => mnemonic == "blr",
    };
    if is_call {
        return (InsnKind::Call, target);
    }
    let is_jump = match (e_machine, arch, thumb) {
        (40, _, _) => {
            matches!(mnemonic, "ble" | "blt" | "bls" | "blo")
                || mnemonic.starts_with('b') && !mnemonic.starts_with("bl")
                || mnemonic.starts_with("cbz")
                || mnemonic.starts_with("cbnz")
                || mnemonic.starts_with("tbz")
                || mnemonic.starts_with("tbnz")
        }
        (62 | 3, _, _) => mnemonic.starts_with('j'),
        _ => false,
    };
    if is_jump {
        // `jmp <named function>` is the x86 tail-call shape.
        if mnemonic == "jmp" && target.is_some_and(|target| named_targets.contains_key(&target)) {
            return (InsnKind::Call, target);
        }
        return (InsnKind::Jump, target);
    }
    let is_ret = match (e_machine, mnemonic) {
        (40, "bx") => item.op_str == "lr",
        (62 | 3, "ret" | "retq") => true,
        _ => mnemonic == "ret",
    };
    if is_ret {
        return (InsnKind::Ret, None);
    }
    (InsnKind::Other, None)
}

fn instruction_word(bytes: &[u8]) -> Option<u32> {
    if bytes.len() == 4 {
        Some(u32::from_le_bytes(bytes[..4].try_into().ok()?))
    } else {
        None
    }
}

fn parse_target(text: &str) -> Option<u64> {
    let cleaned = text.trim();
    let cleaned = cleaned.trim_start_matches('#').trim_start_matches('$');
    let cleaned = cleaned.split_whitespace().next().unwrap_or(cleaned);
    let cleaned = cleaned.trim_end_matches(',');
    if cleaned.starts_with("0x") || cleaned.starts_with("0X") {
        return u64::from_str_radix(&cleaned[2..], 16).ok();
    }
    if cleaned.chars().all(|c| c.is_ascii_digit()) && !cleaned.is_empty() {
        return cleaned.parse::<u64>().ok();
    }
    None
}

/// `"; some string"` from the disassembler's own string resolver. Comments the
/// resolver did not produce (syscalls and loops) are not evidence.
fn string_from_comment(comment: Option<&str>) -> Option<String> {
    let comment = comment?;
    let text = comment.strip_prefix("; ")?.trim();
    if text.is_empty() || text.starts_with("syscall") || text.starts_with("loop") {
        return None;
    }
    Some(text.to_string())
}

/// `adr x0, 0x2e0` names a string directly. The discovery pass catches the
/// `adrp+add/ldr` idiom; this covers the short-range form it does not.
fn direct_string_ref(ctx: &ElfContext, mnemonic: &str, op_str: &str) -> Option<String> {
    if mnemonic != "adr" {
        return None;
    }
    let rest = op_str
        .split_once(',')
        .map(|(_, rest)| rest)
        .unwrap_or(op_str);
    let target = parse_target(rest)?;
    ctx.get_string_at_vaddr(target)
}

/// Split a function's instruction list on its control-flow boundaries.
/// Call targets are not boundaries: a call is a normal instruction inside the
/// block, but the callee is collected separately as call evidence.
fn split_blocks(insns: &[DiffInsn], start: u64, size: u64, arch: &str, thumb: bool) -> Vec<Block> {
    if insns.is_empty() {
        return Vec::new();
    }
    let end = start.saturating_add(size);
    let mut leaders: BTreeSet<u64> = BTreeSet::new();
    leaders.insert(start);
    for (index, insn) in insns.iter().enumerate() {
        if !matches!(insn.kind, InsnKind::Other | InsnKind::Call) {
            if let Some(target) = insn.target {
                if target >= start && target < end {
                    leaders.insert(target);
                }
            }
            if let Some(next) = insns.get(index + 1) {
                leaders.insert(next.address);
            }
        }
    }
    let mut out = Vec::new();
    let mut current: Vec<&DiffInsn> = Vec::new();
    let flush = |current: &mut Vec<&DiffInsn>, out: &mut Vec<Block>| {
        if current.is_empty() {
            return;
        }
        let bytes = current
            .iter()
            .flat_map(|insn| masked_bytes(arch, thumb, &insn.bytes))
            .collect::<Vec<u8>>();
        let instructions = current.iter().map(|insn| (*insn).clone()).collect();
        out.push(Block {
            hash: fnv1a(&bytes),
            instructions,
        });
        current.clear();
    };
    for insn in insns {
        if leaders.contains(&insn.address) && !current.is_empty() {
            flush(&mut current, &mut out);
        }
        current.push(insn);
    }
    flush(&mut current, &mut out);
    out
}

/// Mask the bytes of one instruction the way the signature matcher does.
/// Thumb bytes are left raw: the fixed-width masks are for whole 4-byte ARM
/// words, not a mixed 2/4-byte Thumb stream.
fn masked_bytes(arch: &str, thumb: bool, bytes: &[u8]) -> Vec<u8> {
    match (arch, thumb) {
        ("aarch64", _) => crate::signatures::mask_relocatable(arch, bytes),
        ("arm", false) => crate::signatures::mask_relocatable(arch, bytes),
        ("x86", _) | ("x86_64", _) => crate::signatures::mask_relocatable(arch, bytes),
        _ => bytes.to_vec(),
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn is_named(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('$')
        && !name.starts_with(".L")
        && !name.starts_with("sub_")
        && !name.starts_with("FUN_")
}

/// Turn raw call-target addresses into names that survive a rebuild:
/// a named target uses its symbol name; an unnamed target uses a fingerprint
/// of its own first bytes. An address never reaches the report.
fn resolve_calls(
    ctx: &ElfContext,
    e_machine: u32,
    arch: &str,
    functions: &mut [Function],
) -> Result<(), String> {
    let mut names: HashMap<u64, String> = HashMap::new();
    let mut fingerprints: HashMap<u64, u64> = HashMap::new();
    for function in functions.iter() {
        if function.named {
            names.insert(function.address, function.name.clone());
        }
        let fingerprint = crate::signatures::fingerprint(
            ctx,
            arch,
            function.address,
            crate::signatures::DEFAULT_PREFIX,
        );
        if let Some(fingerprint) = fingerprint {
            fingerprints.insert(function.address, fingerprint.hash);
        }
    }
    for function in functions.iter_mut() {
        let raw: Vec<u64> = function
            .blocks
            .iter()
            .flat_map(|block| block.instructions.iter())
            .filter(|insn| insn.kind == InsnKind::Call)
            .filter_map(|insn| insn.target)
            .collect();
        let mut calls = BTreeSet::new();
        for target in raw {
            if let Some(name) = names.get(&target) {
                calls.insert(name.clone());
                continue;
            }
            if let Some(name) = ctx.syms_map.get(&target).map(|sym| {
                sym.demangled
                    .as_deref()
                    .unwrap_or(sym.sym.as_str())
                    .to_string()
            }) {
                if !name.is_empty() {
                    calls.insert(name);
                    continue;
                }
            }
            if let Some(name) = ctx.stub_import(target) {
                calls.insert(name.to_string());
                continue;
            }
            if let Some(fingerprint) = fingerprints.get(&target) {
                calls.insert(format!("fn:{fingerprint:016x}"));
                continue;
            }
            if e_machine == 40 {
                if let Some(name) = names.get(&(target & !1)) {
                    calls.insert(name.clone());
                }
            }
        }
        function.calls = calls;
    }
    Ok(())
}

fn jaccard<T: Ord>(a: &BTreeSet<T>, b: &BTreeSet<T>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let shared = a.intersection(b).count();
    let union = a.len() + b.len() - shared;
    if union == 0 {
        1.0
    } else {
        shared as f64 / union as f64
    }
}

fn similarity(old: &Function, new: &Function) -> (f64, f64, f64, f64) {
    let block = jaccard(&old.block_hashes, &new.block_hashes);
    let strings = jaccard(&old.strings, &new.strings);
    let calls = jaccard(&old.calls, &new.calls);
    let combined = 0.7 * block + 0.15 * strings + 0.15 * calls;
    (combined, block, strings, calls)
}

/// Evidence shared by more functions than this says nothing about any of them
/// (`__stack_chk_fail`, a bare `ret` block), and pairing them all up is
/// quadratic.
const COMMON_EVIDENCE: usize = 64;

/// Scored pairs of still unmatched functions that share some evidence.
fn candidate_pairs(
    old: &[Function],
    new: &[Function],
    used_old: &[bool],
    used_new: &[bool],
) -> Result<Vec<(usize, usize, f64)>, String> {
    #[derive(PartialEq, Eq, Hash)]
    enum Evidence<'a> {
        Block(u64),
        Call(&'a str),
        Text(&'a str),
    }
    fn evidence(function: &Function) -> impl Iterator<Item = Evidence<'_>> {
        let blocks = function.block_hashes.iter().copied().map(Evidence::Block);
        let calls = function.calls.iter().map(|call| Evidence::Call(call));
        let strings = function.strings.iter().map(|text| Evidence::Text(text));
        blocks.chain(calls).chain(strings)
    }
    let mut index: HashMap<Evidence, Vec<usize>> = HashMap::new();
    for (at, function) in new.iter().enumerate().filter(|(at, _)| !used_new[*at]) {
        for key in evidence(function) {
            index.entry(key).or_default().push(at);
        }
    }
    let mut scored: Vec<(usize, usize, f64)> = Vec::new();
    for (old_index, function) in old.iter().enumerate().filter(|(at, _)| !used_old[*at]) {
        if old_index.is_multiple_of(16) {
            crate::request::check()?;
            crate::request::progress(old_index as u64, old.len() as u64, "matching functions");
        }
        let partners: BTreeSet<usize> = evidence(function)
            .filter_map(|key| index.get(&key))
            .filter(|found| found.len() <= COMMON_EVIDENCE)
            .flatten()
            .copied()
            .collect();
        for new_index in partners {
            let (score, _, _, _) = similarity(function, &new[new_index]);
            if score >= MATCH_THRESHOLD {
                scored.push((old_index, new_index, score));
            }
        }
    }
    scored.sort_by(|a, b| b.2.total_cmp(&a.2).then(a.0.cmp(&b.0)).then(a.1.cmp(&b.1)));
    Ok(scored)
}

fn name_pairs(old: &[Function], new: &[Function]) -> Vec<(usize, usize)> {
    let mut old_names: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut new_names: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, function) in old.iter().enumerate() {
        if function.named {
            old_names
                .entry(function.name.as_str())
                .or_default()
                .push(index);
        }
    }
    for (index, function) in new.iter().enumerate() {
        if function.named {
            new_names
                .entry(function.name.as_str())
                .or_default()
                .push(index);
        }
    }
    old_names
        .into_iter()
        .filter_map(|(name, old_indices)| {
            let new_indices = new_names.get(name)?;
            if old_indices.len() == 1 && new_indices.len() == 1 {
                Some((old_indices[0], new_indices[0]))
            } else {
                None
            }
        })
        .collect()
}

fn body_pairs(old: &[Function], new: &[Function]) -> Vec<(usize, usize)> {
    let mut old_hashes: HashMap<u64, Vec<usize>> = HashMap::new();
    let mut new_hashes: HashMap<u64, Vec<usize>> = HashMap::new();
    for (index, function) in old.iter().enumerate() {
        if function.block_count > 0 {
            old_hashes
                .entry(function.body_hash)
                .or_default()
                .push(index);
        }
    }
    for (index, function) in new.iter().enumerate() {
        if function.block_count > 0 {
            new_hashes
                .entry(function.body_hash)
                .or_default()
                .push(index);
        }
    }
    old_hashes
        .into_iter()
        .filter_map(|(hash, old_indices)| {
            let new_indices = new_hashes.get(&hash)?;
            if old_indices.len() == 1 && new_indices.len() == 1 {
                Some((old_indices[0], new_indices[0]))
            } else {
                None
            }
        })
        .collect()
}

/// Longest pair of listings aligned exactly; the table has a cell for each pair
/// of blocks.
const MAX_ALIGNED: usize = 4_000_000;
/// Unchanged lines kept on either side of a change when the rows do not fit.
const CONTEXT_ROWS: usize = 3;

/// The blocks both sides have in the same order: a longest common subsequence.
fn aligned(old: &[Block], new: &[Block]) -> Vec<(usize, usize)> {
    let same = |a: usize, b: usize| old[a].hash == new[b].hash;
    let shortest = old.len().min(new.len());
    let head = (0..shortest).take_while(|&at| same(at, at)).count();
    let tail = (0..shortest - head)
        .take_while(|&at| same(old.len() - 1 - at, new.len() - 1 - at))
        .count();
    let (rows, columns) = (old.len() - head - tail, new.len() - head - tail);
    let mut pairs: Vec<(usize, usize)> = (0..head).map(|at| (at, at)).collect();
    if rows.saturating_mul(columns) <= MAX_ALIGNED {
        let width = columns + 1;
        let mut length = vec![0u32; (rows + 1) * width];
        for a in (0..rows).rev() {
            for b in (0..columns).rev() {
                length[a * width + b] = if same(head + a, head + b) {
                    length[(a + 1) * width + b + 1] + 1
                } else {
                    length[(a + 1) * width + b].max(length[a * width + b + 1])
                };
            }
        }
        let (mut a, mut b) = (0, 0);
        while a < rows && b < columns {
            if same(head + a, head + b) {
                pairs.push((head + a, head + b));
                (a, b) = (a + 1, b + 1);
            } else if length[(a + 1) * width + b] >= length[a * width + b + 1] {
                a += 1;
            } else {
                b += 1;
            }
        }
    } else {
        // Too long for the table: the next same block, never going back.
        let mut places: HashMap<u64, Vec<usize>> = HashMap::new();
        for (at, block) in new.iter().enumerate().skip(head).take(columns) {
            places.entry(block.hash).or_default().push(at);
        }
        let mut next = head;
        for (a, block) in old.iter().enumerate().skip(head).take(rows) {
            let found = places.get(&block.hash).and_then(|places| {
                let at = places.partition_point(|place| *place < next);
                places.get(at).copied()
            });
            // A far match would give up everything before it.
            if let Some(b) = found.filter(|b| b - next < 256) {
                pairs.push((a, b));
                next = b + 1;
            }
        }
    }
    pairs.extend(
        (0..tail)
            .rev()
            .map(|at| (old.len() - 1 - at, new.len() - 1 - at)),
    );
    pairs
}

/// Side-by-side lines in the order of the code. When there are more than
/// `limit`, unchanged ones away from any change go first.
fn rows_of(old: &[Block], new: &[Block], limit: usize) -> (Vec<DiffRow>, bool) {
    fn one_side(rows: &mut Vec<DiffRow>, blocks: &[Block], kind: &str) {
        for insn in blocks.iter().flat_map(|block| &block.instructions) {
            let line = Some(ref_of(insn));
            let (old, new) = if kind == "old" {
                (line, None)
            } else {
                (None, line)
            };
            rows.push(DiffRow {
                kind: kind.to_string(),
                old,
                new,
            });
        }
    }
    let mut rows: Vec<DiffRow> = Vec::new();
    let (mut at_old, mut at_new) = (0, 0);
    for (a, b) in aligned(old, new) {
        one_side(&mut rows, &old[at_old..a], "old");
        one_side(&mut rows, &new[at_new..b], "new");
        let lines = old[a].instructions.iter().zip(&new[b].instructions);
        rows.extend(lines.map(|(old, new)| DiffRow {
            kind: "same".to_string(),
            old: Some(ref_of(old)),
            new: Some(ref_of(new)),
        }));
        (at_old, at_new) = (a + 1, b + 1);
    }
    one_side(&mut rows, &old[at_old..], "old");
    one_side(&mut rows, &new[at_new..], "new");
    if rows.len() <= limit {
        return (rows, false);
    }
    let changed: Vec<usize> = (0..rows.len())
        .filter(|&at| rows[at].kind != "same")
        .collect();
    if !changed.is_empty() {
        let near = |at: usize| {
            let next = changed.partition_point(|change| *change + CONTEXT_ROWS < at);
            changed
                .get(next)
                .is_some_and(|change| *change <= at + CONTEXT_ROWS)
        };
        let mut at = 0;
        rows.retain(|_| {
            at += 1;
            near(at - 1)
        });
    }
    rows.truncate(limit);
    (rows, true)
}

fn ref_of(insn: &DiffInsn) -> DetailRef {
    DetailRef {
        address: hex(insn.address),
        text: insn.text.clone(),
    }
}

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

/// A name the tools made up from the address says nothing when it differs.
fn is_same(old: &Function, new: &Function) -> bool {
    old.block_hashes == new.block_hashes
        && old.strings == new.strings
        && old.calls == new.calls
        && (old.name == new.name || !old.named || !new.named)
}

type Listing<'a> = dyn Fn(&Function) -> Vec<Block> + 'a;

fn diff_of(
    old: Option<&Function>,
    new: Option<&Function>,
    status: &str,
    reason: &str,
    lines: (&Listing, &Listing),
    options: &DiffOptions,
) -> FunctionDiff {
    match (old, new) {
        (Some(old), Some(new)) => {
            let (combined, block, strings, calls) = similarity(old, new);
            let strings_added: Vec<String> =
                new.strings.difference(&old.strings).cloned().collect();
            let strings_removed: Vec<String> =
                old.strings.difference(&new.strings).cloned().collect();
            let calls_added: Vec<String> = new.calls.difference(&old.calls).cloned().collect();
            let calls_removed: Vec<String> = old.calls.difference(&new.calls).cloned().collect();
            // An unchanged pair carries no rows: the report stays a diff, not a
            // listing of the whole library. The counts and similarity are still
            // there for a client that wants the pair.
            let (detail_rows, detail_truncated) = if status == "unchanged" {
                (Vec::new(), false)
            } else {
                rows_of(&lines.0(old), &lines.1(new), options.detail_limit())
            };
            FunctionDiff {
                status: status.to_string(),
                name: new.name.clone(),
                match_reason: reason.to_string(),
                similarity: combined,
                block_similarity: block,
                string_similarity: strings,
                call_similarity: calls,
                old: Some(function_ref(old)),
                new: Some(function_ref(new)),
                strings_added,
                strings_removed,
                calls_added,
                calls_removed,
                blocks_added: new.block_hashes.difference(&old.block_hashes).count(),
                blocks_removed: old.block_hashes.difference(&new.block_hashes).count(),
                detail_truncated,
                detail: detail_rows,
            }
        }
        (Some(old), None) => {
            let (rows, truncated) = rows_of(&lines.0(old), &[], options.detail_limit());
            FunctionDiff {
                status: "removed".to_string(),
                name: old.name.clone(),
                match_reason: "none".to_string(),
                similarity: 0.0,
                block_similarity: 0.0,
                string_similarity: 0.0,
                call_similarity: 0.0,
                old: Some(function_ref(old)),
                new: None,
                strings_added: Vec::new(),
                strings_removed: Vec::new(),
                calls_added: Vec::new(),
                calls_removed: Vec::new(),
                blocks_added: 0,
                blocks_removed: old.block_count,
                detail_truncated: truncated,
                detail: rows,
            }
        }
        (None, Some(new)) => {
            let (rows, truncated) = rows_of(&[], &lines.1(new), options.detail_limit());
            FunctionDiff {
                status: "added".to_string(),
                name: new.name.clone(),
                match_reason: "none".to_string(),
                similarity: 0.0,
                block_similarity: 0.0,
                string_similarity: 0.0,
                call_similarity: 0.0,
                old: None,
                new: Some(function_ref(new)),
                strings_added: Vec::new(),
                strings_removed: Vec::new(),
                calls_added: Vec::new(),
                calls_removed: Vec::new(),
                blocks_added: new.block_count,
                blocks_removed: 0,
                detail_truncated: truncated,
                detail: rows,
            }
        }
        (None, None) => unreachable!("diff_of is called with one side"),
    }
}

fn function_ref(function: &Function) -> FunctionRef {
    FunctionRef {
        address: hex(function.address),
        name: function.name.clone(),
        size: function.size,
        thumb: function.thumb,
        id: function.id,
        blocks: function.block_count,
        strings: function.strings.len(),
        calls: function.calls.len(),
    }
}

fn status_rank(status: &str) -> u8 {
    match status {
        "changed" => 0,
        "added" => 1,
        "removed" => 2,
        _ => 3,
    }
}

/// Compare two parsed images. Both must be the same architecture; a stripped
/// build is fine (discovery supplies the function starts there).
pub fn diff_builds(
    old_ctx: &ElfContext,
    new_ctx: &ElfContext,
    options: &DiffOptions,
) -> Result<BuildDiff, String> {
    let old_arch =
        crate::signatures::arch_of(old_ctx.get_info().map(|info| info.e_machine).unwrap_or(0));
    let new_arch =
        crate::signatures::arch_of(new_ctx.get_info().map(|info| info.e_machine).unwrap_or(0));
    if old_arch != new_arch {
        return Err(format!(
            "the two builds are for different architectures: {old_arch} vs {new_arch}"
        ));
    }
    let (old, old_truncated) = extract(old_ctx)?;
    let (new, new_truncated) = extract(new_ctx)?;

    let mut matching = Matching::new(old.len(), new.len());
    matching.take(name_pairs(&old, &new), "name");
    matching.take(body_pairs(&old, &new), "body");
    let similar = candidate_pairs(&old, &new, &matching.used_old, &matching.used_new)?;
    matching.take(similar.into_iter().map(|(a, b, _)| (a, b)), "similarity");

    let side = |ctx: &ElfContext, functions: &[Function]| BuildSide {
        path: ctx.path.clone(),
        arch: crate::signatures::arch_of(ctx.get_info().map(|info| info.e_machine).unwrap_or(0))
            .to_string(),
        function_count: functions.len(),
        named: functions.iter().filter(|function| function.named).count(),
    };
    let blocks = |function: &Function| function.blocks.clone();
    let mut report = report(
        (&old, &new),
        (side(old_ctx, &old), side(new_ctx, &new)),
        &matching,
        &blocks,
        &blocks,
        is_same,
        options,
    )?;
    report.truncated = old_truncated || new_truncated;
    Ok(report)
}

/// Which function of one side is which of the other. A function is given away
/// once, so the strongest evidence has to come first.
struct Matching {
    used_old: Vec<bool>,
    used_new: Vec<bool>,
    pairs: Vec<(usize, usize, &'static str)>,
}

impl Matching {
    fn new(old: usize, new: usize) -> Self {
        Self {
            used_old: vec![false; old],
            used_new: vec![false; new],
            pairs: Vec::new(),
        }
    }

    fn take(&mut self, pairs: impl IntoIterator<Item = (usize, usize)>, reason: &'static str) {
        for (old, new) in pairs {
            if !self.used_old[old] && !self.used_new[new] {
                self.used_old[old] = true;
                self.used_new[new] = true;
                self.pairs.push((old, new, reason));
            }
        }
    }
}

/// Order, filter and page the matched functions.
fn report(
    (old, new): (&[Function], &[Function]),
    sides: (BuildSide, BuildSide),
    matching: &Matching,
    old_lines: &Listing,
    new_lines: &Listing,
    same: impl Fn(&Function, &Function) -> bool,
    options: &DiffOptions,
) -> Result<BuildDiff, String> {
    // Only the rows of the requested page get their (large) detail built.
    struct Row<'a> {
        status: &'static str,
        similarity: f64,
        old: Option<&'a Function>,
        new: Option<&'a Function>,
        reason: &'static str,
    }
    let one_side = |status, old, new| Row {
        status,
        similarity: 0.0,
        old,
        new,
        reason: "none",
    };
    let mut rows: Vec<Row> = matching
        .pairs
        .iter()
        .map(|&(old_index, new_index, reason)| {
            let (old, new) = (&old[old_index], &new[new_index]);
            Row {
                status: if same(old, new) {
                    "unchanged"
                } else {
                    "changed"
                },
                similarity: similarity(old, new).0,
                old: Some(old),
                new: Some(new),
                reason,
            }
        })
        .collect();
    let unused = |used: &[bool], index: usize| !used[index];
    rows.extend(
        old.iter()
            .enumerate()
            .filter(|(index, _)| unused(&matching.used_old, *index))
            .map(|(_, function)| one_side("removed", Some(function), None)),
    );
    rows.extend(
        new.iter()
            .enumerate()
            .filter(|(index, _)| unused(&matching.used_new, *index))
            .map(|(_, function)| one_side("added", None, Some(function))),
    );

    let count = |status: &str| rows.iter().filter(|row| row.status == status).count();
    let matched = matching.pairs.len();
    let unchanged = count("unchanged");
    let changed = count("changed");
    let added = count("added");
    let removed = count("removed");

    fn name<'a>(row: &Row<'a>) -> &'a str {
        row.new.or(row.old).map_or("", |function| &function.name)
    }
    rows.sort_by(|a, b| {
        status_rank(a.status)
            .cmp(&status_rank(b.status))
            .then(a.similarity.total_cmp(&b.similarity))
            .then(name(a).cmp(name(b)))
    });
    if let Some(needle) = options.filter.as_deref().map(str::to_lowercase) {
        rows.retain(|row| {
            [row.old, row.new]
                .into_iter()
                .flatten()
                .any(|function| function.name.to_lowercase().contains(&needle))
        });
    }
    let total_functions = rows.len();
    let offset = options.offset.min(total_functions);
    let mut page = Vec::new();
    for row in rows.iter().skip(offset).take(options.limit()) {
        crate::request::check()?;
        page.push(diff_of(
            row.old,
            row.new,
            row.status,
            row.reason,
            (old_lines, new_lines),
            options,
        ));
    }

    Ok(BuildDiff {
        old: sides.0,
        new: sides.1,
        matched,
        unchanged,
        changed,
        added,
        removed,
        offset,
        returned: page.len(),
        total_functions,
        truncated: false,
        string_table: None,
        functions: page,
    })
}

/// Executable code regions, used to keep symbol-table noise out of the diff.
pub(crate) fn exec_regions(ctx: &ElfContext) -> Vec<(u64, &[u8])> {
    use object::{Object, ObjectSection, ObjectSegment};
    let obj_file = match object::File::parse(&*ctx.raw) {
        Ok(obj) => obj,
        Err(_) => return Vec::new(),
    };
    const SHF_EXECINSTR: u64 = 0x4;
    let mut regions: Vec<(u64, &[u8])> = obj_file
        .sections()
        .filter(|section| {
            section.address() != 0
                && matches!(
                    section.flags(),
                    object::SectionFlags::Elf { sh_flags, .. }
                        if sh_flags.0 & SHF_EXECINSTR != 0
                )
        })
        .filter_map(|section| {
            section
                .data()
                .ok()
                .filter(|data| !data.is_empty())
                .map(|data| (section.address(), data))
        })
        .collect();
    // Packed images may have unusable section headers; the loader segments are
    // the next-best description of what is code.
    if regions.is_empty() {
        for segment in obj_file.segments() {
            if let object::SegmentFlags::Elf { p_flags, .. } = segment.flags() {
                if (p_flags.0 & 1) != 0 {
                    if let Ok(data) = segment.data() {
                        if !data.is_empty() {
                            regions.push((segment.address(), data));
                        }
                    }
                }
            }
        }
    }
    regions
}

pub(crate) fn in_exec_regions(regions: &[(u64, &[u8])], address: u64) -> bool {
    regions
        .iter()
        .any(|(base, data)| address >= *base && address < base.saturating_add(data.len() as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_clamp_and_use_their_defaults() {
        assert_eq!(DiffOptions::default().limit(), DEFAULT_LIMIT);
        assert_eq!(
            DiffOptions {
                detail_limit: 0,
                ..Default::default()
            }
            .detail_limit(),
            DEFAULT_DETAIL_ROWS
        );
        assert_eq!(
            DiffOptions {
                limit: 999_999,
                detail_limit: 999_999,
                ..Default::default()
            }
            .limit(),
            MAX_LIMIT
        );

        let parsed = DiffOptions::from_args(&serde_json::json!({
            "filter": "  diff_  ",
            "offset": 3,
            "limit": 999_999,
            "detail_limit": 999_999,
        }))
        .expect("arguments parse");
        assert_eq!(parsed.filter.as_deref(), Some("diff_"));
        assert_eq!(parsed.offset, 3);
        assert_eq!(parsed.limit(), MAX_LIMIT);
        assert_eq!(parsed.detail_limit(), MAX_DETAIL_ROWS);
    }

    #[test]
    fn empty_evidence_agrees_and_real_evidence_is_jaccard() {
        let empty: BTreeSet<u64> = BTreeSet::new();
        assert_eq!(jaccard(&empty, &empty), 1.0);

        let a = BTreeSet::from([1u64, 2, 3]);
        let b = BTreeSet::from([2u64, 3, 4]);
        assert!((jaccard(&a, &b) - (2.0 / 4.0)).abs() < 1e-9);
    }

    #[test]
    fn a_branch_opens_a_new_block_but_a_call_does_not() {
        let other = DiffInsn {
            address: 0x10,
            bytes: vec![0x11, 0x00, 0x04, 0x00],
            text: "add w0, w0, #1".to_string(),
            kind: InsnKind::Other,
            target: None,
        };
        let branch = DiffInsn {
            address: 0x14,
            bytes: vec![0x00, 0x00, 0x00, 0x14],
            text: "b 0x18".to_string(),
            kind: InsnKind::Jump,
            target: Some(0x18),
        };
        let after = DiffInsn {
            address: 0x18,
            bytes: vec![0x11, 0x00, 0x04, 0x00],
            text: "add w0, w0, #1".to_string(),
            kind: InsnKind::Other,
            target: None,
        };
        let insns = vec![other, branch, after];
        assert_eq!(split_blocks(&insns, 0x10, 0x10, "aarch64", false).len(), 2);

        let call = DiffInsn {
            address: 0x18,
            bytes: vec![0x00, 0x00, 0x00, 0x94],
            text: "bl 0x30".to_string(),
            kind: InsnKind::Call,
            target: Some(0x30),
        };
        assert_eq!(split_blocks(&[call], 0x18, 4, "aarch64", false).len(), 1);
    }

    #[test]
    fn link_dependent_immediates_hash_alike() {
        // `bl +0x1010` and `bl +0x2ff0` are the same instruction at another
        // link address, so their masked bytes must be equal.
        let a = 0x9400_0404u32.to_le_bytes();
        let b = 0x9400_0bfcu32.to_le_bytes();
        assert_eq!(
            fnv1a(&masked_bytes("aarch64", false, &a)),
            fnv1a(&masked_bytes("aarch64", false, &b))
        );
        // A different opcode stays different.
        let c = 0xd503_201fu32.to_le_bytes();
        assert_ne!(
            fnv1a(&masked_bytes("aarch64", false, &a)),
            fnv1a(&masked_bytes("aarch64", false, &c))
        );
    }
}
