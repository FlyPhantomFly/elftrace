//! Search every function of a library: for a text in its decompiled code, an
//! instruction, a constant, or a call to an imported function.
//!
//! The search walks the functions in batches over the same copy of the
//! library an export uses, so a caller shows the hits of one batch while the
//! next is running and stops by not asking for more. Instructions, constants
//! and imports read the disassembly and are quick; a text search decompiles
//! each function.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use serde::Deserialize;
use serde_json::{json, Value};

use super::{Options, Scope, Target};
use crate::elf_parser::ElfContext;
use crate::model::CodeInsItem;

/// Hits kept from one function; the rest are counted.
const PER_FUNCTION: usize = 20;
/// Hits in one batch, so a common word cannot flood the answer.
const PER_BATCH: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A text in the decompiled code.
    Text,
    /// A part of an instruction as the disassembly writes it (`svc`, `mrs x0, tpidr_el0`).
    Instruction,
    /// A number used as an immediate operand.
    Constant,
    /// A call to an imported function whose name contains the text.
    Import,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Query {
    pub kind: Kind,
    pub text: String,
    /// Also the functions discovery finds, not only the named ones.
    #[serde(default)]
    pub all: bool,
    /// Text searches: the in-house decompiler, faster and rougher.
    #[serde(default)]
    pub in_house: bool,
}

/// The functions of one search session, found once.
/// Per session and scope (`all`), the functions to search.
type Found = HashMap<(u64, bool), Arc<Vec<Target>>>;

static TARGETS: LazyLock<Mutex<Found>> = LazyLock::new(Mutex::default);

pub(super) fn forget(id: u64) {
    TARGETS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .retain(|(session, _), _| *session != id);
}

fn targets(id: u64, ctx: &ElfContext, all: bool) -> Result<Arc<Vec<Target>>, String> {
    if let Some(found) = TARGETS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&(id, all))
    {
        return Ok(found.clone());
    }
    let options = Options {
        scope: if all { Scope::All } else { Scope::Named },
        ..Default::default()
    };
    let found = Arc::new(super::targets(ctx, &options)?);
    TARGETS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert((id, all), found.clone());
    Ok(found)
}

/// A whole number as typed: decimal or `0x` hex, with a sign.
fn number(text: &str) -> Option<i64> {
    let t = text.trim().trim_start_matches('#');
    let (negative, digits) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t),
    };
    let value = match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16).ok()? as i64,
        None => digits.parse::<i64>().ok()?,
    };
    Some(if negative {
        value.wrapping_neg()
    } else {
        value
    })
}

/// The immediates of an operand list: `#0x10`, `#-1`, `$0x2a` and bare hex.
fn immediates(operands: &str) -> impl Iterator<Item = i64> + '_ {
    operands
        .split([',', ' ', '[', ']', '(', ')', '!', '{', '}'])
        .map(|part| part.trim().trim_start_matches(['#', '$']))
        .filter(|part| part.starts_with(|c: char| c.is_ascii_digit() || c == '-'))
        .filter_map(number)
}

fn instructions(ctx: &ElfContext, address: u64) -> Vec<CodeInsItem> {
    let range = crate::decompiler::find_function_range(ctx, address);
    let Some(offset) = ctx.vaddr_to_offset(range.start) else {
        return Vec::new();
    };
    let offset = offset as usize;
    let size = (range.size as usize).min(ctx.raw.len().saturating_sub(offset));
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    crate::disasm::disassemble(
        &ctx.raw[offset..offset + size],
        range.start,
        size as u64,
        e_machine,
        range.thumb,
    )
    .map(|code| code.data)
    .unwrap_or_default()
}

/// The hits in one function, at most [`PER_FUNCTION`], and how many there were.
fn search_function(
    ctx: &ElfContext,
    target: &Target,
    query: &Query,
    stubs: &HashMap<u64, &str>,
) -> (Vec<(u64, String)>, usize) {
    let wanted = query.text.trim().to_lowercase();
    let mut hits = Vec::new();
    let mut count = 0;
    let mut hit = |at: u64, line: String| {
        count += 1;
        if hits.len() < PER_FUNCTION {
            hits.push((at, line));
        }
    };
    match query.kind {
        Kind::Text => {
            let text = if query.in_house {
                crate::decompiler::decompile_to_c_structured_in_house(ctx, target.address)
            } else {
                crate::decompiler::decompile_to_c_structured(ctx, target.address)
            };
            if crate::decompiler::failure(&text).is_none() {
                for line in text.lines() {
                    if line.to_lowercase().contains(&wanted) {
                        hit(target.address, line.trim().to_string());
                    }
                }
            }
        }
        Kind::Instruction => {
            let wanted: String = wanted.split_whitespace().collect::<Vec<_>>().join(" ");
            for ins in instructions(ctx, target.address) {
                let line = format!("{} {}", ins.mnemonic, ins.op_str);
                let flat = line
                    .to_lowercase()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if flat.contains(&wanted) {
                    hit(ins.address, line.trim().to_string());
                }
            }
        }
        Kind::Constant => {
            let Some(value) = number(&wanted) else {
                return (hits, 0);
            };
            for ins in instructions(ctx, target.address) {
                // A branch target is an address, not a constant of the code.
                if matches!(ins.mnemonic.as_str(), "b" | "bl" | "blx" | "call" | "jmp")
                    || ins.mnemonic.starts_with("b.")
                    || ins.mnemonic.starts_with("cb")
                    || ins.mnemonic.starts_with("tb")
                    || ins.mnemonic.starts_with('j')
                {
                    continue;
                }
                if immediates(&ins.op_str)
                    .any(|v| v == value || (v as u32 as i64 == value && v < 0))
                {
                    hit(
                        ins.address,
                        format!("{} {}", ins.mnemonic, ins.op_str)
                            .trim()
                            .to_string(),
                    );
                }
            }
        }
        Kind::Import => {
            for ins in instructions(ctx, target.address) {
                if !matches!(ins.mnemonic.as_str(), "bl" | "blx" | "call" | "b" | "jmp") {
                    continue;
                }
                let Some(callee) = crate::xref::parse_call_target(&ins.op_str) else {
                    continue;
                };
                if let Some(name) = stubs.get(&ctx.code_address(callee)) {
                    if name.to_lowercase().contains(&wanted) {
                        hit(ins.address, format!("{} {name}", ins.mnemonic));
                    }
                }
            }
        }
    }
    (hits, count)
}

/// Read and check a question given as JSON.
pub fn parse_query(query: &str) -> Result<Query, String> {
    let query: Query = serde_json::from_str(query).map_err(|e| format!("bad search: {e}"))?;
    if query.text.trim().is_empty() {
        return Err("type what to look for".to_string());
    }
    if query.kind == Kind::Constant && number(&query.text).is_none() {
        return Err(format!(
            "'{}' is not a number: write 42, -1 or 0x2a",
            query.text.trim()
        ));
    }
    Ok(query)
}

/// Search the functions `from..from + max` of the session's library. The
/// answer holds the hits, where to go on (`next`), how many functions there
/// are (`total`) and whether that was the last batch.
pub fn search(id: u64, query: &str, from: usize, max: usize) -> Result<Value, String> {
    let query = parse_query(query)?;
    let ctx = match super::session(id)? {
        super::Copy::Library(ctx) => ctx,
        super::Copy::Bundle(_) => {
            return Err("a Hermes bundle is searched in its own screen".to_string())
        }
    };
    let all = targets(id, &ctx, query.all)?;
    search_in(&ctx, &all, &query, from, max)
}

/// The same over a library and its functions, for one call that keeps nothing.
pub fn search_once(
    ctx: &ElfContext,
    query: &Query,
    from: usize,
    max: usize,
) -> Result<Value, String> {
    let options = Options {
        scope: if query.all { Scope::All } else { Scope::Named },
        ..Default::default()
    };
    let all = super::targets(ctx, &options)?;
    search_in(ctx, &all, query, from, max)
}

fn search_in(
    ctx: &ElfContext,
    all: &[Target],
    query: &Query,
    from: usize,
    max: usize,
) -> Result<Value, String> {
    let stubs: HashMap<u64, &str> = ctx.plt_stubs().collect();
    let total = all.len();
    let mut hits = Vec::new();
    let mut more = 0usize;
    let mut next = from.min(total);
    let end = from.saturating_add(max.max(1)).min(total);
    while next < end {
        crate::request::check()?;
        let target = &all[next];
        crate::request::progress(next as u64, total as u64, &target.name);
        let (found, count) = search_function(ctx, target, query, &stubs);
        more += count - found.len();
        for (at, line) in found {
            if hits.len() >= PER_BATCH {
                more += 1;
                continue;
            }
            hits.push(json!({
                "function": format!("0x{:x}", target.address),
                "name": target.demangled.as_deref().unwrap_or(&target.name),
                "address": format!("0x{at:x}"),
                "line": line.chars().take(300).collect::<String>(),
            }));
        }
        next += 1;
        if hits.len() >= PER_BATCH {
            break;
        }
    }
    Ok(json!({
        "hits": hits,
        "more": more,
        "next": next,
        "total": total,
        "done": next >= total,
    }))
}
