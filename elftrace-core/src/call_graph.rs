//! The caller to callee graph of a whole image, from the direct calls and tail
//! calls in its code.

use crate::elf_parser::ElfContext;
use crate::model::{CallGraph, CallGraphEdge};
use std::collections::{BTreeSet, HashMap, HashSet};

/// `(site, target, is a call)`.
type Branch = (u64, u64, bool);

/// The direct branches of 32-bit ARM code, decoded function by function so that
/// each is read in its own mode, A32 or Thumb. The shared branch scan knows
/// only the calls there, not the jumps a tail call is made of.
fn arm_branches(
    ctx: &ElfContext,
    regions: &[(u64, &[u8])],
    starts: &BTreeSet<u64>,
) -> Result<Vec<Branch>, String> {
    let arm = crate::disasm::build_capstone(40, false, true)?;
    let thumb = crate::disasm::build_capstone(40, true, true)?;
    let mut branches = Vec::new();
    for &(base, data) in regions {
        let end = base + data.len() as u64;
        let inside: Vec<u64> = starts.range(base..end).copied().collect();
        for (index, &start) in inside.iter().enumerate() {
            crate::request::check()?;
            let stop = inside.get(index + 1).copied().unwrap_or(end);
            let engine = if ctx.is_thumb_function(start) {
                &thumb
            } else {
                &arm
            };
            let code = engine
                .disasm_all(
                    &data[(start - base) as usize..(stop - base) as usize],
                    start,
                )
                .map_err(|e| format!("could not decode a function: {e}"))?;
            for insn in code.iter() {
                let mnemonic = insn.mnemonic().unwrap_or("");
                let mnemonic = mnemonic.trim_end_matches(".w").trim_end_matches(".n");
                let Some(target) = insn
                    .op_str()
                    .and_then(|operand| operand.strip_prefix("#0x"))
                    .and_then(|hex| u64::from_str_radix(hex, 16).ok())
                else {
                    continue;
                };
                if !mnemonic.starts_with('b') || mnemonic == "bkpt" {
                    continue;
                }
                // `bl` and `blx`, with a condition or without; `bls`, `blt`,
                // `ble` and `blo` are conditional jumps.
                let call = mnemonic == "bl"
                    || mnemonic.starts_with("blx")
                    || (mnemonic.len() == 4 && mnemonic.starts_with("bl"));
                branches.push((insn.address(), target, call));
            }
        }
    }
    Ok(branches)
}

/// Every edge between two functions, with how many call sites it has. Edges are
/// ordered by caller and callee; `max_edges` cuts the list, not the counts.
///
/// A function is where a symbol, an import stub, an unwind entry or, on AArch64
/// and x86, a direct call says one starts. On 32-bit ARM the mode of an unnamed
/// function is a guess, so there a call counts only when its target is already
/// known.
pub fn build(ctx: &ElfContext, max_edges: usize) -> Result<CallGraph, String> {
    let e_machine = ctx.get_info()?.e_machine;
    let obj = object::File::parse(&ctx.raw[..]).map_err(|e| format!("Failed to parse ELF: {e}"))?;
    let regions = crate::xref::code_regions(&obj);
    let mut starts = ctx.code_functions();
    let in_code = |address: u64| {
        regions
            .iter()
            .any(|(base, data)| address >= *base && address - base < data.len() as u64)
    };

    let branches = if e_machine == 40 {
        arm_branches(ctx, &regions, &starts)?
    } else {
        let mut branches = Vec::new();
        for (base, data) in &regions {
            crate::request::check()?;
            // The visitor itself stops for a cancelled request.
            crate::xref::visit_branches(e_machine, *base, data, &mut |from, to, kind, _| {
                branches.push((from, to, kind == "Call"));
            });
        }
        branches
    };
    crate::request::check()?;
    if e_machine != 40 {
        starts.extend(
            branches
                .iter()
                .filter(|(_, to, call)| *call && in_code(*to))
                .map(|(_, to, _)| *to),
        );
    }

    // A stub for a function the library itself exports is bound to that
    // function, as in the cross-references, unless something interposes it.
    let facts = crate::xref_index::facts(ctx);
    let bound: HashMap<u64, u64> = facts
        .stubs
        .iter()
        .flat_map(|(&function, stubs)| stubs.iter().map(move |&stub| (stub, function)))
        .collect();
    // The stubs' own jumps are the loader's plumbing, not calls of the library.
    let plumbing: Vec<(u64, u64)> = {
        use object::{Object, ObjectSection};
        obj.sections()
            .filter(|section| section.name().is_ok_and(|name| name.starts_with(".plt")))
            .map(|section| (section.address(), section.size()))
            .collect()
    };

    let caller_of = |site: u64| starts.range(..=site).next_back().copied();
    let mut counted_sites = HashSet::new();
    let mut edges: HashMap<(u64, u64), u32> = HashMap::new();
    for (site, target, call) in branches {
        if plumbing
            .iter()
            .any(|(start, size)| site >= *start && site - start < *size)
        {
            continue;
        }
        let target = bound.get(&target).copied().unwrap_or(target);
        if !starts.contains(&target) {
            continue;
        }
        let Some(caller) = caller_of(site) else {
            continue;
        };
        // A jump is a call only when it leaves its function for another one.
        if !call && caller_of(target) == Some(caller) {
            continue;
        }
        if counted_sites.insert(site) {
            *edges.entry((caller, target)).or_default() += 1;
        }
    }

    let nodes = edges
        .keys()
        .flat_map(|&(from, to)| [from, to])
        .collect::<HashSet<u64>>()
        .len();
    let mut keys: Vec<((u64, u64), u32)> = edges.into_iter().collect();
    keys.sort_unstable();
    let total = keys.len();
    let stubs: HashMap<u64, &str> = ctx.plt_stubs().collect();
    let name = |address: u64| {
        ctx.code_name(&stubs, address)
            .unwrap_or_else(|| format!("sub_{address:08X}"))
    };
    Ok(CallGraph {
        nodes,
        edges: total,
        truncated: total > max_edges,
        rows: keys
            .into_iter()
            .take(max_edges)
            .map(|((from, to), count)| CallGraphEdge {
                from,
                to,
                from_name: name(from),
                to_name: name(to),
                count,
            })
            .collect(),
    })
}
