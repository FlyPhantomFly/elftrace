//! Function clone detection: group functions whose code is identical once what
//! depends on where it was placed is taken out.

use crate::elf_parser::ElfContext;
use crate::model::CloneGroup;
use std::collections::{BTreeMap, HashMap};

/// Bytes shorter than this are not fingerprinted: two tiny stubs sharing a
/// prologue are not evidence of copied code.
const MIN_FUNCTION_BYTES: u64 = 16;
/// Longer than this is not a function body worth comparing.
const MAX_FUNCTION_BYTES: u64 = 1 << 20;
/// A cap on functions fingerprinted per call, matching discovery's own bound.
const MAX_FUNCTIONS: usize = 40_000;

fn fnv1a(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in data {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn number(text: &str) -> Option<u64> {
    let text = text.trim().trim_start_matches('#');
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// One x86 or ARM instruction as text that does not depend on the load address:
/// a branch inside the function by its offset, one that leaves it by its
/// target, and a RIP-relative operand by the address it means.
fn placed_free(insn: &capstone::Insn<'_>, start: u64, end: u64) -> String {
    let mnemonic = insn.mnemonic().unwrap_or("");
    let mut operands = insn.op_str().unwrap_or("").to_string();
    for (sign, forward) in [("rip + ", true), ("rip - ", false)] {
        let Some(at) = operands.find(sign) else {
            continue;
        };
        let rest = &operands[at + sign.len()..];
        let digits = rest.find(']').unwrap_or(rest.len());
        let Some(distance) = number(&rest[..digits]) else {
            continue;
        };
        let next = insn.address().wrapping_add(insn.len() as u64);
        let target = if forward {
            next.wrapping_add(distance)
        } else {
            next.wrapping_sub(distance)
        };
        let length = sign.len() + digits;
        operands.replace_range(at..at + length, &format!("{target:#x}"));
    }
    let branches = mnemonic.starts_with('b')
        || mnemonic.starts_with('j')
        || mnemonic == "call"
        || mnemonic.starts_with("cb")
        || mnemonic.starts_with("loop");
    if branches {
        let at = operands.rfind(',').map_or(0, |at| at + 1);
        if let Some(target) = number(&operands[at..]) {
            if (start..end).contains(&target) {
                operands.replace_range(at.., &format!(" +{:#x}", target - start));
            }
        }
    }
    format!("{mnemonic} {operands};")
}

/// What two clones share: their length, their code without placement, and
/// the functions they call.
fn fingerprint(
    engine: Option<&capstone::Capstone>,
    address: u64,
    bytes: &[u8],
) -> Result<u64, String> {
    let end = address.wrapping_add(bytes.len() as u64);
    let mut key = (bytes.len() as u64).to_le_bytes().to_vec();
    match engine {
        // AArch64: the signature matcher's hash, which also undoes linker
        // relaxation. A call to itself is the same call in every copy.
        None => {
            let (hash, calls) = crate::signatures::body_hash(address, bytes);
            key.extend_from_slice(&hash.to_le_bytes());
            for (index, target) in calls {
                let target = if target == address { u64::MAX } else { target };
                key.extend_from_slice(&index.to_le_bytes());
                key.extend_from_slice(&target.to_le_bytes());
            }
            key.extend_from_slice(&bytes[bytes.len() & !3..]);
        }
        Some(engine) => {
            let code = engine
                .disasm_all(bytes, address)
                .map_err(|e| format!("could not decode a function: {e}"))?;
            for insn in code.iter() {
                key.extend_from_slice(placed_free(insn, address, end).as_bytes());
            }
        }
    }
    Ok(fnv1a(&key))
}

/// The functions with a known extent, by address: sized symbols first, then
/// what the unwind table adds.
fn bodies(ctx: &ElfContext) -> Result<BTreeMap<u64, u64>, String> {
    let starts = ctx.code_functions();
    let info = ctx.get_info()?;
    let mut sizes: BTreeMap<u64, u64> = ctx
        .unwind_table()
        .iter()
        .map(|row| (ctx.code_address(row.start), row.size))
        .collect();
    for sym in &info.syms {
        let address = ctx.code_address(sym.value);
        if sym.size > 0 {
            sizes.insert(address, sym.size);
        }
    }
    sizes.retain(|address, size| {
        (MIN_FUNCTION_BYTES..=MAX_FUNCTION_BYTES).contains(size) && starts.contains(address)
    });
    Ok(sizes)
}

/// Group functions that are clones of each other. Only groups of two or more
/// are returned, most members first.
pub fn detect(ctx: &ElfContext) -> Result<Vec<CloneGroup>, String> {
    let e_machine = ctx.get_info()?.e_machine;
    let mut engines: HashMap<bool, capstone::Capstone> = HashMap::new();
    let mut groups: HashMap<u64, (u64, Vec<u64>)> = HashMap::new();
    let functions = bodies(ctx)?;
    let total = functions.len().min(MAX_FUNCTIONS);
    for (done, (address, size)) in functions.into_iter().take(MAX_FUNCTIONS).enumerate() {
        if done % 256 == 0 {
            crate::request::check()?;
            crate::request::progress(done as u64, total as u64, "comparing functions");
        }
        let Some(start) = ctx.vaddr_to_offset(address).map(|offset| offset as usize) else {
            continue;
        };
        let Some(bytes) = start
            .checked_add(size as usize)
            .and_then(|end| ctx.raw.get(start..end))
        else {
            continue;
        };
        let engine = if e_machine == 183 {
            None
        } else {
            let thumb = ctx.is_thumb_function(address);
            Some(match engines.entry(thumb) {
                std::collections::hash_map::Entry::Occupied(found) => found.into_mut(),
                std::collections::hash_map::Entry::Vacant(free) => {
                    free.insert(crate::disasm::build_capstone(e_machine, thumb, true)?)
                }
            })
        };
        let key = fingerprint(engine.as_deref(), address, bytes)?;
        groups
            .entry(key)
            .or_insert_with(|| (size, Vec::new()))
            .1
            .push(address);
    }

    let stubs: HashMap<u64, &str> = ctx.plt_stubs().collect();
    let mut out: Vec<CloneGroup> = groups
        .into_iter()
        .filter(|(_, (_, members))| members.len() > 1)
        .map(|(key, (size, members))| CloneGroup {
            // The hash, not a name: two groups can share a first member name
            // after a rename.
            fingerprint: format!("{key:016x}"),
            names: members
                .iter()
                .map(|&address| {
                    ctx.code_name(&stubs, address)
                        .unwrap_or_else(|| format!("sub_{address:08X}"))
                })
                .collect(),
            members,
            size,
        })
        .collect();
    out.sort_by(|a, b| {
        b.members
            .len()
            .cmp(&a.members.len())
            .then(b.size.cmp(&a.size))
            .then(a.members.cmp(&b.members))
    });
    Ok(out)
}
