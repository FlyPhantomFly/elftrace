//! Function clone detection: group functions whose code is identical except
//! for operands (the same normalisation patch propagation uses).

use crate::elf_parser::ElfContext;
use crate::model::CloneGroup;
use std::collections::HashMap;

/// Bytes shorter than this are not fingerprinted: two tiny stubs sharing a
/// prologue are not evidence of copied code.
const MIN_FUNCTION_BYTES: u64 = 16;
/// A cap on functions fingerprinted per call, matching discovery's own bound.
const MAX_FUNCTIONS: usize = 40_000;

/// Normalise one instruction word so addresses and registers stop counting:
/// the mask comes from the same table propagation trusts per architecture.
fn normalized_words(e_machine: u32, data: &[u8], thumb: bool) -> Vec<u8> {
    let step = if e_machine == 40 && thumb { 2 } else { 4 };
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i + step <= data.len() {
        if step == 4 {
            let word = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
            let (value, mask) = crate::propagation::seed_insn_mask(e_machine, thumb, word);
            out.extend_from_slice(&(value & mask).to_le_bytes());
        } else {
            let half = u16::from_le_bytes([data[i], data[i + 1]]) as u32;
            // Thumb has no register mask table; a branch's own immediate is
            // what differs between clones, so blank the low 8 bits of the
            // branch encodings only.
            let is_branch = (half & 0xF000) == 0xD000 || (half & 0xF800) == 0xE000;
            let value = if is_branch { half & 0xFF00 } else { half };
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        i += step;
    }
    out
}

fn fnv1a(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in data {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Group functions that are clones of each other. Only groups of two or more
/// are returned, largest first; a function's own group lists every address.
pub fn detect(ctx: &ElfContext) -> Vec<CloneGroup> {
    let info = match ctx.get_info() {
        Ok(info) => info,
        Err(_) => return Vec::new(),
    };
    let e_machine = info.e_machine;
    // Only defined functions with a real extent: an import at 0 or a data
    // symbol has no code to compare.
    let function_starts: std::collections::HashSet<u64> =
        ctx.function_addresses().into_iter().collect();
    let mut groups: HashMap<u64, Vec<(u64, u64, String)>> = HashMap::new();
    let mut counted = 0usize;
    for sym in &info.syms {
        if counted >= MAX_FUNCTIONS {
            break;
        }
        if sym.value == 0 || sym.size < MIN_FUNCTION_BYTES || !function_starts.contains(&sym.value) {
            continue;
        }
        let Some(offset) = ctx.vaddr_to_offset(sym.value) else {
            continue;
        };
        let start = offset as usize;
        let end = start.saturating_add(sym.size as usize).min(ctx.raw.len());
        if end <= start {
            continue;
        }
        counted += 1;
        let words = normalized_words(e_machine, &ctx.raw[start..end], sym.thumb);
        let key = fnv1a(&words);
        groups.entry(key).or_default().push((sym.value, sym.size, sym.sym.clone()));
    }
    let mut out: Vec<CloneGroup> = groups
        .into_iter()
        .filter(|(_, members)| members.len() > 1)
        .map(|(group_key, mut members)| {
            members.sort_by_key(|(address, _, _)| *address);
            // The group key is the normalized-code hash, not a name: two
            // groups can share a first member name after a rename.
            CloneGroup {
                fingerprint: format!("{:016x}", group_key),
                members: members.iter().map(|(address, _, _)| *address).collect(),
                names: members.iter().map(|(_, _, name)| name.clone()).collect(),
                size: members[0].1,
            }
        })
        .collect();
    out.sort_by(|a, b| b.members.len().cmp(&a.members.len()).then(a.size.cmp(&b.size)));
    out
}

/// The clone groups as JSON, for the JNI bridge.
pub fn detect_json(ctx: &ElfContext) -> String {
    serde_json::to_string(&detect(ctx)).unwrap_or_else(|_| "[]".to_string())
}
