//! AArch64 jump-table (switch dispatch) recovery.
//!
//! GCC/Clang lower a `switch` with a dense case range into a "jump table":
//! a bounds check against the number of cases, then a load of a relative
//! offset (or an absolute code pointer) scaled by the selector, then a `br`.
//!
//! Two families are recovered here:
//!
//! ```text
//! relative offset table                     absolute pointer table
//!   cmp   w0, #N                              cmp   w0, #N
//!   b.hi  default                             b.hi  default
//!   adrp  x9, table                           adrp  x9, table
//!   add   x9, x9, :lo12:table                 add   x9, x9, :lo12:table
//!   ldrsw x10, [x9, w0, sxtw #2]              ldr   x10, [x9, x0, lsl #3]
//!   add   x10, x9, x10                        br    x10
//!   br    x10
//! ```
//!
//! The relative family stores either `case - table_base` (Clang) or
//! `case - entry_addr` (GCC's `.word .Lcase - .`). Both are tried and the
//! whole table is accepted only when EVERY target lands inside the current
//! function's executable range; a misread table is rejected rather than
//! turned into a bogus `switch`.

use crate::disasm::disassemble;
use crate::elf_parser::ElfContext;
use std::collections::HashMap;

/// Upper bound on recovered cases. Bigger dispatches fall back to gotos
/// rather than reading hundreds of KB of unverified table data.
pub const MAX_CASES: u64 = 512;

/// Upper bound on the re-disassembly window for a dispatch block.
const MAX_WINDOW_BYTES: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumpTable {
    /// Address of the block that ends in the indirect branch.
    pub block_start: u64,
    pub selector_reg: String,
    /// `(case value, target address)`, in table order.
    pub cases: Vec<(i64, u64)>,
    /// Out-of-range target from the bounds check (`b.hi`/`b.cs` default path).
    pub default_target: Option<u64>,
}

impl JumpTable {
    /// All addresses this dispatch can reach, for CFG edges.
    pub fn targets(&self) -> Vec<u64> {
        let mut out: Vec<u64> = self.cases.iter().map(|(_, t)| *t).collect();
        if let Some(d) = self.default_target {
            if !out.contains(&d) {
                out.push(d);
            }
        }
        out
    }
}

/// How a table entry is turned into a target, and how far apart entries are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    /// Integer offset added to a base address.
    Offset { stride: u64, signed: bool },
    /// 8-byte absolute code pointer.
    Absolute { stride: u64 },
}

#[derive(Debug, Clone)]
struct Load {
    dst: String,
    base_reg: String,
    table_base: u64,
    kind: EntryKind,
}

#[derive(Debug, Clone)]
struct Add {
    dst: String,
    base_reg: String,
    off_reg: String,
    shift: u32,
}

/// Normalize a register name so `w8` and `x8` address the same entry, and
/// strip writeback (`[x9], #8`) / vector decoration.
fn norm_reg(tok: &str) -> String {
    let r = tok
        .trim()
        .trim_matches(|c: char| c == '[' || c == ']' || c == '!' || c == ',');
    let r = r.split('.').next().unwrap_or(r).to_lowercase();
    match r.as_bytes() {
        [b'w', rest @ ..] if !rest.is_empty() => format!("x{}", &r[1..]),
        [b'x', rest @ ..] if !rest.is_empty() => format!("x{}", &r[1..]),
        _ => r,
    }
}

/// Parse an immediate operand (`#0x1f`, `0x1f`, `#-3`, `-3`).
fn parse_imm(tok: &str) -> Option<i64> {
    let t = tok.trim().trim_start_matches('#').replace(' ', "");
    if let Some(h) = t.strip_prefix("-0x") {
        return i64::from_str_radix(h, 16).ok().map(|v| -v);
    }
    if let Some(h) = t.strip_prefix("0x") {
        return u64::from_str_radix(h, 16).ok().map(|v| v as i64);
    }
    t.parse::<i64>().ok()
}

/// Parse the scale of an indexed memory operand: `[x9, x0, lsl #2]`,
/// `[x9, w0, sxtw #2]`, `[x9, x0]` (no scale).
fn mem_scale(ops: &str) -> Option<u32> {
    let mem_start = ops.find('[')?;
    let mem = &ops[mem_start..];
    for part in mem.split(',') {
        let p = part.trim().trim_end_matches(']').trim();
        let p = p.strip_prefix("lsl ").or_else(|| {
            p.strip_prefix("sxtw ")
                .or_else(|| p.strip_prefix("uxtw ").or_else(|| p.strip_prefix("sxtx ")))
        });
        if let Some(shift) = p {
            if let Some(imm) = parse_imm(shift.trim()) {
                return Some(imm as u32);
            }
        }
    }
    None
}

/// Track `adrp`/`adr`/`add` table bases. Returns the destination register when
/// the instruction defined a base address.
fn track_base(mnem: &str, ops: &str, pages: &mut HashMap<String, u64>) -> Option<String> {
    let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
    match mnem {
        "adrp" if parts.len() == 2 => {
            let reg = norm_reg(parts[0]);
            // Capstone renders adrp's target as an absolute page address.
            let page = parse_imm(parts[1])? as u64;
            pages.insert(reg.clone(), page);
            Some(reg)
        }
        "add" if parts.len() >= 3 => {
            let dst = norm_reg(parts[0]);
            let src = norm_reg(parts[1]);
            if let Some(&page) = pages.get(&src) {
                let off = parse_imm(parts[2])? as u64;
                pages.insert(dst.clone(), page.wrapping_add(off));
                Some(dst)
            } else {
                None
            }
        }
        "adr" if parts.len() == 2 => {
            let reg = norm_reg(parts[0]);
            let va = parse_imm(parts[1])? as u64;
            pages.insert(reg.clone(), va);
            Some(reg)
        }
        _ => None,
    }
}

/// Interpret a table load. `dst`/`base` are normalized registers.
fn track_load(mnem: &str, ops: &str, pages: &HashMap<String, u64>) -> Option<Load> {
    if !ops.contains('[') {
        return None;
    }
    let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
    if parts.len() < 2 {
        return None;
    }
    let dst = norm_reg(parts[0]);
    let base_reg = norm_reg(parts[1]);
    let table_base = *pages.get(&base_reg)?;

    // Register-indexed addressing scales by the shift, or not at all.
    let stride = mem_scale(ops).map(|s| 1u64 << s).unwrap_or(1);
    if stride > 8 {
        return None;
    }

    let kind = match mnem {
        "ldrb" => EntryKind::Offset {
            stride,
            signed: false,
        },
        "ldrh" => EntryKind::Offset {
            stride,
            signed: false,
        },
        "ldrsw" => EntryKind::Offset {
            stride,
            signed: true,
        },
        "ldr" if dst.starts_with('x') => EntryKind::Absolute { stride },
        "ldr" => EntryKind::Offset {
            stride,
            signed: true,
        },
        _ => return None,
    };
    Some(Load {
        dst,
        base_reg,
        table_base,
        kind,
    })
}

/// Interpret `add dst, base, off[, lsl #n]` as table-base + loaded offset.
fn track_add(mnem: &str, ops: &str, pages: &HashMap<String, u64>) -> Option<Add> {
    if mnem != "add" {
        return None;
    }
    let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
    if parts.len() < 3 {
        return None;
    }
    let dst = norm_reg(parts[0]);
    let a = norm_reg(parts[1]);
    let b = norm_reg(parts[2]);
    if parse_imm(parts[2]).is_some() {
        return None; // immediate add, already handled by track_base
    }
    let shift = parts
        .get(3)
        .and_then(|s| parse_imm(s))
        .map(|v| v as u32)
        .filter(|s| *s < 64)
        .unwrap_or(0);
    let (base_reg, off_reg) = if pages.contains_key(&a) {
        (a, b)
    } else if pages.contains_key(&b) {
        (b, a)
    } else {
        return None;
    };
    Some(Add {
        dst,
        base_reg,
        off_reg,
        shift,
    })
}

/// True when `addr` is a plausible in-function instruction address.
fn valid_target(ctx: &ElfContext, addr: u64, func_start: u64, func_end: u64) -> bool {
    addr.is_multiple_of(4)
        && addr >= func_start
        && addr < func_end
        && ctx.is_executable_address(addr)
        && ctx.vaddr_to_offset(addr).is_some()
}

/// Read `count` entries spaced `stride` bytes apart starting at `table_base`.
fn read_entries(ctx: &ElfContext, table_base: u64, count: u64, stride: u64) -> Option<Vec<u64>> {
    let mut raw = Vec::with_capacity(count as usize);
    for i in 0..count {
        let entry_va = table_base.wrapping_add(i * stride);
        let off = ctx.vaddr_to_offset(entry_va)? as usize;
        if off + stride as usize > ctx.raw.len() {
            return None;
        }
        let bytes = &ctx.raw[off..off + stride as usize];
        let value = match stride {
            1 => bytes[0] as u64,
            2 => u16::from_le_bytes([bytes[0], bytes[1]]) as u64,
            4 => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64,
            8 => u64::from_le_bytes(bytes.try_into().ok()?),
            _ => return None,
        };
        raw.push(value);
    }
    Some(raw)
}

/// Turn a raw entry into a code address for the given base.
fn entry_target(entry: u64, kind: EntryKind, base: u64) -> u64 {
    match kind {
        EntryKind::Absolute { .. } => entry,
        EntryKind::Offset { stride, signed } => {
            let rel: i64 = if signed {
                match stride {
                    1 => entry as u8 as i8 as i64,
                    2 => entry as u16 as i16 as i64,
                    _ => entry as u32 as i32 as i64,
                }
            } else {
                entry as i64
            };
            base.wrapping_add(rel as u64)
        }
    }
}

/// Bytes scanned before the dispatch block when looking for the bounds check.
const LOOKBACK_BYTES: u64 = 64;

/// Recover the jump table used by the block `[block_start, block_end)` that
/// ends in `br xN`. Every recovered target must lie in
/// `[func_start, func_end)` and be executable, otherwise the table is
/// rejected (`None`) and the caller keeps its conservative fallback.
pub fn recover(
    ctx: &ElfContext,
    block_start: u64,
    block_end: u64,
    func_start: u64,
    func_end: u64,
) -> Option<JumpTable> {
    if func_end <= func_start {
        return None;
    }
    // Decode a window ending at the indirect branch. Blocks may report the
    // branch's own address as their end, so always include one more
    // instruction. The `cmp`/`b.hi` bounds check usually lives in the
    // predecessor block, so look a little before the dispatch block too.
    let scan_end = block_end.saturating_add(4);
    let window_start = block_start
        .saturating_sub(LOOKBACK_BYTES)
        .max(scan_end.saturating_sub(MAX_WINDOW_BYTES))
        .max(func_start);
    let window_len = scan_end.saturating_sub(window_start).min(MAX_WINDOW_BYTES);
    if window_len < 4 {
        return None;
    }
    let off = ctx.vaddr_to_offset(window_start)? as usize;
    if off >= ctx.raw.len() {
        return None;
    }
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    if e_machine != 183 {
        return None; // AArch64 only.
    }
    let slice = &ctx.raw[off..];
    let code = disassemble(slice, window_start, window_len, e_machine, false).ok()?;
    let insns = code.data;
    if insns.is_empty() {
        return None;
    }

    let mut pages: HashMap<String, u64> = HashMap::new();
    let mut last_load: Option<Load> = None;
    let mut last_add: Option<Add> = None;
    let mut count: Option<u64> = None;
    let mut low_case: i64 = 0;
    let mut selector: Option<String> = None;
    let mut default_target: Option<u64> = None;
    // Address of the most recent bounds check, used to attribute a following
    // conditional branch as the out-of-range default edge.
    let mut bound_addr: Option<u64> = None;

    for ins in &insns {
        let mnem = ins.mnemonic.to_lowercase();
        let ops = ins.op_str.as_str();

        if track_base(&mnem, ops, &mut pages).is_some() {
            continue;
        }

        // Bound check: `cmp <sel>, #N` sets the case count, `subs <sel>, <sel>,
        // #low` (or `sub`) rebases the selector on the lowest case value.
        if mnem == "cmp" || mnem == "subs" || mnem == "sub" {
            let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
            if parts.len() >= 2 {
                let dst = norm_reg(parts[0]);
                let imm = parse_imm(parts[1]);
                if mnem == "cmp" {
                    if let Some(imm) = imm {
                        if imm >= 0 {
                            count = Some((imm as u64) + 1);
                            selector = Some(parts[0].to_lowercase());
                            bound_addr = Some(ins.address);
                            last_load = None;
                            last_add = None;
                        }
                    }
                } else if parts.len() >= 3 && norm_reg(parts[1]) == dst && imm.is_some() {
                    // `subs x0, x0, #low`
                    low_case = imm.unwrap_or(0);
                    selector = Some(parts[0].to_lowercase());
                }
            }
            continue;
        }

        // Conditional branch right after the bounds check = default edge.
        if mnem.starts_with("b.") && default_target.is_none() {
            if let (Some(b_addr), Some(imm)) = (bound_addr, parse_imm(ops.trim())) {
                if ins.address <= b_addr.saturating_add(8) {
                    let tgt = imm as u64;
                    if valid_target(ctx, tgt, func_start, func_end) {
                        default_target = Some(tgt);
                    }
                }
            }
            continue;
        }

        if let Some(add) = track_add(&mnem, ops, &pages) {
            last_add = Some(add);
            continue;
        }

        if let Some(load) = track_load(&mnem, ops, &pages) {
            // A second load without an intervening add replaces the first.
            last_load = Some(load);
            last_add = None;
            continue;
        }

        if mnem == "br" {
            let br_reg = norm_reg(ops);
            let load = last_load?;
            let bound = count?;
            if bound == 0 || bound > MAX_CASES {
                return None;
            }

            // Relative tables branch on `base + offset` (a trailing add);
            // absolute tables branch straight on the loaded pointer.
            let (table_base, kind) = match &last_add {
                Some(add) if add.dst == br_reg => {
                    if add.base_reg != load.base_reg || add.off_reg != load.dst {
                        return None;
                    }
                    let kind = match load.kind {
                        EntryKind::Offset { stride, signed } => EntryKind::Offset {
                            stride: stride << add.shift,
                            signed,
                        },
                        EntryKind::Absolute { .. } => return None,
                    };
                    (load.table_base, kind)
                }
                _ if br_reg == load.dst => {
                    if let EntryKind::Offset { .. } = load.kind {
                        // A relative offset loaded but never added to its base
                        // is not a branch target.
                        return None;
                    }
                    (load.table_base, load.kind)
                }
                _ => return None,
            };

            let stride = match kind {
                EntryKind::Absolute { stride } | EntryKind::Offset { stride, .. } => stride,
            };
            let entries = read_entries(ctx, table_base, bound, stride)?;

            let targets: Vec<u64> = match kind {
                EntryKind::Absolute { .. } => entries,
                EntryKind::Offset { .. } => {
                    // Base-relative (Clang) first, then entry-relative (GCC).
                    let base_relative: Vec<u64> = entries
                        .iter()
                        .map(|e| entry_target(*e, kind, table_base))
                        .collect();
                    if base_relative
                        .iter()
                        .all(|t| valid_target(ctx, *t, func_start, func_end))
                    {
                        base_relative
                    } else {
                        let entry_relative: Vec<u64> = entries
                            .iter()
                            .enumerate()
                            .map(|(i, e)| {
                                let eva = table_base.wrapping_add(i as u64 * stride);
                                entry_target(*e, kind, eva)
                            })
                            .collect();
                        if entry_relative
                            .iter()
                            .all(|t| valid_target(ctx, *t, func_start, func_end))
                        {
                            entry_relative
                        } else {
                            return None;
                        }
                    }
                }
            };

            if targets.is_empty()
                || !targets
                    .iter()
                    .all(|t| valid_target(ctx, *t, func_start, func_end))
            {
                return None;
            }

            let cases = targets
                .into_iter()
                .enumerate()
                .map(|(i, t)| (low_case + i as i64, t))
                .collect();
            return Some(JumpTable {
                block_start,
                selector_reg: selector.unwrap_or_else(|| "x0".to_string()),
                cases,
                default_target,
            });
        }
    }

    None
}
