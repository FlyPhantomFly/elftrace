//! Patch Propagation Engine (MVP: exact-clone + caller propagation).
//!
//! A real reversing job means: find the check at one address, then neutralize
//! *every copy / every caller / every inlined instance*. With `-O2`/LTO hot
//! functions are frequently duplicated inline, so a single `quickPatch`
//! "doesn't stick" — the check reappears from a clone a few hundred bytes away.
//!
//! SAFETY: every propagated write goes through the exact same validation as
//! `apply_quick_patch` (see `write_at_dispatch`): the address must map into an
//! executable segment and be instruction-aligned.

use crate::elf_parser::ElfContext;
use crate::patcher::QuickPatchType;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropagationMode {
    ExactClone = 1,
    Callers = 2,
}

impl PropagationMode {
    pub fn from_i32(v: i32) -> Option<PropagationMode> {
        match v {
            1 => Some(PropagationMode::ExactClone),
            2 => Some(PropagationMode::Callers),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            PropagationMode::ExactClone => "ExactClone",
            PropagationMode::Callers => "Callers",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PropagateOptions {
    pub max_results: usize,
    pub operand_wildcard: bool,
    pub dry_run: bool,
}

impl Default for PropagateOptions {
    fn default() -> Self {
        PropagateOptions {
            max_results: 256,
            operand_wildcard: true,
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PropagatedPatch {
    pub address: u64,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub original_bytes: Vec<u8>,
    #[serde(default)]
    pub patched_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchPropagationReport {
    pub seed_address: u64,
    pub mode: String,
    pub dry_run: bool,
    pub total_candidates: usize,
    pub applied: usize,
    pub skipped: usize,
    pub truncated: bool,
    #[serde(default)]
    pub entries: Vec<PropagatedPatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl PatchPropagationReport {
    fn error(seed: u64, mode: PropagationMode, dry_run: bool, msg: String) -> Self {
        PatchPropagationReport {
            seed_address: seed,
            mode: mode.name().to_string(),
            dry_run,
            total_candidates: 0,
            applied: 0,
            skipped: 0,
            truncated: false,
            entries: Vec::new(),
            error: Some(msg),
        }
    }
}

/// Encode a seed patch into raw bytes WITHOUT writing anything.
pub fn resolve_seed_patch(
    ctx: &ElfContext,
    mode: &str,
    value: &str,
    address: u64,
    is_thumb: bool,
) -> Result<Vec<u8>, String> {
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    match mode.to_lowercase().as_str() {
        "quick" => {
            let ptype = match value.trim().to_lowercase().as_str() {
                "nop" => QuickPatchType::Nop,
                "ret_true" | "return_true" | "true" => QuickPatchType::ReturnTrue,
                "ret_false" | "return_false" | "false" => QuickPatchType::ReturnFalse,
                "ret_void" | "return_void" | "void" => QuickPatchType::ReturnVoid,
                _ => return Err(format!("Unknown quick patch type: {}", value)),
            };
            match ptype {
                QuickPatchType::Nop => crate::patcher::nop_bytes_at(
                    ctx,
                    if is_thumb { address & !1 } else { address },
                    is_thumb,
                ),
                other => crate::patcher::quick_patch_bytes(e_machine, other, is_thumb),
            }
            .ok_or_else(|| format!("Unsupported e_machine: {}", e_machine))
            .and_then(|bytes| {
                if ptype != QuickPatchType::Nop {
                    let thumb = e_machine == 40 && is_thumb;
                    let at = ctx.code_address(address);
                    crate::patcher::check_forced_return(ctx, at, thumb, bytes.len())?;
                }
                Ok(bytes)
            })
        }
        "asm" | "hex" => {
            for part in value.split(';').map(str::trim).filter(|p| !p.is_empty()) {
                let mnemonic = part.split_whitespace().next().unwrap_or_default();
                let mnemonic = mnemonic.to_ascii_lowercase();
                let call = matches!(mnemonic.as_str(), "bl" | "blx" | "call");
                let page = mnemonic.starts_with("adr");
                let target = part.rsplit([',', ' ']).next().unwrap_or_default();
                let named = target.starts_with(|c: char| c == '#' || c.is_ascii_digit());
                let relative = page || (named && (call || crate::disasm::is_jump(&mnemonic)));
                // `bc` is also a hex byte: raw bytes are not a branch.
                let raw = part
                    .split_whitespace()
                    .all(|byte| byte.len() <= 2 && u8::from_str_radix(byte, 16).is_ok());
                if relative && !raw {
                    return Err(format!(
                        "'{part}' reaches a different target from every address; it cannot be spread"
                    ));
                }
            }
            if value.split(';').all(|p| p.trim().is_empty()) {
                return Err("Empty patch value".to_string());
            }
            let address = address | u64::from(is_thumb);
            Ok(crate::patcher::plan_patch(ctx, address, value)?.bytes)
        }
        _ => Err(format!("Unsupported patch mode: {}", mode)),
    }
}

/// Apply (or, in dry-run, validate) at one address. Returns Ok(original) on
/// success or Err(reason). In dry-run the buffer is not mutated.
fn write_at_dispatch(
    ctx: &mut ElfContext,
    addr: u64,
    bytes: &[u8],
    dry_run: bool,
) -> Result<Vec<u8>, String> {
    let offset = ctx
        .vaddr_to_offset(addr)
        .ok_or_else(|| format!("Address 0x{:08x} not mapped", addr))? as usize;
    crate::patcher::validate_patch_target_public(ctx, addr, offset, bytes)?;
    if offset + bytes.len() > ctx.raw.len() {
        return Err("Patch exceeds file size".to_string());
    }
    let orig = ctx.raw[offset..offset + bytes.len()].to_vec();
    if !dry_run {
        ctx.push_undo(addr, orig.clone(), bytes.to_vec());
        ctx.raw[offset..offset + bytes.len()].copy_from_slice(bytes);
    }
    Ok(orig)
}

fn exec_regions(ctx: &ElfContext) -> Vec<(u64, Vec<u8>)> {
    let mut out: Vec<(u64, Vec<u8>)> = Vec::new();
    let obj = match object::File::parse(&*ctx.raw) {
        Ok(o) => o,
        Err(_) => return out,
    };
    use object::{Object, ObjectSection, ObjectSegment};
    for segment in obj.segments() {
        if let object::SegmentFlags::Elf { p_flags, .. } = segment.flags() {
            if (p_flags.0 & 1) != 0 {
                if let Ok(data) = segment.data() {
                    if !data.is_empty() {
                        out.push((segment.address(), data.to_vec()));
                    }
                }
            }
        }
    }
    if out.is_empty() {
        for section in obj.sections() {
            let name = section.name().unwrap_or("");
            if name == ".text" || name == ".plt" {
                if let Ok(data) = section.data() {
                    if !data.is_empty() {
                        out.push((section.address(), data.to_vec()));
                    }
                }
            }
        }
    }
    out
}

fn align_of(e_machine: u32) -> usize {
    match e_machine {
        183 => 4,
        40 => 2,
        _ => 1,
    }
}

/// True when `data[i..i+template.len()]` equals `template` under `mask`
/// (mask byte 0x00 = ignored, 0xFF = exact). Pure and side-effect-free so it
/// can be unit-tested without an ELF context.
pub fn template_matches_at(data: &[u8], template: &[u8], mask: &[u8], i: usize) -> bool {
    if mask.len() != template.len() || i + template.len() > data.len() {
        return false;
    }
    for k in 0..template.len() {
        if mask[k] != 0 && (data[i + k] & mask[k]) != (template[k] & mask[k]) {
            return false;
        }
    }
    true
}

/// Build a per-instruction (value, mask) pair that ignores the operand fields
/// of the seed instruction so clones differing only in register/immediate
/// operands still compare equal.
///
/// `(value, mask)` semantics: a byte pair matches when
/// `(data & mask) == (value & mask)`; mask `0xFF` = must match, `0x00` = ignored.
///
/// Supported:
/// * AArch64 (183): masks bits 5..=23 (Rd/Rn/Rm/imm9/imm12 region).
/// * ARM32/A32 (40, non-Thumb): masks the three 4-bit register fields Rd (12-15),
///   Rn (16-19), Rm/Rs (0-3). Condition/opcode bits (20-31) stay exact.
/// * Thumb and x86/x86_64: exact (no safe fixed-bit mask across encodings).
pub fn seed_insn_mask(e_machine: u32, is_thumb: bool, word: u32) -> (u32, u32) {
    match e_machine {
        183 => {
            let operand_bits: u32 = 0x00FF_FFE0; // bits 5..=23
            (word & !operand_bits, !operand_bits)
        }
        40 if !is_thumb => {
            // ARM A32 register fields: Rm/Rs (0-3), Rd/Rt (12-15), Rn (16-19).
            // Never mask the condition (28-31) or opcode (20-27) bits.
            let operand_bits: u32 = 0xF | (0xF << 12) | (0xF << 16);
            (word & !operand_bits, !operand_bits)
        }
        _ => (word, 0xFFFF_FFFF),
    }
}

/// Backwards-compatible AArch64-only wrapper (used by older tests).
pub fn seed_word_mask(e_machine: u32, word: u32) -> (u32, u32) {
    seed_insn_mask(e_machine, false, word)
}

fn make_entry(
    ctx: &mut ElfContext,
    addr: u64,
    seed_patch: &[u8],
    applied: &mut usize,
    skipped: &mut usize,
) -> PropagatedPatch {
    match write_at_dispatch(ctx, addr, seed_patch, false) {
        Ok(orig) => {
            *applied += 1;
            PropagatedPatch {
                address: addr,
                status: "applied".into(),
                reason: None,
                original_bytes: orig,
                patched_bytes: seed_patch.to_vec(),
            }
        }
        Err(r) => {
            *skipped += 1;
            PropagatedPatch {
                address: addr,
                status: "skipped".into(),
                reason: Some(r),
                original_bytes: vec![],
                patched_bytes: vec![],
            }
        }
    }
}

fn candidate_entry(
    ctx: &mut ElfContext,
    addr: u64,
    seed_patch: &[u8],
    skipped: &mut usize,
) -> PropagatedPatch {
    match write_at_dispatch(ctx, addr, seed_patch, true) {
        Ok(orig) => PropagatedPatch {
            address: addr,
            status: "candidate".into(),
            reason: None,
            original_bytes: orig,
            patched_bytes: seed_patch.to_vec(),
        },
        Err(r) => {
            *skipped += 1;
            PropagatedPatch {
                address: addr,
                status: "skipped".into(),
                reason: Some(r),
                original_bytes: vec![],
                patched_bytes: vec![],
            }
        }
    }
}

pub fn propagate_exact(
    ctx: &mut ElfContext,
    seed_addr: u64,
    seed_patch: &[u8],
    opts: &PropagateOptions,
) -> PatchPropagationReport {
    let mode = PropagationMode::ExactClone;
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let align = align_of(e_machine) as u64;

    if seed_patch.is_empty() {
        return PatchPropagationReport::error(
            seed_addr,
            mode,
            opts.dry_run,
            "Empty seed patch".into(),
        );
    }
    // Multi-instruction seeds (e.g. `ret_true` = mov+ret, 8 bytes on AArch64)
    // are allowed: the first instruction word is operand-wildcarded, the rest
    // of the seed must match the clone exactly. Only the alignment rule below
    // constrains the length (it must be a whole number of instructions).
    if e_machine == 183 && !seed_patch.len().is_multiple_of(4) {
        return PatchPropagationReport::error(
            seed_addr,
            mode,
            opts.dry_run,
            format!(
                "AArch64 seed patch must be a multiple of 4 bytes, got {}",
                seed_patch.len()
            ),
        );
    }

    let seed_off = match ctx.vaddr_to_offset(seed_addr) {
        Some(o) => o as usize,
        None => {
            return PatchPropagationReport::error(
                seed_addr,
                mode,
                opts.dry_run,
                format!("Seed 0x{:08x} not mapped", seed_addr),
            )
        }
    };
    if seed_off + seed_patch.len() > ctx.raw.len() {
        return PatchPropagationReport::error(
            seed_addr,
            mode,
            opts.dry_run,
            "Seed patch out of bounds".into(),
        );
    }

    let fn_range = crate::decompiler::find_function_range(ctx, seed_addr);
    let (tpl_start_vaddr, tpl_end_vaddr) = if fn_range.size >= 8 {
        (fn_range.start, fn_range.start.saturating_add(fn_range.size))
    } else {
        (seed_addr.saturating_sub(64), seed_addr.saturating_add(64))
    };
    let tpl_start_off = match ctx.vaddr_to_offset(ctx.code_address(tpl_start_vaddr)) {
        Some(o) => o as usize,
        None => {
            return PatchPropagationReport::error(
                seed_addr,
                mode,
                opts.dry_run,
                "Could not map template start".into(),
            )
        }
    };
    let tpl_end_off = match ctx.vaddr_to_offset(ctx.code_address(tpl_end_vaddr)) {
        Some(o) => o as usize,
        None => ctx.raw.len(),
    };
    let tpl_end_off = tpl_end_off.min(ctx.raw.len());
    if tpl_start_off >= tpl_end_off {
        return PatchPropagationReport::error(
            seed_addr,
            mode,
            opts.dry_run,
            "Empty template range".into(),
        );
    }

    let mut template: Vec<u8> = ctx.raw[tpl_start_off..tpl_end_off].to_vec();
    let seed_in_tpl = seed_off - tpl_start_off;
    if seed_in_tpl + seed_patch.len() > template.len() {
        return PatchPropagationReport::error(
            seed_addr,
            mode,
            opts.dry_run,
            "Seed outside template".into(),
        );
    }
    // IMPORTANT: the template must reflect the ORIGINAL bytes at the seed, not
    // the patched ones. We are searching for sibling clones in their *current*
    // (unpatched) form, then applying `seed_patch` at each hit below. Writing
    // seed_patch into the template would only match already-patched code (i.e.
    // nothing on a fresh binary).
    let is_thumb = e_machine == 40
        && ((seed_addr & 1) != 0 || crate::decompiler::find_function_range(ctx, seed_addr).thumb);
    let can_wildcard = opts.operand_wildcard
        && seed_patch.len() >= 4
        && (e_machine == 183 || (e_machine == 40 && !is_thumb));
    let mut mask: Vec<u8> = vec![0xFF; template.len()];
    if can_wildcard {
        let seed_word = u32::from_le_bytes([
            template[seed_in_tpl],
            template[seed_in_tpl + 1],
            template[seed_in_tpl + 2],
            template[seed_in_tpl + 3],
        ]);
        let (val, m) = seed_insn_mask(e_machine, is_thumb, seed_word);
        let val_b = val.to_le_bytes();
        let m_b = m.to_le_bytes();
        template[seed_in_tpl..seed_in_tpl + 4].copy_from_slice(&val_b);
        mask[seed_in_tpl..seed_in_tpl + 4].copy_from_slice(&m_b);
    }

    let regions = exec_regions(ctx);
    let mut hits: Vec<u64> = Vec::new();
    let mut truncated = false;

    'outer: for (base_vaddr, data) in &regions {
        if data.len() < template.len() {
            continue;
        }
        let mut i = 0usize;
        while i + template.len() <= data.len() {
            if template_matches_at(data, &template, &mask, i) {
                let hit_vaddr = base_vaddr + i as u64;
                let target = hit_vaddr
                    .wrapping_add(seed_in_tpl as u64)
                    .wrapping_add(seed_addr & 1);
                let aligned_target = target & !(align - 1);
                if aligned_target != (seed_addr & !(align - 1)) {
                    if hits.len() >= opts.max_results {
                        truncated = true;
                        break 'outer;
                    }
                    hits.push(aligned_target);
                }
            }
            i += align as usize;
        }
    }

    hits.sort_unstable();
    hits.dedup();

    let mut entries: Vec<PropagatedPatch> = Vec::with_capacity(hits.len());
    let mut applied = 0usize;
    let mut skipped = 0usize;

    for addr in hits {
        if opts.dry_run {
            entries.push(candidate_entry(ctx, addr, seed_patch, &mut skipped));
        } else {
            entries.push(make_entry(
                ctx,
                addr,
                seed_patch,
                &mut applied,
                &mut skipped,
            ));
        }
    }

    let total = entries.len();
    PatchPropagationReport {
        seed_address: seed_addr,
        mode: mode.name().to_string(),
        dry_run: opts.dry_run,
        total_candidates: total,
        applied,
        skipped,
        truncated,
        entries,
        error: None,
    }
}

pub fn propagate_callers(
    ctx: &mut ElfContext,
    seed_addr: u64,
    seed_patch: &[u8],
    opts: &PropagateOptions,
) -> PatchPropagationReport {
    let mode = PropagationMode::Callers;
    if seed_patch.is_empty() {
        return PatchPropagationReport::error(
            seed_addr,
            mode,
            opts.dry_run,
            "Empty seed patch".into(),
        );
    }

    // Patching the callers found before a cancel would leave the rest as they were.
    let refs = match crate::xref::find_callers_to(ctx, ctx.code_address(seed_addr)) {
        Ok(refs) => refs,
        Err(e) => return PatchPropagationReport::error(seed_addr, mode, opts.dry_run, e),
    };
    let e_machine = ctx.get_info().map(|info| info.e_machine).unwrap_or(183);
    let is_nop = |thumb: bool| {
        crate::patcher::quick_patch_bytes(e_machine, QuickPatchType::Nop, thumb)
            .is_some_and(|nop| seed_patch.chunks(nop.len()).all(|part| part == nop))
    };
    let nop = is_nop(false)
        || (e_machine == 40 && (is_nop(true) || seed_patch == crate::patcher::THUMB_NOP_W));
    let mut entries: Vec<PropagatedPatch> = Vec::new();
    let mut applied = 0usize;
    let mut skipped = 0usize;
    let mut truncated = false;

    for r in refs.into_iter() {
        if entries.len() >= opts.max_results {
            truncated = true;
            break;
        }
        let addr = r.from_address;
        // The seed was made for one instruction; at this caller it has to cover
        // exactly the instruction that calls.
        let thumb = e_machine == 40 && crate::decompiler::find_function_range(ctx, addr).thumb;
        let length = crate::patcher::instruction_length(ctx, addr, thumb).unwrap_or(0);
        let mut patch = seed_patch.to_vec();
        if nop {
            patch = crate::patcher::nop_bytes_at(ctx, addr, thumb).unwrap_or(patch);
        } else if matches!(e_machine, 3 | 62) {
            if patch.len() > length {
                skipped += 1;
                entries.push(PropagatedPatch {
                    address: addr,
                    status: "skipped".into(),
                    reason: Some(format!(
                        "the patch is {} bytes, the instruction here {length}",
                        patch.len()
                    )),
                    original_bytes: vec![],
                    patched_bytes: vec![],
                });
                continue;
            }
            patch.resize(length, 0x90);
        }
        if opts.dry_run {
            entries.push(candidate_entry(ctx, addr, &patch, &mut skipped));
        } else {
            entries.push(make_entry(ctx, addr, &patch, &mut applied, &mut skipped));
        }
    }

    let total = entries.len();
    PatchPropagationReport {
        seed_address: seed_addr,
        mode: mode.name().to_string(),
        dry_run: opts.dry_run,
        total_candidates: total,
        applied,
        skipped,
        truncated,
        entries,
        error: None,
    }
}
