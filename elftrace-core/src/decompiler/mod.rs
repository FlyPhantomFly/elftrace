//! Multi-Architecture Native Decompiler Engine for ELFTrace.

pub mod analysis;
pub mod arch;
pub mod codegen;
pub mod ir;
pub mod lifters;
pub mod structuring;
pub mod variables;

use self::analysis::DecompilerPipeline;
use self::arch::ArchKind;
use self::codegen::CodeGenerator;
use crate::disasm::{disassemble, disassemble_with_resolver, is_jump, is_return, jump_target};
use crate::elf_parser::ElfContext;
use crate::model::CodeInsItem;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct FunctionRange {
    pub name: String,
    pub start: u64,
    pub size: u64,
    pub thumb: bool,
}

/// Render `s` as a C string literal.
///
/// Callers pass printable rodata strings, but any backslash or quote inside
/// them would otherwise be copied raw: a rodata string containing the text
/// `\u00` (V8/JS escapes, JSON fragments) emitted as-is makes the C compiler
/// reject the file with "incomplete universal character name".
pub(crate) fn c_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\{:03o}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn find_function_range(ctx: &ElfContext, address: u64) -> FunctionRange {
    // ARM32 function pointers carry the Thumb bit; it names the mode, not a
    // byte inside the function, so every lookup works on the aligned address.
    let is_arm = matches!(ctx.get_info(), Ok(info) if info.e_machine == 40);
    let address = if is_arm { address & !1 } else { address };
    // Exact match first.
    if let Some(sym) = ctx.syms_map.get(&address) {
        if !sym.sym.starts_with('$') {
            let unwound = || crate::discovery::fde_bounds_for(ctx, address);
            let size = if sym.size > 0 {
                sym.size
            } else if let Some((_, size)) = unwound().filter(|(start, _)| *start == address) {
                size
            } else {
                // Size-0 symbol: scan forward for the first terminator so we
                // don't decode past the end into the next function.
                scan_function_extent(ctx, address, sym.thumb, 256)
            };
            return FunctionRange {
                name: sym.sym.clone(),
                start: address,
                size,
                thumb: sym.thumb,
            };
        }
    }

    // Enclosing range (only real symbols with size > 0).
    for sym in ctx.syms_map.values() {
        if sym.sym.starts_with('$') || sym.size == 0 {
            continue;
        }
        let start = sym.value;
        if address >= start && address - start < sym.size {
            return FunctionRange {
                name: sym.sym.clone(),
                start,
                size: sym.size,
                thumb: sym.thumb,
            };
        }
    }

    // No symbol covers it: the unwind table still says where the function starts
    // in a stripped library. An entry can also cover several functions (one for
    // the whole `.plt`), so a symbol in between has the last word.
    if let Some((start, size)) = crate::discovery::fde_bounds_for(ctx, address) {
        let between = ctx
            .syms_map
            .range(start..=address)
            .rfind(|(_, sym)| !sym.sym.starts_with('$'));
        if between.is_none_or(|(at, _)| *at == start) {
            return FunctionRange {
                name: match between {
                    Some((_, sym)) => sym.sym.clone(),
                    None => format!("sub_{start:08x}"),
                },
                start,
                size,
                thumb: between.is_some_and(|(_, sym)| sym.thumb),
            };
        }
    }

    // Unknown symbol: bounded scan for a terminator instead of a blind 256B.
    let size = scan_function_extent(ctx, address, false, 256);
    FunctionRange {
        name: format!("sub_{:08x}", address),
        start: address,
        size,
        thumb: false,
    }
}

/// Where the native backend starts reading: the start of the function that
/// `address` lies in, as it takes any address for the start of one. It reads
/// the mode from an odd ARM32 address, so that bit stays.
fn backend_entry(ctx: &ElfContext, address: u64, range: &FunctionRange) -> u64 {
    range.start | (address ^ ctx.code_address(address))
}

/// Best-effort bounded linear scan for a function terminator (ret / bx lr /
/// pop {pc}). Returns `fallback` bytes if no terminator is found or the
/// address is not resolvable. Keeps size-0 / unknown symbols from decoding
/// into the next function.
fn scan_function_extent(ctx: &ElfContext, address: u64, thumb: bool, fallback: u64) -> u64 {
    const MAX_SCAN: u64 = 4096;
    let start_off = match ctx.vaddr_to_offset(address) {
        Some(o) => o as usize,
        None => return fallback.min(MAX_SCAN),
    };
    if start_off >= ctx.raw.len() {
        return fallback.min(MAX_SCAN);
    }

    // Upper bound for the scan: the next symbol's start address. A size-0 or
    // unknown symbol frequently ends WITHOUT a conventional terminator (tail
    // call, thunk, fallthrough into a shared epilogue). Without this clamp the
    // scan would decode into the following function and either (a) report a
    // bogus size, or (b) stop at the NEIGHBOUR's `ret`, mis-attributing it here.
    // We still keep MAX_SCAN as a hard ceiling so a lone huge function can't
    // make this unbounded.
    let next_bound = ctx
        .next_symbol_start(address)
        .map(|n| n.saturating_sub(address))
        .filter(|d| *d > 0)
        .unwrap_or(u64::MAX);
    let cap = MAX_SCAN.min(next_bound);

    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let slice = &ctx.raw[start_off..];
    let limit = (cap as usize).min(slice.len());
    match disassemble(slice, address, limit as u64, e_machine, thumb) {
        Ok(code) => {
            // An early return is not the end while a branch leads past it.
            let mut reach = address;
            for ins in code.data {
                let op = ins.mnemonic.as_str();
                let jump = is_jump(op);
                if let Some(target) = jump.then(|| jump_target(&ins.op_str)).flatten() {
                    if target > address && target - address < cap {
                        reach = reach.max(target);
                    }
                }
                let leaves = is_return(op, &ins.op_str)
                    || matches!(op, "b" | "b.w" | "br" | "bx" | "jmp" | "ud2" | "udf");
                let end = ins.address + ins.bytes.len() as u64;
                if leaves && end > reach {
                    return (end - address).max(4).min(cap.max(4));
                }
            }
            fallback.min(cap)
        }
        Err(_) => fallback.min(cap),
    }
}

/// Decompile the function containing `address` to pseudo-C.
///
/// Every caller (JNI mode 1, MCP `linear`) reaches the native backend first,
/// the same way [`decompile_to_c_structured`] does, so a listing never changes
/// engine just because the caller asked for the non-structured style. The
/// in-house engine answers only when the backend cannot: an architecture it does
/// not take, a host without its shared object, or an address it refuses to
/// decode.
pub fn decompile_to_c(ctx: &ElfContext, address: u64) -> String {
    let range = find_function_range(ctx, address);
    let entry = backend_entry(ctx, address, &range);
    let text = match crate::ghidra::decompile(ctx, entry, &range.name) {
        Some(text) => text,
        None => decompile_to_c_in_house(ctx, address),
    };
    with_variables(ctx, range.start, text)
}

/// The listing with the user's names and types for its variables.
fn with_variables(ctx: &ElfContext, start: u64, text: String) -> String {
    match ctx.variables.get(&ctx.code_address(start)) {
        Some(vars) if failure(&text).is_none() => variables::apply(&text, vars),
        _ => text,
    }
}

/// The in-house engine on its own, with the native backend skipped.
///
/// It still ships as the fallback for an architecture the backend does not take
/// and for a host without its shared object, so its output has to be reachable
/// and testable on a machine that does have the backend: the self-compile gate
/// and the cast/comment assertions are contracts on this engine's listing, which
/// is written to compile, not on Ghidra's pseudocode.
pub fn decompile_to_c_in_house(ctx: &ElfContext, address: u64) -> String {
    unless_stopped(|| decompile_linear_in_house(ctx, address))
}

/// What stands in for a listing nobody waits for any more.
pub(crate) const STOPPED: &str = "timed out or cancelled";

/// Why a listing is only a message, when it is one.
pub(crate) fn failure(text: &str) -> Option<String> {
    let first = text.lines().next()?.trim();
    for prefix in ["/* Decompilation error: ", "/* Error: "] {
        if let Some(rest) = first.strip_prefix(prefix) {
            if let Some(message) = rest.strip_suffix(" */") {
                return Some(message.to_string());
            }
        }
    }
    first.strip_prefix("; Error: ").map(str::to_string)
}

/// Run one pass of the in-house engine under the current request. Its loops
/// stop at a cancel or the deadline and leave a partial text, which must never
/// pass for a listing.
fn unless_stopped(decompile: impl FnOnce() -> String) -> String {
    if !crate::request::stopped() {
        let text = decompile();
        if !crate::request::stopped() {
            return text;
        }
    }
    format!("/* Decompilation error: {STOPPED} */\n")
}

fn decompile_linear_in_house(ctx: &ElfContext, address: u64) -> String {
    let fn_range = find_function_range(ctx, address);
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let arch = ArchKind::from_e_machine(e_machine);
    let codegen = CodeGenerator::new(ctx, arch);

    // Data symbol: the address sits in .rodata / .data or another
    // non-executable section.
    if !ctx.is_executable_address(fn_range.start) {
        return codegen.generate_data_declaration(&fn_range.name, fn_range.start, fn_range.size);
    }

    // Shared multi-architecture analysis and decompilation pipeline.
    let pipeline = DecompilerPipeline::new(arch);
    match pipeline.analyze_function(
        ctx,
        fn_range.name,
        fn_range.start,
        fn_range.size,
        fn_range.thumb,
    ) {
        Ok(func) => {
            // Drop defined-but-unused `loc_` labels so the emitted C compiles
            // under -Werror=unused-label (self-compile gate).
            let body = codegen.generate_c_pseudocode(&func);
            self::structuring::emit::prune_unused_labels(body)
        }
        Err(err) => format!(
            "{}\n",
            codegen::c_comment(&format!("Decompilation error: {}", err))
        ),
    }
}

pub fn decompile_to_c_structured(ctx: &ElfContext, address: u64) -> String {
    // Prefer the native backend when it is present and configured; the
    // in-house engine stays as the fallback for other architectures and for
    // hosts without the shared object.
    let fn_range = find_function_range(ctx, address);
    let entry = backend_entry(ctx, address, &fn_range);
    let text = match crate::ghidra::decompile(ctx, entry, &fn_range.name) {
        Some(text) => text,
        None => decompile_to_c_structured_in_house(ctx, address),
    };
    with_variables(ctx, fn_range.start, text)
}

/// The in-house structurer alone, with the native backend skipped — the same
/// contract `decompile_to_c_in_house` carries for the linear listing.
pub fn decompile_to_c_structured_in_house(ctx: &ElfContext, address: u64) -> String {
    unless_stopped(|| self::structuring::decompile_to_c_structured(ctx, address))
}

pub fn generate_disassembly_text(ctx: &ElfContext, address: u64) -> String {
    let fn_range = find_function_range(ctx, address);
    let offset = match ctx.vaddr_to_offset(fn_range.start) {
        Some(off) => off as usize,
        None => {
            return format!(
                "; Error: failed to resolve address 0x{:08x} to file offset\n",
                address
            )
        }
    };

    if offset >= ctx.raw.len() {
        return "; Error: offset out of file bounds\n".to_string();
    }

    let code_slice = &ctx.raw[offset..];
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);

    let is_jni = ctx
        .syms_map
        .get(&fn_range.start)
        .map(|s| s.sym.starts_with("Java_") || s.sym == "JNI_OnLoad" || s.jni_method.is_some())
        .unwrap_or(false);

    let insns = match disassemble_with_resolver(
        code_slice,
        fn_range.start,
        fn_range.size,
        e_machine,
        fn_range.thumb,
        None,
        is_jni,
    ) {
        Ok(c) => c.data,
        Err(e) => return format!("; Disassembly error: {}\n", e),
    };

    let mut targets = HashSet::new();
    for ins in &insns {
        if is_jump(&ins.mnemonic) {
            if let Some(target) = jump_target(&ins.op_str) {
                targets.insert(target);
            }
        }
    }

    let mut out = String::new();
    out.push_str(&format!("; Function: {}\n", fn_range.name));
    out.push_str(&format!(
        "; Address:  0x{:08x} - 0x{:08x} ({})\n\n",
        fn_range.start,
        fn_range.start.saturating_add(fn_range.size),
        crate::plural(fn_range.size, "byte", "bytes")
    ));
    out.push_str(&format!("{}:\n", fn_range.name));

    for ins in &insns {
        if targets.contains(&ins.address) {
            out.push_str(&format!("\nloc_{:08x}:\n", ins.address));
        }

        let bytes_hex = ins
            .bytes
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ");

        let comment_str = ins
            .comment
            .as_deref()
            .map(|c| format!("    {}", c))
            .unwrap_or_default();

        out.push_str(&format!(
            "  0x{:08x}:  {:<12}  {:<8} {}{}\n",
            ins.address, bytes_hex, ins.mnemonic, ins.op_str, comment_str
        ));
    }

    out
}

/// The switches of a function, by the address of their jump. Without a jump
/// that needs a table there is nothing to look for.
pub(crate) fn function_switches(
    ctx: &ElfContext,
    range: &FunctionRange,
    insns: &[CodeInsItem],
) -> std::collections::BTreeMap<u64, structuring::jumptable::JumpTable> {
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(0);
    let arch = ArchKind::from_e_machine(e_machine);
    let candidate = |i: &CodeInsItem| {
        let to_pc = arch == ArchKind::Arm32 && analysis::writes_pc(&i.mnemonic, &i.op_str);
        !is_return(&i.mnemonic, &i.op_str)
            && (to_pc || (is_jump(&i.mnemonic) && jump_target(&i.op_str).is_none()))
    };
    if !insns.iter().any(candidate) {
        return Default::default();
    }
    DecompilerPipeline::new(arch).jump_tables(ctx, range.start, range.size, range.thumb)
}

pub fn generate_flowchart_text(ctx: &ElfContext, address: u64) -> String {
    let fn_range = find_function_range(ctx, address);
    let offset = match ctx.vaddr_to_offset(fn_range.start) {
        Some(off) => off as usize,
        None => {
            return format!(
                "Error: failed to resolve address 0x{:08x} to file offset\n",
                address
            )
        }
    };

    if offset >= ctx.raw.len() {
        return "Error: offset out of file bounds\n".to_string();
    }

    if !ctx.is_executable_address(fn_range.start) {
        let section = ctx
            .get_section_name_for_vaddr(fn_range.start)
            .unwrap_or_else(|| "data".to_string());
        return format!(
            "Control Flow Graph unavailable: '{}' is data, not code ({}).\n",
            fn_range.name, section
        );
    }

    let code_slice = &ctx.raw[offset..];
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);

    // The switches first: their tables may lie in the code, their cases are
    // blocks, and the jump gets its real outgoing edges.
    let insns = disassemble(
        code_slice,
        fn_range.start,
        fn_range.size,
        e_machine,
        fn_range.thumb,
    );
    let switch_edges = match &insns {
        Ok(c) => function_switches(ctx, &fn_range, &c.data),
        Err(_) => Default::default(),
    };
    let insns = if switch_edges.is_empty() {
        insns.map(|c| c.data)
    } else {
        let (start, size) = (fn_range.start, fn_range.size);
        analysis::decode_around_tables(ctx, start, size, fn_range.thumb, &switch_edges)
    };
    let insns = match insns {
        Ok(insns) => insns,
        Err(e) => {
            return format!(
                "{}\n",
                codegen::c_comment(&format!("Disassembly error: {}", e))
            )
        }
    };

    if insns.is_empty() {
        return format!("{}\n", codegen::c_comment("Error: no instructions found"));
    }

    // Partition instructions into basic blocks
    let mut block_starts = HashSet::new();
    block_starts.insert(insns[0].address);

    for (i, ins) in insns.iter().enumerate() {
        let is_ret = is_return(&ins.mnemonic, &ins.op_str);

        if is_jump(&ins.mnemonic) && !is_ret {
            if let Some(target) = jump_target(&ins.op_str) {
                block_starts.insert(target);
            }
            if i + 1 < insns.len() {
                block_starts.insert(insns[i + 1].address);
            }
        } else if is_ret && i + 1 < insns.len() {
            block_starts.insert(insns[i + 1].address);
        }
    }

    for (i, ins) in insns.iter().enumerate() {
        if let Some(table) = switch_edges.get(&ins.address) {
            block_starts.extend(table.targets());
            block_starts.extend(insns.get(i + 1).map(|next| next.address));
        }
    }

    let mut blocks = Vec::new();
    let mut current_block = Vec::new();

    for ins in &insns {
        if block_starts.contains(&ins.address) && !current_block.is_empty() {
            blocks.push(current_block);
            current_block = Vec::new();
        }
        current_block.push(ins);
    }
    if !current_block.is_empty() {
        blocks.push(current_block);
    }

    // Map block start address to block index for clean graph labels (Block 0, Block 1...)
    let mut block_map = HashMap::new();
    for (idx, block) in blocks.iter().enumerate() {
        if let Some(first) = block.first() {
            block_map.insert(first.address, idx);
        }
    }

    let mut out = String::new();
    out.push_str(&format!(
        "{}\n",
        codegen::c_comment(&format!("CONTROL FLOW GRAPH: {}", fn_range.name))
    ));
    out.push_str(&format!(
        "{}\n\n",
        codegen::c_comment(&format!(
            "{} · {} B · 0x{:08x} - 0x{:08x}",
            crate::plural(blocks.len() as u64, "block", "blocks"),
            fn_range.size,
            fn_range.start,
            fn_range.start.saturating_add(fn_range.size)
        ))
    ));

    for (idx, block) in blocks.iter().enumerate() {
        let b_start = block.first().unwrap().address;
        let b_end = block.last().unwrap().address;

        if b_start == b_end {
            out.push_str(&format!("Block {} (0x{:08x})\n\n", idx, b_start));
        } else {
            out.push_str(&format!(
                "Block {} (0x{:08x} - 0x{:08x})\n\n",
                idx, b_start, b_end
            ));
        }
        for ins in block {
            out.push_str(&format!(
                "  0x{:08x}:  {:<7} {}\n",
                ins.address, ins.mnemonic, ins.op_str
            ));
        }
        out.push('\n');

        let last_ins = block.last().unwrap();
        let op = &last_ins.mnemonic;
        let next_idx = idx + 1;

        let is_ret = is_return(op, &last_ins.op_str);
        let is_uncond_jump = !is_ret && matches!(op.as_str(), "b" | "b.w" | "br" | "bx" | "jmp");
        let is_cond_branch = !is_ret && !is_uncond_jump && is_jump(op);

        if is_ret {
            out.push_str("       ▼ [EXIT / RETURN]\n");
            if let Some(hint) = return_value_hint(block) {
                out.push_str(&format!("       ; returns {}\n", hint));
            }
            out.push('\n');
        } else if let Some(jt) = switch_edges.get(&last_ins.address) {
            out.push_str(&format!(
                "       ├─► [SWITCH] {} cases on {}\n",
                jt.cases.len(),
                jt.selector_reg
            ));
            for (val, target) in &jt.cases {
                let label = block_map
                    .get(target)
                    .map(|i| format!("Block {} (0x{:08x})", i, target))
                    .unwrap_or_else(|| format!("0x{:08x}", target));
                out.push_str(&format!("       │   case {} -> {}\n", val, label));
            }
            if let Some(target) = jt.default_target {
                let label = block_map
                    .get(&target)
                    .map(|i| format!("Block {} (0x{:08x})", i, target))
                    .unwrap_or_else(|| format!("0x{:08x}", target));
                out.push_str(&format!("       └─► [DEFAULT] -> {}\n", label));
            }
            out.push('\n');
        } else if is_uncond_jump {
            if let Some(target) = jump_target(&last_ins.op_str) {
                let target_label = block_map
                    .get(&target)
                    .map(|i| format!("Block {} (0x{:08x})", i, target))
                    .unwrap_or_else(|| format!("0x{:08x}", target));
                out.push_str(&format!(
                    "       │ (jump -> {})\n       ▼\n\n",
                    target_label
                ));
            } else {
                out.push_str("       │ (jump)\n       ▼\n\n");
            }
        } else if is_cond_branch {
            if let Some(target) = jump_target(&last_ins.op_str) {
                let target_label = block_map
                    .get(&target)
                    .map(|i| format!("Block {} (0x{:08x})", i, target))
                    .unwrap_or_else(|| format!("0x{:08x}", target));
                out.push_str(&format!("       ├─► [TRUE]  branch -> {}\n", target_label));
                if next_idx < blocks.len() {
                    out.push_str(&format!(
                        "       ▼   [FALSE] fallthrough to Block {}\n\n",
                        next_idx
                    ));
                } else {
                    out.push_str("       ▼   [FALSE] fallthrough\n\n");
                }
            } else {
                out.push_str("       ├─► [TRUE]  branch\n");
                if next_idx < blocks.len() {
                    out.push_str(&format!(
                        "       ▼   [FALSE] fallthrough to Block {}\n\n",
                        next_idx
                    ));
                } else {
                    out.push_str("       ▼   [FALSE] fallthrough\n\n");
                }
            }
        } else if next_idx < blocks.len() {
            out.push_str(&format!(
                "       │\n       ▼ (fallthrough to Block {})\n\n",
                next_idx
            ));
        } else {
            out.push_str("       │\n       ▼ (fallthrough)\n\n");
        }
    }

    out
}

/// What an exit block hands back, read from the last instruction that wrote the
/// return register (w0/x0, or r0 in 32-bit ARM). IDA prints the same hint beside
/// a `ret`; here it becomes `; returns 0 (false / NULL)` under `[EXIT / RETURN]`.
///
/// Returns `None` whenever the value cannot be named with certainty: a call
/// after the last write means w0 is the callee's return, and a computed value
/// (`add w0, w0, #1`, a load, `pop {pc}` after a restore) is not guessed.
fn return_value_hint(block: &[&CodeInsItem]) -> Option<String> {
    let (_, body) = block.split_last()?;
    // Four instructions is the window IDA uses to look back for the value; a
    // longer gap usually means the register was set in a path this block does
    // not show.
    for ins in body.iter().rev().take(4) {
        let mnemonic = ins.mnemonic.to_ascii_lowercase();
        if matches!(mnemonic.as_str(), "bl" | "blx" | "blr" | "call" | "callq") {
            return None;
        }
        let mut operands = ins.op_str.split(',').map(str::trim);
        let dest = operands.next().unwrap_or("").to_ascii_lowercase();
        if !matches!(dest.as_str(), "w0" | "x0" | "r0") {
            continue;
        }
        let src = operands.next().unwrap_or("").to_ascii_lowercase();

        match mnemonic.as_str() {
            "mov" | "movz" | "movs" => {
                if src == dest {
                    // `mov r0, r0` copies nothing this block produced.
                    return None;
                }
                if src == "wzr" || src == "xzr" {
                    return Some(RETURN_ZERO.to_string());
                }
                if let Some(value) = parse_immediate(&src) {
                    return Some(match value {
                        0 => RETURN_ZERO.to_string(),
                        1 => RETURN_ONE.to_string(),
                        other => other.to_string(),
                    });
                }
                if is_gpr(&src) {
                    return Some(format!("x{}", &src[1..]));
                }
                return None;
            }
            _ => return None,
        }
    }
    None
}

const RETURN_ZERO: &str = "0 (false / NULL)";
const RETURN_ONE: &str = "1 (true)";

fn is_gpr(op: &str) -> bool {
    let mut chars = op.chars();
    matches!(chars.next(), Some('w') | Some('x') | Some('r'))
        && chars.clone().count() > 0
        && chars.all(|c| c.is_ascii_digit())
}

/// A constant operand: `#0`, `#1`, `#0x2a`, `0`, `0x2a`.
fn parse_immediate(op: &str) -> Option<u64> {
    let text = op.trim().trim_start_matches('#');
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    text.parse::<u64>().ok()
}

#[cfg(test)]
mod return_hint_tests {
    use super::{return_value_hint, CodeInsItem};

    fn ins(mnemonic: &str, op_str: &str) -> CodeInsItem {
        CodeInsItem {
            address: 0x1000,
            bytes: Vec::new(),
            mnemonic: mnemonic.to_string(),
            op_str: op_str.to_string(),
            display_op_str: None,
            section: None,
            comment: None,
            target: None,
            json: None,
        }
    }

    fn hint(body: Vec<CodeInsItem>) -> Option<String> {
        let mut block: Vec<CodeInsItem> = body;
        block.push(ins("ret", ""));
        let refs: Vec<&CodeInsItem> = block.iter().collect();
        return_value_hint(&refs)
    }

    #[test]
    fn zero_constant_is_named_false_and_null() {
        assert_eq!(
            hint(vec![ins("mov", "w0, #0")]).as_deref(),
            Some("0 (false / NULL)")
        );
        assert_eq!(
            hint(vec![ins("mov", "w0, wzr")]).as_deref(),
            Some("0 (false / NULL)")
        );
        assert_eq!(
            hint(vec![ins("movz", "w0, #0")]).as_deref(),
            Some("0 (false / NULL)")
        );
    }

    #[test]
    fn one_constant_is_named_true() {
        assert_eq!(
            hint(vec![ins("mov", "w0, #1")]).as_deref(),
            Some("1 (true)")
        );
        assert_eq!(
            hint(vec![ins("mov", "w0, #0x1")]).as_deref(),
            Some("1 (true)")
        );
    }

    #[test]
    fn other_constants_print_their_value() {
        assert_eq!(hint(vec![ins("mov", "w0, #42")]).as_deref(), Some("42"));
    }

    #[test]
    fn register_copy_names_the_source() {
        assert_eq!(hint(vec![ins("mov", "x0, x19")]).as_deref(), Some("x19"));
        // A 32-bit copy is still the 64-bit register named by x.
        assert_eq!(hint(vec![ins("mov", "w0, w1")]).as_deref(), Some("x1"));
    }

    #[test]
    fn the_write_may_follow_other_instructions() {
        let body = vec![
            ins("stp", "x29, x30, [sp, #-16]!"),
            ins("mov", "w0, #1"),
            ins("ldp", "x29, x30, [sp], #16"),
        ];
        assert_eq!(hint(body).as_deref(), Some("1 (true)"));
    }

    #[test]
    fn a_call_after_the_write_makes_the_value_unknown() {
        let body = [ins("mov", "w0, #0"), ins("bl", "0x2000"), ins("ret", "")];
        let refs: Vec<&CodeInsItem> = body.iter().collect();
        assert_eq!(return_value_hint(&refs), None);
    }

    #[test]
    fn computed_values_are_not_guessed() {
        assert_eq!(hint(vec![ins("add", "w0, w0, #1")]), None);
        assert_eq!(hint(vec![ins("ldr", "w0, [x0]")]), None);
        assert_eq!(hint(vec![ins("mov", "r0, r0")]), None);
        assert_eq!(hint(vec![ins("ret", "")]), None);
    }

    #[test]
    fn a_write_further_back_than_the_lookback_is_ignored() {
        let body = vec![
            ins("mov", "w0, #0"),
            ins("nop", ""),
            ins("nop", ""),
            ins("nop", ""),
            ins("nop", ""),
        ];
        assert_eq!(hint(body), None);
    }
}

#[cfg(test)]
mod c_string_tests {
    use super::c_string_literal;

    #[test]
    fn escapes_backslash_so_universal_names_stay_literal() {
        // A rodata string containing the text `\u00` must not reach the C
        // compiler as an escape sequence.
        assert_eq!(
            c_string_literal("deadlock\\u00"),
            "\"deadlock\\\\u00\"".to_string()
        );
    }

    #[test]
    fn escapes_quotes_and_keeps_printable_text() {
        assert_eq!(c_string_literal("say \"hi\""), r#""say \"hi\"""#);
        assert_eq!(c_string_literal("/usr/lib/libc.so"), "\"/usr/lib/libc.so\"");
    }

    #[test]
    fn control_chars_become_fixed_width_octal() {
        assert_eq!(c_string_literal("a\tb\nc\u{1}"), "\"a\\tb\\nc\\001\"");
    }
}

#[cfg(test)]
mod arm32_pointer_tests {
    use super::find_function_range;
    use crate::elf_parser::ElfContext;

    #[test]
    fn thumb_pointer_resolves_to_the_aligned_function() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/arm32_sample.so"
        );
        let ctx = ElfContext::open(path).expect("open fixture");
        let bytes = std::fs::read(path).expect("read fixture");
        let obj = object::File::parse(&*bytes).expect("parse fixture");
        use object::{Object, ObjectSymbol};
        let raw = obj
            .dynamic_symbols()
            .find(|s| s.name() == Ok("thumb_entry"))
            .map(|s| s.address())
            .expect("thumb_entry export");
        assert_ne!(raw & 1, 0, "a Thumb export sets st_value bit 0");
        let range = find_function_range(&ctx, raw);
        assert_eq!(range.start, raw & !1);
        assert_eq!(range.name, "thumb_entry");
        assert!(range.thumb);
    }
}
