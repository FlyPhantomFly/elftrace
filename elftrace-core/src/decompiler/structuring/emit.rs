//! Structured C Pseudocode Emitter.

use super::StructuredNode;
use crate::decompiler::codegen::{self, collect_expr_regs, collect_stmt_regs, CodeGenerator};
use crate::decompiler::ir::{IrBlock, IrExpr, IrFunction, IrStmt, IrType};
use std::collections::{BTreeMap, HashMap, HashSet};

pub fn emit_structured_c(
    func: &IrFunction,
    nodes: &[StructuredNode],
    codegen: &CodeGenerator,
    helpers: &[super::regions::TailHelper],
) -> String {
    let mut out = String::new();

    // Header & signature
    let mut goto_count = 0;
    count_gotos(nodes, &mut goto_count);

    out.push_str(&format!(
        "{}\n",
        codegen::c_comment(&format!("Function: {}", func.name))
    ));
    out.push_str(&format!(
        "{}\n",
        codegen::c_comment(&format!(
            "Address:  0x{:08x} - 0x{:08x} ({})",
            func.start_address,
            func.start_address + func.size,
            crate::plural(func.size, "byte", "bytes")
        ))
    ));
    if goto_count > 0 {
        // NOTE: gotos here usually mean shared-exit join points (a common log/
        // assert/return tail reached from many sites), NOT an irreducible CFG.
        // The wording reflects that: this is a partially-collapsed structure
        // that preserves correctness by keeping gotos to genuine joins.
        out.push_str(&format!(
            "{}\n",
            codegen::c_comment(&format!(
                "Note: {} kept - shared exit/return tail not fully structured",
                crate::plural(goto_count as u64, "goto", "gotos")
            ))
        ));
    }
    out.push('\n');

    // Build parameter register map
    let mut param_reg_map: HashMap<String, String> = HashMap::new();
    let arg_regs = codegen.arch.argument_registers();
    for (idx, p) in func.inferred_params.iter().enumerate() {
        if idx < arg_regs.len() {
            let reg = arg_regs[idx];
            param_reg_map.insert(reg.to_lowercase(), p.name.clone());
            match codegen.arch {
                crate::decompiler::arch::ArchKind::AArch64 => {
                    if reg.starts_with('x') && !p.is_ptr && !p.is_fn_ptr {
                        param_reg_map.insert(format!("w{}", &reg[1..]), p.name.clone());
                    }
                }
                crate::decompiler::arch::ArchKind::X86_64 if !p.is_ptr && !p.is_fn_ptr => match reg
                {
                    "rdi" => {
                        param_reg_map.insert("edi".to_string(), p.name.clone());
                    }
                    "rsi" => {
                        param_reg_map.insert("esi".to_string(), p.name.clone());
                    }
                    "rdx" => {
                        param_reg_map.insert("edx".to_string(), p.name.clone());
                    }
                    "rcx" => {
                        param_reg_map.insert("ecx".to_string(), p.name.clone());
                    }
                    "r8" => {
                        param_reg_map.insert("r8d".to_string(), p.name.clone());
                    }
                    "r9" => {
                        param_reg_map.insert("r9d".to_string(), p.name.clone());
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }

    // Declare local variables
    // Extern declarations for every named function this decompiled function
    // calls. The emitted C only includes stdint.h/stddef.h, so without these
    // every external call is an implicit declaration (-Werror). Variadic
    // int64_t prototypes compile for any call shape; the libc-memory
    // denylist keeps gcc's built-in prototypes intact.
    let mut blocks = Vec::new();
    all_blocks(nodes, &mut blocks);
    for helper in helpers {
        all_blocks(&helper.body, &mut blocks);
    }
    out.push_str(&codegen::declare_calls(func, blocks));

    // 2a. Static helper functions for shared exit tails. Each helper holds the
    // tail body ONCE (the inliner kept it because duplicating it per site
    // would blow up output size); goto sites became `return tail_...(...)` or
    // a call followed by return. Emitted before the main body so no forward
    // declaration is needed.
    for h in helpers {
        let mut h_param_map: HashMap<String, String> = HashMap::new();
        for (name, _is_ptr) in &h.params {
            h_param_map.insert(name.clone(), name.clone());
        }
        let h_sig = if h.params.is_empty() {
            "void".to_string()
        } else {
            h.params
                .iter()
                .map(|(name, is_ptr)| {
                    if *is_ptr && !crate::decompiler::codegen::writes_register(func, name) {
                        format!("uint8_t* {}", name)
                    } else {
                        format!("int64_t {}", name)
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        out.push_str(&format!("static int64_t {}({}) {{\n", h.name, h_sig));
        for l in &h.locals {
            let ty = if super::regions::STACK_PTR_REGS.contains(&l.as_str())
                && !crate::decompiler::codegen::writes_register(func, l)
            {
                "uint8_t*"
            } else {
                "int64_t"
            };
            out.push_str(&format!("    {ty} {l} = 0;\n"));
        }
        // Same -Werror suppression the main body uses: a tail can write an
        // epilogue register it never reads (dead store kept for fidelity).
        for l in &h.locals {
            out.push_str(&format!("    (void){};\n", l));
        }
        emit_node_list(
            &h.body,
            1,
            &mut out,
            codegen,
            func,
            &h_param_map,
            &HashSet::new(),
            &mut HashSet::new(),
        );
        // A tail whose every path ends in a noreturn call (e.g. a bare
        // `__stack_chk_fail()`) has no explicit return; falling off the end of
        // a non-void helper trips -Wreturn-type, so give it a dead `return 0;`.
        if !super::regions::has_plain_return(&h.body) {
            out.push_str("    return 0;\n");
        }
        out.push_str("}\n");
    }
    if !helpers.is_empty() {
        out.push('\n');
    }

    let ret_c = func.ret_type.to_c_type();
    // JNI entrypoints (JNI_OnLoad, Java_*) reuse x0 freely across pointer and
    // integer values (JNIEnv*, then jint returns), so type params as int64_t —
    // same rule as the linear codegen path. Pointer-typed params in
    // general functions keep their pointer type.
    let is_jni = func.name.contains("JNI_OnLoad") || func.name.starts_with("Java_");
    let params_str = if is_jni {
        func.inferred_params
            .iter()
            .map(|p| format!("int64_t {}", p.name))
            .collect::<Vec<_>>()
            .join(", ")
    } else if func.inferred_params.is_empty() {
        "void".to_string()
    } else {
        func.inferred_params
            .iter()
            .map(|p| {
                if p.is_fn_ptr {
                    format!("int32_t (*{})(int32_t, int32_t)", p.name)
                } else if p.is_ptr {
                    format!("{}* {}", p.ty.to_c_type(), p.name)
                } else {
                    format!("{} {}", p.ty.to_c_type(), p.name)
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };

    out.push_str(&format!(
        "{} {}({}) {{\n",
        ret_c,
        codegen::c_name(&func.name),
        params_str
    ));

    // Declare local variables
    let mut assigned_regs: BTreeMap<String, IrType> = BTreeMap::new();
    collect_local_regs(nodes, &mut assigned_regs, &param_reg_map);
    // Registers passed as helper-call arguments must be declared in the
    // caller even if the rewrite moved their only assignment into a helper.
    collect_tail_call_arg_regs(nodes, &mut assigned_regs);

    let mut unused = String::new();
    let mut has_stack_mem = false;
    let mut stack_ptrs = Vec::new();
    for reg in assigned_regs.keys() {
        let r_lower = reg.to_lowercase();
        if matches!(
            r_lower.as_str(),
            "x29" | "sp" | "rbp" | "rsp" | "ebp" | "esp"
        ) {
            has_stack_mem = true;
            stack_ptrs.push(reg.clone());
        }
    }
    for r in &stack_ptrs {
        assigned_regs.remove(r);
        unused.push_str(&format!("    (void){r};\n"));
    }

    if has_stack_mem {
        out.push_str("    uint8_t __stack_mem[512] = {0};\n");
        for ptr in stack_ptrs {
            out.push_str(&crate::decompiler::codegen::declare_frame_register(
                func, &ptr,
            ));
        }
        out.push('\n');
    }

    if !assigned_regs.is_empty() {
        let mut by_type: HashMap<IrType, Vec<String>> = HashMap::new();
        for (reg, ty) in &assigned_regs {
            by_type.entry(*ty).or_default().push(reg.clone());
        }
        let mut types: Vec<_> = by_type.keys().copied().collect();
        types.sort_by_key(|t| (std::cmp::Reverse(t.size_bytes()), t.to_c_type()));

        for ty in types {
            let mut regs = by_type.remove(&ty).unwrap();
            regs.sort();
            let init = if ty == IrType::Float64 || ty == IrType::Float32 {
                " = 0.0"
            } else {
                " = 0"
            };
            let decl = regs.join(&format!("{}, ", init));
            out.push_str(&format!("    {} {}{};\n", ty.to_c_type(), decl, init));
        }
        out.push('\n');
    }

    // Silence unused parameter and variable warnings under -Werror
    for p in &func.inferred_params {
        out.push_str(&format!("    (void){};\n", p.name));
    }
    for reg in assigned_regs.keys() {
        out.push_str(&format!("    (void){};\n", reg));
    }
    out.push_str(&unused);
    out.push('\n');

    let mut jump_targets = HashSet::new();
    collect_all_jump_targets(nodes, &mut jump_targets);
    let mut emitted_labels = HashSet::new();

    // Emit structured body
    emit_node_list(
        nodes,
        1,
        &mut out,
        codegen,
        func,
        &param_reg_map,
        &jump_targets,
        &mut emitted_labels,
    );

    // Post-pass: drop any `loc_XXXXXXXX:` label that no emitted `goto loc_XXXXXXXX;`
    // references. The structurer can label a block whose only referrer was a
    // branch that got absorbed into an if/while (or eliminated as dead code),
    // leaving a defined-but-unused label. That trips -Werror=unused-label in the
    // self-compile gate. Removing an unreferenced label is semantically inert.
    out = prune_unused_labels(out);

    // Ensure function returns
    if super::place::falls(nodes) {
        emit_return(None, "    ", &mut out, codegen, func, &param_reg_map);
    }

    out.push_str("}\n");
    out
}

/// Four spaces a level, up to a depth nobody reads side by side any more:
/// without a limit the text grows with the square of the nesting.
fn indentation(level: usize) -> String {
    "    ".repeat(level.min(40))
}

#[allow(clippy::too_many_arguments)]
fn emit_node_list(
    nodes: &[StructuredNode],
    indent: usize,
    out: &mut String,
    codegen: &CodeGenerator,
    func: &IrFunction,
    param_map: &HashMap<String, String>,
    jump_targets: &HashSet<u64>,
    emitted_labels: &mut HashSet<u64>,
) {
    let ind_str = indentation(indent);
    for (at, n) in nodes.iter().enumerate() {
        if crate::request::stopped() {
            return;
        }
        match n {
            StructuredNode::Block(b) => {
                emit_block_stmts(
                    b,
                    indent,
                    out,
                    codegen,
                    func,
                    param_map,
                    jump_targets,
                    emitted_labels,
                );
            }
            StructuredNode::If {
                cond,
                then,
                otherwise,
            } => {
                let cond_str = codegen.format_expr(
                    cond,
                    param_map,
                    func.base_stack_offset,
                    func.inferred_params.len(),
                );
                if otherwise.is_empty() {
                    out.push_str(&format!("{}if ({}) {{\n", ind_str, cond_str));
                    emit_node_list(
                        then,
                        indent + 1,
                        out,
                        codegen,
                        func,
                        param_map,
                        jump_targets,
                        emitted_labels,
                    );
                    out.push_str(&format!("{}}}\n", ind_str));
                } else if then.is_empty() {
                    out.push_str(&format!("{}if (!({})) {{\n", ind_str, cond_str));
                    emit_node_list(
                        otherwise,
                        indent + 1,
                        out,
                        codegen,
                        func,
                        param_map,
                        jump_targets,
                        emitted_labels,
                    );
                    out.push_str(&format!("{}}}\n", ind_str));
                } else {
                    out.push_str(&format!("{}if ({}) {{\n", ind_str, cond_str));
                    emit_node_list(
                        then,
                        indent + 1,
                        out,
                        codegen,
                        func,
                        param_map,
                        jump_targets,
                        emitted_labels,
                    );
                    out.push_str(&format!("{}}} else {{\n", ind_str));
                    emit_node_list(
                        otherwise,
                        indent + 1,
                        out,
                        codegen,
                        func,
                        param_map,
                        jump_targets,
                        emitted_labels,
                    );
                    out.push_str(&format!("{}}}\n", ind_str));
                }
            }
            StructuredNode::While { cond, body } => {
                let cond_str = codegen.format_expr(
                    cond,
                    param_map,
                    func.base_stack_offset,
                    func.inferred_params.len(),
                );
                out.push_str(&format!("{}while ({}) {{\n", ind_str, cond_str));
                emit_node_list(
                    body,
                    indent + 1,
                    out,
                    codegen,
                    func,
                    param_map,
                    jump_targets,
                    emitted_labels,
                );
                out.push_str(&format!("{}}}\n", ind_str));
            }
            StructuredNode::DoWhile { cond, body } => {
                let cond_str = codegen.format_expr(
                    cond,
                    param_map,
                    func.base_stack_offset,
                    func.inferred_params.len(),
                );
                out.push_str(&format!("{}do {{\n", ind_str));
                emit_node_list(
                    body,
                    indent + 1,
                    out,
                    codegen,
                    func,
                    param_map,
                    jump_targets,
                    emitted_labels,
                );
                out.push_str(&format!("{}}} while ({});\n", ind_str, cond_str));
            }
            StructuredNode::Break => {
                out.push_str(&format!("{}break;\n", ind_str));
            }
            StructuredNode::Continue => {
                out.push_str(&format!("{}continue;\n", ind_str));
            }
            StructuredNode::Return(v) => {
                if let Some(val) = v {
                    let v_str = codegen.format_expr(
                        val,
                        param_map,
                        func.base_stack_offset,
                        func.inferred_params.len(),
                    );
                    out.push_str(&format!("{}return {};\n", ind_str, v_str));
                } else {
                    out.push_str(&format!("{}return;\n", ind_str));
                }
            }
            StructuredNode::Goto(tgt) => {
                out.push_str(&format!("{}goto loc_{:08x};\n", ind_str, tgt));
            }
            StructuredNode::Label(addr) => {
                if emitted_labels.insert(*addr) {
                    // A label needs a statement behind it.
                    let last = nodes[at + 1..]
                        .iter()
                        .all(|node| matches!(node, StructuredNode::Block(b) if b.stmts.is_empty()));
                    let empty = if last { " ;" } else { "" };
                    out.push_str(&format!("\nloc_{:08x}:{empty}\n", addr));
                }
            }
            StructuredNode::Switch {
                selector,
                cases,
                default,
            } => {
                let sel_str = codegen.format_expr(
                    selector,
                    param_map,
                    func.base_stack_offset,
                    func.inferred_params.len(),
                );
                out.push_str(&format!("{}switch ({}) {{\n", ind_str, sel_str));
                for (val, tgt) in cases {
                    out.push_str(&format!(
                        "{}    case {}: goto loc_{:08x};\n",
                        ind_str, val, tgt
                    ));
                }
                if let Some(d) = default {
                    out.push_str(&format!("{}    default: goto loc_{:08x};\n", ind_str, d));
                } else {
                    out.push_str(&format!("{}    default: break;\n", ind_str));
                }
                out.push_str(&format!("{}}}\n", ind_str));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_block_stmts(
    b: &IrBlock,
    indent: usize,
    out: &mut String,
    codegen: &CodeGenerator,
    func: &IrFunction,
    param_map: &HashMap<String, String>,
    jump_targets: &HashSet<u64>,
    emitted_labels: &mut HashSet<u64>,
) {
    if jump_targets.contains(&b.start_address) && emitted_labels.insert(b.start_address) {
        out.push_str(&format!("\nloc_{:08x}:\n", b.start_address));
    }
    let ind_str = indentation(indent);
    for stmt in &b.stmts {
        match stmt {
            IrStmt::Assign { .. }
            | IrStmt::Store { .. }
            | IrStmt::DivRem { .. }
            | IrStmt::Call { .. } => {
                out.push_str(&codegen.statement(stmt, func, param_map, &ind_str));
            }
            IrStmt::Return(v) => {
                emit_return(v.as_ref(), &ind_str, out, codegen, func, param_map);
                break;
            }
            IrStmt::Branch {
                cond: Some(c),
                target,
            } => {
                let c_str = codegen.format_expr(
                    c,
                    param_map,
                    func.base_stack_offset,
                    func.inferred_params.len(),
                );
                out.push_str(&format!(
                    "{}if ({}) goto loc_{:08x};\n",
                    ind_str, c_str, target
                ));
            }
            // Branches within the function are nodes of their own.
            IrStmt::Branch { cond: None, target } => {
                let note = codegen::c_comment(&format!(
                    "branch to unmapped address 0x{target:08x} (tail-call / external)"
                ));
                out.push_str(&format!("{ind_str}{note}\n"));
                emit_return(None, &ind_str, out, codegen, func, param_map);
                break;
            }
            IrStmt::Asm(text) => {
                out.push_str(&format!("{ind_str}{}\n", codegen::assembly(text)));
            }
            IrStmt::Trap => {
                out.push_str(&format!("{}__builtin_trap();\n", ind_str));
            }
            IrStmt::IndirectBranch { target } => {
                let text = codegen.format_expr(
                    target,
                    param_map,
                    func.base_stack_offset,
                    func.inferred_params.len(),
                );
                out.push_str(&codegen::leave_through(func, target, &text, &ind_str));
                break;
            }
            IrStmt::Comment(text) => {
                out.push_str(&format!("{ind_str}{}\n", codegen::c_comment(text)));
            }
        }
    }
}

fn emit_return(
    v: Option<&IrExpr>,
    ind_str: &str,
    out: &mut String,
    codegen: &CodeGenerator,
    func: &IrFunction,
    param_map: &HashMap<String, String>,
) {
    let returned = IrExpr::reg(&func.ret_reg, func.ret_type);
    if func.ret_type == IrType::Void {
        out.push_str(&format!("{ind_str}return;\n"));
        return;
    }
    let value = match v {
        Some(value) => value,
        None if func.ret_reg.is_empty() => &IrExpr::Const(0),
        None => &returned,
    };
    let text = codegen.format_expr(
        value,
        param_map,
        func.base_stack_offset,
        func.inferred_params.len(),
    );
    out.push_str(&format!("{ind_str}return {text};\n"));
}

fn count_gotos(nodes: &[StructuredNode], count: &mut usize) {
    for n in nodes {
        match n {
            StructuredNode::Goto(_) => *count += 1,
            StructuredNode::Block(b) => {
                for s in &b.stmts {
                    if let IrStmt::Branch { .. } = s {
                        *count += 1;
                    }
                }
            }
            StructuredNode::If {
                then, otherwise, ..
            } => {
                count_gotos(then, count);
                count_gotos(otherwise, count);
            }
            StructuredNode::While { body, .. } | StructuredNode::DoWhile { body, .. } => {
                count_gotos(body, count);
            }
            _ => {}
        }
    }
}

fn collect_local_regs(
    nodes: &[StructuredNode],
    assigned_regs: &mut BTreeMap<String, IrType>,
    param_map: &HashMap<String, String>,
) {
    for n in nodes {
        match n {
            StructuredNode::Block(b) => {
                for s in &b.stmts {
                    collect_stmt_regs(s, assigned_regs, param_map);
                }
            }
            StructuredNode::If {
                cond,
                then,
                otherwise,
            } => {
                collect_expr_regs(cond, assigned_regs, param_map);
                collect_local_regs(then, assigned_regs, param_map);
                collect_local_regs(otherwise, assigned_regs, param_map);
            }
            StructuredNode::While { cond, body } | StructuredNode::DoWhile { cond, body } => {
                collect_expr_regs(cond, assigned_regs, param_map);
                collect_local_regs(body, assigned_regs, param_map);
            }
            StructuredNode::Switch { selector, .. } => {
                collect_expr_regs(selector, assigned_regs, param_map);
            }
            _ => {}
        }
    }
}

fn collect_all_jump_targets(nodes: &[StructuredNode], targets: &mut HashSet<u64>) {
    for n in nodes {
        match n {
            StructuredNode::Goto(tgt) => {
                targets.insert(*tgt);
            }
            StructuredNode::Block(b) => {
                for s in &b.stmts {
                    if let IrStmt::Branch { target, .. } = s {
                        targets.insert(*target);
                    }
                }
            }
            StructuredNode::If {
                then, otherwise, ..
            } => {
                collect_all_jump_targets(then, targets);
                collect_all_jump_targets(otherwise, targets);
            }
            StructuredNode::While { body, .. } | StructuredNode::DoWhile { body, .. } => {
                collect_all_jump_targets(body, targets);
            }
            StructuredNode::Switch { cases, default, .. } => {
                for (_, tgt) in cases {
                    targets.insert(*tgt);
                }
                if let Some(d) = default {
                    targets.insert(*d);
                }
            }
            _ => {}
        }
    }
}

/// Remove `loc_XXXXXXXX:` label lines that are not referenced by any emitted
/// `goto loc_XXXXXXXX;` statement.
///
/// Labels are collected in a first pass (`collect_all_jump_targets`) from the
/// structured node tree, but the structurer can absorb or eliminate the branch
/// that referenced a label while the label site itself survives. An unreferenced
/// C label is semantically inert but trips `-Werror=unused-label`, so we prune it.
pub fn prune_unused_labels(body: String) -> String {
    // Collect every address that is the target of an emitted goto.
    let mut referenced: HashSet<u64> = HashSet::new();
    let needle = "goto loc_";
    let mut search_from = 0usize;
    while let Some(rel) = body[search_from..].find(needle) {
        let start = search_from + rel + needle.len();
        // Parse the 8+ hex digits that follow, up to a non-hex char.
        let rest = &body[start..];
        let hex_end = rest
            .find(|c: char| !c.is_ascii_hexdigit())
            .unwrap_or(rest.len());
        if hex_end > 0 {
            if let Ok(addr) = u64::from_str_radix(&rest[..hex_end], 16) {
                referenced.insert(addr);
            }
        }
        search_from = start;
    }

    // Rebuild the body, dropping unreferenced label lines.
    let mut result = String::with_capacity(body.len());
    for line in body.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if let Some(hexpart) = trimmed.strip_prefix("loc_") {
            // A label line looks like `loc_XXXXXXXX:` (possibly leading whitespace).
            if let Some(colon_idx) = hexpart.find(':') {
                let addr_str = &hexpart[..colon_idx];
                if !addr_str.is_empty() && addr_str.chars().all(|c| c.is_ascii_hexdigit()) {
                    if let Ok(addr) = u64::from_str_radix(addr_str, 16) {
                        if !referenced.contains(&addr) {
                            // Drop this label line entirely.
                            continue;
                        }
                    }
                }
            }
        }
        result.push_str(line);
    }
    result
}

/// Every block in the node tree, in order.
fn all_blocks<'a>(nodes: &'a [StructuredNode], out: &mut Vec<&'a IrBlock>) {
    for node in nodes {
        match node {
            StructuredNode::Block(block) => out.push(block),
            StructuredNode::If {
                then, otherwise, ..
            } => {
                all_blocks(then, out);
                all_blocks(otherwise, out);
            }
            StructuredNode::While { body, .. } | StructuredNode::DoWhile { body, .. } => {
                all_blocks(body, out);
            }
            _ => {}
        }
    }
}

/// Registers passed as arguments to tail-helper calls (`return
/// tail_XXXXXXXX(x19, ...)`): they must be declared in the caller even though
/// the assignments that produced them may have moved into the helper body.
fn collect_tail_call_arg_regs(
    nodes: &[StructuredNode],
    assigned_regs: &mut BTreeMap<String, IrType>,
) {
    fn expr_args(e: &IrExpr, out: &mut Vec<String>) {
        match e {
            IrExpr::Call {
                name: Some(n),
                args,
                ..
            } if n.starts_with("tail_") => {
                for a in args {
                    if let IrExpr::Reg(r, _) = a {
                        out.push(r.to_lowercase());
                    }
                }
            }
            IrExpr::Unary(_, inner, _) => expr_args(inner, out),
            IrExpr::Binary(_, l, r, _) => {
                expr_args(l, out);
                expr_args(r, out);
            }
            IrExpr::Ternary {
                cond,
                true_val,
                false_val,
                ..
            } => {
                expr_args(cond, out);
                expr_args(true_val, out);
                expr_args(false_val, out);
            }
            _ => {}
        }
    }
    fn walk(n: &StructuredNode, assigned_regs: &mut BTreeMap<String, IrType>) {
        match n {
            StructuredNode::Block(b) => {
                for s in &b.stmts {
                    let mut names: Vec<String> = Vec::new();
                    match s {
                        IrStmt::Return(Some(e)) => expr_args(e, &mut names),
                        IrStmt::Call { target, args, .. } => {
                            let mut push_call = |c: &IrExpr| {
                                if let IrExpr::Call {
                                    name: Some(cn),
                                    args: cargs,
                                    ..
                                } = c
                                {
                                    if cn.starts_with("tail_") {
                                        for ca in cargs {
                                            if let IrExpr::Reg(r, _) = ca {
                                                names.push(r.to_lowercase());
                                            }
                                        }
                                    }
                                }
                            };
                            push_call(target);
                            for a in args {
                                push_call(a);
                            }
                        }
                        _ => {}
                    }
                    for r in names {
                        if r != "sp" && !assigned_regs.contains_key(&r) {
                            assigned_regs.insert(r, IrType::Int64);
                        }
                    }
                }
            }
            StructuredNode::If {
                then, otherwise, ..
            } => {
                for n in then.iter().chain(otherwise.iter()) {
                    walk(n, assigned_regs);
                }
            }
            StructuredNode::While { body, .. } | StructuredNode::DoWhile { body, .. } => {
                for n in body.iter() {
                    walk(n, assigned_regs);
                }
            }
            _ => {}
        }
    }
    for n in nodes {
        walk(n, assigned_regs);
    }
}
