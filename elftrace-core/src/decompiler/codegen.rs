//! Structured C/C++ Pseudocode Generator from Intermediate Representation (IR).

use super::arch::ArchKind;
use super::ir::{BinaryOp, IrExpr, IrFunction, IrStmt, IrType, UnaryOp};
use crate::elf_parser::ElfContext;
use std::cell::{Cell, OnceCell};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Compute reachable block indices via BFS from block 0, following:
///   - IrStmt::Branch { cond: Some, target }   → BOTH target and fallthrough
///   - IrStmt::Branch { cond: None, target }   → ONLY target
///   - IrStmt::Return | IrStmt::Trap           → no successors
///   - IrStmt::IndirectBranch                  → no successors
///   - fallthrough (last stmt is not a terminator) → next block index
fn reachable_blocks(func: &IrFunction) -> std::collections::HashSet<usize> {
    use std::collections::{HashSet, VecDeque};

    // map address → block index (start_address)
    let mut addr_to_idx: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for (i, b) in func.blocks.iter().enumerate() {
        addr_to_idx.insert(b.start_address, i);
    }

    let mut reachable = HashSet::new();
    let mut queue = VecDeque::new();
    if !func.blocks.is_empty() {
        queue.push_back(0usize);
        reachable.insert(0);
    }

    while let Some(idx) = queue.pop_front() {
        let block = &func.blocks[idx];
        let mut succs: Vec<usize> = Vec::new();

        // Find terminator
        let mut has_terminator = false;
        for stmt in &block.stmts {
            match stmt {
                IrStmt::Branch { cond, target } => {
                    if let Some(&t) = addr_to_idx.get(target) {
                        succs.push(t);
                    }
                    if cond.is_some() {
                        // Fallthrough to next block
                        if idx + 1 < func.blocks.len() {
                            succs.push(idx + 1);
                        }
                    }
                    has_terminator = true;
                    break;
                }
                IrStmt::Return(_) | IrStmt::Trap => {
                    // Genuine terminators — no successors
                    has_terminator = true;
                    break;
                }
                IrStmt::IndirectBranch { .. }
                    if func.jump_tables.contains_key(&block.start_address) =>
                {
                    let targets = func.jump_tables[&block.start_address].targets();
                    succs.extend(targets.iter().filter_map(|t| addr_to_idx.get(t)));
                    has_terminator = true;
                    break;
                }
                IrStmt::IndirectBranch { .. } => {
                    // Indirect branches (jump tables, computed gotos, vtable dispatch) have
                    // successors that are not statically enumerable from the IR alone — the
                    // targets live in a data table referenced by the block's prior instructions.
                    //
                    // Conservative rule: every subsequent block is potentially reachable. This
                    // over-preserves (dead blocks after a switch will still be emitted), but it
                    // NEVER drops a live case body.
                    for i in (idx + 1)..func.blocks.len() {
                        succs.push(i);
                    }
                    has_terminator = true;
                    break;
                }
                _ => {}
            }
        }

        if !has_terminator && idx + 1 < func.blocks.len() {
            succs.push(idx + 1);
        }

        for s in succs {
            if reachable.insert(s) {
                queue.push_back(s);
            }
        }
    }

    reachable
}

/// Ghidra-style block comment: `/* text */`. A nested `*/` inside `text` is
/// defused so the generated C stays compilable.
pub(crate) fn c_comment(text: &str) -> String {
    format!("/* {} */", text.replace("*/", "* /"))
}

pub struct CodeGenerator<'a> {
    pub ctx: &'a ElfContext,
    pub arch: ArchKind,
    /// Which JNI interface this function receives as its first argument, so a
    /// vtable-slot load can be named (`JavaVM->GetEnv`, `JNI: FindClass`, …).
    jni_ctx: Cell<JniCtx>,
    /// `.rodata` (start, end) ranges, parsed once per generator.
    rodata: OnceCell<Vec<(u64, u64)>>,
}

/// JNI interface behind the first argument of the function being emitted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum JniCtx {
    None,
    Env,
    Vm,
}

impl<'a> CodeGenerator<'a> {
    pub fn new(ctx: &'a ElfContext, arch: ArchKind) -> Self {
        Self {
            ctx,
            arch,
            jni_ctx: Cell::new(JniCtx::None),
            rodata: OnceCell::new(),
        }
    }

    /// `.rodata` (start, end) ranges of this file, parsed once per generator.
    fn rodata_ranges(&self) -> &[(u64, u64)] {
        self.rodata.get_or_init(|| {
            use object::{Object, ObjectSection};
            let Ok(file) = object::File::parse(&*self.ctx.raw) else {
                return Vec::new();
            };
            file.sections()
                .filter(|s| s.name() == Ok(".rodata"))
                .filter_map(|s| Some((s.address(), s.address().checked_add(s.size())?)))
                .collect()
        })
    }

    /// The text of the printable, NUL-terminated `.rodata` string at `vaddr`
    /// (at least two characters), without quotes.
    fn string_at(&self, vaddr: u64) -> Option<String> {
        if !self
            .rodata_ranges()
            .iter()
            .any(|&(start, end)| vaddr >= start && vaddr < end)
        {
            return None;
        }
        let off = self.ctx.vaddr_to_offset(vaddr)? as usize;
        let bytes = self.ctx.raw.get(off..)?;
        let end = bytes.iter().take(256).position(|&b| b == 0)?;
        if end < 2 {
            return None;
        }
        let text = &bytes[..end];
        if !text
            .iter()
            .all(|&b| b == b'\n' || b == b'\t' || (0x20..=0x7e).contains(&b))
        {
            return None;
        }
        std::str::from_utf8(text).ok().map(str::to_string)
    }

    /// Rewrites `dst = <address of a .rodata string>` into `dst = "…"`, so the
    /// existing literal handling (and its integer casts) applies.
    fn literalize_string_assignments(&self, func: &mut IrFunction) {
        for block in &mut func.blocks {
            for stmt in &mut block.stmts {
                if let IrStmt::Assign { src, .. } = stmt {
                    if let IrExpr::Const(vaddr) = src {
                        if let Some(text) = self.string_at(*vaddr) {
                            *src = IrExpr::StringLit(crate::decompiler::c_string_literal(&text));
                        }
                    }
                }
            }
        }
    }

    pub fn generate_c_pseudocode(&self, func: &IrFunction) -> String {
        let mut out = String::new();

        self.jni_ctx.set(
            if matches!(func.name.as_str(), "JNI_OnLoad" | "JNI_OnUnload") {
                JniCtx::Vm
            } else if func.name.starts_with("Java_") {
                JniCtx::Env
            } else {
                JniCtx::None
            },
        );

        // JNI entry points have a fixed signature in `jni.h`; name their two
        // ABI arguments `vm` / `reserved` so the body reads that way too.
        let mut func = func.clone();
        // Blocks that are not printed, such as constants behind the last return,
        // need no declarations either.
        let printed = reachable_blocks(&func);
        for (at, block) in func.blocks.iter_mut().enumerate() {
            if !printed.contains(&at) {
                block.stmts.clear();
            }
        }
        if matches!(func.name.as_str(), "JNI_OnLoad" | "JNI_OnUnload") {
            for (i, p) in func.inferred_params.iter_mut().enumerate() {
                if let Some(name) = ["vm_", "reserved_"].get(i) {
                    p.name = (*name).to_string();
                    p.is_ptr = true;
                }
            }
            if func.name == "JNI_OnUnload" {
                func.ret_type = IrType::Void;
            }
        }
        self.literalize_string_assignments(&mut func);

        // Ghidra-style function header comment.
        out.push_str(&format!(
            "{}\n",
            c_comment(&format!("Function: {}", func.name))
        ));
        out.push_str(&format!(
            "{}\n\n",
            c_comment(&format!(
                "Address:  0x{:08x} - 0x{:08x} ({})",
                func.start_address,
                func.start_address + func.size,
                crate::plural(func.size, "byte", "bytes")
            ))
        ));

        // Build parameter mapping from incoming ABI registers to parameter names.
        // for ARM64: w0 -> a0, x0 -> a0, w1 -> a1, x1 -> a1
        // e.g. for x86_64: edi -> a0, rdi -> a0, esi -> a1, rsi -> a1, edx -> a2, rdx -> a2
        // e.g. for ARM32: r0 -> a0, r1 -> a1, r2 -> a2
        let mut param_reg_map: HashMap<String, String> = HashMap::new();
        let arg_regs = self.arch.argument_registers();
        for (idx, p) in func.inferred_params.iter().enumerate() {
            if idx < arg_regs.len() {
                let reg = arg_regs[idx];
                param_reg_map.insert(reg.to_lowercase(), p.name.clone());
                // Sub-register (w0/eax/…) → param name aliasing is INTENTIONALLY
                // not added here. Sub-register reads and writes are handled via
                // sub_register_info() in format_expr and the Assign arm, which
                // emit a (uint32_t) truncation cast against the parent's name.
                // Adding an alias here would shadow that path and produce
                // integer-width-inaccurate output.
            }
        }

        // Propagate aliases where a register is saved from an incoming argument register.
        // A register only aliases a parameter when it is written EXACTLY ONCE in the
        // whole function and that write copies a parameter register. Callee-saved
        // registers are spilled and reused (e.g. `mov x21, x1` in one arm, `mov x21,
        // #imm` in another); aliasing them globally rewrites every use, so a compare
        // of the parameter with a reused register renders as `a1 == a1`.
        let norm_reg = |r: &str| self.arch.normalize_sub_register(&r.to_lowercase());
        let mut write_counts: HashMap<String, usize> = HashMap::new();
        let mut copies: HashMap<String, String> = HashMap::new();
        for block in &func.blocks {
            for stmt in &block.stmts {
                if let IrStmt::Assign {
                    dst: IrExpr::Reg(d, _),
                    src,
                } = stmt
                {
                    let d_norm = norm_reg(d);
                    *write_counts.entry(d_norm.clone()).or_insert(0) += 1;
                    if let IrExpr::Reg(s, _) = src {
                        copies.insert(d_norm, s.to_lowercase());
                    }
                }
            }
        }

        let mut reg_aliases: HashMap<String, String> = HashMap::new();
        for (d_norm, src_reg) in &copies {
            if write_counts.get(d_norm).copied().unwrap_or(0) != 1 {
                continue;
            }
            if matches!(d_norm.as_str(), "rax" | "eax" | "x0" | "w0" | "r0") {
                continue;
            }
            // Only track aliases for CALLEE-SAVED registers (AArch64 x19-x30,
            // x86-64 rbx/rbp/r12-r15, ARM32 r4-r11/lr). Caller-saved registers
            // (x0-x18 for AArch64, rax/rcx/rdx/rsi/rdi/r8-r11 for x86-64) are
            // reused across calls; aliasing them to a parameter name produces
            // WRONG output at call sites because the parameter's backing
            // register may be reassigned before the alias is consumed.
            //
            // Example that motivates this: `x3 = x0` (alias x3 -> a0) followed
            // by `x0 = malloc(...)` followed by `bl pthread_create(x0,...,x3)`.
            // Without the fix, arg 4 renders as `a0` (malloc's value), not
            // x3's actual value (the ORIGINAL a0 param).
            if !self.arch.is_callee_saved(d_norm) {
                continue;
            }
            if let Some(p) = param_reg_map
                .get(src_reg.as_str())
                .or_else(|| param_reg_map.get(&norm_reg(src_reg)))
            {
                reg_aliases.insert(d_norm.clone(), p.clone());
            }
        }
        param_reg_map.extend(reg_aliases);

        // Signature.
        let is_jni = func.name.contains("JNI_OnLoad") || func.name.starts_with("Java_");

        // `JNI_OnLoad`/`JNI_OnUnload` are declared exactly as `jni.h` declares
        // them, whatever the inferred return/parameter types say.
        let known_signature = match func.name.as_str() {
            "JNI_OnLoad" => Some(("jint", "JavaVM *vm, void *reserved")),
            "JNI_OnUnload" => Some(("void", "JavaVM *vm, void *reserved")),
            _ => None,
        };
        let ret_c = known_signature
            .map(|(r, _)| r.to_string())
            .unwrap_or_else(|| func.ret_type.to_c_type().to_string());

        let params_str = if let Some((_, params)) = known_signature {
            params.to_string()
        } else if is_jni {
            func.inferred_params
                .iter()
                .map(|p| format!("int64_t {}", p.name))
                .collect::<Vec<_>>()
                .join(", ")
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

        let params_decl = if params_str.is_empty() {
            "void".to_string()
        } else {
            params_str
        };

        // The fixed JNI signature needs `jint` and `JavaVM`, which `jni.h`
        // provides on device; declare them here so the output stays
        // self-contained.
        if known_signature.is_some() {
            out.push_str("typedef int32_t jint;\ntypedef struct JavaVM JavaVM;\n\n");
        }
        out.push_str(&declare_calls(&func, &func.blocks));
        out.push_str(&format!(
            "{} {}({}) {{\n",
            ret_c,
            c_name(&func.name),
            params_decl
        ));
        if known_signature.is_some() {
            out.push_str(
                "    int64_t vm_ = (int64_t)(uintptr_t)vm;\n    \
                 int64_t reserved_ = (int64_t)(uintptr_t)reserved;\n    \
                 (void)vm_;\n    (void)reserved_;\n\n",
            );
            // More argument registers can be inferred than `jni.h` passes; the
            // body still names them, so they become ordinary locals.
            for p in func.inferred_params.iter().skip(2) {
                out.push_str(&format!("    int64_t {} = 0;\n", p.name));
            }
        }

        // Local variable declarations grouped by type (all referenced registers
        // except parameters).
        let mut assigned_regs: BTreeMap<String, IrType> = BTreeMap::new();
        for block in &func.blocks {
            for stmt in &block.stmts {
                collect_stmt_regs(stmt, &mut assigned_regs, &param_reg_map);
            }
        }

        let mut all_regs: Vec<String> = assigned_regs.keys().cloned().collect();
        all_regs.sort();
        let mut has_stack_mem = false;
        let mut stack_ptrs = Vec::new();
        for reg in assigned_regs.keys() {
            let r_lower = reg.to_lowercase();
            if is_frame_register(&r_lower) {
                has_stack_mem = true;
                stack_ptrs.push(reg.clone());
            }
        }
        for r in &stack_ptrs {
            assigned_regs.remove(r);
        }

        if has_stack_mem {
            out.push_str(&declare_stack_memory(&func));
            for ptr in stack_ptrs {
                out.push_str(&declare_frame_register(&func, &ptr));
            }
            out.push('\n');
        }

        if !assigned_regs.is_empty() {
            let mut by_type: HashMap<IrType, Vec<String>> = HashMap::new();
            for (reg, ty) in assigned_regs {
                by_type.entry(ty).or_default().push(reg);
            }
            let mut types: Vec<_> = by_type.keys().copied().collect();
            types.sort_by_key(|t| (std::cmp::Reverse(t.size_bytes()), t.to_c_type()));

            for ty in types {
                let mut regs = by_type.remove(&ty).unwrap();
                regs.sort();
                let init = if matches!(ty, IrType::Float32 | IrType::Float64) {
                    " = 0.0"
                } else {
                    " = 0"
                };
                let decl = regs
                    .iter()
                    .map(|r| format!("{}{}", r, init))
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!("    {} {};\n", ty.to_c_type(), decl));
            }
            out.push('\n');
        }

        // Silence unused parameter and variable warnings under -Werror
        for p in &func.inferred_params {
            out.push_str(&format!("    (void){};\n", p.name));
        }
        for r in &all_regs {
            out.push_str(&format!("    (void){};\n", r));
        }
        out.push('\n');

        // Statements by basic block (only emit labels for blocks that are
        // actually branch targets).
        let mut jump_targets = HashSet::new();
        for block in &func.blocks {
            let table = func.jump_tables.get(&block.start_address);
            jump_targets.extend(table.into_iter().flat_map(|t| t.targets()));
            for stmt in &block.stmts {
                if let IrStmt::Branch { target, .. } = stmt {
                    jump_targets.insert(*target);
                }
            }
        }

        // Addresses that will actually have a `loc_` label emitted. This MUST mirror
        // the label-emission condition in the loop below. A `goto loc_<addr>` is
        // only valid if <addr> is in this set; otherwise it references an undefined
        // label (the self-compile gate's `finalize0` failure: a tail-call to a PLT
        // stub not present as a reachable block).
        let mut emitted_label_addrs: HashSet<u64> = HashSet::new();
        for (b_idx, block) in func.blocks.iter().enumerate() {
            if b_idx > 0 && printed.contains(&b_idx) && jump_targets.contains(&block.start_address)
            {
                emitted_label_addrs.insert(block.start_address);
            }
        }

        for (b_idx, block) in func.blocks.iter().enumerate() {
            if crate::request::stopped() {
                break;
            }
            if !printed.contains(&b_idx) {
                continue;
            }
            if b_idx > 0 && jump_targets.contains(&block.start_address) {
                out.push_str(&format!("\nloc_{:08x}:\n", block.start_address));
            }

            for stmt in &block.stmts {
                match stmt {
                    IrStmt::Assign { .. }
                    | IrStmt::Store { .. }
                    | IrStmt::DivRem { .. }
                    | IrStmt::Call { .. } => {
                        out.push_str(&self.statement(stmt, &func, &param_reg_map, "    "));
                    }
                    IrStmt::Branch { cond, target } => {
                        if emitted_label_addrs.contains(target) {
                            if let Some(c) = cond {
                                out.push_str(&format!(
                                    "    if ({}) goto loc_{:08x};\n",
                                    self.format_expr(
                                        c,
                                        &param_reg_map,
                                        func.base_stack_offset,
                                        func.inferred_params.len()
                                    ),
                                    target
                                ));
                            } else {
                                out.push_str(&format!("    goto loc_{:08x};\n", target));
                            }
                        } else {
                            // Branch target has no emitted label (external / PLT tail-call /
                            // unreachable block). Emit a comment so the C compiles; a
                            // `goto loc_<missing>` would be an undefined-label error.
                            out.push_str(&format!(
                                "    {}\n",
                                c_comment(&format!(
                                    "branch to unmapped address 0x{:08x} (tail-call / external)",
                                    target
                                ))
                            ));
                        }
                    }
                    IrStmt::IndirectBranch { .. }
                        if func.jump_tables.contains_key(&block.start_address) =>
                    {
                        let table = &func.jump_tables[&block.start_address];
                        let selector = self.selector(&table.selector, &func, &param_reg_map);
                        out.push_str(&switch(
                            &selector,
                            &table.cases,
                            table.default_target,
                            "    ",
                        ));
                        break;
                    }
                    IrStmt::IndirectBranch { target } => {
                        let target_text = self.format_expr(
                            target,
                            &param_reg_map,
                            func.base_stack_offset,
                            func.inferred_params.len(),
                        );
                        out.push_str(&leave_through(&func, target, &target_text, "    "));
                        break;
                    }
                    IrStmt::Return(val) => {
                        if func.ret_type == IrType::Void {
                            out.push_str("    return;\n");
                        } else if let Some(v) = val {
                            out.push_str(&format!(
                                "    return {};\n",
                                self.format_expr(
                                    v,
                                    &param_reg_map,
                                    func.base_stack_offset,
                                    func.inferred_params.len()
                                )
                            ));
                        } else if func.ret_type != IrType::Void {
                            // Route through format_expr so sub-registers (w0) are
                            // emitted as `(uint32_t)parent` rather than the raw,
                            // undeclared sub-register name.
                            let ret_expr = IrExpr::reg(&func.ret_reg, func.ret_type);
                            let mapped_ret = self.format_expr(
                                &ret_expr,
                                &param_reg_map,
                                func.base_stack_offset,
                                func.inferred_params.len(),
                            );
                            out.push_str(&format!("    return {};\n", mapped_ret));
                        } else {
                            out.push_str("    return;\n");
                        }
                    }
                    IrStmt::Trap => {
                        out.push_str("    __builtin_trap();\n\n");
                        break;
                    }
                    IrStmt::Asm(s) => out.push_str(&format!("    {}\n", assembly(s))),
                    IrStmt::Comment(s) => {
                        out.push_str(&format!("    {}\n", c_comment(s)));
                    }
                }
            }
        }

        // Clean deduplicated return statement at exit.
        // Route the return value through format_expr so sub-registers
        // (e.g. `w0` return type) are emitted as `(uint32_t)x0` / `(uint32_t)a0`
        // rather than the raw, undeclared sub-register name.
        let last_line = out.lines().last().unwrap_or("").trim();
        if !last_line.starts_with("return") {
            if func.ret_type != IrType::Void {
                let ret_expr = IrExpr::reg(&func.ret_reg, func.ret_type);
                let mapped_ret = self.format_expr(
                    &ret_expr,
                    &param_reg_map,
                    func.base_stack_offset,
                    func.inferred_params.len(),
                );
                out.push_str(&format!("    return {};\n", mapped_ret));
            } else {
                out.push_str("    return;\n");
            }
        }

        out.push_str("}\n");
        out
    }

    /// One statement that does not transfer control, as a line or more.
    pub(crate) fn statement(
        &self,
        stmt: &IrStmt,
        func: &IrFunction,
        param_reg_map: &HashMap<String, String>,
        indent: &str,
    ) -> String {
        let is_jni = func.name.contains("JNI_OnLoad") || func.name.starts_with("Java_");
        let mut out = String::new();
        match stmt {
            IrStmt::Assign { dst, src } => {
                // Special-case: writes to a sub-register (w0, eax, …) update
                // the wider parent register with zero-extension semantics
                // (matches ARM64 w-writes and x86-64 32-bit writes).
                if let IrExpr::Reg(dst_r, _) = dst {
                    let dst_lower = dst_r.to_lowercase();
                    if let Some((parent, _)) = sub_register_info(&dst_lower) {
                        let parent_name = param_reg_map.get(&parent).cloned().unwrap_or(parent);
                        let src_str = self.format_expr(
                            src,
                            param_reg_map,
                            func.base_stack_offset,
                            func.inferred_params.len(),
                        );
                        out.push_str(&format!(
                            "{indent}{};\n",
                            sub_register_write(&dst_lower, &parent_name, &src_str)
                        ));
                        return out;
                    }
                }

                let dst_str = self.format_expr(
                    dst,
                    param_reg_map,
                    func.base_stack_offset,
                    func.inferred_params.len(),
                );
                let mut src_str = self.format_expr(
                    src,
                    param_reg_map,
                    func.base_stack_offset,
                    func.inferred_params.len(),
                );
                if dst_str != src_str {
                    if !is_jni {
                        if let Some(p) = func
                            .inferred_params
                            .iter()
                            .find(|p| p.name == dst_str && p.is_ptr)
                        {
                            src_str = format!("({}*){}", p.ty.to_c_type(), src_str);
                        }
                    }
                    // Frame and stack pointers are `uint8_t*` in the
                    // emitted C unless the function writes them, so the
                    // destination is always an integer here. A floating-point
                    // expression that happens to read the frame (a stack
                    // double or float) must keep its type: casting it through
                    // int64 truncates every fraction.
                    let dst_is_float =
                        matches!(dst, IrExpr::Reg(_, IrType::Float32 | IrType::Float64));
                    let src_mentions_frame = src_str.contains("sp")
                        || src_str.contains("x29")
                        || src_str.contains("esp")
                        || src_str.contains("ebp")
                        || src_str.contains("rsp")
                        || src_str.contains("rbp");
                    if src_mentions_frame
                        && !dst_str.contains('*')
                        && !dst_is_float
                        && !expr_is_float(src)
                    {
                        src_str = format!("(int64_t)(uintptr_t)({})", src_str);
                    }
                    // String literals assigned to an integer destination
                    // (e.g. adrp+add resolved to a .rodata address) must
                    // be cast to an integer, otherwise the C compiler
                    // rejects `a3 = "...";` as char* -> int64_t.
                    if matches!(src, IrExpr::StringLit(_)) && !dst_str.contains('*') {
                        src_str = format!("(int64_t)(uintptr_t)({})", src_str);
                    }
                    // A pointer parameter copied to an integer local.
                    if !dst_str.contains('*')
                        && func
                            .inferred_params
                            .iter()
                            .any(|p| p.name == src_str && p.is_ptr)
                    {
                        src_str = format!("(int64_t)(uintptr_t){src_str}");
                    }
                    out.push_str(&format!("{indent}{} = {};\n", dst_str, src_str));
                }
            }
            IrStmt::Store { ptr, val, ty } => {
                let ptr_type = ty.to_c_type();
                let ptr_str = self.format_expr(
                    ptr,
                    param_reg_map,
                    func.base_stack_offset,
                    func.inferred_params.len(),
                );
                let val_str = self.format_expr(
                    val,
                    param_reg_map,
                    func.base_stack_offset,
                    func.inferred_params.len(),
                );
                let needs_paren = (ptr_str.contains('+')
                    || ptr_str.contains('-')
                    || ptr_str.contains(' ')
                    || ptr_str.contains('*'))
                    && !(ptr_str.starts_with('(') && ptr_str.ends_with(')'));
                if needs_paren {
                    if ptr_str.starts_with("a") && (ptr_str.contains('+') || ptr_str.contains('-'))
                    {
                        let op = if ptr_str.contains('+') { "+" } else { "-" };
                        let parts: Vec<&str> = ptr_str.splitn(2, ['+', '-']).collect();
                        out.push_str(&format!(
                            "{indent}*({}*)((uint8_t*)(uintptr_t){} {} {}) = {};\n",
                            ptr_type,
                            parts[0].trim(),
                            op,
                            parts[1].trim(),
                            val_str
                        ));
                    } else {
                        out.push_str(&format!(
                            "{indent}*({}*)({}) = {};\n",
                            ptr_type, ptr_str, val_str
                        ));
                    }
                } else {
                    out.push_str(&format!(
                        "{indent}*({}*){} = {};\n",
                        ptr_type, ptr_str, val_str
                    ));
                }
            }
            IrStmt::DivRem { .. } => {
                out.push_str(&self.division(stmt, func, param_reg_map, indent));
            }
            IrStmt::Call {
                target,
                name,
                args,
                ret_dst,
            } => {
                let proto_args = if args.is_empty() {
                    "void".to_string()
                } else {
                    vec!["uint64_t"; args.len()].join(", ")
                };
                let call_name = match (name.as_ref(), target) {
                    // A "name" that is a register holding the address.
                    (Some(n), _) if looks_like_register_name(n) => {
                        format!("((int64_t(*)({}))(uintptr_t){})", proto_args, n)
                    }
                    // Use the symbol name only if it is a valid C identifier.
                    // C++ demangled names like "operator new(unsigned long)" contain
                    // characters that would be a compile error if emitted verbatim.
                    (Some(n), _) if is_valid_c_ident(n) => n.clone(),
                    // Invalid identifier (C++ demangle) but we know the address -> cast.
                    (Some(_), IrExpr::Const(addr)) => {
                        format!("((int64_t(*)({}))0x{:x})", proto_args, addr)
                    }
                    // Unresolved call to a literal address -> cast.
                    (None, IrExpr::Const(addr)) => {
                        format!("((int64_t(*)({}))0x{:x})", proto_args, addr)
                    }
                    // Indirect call through a register or expression -> cast.
                    // The 0x6d8 vtable dispatch in JNI code hits this path.
                    (_, other) => {
                        let inner = self.format_expr(
                            other,
                            param_reg_map,
                            func.base_stack_offset,
                            func.inferred_params.len(),
                        );
                        format!("((int64_t(*)({}))(uintptr_t){})", proto_args, inner)
                    }
                };
                // libc memory/string functions have canonical C prototypes
                // (memcpy(void*, const void*, size_t) etc). Wrapping the
                // arguments in (uint64_t)(uintptr_t) produces
                // integer-typed values that the compiler rejects as
                // pointer args (-Wint-conversion). Skip the wrapper and
                // cast the return value to int64_t if the destination is
                // an integer register.
                // Only use the typed libc prototype when we recovered
                // EXACTLY the canonical argument count. If any argument
                // register was lost, the padded call would trip
                // -Werror=nonnull (e.g. `memcpy((void*)0, (void*)0, 0)`),
                // so we fall back to a generic function-pointer cast that
                // has no libc prototype constraints.
                let is_libc_name = name.as_deref().map(is_libc_memory_fn).unwrap_or(false);
                let is_libc_mem = is_libc_name
                    && name
                        .as_deref()
                        .map(|n| args.len() == libc_arg_count(n))
                        .unwrap_or(false);
                // pthread_* family: canonical prototypes take pointer types
                // (pthread_t*, const pthread_attr_t*, void*(*)(void*), void*)
                // that don't match `(uint64_t)(uintptr_t)` wraps. Emit a
                // function-pointer cast against a `uint64_t`-arg prototype
                // so the call is well-typed without changing the values.
                // Result: `((int64_t(*)(uint64_t,...))(uintptr_t)pthread_create)(...)`.
                // Going through an integer keeps the compiler from comparing
                // the two function types.
                let is_pthread = name.as_deref().is_some_and(|n| {
                    is_pthread_fn(n) || (!is_libc_name && known_proto(n).is_some())
                });
                // `is_libc_mem` is only true when the recovered arg
                // count EXACTLY matches the canonical libc prototype, so
                // libc_arg_cast indexes below are always in range and the
                // emitted typed call is well-formed (no padding needed).
                let formatted_args = args
                    .iter()
                    .enumerate()
                    .map(|(i, a)| {
                        let inner = self.format_expr(
                            a,
                            param_reg_map,
                            func.base_stack_offset,
                            func.inferred_params.len(),
                        );
                        let cast = if is_libc_mem {
                            libc_arg_cast(name.as_deref().unwrap_or(""), i)
                        } else if is_pthread {
                            // No wrapper - value flows directly into the
                            // int64_t prototype arg below.
                            ""
                        } else {
                            "(uint64_t)(uintptr_t)"
                        };
                        format!("{}{}", cast, inner)
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                // A libc memory/string call whose argument registers were
                // not fully recovered cannot be emitted as real C: the
                // canonical prototype rejects the wrong arity, and NO cast
                // trick silences gcc's "called through a non-compatible
                // type" check once the real symbol is involved. Since this
                // output is never executed (the self-compile gate only
                // requires it to compile), emit a comment naming the
                // under-specified call — the same convention used above for
                // branches to unmapped addresses.
                let is_libc_cast = is_libc_name && !is_libc_mem; // partial arity
                if is_libc_cast {
                    // Assign the destination (if any) to 0 so the local is
                    // never left possibly-uninitialized, then record the
                    // under-specified call as a comment.
                    if let Some(dst) = ret_dst {
                        out.push_str(&format!(
                            "{indent}{} = 0; // call to {}() omitted: only {} of {} args recovered\n",
                            self.format_expr(
                                dst,
                                param_reg_map,
                                func.base_stack_offset,
                                func.inferred_params.len()
                            ),
                            call_name,
                            args.len(),
                            libc_arg_count(&call_name)
                        ));
                    } else {
                        out.push_str(&format!(
                            "{indent}{}\n",
                            c_comment(&format!(
                                "call to {}() omitted: only {} of {} args recovered",
                                call_name,
                                args.len(),
                                libc_arg_count(&call_name)
                            ))
                        ));
                    }
                } else {
                    let call_expr = if is_libc_mem {
                        format!("((int64_t)(uintptr_t){}({}))", call_name, formatted_args)
                    } else if is_pthread {
                        format!(
                            "((int64_t(*)({}))(uintptr_t){})({})",
                            proto_args, call_name, formatted_args
                        )
                    } else {
                        format!("{}({})", call_name, formatted_args)
                    };
                    if let Some(dst) = ret_dst {
                        // `(uint32_t)rax = ...` is no assignment: write the
                        // wide register, as `Assign` does.
                        let part = match dst {
                            IrExpr::Reg(r, _) => sub_register_info(r).map(|(wide, _)| (r, wide)),
                            _ => None,
                        };
                        let assignment = match part {
                            Some((r, wide)) => {
                                let wide = param_reg_map.get(&wide).cloned().unwrap_or(wide);
                                sub_register_write(r, &wide, &call_expr)
                            }
                            None => {
                                let dst = self.format_expr(
                                    dst,
                                    param_reg_map,
                                    func.base_stack_offset,
                                    func.inferred_params.len(),
                                );
                                format!("{dst} = {call_expr}")
                            }
                        };
                        out.push_str(&format!(
                            "{indent}{assignment};
"
                        ));
                    } else if is_libc_mem {
                        out.push_str(&format!("{indent}{}({});\n", call_name, formatted_args));
                    } else {
                        out.push_str(&format!("{indent}{};\n", call_expr));
                    }
                }
            }
            _ => {}
        }
        out
    }

    /// A division that gives quotient and remainder at once, as a block.
    pub(crate) fn division(
        &self,
        stmt: &IrStmt,
        func: &IrFunction,
        param_reg_map: &HashMap<String, String>,
        indent: &str,
    ) -> String {
        let IrStmt::DivRem {
            quot_dst,
            rem_dst,
            dividend_high,
            dividend_low,
            divisor,
            is_signed,
            ty: _,
        } = stmt
        else {
            return String::new();
        };
        let write = |dst: &IrExpr, value: String| {
            let IrExpr::Reg(r, _) = dst else {
                return String::new();
            };
            let parent = sub_register_info(r).map_or(r.clone(), |(p, _)| p);
            let parent = param_reg_map.get(&parent).cloned().unwrap_or(parent);
            sub_register_write(r, &parent, &value)
        };
        let dh_str = self.format_expr(
            dividend_high,
            param_reg_map,
            func.base_stack_offset,
            func.inferred_params.len(),
        );
        let dl_str = self.format_expr(
            dividend_low,
            param_reg_map,
            func.base_stack_offset,
            func.inferred_params.len(),
        );
        let div_str = self.format_expr(
            divisor,
            param_reg_map,
            func.base_stack_offset,
            func.inferred_params.len(),
        );

        let cast_ret = if *is_signed { "int32_t" } else { "uint32_t" };
        // An unsigned divisor would turn a negative one into a
        // large positive number.
        let div_str = if *is_signed {
            format!("(int32_t){}", div_str.trim_start_matches("(uint32_t)"))
        } else {
            format!("(uint32_t){}", div_str.trim_start_matches("(uint32_t)"))
        };
        let dividend = if *is_signed { "int64_t" } else { "uint64_t" };
        let lines = [
            "{".to_string(),
            format!("    {dividend} dividend_64 = ({dividend})(((uint64_t)(uint32_t){dh_str} << 32) | (uint32_t){dl_str});"),
            format!("    {dividend} divisor_64 = {div_str};"),
            format!("    {};", write(quot_dst, format!("({cast_ret})(dividend_64 / divisor_64)"))),
            format!("    {};", write(rem_dst, format!("({cast_ret})(dividend_64 % divisor_64)"))),
            "}".to_string(),
        ];
        lines
            .iter()
            .map(|line| format!("{indent}{line}\n"))
            .collect()
    }

    pub fn format_expr(
        &self,
        expr: &IrExpr,
        param_map: &HashMap<String, String>,
        base_offset: u64,
        param_count: usize,
    ) -> String {
        match expr {
            IrExpr::Const(val) => {
                if let Some(version) = jni_version_comment(*val) {
                    format!("0x{:x} {}", val, version)
                } else if *val > 9 {
                    format!("0x{:x}", val)
                } else {
                    val.to_string()
                }
            }
            IrExpr::StringLit(s) => s.clone(),
            IrExpr::Reg(r, _) => {
                let r_lower = r.to_lowercase();
                if let Some(p) = param_map.get(&r_lower) {
                    return p.clone();
                }
                // Sub-register (w0/eax/…) of a parent register. If the parent is a
                // parameter, emit a truncation cast from the parameter name; if the
                // parent is a local, emit a cast from the parent local's name.
                // Parent locals are always declared; sub-registers are never
                // declared as separate variables (see collect_expr_regs).
                if let Some((parent, cast)) = sub_register_info(&r_lower) {
                    let name = param_map.get(&parent).cloned().unwrap_or(parent);
                    if high_byte(&r_lower) {
                        return format!("{cast}((uint64_t){name} >> 8)");
                    }
                    return format!("{cast}{name}");
                }
                r.clone()
            }
            IrExpr::StackVar { offset, .. } => {
                if *offset < 0 {
                    format!("var_{:x}", -offset)
                } else {
                    format!("arg_{:x}", offset)
                }
            }
            IrExpr::Unary(op, inner, ty) => {
                let op_str = match op {
                    UnaryOp::Neg => "-",
                    // A negated condition, not a bit pattern.
                    UnaryOp::Not if *ty == IrType::Int8 && is_condition(inner) => "!",
                    UnaryOp::Not => "~",
                };
                let mut inner_str = self.format_expr(inner, param_map, base_offset, param_count);
                // `-`/`~` bind tighter than any binary operator: an unparenthesized
                // compound operand would silently regroup. e.g. Neg(a+b) -> "-a + b"
                // (== (-a)+b) and Not(a&b) -> "~a & b" (== (~a)&b). Parenthesize a
                // Binary or Ternary inner expression so the emitted C matches the IR.
                if matches!(**inner, IrExpr::Binary(..) | IrExpr::Ternary { .. }) {
                    inner_str = format!("({})", inner_str);
                }
                format!("{}{}", op_str, inner_str)
            }
            IrExpr::Binary(BinaryOp::Add, lhs, rhs, ty) if small_negative(rhs, *ty).is_some() => {
                let less = IrExpr::Const(small_negative(rhs, *ty).unwrap_or(0));
                let expr = IrExpr::Binary(BinaryOp::Sub, lhs.clone(), Box::new(less), *ty);
                self.format_expr(&expr, param_map, base_offset, param_count)
            }
            IrExpr::Binary(op, lhs, rhs, node_ty) => {
                let is_unsigned = matches!(
                    op,
                    BinaryOp::LtU
                        | BinaryOp::LeU
                        | BinaryOp::GtU
                        | BinaryOp::GeU
                        | BinaryOp::DivU
                        | BinaryOp::ShrU
                );
                let op_str = match op {
                    BinaryOp::Add => "+",
                    BinaryOp::Sub => "-",
                    BinaryOp::Mul => "*",
                    BinaryOp::DivS | BinaryOp::DivU => "/",
                    BinaryOp::Mod => "%",
                    BinaryOp::And => "&",
                    BinaryOp::Or => "|",
                    BinaryOp::Xor => "^",
                    BinaryOp::Shl => "<<",
                    BinaryOp::ShrU | BinaryOp::ShrS => ">>",
                    BinaryOp::Eq => "==",
                    BinaryOp::Ne => "!=",
                    BinaryOp::LtS | BinaryOp::LtU => "<",
                    BinaryOp::LeS | BinaryOp::LeU => "<=",
                    BinaryOp::GtS | BinaryOp::GtU => ">",
                    BinaryOp::GeS | BinaryOp::GeU => ">=",
                };
                let mut l_str = self.format_expr(lhs, param_map, base_offset, param_count);
                if child_needs_paren(lhs, *op, false) {
                    l_str = format!("({})", l_str);
                }
                let mut r_str = self.format_expr(rhs, param_map, base_offset, param_count);
                if child_needs_paren(rhs, *op, true) {
                    r_str = format!("({})", r_str);
                }
                if matches!(op, BinaryOp::Eq | BinaryOp::Ne) && r_str.starts_with("0x") {
                    if let IrExpr::Const(c) = **rhs {
                        if c > i64::MAX as u64 {
                            r_str = format!("(int64_t){}", r_str);
                        }
                    }
                }
                // A sub-register compare against a constant the flag-setting
                // lifters widened into 64 bits (`cmn w11, #0x40` lifts to
                // `w11 >= -64`) has to be evaluated at the register's own
                // width. Emitting the 64-bit constant next to the `(uint32_t)`
                // cast is a tautological comparison — -Werror on the
                // self-compile gate — and, for the unsigned operators, would
                // compare the wrong value once rewritten as a 64-bit compare.
                if let IrExpr::Const(c) = **rhs {
                    if l_str.starts_with("(uint32_t)") && c > u32::MAX as u64 {
                        let narrowed = c as u32;
                        if matches!(
                            op,
                            BinaryOp::LtS | BinaryOp::LeS | BinaryOp::GtS | BinaryOp::GeS
                        ) {
                            l_str = format!("(int32_t){}", &l_str["(uint32_t)".len()..]);
                            r_str = (narrowed as i32).to_string();
                        } else {
                            r_str = format!("0x{:x}", narrowed);
                        }
                    }
                }
                // The narrow registers are read as unsigned. An operation that
                // depends on the sign, or a value that outgrows its register,
                // needs the operand at the right type.
                let (l_bits, r_bits) = (self.width(lhs), self.width(rhs));
                let whole = |text: &str, expr: &IrExpr| {
                    if matches!(expr, IrExpr::Binary(..) | IrExpr::Ternary { .. })
                        && !(text.starts_with('(') && matching_end(text))
                    {
                        format!("({text})")
                    } else {
                        text.to_string()
                    }
                };
                let signed_at = |text: &str, expr: &IrExpr, bits: u32| match expr {
                    IrExpr::Const(c) => {
                        let value = (*c as i64) << (64 - bits) >> (64 - bits);
                        if value < 0 {
                            value.to_string()
                        } else {
                            text.to_string()
                        }
                    }
                    _ => {
                        let text = match expr {
                            IrExpr::Reg(..) => text.strip_prefix("(uint32_t)").unwrap_or(text),
                            _ => text,
                        };
                        format!("(int{bits}_t){}", whole(text, expr))
                    }
                };
                if matches!(
                    op,
                    BinaryOp::LtS | BinaryOp::LeS | BinaryOp::GtS | BinaryOp::GeS | BinaryOp::DivS
                ) {
                    let bits = l_bits.max(r_bits);
                    if matches!(bits, 8 | 16 | 32) {
                        if !l_str.starts_with("(int32_t)") {
                            l_str = signed_at(&l_str, lhs, bits);
                        }
                        r_str = signed_at(&r_str, rhs, bits);
                    } else if let IrExpr::Const(c) = **rhs {
                        // A hex literal that large is unsigned in C and would
                        // make the whole comparison unsigned.
                        if c > i64::MAX as u64 {
                            r_str = format!("(int64_t){r_str}");
                        } else if self.arch.pointer_size() == 4
                            && c > i32::MAX as u64
                            && c <= u32::MAX as u64
                        {
                            r_str = (c as u32 as i32).to_string();
                        }
                    }
                }
                let shift = matches!(op, BinaryOp::Shl | BinaryOp::ShrU | BinaryOp::ShrS);
                let count = match **rhs {
                    IrExpr::Const(c) => Some(c),
                    _ => None,
                };
                if *op == BinaryOp::ShrS && l_bits == 32 && count.is_none_or(|c| c < 32) {
                    l_str = signed_at(&l_str, lhs, 32);
                } else {
                    // The result outgrows the operand's own width.
                    let far = shift && count.is_some_and(|c| c >= 32);
                    let wide =
                        matches!(op, BinaryOp::Shl | BinaryOp::Mul) && *node_ty == IrType::Int64;
                    let near = l_bits == 32 && count.is_none_or(|c| c < 32);
                    let cast_already = l_str.starts_with("(uint32_t)");
                    if matches!(l_bits, 8 | 16 | 32) && !cast_already && (far || wide)
                        || wide && near
                    {
                        l_str = format!("(uint64_t){}", whole(&l_str, lhs));
                    }
                }
                if is_unsigned && l_bits == 32 && !l_str.starts_with("(uint32_t)") {
                    l_str = format!("(uint32_t){}", whole(&l_str, lhs));
                } else if is_unsigned {
                    l_str = whole(&l_str, lhs);
                }
                if is_unsigned && r_bits == 32 && !r_str.starts_with("(uint32_t)") {
                    r_str = format!("(uint32_t){}", whole(&r_str, rhs));
                } else if is_unsigned {
                    r_str = whole(&r_str, rhs);
                }
                if shift {
                    let narrow_operand = l_str.starts_with("(uint32_t)")
                        || l_str.starts_with("(uint16_t)")
                        || l_str.starts_with("(uint8_t)");
                    // Shifting a narrower value by its own width or more is undefined
                    // behavior in C. The sign/zero-extension lifts (sxtw/sxtb/sxth)
                    // shift a 32-bit sub-register by 32 or more, so evaluate them at
                    // 64 bits instead of letting the (uint32_t) cast shrink the shift.
                    let mut widened = false;
                    if let IrExpr::Const(count) = **rhs {
                        if narrow_operand && count >= 32 {
                            l_str = format!("(uint64_t){}", l_str);
                            widened = true;
                        }
                    }
                    // The sign-extension lifts read back through ShrS, which is only
                    // arithmetic when the operand is signed. (uint32_t)/(uint64_t)
                    // operands would make it a logical shift and lose the sign bits.
                    let unsigned_operand = widened
                        || l_str.starts_with("(uint64_t)")
                        || l_str.starts_with("(uint32_t)");
                    if *op == BinaryOp::ShrS && unsigned_operand {
                        l_str = format!("(int64_t)({})", l_str);
                    }
                }
                if is_unsigned {
                    let ucast = if self.arch.pointer_size() == 8 {
                        "(uint64_t)"
                    } else {
                        "(uint32_t)"
                    };
                    format!(
                        "{}{}{} {} {}{}{}",
                        ucast, l_str, "", op_str, ucast, r_str, ""
                    )
                } else {
                    format!("{} {} {}", l_str, op_str, r_str)
                }
            }
            IrExpr::Load { ptr, ty } => {
                let ptr_str = self.format_expr(ptr, param_map, base_offset, param_count);
                if self.arch == ArchKind::X86_32 {
                    if let Some(arg_idx) =
                        crate::decompiler::analysis::resolve_x86_stack_arg(ptr, base_offset)
                    {
                        if arg_idx < param_count {
                            return format!("a{}", arg_idx);
                        }
                    }
                }
                let ptr_type = ty.to_c_type();
                let needs_paren = (ptr_str.contains('+')
                    || ptr_str.contains('-')
                    || ptr_str.contains(' ')
                    || ptr_str.contains('*'))
                    && !(ptr_str.starts_with('(') && ptr_str.ends_with(')'));
                let slot = match ptr.as_ref() {
                    IrExpr::Binary(BinaryOp::Add, _, rhs, _) => match rhs.as_ref() {
                        IrExpr::Const(off) => jni_slot_comment(
                            *off,
                            self.jni_ctx.get(),
                            self.arch.pointer_size() == 8,
                        ),
                        _ => None,
                    },
                    _ => None,
                };
                let loaded = if needs_paren {
                    if ptr_str.starts_with("a") && (ptr_str.contains('+') || ptr_str.contains('-'))
                    {
                        let op = if ptr_str.contains('+') { "+" } else { "-" };
                        let parts: Vec<&str> = ptr_str.splitn(2, ['+', '-']).collect();
                        format!(
                            "*({}*)((uint8_t*)(uintptr_t){} {} {})",
                            ptr_type,
                            parts[0].trim(),
                            op,
                            parts[1].trim()
                        )
                    } else {
                        format!("*({}*)({})", ptr_type, ptr_str)
                    }
                } else {
                    format!("*({}*){}", ptr_type, ptr_str)
                };
                match slot {
                    Some(name) => format!("{} /* {} */", loaded, name),
                    None => loaded,
                }
            }
            IrExpr::Ternary {
                cond,
                true_val,
                false_val,
                ty,
            } => {
                let c_str = self.format_expr(cond, param_map, base_offset, param_count);
                let mut t_str = self.format_expr(true_val, param_map, base_offset, param_count);
                let mut f_str = self.format_expr(false_val, param_map, base_offset, param_count);
                // Under -Werror -Wextra, `cond ? (uint32_t)x : 0` triggers
                // -Wsign-compare because the two branches have different
                // signedness. Balance them by casting both sides to the same
                // type. The sub-register fix produces `(uint32_t)parent` on
                // one side and `Const(0)` on the other for csel to wzr —
                // exactly this pattern.
                let t_unsigned = t_str.contains("(uint32_t)") || t_str.contains("(uint64_t)");
                let f_unsigned = f_str.contains("(uint32_t)") || f_str.contains("(uint64_t)");
                // At the width of the result: a 64-bit side must not be cut.
                let cast = if ty.size_bytes() == 8 {
                    "(uint64_t)"
                } else {
                    "(uint32_t)"
                };
                let whole = |text: &str| {
                    if text.contains(' ') {
                        format!("({text})")
                    } else {
                        text.to_string()
                    }
                };
                if *ty == IrType::Int8 {
                    // Conditions: both sides are 0 or 1.
                } else if t_unsigned && !f_unsigned {
                    f_str = format!("{cast}{}", whole(&f_str));
                } else if f_unsigned && !t_unsigned {
                    t_str = format!("{cast}{}", whole(&t_str));
                }
                format!("({}) ? {} : {}", c_str, t_str, f_str)
            }
            IrExpr::Call {
                target, name, args, ..
            } => {
                let call_name = name.clone().unwrap_or_else(|| {
                    self.format_expr(target, param_map, base_offset, param_count)
                });
                let formatted_args = args
                    .iter()
                    .map(|a| self.format_expr(a, param_map, base_offset, param_count))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{}({})", call_name, formatted_args)
            }
        }
    }

    /// Bits of the value `expr` stands for in the emitted C: 8, 16 or 32 for
    /// the parts of a wider register, 64 for a full one, 0 for a constant, which
    /// takes the width of the other side.
    fn width(&self, expr: &IrExpr) -> u32 {
        use crate::decompiler::lifters::flags::saved_name;
        match expr {
            IrExpr::Const(_) => 0,
            IrExpr::Reg(r, _) => {
                let name = saved_name(r).unwrap_or(r);
                if let Some(bits) = name.strip_prefix("mem").and_then(|b| b.parse().ok()) {
                    return bits;
                }
                match sub_register_info(name) {
                    Some((_, "(uint8_t)")) => 8,
                    Some((_, "(uint16_t)")) => 16,
                    Some(_) => 32,
                    None => 64,
                }
            }
            IrExpr::Load { ty, .. } => match ty {
                IrType::Int8 => 8,
                IrType::Int16 => 16,
                IrType::Int32 => 32,
                _ => 64,
            },
            IrExpr::Unary(_, e, _) => self.width(e),
            IrExpr::Binary(BinaryOp::Shl | BinaryOp::ShrU | BinaryOp::ShrS, l, r, ty) => {
                let wide = matches!(**r, IrExpr::Const(c) if c >= 32)
                    || *ty == IrType::Int64 && !matches!(**l, IrExpr::Reg(..));
                if wide {
                    64
                } else {
                    self.width(l)
                }
            }
            IrExpr::Binary(_, l, r, _) => self.width(l).max(self.width(r)),
            IrExpr::Ternary {
                true_val,
                false_val,
                ..
            } => self.width(true_val).max(self.width(false_val)),
            _ => 64,
        }
    }

    pub fn infer_hardware_reg_type(reg: &str, default_ty: IrType) -> IrType {
        let r = reg.to_lowercase();
        if (r.starts_with('d') && r[1..].chars().all(|c| c.is_ascii_digit()))
            || (r.starts_with("xmm") && default_ty == IrType::Float64)
        {
            IrType::Float64
        } else if (r.starts_with('s') && r[1..].chars().all(|c| c.is_ascii_digit()))
            || (r.starts_with("xmm") && default_ty == IrType::Float32)
        {
            IrType::Float32
        } else if r.starts_with('w') && r[1..].chars().all(|c| c.is_ascii_digit()) {
            IrType::Int32
        } else if r.starts_with('x') && r[1..].chars().all(|c| c.is_ascii_digit()) {
            IrType::Int64
        } else {
            default_ty
        }
    }

    pub fn generate_data_declaration(&self, name: &str, address: u64, size: u64) -> String {
        let sec_name = self
            .ctx
            .get_section_name_for_vaddr(address)
            .unwrap_or_else(|| "data".to_string());
        let demangled_str = self
            .ctx
            .syms_map
            .get(&address)
            .and_then(|s| s.demangled.clone());
        let mut out = String::new();

        if let Some(ref d) = demangled_str {
            out.push_str(&format!("{}\n", c_comment(&format!("Data Symbol: {}", d))));
            out.push_str(&format!(
                "{}\n",
                c_comment(&format!("Mangled:     {}", name))
            ));
        } else {
            out.push_str(&format!(
                "{}\n",
                c_comment(&format!("Data Symbol: {}", name))
            ));
        }
        out.push_str(&format!(
            "{}\n\n",
            c_comment(&format!(
                "Section:     {} (0x{:08x}, {})",
                sec_name,
                address,
                crate::plural(size, "byte", "bytes")
            ))
        ));

        let offset = match self.ctx.vaddr_to_offset(address) {
            Some(o) => o as usize,
            None => {
                return format!(
                    "{}\n",
                    c_comment(&format!(
                        "Error: failed to resolve address 0x{:08x} to file offset",
                        address
                    ))
                )
            }
        };

        let max_data_len = std::cmp::min(size as usize, self.ctx.raw.len().saturating_sub(offset));
        let slice = &self.ctx.raw[offset..offset + max_data_len];

        // Printable C string (like _ZTS... typeinfo name).
        if let Some(nul) = slice.iter().position(|&b| b == 0) {
            let str_candidate = &slice[..nul];
            if !str_candidate.is_empty()
                && str_candidate.iter().all(|&b| (0x20..=0x7E).contains(&b))
            {
                let text = String::from_utf8_lossy(str_candidate);
                out.push_str(&format!(
                    "const char {}[{}] = \"{}\";\n",
                    name,
                    nul + 1,
                    text
                ));
                return out;
            }
        }

        // VTable (_ZTV...) or array of pointers.
        let is_64 = self.ctx.get_info().map(|i| i.is_64).unwrap_or(true);
        let ptr_size = if is_64 { 8 } else { 4 };
        if name.starts_with("_ZTV") || size >= (ptr_size as u64 * 2) {
            out.push_str(&format!("void* {}[] = {{\n", name));
            for (idx, chunk) in slice.chunks_exact(ptr_size).enumerate() {
                let ptr_val = if is_64 {
                    u64::from_le_bytes(chunk.try_into().unwrap())
                } else {
                    u32::from_le_bytes(chunk.try_into().unwrap()) as u64
                };
                if let Some(target_sym) = self.ctx.syms_map.get(&ptr_val) {
                    let t_name = target_sym
                        .demangled
                        .as_deref()
                        .unwrap_or(target_sym.sym.as_str());
                    out.push_str(&format!(
                        "    (void*){}, // [idx {}] -> 0x{:08x}\n",
                        t_name, idx, ptr_val
                    ));
                } else if ptr_val == 0 {
                    out.push_str("    (void*)0,\n");
                } else {
                    out.push_str(&format!("    (void*)0x{:08x},\n", ptr_val));
                }
            }
            out.push_str("};\n");
            return out;
        }

        // Generic constant data array.
        out.push_str(&format!(
            "const uint8_t {}[{}] = {{\n   ",
            name,
            slice.len()
        ));
        for (i, &b) in slice.iter().enumerate() {
            out.push_str(&format!(" 0x{:02x},", b));
            if (i + 1) % 16 == 0 && i + 1 < slice.len() {
                out.push_str("\n   ");
            }
        }
        out.push_str("\n};\n");
        out
    }
}

/// Returns true if an `Asm` statement string is a branch instruction targeting a
/// numeric address that the cross-assembler cannot encode from the asm site.
/// Such branches must be emitted as comments, not `__asm__`, to keep the
/// generated pseudocode compilable (see the self-compile gate).
fn is_unencoded_branch(asm: &str) -> bool {
    let s = asm.trim();
    let mut parts = s.splitn(2, char::is_whitespace);
    let mnem = parts.next().unwrap_or("").to_lowercase();
    let ops = parts.next().unwrap_or("").trim();

    // Recognize branch mnemonics: b, bl, blx, b.<cond>, cbz, cbnz, tbz, tbnz.
    let is_branch_mnem = mnem == "b"
        || mnem == "bl"
        || mnem == "blx"
        || mnem.starts_with("b.")
        || mnem == "cbz"
        || mnem == "cbnz"
        || mnem == "tbz"
        || mnem == "tbnz";
    if !is_branch_mnem {
        return false;
    }

    // The branch target is numeric if any operand token is a hex literal.
    // Capstone renders immediates with a leading `#` (e.g. `b.eq #0x6cb48c`),
    // so strip a leading `#` before checking for a `0x` prefix.
    // (Register-indirect branches like `br x0` have no numeric target.)
    ops.split(|c: char| c == ',' || c.is_whitespace())
        .map(|tok| tok.trim_start_matches('#'))
        .any(|tok| tok.starts_with("0x") || tok.starts_with("0X"))
}

/// A comparison or a combination of them, as opposed to a bit pattern.
fn is_condition(expr: &IrExpr) -> bool {
    match expr {
        IrExpr::Binary(op, ..) => matches!(
            op,
            BinaryOp::Eq
                | BinaryOp::Ne
                | BinaryOp::LtS
                | BinaryOp::LtU
                | BinaryOp::LeS
                | BinaryOp::LeU
                | BinaryOp::GtS
                | BinaryOp::GtU
                | BinaryOp::GeS
                | BinaryOp::GeU
        ),
        IrExpr::Ternary { ty, .. } => *ty == IrType::Int8,
        IrExpr::Unary(UnaryOp::Not, _, ty) => *ty == IrType::Int8,
        IrExpr::Reg(r, _) => r == "flags_cond",
        _ => false,
    }
}

/// True when the function assigns `reg`: a frame pointer used as an ordinary
/// register, or a stack pointer moved by a computed amount.
pub(crate) fn writes_register(func: &IrFunction, reg: &str) -> bool {
    let full = |r: &str| {
        let r = r.to_lowercase();
        sub_register_info(&r).map_or(r, |(parent, _)| parent)
    };
    func.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
        matches!(s, IrStmt::Assign { dst: IrExpr::Reg(r, _), .. }
            if full(r) == full(reg))
    })
}

/// The size of a number that is a little below zero in this type: adding it is
/// written as a subtraction.
fn small_negative(expr: &IrExpr, ty: IrType) -> Option<u64> {
    let IrExpr::Const(c) = expr else {
        return None;
    };
    let less = match ty.size_bytes() {
        4 if *c <= u64::from(u32::MAX) => u64::from((*c as u32).wrapping_neg()),
        8 => c.wrapping_neg(),
        _ => return None,
    };
    (1..0x10000).contains(&less).then_some(less)
}

pub(crate) fn is_frame_register(name: &str) -> bool {
    matches!(name, "x29" | "sp" | "rbp" | "rsp" | "ebp" | "esp")
}

/// Bytes a function uses below and above its first stack pointer. Small frames
/// get the same round number.
fn stack_room(func: &IrFunction) -> (u64, u64) {
    fn furthest(expr: &IrExpr, most: &mut [u64; 2]) {
        match expr {
            IrExpr::Binary(op @ (BinaryOp::Add | BinaryOp::Sub), l, r, _) => {
                if let (IrExpr::Reg(name, _), IrExpr::Const(c)) = (&**l, &**r) {
                    if is_frame_register(name) {
                        // An offset may be a negative number that is added.
                        let up = (*op == BinaryOp::Add) == (*c as i64 >= 0);
                        let by = (*c as i64).unsigned_abs();
                        let side = &mut most[usize::from(up)];
                        *side = by.max(*side);
                    }
                }
                furthest(l, most);
                furthest(r, most);
            }
            IrExpr::Binary(_, l, r, _) => {
                furthest(l, most);
                furthest(r, most);
            }
            IrExpr::Unary(_, inner, _) | IrExpr::Load { ptr: inner, .. } => furthest(inner, most),
            _ => {}
        }
    }
    let mut most = [0, 0];
    for stmt in func.blocks.iter().flat_map(|b| &b.stmts) {
        match stmt {
            IrStmt::Assign { dst, src } => {
                furthest(dst, &mut most);
                furthest(src, &mut most);
            }
            IrStmt::Store { ptr, val, .. } => {
                furthest(ptr, &mut most);
                furthest(val, &mut most);
            }
            _ => {}
        }
    }
    // The frame is set up with one such step and read with another.
    let room = |by: u64| match by {
        0..=248 => 256,
        by => (by.min(1 << 20) * 2 + 256).next_multiple_of(16),
    };
    (room(most[0]), room(most[1]))
}

pub(crate) fn declare_stack_memory(func: &IrFunction) -> String {
    let (below, above) = stack_room(func);
    format!("    uint8_t __stack_mem[{}] = {{0}};\n", below + above)
}

/// Declare a stack or frame pointer. Written ones are integers, as every other
/// register is.
pub(crate) fn declare_frame_register(func: &IrFunction, reg: &str) -> String {
    let (below, _) = stack_room(func);
    if writes_register(func, reg) {
        format!("    int64_t {reg} = (int64_t)(uintptr_t)(__stack_mem + {below});\n")
    } else {
        format!("    uint8_t* {reg} = __stack_mem + {below};\n")
    }
}

/// True when the parenthesis `text` opens with closes at its end.
fn matching_end(text: &str) -> bool {
    let mut depth = 0i32;
    for (i, b) in text.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1 == text.len();
                }
            }
            _ => {}
        }
    }
    false
}

fn child_needs_paren(child: &IrExpr, parent_op: BinaryOp, is_right: bool) -> bool {
    match child {
        IrExpr::Binary(child_op, _, _, _) => {
            let cp = child_op.precedence();
            let pp = parent_op.precedence();
            if cp < pp {
                return true;
            }
            if cp == pp
                && is_right
                && matches!(
                    parent_op,
                    BinaryOp::Sub
                        | BinaryOp::DivS
                        | BinaryOp::DivU
                        | BinaryOp::Mod
                        | BinaryOp::Shl
                        | BinaryOp::ShrU
                        | BinaryOp::ShrS
                )
            {
                return true;
            }
            if matches!(parent_op, BinaryOp::Shl | BinaryOp::ShrU | BinaryOp::ShrS)
                && matches!(child_op, BinaryOp::Add | BinaryOp::Sub)
            {
                return true;
            }
            false
        }
        IrExpr::Ternary { .. } => true,
        _ => false,
    }
}

/// Every register a statement needs declared as a local, by the name the text
/// uses for it.
pub(crate) fn collect_stmt_regs(
    stmt: &IrStmt,
    assigned_regs: &mut BTreeMap<String, IrType>,
    param_reg_map: &HashMap<String, String>,
) {
    match stmt {
        IrStmt::Assign { dst, src } => {
            collect_expr_regs(dst, assigned_regs, param_reg_map);
            collect_expr_regs(src, assigned_regs, param_reg_map);
        }
        IrStmt::Store { ptr, val, .. } => {
            collect_expr_regs(ptr, assigned_regs, param_reg_map);
            collect_expr_regs(val, assigned_regs, param_reg_map);
        }
        IrStmt::DivRem {
            quot_dst,
            rem_dst,
            dividend_high,
            dividend_low,
            divisor,
            ..
        } => {
            collect_expr_regs(quot_dst, assigned_regs, param_reg_map);
            collect_expr_regs(rem_dst, assigned_regs, param_reg_map);
            collect_expr_regs(dividend_high, assigned_regs, param_reg_map);
            collect_expr_regs(dividend_low, assigned_regs, param_reg_map);
            collect_expr_regs(divisor, assigned_regs, param_reg_map);
        }
        IrStmt::Call {
            target,
            args,
            ret_dst,
            ..
        } => {
            collect_expr_regs(target, assigned_regs, param_reg_map);
            for a in args {
                collect_expr_regs(a, assigned_regs, param_reg_map);
            }
            if let Some(r) = ret_dst {
                collect_expr_regs(r, assigned_regs, param_reg_map);
            }
        }
        IrStmt::Branch { cond: Some(c), .. } => {
            collect_expr_regs(c, assigned_regs, param_reg_map);
        }
        IrStmt::IndirectBranch { target } => {
            collect_expr_regs(target, assigned_regs, param_reg_map);
        }
        IrStmt::Return(Some(v)) => {
            collect_expr_regs(v, assigned_regs, param_reg_map);
        }
        _ => {}
    }
}

pub(crate) fn collect_expr_regs(
    expr: &IrExpr,
    assigned_regs: &mut BTreeMap<String, IrType>,
    param_reg_map: &HashMap<String, String>,
) {
    match expr {
        IrExpr::Reg(r, ty) => {
            let r_lower = r.to_lowercase();

            // Sub-registers (w0, eax, …) are never declared as separate locals.
            // Their reads/writes go through the wider parent register with a
            // truncation cast (see format_expr and the Assign arm).
            if let Some((parent, _)) = sub_register_info(&r_lower) {
                if !param_reg_map.contains_key(&parent) && !parent.starts_with('a') {
                    let parent_ty = CodeGenerator::infer_hardware_reg_type(&parent, IrType::Int64);
                    assigned_regs.entry(parent).or_insert(parent_ty);
                }
                return;
            }

            if !r_lower.starts_with(|c: char| c.is_ascii_digit())
                && !r_lower.contains('.')
                && !r_lower.contains(' ')
                && !r_lower.contains('+')
                && !r_lower.contains('-')
                && !r_lower.contains('[')
                && !r_lower.contains(']')
                && !param_reg_map.contains_key(&r_lower)
                && !r_lower.starts_with('a')
            {
                let exact_ty = CodeGenerator::infer_hardware_reg_type(&r_lower, *ty);
                assigned_regs.insert(r.clone(), exact_ty);
            }
        }
        IrExpr::Binary(_, lhs, rhs, _) => {
            collect_expr_regs(lhs, assigned_regs, param_reg_map);
            collect_expr_regs(rhs, assigned_regs, param_reg_map);
        }
        IrExpr::Unary(_, inner, _) => {
            collect_expr_regs(inner, assigned_regs, param_reg_map);
        }
        IrExpr::Load { ptr, .. } => {
            collect_expr_regs(ptr, assigned_regs, param_reg_map);
        }
        IrExpr::Ternary {
            cond,
            true_val,
            false_val,
            ..
        } => {
            collect_expr_regs(cond, assigned_regs, param_reg_map);
            collect_expr_regs(true_val, assigned_regs, param_reg_map);
            collect_expr_regs(false_val, assigned_regs, param_reg_map);
        }
        _ => {}
    }
}

fn is_float(ty: IrType) -> bool {
    matches!(ty, IrType::Float32 | IrType::Float64)
}

/// Whether an expression has a floating-point type in the emitted C.
fn expr_is_float(expr: &IrExpr) -> bool {
    match expr {
        IrExpr::Reg(_, ty)
        | IrExpr::StackVar { ty, .. }
        | IrExpr::Unary(_, _, ty)
        | IrExpr::Binary(_, _, _, ty)
        | IrExpr::Load { ty, .. }
        | IrExpr::Ternary { ty, .. } => is_float(*ty),
        IrExpr::Call { ret_ty, .. } => is_float(*ret_ty),
        _ => false,
    }
}

/// A symbol name as C can spell it: `f.cold` is `f_cold`.
pub(crate) fn c_name(symbol: &str) -> String {
    let mut name: String = symbol
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        name.insert(0, '_');
    }
    name
}

/// True for the registers a call through the PLT goes through. Such a branch
/// leaves the function for good.
fn is_tail_call_register(target: &IrExpr) -> bool {
    matches!(target, IrExpr::Reg(r, _)
        if matches!(r.to_lowercase().as_str(), "x16" | "x17" | "ip0" | "ip1"))
}

/// An instruction with no C form.
pub(crate) fn assembly(text: &str) -> String {
    if is_unencoded_branch(text) {
        // A branch the lifter could not lower (no recovered condition, or a
        // target out of range). As `__asm__` the assembler would work out a
        // distance from here, which overflows the immediate.
        c_comment(&format!(
            "unlowered branch: {text} (control flow not reconstructed)"
        ))
    } else {
        format!("__asm__(\"{text}\");")
    }
}

/// A branch to an address only known at run time: a call the function ends
/// with, or a jump C cannot express, past which nothing runs.
impl CodeGenerator<'_> {
    /// The value a `switch` is about. A 64-bit parameter read as 32 bits is
    /// written without a cast elsewhere, where the other side has one.
    pub(crate) fn selector(
        &self,
        selector: &IrExpr,
        func: &IrFunction,
        param_map: &HashMap<String, String>,
    ) -> String {
        let count = func.inferred_params.len();
        let text = self.format_expr(selector, param_map, func.base_stack_offset, count);
        let wide = |p: &super::ir::ParamInfo| p.name == text && p.ty == IrType::Int64;
        if matches!(selector, IrExpr::Reg(_, IrType::Int32))
            && func.inferred_params.iter().any(wide)
        {
            return format!("(uint32_t){text}");
        }
        text
    }
}

/// A `switch` that jumps to the cases.
pub(crate) fn switch(
    selector: &str,
    cases: &[(i64, u64)],
    default: Option<u64>,
    indent: &str,
) -> String {
    let mut out = format!("{indent}switch ({selector}) {{\n");
    for (value, target) in cases {
        out.push_str(&format!(
            "{indent}    case {value}: goto loc_{target:08x};\n"
        ));
    }
    match default {
        Some(target) => out.push_str(&format!("{indent}    default: goto loc_{target:08x};\n")),
        // The bounds check in front of it leaves no other value.
        None => out.push_str(&format!("{indent}    default: __builtin_unreachable();\n")),
    }
    out.push_str(&format!("{indent}}}\n"));
    out
}

pub(crate) fn leave_through(
    func: &IrFunction,
    target: &IrExpr,
    text: &str,
    indent: &str,
) -> String {
    if !is_tail_call_register(target) {
        let note = c_comment(&format!("indirect branch -> {text}"));
        format!("{indent}{note}\n{indent}__builtin_trap();\n")
    } else if func.ret_type == IrType::Void {
        format!("{indent}((void(*)(void))(uintptr_t){text})();\n{indent}return;\n")
    } else {
        format!("{indent}return ((int64_t(*)(void))(uintptr_t){text})();\n")
    }
}

/// `extern` declarations for the functions these blocks call.
pub(crate) fn declare_calls<'a>(
    func: &IrFunction,
    blocks: impl IntoIterator<Item = &'a crate::decompiler::ir::IrBlock>,
) -> String {
    let mut names: Vec<&str> = Vec::new();
    for stmt in blocks.into_iter().flat_map(|block| &block.stmts) {
        if let IrStmt::Call {
            name: Some(name), ..
        } = stmt
        {
            let name = name.as_str();
            // A function that calls itself is declared by its own definition.
            if is_valid_c_ident(name)
                && !looks_like_register_name(name)
                && name != func.name
                && !names.contains(&name)
            {
                names.push(name);
            }
        }
    }
    let mut out = String::new();
    for name in names {
        match known_proto(name) {
            Some(proto) => out.push_str(&format!("extern {proto};\n")),
            None => out.push_str(&format!("extern int64_t {name}();\n")),
        }
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// Names that gcc treats as built-ins: declaring them variadically would
/// conflict, so they get their real libc prototypes instead.
/// How many arguments the C library function `name` takes, when the table has
/// it and it is not variadic.
pub(crate) fn libc_arity(name: &str) -> Option<usize> {
    let (_, prototype) = LIBC_PROTO.iter().find(|(known, _)| *known == name)?;
    let from = prototype.find('(')? + 1;
    let inside = prototype.get(from..prototype.rfind(')')?)?.trim();
    match inside {
        "void" | "" => Some(0),
        _ if inside.contains("...") || inside.contains('(') => None,
        _ => Some(inside.split(',').count()),
    }
}

const LIBC_PROTO: &[(&str, &str)] = &[
    (
        "memcpy",
        "void *memcpy(void *, const void *, unsigned long)",
    ),
    (
        "memmove",
        "void *memmove(void *, const void *, unsigned long)",
    ),
    ("memset", "void *memset(void *, int, unsigned long)"),
    (
        "memcmp",
        "int memcmp(const void *, const void *, unsigned long)",
    ),
    ("strlen", "unsigned long strlen(const char *)"),
    ("strcpy", "char *strcpy(char *, const char *)"),
    (
        "strncpy",
        "char *strncpy(char *, const char *, unsigned long)",
    ),
    ("strcat", "char *strcat(char *, const char *)"),
    ("strcmp", "int strcmp(const char *, const char *)"),
    (
        "strncmp",
        "int strncmp(const char *, const char *, unsigned long)",
    ),
    ("memchr", "void *memchr(const void *, int, unsigned long)"),
    (
        "strncat",
        "char *strncat(char *, const char *, unsigned long)",
    ),
    ("strchr", "char *strchr(const char *, int)"),
    ("strrchr", "char *strrchr(const char *, int)"),
    ("strstr", "char *strstr(const char *, const char *)"),
    ("strdup", "char *strdup(const char *)"),
    ("malloc", "void *malloc(unsigned long)"),
    ("calloc", "void *calloc(unsigned long, unsigned long)"),
    ("realloc", "void *realloc(void *, unsigned long)"),
    ("free", "void free(void *)"),
    ("abort", "void abort(void)"),
    ("exit", "void exit(int)"),
    ("puts", "int puts(const char *)"),
    ("printf", "int printf(const char *, ...)"),
    ("sprintf", "int sprintf(char *, const char *, ...)"),
    (
        "snprintf",
        "int snprintf(char *, unsigned long, const char *, ...)",
    ),
];

fn known_proto(name: &str) -> Option<&'static str> {
    LIBC_PROTO
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, proto)| *proto)
}

/// True for plain register-shaped names (x0, w19, q8, v3): a call "name" like
/// this is an indirect call through a local register, not a symbol.
pub(crate) fn looks_like_register_name(s: &str) -> bool {
    let lower = s.to_lowercase();
    let b = lower.as_bytes();
    b.len() >= 2
        && matches!(b[0], b'x' | b'w' | b'q' | b'v' | b'd' | b's' | b'h' | b'b')
        && b[1..].iter().all(|c| c.is_ascii_digit())
        && s.chars()
            .next()
            .map(|c| c.is_ascii_lowercase())
            .unwrap_or(false)
}

/// Returns true if `s` is a syntactically valid C identifier that can appear as a
/// function name in emitted C. Rejects C++ demangled names like
/// "operator new(unsigned long)" which contain characters invalid in C identifiers.
pub(crate) fn is_valid_c_ident(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut chars = s.chars();
    let first = chars.next().unwrap();
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    for c in chars {
        if !(c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
    }
    true
}

/// C library memory and string functions whose canonical prototypes take
/// pointer arguments. When emitting calls to these, we must NOT wrap the
/// arguments in `(uint64_t)(uintptr_t)` casts, because the compiler will
/// reject the resulting integer-typed arguments under -Wint-conversion.
fn is_libc_memory_fn(name: &str) -> bool {
    matches!(
        name,
        "memcpy"
            | "memmove"
            | "memset"
            | "memcmp"
            | "memchr"
            | "strlen"
            | "strcpy"
            | "strncpy"
            | "strcat"
            | "strncat"
            | "strcmp"
            | "strncmp"
            | "strchr"
            | "strrchr"
            | "strstr"
            | "strdup"
            | "__memcpy_chk"
            | "__memmove_chk"
            | "__memset_chk"
            | "__strcpy_chk"
            | "__strncpy_chk"
    )
}

/// Canonical minimum argument count for a libc memory/string function.
/// Used to pad calls where the lifter failed to recover all argument
/// registers (which otherwise emits e.g. `memcpy()` — a hard compile error).
fn libc_arg_count(name: &str) -> usize {
    match name {
        "memcpy" | "memmove" | "memcmp" | "strncpy" | "strncat" | "strncmp" => 3,
        "memset" | "memchr" | "strcpy" | "strcat" | "strcmp" | "strchr" | "strrchr" | "strstr"
        | "strdup" => 2,
        "strlen" => 1,
        "__memcpy_chk" | "__memmove_chk" => 4,
        "__memset_chk" | "__strncpy_chk" => 4,
        "__strcpy_chk" => 3,
        _ => 1,
    }
}

/// Return the C cast prefix for argument N of a libc memory function.
/// Pointer positions get `(void*)`; scalar/size positions get `(uintptr_t)`.
/// memset/memchr have an `int` second argument; the memcpy and str families
/// follow the (pointer, pointer, …) pattern.
fn libc_arg_cast(name: &str, position: usize) -> &'static str {
    match name {
        "memset" | "__memset_chk" | "memchr" => match position {
            0 => "(void*)",
            1 => "(int)",
            _ => "(uintptr_t)",
        },
        _ => match position {
            0 | 1 => "(void*)",
            _ => "(uintptr_t)",
        },
    }
}

/// Inline comment naming a JNI version constant.
fn jni_version_comment(val: u64) -> Option<&'static str> {
    match val {
        0x0001_0006 => Some("/* JNI_VERSION_1_6 */"),
        0x0001_0004 => Some("/* JNI_VERSION_1_4 */"),
        _ => None,
    }
}

/// Inline comment naming the JNI vtable slot a load reads, given the interface
/// behind the function's first argument.
fn jni_slot_comment(offset: u64, ctx: JniCtx, is_64: bool) -> Option<String> {
    match ctx {
        // The JavaVM table only has a name for GetEnv at 0x30 on 64-bit (slot 6).
        JniCtx::Vm => (offset == 0x30).then(|| "JavaVM->GetEnv".to_string()),
        JniCtx::Env => crate::jni_resolver::resolve_jni_offset(offset, is_64)
            .map(|name| format!("JNI: {name}")),
        JniCtx::None => None,
    }
}

/// If `r` is a sub-register of a wider parent register, return the parent name
/// and the C cast that narrows the parent to this sub-register's width.
///
/// AArch64: w0..w30 → x0..x30 truncated to uint32_t
/// x86_64:  eax/ebx/ecx/edx/esi/edi/ebp/esp → rax/rbx/rcx/rdx/rsi/rdi/rbp/rsp
///          r8d..r15d → r8..r15 (all truncate to uint32_t)
///          and their 16- and 8-bit parts
pub(crate) fn sub_register_info(r: &str) -> Option<(String, &'static str)> {
    let r_lower = r.to_lowercase();

    // AArch64 wN → xN
    if r_lower.starts_with('w') && r_lower.len() > 1 {
        let tail = &r_lower[1..];
        if tail.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(n) = tail.parse::<usize>() {
                if n < 31 {
                    return Some((format!("x{}", n), "(uint32_t)"));
                }
            }
        }
    }

    // x86_64 32-bit → 64-bit
    let map: &[(&str, &str)] = &[
        ("eax", "rax"),
        ("ebx", "rbx"),
        ("ecx", "rcx"),
        ("edx", "rdx"),
        ("esi", "rsi"),
        ("edi", "rdi"),
        ("ebp", "rbp"),
        ("esp", "rsp"),
        ("r8d", "r8"),
        ("r9d", "r9"),
        ("r10d", "r10"),
        ("r11d", "r11"),
        ("r12d", "r12"),
        ("r13d", "r13"),
        ("r14d", "r14"),
        ("r15d", "r15"),
    ];
    for (sub, parent) in map {
        if r_lower == *sub {
            return Some((parent.to_string(), "(uint32_t)"));
        }
    }

    // x86 16-bit and low 8-bit parts. `sp` and `bp` are left out: `sp` is also
    // the ARM stack pointer.
    let part = match r_lower.as_str() {
        "ax" => ("rax", "(uint16_t)"),
        "bx" => ("rbx", "(uint16_t)"),
        "cx" => ("rcx", "(uint16_t)"),
        "dx" => ("rdx", "(uint16_t)"),
        "si" => ("rsi", "(uint16_t)"),
        "di" => ("rdi", "(uint16_t)"),
        "al" => ("rax", "(uint8_t)"),
        "bl" => ("rbx", "(uint8_t)"),
        "cl" => ("rcx", "(uint8_t)"),
        "dl" => ("rdx", "(uint8_t)"),
        "sil" => ("rsi", "(uint8_t)"),
        "dil" => ("rdi", "(uint8_t)"),
        // Read as `(uint8_t)(rax >> 8)`, see `high_byte`.
        "ah" => ("rax", "(uint8_t)"),
        "bh" => ("rbx", "(uint8_t)"),
        "ch" => ("rcx", "(uint8_t)"),
        "dh" => ("rdx", "(uint8_t)"),
        other => {
            let number = other
                .strip_prefix('r')
                .and_then(|t| t.strip_suffix(['b', 'w']))
                .and_then(|n| n.parse::<u32>().ok())
                .filter(|n| (8..16).contains(n))?;
            let cast = if other.ends_with('b') {
                "(uint8_t)"
            } else {
                "(uint16_t)"
            };
            return Some((format!("r{number}"), cast));
        }
    };
    Some((part.0.to_string(), part.1))
}

fn high_byte(r: &str) -> bool {
    matches!(r, "ah" | "bh" | "ch" | "dh")
}

/// The assignment `sub = value` written on the full register `parent`. A 32-bit
/// write clears the upper half; an 8- or 16-bit write keeps the other bits.
pub(crate) fn sub_register_write(sub: &str, parent: &str, value: &str) -> String {
    let sub = sub.to_lowercase();
    match sub_register_info(&sub) {
        Some((_, "(uint32_t)")) => format!("{parent} = (uint64_t)(uint32_t)({value})"),
        Some(_) if high_byte(&sub) => {
            format!("{parent} = ({parent} & ~0xff00LL) | ((int64_t)(uint8_t)({value}) << 8)")
        }
        Some((_, cast)) => {
            let mask = if cast == "(uint8_t)" {
                "0xffLL"
            } else {
                "0xffffLL"
            };
            format!("{parent} = ({parent} & ~{mask}) | {cast}({value})")
        }
        None => format!("{parent} = {value}"),
    }
}

// Returns true for POSIX thread functions. Their canonical prototypes take
// pointer types (pthread_t*, const pthread_attr_t*, function pointer, void*)
// that don't line up with the generic `(uint64_t)(uintptr_t)` arg wrapper the
// emitter applies to unresolved calls. For the pthread family we instead
// emit a function-pointer cast against a `uint64_t`-arg prototype:
//
//     ((int64_t(*)(uint64_t, ...))(uintptr_t)pthread_create)(a0, a1, a2, x3)
//
// This preserves the exact argument values and compiles cleanly under
// -Werror without changing the observable call semantics.
fn is_pthread_fn(name: &str) -> bool {
    name.starts_with("pthread_")
}
