//! AArch64 (ARM64) Instruction Lifter into Architecture-Independent IR.

use crate::decompiler::arch::ArchKind;
use crate::decompiler::ir::{BinaryOp, IrExpr, IrStmt, IrType, UnaryOp};
use crate::decompiler::lifters::{flags, InstructionLifter};
use crate::elf_parser::ElfContext;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, Default)]
pub struct ArgLiveness {
    pub written: u8,
}

pub struct Arm64Lifter {
    pub last_cmp: Option<IrExpr>,
    pub adrp_pages: HashMap<String, u64>,
    pub prologue_done: bool,
    pub arg_live: ArgLiveness,
    /// Set by `ccmp`: the condition under which `last_cmp` was made, and the
    /// flags (`nzcv`) that hold otherwise.
    chained: Option<(IrExpr, u64)>,
    /// Registers holding a constant built by `mov`, for `movk`.
    constants: HashMap<String, u64>,
    /// Registers holding `tpidr_el0`, and those the stack guard was read into.
    thread_pointers: HashSet<String>,
    guards: HashSet<String>,
}

impl Arm64Lifter {
    pub fn new() -> Self {
        Self {
            last_cmp: None,
            adrp_pages: HashMap::new(),
            prologue_done: false,
            arg_live: ArgLiveness::default(),
            chained: None,
            constants: HashMap::new(),
            thread_pointers: HashSet::new(),
            guards: HashSet::new(),
        }
    }
}

impl Default for Arm64Lifter {
    fn default() -> Self {
        Self::new()
    }
}

impl InstructionLifter for Arm64Lifter {
    fn reset_state(&mut self) {
        self.last_cmp = None;
        self.prologue_done = false;
        self.arg_live.written = 0;
        self.chained = None;
        self.constants.clear();
        self.guards.clear();
    }

    fn pending_flags(&mut self) -> Vec<&mut IrExpr> {
        let chained = self.chained.iter_mut().map(|(cond, _)| cond);
        self.last_cmp.iter_mut().chain(chained).collect()
    }

    fn lift(
        &mut self,
        ctx: &ElfContext,
        _address: u64,
        mnemonic: &str,
        op_str: &str,
        _insn_bytes: &[u8],
    ) -> Vec<IrStmt> {
        let mnem = mnemonic.trim();
        if flags::writes_flags(ArchKind::AArch64, mnem) && !mnem.starts_with("ccm") {
            self.chained = None;
        }
        let access = mnem.starts_with("ld") || mnem.starts_with("st");
        let update = if access {
            flags::base_update(op_str)
        } else {
            None
        };
        let mut stmts = match &update {
            Some((ops, _)) => self.lift_one(ctx, mnemonic, ops),
            None => self.lift_one(ctx, mnemonic, op_str),
        };
        if let Some((_, step)) = &update {
            if matches!(stmts.as_slice(), [IrStmt::Asm(_)]) {
                stmts = vec![IrStmt::Asm(format!("{mnem} {}", op_str.trim()))];
            } else if let Some((base, step)) = step {
                stmts.push(flags::update_base(base, *step, IrType::Int64));
            }
        }
        self.forget_written(mnem, &stmts);
        stmts
    }
}

impl Arm64Lifter {
    /// The condition `suffix` names, or `None` when the flags are not known.
    fn known_cond(&self, suffix: &str) -> Option<IrExpr> {
        let suffix = suffix.trim();
        let cond = flags::condition(&self.last_cmp, flags::arm_cc(suffix));
        if flags::is_unknown(&cond) {
            return None;
        }
        let Some((first, nzcv)) = &self.chained else {
            return Some(cond);
        };
        let bit = |n: u64| nzcv >> n & 1 != 0;
        let (n, z, c, v) = (bit(3), bit(2), bit(1), bit(0));
        let otherwise = match suffix {
            "eq" => z,
            "ne" => !z,
            "hs" | "cs" => c,
            "lo" | "cc" => !c,
            "mi" => n,
            "pl" => !n,
            "hi" => c && !z,
            "ls" => !c || z,
            "ge" => n == v,
            "lt" => n != v,
            "gt" => !z && n == v,
            "le" => z || n != v,
            _ => return None,
        };
        Some(IrExpr::Ternary {
            cond: Box::new(first.clone()),
            true_val: Box::new(cond),
            false_val: Box::new(IrExpr::Const(u64::from(otherwise))),
            ty: IrType::Int8,
        })
    }

    /// What was known about a register ends when it is written.
    fn forget_written(&mut self, mnem: &str, stmts: &[IrStmt]) {
        for stmt in stmts {
            let IrStmt::Assign {
                dst: IrExpr::Reg(r, _),
                src,
            } = stmt
            else {
                continue;
            };
            let reg = ArchKind::AArch64.normalize_sub_register(r);
            self.adrp_pages.remove(&reg);
            self.thread_pointers.remove(&reg);
            self.guards.remove(&reg);
            self.constants.remove(&reg);
            if matches!(mnem, "mov" | "movk" | "movn" | "movz") {
                if let IrExpr::Const(value) = *src {
                    let narrow = r.starts_with('w');
                    let value = if narrow { value & 0xffff_ffff } else { value };
                    self.constants.insert(reg, value);
                }
            }
        }
        if matches!(mnem, "bl" | "blr" | "blx") {
            // A call keeps only the callee-saved registers.
            self.adrp_pages
                .retain(|r, _| ArchKind::AArch64.is_callee_saved(r));
            self.thread_pointers
                .retain(|r| ArchKind::AArch64.is_callee_saved(r));
        }
    }

    fn lift_one(&mut self, ctx: &ElfContext, mnemonic: &str, op_str: &str) -> Vec<IrStmt> {
        let mnem = mnemonic.trim();
        let ops = op_str.trim();

        // Check if any branch/jump/call terminates the prologue region
        let is_branch_or_call = mnem.starts_with('b')
            || mnem.starts_with("cb")
            || mnem.starts_with("tb")
            || mnem == "ret";

        // Prologue / epilogue / frame handling (prologue region only)
        if !self.prologue_done {
            if (mnem == "sub" || mnem == "add") && ops.starts_with("sp, sp") {
                return Vec::new();
            }
            if (mnem == "stp" || mnem == "ldp")
                && ops.contains("[sp")
                && (ops.contains("x29, x30")
                    || ops.contains("x19, x20")
                    || ops.contains("x21, x22"))
            {
                return Vec::new();
            }
            if mnem == "add" && ops.starts_with("x29, sp") {
                return Vec::new();
            }
            if mnem == "paciasp" || mnem == "autiasp" {
                return Vec::new();
            }
            if (mnem == "str" || mnem == "ldr" || mnem == "stur" || mnem == "ldur")
                && (ops.starts_with("x28,") || ops.starts_with("x27,") || ops.starts_with("x26,"))
                && ops.contains("[sp")
            {
                return Vec::new();
            }
            // Stack guard: bionic keeps it at `tpidr_el0 + 0x28`. The frame slot
            // it is copied to and the check before the return are left out too.
            if mnem == "mrs" && ops.contains("tpidr_el0") {
                if let Some((reg, _)) = ops.split_once(',') {
                    self.thread_pointers.insert(reg.trim().to_lowercase());
                }
                return Vec::new();
            }
            if let ("ldr" | "ldur", Some((reg, address))) = (mnem, ops.split_once(',')) {
                let base = address
                    .trim()
                    .strip_prefix('[')
                    .and_then(|a| a.strip_suffix(", #0x28]"));
                let guard = base.is_some_and(|b| self.thread_pointers.contains(b));
                let saved = matches!(
                    address.trim(),
                    "[x29, #-8]" | "[x29, #-0x8]" | "[x29, -8]" | "[x29, -0x8]"
                ) && !self.guards.is_empty();
                if guard || saved {
                    let reg = reg.trim().to_lowercase();
                    self.thread_pointers.remove(&reg);
                    self.adrp_pages.remove(&reg);
                    self.guards.insert(reg);
                    return Vec::new();
                }
            }
            if let ("str" | "stur", Some((reg, address))) = (mnem, ops.split_once(',')) {
                if self.guards.contains(reg.trim()) && address.contains("[x29, ") {
                    return Vec::new();
                }
            }
            if let ("cmp", Some((left, right))) = (mnem, ops.split_once(',')) {
                if self.guards.contains(left.trim()) && self.guards.contains(right.trim()) {
                    self.last_cmp = None;
                    return Vec::new();
                }
            }
        }

        // Epilogues put `sp` back from the frame pointer.
        if ops == "sp, x29" && mnem == "mov"
            || matches!(mnem, "sub" | "add")
                && (ops.starts_with("sp, x29, #") || ops.starts_with("sp, sp, #"))
        {
            return Vec::new();
        }
        if is_branch_or_call {
            self.prologue_done = true;
        }

        let stmts = match mnem {
            // Control Flow
            "ret" | "bx" if ops == "lr" || ops.is_empty() => {
                vec![IrStmt::Return(None)]
            }
            "brk" | "ud2" => {
                vec![IrStmt::Trap]
            }
            "b" => {
                if let Some(target) = parse_target_addr(ops) {
                    if let Some(sym) = ctx.syms_map.get(&target) {
                        let name = sym.demangled.as_deref().unwrap_or(sym.sym.as_str());
                        vec![
                            IrStmt::Call {
                                target: IrExpr::Const(target),
                                name: Some(name.to_string()),
                                args: Vec::new(),
                                ret_dst: None,
                            },
                            IrStmt::Return(None),
                        ]
                    } else {
                        vec![IrStmt::Branch { cond: None, target }]
                    }
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "br" => {
                vec![IrStmt::IndirectBranch {
                    target: IrExpr::reg(ops.trim(), IrType::Int64),
                }]
            }
            "bl" | "blx" => {
                let target = parse_target_addr(ops).unwrap_or(0);
                let name = ctx
                    .syms_map
                    .get(&target)
                    .map(|s| s.demangled.as_deref().unwrap_or(s.sym.as_str()).to_string());
                self.last_cmp = None;
                let arg_regs = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
                let mut args = Vec::new();
                for (i, &r) in arg_regs.iter().enumerate() {
                    if (self.arg_live.written & (1 << i)) != 0 {
                        args.push(IrExpr::reg(r, IrType::Int64));
                    } else {
                        break;
                    }
                }
                self.arg_live.written = 0;
                let ret_dst = match (&name, ctx.syms_map.get(&target)) {
                    (Some(n), _) if is_void_callee(n) => None,
                    (_, Some(sym)) if sym.size > 0 && is_void_callee(&sym.sym) => None,
                    (None, None) => None,
                    _ => Some(IrExpr::reg("x0", IrType::Int64)),
                };
                vec![IrStmt::Call {
                    target: IrExpr::Const(target),
                    name,
                    args,
                    ret_dst,
                }]
            }
            "blr" => {
                let call_reg = ops.trim();
                self.last_cmp = None;
                let arg_regs = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
                let mut written_count = 0;
                for (i, &_r) in arg_regs.iter().enumerate() {
                    if (self.arg_live.written & (1 << i)) != 0 {
                        written_count = i + 1;
                    } else {
                        break;
                    }
                }
                // Indirect call: callee signature unknown, but on ARM64 AAPCS
                // the standard argument registers are x0-x3. If the caller
                // wrote nothing, it is forwarding its own parameters. Emit at
                // least 4 arg slots so the incoming registers appear in the
                // call site. Extend if the caller wrote more than 4.
                let arg_count = if written_count == 0 { 4 } else { written_count };
                let args: Vec<IrExpr> = arg_regs
                    .iter()
                    .take(arg_count)
                    .map(|&r| IrExpr::reg(r, IrType::Int64))
                    .collect();
                self.arg_live.written = 0;
                // Always assign the return value to x0. Dropping it causes
                // callers that read x0/w0 afterward to see stale data and take
                // wrong branches (e.g. env->RegisterNatives returns a status
                // code that the caller checks immediately).
                vec![IrStmt::Call {
                    target: IrExpr::reg(call_reg, IrType::Int64),
                    name: None,
                    args,
                    ret_dst: Some(IrExpr::reg("x0", IrType::Int64)),
                }]
            }

            // Comparisons
            "cmp" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let r1 = IrExpr::reg(parts[0], IrType::Int64);
                    let r2 = parse_operand(parts[1], IrType::Int64);
                    self.last_cmp = Some(IrExpr::Binary(
                        BinaryOp::Eq,
                        Box::new(r1),
                        Box::new(r2),
                        IrType::Int8,
                    ));
                }
                Vec::new()
            }
            "cmn" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    // CMN Rn, <op> sets flags on Rn + op, i.e. it behaves like
                    // CMP Rn, -op. The operand may be a register (common:
                    // `cmn x0, x1`) — the old code forced it through
                    // parse_imm_num and silently produced Const(0) for a
                    // register, emitting a bogus `Rn == 0` condition.
                    let r1 = IrExpr::reg(parts[0], IrType::Int64);
                    let r2 = if let Ok(imm) = parse_imm_num(clean_imm(parts[1]).as_str()) {
                        IrExpr::Const(imm.wrapping_neg())
                    } else {
                        IrExpr::Unary(
                            UnaryOp::Neg,
                            Box::new(parse_operand(parts[1], IrType::Int64)),
                            IrType::Int64,
                        )
                    };
                    self.last_cmp = Some(IrExpr::Binary(
                        BinaryOp::Eq,
                        Box::new(r1),
                        Box::new(r2),
                        IrType::Int8,
                    ));
                }
                Vec::new()
            }
            "tst" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let r1 = IrExpr::reg(parts[0], IrType::Int64);
                    let r2 = parse_operand(parts[1], IrType::Int64);
                    let band =
                        IrExpr::Binary(BinaryOp::And, Box::new(r1), Box::new(r2), IrType::Int64);
                    self.last_cmp = Some(IrExpr::Binary(
                        BinaryOp::Eq,
                        Box::new(band),
                        Box::new(IrExpr::Const(0)),
                        IrType::Int8,
                    ));
                }
                Vec::new()
            }

            // Conditional Branches. When the condition is not known the edge is
            // still kept, with a condition that says so; dropping it would make
            // the structurer see code that falls through.
            m if m.starts_with("b.") => {
                let cond = self.known_cond(&m[2..]).unwrap_or_else(flags::unknown);
                match parse_target_addr(ops) {
                    Some(target) => vec![IrStmt::Branch {
                        cond: Some(cond),
                        target,
                    }],
                    None => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
                }
            }
            "cbz" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let reg = IrExpr::reg(parts[0], IrType::Int64);
                    let target = parse_target_addr(parts[1]).unwrap_or(0);
                    let cond = IrExpr::Binary(
                        BinaryOp::Eq,
                        Box::new(reg),
                        Box::new(IrExpr::Const(0)),
                        IrType::Int8,
                    );
                    vec![IrStmt::Branch {
                        cond: Some(cond),
                        target,
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "cbnz" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let reg = IrExpr::reg(parts[0], IrType::Int64);
                    let target = parse_target_addr(parts[1]).unwrap_or(0);
                    let cond = IrExpr::Binary(
                        BinaryOp::Ne,
                        Box::new(reg),
                        Box::new(IrExpr::Const(0)),
                        IrType::Int8,
                    );
                    vec![IrStmt::Branch {
                        cond: Some(cond),
                        target,
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "tbz" | "tbnz" => {
                let is_tbnz = mnem == "tbnz";
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let reg = IrExpr::reg(parts[0], IrType::Int64);
                    let Ok(bit @ 0..=63) = parse_imm_num(parts[1]) else {
                        return vec![IrStmt::Asm(format!("{} {}", mnem, ops))];
                    };
                    let target = parse_target_addr(parts[2]).unwrap_or(0);
                    let mask = 1u64 << bit;
                    let bit_and = IrExpr::Binary(
                        BinaryOp::And,
                        Box::new(reg),
                        Box::new(IrExpr::Const(mask)),
                        IrType::Int64,
                    );
                    let op = if is_tbnz { BinaryOp::Ne } else { BinaryOp::Eq };
                    let cond = IrExpr::Binary(
                        op,
                        Box::new(bit_and),
                        Box::new(IrExpr::Const(0)),
                        IrType::Int8,
                    );
                    vec![IrStmt::Branch {
                        cond: Some(cond),
                        target,
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }

            // Conditional Selects (CSEL, CSET, CINC, CSINC, CSINV, CSNEG, CSETM)
            "csel" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 4 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    match self.known_cond(parts[3]) {
                        Some(cond) => {
                            let dst = IrExpr::reg(parts[0], ty);
                            // parse_operand handles wzr/xzr → Const(0); IrExpr::reg does not.
                            let t_val = parse_operand(parts[1], ty);
                            let f_val = parse_operand(parts[2], ty);
                            vec![IrStmt::Assign {
                                dst,
                                src: IrExpr::Ternary {
                                    cond: Box::new(cond),
                                    true_val: Box::new(t_val),
                                    false_val: Box::new(f_val),
                                    ty,
                                },
                            }]
                        }
                        None => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
                    }
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "cset" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    match self.known_cond(parts[1]) {
                        Some(cond) => {
                            let dst = IrExpr::reg(parts[0], ty);
                            vec![IrStmt::Assign {
                                dst,
                                src: IrExpr::Ternary {
                                    cond: Box::new(cond),
                                    true_val: Box::new(IrExpr::Const(1)),
                                    false_val: Box::new(IrExpr::Const(0)),
                                    ty,
                                },
                            }]
                        }
                        None => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
                    }
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "cinc" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    match self.known_cond(parts[2]) {
                        Some(cond) => {
                            let dst = IrExpr::reg(parts[0], ty);
                            let src = parse_operand(parts[1], ty);
                            let incremented = IrExpr::Binary(
                                BinaryOp::Add,
                                Box::new(src.clone()),
                                Box::new(IrExpr::Const(1)),
                                ty,
                            );
                            vec![IrStmt::Assign {
                                dst,
                                src: IrExpr::Ternary {
                                    cond: Box::new(cond),
                                    true_val: Box::new(incremented),
                                    false_val: Box::new(src),
                                    ty,
                                },
                            }]
                        }
                        None => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
                    }
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "csinc" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 4 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    match self.known_cond(parts[3]) {
                        Some(cond) => {
                            let dst = IrExpr::reg(parts[0], ty);
                            let t_val = parse_operand(parts[1], ty);
                            let f_src = parse_operand(parts[2], ty);
                            let f_val = match f_src {
                                IrExpr::Const(c) => IrExpr::Const(c.wrapping_add(1)),
                                other => IrExpr::Binary(
                                    BinaryOp::Add,
                                    Box::new(other),
                                    Box::new(IrExpr::Const(1)),
                                    ty,
                                ),
                            };
                            vec![IrStmt::Assign {
                                dst,
                                src: IrExpr::Ternary {
                                    cond: Box::new(cond),
                                    true_val: Box::new(t_val),
                                    false_val: Box::new(f_val),
                                    ty,
                                },
                            }]
                        }
                        None => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
                    }
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "csinv" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 4 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    match self.known_cond(parts[3]) {
                        Some(cond) => {
                            let dst = IrExpr::reg(parts[0], ty);
                            let t_val = parse_operand(parts[1], ty);
                            let f_src = parse_operand(parts[2], ty);
                            let f_val = IrExpr::Unary(UnaryOp::Not, Box::new(f_src), ty);
                            vec![IrStmt::Assign {
                                dst,
                                src: IrExpr::Ternary {
                                    cond: Box::new(cond),
                                    true_val: Box::new(t_val),
                                    false_val: Box::new(f_val),
                                    ty,
                                },
                            }]
                        }
                        None => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
                    }
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "csneg" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 4 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    match self.known_cond(parts[3]) {
                        Some(cond) => {
                            let dst = IrExpr::reg(parts[0], ty);
                            let t_val = parse_operand(parts[1], ty);
                            let f_src = parse_operand(parts[2], ty);
                            let f_val = IrExpr::Unary(UnaryOp::Neg, Box::new(f_src), ty);
                            vec![IrStmt::Assign {
                                dst,
                                src: IrExpr::Ternary {
                                    cond: Box::new(cond),
                                    true_val: Box::new(t_val),
                                    false_val: Box::new(f_val),
                                    ty,
                                },
                            }]
                        }
                        None => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
                    }
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "csetm" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    match self.known_cond(parts[1]) {
                        Some(cond) => {
                            let dst = IrExpr::reg(parts[0], ty);
                            let all_ones = match ty {
                                IrType::Int32 => IrExpr::Const(0xffff_ffff),
                                _ => IrExpr::Const(0xffff_ffff_ffff_ffff),
                            };
                            vec![IrStmt::Assign {
                                dst,
                                src: IrExpr::Ternary {
                                    cond: Box::new(cond),
                                    true_val: Box::new(all_ones),
                                    false_val: Box::new(IrExpr::Const(0)),
                                    ty,
                                },
                            }]
                        }
                        None => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
                    }
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "mul" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], ty);
                    let r1 = parse_operand(parts[1], ty);
                    let r2 = parse_operand(parts[2], ty);
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(BinaryOp::Mul, Box::new(r1), Box::new(r2), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }

            // ADRP + ADD / Constant Folding
            "adrp" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let reg = parts[0].to_lowercase();
                    // The first page of a small library is printed as `0`.
                    let page = parse_imm_num(parts[1]).ok();
                    if let Some(page) = page.or_else(|| parse_target_addr(parts[1])) {
                        self.adrp_pages.insert(reg, page);
                    }
                }
                Vec::new()
            }
            "adr" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int64);
                    let src = if let Some(target) = parse_target_addr(parts[1]) {
                        if let Some(str_val) = resolve_rodata_string(ctx, target) {
                            IrExpr::StringLit(str_val)
                        } else {
                            IrExpr::Const(target)
                        }
                    } else {
                        parse_operand(parts[1], IrType::Int64)
                    };
                    vec![IrStmt::Assign { dst, src }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }

            // Arithmetic & Logic
            "add" | "adds" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let dst_ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], dst_ty);
                    let src_name = parts[1].to_lowercase();
                    let imm = clean_imm(parts[2]);

                    let dst_lower = parts[0].to_lowercase();
                    if let Some(&page) = self.adrp_pages.get(&src_name) {
                        if let IrExpr::Const(offset_val) = parse_operand(&imm, dst_ty) {
                            let resolved = page.wrapping_add(offset_val);
                            if src_name == dst_lower {
                                self.adrp_pages.remove(&src_name);
                            }
                            let src_expr = if let Some(s) = resolve_rodata_string(ctx, resolved) {
                                IrExpr::StringLit(s)
                            } else {
                                IrExpr::Const(resolved)
                            };
                            mark_arm64_arg_written(parts[0], &mut self.arg_live);
                            return vec![IrStmt::Assign { dst, src: src_expr }];
                        }
                    }

                    let lhs = parse_operand(parts[1], dst_ty);
                    let rhs = parse_operand(parts[2], dst_ty);
                    if mnem == "adds" {
                        self.last_cmp = Some(flags::after_add(
                            ArchKind::AArch64,
                            &dst,
                            &lhs,
                            &rhs,
                            dst_ty,
                        ));
                    }
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(BinaryOp::Add, Box::new(lhs), Box::new(rhs), dst_ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "sub" | "subs" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let dst_ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], dst_ty);
                    let lhs = parse_operand(parts[1], dst_ty);
                    let rhs = parse_operand(parts[2], dst_ty);
                    if mnem == "subs" {
                        self.last_cmp = Some(flags::after_subtract(
                            ArchKind::AArch64,
                            &dst,
                            &lhs,
                            &rhs,
                            dst_ty,
                        ));
                    }
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(BinaryOp::Sub, Box::new(lhs), Box::new(rhs), dst_ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "neg" | "negs" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let dst_ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], dst_ty);
                    let src = parse_operand(parts[1], dst_ty);
                    if mnem == "negs" {
                        let zero = IrExpr::Const(0);
                        self.last_cmp = Some(flags::after_subtract(
                            ArchKind::AArch64,
                            &dst,
                            &zero,
                            &src,
                            dst_ty,
                        ));
                    }
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Unary(UnaryOp::Neg, Box::new(src), dst_ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "mvn" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let dst_ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], dst_ty);
                    let src = parse_operand(parts[1], dst_ty);
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Unary(UnaryOp::Not, Box::new(src), dst_ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "madd" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 4 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], ty);
                    let r1 = parse_operand(parts[1], ty);
                    let r2 = parse_operand(parts[2], ty);
                    let r3 = parse_operand(parts[3], ty);
                    let mul = IrExpr::Binary(BinaryOp::Mul, Box::new(r1), Box::new(r2), ty);
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(BinaryOp::Add, Box::new(mul), Box::new(r3), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "msub" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 4 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], ty);
                    let r1 = parse_operand(parts[1], ty);
                    let r2 = parse_operand(parts[2], ty);
                    let r3 = parse_operand(parts[3], ty);
                    let mul = IrExpr::Binary(BinaryOp::Mul, Box::new(r1), Box::new(r2), ty);
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(BinaryOp::Sub, Box::new(r3), Box::new(mul), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "sdiv" | "udiv" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], ty);
                    let lhs = parse_operand(parts[1], ty);
                    let rhs = parse_operand(parts[2], ty);
                    let op = if mnem == "sdiv" {
                        BinaryOp::DivS
                    } else {
                        BinaryOp::DivU
                    };
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(op, Box::new(lhs), Box::new(rhs), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "and" | "orr" | "eor" | "lsl" | "lsr" | "asr" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], ty);
                    let lhs = parse_operand(parts[1], ty);
                    let rhs = parse_operand(parts[2], ty);
                    let op = match mnem {
                        "and" => BinaryOp::And,
                        "orr" => BinaryOp::Or,
                        "eor" => BinaryOp::Xor,
                        "lsl" => BinaryOp::Shl,
                        "lsr" => BinaryOp::ShrU,
                        "asr" => BinaryOp::ShrS,
                        _ => BinaryOp::And,
                    };
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(op, Box::new(lhs), Box::new(rhs), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }

            // Register Moves & Constant Loading
            "mov" | "fmov" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let dst_ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], dst_ty);
                    let src = parse_operand(parts[1], dst_ty);
                    self.adrp_pages.remove(&parts[0].to_lowercase());
                    vec![IrStmt::Assign { dst, src }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "fadd" | "fsub" | "fmul" | "fdiv" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], ty);
                    let lhs = parse_operand(parts[1], ty);
                    let rhs = parse_operand(parts[2], ty);
                    let op = match mnem {
                        "fadd" => BinaryOp::Add,
                        "fsub" => BinaryOp::Sub,
                        "fmul" => BinaryOp::Mul,
                        "fdiv" => BinaryOp::DivS,
                        _ => BinaryOp::Add,
                    };
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(op, Box::new(lhs), Box::new(rhs), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "fcmp" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let r1 = IrExpr::reg(parts[0], ty);
                    let r2 = parse_operand(parts[1], ty);
                    self.last_cmp =
                        Some(IrExpr::Binary(BinaryOp::Eq, Box::new(r1), Box::new(r2), ty));
                }
                Vec::new()
            }
            "fmadd" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 4 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], ty);
                    let r1 = parse_operand(parts[1], ty);
                    let r2 = parse_operand(parts[2], ty);
                    let r3 = parse_operand(parts[3], ty);
                    let mul = IrExpr::Binary(BinaryOp::Mul, Box::new(r1), Box::new(r2), ty);
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(BinaryOp::Add, Box::new(mul), Box::new(r3), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "fmsub" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 4 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], ty);
                    let r1 = parse_operand(parts[1], ty);
                    let r2 = parse_operand(parts[2], ty);
                    let r3 = parse_operand(parts[3], ty);
                    let mul = IrExpr::Binary(BinaryOp::Mul, Box::new(r1), Box::new(r2), ty);
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(BinaryOp::Sub, Box::new(r3), Box::new(mul), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "movi" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    // SIMD/FP vector destinations (v0.2d, q0, d0, s0 lanes) can't be modeled as scalar C.
                    // The '.' in 'v0.2d' would produce an invalid C identifier if emitted as a variable.
                    if parts[0].starts_with('v')
                        || parts[0].starts_with('q')
                        || parts[0].contains('.')
                    {
                        return vec![IrStmt::Asm(format!("{} {}", mnem, ops))];
                    }
                    let ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], ty);
                    let val = clean_imm(parts[1]);
                    if val.chars().all(|c| c == '0' || c == '#') {
                        vec![IrStmt::Assign {
                            dst,
                            src: IrExpr::Const(0),
                        }]
                    } else {
                        vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                    }
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "movk" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() >= 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int64);
                    let val = parse_imm_num(clean_imm(parts[1]).as_str()).unwrap_or(0);
                    let shift = if parts.len() >= 3 && parts[2].contains("lsl") {
                        clean_imm(parts[2].trim_start_matches("lsl").trim())
                            .parse::<u64>()
                            .unwrap_or(0)
                    } else {
                        0
                    };
                    let shifted_val = val << shift;
                    let hole = !(0xffffu64 << shift);
                    let reg = ArchKind::AArch64.normalize_sub_register(parts[0]);
                    if let Some(known) = self.constants.get(&reg) {
                        return vec![IrStmt::Assign {
                            dst,
                            src: IrExpr::Const(known & hole | shifted_val),
                        }];
                    }
                    let kept = IrExpr::Binary(
                        BinaryOp::And,
                        Box::new(dst.clone()),
                        Box::new(IrExpr::Const(hole)),
                        IrType::Int64,
                    );
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::Or,
                            Box::new(kept),
                            Box::new(IrExpr::Const(shifted_val)),
                            IrType::Int64,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }

            // Type Extensions (UXTB, UXTH, UXTW, SXTB, SXTH, SXTW, SBFIZ, UBFIZ)
            "uxtb" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int64);
                    let src = parse_operand(parts[1], IrType::Int64);
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::And,
                            Box::new(src),
                            Box::new(IrExpr::Const(0xff)),
                            IrType::Int64,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "uxth" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int64);
                    let src = parse_operand(parts[1], IrType::Int64);
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::And,
                            Box::new(src),
                            Box::new(IrExpr::Const(0xffff)),
                            IrType::Int64,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "uxtw" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int64);
                    let src = parse_operand(parts[1], IrType::Int64);
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::And,
                            Box::new(src),
                            Box::new(IrExpr::Const(0xffff_ffff)),
                            IrType::Int64,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "sxtb" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int64);
                    let src = parse_operand(parts[1], IrType::Int64);
                    let shl = IrExpr::Binary(
                        BinaryOp::Shl,
                        Box::new(src),
                        Box::new(IrExpr::Const(56)),
                        IrType::Int64,
                    );
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::ShrS,
                            Box::new(shl),
                            Box::new(IrExpr::Const(56)),
                            IrType::Int64,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "sxth" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int64);
                    let src = parse_operand(parts[1], IrType::Int64);
                    let shl = IrExpr::Binary(
                        BinaryOp::Shl,
                        Box::new(src),
                        Box::new(IrExpr::Const(48)),
                        IrType::Int64,
                    );
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::ShrS,
                            Box::new(shl),
                            Box::new(IrExpr::Const(48)),
                            IrType::Int64,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "sxtw" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int64);
                    let src = parse_operand(parts[1], IrType::Int64);
                    let shl = IrExpr::Binary(
                        BinaryOp::Shl,
                        Box::new(src),
                        Box::new(IrExpr::Const(32)),
                        IrType::Int64,
                    );
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::ShrS,
                            Box::new(shl),
                            Box::new(IrExpr::Const(32)),
                            IrType::Int64,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "ubfiz" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 4 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], ty);
                    let src = parse_operand(parts[1], ty);
                    let lsb = parse_imm_num(clean_imm(parts[2]).as_str()).unwrap_or(0);
                    let width = parse_imm_num(clean_imm(parts[3]).as_str()).unwrap_or(0);
                    let mask = if width >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << width).saturating_sub(1)
                    };
                    let masked = IrExpr::Binary(
                        BinaryOp::And,
                        Box::new(src),
                        Box::new(IrExpr::Const(mask)),
                        ty,
                    );
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::Shl,
                            Box::new(masked),
                            Box::new(IrExpr::Const(lsb)),
                            ty,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "sbfiz" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 4 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], ty);
                    let src = parse_operand(parts[1], ty);
                    let lsb = parse_imm_num(clean_imm(parts[2]).as_str()).unwrap_or(0);
                    let width = parse_imm_num(clean_imm(parts[3]).as_str()).unwrap_or(0);
                    let bit_size = ty.size_bytes() as u64 * 8;
                    let shift_amt = bit_size.saturating_sub(width);
                    let shl = IrExpr::Binary(
                        BinaryOp::Shl,
                        Box::new(src),
                        Box::new(IrExpr::Const(shift_amt)),
                        ty,
                    );
                    let s_ext = IrExpr::Binary(
                        BinaryOp::ShrS,
                        Box::new(shl),
                        Box::new(IrExpr::Const(shift_amt)),
                        ty,
                    );
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::Shl,
                            Box::new(s_ext),
                            Box::new(IrExpr::Const(lsb)),
                            ty,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }

            "ands" | "bic" | "bics" | "orn" | "eon" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], ty);
                    let lhs = parse_operand(parts[1], ty);
                    let mut rhs = parse_operand(parts[2], ty);
                    if mnem != "ands" {
                        rhs = IrExpr::Unary(UnaryOp::Not, Box::new(rhs), ty);
                    }
                    let op = match mnem {
                        "orn" => BinaryOp::Or,
                        "eon" => BinaryOp::Xor,
                        _ => BinaryOp::And,
                    };
                    if mnem.ends_with('s') {
                        self.last_cmp =
                            Some(flags::compare(dst.clone(), IrExpr::Const(0), IrType::Int8));
                    }
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(op, Box::new(lhs), Box::new(rhs), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            // Compares only when the condition holds, else sets the flags to
            // the given value: `a > 3 && b < 9`.
            "ccmp" | "ccmn" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                let first = parts.get(3).and_then(|cc| self.known_cond(cc));
                let nzcv = parts.get(2).map(|n| parse_operand(n, IrType::Int64));
                if let (Some(first), Some(IrExpr::Const(nzcv))) = (first, nzcv) {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let left = parse_operand(parts[0], ty);
                    let mut right = parse_operand(parts[1], ty);
                    if mnem == "ccmn" {
                        right = flags::negated(&right);
                    }
                    self.last_cmp = Some(flags::compare(left, right, IrType::Int8));
                    self.chained = Some((first, nzcv));
                } else {
                    self.last_cmp = None;
                    self.chained = None;
                }
                Vec::new()
            }
            m if m.starts_with("fccmp") || matches!(m, "adcs" | "sbcs" | "ngcs") => {
                self.last_cmp = None;
                vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
            }
            "cneg" | "cinv" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                let cond = parts.get(2).and_then(|cc| self.known_cond(cc));
                if let Some(cond) = cond {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let src = parse_operand(parts[1], ty);
                    let op = if mnem == "cneg" {
                        UnaryOp::Neg
                    } else {
                        UnaryOp::Not
                    };
                    vec![IrStmt::Assign {
                        dst: IrExpr::reg(parts[0], ty),
                        src: IrExpr::Ternary {
                            cond: Box::new(cond),
                            true_val: Box::new(IrExpr::Unary(op, Box::new(src.clone()), ty)),
                            false_val: Box::new(src),
                            ty,
                        },
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "ror" | "extr" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                let ty = infer_arm64_reg_type(parts[0]);
                let count = parts.last().map(|n| parse_operand(n, ty));
                match (count, parts.len()) {
                    (Some(IrExpr::Const(n)), 3 | 4) if n > 0 => {
                        let bits = ty.size_bytes() as u64 * 8;
                        let low = parse_operand(parts[parts.len() - 2], ty);
                        let high = parse_operand(parts[1], ty);
                        let part = |op, value, n| {
                            Box::new(IrExpr::Binary(
                                op,
                                Box::new(value),
                                Box::new(IrExpr::Const(n)),
                                ty,
                            ))
                        };
                        vec![IrStmt::Assign {
                            dst: IrExpr::reg(parts[0], ty),
                            src: IrExpr::Binary(
                                BinaryOp::Or,
                                part(BinaryOp::ShrU, low, n),
                                part(BinaryOp::Shl, high, bits.saturating_sub(n)),
                                ty,
                            ),
                        }]
                    }
                    _ => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
                }
            }
            "ubfx" | "sbfx" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                let number = |i: usize| match parts.get(i).map(|n| parse_operand(n, IrType::Int64))
                {
                    Some(IrExpr::Const(n)) => Some(n),
                    _ => None,
                };
                if let (Some(lsb), Some(width)) = (number(2), number(3)) {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let bits = ty.size_bytes() as u64 * 8;
                    let src = parse_operand(parts[1], ty);
                    let shift = |op, value, n| {
                        IrExpr::Binary(op, Box::new(value), Box::new(IrExpr::Const(n)), ty)
                    };
                    let value = if mnem == "ubfx" {
                        let mask = u64::MAX >> (64 - width.clamp(1, 64));
                        IrExpr::Binary(
                            BinaryOp::And,
                            Box::new(shift(BinaryOp::ShrU, src, lsb)),
                            Box::new(IrExpr::Const(mask)),
                            ty,
                        )
                    } else {
                        let up = shift(BinaryOp::Shl, src, bits.saturating_sub(lsb + width));
                        shift(BinaryOp::ShrS, up, bits.saturating_sub(width))
                    };
                    vec![IrStmt::Assign {
                        dst: IrExpr::reg(parts[0], ty),
                        src: value,
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "bfi" | "bfxil" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                let number = |i: usize| match parts.get(i).map(|n| parse_operand(n, IrType::Int64))
                {
                    Some(IrExpr::Const(n)) => Some(n),
                    _ => None,
                };
                if let (Some(lsb @ 0..=63), Some(width @ 1..=64)) = (number(2), number(3)) {
                    let ty = infer_arm64_reg_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], ty);
                    let src = parse_operand(parts[1], ty);
                    let mask = u64::MAX >> (64 - width);
                    let binary = |op, value: IrExpr, n| {
                        if n == 0 {
                            return value;
                        }
                        IrExpr::Binary(op, Box::new(value), Box::new(IrExpr::Const(n)), ty)
                    };
                    // `bfi` puts the low bits of the source at `lsb`; `bfxil`
                    // puts the bits at `lsb` into the low end.
                    let (hole, field) = if mnem == "bfi" {
                        let low = binary(BinaryOp::And, src, mask);
                        (mask << lsb, binary(BinaryOp::Shl, low, lsb))
                    } else {
                        let down = binary(BinaryOp::ShrU, src, lsb);
                        (mask, binary(BinaryOp::And, down, mask))
                    };
                    let hole = match ty {
                        IrType::Int32 => !hole & 0xffff_ffff,
                        _ => !hole,
                    };
                    let kept = IrExpr::Binary(
                        BinaryOp::And,
                        Box::new(dst.clone()),
                        Box::new(IrExpr::Const(hole)),
                        ty,
                    );
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(BinaryOp::Or, Box::new(kept), Box::new(field), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "smull" | "umull" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let ty = IrType::Int64;
                    let factor = |i: usize| {
                        let reg = parse_operand(parts[i], IrType::Int32);
                        Box::new(if mnem == "smull" {
                            flags::sign_extend(reg, 32, ty)
                        } else {
                            reg
                        })
                    };
                    vec![IrStmt::Assign {
                        dst: IrExpr::reg(parts[0], ty),
                        src: IrExpr::Binary(BinaryOp::Mul, factor(1), factor(2), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "ldrsw" | "ldrsh" | "ldrsb" | "ldursw" | "ldursh" | "ldursb" => {
                let (ty, bits) = match mnem.as_bytes().last() {
                    Some(b'w') => (IrType::Int32, 32),
                    Some(b'h') => (IrType::Int16, 16),
                    _ => (IrType::Int8, 8),
                };
                if let Some((reg, address)) = ops.split_once(',') {
                    let ptr = Box::new(parse_mem_expr(address.trim(), &self.adrp_pages));
                    vec![IrStmt::Assign {
                        dst: IrExpr::reg(reg.trim(), infer_arm64_reg_type(reg)),
                        src: flags::sign_extend(IrExpr::Load { ptr, ty }, bits, IrType::Int64),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }

            // Memory Loads & Stores
            "ldr" | "ldrb" | "ldrh" | "ldur" | "ldurb" | "ldurh" | "ldar" | "ldarb" | "ldarh" => {
                if ops.starts_with('q') {
                    return vec![IrStmt::Asm(format!("{} {}", mnem, ops))];
                }
                let ty = match mnem {
                    "ldrb" | "ldurb" | "ldarb" => IrType::Int8,
                    "ldrh" | "ldurh" | "ldarh" => IrType::Int16,
                    _ if ops.starts_with('d') => IrType::Float64,
                    _ if ops.starts_with('s') => IrType::Float32,
                    _ if ops.starts_with('w') => IrType::Int32,
                    _ => IrType::Int64,
                };

                let parts: Vec<&str> = ops.splitn(2, ',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], ty);
                    let ptr_expr = parse_mem_expr(parts[1], &self.adrp_pages);
                    self.adrp_pages.remove(&parts[0].to_lowercase());
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Load {
                            ptr: Box::new(ptr_expr),
                            ty,
                        },
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "str" | "strb" | "strh" | "stur" | "sturb" | "sturh" | "stlr" | "stlrb" | "stlrh" => {
                if ops.starts_with('q') {
                    return vec![IrStmt::Asm(format!("{} {}", mnem, ops))];
                }
                let ty = match mnem {
                    "strb" | "sturb" | "stlrb" => IrType::Int8,
                    "strh" | "sturh" | "stlrh" => IrType::Int16,
                    _ if ops.starts_with('d') => IrType::Float64,
                    _ if ops.starts_with('s') => IrType::Float32,
                    _ if ops.starts_with('w') => IrType::Int32,
                    _ => IrType::Int64,
                };

                let parts: Vec<&str> = ops.splitn(2, ',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let src = parse_operand(parts[0], ty);
                    let ptr_expr = parse_mem_expr(parts[1], &self.adrp_pages);
                    vec![IrStmt::Store {
                        ptr: ptr_expr,
                        val: src,
                        ty,
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "ldp" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() >= 3 {
                    if parts[0].starts_with('q') || parts[1].starts_with('q') {
                        return vec![IrStmt::Asm(format!("{} {}", mnem, ops))];
                    }
                    let ty = match infer_arm64_reg_type(parts[0]) {
                        _ if parts[0].ends_with("zr") => infer_arm64_reg_type(parts[1]),
                        ty => ty,
                    };
                    let step = ty.size_bytes() as u64;

                    let r1 = IrExpr::reg(parts[0], ty);
                    let r2 = parse_operand(parts[1], ty);
                    let mem_raw = parts[2..].join(",");
                    let ptr_expr = parse_mem_expr(&mem_raw, &self.adrp_pages);

                    let ptr2 = IrExpr::Binary(
                        BinaryOp::Add,
                        Box::new(ptr_expr.clone()),
                        Box::new(IrExpr::Const(step)),
                        IrType::Int64,
                    );
                    // `ldp x0, x1, [x0]`: the base is read twice, so load over
                    // it last.
                    let over_base = parts[2].trim_matches(['[', ']']) == parts[0];
                    let mut loads = vec![
                        IrStmt::Assign {
                            dst: r1,
                            src: IrExpr::Load {
                                ptr: Box::new(ptr_expr),
                                ty,
                            },
                        },
                        IrStmt::Assign {
                            dst: r2,
                            src: IrExpr::Load {
                                ptr: Box::new(ptr2),
                                ty,
                            },
                        },
                    ];
                    if over_base {
                        loads.reverse();
                    }
                    loads
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "stp" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() >= 3 {
                    if parts[0].starts_with('q') || parts[1].starts_with('q') {
                        return vec![IrStmt::Asm(format!("{} {}", mnem, ops))];
                    }
                    let ty = match infer_arm64_reg_type(parts[0]) {
                        _ if parts[0].ends_with("zr") => infer_arm64_reg_type(parts[1]),
                        ty => ty,
                    };
                    let step = ty.size_bytes() as u64;

                    let r1 = parse_operand(parts[0], ty);
                    let r2 = parse_operand(parts[1], ty);
                    let mem_raw = parts[2..].join(",");
                    let ptr_expr = parse_mem_expr(&mem_raw, &self.adrp_pages);

                    let ptr2 = IrExpr::Binary(
                        BinaryOp::Add,
                        Box::new(ptr_expr.clone()),
                        Box::new(IrExpr::Const(step)),
                        IrType::Int64,
                    );
                    vec![
                        IrStmt::Store {
                            ptr: ptr_expr,
                            val: r1,
                            ty,
                        },
                        IrStmt::Store {
                            ptr: ptr2,
                            val: r2,
                            ty,
                        },
                    ]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }

            // Landing pads and return-address signing do not change the result.
            "nop" | "bti" | "paciasp" | "autiasp" | "pacibsp" | "autibsp" | "xpaclri" => Vec::new(),
            _ => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
        };

        for s in &stmts {
            if let IrStmt::Assign {
                dst: IrExpr::Reg(r, _),
                ..
            } = s
            {
                mark_arm64_arg_written(r.as_str(), &mut self.arg_live);
            }
        }

        stmts
    }
}

fn clean_imm(s: &str) -> String {
    let t = s.trim();
    if let Some(stripped) = t.strip_prefix('#') {
        stripped.to_string()
    } else {
        t.to_string()
    }
}

fn parse_imm_num(s: &str) -> Result<u64, ()> {
    let t = s.trim().trim_start_matches('#');
    if t.starts_with("0x") || t.starts_with("0X") {
        u64::from_str_radix(&t[2..], 16).map_err(|_| ())
    } else {
        t.parse::<u64>().map_err(|_| ())
    }
}

fn parse_target_addr(op_str: &str) -> Option<u64> {
    for part in op_str.split(',') {
        let trimmed = part.trim().trim_start_matches('#');
        if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
            if let Ok(addr) = u64::from_str_radix(&trimmed[2..], 16) {
                return Some(addr);
            }
        } else if let Ok(addr) = u64::from_str_radix(trimmed, 16) {
            if addr > 0x1000 {
                return Some(addr);
            }
        }
    }
    None
}

fn parse_operand(s: &str, ty: IrType) -> IrExpr {
    if let Some((reg, modifier)) = s.split_once(',') {
        let value = parse_operand(reg, ty);
        return match flags::arm_modified(value, modifier, ty) {
            Some(value) => value,
            None => IrExpr::reg(s, ty),
        };
    }
    let t = clean_imm(s);
    if t == "xzr" || t == "wzr" {
        return IrExpr::Const(0);
    }
    if let Ok(c) = parse_imm_num(&t) {
        return IrExpr::Const(c);
    }
    if let Some(Ok(c)) = t.strip_prefix('-').map(parse_imm_num) {
        return IrExpr::Const(c.wrapping_neg());
    }
    if t.parse::<f64>().is_ok() {
        return IrExpr::StringLit(t);
    }
    IrExpr::reg(&t, ty)
}

fn mark_arm64_arg_written(r: &str, arg_live: &mut ArgLiveness) {
    let r_lower = r.to_lowercase();
    match r_lower.as_str() {
        "x0" | "w0" => arg_live.written |= 1 << 0,
        "x1" | "w1" => arg_live.written |= 1 << 1,
        "x2" | "w2" => arg_live.written |= 1 << 2,
        "x3" | "w3" => arg_live.written |= 1 << 3,
        "x4" | "w4" => arg_live.written |= 1 << 4,
        "x5" | "w5" => arg_live.written |= 1 << 5,
        "x6" | "w6" => arg_live.written |= 1 << 6,
        "x7" | "w7" => arg_live.written |= 1 << 7,
        _ => {}
    }
}

fn is_void_callee(sym: &str) -> bool {
    matches!(
        sym,
        "free"
            | "abort"
            | "__stack_chk_fail"
            | "pthread_mutex_lock"
            | "pthread_mutex_unlock"
            | "__cxa_finalize"
            | "__android_log_print"
            | "dummy_callee"
    ) || sym.contains("void")
}

fn parse_mem_expr(ops: &str, adrp_pages: &HashMap<String, u64>) -> IrExpr {
    let t = ops.trim().trim_end_matches('!');
    if t.starts_with('[') && t.ends_with(']') {
        let inner = &t[1..t.len() - 1];
        let parts: Vec<&str> = inner.split(',').map(|s| s.trim()).collect();
        let base_name = parts[0].to_lowercase();

        let base_expr = if let Some(&page) = adrp_pages.get(&base_name) {
            IrExpr::Const(page)
        } else {
            IrExpr::reg(parts[0], IrType::Int64)
        };

        if parts.len() == 1 {
            base_expr
        } else if parts.len() == 3 {
            let idx_reg = parts[1].trim();
            let idx_ty = infer_arm64_reg_type(idx_reg);
            let idx_expr = IrExpr::reg(idx_reg, idx_ty);
            let scaled_idx = flags::arm_modified(idx_expr, parts[2], IrType::Int64)
                .unwrap_or_else(|| IrExpr::reg(inner, IrType::Int64));
            IrExpr::Binary(
                BinaryOp::Add,
                Box::new(base_expr),
                Box::new(scaled_idx),
                IrType::Int64,
            )
        } else {
            let off_str = clean_imm(parts[1]);
            let (is_neg, mag_str) = match off_str.strip_prefix('-') {
                Some(rest) => (true, rest.to_string()),
                None => (false, off_str.clone()),
            };
            let Ok(mag) = parse_imm_num(&mag_str) else {
                // `[x0, x1]`
                return IrExpr::Binary(
                    BinaryOp::Add,
                    Box::new(base_expr),
                    Box::new(parse_operand(parts[1], IrType::Int64)),
                    IrType::Int64,
                );
            };
            if is_neg {
                IrExpr::Binary(
                    BinaryOp::Sub,
                    Box::new(base_expr),
                    Box::new(IrExpr::Const(mag)),
                    IrType::Int64,
                )
            } else {
                IrExpr::Binary(
                    BinaryOp::Add,
                    Box::new(base_expr),
                    Box::new(IrExpr::Const(mag)),
                    IrType::Int64,
                )
            }
        }
    } else {
        IrExpr::reg(ops, IrType::Int64)
    }
}

fn resolve_rodata_string(ctx: &ElfContext, vaddr: u64) -> Option<String> {
    let offset = ctx.vaddr_to_offset(vaddr)? as usize;
    if offset >= ctx.raw.len() {
        return None;
    }
    let slice = &ctx.raw[offset..];
    let null_pos = slice.iter().position(|&b| b == 0)?;
    if !(2..=80).contains(&null_pos) {
        return None;
    }
    let candidate = &slice[..null_pos];
    if candidate.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        let s = std::str::from_utf8(candidate).ok()?;
        return Some(crate::decompiler::c_string_literal(s));
    }
    None
}

fn infer_arm64_reg_type(reg: &str) -> IrType {
    let r = reg.to_lowercase();
    if r.starts_with('w') {
        IrType::Int32
    } else if r.starts_with('x') {
        IrType::Int64
    } else if r.starts_with('s') {
        IrType::Float32
    } else if r.starts_with('d') {
        IrType::Float64
    } else if r.starts_with('q') {
        IrType::Int128
    } else {
        IrType::Int64
    }
}
