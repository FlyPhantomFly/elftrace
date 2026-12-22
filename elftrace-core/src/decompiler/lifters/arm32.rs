//! ARMv7 / Thumb-2 (32-bit ARM) Instruction Lifter into Architecture-Independent IR.

use crate::decompiler::arch::ArchKind;
use crate::decompiler::ir::{BinaryOp, IrExpr, IrStmt, IrType, UnaryOp};
use crate::decompiler::lifters::{flags, InstructionLifter};
use crate::decompiler::structuring::regions::negate_condition;
use crate::elf_parser::ElfContext;

#[derive(Debug, Clone, Copy, Default)]
pub struct ArgLiveness {
    pub written: u8,
}

pub struct Arm32Lifter {
    pub last_cmp: Option<IrExpr>,
    pub arg_live: ArgLiveness,
    pub prologue_done: bool,
    /// The instruction just lifted set `last_cmp` itself.
    flags_stated: bool,
    /// The frame pointer, once the prologue has set it.
    frame: Option<String>,
    /// Set by a compare that ran conditionally (`cmp; cmpne`): the condition
    /// it ran under and the compare that holds otherwise.
    chained: Option<(IrExpr, IrExpr)>,
}

impl Arm32Lifter {
    pub fn new() -> Self {
        Self {
            last_cmp: None,
            flags_stated: false,
            frame: None,
            chained: None,
            arg_live: ArgLiveness::default(),
            prologue_done: false,
        }
    }
}

impl Default for Arm32Lifter {
    fn default() -> Self {
        Self::new()
    }
}

impl InstructionLifter for Arm32Lifter {
    fn reset_state(&mut self) {
        self.last_cmp = None;
        self.chained = None;
        self.frame = None;
        self.arg_live.written = 0;
        self.prologue_done = false;
    }

    fn pending_flags(&mut self) -> Vec<&mut IrExpr> {
        let chained = self.chained.iter_mut().flat_map(|(a, b)| [a, b]);
        self.last_cmp.iter_mut().chain(chained).collect()
    }

    fn lift(
        &mut self,
        ctx: &ElfContext,
        address: u64,
        mnemonic: &str,
        op_str: &str,
        insn_bytes: &[u8],
    ) -> Vec<IrStmt> {
        let mnem = mnemonic.trim();
        if let Some(cc) = conditional_return(mnem, op_str) {
            let cond = self.condition(cc);
            if !flags::is_unknown(&cond) {
                return vec![
                    IrStmt::Branch {
                        cond: Some(negate_condition(cond)),
                        target: address + insn_bytes.len() as u64,
                    },
                    IrStmt::Return(None),
                ];
            }
        }
        if let Some(target) = table_branch(address, mnem, op_str) {
            self.prologue_done = true;
            return vec![IrStmt::IndirectBranch { target }];
        }
        let access = mnem.starts_with("ldr") || mnem.starts_with("str");
        let update = if access {
            flags::base_update(op_str)
        } else {
            None
        };
        let before = self.last_cmp.clone();
        let ran_if = mnem
            .strip_prefix("cmp")
            .map(|cc| cc.trim_end_matches(".w"))
            .filter(|cc| flags::arm_cc(cc).is_some())
            .map(|cc| self.condition(cc))
            .filter(|cond| self.chained.is_none() && !flags::is_unknown(cond));
        let mut stmts = match &update {
            Some((ops, _)) => self.lift_one(ctx, mnemonic, ops),
            None => self.lift_one(ctx, mnemonic, op_str),
        };
        if let Some((_, step)) = &update {
            let plain = matches!(
                mnem.split('.').next(),
                Some("ldr" | "ldrb" | "ldrh" | "str" | "strb" | "strh")
            );
            if !plain || matches!(stmts.as_slice(), [IrStmt::Asm(_)]) {
                stmts = vec![IrStmt::Asm(format!("{mnem} {}", op_str.trim()))];
            } else if let Some((base, step)) = step {
                stmts.push(flags::update_base(base, *step, IrType::Int32));
            }
        }
        // The arms for `cmp`, `adds` and the like state their own flags; for
        // the other `s` forms only the result is known.
        let base = mnem.split('.').next().unwrap_or("");
        if flags::writes_flags(ArchKind::Arm32, mnem) {
            self.chained = None;
        }
        if let (Some(cond), Some(before), Some(_)) = (ran_if, before, &self.last_cmp) {
            self.chained = Some((cond, before));
        } else if flags::writes_flags(ArchKind::Arm32, mnem) && !self.flags_stated {
            self.last_cmp = match stmts.as_slice() {
                [IrStmt::Assign { dst, .. }] if base.ends_with('s') => Some(flags::compare(
                    dst.clone(),
                    IrExpr::Const(0),
                    flags::RESULT_ONLY,
                )),
                _ => None,
            };
        }
        stmts
    }
}

/// The condition of a return that only sometimes happens, such as `bxhi lr` or
/// `popeq {r4, pc}`.
pub(crate) fn conditional_return<'a>(mnemonic: &'a str, operands: &str) -> Option<&'a str> {
    let mnemonic = mnemonic.trim().trim_end_matches(".w");
    let cc = if operands.trim() == "lr" {
        mnemonic.strip_prefix("bx")
    } else if operands.contains("pc}") {
        mnemonic.strip_prefix("pop")
    } else {
        None
    }?;
    flags::arm_cc(cc).is_some().then_some(cc)
}

/// Where `tbb [pc, r0]` and `tbh [pc, r0, lsl #1]` jump: twice the entry
/// behind the instruction, or behind the table's register when it is not `pc`.
fn table_branch(address: u64, mnemonic: &str, operands: &str) -> Option<IrExpr> {
    let (ty, shift) = match mnemonic {
        "tbb" => (IrType::Int8, 0),
        "tbh" => (IrType::Int16, 1),
        _ => return None,
    };
    let inner = operands.trim().strip_prefix('[')?.strip_suffix(']')?;
    let mut parts = inner.split(',').map(str::trim);
    let (base, index) = (parts.next()?, parts.next()?);
    let word = IrType::Int32;
    let binary = |op, l, r| IrExpr::Binary(op, Box::new(l), Box::new(r), word);
    let pc = IrExpr::Const(address + 4);
    let table = if base == "pc" {
        pc.clone()
    } else {
        IrExpr::reg(base, word)
    };
    let index = IrExpr::reg(index, word);
    let index = binary(BinaryOp::Shl, index, IrExpr::Const(shift));
    let ptr = Box::new(binary(BinaryOp::Add, table, index));
    let entry = IrExpr::Load { ptr, ty };
    let distance = binary(BinaryOp::Shl, entry, IrExpr::Const(1));
    Some(binary(BinaryOp::Add, pc, distance))
}

impl Arm32Lifter {
    /// The condition `suffix` tests, or the unknown one.
    fn condition(&self, suffix: &str) -> IrExpr {
        let cc = flags::arm_cc(suffix);
        let cond = flags::condition(&self.last_cmp, cc);
        let Some((ran, before)) = &self.chained else {
            return cond;
        };
        let otherwise = flags::condition(&Some(before.clone()), cc);
        if flags::is_unknown(&cond) || flags::is_unknown(&otherwise) {
            return flags::unknown();
        }
        IrExpr::Ternary {
            cond: Box::new(ran.clone()),
            true_val: Box::new(cond),
            false_val: Box::new(otherwise),
            ty: IrType::Int8,
        }
    }

    fn lift_one(&mut self, ctx: &ElfContext, mnemonic: &str, op_str: &str) -> Vec<IrStmt> {
        let mnem_raw = mnemonic.trim();
        // Normalize Thumb-2 wide (.w) and narrow (.n) suffixes
        let mnem_clean = mnem_raw
            .strip_suffix(".w")
            .or_else(|| mnem_raw.strip_suffix(".n"))
            .unwrap_or(mnem_raw);

        // Normalize ARM conditional instruction suffixes inside IT blocks (cmpne -> cmp, moveq -> mov, mlagt -> mla)
        let base = match mnem_clean.len() {
            5 if !mnem_clean.starts_with("smm") => 3,
            // `movwlt`, `addseq`, `ldrbne`
            6 if [
                "movw", "movt", "adds", "subs", "ldrb", "ldrh", "strb", "strh", "uxtb", "uxth",
            ]
            .iter()
            .any(|m| mnem_clean.starts_with(m)) =>
            {
                4
            }
            // `blne`, `bxeq`
            4 if mnem_clean.starts_with("bl") || mnem_clean.starts_with("bx") => 2,
            _ => 0,
        };
        let (mnem, cond_code) = if base > 0
            && !mnem_clean.starts_with("movk")
            && !mnem_clean.starts_with("movz")
            && (base == 4 || !mnem_clean.starts_with("movt"))
        {
            let cond = &mnem_clean[base..];
            match cond {
                "eq" | "ne" | "cs" | "cc" | "mi" | "pl" | "vs" | "vc" | "hi" | "ls" | "ge"
                | "lt" | "gt" | "le" | "hs" | "lo" => (&mnem_clean[..base], Some(cond)),
                _ => (mnem_clean, None),
            }
        } else {
            (mnem_clean, None)
        };

        let ops = op_str.trim();
        // A compare that runs only sometimes leaves flags nobody can state.
        self.flags_stated = cond_code.is_none()
            && (matches!(mnem, "cmp" | "cmn" | "tst" | "adds" | "subs")
                || mnem.starts_with("vcmp"));

        // `it`, `itt`, `ite`, ...
        if mnem.starts_with("it") && mnem[2..].trim_matches(['t', 'e']).is_empty() {
            return Vec::new();
        }

        let is_branch_or_call = mnem.starts_with('b')
            || mnem.starts_with('j')
            || mnem.starts_with("cb")
            || mnem.starts_with("tb")
            || mnem == "call"
            || mnem == "ret"
            || mnem == "leave";

        // `addw` and `subw` are the forms with a 12-bit constant.
        let mnem = match mnem {
            "addw" => "add",
            "subw" => "sub",
            other => other,
        };
        // `sp` keeps the value it has once the frame is set up: its adjustments
        // are left out, and a frame pointer set before one moves up instead.
        let from_frame = ["sp, sp, #", "sp, #", "sp, r7, #", "sp, fp, #", "sp, r11, #"]
            .iter()
            .any(|p| ops.starts_with(p));
        if matches!(mnem, "add" | "sub") && from_frame && cond_code.is_none() {
            let size = ops
                .rsplit(',')
                .next()
                .map(|n| parse_operand(n, IrType::Int32));
            return match (&self.frame, size) {
                (Some(fp), Some(IrExpr::Const(n))) if mnem == "sub" && !self.prologue_done => {
                    vec![flags::update_base(fp, n as i64, IrType::Int32)]
                }
                _ => Vec::new(),
            };
        }
        if mnem == "mov" && matches!(ops, "sp, r7" | "sp, fp" | "sp, r11") {
            return Vec::new();
        }
        if !self.prologue_done && matches!(mnem, "mov" | "add") {
            if let Some((fp @ ("r7" | "fp" | "r11"), "sp")) = ops
                .split_once(", ")
                .map(|(d, s)| (d, s.split(',').next().unwrap_or("")))
            {
                self.frame = Some(fp.to_string());
            }
        }

        // Prologue / epilogue / frame handling
        if !self.prologue_done && cond_code.is_none() {
            if mnem == "push"
                && (ops.contains("lr")
                    || ops.contains("r7")
                    || ops.contains("r4")
                    || ops.contains("r5")
                    || ops.contains("r6")
                    || ops.contains("r8")
                    || ops.contains("r10")
                    || ops.contains("r11"))
            {
                return Vec::new();
            }
            if mnem == "pop"
                && !ops.contains("pc")
                && (ops.contains("fp")
                    || ops.contains("r7")
                    || ops.contains("r4")
                    || ops.contains("r5")
                    || ops.contains("r6")
                    || ops.contains("r8")
                    || ops.contains("r10")
                    || ops.contains("r11"))
            {
                return Vec::new();
            }
        }

        if is_branch_or_call {
            self.prologue_done = true;
        }

        // Read before the instruction changes the flags itself.
        let condition = cond_code.map(|cc| self.condition(cc));
        let stmts = match mnem {
            // Control Flow
            "bx" if ops == "lr" => {
                vec![IrStmt::Return(None)]
            }
            "bx" if cond_code.is_none() => vec![IrStmt::IndirectBranch {
                target: IrExpr::reg(ops, IrType::Int32),
            }],
            "pop" if ops.contains("pc") => vec![IrStmt::Return(None)],
            "blx" if ops.starts_with('r') => {
                let mut args = Vec::new();
                for (i, r) in ["r0", "r1", "r2", "r3"].into_iter().enumerate() {
                    if (self.arg_live.written & (1 << i)) == 0 {
                        break;
                    }
                    args.push(IrExpr::reg(r, IrType::Int32));
                }
                self.last_cmp = None;
                self.arg_live.written = 0;
                vec![IrStmt::Call {
                    target: IrExpr::reg(ops, IrType::Int32),
                    name: None,
                    args,
                    ret_dst: Some(IrExpr::reg("r0", IrType::Int32)),
                }]
            }
            "b" => {
                if let Some(target) = parse_target_addr(ops) {
                    vec![IrStmt::Branch { cond: None, target }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "bl" | "blx" => {
                let target = parse_target_addr(ops).unwrap_or(0);
                let name = ctx
                    .syms_map
                    .get(&target)
                    .map(|s| s.demangled.as_deref().unwrap_or(s.sym.as_str()).to_string());
                self.last_cmp = None;
                let arg_regs = ["r0", "r1", "r2", "r3"];
                let mut args = Vec::new();
                for (i, &r) in arg_regs.iter().enumerate() {
                    if (self.arg_live.written & (1 << i)) != 0 {
                        args.push(IrExpr::reg(r, IrType::Int32));
                    } else {
                        break;
                    }
                }
                self.arg_live.written = 0;
                vec![IrStmt::Call {
                    target: IrExpr::Const(target),
                    name,
                    args,
                    ret_dst: Some(IrExpr::reg("r0", IrType::Int32)),
                }]
            }

            // Comparisons
            "cmp" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let r1 = IrExpr::reg(parts[0], IrType::Int32);
                    let r2 = parse_operand(parts[1], IrType::Int32);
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
                    // CMN Rn, <op> sets flags on Rn + op (== CMP Rn, -op). The
                    // operand may be a register — the old code forced it through
                    // parse_imm_num and produced Const(0) for a register.
                    let r1 = IrExpr::reg(parts[0], IrType::Int32);
                    let r2 = if let Ok(imm) = parse_imm_num(clean_imm(parts[1]).as_str()) {
                        IrExpr::Const((imm as u32).wrapping_neg() as u64)
                    } else {
                        IrExpr::Unary(
                            UnaryOp::Neg,
                            Box::new(parse_operand(parts[1], IrType::Int32)),
                            IrType::Int32,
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
                    let r1 = IrExpr::reg(parts[0], IrType::Int32);
                    let r2 = parse_operand(parts[1], IrType::Int32);
                    let band =
                        IrExpr::Binary(BinaryOp::And, Box::new(r1), Box::new(r2), IrType::Int32);
                    self.last_cmp = Some(IrExpr::Binary(
                        BinaryOp::Eq,
                        Box::new(band),
                        Box::new(IrExpr::Const(0)),
                        IrType::Int8,
                    ));
                }
                Vec::new()
            }

            // Conditional Branches. The edge is kept even when the condition is
            // not known.
            m if m.len() == 3 + usize::from(m.starts_with("b."))
                && m.starts_with('b')
                && flags::arm_cc(&m[m.len() - 2..]).is_some() =>
            {
                let cond = self.condition(&m[m.len() - 2..]);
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
                    let reg = IrExpr::reg(parts[0], IrType::Int32);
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
                    let reg = IrExpr::reg(parts[0], IrType::Int32);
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

            // Register Moves & Arithmetic
            "mov" | "movs" | "movw" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int32);
                    let src = parse_operand(parts[1], IrType::Int32);
                    vec![IrStmt::Assign { dst, src }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "movt" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int32);
                    let val = parse_imm_num(clean_imm(parts[1]).as_str()).unwrap_or(0);
                    vec![IrStmt::Assign {
                        dst: dst.clone(),
                        src: IrExpr::Binary(
                            BinaryOp::Or,
                            Box::new(dst),
                            Box::new(IrExpr::Const((val << 16) & 0xFFFF0000)),
                            IrType::Int32,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "add" | "adds" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let dst = IrExpr::reg(parts[0], IrType::Int32);
                    let lhs = parse_operand(parts[1], IrType::Int32);
                    let rhs = parse_operand(parts[2], IrType::Int32);
                    if mnem == "adds" {
                        self.last_cmp = Some(flags::after_add(
                            ArchKind::Arm32,
                            &dst,
                            &lhs,
                            &rhs,
                            IrType::Int32,
                        ));
                    }
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::Add,
                            Box::new(lhs),
                            Box::new(rhs),
                            IrType::Int32,
                        ),
                    }]
                } else if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int32);
                    let rhs = parse_operand(parts[1], IrType::Int32);
                    if mnem == "adds" {
                        self.last_cmp = Some(flags::after_add(
                            ArchKind::Arm32,
                            &dst,
                            &dst,
                            &rhs,
                            IrType::Int32,
                        ));
                    }
                    vec![IrStmt::Assign {
                        dst: dst.clone(),
                        src: IrExpr::Binary(
                            BinaryOp::Add,
                            Box::new(dst),
                            Box::new(rhs),
                            IrType::Int32,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "sub" | "subs" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let dst = IrExpr::reg(parts[0], IrType::Int32);
                    let lhs = parse_operand(parts[1], IrType::Int32);
                    let rhs = parse_operand(parts[2], IrType::Int32);
                    if mnem == "subs" {
                        self.last_cmp = Some(flags::after_subtract(
                            ArchKind::Arm32,
                            &dst,
                            &lhs,
                            &rhs,
                            IrType::Int32,
                        ));
                    }
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::Sub,
                            Box::new(lhs),
                            Box::new(rhs),
                            IrType::Int32,
                        ),
                    }]
                } else if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int32);
                    let rhs = parse_operand(parts[1], IrType::Int32);
                    if mnem == "subs" {
                        self.last_cmp = Some(flags::after_subtract(
                            ArchKind::Arm32,
                            &dst,
                            &dst,
                            &rhs,
                            IrType::Int32,
                        ));
                    }
                    vec![IrStmt::Assign {
                        dst: dst.clone(),
                        src: IrExpr::Binary(
                            BinaryOp::Sub,
                            Box::new(dst),
                            Box::new(rhs),
                            IrType::Int32,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "mla" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 4 {
                    let dst = IrExpr::reg(parts[0], IrType::Int32);
                    let r1 = parse_operand(parts[1], IrType::Int32);
                    let r2 = parse_operand(parts[2], IrType::Int32);
                    let r3 = parse_operand(parts[3], IrType::Int32);
                    let mul =
                        IrExpr::Binary(BinaryOp::Mul, Box::new(r1), Box::new(r2), IrType::Int32);
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::Add,
                            Box::new(mul),
                            Box::new(r3),
                            IrType::Int32,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "mls" => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 4 {
                    let dst = IrExpr::reg(parts[0], IrType::Int32);
                    let r1 = parse_operand(parts[1], IrType::Int32);
                    let r2 = parse_operand(parts[2], IrType::Int32);
                    let r3 = parse_operand(parts[3], IrType::Int32);
                    let mul =
                        IrExpr::Binary(BinaryOp::Mul, Box::new(r1), Box::new(r2), IrType::Int32);
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::Sub,
                            Box::new(r3),
                            Box::new(mul),
                            IrType::Int32,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            // Data processing. Two operands mean the first is also the source.
            "and" | "ands" | "orr" | "orrs" | "eor" | "eors" | "bic" | "bics" | "orn" | "orns"
            | "lsl" | "lsls" | "lsr" | "lsrs" | "asr" | "asrs" | "mul" | "muls" | "rsb"
            | "rsbs" | "mvn" | "mvns" | "neg" | "negs" | "sdiv" | "udiv" => {
                let ty = IrType::Int32;
                let parts: Vec<&str> = flags::arm_operands(ops);
                let unary = matches!(mnem, "mvn" | "mvns" | "neg" | "negs");
                let (left, right) = match (parts.len(), unary) {
                    (2, true) => (IrExpr::Const(0), parts[1]),
                    (2, false) => (parse_operand(parts[0], ty), parts[1]),
                    (3, false) => (parse_operand(parts[1], ty), parts[2]),
                    _ => return vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
                };
                let dst = IrExpr::reg(parts[0], ty);
                let right = parse_operand(right, ty);
                let binary = |op, l: &IrExpr, r: &IrExpr| {
                    IrExpr::Binary(op, Box::new(l.clone()), Box::new(r.clone()), ty)
                };
                let not = |e: &IrExpr| IrExpr::Unary(UnaryOp::Not, Box::new(e.clone()), ty);
                // `muls` and `lsls` end in an `s` that is not part of the name.
                let src = match &mnem[..3] {
                    "and" => binary(BinaryOp::And, &left, &right),
                    "orr" => binary(BinaryOp::Or, &left, &right),
                    "eor" => binary(BinaryOp::Xor, &left, &right),
                    "bic" => binary(BinaryOp::And, &left, &not(&right)),
                    "orn" => binary(BinaryOp::Or, &left, &not(&right)),
                    "lsl" => binary(BinaryOp::Shl, &left, &right),
                    "lsr" => binary(BinaryOp::ShrU, &left, &right),
                    "asr" => binary(BinaryOp::ShrS, &left, &right),
                    "mul" => binary(BinaryOp::Mul, &left, &right),
                    "rsb" => binary(BinaryOp::Sub, &right, &left),
                    "mvn" => not(&right),
                    "neg" => IrExpr::Unary(UnaryOp::Neg, Box::new(right.clone()), ty),
                    "sdi" => binary(BinaryOp::DivS, &left, &right),
                    _ => binary(BinaryOp::DivU, &left, &right),
                };
                if matches!(mnem, "rsbs" | "negs") && cond_code.is_none() {
                    let arch = ArchKind::Arm32;
                    self.last_cmp = Some(flags::after_subtract(arch, &dst, &right, &left, ty));
                    self.flags_stated = true;
                }
                vec![IrStmt::Assign { dst, src }]
            }
            // Extensions, alone or added to a register.
            "uxtb" | "uxth" | "sxtb" | "sxth" | "uxtab" | "uxtah" | "sxtab" | "sxtah" => {
                let ty = IrType::Int32;
                let parts: Vec<&str> = flags::arm_operands(ops);
                let adds = mnem.contains('a');
                if parts.len() != if adds { 3 } else { 2 } {
                    return vec![IrStmt::Asm(format!("{} {}", mnem, ops))];
                }
                let bits = if mnem.ends_with('b') { 8 } else { 16 };
                let value = parse_operand(parts[parts.len() - 1], ty);
                let binary =
                    |op, l: IrExpr, r: IrExpr| IrExpr::Binary(op, Box::new(l), Box::new(r), ty);
                let value = if mnem.starts_with('u') {
                    binary(BinaryOp::And, value, IrExpr::Const((1 << bits) - 1))
                } else {
                    let up = binary(BinaryOp::Shl, value, IrExpr::Const(32 - bits));
                    binary(BinaryOp::ShrS, up, IrExpr::Const(32 - bits))
                };
                let src = if adds {
                    binary(BinaryOp::Add, parse_operand(parts[1], ty), value)
                } else {
                    value
                };
                vec![IrStmt::Assign {
                    dst: IrExpr::reg(parts[0], ty),
                    src,
                }]
            }
            "ubfx" | "sbfx" | "usat" | "ssat" => {
                let ty = IrType::Int32;
                let parts: Vec<&str> = flags::arm_operands(ops);
                let number = |i: usize| match parts.get(i).map(|n| parse_operand(n, ty)) {
                    Some(IrExpr::Const(n)) => Some(n),
                    _ => None,
                };
                let binary = |op, l: &IrExpr, n: u64| {
                    IrExpr::Binary(op, Box::new(l.clone()), Box::new(IrExpr::Const(n)), ty)
                };
                let src = match (mnem, number(1), number(2), number(3)) {
                    ("ubfx", None, Some(lsb), Some(width @ 1..=32)) => {
                        let down = binary(BinaryOp::ShrU, &parse_operand(parts[1], ty), lsb);
                        binary(BinaryOp::And, &down, u64::MAX >> (64 - width))
                    }
                    ("sbfx", None, Some(lsb), Some(width @ 1..=32)) if lsb + width <= 32 => {
                        let value = parse_operand(parts[1], ty);
                        let up = binary(BinaryOp::Shl, &value, 32 - lsb - width);
                        binary(BinaryOp::ShrS, &up, 32 - width)
                    }
                    ("usat" | "ssat", Some(bits @ 0..=32), None, None) if parts.len() == 3 => {
                        let value = parse_operand(parts[2], ty);
                        let (low, high) = if mnem == "usat" {
                            (0, (1u64 << bits) - 1)
                        } else {
                            let half = 1i64 << bits.saturating_sub(1);
                            ((-half) as u32 as u64, half as u64 - 1)
                        };
                        let choose = |cond, yes, no| IrExpr::Ternary {
                            cond: Box::new(cond),
                            true_val: Box::new(yes),
                            false_val: Box::new(no),
                            ty,
                        };
                        let capped = choose(
                            binary(BinaryOp::GtS, &value, high),
                            IrExpr::Const(high),
                            value.clone(),
                        );
                        choose(
                            binary(BinaryOp::LtS, &value, low),
                            IrExpr::Const(low),
                            capped,
                        )
                    }
                    _ => return vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
                };
                vec![IrStmt::Assign {
                    dst: IrExpr::reg(parts[0], ty),
                    src,
                }]
            }
            // Several registers at once. Loading over the base comes last.
            "ldrd" | "strd" | "ldm" | "ldmib" | "ldmdb" | "stm" | "stmib" | "stmdb" => {
                let ty = IrType::Int32;
                let add = |base: &IrExpr, n: i64| match base {
                    _ if n == 0 => base.clone(),
                    _ => IrExpr::Binary(
                        if n < 0 { BinaryOp::Sub } else { BinaryOp::Add },
                        Box::new(base.clone()),
                        Box::new(IrExpr::Const(n.unsigned_abs())),
                        ty,
                    ),
                };
                let (list, base, first, step) = if mnem.ends_with('d') {
                    let mut parts = ops.splitn(3, ',').map(|s| s.trim());
                    let (Some(a), Some(b), Some(address)) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        return vec![IrStmt::Asm(format!("{} {}", mnem, ops))];
                    };
                    (vec![a, b], parse_arm32_mem(address), 0, None)
                } else {
                    let Some((base, list)) = ops.split_once(',') else {
                        return vec![IrStmt::Asm(format!("{} {}", mnem, ops))];
                    };
                    let list: Vec<&str> = list
                        .trim()
                        .trim_matches(['{', '}'])
                        .split(',')
                        .map(|s| s.trim())
                        .collect();
                    let size = 4 * list.len() as i64;
                    let name = base.trim_end_matches('!').trim();
                    let down = mnem.ends_with("db");
                    let step = (name != base.trim()).then_some(if down { -size } else { size });
                    let first = match &mnem[3..] {
                        "ib" => 4,
                        "db" => -size,
                        _ => 0,
                    };
                    (list, IrExpr::reg(name, ty), first, step)
                };
                let plain = |r: &&str| r.starts_with(['r', 's', 'f', 'i', 'l']) && !r.contains('-');
                let base_reg = match &base {
                    IrExpr::Reg(r, _) => Some(r.clone()),
                    IrExpr::Binary(_, b, _, _) => match &**b {
                        IrExpr::Reg(r, _) => Some(r.clone()),
                        _ => None,
                    },
                    _ => None,
                };
                let moves_sp = step.is_some() && base_reg.as_deref() == Some("sp");
                if !list.iter().all(plain) || moves_sp {
                    return vec![IrStmt::Asm(format!("{} {}", mnem, ops))];
                }
                let load = mnem.starts_with('l');
                let mut stmts = Vec::new();
                let mut over_base = None;
                for (i, reg) in list.iter().enumerate() {
                    let ptr = add(&base, first + 4 * i as i64);
                    let reg_expr = IrExpr::reg(reg, ty);
                    if load {
                        let ptr = Box::new(ptr);
                        let stmt = IrStmt::Assign {
                            dst: reg_expr,
                            src: IrExpr::Load { ptr, ty },
                        };
                        if base_reg.as_deref() == Some(reg) {
                            over_base = Some(stmt);
                        } else {
                            stmts.push(stmt);
                        }
                    } else {
                        stmts.push(IrStmt::Store {
                            ptr,
                            val: reg_expr,
                            ty,
                        });
                    }
                }
                if let (Some(step), Some(reg), None) = (step, &base_reg, &over_base) {
                    stmts.push(flags::update_base(reg, step, ty));
                }
                stmts.extend(over_base);
                stmts
            }
            "pkhbt" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() >= 3 {
                    let dst = IrExpr::reg(parts[0], IrType::Int32);
                    let r1 = parse_operand(parts[1], IrType::Int32);
                    let r2 = parse_operand(parts[2], IrType::Int32);
                    let shift = if parts.len() >= 4 && parts[3].contains("lsl") {
                        parse_imm_num(clean_imm(parts[3].trim_start_matches("lsl").trim()).as_str())
                            .unwrap_or(16)
                    } else {
                        16
                    };
                    let r1_masked = IrExpr::Binary(
                        BinaryOp::And,
                        Box::new(r1),
                        Box::new(IrExpr::Const(0xFFFF)),
                        IrType::Int32,
                    );
                    let r2_shifted = IrExpr::Binary(
                        BinaryOp::Shl,
                        Box::new(r2),
                        Box::new(IrExpr::Const(shift)),
                        IrType::Int32,
                    );
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::Or,
                            Box::new(r1_masked),
                            Box::new(r2_shifted),
                            IrType::Int32,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            m if m.starts_with("vadd")
                || m.starts_with("vsub")
                || m.starts_with("vmul")
                || m.starts_with("vdiv") =>
            {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let is_double = m.contains("f64") || parts[0].starts_with('d');
                    let ty = if is_double {
                        IrType::Float64
                    } else {
                        IrType::Float32
                    };
                    let dst = IrExpr::reg(parts[0], ty);
                    let lhs = parse_operand(parts[1], ty);
                    let rhs = parse_operand(parts[2], ty);
                    let op = if m.starts_with("vadd") {
                        BinaryOp::Add
                    } else if m.starts_with("vsub") {
                        BinaryOp::Sub
                    } else if m.starts_with("vmul") {
                        BinaryOp::Mul
                    } else {
                        BinaryOp::DivS
                    };
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(op, Box::new(lhs), Box::new(rhs), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            m if m.starts_with("vmla") => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let is_double = m.contains("f64") || parts[0].starts_with('d');
                    let ty = if is_double {
                        IrType::Float64
                    } else {
                        IrType::Float32
                    };
                    let dst = IrExpr::reg(parts[0], ty);
                    let r1 = parse_operand(parts[1], ty);
                    let r2 = parse_operand(parts[2], ty);
                    let mul = IrExpr::Binary(BinaryOp::Mul, Box::new(r1), Box::new(r2), ty);
                    vec![IrStmt::Assign {
                        dst: dst.clone(),
                        src: IrExpr::Binary(BinaryOp::Add, Box::new(dst), Box::new(mul), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            m if m.starts_with("vmls") => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 3 {
                    let is_double = m.contains("f64") || parts[0].starts_with('d');
                    let ty = if is_double {
                        IrType::Float64
                    } else {
                        IrType::Float32
                    };
                    let dst = IrExpr::reg(parts[0], ty);
                    let r1 = parse_operand(parts[1], ty);
                    let r2 = parse_operand(parts[2], ty);
                    let mul = IrExpr::Binary(BinaryOp::Mul, Box::new(r1), Box::new(r2), ty);
                    vec![IrStmt::Assign {
                        dst: dst.clone(),
                        src: IrExpr::Binary(BinaryOp::Sub, Box::new(dst), Box::new(mul), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            m if m.starts_with("vcmp") => {
                let parts: Vec<&str> = flags::arm_operands(ops);
                if parts.len() == 2 {
                    let is_double = m.contains("f64") || parts[0].starts_with('d');
                    let ty = if is_double {
                        IrType::Float64
                    } else {
                        IrType::Float32
                    };
                    let r1 = IrExpr::reg(parts[0], ty);
                    let r2 = parse_operand(parts[1], ty);
                    self.last_cmp =
                        Some(IrExpr::Binary(BinaryOp::Eq, Box::new(r1), Box::new(r2), ty));
                }
                Vec::new()
            }

            // Memory Loads & Stores
            "ldr" | "ldrb" | "ldrh" => {
                let ty = match mnem {
                    "ldrb" => IrType::Int8,
                    "ldrh" => IrType::Int16,
                    _ => IrType::Int32,
                };

                let parts: Vec<&str> = ops.splitn(2, ',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], ty);
                    let ptr_expr = parse_arm32_mem(parts[1]);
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
            "str" | "strb" | "strh" => {
                let ty = match mnem {
                    "strb" => IrType::Int8,
                    "strh" => IrType::Int16,
                    _ => IrType::Int32,
                };

                let parts: Vec<&str> = ops.splitn(2, ',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let src = parse_operand(parts[0], ty);
                    let ptr_expr = parse_arm32_mem(parts[1]);
                    vec![IrStmt::Store {
                        ptr: ptr_expr,
                        val: src,
                        ty,
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }

            "nop" => Vec::new(),
            _ => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
        };

        for s in &stmts {
            if let IrStmt::Assign {
                dst: IrExpr::Reg(r, _),
                ..
            } = s
            {
                mark_arm32_arg_written(r, &mut self.arg_live);
            }
        }

        if let Some(cond) = condition {
            if !stmts.is_empty() {
                let mut wrapped = Vec::with_capacity(stmts.len());
                for s in stmts {
                    wrapped.push(match s {
                        IrStmt::Assign { dst, src } => IrStmt::Assign {
                            dst: dst.clone(),
                            src: IrExpr::Ternary {
                                cond: Box::new(cond.clone()),
                                true_val: Box::new(src),
                                false_val: Box::new(dst),
                                ty: IrType::Int32,
                            },
                        },
                        // `strne`: the memory keeps its value otherwise.
                        IrStmt::Store { ptr, val, ty } => IrStmt::Store {
                            ptr: ptr.clone(),
                            val: IrExpr::Ternary {
                                cond: Box::new(cond.clone()),
                                true_val: Box::new(val),
                                false_val: Box::new(IrExpr::Load {
                                    ptr: Box::new(ptr),
                                    ty,
                                }),
                                ty,
                            },
                            ty,
                        },
                        // A conditional call or return has no expression form;
                        // written without its condition it would be wrong.
                        _ => IrStmt::Asm(format!("{mnem_clean} {ops}")),
                    });
                }
                return wrapped;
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
    if let Ok(c) = parse_imm_num(&t) {
        return IrExpr::Const(c);
    }
    if let Some(Ok(c)) = t.strip_prefix('-').map(parse_imm_num) {
        return IrExpr::Const(u64::from((c as u32).wrapping_neg()));
    }
    if t.parse::<f64>().is_ok() {
        return IrExpr::StringLit(t);
    }
    IrExpr::reg(&t, ty)
}

fn mark_arm32_arg_written(r: &str, arg_live: &mut ArgLiveness) {
    let r_lower = r.to_lowercase();
    match r_lower.as_str() {
        "r0" => arg_live.written |= 1 << 0,
        "r1" => arg_live.written |= 1 << 1,
        "r2" => arg_live.written |= 1 << 2,
        "r3" => arg_live.written |= 1 << 3,
        _ => {}
    }
}

fn parse_arm32_mem(ops: &str) -> IrExpr {
    let t = ops.trim().trim_end_matches('!');
    if t.starts_with('[') && t.ends_with(']') {
        let inner = &t[1..t.len() - 1];
        let parts: Vec<&str> = inner.split(',').map(|s| s.trim()).collect();
        let base_expr = IrExpr::reg(parts[0], IrType::Int32);

        if parts.len() == 1 {
            base_expr
        } else if parts.len() == 3 {
            // [base, index, lsl #shift]
            let idx_reg = parts[1].trim();
            let idx_expr = IrExpr::reg(idx_reg, IrType::Int32);
            let scaled_idx = flags::arm_modified(idx_expr, parts[2], IrType::Int32)
                .unwrap_or_else(|| IrExpr::reg(inner, IrType::Int32));
            IrExpr::Binary(
                BinaryOp::Add,
                Box::new(base_expr),
                Box::new(scaled_idx),
                IrType::Int32,
            )
        } else if parts.len() == 2 {
            let off_str = clean_imm(parts[1]);
            let (is_neg, mag_str) = match off_str.strip_prefix('-') {
                Some(rest) => (true, rest.to_string()),
                None => (false, off_str.clone()),
            };
            let Ok(mag) = parse_imm_num(&mag_str) else {
                // `[r0, r1]`
                return IrExpr::Binary(
                    BinaryOp::Add,
                    Box::new(base_expr),
                    Box::new(parse_operand(parts[1], IrType::Int32)),
                    IrType::Int32,
                );
            };
            if is_neg {
                IrExpr::Binary(
                    BinaryOp::Sub,
                    Box::new(base_expr),
                    Box::new(IrExpr::Const(mag)),
                    IrType::Int32,
                )
            } else {
                IrExpr::Binary(
                    BinaryOp::Add,
                    Box::new(base_expr),
                    Box::new(IrExpr::Const(mag)),
                    IrType::Int32,
                )
            }
        } else {
            base_expr
        }
    } else {
        IrExpr::reg(ops, IrType::Int32)
    }
}
