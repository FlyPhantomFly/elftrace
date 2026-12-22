//! x86-64 / AMD64 (64-bit PC) Instruction Lifter into Architecture-Independent IR.

use crate::decompiler::arch::ArchKind;
use crate::decompiler::ir::{BinaryOp, IrExpr, IrStmt, IrType};
use crate::decompiler::lifters::{flags, InstructionLifter};
use crate::elf_parser::ElfContext;

#[derive(Debug, Clone, Copy, Default)]
pub struct ArgLiveness {
    pub written: u8,
}

pub struct X86_64Lifter {
    pub last_cmp: Option<IrExpr>,
    pub arg_live: ArgLiveness,
    pub prologue_done: bool,
    /// `cqo` ran and neither half of the dividend changed since.
    pub sign_extended: bool,
    /// The entry block is over.
    entry_done: bool,
    /// Values pushed in this block and not popped: `push_0`, `push_1`, ...
    pushed: usize,
    /// Registers the function has written.
    assigned: std::collections::HashSet<String>,
    /// `rdx` was cleared and not changed since.
    pub zero_extended: bool,
}

impl X86_64Lifter {
    pub fn new() -> Self {
        Self {
            last_cmp: None,
            arg_live: ArgLiveness::default(),
            prologue_done: false,
            sign_extended: false,
            entry_done: false,
            pushed: 0,
            assigned: std::collections::HashSet::new(),
            zero_extended: false,
        }
    }
}

impl Default for X86_64Lifter {
    fn default() -> Self {
        Self::new()
    }
}

impl InstructionLifter for X86_64Lifter {
    fn reset_state(&mut self) {
        self.last_cmp = None;
        self.arg_live.written = 0;
        self.prologue_done = false;
        self.sign_extended = false;
        self.zero_extended = false;
        self.entry_done = true;
        self.pushed = 0;
    }

    fn pending_flags(&mut self) -> Vec<&mut IrExpr> {
        self.last_cmp.iter_mut().collect()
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
        let plain = flags::plain_immediate(op_str);
        let ops = plain.as_deref().unwrap_or(op_str).trim();
        let next_pc = address + insn_bytes.len() as u64;

        let is_branch_or_call = mnem.starts_with('b')
            || mnem.starts_with('j')
            || mnem.starts_with("cb")
            || mnem.starts_with("tb")
            || mnem == "call"
            || mnem == "ret"
            || mnem == "leave";

        if mnem == "ret" || mnem.starts_with('j') {
            self.entry_done = true;
        }
        if mnem == "push" {
            // Saved for the caller, or room made with `push rax`, before the
            // function writes the register.
            let register = !ops.contains('[') && ops.starts_with('r');
            if register && !self.entry_done && !self.assigned.contains(ops) {
                return Vec::new();
            }
            let slot = IrExpr::reg(&format!("push_{}", self.pushed), IrType::Int64);
            self.pushed += 1;
            return vec![IrStmt::Assign {
                dst: slot,
                src: parse_x86_operand(ops, next_pc, ctx),
            }];
        }
        if mnem == "pop" {
            if self.pushed > 0 {
                self.pushed -= 1;
                let slot = format!("push_{}", self.pushed);
                self.assigned.insert(ops.to_string());
                return vec![IrStmt::Assign {
                    dst: IrExpr::reg(ops, IrType::Int64),
                    src: IrExpr::reg(&slot, IrType::Int64),
                }];
            }
            if matches!(ops, "rbp" | "rbx" | "r12" | "r13" | "r14" | "r15") {
                return Vec::new();
            }
        }

        // Prologue / epilogue / frame handling
        if !self.prologue_done {
            if mnem == "mov" && ops == "rbp, rsp" {
                return Vec::new();
            }
            if mnem == "sub" && ops.starts_with("rsp,") {
                return Vec::new();
            }
            if mnem == "add" && ops.starts_with("rsp,") {
                return Vec::new();
            }
        }

        if is_branch_or_call {
            self.prologue_done = true;
        }

        let stmts = match mnem {
            // Control Flow
            "ret" => {
                vec![IrStmt::Return(None)]
            }
            // Takes the frame down; the function returns at the `ret` after it.
            "leave" => Vec::new(),
            "ud2" => {
                vec![IrStmt::Trap]
            }
            "jmp" => {
                if let Some(target) = parse_x86_target(ops, next_pc) {
                    vec![IrStmt::Branch { cond: None, target }]
                } else {
                    vec![IrStmt::IndirectBranch {
                        target: parse_x86_operand(ops, next_pc, ctx),
                    }]
                }
            }
            "call" => {
                self.last_cmp = None;
                let arg_regs = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
                let mut args = Vec::new();
                for (i, &r) in arg_regs.iter().enumerate() {
                    if (self.arg_live.written & (1 << i)) != 0 {
                        args.push(IrExpr::reg(r, IrType::Int64));
                    } else {
                        break;
                    }
                }
                self.arg_live.written = 0;

                if let Some(target) = parse_x86_target(ops, next_pc) {
                    let name = ctx
                        .syms_map
                        .get(&target)
                        .map(|s| s.demangled.as_deref().unwrap_or(s.sym.as_str()).to_string());
                    vec![IrStmt::Call {
                        target: IrExpr::Const(target),
                        name,
                        args,
                        ret_dst: Some(IrExpr::reg("rax", IrType::Int64)),
                    }]
                } else {
                    let target_expr = parse_x86_operand(ops, next_pc, ctx);
                    vec![IrStmt::Call {
                        target: target_expr,
                        name: None,
                        args,
                        ret_dst: Some(IrExpr::reg("rax", IrType::Int64)),
                    }]
                }
            }

            // `sbb r, r`: all ones when the compare said "below", else zero.
            "sbb"
                if ops
                    .split_once(',')
                    .is_some_and(|(a, b)| a.trim() == b.trim()) =>
            {
                let reg = ops.split(',').next().unwrap_or("").trim();
                let ty = infer_x86_operand_type(reg);
                let below = flags::condition(&self.last_cmp, flags::x86_cc("b"));
                self.last_cmp = None;
                vec![IrStmt::Assign {
                    dst: IrExpr::reg(reg, ty),
                    src: IrExpr::Ternary {
                        cond: Box::new(below),
                        true_val: Box::new(IrExpr::Const(u64::MAX)),
                        false_val: Box::new(IrExpr::Const(0)),
                        ty,
                    },
                }]
            }

            // Comparisons
            "cmp" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let r1 = parse_x86_operand(parts[0], next_pc, ctx);
                    let r2 = parse_x86_operand(parts[1], next_pc, ctx);
                    self.last_cmp = Some(IrExpr::Binary(
                        BinaryOp::Eq,
                        Box::new(r1),
                        Box::new(r2),
                        IrType::Int8,
                    ));
                }
                Vec::new()
            }
            // `test` compares with zero, so ZF means "equal", as after `cmp`.
            "test" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let r1 = parse_x86_operand(parts[0], next_pc, ctx);
                    let r2 = parse_x86_operand(parts[1], next_pc, ctx);
                    if parts[0] == parts[1] {
                        self.last_cmp = Some(IrExpr::Binary(
                            BinaryOp::Eq,
                            Box::new(r1),
                            Box::new(IrExpr::Const(0)),
                            IrType::Int8,
                        ));
                    } else {
                        let band = IrExpr::Binary(
                            BinaryOp::And,
                            Box::new(r1),
                            Box::new(r2),
                            IrType::Int64,
                        );
                        self.last_cmp = Some(IrExpr::Binary(
                            BinaryOp::Eq,
                            Box::new(band),
                            Box::new(IrExpr::Const(0)),
                            IrType::Int8,
                        ));
                    }
                }
                Vec::new()
            }

            // Jumps / Branches. The edge is kept even when the condition is not
            // known: without it the code reads as falling through.
            m if m.starts_with('j') => match parse_x86_target(ops, next_pc) {
                Some(target) => vec![IrStmt::Branch {
                    cond: Some(flags::condition(&self.last_cmp, flags::x86_cc(&m[1..]))),
                    target,
                }],
                None => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
            },

            // LEA (Load Effective Address - PC-Relative String / Variable Resolution)
            "lea" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int64);
                    let src = parse_x86_lea(parts[1], next_pc, ctx);
                    vec![IrStmt::Assign { dst, src }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }

            // Conditional Move (CMOVcc)
            m if m.starts_with("cmov") => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int64);
                    let src = parse_x86_operand(parts[1], next_pc, ctx);
                    let cond_suffix = &m[4..];
                    let cond = flags::condition(&self.last_cmp, flags::x86_cc(cond_suffix));
                    vec![IrStmt::Assign {
                        dst: dst.clone(),
                        src: IrExpr::Ternary {
                            cond: Box::new(cond),
                            true_val: Box::new(src),
                            false_val: Box::new(dst),
                            ty: IrType::Int64,
                        },
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            m if m.starts_with("set") => {
                let dst = parse_x86_operand(ops, next_pc, ctx);
                let cond_suffix = &m[3..];
                let cond = flags::condition(&self.last_cmp, flags::x86_cc(cond_suffix));
                vec![IrStmt::Assign {
                    dst,
                    src: IrExpr::Ternary {
                        cond: Box::new(cond),
                        true_val: Box::new(IrExpr::Const(1)),
                        false_val: Box::new(IrExpr::Const(0)),
                        ty: IrType::Int8,
                    },
                }]
            }

            // Arithmetic and logic, `xor r, r` included
            "add" | "sub" | "and" | "or" | "xor" | "inc" | "dec" | "neg" | "not" | "shl"
            | "sal" | "shr" | "sar" | "rol" | "ror" => {
                let ty = infer_x86_operand_type(ops.split(',').next().unwrap_or(""));
                let lifted = flags::x86_arithmetic(
                    ArchKind::X86_64,
                    mnem,
                    ops,
                    ty,
                    |s| parse_x86_operand(s, next_pc, ctx),
                    |s| parse_x86_mem_ptr(s, next_pc),
                );
                match lifted {
                    Some((stmt, flags)) => {
                        if flags.is_some() {
                            self.last_cmp = flags;
                        }
                        vec![stmt]
                    }
                    None => {
                        self.last_cmp = None;
                        vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                    }
                }
            }
            "mov" | "movabs" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let dst_raw = parts[0];
                    let src_raw = parts[1];
                    let dst_ty = infer_x86_operand_type(dst_raw);
                    let src_ty = infer_x86_operand_type(src_raw);
                    let op_ty = if dst_raw.contains('[') {
                        dst_ty
                    } else {
                        src_ty
                    };

                    if dst_raw.contains('[') {
                        let ptr = parse_x86_mem_ptr(dst_raw, next_pc);
                        let val = parse_x86_operand(src_raw, next_pc, ctx);
                        vec![IrStmt::Store {
                            ptr,
                            val,
                            ty: op_ty,
                        }]
                    } else if src_raw.contains('[') {
                        let dst = IrExpr::reg(dst_raw, op_ty);
                        let ptr = parse_x86_mem_ptr(src_raw, next_pc);
                        vec![IrStmt::Assign {
                            dst,
                            src: IrExpr::Load {
                                ptr: Box::new(ptr),
                                ty: op_ty,
                            },
                        }]
                    } else {
                        let dst = IrExpr::reg(dst_raw, dst_ty);
                        let src = parse_x86_operand(src_raw, next_pc, ctx);
                        vec![IrStmt::Assign { dst, src }]
                    }
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "imul" => {
                self.last_cmp = None;
                let ty = infer_x86_operand_type(ops.split(',').next().unwrap_or(""));
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], ty);
                    let rhs = parse_x86_operand(parts[1], next_pc, ctx);
                    vec![IrStmt::Assign {
                        dst: dst.clone(),
                        src: IrExpr::Binary(BinaryOp::Mul, Box::new(dst), Box::new(rhs), ty),
                    }]
                } else if parts.len() == 3 {
                    let dst = IrExpr::reg(parts[0], ty);
                    let r1 = parse_x86_operand(parts[1], next_pc, ctx);
                    let r2 = parse_x86_operand(parts[2], next_pc, ctx);
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(BinaryOp::Mul, Box::new(r1), Box::new(r2), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "addsd" | "addss" | "subsd" | "subss" | "mulsd" | "mulss" | "divsd" | "divss" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let is_double = mnem.ends_with("sd");
                    let ty = if is_double {
                        IrType::Float64
                    } else {
                        IrType::Float32
                    };
                    let dst = IrExpr::reg(parts[0], ty);
                    let rhs = parse_x86_operand(parts[1], next_pc, ctx);
                    let op = match &mnem[..3] {
                        "add" => BinaryOp::Add,
                        "sub" => BinaryOp::Sub,
                        "mul" => BinaryOp::Mul,
                        "div" => BinaryOp::DivS,
                        _ => BinaryOp::Add,
                    };
                    vec![IrStmt::Assign {
                        dst: dst.clone(),
                        src: IrExpr::Binary(op, Box::new(dst), Box::new(rhs), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "ucomisd" | "ucomiss" | "comisd" | "comiss" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let is_double = mnem.ends_with("sd");
                    let ty = if is_double {
                        IrType::Float64
                    } else {
                        IrType::Float32
                    };
                    let r1 = parse_x86_operand(parts[0], next_pc, ctx);
                    let r2 = parse_x86_operand(parts[1], next_pc, ctx);
                    self.last_cmp =
                        Some(IrExpr::Binary(BinaryOp::Eq, Box::new(r1), Box::new(r2), ty));
                }
                Vec::new()
            }
            "movsd" | "movss" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let is_double = mnem == "movsd";
                    let ty = if is_double {
                        IrType::Float64
                    } else {
                        IrType::Float32
                    };
                    let dst_raw = parts[0];
                    let src_raw = parts[1];

                    if dst_raw.contains('[') {
                        let ptr = parse_x86_mem_ptr(dst_raw, next_pc);
                        let val = parse_x86_operand(src_raw, next_pc, ctx);
                        vec![IrStmt::Store { ptr, val, ty }]
                    } else if src_raw.contains('[') {
                        let dst = IrExpr::reg(dst_raw, ty);
                        let ptr = parse_x86_mem_ptr(src_raw, next_pc);
                        vec![IrStmt::Assign {
                            dst,
                            src: IrExpr::Load {
                                ptr: Box::new(ptr),
                                ty,
                            },
                        }]
                    } else {
                        let dst = IrExpr::reg(dst_raw, ty);
                        let src = parse_x86_operand(src_raw, next_pc, ctx);
                        vec![IrStmt::Assign { dst, src }]
                    }
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "movzx" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let dst_ty = infer_x86_operand_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], dst_ty);
                    let src = parse_x86_operand(parts[1], next_pc, ctx);
                    let src_ty = infer_x86_operand_type(parts[1]);
                    let mask = match src_ty {
                        IrType::Int8 => 0xff,
                        IrType::Int16 => 0xffff,
                        _ => 0xffff_ffff,
                    };
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::And,
                            Box::new(src),
                            Box::new(IrExpr::Const(mask)),
                            dst_ty,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "movsx" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let dst_ty = infer_x86_operand_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], dst_ty);
                    let src = parse_x86_operand(parts[1], next_pc, ctx);
                    let src_ty = infer_x86_operand_type(parts[1]);
                    let shift = match src_ty {
                        IrType::Int8 => 56,
                        IrType::Int16 => 48,
                        _ => 32,
                    };
                    let shl = IrExpr::Binary(
                        BinaryOp::Shl,
                        Box::new(src),
                        Box::new(IrExpr::Const(shift)),
                        dst_ty,
                    );
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::ShrS,
                            Box::new(shl),
                            Box::new(IrExpr::Const(shift)),
                            dst_ty,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "movsxd" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let dst_ty = infer_x86_operand_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], dst_ty);
                    let src = parse_x86_operand(parts[1], next_pc, ctx);
                    let shl = IrExpr::Binary(
                        BinaryOp::Shl,
                        Box::new(src),
                        Box::new(IrExpr::Const(32)),
                        dst_ty,
                    );
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(
                            BinaryOp::ShrS,
                            Box::new(shl),
                            Box::new(IrExpr::Const(32)),
                            dst_ty,
                        ),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "cdq" => {
                let edx = IrExpr::reg("edx", IrType::Int32);
                let eax = IrExpr::reg("eax", IrType::Int32);
                vec![IrStmt::Assign {
                    dst: edx,
                    src: IrExpr::Binary(
                        BinaryOp::ShrS,
                        Box::new(eax),
                        Box::new(IrExpr::Const(31)),
                        IrType::Int32,
                    ),
                }]
            }
            "cqo" => {
                let rdx = IrExpr::reg("rdx", IrType::Int64);
                let rax = IrExpr::reg("rax", IrType::Int64);
                vec![IrStmt::Assign {
                    dst: rdx,
                    src: IrExpr::Binary(
                        BinaryOp::ShrS,
                        Box::new(rax),
                        Box::new(IrExpr::Const(63)),
                        IrType::Int64,
                    ),
                }]
            }
            "cwd" => {
                let dx = IrExpr::reg("dx", IrType::Int16);
                let ax = IrExpr::reg("ax", IrType::Int16);
                vec![IrStmt::Assign {
                    dst: dx,
                    src: IrExpr::Binary(
                        BinaryOp::ShrS,
                        Box::new(ax),
                        Box::new(IrExpr::Const(15)),
                        IrType::Int16,
                    ),
                }]
            }
            "cdqe" => {
                let rax = IrExpr::reg("rax", IrType::Int64);
                let eax = IrExpr::reg("eax", IrType::Int32);
                vec![IrStmt::Assign {
                    dst: rax,
                    src: flags::sign_extend(eax, 32, IrType::Int64),
                }]
            }
            "idiv" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                self.last_cmp = None;
                let op_ty = infer_x86_operand_type(parts[0]);
                if op_ty == IrType::Int64 {
                    // After `cqo` the 128-bit dividend is just `rax`.
                    if self.sign_extended && !matches!(parts[0], "rax" | "rdx") {
                        let divide = |op| {
                            IrExpr::Binary(
                                op,
                                Box::new(IrExpr::reg("rax", IrType::Int64)),
                                Box::new(parse_x86_operand(parts[0], next_pc, ctx)),
                                IrType::Int64,
                            )
                        };
                        self.sign_extended = false;
                        return vec![
                            IrStmt::Assign {
                                dst: IrExpr::reg("rdx", IrType::Int64),
                                src: divide(BinaryOp::Mod),
                            },
                            IrStmt::Assign {
                                dst: IrExpr::reg("rax", IrType::Int64),
                                src: divide(BinaryOp::DivS),
                            },
                        ];
                    }
                    return vec![IrStmt::Asm(format!("{} {}", mnem, ops))];
                }
                let divisor = parse_x86_operand(parts[0], next_pc, ctx);
                match op_ty {
                    IrType::Int8 => {
                        let ax = IrExpr::reg("ax", IrType::Int16);
                        let al = IrExpr::reg("al", IrType::Int8);
                        let ah = IrExpr::reg("ah", IrType::Int8);
                        vec![
                            IrStmt::Assign {
                                dst: al,
                                src: IrExpr::Binary(
                                    BinaryOp::DivS,
                                    Box::new(ax.clone()),
                                    Box::new(divisor.clone()),
                                    IrType::Int8,
                                ),
                            },
                            IrStmt::Assign {
                                dst: ah,
                                src: IrExpr::Binary(
                                    BinaryOp::Mod,
                                    Box::new(ax),
                                    Box::new(divisor),
                                    IrType::Int8,
                                ),
                            },
                        ]
                    }
                    IrType::Int16 => {
                        vec![IrStmt::DivRem {
                            quot_dst: IrExpr::reg("ax", IrType::Int16),
                            rem_dst: IrExpr::reg("dx", IrType::Int16),
                            dividend_high: IrExpr::reg("dx", IrType::Int16),
                            dividend_low: IrExpr::reg("ax", IrType::Int16),
                            divisor,
                            is_signed: true,
                            ty: IrType::Int16,
                        }]
                    }
                    IrType::Int32 => {
                        vec![IrStmt::DivRem {
                            quot_dst: IrExpr::reg("eax", IrType::Int32),
                            rem_dst: IrExpr::reg("edx", IrType::Int32),
                            dividend_high: IrExpr::reg("edx", IrType::Int32),
                            dividend_low: IrExpr::reg("eax", IrType::Int32),
                            divisor,
                            is_signed: true,
                            ty: IrType::Int32,
                        }]
                    }
                    _ => {
                        vec![IrStmt::DivRem {
                            quot_dst: IrExpr::reg("rax", IrType::Int64),
                            rem_dst: IrExpr::reg("rdx", IrType::Int64),
                            dividend_high: IrExpr::reg("rdx", IrType::Int64),
                            dividend_low: IrExpr::reg("rax", IrType::Int64),
                            divisor,
                            is_signed: true,
                            ty: IrType::Int64,
                        }]
                    }
                }
            }
            "div" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                let op_ty = infer_x86_operand_type(parts[0]);
                self.last_cmp = None;
                if op_ty == IrType::Int64 {
                    // With `rdx` cleared the 128-bit dividend is just `rax`.
                    if self.zero_extended && !matches!(parts[0], "rax" | "rdx") {
                        let rax = || Box::new(IrExpr::reg("rax", IrType::Int64));
                        let by = || Box::new(parse_x86_operand(parts[0], next_pc, ctx));
                        let quotient = IrExpr::Binary(BinaryOp::DivU, rax(), by(), IrType::Int64);
                        let whole = IrExpr::Binary(
                            BinaryOp::Mul,
                            Box::new(quotient.clone()),
                            by(),
                            IrType::Int64,
                        );
                        return vec![
                            IrStmt::Assign {
                                dst: IrExpr::reg("rdx", IrType::Int64),
                                src: IrExpr::Binary(
                                    BinaryOp::Sub,
                                    rax(),
                                    Box::new(whole),
                                    IrType::Int64,
                                ),
                            },
                            IrStmt::Assign {
                                dst: IrExpr::reg("rax", IrType::Int64),
                                src: quotient,
                            },
                        ];
                    }
                    return vec![IrStmt::Asm(format!("{} {}", mnem, ops))];
                }
                let divisor = parse_x86_operand(parts[0], next_pc, ctx);
                match op_ty {
                    IrType::Int8 => {
                        let ax = IrExpr::reg("ax", IrType::Int16);
                        let al = IrExpr::reg("al", IrType::Int8);
                        let ah = IrExpr::reg("ah", IrType::Int8);
                        vec![
                            IrStmt::Assign {
                                dst: al,
                                src: IrExpr::Binary(
                                    BinaryOp::DivU,
                                    Box::new(ax.clone()),
                                    Box::new(divisor.clone()),
                                    IrType::Int8,
                                ),
                            },
                            IrStmt::Assign {
                                dst: ah,
                                src: IrExpr::Binary(
                                    BinaryOp::Mod,
                                    Box::new(ax),
                                    Box::new(divisor),
                                    IrType::Int8,
                                ),
                            },
                        ]
                    }
                    IrType::Int16 => {
                        vec![IrStmt::DivRem {
                            quot_dst: IrExpr::reg("ax", IrType::Int16),
                            rem_dst: IrExpr::reg("dx", IrType::Int16),
                            dividend_high: IrExpr::reg("dx", IrType::Int16),
                            dividend_low: IrExpr::reg("ax", IrType::Int16),
                            divisor,
                            is_signed: false,
                            ty: IrType::Int16,
                        }]
                    }
                    IrType::Int32 => {
                        vec![IrStmt::DivRem {
                            quot_dst: IrExpr::reg("eax", IrType::Int32),
                            rem_dst: IrExpr::reg("edx", IrType::Int32),
                            dividend_high: IrExpr::reg("edx", IrType::Int32),
                            dividend_low: IrExpr::reg("eax", IrType::Int32),
                            divisor,
                            is_signed: false,
                            ty: IrType::Int32,
                        }]
                    }
                    _ => {
                        vec![IrStmt::DivRem {
                            quot_dst: IrExpr::reg("rax", IrType::Int64),
                            rem_dst: IrExpr::reg("rdx", IrType::Int64),
                            dividend_high: IrExpr::reg("rdx", IrType::Int64),
                            dividend_low: IrExpr::reg("rax", IrType::Int64),
                            divisor,
                            is_signed: false,
                            ty: IrType::Int64,
                        }]
                    }
                }
            }

            "nop" | "endbr64" => Vec::new(),
            "int3" => vec![IrStmt::Trap],
            _ => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
        };

        for s in &stmts {
            if let IrStmt::Assign {
                dst: IrExpr::Reg(r, _),
                ..
            } = s
            {
                mark_x86_64_arg_written(r.as_str(), &mut self.arg_live);
                let full = ArchKind::X86_64.normalize_sub_register(r);
                self.assigned.insert(full.clone());
                if full == "rdx" {
                    self.zero_extended = false;
                }
                if matches!(
                    ArchKind::X86_64.normalize_sub_register(r).as_str(),
                    "rax" | "rdx"
                ) {
                    self.sign_extended = false;
                }
            }
        }

        if let [IrStmt::Assign {
            dst: IrExpr::Reg(r, IrType::Int32 | IrType::Int64),
            src: IrExpr::Const(0),
        }] = stmts.as_slice()
        {
            self.zero_extended |= ArchKind::X86_64.normalize_sub_register(r) == "rdx";
        }
        if mnem == "cqo" {
            self.sign_extended = true;
        }
        stmts
    }
}

fn parse_x86_target(ops: &str, _next_pc: u64) -> Option<u64> {
    let t = ops.trim().trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(t, 16).ok()
}

fn parse_x86_rip_relative(s: &str, next_pc: u64) -> Option<u64> {
    let t = s
        .trim()
        .trim_start_matches('&')
        .trim_matches(|c| c == '[' || c == ']');
    if let Some(rip_idx) = t.find("rip") {
        let after = t[rip_idx + 3..].trim();
        if let Some(num_str) = after.strip_prefix('+') {
            let num_str = num_str
                .trim()
                .trim_start_matches("0x")
                .trim_start_matches("0X");
            let offset = u64::from_str_radix(num_str, 16).ok()?;
            return Some(next_pc.wrapping_add(offset));
        } else if let Some(num_str) = after.strip_prefix('-') {
            let num_str = num_str
                .trim()
                .trim_start_matches("0x")
                .trim_start_matches("0X");
            let offset = u64::from_str_radix(num_str, 16).ok()?;
            return Some(next_pc.wrapping_sub(offset));
        }
    }
    None
}

fn parse_x86_lea(src_raw: &str, next_pc: u64, ctx: &ElfContext) -> IrExpr {
    if let Some(target) = parse_x86_rip_relative(src_raw, next_pc) {
        if let Some(s) = resolve_rodata_string(ctx, target) {
            return IrExpr::StringLit(s);
        }
        if let Some(sym) = ctx.syms_map.get(&target) {
            let name = sym.demangled.as_deref().unwrap_or(sym.sym.as_str());
            return IrExpr::reg(format!("&{}", name).as_str(), IrType::Int64);
        }
        return IrExpr::Const(target);
    }
    if src_raw.contains('[') && src_raw.contains(']') {
        return parse_x86_mem_ptr(src_raw, next_pc);
    }
    IrExpr::reg(src_raw, IrType::Int64)
}

fn parse_imm_num(s: &str) -> Result<u64, ()> {
    let t = s.trim().trim_start_matches('#');
    if t.starts_with("0x") || t.starts_with("0X") {
        u64::from_str_radix(&t[2..], 16).map_err(|_| ())
    } else {
        t.parse::<u64>().map_err(|_| ())
    }
}

fn parse_x86_mem_ptr(mem_raw: &str, next_pc: u64) -> IrExpr {
    let clean = mem_raw
        .replace("qword ptr ", "")
        .replace("dword ptr ", "")
        .replace("word ptr ", "")
        .replace("byte ptr ", "");
    let t = clean.trim();
    if let Some(target) = parse_x86_rip_relative(t, next_pc) {
        return IrExpr::Const(target);
    }
    if !t.starts_with('[') || !t.ends_with(']') {
        return IrExpr::reg(t, IrType::Int64);
    }
    let inner = &t[1..t.len() - 1].trim();

    // Split into signed terms by scanning '+' and '-'
    let mut terms: Vec<(i64, &str)> = Vec::new();
    let mut current_sign = 1i64;
    let mut start = 0;
    let bytes = inner.as_bytes();
    for i in 0..bytes.len() {
        let c = bytes[i] as char;
        if c == '+' && i > 0 {
            terms.push((current_sign, &inner[start..i]));
            current_sign = 1;
            start = i + 1;
        } else if c == '-' && i > 0 {
            terms.push((current_sign, &inner[start..i]));
            current_sign = -1;
            start = i + 1;
        }
    }
    if start < inner.len() {
        terms.push((current_sign, &inner[start..]));
    }

    let ty = IrType::Int64;
    let mut acc: Option<IrExpr> = None;
    for (sign, raw_term) in terms {
        let term = raw_term.trim();
        if term.is_empty() {
            continue;
        }
        let expr = if term.contains('*') {
            let parts: Vec<&str> = term.split('*').map(|s| s.trim()).collect();
            if parts.len() == 2 {
                let reg_name = parts[0];
                let scale = parts[1].parse::<u64>().unwrap_or(1);
                let shift = scale.trailing_zeros() as u64;
                if shift > 0 {
                    IrExpr::Binary(
                        BinaryOp::Shl,
                        Box::new(IrExpr::reg(reg_name, ty)),
                        Box::new(IrExpr::Const(shift)),
                        ty,
                    )
                } else {
                    IrExpr::reg(reg_name, ty)
                }
            } else {
                IrExpr::reg(term, ty)
            }
        } else if let Ok(c) = parse_imm_num(term) {
            IrExpr::Const(c)
        } else {
            IrExpr::reg(term, ty)
        };

        acc = Some(match acc {
            None => expr,
            Some(prev) => {
                let op = if sign < 0 {
                    BinaryOp::Sub
                } else {
                    BinaryOp::Add
                };
                IrExpr::Binary(op, Box::new(prev), Box::new(expr), ty)
            }
        });
    }

    acc.unwrap_or_else(|| IrExpr::reg(inner, ty))
}

pub fn infer_x86_operand_type(s: &str) -> IrType {
    let t = s.trim().to_lowercase();
    let name = t
        .replace("qword ptr ", "")
        .replace("dword ptr ", "")
        .replace("word ptr ", "")
        .replace("byte ptr ", "");
    let name = name.trim();

    if t.contains("qword ptr")
        || matches!(
            name,
            "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp"
        )
        || (name.starts_with('r') && name[1..].chars().all(|c| c.is_ascii_digit()))
    {
        IrType::Int64
    } else if t.contains("dword ptr")
        || matches!(
            name,
            "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp"
        )
        || (name.starts_with('r') && name.ends_with('d'))
    {
        IrType::Int32
    } else if t.contains("word ptr")
        || matches!(name, "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp")
        || (name.starts_with('r') && name.ends_with('w'))
    {
        IrType::Int16
    } else if t.contains("byte ptr")
        || matches!(
            name,
            "al" | "bl" | "cl" | "dl" | "ah" | "bh" | "ch" | "dh" | "sil" | "dil" | "bpl" | "spl"
        )
        || (name.starts_with('r') && name.ends_with('b'))
    {
        IrType::Int8
    } else {
        IrType::Int32
    }
}

fn parse_x86_operand(s: &str, next_pc: u64, _ctx: &ElfContext) -> IrExpr {
    let t = s.trim();
    if t.starts_with("0x") || t.starts_with("0X") {
        if let Ok(c) = u64::from_str_radix(&t[2..], 16) {
            return IrExpr::Const(c);
        }
    }
    if let Ok(c) = t.parse::<u64>() {
        return IrExpr::Const(c);
    }
    let ty = infer_x86_operand_type(t);
    if t.contains("rip") {
        if let Some(target) = parse_x86_rip_relative(t, next_pc) {
            return IrExpr::Load {
                ptr: Box::new(IrExpr::Const(target)),
                ty,
            };
        }
    }
    if t.contains('[') && t.ends_with(']') {
        let ptr_expr = parse_x86_mem_ptr(t, next_pc);
        return IrExpr::Load {
            ptr: Box::new(ptr_expr),
            ty,
        };
    }
    IrExpr::reg(t, ty)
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

fn mark_x86_64_arg_written(r: &str, arg_live: &mut ArgLiveness) {
    let r_lower = r.to_lowercase();
    match r_lower.as_str() {
        "rdi" | "edi" => arg_live.written |= 1 << 0,
        "rsi" | "esi" => arg_live.written |= 1 << 1,
        "rdx" | "edx" => arg_live.written |= 1 << 2,
        "rcx" | "ecx" => arg_live.written |= 1 << 3,
        "r8" | "r8d" => arg_live.written |= 1 << 4,
        "r9" | "r9d" => arg_live.written |= 1 << 5,
        _ => {}
    }
}
