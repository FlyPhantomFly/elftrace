//! x86 / i386 (32-bit PC) Instruction Lifter into Architecture-Independent IR.

use crate::decompiler::arch::ArchKind;
use crate::decompiler::ir::{BinaryOp, IrExpr, IrStmt, IrType};
use crate::decompiler::lifters::x86_64::infer_x86_operand_type;
use crate::decompiler::lifters::{flags, InstructionLifter};
use crate::elf_parser::ElfContext;
use std::collections::{HashMap, HashSet};

pub struct X86_32Lifter {
    pub last_cmp: Option<IrExpr>,
    pub entry_done: bool,
    /// How far `esp` is below its value on entry, and the same for `ebp` while
    /// it is the frame pointer.
    depth: i64,
    frame: Option<i64>,
    /// `depth` and `frame` at the targets of the branches seen so far.
    depths: HashMap<u64, (i64, Option<i64>)>,
    /// Values pushed in this block and not popped: `push_0`, `push_1`, ...
    pushed: usize,
    /// `depth` and `frame` in the body, for the code after a `ret`.
    body: i64,
    body_frame: Option<i64>,
    /// Registers the function has written.
    assigned: HashSet<String>,
}

impl X86_32Lifter {
    pub fn new() -> Self {
        Self {
            last_cmp: None,
            entry_done: false,
            depth: 0,
            frame: None,
            depths: HashMap::new(),
            pushed: 0,
            body: 0,
            body_frame: None,
            assigned: HashSet::new(),
        }
    }
}

impl Default for X86_32Lifter {
    fn default() -> Self {
        Self::new()
    }
}

impl InstructionLifter for X86_32Lifter {
    fn reset_state(&mut self) {
        self.last_cmp = None;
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
        if let Some((depth, frame)) = self.depths.get(&address) {
            self.depth = *depth;
            self.frame = *frame;
        }
        let next = address + insn_bytes.len() as u64;
        if mnem == "call" && parse_x86_target(op_str) == Some(next) {
            // `call next; pop ebx` reads the address of the `pop`.
            self.depth += 4;
            let slot = format!("push_{}", self.pushed);
            self.pushed += 1;
            return vec![IrStmt::Assign {
                dst: IrExpr::reg(&slot, IrType::Int32),
                src: IrExpr::Const(next),
            }];
        }
        let ops = self.rebase_stack(op_str.trim());
        let ops = flags::plain_immediate(&ops).unwrap_or(ops);
        let stmts = match (mnem, ops.strip_suffix(", esp")) {
            ("mov", Some(reg)) if reg != "ebp" => {
                let address = self.rebase_stack("[esp]");
                self.lift_one(ctx, "lea", &format!("{reg}, {address}"))
            }
            _ => self.lift_one(ctx, mnem, &ops),
        };
        self.move_stack(mnem, op_str.trim());
        for stmt in &stmts {
            match stmt {
                IrStmt::Assign {
                    dst: IrExpr::Reg(r, _),
                    ..
                } => {
                    let r = ArchKind::X86_32.normalize_sub_register(r);
                    self.assigned.insert(r);
                }
                IrStmt::Branch { target, .. } => {
                    self.depths.insert(*target, (self.depth, self.frame));
                }
                _ => {}
            }
        }
        stmts
    }
}

impl X86_32Lifter {
    /// Rewrite a stack operand so that its offset counts from `esp` on entry:
    /// there `[esp + 4]` is the first argument, whatever was pushed since.
    fn rebase_stack(&self, ops: &str) -> String {
        let Some((before, rest)) = ops.split_once('[') else {
            return ops.to_string();
        };
        let Some((inner, after)) = rest.split_once(']') else {
            return ops.to_string();
        };
        let base = inner.split([' ', '+', '-']).next().unwrap_or("");
        let depth = match (base, self.frame) {
            ("esp", _) => self.depth,
            ("ebp", Some(frame)) => frame,
            _ => return ops.to_string(),
        };
        let mut offset = -depth;
        let mut index = String::new();
        let spaced = inner[3..].replace('+', " + ").replace('-', " - ");
        let words: Vec<&str> = spaced.split_whitespace().collect();
        for pair in words.chunks(2) {
            let [sign, term] = pair else {
                return ops.to_string();
            };
            let number = match term.strip_prefix("0x") {
                Some(hex) => i64::from_str_radix(hex, 16).ok(),
                None => term.parse().ok(),
            };
            match number {
                Some(n) if *sign == "-" => offset -= n,
                Some(n) => offset += n,
                None => index = format!("{index} {sign} {term}"),
            }
        }
        let sign = if offset < 0 { '-' } else { '+' };
        let offset = offset.unsigned_abs();
        format!("{before}[esp{index} {sign} {offset:#x}]{after}")
    }

    /// Follow what the instruction does to `esp` and `ebp`.
    fn move_stack(&mut self, mnem: &str, ops: &str) {
        let amount = || {
            let n = ops.split_once(',')?.1.trim();
            match n.strip_prefix("0x") {
                Some(hex) => i64::from_str_radix(hex, 16).ok(),
                None => n.parse().ok(),
            }
        };
        match mnem {
            "push" => self.depth += 4,
            "pop" => {
                self.depth -= 4;
                if ops == "ebp" {
                    self.frame = None;
                }
            }
            "sub" if ops.starts_with("esp,") => self.depth += amount().unwrap_or(0),
            "add" if ops.starts_with("esp,") => self.depth -= amount().unwrap_or(0),
            // The ABI has `esp + 4` aligned to 16 on entry.
            "and" if ops.starts_with("esp,") => {
                self.depth += (12 - self.depth).rem_euclid(16);
            }
            "mov" if ops == "ebp, esp" => self.frame = Some(self.depth),
            "mov" if ops == "esp, ebp" => self.depth = self.frame.unwrap_or(self.depth),
            "leave" => {
                self.depth = self.frame.take().unwrap_or(self.depth) - 4;
            }
            _ => {}
        }
        // After a return the code belongs to a path that still has the frame.
        let framed = self.body > 0 || self.body_frame.is_some();
        let tail_jump = mnem == "jmp" && self.depth <= 0 && self.frame.is_none() && framed;
        if mnem == "ret" || tail_jump {
            self.depth = self.body;
            self.frame = self.body_frame;
        } else if matches!(mnem, "call" | "cmp" | "test") || mnem.starts_with('j') {
            self.body = self.depth;
            self.body_frame = self.frame;
        }
    }

    fn lift_one(&mut self, ctx: &ElfContext, mnemonic: &str, op_str: &str) -> Vec<IrStmt> {
        let mnem = mnemonic.trim();
        let ops = op_str.trim();

        if mnem == "ret" || mnem.starts_with('j') {
            self.entry_done = true;
        }
        // A frame adjustment only moves `esp`, which `lift` keeps track of.
        if matches!(mnem, "sub" | "add" | "and") && ops.starts_with("esp,")
            || matches!(ops, "ebp, esp" | "esp, ebp") && mnem == "mov"
        {
            return Vec::new();
        }
        if mnem == "push" {
            // The function saves the registers it is going to use, or makes room
            // with `push eax`, before anything else.
            let register = !ops.contains('[') && ops.starts_with('e');
            if register && !self.entry_done && !self.assigned.contains(ops) {
                return Vec::new();
            }
            let slot = IrExpr::reg(&format!("push_{}", self.pushed), IrType::Int32);
            self.pushed += 1;
            return vec![IrStmt::Assign {
                dst: slot,
                src: parse_x86_operand(ops),
            }];
        }
        if mnem == "pop" {
            if self.pushed > 0 {
                self.pushed -= 1;
                let slot = format!("push_{}", self.pushed);
                return vec![IrStmt::Assign {
                    dst: IrExpr::reg(ops, IrType::Int32),
                    src: IrExpr::reg(&slot, IrType::Int32),
                }];
            }
            if matches!(ops, "ebp" | "ebx" | "edi" | "esi") {
                return Vec::new();
            }
        }

        match mnem {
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
                if let Some(target) = parse_x86_target(ops) {
                    vec![IrStmt::Branch { cond: None, target }]
                } else {
                    vec![IrStmt::IndirectBranch {
                        target: parse_x86_operand(ops),
                    }]
                }
            }
            "call" => {
                self.last_cmp = None;
                // The arguments pushed in this block, the last one first.
                let args: Vec<IrExpr> = (0..std::mem::take(&mut self.pushed))
                    .rev()
                    .map(|i| IrExpr::reg(&format!("push_{i}"), IrType::Int32))
                    .collect();
                let Some(target) = parse_x86_target(ops) else {
                    return vec![IrStmt::Call {
                        target: parse_x86_operand(ops),
                        name: None,
                        args,
                        ret_dst: Some(IrExpr::reg("eax", IrType::Int32)),
                    }];
                };
                let name = ctx
                    .syms_map
                    .get(&target)
                    .map(|s| s.demangled.as_deref().unwrap_or(s.sym.as_str()).to_string());
                vec![IrStmt::Call {
                    target: IrExpr::Const(target),
                    name,
                    args,
                    ret_dst: Some(IrExpr::reg("eax", IrType::Int32)),
                }]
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
                    let r1 = parse_x86_operand(parts[0]);
                    let r2 = parse_x86_operand(parts[1]);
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
                    let r1 = parse_x86_operand(parts[0]);
                    let r2 = parse_x86_operand(parts[1]);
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
                            IrType::Int32,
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
            m if m.starts_with('j') => match parse_x86_target(ops) {
                Some(target) => vec![IrStmt::Branch {
                    cond: Some(flags::condition(&self.last_cmp, flags::x86_cc(&m[1..]))),
                    target,
                }],
                None => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
            },

            // LEA (Load Effective Address - ebx GOT offsets)
            "lea" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int32);
                    let src = if parts[1].contains('[') && parts[1].contains(']') {
                        parse_x86_mem_ptr(parts[1])
                    } else {
                        IrExpr::reg(parts[1], IrType::Int32)
                    };
                    vec![IrStmt::Assign { dst, src }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }

            // Conditional Move (CMOVcc)
            m if m.starts_with("cmov") => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let dst = IrExpr::reg(parts[0], IrType::Int32);
                    let src = parse_x86_operand(parts[1]);
                    let cond_suffix = &m[4..];
                    let cond = flags::condition(&self.last_cmp, flags::x86_cc(cond_suffix));
                    vec![IrStmt::Assign {
                        dst: dst.clone(),
                        src: IrExpr::Ternary {
                            cond: Box::new(cond),
                            true_val: Box::new(src),
                            false_val: Box::new(dst),
                            ty: IrType::Int32,
                        },
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            m if m.starts_with("set") => {
                let dst = parse_x86_operand(ops);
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
                    ArchKind::X86_32,
                    mnem,
                    ops,
                    ty,
                    parse_x86_operand,
                    parse_x86_mem_ptr,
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
                        let ptr = parse_x86_mem_ptr(dst_raw);
                        let val = parse_x86_operand(src_raw);
                        vec![IrStmt::Store {
                            ptr,
                            val,
                            ty: op_ty,
                        }]
                    } else if src_raw.contains('[') {
                        let dst = IrExpr::reg(dst_raw, op_ty);
                        let ptr = parse_x86_mem_ptr(src_raw);
                        vec![IrStmt::Assign {
                            dst,
                            src: IrExpr::Load {
                                ptr: Box::new(ptr),
                                ty: op_ty,
                            },
                        }]
                    } else {
                        let dst = IrExpr::reg(dst_raw, dst_ty);
                        let src = parse_x86_operand(src_raw);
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
                    let rhs = parse_x86_operand(parts[1]);
                    vec![IrStmt::Assign {
                        dst: dst.clone(),
                        src: IrExpr::Binary(BinaryOp::Mul, Box::new(dst), Box::new(rhs), ty),
                    }]
                } else if parts.len() == 3 {
                    let dst = IrExpr::reg(parts[0], ty);
                    let r1 = parse_x86_operand(parts[1]);
                    let r2 = parse_x86_operand(parts[2]);
                    vec![IrStmt::Assign {
                        dst,
                        src: IrExpr::Binary(BinaryOp::Mul, Box::new(r1), Box::new(r2), ty),
                    }]
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "movzx" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let dst_ty = infer_x86_operand_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], dst_ty);
                    let src = parse_x86_operand(parts[1]);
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
                    let src = parse_x86_operand(parts[1]);
                    let src_ty = infer_x86_operand_type(parts[1]);
                    let shift = match src_ty {
                        IrType::Int8 => 24,
                        IrType::Int16 => 16,
                        _ => 0,
                    };
                    if shift > 0 {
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
                        vec![IrStmt::Assign { dst, src }]
                    }
                } else {
                    vec![IrStmt::Asm(format!("{} {}", mnem, ops))]
                }
            }
            "movsxd" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                if parts.len() == 2 {
                    let dst_ty = infer_x86_operand_type(parts[0]);
                    let dst = IrExpr::reg(parts[0], dst_ty);
                    let src = parse_x86_operand(parts[1]);
                    vec![IrStmt::Assign { dst, src }]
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
            "idiv" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                let divisor = parse_x86_operand(parts[0]);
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
            "div" => {
                let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
                let divisor = parse_x86_operand(parts[0]);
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

            "nop" | "endbr32" => Vec::new(),
            "int3" => vec![IrStmt::Trap],
            _ => vec![IrStmt::Asm(format!("{} {}", mnem, ops))],
        }
    }
}

fn parse_x86_target(ops: &str) -> Option<u64> {
    let t = ops.trim().trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(t, 16).ok()
}

fn parse_imm_num(s: &str) -> Result<u64, ()> {
    let t = s.trim().trim_start_matches('#');
    if t.starts_with("0x") || t.starts_with("0X") {
        u64::from_str_radix(&t[2..], 16).map_err(|_| ())
    } else {
        t.parse::<u64>().map_err(|_| ())
    }
}

fn parse_x86_mem_ptr(mem_raw: &str) -> IrExpr {
    let clean = mem_raw
        .replace("qword ptr ", "")
        .replace("dword ptr ", "")
        .replace("word ptr ", "")
        .replace("byte ptr ", "");
    let t = clean.trim();
    if !t.starts_with('[') || !t.ends_with(']') {
        return IrExpr::reg(t, IrType::Int32);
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

    let ty = IrType::Int32;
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

fn parse_x86_operand(s: &str) -> IrExpr {
    let t_clean = s
        .trim()
        .replace("dword ptr ", "")
        .replace("word ptr ", "")
        .replace("byte ptr ", "");
    let t = t_clean.trim();
    if t.starts_with("0x") || t.starts_with("0X") {
        if let Ok(c) = u64::from_str_radix(&t[2..], 16) {
            return IrExpr::Const(c);
        }
    }
    if let Ok(c) = t.parse::<u64>() {
        return IrExpr::Const(c);
    }
    // The size prefix is gone from `t`.
    let ty = infer_x86_operand_type(s);
    if t.contains('[') && t.ends_with(']') {
        let ptr_expr = parse_x86_mem_ptr(t);
        return IrExpr::Load {
            ptr: Box::new(ptr_expr),
            ty,
        };
    }
    IrExpr::reg(t, ty)
}
