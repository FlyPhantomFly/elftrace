//! Shared Control-Flow and Data-Flow Analysis Pipeline.

use super::arch::ArchKind;
use super::ir::{BinaryOp, IrBlock, IrExpr, IrFunction, IrStmt, IrType, ParamInfo};
use super::lifters::arm32::{conditional_return, Arm32Lifter};
use super::lifters::arm64::Arm64Lifter;
use super::lifters::x86_32::X86_32Lifter;
use super::lifters::x86_64::X86_64Lifter;
use super::lifters::{flags, InstructionLifter};
use super::structuring::jumptable::{self, Code, JumpTable};
use super::structuring::regions::negate_condition;
use crate::disasm::{disassemble, is_jump, is_return, jump_target};
use crate::elf_parser::ElfContext;
use crate::model::CodeInsItem;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Lifting stops after this many rounds of finding switches behind switches.
const MAX_PASSES: usize = 32;

pub struct DecompilerPipeline {
    pub arch: ArchKind,
}

/// An A32 instruction that computes `pc`, such as the `add pc, r0, r1` of a
/// jump table.
pub(crate) fn writes_pc(mnemonic: &str, operands: &str) -> bool {
    operands.split(',').next().map(str::trim) == Some("pc")
        && !["cmp", "cmn", "tst", "teq", "str", "push"]
            .iter()
            .any(|reads| mnemonic.starts_with(reads))
}

/// A value written to `pc` is where the code goes on.
fn jump_through_pc(stmts: &mut Vec<IrStmt>, next: Option<u64>) {
    let written = stmts.iter().position(|stmt| {
        matches!(stmt, IrStmt::Assign { dst: IrExpr::Reg(r, _), .. } if r.eq_ignore_ascii_case("pc"))
    });
    if let Some(at) = written {
        if let IrStmt::Assign { src, .. } = stmts.swap_remove(at) {
            stmts.truncate(at);
            let is_pc = |e: &IrExpr| matches!(e, IrExpr::Reg(r, _) if r.eq_ignore_ascii_case("pc"));
            match (src, next) {
                // `ldrls pc, [pc, r3, lsl #2]` goes on behind it otherwise.
                (
                    IrExpr::Ternary {
                        cond,
                        true_val,
                        false_val,
                        ..
                    },
                    Some(next),
                ) if is_pc(&false_val) => {
                    stmts.push(IrStmt::Branch {
                        cond: Some(negate_condition(*cond)),
                        target: next,
                    });
                    stmts.push(IrStmt::IndirectBranch { target: *true_val });
                }
                (target, _) => stmts.push(IrStmt::IndirectBranch { target }),
            }
        }
    }
}

/// ARM keeps large constants behind the code (`ldr r1, [pc, #8]`) and the
/// distance to its data too (`ldr r0, [pc, #8]; add r0, pc, r0`). `known` has the
/// registers that hold such a constant in this block.
fn read_literals(
    stmts: &mut [IrStmt],
    ctx: &ElfContext,
    function: &std::ops::Range<u64>,
    known: &mut HashMap<String, u64>,
) {
    let literal = |address: u64| {
        let end = address.checked_add(4)?;
        if address < function.start || end > function.end {
            return None;
        }
        let at = ctx.vaddr_to_offset(address)? as usize;
        let bytes = ctx.raw.get(at..at.checked_add(4)?)?;
        Some(u64::from(u32::from_le_bytes(bytes.try_into().ok()?)))
    };
    for stmt in stmts {
        match stmt {
            IrStmt::Assign {
                dst: IrExpr::Reg(name, _),
                src,
            } => {
                let value = match &*src {
                    IrExpr::Load {
                        ptr,
                        ty: IrType::Int32,
                    } => match &**ptr {
                        IrExpr::Const(address) => literal(*address),
                        _ => None,
                    },
                    IrExpr::Binary(BinaryOp::Add, l, r, _) => match (&**l, &**r) {
                        (IrExpr::Const(c), IrExpr::Reg(from, _))
                        | (IrExpr::Reg(from, _), IrExpr::Const(c)) => known
                            .get(from)
                            .filter(|_| function.contains(c))
                            .map(|held| c.wrapping_add(*held) & 0xffff_ffff),
                        _ => None,
                    },
                    _ => None,
                };
                match value {
                    Some(value) => {
                        *src = IrExpr::Const(value);
                        known.insert(name.clone(), value);
                    }
                    None => {
                        known.remove(name);
                    }
                }
            }
            IrStmt::Store { .. } | IrStmt::Branch { .. } | IrStmt::Comment(_) => {}
            _ => known.clear(),
        }
    }
}

/// What an A32 or Thumb instruction reads as `pc` is a constant.
fn bind_pc(stmts: &mut [IrStmt], ins: &CodeInsItem, thumb: bool) {
    let mnemonic = ins.mnemonic.trim();
    let address = if !thumb {
        ins.address + 8
    } else if mnemonic.contains("ldr")
        || mnemonic.starts_with("adr")
        || (mnemonic.starts_with("add") && ins.op_str.contains('#'))
    {
        (ins.address + 4) & !3
    } else {
        ins.address + 4
    };
    fn bind(expr: &mut IrExpr, address: u64) {
        match expr {
            IrExpr::Reg(name, _) if name == "pc" => *expr = IrExpr::Const(address),
            IrExpr::Unary(_, inner, _) => bind(inner, address),
            IrExpr::Binary(op, l, r, _) => {
                bind(l, address);
                bind(r, address);
                if let (BinaryOp::Add, IrExpr::Const(a), IrExpr::Const(b)) = (&*op, &**l, &**r) {
                    *expr = IrExpr::Const(a.wrapping_add(*b) & 0xffff_ffff);
                }
            }
            IrExpr::Load { ptr, .. } => bind(ptr, address),
            IrExpr::Ternary {
                cond,
                true_val,
                false_val,
                ..
            } => {
                bind(cond, address);
                bind(true_val, address);
                bind(false_val, address);
            }
            _ => {}
        }
    }
    if !ins.op_str.contains("pc") {
        return;
    }
    for stmt in stmts {
        match stmt {
            IrStmt::Assign { src, .. } => bind(src, address),
            IrStmt::Store { ptr, val, .. } => {
                bind(ptr, address);
                bind(val, address);
            }
            IrStmt::IndirectBranch { target } => bind(target, address),
            _ => {}
        }
    }
}

/// The function's instructions without the jump tables that lie between them.
pub(crate) fn decode_around_tables(
    ctx: &ElfContext,
    address: u64,
    size: u64,
    thumb: bool,
    tables: &BTreeMap<u64, JumpTable>,
) -> Result<Vec<CodeInsItem>, String> {
    let e_machine = ctx
        .get_info()
        .map(|i| i.e_machine)
        .map_err(|e| format!("Failed to read ELF header: {}", e))?;
    let align = match e_machine {
        40 if thumb => 2,
        40 | 183 => 4,
        _ => 1,
    };
    let end = address.saturating_add(size);
    let mut data: Vec<_> = tables
        .values()
        .filter_map(|t| t.inline_data.clone())
        .collect();
    if thumb {
        // Data between the instructions, such as a table nobody has recovered
        // yet, puts the decoder out of step. A case is where one starts.
        data.extend(tables.values().flat_map(|t| t.targets()).map(|t| t..t));
    }
    data.sort_unstable_by_key(|d| (d.start, d.end));
    data.push(end..end);
    let mut out = Vec::new();
    let mut from = address;
    for gap in data {
        if gap.start > from {
            let offset = ctx
                .vaddr_to_offset(from)
                .map(|offset| offset as usize)
                .filter(|offset| *offset < ctx.raw.len())
                .ok_or("Offset out of file bounds")?;
            let code = disassemble(
                &ctx.raw[offset..],
                from,
                gap.start.min(end) - from,
                e_machine,
                thumb,
            )
            .map_err(|e| format!("Disassembly error: {}", e))?;
            out.extend(code.data);
        }
        from = from.max(gap.end.next_multiple_of(align));
    }
    Ok(out)
}

/// False when a "register" is operand text the lifter could not read.
fn names_registers(stmt: &IrStmt) -> bool {
    fn known(expr: &IrExpr) -> bool {
        match expr {
            IrExpr::Reg(name, _) => !name.contains([',', '[', ']', '{', '}', ' ', '#', '!']),
            IrExpr::Unary(_, inner, _) => known(inner),
            IrExpr::Binary(_, l, r, _) => known(l) && known(r),
            IrExpr::Load { ptr, .. } => known(ptr),
            IrExpr::Ternary {
                cond,
                true_val,
                false_val,
                ..
            } => known(cond) && known(true_val) && known(false_val),
            IrExpr::Call { target, args, .. } => known(target) && args.iter().all(known),
            IrExpr::Const(_) | IrExpr::StringLit(_) | IrExpr::StackVar { .. } => true,
        }
    }
    match stmt {
        IrStmt::Assign { dst, src } => known(dst) && known(src),
        IrStmt::Store { ptr, val, .. } => known(ptr) && known(val),
        _ => true,
    }
}

impl DecompilerPipeline {
    pub fn new(arch: ArchKind) -> Self {
        Self { arch }
    }

    fn lifter(&self) -> Result<Box<dyn InstructionLifter>, String> {
        Ok(match self.arch {
            ArchKind::AArch64 => Box::new(Arm64Lifter::new()),
            ArchKind::Arm32 => Box::new(Arm32Lifter::new()),
            ArchKind::X86_64 => Box::new(X86_64Lifter::new()),
            ArchKind::X86_32 => Box::new(X86_32Lifter::new()),
            ArchKind::RiscV64 => {
                return Err("RISC-V (e_machine 243) is not supported by the decompiler".to_string())
            }
            ArchKind::Unknown => {
                return Err("Unknown architecture: cannot select a decompiler lifter".to_string())
            }
        })
    }

    /// The switches of a function, by the address of their indirect branch.
    pub fn jump_tables(
        &self,
        ctx: &ElfContext,
        address: u64,
        size: u64,
        thumb: bool,
    ) -> BTreeMap<u64, JumpTable> {
        match self.blocks_and_tables(ctx, address, size, thumb) {
            Ok((.., tables)) => tables,
            Err(_) => BTreeMap::new(),
        }
    }

    /// Lift the function, find its switches, and lift it again with their cases
    /// as blocks and without their tables, until nothing changes. Also returns
    /// the first and the last instruction's address.
    #[allow(clippy::type_complexity)]
    fn blocks_and_tables(
        &self,
        ctx: &ElfContext,
        address: u64,
        size: u64,
        thumb: bool,
    ) -> Result<(Vec<IrBlock>, u64, u64, BTreeMap<u64, JumpTable>), String> {
        let code = Code {
            ctx,
            arch: self.arch,
            thumb,
            range: address..address.saturating_add(size),
        };
        let mut tables: BTreeMap<u64, JumpTable> = BTreeMap::new();
        let mut rejected: HashSet<u64> = HashSet::new();
        for pass in 0.. {
            let insns = decode_around_tables(ctx, address, size, thumb, &tables)?;
            let (first, last) = match (insns.first(), insns.last()) {
                (Some(first), Some(last)) => (first.address, last.address),
                _ => return Err(format!("No instructions decoded at 0x{:08x}", address)),
            };
            if !tables.is_empty() {
                // A case in the middle of an instruction is no case.
                let starts: HashSet<u64> = insns.iter().map(|i| i.address).collect();
                let bad = |t: &JumpTable| !t.targets().iter().all(|t| starts.contains(t));
                let before = rejected.len();
                rejected.extend(tables.values().filter(|t| bad(t)).map(|t| t.branch));
                if rejected.len() > before {
                    tables.retain(|branch, _| !rejected.contains(branch));
                    continue;
                }
            }
            let mut blocks = self.lift_blocks(ctx, address, size, thumb, &insns, &tables)?;
            if pass >= MAX_PASSES {
                return Ok((blocks, first, last, BTreeMap::new()));
            }
            let mut found = jumptable::recover_all(&code, &blocks, &tables);
            found.retain(|branch, _| !rejected.contains(branch));
            if found != tables {
                // With no pass left, the last one lifts without any.
                tables = if pass + 1 == MAX_PASSES {
                    BTreeMap::new()
                } else {
                    found
                };
                continue;
            }
            for block in &mut blocks {
                let Some(table) = tables.get(&block.end_address) else {
                    continue;
                };
                if let Some((at, value)) = &table.copy {
                    let dst = table.selector.clone();
                    let src = value.clone();
                    block.stmts.insert(*at, IrStmt::Assign { dst, src });
                }
            }
            jumptable::drop_dispatch(self.arch, &mut blocks, &mut tables);
            return Ok((blocks, first, last, tables));
        }
        unreachable!("the passes are counted")
    }

    fn lift_blocks(
        &self,
        ctx: &ElfContext,
        address: u64,
        size: u64,
        thumb: bool,
        insns: &[CodeInsItem],
        tables: &BTreeMap<u64, JumpTable>,
    ) -> Result<Vec<IrBlock>, String> {
        let mut lifter = self.lifter()?;
        let function = address..address.saturating_add(size);
        let mut literals: HashMap<String, u64> = HashMap::new();
        // Identify basic block leaders.
        let mut block_starts = HashSet::new();
        block_starts.insert(insns[0].address);

        for (i, ins) in insns.iter().enumerate() {
            let mnem = ins.mnemonic.as_str();
            // A block also ends at a call: the lifter forgets what it knew.
            let is_branch = is_jump(mnem) || mnem.starts_with("bl");
            let is_ret = is_return(mnem, &ins.op_str)
                || (self.arch == ArchKind::Arm32
                    && (writes_pc(mnem, &ins.op_str)
                        || conditional_return(mnem, &ins.op_str).is_some()));

            if is_branch {
                if let Some(target) = jump_target(&ins.op_str) {
                    if target >= address && target - address < size {
                        block_starts.insert(target);
                    }
                }
                if i + 1 < insns.len() {
                    block_starts.insert(insns[i + 1].address);
                }
            } else if is_ret && i + 1 < insns.len() {
                block_starts.insert(insns[i + 1].address);
            }
        }

        block_starts.extend(tables.values().flat_map(JumpTable::targets));

        // Lift instructions into shared IR statements partitioned by blocks.
        let mut blocks = Vec::new();
        let mut current_block_id = 0;
        let mut current_stmts = Vec::new();
        let mut current_start = insns[0].address;
        let mut current_end = insns[0].address;

        for (index, ins) in insns.iter().enumerate() {
            if index % 64 == 0 && crate::request::stopped() {
                return Err(super::STOPPED.to_string());
            }
            // A block with no statements (only a compare, or padding in front of
            // a loop) stays: a branch may lead to it, and what was known before
            // it does not hold on that path.
            if block_starts.contains(&ins.address) && ins.address != current_start {
                blocks.push(IrBlock {
                    id: current_block_id,
                    start_address: current_start,
                    end_address: current_end,
                    stmts: current_stmts,
                });
                current_block_id += 1;
                current_stmts = Vec::new();
                current_start = ins.address;
                lifter.reset_state();
            }
            current_end = ins.address;

            let mut lifted = lifter.lift(ctx, ins.address, &ins.mnemonic, &ins.op_str, &ins.bytes);
            if self.arch == ArchKind::Arm32 {
                jump_through_pc(&mut lifted, insns.get(index + 1).map(|next| next.address));
                bind_pc(&mut lifted, ins, thumb);
                if current_stmts.is_empty() {
                    literals.clear();
                }
                read_literals(&mut lifted, ctx, &function, &mut literals);
            }
            if !lifted.iter().all(names_registers) {
                // An operand the lifter does not know: the instruction says more
                // than a guess would.
                let text = format!("{} {}", ins.mnemonic.trim(), ins.op_str.trim());
                lifted = vec![IrStmt::Asm(text)];
            }
            if !flags::writes_flags(self.arch, ins.mnemonic.trim()) {
                lifted = flags::keep_compared_values(self.arch, lifter.pending_flags(), lifted);
            }
            current_stmts.extend(lifted);
        }

        if !current_stmts.is_empty() {
            blocks.push(IrBlock {
                id: current_block_id,
                start_address: current_start,
                end_address: current_end,
                stmts: current_stmts,
            });
        }
        Ok(blocks)
    }

    pub fn analyze_function(
        &self,
        ctx: &ElfContext,
        name: String,
        address: u64,
        size: u64,
        thumb: bool,
    ) -> Result<IrFunction, String> {
        // Architecture must have a lifter before any bytes are read: decoding an
        // unsupported ELF as AArch64 would produce confident-looking wrong IR.
        self.lifter()?;

        let offset = match ctx.vaddr_to_offset(address) {
            Some(off) => off as usize,
            None => {
                return Err(format!(
                    "Failed to resolve address 0x{:08x} to file offset",
                    address
                ))
            }
        };

        if offset >= ctx.raw.len() {
            return Err("Offset out of file bounds".to_string());
        }

        let (mut blocks, first, last, jump_tables) =
            self.blocks_and_tables(ctx, address, size, thumb)?;

        // The i386 lifter states stack offsets from `esp` on entry.
        let base_stack_offset = 4;
        if self.arch == ArchKind::Arm32 {
            drop_unused_frame_pointer(&mut blocks);
        }
        for block in &mut blocks {
            flags::drop_unread_copies(&mut block.stmts);
            if self.arch == ArchKind::X86_32 {
                // An argument's slot is that parameter, also when written.
                for stmt in &mut block.stmts {
                    if let IrStmt::Store { ptr, val, ty } = stmt {
                        if resolve_x86_stack_arg(ptr, base_stack_offset).is_some() {
                            let ptr = Box::new(ptr.clone());
                            *stmt = IrStmt::Assign {
                                dst: IrExpr::Load { ptr, ty: *ty },
                                src: val.clone(),
                            };
                        }
                    }
                }
            }
            // A jump out of the function to a known one is a tail call.
            if let Some(IrStmt::Branch { cond: None, target }) = block.stmts.last() {
                let target = *target;
                let sym = ctx.syms_map.get(&target);
                if let Some(sym) = sym.filter(|_| !(first..=last).contains(&target)) {
                    let name = sym.demangled.as_deref().unwrap_or(sym.sym.as_str());
                    block.stmts.pop();
                    block.stmts.extend([
                        IrStmt::Comment("tail call with the current argument registers".into()),
                        IrStmt::Call {
                            target: IrExpr::Const(target),
                            name: Some(name.to_string()),
                            args: Vec::new(),
                            ret_dst: Some(IrExpr::reg(
                                self.arch.default_return_register(),
                                self.arch.pointer_type(),
                            )),
                        },
                        IrStmt::Return(None),
                    ]);
                }
            }
        }

        // Def-use analysis: infer the actual function parameters used.
        let arg_candidates = self.arch.argument_registers();
        let mut read_before_def = HashSet::new();
        let mut raw_reads = HashSet::new();
        let mut defined = HashSet::new();
        let mut assigned_regs = HashSet::new();

        for block in &blocks {
            for stmt in &block.stmts {
                match stmt {
                    IrStmt::Assign { dst, src } => {
                        collect_reads(
                            src,
                            &defined,
                            &mut read_before_def,
                            &mut raw_reads,
                            self.arch,
                        );
                        if let IrExpr::Reg(r, _) = dst {
                            assigned_regs.insert(r.to_lowercase());
                            defined.insert(self.arch.normalize_sub_register(r));
                        }
                    }
                    IrStmt::Store { ptr, val, .. } => {
                        collect_reads(
                            ptr,
                            &defined,
                            &mut read_before_def,
                            &mut raw_reads,
                            self.arch,
                        );
                        collect_reads(
                            val,
                            &defined,
                            &mut read_before_def,
                            &mut raw_reads,
                            self.arch,
                        );
                    }
                    IrStmt::DivRem {
                        quot_dst,
                        rem_dst,
                        dividend_high,
                        dividend_low,
                        divisor,
                        ..
                    } => {
                        collect_reads(
                            dividend_high,
                            &defined,
                            &mut read_before_def,
                            &mut raw_reads,
                            self.arch,
                        );
                        collect_reads(
                            dividend_low,
                            &defined,
                            &mut read_before_def,
                            &mut raw_reads,
                            self.arch,
                        );
                        collect_reads(
                            divisor,
                            &defined,
                            &mut read_before_def,
                            &mut raw_reads,
                            self.arch,
                        );
                        if let IrExpr::Reg(r, _) = quot_dst {
                            assigned_regs.insert(r.to_lowercase());
                            defined.insert(self.arch.normalize_sub_register(r));
                        }
                        if let IrExpr::Reg(r, _) = rem_dst {
                            assigned_regs.insert(r.to_lowercase());
                            defined.insert(self.arch.normalize_sub_register(r));
                        }
                    }
                    IrStmt::Call {
                        ret_dst: Some(IrExpr::Reg(r, _)),
                        ..
                    } => {
                        assigned_regs.insert(r.to_lowercase());
                        defined.insert(self.arch.normalize_sub_register(r));
                    }
                    IrStmt::Branch { cond: Some(c), .. } => {
                        collect_reads(c, &defined, &mut read_before_def, &mut raw_reads, self.arch);
                    }
                    IrStmt::IndirectBranch { target } => {
                        collect_reads(
                            target,
                            &defined,
                            &mut read_before_def,
                            &mut raw_reads,
                            self.arch,
                        );
                    }
                    IrStmt::Return(Some(v)) => {
                        collect_reads(v, &defined, &mut read_before_def, &mut raw_reads, self.arch);
                    }
                    _ => {}
                }
            }
        }

        // Track pointer dereferences and register aliases
        let mut ptr_params: HashMap<String, IrType> = HashMap::new();
        let mut fn_ptr_params: HashSet<String> = HashSet::new();
        let mut reg_aliases: HashMap<String, String> = HashMap::new();

        for block in &blocks {
            for stmt in &block.stmts {
                match stmt {
                    IrStmt::Assign { dst, src } => {
                        if let (IrExpr::Reg(d, _), IrExpr::Reg(s, _)) = (dst, src) {
                            let s_norm = self.arch.normalize_sub_register(s);
                            let d_norm = self.arch.normalize_sub_register(d);
                            reg_aliases.insert(d_norm, s_norm);
                        } else if let (IrExpr::Reg(d, _), IrExpr::Load { ptr, .. }) = (dst, src) {
                            if let Some(arg_idx) = resolve_x86_stack_arg(ptr, base_stack_offset) {
                                let d_norm = self.arch.normalize_sub_register(d);
                                reg_aliases.insert(d_norm, format!("a{}", arg_idx));
                            }
                        }
                        if let IrExpr::Load { ptr, ty } = src {
                            check_ptr_access(ptr, *ty, &mut ptr_params, &reg_aliases, self.arch);
                        }
                    }
                    IrStmt::Store { ptr, ty, .. } => {
                        check_ptr_access(ptr, *ty, &mut ptr_params, &reg_aliases, self.arch);
                    }
                    IrStmt::Call {
                        target: IrExpr::Reg(target_reg, _),
                        name,
                        ..
                    } if name.is_none() => {
                        let norm = self.arch.normalize_sub_register(target_reg);
                        let root = reg_aliases.get(&norm).cloned().unwrap_or(norm);
                        fn_ptr_params.insert(root);
                    }
                    _ => {}
                }
            }
        }

        // Infer contiguous positional parameters up to the maximum argument register read
        let mut max_arg_idx: Option<usize> = None;
        for (idx, &arg_reg) in arg_candidates.iter().enumerate() {
            let norm = self.arch.normalize_sub_register(arg_reg);
            if read_before_def.contains(&norm) {
                max_arg_idx = Some(idx);
            }
        }

        let mut inferred_params = Vec::new();
        if let Some(max_i) = max_arg_idx {
            for (i, &arg_reg) in arg_candidates.iter().enumerate().take(max_i + 1) {
                let norm = self.arch.normalize_sub_register(arg_reg);
                let is_fn_ptr = fn_ptr_params.contains(&norm);
                // A register written later holds other values too; typed as
                // a pointer, C would scale the arithmetic done on it.
                let reused = defined.contains(&norm);
                let is_ptr = !reused && (ptr_params.contains_key(&norm) || is_fn_ptr);
                let is_fn_ptr = is_ptr && is_fn_ptr;
                let ty = if let Some(&deref_ty) = ptr_params.get(&norm).filter(|_| is_ptr) {
                    deref_ty
                } else {
                    match self.arch {
                        ArchKind::AArch64 => {
                            let w_name = format!("w{}", &norm[1..]);
                            if raw_reads.contains(&w_name)
                                && !raw_reads.contains(&norm)
                                && !assigned_regs.contains(&norm)
                            {
                                IrType::Int32
                            } else {
                                IrType::Int64
                            }
                        }
                        ArchKind::X86_64 => {
                            let is_32 = raw_reads.iter().any(|r| {
                                (r.starts_with('e') || r.ends_with('d'))
                                    && self.arch.normalize_sub_register(r) == norm
                            }) && !raw_reads.contains(&norm)
                                && !assigned_regs.contains(&norm);
                            if is_32 {
                                IrType::Int32
                            } else {
                                IrType::Int64
                            }
                        }
                        _ => self.arch.pointer_type(),
                    }
                };
                inferred_params.push(ParamInfo {
                    name: format!("a{}", i),
                    ty,
                    is_ptr,
                    is_fn_ptr,
                });
            }
        }

        // x86_32: Recover stack parameters [esp + ...] or [ebp + ...]
        if self.arch == ArchKind::X86_32 && inferred_params.is_empty() {
            let stack_arg_count = count_x86_stack_args(&blocks, base_stack_offset);
            for i in 0..stack_arg_count {
                let p_name = format!("a{}", i);
                let is_fn_ptr = fn_ptr_params.contains(&p_name);
                let is_ptr = ptr_params.contains_key(&p_name) || is_fn_ptr;
                let ty = ptr_params.get(&p_name).copied().unwrap_or(IrType::Int32);
                inferred_params.push(ParamInfo {
                    name: p_name,
                    ty,
                    is_ptr,
                    is_fn_ptr,
                });
            }
        }

        // Fallback for JNI functions
        let is_jni = name.contains("JNI_OnLoad") || name.starts_with("Java_");
        if inferred_params.is_empty() && is_jni {
            inferred_params = vec![
                ParamInfo {
                    name: "a0".to_string(),
                    ty: self.arch.pointer_type(),
                    is_ptr: true,
                    is_fn_ptr: false,
                },
                ParamInfo {
                    name: "a1".to_string(),
                    ty: self.arch.pointer_type(),
                    is_ptr: true,
                    is_fn_ptr: false,
                },
                ParamInfo {
                    name: "a2".to_string(),
                    ty: self.arch.pointer_type(),
                    is_ptr: false,
                    is_fn_ptr: false,
                },
                ParamInfo {
                    name: "a3".to_string(),
                    ty: self.arch.pointer_type(),
                    is_ptr: false,
                    is_fn_ptr: false,
                },
            ];
        }

        // Accurate return type and return register inference.
        let (ret_type, ret_reg) = infer_return_info(self.arch, &assigned_regs);

        Ok(IrFunction {
            jump_tables: jump_tables
                .into_values()
                .map(|table| (table.block_start, table))
                .collect(),
            name,
            start_address: address,
            size,
            blocks,
            ret_type,
            ret_reg,
            base_stack_offset,
            inferred_params,
        })
    }
}

fn infer_return_info(arch: ArchKind, assigned_regs: &HashSet<String>) -> (IrType, String) {
    match arch {
        ArchKind::AArch64 => {
            if assigned_regs.contains("d0") {
                (IrType::Float64, "d0".to_string())
            } else if assigned_regs.contains("s0") {
                (IrType::Float32, "s0".to_string())
            } else if assigned_regs.contains("w0") && !assigned_regs.contains("x0") {
                (IrType::Int32, "w0".to_string())
            } else if assigned_regs.contains("x0") {
                (IrType::Int64, "x0".to_string())
            } else {
                (IrType::Void, String::new())
            }
        }
        ArchKind::X86_64 => {
            if assigned_regs.contains("eax") && !assigned_regs.contains("rax") {
                (IrType::Int32, "eax".to_string())
            } else if assigned_regs.contains("al")
                && !assigned_regs.contains("rax")
                && !assigned_regs.contains("eax")
            {
                (IrType::Int8, "al".to_string())
            } else if assigned_regs.contains("rax") {
                (IrType::Int64, "rax".to_string())
            } else {
                (IrType::Void, String::new())
            }
        }
        ArchKind::X86_32 => {
            if assigned_regs.contains("al") && !assigned_regs.contains("eax") {
                (IrType::Int8, "al".to_string())
            } else if assigned_regs.contains("eax") {
                (IrType::Int32, "eax".to_string())
            } else {
                (IrType::Void, String::new())
            }
        }
        ArchKind::Arm32 => {
            if assigned_regs.contains("r0") {
                (IrType::Int32, "r0".to_string())
            } else {
                (IrType::Void, String::new())
            }
        }
        _ => (
            arch.pointer_type(),
            arch.default_return_register().to_string(),
        ),
    }
}

/// Most ARM functions set a frame pointer and never use it.
fn drop_unused_frame_pointer(blocks: &mut [IrBlock]) {
    for fp in ["r7", "fp", "r11"] {
        let is_setup = |s: &IrStmt| match s {
            IrStmt::Assign {
                dst: IrExpr::Reg(d, _),
                src: IrExpr::Reg(base, _),
            } => d == fp && base == "sp",
            IrStmt::Assign {
                dst: IrExpr::Reg(d, _),
                src: IrExpr::Binary(BinaryOp::Add, base, by, _),
            } => {
                d == fp
                    && matches!(**by, IrExpr::Const(_))
                    && matches!(&**base, IrExpr::Reg(b, _) if b == "sp" || b == fp)
            }
            _ => false,
        };
        let quoted = format!("\"{fp}\"");
        let rest = blocks.iter().flat_map(|b| &b.stmts);
        if rest
            .filter(|s| !is_setup(s))
            .any(|s| format!("{s:?}").contains(&quoted))
        {
            continue;
        }
        for block in blocks.iter_mut() {
            block.stmts.retain(|s| !is_setup(s));
        }
    }
}

fn count_x86_stack_args(blocks: &[IrBlock], base_arg_offset: u64) -> usize {
    let mut count = 0;
    let mut check = |expr: &IrExpr| check_stack_load(expr, &mut count, base_arg_offset);
    for stmt in blocks.iter().flat_map(|b| &b.stmts) {
        match stmt {
            IrStmt::Assign { src, .. } => check(src),
            IrStmt::Store { ptr, val, .. } => {
                check(ptr);
                check(val);
            }
            IrStmt::DivRem { divisor, .. } => check(divisor),
            IrStmt::Call { target, args, .. } => {
                check(target);
                args.iter().for_each(&mut check);
            }
            IrStmt::Branch { cond: Some(e), .. } | IrStmt::Return(Some(e)) => check(e),
            IrStmt::IndirectBranch { target } => check(target),
            _ => {}
        }
    }
    count
}

/// Raise `count` to cover every stack argument `expr` reads.
fn check_stack_load(expr: &IrExpr, count: &mut usize, base_arg_offset: u64) {
    match expr {
        IrExpr::Load { ptr, .. } => match resolve_x86_stack_arg(ptr, base_arg_offset) {
            Some(idx) if idx < 16 => *count = (*count).max(idx + 1),
            Some(_) => {}
            None => check_stack_load(ptr, count, base_arg_offset),
        },
        IrExpr::Unary(_, e, _) => check_stack_load(e, count, base_arg_offset),
        IrExpr::Binary(_, a, b, _) => {
            check_stack_load(a, count, base_arg_offset);
            check_stack_load(b, count, base_arg_offset);
        }
        IrExpr::Ternary {
            cond,
            true_val,
            false_val,
            ..
        } => {
            for e in [cond, true_val, false_val] {
                check_stack_load(e, count, base_arg_offset);
            }
        }
        _ => {}
    }
}

pub fn resolve_x86_stack_arg(expr: &IrExpr, base_offset: u64) -> Option<usize> {
    match expr {
        IrExpr::Binary(BinaryOp::Add, lhs, rhs, _) => {
            if let (IrExpr::Reg(r, _), IrExpr::Const(off)) = (lhs.as_ref(), rhs.as_ref()) {
                let r_lower = r.to_lowercase();
                if r_lower == "esp" && *off >= base_offset {
                    return Some(((*off - base_offset) / 4) as usize);
                }
            }
        }
        IrExpr::Reg(r, _) => {
            let r_lower = r.to_lowercase();
            if r_lower.contains("esp +") {
                let off_str = r_lower.split('+').nth(1)?.trim().trim_end_matches(')');
                let off = u64::from_str_radix(
                    off_str.trim_start_matches("0x").trim_start_matches("0X"),
                    16,
                )
                .ok()?;
                if off >= base_offset {
                    return Some(((off - base_offset) / 4) as usize);
                }
            }
        }
        _ => {}
    }
    None
}

fn collect_reads(
    expr: &IrExpr,
    defined: &HashSet<String>,
    reads: &mut HashSet<String>,
    raw_reads: &mut HashSet<String>,
    arch: ArchKind,
) {
    match expr {
        IrExpr::Reg(r, _) => {
            let r_lower = r.to_lowercase();
            raw_reads.insert(r_lower.clone());
            let norm = arch.normalize_sub_register(&r_lower);
            if !defined.contains(&norm) {
                reads.insert(norm);
            }
        }
        IrExpr::Unary(_, inner, _) => collect_reads(inner, defined, reads, raw_reads, arch),
        IrExpr::Binary(_, lhs, rhs, _) => {
            collect_reads(lhs, defined, reads, raw_reads, arch);
            collect_reads(rhs, defined, reads, raw_reads, arch);
        }
        IrExpr::Load { ptr, .. } => collect_reads(ptr, defined, reads, raw_reads, arch),
        IrExpr::Ternary {
            cond,
            true_val,
            false_val,
            ..
        } => {
            collect_reads(cond, defined, reads, raw_reads, arch);
            collect_reads(true_val, defined, reads, raw_reads, arch);
            collect_reads(false_val, defined, reads, raw_reads, arch);
        }
        IrExpr::Call { args, .. } => {
            for a in args {
                collect_reads(a, defined, reads, raw_reads, arch);
            }
        }
        _ => {}
    }
}

fn check_ptr_access(
    expr: &IrExpr,
    ty: IrType,
    ptr_params: &mut HashMap<String, IrType>,
    aliases: &HashMap<String, String>,
    arch: ArchKind,
) {
    match expr {
        IrExpr::Reg(r, _) => {
            let norm = arch.normalize_sub_register(r);
            let root = aliases.get(&norm).cloned().unwrap_or(norm);
            ptr_params.insert(root, ty);
        }
        IrExpr::Binary(_, lhs, _, _) => {
            check_ptr_access(lhs, ty, ptr_params, aliases, arch);
        }
        _ => {}
    }
}
