//! Condition flags, shared by the lifters.
//!
//! A lifter keeps the last compare as `Binary(Eq, left, right, type)`. The type
//! says what the flags stand for: a float type for a float compare,
//! [`RESULT_ONLY`] when only zero and sign are known, anything else for an
//! integer compare. [`condition`] turns it into the condition a branch, select
//! or set tests. A condition nobody can state is [`unknown`], never a guess.

use crate::decompiler::arch::ArchKind;
use crate::decompiler::ir::{BinaryOp, IrExpr, IrStmt, IrType, UnaryOp};

/// Flags of an arithmetic result compared with zero: carry and overflow are
/// not described, so only "zero" and "sign" conditions can be answered.
pub const RESULT_ONLY: IrType = IrType::Int16;

/// Prefix of the locals that keep a compared value after its register is
/// overwritten (`cmp x0, #5; mov x0, x1; csel ...`).
pub const SAVED: &str = "cmp_";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cc {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Below,
    BelowEq,
    Above,
    AboveEq,
    Negative,
    Positive,
}

pub fn arm_cc(suffix: &str) -> Option<Cc> {
    Some(match suffix {
        "eq" => Cc::Eq,
        "ne" => Cc::Ne,
        "lt" => Cc::Lt,
        "le" => Cc::Le,
        "gt" => Cc::Gt,
        "ge" => Cc::Ge,
        "lo" | "cc" => Cc::Below,
        "ls" => Cc::BelowEq,
        "hi" => Cc::Above,
        "hs" | "cs" => Cc::AboveEq,
        "mi" => Cc::Negative,
        "pl" => Cc::Positive,
        _ => return None,
    })
}

pub fn x86_cc(suffix: &str) -> Option<Cc> {
    Some(match suffix {
        "e" | "z" => Cc::Eq,
        "ne" | "nz" => Cc::Ne,
        "l" | "nge" => Cc::Lt,
        "le" | "ng" => Cc::Le,
        "g" | "nle" => Cc::Gt,
        "ge" | "nl" => Cc::Ge,
        "b" | "c" | "nae" => Cc::Below,
        "be" | "na" => Cc::BelowEq,
        "a" | "nbe" => Cc::Above,
        "ae" | "nb" | "nc" => Cc::AboveEq,
        "s" => Cc::Negative,
        "ns" => Cc::Positive,
        _ => return None,
    })
}

/// The condition of flags no modelled instruction set. It shows as an unset
/// local, so a reader sees that the test is missing.
pub fn unknown() -> IrExpr {
    IrExpr::reg("flags_cond", IrType::Int32)
}

pub fn is_unknown(expr: &IrExpr) -> bool {
    matches!(expr, IrExpr::Reg(r, _) if r == "flags_cond")
}

pub fn compare(left: IrExpr, right: IrExpr, ty: IrType) -> IrExpr {
    IrExpr::Binary(BinaryOp::Eq, Box::new(left), Box::new(right), ty)
}

fn is_zero(expr: &IrExpr) -> bool {
    matches!(expr, IrExpr::Const(0))
}

/// `d` when the compare is `d + c` with `c`: "is the new value zero".
fn result_of(left: &IrExpr, right: &IrExpr) -> Option<IrExpr> {
    match left {
        IrExpr::Binary(BinaryOp::Add, d, c, _) if **c == *right => Some((**d).clone()),
        IrExpr::Binary(BinaryOp::Sub, d, c, _) if negated(c) == *right => Some((**d).clone()),
        _ => None,
    }
}

pub fn negated(expr: &IrExpr) -> IrExpr {
    match expr {
        IrExpr::Const(c) => IrExpr::Const(c.wrapping_neg()),
        other => IrExpr::Unary(UnaryOp::Neg, Box::new(other.clone()), IrType::Int64),
    }
}

/// What `cc` tests after the compare in `last`.
pub fn condition(last: &Option<IrExpr>, cc: Option<Cc>) -> IrExpr {
    let (Some(IrExpr::Binary(BinaryOp::Eq, l, r, ty)), Some(cc)) = (last, cc) else {
        return unknown();
    };
    let float = matches!(ty, IrType::Float32 | IrType::Float64);
    let sign_or_zero = matches!(cc, Cc::Eq | Cc::Ne | Cc::Negative | Cc::Positive);
    if *ty == RESULT_ONLY && !sign_or_zero {
        return unknown();
    }
    let out = if float { *ty } else { IrType::Int8 };
    let (l, r) = match result_of(l, r) {
        Some(d) if sign_or_zero => (d, IrExpr::Const(0)),
        _ => ((**l).clone(), (**r).clone()),
    };
    // The sign flag is the sign of the difference, not of the left side.
    let (l, r) = if matches!(cc, Cc::Negative | Cc::Positive) && !float && !is_zero(&r) {
        let difference = IrExpr::Binary(BinaryOp::Sub, Box::new(l), Box::new(r), IrType::Int64);
        (difference, IrExpr::Const(0))
    } else {
        (l, r)
    };
    let op = match cc {
        Cc::Eq => BinaryOp::Eq,
        Cc::Ne => BinaryOp::Ne,
        Cc::Lt | Cc::Negative => BinaryOp::LtS,
        Cc::Ge | Cc::Positive => BinaryOp::GeS,
        Cc::Le => BinaryOp::LeS,
        Cc::Gt => BinaryOp::GtS,
        // A float compare answers "below" with the carry flag.
        Cc::Below if float => BinaryOp::LtS,
        Cc::BelowEq if float => BinaryOp::LeS,
        Cc::Above if float => BinaryOp::GtS,
        Cc::AboveEq if float => BinaryOp::GeS,
        Cc::Below => BinaryOp::LtU,
        Cc::BelowEq => BinaryOp::LeU,
        Cc::Above => BinaryOp::GtU,
        Cc::AboveEq => BinaryOp::GeU,
    };
    IrExpr::Binary(op, Box::new(l), Box::new(r), out)
}

/// Flags of `dst = left - right`, stated with the values as they are after the
/// assignment: `subs x8, x8, #1` compares the old `x8`.
pub fn after_subtract(
    arch: ArchKind,
    dst: &IrExpr,
    left: &IrExpr,
    right: &IrExpr,
    ty: IrType,
) -> IrExpr {
    let IrExpr::Reg(d, _) = dst else {
        return compare(left.clone(), right.clone(), IrType::Int8);
    };
    let d = arch.normalize_sub_register(d);
    let binary = |op, a: &IrExpr, b: &IrExpr| {
        IrExpr::Binary(op, Box::new(a.clone()), Box::new(b.clone()), ty)
    };
    match (mentions(left, &d, arch), mentions(right, &d, arch)) {
        (false, false) => compare(left.clone(), right.clone(), IrType::Int8),
        (true, false) if matches!(left, IrExpr::Reg(..)) => compare(
            binary(BinaryOp::Add, dst, right),
            right.clone(),
            IrType::Int8,
        ),
        (false, true) if matches!(right, IrExpr::Reg(..)) => {
            compare(left.clone(), binary(BinaryOp::Sub, left, dst), IrType::Int8)
        }
        _ => compare(dst.clone(), IrExpr::Const(0), RESULT_ONLY),
    }
}

/// Flags of `dst = left + right`: those of comparing `left` with `-right`.
pub fn after_add(
    arch: ArchKind,
    dst: &IrExpr,
    left: &IrExpr,
    right: &IrExpr,
    ty: IrType,
) -> IrExpr {
    let IrExpr::Reg(d, _) = dst else {
        return compare(left.clone(), negated(right), IrType::Int8);
    };
    let d = arch.normalize_sub_register(d);
    match (mentions(left, &d, arch), mentions(right, &d, arch)) {
        (false, false) => compare(left.clone(), negated(right), IrType::Int8),
        (true, false) if matches!(left, IrExpr::Reg(..)) => {
            let old = IrExpr::Binary(
                BinaryOp::Sub,
                Box::new(dst.clone()),
                Box::new(right.clone()),
                ty,
            );
            compare(old, negated(right), IrType::Int8)
        }
        _ => compare(dst.clone(), IrExpr::Const(0), RESULT_ONLY),
    }
}

/// True when `expr` reads the register whose full name is `reg`.
pub fn mentions(expr: &IrExpr, reg: &str, arch: ArchKind) -> bool {
    match expr {
        IrExpr::Reg(r, _) => arch.normalize_sub_register(r) == reg,
        IrExpr::Unary(_, e, _) => mentions(e, reg, arch),
        IrExpr::Binary(_, a, b, _) => mentions(a, reg, arch) || mentions(b, reg, arch),
        IrExpr::Load { ptr, .. } => mentions(ptr, reg, arch),
        IrExpr::Ternary {
            cond,
            true_val,
            false_val,
            ..
        } => [cond, true_val, false_val]
            .iter()
            .any(|e| mentions(e, reg, arch)),
        IrExpr::Call { target, args, .. } => {
            mentions(target, reg, arch) || args.iter().any(|a| mentions(a, reg, arch))
        }
        _ => false,
    }
}

/// Replace, in `expr`, every read of a register in `written` and, when memory
/// changes, every load, with a local that `saved` then sets.
fn replace(
    expr: &mut IrExpr,
    written: &[String],
    memory: bool,
    arch: ArchKind,
    taken: &str,
    saved: &mut Vec<(String, IrExpr)>,
) {
    let name = match expr {
        IrExpr::Reg(r, _) if written.contains(&arch.normalize_sub_register(r)) => r.clone(),
        IrExpr::Load { ty, .. } if memory => format!("mem{}", ty.size_bytes() * 8),
        IrExpr::Unary(_, e, _) => return replace(e, written, memory, arch, taken, saved),
        IrExpr::Load { ptr, .. } => return replace(ptr, written, memory, arch, taken, saved),
        IrExpr::Binary(_, a, b, _) => {
            replace(a, written, memory, arch, taken, saved);
            return replace(b, written, memory, arch, taken, saved);
        }
        IrExpr::Ternary {
            cond,
            true_val,
            false_val,
            ..
        } => {
            for e in [cond, true_val, false_val] {
                replace(e, written, memory, arch, taken, saved);
            }
            return;
        }
        _ => return,
    };
    let ty = match expr {
        IrExpr::Reg(_, ty) | IrExpr::Load { ty, .. } => *ty,
        _ => return,
    };
    let local = match saved.iter().find(|(_, value)| value == expr) {
        Some((local, _)) => local.clone(),
        None => {
            // A copy an earlier part of the condition still reads keeps its name.
            let used = |local: &String| {
                taken.contains(&format!("\"{local}\"")) || saved.iter().any(|(n, _)| n == local)
            };
            let mut local = format!("{SAVED}{name}");
            let mut n = 2;
            while used(&local) {
                local = format!("{SAVED}{n}_{name}");
                n += 1;
            }
            saved.push((local.clone(), expr.clone()));
            local
        }
    };
    *expr = IrExpr::Reg(local, ty);
}

/// The register or `mem<bits>` a saved copy stands for.
pub fn saved_name(local: &str) -> Option<&str> {
    let name = local.strip_prefix(SAVED)?;
    match name.split_once('_') {
        Some((n, rest)) if n.parse::<u32>().is_ok() => Some(rest),
        _ => Some(name),
    }
}

/// `stmts` leaves the flags alone but may overwrite a register or the memory
/// the pending compare reads. Copy such a value first, so that a later
/// condition still tests what was compared.
pub fn keep_compared_values(
    arch: ArchKind,
    flags: Vec<&mut IrExpr>,
    stmts: Vec<IrStmt>,
) -> Vec<IrStmt> {
    if flags.is_empty() {
        return stmts;
    }
    let written: Vec<String> = stmts
        .iter()
        .filter_map(|s| match s {
            IrStmt::Assign {
                dst: IrExpr::Reg(r, _),
                ..
            } => Some(arch.normalize_sub_register(r)),
            _ => None,
        })
        .collect();
    let memory = stmts.iter().any(|s| {
        matches!(s, IrStmt::Store { .. } | IrStmt::Call { .. })
            || matches!(
                s,
                IrStmt::Assign {
                    dst: IrExpr::Load { .. },
                    ..
                }
            )
    });
    if written.is_empty() && !memory {
        return stmts;
    }
    let taken = format!("{flags:?}");
    let mut saved = Vec::new();
    for expr in flags {
        replace(expr, &written, memory, arch, &taken, &mut saved);
    }
    let mut out: Vec<IrStmt> = saved
        .into_iter()
        .map(|(local, value)| IrStmt::Assign {
            dst: IrExpr::Reg(local, IrType::Int64),
            src: value,
        })
        .collect();
    out.extend(stmts);
    out
}

/// Drop the copies no condition ended up reading.
pub fn drop_unread_copies(stmts: &mut Vec<IrStmt>) {
    let is_copy = |s: &IrStmt| matches!(s, IrStmt::Assign { dst: IrExpr::Reg(r, _), .. } if r.starts_with(SAVED));
    if !stmts.iter().any(is_copy) {
        return;
    }
    let mut read = std::collections::HashSet::new();
    let mut kept: Vec<IrStmt> = Vec::with_capacity(stmts.len());
    for stmt in stmts.drain(..).rev() {
        if let IrStmt::Assign {
            dst: IrExpr::Reg(r, _),
            ..
        } = &stmt
        {
            if r.starts_with(SAVED) && !read.remove(r) {
                continue;
            }
        }
        let text = format!("{stmt:?}");
        for part in text.split('"') {
            if part.starts_with(SAVED) {
                read.insert(part.to_string());
            }
        }
        if let IrStmt::Assign {
            dst: IrExpr::Reg(r, _),
            ..
        } = &stmt
        {
            read.remove(r);
        }
        kept.push(stmt);
    }
    kept.reverse();
    *stmts = kept;
}

/// True for instructions that write the condition flags. The lifter states
/// their flags itself, with the values as they are after the instruction.
pub fn writes_flags(arch: ArchKind, mnemonic: &str) -> bool {
    match arch {
        ArchKind::AArch64 => {
            mnemonic.starts_with("fcmp")
                || mnemonic.starts_with("fccmp")
                || matches!(
                    mnemonic,
                    "cmp"
                        | "cmn"
                        | "tst"
                        | "ccmp"
                        | "ccmn"
                        | "adds"
                        | "subs"
                        | "ands"
                        | "bics"
                        | "negs"
                        | "adcs"
                        | "sbcs"
                        | "ngcs"
                )
        }
        ArchKind::Arm32 => {
            let base = mnemonic.split('.').next().unwrap_or("");
            // `addseq`
            let base = match base.len().checked_sub(2) {
                Some(at)
                    if at >= 4 && base.is_char_boundary(at) && arm_cc(&base[at..]).is_some() =>
                {
                    &base[..at]
                }
                _ => base,
            };
            base.starts_with("cmp")
                || base.starts_with("cmn")
                || base.starts_with("tst")
                || base.starts_with("teq")
                || base.starts_with("vcmp")
                || matches!(
                    base,
                    "adds"
                        | "subs"
                        | "movs"
                        | "mvns"
                        | "ands"
                        | "orrs"
                        | "eors"
                        | "bics"
                        | "lsls"
                        | "lsrs"
                        | "asrs"
                        | "rors"
                        | "rsbs"
                        | "adcs"
                        | "sbcs"
                        | "muls"
                        | "orns"
                        | "negs"
                        | "rscs"
                )
        }
        ArchKind::X86_64 | ArchKind::X86_32 => matches!(
            mnemonic,
            "cmp"
                | "test"
                | "add"
                | "adc"
                | "sub"
                | "sbb"
                | "and"
                | "or"
                | "xor"
                | "inc"
                | "dec"
                | "neg"
                | "shl"
                | "sal"
                | "shr"
                | "sar"
                | "shld"
                | "shrd"
                | "rol"
                | "ror"
                | "imul"
                | "mul"
                | "idiv"
                | "div"
                | "bt"
                | "bts"
                | "btr"
                | "btc"
                | "bsf"
                | "bsr"
                | "tzcnt"
                | "lzcnt"
                | "popcnt"
                | "ucomisd"
                | "ucomiss"
                | "comisd"
                | "comiss"
                | "cmpxchg"
                | "xadd"
                | "ptest"
        ),
        _ => false,
    }
}

/// `value` sign-extended from its low `bits` bits to 64.
pub fn sign_extend(value: IrExpr, bits: u64, ty: IrType) -> IrExpr {
    let shift = Box::new(IrExpr::Const(64 - bits));
    let up = IrExpr::Binary(BinaryOp::Shl, Box::new(value), shift.clone(), ty);
    IrExpr::Binary(BinaryOp::ShrS, Box::new(up), shift, ty)
}

fn rotate_right(value: IrExpr, count: u64, ty: IrType) -> IrExpr {
    let bits = ty.size_bytes() as u64 * 8;
    let count = count % bits;
    if count == 0 {
        return value;
    }
    let part = |op, n| IrExpr::Binary(op, Box::new(value.clone()), Box::new(IrExpr::Const(n)), ty);
    IrExpr::Binary(
        BinaryOp::Or,
        Box::new(part(BinaryOp::ShrU, count)),
        Box::new(part(BinaryOp::Shl, bits - count)),
        ty,
    )
}

/// Split `x0, x1, x2, lsl #3` into operands, keeping a shift or extension with
/// the register it applies to.
pub fn arm_operands(ops: &str) -> Vec<&str> {
    let is_modifier = |part: &str| {
        let word = part.trim().split([' ', '#']).next().unwrap_or("");
        matches!(
            word,
            "lsl"
                | "lsr"
                | "asr"
                | "ror"
                | "rrx"
                | "uxtb"
                | "uxth"
                | "uxtw"
                | "uxtx"
                | "sxtb"
                | "sxth"
                | "sxtw"
                | "sxtx"
        )
    };
    let mut parts: Vec<&str> = Vec::new();
    let mut start = 0;
    for (at, _) in ops.match_indices(',') {
        if !is_modifier(&ops[at + 1..]) {
            parts.push(ops[start..at].trim());
            start = at + 1;
        }
    }
    parts.push(ops[start..].trim());
    parts
}

/// Apply the modifier of `x2, lsl #3` or `w2, sxtw #2` to the register. `None`
/// when the modifier has no expression (`rrx`).
pub fn arm_modified(value: IrExpr, modifier: &str, ty: IrType) -> Option<IrExpr> {
    let modifier = modifier.trim();
    // A32 also shifts by a register: `and r0, r0, r1, asr r2`.
    if let Some((kind, by)) = modifier.split_once(' ') {
        let op = match kind {
            "lsl" => Some(BinaryOp::Shl),
            "lsr" => Some(BinaryOp::ShrU),
            "asr" => Some(BinaryOp::ShrS),
            _ => None,
        };
        let by = by.trim();
        let is_register = by.starts_with(|c: char| c.is_ascii_lowercase());
        if let (Some(op), true) = (op, is_register) {
            let by = Box::new(IrExpr::reg(by, ty));
            return Some(IrExpr::Binary(op, Box::new(value), by, ty));
        }
    }
    let (kind, amount) = match modifier.split_once('#') {
        Some((kind, n)) => {
            let n = n.trim();
            let n = match n.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16).ok()?,
                None => n.parse().ok()?,
            };
            (kind.trim(), n)
        }
        None => (modifier, 0),
    };
    let shifted = |op, value: IrExpr| match (op, &value, amount) {
        (_, _, 0) => value,
        (BinaryOp::Shl, IrExpr::Const(c), n) => IrExpr::Const(c.checked_shl(n as u32).unwrap_or(0)),
        _ => IrExpr::Binary(op, Box::new(value), Box::new(IrExpr::Const(amount)), ty),
    };
    let wide = ty.size_bytes() == 8;
    let masked = |value: IrExpr, mask| {
        IrExpr::Binary(
            BinaryOp::And,
            Box::new(value),
            Box::new(IrExpr::Const(mask)),
            ty,
        )
    };
    Some(match kind {
        "lsl" => shifted(BinaryOp::Shl, value),
        "lsr" => shifted(BinaryOp::ShrU, value),
        "asr" => shifted(BinaryOp::ShrS, value),
        "ror" if amount > 0 => rotate_right(value, amount, ty),
        "uxtb" => shifted(BinaryOp::Shl, masked(value, 0xff)),
        "uxth" => shifted(BinaryOp::Shl, masked(value, 0xffff)),
        "uxtw" | "uxtx" | "sxtx" => shifted(BinaryOp::Shl, value),
        "sxtw" if !wide => shifted(BinaryOp::Shl, value),
        "sxtw" => shifted(BinaryOp::Shl, sign_extend(value, 32, ty)),
        "sxth" => shifted(BinaryOp::Shl, sign_extend(value, 16, ty)),
        "sxtb" => shifted(BinaryOp::Shl, sign_extend(value, 8, ty)),
        _ => return None,
    })
}

/// x86 operands with a negative number at the end (`edx, -0x69`) written as the
/// bits the instruction uses (`edx, 0xffffff97`).
pub fn plain_immediate(ops: &str) -> Option<String> {
    let (before, last) = match ops.rsplit_once(',') {
        Some((before, last)) => (Some(before), last),
        None => (None, ops),
    };
    let digits = last.trim().strip_prefix('-')?;
    let number = match digits.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok()?,
        None => digits.parse().ok()?,
    };
    let value = number.wrapping_neg();
    let first = before.map(|b| b.split(',').next().unwrap_or(b));
    let bits = first.map_or(32, |first| {
        super::x86_64::infer_x86_operand_type(first).size_bytes() * 8
    });
    let value = if (1..64).contains(&bits) {
        value & ((1 << bits) - 1)
    } else {
        value
    };
    Some(match before {
        Some(before) => format!("{before}, {value:#x}"),
        None => format!("{value:#x}"),
    })
}

/// Split the base update off a memory operand: `x0, [x1], #8` and
/// `x0, [x1, #8]!` give the access without it, the base and the step. The stack
/// pointer has no update: the lifters leave its adjustments out, so its slots
/// are read relative to the adjusted value.
pub fn base_update(ops: &str) -> Option<(String, Option<(String, i64)>)> {
    let number = |s: &str| -> Option<i64> {
        let s = s.trim().trim_start_matches('#');
        let (negative, digits) = match s.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, s),
        };
        let n = match digits.strip_prefix("0x") {
            // A negative step may be printed as a 64-bit pattern.
            Some(hex) => u64::from_str_radix(hex, 16).ok()? as i64,
            None => digits.parse().ok()?,
        };
        Some(if negative { n.checked_neg()? } else { n })
    };
    let open = ops.find('[')?;
    let close = ops.rfind(']')?;
    let inner = ops.get(open + 1..close)?;
    let base = inner.split(',').next()?.trim().to_lowercase();
    let tail = ops[close + 1..].trim();
    if tail == "!" {
        let step = number(inner.split_once(',')?.1)?;
        if base == "sp" {
            return Some((format!("{}[sp]", &ops[..open]), None));
        }
        return Some((ops[..=close].to_string(), Some((base, step))));
    }
    let step = number(tail.strip_prefix(',')?)?;
    let update = (base != "sp").then_some((base, step));
    Some((ops[..=close].to_string(), update))
}

/// `base = base + step`.
pub fn update_base(base: &str, step: i64, ty: IrType) -> IrStmt {
    let reg = IrExpr::reg(base, ty);
    let op = if step < 0 {
        BinaryOp::Sub
    } else {
        BinaryOp::Add
    };
    IrStmt::Assign {
        dst: reg.clone(),
        src: IrExpr::Binary(
            op,
            Box::new(reg),
            Box::new(IrExpr::Const(step.unsigned_abs())),
            ty,
        ),
    }
}

/// The two-operand x86 arithmetic: the statement and, when the instruction
/// writes the flags, what they stand for. `None` when it has no expression.
pub fn x86_arithmetic(
    arch: ArchKind,
    mnemonic: &str,
    ops: &str,
    ty: IrType,
    operand: impl Fn(&str) -> IrExpr,
    pointer: impl Fn(&str) -> IrExpr,
) -> Option<(IrStmt, Option<IrExpr>)> {
    let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
    let name = parts[0];
    if matches!(name, "rsp" | "esp") && !matches!(mnemonic, "add" | "sub") {
        return None;
    }
    let dst = operand(name);
    let implied_one = matches!(mnemonic, "inc" | "dec")
        || parts.len() == 1 && matches!(mnemonic, "shl" | "sal" | "shr" | "sar" | "rol" | "ror");
    let one_operand = matches!(mnemonic, "neg" | "not");
    let right = if implied_one || one_operand {
        IrExpr::Const(1)
    } else {
        operand(parts.get(1)?)
    };
    let binary = |op| IrExpr::Binary(op, Box::new(dst.clone()), Box::new(right.clone()), ty);
    let bits = ty.size_bytes() as u64 * 8;
    let value = match mnemonic {
        "add" | "inc" => binary(BinaryOp::Add),
        "sub" | "dec" => binary(BinaryOp::Sub),
        "and" => binary(BinaryOp::And),
        "or" => binary(BinaryOp::Or),
        "xor" if parts.get(1) == Some(&name) => IrExpr::Const(0),
        "xor" => binary(BinaryOp::Xor),
        "shl" | "sal" => binary(BinaryOp::Shl),
        "shr" => binary(BinaryOp::ShrU),
        "sar" => binary(BinaryOp::ShrS),
        "neg" => IrExpr::Unary(UnaryOp::Neg, Box::new(dst.clone()), ty),
        "not" => IrExpr::Unary(UnaryOp::Not, Box::new(dst.clone()), ty),
        "ror" | "rol" => {
            let IrExpr::Const(n) = right else {
                return None;
            };
            let n = n % bits;
            rotate_right(
                dst.clone(),
                if mnemonic == "ror" { n } else { bits - n },
                ty,
            )
        }
        _ => return None,
    };
    let zero = || IrExpr::Const(0);
    let flags = match mnemonic {
        "not" => None,
        "sub" => Some(after_subtract(arch, &dst, &dst, &right, ty)),
        "and" | "or" | "xor" => Some(compare(dst.clone(), zero(), IrType::Int8)),
        "rol" | "ror" => Some(unknown()),
        // A shift by a register leaves the flags alone when the count is zero.
        "shl" | "sal" | "shr" | "sar" if !matches!(right, IrExpr::Const(_)) => Some(unknown()),
        _ => Some(compare(dst.clone(), zero(), RESULT_ONLY)),
    };
    let stmt = if name.contains('[') {
        IrStmt::Store {
            ptr: pointer(name),
            val: value,
            ty,
        }
    } else {
        IrStmt::Assign { dst, src: value }
    };
    Some((stmt, flags))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shift_stays_with_its_register() {
        assert_eq!(
            arm_operands("x0, x1, x2, lsl #3"),
            ["x0", "x1", "x2, lsl #3"]
        );
        assert_eq!(arm_operands("x0, x1, #1"), ["x0", "x1", "#1"]);
        assert_eq!(arm_operands("w0, w1, uxtb"), ["w0", "w1, uxtb"]);
    }

    #[test]
    fn a_base_update_is_split_off() {
        let step = base_update;
        assert_eq!(
            step("x0, [x1], #-0x10"),
            Some(("x0, [x1]".into(), Some(("x1".into(), -16))))
        );
        assert_eq!(
            step("x0, x2, [x1, #0x20]!"),
            Some(("x0, x2, [x1, #0x20]".into(), Some(("x1".into(), 32))))
        );
        assert_eq!(step("x0, [sp, #-0x10]!"), Some(("x0, [sp]".into(), None)));
        assert_eq!(
            step("x0, [x1], #0xfffffffffffffff8"),
            Some(("x0, [x1]".into(), Some(("x1".into(), -8))))
        );
        assert_eq!(step("x0, [x1, #8]"), None);
    }

    #[test]
    fn carry_after_an_addition_is_not_guessed() {
        let sum = Some(compare(
            IrExpr::reg("rax", IrType::Int64),
            IrExpr::Const(0),
            RESULT_ONLY,
        ));
        assert!(is_unknown(&condition(&sum, x86_cc("b"))));
        assert!(!is_unknown(&condition(&sum, x86_cc("ne"))));
        assert!(is_unknown(&condition(&None, x86_cc("e"))));
    }
}
