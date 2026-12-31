//! A32, and the parts of the syntax Thumb shares with it.

use super::{condition, distance, need_number, number, unknown, within, Ins};

pub(super) type Result<T> = std::result::Result<T, String>;

/// Instructions that may be followed by `s`, with their data-processing number;
/// 16 and more are not data processing.
const FLAGGED: &[(&str, u32)] = &[
    ("and", 0),
    ("eor", 1),
    ("sub", 2),
    ("rsb", 3),
    ("add", 4),
    ("adc", 5),
    ("sbc", 6),
    ("rsc", 7),
    ("orr", 12),
    ("mov", 13),
    ("bic", 14),
    ("mvn", 15),
    ("orn", 16),
    ("lsl", 17),
    ("lsr", 18),
    ("asr", 19),
    ("ror", 20),
    ("neg", 21),
    ("mul", 22),
    ("mla", 23),
    ("umull", 24),
    ("umlal", 25),
    ("smull", 26),
    ("smlal", 27),
];

const OTHERS: &[&str] = &[
    "tst", "teq", "cmp", "cmn", "movw", "movt", "addw", "subw", "ldr", "str", "ldrb", "strb",
    "ldrh", "strh", "ldrsb", "ldrsh", "ldrd", "strd", "push", "pop", "ldm", "stm", "ldmia",
    "stmia", "ldmib", "stmib", "ldmda", "stmda", "ldmdb", "stmdb", "b", "bl", "blx", "bx", "svc",
    "bkpt", "udf", "nop", "mls", "udiv", "sdiv", "uxtb", "uxth", "sxtb", "sxth", "clz", "rev",
    "rbit", "cbz", "cbnz", "adr", "ubfx", "sbfx", "bfi", "bfc",
];

/// A mnemonic taken apart: `addseq.w`.
pub(super) struct Name<'a> {
    pub base: &'a str,
    pub flags: bool,
    /// 14 is "always".
    pub cond: u32,
    /// `.w` (4 bytes) or `.n` (2 bytes).
    pub wide: Option<bool>,
}

impl<'a> Name<'a> {
    pub fn parse(name: &'a str) -> Option<Self> {
        let (name, wide) = match name.rsplit_once('.') {
            Some((name, "w")) => (name, Some(true)),
            Some((name, "n")) => (name, Some(false)),
            Some(_) => return None,
            None => (name, None),
        };
        let bases = FLAGGED
            .iter()
            .map(|(base, _)| (*base, true))
            .chain(OTHERS.iter().map(|base| (*base, false)));
        let mut best: Option<Self> = None;
        for (base, flagged) in bases {
            let Some(rest) = name.strip_prefix(base) else {
                continue;
            };
            let (flags, rest) = match rest.strip_prefix('s') {
                Some(rest) if flagged => (true, rest),
                _ => (false, rest),
            };
            let cond = if rest.is_empty() {
                Some(14)
            } else {
                condition(rest)
            };
            let longer = best.as_ref().is_none_or(|b| b.base.len() < base.len());
            if let (Some(cond), true) = (cond, longer) {
                best = Some(Self {
                    base: &name[..base.len()],
                    flags,
                    cond,
                    wide,
                });
            }
        }
        best
    }

    pub fn number(&self) -> Option<u32> {
        let found = FLAGGED.iter().find(|(base, _)| *base == self.base);
        found.map(|(_, number)| *number)
    }
}

pub(super) fn reg(text: &str) -> Option<u32> {
    Some(match text {
        "sp" => 13,
        "lr" => 14,
        "pc" => 15,
        "ip" => 12,
        "fp" => 11,
        "sl" => 10,
        "sb" => 9,
        _ => {
            let digits = text.strip_prefix('r')?;
            let n: u32 = digits.parse().ok()?;
            if n > 15 || digits != n.to_string() {
                return None;
            }
            n
        }
    })
}

pub(super) fn need_reg(text: &str) -> Result<u32> {
    reg(text).ok_or_else(|| format!("'{text}' is not a register"))
}

/// `lsl #3`, `lsl r2`, `rrx`: the kind, and the amount or the register.
pub(super) enum Shift {
    By(u32, u32),
    Register(u32, u32),
}

pub(super) fn shift(text: Option<&&str>) -> Result<Shift> {
    let Some(text) = text else {
        return Ok(Shift::By(0, 0));
    };
    if *text == "rrx" {
        return Ok(Shift::By(3, 0));
    }
    let (kind, amount) = text.split_once([' ', '#']).ok_or("unknown shift")?;
    let kind = shift_number(kind.trim()).ok_or("unknown shift")?;
    let amount = amount.trim();
    if let Some(rs) = reg(amount) {
        return Ok(Shift::Register(kind, rs));
    }
    shift_by(kind, need_number(amount)?)
}

pub(super) fn shift_number(kind: &str) -> Option<u32> {
    let kinds = ["lsl", "lsr", "asr", "ror"];
    kinds.iter().position(|k| *k == kind).map(|k| k as u32)
}

/// 32 is written as 0 for the right shifts.
pub(super) fn shift_by(kind: u32, amount: i128) -> Result<Shift> {
    Ok(match (kind, amount) {
        (_, 0) => Shift::By(0, 0),
        (1 | 2, 32) => Shift::By(kind, 0),
        _ => Shift::By(kind, within(amount, 1..=31)?),
    })
}

/// The registers of `{r4-r7, lr}` as bits.
pub(super) fn list(text: &str) -> Result<u32> {
    let inner = text
        .strip_prefix('{')
        .and_then(|t| t.strip_suffix('}'))
        .ok_or("a register list looks like {r4, r5, lr}")?;
    let mut bits = 0;
    for part in inner.split(',').map(str::trim) {
        let (from, to) = match part.split_once('-') {
            Some((from, to)) => (need_reg(from.trim())?, need_reg(to.trim())?),
            None => (need_reg(part)?, need_reg(part)?),
        };
        if from > to {
            return Err(format!("'{part}' is the wrong way round"));
        }
        for r in from..=to {
            bits |= 1 << r;
        }
    }
    Ok(bits)
}

/// The two registers of `ldrd r0, r1, [..]` in A32 follow each other.
pub(super) enum Address {
    Offset(u32, i128),
    Before(u32, i128),
    After(u32, i128),
    /// Base, subtract, index, shift kind and amount; then how it is updated.
    Index(u32, bool, u32, (u32, u32), Update),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Update {
    No,
    Before,
    After,
}

pub(super) fn address(ops: &[&str]) -> Result<Address> {
    let first = ops.first().ok_or("the address is missing")?;
    let wrong = || format!("'{first}' is not an address");
    let (inner, tail) = first
        .strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
        .ok_or_else(wrong)?;
    let mut parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    let base = need_reg(parts[0])?;
    let update = match (tail.trim(), ops.len()) {
        ("", 1) => Update::No,
        ("!", 1) => Update::Before,
        ("", _) if parts.len() == 1 => {
            parts.extend(&ops[1..]);
            Update::After
        }
        _ => return Err(wrong()),
    };
    let Some(offset) = parts.get(1) else {
        return Ok(Address::Offset(base, 0));
    };
    if let Some(offset) = number(offset) {
        if parts.len() > 2 {
            return Err(wrong());
        }
        return Ok(match update {
            Update::No => Address::Offset(base, offset),
            Update::Before => Address::Before(base, offset),
            Update::After => Address::After(base, offset),
        });
    }
    let (subtract, index) = match offset.strip_prefix('-') {
        Some(index) => (true, index),
        None => (false, *offset),
    };
    let Shift::By(kind, amount) = shift(parts.get(2))? else {
        return Err("the index is shifted by a number".to_string());
    };
    if parts.len() > 3 {
        return Err(wrong());
    }
    let index = need_reg(index)?;
    Ok(Address::Index(
        base,
        subtract,
        index,
        (kind, amount),
        update,
    ))
}

/// Numbers in instructions have 32 bits; -1 and 0xffffffff are the same.
pub(super) fn value32(text: &str) -> Result<u32> {
    let value = need_number(text)?;
    if !(-(1i128 << 31)..1i128 << 32).contains(&value) {
        return Err(format!("{value:#x} has more than 32 bits"));
    }
    Ok(value as u32)
}

/// The first and the last bit of a bit field.
pub(super) fn field(low: &str, width: &str) -> Result<(u32, u32)> {
    let low = within(need_number(low)?, 0..=31)?;
    let width = within(need_number(width)?, 1..=i128::from(32 - low))?;
    Ok((low, low + width - 1))
}

/// Eight bits turned right by an even number.
fn rotated(value: u32) -> Option<u32> {
    (0..16).find_map(|turn| {
        let bits = value.rotate_left(turn * 2);
        (bits < 256).then_some(turn << 8 | bits)
    })
}

/// The number that means the same with the opposite instruction.
pub(super) fn opposite(op: u32, value: u32) -> Option<(u32, u32)> {
    Some(match op {
        4 => (2, value.wrapping_neg()),
        2 => (4, value.wrapping_neg()),
        10 => (11, value.wrapping_neg()),
        11 => (10, value.wrapping_neg()),
        13 => (15, !value),
        15 => (13, !value),
        0 => (14, !value),
        14 => (0, !value),
        5 => (6, !value),
        6 => (5, !value),
        _ => return None,
    })
}

fn processing(op: u32, flags: bool, rn: u32, rd: u32, rest: &[&str]) -> Result<u32> {
    let place = |op: u32| op << 21 | u32::from(flags) << 20 | rn << 16 | rd << 12;
    let first = rest.first().ok_or("an operand is missing")?;
    if number(first).is_some() {
        if rest.len() > 1 {
            return Err("a number cannot be shifted here".to_string());
        }
        let value = value32(first)?;
        if let Some(field) = rotated(value) {
            return Ok(0x0200_0000 | place(op) | field);
        }
        if let Some((op, value)) = opposite(op, value) {
            if let Some(field) = rotated(value) {
                return Ok(0x0200_0000 | place(op) | field);
            }
        }
        if op == 13 && !flags && value <= 0xffff {
            return Ok(wide_move(false, rd, value));
        }
        return Err(format!(
            "{value:#x} does not fit in one instruction; use movw and movt, or raw hex bytes"
        ));
    }
    let rm = need_reg(first)?;
    if rest.len() > 2 {
        return Err("too many operands".to_string());
    }
    Ok(match shift(rest.get(1))? {
        Shift::By(kind, amount) => place(op) | amount << 7 | kind << 5 | rm,
        Shift::Register(kind, rs) => place(op) | rs << 8 | kind << 5 | 1 << 4 | rm,
    })
}

fn wide_move(top: bool, rd: u32, value: u32) -> u32 {
    0x0300_0000 | u32::from(top) << 22 | (value >> 12) << 16 | rd << 12 | (value & 0xfff)
}

fn load_store(base: &str, ops: &[&str]) -> Result<u32> {
    let rt = need_reg(ops.first().ok_or("an operand is missing")?)?;
    let double = matches!(base, "ldrd" | "strd");
    let ops = if double {
        let second = need_reg(ops.get(1).ok_or("an operand is missing")?)?;
        if rt % 2 != 0 || second != rt + 1 {
            return Err("needs an even register and the one after it".to_string());
        }
        &ops[2..]
    } else {
        &ops[1..]
    };
    let update = |update: Update| match update {
        Update::No => 1 << 24,
        Update::Before => 1 << 24 | 1 << 21,
        Update::After => 0,
    };
    let (rn, how, offset) = match address(ops)? {
        Address::Offset(rn, offset) => (rn, Update::No, Ok(offset)),
        Address::Before(rn, offset) => (rn, Update::Before, Ok(offset)),
        Address::After(rn, offset) => (rn, Update::After, Ok(offset)),
        Address::Index(rn, subtract, rm, by, how) => (rn, how, Err((subtract, rm, by))),
    };
    let up = |subtract: bool| u32::from(!subtract) << 23;
    let place = update(how) | rn << 16 | rt << 12;
    if matches!(base, "ldr" | "str" | "ldrb" | "strb") {
        let load = u32::from(base.starts_with("ldr")) << 20;
        let byte = u32::from(base.ends_with('b')) << 22;
        let code = 0x0400_0000 | place | load | byte;
        return Ok(match offset {
            Ok(offset) => code | up(offset < 0) | within(offset.abs(), 0..=0xfff)?,
            Err((subtract, rm, (kind, amount))) => {
                code | 1 << 25 | up(subtract) | amount << 7 | kind << 5 | rm
            }
        });
    }
    let (load, kind) = match base {
        "ldrh" => (1, 0xb0),
        "strh" => (0, 0xb0),
        "ldrsb" => (1, 0xd0),
        "ldrsh" => (1, 0xf0),
        "ldrd" => (0, 0xd0),
        _ => (0, 0xf0),
    };
    let code = place | load << 20 | kind;
    Ok(match offset {
        Ok(offset) => {
            let bits = within(offset.abs(), 0..=0xff)?;
            code | up(offset < 0) | 1 << 22 | (bits >> 4) << 8 | bits & 15
        }
        Err((subtract, rm, (0, 0))) => code | up(subtract) | rm,
        Err(_) => return Err("the index cannot be shifted here".to_string()),
    })
}

pub(super) fn encode(ins: &Ins, at: u64) -> Result<Vec<u8>> {
    word(ins, at).map(|word| word.to_le_bytes().to_vec())
}

fn word(ins: &Ins, at: u64) -> Result<u32> {
    let name = Name::parse(&ins.name).ok_or_else(|| unknown(ins))?;
    if name.wide.is_some() {
        return Err(".w and .n exist only in Thumb code".to_string());
    }
    let ops = ins.refs();
    let ops = ops.as_slice();
    let always = name.cond == 14;
    let pc = at.wrapping_add(8);
    let code = match (name.base, ops) {
        ("nop", []) => 0x0320_f000,
        ("bkpt", [n]) if always => {
            let n = within(need_number(n)?, 0..=0xffff)?;
            0x0120_0070 | (n >> 4) << 8 | n & 15
        }
        ("udf", [n]) if always => {
            let n = within(need_number(n)?, 0..=0xffff)?;
            0x07f0_00f0 | (n >> 4) << 8 | n & 15
        }
        ("svc", [n]) => 0x0f00_0000 | within(need_number(n)?, 0..=0xff_ffff)?,
        ("b", [target]) => 0x0a00_0000 | distance(need_number(target)?, pc, 4, 24)?,
        ("bl", [target]) => 0x0b00_0000 | distance(need_number(target)?, pc, 4, 24)?,
        ("blx", [target]) if number(target).is_some() => {
            if !always {
                return Err("blx to an address has no condition".to_string());
            }
            // To Thumb code, which may lie between two words.
            let halves = distance(need_number(target)? & !1, pc, 2, 25)?;
            return Ok(0xfa00_0000 | (halves & 1) << 24 | halves >> 1);
        }
        ("bx", [rm]) => 0x012f_ff10 | need_reg(rm)?,
        ("blx", [rm]) => 0x012f_ff30 | need_reg(rm)?,
        ("push" | "pop", [regs]) => {
            let bits = list(regs)?;
            let push = name.base == "push";
            if bits.count_ones() == 1 {
                let base = if push { 0x052d_0004 } else { 0x049d_0004 };
                base | bits.trailing_zeros() << 12
            } else {
                (if push { 0x092d_0000 } else { 0x08bd_0000 }) | bits
            }
        }
        (base, [rn, regs]) if base.starts_with("ldm") || base.starts_with("stm") => {
            let (rn, update) = match rn.strip_suffix('!') {
                Some(rn) => (rn.trim(), 1),
                None => (*rn, 0),
            };
            let how = match &base[3..] {
                "" | "ia" => 1,
                "ib" => 3,
                "da" => 0,
                _ => 2,
            };
            let load = u32::from(base.starts_with('l'));
            0x0800_0000 | how << 23 | update << 21 | load << 20 | need_reg(rn)? << 16 | list(regs)?
        }
        ("movw" | "movt", [rd, value]) => {
            let value = within(need_number(value)?, 0..=0xffff)?;
            wide_move(name.base == "movt", need_reg(rd)?, value)
        }
        // The distance from `pc`, as the listings show it.
        ("adr", [rd, step]) => processing(4, false, 15, need_reg(rd)?, &[*step])?,
        ("ubfx" | "sbfx", [rd, rn, low, width]) => {
            let (low, last) = field(low, width)?;
            let base = if name.base == "ubfx" {
                0x07e0_0050
            } else {
                0x07a0_0050
            };
            base | (last - low) << 16 | need_reg(rd)? << 12 | low << 7 | need_reg(rn)?
        }
        ("bfi", [rd, rn, low, width]) => {
            let (low, last) = field(low, width)?;
            0x07c0_0010 | last << 16 | need_reg(rd)? << 12 | low << 7 | need_reg(rn)?
        }
        ("bfc", [rd, low, width]) => {
            let (low, last) = field(low, width)?;
            0x07c0_001f | last << 16 | need_reg(rd)? << 12 | low << 7
        }
        ("tst" | "teq" | "cmp" | "cmn", [rn, rest @ ..]) => {
            let op = match name.base {
                "tst" => 8,
                "teq" => 9,
                "cmp" => 10,
                _ => 11,
            };
            processing(op, true, need_reg(rn)?, 0, rest)?
        }
        ("mov" | "mvn", [rd, rest @ ..]) => {
            let op = name.number().unwrap_or(13);
            processing(op, name.flags, 0, need_reg(rd)?, rest)?
        }
        ("lsl" | "lsr" | "asr" | "ror", [rd, rest @ ..]) if matches!(rest.len(), 1 | 2) => {
            let rd = need_reg(rd)?;
            let (rm, by) = match rest {
                [rm, by] => (need_reg(rm)?, by),
                _ => (rd, &rest[0]),
            };
            let kind = shift_number(name.base).unwrap_or(0);
            let place = 0x01a0_0000 | u32::from(name.flags) << 20 | rd << 12 | rm;
            match reg(by) {
                Some(rs) => place | rs << 8 | kind << 5 | 1 << 4,
                None => match shift_by(kind, need_number(by)?)? {
                    Shift::By(kind, amount) => place | amount << 7 | kind << 5,
                    Shift::Register(..) => return Err(unknown(ins)),
                },
            }
        }
        ("neg", [rd, rn]) => processing(3, name.flags, need_reg(rn)?, need_reg(rd)?, &["#0"])?,
        ("mul", [rd, rest @ ..]) if matches!(rest.len(), 1 | 2) => {
            let rd = need_reg(rd)?;
            let rn = need_reg(rest[0])?;
            let rm = rest.get(1).map_or(Ok(rd), |r| need_reg(r))?;
            0x0000_0090 | u32::from(name.flags) << 20 | rd << 16 | rm << 8 | rn
        }
        ("mla" | "mls", [rd, rn, rm, ra]) => {
            let base = if name.base == "mla" {
                0x0020_0090 | u32::from(name.flags) << 20
            } else {
                0x0060_0090
            };
            base | need_reg(rd)? << 16 | need_reg(ra)? << 12 | need_reg(rm)? << 8 | need_reg(rn)?
        }
        ("umull" | "umlal" | "smull" | "smlal", [low, high, rn, rm]) => {
            let op = name.number().unwrap_or(24) - 24;
            0x0080_0090
                | op << 21
                | u32::from(name.flags) << 20
                | need_reg(high)? << 16
                | need_reg(low)? << 12
                | need_reg(rm)? << 8
                | need_reg(rn)?
        }
        ("udiv" | "sdiv", [rd, rn, rm]) => {
            let base = if name.base == "udiv" {
                0x0730_f010
            } else {
                0x0710_f010
            };
            base | need_reg(rd)? << 16 | need_reg(rm)? << 8 | need_reg(rn)?
        }
        ("uxtb" | "uxth" | "sxtb" | "sxth", [rd, rm]) => {
            let base = match name.base {
                "uxtb" => 0x06ef_0070,
                "uxth" => 0x06ff_0070,
                "sxtb" => 0x06af_0070,
                _ => 0x06bf_0070,
            };
            base | need_reg(rd)? << 12 | need_reg(rm)?
        }
        ("clz", [rd, rm]) => 0x016f_0f10 | need_reg(rd)? << 12 | need_reg(rm)?,
        ("rev", [rd, rm]) => 0x06bf_0f30 | need_reg(rd)? << 12 | need_reg(rm)?,
        (base, _) if base.starts_with("ldr") || base.starts_with("str") => load_store(base, ops)?,
        (_, [rd, rest @ ..]) if name.number().is_some_and(|n| n < 16) => {
            let op = name.number().unwrap_or(0);
            let rd = need_reg(rd)?;
            // `add r0, #1` is `add r0, r0, #1`.
            let (rn, rest) = match rest {
                [_] => (rd, rest),
                [second, third] if reg(second).is_some() && shift(Some(third)).is_ok() => {
                    (rd, rest)
                }
                [rn, rest @ ..] => (need_reg(rn)?, rest),
                [] => return Err("an operand is missing".to_string()),
            };
            processing(op, name.flags, rn, rd, rest)?
        }
        _ => return Err(unknown(ins)),
    };
    Ok(name.cond << 28 | code)
}
