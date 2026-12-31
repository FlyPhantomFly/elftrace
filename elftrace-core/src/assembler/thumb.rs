//! Thumb and Thumb-2.
//!
//! Outside an IT block the 2-byte arithmetic sets the flags, so `movs r0, #1`
//! has 2 bytes and `mov r0, #1` has 4.

use super::arm::{
    address, field, list, need_reg, opposite, reg, shift, shift_by, shift_number, value32, Address,
    Name, Result, Shift, Update,
};
use super::{distance, need_number, number, unknown, within, Ins};

enum Code {
    Half(u32),
    Word(u32),
}
use Code::{Half, Word};

pub(super) fn encode(ins: &Ins, at: u64) -> Result<Vec<u8>> {
    let name = Name::parse(&ins.name).ok_or_else(|| unknown(ins))?;
    if name.cond != 14 && name.base != "b" {
        return Err(
            "in Thumb code only a branch has a condition of its own; others need an IT block"
                .to_string(),
        );
    }
    let ops = ins.refs();
    let short = if name.wide == Some(true) {
        None
    } else {
        narrow(&name, &ops, at)?
    };
    let code = match short {
        Some(half) => Half(half),
        None if name.wide == Some(false) => return Err("this has no 2-byte form".to_string()),
        None => Word(wide(ins, &name, &ops, at)?),
    };
    Ok(match code {
        Half(half) => (half as u16).to_le_bytes().to_vec(),
        Word(word) => [(word >> 16) as u16, word as u16]
            .iter()
            .flat_map(|half| half.to_le_bytes())
            .collect(),
    })
}

/// Eight bits, repeated or turned right by 8 to 31.
fn modified(value: u32) -> Option<u32> {
    let low = value & 0xff;
    let field = if value == low {
        low
    } else if value == low * 0x0001_0001 {
        0x100 | low
    } else if value == low * 0x0101_0101 {
        0x300 | low
    } else if value == (value >> 8 & 0xff) * 0x0100_0100 {
        0x200 | (value >> 8 & 0xff)
    } else {
        let turn = (8..32).find(|turn| (128..256).contains(&value.rotate_left(*turn)))?;
        turn << 7 | value.rotate_left(turn) & 0x7f
    };
    Some(field)
}

/// `i:imm3:imm8` in place.
fn split12(field: u32) -> u32 {
    (field >> 11 & 1) << 26 | (field >> 8 & 7) << 12 | field & 0xff
}

/// Rewrites `add r0, #1` to `add r0, r0, #1`.
fn three<'a>(ops: &[&'a str]) -> Vec<&'a str> {
    match ops {
        [rd, rest] => vec![rd, rd, rest],
        [rd, rm, by] if reg(rm).is_some() && reg(by).is_none() && shift(Some(by)).is_ok() => {
            vec![rd, rd, rm, by]
        }
        _ => ops.to_vec(),
    }
}

fn low(regs: &[u32]) -> bool {
    regs.iter().all(|r| *r < 8)
}

/// The 2-byte form, if there is one.
fn narrow(name: &Name, ops: &[&str], at: u64) -> Result<Option<u32>> {
    let pc = at.wrapping_add(4);
    let small = |text: &str, unit: i128, most: i128| {
        number(text).filter(|v| *v >= 0 && *v % unit == 0 && *v / unit <= most)
    };
    Ok(match (name.base, ops) {
        ("nop", []) => Some(0xbf00),
        ("svc", [n]) => Some(0xdf00 | within(need_number(n)?, 0..=255)?),
        ("bkpt", [n]) => Some(0xbe00 | within(need_number(n)?, 0..=255)?),
        ("udf", [n]) => small(n, 1, 255).map(|n| 0xde00 | n as u32),
        ("bx", [rm]) => Some(0x4700 | need_reg(rm)? << 3),
        ("blx", [rm]) if reg(rm).is_some() => Some(0x4780 | need_reg(rm)? << 3),
        ("b", [target]) => {
            let target = need_number(target)?;
            if name.cond == 14 {
                distance(target, pc, 2, 11).ok().map(|d| 0xe000 | d)
            } else {
                let field = distance(target, pc, 2, 8).ok();
                field.map(|d| 0xd000 | name.cond << 8 | d)
            }
        }
        ("cbz" | "cbnz", [rn, target]) => {
            let rn = need_reg(rn)?;
            let step = i128::from((need_number(target)? as u64).wrapping_sub(pc) as i64);
            if rn > 7 || step % 2 != 0 || !(0..=126).contains(&step) {
                return Err("needs r0 to r7 and a target 4 to 130 bytes further on".to_string());
            }
            let step = step as u32 / 2;
            let nonzero = u32::from(name.base == "cbnz");
            Some(0xb100 | nonzero << 11 | (step >> 5) << 9 | (step & 31) << 3 | rn)
        }
        ("push" | "pop", [regs]) => {
            let bits = list(regs)?;
            let (code, extra) = if name.base == "push" {
                (0xb400, 14)
            } else {
                (0xbc00, 15)
            };
            let special = bits >> extra & 1;
            (bits & !(0xff | 1 << extra) == 0).then_some(code | special << 8 | bits & 0xff)
        }
        ("ldm" | "ldmia" | "stm" | "stmia", [rn, regs]) => {
            let load = name.base.starts_with('l');
            let (r, update) = match rn.strip_suffix('!') {
                Some(r) => (need_reg(r.trim())?, true),
                None => (need_reg(rn)?, false),
            };
            let bits = list(regs)?;
            // A loaded base is not updated.
            let fits = update != (load && r < 16 && bits >> r & 1 == 1);
            (low(&[r]) && bits < 256 && fits)
                .then_some(if load { 0xc800 } else { 0xc000 } | r << 8 | bits)
        }
        ("mov", [rd, value]) if name.flags => {
            let rd = need_reg(rd)?;
            match (small(value, 1, 255), reg(value)) {
                (Some(value), _) if rd < 8 => Some(0x2000 | rd << 8 | value as u32),
                (_, Some(rm)) if low(&[rd, rm]) => Some(rm << 3 | rd),
                _ => None,
            }
        }
        ("mov", [rd, rm]) if reg(rm).is_some() => {
            let (rd, rm) = (need_reg(rd)?, need_reg(rm)?);
            Some(0x4600 | (rd >> 3) << 7 | rm << 3 | rd & 7)
        }
        ("cmp", [rn, value]) => {
            let rn = need_reg(rn)?;
            match (small(value, 1, 255), reg(value)) {
                (Some(value), _) if rn < 8 => Some(0x2800 | rn << 8 | value as u32),
                (_, Some(rm)) if low(&[rn, rm]) => Some(0x4280 | rm << 3 | rn),
                (_, Some(rm)) => Some(0x4500 | (rn >> 3) << 7 | rm << 3 | rn & 7),
                _ => None,
            }
        }
        ("adr", [rd, step]) => {
            let rd = need_reg(rd)?;
            small(step, 4, 255)
                .filter(|_| rd < 8)
                .map(|v| 0xa000 | rd << 8 | (v as u32 / 4))
        }
        ("add" | "sub", _) => {
            // `adds r0, #1` and `adds r0, r0, #1` are different instructions
            // that do the same.
            let two = ops.len() == 2;
            let ops = three(ops);
            let [rd, rn, value] = ops.as_slice() else {
                return Ok(None);
            };
            let (rd, rn) = (need_reg(rd)?, need_reg(rn)?);
            let (subtract, value) = match number(value) {
                Some(v) if v < 0 => (name.base == "add", format!("#{}", -v)),
                _ => (name.base == "sub", value.to_string()),
            };
            let sub = u32::from(subtract);
            match reg(&value) {
                Some(rm) if name.flags => {
                    low(&[rd, rn, rm]).then_some(0x1800 | sub << 9 | rm << 6 | rn << 3 | rd)
                }
                // `add r8, r1` in either order.
                Some(rm) if !subtract && (rd == rn || rd == rm) => {
                    let other = if rd == rn { rm } else { rn };
                    Some(0x4400 | (rd >> 3) << 7 | other << 3 | rd & 7)
                }
                Some(_) => None,
                None if name.flags && low(&[rd, rn]) => {
                    if let Some(v) = small(&value, 1, 7).filter(|_| !two) {
                        Some(0x1c00 | sub << 9 | (v as u32) << 6 | rn << 3 | rd)
                    } else {
                        let v = small(&value, 1, 255).filter(|_| rd == rn);
                        v.map(|v| 0x3000 | sub << 11 | rd << 8 | v as u32)
                    }
                }
                None if name.flags => None,
                None if rd == 13 && rn == 13 => {
                    small(&value, 4, 127).map(|v| 0xb000 | sub << 7 | (v as u32 / 4))
                }
                None if !subtract && rd < 8 && matches!(rn, 13 | 15) => small(&value, 4, 255)
                    .map(|v| 0xa000 | u32::from(rn == 13) << 11 | rd << 8 | (v as u32 / 4)),
                None => None,
            }
        }
        ("lsl" | "lsr" | "asr", [rd, rm, by]) if name.flags && number(by).is_some() => {
            let (rd, rm) = (need_reg(rd)?, need_reg(rm)?);
            let kind = shift_number(name.base).unwrap_or(0);
            match shift_by(kind, need_number(by)?)? {
                // Shifting by nothing is `movs`.
                Shift::By(k, amount) if k == kind && low(&[rd, rm]) => {
                    Some(kind << 11 | amount << 6 | rm << 3 | rd)
                }
                _ => None,
            }
        }
        ("neg", [rd, rn]) | ("rsb", [rd, rn, "#0"]) if name.flags => {
            let (rd, rn) = (need_reg(rd)?, need_reg(rn)?);
            low(&[rd, rn]).then_some(0x4240 | rn << 3 | rd)
        }
        ("mvn", [rd, rm]) if name.flags && reg(rm).is_some() => {
            let (rd, rm) = (need_reg(rd)?, need_reg(rm)?);
            low(&[rd, rm]).then_some(0x43c0 | rm << 3 | rd)
        }
        ("tst" | "cmn", [rn, rm]) if reg(rm).is_some() => {
            let (rn, rm) = (need_reg(rn)?, need_reg(rm)?);
            let code = if name.base == "tst" { 0x4200 } else { 0x42c0 };
            low(&[rn, rm]).then_some(code | rm << 3 | rn)
        }
        ("uxtb" | "uxth" | "sxtb" | "sxth" | "rev", [rd, rm]) => {
            let (rd, rm) = (need_reg(rd)?, need_reg(rm)?);
            let code = match name.base {
                "sxth" => 0xb200,
                "sxtb" => 0xb240,
                "uxth" => 0xb280,
                "uxtb" => 0xb2c0,
                _ => 0xba00,
            };
            low(&[rd, rm]).then_some(code | rm << 3 | rd)
        }
        (
            "and" | "eor" | "lsl" | "lsr" | "asr" | "adc" | "sbc" | "ror" | "orr" | "mul" | "bic",
            _,
        ) if name.flags => {
            let ops = three(ops);
            let [rd, rn, rm] = ops.as_slice() else {
                return Ok(None);
            };
            let (Some(rd), Some(rn), Some(rm)) = (reg(rd), reg(rn), reg(rm)) else {
                return Ok(None);
            };
            let (op, either) = match name.base {
                "and" => (0, true),
                "eor" => (1, true),
                "lsl" => (2, false),
                "lsr" => (3, false),
                "asr" => (4, false),
                "adc" => (5, true),
                "sbc" => (6, false),
                "ror" => (7, false),
                "orr" => (12, true),
                "mul" => (13, true),
                _ => (14, false),
            };
            let other = if rd == rn {
                rm
            } else if either && rd == rm {
                rn
            } else {
                return Ok(None);
            };
            low(&[rd, other]).then_some(0x4000 | op << 6 | other << 3 | rd)
        }
        ("ldrd" | "strd", _) => None,
        (base, [rt, rest @ ..]) if base.starts_with("ldr") || base.starts_with("str") => {
            let Some(rt) = reg(rt).filter(|r| *r < 8) else {
                return Ok(None);
            };
            match address(rest)? {
                Address::Offset(rn, offset) => {
                    let (code, unit) = match base {
                        "str" => (0x6000, 4),
                        "ldr" => (0x6800, 4),
                        "strb" => (0x7000, 1),
                        "ldrb" => (0x7800, 1),
                        "strh" => (0x8000, 2),
                        "ldrh" => (0x8800, 2),
                        _ => return Ok(None),
                    };
                    let steps = |most: i128| {
                        (offset >= 0 && offset % unit == 0 && offset / unit <= most)
                            .then_some((offset / unit) as u32)
                    };
                    match (base, rn) {
                        ("str", 13) => steps(255).map(|n| 0x9000 | rt << 8 | n),
                        ("ldr", 13) => steps(255).map(|n| 0x9800 | rt << 8 | n),
                        ("ldr", 15) => steps(255).map(|n| 0x4800 | rt << 8 | n),
                        (_, 0..=7) => steps(31).map(|n| code | n << 6 | rn << 3 | rt),
                        _ => None,
                    }
                }
                Address::Index(rn, false, rm, (0, 0), Update::No) if low(&[rn, rm]) => {
                    let op = match base {
                        "str" => 0,
                        "strh" => 1,
                        "strb" => 2,
                        "ldrsb" => 3,
                        "ldr" => 4,
                        "ldrh" => 5,
                        "ldrb" => 6,
                        "ldrsh" => 7,
                        _ => return Ok(None),
                    };
                    Some(0x5000 | op << 9 | rm << 6 | rn << 3 | rt)
                }
                _ => None,
            }
        }
        _ => None,
    })
}

/// The 4-byte data processing number of an A32 one.
fn processing_number(op: u32) -> Option<u32> {
    Some(match op {
        0 | 8 => 0,
        14 => 1,
        12 | 13 => 2,
        15 | 16 => 3,
        1 | 9 => 4,
        4 | 11 => 8,
        5 => 10,
        6 => 11,
        2 | 10 => 13,
        3 => 14,
        _ => return None,
    })
}

fn processing(op: u32, flags: bool, rn: u32, rd: u32, rest: &[&str]) -> Result<u32> {
    let place = |op: u32| -> Result<u32> {
        let op = processing_number(op).ok_or("this does not exist in Thumb code")?;
        Ok(op << 21 | u32::from(flags) << 20 | rn << 16 | rd << 8)
    };
    let first = rest.first().ok_or("an operand is missing")?;
    if number(first).is_some() {
        if rest.len() > 1 {
            return Err("a number cannot be shifted here".to_string());
        }
        let value = value32(first)?;
        let code = |op: u32, value: u32| -> Result<Option<u32>> {
            let Some(field) = modified(value) else {
                return Ok(None);
            };
            Ok(Some(0xf000_0000 | place(op)? | split12(field)))
        };
        if let Some(code) = code(op, value)? {
            return Ok(code);
        }
        if let Some((op, value)) = opposite(op, value) {
            if let Some(code) = code(op, value)? {
                return Ok(code);
            }
        }
        let distance = (value as i32).unsigned_abs();
        match op {
            13 if !flags && value <= 0xffff => return Ok(move16(false, rd, value)),
            2 | 4 if !flags && distance <= 0xfff => {
                let subtract = (op == 2) != ((value as i32) < 0);
                return Ok(plain12(subtract, rn, rd, distance));
            }
            _ => {}
        }
        return Err(format!(
            "{value:#x} does not fit in one instruction; use movw and movt, or raw hex bytes"
        ));
    }
    let rm = need_reg(first)?;
    if rest.len() > 2 {
        return Err("too many operands".to_string());
    }
    match shift(rest.get(1))? {
        Shift::By(kind, amount) => {
            Ok(0xea00_0000 | place(op)? | (amount >> 2) << 12 | (amount & 3) << 6 | kind << 4 | rm)
        }
        Shift::Register(..) => Err("Thumb code cannot shift by a register here".to_string()),
    }
}

fn move16(top: bool, rd: u32, value: u32) -> u32 {
    0xf240_0000 | u32::from(top) << 23 | (value >> 12) << 16 | split12(value & 0xfff) | rd << 8
}

/// `addw`, `subw`
fn plain12(subtract: bool, rn: u32, rd: u32, value: u32) -> u32 {
    let base = if subtract { 0xf2a0_0000 } else { 0xf200_0000 };
    base | rn << 16 | split12(value) | rd << 8
}

/// The two halves of a 25-bit branch in units of 2 bytes.
fn far(field: u32) -> u32 {
    let sign = field >> 23 & 1;
    let j = |bit: u32| !(field >> bit ^ sign) & 1;
    sign << 26 | (field >> 11 & 0x3ff) << 16 | j(22) << 13 | j(21) << 11 | field & 0x7ff
}

fn load_store(base: &str, ops: &[&str]) -> Result<u32> {
    let rt = need_reg(ops.first().ok_or("an operand is missing")?)?;
    if matches!(base, "ldrd" | "strd") {
        let second = need_reg(ops.get(1).ok_or("an operand is missing")?)?;
        let (rn, offset, how) = match address(&ops[2..])? {
            Address::Offset(rn, offset) => (rn, offset, 1 << 24),
            Address::Before(rn, offset) => (rn, offset, 1 << 24 | 1 << 21),
            Address::After(rn, offset) => (rn, offset, 1 << 21),
            Address::Index(..) => return Err("a pair has a plain offset only".to_string()),
        };
        if offset % 4 != 0 {
            return Err("the offset must be a multiple of 4".to_string());
        }
        let load = u32::from(base == "ldrd") << 20;
        let up = u32::from(offset >= 0) << 23;
        let field = within(offset.abs() / 4, 0..=255)?;
        return Ok(0xe840_0000 | how | up | load | rn << 16 | rt << 12 | second << 8 | field);
    }
    let (size, load, sign) = match base {
        "str" => (2, 0, 0),
        "ldr" => (2, 1, 0),
        "strb" => (0, 0, 0),
        "ldrb" => (0, 1, 0),
        "strh" => (1, 0, 0),
        "ldrh" => (1, 1, 0),
        "ldrsb" => (0, 1, 1),
        _ => (1, 1, 1),
    };
    if base != "ldr" && rt == 15 {
        return Err("pc cannot be used here".to_string());
    }
    let code = 0xf800_0000 | sign << 24 | size << 21 | load << 20 | rt << 12;
    let short = |rn: u32, offset: i128, how: u32| -> Result<u32> {
        let up = u32::from(offset >= 0) << 9;
        Ok(code | rn << 16 | 1 << 11 | how | up | within(offset.abs(), 0..=255)?)
    };
    match address(&ops[1..])? {
        Address::Offset(15, offset) if load == 1 => {
            let up = u32::from(offset >= 0) << 23;
            Ok(code | up | 15 << 16 | within(offset.abs(), 0..=0xfff)?)
        }
        Address::Offset(rn, offset) if offset >= 0 => {
            Ok(code | 1 << 23 | rn << 16 | within(offset, 0..=0xfff)?)
        }
        Address::Offset(rn, offset) => short(rn, offset, 1 << 10),
        Address::Before(rn, offset) => short(rn, offset, 1 << 10 | 1 << 8),
        Address::After(rn, offset) => short(rn, offset, 1 << 8),
        Address::Index(rn, false, rm, (0, by @ 0..=3), Update::No) => {
            Ok(code | rn << 16 | by << 4 | rm)
        }
        Address::Index(..) => Err("the index can only be shifted by lsl #1 to #3".to_string()),
    }
}

fn wide(ins: &Ins, name: &Name, ops: &[&str], at: u64) -> Result<u32> {
    let pc = at.wrapping_add(4);
    Ok(match (name.base, ops) {
        ("nop", []) => 0xf3af_8000,
        ("udf", [n]) => {
            let n = within(need_number(n)?, 0..=0xffff)?;
            0xf7f0_a000 | (n >> 12) << 16 | n & 0xfff
        }
        ("b", [target]) => {
            let target = need_number(target)?;
            if name.cond == 14 {
                0xf000_9000 | far(distance(target, pc, 2, 24)?)
            } else {
                let field = distance(target, pc, 2, 20)?;
                0xf000_8000
                    | (field >> 19) << 26
                    | name.cond << 22
                    | (field >> 11 & 0x3f) << 16
                    | (field >> 17 & 1) << 13
                    | (field >> 18 & 1) << 11
                    | field & 0x7ff
            }
        }
        ("bl", [target]) => 0xf000_d000 | far(distance(need_number(target)?, pc, 2, 24)?),
        ("blx", [target]) => {
            // To A32 code, counted from the word this instruction is in.
            let field = distance(need_number(target)?, pc & !3, 4, 23)? << 1;
            0xf000_c000 | far(field)
        }
        ("push" | "pop", [regs]) => {
            let bits = list(regs)?;
            let push = name.base == "push";
            if bits >> 13 & 1 == 1 || (push && bits >> 15 == 1) {
                return Err("sp and pc cannot be in this list".to_string());
            }
            if bits.count_ones() == 1 {
                let base = if push { 0xf84d_0d04 } else { 0xf85d_0b04 };
                base | bits.trailing_zeros() << 12
            } else {
                (if push { 0xe92d_0000 } else { 0xe8bd_0000 }) | bits
            }
        }
        ("ldm" | "ldmia" | "stm" | "stmia" | "ldmdb" | "stmdb", [rn, regs]) => {
            let (rn, update) = match rn.strip_suffix('!') {
                Some(rn) => (rn.trim(), 1),
                None => (*rn, 0),
            };
            let load = u32::from(name.base.starts_with('l'));
            let how = if name.base.ends_with("db") { 2 } else { 1 };
            0xe800_0000 | how << 23 | update << 21 | load << 20 | need_reg(rn)? << 16 | list(regs)?
        }
        ("movw" | "movt", [rd, value]) => {
            let value = within(need_number(value)?, 0..=0xffff)?;
            move16(name.base == "movt", need_reg(rd)?, value)
        }
        ("adr", [rd, step]) => {
            let step = need_number(step)?;
            let value = within(step.abs(), 0..=0xfff)?;
            plain12(step < 0, 15, need_reg(rd)?, value)
        }
        ("ubfx" | "sbfx", [rd, rn, low, width]) => {
            let (low, last) = field(low, width)?;
            let base = if name.base == "ubfx" {
                0xf3c0_0000
            } else {
                0xf340_0000
            };
            base | need_reg(rn)? << 16
                | (low >> 2) << 12
                | need_reg(rd)? << 8
                | (low & 3) << 6
                | (last - low)
        }
        ("bfi", [rd, rn, low, width]) => {
            let (low, last) = field(low, width)?;
            0xf360_0000
                | need_reg(rn)? << 16
                | (low >> 2) << 12
                | need_reg(rd)? << 8
                | (low & 3) << 6
                | last
        }
        ("bfc", [rd, low, width]) => {
            let (low, last) = field(low, width)?;
            0xf36f_0000 | (low >> 2) << 12 | need_reg(rd)? << 8 | (low & 3) << 6 | last
        }
        ("addw" | "subw", _) => {
            let ops = three(ops);
            let [rd, rn, value] = ops.as_slice() else {
                return Err(unknown(ins));
            };
            let value = within(need_number(value)?, 0..=0xfff)?;
            plain12(name.base == "subw", need_reg(rn)?, need_reg(rd)?, value)
        }
        ("tst" | "teq" | "cmp" | "cmn", [rn, rest @ ..]) => {
            let op = match name.base {
                "tst" => 8,
                "teq" => 9,
                "cmp" => 10,
                _ => 11,
            };
            processing(op, true, need_reg(rn)?, 15, rest)?
        }
        ("mov" | "mvn", [rd, rest @ ..]) => {
            let op = name.number().unwrap_or(13);
            processing(op, name.flags, 15, need_reg(rd)?, rest)?
        }
        ("lsl" | "lsr" | "asr" | "ror", _) => {
            let ops = three(ops);
            let [rd, rm, by] = ops.as_slice() else {
                return Err(unknown(ins));
            };
            let (rd, rm) = (need_reg(rd)?, need_reg(rm)?);
            let kind = shift_number(name.base).unwrap_or(0);
            let flags = u32::from(name.flags) << 20;
            match reg(by) {
                Some(rs) => 0xfa00_f000 | kind << 21 | flags | rm << 16 | rd << 8 | rs,
                None => match shift_by(kind, need_number(by)?)? {
                    Shift::By(kind, n) => {
                        0xea4f_0000
                            | flags
                            | (n >> 2) << 12
                            | rd << 8
                            | (n & 3) << 6
                            | kind << 4
                            | rm
                    }
                    Shift::Register(..) => return Err(unknown(ins)),
                },
            }
        }
        ("neg", [rd, rn]) => processing(3, name.flags, need_reg(rn)?, need_reg(rd)?, &["#0"])?,
        ("mul", _) if !name.flags => {
            let ops = three(ops);
            let [rd, rn, rm] = ops.as_slice() else {
                return Err(unknown(ins));
            };
            0xfb00_f000 | need_reg(rn)? << 16 | need_reg(rd)? << 8 | need_reg(rm)?
        }
        ("mla" | "mls", [rd, rn, rm, ra]) if !name.flags => {
            0xfb00_0000
                | need_reg(rn)? << 16
                | need_reg(ra)? << 12
                | need_reg(rd)? << 8
                | u32::from(name.base == "mls") << 4
                | need_reg(rm)?
        }
        ("smull" | "umull" | "smlal" | "umlal", [lo, hi, rn, rm]) if !name.flags => {
            let base = match name.base {
                "smull" => 0xfb80_0000,
                "umull" => 0xfba0_0000,
                "smlal" => 0xfbc0_0000,
                _ => 0xfbe0_0000,
            };
            base | need_reg(rn)? << 16 | need_reg(lo)? << 12 | need_reg(hi)? << 8 | need_reg(rm)?
        }
        ("udiv" | "sdiv", [rd, rn, rm]) => {
            let base = if name.base == "udiv" {
                0xfbb0_f0f0
            } else {
                0xfb90_f0f0
            };
            base | need_reg(rn)? << 16 | need_reg(rd)? << 8 | need_reg(rm)?
        }
        ("uxtb" | "uxth" | "sxtb" | "sxth", [rd, rm]) => {
            let base = match name.base {
                "sxth" => 0xfa0f_f080,
                "uxth" => 0xfa1f_f080,
                "sxtb" => 0xfa4f_f080,
                _ => 0xfa5f_f080,
            };
            base | need_reg(rd)? << 8 | need_reg(rm)?
        }
        ("clz" | "rev" | "rbit", [rd, rm]) => {
            let rm = need_reg(rm)?;
            let base = match name.base {
                "clz" => 0xfab0_f080,
                "rbit" => 0xfa90_f0a0,
                _ => 0xfa90_f080,
            };
            base | rm << 16 | need_reg(rd)? << 8 | rm
        }
        (base, _) if base.starts_with("ldr") || base.starts_with("str") => load_store(base, ops)?,
        _ if name.number().is_some_and(|n| n <= 16 && n != 7) => {
            let op = name.number().unwrap_or(0);
            let ops = three(ops);
            let [rd, rn, rest @ ..] = ops.as_slice() else {
                return Err(unknown(ins));
            };
            processing(op, name.flags, need_reg(rn)?, need_reg(rd)?, rest)?
        }
        _ => return Err(unknown(ins)),
    })
}
