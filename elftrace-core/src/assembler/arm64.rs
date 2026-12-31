//! AArch64.

use super::{condition, distance, need_number, number, unknown, within, Ins};

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Reg {
    n: u32,
    /// 64 bits.
    x: bool,
    /// Register 31 as the stack pointer; otherwise 31 is zero.
    sp: bool,
}

impl Reg {
    fn sf(self) -> u32 {
        u32::from(self.x) << 31
    }
    fn bits(self) -> i128 {
        if self.x {
            64
        } else {
            32
        }
    }
}

fn reg(text: &str) -> Option<Reg> {
    let (n, x, sp) = match text {
        "sp" => (31, true, true),
        "wsp" => (31, false, true),
        "xzr" => (31, true, false),
        "wzr" => (31, false, false),
        "fp" => (29, true, false),
        "lr" => (30, true, false),
        _ => {
            let digits = text.strip_prefix(['x', 'w'])?;
            let n: u32 = digits.parse().ok()?;
            if n > 30 || (digits.len() > 1 && digits.starts_with('0')) || digits.starts_with('+') {
                return None;
            }
            (n, text.starts_with('x'), false)
        }
    };
    Some(Reg { n, x, sp })
}

fn need_reg(text: &str) -> Result<Reg> {
    reg(text).ok_or_else(|| format!("'{text}' is not a general register"))
}

/// A register where 31 is zero, not the stack pointer.
fn plain(text: &str) -> Result<Reg> {
    let r = need_reg(text)?;
    if r.sp {
        return Err(format!("{text} cannot be used here"));
    }
    Ok(r)
}

fn same_width(regs: &[Reg]) -> Result<()> {
    if regs.windows(2).any(|r| r[0].x != r[1].x) {
        return Err("mixes x and w registers".to_string());
    }
    Ok(())
}

/// `lsl #3`, `sxtw`, `uxtb #2`
fn modifier(text: &str) -> Result<(&str, i128)> {
    let (kind, amount) = text.split_once([' ', '#']).unwrap_or((text, "0"));
    Ok((kind.trim(), need_number(amount)?))
}

fn shift_kind(kind: &str) -> Option<u32> {
    ["lsl", "lsr", "asr", "ror"]
        .iter()
        .position(|k| *k == kind)
        .map(|k| k as u32)
}

fn extend_kind(kind: &str) -> Option<u32> {
    [
        "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx",
    ]
    .iter()
    .position(|k| *k == kind)
    .map(|k| k as u32)
}

/// N, immr and imms of a repeating bit pattern, in place.
fn bitmask(value: u64, x: bool) -> Option<u32> {
    let value = if x {
        value
    } else {
        let low = value & 0xffff_ffff;
        low | low << 32
    };
    if value == 0 || value == u64::MAX {
        return None;
    }
    let mut size = 64;
    while size > 2 {
        let half = size / 2;
        let mask = (1u64 << half) - 1;
        if value & mask != value >> half & mask {
            break;
        }
        size = half;
    }
    let mask = u64::MAX >> (64 - size);
    let element = value & mask;
    let ones = element.count_ones();
    let rotated = |by: u32| {
        if by == 0 {
            element
        } else {
            (element >> by | element << (size - by)) & mask
        }
    };
    let run = (1u64 << ones) - 1;
    let left = (0..size).find(|by| rotated(*by) == run)?;
    let immr = (size - left) % size;
    let imms = (!(size * 2 - 1) & 0x3f) | (ones - 1);
    Some(u32::from(size == 64) << 22 | immr << 16 | imms << 10)
}

/// The value cut to the register, or `None` when it has more bits.
fn fits(value: i128, r: Reg) -> Option<u64> {
    let limit = 1i128 << r.bits();
    (-(limit / 2)..limit)
        .contains(&value)
        .then_some(value as u64 & (u64::MAX >> (64 - r.bits() as u32)))
}

fn move_wide(base: u32, rd: Reg, value: i128, shift: i128) -> Result<u32> {
    if shift % 16 != 0 || !(0..rd.bits()).contains(&shift) {
        return Err("the shift must be 0, 16, 32 or 48 and inside the register".to_string());
    }
    let imm = within(value, 0..=0xffff)?;
    Ok(base | rd.sf() | (shift as u32 / 16) << 21 | imm << 5 | rd.n)
}

fn move_number(rd: Reg, value: i128) -> Result<u32> {
    let value = fits(value, rd).ok_or("the number is larger than the register")?;
    let inverse = !value & (u64::MAX >> (64 - rd.bits() as u32));
    for (base, bits) in [(0x5280_0000, value), (0x1280_0000, inverse)] {
        for hw in 0..(rd.bits() as u32 / 16) {
            if bits & !(0xffff << (hw * 16)) == 0 {
                let imm = (bits >> (hw * 16)) as u32;
                return Ok(base | rd.sf() | hw << 21 | imm << 5 | rd.n);
            }
        }
    }
    match bitmask(value, rd.x) {
        Some(field) => Ok(0x3200_0000 | rd.sf() | field | 31 << 5 | rd.n),
        None => Err(format!(
            "{value:#x} does not fit in one mov; use mov and movk with a shift"
        )),
    }
}

/// `add`, `sub` and the forms that set the flags.
fn add_sub(subtract: bool, flags: bool, rd: Reg, rn: Reg, rest: &[&str]) -> Result<u32> {
    let op = |subtract: bool| rd.sf() | u32::from(subtract) << 30 | u32::from(flags) << 29;
    let place = rn.n << 5 | rd.n;
    if let Some(value) = rest.first().and_then(|v| number(v)) {
        let (subtract, value) = (subtract != (value < 0), value.abs());
        if (rn.n == 31 && !rn.sp) || (rd.n == 31 && !rd.sp && !flags) {
            return Err("the zero register cannot be used with a number".to_string());
        }
        let shift = match rest.get(1).map(|m| modifier(m)).transpose()? {
            None => None,
            Some(("lsl", 0)) => Some(0),
            Some(("lsl", 12)) => Some(1),
            Some(_) => return Err("the shift must be lsl #12".to_string()),
        };
        let (shift, imm) = match shift {
            Some(shift) => (shift, value),
            None if value > 0xfff && value % 4096 == 0 => (1, value / 4096),
            None => (0, value),
        };
        let imm = within(imm, 0..=0xfff)?;
        return Ok(0x1100_0000 | op(subtract) | shift << 22 | imm << 10 | place);
    }
    let rm = plain(rest.first().ok_or("an operand is missing")?)?;
    let modifier = rest.get(1).map(|m| modifier(m)).transpose()?;
    if let Some((kind, amount)) = modifier {
        if let Some(option) = extend_kind(kind) {
            let amount = within(amount, 0..=4)?;
            if rm.x != (option & 3 == 3) {
                return Err(format!(
                    "{kind} needs {} register",
                    if rm.x { "a w" } else { "an x" }
                ));
            }
            return Ok(0x0b20_0000
                | op(subtract)
                | rm.n << 16
                | option << 13
                | amount << 10
                | place);
        }
    }
    same_width(&[rd, rn, rm])?;
    let (kind, amount) = modifier.unwrap_or(("lsl", 0));
    if rd.sp || rn.sp {
        // The stack pointer only has the extended form.
        if kind != "lsl" {
            return Err("with sp only lsl can be used".to_string());
        }
        let option = 2 + u32::from(rd.x);
        let amount = within(amount, 0..=4)?;
        return Ok(0x0b20_0000 | op(subtract) | rm.n << 16 | option << 13 | amount << 10 | place);
    }
    let kind = shift_kind(kind).filter(|k| *k < 3).ok_or("unknown shift")?;
    let amount = within(amount, 0..=rd.bits() - 1)?;
    Ok(0x0b00_0000 | op(subtract) | kind << 22 | rm.n << 16 | amount << 10 | place)
}

/// `and`, `orr`, `eor`, `ands`; `invert` for `bic`, `orn`, `eon`, `bics`.
fn logical(opc: u32, invert: bool, rd: Reg, rn: Reg, rest: &[&str]) -> Result<u32> {
    let place = rd.sf() | opc << 29 | rn.n << 5 | rd.n;
    if let Some(value) = rest.first().and_then(|v| number(v)) {
        if rn.sp || (rd.sp && opc == 3) || rest.len() > 1 {
            return Err("these operands cannot be combined".to_string());
        }
        let value = fits(value, rd).ok_or("the number is larger than the register")?;
        let value = if invert { !value } else { value };
        let field = bitmask(value, rd.x)
            .ok_or("this number is no repeating bit pattern, so no single instruction holds it")?;
        return Ok(0x1200_0000 | place | field);
    }
    let rm = plain(rest.first().ok_or("an operand is missing")?)?;
    if rd.sp || rn.sp {
        return Err("sp cannot be used here".to_string());
    }
    same_width(&[rd, rn, rm])?;
    let (kind, amount) = match rest.get(1) {
        Some(m) => modifier(m)?,
        None => ("lsl", 0),
    };
    let kind = shift_kind(kind).ok_or("unknown shift")?;
    let amount = within(amount, 0..=rd.bits() - 1)?;
    Ok(0x0a00_0000 | place | kind << 22 | u32::from(invert) << 21 | rm.n << 16 | amount << 10)
}

/// `ubfm` and `sbfm`, which the shifts and extensions are made of.
fn bitfield(signed: bool, rd: Reg, rn: u32, immr: i128, imms: i128) -> Result<u32> {
    let r = within(immr, 0..=rd.bits() - 1)?;
    let s = within(imms, 0..=rd.bits() - 1)?;
    let base = if signed { 0x1300_0000 } else { 0x5300_0000 };
    Ok(base | rd.sf() | u32::from(rd.x) << 22 | r << 16 | s << 10 | rn << 5 | rd.n)
}

enum Address<'a> {
    Offset(Reg, i128),
    Before(Reg, i128),
    After(Reg, i128),
    Index(Reg, Reg, &'a str, Option<i128>),
}

/// An offset from a base. The listings print a negative step after the address
/// as its 64-bit pattern: `[x1], #0xfffffffffffffff8` for -8.
fn offset_number(text: &str) -> Result<i128> {
    let value = need_number(text)?;
    Ok(if value > i128::from(i64::MAX) {
        value - (1i128 << 64)
    } else {
        value
    })
}

fn address<'a>(ops: &[&'a str]) -> Result<Address<'a>> {
    let first = ops.first().ok_or("the address is missing")?;
    let (inner, tail) = first
        .strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
        .ok_or_else(|| format!("'{first}' is not an address"))?;
    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    let base = need_reg(parts[0])?;
    if !base.x || (base.n == 31 && !base.sp) {
        return Err("the base must be an x register or sp".to_string());
    }
    let before = match tail.trim() {
        "" => false,
        "!" => true,
        _ => return Err(format!("'{first}' is not an address")),
    };
    match (&parts[1..], ops.get(1), before) {
        ([], Some(step), false) => Ok(Address::After(base, offset_number(step)?)),
        ([], None, false) => Ok(Address::Offset(base, 0)),
        ([offset], None, _) if number(offset).is_some() => {
            let offset = offset_number(offset)?;
            Ok(if before {
                Address::Before(base, offset)
            } else {
                Address::Offset(base, offset)
            })
        }
        ([index], None, false) => Ok(Address::Index(base, plain(index)?, "lsl", None)),
        ([index, how], None, false) => {
            let (kind, amount) = modifier(how)?;
            let given = how.contains([' ', '#']).then_some(amount);
            Ok(Address::Index(base, plain(index)?, kind, given))
        }
        _ => Err(format!("'{first}' is not an address")),
    }
}

/// Size and operation of the single loads and stores, and whether the register
/// has 64 bits (`None`: either).
fn access(name: &str, rt: Reg) -> Option<(u32, u32)> {
    let wide = |x: u32, w: u32| if rt.x { x } else { w };
    Some(match name {
        "str" | "stur" => (wide(3, 2), 0),
        "ldr" | "ldur" => (wide(3, 2), 1),
        "strb" | "sturb" if !rt.x => (0, 0),
        "ldrb" | "ldurb" if !rt.x => (0, 1),
        "strh" | "sturh" if !rt.x => (1, 0),
        "ldrh" | "ldurh" if !rt.x => (1, 1),
        "ldrsb" | "ldursb" => (0, wide(2, 3)),
        "ldrsh" | "ldursh" => (1, wide(2, 3)),
        "ldrsw" | "ldursw" if rt.x => (2, 2),
        _ => return None,
    })
}

fn load_store(ins: &Ins, ops: &[&str], at: u64) -> Result<u32> {
    let rt = plain(ops.first().ok_or("an operand is missing")?)?;
    if let ([target], "ldr" | "ldrsw") = (&ops[1..], ins.name.as_str()) {
        if let Some(target) = number(target) {
            let opc = if ins.name == "ldrsw" {
                2
            } else {
                u32::from(rt.x)
            };
            return Ok(0x1800_0000 | opc << 30 | distance(target, at, 4, 19)? << 5 | rt.n);
        }
    }
    let (size, opc) = access(&ins.name, rt).ok_or_else(|| unknown(ins))?;
    let place = |base: Reg| size << 30 | opc << 22 | base.n << 5 | rt.n;
    let short = |base: Reg, offset: i128, kind: u32| -> Result<u32> {
        let offset = within(offset, -256..=255)? & 0x1ff;
        Ok(0x3800_0000 | place(base) | offset << 12 | kind << 10)
    };
    let unscaled = ins.name.starts_with("ldur") || ins.name.starts_with("stur");
    match address(&ops[1..])? {
        Address::Offset(base, offset) => {
            let unit = 1i128 << size;
            if !unscaled && offset >= 0 && offset % unit == 0 && offset / unit <= 0xfff {
                return Ok(0x3900_0000 | place(base) | ((offset / unit) as u32 * 0x400));
            }
            if !unscaled && !(-256..=255).contains(&offset) {
                return Err(format!(
                    "the offset must be a multiple of {unit} from 0 to {}, or from -256 to 255",
                    0xfff * unit
                ));
            }
            short(base, offset, 0)
        }
        Address::Before(base, offset) if !unscaled => short(base, offset, 3),
        Address::After(base, offset) if !unscaled => short(base, offset, 1),
        Address::Index(base, index, kind, amount) if !unscaled => {
            let option = if kind == "lsl" {
                3
            } else {
                extend_kind(kind).ok_or("unknown extension")?
            };
            if index.x != (option & 1 == 1) || option & 2 == 0 {
                return Err("the index needs lsl or sxtx with x, uxtw or sxtw with w".to_string());
            }
            let scaled = match amount {
                Some(n) if n == i128::from(size) && (n > 0 || kind != "lsl") => 1,
                Some(0) | None => 0,
                _ => return Err(format!("the index can be shifted by 0 or {size}")),
            };
            Ok(0x3820_0800 | place(base) | index.n << 16 | option << 13 | scaled << 12)
        }
        _ => Err("this form has a plain offset only".to_string()),
    }
}

fn pair(ins: &Ins, ops: &[&str]) -> Result<u32> {
    let [a, b, rest @ ..] = ops else {
        return Err(unknown(ins));
    };
    let (a, b) = (plain(a)?, plain(b)?);
    same_width(&[a, b])?;
    let (kind, base, offset) = match address(rest)? {
        Address::Offset(base, offset) => (2, base, offset),
        Address::Before(base, offset) => (3, base, offset),
        Address::After(base, offset) => (1, base, offset),
        Address::Index(..) => return Err("a pair has a plain offset only".to_string()),
    };
    let unit = if a.x { 8 } else { 4 };
    if offset % unit != 0 {
        return Err(format!("the offset must be a multiple of {unit}"));
    }
    let offset = within(offset / unit, -64..=63)? & 0x7f;
    let load = u32::from(ins.name == "ldp");
    Ok(0x2800_0000
        | a.sf()
        | kind << 23
        | load << 22
        | offset << 15
        | b.n << 10
        | base.n << 5
        | a.n)
}

/// `ldxr`, `stlxr`, `ldar`, `stlr` and their byte and halfword forms.
fn ordered(name: &str, ops: &[&str]) -> Option<Result<u32>> {
    let (stem, narrow) = match name.strip_suffix('b') {
        Some(stem) => (stem, Some(0)),
        None => match name.strip_suffix('h') {
            Some(stem) => (stem, Some(1)),
            None => (name, None),
        },
    };
    let (base, status) = match stem {
        "stxr" => (0x0800_7c00, true),
        "stlxr" => (0x0800_fc00, true),
        "ldxr" => (0x085f_7c00, false),
        "ldaxr" => (0x085f_fc00, false),
        "stlr" => (0x089f_fc00, false),
        "ldar" => (0x08df_fc00, false),
        _ => return None,
    };
    let encode = || -> Result<u32> {
        let (status, rt, place) = match (status, ops) {
            (true, [status, rt, place]) => (Some(plain(status)?), plain(rt)?, place),
            (false, [rt, place]) => (None, plain(rt)?, place),
            _ => return Err("the operands are a register and `[x0]`".to_string()),
        };
        if status.is_some_and(|s| s.x) || (narrow.is_some() && rt.x) {
            return Err("wrong register widths".to_string());
        }
        let Address::Offset(at, 0) = address(&[place])? else {
            return Err("this takes a plain `[x0]`".to_string());
        };
        let size = narrow.unwrap_or(2 + u32::from(rt.x));
        Ok(base | size << 30 | status.map_or(0, |s| s.n << 16) | at.n << 5 | rt.n)
    };
    Some(encode())
}

fn need_condition(text: &str) -> Result<u32> {
    condition(text).ok_or_else(|| format!("'{text}' is not a condition"))
}

pub(super) fn encode(ins: &Ins, at: u64) -> Result<Vec<u8>> {
    word(ins, at).map(|word| word.to_le_bytes().to_vec())
}

fn word(ins: &Ins, at: u64) -> Result<u32> {
    let ops = ins.refs();
    let ops = ops.as_slice();
    let name = ins.name.as_str();
    if let Some(cond) = name.strip_prefix("b.") {
        let [target] = ops else {
            return Err(unknown(ins));
        };
        let cond = need_condition(cond)?;
        return Ok(0x5400_0000 | distance(need_number(target)?, at, 4, 19)? << 5 | cond);
    }
    Ok(match (name, ops) {
        ("nop", []) => 0xd503_201f,
        ("yield", []) => 0xd503_203f,
        ("hint", [n]) => 0xd503_201f | within(need_number(n)?, 0..=127)? << 5,
        ("paciasp", []) => 0xd503_233f,
        ("autiasp", []) => 0xd503_23bf,
        ("bti", []) => 0xd503_241f,
        ("bti", ["c"]) => 0xd503_245f,
        ("bti", ["j"]) => 0xd503_249f,
        ("bti", ["jc"]) => 0xd503_24df,
        ("svc", [n]) => 0xd400_0001 | within(need_number(n)?, 0..=0xffff)? << 5,
        ("brk", [n]) => 0xd420_0000 | within(need_number(n)?, 0..=0xffff)? << 5,
        ("udf", [n]) => within(need_number(n)?, 0..=0xffff)?,
        ("ret", []) => 0xd65f_03c0,
        ("ret" | "br" | "blr", [target]) => {
            let target = plain(target)?;
            if !target.x {
                return Err("the target must be an x register".to_string());
            }
            let base = match name {
                "ret" => 0xd65f_0000,
                "br" => 0xd61f_0000,
                _ => 0xd63f_0000,
            };
            base | target.n << 5
        }
        ("b", [target]) => 0x1400_0000 | distance(need_number(target)?, at, 4, 26)?,
        ("bl", [target]) => 0x9400_0000 | distance(need_number(target)?, at, 4, 26)?,
        ("cbz" | "cbnz", [rt, target]) => {
            let rt = plain(rt)?;
            let nonzero = u32::from(name == "cbnz");
            let field = distance(need_number(target)?, at, 4, 19)?;
            0x3400_0000 | rt.sf() | nonzero << 24 | field << 5 | rt.n
        }
        ("tbz" | "tbnz", [rt, bit, target]) => {
            let rt = plain(rt)?;
            let bit = within(need_number(bit)?, 0..=rt.bits() - 1)?;
            let nonzero = u32::from(name == "tbnz");
            let field = distance(need_number(target)?, at, 4, 14)?;
            0x3600_0000 | (bit >> 5) << 31 | nonzero << 24 | (bit & 31) << 19 | field << 5 | rt.n
        }
        ("adr" | "adrp", [rd, target]) => {
            let rd = plain(rd)?;
            if !rd.x {
                return Err("needs an x register".to_string());
            }
            let target = need_number(target)?;
            let (page, field) = if name == "adrp" {
                (1, distance(target, at & !0xfff, 4096, 21)?)
            } else {
                (0, distance(target, at, 1, 21)?)
            };
            0x1000_0000 | page << 31 | (field & 3) << 29 | (field >> 2) << 5 | rd.n
        }
        ("mov", [rd, value]) => {
            let rd = need_reg(rd)?;
            match (number(value), reg(value)) {
                (Some(value), _) if rd.sp => {
                    let value = fits(value, rd).ok_or("the number is larger than the register")?;
                    let field = bitmask(value, rd.x).ok_or("sp cannot hold this number")?;
                    0x3200_0000 | rd.sf() | field | 31 << 5 | rd.n
                }
                (Some(value), _) => move_number(rd, value)?,
                (_, Some(rm)) => {
                    same_width(&[rd, rm])?;
                    if rd.sp || rm.sp {
                        if (rd.n == 31 && !rd.sp) || (rm.n == 31 && !rm.sp) {
                            return Err("these operands cannot be combined".to_string());
                        }
                        0x1100_0000 | rd.sf() | rm.n << 5 | rd.n
                    } else {
                        0x2a00_03e0 | rd.sf() | rm.n << 16 | rd.n
                    }
                }
                _ => return Err(unknown(ins)),
            }
        }
        ("movz" | "movn" | "movk" | "mov", [rd, value, rest @ ..]) if rest.len() < 2 => {
            let rd = plain(rd)?;
            let shift = match rest.first().map(|m| modifier(m)).transpose()? {
                None => 0,
                Some(("lsl", n)) => n,
                Some(_) => return Err("only lsl can be used".to_string()),
            };
            let base = match name {
                "movn" => 0x1280_0000,
                "movk" => 0x7280_0000,
                _ => 0x5280_0000,
            };
            move_wide(base, rd, need_number(value)?, shift)?
        }
        ("add" | "adds" | "sub" | "subs", [rd, rn, rest @ ..]) if (1..3).contains(&rest.len()) => {
            let (rd, rn) = (need_reg(rd)?, need_reg(rn)?);
            same_width(&[rd, rn])?;
            let flags = name.ends_with('s');
            if flags && rd.sp {
                return Err("sp cannot take this result".to_string());
            }
            add_sub(name.starts_with("sub"), flags, rd, rn, rest)?
        }
        ("cmp" | "cmn", [rn, rest @ ..]) if (1..3).contains(&rest.len()) => {
            let rn = need_reg(rn)?;
            let zero = Reg {
                n: 31,
                x: rn.x,
                sp: false,
            };
            add_sub(name == "cmp", true, zero, rn, rest)?
        }
        ("neg" | "negs", [rd, rest @ ..]) if (1..3).contains(&rest.len()) => {
            let rd = plain(rd)?;
            let zero = Reg { n: 31, ..rd };
            if number(rest[0]).is_some() {
                return Err(unknown(ins));
            }
            add_sub(true, name == "negs", rd, zero, rest)?
        }
        ("and" | "orr" | "eor" | "ands" | "bic" | "orn" | "eon" | "bics", [rd, rn, rest @ ..])
            if (1..3).contains(&rest.len()) =>
        {
            let (rd, rn) = (need_reg(rd)?, need_reg(rn)?);
            same_width(&[rd, rn])?;
            let (opc, invert) = match name {
                "and" => (0, false),
                "orr" => (1, false),
                "eor" => (2, false),
                "ands" => (3, false),
                "bic" => (0, true),
                "orn" => (1, true),
                "eon" => (2, true),
                _ => (3, true),
            };
            if number(rest[0]).is_some() && rd.n == 31 && !rd.sp && opc != 3 {
                return Err("the zero register cannot take this result".to_string());
            }
            logical(opc, invert, rd, rn, rest)?
        }
        ("tst", [rn, rest @ ..]) if (1..3).contains(&rest.len()) => {
            let rn = plain(rn)?;
            logical(3, false, Reg { n: 31, ..rn }, rn, rest)?
        }
        ("mvn", [rd, rest @ ..]) if (1..3).contains(&rest.len()) && number(rest[0]).is_none() => {
            let rd = plain(rd)?;
            logical(1, true, rd, Reg { n: 31, ..rd }, rest)?
        }
        ("lsl" | "lsr" | "asr" | "ror", [rd, rn, by]) => {
            let (rd, rn) = (plain(rd)?, plain(rn)?);
            same_width(&[rd, rn])?;
            let bits = rd.bits();
            let kind = shift_kind(name).unwrap_or(0);
            match number(by) {
                Some(by) => {
                    let by = i128::from(within(by, 0..=bits - 1)?);
                    match name {
                        "lsl" => bitfield(false, rd, rn.n, (bits - by) % bits, bits - 1 - by)?,
                        "lsr" => bitfield(false, rd, rn.n, by, bits - 1)?,
                        "asr" => bitfield(true, rd, rn.n, by, bits - 1)?,
                        _ => {
                            0x1380_0000
                                | rd.sf()
                                | u32::from(rd.x) << 22
                                | rn.n << 16
                                | (by as u32) << 10
                                | rn.n << 5
                                | rd.n
                        }
                    }
                }
                None => {
                    let rm = plain(by)?;
                    same_width(&[rd, rm])?;
                    0x1ac0_2000 | rd.sf() | rm.n << 16 | kind << 10 | rn.n << 5 | rd.n
                }
            }
        }
        ("ubfx" | "sbfx", [rd, rn, low, width]) => {
            let (rd, rn) = (plain(rd)?, plain(rn)?);
            same_width(&[rd, rn])?;
            let (low, width) = (need_number(low)?, need_number(width)?);
            within(width, 1..=rd.bits())?;
            bitfield(name == "sbfx", rd, rn.n, low, low + width - 1)?
        }
        ("ubfiz" | "sbfiz" | "bfi" | "bfxil", [rd, rn, low, width]) => {
            let (rd, rn) = (plain(rd)?, plain(rn)?);
            same_width(&[rd, rn])?;
            let (low, width) = (need_number(low)?, need_number(width)?);
            let bits = rd.bits();
            within(low, 0..=bits - 1)?;
            within(width, 1..=bits - low)?;
            let (immr, imms) = if name == "bfxil" {
                (low, low + width - 1)
            } else {
                ((bits - low) % bits, width - 1)
            };
            let code = bitfield(name == "sbfiz", rd, rn.n, immr, imms)?;
            if name.starts_with('b') {
                // Keeps the other bits of the target.
                code & !(1 << 30) | 1 << 29
            } else {
                code
            }
        }
        ("cinc" | "cinv" | "cneg", [rd, rn, cond]) => {
            let (rd, rn) = (plain(rd)?, plain(rn)?);
            same_width(&[rd, rn])?;
            let cond = need_condition(cond)?;
            if cond == 14 {
                return Err("al cannot be used here".to_string());
            }
            let op = match name {
                "cinc" => 0x1a80_0400,
                "cinv" => 0x5a80_0000,
                _ => 0x5a80_0400,
            };
            op | rd.sf() | rn.n << 16 | (cond ^ 1) << 12 | rn.n << 5 | rd.n
        }
        ("uxtb" | "uxth" | "sxtb" | "sxth" | "sxtw", [rd, rn]) => {
            let (rd, rn) = (plain(rd)?, plain(rn)?);
            if rn.x || (name.starts_with('u') && rd.x) || (name == "sxtw" && !rd.x) {
                return Err("wrong register widths".to_string());
            }
            let last = match &name[3..] {
                "b" => 7,
                "h" => 15,
                _ => 31,
            };
            bitfield(name.starts_with('s'), rd, rn.n, 0, last)?
        }
        ("mul" | "mneg", [rd, rn, rm]) => {
            let (rd, rn, rm) = (plain(rd)?, plain(rn)?, plain(rm)?);
            same_width(&[rd, rn, rm])?;
            let negate = u32::from(name == "mneg");
            0x1b00_7c00 | rd.sf() | rm.n << 16 | negate << 15 | rn.n << 5 | rd.n
        }
        ("madd" | "msub", [rd, rn, rm, ra]) => {
            let (rd, rn, rm, ra) = (plain(rd)?, plain(rn)?, plain(rm)?, plain(ra)?);
            same_width(&[rd, rn, rm, ra])?;
            let subtract = u32::from(name == "msub");
            0x1b00_0000 | rd.sf() | rm.n << 16 | subtract << 15 | ra.n << 10 | rn.n << 5 | rd.n
        }
        ("smull" | "umull" | "smulh" | "umulh", [rd, rn, rm]) => {
            let (rd, rn, rm) = (plain(rd)?, plain(rn)?, plain(rm)?);
            let long = name.ends_with('l');
            if !rd.x || rn.x == long || rm.x == long {
                return Err("wrong register widths".to_string());
            }
            let base = match name {
                "smull" => 0x9b20_7c00,
                "umull" => 0x9ba0_7c00,
                "smulh" => 0x9b40_7c00,
                _ => 0x9bc0_7c00,
            };
            base | rm.n << 16 | rn.n << 5 | rd.n
        }
        ("smaddl" | "smsubl" | "umaddl" | "umsubl", [rd, rn, rm, ra]) => {
            let (rd, rn, rm, ra) = (plain(rd)?, plain(rn)?, plain(rm)?, plain(ra)?);
            if !rd.x || !ra.x || rn.x || rm.x {
                return Err("wrong register widths".to_string());
            }
            let base = match name {
                "smaddl" => 0x9b20_0000,
                "smsubl" => 0x9b20_8000,
                "umaddl" => 0x9ba0_0000,
                _ => 0x9ba0_8000,
            };
            base | rm.n << 16 | ra.n << 10 | rn.n << 5 | rd.n
        }
        ("adc" | "adcs" | "sbc" | "sbcs", [rd, rn, rm]) => {
            let (rd, rn, rm) = (plain(rd)?, plain(rn)?, plain(rm)?);
            same_width(&[rd, rn, rm])?;
            let base = match name {
                "adc" => 0x1a00_0000,
                "adcs" => 0x3a00_0000,
                "sbc" => 0x5a00_0000,
                _ => 0x7a00_0000,
            };
            base | rd.sf() | rm.n << 16 | rn.n << 5 | rd.n
        }
        ("ngc" | "ngcs", [rd, rm]) => {
            let (rd, rm) = (plain(rd)?, plain(rm)?);
            same_width(&[rd, rm])?;
            let base = if name == "ngc" {
                0x5a00_03e0
            } else {
                0x7a00_03e0
            };
            base | rd.sf() | rm.n << 16 | rd.n
        }
        ("ccmp" | "ccmn", [rn, value, flags, cond]) => {
            let rn = plain(rn)?;
            let flags = within(need_number(flags)?, 0..=15)?;
            let base = if name == "ccmp" {
                0x7a40_0000
            } else {
                0x3a40_0000
            };
            let second = match number(value) {
                Some(value) => 0x800 | within(value, 0..=31)? << 16,
                None => {
                    let rm = plain(value)?;
                    same_width(&[rn, rm])?;
                    rm.n << 16
                }
            };
            base | rn.sf() | second | need_condition(cond)? << 12 | rn.n << 5 | flags
        }
        ("extr", [rd, rn, rm, low]) => {
            let (rd, rn, rm) = (plain(rd)?, plain(rn)?, plain(rm)?);
            same_width(&[rd, rn, rm])?;
            let low = within(need_number(low)?, 0..=rd.bits() - 1)?;
            0x1380_0000
                | rd.sf()
                | u32::from(rd.x) << 22
                | rm.n << 16
                | low << 10
                | rn.n << 5
                | rd.n
        }
        ("udiv" | "sdiv", [rd, rn, rm]) => {
            let (rd, rn, rm) = (plain(rd)?, plain(rn)?, plain(rm)?);
            same_width(&[rd, rn, rm])?;
            let signed = u32::from(name == "sdiv");
            0x1ac0_0800 | rd.sf() | rm.n << 16 | signed << 10 | rn.n << 5 | rd.n
        }
        ("clz" | "rev" | "rbit", [rd, rn]) => {
            let (rd, rn) = (plain(rd)?, plain(rn)?);
            same_width(&[rd, rn])?;
            let op = match name {
                "clz" => 4,
                "rbit" => 0,
                _ => 2 + u32::from(rd.x),
            };
            0x5ac0_0000 | rd.sf() | op << 10 | rn.n << 5 | rd.n
        }
        ("csel" | "csinc" | "csinv" | "csneg", [rd, rn, rm, cond]) => {
            let (rd, rn, rm) = (plain(rd)?, plain(rn)?, plain(rm)?);
            same_width(&[rd, rn, rm])?;
            let op = match name {
                "csel" => 0,
                "csinc" => 0x0000_0400,
                "csinv" => 0x4000_0000,
                _ => 0x4000_0400,
            };
            0x1a80_0000 | op | rd.sf() | rm.n << 16 | need_condition(cond)? << 12 | rn.n << 5 | rd.n
        }
        ("cset" | "csetm", [rd, cond]) => {
            let rd = plain(rd)?;
            let cond = need_condition(cond)?;
            if cond == 14 {
                return Err("al cannot be used here".to_string());
            }
            let op = if name == "cset" {
                0x1a9f_07e0
            } else {
                0x5a9f_03e0
            };
            op | rd.sf() | (cond ^ 1) << 12 | rd.n
        }
        ("ldp" | "stp", _) => pair(ins, ops)?,
        _ if ordered(name, ops).is_some() => ordered(name, ops).ok_or_else(|| unknown(ins))??,
        _ if name.starts_with("ld") || name.starts_with("st") => load_store(ins, ops, at)?,
        _ => return Err(unknown(ins)),
    })
}
