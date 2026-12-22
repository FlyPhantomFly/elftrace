//! x86 and x86-64 in Intel syntax.

use super::{number, unknown, Ins};

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Reg {
    n: u8,
    /// 1, 2, 4 or 8 bytes.
    size: u8,
    /// `ah`, `ch`, `dh`, `bh`: not reachable with a REX prefix.
    high: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct Mem {
    /// 0 when the text does not say.
    size: u8,
    base: Option<Reg>,
    index: Option<(Reg, u8)>,
    disp: i64,
    /// Relative to the next instruction.
    rip: bool,
    segment: u8,
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Reg(Reg),
    Mem(Mem),
    Imm(i128),
}

const WIDE: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
const BYTES: [&str; 8] = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"];
const HIGH: [&str; 4] = ["ah", "ch", "dh", "bh"];

fn reg(text: &str) -> Option<Reg> {
    let at = |list: &[&str], text: &str| list.iter().position(|n| *n == text).map(|n| n as u8);
    let make = |n, size| Reg {
        n,
        size,
        high: false,
    };
    if let Some(n) = at(&BYTES, text) {
        return Some(make(n, 1));
    }
    if let Some(n) = at(&HIGH, text) {
        return Some(Reg {
            n: n + 4,
            size: 1,
            high: true,
        });
    }
    if let Some(n) = at(&WIDE, text) {
        return Some(make(n, 2));
    }
    if let Some(n) = text.strip_prefix('e').and_then(|t| at(&WIDE, t)) {
        return Some(make(n, 4));
    }
    let rest = text.strip_prefix('r')?;
    if let Some(n) = at(&WIDE, rest) {
        return Some(make(n, 8));
    }
    let digits = rest.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let n: u8 = digits.parse().ok()?;
    let size = match &rest[digits.len()..] {
        "" => 8,
        "d" => 4,
        "w" => 2,
        "b" => 1,
        _ => return None,
    };
    ((8..16).contains(&n) && digits == n.to_string()).then(|| make(n, size))
}

fn memory(size: u8, text: &str) -> Result<Mem> {
    let wrong = || format!("'{text}' is not an address");
    let (before, rest) = text.split_once('[').ok_or_else(wrong)?;
    let inner = rest.strip_suffix(']').ok_or_else(wrong)?;
    let segment = match before.trim() {
        "" => 0,
        "fs:" => 0x64,
        "gs:" => 0x65,
        "cs:" => 0x2e,
        "ds:" => 0x3e,
        "es:" => 0x26,
        "ss:" => 0x36,
        _ => return Err(wrong()),
    };
    let mut mem = Mem {
        size,
        segment,
        ..Mem::default()
    };
    let spaced = inner.replace('-', "+-").replace(' ', "");
    for term in spaced.split('+').filter(|t| !t.is_empty()) {
        if let Some(value) = number(term) {
            mem.disp = mem.disp.wrapping_add(value as i64);
        } else if term == "rip" {
            mem.rip = true;
        } else if let Some((name, scale)) = term.split_once('*') {
            let scale = match number(scale) {
                Some(s @ (1 | 2 | 4 | 8)) => s as u8,
                _ => return Err("the index is multiplied by 1, 2, 4 or 8".to_string()),
            };
            let r = reg(name).ok_or_else(wrong)?;
            if mem.index.replace((r, scale)).is_some() {
                return Err(wrong());
            }
        } else {
            let r = reg(term).ok_or_else(wrong)?;
            if mem.base.is_none() {
                mem.base = Some(r);
            } else if mem.index.is_none() {
                mem.index = Some((r, 1));
            } else {
                return Err(wrong());
            }
        }
    }
    // The stack pointer can only be the base.
    if let (Some((index, 1)), Some(base)) = (mem.index, mem.base) {
        if index.n == 4 {
            mem.index = Some((base, 1));
            mem.base = Some(index);
        }
    }
    if mem.index.is_some_and(|(r, _)| r.n == 4) {
        return Err("the stack pointer cannot be an index".to_string());
    }
    if mem.rip && (mem.base.is_some() || mem.index.is_some()) {
        return Err(wrong());
    }
    Ok(mem)
}

fn operand(text: &str) -> Result<Op> {
    if let Some(r) = reg(text) {
        return Ok(Op::Reg(r));
    }
    if let Some(n) = number(text) {
        return Ok(Op::Imm(n));
    }
    let sizes = [("byte", 1), ("word", 2), ("dword", 4), ("qword", 8)];
    for (word, size) in sizes {
        if let Some(rest) = text.strip_prefix(word).filter(|r| r.starts_with(' ')) {
            let rest = rest.trim_start();
            let rest = rest.strip_prefix("ptr").unwrap_or(rest).trim_start();
            return Ok(Op::Mem(memory(size, rest)?));
        }
    }
    if text.contains('[') {
        return Ok(Op::Mem(memory(0, text)?));
    }
    Err(format!(
        "'{text}' is not a register, a number or an address"
    ))
}

/// The instruction being put together.
struct Out {
    x64: bool,
    bytes: Vec<u8>,
}

/// What stands in the `reg` field: a register or a part of the opcode.
#[derive(Clone, Copy)]
enum Field {
    Reg(Reg),
    Digit(u8),
}

impl Out {
    fn new(x64: bool) -> Self {
        Self {
            x64,
            bytes: Vec::new(),
        }
    }

    /// Prefixes, opcode, operand and `tail` bytes of a number.
    /// `size` is the size of the operation.
    fn modrm(
        mut self,
        size: u8,
        opcode: &[u8],
        field: Field,
        rm: Op,
        tail: &[u8],
    ) -> Result<Vec<u8>> {
        let mut rex = 0u8;
        let mut high = false;
        let mut plain_byte = false;
        let mut note = |r: Reg| {
            high |= r.high;
            plain_byte |= r.size == 1 && !r.high && (4..8).contains(&r.n);
        };
        let reg_bits = match field {
            Field::Reg(r) => {
                note(r);
                rex |= u8::from(r.n >= 8) << 2;
                r.n & 7
            }
            Field::Digit(d) => d,
        };
        let mut address = Vec::new();
        match rm {
            Op::Reg(r) => {
                note(r);
                rex |= u8::from(r.n >= 8);
                address.push(0xc0 | reg_bits << 3 | r.n & 7);
            }
            Op::Mem(mem) => {
                if mem.segment != 0 {
                    self.bytes.push(mem.segment);
                }
                rex |= self.address(&mem, reg_bits, &mut address)?;
            }
            Op::Imm(_) => return Err("a number cannot be written to".to_string()),
        }
        rex |= u8::from(size == 8) << 3;
        if size == 2 {
            self.bytes.push(0x66);
        }
        if rex != 0 || plain_byte {
            if !self.x64 {
                return Err("this register exists only in 64-bit code".to_string());
            }
            if high {
                return Err("ah, bh, ch and dh cannot be used with these operands".to_string());
            }
            self.bytes.push(0x40 | rex);
        }
        self.bytes.extend_from_slice(opcode);
        self.bytes.extend_from_slice(&address);
        self.bytes.extend_from_slice(tail);
        Ok(self.bytes)
    }

    /// ModRM, SIB and displacement; returns the bits REX needs.
    fn address(&mut self, mem: &Mem, reg_bits: u8, out: &mut Vec<u8>) -> Result<u8> {
        let native = if self.x64 { 8 } else { 4 };
        let regs = mem.base.iter().chain(mem.index.iter().map(|(r, _)| r));
        let mut small = None;
        for r in regs {
            let short = r.size == 4 && self.x64;
            if (r.size != native && !short) || small.is_some_and(|s| s != short) {
                return Err("an address is made of registers of the full width".to_string());
            }
            small = Some(short);
        }
        if small == Some(true) {
            self.bytes.push(0x67);
        }
        let disp = i32::try_from(mem.disp)
            .ok()
            .or_else(|| {
                u32::try_from(mem.disp)
                    .ok()
                    .filter(|_| !self.x64)
                    .map(|v| v as i32)
            })
            .ok_or("the offset has more than 32 bits")?;
        let reg_bits = reg_bits << 3;
        if mem.rip {
            if !self.x64 {
                return Err("rip exists only in 64-bit code".to_string());
            }
            out.push(reg_bits | 5);
            out.extend(disp.to_le_bytes());
            return Ok(0);
        }
        let index = mem.index.map_or(4, |(r, _)| r.n & 7);
        let scale = mem.index.map_or(0, |(_, s)| s.trailing_zeros() as u8);
        let rex = u8::from(mem.index.is_some_and(|(r, _)| r.n >= 8)) << 1
            | u8::from(mem.base.is_some_and(|r| r.n >= 8));
        let Some(base) = mem.base else {
            if mem.index.is_none() && !self.x64 {
                out.push(reg_bits | 5);
            } else {
                out.push(reg_bits | 4);
                out.push(scale << 6 | index << 3 | 5);
            }
            out.extend(disp.to_le_bytes());
            return Ok(rex);
        };
        let low = base.n & 7;
        let form = match i8::try_from(disp) {
            Ok(0) if low != 5 => 0,
            Ok(_) => 0x40,
            Err(_) => 0x80,
        };
        if mem.index.is_some() || low == 4 {
            out.push(form | reg_bits | 4);
            out.push(scale << 6 | index << 3 | low);
        } else {
            out.push(form | reg_bits | low);
        }
        match form {
            0 => {}
            0x40 => out.push(disp as u8),
            _ => out.extend(disp.to_le_bytes()),
        }
        Ok(rex)
    }

    /// An opcode with a register in its low bits.
    fn short(mut self, size: u8, opcode: u8, r: Reg, tail: &[u8]) -> Result<Vec<u8>> {
        if size == 2 {
            self.bytes.push(0x66);
        }
        let plain_byte = r.size == 1 && !r.high && (4..8).contains(&r.n);
        let rex = u8::from(size == 8) << 3 | u8::from(r.n >= 8);
        if rex != 0 || plain_byte {
            if !self.x64 {
                return Err("this register exists only in 64-bit code".to_string());
            }
            self.bytes.push(0x40 | rex);
        }
        self.bytes.push(opcode | r.n & 7);
        self.bytes.extend_from_slice(tail);
        Ok(self.bytes)
    }
}

/// A number as the operation of `size` bytes sees it: signed, or an error when
/// it has more bits.
fn cut(value: i128, size: u8) -> Result<i64> {
    let bits = u32::from(size) * 8;
    if !(-(1i128 << (bits - 1))..1i128 << bits).contains(&value) {
        return Err(format!("{value:#x} has more than {bits} bits"));
    }
    let shift = 64 - bits;
    Ok(((value as i64) << shift) >> shift)
}

/// The number as an instruction holds it: at most four bytes, sign-extended.
fn immediate(value: i128, size: u8) -> Result<(i64, Vec<u8>)> {
    let value = cut(value, size)?;
    if size == 8 && i32::try_from(value).is_err() {
        return Err(format!(
            "{value:#x} does not fit: only mov to a register takes 64 bits"
        ));
    }
    Ok((value, value.to_le_bytes()[..size.min(4) as usize].to_vec()))
}

/// The size of the operation from operands that must agree.
fn size_of(ops: &[Op]) -> Result<u8> {
    let mut size = 0;
    for op in ops {
        let this = match op {
            Op::Reg(r) => r.size,
            Op::Mem(m) => m.size,
            Op::Imm(_) => 0,
        };
        if this != 0 && size != 0 && this != size {
            return Err("the operands have different sizes".to_string());
        }
        size = size.max(this);
    }
    if size == 0 {
        return Err("say how large the operand is, such as 'dword ptr [..]'".to_string());
    }
    Ok(size)
}

fn condition(name: &str) -> Option<u8> {
    Some(match name {
        "o" => 0,
        "no" => 1,
        "b" | "c" | "nae" => 2,
        "ae" | "nb" | "nc" => 3,
        "e" | "z" => 4,
        "ne" | "nz" => 5,
        "be" | "na" => 6,
        "a" | "nbe" => 7,
        "s" => 8,
        "ns" => 9,
        "p" | "pe" => 10,
        "np" | "po" => 11,
        "l" | "nge" => 12,
        "ge" | "nl" => 13,
        "le" | "ng" => 14,
        "g" | "nle" => 15,
        _ => return None,
    })
}

/// A jump or call: the short form when there is one and it reaches.
fn relative(x64: bool, short: Option<u8>, far: &[u8], target: i128, at: u64) -> Result<Vec<u8>> {
    let step = |length: usize| {
        let next = at.wrapping_add(length as u64);
        if x64 {
            (target as u64).wrapping_sub(next) as i64
        } else {
            i64::from((target as u32).wrapping_sub(next as u32) as i32)
        }
    };
    if let (Some(opcode), Ok(step)) = (short, i8::try_from(step(2))) {
        return Ok(vec![opcode, step as u8]);
    }
    let step = i32::try_from(step(far.len() + 4))
        .map_err(|_| format!("the target {target:#x} is more than 2 GB away"))?;
    let mut out = far.to_vec();
    out.extend(step.to_le_bytes());
    Ok(out)
}

pub(super) fn encode(ins: &Ins, at: u64, x64: bool) -> Result<Vec<u8>> {
    let native: u8 = if x64 { 8 } else { 4 };
    let name = ins.name.as_str();
    let texts = ins.refs();
    let out = Out::new(x64);
    let ops = texts
        .iter()
        // `jmp short 0x1234`
        .map(|t| operand(t.strip_prefix("short ").unwrap_or(t)))
        .collect::<Result<Vec<Op>>>()?;
    let ops = ops.as_slice();

    let only32 = |bytes: &[u8]| {
        if x64 {
            Err("exists only in 32-bit code".to_string())
        } else {
            Ok(bytes.to_vec())
        }
    };
    let only64 = |bytes: &[u8]| {
        if x64 {
            Ok(bytes.to_vec())
        } else {
            Err("exists only in 64-bit code".to_string())
        }
    };
    if ops.is_empty() {
        return match name {
            "nop" => Ok(vec![0x90]),
            "ret" => Ok(vec![0xc3]),
            "leave" => Ok(vec![0xc9]),
            "int3" => Ok(vec![0xcc]),
            "hlt" => Ok(vec![0xf4]),
            "ud2" => Ok(vec![0x0f, 0x0b]),
            "cpuid" => Ok(vec![0x0f, 0xa2]),
            "cbw" => Ok(vec![0x66, 0x98]),
            "cwde" => Ok(vec![0x98]),
            "cwd" => Ok(vec![0x66, 0x99]),
            "cdq" => Ok(vec![0x99]),
            "cdqe" => only64(&[0x48, 0x98]),
            "cqo" => only64(&[0x48, 0x99]),
            "syscall" => only64(&[0x0f, 0x05]),
            "pushal" => only32(&[0x60]),
            "popal" => only32(&[0x61]),
            "endbr64" => Ok(vec![0xf3, 0x0f, 0x1e, 0xfa]),
            "endbr32" => Ok(vec![0xf3, 0x0f, 0x1e, 0xfb]),
            _ => Err(unknown(ins)),
        };
    }

    let arithmetic = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
    if let (Some(op), [dst, src]) = (arithmetic.iter().position(|n| *n == name), ops) {
        let op = op as u8;
        let size = size_of(ops)?;
        let wide = u8::from(size > 1);
        return match (*dst, *src) {
            (_, Op::Reg(r)) if !matches!(dst, Op::Imm(_)) => {
                out.modrm(size, &[op << 3 | wide], Field::Reg(r), *dst, &[])
            }
            (Op::Reg(r), Op::Mem(_)) => {
                out.modrm(size, &[op << 3 | 2 | wide], Field::Reg(r), *src, &[])
            }
            (_, Op::Imm(value)) => {
                let (value, bytes) = immediate(value, size)?;
                let accumulator = matches!(dst, Op::Reg(r) if r.n == 0);
                match i8::try_from(value) {
                    Ok(v) if size > 1 => {
                        out.modrm(size, &[0x83], Field::Digit(op), *dst, &[v as u8])
                    }
                    _ if accumulator => {
                        let mut code = Vec::new();
                        match size {
                            2 => code.push(0x66),
                            8 => code.push(0x48),
                            _ => {}
                        }
                        code.push(op << 3 | 4 | wide);
                        code.extend(bytes);
                        Ok(code)
                    }
                    _ => out.modrm(size, &[0x80 | wide], Field::Digit(op), *dst, &bytes),
                }
            }
            _ => Err(unknown(ins)),
        };
    }
    if let (Some(cond), [Op::Imm(target)]) = (name.strip_prefix('j').and_then(condition), ops) {
        return relative(x64, Some(0x70 | cond), &[0x0f, 0x80 | cond], *target, at);
    }
    if let (Some(cond), [Op::Reg(dst), src]) = (name.strip_prefix("cmov").and_then(condition), ops)
    {
        let size = size_of(ops)?;
        if size == 1 {
            return Err("has no 8-bit form".to_string());
        }
        return out.modrm(size, &[0x0f, 0x40 | cond], Field::Reg(*dst), *src, &[]);
    }
    if let (Some(cond), [dst]) = (name.strip_prefix("set").and_then(condition), ops) {
        if size_of(&[
            *dst,
            Op::Mem(Mem {
                size: 1,
                ..Mem::default()
            }),
        ])? != 1
        {
            return Err("needs an 8-bit operand".to_string());
        }
        return out.modrm(1, &[0x0f, 0x90 | cond], Field::Digit(0), *dst, &[]);
    }

    match (name, ops) {
        ("mov" | "movabs", [Op::Reg(dst), Op::Imm(value)]) => {
            let value = cut(*value, dst.size)?;
            let bytes = value.to_le_bytes();
            match dst.size {
                1 => out.short(1, 0xb0, *dst, &bytes[..1]),
                8 if name == "mov" && i32::try_from(value).is_ok() => {
                    out.modrm(8, &[0xc7], Field::Digit(0), ops[0], &bytes[..4])
                }
                8 => out.short(8, 0xb8, *dst, &bytes),
                size => out.short(size, 0xb8, *dst, &bytes[..size as usize]),
            }
        }
        ("mov", [dst @ Op::Mem(_), Op::Imm(value)]) => {
            let size = size_of(ops)?;
            let (_, bytes) = immediate(*value, size)?;
            out.modrm(
                size,
                &[0xc6 | u8::from(size > 1)],
                Field::Digit(0),
                *dst,
                &bytes,
            )
        }
        ("mov", [dst, Op::Reg(src)]) => {
            let size = size_of(ops)?;
            out.modrm(
                size,
                &[0x88 | u8::from(size > 1)],
                Field::Reg(*src),
                *dst,
                &[],
            )
        }
        ("mov", [Op::Reg(dst), src]) => {
            let size = size_of(ops)?;
            out.modrm(
                size,
                &[0x8a | u8::from(size > 1)],
                Field::Reg(*dst),
                *src,
                &[],
            )
        }
        ("lea", [Op::Reg(dst), Op::Mem(mem)]) if dst.size > 1 => {
            let mem = Op::Mem(Mem { size: 0, ..*mem });
            out.modrm(dst.size, &[0x8d], Field::Reg(*dst), mem, &[])
        }
        ("test", [dst, Op::Reg(src)]) => {
            let size = size_of(ops)?;
            out.modrm(
                size,
                &[0x84 | u8::from(size > 1)],
                Field::Reg(*src),
                *dst,
                &[],
            )
        }
        ("test", [dst, Op::Imm(value)]) => {
            let size = size_of(ops)?;
            let (_, bytes) = immediate(*value, size)?;
            let wide = u8::from(size > 1);
            if matches!(dst, Op::Reg(r) if r.n == 0) {
                let mut code = match size {
                    2 => vec![0x66],
                    8 => vec![0x48],
                    _ => Vec::new(),
                };
                code.push(0xa8 | wide);
                code.extend(bytes);
                return Ok(code);
            }
            out.modrm(size, &[0xf6 | wide], Field::Digit(0), *dst, &bytes)
        }
        ("xchg", [dst, Op::Reg(src)]) => {
            let size = size_of(ops)?;
            out.modrm(
                size,
                &[0x86 | u8::from(size > 1)],
                Field::Reg(*src),
                *dst,
                &[],
            )
        }
        ("movzx" | "movsx", [Op::Reg(dst), src]) => {
            let from = size_of(&[*src])?;
            if !matches!(from, 1 | 2) || from >= dst.size {
                return Err("goes from 8 or 16 bits to more".to_string());
            }
            let base = if name == "movzx" { 0xb6 } else { 0xbe };
            let opcode = [0x0f, base | u8::from(from == 2)];
            // The operand has its own size, but its registers count.
            out.modrm(dst.size, &opcode, Field::Reg(*dst), *src, &[])
        }
        ("movsxd", [Op::Reg(dst), src]) if x64 && dst.size == 8 => {
            if size_of(&[*src])? != 4 {
                return Err("goes from 32 to 64 bits".to_string());
            }
            out.modrm(8, &[0x63], Field::Reg(*dst), *src, &[])
        }
        ("push" | "pop", [Op::Reg(r)]) => {
            if r.size != native && r.size != 2 {
                return Err("needs a register of the full width".to_string());
            }
            let opcode = if name == "push" { 0x50 } else { 0x58 };
            out.short(if r.size == 2 { 2 } else { 4 }, opcode, *r, &[])
        }
        ("push", [Op::Imm(value)]) => {
            let (value, bytes) = immediate(*value, native)?;
            Ok(match i8::try_from(value) {
                Ok(v) => vec![0x6a, v as u8],
                Err(_) => [&[0x68], bytes.as_slice()].concat(),
            })
        }
        ("push" | "pop", [mem @ Op::Mem(_)]) => {
            if size_of(ops)? != native {
                return Err("needs an operand of the full width".to_string());
            }
            let (opcode, digit) = if name == "push" { (0xff, 6) } else { (0x8f, 0) };
            out.modrm(4, &[opcode], Field::Digit(digit), *mem, &[])
        }
        ("inc" | "dec", [dst]) => {
            let size = size_of(ops)?;
            let digit = u8::from(name == "dec");
            match dst {
                Op::Reg(r) if !x64 && size > 1 => out.short(size, 0x40 | digit << 3, *r, &[]),
                _ => out.modrm(
                    size,
                    &[0xfe | u8::from(size > 1)],
                    Field::Digit(digit),
                    *dst,
                    &[],
                ),
            }
        }
        ("not" | "neg" | "mul" | "imul" | "div" | "idiv", [dst]) => {
            let size = size_of(ops)?;
            let digit = match name {
                "not" => 2,
                "neg" => 3,
                "mul" => 4,
                "imul" => 5,
                "div" => 6,
                _ => 7,
            };
            out.modrm(
                size,
                &[0xf6 | u8::from(size > 1)],
                Field::Digit(digit),
                *dst,
                &[],
            )
        }
        ("imul", [Op::Reg(dst), src @ (Op::Reg(_) | Op::Mem(_))]) if dst.size > 1 => {
            let size = size_of(ops)?;
            out.modrm(size, &[0x0f, 0xaf], Field::Reg(*dst), *src, &[])
        }
        ("imul", [Op::Reg(dst), src @ (Op::Reg(_) | Op::Mem(_)), Op::Imm(value)])
            if dst.size > 1 =>
        {
            let size = size_of(ops)?;
            let (value, bytes) = immediate(*value, size)?;
            match i8::try_from(value) {
                Ok(v) => out.modrm(size, &[0x6b], Field::Reg(*dst), *src, &[v as u8]),
                Err(_) => out.modrm(size, &[0x69], Field::Reg(*dst), *src, &bytes),
            }
        }
        ("rol" | "ror" | "shl" | "sal" | "shr" | "sar", [dst, rest @ ..]) if rest.len() < 2 => {
            let digit = match name {
                "rol" => 0,
                "ror" => 1,
                "shr" => 5,
                "sar" => 7,
                _ => 4,
            };
            let size = size_of(&ops[..1])?;
            let wide = u8::from(size > 1);
            let field = Field::Digit(digit);
            match rest.first() {
                None | Some(Op::Imm(1)) => out.modrm(size, &[0xd0 | wide], field, *dst, &[]),
                Some(Op::Imm(by)) => {
                    if !(0..=63).contains(by) {
                        return Err("shifts by 0 to 63".to_string());
                    }
                    out.modrm(size, &[0xc0 | wide], field, *dst, &[*by as u8])
                }
                Some(Op::Reg(r)) if r.size == 1 && r.n == 1 => {
                    out.modrm(size, &[0xd2 | wide], field, *dst, &[])
                }
                _ => Err("shifts by a number or by cl".to_string()),
            }
        }
        ("bt", [dst, Op::Imm(bit)]) => {
            let size = size_of(ops)?;
            if size == 1 || !(0..=255).contains(bit) {
                return Err(unknown(ins));
            }
            out.modrm(size, &[0x0f, 0xba], Field::Digit(4), *dst, &[*bit as u8])
        }
        ("bt", [dst, Op::Reg(src)]) if src.size > 1 => {
            let size = size_of(ops)?;
            out.modrm(size, &[0x0f, 0xa3], Field::Reg(*src), *dst, &[])
        }
        ("nop", [mem @ (Op::Mem(_) | Op::Reg(_))]) => {
            let size = size_of(ops)?;
            if size == 1 {
                return Err(unknown(ins));
            }
            out.modrm(size, &[0x0f, 0x1f], Field::Digit(0), *mem, &[])
        }
        ("ret", [Op::Imm(bytes)]) => match u16::try_from(*bytes) {
            Ok(n) => Ok([&[0xc2], n.to_le_bytes().as_slice()].concat()),
            Err(_) => Err("takes a number up to 65535".to_string()),
        },
        ("int", [Op::Imm(n)]) => match u8::try_from(*n) {
            Ok(n) => Ok(vec![0xcd, n]),
            Err(_) => Err("takes a number up to 255".to_string()),
        },
        ("jmp", [Op::Imm(target)]) => relative(x64, Some(0xeb), &[0xe9], *target, at),
        ("call", [Op::Imm(target)]) => relative(x64, None, &[0xe8], *target, at),
        ("jmp" | "call", [target]) => {
            if size_of(ops)? != native {
                return Err("the target must have the full width".to_string());
            }
            let digit = if name == "jmp" { 4 } else { 2 };
            out.modrm(4, &[0xff], Field::Digit(digit), *target, &[])
        }
        _ => Err(unknown(ins)),
    }
}
