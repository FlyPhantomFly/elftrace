//! Tables of branch targets: a dispatcher that reads its next place from a
//! table of pointers or offsets and jumps through it, with no compare tree.
//!
//! The instructions that build the table address and the index are followed
//! back from the indirect branch to the read. A flattened dispatcher usually
//! has no bounds check, so entries are read while they still land on an
//! instruction of the function. Every candidate target is checked against the
//! function's own code; a table that leads elsewhere is dropped.

use super::code::{Arch, Ins, Kind};
use super::effect::number;
use super::run::Image;
use std::collections::{BTreeMap, HashSet};

/// The most entries a table may have.
const MAX_TABLE: usize = 512;

#[derive(Debug, Clone, Default)]
pub(crate) struct Tables {
    /// Targets by the address of the indirect branch.
    pub branches: BTreeMap<u64, Vec<u64>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Val {
    Const(u64),
    /// A value loaded from a table, before any base is added to it.
    Entry(Entry),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    table: u64,
    stride: u64,
    size: u8,
    signed: bool,
    /// Target = base + entry * scale.
    base: u64,
    scale: u64,
}

/// Follow the definitions of registers back from each indirect branch.
struct Tracer<'a> {
    arch: Arch,
    code: &'a [Ins],
    image: &'a Image,
    start: u64,
    end: u64,
    addresses: HashSet<u64>,
}

impl Tracer<'_> {
    fn normalize(arch: Arch, name: &str) -> Option<String> {
        let lower = name.trim().trim_start_matches('#').to_ascii_lowercase();
        if lower == "pc" || lower == "rip" || lower == "eip" {
            return Some(lower);
        }
        super::shape::register(arch, &lower)
    }

    fn is_reg(&self, text: &str) -> Option<String> {
        Self::normalize(self.arch, text)
    }

    fn parse_number(&self, text: &str) -> Option<u64> {
        let text = text.trim().trim_start_matches('#');
        number(text)
    }

    /// The last instruction before `before` that writes `reg`, if any. A call
    /// in between makes a caller-saved register unknown.
    fn definition(&self, reg: &str, before: usize) -> Option<usize> {
        let caller_saved = if self.arch.is_x86() {
            matches!(
                reg,
                "rax" | "rcx" | "rdx" | "rsi" | "rdi" | "r8" | "r9" | "r10" | "r11"
            )
        } else {
            match self.arch {
                Arch::A64 => reg
                    .strip_prefix('x')
                    .and_then(|n| n.parse::<u32>().ok())
                    .is_some_and(|n| n <= 18 || n == 30),
                _ => matches!(reg, "r0" | "r1" | "r2" | "r3" | "r12" | "lr"),
            }
        };
        for i in (0..before).rev() {
            let ins = &self.code[i];
            if matches!(ins.kind, Kind::Call(_)) && caller_saved {
                return None;
            }
            if ins.writes.iter().any(|w| w == reg) {
                return Some(i);
            }
        }
        None
    }

    fn resolve_reg(&self, reg: &str, before: usize, depth: usize) -> Val {
        if depth > 12 {
            return Val::Unknown;
        }
        let Some(reg) = Self::normalize(self.arch, reg) else {
            return Val::Unknown;
        };
        let Some(at) = self.definition(&reg, before) else {
            return Val::Unknown;
        };
        self.evaluate(at, &reg, depth + 1)
            .map(|(_, value)| value)
            .unwrap_or(Val::Unknown)
    }

    /// The value of an instruction's first destination. `dest` filters a
    /// different destination of the same instruction when it has several.
    fn evaluate(&self, at: usize, dest: &str, depth: usize) -> Option<(String, Val)> {
        let ins = &self.code[at];
        let mnemonic = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        let parts = ins.parts();
        let first = *parts.first()?;
        let first_reg = self.is_reg(first);
        if first_reg.as_deref() != Some(dest) && !ins.writes.iter().any(|w| w == dest) {
            return None;
        }

        if mnemonic == "lea" {
            let mem = ins.mem.as_ref()?;
            let value = self.address_of(ins, at, mem, depth)?;
            return first_reg.map(|r| (r, value));
        }
        // Memory loads.
        if let Some(mem) = &ins.mem {
            let is_store =
                mnemonic.starts_with("st") || (self.arch.is_x86() && first_reg.is_none());
            if !is_store {
                let value = self.load_table(ins, at, mem, first, depth);
                return first_reg.map(|r| (r, value));
            }
        }

        match mnemonic {
            "mov" | "movz" | "movw" | "movs" | "movabs" if parts.len() >= 2 => {
                let value = if let Some(number) = self.parse_number(parts[1]) {
                    Val::Const(number)
                } else if let Some(reg) = self.is_reg(parts[1]) {
                    self.resolve_reg(&reg, at, depth)
                } else {
                    Val::Unknown
                };
                Some((first_reg?, value))
            }
            "movn" if parts.len() >= 2 => {
                let immediate = self.parse_number(parts[1])?;
                let value = match self.arch {
                    Arch::A64 => !immediate & 0xffff_ffff,
                    _ => !immediate,
                };
                Some((first_reg?, Val::Const(value)))
            }
            "mvn" if parts.len() >= 2 => {
                let value = match self.is_reg(parts[1]) {
                    Some(reg) => match self.resolve_reg(&reg, at, depth) {
                        Val::Const(v) => Val::Const(!v),
                        _ => Val::Unknown,
                    },
                    None => Val::Unknown,
                };
                Some((first_reg?, value))
            }
            "movk" | "movt" if parts.len() >= 2 => {
                let part = self.parse_number(parts[1])?;
                let shift = parts
                    .iter()
                    .skip(2)
                    .find_map(|p| p.trim().strip_prefix("lsl "))
                    .and_then(|n| self.parse_number(n))
                    .unwrap_or(if mnemonic == "movt" { 16 } else { 0 })
                    & 48;
                let old = self
                    .definition(dest, at)
                    .map(|i| self.evaluate(i, dest, depth + 1))
                    .and_then(|r| match r.map(|(_, v)| v) {
                        Some(Val::Const(v)) => Some(v),
                        _ => None,
                    })
                    .unwrap_or(0);
                let value = (old & !(0xffffu64 << shift)) | ((part & 0xffff) << shift);
                Some((first_reg?, Val::Const(value)))
            }
            "adr" | "adrp" if parts.len() >= 2 => {
                let immediate = self.parse_number(parts[1])?;
                let value = if self.arch == Arch::Thumb && mnemonic == "adr" {
                    ((ins.address.wrapping_add(4)) & !3).wrapping_add(immediate)
                } else if self.arch == Arch::A32 && mnemonic == "adr" {
                    ins.address.wrapping_add(8).wrapping_add(immediate)
                } else {
                    immediate
                };
                Some((first_reg?, Val::Const(value)))
            }
            "lsl" | "lsls" | "shl" | "sal" if parts.len() >= 2 => {
                let value = match self.resolve_operand(parts[1], at, depth) {
                    Val::Const(v) => self
                        .parse_number(parts[2])
                        .or_else(|| match self.resolve_operand(parts[2], at, depth) {
                            Val::Const(s) => Some(s),
                            _ => None,
                        })
                        .map(|s| Val::Const(v.wrapping_shl((s & 63) as u32)))
                        .unwrap_or(Val::Unknown),
                    Val::Entry(mut e) => {
                        let shift = self
                            .parse_number(parts[2])
                            .or_else(|| match self.resolve_operand(parts[2], at, depth) {
                                Val::Const(s) => Some(s),
                                _ => None,
                            })
                            .unwrap_or(0)
                            & 6;
                        e.scale = e.scale.wrapping_mul(1 << shift);
                        Val::Entry(e)
                    }
                    Val::Unknown => Val::Unknown,
                };
                Some((first_reg?, value))
            }
            "pop" if self.arch.is_x86() && parts.len() == 1 => {
                // A position-independent x86 function gets its own address
                // with `call next ; pop reg`; the popped value is that address.
                let previous = at.checked_sub(1).map(|i| &self.code[i]);
                let value = match previous {
                    Some(prev)
                        if matches!(prev.kind, Kind::Call(Some(to)) if to == ins.address)
                            && prev.next() == ins.address =>
                    {
                        Val::Const(ins.address)
                    }
                    _ => Val::Unknown,
                };
                Some((first_reg?, value))
            }
            "add" | "adds" | "addw" | "sub" | "subs" | "subw" if parts.len() >= 2 => {
                let subtract = mnemonic.starts_with("sub");
                let value = if self.arch.is_x86() && parts.len() == 2 {
                    let old = first_reg
                        .as_deref()
                        .map(|reg| self.resolve_reg(reg, at, depth))
                        .unwrap_or(Val::Unknown);
                    let term = self.resolve_operand(parts[1], at, depth);
                    self.combine(old, term, subtract)
                } else if parts.len() >= 3 {
                    self.sum(subtract, &parts, at, depth)
                } else {
                    Val::Unknown
                };
                Some((first_reg?, value))
            }
            _ => {
                // A pure shift or arithmetic with a constant immediate.
                if parts.len() == 2 {
                    if let (Some(_), Some(number)) = (&first_reg, self.parse_number(parts[1])) {
                        if matches!(mnemonic, "and" | "orr" | "eor" | "xor") {
                            let value = match self.resolve_reg(dest, at, depth) {
                                Val::Const(v) if mnemonic == "and" => Val::Const(v & number),
                                Val::Const(v) if matches!(mnemonic, "orr" | "eor" | "xor") => {
                                    Val::Const(v ^ number)
                                }
                                _ => Val::Unknown,
                            };
                            return Some((first_reg?, value));
                        }
                    }
                }
                first_reg.map(|r| (r, Val::Unknown))
            }
        }
    }

    fn resolve_operand(&self, operand: &str, at: usize, depth: usize) -> Val {
        if let Some(number) = self.parse_number(operand) {
            return Val::Const(number);
        }
        match self.is_reg(operand) {
            Some(reg) if reg == "pc" || reg == "rip" || reg == "eip" => {
                let ins = &self.code[at];
                let next = if self.arch == Arch::A32 {
                    ins.address.wrapping_add(8)
                } else if self.arch == Arch::Thumb {
                    (ins.address.wrapping_add(4)) & !3
                } else {
                    ins.next()
                };
                Val::Const(next)
            }
            Some(reg) => self.resolve_reg(&reg, at, depth),
            None => Val::Unknown,
        }
    }

    fn sum(&self, subtract: bool, parts: &[&str], at: usize, depth: usize) -> Val {
        let mut terms: Vec<Val> = Vec::new();
        for part in parts.iter().skip(1) {
            let text = part.trim();
            if is_modifier(text) {
                if let Some(last) = terms.last_mut() {
                    let old = std::mem::replace(last, Val::Unknown);
                    *last = self.apply_modifier(old, Some(text));
                }
                continue;
            }
            terms.push(self.resolve_operand(text, at, depth));
        }
        let mut iter = terms.into_iter();
        let Some(mut value) = iter.next() else {
            return Val::Unknown;
        };
        for term in iter {
            value = self.combine(value, term, subtract);
        }
        value
    }

    fn combine(&self, value: Val, term: Val, subtract: bool) -> Val {
        match (value, term) {
            (Val::Const(a), Val::Const(b)) => Val::Const(if subtract {
                a.wrapping_sub(b)
            } else {
                a.wrapping_add(b)
            }),
            (Val::Entry(mut e), Val::Const(c)) => {
                e.base = if subtract {
                    e.base.wrapping_sub(c)
                } else {
                    e.base.wrapping_add(c)
                };
                Val::Entry(e)
            }
            (Val::Const(c), Val::Entry(mut e)) if !subtract => {
                e.base = e.base.wrapping_add(c);
                Val::Entry(e)
            }
            _ => Val::Unknown,
        }
    }

    fn apply_modifier(&self, mut value: Val, modifier: Option<&str>) -> Val {
        let Some(text) = modifier else { return value };
        let lower = text.to_ascii_lowercase();
        let amount = lower
            .split_whitespace()
            .last()
            .and_then(|a| self.parse_number(a))
            .unwrap_or(0);
        match &mut value {
            Val::Const(v) if lower.starts_with("lsl") => *v = v.wrapping_shl((amount & 63) as u32),
            Val::Entry(e) => {
                if lower.starts_with("lsl")
                    || lower.starts_with("sxtw")
                    || lower.starts_with("uxtw")
                    || lower.starts_with("sxtx")
                {
                    e.scale = e.scale.wrapping_mul(1 << (amount & 6));
                }
                if lower.starts_with("sxtw") || lower.starts_with("sxtx") {
                    e.signed = true;
                }
            }
            _ => {}
        }
        value
    }

    fn load_size_sign(&self, ins: &Ins, dest: &str) -> (u8, bool) {
        let name = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        let text = format!("{} {}", ins.mnemonic, ins.operands).to_ascii_lowercase();
        let dest = dest.trim().to_ascii_lowercase();
        let x86_size = |dest: &str| -> u8 {
            if dest.ends_with('d') && dest.starts_with('r') && dest.len() <= 4
                || dest.len() >= 2 && (dest.starts_with('e') || dest.ends_with('d'))
            {
                if dest.starts_with("rd") {
                    8
                } else {
                    4
                }
            } else if dest.starts_with('r') && dest.len() == 3 {
                8
            } else if dest == "ax"
                || dest == "bx"
                || dest == "cx"
                || dest == "dx"
                || dest == "si"
                || dest == "di"
                || dest == "bp"
                || dest == "sp"
            {
                2
            } else if dest.len() == 2 && dest.ends_with('l')
                || dest.len() == 2 && dest.ends_with('h')
            {
                1
            } else {
                4
            }
        };
        if name.starts_with("ldrb") || name == "movzx" || name == "movsx" && text.contains("byte") {
            return (1, name.starts_with("ldrsb") || name == "movsx");
        }
        if name.starts_with("ldrh")
            || name == "movzx"
            || name == "movsx" && text.contains("word") && !text.contains("dword")
        {
            return (2, name.starts_with("ldrsh") || name == "movsx");
        }
        if name == "ldrsw" || name == "movsxd" || text.contains("dword") {
            return (4, name == "ldrsw" || name == "movsxd" || name == "movsx");
        }
        if name.starts_with("ldr") || name.starts_with("ldur") {
            if self.arch.is_x86() {
                return (x86_size(&dest), false);
            }
            if dest.starts_with('x') {
                return (8, false);
            }
            return (4, false);
        }
        if text.contains("qword") {
            (8, false)
        } else if text.contains("dword") {
            (4, false)
        } else if text.contains("word") {
            (2, false)
        } else if text.contains("byte") {
            (1, false)
        } else if self.arch.is_x86() {
            (x86_size(&dest), false)
        } else {
            (self.word_size(), false)
        }
    }

    fn word_size(&self) -> u8 {
        match self.arch {
            Arch::A64 | Arch::X64 => 8,
            _ => 4,
        }
    }

    fn load_table(
        &self,
        ins: &Ins,
        at: usize,
        mem: &super::code::Mem,
        dest: &str,
        depth: usize,
    ) -> Val {
        let base = self.address_of(ins, at, mem, depth).unwrap_or(Val::Unknown);
        let table = match base {
            Val::Const(address) => address,
            _ => return Val::Unknown,
        };
        let Some(index) = &mem.index else {
            // A literal load: read the pointer or constant from the image when
            // it is a plain address. This covers a GOT entry or a literal pool.
            let (size, signed) = self.load_size_sign(ins, dest);
            if size <= 8 {
                if let Some(raw) = self.read(table, size) {
                    let value = if signed {
                        sign_extend(raw, size) as u64
                    } else {
                        raw
                    };
                    return Val::Const(value);
                }
            }
            return Val::Unknown;
        };
        let _ = index;
        let (size, signed) = self.load_size_sign(ins, dest);
        if !matches!(size, 1 | 2 | 4 | 8) {
            return Val::Unknown;
        }
        Val::Entry(Entry {
            table,
            stride: mem.scale.max(1),
            size,
            signed,
            base: 0,
            scale: 1,
        })
    }

    fn address_of(
        &self,
        ins: &Ins,
        at: usize,
        mem: &super::code::Mem,
        depth: usize,
    ) -> Option<Val> {
        let disp = mem.disp as u64;
        let base = match mem.base.as_deref() {
            Some("rip") | Some("eip") => Val::Const(ins.next().wrapping_add(disp)),
            Some("pc") => {
                let pc = if self.arch == Arch::A32 {
                    ins.address.wrapping_add(8)
                } else if self.arch == Arch::Thumb {
                    (ins.address.wrapping_add(4)) & !3
                } else {
                    ins.next()
                };
                Val::Const(pc.wrapping_add(disp))
            }
            Some(base) => match self.resolve_reg(base, at, depth) {
                Val::Const(v) => Val::Const(v.wrapping_add(disp)),
                _ => Val::Unknown,
            },
            None => Val::Const(disp),
        };
        if let Some(index) = &mem.index {
            // The memory operand already has its index and scale, so only the
            // base matters here. An index is not a constant address.
            let _ = index;
            return match base {
                Val::Const(_) => Some(base),
                _ => None,
            };
        }
        Some(base)
    }

    fn read(&self, address: u64, size: u8) -> Option<u64> {
        let bytes = self.image.read(address, size as usize)?;
        Some(
            bytes
                .iter()
                .rev()
                .fold(0u64, |value, byte| value << 8 | u64::from(*byte)),
        )
    }

    fn scan(&self, entry: &Entry) -> Vec<u64> {
        let mut out: Vec<u64> = Vec::new();
        for number in 0..MAX_TABLE {
            let address = entry
                .table
                .wrapping_add((number as u64).wrapping_mul(entry.stride));
            let Some(raw) = self.read(address, entry.size) else {
                break;
            };
            let value = if entry.signed {
                sign_extend(raw, entry.size) as u64
            } else {
                raw
            };
            let mut target = entry.base.wrapping_add(value.wrapping_mul(entry.scale));
            if self.arch.is_x86() && self.arch == Arch::X86 || self.arch.is_arm32() {
                target &= 0xffff_ffff;
            }
            if self.arch == Arch::Thumb {
                target &= !1;
            }
            if !self.addresses.contains(&target) || target < self.start || target >= self.end {
                break;
            }
            out.push(target);
        }
        if out.len() >= 2 && out.iter().any(|t| *t != out[0]) {
            out
        } else {
            Vec::new()
        }
    }

    fn branch_entry(&self, at: usize) -> Option<Entry> {
        let ins = &self.code[at];
        if !matches!(ins.kind, Kind::Jump(None)) {
            return None;
        }
        let mnemonic = ins.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        // A memory-indirect jump or `ldr pc, [...]` reads its target from the
        // table itself.
        if let Some(mem) = &ins.mem {
            let base = self.address_of(ins, at, mem, 0)?;
            let table = match base {
                Val::Const(address) => address,
                _ => return None,
            };
            if mem.index.is_some() {
                let size = self.word_size();
                return Some(Entry {
                    table,
                    stride: mem.scale.max(1),
                    size,
                    signed: false,
                    base: 0,
                    scale: 1,
                });
            }
            return None;
        }
        if matches!(
            mnemonic,
            "br" | "braa" | "brab" | "braaz" | "brabz" | "bx" | "bxj" | "jmp"
        ) {
            let operand = ins.operands.split(',').next()?.trim();
            if let Some(reg) = self.is_reg(operand) {
                if let Val::Entry(e) = self.resolve_reg(&reg, at, 0) {
                    return Some(e);
                }
            }
            return None;
        }
        // ARM writes pc with an arithmetic instruction (`add pc, r2, r0, lsl
        // #2`) or loads it from the table.
        if self.arch.is_arm32() {
            if let Some((_, Val::Entry(e))) = self.evaluate(at, "pc", 0) {
                return Some(e);
            }
            if let Some((_, Val::Entry(e))) = self.evaluate(at, "r15", 0) {
                return Some(e);
            }
        }
        None
    }
}

fn is_modifier(text: &str) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    ["lsl", "lsr", "asr", "ror", "sxtw", "uxtw", "sxtx", "uxtx"]
        .iter()
        .any(|m| lower == *m || lower.starts_with(&format!("{m} ")))
}

fn sign_extend(raw: u64, size: u8) -> i64 {
    let bits = u32::from(size) * 8;
    if bits >= 64 {
        raw as i64
    } else {
        let shift = 64 - bits;
        ((raw << shift) as i64) >> shift
    }
}

/// Every indirect branch of `code` whose table of targets can be read.
pub(crate) fn find(arch: Arch, code: &[Ins], image: &Image, start: u64, end: u64) -> Tables {
    let mut out = Tables::default();
    if !code.iter().any(|ins| matches!(ins.kind, Kind::Jump(None))) {
        return out;
    }
    let addresses: HashSet<u64> = code.iter().map(|ins| ins.address).collect();
    let tracer = Tracer {
        arch,
        code,
        image,
        start,
        end,
        addresses,
    };
    for (at, ins) in code.iter().enumerate() {
        if !matches!(ins.kind, Kind::Jump(None)) {
            continue;
        }
        if let Some(entry) = tracer.branch_entry(at) {
            let targets = tracer.scan(&entry);
            if targets.len() >= 2 {
                out.branches.insert(ins.address, targets);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_extends_entries() {
        assert_eq!(sign_extend(0xffff_ffff, 4), -1);
        assert_eq!(sign_extend(0x7fff_ffff, 4), i64::from(i32::MAX));
        assert_eq!(sign_extend(0xff, 1), -1);
    }
}
